//! Cross-signing, device and identity trust, and interactive SAS verification.
//! Every function that changes state returns the requests the caller must send.
use matrix_sdk_crypto::{
    CancelInfo, CrossSigningStatus, Device, LocalTrust, OlmMachine, Sas, SasState, SignatureError,
    UncommittedCrossSigningReset, UserIdentity, VerificationRequest, VerificationRequestState,
    types::requests::{OutgoingRequest, UploadSigningKeysRequest},
};
use ruma::{
    DeviceId, EventId, OwnedTransactionId, RoomId, TransactionId, UserId,
    api::client::keys::upload_signing_keys,
    events::{
        AnySyncMessageLikeEvent,
        key::verification::{VerificationMethod, cancel::CancelCode},
        room::message::RoomMessageEventContent,
    },
    serde::Raw,
};
use serde::Serialize;

use crate::{
    Bytes, Code, Error, Input, Machine, Result, boundary, encode, output, parse,
    requests::{Kind, Request, to_value},
    with_machine,
};

/// A new identity waiting for the server to accept its keys. Committing earlier would replace the
/// private keys, or keep ones the server never saw, when user-interactive authentication is
/// abandoned.
pub(crate) type PendingReset = Option<(OwnedTransactionId, UncommittedCrossSigningReset)>;

impl From<SignatureError> for Code {
    fn from(error: SignatureError) -> Self {
        match error {
            SignatureError::StoreError(_) => Self::Store,
            SignatureError::MissingSigningKey => Self::InvalidState,
            _ => Self::Crypto,
        }
    }
}

#[derive(Serialize)]
struct StatusOutput {
    has_master: bool,
    has_self_signing: bool,
    has_user_signing: bool,
    is_complete: bool,
}

#[derive(Serialize)]
struct BootstrapOutput<'a> {
    signing_keys_upload: Request<'a>,
    signature_upload: Option<Request<'a>>,
}

#[derive(Serialize)]
struct IdentityOutput<'a> {
    user_id: &'a str,
    master_key: Option<String>,
    is_own: bool,
    is_verified: bool,
    was_previously_verified: bool,
    has_verification_violation: bool,
    needs_approval: bool,
}

#[derive(Serialize)]
struct DeviceOutput {
    user_id: String,
    device_id: String,
    display_name: Option<String>,
    ed25519: Option<String>,
    local_trust: &'static str,
    is_verified: bool,
    is_cross_signing_trusted: bool,
    is_cross_signed_by_owner: bool,
    is_deleted: bool,
}

#[derive(Serialize)]
struct FlowOutput<'a> {
    flow_id: &'a str,
    requests: Vec<Request<'a>>,
}

#[derive(Serialize)]
struct EmojiOutput {
    index: u8,
    symbol: &'static str,
    description: &'static str,
}

#[derive(Serialize)]
struct CancelOutput {
    code: String,
    reason: &'static str,
    cancelled_by_us: bool,
}

impl From<&CancelInfo> for CancelOutput {
    fn from(info: &CancelInfo) -> Self {
        Self {
            code: info.cancel_code().as_str().to_owned(),
            reason: info.reason(),
            cancelled_by_us: info.cancelled_by_us(),
        }
    }
}

#[derive(Serialize)]
struct StateOutput<'a> {
    flow_id: &'a str,
    other_user_id: &'a str,
    other_device_id: Option<String>,
    room_id: Option<&'a str>,
    phase: &'static str,
    we_started: bool,
    is_self_verification: bool,
    emojis: Option<Vec<EmojiOutput>>,
    decimals: Option<[u16; 3]>,
    cancel_info: Option<CancelOutput>,
}

impl<'a> StateOutput<'a> {
    fn sas(sas: &'a Sas) -> Self {
        let state = sas.state();
        Self {
            flow_id: sas.flow_id().as_str(),
            other_user_id: sas.other_user_id().as_str(),
            other_device_id: Some(sas.other_device_id().to_string()),
            room_id: sas.room_id().map(|room| room.as_str()),
            phase: match &state {
                SasState::Created { .. } => "started",
                SasState::Started { .. } => "start_received",
                SasState::Accepted { .. } => "accepted",
                SasState::KeysExchanged { .. } => "keys_exchanged",
                SasState::Confirmed => "confirmed",
                SasState::Done { .. } => "done",
                SasState::Cancelled(_) => "cancelled",
            },
            we_started: sas.we_started(),
            is_self_verification: sas.is_self_verification(),
            emojis: sas.emoji().zip(sas.emoji_index()).map(|(emojis, indices)| {
                emojis
                    .into_iter()
                    .zip(indices)
                    .map(|(emoji, index)| EmojiOutput {
                        index,
                        symbol: emoji.symbol,
                        description: emoji.description,
                    })
                    .collect()
            }),
            decimals: sas.decimals().map(|(a, b, c)| [a, b, c]),
            cancel_info: sas.cancel_info().as_ref().map(Into::into),
        }
    }

    fn request(request: &'a VerificationRequest) -> Self {
        let state = request.state();
        Self {
            flow_id: request.flow_id().as_str(),
            other_user_id: request.other_user().as_str(),
            other_device_id: request.other_device_id().map(|device| device.to_string()),
            room_id: request.room_id().map(|room| room.as_str()),
            phase: match &state {
                VerificationRequestState::Created { .. } => "requested",
                VerificationRequestState::Requested { .. } => "received",
                // A SAS flow has its own entry, so `Transitioned` is unreachable while it lives.
                VerificationRequestState::Ready { .. }
                | VerificationRequestState::Transitioned { .. } => "ready",
                VerificationRequestState::Done => "done",
                VerificationRequestState::Cancelled(_) => "cancelled",
            },
            we_started: request.we_started(),
            is_self_verification: request.is_self_verification(),
            emojis: None,
            decimals: None,
            cancel_info: match &state {
                VerificationRequestState::Cancelled(info) => Some(info.into()),
                _ => None,
            },
        }
    }
}

// SAS is the only method this ABI can drive, so never advertise QR codes.
fn methods() -> Vec<VerificationMethod> {
    vec![VerificationMethod::SasV1]
}

fn user(input: &Input) -> Result<&UserId> {
    <&UserId>::try_from(input.nonempty()?).map_err(|_| Code::InvalidArgument)
}

fn room(input: &Input) -> Result<&RoomId> {
    <&RoomId>::try_from(input.nonempty()?).map_err(|_| Code::InvalidArgument)
}

fn device(input: &Input) -> Result<&DeviceId> {
    Ok(input.nonempty()?.into())
}

async fn find_identity(olm: &OlmMachine, user: &UserId) -> Result<UserIdentity> {
    olm.get_identity(user, None)
        .await?
        .ok_or(Code::InvalidState)
}

async fn find_device(olm: &OlmMachine, user: &UserId, device: &DeviceId) -> Result<Device> {
    olm.get_device(user, device, None)
        .await?
        .ok_or(Code::InvalidState)
}

fn find_sas(olm: &OlmMachine, user: &UserId, flow: &str) -> Option<Box<Sas>> {
    olm.get_verification(user, flow)?.sas_v1()
}

fn encode_requests(requests: &[OutgoingRequest]) -> Result<Vec<u8>> {
    encode(&serialize(requests)?)
}

fn serialize(requests: &[OutgoingRequest]) -> Result<Vec<Request<'_>>> {
    requests
        .iter()
        .map(|r| Request::outgoing(r.request_id(), r.request()))
        .collect()
}

/// Commits a pending identity once the server has accepted its keys.
pub(crate) async fn commit_reset(pending: &mut PendingReset, id: &TransactionId) -> Result<()> {
    match pending {
        None => Ok(()),
        Some((pending_id, _)) if *pending_id != id => Err(Code::InvalidArgument),
        Some(_) => {
            if let Some((_, reset)) = pending.take() {
                reset.commit().await?;
            }
            Ok(())
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_cross_signing_status(
    machine: *mut Machine,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let status = machine.runtime.block_on(machine.olm.cross_signing_status());
        encode(&StatusOutput {
            has_master: status.has_master,
            has_self_signing: status.has_self_signing,
            has_user_signing: status.has_user_signing,
            is_complete: status.is_complete(),
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_bootstrap_cross_signing(
    machine: *mut Machine,
    reset: u8,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        if reset > 1 {
            return Err(Code::InvalidArgument);
        }
        let mut pending = machine.pending_reset.borrow_mut();
        machine.runtime.block_on(async {
            let olm = &machine.olm;
            // The signatures would refer to device keys that the server does not have.
            if let Some((_, upload)) = olm.upload_device_keys().await?
                && upload.device_keys.is_some()
            {
                return Err(Code::InvalidState);
            }
            let status = olm.cross_signing_status().await;
            if reset == 0 && status.is_complete() {
                *pending = None;
                let requests = olm
                    .bootstrap_cross_signing(false)
                    .await
                    .map_err(bootstrap_error)?;
                let id = TransactionId::new();
                let signatures = OutgoingRequest::from(requests.upload_signatures_req);
                return encode(&BootstrapOutput {
                    signing_keys_upload: signing_keys(&id, &requests.upload_signing_keys_req)?,
                    signature_upload: Some(Request::outgoing(
                        signatures.request_id(),
                        signatures.request(),
                    )?),
                });
            }
            if reset == 0 && !may_create_identity(olm, pending.as_ref(), &status).await? {
                *pending = None;
                return Err(Code::InvalidState);
            }
            let handle = match pending.take() {
                Some(handle) => handle,
                None => (
                    TransactionId::new(),
                    olm.reset_cross_signing().await.map_err(bootstrap_error)?,
                ),
            };
            let (id, handle) = pending.insert(handle);
            encode(&BootstrapOutput {
                signing_keys_upload: signing_keys(id, handle.upload_signing_keys_req())?,
                signature_upload: None,
            })
        })
    })
}

/// Without any private key, an identity may be created if none is known. A known one that equals
/// the pending one is ours too: the server stored it, but its answer did not reach us.
async fn may_create_identity(
    olm: &OlmMachine,
    pending: Option<&(OwnedTransactionId, UncommittedCrossSigningReset)>,
    status: &CrossSigningStatus,
) -> Result<bool> {
    if status.has_master || status.has_self_signing || status.has_user_signing {
        return Ok(false);
    }
    let Some(known) = olm.get_identity(olm.user_id(), None).await? else {
        return Ok(true);
    };
    let known = match &known {
        UserIdentity::Own(own) => own.master_key().get_first_key(),
        UserIdentity::Other(_) => None,
    };
    let offered = pending
        .and_then(|(_, handle)| handle.upload_signing_keys_req().master_key.as_ref())
        .and_then(|key| key.get_first_key_and_id())
        .map(|(_, key)| key);
    Ok(known.is_some() && known == offered)
}

fn bootstrap_error(error: matrix_sdk_crypto::BootstrapCrossSigningError) -> Code {
    use matrix_sdk_crypto::BootstrapCrossSigningError::{CryptoStore, Signature};
    match error {
        CryptoStore(error) => error.into(),
        Signature(error) => error.into(),
    }
}

fn signing_keys<'a>(
    id: &'a TransactionId,
    request: &UploadSigningKeysRequest,
) -> Result<Request<'a>> {
    let request = upload_signing_keys::v3::Request::from(request);
    let mut body = serde_json::Map::new();
    for (name, key) in [
        ("master_key", &request.master_key),
        ("self_signing_key", &request.self_signing_key),
        ("user_signing_key", &request.user_signing_key),
    ] {
        if let Some(key) = key {
            body.insert(name.to_owned(), to_value(key)?);
        }
    }
    Ok(Request::new(id, Kind::SigningKeysUpload, body.into()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_user_identity(
    machine: *mut Machine,
    user_id: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let user = user(&user_id)?;
        let identity = machine
            .runtime
            .block_on(machine.olm.get_identity(user, None))?;
        encode(&identity.as_ref().map(|identity| {
            let (master, needs_approval) = match identity {
                UserIdentity::Own(own) => (own.master_key(), false),
                UserIdentity::Other(other) => {
                    (other.master_key(), other.identity_needs_user_approval())
                }
            };
            IdentityOutput {
                user_id: user.as_str(),
                master_key: master.get_first_key().map(|key| key.to_base64()),
                is_own: matches!(identity, UserIdentity::Own(_)),
                is_verified: identity.is_verified(),
                was_previously_verified: identity.was_previously_verified(),
                has_verification_violation: identity.has_verification_violation(),
                needs_approval,
            }
        }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_user_devices(
    machine: *mut Machine,
    user_id: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let devices = machine
            .runtime
            .block_on(machine.olm.get_user_devices(user(&user_id)?, None))?;
        encode(
            &devices
                .devices()
                .map(|device| DeviceOutput {
                    user_id: device.user_id().to_string(),
                    device_id: device.device_id().to_string(),
                    display_name: device.display_name().map(ToOwned::to_owned),
                    ed25519: device.ed25519_key().map(|key| key.to_base64()),
                    local_trust: match device.local_trust_state() {
                        LocalTrust::Verified => "verified",
                        LocalTrust::BlackListed => "blacklisted",
                        LocalTrust::Ignored => "ignored",
                        LocalTrust::Unset => "unset",
                    },
                    is_verified: device.is_verified(),
                    is_cross_signing_trusted: device.is_cross_signing_trusted(),
                    is_cross_signed_by_owner: device.is_cross_signed_by_owner(),
                    is_deleted: device.is_deleted(),
                })
                .collect::<Vec<_>>(),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_set_device_trust(
    machine: *mut Machine,
    user_id: Input,
    device_id: Input,
    trust: u32,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let user = user(&user_id)?;
        let device_id = device(&device_id)?;
        let trust = match trust {
            1 => LocalTrust::Verified,
            2 => LocalTrust::BlackListed,
            3 => LocalTrust::Ignored,
            4 => LocalTrust::Unset,
            _ => return Err(Code::InvalidArgument),
        };
        machine.runtime.block_on(async {
            let device = find_device(&machine.olm, user, device_id).await?;
            // Only our own devices can be cross-signed, and only with the self-signing key.
            let signature = if trust == LocalTrust::Verified
                && user == machine.olm.user_id()
                && machine.olm.cross_signing_status().await.has_self_signing
            {
                Some(OutgoingRequest::from(device.verify().await?))
            } else {
                None
            };
            device.set_local_trust(trust).await?;
            encode_requests(signature.as_slice())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_set_user_trust(
    machine: *mut Machine,
    user_id: Input,
    trust: u32,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let user = user(&user_id)?;
        if !(1..=3).contains(&trust) {
            return Err(Code::InvalidArgument);
        }
        machine.runtime.block_on(async {
            let identity = find_identity(&machine.olm, user).await?;
            let signature = match trust {
                1 => Some(OutgoingRequest::from(match &identity {
                    UserIdentity::Own(own) => own.verify().await?,
                    UserIdentity::Other(other) => other.verify().await?,
                })),
                2 => {
                    identity.pin().await?;
                    None
                }
                _ => {
                    identity.withdraw_verification().await?;
                    None
                }
            };
            encode_requests(signature.as_slice())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_request_verification(
    machine: *mut Machine,
    user_id: Input,
    device_id: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let user = user(&user_id)?;
        let olm = &machine.olm;
        let device_id = if device_id.text()?.is_empty() {
            None
        } else {
            Some(device(&device_id)?)
        };
        let (request, outgoing) = machine.runtime.block_on(async {
            match device_id {
                Some(id) if user == olm.user_id() && id == olm.device_id() => {
                    Err(Code::InvalidArgument)
                }
                Some(id) => Ok(find_device(olm, user, id)
                    .await?
                    .request_verification_with_methods(methods())),
                // Other users have no "all my devices" to-device flow: name one or use a room.
                None if user != olm.user_id() => Err(Code::InvalidArgument),
                None => match find_identity(olm, user).await? {
                    UserIdentity::Own(own) => {
                        Ok(own.request_verification_with_methods(methods()).await?)
                    }
                    UserIdentity::Other(_) => Err(Code::InvalidState),
                },
            }
        })?;
        encode(&FlowOutput {
            flow_id: request.flow_id().as_str(),
            requests: serialize(&[outgoing.into()])?,
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_room_verification_content(
    machine: *mut Machine,
    user_id: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let identity = machine
            .runtime
            .block_on(find_identity(&machine.olm, user(&user_id)?))?;
        // Our own devices verify each other over to-device messages.
        let other = identity.other().ok_or(Code::InvalidArgument)?;
        encode(&RoomMessageEventContent::new(
            other.verification_request_content(Some(methods())),
        ))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_request_room_verification(
    machine: *mut Machine,
    user_id: Input,
    room_id: Input,
    event_id: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            let room = room(&room_id)?;
            let event =
                <&EventId>::try_from(event_id.nonempty()?).map_err(|_| Code::InvalidArgument)?;
            let identity = machine
                .runtime
                .block_on(find_identity(&machine.olm, user(&user_id)?))?;
            let other = identity.other().ok_or(Code::InvalidArgument)?;
            other.request_verification(room, event, Some(methods()));
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_receive_room_verification_event(
    machine: *mut Machine,
    room_id: Input,
    event: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            let room = room(&room_id)?;
            let event: Raw<AnySyncMessageLikeEvent> = parse(event.text()?)?;
            let event = event.deserialize().map_err(|_| Code::InvalidJson)?;
            machine.runtime.block_on(
                machine
                    .olm
                    .receive_verification_event(&event.into_full_event(room.to_owned())),
            )?;
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_verification(
    machine: *mut Machine,
    user_id: Input,
    flow_id: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let user = user(&user_id)?;
        let flow = flow_id.nonempty()?;
        if let Some(sas) = find_sas(&machine.olm, user, flow) {
            return encode(&StateOutput::sas(&sas));
        }
        let request = machine.olm.get_verification_request(user, flow);
        encode(&request.as_ref().map(StateOutput::request))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_verification_action(
    machine: *mut Machine,
    user_id: Input,
    flow_id: Input,
    action: u32,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let user = user(&user_id)?;
        let flow = flow_id.nonempty()?;
        if !(1..=6).contains(&action) {
            return Err(Code::InvalidArgument);
        }
        let olm = &machine.olm;
        let request = || {
            olm.get_verification_request(user, flow)
                .ok_or(Code::InvalidState)
        };
        let sas = find_sas(olm, user, flow);
        let presented = |sas: &Sas| matches!(sas.state(), SasState::KeysExchanged { .. });

        let requests: Vec<OutgoingRequest> = match action {
            1 => request()?
                .accept_with_methods(methods())
                .into_iter()
                .map(Into::into)
                .collect(),
            2 => {
                let request = request()?;
                // Upstream would start a second SAS and cancel both.
                if !request.is_ready() {
                    return Err(Code::InvalidState);
                }
                machine
                    .runtime
                    .block_on(request.start_sas())?
                    .map(|(_, request)| request.into())
                    .into_iter()
                    .collect()
            }
            3 => sas
                .ok_or(Code::InvalidState)?
                .accept()
                .into_iter()
                .map(Into::into)
                .collect(),
            4 => {
                let sas = sas.filter(|sas| presented(sas)).ok_or(Code::InvalidState)?;
                let (requests, signature) = machine.runtime.block_on(sas.confirm())?;
                requests
                    .into_iter()
                    .map(OutgoingRequest::from)
                    .chain(signature.map(Into::into))
                    .collect()
            }
            5 => match sas {
                Some(sas) if sas.is_done() || sas.is_cancelled() => None,
                Some(sas) => sas.cancel(),
                None => {
                    let request = request()?;
                    if request.is_done() || request.is_cancelled() {
                        None
                    } else {
                        request.cancel()
                    }
                }
            }
            .into_iter()
            .map(Into::into)
            .collect(),
            _ => sas
                .filter(|sas| presented(sas))
                .ok_or(Code::InvalidState)?
                .cancel_with_code(CancelCode::MismatchedSas)
                .into_iter()
                .map(Into::into)
                .collect(),
        };
        // Upstream answers an out-of-order call with silence, which would look like success.
        if requests.is_empty() {
            return Err(Code::InvalidState);
        }
        encode_requests(&requests)
    })
}

#[cfg(test)]
mod tests {
    use std::{ptr, slice};

    use super::*;
    use crate::{
        matrix_crypto_bytes_free, matrix_crypto_machine_free,
        matrix_crypto_machine_mark_request_as_sent, matrix_crypto_machine_open_memory,
    };

    fn input(text: &str) -> Input {
        Input {
            ptr: text.as_ptr(),
            len: text.len(),
        }
    }

    fn take(code: Code, out: &mut Bytes) -> serde_json::Value {
        assert_eq!(code, Code::Ok);
        let value =
            serde_json::from_slice(unsafe { slice::from_raw_parts(out.ptr, out.len) }).unwrap();
        assert_eq!(unsafe { matrix_crypto_bytes_free(out) }, Code::Ok);
        value
    }

    #[test]
    fn an_identity_is_committed_only_by_its_own_acknowledgement() {
        let user = "@alice:example.org";
        let mut machine = ptr::null_mut();
        let code = unsafe {
            matrix_crypto_machine_open_memory(
                input(user),
                input("ALICE"),
                &mut machine,
                ptr::null_mut(),
            )
        };
        assert_eq!(code, Code::Ok);
        let bootstrap = |reset| {
            let mut out = Bytes::EMPTY;
            let code = unsafe {
                matrix_crypto_machine_bootstrap_cross_signing(
                    machine,
                    reset,
                    &mut out,
                    ptr::null_mut(),
                )
            };
            take(code, &mut out)
        };
        let acknowledge = |id: &str, response: &str| unsafe {
            matrix_crypto_machine_mark_request_as_sent(
                machine,
                input(id),
                Kind::SigningKeysUpload as u32,
                input(response),
                ptr::null_mut(),
            )
        };
        let master = || {
            let mut out = Bytes::EMPTY;
            let code = unsafe {
                matrix_crypto_machine_user_identity(machine, input(user), &mut out, ptr::null_mut())
            };
            let identity = take(code, &mut out);
            identity["master_key"].clone()
        };

        let refused = |reset| unsafe {
            let mut out = Bytes::EMPTY;
            let code = matrix_crypto_machine_bootstrap_cross_signing(
                machine,
                reset,
                &mut out,
                ptr::null_mut(),
            );
            assert!(out.ptr.is_null());
            code
        };
        // The device keys must be on the server first.
        assert_eq!(refused(0), Code::InvalidState);
        let code = unsafe {
            matrix_crypto_machine_mark_request_as_sent(
                machine,
                input("upload"),
                Kind::KeysUpload as u32,
                input(r#"{"one_time_key_counts":{"signed_curve25519":50}}"#),
                ptr::null_mut(),
            )
        };
        assert_eq!(code, Code::Ok);

        let first = bootstrap(0);
        assert!(first["signature_upload"].is_null());
        assert_eq!(bootstrap(0), first);
        assert!(master().is_null());
        let id = first["signing_keys_upload"]["id"].as_str().unwrap();
        assert_eq!(acknowledge(id, "{}"), Code::Ok);
        assert!(bootstrap(0)["signature_upload"].is_object());
        let original = master();
        assert!(original.is_string());

        let reset = bootstrap(1);
        assert!(reset["signature_upload"].is_null());
        let id = reset["signing_keys_upload"]["id"].as_str().unwrap();
        assert_eq!(bootstrap(1), reset);
        assert_eq!(acknowledge("other", "{}"), Code::InvalidArgument);
        assert_eq!(
            acknowledge(id, r#"{"errcode":"M_FORBIDDEN"}"#),
            Code::InvalidJson
        );
        assert_eq!(master(), original);
        assert_eq!(acknowledge(id, "{}"), Code::Ok);
        assert_ne!(master(), original);

        assert_eq!(refused(2), Code::InvalidArgument);
        let mut out = Bytes::EMPTY;
        for (user, flow, action, expected) in [
            (user, "unknown", 5, Code::InvalidState),
            (user, "unknown", 7, Code::InvalidArgument),
            (user, "", 5, Code::InvalidArgument),
            ("not a user", "unknown", 5, Code::InvalidArgument),
        ] {
            let code = unsafe {
                matrix_crypto_machine_verification_action(
                    machine,
                    input(user),
                    input(flow),
                    action,
                    &mut out,
                    ptr::null_mut(),
                )
            };
            assert_eq!(code, expected);
            assert!(out.ptr.is_null());
        }
        assert_eq!(unsafe { matrix_crypto_machine_free(machine) }, Code::Ok);
    }
}
