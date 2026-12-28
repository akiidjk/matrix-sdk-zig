//! Cross-signing, device and identity trust, and interactive SAS and QR code verification.
//! Every function that changes state returns the requests the caller must send.
use matrix_sdk_crypto::{
    CancelInfo, CrossSigningStatus, Device, LocalTrust, OlmMachine, QrVerification,
    QrVerificationState, Sas, SasState, ScanError, SignatureError, UncommittedCrossSigningReset,
    UserIdentity, Verification, VerificationRequest, VerificationRequestState,
    matrix_sdk_qrcode::{
        QrVerificationData,
        qrcode::{Color, EcLevel, QrCode, Version, bits::Bits},
    },
    types::requests::{OutgoingRequest, OutgoingVerificationRequest, UploadSigningKeysRequest},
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
    valid, with_machine,
};

/// A new identity waiting for the server to accept its keys. Committing earlier would replace the
/// private keys, or keep ones the server never saw, when user-interactive authentication is
/// abandoned.
pub(crate) type PendingReset = Option<(OwnedTransactionId, UncommittedCrossSigningReset)>;

/// What the largest QR code version holds.
const MAX_QR_BYTES: usize = 2953;

impl From<SignatureError> for Code {
    fn from(error: SignatureError) -> Self {
        match error {
            SignatureError::StoreError(_) => Self::Store,
            SignatureError::MissingSigningKey => Self::InvalidState,
            _ => Self::Crypto,
        }
    }
}

impl From<ScanError> for Code {
    fn from(error: ScanError) -> Self {
        match error {
            ScanError::Store(_) => Self::Store,
            ScanError::KeyMismatch { .. } => Self::Crypto,
            ScanError::FlowIdMismatch { .. } => Self::InvalidArgument,
            ScanError::MissingCrossSigningIdentity(_) | ScanError::MissingDeviceKeys(..) => {
                Self::InvalidState
            }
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
    can_show_qr: bool,
    can_scan_qr: bool,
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
            can_show_qr: false,
            can_scan_qr: false,
        }
    }

    fn qr(qr: &'a QrVerification) -> Self {
        Self {
            flow_id: qr.flow_id().as_str(),
            other_user_id: qr.other_user_id().as_str(),
            other_device_id: Some(qr.other_device_id().to_string()),
            room_id: qr.room_id().map(|room| room.as_str()),
            phase: match qr.state() {
                // We only show a code, so the other side can still choose SAS.
                QrVerificationState::Started => "ready",
                QrVerificationState::Scanned => "qr_scanned",
                QrVerificationState::Confirmed => "confirmed",
                QrVerificationState::Reciprocated => "qr_reciprocated",
                QrVerificationState::Done { .. } => "done",
                QrVerificationState::Cancelled(_) => "cancelled",
            },
            we_started: qr.we_started(),
            is_self_verification: qr.is_self_verification(),
            emojis: None,
            decimals: None,
            cancel_info: qr.cancel_info().as_ref().map(Into::into),
            can_show_qr: false,
            can_scan_qr: false,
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
                // A SAS flow has its own entry, so `Transitioned` means that we show a QR code.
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
            can_show_qr: agreed(request, &SHOW, &SCAN),
            can_scan_qr: agreed(request, &SCAN, &SHOW),
        }
    }
}

const SHOW: VerificationMethod = VerificationMethod::QrCodeShowV1;
const SCAN: VerificationMethod = VerificationMethod::QrCodeScanV1;

/// Every caller can compare short strings, but QR codes need a screen or a camera. So the caller
/// enables them.
fn methods(machine: &Machine) -> Vec<VerificationMethod> {
    let qr = machine.qr_methods.get();
    let mut methods = vec![VerificationMethod::SasV1];
    if qr & 1 != 0 {
        methods.push(SHOW);
    }
    if qr & 2 != 0 {
        methods.push(SCAN);
    }
    if qr != 0 {
        methods.push(VerificationMethod::ReciprocateV1);
    }
    methods
}

/// Whether both sides offered their half of a QR code verification.
fn agreed(
    request: &VerificationRequest,
    ours: &VerificationMethod,
    theirs: &VerificationMethod,
) -> bool {
    let has = |methods: Option<Vec<VerificationMethod>>, method| {
        methods.is_some_and(|methods| {
            methods.contains(method) && methods.contains(&VerificationMethod::ReciprocateV1)
        })
    };
    has(request.our_supported_methods(), ours) && has(request.their_supported_methods(), theirs)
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

/// The QR code that we show, unless the other side scanned it already.
fn shown_qr(flow: &Option<Verification>) -> Option<&QrVerification> {
    match flow {
        Some(Verification::QrV1(qr)) if matches!(qr.state(), QrVerificationState::Started) => {
            Some(qr)
        }
        _ => None,
    }
}

/// A request that neither side has moved past the choice of a method.
fn undecided(olm: &OlmMachine, user: &UserId, flow: &str) -> Result<VerificationRequest> {
    olm.get_verification_request(user, flow)
        .filter(|request| {
            request.is_ready()
                || (matches!(
                    request.state(),
                    VerificationRequestState::Transitioned { .. }
                ) && shown_qr(&olm.get_verification(user, flow)).is_some())
        })
        .ok_or(Code::InvalidState)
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
                    .request_verification_with_methods(methods(machine))),
                // Other users have no "all my devices" to-device flow: name one or use a room.
                None if user != olm.user_id() => Err(Code::InvalidArgument),
                None => match find_identity(olm, user).await? {
                    UserIdentity::Own(own) => Ok(own
                        .request_verification_with_methods(methods(machine))
                        .await?),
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
            other.verification_request_content(Some(methods(machine))),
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
            other.request_verification(room, event, Some(methods(machine)));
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
        let verification = machine.olm.get_verification(user, flow);
        if shown_qr(&verification).is_none() {
            match &verification {
                Some(Verification::SasV1(sas)) => return encode(&StateOutput::sas(sas)),
                Some(Verification::QrV1(qr)) => return encode(&StateOutput::qr(qr)),
                _ => {}
            }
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
        if !(1..=7).contains(&action) {
            return Err(Code::InvalidArgument);
        }
        let olm = &machine.olm;
        let request = || {
            olm.get_verification_request(user, flow)
                .ok_or(Code::InvalidState)
        };
        let verification = olm.get_verification(user, flow);
        let sas = verification.clone().and_then(Verification::sas_v1);
        let qr = verification.and_then(Verification::qr_v1);
        let presented = |sas: &Sas| matches!(sas.state(), SasState::KeysExchanged { .. });

        let requests: Vec<OutgoingRequest> = match action {
            1 => request()?
                .accept_with_methods(methods(machine))
                .into_iter()
                .map(Into::into)
                .collect(),
            2 => {
                // In another state, upstream would start a second SAS and cancel both.
                let request = undecided(olm, user, flow)?;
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
            5 => match (sas, qr) {
                (Some(sas), _) if sas.is_done() || sas.is_cancelled() => None,
                (Some(sas), _) => sas.cancel(),
                (_, Some(qr)) if qr.is_done() || qr.is_cancelled() => None,
                (_, Some(qr)) => qr.cancel(),
                _ => {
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
            7 => qr
                .ok_or(Code::InvalidState)?
                .confirm_scanning()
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_set_qr_methods(
    machine: *mut Machine,
    methods: u32,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            if methods > 3 {
                return Err(Code::InvalidArgument);
            }
            machine.qr_methods.set(methods);
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_verification_qr_code(
    machine: *mut Machine,
    user_id: Input,
    flow_id: Input,
    out_secret: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out_secret, out_error, |machine| {
        let user = user(&user_id)?;
        let flow = flow_id.nonempty()?;
        let olm = &machine.olm;
        // Upstream would cancel both if it made a second code.
        let code = if let Some(qr) = shown_qr(&olm.get_verification(user, flow)) {
            qr.to_bytes()
        } else {
            let request = undecided(olm, user, flow)?;
            if !agreed(&request, &SHOW, &SCAN) {
                return Err(Code::InvalidState);
            }
            machine
                .runtime
                .block_on(request.generate_qr_code())?
                .ok_or(Code::InvalidState)?
                .to_bytes()
        };
        code.map_err(|_| Code::Serialization)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_scan_qr_code(
    machine: *mut Machine,
    user_id: Input,
    flow_id: Input,
    payload: Input,
    out_key_mismatch: *mut u8,
    out_secret: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    if valid(out_key_mismatch) {
        unsafe { out_key_mismatch.write(0) };
    }
    output(machine, out_secret, out_error, |machine| {
        if !valid(out_key_mismatch) {
            return Err(Code::InvalidArgument);
        }
        let user = user(&user_id)?;
        let flow = flow_id.nonempty()?;
        let payload = payload.bytes()?;
        if payload.len() > MAX_QR_BYTES {
            return Err(Code::InvalidArgument);
        }
        let data = QrVerificationData::from_bytes(payload).map_err(|_| Code::InvalidArgument)?;
        let request = undecided(&machine.olm, user, flow)?;
        if !agreed(&request, &SCAN, &SHOW) {
            return Err(Code::InvalidState);
        }
        let answer = match machine.runtime.block_on(request.scan_qr_code(data)) {
            Err(ScanError::KeyMismatch { .. }) => {
                let cancel = cancel_mismatch(machine, &request).ok_or(Code::InvalidState)?;
                let requests = encode_requests(&[cancel.into()])?;
                unsafe { out_key_mismatch.write(1) };
                return Ok(requests);
            }
            scanned => scanned?.and_then(|qr| qr.reciprocate()),
        };
        encode_requests(&[answer.ok_or(Code::InvalidState)?.into()])
    })
}

/// Upstream lets only a started verification choose its cancel code, so this starts a SAS that
/// nobody hears about. If that fails, the flow still ends, as cancelled by the user.
fn cancel_mismatch(
    machine: &Machine,
    request: &VerificationRequest,
) -> Option<OutgoingVerificationRequest> {
    match machine.runtime.block_on(request.start_sas()) {
        Ok(Some((sas, _))) => sas.cancel_with_code(CancelCode::KeyMismatch),
        _ => request.cancel(),
    }
}

/// Encodes one segment of raw bytes in the smallest version that fits. Some scanners read the mixed
/// segments that `QrCode::new` makes as text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_qr_code_modules(
    payload: Input,
    out_secret: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        if !valid(out_secret) {
            return Err(Code::InvalidArgument);
        }
        unsafe { out_secret.write(Bytes::EMPTY) };
        let payload = payload.bytes()?;
        if payload.is_empty() || payload.len() > MAX_QR_BYTES {
            return Err(Code::InvalidArgument);
        }
        let code = (1..=40)
            .find_map(|version| {
                let mut bits = Bits::new(Version::Normal(version));
                bits.push_byte_data(payload).ok()?;
                bits.push_terminator(EcLevel::L).ok()?;
                QrCode::with_bits(bits, EcLevel::L).ok()
            })
            .ok_or(Code::InvalidArgument)?;
        let modules = code
            .into_colors()
            .into_iter()
            .map(|color| u8::from(color == Color::Dark))
            .collect();
        unsafe { out_secret.write(Bytes::owned(modules)) };
        Ok(())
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
            (user, "unknown", 7, Code::InvalidState),
            (user, "unknown", 8, Code::InvalidArgument),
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

    const NOWHERE: Input = Input {
        ptr: ptr::null(),
        len: 1,
    };

    fn bytes(bytes: &[u8]) -> Input {
        Input {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    /// Looks like the output of an earlier call. The functions must not free or keep it.
    fn stale() -> Bytes {
        Bytes {
            ptr: ptr::dangling_mut(),
            len: 7,
        }
    }

    fn open_alice() -> *mut Machine {
        let mut machine = ptr::null_mut();
        let code = unsafe {
            matrix_crypto_machine_open_memory(
                input("@alice:example.org"),
                input("ALICE"),
                &mut machine,
                ptr::null_mut(),
            )
        };
        assert_eq!(code, Code::Ok);
        machine
    }

    /// The code of a self-verification of the flow "flow", padded to `len` with secret bytes.
    fn scanned(len: usize) -> Vec<u8> {
        let mut code = b"MATRIX\x02\x01\x00\x04flow".to_vec();
        // The Ed25519 base point, twice.
        code.push(0x58);
        code.extend([0x66; 31]);
        code.push(0x58);
        code.extend([0x66; 31]);
        code.resize(len, 0xa5);
        code
    }

    #[test]
    fn qr_methods_accept_only_known_bits() {
        let machine = open_alice();
        let set = |machine, methods| unsafe {
            matrix_crypto_machine_set_qr_methods(machine, methods, ptr::null_mut())
        };
        for methods in 0..=3 {
            assert_eq!(set(machine, methods), Code::Ok);
        }
        for methods in [4, 7, 1 << 31, u32::MAX] {
            assert_eq!(set(machine, methods), Code::InvalidArgument);
        }
        assert_ne!(set(ptr::null_mut(), 1), Code::Ok);
        assert_eq!(unsafe { matrix_crypto_machine_free(machine) }, Code::Ok);
    }

    #[test]
    fn qr_functions_refuse_bad_pointers_and_spans() {
        let machine = open_alice();
        let user = input("@alice:example.org");
        let flow = input("flow");
        let code = scanned(100);
        let payload = bytes(&code);
        let mut mismatch = 9;
        let no_out = ptr::null_mut::<Bytes>();
        let none = ptr::null_mut();
        unsafe {
            assert_eq!(
                matrix_crypto_machine_verification_qr_code(machine, user, flow, no_out, none),
                Code::InvalidArgument
            );
            assert_eq!(
                matrix_crypto_qr_code_modules(payload, no_out, none),
                Code::InvalidArgument
            );
            assert_eq!(
                matrix_crypto_machine_scan_qr_code(
                    machine,
                    user,
                    flow,
                    payload,
                    &mut mismatch,
                    no_out,
                    none
                ),
                Code::InvalidArgument
            );
            assert_eq!(mismatch, 0);
            let mut out = stale();
            assert_eq!(
                matrix_crypto_machine_scan_qr_code(
                    machine,
                    user,
                    flow,
                    payload,
                    ptr::null_mut(),
                    &mut out,
                    none
                ),
                Code::InvalidArgument
            );
            assert!(out.ptr.is_null() && out.len == 0);

            let mut out = stale();
            assert_eq!(
                matrix_crypto_qr_code_modules(NOWHERE, &mut out, none),
                Code::InvalidArgument
            );
            assert!(out.ptr.is_null() && out.len == 0);
            let bad_text = bytes(b"\xff");
            for (user, flow, payload, expected) in [
                (NOWHERE, flow, payload, Code::InvalidArgument),
                (user, NOWHERE, payload, Code::InvalidArgument),
                (user, flow, NOWHERE, Code::InvalidArgument),
                (bad_text, flow, payload, Code::InvalidUtf8),
                (user, bad_text, payload, Code::InvalidUtf8),
                (user, input(""), payload, Code::InvalidArgument),
            ] {
                let mut out = stale();
                mismatch = 9;
                assert_eq!(
                    matrix_crypto_machine_scan_qr_code(
                        machine,
                        user,
                        flow,
                        payload,
                        &mut mismatch,
                        &mut out,
                        none
                    ),
                    expected
                );
                assert!(out.ptr.is_null() && out.len == 0);
                assert_eq!(mismatch, 0);
            }
            for (user, flow, expected) in [
                (NOWHERE, flow, Code::InvalidArgument),
                (user, NOWHERE, Code::InvalidArgument),
                (user, bad_text, Code::InvalidUtf8),
                (user, flow, Code::InvalidState),
            ] {
                let mut out = stale();
                assert_eq!(
                    matrix_crypto_machine_verification_qr_code(machine, user, flow, &mut out, none),
                    expected
                );
                assert!(out.ptr.is_null() && out.len == 0);
            }
            assert_eq!(matrix_crypto_machine_free(machine), Code::Ok);
        }
    }

    #[test]
    fn a_scan_is_bounded_before_it_is_decoded() {
        let machine = open_alice();
        for (payload, expected) in [
            // Decodes, but nobody knows the flow.
            (scanned(MAX_QR_BYTES), Code::InvalidState),
            // Would decode too.
            (scanned(MAX_QR_BYTES + 1), Code::InvalidArgument),
            (scanned(70), Code::InvalidArgument),
            (Vec::new(), Code::InvalidArgument),
        ] {
            let mut out = stale();
            let mut mismatch = 9;
            let code = unsafe {
                matrix_crypto_machine_scan_qr_code(
                    machine,
                    input("@alice:example.org"),
                    input("flow"),
                    bytes(&payload),
                    &mut mismatch,
                    &mut out,
                    ptr::null_mut(),
                )
            };
            assert_eq!(code, expected);
            assert!(out.ptr.is_null() && out.len == 0);
            assert_eq!(mismatch, 0);
        }
        for (len, expected) in [
            (0, Code::InvalidArgument),
            (MAX_QR_BYTES, Code::Ok),
            (MAX_QR_BYTES + 1, Code::InvalidArgument),
        ] {
            let mut out = stale();
            let code = unsafe {
                matrix_crypto_qr_code_modules(bytes(&vec![1; len]), &mut out, ptr::null_mut())
            };
            assert_eq!(code, expected);
            // Version 40 has 177 modules on each side.
            assert_eq!(out.len, if code == Code::Ok { 177 * 177 } else { 0 });
            assert_eq!(out.ptr.is_null(), code != Code::Ok);
            assert_eq!(unsafe { matrix_crypto_bytes_free(&mut out) }, Code::Ok);
        }
        assert_eq!(unsafe { matrix_crypto_machine_free(machine) }, Code::Ok);
    }
}
