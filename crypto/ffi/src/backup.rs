//! Room key backup, secret storage, recovery of cross-signing keys, and room key files.
//! Secrets cross the ABI only as owned outputs, which are zeroed when they are freed.
use std::collections::{BTreeMap, HashMap, hash_map::Entry};

use matrix_sdk_crypto::{
    CrossSigningKeyExport, OlmMachine, SecretImportError,
    backups::SignatureState,
    decrypt_room_key_export, encrypt_room_key_export,
    olm::ExportedRoomKey,
    secret_storage::{AesHmacSha2EncryptedData, DecodeError, SecretStorageKey},
    store::types::BackupDecryptionKey,
    types::{EventEncryptionAlgorithm, RoomKeyBackupInfo},
    vodozemac::{
        base64_decode,
        megolm::{InboundGroupSession, SessionConfig},
    },
};
use ruma::{
    OwnedRoomId, RoomId,
    api::client::backup::RoomKeyBackup,
    events::{
        EventContentFromType, secret::request::SecretName,
        secret_storage::key::SecretStorageKeyEventContent,
    },
    serde::Raw,
};
use serde::{Deserialize, Serialize};
use serde_json::value::to_raw_value;
use zeroize::Zeroize;

use crate::{
    Bytes, Code, Error, Input, Machine, Result, boundary, encode, output, parse, valid,
    with_machine,
};

/// Upstream cannot delete a stored backup key and enables it again when the store is opened.
const DISABLED: &str = "matrix_crypto_ffi.backup_disabled";
/// A call cannot be interrupted, so bound the key derivation that a room key file asks for.
const ROUNDS: std::ops::RangeInclusive<u32> = 10_000..=10_000_000;

#[derive(Serialize)]
struct VerificationOutput {
    device_signature: &'static str,
    identity_signature: &'static str,
    is_trusted: bool,
}

#[derive(Serialize)]
struct StatusOutput {
    version: Option<String>,
    total: usize,
    backed_up: usize,
}

#[derive(Serialize)]
struct ImportOutput {
    imported: usize,
    total: usize,
    failed: usize,
}

#[derive(Serialize)]
struct StorageKeyOutput<'a> {
    key_id: &'a str,
    content: &'a SecretStorageKeyEventContent,
}

type RawObject = BTreeMap<String, Box<serde_json::value::RawValue>>;

#[derive(Deserialize)]
struct BackedUpRooms {
    rooms: BTreeMap<String, RoomKeyBackup>,
}

impl From<SecretImportError> for Code {
    fn from(error: SecretImportError) -> Self {
        match error {
            SecretImportError::Key { .. } => Self::InvalidArgument,
            SecretImportError::MismatchedPublicKeys { .. } => Self::InvalidState,
            SecretImportError::Store(_) => Self::Store,
        }
    }
}

fn signature_name(state: SignatureState) -> &'static str {
    match state {
        SignatureState::Missing => "missing",
        SignatureState::Invalid => "invalid",
        SignatureState::ValidButNotTrusted => "valid_but_not_trusted",
        SignatureState::ValidAndTrusted => "valid_and_trusted",
    }
}

/// Old clients gave users the backup key itself in the recovery key format, so accept both forms.
fn backup_key(input: &Input) -> Result<BackupDecryptionKey> {
    let text = input.nonempty()?;
    BackupDecryptionKey::from_base64(text)
        .or_else(|_| BackupDecryptionKey::from_base58(text))
        .map_err(|_| Code::InvalidArgument)
}

fn backup_info(input: &Input) -> Result<RoomKeyBackupInfo> {
    match parse(input.text()?)? {
        RoomKeyBackupInfo::Other { .. } => Err(Code::InvalidArgument),
        info => Ok(info),
    }
}

/// Enabled on open unless the caller disabled it.
pub(crate) async fn restore_state(olm: &OlmMachine) -> Result<()> {
    if olm.store().get_value::<bool>(DISABLED).await? == Some(true) {
        olm.backup_machine().disable_backup().await?;
    }
    Ok(())
}

/// `output` without a machine.
fn produce(out: *mut Bytes, out_error: *mut Error, f: impl FnOnce() -> Result<Vec<u8>>) -> Code {
    boundary(out_error, || {
        if !valid(out) {
            return Err(Code::InvalidArgument);
        }
        unsafe { out.write(Bytes::EMPTY) };
        let bytes = Bytes::owned(f()?);
        unsafe { out.write(bytes) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_backup_key_create(
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    produce(out, out_error, || {
        Ok(BackupDecryptionKey::new().to_base64().into_bytes())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_backup_info(
    machine: *mut Machine,
    key: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let mut info = backup_key(&key)?.to_backup_info();
        machine
            .runtime
            .block_on(machine.olm.backup_machine().sign_backup(&mut info))?;
        encode(&info)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_verify_backup(
    machine: *mut Machine,
    info: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let info = backup_info(&info)?;
        let result = machine
            .runtime
            .block_on(machine.olm.backup_machine().verify_backup(info, false))?;
        encode(&VerificationOutput {
            device_signature: signature_name(result.device_signature),
            identity_signature: signature_name(result.user_identity_signature),
            is_trusted: result.trusted(),
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_enable_backup(
    machine: *mut Machine,
    info: Input,
    version: Input,
    key: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            let info = backup_info(&info)?;
            let version = version.nonempty()?;
            let key = backup_key(&key)?;
            if !key.backup_key_matches(&info) {
                return Err(Code::InvalidState);
            }
            machine.runtime.block_on(async {
                let backup = machine.olm.backup_machine();
                let stored = backup.get_backup_keys().await?.decryption_key;
                let is_same_key = stored.is_some_and(|stored| stored.backup_key_matches(&info));
                // The store knows only whether a room key is backed up, not where or for which key.
                if !is_same_key || backup.backup_version().await.as_deref() != Some(version) {
                    backup.disable_backup().await?;
                }
                let public = key.megolm_v1_public_key();
                public.set_version(version.to_owned());
                backup
                    .save_decryption_key(Some(key), Some(version.to_owned()))
                    .await?;
                machine.olm.store().set_value(DISABLED, &false).await?;
                backup.enable_backup_v1(public).await?;
                Ok(())
            })
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_disable_backup(
    machine: *mut Machine,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            machine.runtime.block_on(async {
                machine.olm.store().set_value(DISABLED, &true).await?;
                machine.olm.backup_machine().disable_backup().await?;
                Ok(())
            })
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_backup_status(
    machine: *mut Machine,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        machine.runtime.block_on(async {
            let backup = machine.olm.backup_machine();
            let counts = backup.room_key_counts().await?;
            encode(&StatusOutput {
                version: backup.backup_version().await,
                total: counts.total,
                backed_up: counts.backed_up,
            })
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_import_backup(
    machine: *mut Machine,
    room: Input,
    keys: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let rooms = if room.len == 0 {
            parse::<BackedUpRooms>(keys.text()?)?.rooms
        } else {
            let room = RoomId::parse(room.nonempty()?).map_err(|_| Code::InvalidArgument)?;
            BTreeMap::from([(room.to_string(), parse(keys.text()?)?)])
        };
        machine.runtime.block_on(async {
            let backup = machine.olm.backup_machine();
            let version = backup.backup_version().await.ok_or(Code::InvalidState)?;
            let key = backup
                .get_backup_keys()
                .await?
                .decryption_key
                .ok_or(Code::InvalidState)?;

            let mut decrypted = Vec::new();
            let mut failed = 0;
            for (room, sessions) in rooms {
                let room = RoomId::parse(room).ok();
                for (session, data) in sessions.sessions {
                    // One bad entry must not hide the rest of the history.
                    match decrypt_session(&key, room.as_ref(), session, &data) {
                        Some(room_key) => decrypted.push(room_key),
                        None => failed += 1,
                    }
                }
            }
            import(&machine.olm, decrypted, failed, Some(&version)).await
        })
    })
}

fn decrypt_session(
    key: &BackupDecryptionKey,
    room: Option<&OwnedRoomId>,
    session: String,
    data: &Raw<ruma::api::client::backup::KeyBackupData>,
) -> Option<ExportedRoomKey> {
    let data = data.deserialize().ok()?;
    let room_key = key.decrypt_session_data(data.session_data).ok()?;
    Some(ExportedRoomKey::from_backed_up_room_key(
        room?.clone(),
        session,
        room_key,
    ))
}

async fn import(
    olm: &OlmMachine,
    mut keys: Vec<ExportedRoomKey>,
    failed: usize,
    version: Option<&str>,
) -> Result<Vec<u8>> {
    let total = keys.len() + failed;
    keys.retain(has_own_session_id);
    // The SQLite store replaces a session with one of the same ID from another room. Anyone can
    // encrypt to the public backup key, so such an entry could destroy a key that we hold.
    let mut known: HashMap<String, OwnedRoomId> = olm
        .store()
        .get_inbound_group_sessions()
        .await?
        .iter()
        .map(|session| {
            (
                session.session_id().to_owned(),
                session.room_id().to_owned(),
            )
        })
        .collect();
    keys.retain(|key| match known.entry(key.session_id.clone()) {
        Entry::Occupied(room) => *room.get() == key.room_id,
        Entry::Vacant(slot) => {
            slot.insert(key.room_id.clone());
            true
        }
    });
    let result = olm
        .store()
        .import_room_keys(keys, version, |_, _| {})
        .await?;
    encode(&ImportOutput {
        imported: result.imported_count,
        total,
        failed: total - result.total_count,
    })
}

/// Upstream stores a room key under the session ID that its sender claims, and never compares it.
fn has_own_session_id(key: &ExportedRoomKey) -> bool {
    key.algorithm == EventEncryptionAlgorithm::MegolmV1AesSha2
        && InboundGroupSession::import(&key.session_key, SessionConfig::version_1()).session_id()
            == key.session_id
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_secret_storage_key_create(
    out_recovery_key: *mut Bytes,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        if !valid(out_recovery_key) || !valid(out) {
            return Err(Code::InvalidArgument);
        }
        unsafe {
            out_recovery_key.write(Bytes::EMPTY);
            out.write(Bytes::EMPTY);
        }
        let key = SecretStorageKey::new();
        let info = encode(&StorageKeyOutput {
            key_id: key.key_id(),
            content: key.event_content(),
        })?;
        let info = Bytes::owned(info);
        let recovery_key = Bytes::owned(key.to_base58().into_bytes());
        unsafe {
            out.write(info);
            out_recovery_key.write(recovery_key);
        }
        Ok(())
    })
}

/// Checks the recovery key against the MAC in its description.
fn storage_key(recovery_key: &Input, key_id: &Input, content: &Input) -> Result<SecretStorageKey> {
    let recovery_key = recovery_key.nonempty()?;
    let event_type = format!("m.secret_storage.key.{}", key_id.nonempty()?);
    let content: Box<serde_json::value::RawValue> = parse(content.text()?)?;
    let mut content = SecretStorageKeyEventContent::from_parts(&event_type, &content)
        .map_err(|_| Code::InvalidJson)?;
    // Only recovery keys are accepted. Trying the input as a passphrase first would run a key
    // derivation whose cost the server chooses.
    content.passphrase = None;
    SecretStorageKey::from_account_data(recovery_key, content).map_err(|error| match error {
        DecodeError::Mac(_) => Code::Crypto,
        DecodeError::MacLength(..) | DecodeError::IvLength(..) => Code::InvalidJson,
        DecodeError::UnsupportedAlgorithm(_) => Code::InvalidState,
        _ => Code::InvalidArgument,
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_secret_storage_key_check(
    recovery_key: Input,
    key_id: Input,
    content: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        storage_key(&recovery_key, &key_id, &content).map(drop)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_secret_encrypt(
    recovery_key: Input,
    key_id: Input,
    content: Input,
    name: Input,
    secret: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    produce(out, out_error, || {
        let key = storage_key(&recovery_key, &key_id, &content)?;
        let name = SecretName::from(name.nonempty()?);
        let data = key.encrypt(secret.nonempty()?.as_bytes().to_vec(), &name);
        let data = to_raw_value(&data).map_err(|_| Code::Serialization)?;
        encode(&serde_json::json!({ "encrypted": { key.key_id(): data } }))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_secret_decrypt(
    recovery_key: Input,
    key_id: Input,
    content: Input,
    name: Input,
    secret: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    produce(out, out_error, || {
        let key = storage_key(&recovery_key, &key_id, &content)?;
        let name = SecretName::from(name.nonempty()?);
        // Clients clear a secret by storing an empty object.
        let secret: RawObject = parse(secret.text()?)?;
        let encrypted = secret.get("encrypted").ok_or(Code::InvalidState)?;
        let encrypted: RawObject = parse(encrypted.get())?;
        let data = encrypted.get(key.key_id()).ok_or(Code::InvalidState)?;
        let data: AesHmacSha2EncryptedData = parse(data.get())?;
        // The MAC does not cover the IV, so a changed IV yields garbage here. Callers compare each
        // secret with its public key.
        String::from_utf8(key.decrypt(&data, &name).map_err(|_| Code::Crypto)?)
            .map(String::into_bytes)
            .map_err(|error| {
                error.into_bytes().zeroize();
                Code::Crypto
            })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_export_secret(
    machine: *mut Machine,
    name: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let name = SecretName::from(name.nonempty()?);
        machine.runtime.block_on(async {
            // A disabled backup leaves its key in the store.
            if name == SecretName::RecoveryKey && !machine.olm.backup_machine().enabled().await {
                return Ok(Vec::new());
            }
            let secret = machine.olm.store().export_secret(&name).await?;
            Ok(secret.unwrap_or_default().into_bytes())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_import_cross_signing(
    machine: *mut Machine,
    master: Input,
    self_signing: Input,
    user_signing: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            // Upstream marks our identity as verified if none of the given keys differs, so a server
            // could replace the master key and withhold the secret that would reveal it.
            let mut export = CrossSigningKeyExport::default();
            export.master_key = Some(master.nonempty()?.to_owned());
            export.self_signing_key = Some(self_signing.nonempty()?.to_owned());
            export.user_signing_key = Some(user_signing.nonempty()?.to_owned());
            machine.runtime.block_on(async {
                let olm = &machine.olm;
                // Upstream reports success without importing when it knows no public identity.
                if olm.get_identity(olm.user_id(), None).await?.is_none() {
                    return Err(Code::InvalidState);
                }
                olm.store().import_cross_signing_keys(export).await?;
                Ok(())
            })
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_export_room_keys(
    machine: *mut Machine,
    room: Input,
    passphrase: Input,
    rounds: u32,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let room = match room.len {
            0 => None,
            _ => Some(RoomId::parse(room.nonempty()?).map_err(|_| Code::InvalidArgument)?),
        };
        let passphrase = passphrase.nonempty()?;
        if !ROUNDS.contains(&rounds) {
            return Err(Code::InvalidArgument);
        }
        let keys = machine
            .runtime
            .block_on(machine.olm.store().export_room_keys(|session| {
                room.as_ref().is_none_or(|room| session.room_id() == *room)
            }))?;
        encrypt_room_key_export(&keys, passphrase, rounds)
            .map(String::into_bytes)
            .map_err(|_| Code::Serialization)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_import_room_keys(
    machine: *mut Machine,
    file: Input,
    passphrase: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let file = file.nonempty()?;
        let passphrase = passphrase.nonempty()?;
        if !file_rounds(file).is_some_and(|rounds| (1..=*ROUNDS.end()).contains(&rounds)) {
            return Err(Code::InvalidArgument);
        }
        let keys =
            decrypt_room_key_export(file.as_bytes(), passphrase).map_err(|_| Code::Crypto)?;
        machine
            .runtime
            .block_on(import(&machine.olm, keys, 0, None))
    })
}

/// Key derivation rounds of a room key file: after the version byte, the salt and the IV. Upstream
/// can panic on a file without room for the MAC. Must select the same lines as upstream.
fn file_rounds(file: &str) -> Option<u32> {
    const MAC_LENGTH: usize = 32;
    let payload: String = file
        .lines()
        .filter(|line| {
            !line.starts_with("-----BEGIN MEGOLM SESSION DATA-----")
                && !line.starts_with("-----END MEGOLM SESSION DATA-----")
        })
        .collect();
    let decoded = base64_decode(payload).ok()?;
    if decoded.len() < 37 + MAC_LENGTH {
        return None;
    }
    let rounds = decoded.get(33..37)?;
    Some(u32::from_be_bytes(rounds.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use std::{ptr, slice};

    use serde_json::{Value, json};

    use matrix_sdk_crypto::vodozemac::{
        Curve25519PublicKey, base64_encode, pk_encryption::PkEncryption,
    };

    use super::*;
    use crate::{
        matrix_crypto_bytes_free, matrix_crypto_machine_free,
        matrix_crypto_machine_mark_request_as_sent, matrix_crypto_machine_open_memory,
        matrix_crypto_machine_open_sqlite, matrix_crypto_machine_outgoing_requests,
        matrix_crypto_machine_share_room_key, requests::Kind,
    };

    const USER: &str = "@alice:example.org";
    const ROOM: &str = "!room:example.org";
    const OK: *mut Error = ptr::null_mut();

    fn input(text: &str) -> Input {
        Input {
            ptr: text.as_ptr(),
            len: text.len(),
        }
    }

    /// Runs a call with one output and returns the text, or the error with an empty output.
    fn call(f: impl FnOnce(*mut Bytes) -> Code) -> Result<String> {
        let mut out = Bytes::EMPTY;
        let code = f(&mut out);
        if code != Code::Ok {
            assert!(out.ptr.is_null() && out.len == 0);
            return Err(code);
        }
        let bytes = if out.len == 0 {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(out.ptr, out.len) }.to_vec()
        };
        assert_eq!(unsafe { matrix_crypto_bytes_free(&mut out) }, Code::Ok);
        Ok(String::from_utf8(bytes).unwrap())
    }

    fn value(result: Result<String>) -> Value {
        serde_json::from_str(&result.unwrap()).unwrap()
    }

    fn check(code: Code) -> Result<()> {
        if code == Code::Ok { Ok(()) } else { Err(code) }
    }

    struct Device(*mut Machine);

    impl Drop for Device {
        fn drop(&mut self) {
            assert_eq!(unsafe { matrix_crypto_machine_free(self.0) }, Code::Ok);
        }
    }

    impl Device {
        fn memory(device: &str) -> Self {
            let mut machine = ptr::null_mut();
            check(unsafe {
                matrix_crypto_machine_open_memory(input(USER), input(device), &mut machine, OK)
            })
            .unwrap();
            Self(machine)
        }

        fn sqlite(path: &str, device: &str) -> Self {
            let mut machine = ptr::null_mut();
            check(unsafe {
                matrix_crypto_machine_open_sqlite(
                    input(path),
                    input("synthetic"),
                    input(USER),
                    input(device),
                    &mut machine,
                    OK,
                )
            })
            .unwrap();
            Self(machine)
        }

        /// Creates a room key.
        fn share(&self, room: &str) {
            call(|out| unsafe {
                matrix_crypto_machine_share_room_key(self.0, input(room), input("[]"), out, OK)
            })
            .unwrap();
        }

        fn info(&self, key: &str) -> Result<String> {
            call(|out| unsafe { matrix_crypto_machine_backup_info(self.0, input(key), out, OK) })
        }

        fn verify(&self, info: &str) -> Result<String> {
            call(|out| unsafe { matrix_crypto_machine_verify_backup(self.0, input(info), out, OK) })
        }

        fn enable(&self, info: &str, version: &str, key: &str) -> Result<()> {
            check(unsafe {
                matrix_crypto_machine_enable_backup(
                    self.0,
                    input(info),
                    input(version),
                    input(key),
                    OK,
                )
            })
        }

        fn status(&self) -> Value {
            value(call(|out| unsafe {
                matrix_crypto_machine_backup_status(self.0, out, OK)
            }))
        }

        /// The pending backup request, if any.
        fn pending(&self) -> Option<Value> {
            let requests = value(call(|out| unsafe {
                matrix_crypto_machine_outgoing_requests(self.0, out, OK)
            }));
            let requests = requests.as_array().unwrap();
            requests
                .iter()
                .find(|r| r["kind"] == "keys_backup")
                .cloned()
        }

        fn acknowledge(&self, request: &Value) {
            check(unsafe {
                matrix_crypto_machine_mark_request_as_sent(
                    self.0,
                    input(request["id"].as_str().unwrap()),
                    Kind::KeysBackup as u32,
                    input(r#"{"count":1,"etag":"1"}"#),
                    OK,
                )
            })
            .unwrap();
        }

        fn room_keys(&self) -> Vec<Value> {
            let machine = unsafe { &*self.0 };
            let room_keys = machine
                .runtime
                .block_on(machine.olm.store().export_room_keys(|_| true))
                .unwrap();
            room_keys.iter().map(|key| json!(key)).collect()
        }

        fn import_file(&self, file: &str, passphrase: &str) -> Result<String> {
            call(|out| unsafe {
                matrix_crypto_machine_import_room_keys(
                    self.0,
                    input(file),
                    input(passphrase),
                    out,
                    OK,
                )
            })
        }

        fn import(&self, room: &str, keys: &Value) -> Result<String> {
            call(|out| unsafe {
                matrix_crypto_machine_import_backup(
                    self.0,
                    input(room),
                    input(&keys.to_string()),
                    out,
                    OK,
                )
            })
        }
    }

    /// Encrypts a room key like any client that knows the public backup key can.
    fn back_up(info: &Value, room_key: &Value) -> Value {
        let public = info["auth_data"]["public_key"].as_str().unwrap();
        let message = PkEncryption::from_key(Curve25519PublicKey::from_base64(public).unwrap())
            .encrypt(room_key.to_string().as_bytes())
            .unwrap();
        json!({
            "first_message_index": 0,
            "forwarded_count": 0,
            "is_verified": true,
            "session_data": {
                "ciphertext": base64_encode(message.ciphertext),
                "mac": base64_encode(message.mac),
                "ephemeral": message.ephemeral_key.to_base64(),
            },
        })
    }

    fn export(room_keys: &[Value], rounds: u32) -> String {
        let room_keys: Vec<ExportedRoomKey> = room_keys
            .iter()
            .map(|room_key| serde_json::from_value(room_key.clone()).unwrap())
            .collect();
        encrypt_room_key_export(&room_keys, "p", rounds).unwrap()
    }

    fn create_key() -> String {
        call(|out| unsafe { matrix_crypto_backup_key_create(out, OK) }).unwrap()
    }

    fn counts(imported: usize, total: usize, failed: usize) -> Value {
        json!({ "imported": imported, "total": total, "failed": failed })
    }

    #[test]
    fn a_backup_is_signed_enabled_by_its_own_key_and_restored() {
        let alice = Device::memory("ALICE");
        let key = create_key();
        let info = alice.info(&key).unwrap();
        let parsed: Value = serde_json::from_str(&info).unwrap();
        assert_eq!(
            parsed["algorithm"],
            "m.megolm_backup.v1.curve25519-aes-sha2"
        );
        assert!(parsed["auth_data"]["signatures"][USER]["ed25519:ALICE"].is_string());

        let verified = value(alice.verify(&info));
        assert_eq!(verified["device_signature"], "valid_and_trusted");
        assert_eq!(verified["is_trusted"], true);
        // Another key with the same signature.
        let mut forged = parsed.clone();
        let other: Value = serde_json::from_str(&alice.info(&create_key()).unwrap()).unwrap();
        forged["auth_data"]["public_key"] = other["auth_data"]["public_key"].clone();
        let verified = value(alice.verify(&forged.to_string()));
        assert_eq!(verified["device_signature"], "invalid");
        assert_eq!(verified["is_trusted"], false);

        alice.share(ROOM);
        assert!(alice.pending().is_none());
        assert_eq!(
            alice.enable(&forged.to_string(), "1", &key),
            Err(Code::InvalidState)
        );
        assert_eq!(
            alice.enable(&info, "1", &create_key()),
            Err(Code::InvalidState)
        );
        assert_eq!(
            alice.status(),
            json!({ "version": null, "total": 1, "backed_up": 0 })
        );
        alice.enable(&info, "1", &key).unwrap();
        let request = alice.pending().unwrap();
        assert_eq!(request["version"], "1");
        assert_eq!(
            alice.status(),
            json!({ "version": "1", "total": 1, "backed_up": 0 })
        );
        alice.acknowledge(&request);
        assert_eq!(
            alice.status(),
            json!({ "version": "1", "total": 1, "backed_up": 1 })
        );
        assert!(alice.pending().is_none());

        // A new version needs every key again, the same one does not.
        alice.enable(&info, "1", &key).unwrap();
        assert!(alice.pending().is_none());
        alice.enable(&info, "2", &key).unwrap();
        assert_eq!(alice.pending().unwrap()["version"], "2");

        let keys = &request["body"];
        let second = Device::memory("SECOND");
        assert_eq!(second.import("", keys), Err(Code::InvalidState));
        second.enable(&info, "1", &key).unwrap();
        assert_eq!(value(second.import("", keys)), counts(1, 1, 0));
        // Imported keys count as backed up, and a known key is not replaced.
        assert_eq!(
            second.status(),
            json!({ "version": "1", "total": 1, "backed_up": 1 })
        );
        assert_eq!(
            value(second.import(ROOM, &keys["rooms"][ROOM])),
            counts(0, 1, 0)
        );
    }

    #[test]
    fn bad_backup_entries_are_counted_and_cannot_replace_a_known_key() {
        let alice = Device::memory("ALICE");
        let key = create_key();
        let info = alice.info(&key).unwrap();
        alice.share(ROOM);
        alice.enable(&info, "1", &key).unwrap();
        let body = alice.pending().unwrap()["body"].clone();
        let sessions = body["rooms"][ROOM]["sessions"].as_object().unwrap();
        let (session, entry) = sessions.iter().next().unwrap();

        let mut tampered = entry.clone();
        tampered["session_data"]["mac"] = json!("AAAAAAAAAAA");
        let mut sessions = serde_json::Map::new();
        sessions.insert(session.clone(), entry.clone());
        sessions.insert("tampered".to_owned(), tampered);
        sessions.insert("malformed".to_owned(), json!({ "session_data": 1 }));
        let second = Device::memory("SECOND");
        second.enable(&info, "1", &key).unwrap();
        let keys = json!({ "rooms": { ROOM: { "sessions": sessions }, "bad room": { "sessions": { "x": entry } } } });
        assert_eq!(value(second.import("", &keys)), counts(1, 4, 3));

        let moved = json!({ "rooms": { "!other:example.org": { "sessions": { session.as_str(): entry } } } });
        assert_eq!(value(second.import("", &moved)), counts(0, 1, 1));
        assert_eq!(second.status()["total"], 1);
        for (room, keys) in [
            ("", json!({})),
            ("", json!([])),
            (ROOM, json!({ "rooms": {} })),
        ] {
            assert_eq!(second.import(room, &keys), Err(Code::InvalidJson));
        }
        assert_eq!(second.import("room", &keys), Err(Code::InvalidArgument));
    }

    #[test]
    fn a_forged_session_id_or_algorithm_neither_imports_nor_displaces_the_real_key() {
        const EVIL: &str = "!0:evil.example";
        let alice = Device::memory("ALICE");
        alice.share(ROOM);
        let real = alice.room_keys().remove(0);
        let mallory = Device::memory("MALLORY");
        mallory.share(ROOM);
        let mut renamed = mallory.room_keys().remove(0);
        renamed["session_id"] = real["session_id"].clone();
        let mut moved = renamed.clone();
        moved["room_id"] = json!(EVIL);
        let mut unsupported = real.clone();
        unsupported["room_id"] = json!(EVIL);
        unsupported["algorithm"] = json!("org.example.unknown");

        let key = create_key();
        let info = alice.info(&key).unwrap();
        for forged in [renamed, moved, unsupported] {
            let by_backup = Device::memory("BACKUP");
            by_backup.enable(&info, "1", &key).unwrap();
            let parsed = serde_json::from_str(&info).unwrap();
            let rooms = |room_key: &Value| {
                let session_id = room_key["session_id"].as_str().unwrap();
                json!({ "sessions": { session_id: back_up(&parsed, room_key) } })
            };
            let room = forged["room_id"].as_str().unwrap();
            let only = json!({ "rooms": { room: rooms(&forged) } });
            assert_eq!(value(by_backup.import("", &only)), counts(0, 1, 1));
            assert_eq!(by_backup.status()["total"], 0);
            if room == EVIL {
                let both = json!({ "rooms": { EVIL: rooms(&forged), ROOM: rooms(&real) } });
                assert_eq!(value(by_backup.import("", &both)), counts(1, 2, 1));
            } else {
                let honest = json!({ "rooms": { ROOM: rooms(&real) } });
                assert_eq!(value(by_backup.import("", &honest)), counts(1, 1, 0));
            }
            assert_eq!(by_backup.room_keys()[0]["session_key"], real["session_key"]);

            let by_file = Device::memory("FILE");
            let file = export(&[forged, real.clone()], 1);
            assert_eq!(value(by_file.import_file(&file, "p")), counts(1, 2, 1));
            assert_eq!(by_file.room_keys()[0]["session_key"], real["session_key"]);
        }
    }

    #[test]
    fn another_key_for_the_same_version_backs_everything_up_again() {
        // Upstream's memory store remembers each version's room keys and cannot forget them.
        let dir =
            std::env::temp_dir().join(format!("matrix-crypto-{}", ruma::TransactionId::new()));
        let alice = Device::sqlite(dir.to_str().unwrap(), "ALICE");
        alice.share(ROOM);
        let (old, new) = (create_key(), create_key());
        let info = alice.info(&new).unwrap();
        for acknowledged in [false, true] {
            alice.enable(&alice.info(&old).unwrap(), "1", &old).unwrap();
            let request = alice.pending().unwrap();
            if acknowledged {
                alice.acknowledge(&request);
            }
            alice.enable(&info, "1", &new).unwrap();
            assert_eq!(
                alice.status(),
                json!({ "version": "1", "total": 1, "backed_up": 0 })
            );
            let second = Device::memory("SECOND");
            second.enable(&info, "1", &new).unwrap();
            let body = &alice.pending().unwrap()["body"];
            assert_eq!(value(second.import("", body)), counts(1, 1, 0));
        }
        drop(alice);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_disabled_backup_stays_disabled_when_the_store_is_opened_again() {
        let dir =
            std::env::temp_dir().join(format!("matrix-crypto-{}", ruma::TransactionId::new()));
        let path = dir.to_str().unwrap();
        let key = create_key();
        let export = |device: &Device| {
            call(|out| unsafe {
                matrix_crypto_machine_export_secret(device.0, input("m.megolm_backup.v1"), out, OK)
            })
            .unwrap()
        };
        {
            let alice = Device::sqlite(path, "ALICE");
            let info = alice.info(&key).unwrap();
            alice.share(ROOM);
            alice.enable(&info, "7", &key).unwrap();
            alice.acknowledge(&alice.pending().unwrap());
        }
        {
            let alice = Device::sqlite(path, "ALICE");
            assert_eq!(
                alice.status(),
                json!({ "version": "7", "total": 1, "backed_up": 1 })
            );
            assert_eq!(export(&alice), key);
            check(unsafe { matrix_crypto_machine_disable_backup(alice.0, OK) }).unwrap();
            assert_eq!(export(&alice), "");
        }
        {
            let alice = Device::sqlite(path, "ALICE");
            assert_eq!(
                alice.status(),
                json!({ "version": null, "total": 1, "backed_up": 0 })
            );
            alice.enable(&alice.info(&key).unwrap(), "8", &key).unwrap();
        }
        assert_eq!(Device::sqlite(path, "ALICE").status()["version"], "8");
        std::fs::remove_dir_all(dir).unwrap();
    }

    struct Storage {
        recovery_key: String,
        key_id: String,
        content: Value,
    }

    impl Storage {
        fn new() -> Self {
            let mut recovery_key = Bytes::EMPTY;
            let info = value(call(|out| unsafe {
                matrix_crypto_secret_storage_key_create(&mut recovery_key, out, OK)
            }));
            let text = unsafe { slice::from_raw_parts(recovery_key.ptr, recovery_key.len) };
            let text = String::from_utf8(text.to_vec()).unwrap();
            assert_eq!(
                unsafe { matrix_crypto_bytes_free(&mut recovery_key) },
                Code::Ok
            );
            Self {
                recovery_key: text,
                key_id: info["key_id"].as_str().unwrap().to_owned(),
                content: info["content"].clone(),
            }
        }

        fn encrypt(&self, name: &str, secret: &str) -> Result<String> {
            let content = self.content.to_string();
            call(|out| unsafe {
                matrix_crypto_secret_encrypt(
                    input(&self.recovery_key),
                    input(&self.key_id),
                    input(&content),
                    input(name),
                    input(secret),
                    out,
                    OK,
                )
            })
        }

        fn decrypt(&self, recovery_key: &str, name: &str, secret: &Value) -> Result<String> {
            let content = self.content.to_string();
            call(|out| unsafe {
                matrix_crypto_secret_decrypt(
                    input(recovery_key),
                    input(&self.key_id),
                    input(&content),
                    input(name),
                    input(&secret.to_string()),
                    out,
                    OK,
                )
            })
        }

        fn check(&self, recovery_key: &str) -> Result<()> {
            let content = self.content.to_string();
            check(unsafe {
                matrix_crypto_secret_storage_key_check(
                    input(recovery_key),
                    input(&self.key_id),
                    input(&content),
                    OK,
                )
            })
        }
    }

    #[test]
    fn secrets_open_only_with_their_key_name_and_mac() {
        const NAME: &str = "m.megolm_backup.v1";
        let mut storage = Storage::new();
        let other = Storage::new();
        assert!(storage.recovery_key.starts_with("Es"));
        assert_eq!(
            storage.content["algorithm"],
            "m.secret_storage.v1.aes-hmac-sha2"
        );
        let secret = value(storage.encrypt(NAME, "synthetic"));
        assert!(!secret.to_string().contains("synthetic"));
        let key = storage.recovery_key.clone();
        assert_eq!(storage.decrypt(&key, NAME, &secret).unwrap(), "synthetic");
        // Whitespace is insignificant.
        assert_eq!(
            storage
                .decrypt(&key.replace(' ', ""), NAME, &secret)
                .unwrap(),
            "synthetic"
        );

        assert_eq!(storage.check(&other.recovery_key), Err(Code::Crypto));
        assert_eq!(
            storage.decrypt(&other.recovery_key, NAME, &secret),
            Err(Code::Crypto)
        );
        assert_eq!(
            storage.decrypt(&key, "m.cross_signing.master", &secret),
            Err(Code::Crypto)
        );
        for name in ["ciphertext", "mac", "iv"] {
            let mut tampered = secret.clone();
            let field = &mut tampered["encrypted"][&storage.key_id][name];
            let text = field.as_str().unwrap();
            let first = if text.starts_with('A') { "B" } else { "A" };
            *field = json!(format!("{first}{}", &text[1..]));
            let result = storage.decrypt(&key, NAME, &tampered);
            if name == "iv" {
                assert_ne!(result, Ok("synthetic".to_owned()));
            } else {
                assert_eq!(result, Err(Code::Crypto));
            }
        }
        for (bad, code) in [
            (json!([]), Code::InvalidJson),
            (json!({ "encrypted": [] }), Code::InvalidJson),
            (json!({}), Code::InvalidState),
            (json!({ "encrypted": {} }), Code::InvalidState),
            (
                json!({ "encrypted": { &storage.key_id: {} } }),
                Code::InvalidJson,
            ),
        ] {
            assert_eq!(storage.decrypt(&key, NAME, &bad), Err(code));
        }
        // Deterministic invalid prefix and invalid parity (valid [0x8b, 0x01] prefix, 32 zero
        // bytes, parity 0x00 instead of 0x8a); mutating random keys has a 1/256 chance of
        // preserving the 1-byte XOR parity.
        let bad_prefix = format!("F{}", &key[1..]);
        let bad_parity = "EsSzygLvVP1bxF1Cv7kEeBQxMxDPbuG5w25TL3b6hfyGKkpF";
        for bad in ["", "Es", "not a key", bad_prefix.as_str(), bad_parity, "\0"] {
            assert_eq!(storage.check(bad), Err(Code::InvalidArgument), "{bad}");
        }

        // A passphrase description chosen by the server must not start a key derivation.
        storage.content["passphrase"] =
            json!({ "algorithm": "m.pbkdf2", "salt": "s", "iterations": 4_000_000_000u32 });
        assert_eq!(storage.check(&key), Ok(()));
        assert_eq!(storage.check("a passphrase"), Err(Code::InvalidArgument));
        // Without a MAC, only the secrets can tell that a key is wrong.
        storage.content = json!({ "algorithm": "m.secret_storage.v1.aes-hmac-sha2" });
        assert_eq!(storage.check(&other.recovery_key), Ok(()));
        assert_eq!(
            storage.decrypt(&other.recovery_key, NAME, &secret),
            Err(Code::Crypto)
        );
        storage.content = json!({ "algorithm": "org.example.unknown" });
        assert_eq!(storage.check(&key), Err(Code::InvalidState));
    }

    #[test]
    fn room_key_files_need_their_passphrase_and_a_bounded_derivation() {
        let alice = Device::memory("ALICE");
        alice.share(ROOM);
        alice.share("!other:example.org");
        let export = |room: &str, passphrase: &str, rounds| {
            call(|out| unsafe {
                matrix_crypto_machine_export_room_keys(
                    alice.0,
                    input(room),
                    input(passphrase),
                    rounds,
                    out,
                    OK,
                )
            })
        };
        let second = Device::memory("SECOND");
        let import = |file: &str, passphrase: &str| second.import_file(file, passphrase);
        let file = export(ROOM, "synthetic", 10_000).unwrap();
        assert!(file.starts_with("-----BEGIN MEGOLM SESSION DATA-----"));
        assert_eq!(import(&file, "wrong"), Err(Code::Crypto));
        assert_eq!(value(import(&file, "synthetic")), counts(1, 1, 0));
        let all = export("", "synthetic", 10_000).unwrap();
        assert_eq!(value(import(&all, "synthetic")), counts(1, 2, 0));
        assert_eq!(second.status()["backed_up"], 0);

        for (room, passphrase, rounds) in [
            ("room", "p", 10_000),
            (ROOM, "", 10_000),
            (ROOM, "p", 9_999),
            (ROOM, "p", u32::MAX),
        ] {
            assert_eq!(export(room, passphrase, rounds), Err(Code::InvalidArgument));
        }
        let armor = |length: usize, rounds: u32| {
            let mut payload = vec![1u8; length];
            payload[33..37].copy_from_slice(&rounds.to_be_bytes());
            let payload = base64_encode(payload);
            format!(
                "-----BEGIN MEGOLM SESSION DATA-----\n{payload}\n-----END MEGOLM SESSION DATA-----"
            )
        };
        // Long enough for every field, so the MAC decides.
        assert_eq!(import(&armor(69, 1), "p"), Err(Code::Crypto));
        let no_rounds = self::export(&alice.room_keys(), 0);
        // Upstream keeps this line, so the rounds would be read from other bytes.
        let dashes = armor(100, 1).replace("DATA-----\nAQ", "DATA-----\n-----x\nAQ");
        let mut refused = vec![String::new(), "text".into(), no_rounds, dashes];
        refused.push(armor(100, u32::MAX));
        refused.push(armor(100, 0));
        refused.extend((37..69).map(|length| armor(length, 1)));
        for bad in refused {
            assert_eq!(import(&bad, "p"), Err(Code::InvalidArgument), "{bad}");
        }
    }

    #[test]
    fn invalid_arguments_leave_backup_outputs_empty() {
        let alice = Device::memory("ALICE");
        let key = create_key();
        let info = alice.info(&key).unwrap();
        for bad in ["", "AAAA", "not a key", "\0"] {
            assert_eq!(alice.info(bad), Err(Code::InvalidArgument));
            assert_eq!(alice.enable(&info, "1", bad), Err(Code::InvalidArgument));
        }
        assert_eq!(alice.enable(&info, "", &key), Err(Code::InvalidArgument));
        for (bad, code) in [
            ("", Code::InvalidJson),
            ("{}", Code::InvalidJson),
            (
                r#"{"algorithm":"org.example.other","auth_data":{}}"#,
                Code::InvalidArgument,
            ),
        ] {
            assert_eq!(alice.verify(bad), Err(code));
            assert_eq!(alice.enable(bad, "1", &key), Err(code));
        }
        let import = |master: &str, self_signing: &str, user_signing: &str| unsafe {
            matrix_crypto_machine_import_cross_signing(
                alice.0,
                input(master),
                input(self_signing),
                input(user_signing),
                OK,
            )
        };
        for (master, self_signing, user_signing) in
            [("", &*key, &*key), (&*key, "", &*key), (&*key, &*key, "")]
        {
            assert_eq!(
                import(master, self_signing, user_signing),
                Code::InvalidArgument
            );
        }
        // No public identity is known, so nothing could be imported.
        assert_eq!(import(&key, &key, &key), Code::InvalidState);
        unsafe {
            assert_eq!(
                matrix_crypto_backup_key_create(ptr::null_mut(), OK),
                Code::InvalidArgument
            );
            let mut out = Bytes::EMPTY;
            assert_eq!(
                matrix_crypto_secret_storage_key_create(&mut out, ptr::null_mut(), OK),
                Code::InvalidArgument
            );
            assert_eq!(
                matrix_crypto_machine_backup_status(ptr::null_mut(), &mut out, OK),
                Code::InvalidArgument
            );
            assert!(out.ptr.is_null());
        }
    }
}
