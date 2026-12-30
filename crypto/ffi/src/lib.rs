use std::{
    cell::{Cell, RefCell},
    mem,
    panic::{self, AssertUnwindSafe},
    path::Path,
    ptr, slice, str,
    sync::{
        Once,
        atomic::{AtomicBool, Ordering},
    },
};

use matrix_sdk_common::deserialized_responses::{
    EncryptionInfo, ProcessedToDeviceEvent, ToDeviceUnableToDecryptReason,
};
use matrix_sdk_crypto::{
    CryptoStoreError, DecryptionSettings, EncryptionSettings, EncryptionSyncChanges, MegolmError,
    OlmError, OlmMachine, OlmMachineBuilder, TrustRequirement,
};
use matrix_sdk_sqlite::SqliteCryptoStore;
use ruma::{
    DeviceId, OwnedUserId, RoomId, TransactionId, UserId,
    api::client::sync::sync_events::DeviceLists,
    events::AnyToDeviceEvent,
    serde::Raw,
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroize;

mod backup;
mod requests;
mod verification;
use requests::Request;

const MAX_INPUT: usize = 16 * 1024 * 1024;
const DECRYPTION: DecryptionSettings = DecryptionSettings {
    sender_device_trust_requirement: TrustRequirement::Untrusted,
};

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Ok = 0,
    InvalidArgument = 1,
    InvalidUtf8 = 2,
    InvalidJson = 3,
    Store = 4,
    Runtime = 5,
    Crypto = 6,
    Panic = 7,
    Serialization = 8,
    RoomKeyRequired = 9,
    InvalidState = 10,
}

impl Code {
    fn detail(self) -> &'static str {
        match self {
            Self::Ok => "",
            Self::InvalidArgument => "invalid crypto argument",
            Self::InvalidUtf8 => "expected UTF-8",
            Self::InvalidJson => "invalid crypto JSON input",
            Self::Store => "crypto store operation failed",
            Self::Runtime => "crypto runtime could not start",
            Self::Crypto => "crypto operation failed",
            Self::Panic => "crypto operation panicked",
            Self::Serialization => "crypto output serialization failed",
            Self::RoomKeyRequired => "share the room key before encrypting",
            Self::InvalidState => "crypto state does not allow this operation",
        }
    }
}

impl From<CryptoStoreError> for Code {
    fn from(_: CryptoStoreError) -> Self {
        Self::Store
    }
}

impl From<OlmError> for Code {
    fn from(error: OlmError) -> Self {
        match error {
            OlmError::Store(_) => Self::Store,
            _ => Self::Crypto,
        }
    }
}

impl From<MegolmError> for Code {
    fn from(error: MegolmError) -> Self {
        match error {
            MegolmError::Store(_) => Self::Store,
            _ => Self::Crypto,
        }
    }
}

type Result<T> = std::result::Result<T, Code>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Input {
    ptr: *const u8,
    len: usize,
}

impl Input {
    // The C caller supplies a readable span that lives at least as long as this call.
    fn bytes(&self) -> Result<&[u8]> {
        if self.len > MAX_INPUT || !span_valid(self.ptr, self.len) {
            return Err(Code::InvalidArgument);
        }
        Ok(if self.len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.ptr, self.len) }
        })
    }

    fn text(&self) -> Result<&str> {
        str::from_utf8(self.bytes()?).map_err(|_| Code::InvalidUtf8)
    }

    fn nonempty(&self) -> Result<&str> {
        let text = self.text()?;
        if text.is_empty() || text.contains('\0') {
            return Err(Code::InvalidArgument);
        }
        Ok(text)
    }
}

#[repr(C)]
pub struct Bytes {
    ptr: *mut u8,
    len: usize,
}

impl Bytes {
    const EMPTY: Self = Self {
        ptr: ptr::null_mut(),
        len: 0,
    };

    fn owned(mut bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        if len == 0 {
            return Self::EMPTY;
        }
        let exact: Box<[u8]> = if bytes.capacity() == len {
            bytes.into_boxed_slice()
        } else {
            // Shrinking could move the bytes and free the old allocation without zeroing it.
            let copy = bytes.as_slice().into();
            bytes.zeroize();
            copy
        };
        Self {
            ptr: Box::into_raw(exact).cast(),
            len,
        }
    }

    unsafe fn free(&mut self) -> Result<()> {
        if self.len > isize::MAX as usize || !span_valid(self.ptr, self.len) {
            return Err(Code::InvalidArgument);
        }
        let bytes = mem::replace(self, Self::EMPTY);
        if bytes.len != 0 {
            // The caller must pass the original library-owned pointer and length.
            let mut allocation =
                unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(bytes.ptr, bytes.len)) };
            allocation.zeroize();
        }
        Ok(())
    }
}

#[repr(C)]
pub struct Error {
    detail: Bytes,
}

pub struct Machine {
    // Drop the machine and its reset handle before the runtime, including on an error path.
    pending_reset: RefCell<verification::PendingReset>,
    qr_methods: Cell<u32>,
    olm: OlmMachine,
    runtime: Runtime,
    busy: AtomicBool,
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[repr(C)]
pub struct EncryptionSettingsInput {
    rotation_period_ms: u64,
    rotation_period_msgs: u64,
    has_rotation_period_ms: u8,
    has_rotation_period_msgs: u8,
}

#[derive(Serialize)]
struct AccountOutput<'a> {
    user_id: &'a str,
    device_id: &'a str,
}

#[derive(Serialize)]
struct IdentityKeysOutput {
    ed25519: String,
    curve25519: String,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum ProcessedToDeviceOutput<'a> {
    Decrypted {
        event: &'a Raw<AnyToDeviceEvent>,
        encryption_info: &'a EncryptionInfo,
    },
    UnableToDecrypt {
        event: &'a Raw<AnyToDeviceEvent>,
        reason: &'static str,
    },
    PlainText {
        event: &'a Raw<AnyToDeviceEvent>,
    },
    Invalid {
        event: &'a Raw<AnyToDeviceEvent>,
    },
}

fn utd_reason_name(reason: &ToDeviceUnableToDecryptReason) -> &'static str {
    match reason {
        ToDeviceUnableToDecryptReason::DecryptionFailure => "decryption_failure",
        ToDeviceUnableToDecryptReason::UnverifiedSenderDevice => "unverified_sender_device",
        ToDeviceUnableToDecryptReason::NoOlmMachine => "no_olm_machine",
        ToDeviceUnableToDecryptReason::EncryptionIsDisabled => "encryption_is_disabled",
    }
}

#[cfg(unix)]
fn prepare_store_dir(path: &Path) -> Result<()> {
    use std::{
        fs::{self, DirBuilder},
        os::unix::fs::{DirBuilderExt, PermissionsExt},
    };
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Code::Store);
            }
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|_| Code::Store)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(|_| Code::Store)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|_| Code::Store)?;
        }
        Err(_) => return Err(Code::Store),
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_store_dir(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn tighten_store_files(path: &Path) -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let entries = fs::read_dir(path).map_err(|_| Code::Store)?;
    for entry in entries {
        let entry = entry.map_err(|_| Code::Store)?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(|_| Code::Store)?;
        if meta.file_type().is_file() {
            fs::set_permissions(&entry_path, fs::Permissions::from_mode(0o600))
                .map_err(|_| Code::Store)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_store_files(_path: &Path) -> Result<()> {
    Ok(())
}

fn span_valid(ptr: *const u8, len: usize) -> bool {
    len == 0 || (!ptr.is_null() && ptr.addr().checked_add(len).is_some())
}

fn valid<T>(ptr: *const T) -> bool {
    ptr.is_aligned() && span_valid(ptr.cast(), size_of::<T>())
}

fn parse<T: DeserializeOwned>(input: &str) -> Result<T> {
    serde_json::from_str(input).map_err(|_| Code::InvalidJson)
}

fn encode(output: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(output).map_err(|_| Code::Serialization)
}

fn boundary(out_error: *mut Error, f: impl FnOnce() -> Result<()>) -> Code {
    static QUIET_PANICS: Once = Once::new();

    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        // This cdylib owns its Rust runtime. The default hook would print
        // upstream panic messages even when the unwind is caught here.
        QUIET_PANICS.call_once(|| panic::set_hook(Box::new(|_| {})));
        if !out_error.is_null() {
            if !valid(out_error) {
                return Err(Code::InvalidArgument);
            }
            unsafe {
                out_error.write(Error {
                    detail: Bytes::EMPTY,
                })
            };
        }
        f()
    }));

    let code = match result {
        Ok(Ok(())) => return Code::Ok,
        Ok(Err(code)) => code,
        Err(payload) => {
            if let Err(payload) = panic::catch_unwind(AssertUnwindSafe(|| drop(payload))) {
                mem::forget(payload);
            }
            Code::Panic
        }
    };
    if valid(out_error) {
        let detail = panic::catch_unwind(AssertUnwindSafe(|| {
            Bytes::owned(code.detail().as_bytes().to_vec())
        }))
        .unwrap_or(Bytes::EMPTY);
        unsafe { out_error.write(Error { detail }) };
    }
    code
}

fn open(
    out: *mut *mut Machine,
    out_error: *mut Error,
    user: Input,
    device: Input,
    sqlite: Option<(Input, Input)>,
) -> Code {
    boundary(out_error, || {
        if !valid(out) {
            return Err(Code::InvalidArgument);
        }
        unsafe { out.write(ptr::null_mut()) };
        let user = UserId::parse(user.nonempty()?).map_err(|_| Code::InvalidArgument)?;
        let device = <&DeviceId>::from(device.nonempty()?);
        let sqlite = sqlite
            .as_ref()
            .map(|(path, passphrase)| {
                let path = path.nonempty()?;
                let secret = if passphrase.ptr.is_null() {
                    if passphrase.len != 0 {
                        return Err(Code::InvalidArgument);
                    }
                    None
                } else {
                    let text = passphrase.text()?;
                    // Require a nonempty passphrase when a non-null slice is provided so "" cannot
                    // silently derive a constant empty-string store key.
                    if text.is_empty() {
                        return Err(Code::InvalidArgument);
                    }
                    Some(text)
                };
                Ok::<_, Code>((path, secret))
            })
            .transpose()?;

        if let Some((path, _)) = sqlite {
            prepare_store_dir(Path::new(path))?;
        }

        let runtime = Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(2)
            .build()
            .map_err(|_| Code::Runtime)?;
        let olm = runtime.block_on(async {
            let mut builder = OlmMachineBuilder::new(&user, device);
            if let Some((path, passphrase)) = sqlite {
                // SqliteCryptoStore makes its own Zeroizing passphrase copy.
                let store = SqliteCryptoStore::open(path, passphrase)
                    .await
                    .map_err(|_| Code::Store)?;
                tighten_store_files(Path::new(path))?;
                builder = builder.with_crypto_store(store);
            }
            let olm = builder.build().await?;
            backup::restore_state(&olm).await?;
            Ok::<_, Code>(olm)
        })?;
        unsafe {
            out.write(Box::into_raw(Box::new(Machine {
                pending_reset: RefCell::new(None),
                qr_methods: Cell::new(0),
                olm,
                runtime,
                busy: AtomicBool::new(false),
            })))
        };
        Ok(())
    })
}

fn with_machine(machine: *mut Machine, f: impl FnOnce(&Machine) -> Result<()>) -> Result<()> {
    if !valid(machine) {
        return Err(Code::InvalidArgument);
    }
    let machine = unsafe { &*machine };
    if machine.busy.swap(true, Ordering::AcqRel) {
        return Err(Code::InvalidArgument);
    }
    let _guard = BusyGuard(&machine.busy);
    f(machine)
}

fn output(
    machine: *mut Machine,
    out: *mut Bytes,
    out_error: *mut Error,
    f: impl FnOnce(&Machine) -> Result<Vec<u8>>,
) -> Code {
    boundary(out_error, || {
        if !valid(out) {
            return Err(Code::InvalidArgument);
        }
        unsafe { out.write(Bytes::EMPTY) };
        with_machine(machine, |machine| {
            let bytes = Bytes::owned(f(machine)?);
            unsafe { out.write(bytes) };
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_open_memory(
    user: Input,
    device: Input,
    out: *mut *mut Machine,
    out_error: *mut Error,
) -> Code {
    open(out, out_error, user, device, None)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_open_sqlite(
    path: Input,
    passphrase: Input,
    user: Input,
    device: Input,
    out: *mut *mut Machine,
    out_error: *mut Error,
) -> Code {
    open(out, out_error, user, device, Some((path, passphrase)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_free(machine: *mut Machine) -> Code {
    boundary(ptr::null_mut(), || {
        if machine.is_null() {
            return Ok(());
        }
        if !valid(machine) {
            return Err(Code::InvalidArgument);
        }
        let machine = unsafe { Box::from_raw(machine) };
        machine
            .runtime
            .block_on(machine.olm.store().close())
            .map_err(Code::from)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_bytes_free(bytes: *mut Bytes) -> Code {
    boundary(ptr::null_mut(), || {
        if bytes.is_null() {
            return Ok(());
        }
        if !valid(bytes) {
            return Err(Code::InvalidArgument);
        }
        unsafe { (*bytes).free() }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_error_free(error: *mut Error) -> Code {
    boundary(ptr::null_mut(), || {
        if error.is_null() {
            return Ok(());
        }
        if !valid(error) {
            return Err(Code::InvalidArgument);
        }
        unsafe { (*error).detail.free() }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_account(
    machine: *mut Machine,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        encode(&AccountOutput {
            user_id: machine.olm.user_id().as_str(),
            device_id: machine.olm.device_id().as_str(),
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_identity_keys(
    machine: *mut Machine,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let keys = machine.olm.identity_keys();
        encode(&IdentityKeysOutput {
            ed25519: keys.ed25519.to_base64(),
            curve25519: keys.curve25519.to_base64(),
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_receive_sync_changes(
    machine: *mut Machine,
    to_device: Input,
    changed: Input,
    left: Input,
    counts: Input,
    fallback: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let mut devices = DeviceLists::new();
        devices.changed = parse(changed.text()?)?;
        devices.left = parse(left.text()?)?;
        let counts = parse(counts.text()?)?;
        let fallback: Option<Vec<_>> = parse(fallback.text()?)?;
        let changes = EncryptionSyncChanges {
            to_device_events: parse(to_device.text()?)?,
            changed_devices: &devices,
            one_time_keys_counts: &counts,
            unused_fallback_keys: fallback.as_deref(),
            next_batch_token: None,
        };
        let (events, _) = machine
            .runtime
            .block_on(machine.olm.receive_sync_changes(changes, &DECRYPTION))?;
        let tagged = events
            .iter()
            .map(|event| match event {
                ProcessedToDeviceEvent::Decrypted {
                    raw,
                    encryption_info,
                } => ProcessedToDeviceOutput::Decrypted {
                    event: raw,
                    encryption_info,
                },
                ProcessedToDeviceEvent::UnableToDecrypt {
                    encrypted_event,
                    utd_info,
                } => ProcessedToDeviceOutput::UnableToDecrypt {
                    event: encrypted_event,
                    reason: utd_reason_name(&utd_info.reason),
                },
                ProcessedToDeviceEvent::PlainText(raw) => {
                    ProcessedToDeviceOutput::PlainText { event: raw }
                }
                ProcessedToDeviceEvent::Invalid(raw) => {
                    ProcessedToDeviceOutput::Invalid { event: raw }
                }
            })
            .collect::<Vec<_>>();
        encode(&tagged)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_outgoing_requests(
    machine: *mut Machine,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        machine.runtime.block_on(async {
            let outgoing = machine.olm.outgoing_requests().await?;
            let backup = machine.olm.backup_machine().backup().await?;
            let mut requests = outgoing
                .iter()
                .map(|r| Request::outgoing(r.request_id(), r.request()))
                .collect::<Result<Vec<_>>>()?;
            if let Some((id, request)) = &backup {
                requests.push(Request::backup(id, request)?);
            }
            encode(&requests)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_get_missing_sessions(
    machine: *mut Machine,
    users: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let users: Vec<OwnedUserId> = parse(users.text()?)?;
        let claim = machine.runtime.block_on(
            machine
                .olm
                .get_missing_sessions(users.iter().map(AsRef::as_ref)),
        )?;
        let requests = claim
            .iter()
            .map(|(id, request)| Request::claim(id, request))
            .collect::<Result<Vec<_>>>()?;
        encode(&requests)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_query_keys(
    machine: *mut Machine,
    users: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let users: Vec<OwnedUserId> = parse(users.text()?)?;
        // An empty query would ask for nothing and look like a fresh result.
        if users.is_empty() {
            return Err(Code::InvalidArgument);
        }
        let (id, request) = machine
            .olm
            .query_keys_for_users(users.iter().map(AsRef::as_ref));
        encode(&[Request::outgoing(&id, &request.into())?])
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_mark_request_as_sent(
    machine: *mut Machine,
    id: Input,
    kind: u32,
    response: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            let id = <&TransactionId>::from(id.nonempty()?);
            machine.runtime.block_on(requests::acknowledge(
                &machine.olm,
                &mut machine.pending_reset.borrow_mut(),
                id,
                kind,
                response.text()?,
            ))
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_update_tracked_users(
    machine: *mut Machine,
    users: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            let users: Vec<OwnedUserId> = parse(users.text()?)?;
            machine.runtime.block_on(
                machine
                    .olm
                    .update_tracked_users(users.iter().map(AsRef::as_ref)),
            )?;
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_has_room_keys(
    machine: *mut Machine,
    room: Input,
    out: *mut u8,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        if !valid(out) {
            return Err(Code::InvalidArgument);
        }
        unsafe { out.write(0) };
        with_machine(machine, |machine| {
            let room = RoomId::parse(room.nonempty()?).map_err(|_| Code::InvalidArgument)?;
            let sessions = machine.runtime.block_on(
                machine
                    .olm
                    .store()
                    .get_inbound_group_sessions_by_room_id(&room),
            )?;
            unsafe { out.write(u8::from(!sessions.is_empty())) };
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_is_user_outdated(
    machine: *mut Machine,
    user: Input,
    out: *mut u8,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        if !valid(out) {
            return Err(Code::InvalidArgument);
        }
        unsafe { out.write(0) };
        with_machine(machine, |machine| {
            let user = UserId::parse(user.nonempty()?).map_err(|_| Code::InvalidArgument)?;
            let tracked = machine
                .runtime
                .block_on(machine.olm.store().load_tracked_users())?;
            let outdated = tracked
                .iter()
                .any(|tracked| tracked.dirty && tracked.user_id == user);
            unsafe { out.write(u8::from(outdated)) };
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_invalidate_group_session(
    machine: *mut Machine,
    room: Input,
    out_error: *mut Error,
) -> Code {
    boundary(out_error, || {
        with_machine(machine, |machine| {
            let room = RoomId::parse(room.nonempty()?).map_err(|_| Code::InvalidArgument)?;
            machine
                .runtime
                .block_on(machine.olm.discard_room_key(&room))?;
            Ok(())
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_share_room_key(
    machine: *mut Machine,
    room: Input,
    users: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    unsafe {
        matrix_crypto_machine_share_room_key_with_settings(
            machine,
            room,
            users,
            ptr::null(),
            out,
            out_error,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_share_room_key_with_settings(
    machine: *mut Machine,
    room: Input,
    users: Input,
    settings: *const EncryptionSettingsInput,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let room = RoomId::parse(room.nonempty()?).map_err(|_| Code::InvalidArgument)?;
        let users: Vec<OwnedUserId> = parse(users.text()?)?;
        let mut encryption_settings = EncryptionSettings::default();
        if !settings.is_null() {
            if !valid(settings) {
                return Err(Code::InvalidArgument);
            }
            let s = unsafe { &*settings };
            if s.has_rotation_period_ms > 1 || s.has_rotation_period_msgs > 1 {
                return Err(Code::InvalidArgument);
            }
            if s.has_rotation_period_ms == 1 {
                encryption_settings.rotation_period =
                    std::time::Duration::from_millis(s.rotation_period_ms);
            }
            if s.has_rotation_period_msgs == 1 {
                encryption_settings.rotation_period_msgs = s.rotation_period_msgs;
            }
        }
        let requests = machine.runtime.block_on(async {
            if !settings.is_null()
                && let Some(existing) = machine
                    .olm
                    .store()
                    .get_outbound_group_session(&room)
                    .await?
            {
                let prev = existing.settings();
                if !existing.expired()
                    && !existing.invalidated()
                    && (encryption_settings.rotation_period_msgs < prev.rotation_period_msgs
                        || encryption_settings.rotation_period < prev.rotation_period)
                {
                    machine.olm.discard_room_key(&room).await?;
                }
            }
            machine
                .olm
                .share_room_key(
                    &room,
                    users.iter().map(AsRef::as_ref),
                    encryption_settings,
                )
                .await
        })?;
        let serialized = requests
            .iter()
            .map(|r| Request::to_device(&r.txn_id, r))
            .collect::<Result<Vec<_>>>()?;
        encode(&serialized)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_encrypt_room_event(
    machine: *mut Machine,
    room: Input,
    event_type: Input,
    content: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let room = RoomId::parse(room.nonempty()?).map_err(|_| Code::InvalidArgument)?;
        let event_type = event_type.nonempty()?;
        let content: Raw<_> = parse(content.text()?)?;
        // Raw only checks JSON syntax. Require object content and preserve its raw form.
        if !content.json().get().trim_start().starts_with('{') {
            return Err(Code::InvalidJson);
        }
        machine.runtime.block_on(async {
            let session = machine
                .olm
                .store()
                .get_outbound_group_session(&room)
                .await?;
            if !session.is_some_and(|session| !session.expired()) {
                return Err(Code::RoomKeyRequired);
            }
            let encrypted = machine
                .olm
                .encrypt_room_event_raw(&room, event_type, &content)
                .await?;
            encode(&encrypted.content)
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn matrix_crypto_machine_decrypt_room_event(
    machine: *mut Machine,
    room: Input,
    event: Input,
    out: *mut Bytes,
    out_error: *mut Error,
) -> Code {
    output(machine, out, out_error, |machine| {
        let room = RoomId::parse(room.nonempty()?).map_err(|_| Code::InvalidArgument)?;
        let event: Raw<_> = parse(event.text()?)?;
        event.deserialize().map_err(|_| Code::InvalidJson)?;
        let decrypted =
            machine
                .runtime
                .block_on(machine.olm.decrypt_room_event(&event, &room, &DECRYPTION))?;
        encode(&decrypted)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(text: &[u8]) -> Input {
        Input {
            ptr: text.as_ptr(),
            len: text.len(),
        }
    }

    #[test]
    fn invalid_ffi_arguments_leave_outputs_empty() {
        let user = b"@example:example.org";
        let device = b"DEVICE";
        let mut machine = ptr::dangling_mut();
        let mut out_error = Error {
            detail: Bytes::EMPTY,
        };

        for (invalid, expected) in [
            (
                Input {
                    ptr: ptr::null(),
                    len: 1,
                },
                Code::InvalidArgument,
            ),
            (
                Input {
                    ptr: user.as_ptr(),
                    len: MAX_INPUT + 1,
                },
                Code::InvalidArgument,
            ),
            (input(b"\xff"), Code::InvalidUtf8),
        ] {
            let code = unsafe {
                matrix_crypto_machine_open_memory(
                    invalid,
                    input(device),
                    &mut machine,
                    &mut out_error,
                )
            };
            assert_eq!(code, expected);
            assert!(machine.is_null());
            assert!(!out_error.detail.ptr.is_null());
            assert_eq!(
                unsafe { matrix_crypto_error_free(&mut out_error) },
                Code::Ok
            );
            assert!(out_error.detail.ptr.is_null());
        }

        let mut output = Bytes {
            ptr: ptr::dangling_mut(),
            len: 4,
        };
        assert_eq!(
            unsafe {
                matrix_crypto_machine_identity_keys(ptr::null_mut(), &mut output, ptr::null_mut())
            },
            Code::InvalidArgument
        );
        assert!(output.ptr.is_null());
        assert_eq!(output.len, 0);
        assert_eq!(unsafe { matrix_crypto_bytes_free(&mut output) }, Code::Ok);
        assert_eq!(
            unsafe {
                matrix_crypto_machine_open_memory(
                    input(user),
                    input(device),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            },
            Code::InvalidArgument
        );
    }

    #[test]
    fn owned_bytes_are_exact_for_any_capacity() {
        for capacity in [3, 64] {
            let mut source = Vec::with_capacity(capacity);
            source.extend_from_slice(b"abc");
            let mut bytes = Bytes::owned(source);
            assert_eq!(
                unsafe { slice::from_raw_parts(bytes.ptr, bytes.len) },
                b"abc"
            );
            unsafe { bytes.free() }.unwrap();
        }
    }

    #[test]
    fn panics_become_owned_redacted_errors() {
        let mut error = Error {
            detail: Bytes::EMPTY,
        };
        let code = boundary(&mut error, || panic!("synthetic private data"));
        assert_eq!(code, Code::Panic);
        let detail = unsafe { slice::from_raw_parts(error.detail.ptr, error.detail.len) };
        assert_eq!(detail, b"crypto operation panicked");
        assert_eq!(unsafe { matrix_crypto_error_free(&mut error) }, Code::Ok);
        assert!(error.detail.ptr.is_null());
        assert_eq!(error.detail.len, 0);
    }

    #[test]
    fn account_and_settings_validation_and_errcode_rejection() {
        let user = b"@alice:example.org";
        let device = b"ALICE";
        let mut machine = ptr::null_mut();
        assert_eq!(
            unsafe {
                matrix_crypto_machine_open_memory(
                    input(user),
                    input(device),
                    &mut machine,
                    ptr::null_mut(),
                )
            },
            Code::Ok
        );

        let mut out = Bytes::EMPTY;
        assert_eq!(
            unsafe { matrix_crypto_machine_account(machine, &mut out, ptr::null_mut()) },
            Code::Ok
        );
        let text = unsafe { str::from_utf8_unchecked(slice::from_raw_parts(out.ptr, out.len)) };
        let val: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(val["user_id"], "@alice:example.org");
        assert_eq!(val["device_id"], "ALICE");
        assert_eq!(unsafe { matrix_crypto_bytes_free(&mut out) }, Code::Ok);

        // Invalid boolean flag in EncryptionSettingsInput rejected.
        let bad_settings = EncryptionSettingsInput {
            rotation_period_ms: 0,
            rotation_period_msgs: 1,
            has_rotation_period_ms: 2,
            has_rotation_period_msgs: 1,
        };
        assert_eq!(
            unsafe {
                matrix_crypto_machine_share_room_key_with_settings(
                    machine,
                    input(b"!r:example.org"),
                    input(b"[]"),
                    &bad_settings,
                    &mut out,
                    ptr::null_mut(),
                )
            },
            Code::InvalidArgument
        );

        // Matrix error JSON wrapped in HTTP 200 (string or non-string errcode) rejected.
        for payload in [
            br#"{"errcode":"M_UNKNOWN","error":"failed"}"#.as_slice(),
            br#"{"errcode":123}"#.as_slice(),
        ] {
            assert_eq!(
                unsafe {
                    matrix_crypto_machine_mark_request_as_sent(
                        machine,
                        input(b"txn1"),
                        4, // to_device
                        input(payload),
                        ptr::null_mut(),
                    )
                },
                Code::InvalidJson
            );
        }

        assert_eq!(unsafe { matrix_crypto_machine_free(machine) }, Code::Ok);
    }

    struct Store(std::path::PathBuf);

    impl Store {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("matrix-ffi-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            Self(path)
        }

        fn open(&self) -> *mut Machine {
            let mut machine = ptr::null_mut();
            let none = Input {
                ptr: ptr::null(),
                len: 0,
            };
            let code = unsafe {
                matrix_crypto_machine_open_sqlite(
                    input(self.0.to_str().unwrap().as_bytes()),
                    none,
                    input(b"@me:example.org"),
                    input(b"DEVICE"),
                    &mut machine,
                    ptr::null_mut(),
                )
            };
            assert_eq!(code, Code::Ok);
            machine
        }

        fn execute(&self, sql: &'static str) {
            let runtime = Builder::new_current_thread().build().unwrap();
            runtime.block_on(async {
                let pool = matrix_sdk_sqlite::SqliteStoreConfig::new(&self.0)
                    .build_pool_of_connections("matrix-sdk-crypto.sqlite3")
                    .unwrap();
                let connection = pool.get().await.unwrap();
                connection
                    .interact(move |connection| connection.execute_batch(sql))
                    .await
                    .unwrap()
                    .unwrap();
            });
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn track(machine: *mut Machine, users: &[&str]) -> Code {
        let users = serde_json::to_vec(users).unwrap();
        unsafe {
            matrix_crypto_machine_update_tracked_users(machine, input(&users), ptr::null_mut())
        }
    }

    /// The saved users and whether their devices are outdated, without the own user.
    fn tracked(machine: *mut Machine) -> Vec<(String, bool)> {
        let machine = unsafe { &*machine };
        let users = machine
            .runtime
            .block_on(machine.olm.store().load_tracked_users())
            .unwrap();
        let mut users: Vec<_> = users
            .into_iter()
            .map(|user| (user.user_id.to_string(), user.dirty))
            .filter(|(user, _)| user != "@me:example.org")
            .collect();
        users.sort();
        users
    }

    fn close(machine: *mut Machine) {
        assert_eq!(unsafe { matrix_crypto_machine_free(machine) }, Code::Ok);
    }

    #[test]
    fn tracked_users_are_saved_together_or_not_at_all() {
        let store = Store::new("tracked-atomic");
        let machine = store.open();
        assert_eq!(track(machine, &["@a:example.org"]), Code::Ok);
        store.execute(
            "CREATE TRIGGER fail BEFORE INSERT ON tracked_user
             WHEN NEW.user_id = CAST('@c:example.org' AS BLOB)
             BEGIN SELECT RAISE(ABORT, 'synthetic'); END;",
        );
        let users = ["@b:example.org", "@c:example.org", "@d:example.org"];
        assert_eq!(track(machine, &users), Code::Store);
        close(machine);

        let machine = store.open();
        assert_eq!(tracked(machine), [("@a:example.org".to_owned(), true)]);
        store.execute("DROP TRIGGER fail");
        assert_eq!(track(machine, &users), Code::Ok);
        close(machine);

        let machine = store.open();
        assert_eq!(tracked(machine).len(), 4);
        close(machine);
    }

    #[test]
    fn tracked_users_survive_reopening_and_updates() {
        let store = Store::new("tracked-update");
        let machine = store.open();
        let users: Vec<String> = (0..600).map(|i| format!("@u{i:03}:example.org")).collect();
        let names: Vec<&str> = users.iter().map(String::as_str).collect();
        let all =
            |dirty| -> Vec<(String, bool)> { users.iter().map(|u| (u.clone(), dirty)).collect() };

        assert_eq!(track(machine, &[]), Code::Ok);
        assert_eq!(tracked(machine), []);
        assert_eq!(track(machine, &names), Code::Ok);
        assert_eq!(track(machine, &names), Code::Ok);
        close(machine);
        let machine = store.open();
        assert_eq!(tracked(machine), all(true));

        // The answers to `/keys/query` mark all users as up to date.
        let olm = unsafe { &*machine };
        for request in olm.runtime.block_on(olm.olm.outgoing_requests()).unwrap() {
            if let matrix_sdk_crypto::types::requests::AnyOutgoingRequest::KeysQuery(query) =
                request.request()
            {
                let answer = serde_json::json!({ "device_keys": query.device_keys });
                assert_eq!(
                    unsafe {
                        matrix_crypto_machine_mark_request_as_sent(
                            machine,
                            input(request.request_id().as_str().as_bytes()),
                            2, // keys_query
                            input(answer.to_string().replace("[]", "{}").as_bytes()),
                            ptr::null_mut(),
                        )
                    },
                    Code::Ok
                );
            }
        }
        close(machine);
        let machine = store.open();
        assert_eq!(tracked(machine), all(false));

        // A sync marks one of them as changed.
        let mut out = Bytes::EMPTY;
        assert_eq!(
            unsafe {
                matrix_crypto_machine_receive_sync_changes(
                    machine,
                    input(b"[]"),
                    input(br#"["@u007:example.org"]"#),
                    input(b"[]"),
                    input(b"{}"),
                    input(b"[]"),
                    &mut out,
                    ptr::null_mut(),
                )
            },
            Code::Ok
        );
        assert_eq!(unsafe { matrix_crypto_bytes_free(&mut out) }, Code::Ok);
        close(machine);
        let machine = store.open();
        let mut expected = all(false);
        expected[7].1 = true;
        assert_eq!(tracked(machine), expected);
        close(machine);
    }
}
