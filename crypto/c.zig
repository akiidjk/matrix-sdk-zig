//! Declarations for include/matrix_crypto.h, and the conversions that its callers share.
const std = @import("std");
const Backend = @import("Machine.zig");

pub const Machine = opaque {};
pub const Code = enum(u32) {
    ok = 0,
    invalid_argument = 1,
    invalid_utf8 = 2,
    invalid_json = 3,
    store = 4,
    runtime = 5,
    crypto = 6,
    panic = 7,
    serialization = 8,
    room_key_required = 9,
    invalid_state = 10,
    _,
};

pub const Input = extern struct {
    ptr: ?[*]const u8,
    len: usize,

    pub fn from(bytes: []const u8) Input {
        return .{ .ptr = bytes.ptr, .len = bytes.len };
    }
};

pub const Bytes = extern struct { ptr: ?[*]u8, len: usize };
pub const Error = extern struct { detail: Bytes };
pub const EncryptionSettings = extern struct {
    rotation_period_ms: u64 = 0,
    rotation_period_msgs: u64 = 0,
    has_rotation_period_ms: u8 = 0,
    has_rotation_period_msgs: u8 = 0,
};

pub extern fn matrix_crypto_machine_open_memory(user_id: Input, device_id: Input, out: *?*Machine, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_open_sqlite(path: Input, passphrase: Input, user_id: Input, device_id: Input, out: *?*Machine, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_free(machine: ?*Machine) Code;
pub extern fn matrix_crypto_bytes_free(bytes: ?*Bytes) Code;
pub extern fn matrix_crypto_error_free(err: ?*Error) Code;
pub extern fn matrix_crypto_machine_account(machine: *Machine, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_identity_keys(machine: *Machine, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_receive_sync_changes(machine: *Machine, to_device: Input, changed: Input, left: Input, counts: Input, fallback: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_outgoing_requests(machine: *Machine, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_get_missing_sessions(machine: *Machine, users: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_query_keys(machine: *Machine, users: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_mark_request_as_sent(machine: *Machine, id: Input, kind: u32, response: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_update_tracked_users(machine: *Machine, users: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_mark_all_tracked_users_as_dirty(machine: *Machine, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_has_room_keys(machine: *Machine, room: Input, out: *u8, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_is_user_outdated(machine: *Machine, user: Input, out: *u8, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_invalidate_group_session(machine: *Machine, room: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_share_room_key(machine: *Machine, room: Input, users: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_share_room_key_with_settings(machine: *Machine, room: Input, users: Input, settings: ?*const EncryptionSettings, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_encrypt_room_event(machine: *Machine, room: Input, event_type: Input, content: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_decrypt_room_event(machine: *Machine, room: Input, event: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_cross_signing_status(machine: *Machine, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_bootstrap_cross_signing(machine: *Machine, reset: u8, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_user_identity(machine: *Machine, user_id: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_user_devices(machine: *Machine, user_id: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_set_device_trust(machine: *Machine, user_id: Input, device_id: Input, trust: u32, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_set_user_trust(machine: *Machine, user_id: Input, trust: u32, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_request_verification(machine: *Machine, user_id: Input, device_id: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_room_verification_content(machine: *Machine, user_id: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_request_room_verification(machine: *Machine, user_id: Input, room_id: Input, event_id: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_receive_room_verification_event(machine: *Machine, room_id: Input, event: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_verification(machine: *Machine, user_id: Input, flow_id: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_verification_action(machine: *Machine, user_id: Input, flow_id: Input, action: u32, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_set_qr_methods(machine: *Machine, methods: u32, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_verification_qr_code(machine: *Machine, user_id: Input, flow_id: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_scan_qr_code(machine: *Machine, user_id: Input, flow_id: Input, payload: Input, out_key_mismatch: *u8, out_secret: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_qr_code_modules(payload: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_backup_key_create(out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_backup_info(machine: *Machine, key: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_verify_backup(machine: *Machine, info: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_enable_backup(machine: *Machine, info: Input, version: Input, key: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_disable_backup(machine: *Machine, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_backup_status(machine: *Machine, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_import_backup(machine: *Machine, room_id: Input, keys: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_secret_storage_key_create(out_recovery_key: *Bytes, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_secret_storage_key_check(recovery_key: Input, key_id: Input, content: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_secret_encrypt(recovery_key: Input, key_id: Input, content: Input, name: Input, secret: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_secret_decrypt(recovery_key: Input, key_id: Input, content: Input, name: Input, secret: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_export_secret(machine: *Machine, name: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_import_cross_signing(machine: *Machine, master: Input, self_signing: Input, user_signing: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_export_room_keys(machine: *Machine, room_id: Input, passphrase: Input, rounds: u32, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_import_room_keys(machine: *Machine, file: Input, passphrase: Input, out: *Bytes, err: ?*Error) Code;

pub fn handle(machine: *Backend.Machine) *Machine {
    return @ptrCast(machine);
}

pub fn slice(out: Bytes) []const u8 {
    return if (out.ptr) |ptr| ptr[0..out.len] else "";
}

pub fn freeBytes(out: *Bytes) void {
    // Successful calls always give us a valid buffer from the same library.
    const code = matrix_crypto_bytes_free(out);
    std.debug.assert(code == .ok);
}

pub fn copyBytes(allocator: std.mem.Allocator, out: *Bytes) std.mem.Allocator.Error![]u8 {
    defer freeBytes(out);
    return allocator.dupe(u8, slice(out.*));
}

pub fn check(code: Code) Backend.Machine.Error!void {
    return switch (code) {
        .ok => {},
        .invalid_argument => error.InvalidArgument,
        .invalid_utf8 => error.InvalidUtf8,
        .invalid_json => error.InvalidJson,
        .store => error.StoreError,
        .runtime => error.RuntimeError,
        .crypto => error.CryptoError,
        .panic => error.BackendPanic,
        .serialization => error.SerializationError,
        .room_key_required => error.RoomKeyRequired,
        .invalid_state => error.InvalidState,
        _ => error.InvalidBackendOutput,
    };
}
