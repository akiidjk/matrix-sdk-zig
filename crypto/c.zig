//! Declarations for include/matrix_crypto.h.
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
pub extern fn matrix_crypto_machine_mark_request_as_sent(machine: *Machine, id: Input, kind: u32, response: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_update_tracked_users(machine: *Machine, users: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_invalidate_group_session(machine: *Machine, room: Input, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_share_room_key(machine: *Machine, room: Input, users: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_share_room_key_with_settings(machine: *Machine, room: Input, users: Input, settings: ?*const EncryptionSettings, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_encrypt_room_event(machine: *Machine, room: Input, event_type: Input, content: Input, out: *Bytes, err: ?*Error) Code;
pub extern fn matrix_crypto_machine_decrypt_room_event(machine: *Machine, room: Input, event: Input, out: *Bytes, err: ?*Error) Code;
