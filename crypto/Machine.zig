//! Serialize operations on a machine and use one machine per store directory.
//! Returned JSON belongs to the supplied allocator. If a copy fails after
//! the backend succeeds, the operation can already have changed crypto state.
const std = @import("std");
const c = @import("c.zig");
const verification = @import("verification.zig");
const backup = @import("backup.zig");
const input = c.Input.from;

pub const Machine = opaque {
    pub const Error = error{
        InvalidArgument,
        InvalidUtf8,
        InvalidJson,
        StoreError,
        RuntimeError,
        CryptoError,
        BackendPanic,
        SerializationError,
        RoomKeyRequired,
        /// The user, device or flow is unknown, or the operation is out of order.
        InvalidState,
        InvalidBackendOutput,
    };

    pub const RequestKind = enum(u32) {
        keys_upload = 1,
        keys_query = 2,
        keys_claim = 3,
        to_device = 4,
        signature_upload = 5,
        room_message = 6,
        keys_backup = 7,
        signing_keys_upload = 8,
    };

    pub const Account = struct {
        user_id: []const u8,
        device_id: []const u8,

        pub fn deinit(self: Account, allocator: std.mem.Allocator) void {
            allocator.free(self.user_id);
            allocator.free(self.device_id);
        }
    };

    pub const EncryptionSettings = struct {
        rotation_period_ms: ?u64 = null,
        rotation_period_msgs: ?u64 = null,
    };

    pub const IdentityKeys = struct {
        ed25519: []const u8,
        curve25519: []const u8,

        pub fn deinit(self: IdentityKeys, allocator: std.mem.Allocator) void {
            allocator.free(self.ed25519);
            allocator.free(self.curve25519);
        }
    };

    pub const SyncChanges = struct {
        to_device_json: []const u8 = "[]",
        changed_users_json: []const u8 = "[]",
        left_users_json: []const u8 = "[]",
        otks_counts_json: []const u8 = "{}",
        fallback_key_types_json: []const u8 = "null",
    };

    pub fn openMemory(user_id: []const u8, device_id: []const u8) Error!*Machine {
        var opened: ?*c.Machine = undefined;
        try c.check(c.matrix_crypto_machine_open_memory(input(user_id), input(device_id), &opened, null));
        return @ptrCast(opened orelse return error.InvalidBackendOutput);
    }

    /// Uses a directory dedicated to the given account and device (created with 0700 permissions
    /// on Unix). Pass `null` for an unencrypted store or a nonempty UTF-8 passphrase; an empty
    /// non-null passphrase is rejected with `error.InvalidArgument`. The backend borrows
    /// passphrase for this call and zeroes its own passphrase copies.
    pub fn openSqlite(path: []const u8, passphrase: ?[]const u8, user_id: []const u8, device_id: []const u8) Error!*Machine {
        var opened: ?*c.Machine = undefined;
        const secret: c.Input = if (passphrase) |value| blk: {
            if (value.len == 0) return error.InvalidArgument;
            break :blk input(value);
        } else .{ .ptr = null, .len = 0 };
        try c.check(c.matrix_crypto_machine_open_sqlite(input(path), secret, input(user_id), input(device_id), &opened, null));
        return @ptrCast(opened orelse return error.InvalidBackendOutput);
    }

    /// Consumes the machine even on failure.
    pub fn deinit(self: *Machine) Error!void {
        return c.check(c.matrix_crypto_machine_free(c.handle(self)));
    }

    pub fn account(self: *Machine, allocator: std.mem.Allocator) (Error || std.mem.Allocator.Error)!Account {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_account(c.handle(self), &out, null));
        defer c.freeBytes(&out);
        const parsed = std.json.parseFromSlice(Account, allocator, c.slice(out), .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBackendOutput,
        };
        defer parsed.deinit();
        const user_id = try allocator.dupe(u8, parsed.value.user_id);
        errdefer allocator.free(user_id);
        const device_id = try allocator.dupe(u8, parsed.value.device_id);
        return .{ .user_id = user_id, .device_id = device_id };
    }

    pub fn identityKeys(self: *Machine, allocator: std.mem.Allocator) (Error || std.mem.Allocator.Error)!IdentityKeys {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_identity_keys(c.handle(self), &out, null));
        defer c.freeBytes(&out);
        const parsed = std.json.parseFromSlice(IdentityKeys, allocator, c.slice(out), .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBackendOutput,
        };
        defer parsed.deinit();
        const ed25519 = try allocator.dupe(u8, parsed.value.ed25519);
        errdefer allocator.free(ed25519);
        const curve25519 = try allocator.dupe(u8, parsed.value.curve25519);
        return .{ .ed25519 = ed25519, .curve25519 = curve25519 };
    }

    pub fn receiveSyncChanges(self: *Machine, allocator: std.mem.Allocator, changes: SyncChanges) (Error || std.mem.Allocator.Error)![]u8 {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_receive_sync_changes(
            c.handle(self),
            input(changes.to_device_json),
            input(changes.changed_users_json),
            input(changes.left_users_json),
            input(changes.otks_counts_json),
            input(changes.fallback_key_types_json),
            &out,
            null,
        ));
        return c.copyBytes(allocator, &out);
    }

    pub fn outgoingRequests(self: *Machine, allocator: std.mem.Allocator) (Error || std.mem.Allocator.Error)![]u8 {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_outgoing_requests(c.handle(self), &out, null));
        return c.copyBytes(allocator, &out);
    }

    /// Returns an array containing a keys_claim request if sessions are missing.
    pub fn getMissingSessions(self: *Machine, allocator: std.mem.Allocator, users_json: []const u8) (Error || std.mem.Allocator.Error)![]u8 {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_get_missing_sessions(c.handle(self), input(users_json), &out, null));
        return c.copyBytes(allocator, &out);
    }

    /// Returns an array with a key query for `users_json`, even if their keys are already known.
    /// `updateTrackedUsers` queries only users that are new to the machine.
    pub fn queryKeys(self: *Machine, allocator: std.mem.Allocator, users_json: []const u8) (Error || std.mem.Allocator.Error)![]u8 {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_query_keys(c.handle(self), input(users_json), &out, null));
        return c.copyBytes(allocator, &out);
    }

    pub fn markRequestAsSent(self: *Machine, id: []const u8, kind: RequestKind, response_json: []const u8) Error!void {
        return c.check(c.matrix_crypto_machine_mark_request_as_sent(c.handle(self), input(id), @backingInt(kind), input(response_json), null));
    }

    pub fn updateTrackedUsers(self: *Machine, users_json: []const u8) Error!void {
        return c.check(c.matrix_crypto_machine_update_tracked_users(c.handle(self), input(users_json), null));
    }

    /// Marks every tracked user as dirty so their device lists are re-queried (e.g. after an MSC4186 reset).
    pub fn markAllTrackedUsersAsDirty(self: *Machine) Error!void {
        return c.check(c.matrix_crypto_machine_mark_all_tracked_users_as_dirty(c.handle(self), null));
    }

    /// Whether the store holds any Megolm session for the room, so the room was encrypted once.
    pub fn hasRoomKeys(self: *Machine, room_id: []const u8) Error!bool {
        var out: u8 = 0;
        try c.check(c.matrix_crypto_machine_has_room_keys(c.handle(self), input(room_id), &out, null));
        return out != 0;
    }

    /// Whether the user is tracked and their known devices and identity can be out of date. Unlike `outgoingRequests`,
    /// this includes a user whose server failed to answer, whom the backend does not ask about again for a while.
    /// The backend loads all tracked users for each call.
    pub fn isUserOutdated(self: *Machine, user_id: []const u8) Error!bool {
        var out: u8 = 0;
        try c.check(c.matrix_crypto_machine_is_user_outdated(c.handle(self), input(user_id), &out, null));
        return out != 0;
    }

    pub fn invalidateGroupSession(self: *Machine, room_id: []const u8) Error!void {
        return c.check(c.matrix_crypto_machine_invalidate_group_session(c.handle(self), input(room_id), null));
    }

    pub fn shareRoomKey(self: *Machine, allocator: std.mem.Allocator, room_id: []const u8, users_json: []const u8) (Error || std.mem.Allocator.Error)![]u8 {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_share_room_key(c.handle(self), input(room_id), input(users_json), &out, null));
        return c.copyBytes(allocator, &out);
    }

    /// Applies optional room rotation settings and invalidates an active outbound session when
    /// the supplied thresholds are tighter than the session's stored settings.
    /// Note: `matrix-sdk-crypto` 0.20.0 enforces a 1-hour floor on `rotation_period_ms`
    /// (and clamps `rotation_period_msgs` to `1..=10000`).
    pub fn shareRoomKeyWithSettings(
        self: *Machine,
        allocator: std.mem.Allocator,
        room_id: []const u8,
        users_json: []const u8,
        settings: EncryptionSettings,
    ) (Error || std.mem.Allocator.Error)![]u8 {
        const c_settings: c.EncryptionSettings = .{
            .rotation_period_ms = settings.rotation_period_ms orelse 0,
            .rotation_period_msgs = settings.rotation_period_msgs orelse 0,
            .has_rotation_period_ms = @intFromBool(settings.rotation_period_ms != null),
            .has_rotation_period_msgs = @intFromBool(settings.rotation_period_msgs != null),
        };
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_share_room_key_with_settings(c.handle(self), input(room_id), input(users_json), &c_settings, &out, null));
        return c.copyBytes(allocator, &out);
    }

    pub fn encryptRoomEvent(self: *Machine, allocator: std.mem.Allocator, room_id: []const u8, event_type: []const u8, content_json: []const u8) (Error || std.mem.Allocator.Error)![]u8 {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_encrypt_room_event(c.handle(self), input(room_id), input(event_type), input(content_json), &out, null));
        return c.copyBytes(allocator, &out);
    }

    /// Returns event and encryption_info. The caller decides which senders to trust.
    pub fn decryptRoomEvent(self: *Machine, allocator: std.mem.Allocator, room_id: []const u8, event_json: []const u8) (Error || std.mem.Allocator.Error)![]u8 {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_machine_decrypt_room_event(c.handle(self), input(room_id), input(event_json), &out, null));
        return c.copyBytes(allocator, &out);
    }

    pub const crossSigningStatus = verification.crossSigningStatus;
    pub const prepareCrossSigning = verification.prepareCrossSigning;
    pub const userIdentity = verification.userIdentity;
    pub const userDevices = verification.userDevices;
    pub const setDeviceTrust = verification.setDeviceTrust;
    pub const setUserTrust = verification.setUserTrust;
    pub const requestVerification = verification.requestVerification;
    pub const roomVerificationContent = verification.roomVerificationContent;
    pub const requestRoomVerification = verification.requestRoomVerification;
    pub const receiveRoomVerificationEvent = verification.receiveRoomVerificationEvent;
    pub const verificationState = verification.verificationState;
    pub const verificationAction = verification.verificationAction;
    pub const setQrMethods = verification.setQrMethods;
    pub const verificationQrCode = verification.verificationQrCode;
    pub const scanVerificationQrCode = verification.scanVerificationQrCode;

    pub const backupInfo = backup.backupInfo;
    pub const verifyBackup = backup.verifyBackup;
    pub const enableBackup = backup.enableBackup;
    pub const disableBackup = backup.disableBackup;
    pub const backupStatus = backup.backupStatus;
    pub const importBackup = backup.importBackup;
    pub const exportSecret = backup.exportSecret;
    pub const importCrossSigning = backup.importCrossSigning;
    pub const exportRoomKeys = backup.exportRoomKeys;
    pub const importRoomKeys = backup.importRoomKeys;
};
