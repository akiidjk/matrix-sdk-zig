//! Types and synchronous `Machine` functions for room key backup, secret storage, recovery, and
//! room key files. With a `Client`, use its functions: they serialize with its other operations.
//!
//! A backup does not prove who created its room keys: the server could add its own. Decrypted
//! events report that in `encryption_info`.
const std = @import("std");
const matrix = @import("matrix");
const c = @import("c.zig");
const Machine = @import("Machine.zig").Machine;
const Client = @import("Client.zig");
const endpoints = @import("endpoints.zig");
const input = c.Input.from;

const MachineError = Machine.Error || std.mem.Allocator.Error;

/// The largest input of the crypto backend. Restore a larger backup room by room.
pub const default_max_download_bytes: usize = 16 * 1024 * 1024;
pub const default_export_rounds: u32 = 500_000;

/// Account data types of the secrets that a `Machine` holds.
pub const Secret = enum {
    backup_key,
    master,
    self_signing,
    user_signing,

    pub fn name(self: Secret) []const u8 {
        return switch (self) {
            .backup_key => "m.megolm_backup.v1",
            .master => "m.cross_signing.master",
            .self_signing => "m.cross_signing.self_signing",
            .user_signing => "m.cross_signing.user_signing",
        };
    }
};

pub const SignatureState = enum { missing, invalid, valid_but_not_trusted, valid_and_trusted };

pub const Verification = struct {
    device_signature: SignatureState,
    /// Signature of our cross-signing identity.
    identity_signature: SignatureState,
    /// Signed by this device, by our verified identity, or by another verified device of ours.
    /// `enableBackup` does not need it: holding the private key is stronger evidence.
    is_trusted: bool,
};

pub const Status = struct {
    /// Null while no backup is enabled.
    version: ?[]const u8,
    /// Room keys in the crypto store.
    total: usize,
    backed_up: usize,
};

pub const ImportResult = struct {
    /// New room keys, and better versions of known ones.
    imported: usize,
    total: usize,
    /// Malformed room keys, ones encrypted with another key, or ones that claim the session ID of
    /// another key.
    failed: usize,
};

pub const CrossSigningKeys = struct {
    master: []const u8,
    self_signing: []const u8,
    user_signing: []const u8,
};

/// Zeroes and frees a secret returned by this module.
pub fn freeSecret(allocator: std.mem.Allocator, secret: []u8) void {
    std.crypto.secureZero(u8, secret);
    allocator.free(secret);
}

/// Creates a random backup key, in unpadded base64. Release it with `freeSecret`.
pub fn createKey(allocator: std.mem.Allocator) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_backup_key_create(&out, null));
    return Machine.copyBytes(allocator, &out);
}

/// A key of the account's secret storage, together with its public description.
pub const RecoveryKey = struct {
    /// Secret. Show it to the user, who needs it to recover the account. Whitespace is optional.
    recovery_key: []u8,
    key_id: []u8,
    /// Content of the account data event `m.secret_storage.key.{key_id}`.
    content_json: []u8,

    /// Only creates the key. Let the user save it, then pass it to `Client.setUpSecretStorage`.
    pub fn create(allocator: std.mem.Allocator) MachineError!RecoveryKey {
        var secret: c.Bytes = undefined;
        var out: c.Bytes = undefined;
        try Machine.check(c.matrix_crypto_secret_storage_key_create(&secret, &out, null));
        defer Machine.freeBytes(&secret);
        const doc = try parse(struct { key_id: []const u8, content: std.json.Value }, allocator, &out);
        defer doc.deinit();
        const content = try std.json.Stringify.valueAlloc(allocator, doc.value.content, .{});
        defer allocator.free(content);
        return dupe(allocator, Machine.bytes(secret), doc.value.key_id, content);
    }

    /// Returns `error.CryptoError` if `recovery_key` is not the described key, and
    /// `error.InvalidArgument` if it is not a recovery key at all. A description without a MAC
    /// accepts every well-formed key. Passphrases are not supported.
    pub fn open(allocator: std.mem.Allocator, recovery_key: []const u8, key_id: []const u8, content_json: []const u8) MachineError!RecoveryKey {
        try Machine.check(c.matrix_crypto_secret_storage_key_check(input(recovery_key), input(key_id), input(content_json), null));
        return dupe(allocator, recovery_key, key_id, content_json);
    }

    /// Checks the format and the parity byte.
    pub fn isWellFormed(recovery_key: []const u8) bool {
        return c.matrix_crypto_secret_storage_key_check(input(recovery_key), input("id"), input("{\"algorithm\":\"m.secret_storage.v1.aes-hmac-sha2\"}"), null) == .ok;
    }

    /// Whether `recovery_key` is the key that `content_json` describes.
    pub fn isValid(self: *const RecoveryKey) bool {
        return c.matrix_crypto_secret_storage_key_check(input(self.recovery_key), input(self.key_id), input(self.content_json), null) == .ok;
    }

    fn dupe(allocator: std.mem.Allocator, recovery_key: []const u8, key_id: []const u8, content_json: []const u8) std.mem.Allocator.Error!RecoveryKey {
        const id = try allocator.dupe(u8, key_id);
        errdefer allocator.free(id);
        const content = try allocator.dupe(u8, content_json);
        errdefer allocator.free(content);
        return .{ .recovery_key = try allocator.dupe(u8, recovery_key), .key_id = id, .content_json = content };
    }

    /// Returns the content of the account data event `name`.
    pub fn encrypt(self: *const RecoveryKey, allocator: std.mem.Allocator, name: []const u8, secret: []const u8) MachineError![]u8 {
        var out: c.Bytes = undefined;
        try Machine.check(c.matrix_crypto_secret_encrypt(input(self.recovery_key), input(self.key_id), input(self.content_json), input(name), input(secret), &out, null));
        return Machine.copyBytes(allocator, &out);
    }

    /// Returns `error.CryptoError` for a wrong MAC and `error.InvalidState` if the secret is not
    /// encrypted with this key. The MAC does not cover the initialization vector, so compare the
    /// secret with its public key before use, as `Machine.enableBackup` and
    /// `Machine.importCrossSigning` do. Release the result with `freeSecret`.
    pub fn decrypt(self: *const RecoveryKey, allocator: std.mem.Allocator, name: []const u8, secret_json: []const u8) MachineError![]u8 {
        var out: c.Bytes = undefined;
        try Machine.check(c.matrix_crypto_secret_decrypt(input(self.recovery_key), input(self.key_id), input(self.content_json), input(name), input(secret_json), &out, null));
        return Machine.copyBytes(allocator, &out);
    }

    /// Never prints the key. `{any}` bypasses this and prints it.
    pub fn format(self: RecoveryKey, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("RecoveryKey{{ recovery_key=[REDACTED], key_id={s} }}", .{self.key_id});
    }

    /// Zeroes the key.
    pub fn deinit(self: *RecoveryKey, allocator: std.mem.Allocator) void {
        freeSecret(allocator, self.recovery_key);
        allocator.free(self.key_id);
        allocator.free(self.content_json);
        self.* = undefined;
    }
};

/// Returns the signed `info_json` of a new backup version for `key`.
pub fn backupInfo(machine: *Machine, allocator: std.mem.Allocator, key: []const u8) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_backup_info(machine.handle(), input(key), &out, null));
    return Machine.copyBytes(allocator, &out);
}

/// Checks the signatures of `info_json`. Returns `error.InvalidArgument` for other algorithms.
pub fn verifyBackup(machine: *Machine, info_json: []const u8) Machine.Error!Verification {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_verify_backup(machine.handle(), input(info_json), &out, null));
    return parseFixed(Verification, &out);
}

/// Stores `key` and backs up room keys to `version` from now on, also after the store is opened
/// again. Returns `error.InvalidState` if the key does not belong to `info_json`.
pub fn enableBackup(machine: *Machine, info_json: []const u8, version: []const u8, key: []const u8) Machine.Error!void {
    return Machine.check(c.matrix_crypto_machine_enable_backup(machine.handle(), input(info_json), input(version), input(key), null));
}

/// Stops the backup on this device. The room keys on the server stay.
pub fn disableBackup(machine: *Machine) Machine.Error!void {
    return Machine.check(c.matrix_crypto_machine_disable_backup(machine.handle(), null));
}

pub fn backupStatus(machine: *Machine, allocator: std.mem.Allocator) MachineError!std.json.Parsed(Status) {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_backup_status(machine.handle(), &out, null));
    return parse(Status, allocator, &out);
}

/// Imports an answer of `endpoints.downloadRoomKeys` for the enabled version. Pass the `room_id` of
/// that call. Returns `error.InvalidState` while no backup is enabled.
pub fn importBackup(machine: *Machine, room_id: ?[]const u8, keys_json: []const u8) Machine.Error!ImportResult {
    if (room_id) |id| if (id.len == 0) return error.InvalidArgument;
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_import_backup(machine.handle(), input(room_id orelse ""), input(keys_json), &out, null));
    return parseFixed(ImportResult, &out);
}

/// Null if the machine does not hold the secret. Release the result with `freeSecret`.
pub fn exportSecret(machine: *Machine, allocator: std.mem.Allocator, secret: Secret) MachineError!?[]u8 {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_export_secret(machine.handle(), input(secret.name()), &out, null));
    if (out.len == 0) return null;
    return try Machine.copyBytes(allocator, &out);
}

/// Imports our private cross-signing keys and verifies our identity. Returns `error.InvalidState`
/// if no identity is known, so query our own keys first, or if a key does not belong to it.
pub fn importCrossSigning(machine: *Machine, keys: CrossSigningKeys) Machine.Error!void {
    return Machine.check(c.matrix_crypto_machine_import_cross_signing(
        machine.handle(),
        input(keys.master),
        input(keys.self_signing),
        input(keys.user_signing),
        null,
    ));
}

/// Returns a room key file encrypted with `passphrase`, for one room or for all. More `rounds`,
/// within 10,000..=10,000,000, protect a weak passphrase better and take longer.
pub fn exportRoomKeys(machine: *Machine, allocator: std.mem.Allocator, room_id: ?[]const u8, passphrase: []const u8, rounds: u32) MachineError![]u8 {
    if (room_id) |id| if (id.len == 0) return error.InvalidArgument;
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_export_room_keys(machine.handle(), input(room_id orelse ""), input(passphrase), rounds, &out, null));
    return Machine.copyBytes(allocator, &out);
}

/// Returns `error.CryptoError` for a wrong passphrase or a changed file.
pub fn importRoomKeys(machine: *Machine, file: []const u8, passphrase: []const u8) Machine.Error!ImportResult {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_import_room_keys(machine.handle(), input(file), input(passphrase), &out, null));
    return parseFixed(ImportResult, &out);
}

fn parse(comptime T: type, allocator: std.mem.Allocator, out: *c.Bytes) MachineError!std.json.Parsed(T) {
    defer Machine.freeBytes(out);
    return std.json.parseFromSlice(T, allocator, Machine.bytes(out.*), .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidBackendOutput,
    };
}

/// Parses a small object without strings.
fn parseFixed(comptime T: type, out: *c.Bytes) Machine.Error!T {
    defer Machine.freeBytes(out);
    var buffer: [512]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&buffer);
    return std.json.parseFromSliceLeaky(T, fixed.allocator(), Machine.bytes(out.*), .{}) catch error.InvalidBackendOutput;
}

pub const Failure = union(enum) {
    invalid_request,
    /// `session.user_id` or `session.device_id` does not match the open `Machine`.
    session_mismatch,
    /// Not a recovery key, or not the one of this account's secret storage.
    wrong_recovery_key,
    /// The description of the secret storage key is malformed or uses an unknown algorithm.
    unsupported_secret_storage,
    /// The stored secret is malformed or its MAC is wrong.
    invalid_secret: Secret,
    http: endpoints.Failure,
    /// A device key upload, key query or signature upload failed.
    flush: Client.FlushFailure,

    pub fn deinit(self: *Failure, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .http => |*failure| failure.deinit(),
            .flush => |*failure| failure.deinit(allocator),
            else => {},
        }
        self.* = undefined;
    }
};

/// Deadlines cover lock acquisition and every request.
pub const ReplaceOptions = struct {
    /// Replace what another client set up.
    replace: bool = false,
    max_body_bytes: usize = endpoints.default_max_body_bytes,
    timeout: std.Io.Timeout = matrix.HttpClient.default_timeout,
    /// Opt-in bounded retries for GET requests. Mutations are always single-attempt.
    retry: matrix.HttpClient.RetryPolicy = .none,
};

pub const RestoreOptions = struct {
    /// Null downloads every room in one response.
    room_id: ?[]const u8 = null,
    /// Higher limits than the default have no effect.
    max_body_bytes: usize = default_max_download_bytes,
    timeout: std.Io.Timeout = matrix.HttpClient.default_timeout,
    retry: matrix.HttpClient.RetryPolicy = .none,
};

pub const CreateOutcome = union(enum) {
    /// Owned version, enabled on this device. Store its key with `Client.setUpSecretStorage`: no
    /// one else has it.
    created: []u8,
    /// The account has a backup already. Recover it, or pass `replace`.
    exists: endpoints.BackupVersion,
    failed: Failure,

    pub fn deinit(self: *CreateOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .created => |version| allocator.free(version),
            .exists => |*version| version.deinit(allocator),
            .failed => |*failure| failure.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const ServerBackup = struct {
    version: endpoints.BackupVersion,
    /// Null for an unknown algorithm or malformed `auth_data`.
    verification: ?Verification,

    pub fn deinit(self: *ServerBackup, allocator: std.mem.Allocator) void {
        self.version.deinit(allocator);
        self.* = undefined;
    }
};

pub const ServerBackupOutcome = union(enum) {
    found: ServerBackup,
    no_backup,
    failed: Failure,

    pub fn deinit(self: *ServerBackupOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .found => |*found| found.deinit(allocator),
            .no_backup => {},
            .failed => |*failure| failure.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const DeleteOutcome = union(enum) {
    deleted,
    no_backup,
    failed: Failure,

    pub fn deinit(self: *DeleteOutcome, allocator: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit(allocator);
        self.* = undefined;
    }
};

pub const UploadOutcome = union(enum) {
    /// Every room key is in the backup. Number of requests sent.
    complete: usize,
    failed: Failure,

    pub fn deinit(self: *UploadOutcome, allocator: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit(allocator);
        self.* = undefined;
    }
};

pub const RestoreOutcome = union(enum) {
    restored: ImportResult,
    /// The server no longer has the enabled version.
    no_backup,
    failed: Failure,

    pub fn deinit(self: *RestoreOutcome, allocator: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit(allocator);
        self.* = undefined;
    }
};

pub const SetUpOutcome = union(enum) {
    /// Secrets that are now in secret storage.
    stored: std.EnumSet(Secret),
    /// Owned ID of another default key. Open it with `Client.openSecretStorage`, or pass `replace`.
    exists: []u8,
    failed: Failure,

    pub fn deinit(self: *SetUpOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .stored => {},
            .exists => |key_id| allocator.free(key_id),
            .failed => |*failure| failure.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const OpenOutcome = union(enum) {
    opened: RecoveryKey,
    no_secret_storage,
    failed: Failure,

    pub fn deinit(self: *OpenOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .opened => |*key| key.deinit(allocator),
            .no_secret_storage => {},
            .failed => |*failure| failure.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const Recovered = struct {
    backup: State,
    cross_signing: State,

    pub const State = enum {
        /// The backup is enabled, or this device holds the private keys and is signed by them.
        recovered,
        /// Not in secret storage, or the server has no backup or identity to use it with.
        missing,
        /// The secret belongs to a backup or identity that was replaced since.
        mismatched,
    };
};

pub const RecoverOutcome = union(enum) {
    recovered: Recovered,
    no_secret_storage,
    failed: Failure,

    pub fn deinit(self: *RecoverOutcome, allocator: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit(allocator);
        self.* = undefined;
    }
};
