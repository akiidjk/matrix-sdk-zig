//! Types and synchronous `Machine` functions for cross-signing, trust, and verification with SAS or QR codes.
//! With a `Client`, use its functions of the same name: they serialize with its other operations.
//!
//! Functions returning `requests_json` change state first, and the machine does not return that JSON
//! again. The `Client` functions queue it. Otherwise pass it to `Client.queueRequests`.
const std = @import("std");
const matrix = @import("matrix");
const c = @import("c.zig");
const Machine = @import("Machine.zig").Machine;
const Client = @import("Client.zig");
const endpoints = @import("endpoints.zig");
const input = c.Input.from;
const freeSecret = @import("backup.zig").freeSecret;

const MachineError = Machine.Error || std.mem.Allocator.Error;

/// Which private cross-signing keys this device holds.
pub const CrossSigningStatus = struct {
    has_master: bool,
    has_self_signing: bool,
    has_user_signing: bool,
    is_complete: bool,
};

pub const UserIdentity = struct {
    user_id: []const u8,
    /// Public master key, unpadded base64.
    master_key: ?[]const u8,
    is_own: bool,
    is_verified: bool,
    was_previously_verified: bool,
    /// Verified in the past, but the current identity is not.
    has_verification_violation: bool,
    /// The identity changed since it was first seen (pinned) and is not verified.
    /// Verify it, or accept it with `UserTrust.pin`.
    needs_approval: bool,
};

pub const Device = struct {
    user_id: []const u8,
    device_id: []const u8,
    display_name: ?[]const u8,
    /// Public fingerprint key, unpadded base64.
    ed25519: ?[]const u8,
    local_trust: LocalTrust,
    /// Trusted locally or through cross-signing.
    is_verified: bool,
    /// Signed by an owner identity that we verified.
    is_cross_signing_trusted: bool,
    /// Signed by its owner, whether or not we verified the owner.
    is_cross_signed_by_owner: bool,
    is_deleted: bool,
};

/// How far the sender of a decrypted event is trusted. Only `verified` proves who sent it.
pub const SenderTrust = enum {
    /// A device of a user that we verified, signed by that user.
    verified,
    /// The device belongs to its owner, whom we did not verify.
    unverified_identity,
    /// The owner did not sign the device.
    unsigned_device,
    /// The device is not known, or was deleted.
    unknown_device,
    /// The room key came from a source, such as a backup or a file, that does not prove who sent the event.
    unauthenticated_key,
    /// We verified the sender, whose identity changed since.
    identity_changed,
    /// The sender of the event does not own the device that encrypted it.
    mismatched_sender,
    /// The backend reported a state that this version does not know. Do not trust the sender.
    unknown,

    /// Reads the `encryption_info` of `Machine.decryptRoomEvent`.
    pub fn fromEncryptionInfo(info: std.json.Value) SenderTrust {
        const state = member(info, "verification_state") orelse return .unknown;
        if (state == .string) return if (std.mem.eql(u8, state.string, "Verified")) .verified else .unknown;
        const level = member(state, "Unverified") orelse return .unknown;
        const reason = if (level == .string) level else member(level, "None") orelse return .unknown;
        if (reason != .string) return .unknown;
        const levels: std.StaticStringMap(SenderTrust) = .initComptime(.{
            .{ "UnverifiedIdentity", .unverified_identity },
            .{ "UnsignedDevice", .unsigned_device },
            .{ "VerificationViolation", .identity_changed },
            .{ "MismatchedSender", .mismatched_sender },
        });
        const problems: std.StaticStringMap(SenderTrust) = .initComptime(.{
            .{ "MissingDevice", .unknown_device },
            .{ "InsecureSource", .unauthenticated_key },
        });
        return (if (level == .string) levels else problems).get(reason.string) orelse .unknown;
    }

    fn member(value: std.json.Value, name: []const u8) ?std.json.Value {
        return if (value == .object) value.object.get(name) else null;
    }
};

pub const LocalTrust = enum(u32) { verified = 1, blacklisted = 2, ignored = 3, unset = 4 };

pub const UserTrust = enum(u32) {
    /// Sign the identity. Needs our user-signing key, except for our own identity.
    verify = 1,
    /// Accept a changed identity without verifying it.
    pin = 2,
    /// Drop the requirement that a once verified identity stays verified.
    withdraw = 3,
};

pub const Action = enum(u32) {
    /// Answer a received request with `ready`.
    accept_request = 1,
    /// Start SAS in a ready flow.
    start_sas = 2,
    /// Accept the SAS that the other side started.
    accept_sas = 3,
    /// The user confirmed that both short authentication strings match.
    confirm = 4,
    cancel = 5,
    /// The user reported that the short authentication strings differ.
    mismatch = 6,
    /// In `qr_scanned`, the user confirmed that the other device reports a successful scan.
    confirm_scanning = 7,
};

/// How this device can take part in QR code verification. SAS is always offered.
pub const QrMethods = struct {
    /// It can display a code.
    show: bool = false,
    /// It has a camera and can decode the raw bytes of a code.
    scan: bool = false,
};

/// A QR code to display. Its payload holds the secret of the flow.
pub const QrCode = struct {
    payload: []u8,
    /// One byte for each module, row by row from the top left: 1 is dark, 0 is light.
    modules: []u8,
    /// Modules in a row and in a column. Leave a light border of four modules around them.
    width: usize,

    /// Encodes any payload of up to 2953 bytes, such as `matrix.qr_login.QrData`, as raw bytes.
    pub fn init(allocator: std.mem.Allocator, payload: []const u8) MachineError!QrCode {
        var out: c.Bytes = undefined;
        try c.check(c.matrix_crypto_qr_code_modules(input(payload), &out, null));
        defer c.freeBytes(&out);
        const modules = try allocator.dupe(u8, c.slice(out));
        errdefer freeSecret(allocator, modules);
        return .{ .payload = try allocator.dupe(u8, payload), .modules = modules, .width = std.math.sqrt(modules.len) };
    }

    pub fn deinit(self: *QrCode, allocator: std.mem.Allocator) void {
        freeSecret(allocator, self.payload);
        freeSecret(allocator, self.modules);
        self.* = undefined;
    }

    pub fn isDark(self: QrCode, x: usize, y: usize) bool {
        std.debug.assert(x < self.width);
        return self.modules[y * self.width + x] != 0;
    }

    pub fn format(self: QrCode, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("QrCode{{ .width = {d}, .payload = <redacted> }}", .{self.width});
    }
};

pub const Emoji = struct { index: u8, symbol: []const u8, description: []const u8 };

pub const CancelInfo = struct {
    /// Matrix cancel code such as `m.user` or `m.mismatched_sas`.
    code: []const u8,
    reason: []const u8,
    cancelled_by_us: bool,
};

pub const State = struct {
    flow_id: []const u8,
    other_user_id: []const u8,
    other_device_id: ?[]const u8,
    /// Set for in-room verification.
    room_id: ?[]const u8,
    phase: Phase,
    we_started: bool,
    is_self_verification: bool,
    /// Null until `keys_exchanged`, or if the devices did not agree on emoji.
    emojis: ?[7]Emoji,
    decimals: ?[3]u16,
    cancel_info: ?CancelInfo,
    /// Whether `verificationQrCode` is possible.
    can_show_qr: bool = false,
    /// Whether `scanVerificationQrCode` is possible.
    can_scan_qr: bool = false,

    pub const Phase = enum {
        /// We sent a request and wait for `ready`.
        requested,
        /// Answer with `accept_request`.
        received,
        /// Either side can use `start_sas`, or a QR code if `can_show_qr` or `can_scan_qr` is set.
        /// The flow stays here while this device shows its code.
        ready,
        started,
        /// Answer with `accept_sas`.
        start_received,
        accepted,
        /// Compare `emojis` or `decimals`, then `confirm` or `mismatch`.
        keys_exchanged,
        /// The other side scanned our code. Ask the user whether that device reports success, then
        /// `confirm_scanning` or `cancel`.
        qr_scanned,
        /// We scanned the code of the other side. Show success and wait for its user to confirm.
        qr_reciprocated,
        /// Confirmed here, waiting for the other side.
        confirmed,
        done,
        cancelled,
    };

    pub fn isDone(self: State) bool {
        return self.phase == .done;
    }

    pub fn isCancelled(self: State) bool {
        return self.phase == .cancelled;
    }
};

pub const Request = struct {
    flow_id: []u8,
    requests_json: []u8,

    pub fn deinit(self: *Request, allocator: std.mem.Allocator) void {
        allocator.free(self.flow_id);
        allocator.free(self.requests_json);
        self.* = undefined;
    }
};

/// The answer to a scanned QR code.
pub const QrScan = struct {
    result: Result,
    /// Contains the secret of the code. Zero every copy, also those of a JSON parser, for example with
    /// `matrix.ZeroingAllocator`. `deinit` zeroes this one.
    requests_json: []u8,

    pub const Result = enum {
        /// Show success and wait for the user of the other device to confirm.
        accepted,
        /// The code belongs to this flow, but its keys differ from ours, so someone can be intercepting
        /// it. The flow is cancelled with `m.key_mismatch`. Warn the user.
        key_mismatch,
    };

    pub fn deinit(self: *QrScan, allocator: std.mem.Allocator) void {
        freeSecret(allocator, self.requests_json);
        self.* = undefined;
    }

    pub fn format(self: QrScan, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("QrScan{{ .result = {t}, [REDACTED] }}", .{self.result});
    }
};

pub const CrossSigningUploads = struct {
    signing_keys_upload: Client.OutgoingRequest,
    signature_upload: ?Client.OutgoingRequest,
};

pub fn crossSigningStatus(machine: *Machine) Machine.Error!CrossSigningStatus {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_cross_signing_status(c.handle(machine), &out, null));
    defer c.freeBytes(&out);
    var buffer: [512]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&buffer);
    return std.json.parseFromSliceLeaky(CrossSigningStatus, fixed.allocator(), c.slice(out), .{}) catch error.InvalidBackendOutput;
}

/// Prepares the uploads of `Client.bootstrapCrossSigning`. Returns `error.InvalidState` while the
/// device keys are not uploaded or, without `reset`, if the account has an identity whose private
/// keys are not all here. A new identity is stored when `signing_keys_upload` is acknowledged;
/// until then, repeated calls return the same keys and `signature_upload` is null.
pub fn prepareCrossSigning(machine: *Machine, allocator: std.mem.Allocator, reset: bool) MachineError!std.json.Parsed(CrossSigningUploads) {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_bootstrap_cross_signing(c.handle(machine), @intFromBool(reset), &out, null));
    return parse(CrossSigningUploads, allocator, &out);
}

/// `.value` is null when no cross-signing identity is known for the user.
pub fn userIdentity(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8) MachineError!std.json.Parsed(?UserIdentity) {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_user_identity(c.handle(machine), input(user_id), &out, null));
    return parse(?UserIdentity, allocator, &out);
}

/// Known devices of a user. A device removed by a key query is absent.
pub fn userDevices(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8) MachineError!std.json.Parsed([]const Device) {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_user_devices(c.handle(machine), input(user_id), &out, null));
    return parse([]const Device, allocator, &out);
}

/// Returns `requests_json`. `.verified` on one of our own devices also signs it if this device
/// holds the self-signing key. Other values do not revoke published signatures.
pub fn setDeviceTrust(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, device_id: []const u8, trust: LocalTrust) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_set_device_trust(c.handle(machine), input(user_id), input(device_id), @backingInt(trust), &out, null));
    return c.copyBytes(allocator, &out);
}

/// Returns `requests_json`. After `.verify`, another user counts as verified once the signature is
/// uploaded and a key query returns it.
pub fn setUserTrust(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, trust: UserTrust) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_set_user_trust(c.handle(machine), input(user_id), @backingInt(trust), &out, null));
    return c.copyBytes(allocator, &out);
}

/// Requests to-device verification of one device, or of all our other cross-signed devices
/// when `device_id` is null and `user_id` is our own. A device that has not queried our device keys
/// yet ignores the request. A second request to a user with a flow in progress cancels both flows.
pub fn requestVerification(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, device_id: ?[]const u8) MachineError!Request {
    if (device_id) |id| if (id.len == 0) return error.InvalidArgument;
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_request_verification(c.handle(machine), input(user_id), input(device_id orelse ""), &out, null));
    const parsed = try parse(struct { flow_id: []const u8, requests: std.json.Value }, allocator, &out);
    defer parsed.deinit();
    const flow_id = try allocator.dupe(u8, parsed.value.flow_id);
    errdefer allocator.free(flow_id);
    return .{ .flow_id = flow_id, .requests_json = try std.json.Stringify.valueAlloc(allocator, parsed.value.requests, .{}) };
}

/// Content of the `m.room.message` that requests in-room verification of another user.
pub fn roomVerificationContent(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_room_verification_content(c.handle(machine), input(user_id), &out, null));
    return c.copyBytes(allocator, &out);
}

/// Registers a sent in-room request. `event_id` becomes the flow ID.
pub fn requestRoomVerification(machine: *Machine, user_id: []const u8, room_id: []const u8, event_id: []const u8) Machine.Error!void {
    return c.check(c.matrix_crypto_machine_request_room_verification(c.handle(machine), input(user_id), input(room_id), input(event_id), null));
}

/// Takes a decrypted message-like event. Ignores unrelated events, requests older than ten
/// minutes, and requests from devices without known keys.
pub fn receiveRoomVerificationEvent(machine: *Machine, room_id: []const u8, event_json: []const u8) Machine.Error!void {
    return c.check(c.matrix_crypto_machine_receive_room_verification_event(c.handle(machine), input(room_id), input(event_json), null));
}

/// `.value` is null for an unknown flow. Processing sync changes drops finished flows, so read
/// their result before the next sync.
pub fn verificationState(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8) MachineError!std.json.Parsed(?State) {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_verification(c.handle(machine), input(user_id), input(flow_id), &out, null));
    return parse(?State, allocator, &out);
}

/// Returns `requests_json`, or `error.InvalidState` when the phase does not allow the action.
pub fn verificationAction(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8, action: Action) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_verification_action(c.handle(machine), input(user_id), input(flow_id), @backingInt(action), &out, null));
    return c.copyBytes(allocator, &out);
}

/// Offers QR codes in the requests that this machine makes or accepts from now on. Not stored, and
/// off at first.
pub fn setQrMethods(machine: *Machine, methods: QrMethods) Machine.Error!void {
    const flags = @as(u32, @intFromBool(methods.show)) | @as(u32, @intFromBool(methods.scan)) << 1;
    return c.check(c.matrix_crypto_machine_set_qr_methods(c.handle(machine), flags, null));
}

/// The code of a flow in `ready`, for the other device to scan. Repeated calls return the same
/// code. Returns `error.InvalidState` unless `State.can_show_qr` is set and both devices have the
/// cross-signing keys that the code compares.
pub fn verificationQrCode(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8) MachineError!QrCode {
    var out: c.Bytes = undefined;
    try c.check(c.matrix_crypto_machine_verification_qr_code(c.handle(machine), input(user_id), input(flow_id), &out, null));
    defer c.freeBytes(&out);
    return .init(allocator, c.slice(out));
}

/// Takes the raw bytes of a scanned code, at most 2953. The flow stays in `ready` after
/// `error.InvalidArgument`, for a code that is malformed or of another flow, so the user can scan
/// again. Send the requests of `QrScan` whatever its result is.
pub fn scanVerificationQrCode(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8, payload: []const u8) MachineError!QrScan {
    var out: c.Bytes = undefined;
    var key_mismatch: u8 = 0;
    try c.check(c.matrix_crypto_machine_scan_qr_code(c.handle(machine), input(user_id), input(flow_id), input(payload), &key_mismatch, &out, null));
    return .{ .result = if (key_mismatch != 0) .key_mismatch else .accepted, .requests_json = try c.copyBytes(allocator, &out) };
}

fn parse(comptime T: type, allocator: std.mem.Allocator, out: *c.Bytes) MachineError!std.json.Parsed(T) {
    defer c.freeBytes(out);
    return std.json.parseFromSlice(T, allocator, c.slice(out.*), .{
        .allocate = .alloc_always,
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidBackendOutput,
    };
}

pub const BootstrapOptions = struct {
    /// Replace an existing identity. Every user and device must then verify this account again.
    reset: bool = false,
    /// Completed UIA stage, after `.uia_required`.
    auth: ?matrix.uia.UiaAuth = null,
    max_body_bytes: usize = endpoints.default_max_body_bytes,
    /// Total deadline covering lock acquisition and every request.
    timeout: std.Io.Timeout = matrix.HttpClient.default_timeout,
};

pub const BootstrapOutcome = union(enum) {
    /// The server has the identity and its signature of this device.
    uploaded,
    /// Repeat the call with the same options and `auth` set. `auth.session` can borrow from this
    /// challenge, so keep this outcome alive until that call returns.
    uia_required: matrix.uia.UiaChallenge,
    /// If `kind` is `.signature_upload`, the server already has the identity: repeat the call
    /// with `reset = false`. Otherwise repeat it with the same options.
    failed: Client.FlushFailure,

    pub fn deinit(self: *BootstrapOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .uploaded => {},
            .uia_required => |*challenge| challenge.deinit(allocator),
            .failed => |*failure| failure.deinit(allocator),
        }
        self.* = undefined;
    }
};
