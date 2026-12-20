//! Cross-signing, trust, and SAS verification. `Machine` exposes the synchronous functions and
//! `Client` the ones that take `std.Io`, which serialize with its other operations.
//!
//! Functions returning `requests_json` change state first. Pass that JSON to `Client.sendRequests`
//! and keep it until every request is sent, because the machine does not return it again.
const std = @import("std");
const matrix = @import("matrix");
const c = @import("c.zig");
const Machine = @import("Machine.zig").Machine;
const Client = @import("Client.zig");
const endpoints = @import("endpoints.zig");
const input = c.Input.from;

const MachineError = Machine.Error || std.mem.Allocator.Error;
const LockedError = MachineError || error{Canceled};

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

    pub const Phase = enum {
        /// We sent a request and wait for `ready`.
        requested,
        /// Answer with `accept_request`.
        received,
        /// Either side can use `start_sas`.
        ready,
        started,
        /// Answer with `accept_sas`.
        start_received,
        accepted,
        /// Compare `emojis` or `decimals`, then `confirm` or `mismatch`.
        keys_exchanged,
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

pub const CrossSigningUploads = struct {
    signing_keys_upload: Client.OutgoingRequest,
    signature_upload: ?Client.OutgoingRequest,
};

pub fn crossSigningStatus(machine: *Machine) Machine.Error!CrossSigningStatus {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_cross_signing_status(machine.handle(), &out, null));
    defer Machine.freeBytes(&out);
    var buffer: [512]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&buffer);
    return std.json.parseFromSliceLeaky(CrossSigningStatus, fixed.allocator(), Machine.bytes(out), .{}) catch error.InvalidBackendOutput;
}

/// Prepares the uploads of `Client.bootstrapCrossSigning`. Without `reset`, returns
/// `error.InvalidState` instead of replacing an identity whose private keys are not all here.
/// With `reset`, the new identity replaces the current one when `signing_keys_upload` is
/// acknowledged; until then, repeated calls return the same keys.
pub fn prepareCrossSigning(machine: *Machine, allocator: std.mem.Allocator, reset: bool) MachineError!std.json.Parsed(CrossSigningUploads) {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_bootstrap_cross_signing(machine.handle(), @intFromBool(reset), &out, null));
    return parse(CrossSigningUploads, allocator, &out);
}

/// `.value` is null when no cross-signing identity is known for the user.
pub fn userIdentity(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8) MachineError!std.json.Parsed(?UserIdentity) {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_user_identity(machine.handle(), input(user_id), &out, null));
    return parse(?UserIdentity, allocator, &out);
}

/// Known devices of a user. A device removed by a key query is absent.
pub fn userDevices(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8) MachineError!std.json.Parsed([]const Device) {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_user_devices(machine.handle(), input(user_id), &out, null));
    return parse([]const Device, allocator, &out);
}

/// Returns `requests_json`. `.verified` on one of our own devices also signs it if this device
/// holds the self-signing key. Other values do not revoke published signatures.
pub fn setDeviceTrust(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, device_id: []const u8, trust: LocalTrust) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_set_device_trust(machine.handle(), input(user_id), input(device_id), @backingInt(trust), &out, null));
    return Machine.copyBytes(allocator, &out);
}

/// Returns `requests_json`. After `.verify`, another user counts as verified once the signature is
/// uploaded and a key query returns it.
pub fn setUserTrust(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, trust: UserTrust) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_set_user_trust(machine.handle(), input(user_id), @backingInt(trust), &out, null));
    return Machine.copyBytes(allocator, &out);
}

/// Requests to-device SAS verification of one device, or of all our other cross-signed devices
/// when `device_id` is null and `user_id` is our own. A device that has not queried our device keys
/// yet ignores the request. A second request to a user with a flow in progress cancels both flows.
pub fn requestVerification(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, device_id: ?[]const u8) MachineError!Request {
    if (device_id) |id| if (id.len == 0) return error.InvalidArgument;
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_request_verification(machine.handle(), input(user_id), input(device_id orelse ""), &out, null));
    const parsed = try parse(struct { flow_id: []const u8, requests: std.json.Value }, allocator, &out);
    defer parsed.deinit();
    const flow_id = try allocator.dupe(u8, parsed.value.flow_id);
    errdefer allocator.free(flow_id);
    return .{ .flow_id = flow_id, .requests_json = try std.json.Stringify.valueAlloc(allocator, parsed.value.requests, .{}) };
}

/// Content of the `m.room.message` that requests in-room verification of another user.
pub fn roomVerificationContent(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_room_verification_content(machine.handle(), input(user_id), &out, null));
    return Machine.copyBytes(allocator, &out);
}

/// Registers a sent in-room request. `event_id` becomes the flow ID.
pub fn requestRoomVerification(machine: *Machine, user_id: []const u8, room_id: []const u8, event_id: []const u8) Machine.Error!void {
    return Machine.check(c.matrix_crypto_machine_request_room_verification(machine.handle(), input(user_id), input(room_id), input(event_id), null));
}

/// Takes a decrypted message-like event. Ignores unrelated events, requests older than ten
/// minutes, and requests from devices without known keys.
pub fn receiveRoomVerificationEvent(machine: *Machine, room_id: []const u8, event_json: []const u8) Machine.Error!void {
    return Machine.check(c.matrix_crypto_machine_receive_room_verification_event(machine.handle(), input(room_id), input(event_json), null));
}

/// `.value` is null for an unknown flow. Processing sync changes drops finished flows, so read
/// their result before the next sync.
pub fn verificationState(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8) MachineError!std.json.Parsed(?State) {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_verification(machine.handle(), input(user_id), input(flow_id), &out, null));
    return parse(?State, allocator, &out);
}

/// Returns `requests_json`, or `error.InvalidState` when the phase does not allow the action.
pub fn verificationAction(machine: *Machine, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8, action: Action) MachineError![]u8 {
    var out: c.Bytes = undefined;
    try Machine.check(c.matrix_crypto_machine_verification_action(machine.handle(), input(user_id), input(flow_id), @backingInt(action), &out, null));
    return Machine.copyBytes(allocator, &out);
}

fn parse(comptime T: type, allocator: std.mem.Allocator, out: *c.Bytes) MachineError!std.json.Parsed(T) {
    defer Machine.freeBytes(out);
    return std.json.parseFromSlice(T, allocator, Machine.bytes(out.*), .{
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

/// Flushes outgoing requests, then uploads this account's cross-signing identity and its signature
/// of this device. Creates the identity if the account has none, and otherwise uploads the current
/// one again, so the call is safe to repeat.
///
/// Returns `error.InvalidState` if another device created the identity and this device lacks its
/// private keys: verify this device from the other one, or pass `reset`. A reset keeps the current
/// private keys until the server accepts the new identity.
pub fn bootstrapCrossSigning(
    client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: BootstrapOptions,
) Client.FlushError!BootstrapOutcome {
    const deadline = options.timeout.toDeadline(io);
    if (try client.begin(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer client.release(io);

    // The key query reveals an identity created by another device.
    const users = try std.json.Stringify.valueAlloc(allocator, &[_][]const u8{session.user_id}, .{});
    defer allocator.free(users);
    try client.machine.updateTrackedUsers(users);
    switch (try client.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, options.max_body_bytes, .skip)) {
        .flushed => {},
        .failed => |failure| return .{ .failed = failure },
    }

    const http_options: endpoints.Options = .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline };
    const uploads = try client.machine.prepareCrossSigning(allocator, options.reset);
    defer uploads.deinit();
    const signing = uploads.value.signing_keys_upload;
    const keys_json = try std.json.Stringify.valueAlloc(allocator, signing.body, .{});
    defer allocator.free(keys_json);
    const request_id = try allocator.dupe(u8, signing.id);
    var id_moved = false;
    defer if (!id_moved) allocator.free(request_id);

    switch (try endpoints.uploadSigningKeys(http, allocator, session, keys_json, options.auth, http_options)) {
        .uploaded => {},
        .uia_required => |challenge| return .{ .uia_required = challenge },
        .failed => |reason| {
            id_moved = true;
            return .{ .failed = .{ .sent_count = 0, .request_id = request_id, .kind = .signing_keys_upload, .reason = .{ .http = reason } } };
        },
    }
    try client.machine.markRequestAsSent(signing.id, .signing_keys_upload, "{}");

    // A reset yields its signature only once it is committed.
    const committed = if (options.reset) try client.machine.prepareCrossSigning(allocator, false) else null;
    defer if (committed) |parsed| parsed.deinit();
    const signature = (if (committed) |parsed| parsed.value else uploads.value).signature_upload orelse return error.InvalidBackendOutput;
    var sent_count: usize = 0;
    if (try client.dispatchRequest(io, allocator, http, session, signature, http_options, &sent_count)) |failure| {
        var owned = failure;
        owned.kind = .signature_upload;
        return .{ .failed = owned };
    }
    return .uploaded;
}

/// Sends an in-room verification request to another user of `room_id`, encrypted if the room is.
/// `.sent` is the event ID and the flow ID. Repeating the call with the same `txn_id` resumes the
/// same flow.
pub fn sendRoomVerificationRequest(
    client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    user_id: []const u8,
    room_id: []const u8,
    txn_id: []const u8,
    options: Client.SendOptions,
) Client.SendError!Client.SendOutcome {
    const deadline = options.timeout.toDeadline(io);
    if (try client.begin(io, allocator, session, deadline)) |failure| return .{ .failed = .{ .flush = failure } };
    defer client.release(io);

    const content_json = try client.machine.roomVerificationContent(allocator, user_id);
    defer allocator.free(content_json);
    var outcome = try client.sendRoomEventLocked(io, allocator, http, session, room_id, "m.room.message", txn_id, content_json, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .retry = options.retry,
    });
    errdefer outcome.deinit(allocator);
    if (outcome == .sent) try client.machine.requestRoomVerification(user_id, room_id, outcome.sent);
    return outcome;
}

/// `Machine.setDeviceTrust`, serialized with the client's other operations.
pub fn setDeviceTrustLocked(client: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, device_id: []const u8, trust: LocalTrust) LockedError![]u8 {
    try lock(client, io);
    defer client.release(io);
    return client.machine.setDeviceTrust(allocator, user_id, device_id, trust);
}

/// `Machine.setUserTrust`, serialized with the client's other operations.
pub fn setUserTrustLocked(client: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, trust: UserTrust) LockedError![]u8 {
    try lock(client, io);
    defer client.release(io);
    return client.machine.setUserTrust(allocator, user_id, trust);
}

/// `Machine.requestVerification`, serialized with the client's other operations.
pub fn requestVerificationLocked(client: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, device_id: ?[]const u8) LockedError!Request {
    try lock(client, io);
    defer client.release(io);
    return client.machine.requestVerification(allocator, user_id, device_id);
}

/// `Machine.receiveRoomVerificationEvent`, serialized with the client's other operations.
pub fn receiveRoomVerificationEventLocked(client: *Client, io: std.Io, room_id: []const u8, event_json: []const u8) (Machine.Error || error{Canceled})!void {
    try lock(client, io);
    defer client.release(io);
    return client.machine.receiveRoomVerificationEvent(room_id, event_json);
}

/// `Machine.verificationState`, serialized with the client's other operations.
pub fn verificationStateLocked(client: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8) LockedError!std.json.Parsed(?State) {
    try lock(client, io);
    defer client.release(io);
    return client.machine.verificationState(allocator, user_id, flow_id);
}

/// `Machine.verificationAction`, serialized with the client's other operations.
pub fn verificationActionLocked(client: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8, action: Action) LockedError![]u8 {
    try lock(client, io);
    defer client.release(io);
    return client.machine.verificationAction(allocator, user_id, flow_id, action);
}

fn lock(client: *Client, io: std.Io) error{Canceled}!void {
    client.acquire(io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => unreachable,
    };
}
