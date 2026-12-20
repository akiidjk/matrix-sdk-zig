//! Caller-driven E2EE session driver built on `matrix_crypto.Machine`,
//! `matrix.HttpClient`, and `matrix.auth.Session`.
//! No SDK threads, callbacks, or hidden queues. Operations taking `io` are
//! serialized per `Client` with a bounded condition-guarded lock. Synchronous C ABI calls
//! into the crypto backend cannot be interrupted mid-call.
const std = @import("std");
const Client = @This();
const matrix = @import("matrix");
const Machine = @import("Machine.zig").Machine;
const endpoints = @import("endpoints.zig");
const verification = @import("verification.zig");

machine: *Machine,
mutex: std.Io.Mutex = .init,
cond: std.Io.Condition = .init,
busy: bool = false,

pub const RequestOptions = struct {
    max_body_bytes: usize = endpoints.default_max_body_bytes,
    timeout: std.Io.Timeout = matrix.HttpClient.default_timeout,
};

pub const SendOptions = struct {
    /// Applies to each HTTP response.
    max_body_bytes: usize = endpoints.default_max_body_bytes,
    /// Total deadline covering lock acquisition, encryption settings lookup,
    /// membership lookup, key requests, room key sharing, and send.
    /// Synchronous crypto FFI calls cannot be interrupted mid-call.
    timeout: std.Io.Timeout = matrix.HttpClient.default_timeout,
    /// Opt-in bounded retries for GET requests (`m.room.encryption`, `joined_members`).
    /// Mutations are always single-attempt.
    retry: matrix.HttpClient.RetryPolicy = .none,
};

pub const FlushFailure = struct {
    sent_count: usize,
    request_id: []u8,
    kind: ?Machine.RequestKind,
    reason: Reason,

    pub const Reason = union(enum) {
        http: endpoints.Failure,
        unsupported_request: []u8,
        invalid_request,
        /// `session.user_id` or `session.device_id` does not match the open `Machine`.
        session_mismatch,
        /// The server returned an empty joined-member list or omitted the sender.
        invalid_membership,
        /// The server answered 200 but listed rejected signatures. Owned response JSON. The
        /// request is acknowledged, because repeating it cannot succeed.
        signatures_rejected: []u8,

        pub fn deinit(self: *Reason, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .http => |*failure| failure.deinit(),
                .unsupported_request, .signatures_rejected => |text| allocator.free(text),
                .invalid_request, .session_mismatch, .invalid_membership => {},
            }
            self.* = undefined;
        }
    };

    pub fn deinit(self: *FlushFailure, allocator: std.mem.Allocator) void {
        allocator.free(self.request_id);
        self.reason.deinit(allocator);
        self.* = undefined;
    }
};

pub const FlushOutcome = union(enum) {
    /// Number of outgoing crypto requests sent and acknowledged via `markRequestAsSent`.
    flushed: usize,
    failed: FlushFailure,

    pub fn deinit(self: *FlushOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .flushed => {},
            .failed => |*failure| failure.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const SendFailure = union(enum) {
    invalid_request,
    /// `session.user_id` or `session.device_id` does not match the open `Machine`.
    session_mismatch,
    /// The server returned an empty joined-member list or omitted the sender.
    invalid_membership,
    http: endpoints.Failure,
    flush: FlushFailure,

    pub fn deinit(self: *SendFailure, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .invalid_request, .session_mismatch, .invalid_membership => {},
            .http => |*failure| failure.deinit(),
            .flush => |*failure| failure.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const SendOutcome = union(enum) {
    /// Owned event ID validated with `matrix.EventId.parse`.
    sent: []u8,
    failed: SendFailure,

    pub fn deinit(self: *SendOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .sent => |event_id| allocator.free(event_id),
            .failed => |*reason| reason.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const DecryptedRoomEvent = struct {
    /// Owns the raw JSON returned by `Machine.decryptRoomEvent`.
    json: []u8,
    /// Parsed tree borrowing `json`.
    doc: std.json.Parsed(std.json.Value),
    /// Decrypted event object (borrows `doc`).
    event: std.json.Value,
    /// Sender device/verification metadata object (borrows `doc`).
    encryption_info: std.json.Value,

    pub fn deinit(self: *DecryptedRoomEvent, allocator: std.mem.Allocator) void {
        self.doc.deinit();
        allocator.free(self.json);
        self.* = undefined;
    }
};

pub const ProcessSyncError = error{ Canceled, OutOfMemory } || Machine.Error;
pub const FlushError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory } || Machine.Error;
pub const SendError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory } || Machine.Error;
pub const StateError = error{ Canceled, OutOfMemory } || Machine.Error;
pub const DecryptError = error{OutOfMemory} || Machine.Error;

pub const OutgoingRequest = struct {
    id: []const u8,
    kind: []const u8,
    body: std.json.Value,
    event_type: ?[]const u8 = null,
    room_id: ?[]const u8 = null,
    version: ?[]const u8 = null,
};

/// Borrows `machine`; caller owns its lifetime and shutdown.
pub fn init(machine: *Machine) Client {
    return .{ .machine = machine };
}

/// Extracts `to_device`, `device_lists.changed`, `device_lists.left`,
/// `device_one_time_keys_count`, and `device_unused_fallback_key_types` from `batch`
/// and passes them to `Machine.receiveSyncChanges`.
/// Call this before persisting the sync checkpoint so to-device events are processed first.
/// Returns owned JSON preserving M7.1 provenance tags (`decrypted`, `unable_to_decrypt`,
/// `plain_text`, `invalid`).
pub fn processSyncChanges(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    batch: *const matrix.sync.Batch,
) ProcessSyncError![]u8 {
    self.acquire(io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => unreachable,
    };
    defer self.release(io);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const to_device_json = try encodeRawEvents(a, batch.to_device.events);
    const changed_json = try encodeJsonStrings(a, batch.device_lists.changed);
    const left_json = try encodeJsonStrings(a, batch.device_lists.left);
    const otks_json = try encodeOtkCounts(a, &batch.device_one_time_keys_count);
    const fallback_json = if (batch.device_unused_fallback_key_types) |types|
        try encodeJsonStrings(a, types)
    else
        "null";

    return self.machine.receiveSyncChanges(allocator, .{
        .to_device_json = to_device_json,
        .changed_users_json = changed_json,
        .left_users_json = left_json,
        .otks_counts_json = otks_json,
        .fallback_key_types_json = fallback_json,
    });
}

/// Dispatches all pending requests returned by `Machine.outgoingRequests`.
/// Validates that `session` matches the open `Machine`'s user ID and device ID before any network I/O.
/// A request is acknowledged via `markRequestAsSent` only after a valid HTTP 200 JSON object response.
/// Failed requests remain pending in the machine for retry after caller action (e.g. token refresh).
/// Room messages (in-room verification) go out encrypted unless the server confirms that the room
/// is not encrypted.
/// Unsupported request kinds return `.failed` with `.unsupported_request` without acknowledging.
pub fn flushOutgoingRequests(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: RequestOptions,
) FlushError!FlushOutcome {
    const deadline = options.timeout.toDeadline(io);
    if (try self.begin(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    return self.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, options.max_body_bytes, .send);
}

/// Sends a request array from `setDeviceTrust`, `setUserTrust`, `requestVerification`,
/// `verificationAction` or a `Machine` function, like `flushOutgoingRequests`. The machine hands
/// such requests out once, so keep `requests_json` and repeat this call until it returns
/// `.flushed`. Transaction IDs make repeated sends idempotent.
pub fn sendRequests(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    requests_json: []const u8,
    options: RequestOptions,
) FlushError!FlushOutcome {
    const deadline = options.timeout.toDeadline(io);
    if (try self.begin(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    var sent_count: usize = 0;
    if (try self.dispatchRequestListWithCount(io, allocator, http, session, requests_json, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    }, .send, &sent_count)) |failure| return .{ .failed = failure };
    return .{ .flushed = sent_count };
}

/// Encrypts and sends an `m.room.message` (`msgtype: m.text`) event without ever falling back to plaintext.
///
/// Retrying with the same `txn_id` re-runs room encryption lookup, membership lookup, key
/// requests, and re-encrypts the payload; Matrix deduplicates the final PUT by
/// `(device, path, txn_id)` only if the prior PUT reached the server.
pub fn sendEncryptedText(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    room_id: []const u8,
    txn_id: []const u8,
    body: []const u8,
    options: SendOptions,
) SendError!SendOutcome {
    if (!std.unicode.utf8ValidateSlice(body)) return .{ .failed = .invalid_request };
    const content_json = try std.json.Stringify.valueAlloc(allocator, .{
        .msgtype = "m.text",
        .body = body,
    }, .{});
    defer allocator.free(content_json);
    return self.sendEncryptedEvent(io, allocator, http, session, room_id, "m.room.message", txn_id, content_json, options);
}

/// Validates `session` matches the open `Machine`, fetches and enforces the room's
/// `m.room.encryption` state (`m.megolm.v1.aes-sha2` plus rotation settings), fetches
/// current `joined_members` (requiring the sender to be joined), tracks those users,
/// flushes pending key requests, claims missing Olm sessions, shares the Megolm room key
/// with the room's encryption settings, encrypts `content_json`, and sends `m.room.encrypted`
/// using `txn_id`. Never falls back to plaintext.
///
/// The total deadline is captured before waiting to acquire the client lock and checked between phases.
/// Synchronous crypto FFI calls cannot be interrupted mid-call.
/// Note: `matrix-sdk-crypto` 0.20.0 enforces a 1-hour floor on `rotation_period_ms`
/// (and clamps `rotation_period_msgs` to `1..=10000`). Tighter settings invalidate the active session.
/// Retrying with the same `txn_id` re-runs the preparation phases and re-encrypts; Matrix
/// deduplicates the final PUT by `(device, path, txn_id)` only if the prior PUT reached the server.
pub fn sendEncryptedEvent(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    room_id: []const u8,
    event_type: []const u8,
    txn_id: []const u8,
    content_json: []const u8,
    options: SendOptions,
) SendError!SendOutcome {
    if (!isValidRoomEvent(room_id, event_type, txn_id)) return .{ .failed = .invalid_request };
    if (!try endpoints.isValidJsonObject(allocator, content_json)) return .{ .failed = .invalid_request };

    const deadline = options.timeout.toDeadline(io);
    self.acquire(io, deadline) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => return .{ .failed = .{ .http = .{ .transport = .timeout } } },
    };
    defer self.release(io);

    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };
    if (!try self.sessionMatchesMachine(allocator, session)) {
        return .{ .failed = .session_mismatch };
    }

    const locked_options: SendOptions = .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline, .retry = options.retry };
    return switch (try endpoints.roomEncryption(http, allocator, session, room_id, getOptions(locked_options))) {
        .failed => |reason| .{ .failed = .{ .http = reason } },
        .encrypted => |settings| self.sendEncryptedLocked(io, allocator, http, session, room_id, event_type, txn_id, content_json, settings, locked_options),
    };
}

/// Sends an event the backend asked for: encrypted if the room is, as is only after the server
/// confirms that it is not. Requires the lock; `options.timeout` is the deadline.
fn sendRoomEventLocked(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    room_id: []const u8,
    event_type: []const u8,
    txn_id: []const u8,
    content_json: []const u8,
    options: SendOptions,
) SendError!SendOutcome {
    // Checked before encrypting, which would share and advance the room key for nothing.
    if (!isValidRoomEvent(room_id, event_type, txn_id) or !try endpoints.isValidJsonObject(allocator, content_json)) {
        return .{ .failed = .invalid_request };
    }
    switch (try endpoints.roomEncryption(http, allocator, session, room_id, getOptions(options))) {
        .encrypted => |settings| return self.sendEncryptedLocked(io, allocator, http, session, room_id, event_type, txn_id, content_json, settings, options),
        .failed => |reason| if (reason != .not_encrypted) return .{ .failed = .{ .http = reason } },
    }
    return switch (try endpoints.sendRoomEvent(http, allocator, session, room_id, event_type, txn_id, content_json, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    })) {
        .sent => |event_id| .{ .sent = event_id },
        .failed => |reason| .{ .failed = .{ .http = reason } },
    };
}

fn isValidRoomEvent(room_id: []const u8, event_type: []const u8, txn_id: []const u8) bool {
    return endpoints.isValidPathSegment(event_type) and
        matrix.send.isValid(.{ .room_id = room_id, .transaction_id = txn_id, .body = "" });
}

fn getOptions(options: SendOptions) endpoints.GetOptions {
    return .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout, .retry = options.retry };
}

fn sendEncryptedLocked(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    room_id: []const u8,
    event_type: []const u8,
    txn_id: []const u8,
    content_json: []const u8,
    encryption: endpoints.RoomEncryption,
    options: SendOptions,
) SendError!SendOutcome {
    const deadline = options.timeout;
    const http_opts: endpoints.Options = .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    };
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const joined_out = try endpoints.joinedMembers(http, allocator, session, room_id, getOptions(options));
    var members = switch (joined_out) {
        .failed => |reason| return .{ .failed = .{ .http = reason } },
        .joined => |m| m,
    };
    defer members.deinit(allocator);
    if (!containsString(members.user_ids, session.user_id)) {
        return .{ .failed = .invalid_membership };
    }
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const users_json = try std.json.Stringify.valueAlloc(allocator, members.user_ids, .{});
    defer allocator.free(users_json);

    try self.machine.updateTrackedUsers(users_json);

    // Queued room messages wait for the next flush: sending one here could recurse.
    const flush_out = try self.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, options.max_body_bytes, .skip);
    switch (flush_out) {
        .flushed => {},
        .failed => |failure| return .{ .failed = .{ .flush = failure } },
    }
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const missing_json = try self.machine.getMissingSessions(allocator, users_json);
    defer allocator.free(missing_json);
    if (try self.dispatchRequestList(io, allocator, http, session, missing_json, http_opts)) |failure| {
        return .{ .failed = .{ .flush = failure } };
    }
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const share_json = try self.machine.shareRoomKeyWithSettings(allocator, room_id, users_json, .{
        .rotation_period_ms = encryption.rotation_period_ms,
        .rotation_period_msgs = encryption.rotation_period_msgs,
    });
    defer allocator.free(share_json);
    if (try self.dispatchRequestList(io, allocator, http, session, share_json, http_opts)) |failure| {
        return .{ .failed = .{ .flush = failure } };
    }
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const encrypted_json = try self.machine.encryptRoomEvent(allocator, room_id, event_type, content_json);
    defer allocator.free(encrypted_json);
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const send_out = try endpoints.sendEncryptedEvent(http, allocator, session, room_id, txn_id, encrypted_json, http_opts);
    return switch (send_out) {
        .sent => |event_id| .{ .sent = event_id },
        .failed => |reason| .{ .failed = .{ .http = reason } },
    };
}

/// Forwards an `m.room.encrypted` `RawEvent` to `Machine.decryptRoomEvent` and parses
/// the decrypted `event` and `encryption_info` objects.
/// Caller must not invoke concurrently with other operations on the same `Client`.
pub fn decryptRoomEvent(
    self: *Client,
    allocator: std.mem.Allocator,
    room_id: []const u8,
    raw_event: matrix.sync.RawEvent,
) DecryptError!DecryptedRoomEvent {
    const json_bytes = try self.machine.decryptRoomEvent(allocator, room_id, raw_event.bytes);
    errdefer allocator.free(json_bytes);

    const doc = matrix.parseJson(allocator, json_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidBackendOutput,
    };
    errdefer doc.deinit();

    if (doc.value != .object) return error.InvalidBackendOutput;
    const event = doc.value.object.get("event") orelse return error.InvalidBackendOutput;
    const encryption_info = doc.value.object.get("encryption_info") orelse return error.InvalidBackendOutput;
    if (event != .object or encryption_info != .object) return error.InvalidBackendOutput;

    return .{
        .json = json_bytes,
        .doc = doc,
        .event = event,
        .encryption_info = encryption_info,
    };
}

/// Flushes outgoing requests, then uploads this account's cross-signing identity and its signature
/// of this device. Creates the identity if the account has none, and otherwise uploads the current
/// one again, so the call is safe to repeat.
///
/// Returns `error.InvalidState` if another device created the identity and this device lacks its
/// private keys: verify this device from the other one, or pass `reset`. New private keys are
/// stored, and replace the current ones, only after the server accepts the new identity. The
/// machine holds them in memory until then: if it is closed after a failed upload that did reach
/// the server, the identity needs a `reset`.
pub fn bootstrapCrossSigning(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: verification.BootstrapOptions,
) FlushError!verification.BootstrapOutcome {
    if (options.auth) |auth| if (!auth.isValid()) return .{ .failed = .{
        .sent_count = 0,
        .request_id = try allocator.dupe(u8, ""),
        .kind = .signing_keys_upload,
        .reason = .invalid_request,
    } };
    const deadline = options.timeout.toDeadline(io);
    if (try self.begin(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);

    const users = try std.json.Stringify.valueAlloc(allocator, &[_][]const u8{session.user_id}, .{});
    defer allocator.free(users);
    try self.machine.updateTrackedUsers(users);
    switch (try self.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, options.max_body_bytes, .skip)) {
        .flushed => {},
        .failed => |failure| return .{ .failed = failure },
    }

    const http_options: endpoints.Options = .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline };

    // Reveals an identity that another device created since the last key query.
    const query = try self.machine.queryKeys(allocator, users);
    defer allocator.free(query);
    if (try self.dispatchRequestList(io, allocator, http, session, query, http_options)) |failure| return .{ .failed = failure };
    if (isDeadlineExpired(io, deadline)) return .{ .failed = try timeoutFlushFailure(allocator, 0) };

    const uploads = try self.machine.prepareCrossSigning(allocator, options.reset);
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
    try self.machine.markRequestAsSent(signing.id, .signing_keys_upload, "{}");

    // A new identity yields its signature only once it is committed.
    const committed = if (uploads.value.signature_upload == null) try self.machine.prepareCrossSigning(allocator, false) else null;
    defer if (committed) |parsed| parsed.deinit();
    const signature = (if (committed) |parsed| parsed.value else uploads.value).signature_upload orelse return error.InvalidBackendOutput;
    var sent_count: usize = 0;
    if (try self.dispatchRequest(io, allocator, http, session, signature, http_options, &sent_count)) |failure| {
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
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    user_id: []const u8,
    room_id: []const u8,
    txn_id: []const u8,
    options: SendOptions,
) SendError!SendOutcome {
    if (!isValidRoomEvent(room_id, "m.room.message", txn_id)) return .{ .failed = .invalid_request };
    const deadline = options.timeout.toDeadline(io);
    if (try self.begin(io, allocator, session, deadline)) |failure| return .{ .failed = .{ .flush = failure } };
    defer self.release(io);

    const content_json = try self.machine.roomVerificationContent(allocator, user_id);
    defer allocator.free(content_json);
    var outcome = try self.sendRoomEventLocked(io, allocator, http, session, room_id, "m.room.message", txn_id, content_json, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .retry = options.retry,
    });
    errdefer outcome.deinit(allocator);
    if (outcome == .sent) try self.machine.requestRoomVerification(user_id, room_id, outcome.sent);
    return outcome;
}

/// Which private cross-signing keys this device holds. This and the functions below are the
/// `Machine` functions of the same name, serialized with the other operations of this client.
pub fn crossSigningStatus(self: *Client, io: std.Io) (Machine.Error || error{Canceled})!verification.CrossSigningStatus {
    try self.lock(io);
    defer self.release(io);
    return self.machine.crossSigningStatus();
}

pub fn userIdentity(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8) StateError!std.json.Parsed(?verification.UserIdentity) {
    try self.lock(io);
    defer self.release(io);
    return self.machine.userIdentity(allocator, user_id);
}

pub fn userDevices(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8) StateError!std.json.Parsed([]const verification.Device) {
    try self.lock(io);
    defer self.release(io);
    return self.machine.userDevices(allocator, user_id);
}

/// Returns `requests_json` for `sendRequests`.
pub fn setDeviceTrust(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, device_id: []const u8, trust: verification.LocalTrust) StateError![]u8 {
    try self.lock(io);
    defer self.release(io);
    return self.machine.setDeviceTrust(allocator, user_id, device_id, trust);
}

/// Returns `requests_json` for `sendRequests`.
pub fn setUserTrust(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, trust: verification.UserTrust) StateError![]u8 {
    try self.lock(io);
    defer self.release(io);
    return self.machine.setUserTrust(allocator, user_id, trust);
}

/// Send `requests_json` of the result with `sendRequests`.
pub fn requestVerification(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, device_id: ?[]const u8) StateError!verification.Request {
    try self.lock(io);
    defer self.release(io);
    return self.machine.requestVerification(allocator, user_id, device_id);
}

pub fn receiveRoomVerificationEvent(self: *Client, io: std.Io, room_id: []const u8, event_json: []const u8) (Machine.Error || error{Canceled})!void {
    try self.lock(io);
    defer self.release(io);
    return self.machine.receiveRoomVerificationEvent(room_id, event_json);
}

pub fn verificationState(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8) StateError!std.json.Parsed(?verification.State) {
    try self.lock(io);
    defer self.release(io);
    return self.machine.verificationState(allocator, user_id, flow_id);
}

/// Returns `requests_json` for `sendRequests`.
pub fn verificationAction(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8, action: verification.Action) StateError![]u8 {
    try self.lock(io);
    defer self.release(io);
    return self.machine.verificationAction(allocator, user_id, flow_id, action);
}

fn lock(self: *Client, io: std.Io) error{Canceled}!void {
    self.acquire(io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => unreachable,
    };
}

/// Takes the lock for a network operation. Returns null with the lock held, or the failure
/// without it.
fn begin(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
) (error{ Canceled, OutOfMemory } || Machine.Error)!?FlushFailure {
    self.acquire(io, deadline) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => return try timeoutFlushFailure(allocator, 0),
    };
    var keep = false;
    defer if (!keep) self.release(io);
    if (isDeadlineExpired(io, deadline)) return try timeoutFlushFailure(allocator, 0);
    if (!try self.sessionMatchesMachine(allocator, session)) return .{
        .sent_count = 0,
        .request_id = try allocator.dupe(u8, ""),
        .kind = null,
        .reason = .session_mismatch,
    };
    keep = true;
    return null;
}

fn acquire(self: *Client, io: std.Io, deadline: std.Io.Timeout) (std.Io.Cancelable || std.Io.Timeout.Error)!void {
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);
    while (self.busy) {
        try self.cond.waitTimeout(io, &self.mutex, deadline);
    }
    self.busy = true;
}

fn release(self: *Client, io: std.Io) void {
    self.mutex.lockUncancelable(io);
    self.busy = false;
    self.cond.signal(io);
    self.mutex.unlock(io);
}

fn sessionMatchesMachine(self: *Client, allocator: std.mem.Allocator, session: *const matrix.auth.Session) (Machine.Error || std.mem.Allocator.Error)!bool {
    const device_id = session.device_id orelse return false;
    const acct = try self.machine.account(allocator);
    defer acct.deinit(allocator);
    return std.mem.eql(u8, session.user_id, acct.user_id) and std.mem.eql(u8, device_id, acct.device_id);
}

fn isDeadlineExpired(io: std.Io, deadline: std.Io.Timeout) bool {
    const remaining = deadline.toDurationFromNow(io) orelse return false;
    return remaining.raw.nanoseconds <= 0;
}

fn timeoutFlushFailure(allocator: std.mem.Allocator, sent_count: usize) std.mem.Allocator.Error!FlushFailure {
    return .{
        .sent_count = sent_count,
        .request_id = try allocator.dupe(u8, ""),
        .kind = null,
        .reason = .{ .http = .{ .transport = .timeout } },
    };
}

fn containsString(haystack: []const []u8, needle: []const u8) bool {
    for (haystack) |item| {
        if (std.mem.eql(u8, item, needle)) return true;
    }
    return false;
}

const RoomMessages = enum { send, skip, only };

/// Requires the lock.
fn flushOutgoingRequestsLocked(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
    max_body_bytes: usize,
    room_messages: RoomMessages,
) FlushError!FlushOutcome {
    const requests_json = try self.machine.outgoingRequests(allocator);
    defer allocator.free(requests_json);

    const http_opts: endpoints.Options = .{ .max_body_bytes = max_body_bytes, .timeout = deadline };
    // Encrypting a room message flushes everything else that is pending, so send that first: this
    // list would otherwise repeat it.
    const passes: []const RoomMessages = if (room_messages == .send) &.{ .skip, .only } else &.{room_messages};
    var sent_count: usize = 0;
    for (passes) |pass| {
        if (try self.dispatchRequestListWithCount(io, allocator, http, session, requests_json, http_opts, pass, &sent_count)) |failure| {
            return .{ .failed = failure };
        }
    }
    return .{ .flushed = sent_count };
}

fn dispatchRequestList(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    requests_json: []const u8,
    http_opts: endpoints.Options,
) FlushError!?FlushFailure {
    var sent_count: usize = 0;
    return self.dispatchRequestListWithCount(io, allocator, http, session, requests_json, http_opts, .skip, &sent_count);
}

fn dispatchRequestListWithCount(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    requests_json: []const u8,
    http_opts: endpoints.Options,
    room_messages: RoomMessages,
    sent_count: *usize,
) FlushError!?FlushFailure {
    const parsed = std.json.parseFromSlice([]const OutgoingRequest, allocator, requests_json, .{
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidBackendOutput,
    };
    defer parsed.deinit();

    for (parsed.value) |req| {
        const is_room_message = std.mem.eql(u8, req.kind, @tagName(Machine.RequestKind.room_message));
        if (room_messages == if (is_room_message) RoomMessages.skip else RoomMessages.only) continue;
        if (try self.dispatchRequest(io, allocator, http, session, req, http_opts, sent_count)) |failure| return failure;
    }
    return null;
}

/// Sends one request and acknowledges it. Requires the lock; `http_opts.timeout` is the deadline.
fn dispatchRequest(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    req: OutgoingRequest,
    http_opts: endpoints.Options,
    sent_count: *usize,
) FlushError!?FlushFailure {
    if (isDeadlineExpired(io, http_opts.timeout)) return try timeoutFlushFailure(allocator, sent_count.*);

    const request_id = try allocator.dupe(u8, req.id);
    var failed = false;
    defer if (!failed) allocator.free(request_id);
    var failure: FlushFailure = .{
        .sent_count = sent_count.*,
        .request_id = request_id,
        .kind = std.meta.stringToEnum(Machine.RequestKind, req.kind),
        .reason = .invalid_request,
    };
    const kind = failure.kind orelse {
        failure.reason = .{ .unsupported_request = try allocator.dupe(u8, req.kind) };
        failed = true;
        return failure;
    };
    if (!endpoints.isValidPathSegment(req.id)) {
        failed = true;
        return failure;
    }

    const body_json = try std.json.Stringify.valueAlloc(allocator, req.body, .{});
    defer allocator.free(body_json);

    var outcome: endpoints.JsonOutcome = switch (kind) {
        .keys_upload => try endpoints.uploadKeys(http, allocator, session, body_json, http_opts),
        .keys_query => try endpoints.queryKeys(http, allocator, session, body_json, http_opts),
        .keys_claim => try endpoints.claimKeys(http, allocator, session, body_json, http_opts),
        .signature_upload => try endpoints.uploadSignatures(http, allocator, session, body_json, http_opts),
        .to_device => blk: {
            const event_type = req.event_type orelse {
                failed = true;
                return failure;
            };
            break :blk try endpoints.sendToDevice(http, allocator, session, event_type, req.id, body_json, http_opts);
        },
        .room_message => blk: {
            const event_type = req.event_type orelse "";
            const room_id = req.room_id orelse "";
            const sent = try self.sendRoomEventLocked(io, allocator, http, session, room_id, event_type, req.id, body_json, .{
                .max_body_bytes = http_opts.max_body_bytes,
                .timeout = http_opts.timeout,
            });
            switch (sent) {
                .sent => |event_id| {
                    defer allocator.free(event_id);
                    break :blk .{ .ok = try std.json.Stringify.valueAlloc(allocator, .{ .event_id = event_id }, .{}) };
                },
                .failed => |reason| switch (reason) {
                    .http => |http_failure| break :blk .{ .failed = http_failure },
                    // A key request needed to encrypt this message failed.
                    .flush => |prerequisite| {
                        var owned = prerequisite;
                        owned.sent_count = sent_count.*;
                        return owned;
                    },
                    .invalid_request, .session_mismatch, .invalid_membership => {
                        if (reason == .invalid_membership) failure.reason = .invalid_membership;
                        failed = true;
                        return failure;
                    },
                },
            }
        },
        .keys_backup, .signing_keys_upload => {
            failure.reason = .{ .unsupported_request = try allocator.dupe(u8, req.kind) };
            failed = true;
            return failure;
        },
    };
    defer outcome.deinit(allocator);

    const response_json = switch (outcome) {
        .ok => |body| body,
        .failed => |reason| {
            failure.reason = .{ .http = reason };
            failed = true;
            outcome = .{ .ok = &.{} }; // Ownership moved to returned failure.
            return failure;
        },
    };
    const rejected = kind == .signature_upload and try endpoints.hasSignatureFailures(allocator, response_json);
    try self.machine.markRequestAsSent(req.id, kind, response_json);
    sent_count.* += 1;
    if (!rejected) return null;
    failure.sent_count = sent_count.*;
    failure.reason = .{ .signatures_rejected = response_json };
    failed = true;
    outcome = .{ .ok = &.{} }; // Ownership moved to returned failure.
    return failure;
}

fn encodeRawEvents(allocator: std.mem.Allocator, events: []const matrix.sync.RawEvent) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeRawEvents(&out.writer, events) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeRawEvents(w: *std.Io.Writer, events: []const matrix.sync.RawEvent) std.Io.Writer.Error!void {
    try w.writeByte('[');
    for (events, 0..) |ev, i| {
        if (i > 0) try w.writeByte(',');
        try w.writeAll(ev.bytes);
    }
    try w.writeByte(']');
}

fn encodeJsonStrings(allocator: std.mem.Allocator, values: anytype) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeJsonStrings(&out.writer, values) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeJsonStrings(w: *std.Io.Writer, values: anytype) std.Io.Writer.Error!void {
    try w.writeByte('[');
    for (values, 0..) |item, i| {
        if (i > 0) try w.writeByte(',');
        try std.json.Stringify.encodeJsonString(item.bytes, .{}, w);
    }
    try w.writeByte(']');
}

fn encodeOtkCounts(allocator: std.mem.Allocator, counts: anytype) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeOtkCounts(&out.writer, counts) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeOtkCounts(w: *std.Io.Writer, counts: anytype) std.Io.Writer.Error!void {
    try w.writeByte('{');
    var it = counts.map.iterator();
    var first = true;
    while (it.next()) |entry| {
        if (!first) try w.writeByte(',');
        first = false;
        try std.json.Stringify.encodeJsonString(entry.key_ptr.*, .{}, w);
        try w.print(":{d}", .{entry.value_ptr.value});
    }
    try w.writeByte('}');
}
