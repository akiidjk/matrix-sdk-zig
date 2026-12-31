//! Caller-driven E2EE session driver built on `matrix_crypto.Machine`,
//! `matrix.HttpClient`, and `matrix.auth.Session`.
//! No SDK threads or callbacks. Operations taking `io` are serialized per `Client` with a bounded
//! condition-guarded lock. Synchronous C ABI calls into the crypto backend cannot be interrupted
//! mid-call.
//!
//! The machine hands out the requests of trust changes and verification only once. The client queues
//! them in memory until `flushOutgoingRequests` or `sendQueuedRequests` sends them.
const std = @import("std");
const Client = @This();
const matrix = @import("matrix");
const Machine = @import("Machine.zig").Machine;
const endpoints = @import("endpoints.zig");
const verification = @import("verification.zig");
const backup = @import("backup.zig");
const Outbox = @import("Outbox.zig");

/// For the queue only.
allocator: std.mem.Allocator,
machine: *Machine,
queue: std.ArrayList(QueuedRequests) = .empty,
mutex: std.Io.Mutex = .init,
cond: std.Io.Condition = .init,
busy: bool = false,

const QueuedRequests = struct {
    /// Request array, owned. Can contain the secret of a scanned QR code.
    json: []u8,
    /// Index of the first request that is still to be sent.
    next: usize = 0,
};

/// A message-like event. Slices are borrowed for the duration of the call.
pub const RoomEvent = struct {
    room_id: []const u8,
    event_type: []const u8,
    /// As in `matrix.send.TextMessage`.
    transaction_id: []const u8,
    /// A JSON object.
    content_json: []const u8,
    /// Makes the event sticky, which the server sees. Positive. See `matrix.sticky`.
    sticky_duration_ms: ?u64 = null,
};

/// Slices are borrowed for the duration of the call.
pub const RoomVerificationRequest = struct {
    /// The user to verify.
    user_id: []const u8,
    room_id: []const u8,
    /// As in `matrix.send.TextMessage`.
    transaction_id: []const u8,
};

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
    sent: matrix.send.Sent,
    failed: SendFailure,

    pub fn deinit(self: *SendOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .sent => |sent| allocator.free(sent.event_id),
            .failed => |*reason| reason.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const PrepareOutcome = union(enum) {
    /// The content of an `m.room.encrypted` event, as a JSON object.
    content_json: []u8,
    failed: SendFailure,

    pub fn deinit(self: *PrepareOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .content_json => |bytes| allocator.free(bytes),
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
    /// Check it before trusting the sender: decryption does not require a verified device.
    sender_trust: verification.SenderTrust,
    /// Details of the backend about the sender's device (borrows `doc`). Its fields are not part of
    /// the stable API.
    encryption_info: std.json.Value,

    pub fn deinit(self: *DecryptedRoomEvent, allocator: std.mem.Allocator) void {
        self.doc.deinit();
        allocator.free(self.json);
        self.* = undefined;
    }
};

const max_to_device_events = 65_536;

pub const ProcessSyncError = error{ Canceled, OutOfMemory } || Machine.Error;
pub const FlushError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory } || Machine.Error;
pub const SendError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory } || Machine.Error;
pub const StateError = error{ Canceled, OutOfMemory } || Machine.Error;

pub const OutgoingRequest = struct {
    id: []const u8,
    kind: []const u8,
    body: std.json.Value,
    event_type: ?[]const u8 = null,
    room_id: ?[]const u8 = null,
    version: ?[]const u8 = null,
};

/// Borrows `machine`; caller owns its lifetime and shutdown. `allocator` holds the queued requests.
pub fn init(allocator: std.mem.Allocator, machine: *Machine) Client {
    return .{ .allocator = allocator, .machine = machine };
}

/// Drops the queued requests and zeroes them. Does not close the machine.
pub fn deinit(self: *Client) void {
    for (self.queue.items) |requests| backup.freeSecret(self.allocator, requests.json);
    self.queue.deinit(self.allocator);
    self.* = undefined;
}

/// Extracts `to_device`, `device_lists.changed`, `device_lists.left`,
/// `device_one_time_keys_count`, and `device_unused_fallback_key_types` from `batch`
/// and passes them to `Machine.receiveSyncChanges`.
/// Call this before persisting the sync checkpoint so to-device events are processed first.
/// Returns owned JSON preserving M7.1 provenance tags (`decrypted`, `unable_to_decrypt`,
/// `plain_text`, `invalid`).
/// Fails with `InvalidArgument` for more than 65,536 to-device events or 16 MiB of them. Matrix
/// recommends that a server sends at most 100 at a time.
pub fn processSyncChanges(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    batch: *const matrix.sync.Batch,
) ProcessSyncError![]u8 {
    // The backend needs far more memory and time for an event than a hostile server needs to send
    // it, and a failed allocation there aborts the process.
    if (batch.to_device.events.len > max_to_device_events) return error.InvalidArgument;
    self.acquire(io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => unreachable,
    };
    defer self.release(io);

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const to_device_json = try encodeRawEvents(a, batch.to_device.events);
    const changed_json = try std.json.Stringify.valueAlloc(a, batch.device_lists.changed, .{});
    const left_json = try std.json.Stringify.valueAlloc(a, batch.device_lists.left, .{});
    const otks_json = try std.json.Stringify.valueAlloc(a, batch.device_one_time_keys_count, .{});
    const fallback_json = try std.json.Stringify.valueAlloc(a, batch.device_unused_fallback_key_types, .{});

    return self.machine.receiveSyncChanges(allocator, .{
        .to_device_json = to_device_json,
        .changed_users_json = changed_json,
        .left_users_json = left_json,
        .otks_counts_json = otks_json,
        .fallback_key_types_json = fallback_json,
    });
}

/// Marks every tracked user dirty so the next key flush re-queries their devices.
/// Call this when an MSC4186 Sliding Sync connection resets (`SlidingUpdate.connection_reset`),
/// because the server omits historical device-list deltas on a fresh connection.
pub fn markAllTrackedUsersAsDirty(self: *Client, io: std.Io) (Machine.Error || error{Canceled})!void {
    self.acquire(io, .none) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => unreachable,
    };
    defer self.release(io);
    try self.machine.markAllTrackedUsersAsDirty();
}

/// Sends the queued requests as `sendQueuedRequests` does, and then all pending requests returned by
/// `Machine.outgoingRequests`.
/// Validates that `session` matches the open `Machine`'s user ID and device ID before any network I/O.
/// A request is acknowledged via `markRequestAsSent` only after a valid HTTP 200 JSON object response.
/// A failed request of the machine remains pending there for retry after caller action (e.g. token refresh).
/// Room messages (in-room verification) go out encrypted unless the server confirms that the room
/// is not encrypted.
/// An enabled backup uploads up to 100 room keys last: see `backUpRoomKeys`. If that request fails
/// (`.kind` is `.keys_backup`), every other request was sent. With `M_WRONG_ROOM_KEYS_VERSION` or
/// `M_NOT_FOUND`, another client replaced or deleted the backup: use `recover` or `disableBackup`.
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
    var sent_count: usize = 0;
    if (try self.sendQueuedLocked(io, allocator, http, session, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    }, &sent_count)) |failure| return .{ .failed = failure };
    var outcome = try self.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, options.max_body_bytes, std.enums.values(Pass));
    switch (outcome) {
        .flushed => |*count| count.* += sent_count,
        .failed => |*failure| failure.sent_count += sent_count,
    }
    return outcome;
}

/// Queues a request array that a `Machine` function returned, such as `Machine.queryKeys`. The
/// functions of this client queue theirs themselves. Copies `requests_json`, and zeroes the copy after use.
pub fn queueRequests(self: *Client, io: std.Io, requests_json: []const u8) StateError!void {
    // A malformed entry would block the queue.
    var zeroing: matrix.ZeroingAllocator = .{ .child = self.allocator };
    (try parseRequests(zeroing.allocator(), requests_json)).deinit();
    try self.lock(io);
    defer self.release(io);
    try self.queue.ensureUnusedCapacity(self.allocator, 1);
    self.queue.appendAssumeCapacity(.{ .json = try self.allocator.dupe(u8, requests_json) });
}

/// Sends the queued requests in order, without those of `Machine.outgoingRequests`.
///
/// After a failure, the request stays queued if a later call can succeed: after a transport error,
/// 429, 5xx or 401, an unusable response, or an unusable session. A request that the server or local
/// validation refuses for good is dropped, so that it does not block the others: call again to send
/// the rest. Transaction IDs make repeated sends idempotent.
pub fn sendQueuedRequests(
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
    var sent_count: usize = 0;
    if (try self.sendQueuedLocked(io, allocator, http, session, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    }, &sent_count)) |failure| return .{ .failed = failure };
    return .{ .flushed = sent_count };
}

/// Requires the lock; `http_opts.timeout` is the deadline.
fn sendQueuedLocked(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    http_opts: endpoints.Options,
    sent_count: *usize,
) FlushError!?FlushFailure {
    while (self.queue.items.len != 0) {
        const entry = &self.queue.items[0];
        var zeroing: matrix.ZeroingAllocator = .{ .child = allocator };
        const parsed = try parseRequests(zeroing.allocator(), entry.json);
        defer parsed.deinit();
        while (entry.next < parsed.value.len) {
            const request = parsed.value[entry.next];
            if (try self.dispatchRequest(io, allocator, http, session, request, http_opts, sent_count)) |failure| {
                // Another ID belongs to a key request that this one needed first.
                if (isFinal(failure.reason) and std.mem.eql(u8, failure.request_id, request.id)) entry.next += 1;
                return failure;
            }
            entry.next += 1;
        }
        backup.freeSecret(self.allocator, entry.json);
        _ = self.queue.orderedRemove(0);
    }
    return null;
}

/// Whether repeating the same request, even with a new session, cannot help.
fn isFinal(reason: FlushFailure.Reason) bool {
    return switch (reason) {
        .invalid_request, .unsupported_request, .invalid_membership, .signatures_rejected => true,
        .session_mismatch => false,
        .http => |failure| switch (failure) {
            .invalid_base_url, .insecure_base_url, .invalid_access_token => false,
            .matrix_error => |err| err.value.status != 401 and Outbox.classifyEndpointFailure(failure) == .terminal,
            .http_status => |status| status.status != 401 and Outbox.classifyEndpointFailure(failure) == .terminal,
            else => Outbox.classifyEndpointFailure(failure) == .terminal,
        },
    };
}

/// Encrypts and sends an `m.text`, `m.notice` or `m.emote` message with the contract of
/// `sendEncryptedEvent`. Validates `message` before taking the lock or connecting.
pub fn sendEncryptedText(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    message: matrix.send.TextMessage,
    options: SendOptions,
) SendError!SendOutcome {
    if (!matrix.send.isValid(message)) return .{ .failed = .invalid_request };
    const content_json = try Outbox.encodeMessageContent(allocator, message);
    defer allocator.free(content_json);
    return self.sendValidEvent(io, allocator, http, session, .{
        .room_id = message.room_id,
        .event_type = "m.room.message",
        .transaction_id = message.transaction_id,
        .content_json = content_json,
    }, options);
}

/// Encrypts and sends a media message (`m.image`, `m.file`, `m.audio` or `m.video`) with the contract
/// of `sendEncryptedEvent`.
///
/// Returns `.invalid_request` before taking the lock or connecting unless the content is valid and refers
/// only to encrypted media, uploaded with `matrix.media.uploadEncrypted`. A plain `url` or `thumbnail_url`
/// would leave the media readable by the homeserver.
/// Wipes the serialized content, which holds the attachment keys, before freeing it.
pub fn sendEncryptedMedia(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    message: matrix.send.MediaMessage,
    options: SendOptions,
) SendError!SendOutcome {
    // `validate`, called by `toJsonAlloc`, refuses a plain thumbnail of encrypted media.
    if (message.content.source != .encrypted or !isValidRoomEvent(.{ .room_id = message.room_id, .event_type = "m.room.message", .transaction_id = message.transaction_id, .content_json = "" })) {
        return .{ .failed = .invalid_request };
    }
    const content_json = matrix.media_events.toJsonAlloc(allocator, message.content) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidMediaEvent => return .{ .failed = .invalid_request },
    };
    defer {
        std.crypto.secureZero(u8, content_json);
        allocator.free(content_json);
    }
    // Skips the JSON check of `sendEncryptedEvent`, whose parser would leave copies of the keys in freed memory.
    return self.sendValidEvent(io, allocator, http, session, .{
        .room_id = message.room_id,
        .event_type = "m.room.message",
        .transaction_id = message.transaction_id,
        .content_json = content_json,
    }, options);
}

/// Validates `session` matches the open `Machine`, fetches and enforces the room's
/// `m.room.encryption` state (`m.megolm.v1.aes-sha2` plus rotation settings), fetches
/// current `joined_members` (requiring the sender to be joined), tracks those users,
/// flushes pending key requests, claims missing Olm sessions, shares the Megolm room key
/// with the room's encryption settings, encrypts the content, and sends `m.room.encrypted`
/// using the transaction ID. Never falls back to plaintext. Queued requests wait for the next flush.
///
/// The total deadline is captured before waiting to acquire the client lock and checked between phases.
/// Synchronous crypto FFI calls cannot be interrupted mid-call.
/// Note: `matrix-sdk-crypto` 0.20.0 enforces a 1-hour floor on `rotation_period_ms`
/// (and clamps `rotation_period_msgs` to `1..=10000`). Tighter settings invalidate the active session.
/// Retrying with the same transaction ID re-runs the preparation phases and re-encrypts; Matrix
/// deduplicates the final PUT by device, path and transaction ID only if the prior PUT reached the
/// server.
pub fn sendEncryptedEvent(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    event: RoomEvent,
    options: SendOptions,
) SendError!SendOutcome {
    if (!isValidRoomEvent(event) or !try endpoints.isValidJsonObject(allocator, event.content_json)) return .{ .failed = .invalid_request };
    return self.sendValidEvent(io, allocator, http, session, event, options);
}

/// Encrypts an event exactly as `sendEncryptedEvent` does, including the key requests, but does not send
/// it. Pass the content with the type `m.room.encrypted` to `matrix.delayed_events.schedule`, for example
/// to leave a call after a lost connection. `event.sticky_duration_ms` has no effect here: pass it to
/// `schedule`. Users who join the room afterwards cannot decrypt the event.
///
/// Never returns plaintext. Fails with `not_encrypted` in a room without encryption.
pub fn prepareEncryptedDelayedEvent(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    event: RoomEvent,
    options: SendOptions,
) SendError!PrepareOutcome {
    if (!isValidRoomEvent(event) or !try endpoints.isValidJsonObject(allocator, event.content_json)) return .{ .failed = .invalid_request };
    const deadline = options.timeout.toDeadline(io);
    self.acquire(io, deadline) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => return .{ .failed = .{ .http = .{ .transport = .timeout } } },
    };
    defer self.release(io);
    return self.encryptEvent(io, allocator, http, session, event, .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline, .retry = options.retry });
}

/// `sendEncryptedEvent` without validating the event.
fn sendValidEvent(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    event: RoomEvent,
    options: SendOptions,
) SendError!SendOutcome {
    const deadline = options.timeout.toDeadline(io);
    self.acquire(io, deadline) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => return .{ .failed = .{ .http = .{ .transport = .timeout } } },
    };
    defer self.release(io);

    const locked_options: SendOptions = .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline, .retry = options.retry };
    return putEncrypted(allocator, http, session, event, try self.encryptEvent(io, allocator, http, session, event, locked_options), locked_options);
}

/// Encrypts a validated event. Requires the lock; `options.timeout` is the deadline.
fn encryptEvent(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    event: RoomEvent,
    options: SendOptions,
) SendError!PrepareOutcome {
    if (isDeadlineExpired(io, options.timeout)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };
    if (!try self.sessionMatchesMachine(allocator, session)) {
        return .{ .failed = .session_mismatch };
    }
    return switch (try endpoints.roomEncryption(http, allocator, session, event.room_id, getOptions(options))) {
        .failed => |reason| .{ .failed = .{ .http = reason } },
        .encrypted => |settings| self.encryptLocked(io, allocator, http, session, event, settings, options),
    };
}

/// Sends the result of `encryptEvent` or `encryptLocked`, which it frees.
fn putEncrypted(
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    event: RoomEvent,
    prepared: PrepareOutcome,
    options: SendOptions,
) SendError!SendOutcome {
    const content_json = switch (prepared) {
        .content_json => |bytes| bytes,
        .failed => |reason| return .{ .failed = reason },
    };
    defer allocator.free(content_json);
    return switch (try endpoints.sendStickyRoomEvent(http, allocator, session, event.room_id, "m.room.encrypted", event.transaction_id, content_json, event.sticky_duration_ms, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    })) {
        .sent => |event_id| .{ .sent = .{ .event_id = event_id } },
        .failed => |reason| .{ .failed = .{ .http = reason } },
    };
}

/// Sends an event the backend asked for: encrypted if the room is, as is only after the server
/// confirms that it is not and the store holds no keys of the room. Requires the lock; `options.timeout` is the deadline.
fn sendRoomEventLocked(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    event: RoomEvent,
    options: SendOptions,
) SendError!SendOutcome {
    // Checked before encrypting, which would share and advance the room key for nothing.
    if (!isValidRoomEvent(event) or !try endpoints.isValidJsonObject(allocator, event.content_json)) {
        return .{ .failed = .invalid_request };
    }
    switch (try endpoints.roomEncryption(http, allocator, session, event.room_id, getOptions(options))) {
        .encrypted => |settings| return putEncrypted(allocator, http, session, event, try self.encryptLocked(io, allocator, http, session, event, settings, options), options),
        // Encryption is permanent, so with room keys the answer is wrong.
        .failed => |reason| if (reason != .not_encrypted or try self.machine.hasRoomKeys(event.room_id)) return .{ .failed = .{ .http = reason } },
    }
    return switch (try endpoints.sendRoomEvent(http, allocator, session, event.room_id, event.event_type, event.transaction_id, event.content_json, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    })) {
        .sent => |event_id| .{ .sent = .{ .event_id = event_id } },
        .failed => |reason| .{ .failed = .{ .http = reason } },
    };
}

fn isValidRoomEvent(event: RoomEvent) bool {
    const query: matrix.sticky.Query = .{ .duration_ms = event.sticky_duration_ms };
    return endpoints.isValidPathSegment(event.event_type) and query.isValid() and
        matrix.send.isValid(.{ .room_id = event.room_id, .transaction_id = event.transaction_id, .body = "" });
}

fn getOptions(options: SendOptions) endpoints.GetOptions {
    return .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout, .retry = options.retry };
}

fn encryptLocked(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    event: RoomEvent,
    encryption: endpoints.RoomEncryption,
    options: SendOptions,
) SendError!PrepareOutcome {
    const deadline = options.timeout;
    const http_opts: endpoints.Options = .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    };
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const joined_out = try endpoints.joinedMembers(http, allocator, session, event.room_id, getOptions(options));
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
    const flush_out = try self.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, options.max_body_bytes, &.{.keys});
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

    const share_json = try self.machine.shareRoomKeyWithSettings(allocator, event.room_id, users_json, .{
        .rotation_period_ms = encryption.rotation_period_ms,
        .rotation_period_msgs = encryption.rotation_period_msgs,
    });
    defer allocator.free(share_json);
    if (try self.dispatchRequestList(io, allocator, http, session, share_json, http_opts)) |failure| {
        return .{ .failed = .{ .flush = failure } };
    }
    if (isDeadlineExpired(io, deadline)) return .{ .failed = .{ .http = .{ .transport = .timeout } } };

    const encrypted_json = try self.machine.encryptRoomEvent(allocator, event.room_id, event.event_type, event.content_json);
    if (isDeadlineExpired(io, deadline)) {
        allocator.free(encrypted_json);
        return .{ .failed = .{ .http = .{ .transport = .timeout } } };
    }
    return .{ .content_json = encrypted_json };
}

/// Matrix v1.19 ignores an `m.relates_to` inside the encrypted payload: the homeserver only sees the
/// cleartext one, so the client must agree with it, even when there is none. The backend prefers the
/// payload's.
fn useCleartextRelation(allocator: std.mem.Allocator, arena: std.mem.Allocator, event: std.json.Value, raw_event: []const u8) StateError!void {
    const content = if (event.object.getPtr("content")) |content| switch (content.*) {
        .object => |*object| object,
        else => return,
    } else return;
    const raw = matrix.parseJson(allocator, raw_event) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidBackendOutput,
    };
    defer raw.deinit();
    const cleartext = if (raw.value == .object) if (raw.value.object.get("content")) |value| switch (value) {
        .object => |object| object.get("m.relates_to"),
        else => null,
    } else null else null;
    const relation = cleartext orelse {
        _ = content.orderedRemove("m.relates_to");
        return;
    };
    // Copies the value, because `raw` is freed on return.
    const text = try std.json.Stringify.valueAlloc(allocator, relation, .{});
    defer allocator.free(text);
    const copy = std.json.parseFromSliceLeaky(std.json.Value, arena, text, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidBackendOutput,
    };
    try content.put(arena, "m.relates_to", copy);
}

/// Decrypts an `m.room.encrypted` event of a timeline and reports how far its sender is trusted. The decrypted content's `m.relates_to` is
/// the cleartext one or absent, as the payload's is ignored. `json` still holds the backend's output.
/// Waits for the other operations on this `Client`, including their requests.
pub fn decryptRoomEvent(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    room_id: []const u8,
    raw_event: matrix.sync.RawEvent,
) StateError!DecryptedRoomEvent {
    const json_bytes = blk: {
        try self.lock(io);
        defer self.release(io);
        break :blk try self.machine.decryptRoomEvent(allocator, room_id, raw_event.bytes);
    };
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
    try useCleartextRelation(allocator, doc.arena.allocator(), event, raw_event.bytes);

    return .{
        .json = json_bytes,
        .doc = doc,
        .event = event,
        .sender_trust = .fromEncryptionInfo(encryption_info),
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

    if (try self.refreshOwnKeys(io, allocator, http, session, deadline, options.max_body_bytes)) |failure| return .{ .failed = failure };
    const http_options: endpoints.Options = .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline };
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

/// Uploads our device keys and queries those of our own user, which reveals an identity that another
/// device created since the last key query. Requires the lock.
fn refreshOwnKeys(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
    max_body_bytes: usize,
) FlushError!?FlushFailure {
    const users = try std.json.Stringify.valueAlloc(allocator, &[_][]const u8{session.user_id}, .{});
    defer allocator.free(users);
    try self.machine.updateTrackedUsers(users);
    switch (try self.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, max_body_bytes, &.{.keys})) {
        .flushed => {},
        .failed => |failure| return failure,
    }
    const query = try self.machine.queryKeys(allocator, users);
    defer allocator.free(query);
    return self.dispatchRequestList(io, allocator, http, session, query, .{ .max_body_bytes = max_body_bytes, .timeout = deadline });
}

/// Sends an in-room verification request to another user of `room_id`, encrypted if the room is.
/// The event ID of `.sent` is the flow ID. Repeating the call with the same transaction ID resumes the
/// same flow.
pub fn sendRoomVerificationRequest(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    request: RoomVerificationRequest,
    options: SendOptions,
) SendError!SendOutcome {
    if (!isValidRoomEvent(.{ .room_id = request.room_id, .event_type = "m.room.message", .transaction_id = request.transaction_id, .content_json = "" })) return .{ .failed = .invalid_request };
    const deadline = options.timeout.toDeadline(io);
    if (try self.begin(io, allocator, session, deadline)) |failure| return .{ .failed = .{ .flush = failure } };
    defer self.release(io);

    const content_json = try self.machine.roomVerificationContent(allocator, request.user_id);
    defer allocator.free(content_json);
    var outcome = try self.sendRoomEventLocked(io, allocator, http, session, .{
        .room_id = request.room_id,
        .event_type = "m.room.message",
        .transaction_id = request.transaction_id,
        .content_json = content_json,
    }, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .retry = options.retry,
    });
    errdefer outcome.deinit(allocator);
    if (outcome == .sent) try self.machine.requestRoomVerification(request.user_id, request.room_id, outcome.sent.event_id);
    return outcome;
}

/// Which private cross-signing keys this device holds. This and the functions below call the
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

/// Changes the trust as `Machine.setDeviceTrust` does and queues the resulting requests. After
/// `error.OutOfMemory`, or if the queue is dropped before it is sent, repeat the call.
pub fn setDeviceTrust(self: *Client, io: std.Io, user_id: []const u8, device_id: []const u8, trust: verification.LocalTrust) StateError!void {
    try self.lock(io);
    defer self.release(io);
    try self.queue.ensureUnusedCapacity(self.allocator, 1);
    self.queue.appendAssumeCapacity(.{ .json = try self.machine.setDeviceTrust(self.allocator, user_id, device_id, trust) });
}

/// Changes the trust as `Machine.setUserTrust` does and queues the resulting requests. After
/// `error.OutOfMemory`, or if the queue is dropped before it is sent, repeat the call.
pub fn setUserTrust(self: *Client, io: std.Io, user_id: []const u8, trust: verification.UserTrust) StateError!void {
    try self.lock(io);
    defer self.release(io);
    try self.queue.ensureUnusedCapacity(self.allocator, 1);
    self.queue.appendAssumeCapacity(.{ .json = try self.machine.setUserTrust(self.allocator, user_id, trust) });
}

/// Starts a flow as `Machine.requestVerification` does and queues its request. Returns the flow ID,
/// owned by the caller.
pub fn requestVerification(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, device_id: ?[]const u8) StateError![]u8 {
    try self.lock(io);
    defer self.release(io);
    try self.queue.ensureUnusedCapacity(self.allocator, 1);
    const request = try self.machine.requestVerification(self.allocator, user_id, device_id);
    defer self.allocator.free(request.flow_id);
    errdefer self.allocator.free(request.requests_json);
    const flow_id = try allocator.dupe(u8, request.flow_id);
    self.queue.appendAssumeCapacity(.{ .json = request.requests_json });
    return flow_id;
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

/// Advances a flow as `Machine.verificationAction` does and queues the resulting requests. After
/// `error.OutOfMemory`, the flow can have advanced without its request: cancel it and start again.
pub fn verificationAction(self: *Client, io: std.Io, user_id: []const u8, flow_id: []const u8, action: verification.Action) StateError!void {
    try self.lock(io);
    defer self.release(io);
    try self.queue.ensureUnusedCapacity(self.allocator, 1);
    self.queue.appendAssumeCapacity(.{ .json = try self.machine.verificationAction(self.allocator, user_id, flow_id, action) });
}

/// Applies `Machine.setQrMethods` to the requests that this client sends and accepts from now on.
pub fn setQrMethods(self: *Client, io: std.Io, methods: verification.QrMethods) (Machine.Error || error{Canceled})!void {
    try self.lock(io);
    defer self.release(io);
    return self.machine.setQrMethods(methods);
}

pub fn verificationQrCode(self: *Client, io: std.Io, allocator: std.mem.Allocator, user_id: []const u8, flow_id: []const u8) StateError!verification.QrCode {
    try self.lock(io);
    defer self.release(io);
    return self.machine.verificationQrCode(allocator, user_id, flow_id);
}

/// Scans a code as `Machine.scanVerificationQrCode` does and queues the resulting request, which is a
/// cancellation after `.key_mismatch`. After `error.OutOfMemory`, the flow can have advanced without its
/// request: cancel it and start again.
pub fn scanVerificationQrCode(self: *Client, io: std.Io, user_id: []const u8, flow_id: []const u8, payload: []const u8) StateError!verification.QrScan.Result {
    try self.lock(io);
    defer self.release(io);
    try self.queue.ensureUnusedCapacity(self.allocator, 1);
    const scan = try self.machine.scanVerificationQrCode(self.allocator, user_id, flow_id, payload);
    self.queue.appendAssumeCapacity(.{ .json = scan.requests_json });
    return scan.result;
}

/// Creates a backup version with a new key and enables it on this device. The key is only in the
/// crypto store until `setUpSecretStorage` stores it for recovery. If the answer to the creation is
/// lost, the server keeps an unusable empty version, and the next call returns `.exists`.
pub fn createBackup(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: backup.ReplaceOptions,
) FlushError!backup.CreateOutcome {
    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);

    if (!options.replace) switch (try endpoints.backupVersion(http, allocator, session, null, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .retry = options.retry,
    })) {
        .found => |version| return .{ .exists = version },
        .no_backup => {},
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    };
    const key = try backup.createKey(allocator);
    defer backup.freeSecret(allocator, key);
    const info = try self.machine.backupInfo(allocator, key);
    defer allocator.free(info);
    switch (try endpoints.createBackupVersion(http, allocator, session, info, .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline })) {
        .created => |version| {
            errdefer allocator.free(version);
            try self.machine.enableBackup(info, version, key);
            return .{ .created = version };
        },
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    }
}

/// Fetches the current backup version of the account and checks its signatures.
pub fn serverBackup(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: endpoints.GetOptions,
) FlushError!backup.ServerBackupOutcome {
    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    switch (try endpoints.backupVersion(http, allocator, session, null, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .retry = options.retry,
    })) {
        .found => |version| {
            var owned = version;
            errdefer owned.deinit(allocator);
            const trust = self.machine.verifyBackup(version.info_json) catch |err| switch (err) {
                error.InvalidArgument, error.InvalidJson => null,
                else => return err,
            };
            return .{ .found = .{ .version = version, .verification = trust } };
        },
        .no_backup => return .no_backup,
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    }
}

/// Deletes a backup version and every room key in it from the server. Also disables the backup on
/// this device if it uses that version.
pub fn deleteBackup(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    version: []const u8,
    options: RequestOptions,
) FlushError!backup.DeleteOutcome {
    if (!endpoints.isValidPathSegment(version)) return .{ .failed = .invalid_request };
    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    const outcome = try endpoints.deleteBackupVersion(http, allocator, session, version, .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline });
    if (outcome == .failed) return .{ .failed = .{ .http = outcome.failed } };
    const status = try self.machine.backupStatus(allocator);
    defer status.deinit();
    if (status.value.version) |enabled| if (std.mem.eql(u8, enabled, version)) try self.machine.disableBackup();
    return if (outcome == .deleted) .deleted else .no_backup;
}

/// Uploads room keys until all of them are in the enabled backup. Returns `error.InvalidState` while
/// no backup is enabled. After a failure, repeating the call continues with the remaining keys.
pub fn backUpRoomKeys(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: RequestOptions,
) FlushError!backup.UploadOutcome {
    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    const status = try self.machine.backupStatus(allocator);
    defer status.deinit();
    if (status.value.version == null) return error.InvalidState;

    var requests: usize = 0;
    while (true) : (requests += 1) {
        switch (try self.flushOutgoingRequestsLocked(io, allocator, http, session, deadline, options.max_body_bytes, &.{.backup})) {
            .flushed => |count| if (count == 0) return .{ .complete = requests },
            .failed => |failure| return .{ .failed = .{ .flush = failure } },
        }
    }
}

/// Downloads room keys of the enabled backup, for one room or for all, and imports those that are
/// better than the known ones. Returns `error.InvalidState` while no backup is enabled, so call
/// `recover` first. `.http = .response_too_large` asks for a restore room by room.
pub fn restoreRoomKeys(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: backup.RestoreOptions,
) FlushError!backup.RestoreOutcome {
    if (options.room_id) |id| _ = matrix.RoomId.parse(id) catch return .{ .failed = .invalid_request };
    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    const status = try self.machine.backupStatus(allocator);
    defer status.deinit();
    const version = status.value.version orelse return error.InvalidState;

    switch (try endpoints.downloadRoomKeys(http, allocator, session, version, options.room_id, .{
        .max_body_bytes = @min(options.max_body_bytes, backup.default_max_download_bytes),
        .timeout = deadline,
        .retry = options.retry,
    })) {
        .found => |keys_json| {
            defer allocator.free(keys_json);
            return .{ .restored = self.machine.importBackup(options.room_id, keys_json) catch |err| switch (err) {
                error.InvalidJson => return .{ .failed = .{ .http = .invalid_response } },
                else => return err,
            } };
        },
        .not_found => return .no_backup,
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    }
}

/// Stores the description of `key`, the backup key and the private cross-signing keys that this
/// device holds, and then makes `key` the default one. Repeat a failed call with the same key.
///
/// Returns `.exists` if the account uses another key. With `replace`, that key no longer opens
/// the secrets stored here, and secrets that this device does not hold become unreachable for other
/// clients. After creating a backup on an account with secret storage, pass the key returned by
/// `openSecretStorage` instead.
pub fn setUpSecretStorage(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    key: *const backup.RecoveryKey,
    options: backup.ReplaceOptions,
) FlushError!backup.SetUpOutcome {
    const description_type = try std.mem.concat(allocator, u8, &.{ "m.secret_storage.key.", key.key_id });
    defer allocator.free(description_type);
    if (!key.isValid() or !endpoints.isValidPathSegment(description_type)) return .{ .failed = .invalid_request };

    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    const http_options: endpoints.Options = .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline };

    if (!options.replace) switch (try defaultKeyId(http, allocator, session, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .retry = options.retry,
    })) {
        .found => |id| {
            if (!std.mem.eql(u8, id, key.key_id)) return .{ .exists = id };
            allocator.free(id);
        },
        .not_found => {},
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    };

    if (try putAccountData(http, allocator, session, description_type, key.content_json, http_options)) |failure| return .{ .failed = failure };
    var stored: std.EnumSet(backup.Secret) = .empty;
    for (std.enums.values(backup.Secret)) |name| {
        const secret = try self.machine.exportSecret(allocator, name) orelse continue;
        defer backup.freeSecret(allocator, secret);
        const content = try key.encrypt(allocator, name.name(), secret);
        defer allocator.free(content);
        if (try putAccountData(http, allocator, session, name.name(), content, http_options)) |failure| return .{ .failed = failure };
        stored.insert(name);
    }
    const default_key = try std.json.Stringify.valueAlloc(allocator, .{ .key = key.key_id }, .{});
    defer allocator.free(default_key);
    if (try putAccountData(http, allocator, session, default_key_type, default_key, http_options)) |failure| return .{ .failed = failure };
    return .{ .stored = stored };
}

/// Checks `recovery_key` against the description of the account's default key. Refuses malformed
/// keys before any network access.
pub fn openSecretStorage(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    recovery_key: []const u8,
    options: endpoints.GetOptions,
) FlushError!backup.OpenOutcome {
    if (!backup.RecoveryKey.isWellFormed(recovery_key)) return .{ .failed = .wrong_recovery_key };
    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    return openStorage(http, allocator, session, recovery_key, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .retry = options.retry,
    });
}

/// Recovers the secrets of the account on this device with its recovery key: enables the backup,
/// then imports the private cross-signing keys and uploads their signature of this device. Safe to
/// repeat. Afterwards, `restoreRoomKeys` makes the encrypted history readable.
pub fn recover(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    recovery_key: []const u8,
    options: endpoints.GetOptions,
) FlushError!backup.RecoverOutcome {
    if (!backup.RecoveryKey.isWellFormed(recovery_key)) return .{ .failed = .wrong_recovery_key };
    const deadline = options.timeout.toDeadline(io);
    if (try self.beginBackup(io, allocator, session, deadline)) |failure| return .{ .failed = failure };
    defer self.release(io);
    const get_options: endpoints.GetOptions = .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline, .retry = options.retry };

    var key = switch (try openStorage(http, allocator, session, recovery_key, get_options)) {
        .opened => |key| key,
        .no_secret_storage => return .no_secret_storage,
        .failed => |failure| return .{ .failed = failure },
    };
    defer key.deinit(allocator);

    var recovered: backup.Recovered = .{ .backup = .missing, .cross_signing = .missing };
    var secrets: std.EnumArray(backup.Secret, []u8) = .initFill(&.{});
    defer for (secrets.values) |secret| backup.freeSecret(allocator, secret);
    for (std.enums.values(backup.Secret)) |name| {
        if (try fetchSecret(http, allocator, session, &key, name, secrets.getPtr(name), get_options)) |failure| return .{ .failed = failure };
    }

    // First, because the history does not depend on the state of the identity.
    if (secrets.get(.backup_key).len != 0) switch (try endpoints.backupVersion(http, allocator, session, null, get_options)) {
        .found => |found| {
            var version = found;
            defer version.deinit(allocator);
            recovered.backup = if (self.machine.enableBackup(version.info_json, version.fields().version, secrets.get(.backup_key)))
                .recovered
            else |err| switch (err) {
                error.InvalidState, error.InvalidArgument, error.InvalidJson => .mismatched,
                else => return err,
            };
        },
        .no_backup => {},
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    };

    for ([_]backup.Secret{ .master, .self_signing, .user_signing }) |name| {
        if (secrets.get(name).len == 0) return .{ .recovered = recovered };
    }
    if (try self.refreshOwnKeys(io, allocator, http, session, deadline, options.max_body_bytes)) |failure| return .{ .failed = .{ .flush = failure } };
    const identity = try self.machine.userIdentity(allocator, session.user_id);
    defer identity.deinit();
    if (identity.value == null) return .{ .recovered = recovered };
    self.machine.importCrossSigning(.{
        .master = secrets.get(.master),
        .self_signing = secrets.get(.self_signing),
        .user_signing = secrets.get(.user_signing),
    }) catch |err| switch (err) {
        error.InvalidState, error.InvalidArgument => {
            recovered.cross_signing = .mismatched;
            return .{ .recovered = recovered };
        },
        else => return err,
    };

    const uploads = try self.machine.prepareCrossSigning(allocator, false);
    defer uploads.deinit();
    const signature = uploads.value.signature_upload orelse return error.InvalidBackendOutput;
    var sent_count: usize = 0;
    if (try self.dispatchRequest(io, allocator, http, session, signature, .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline }, &sent_count)) |failure| {
        return .{ .failed = .{ .flush = failure } };
    }
    recovered.cross_signing = .recovered;
    return .{ .recovered = recovered };
}

/// The functions below are the `Machine` functions of the same name, serialized with the other
/// operations of this client. `disableBackup` leaves the room keys on the server.
pub fn disableBackup(self: *Client, io: std.Io) (Machine.Error || error{Canceled})!void {
    try self.lock(io);
    defer self.release(io);
    return self.machine.disableBackup();
}

pub fn backupStatus(self: *Client, io: std.Io, allocator: std.mem.Allocator) StateError!std.json.Parsed(backup.Status) {
    try self.lock(io);
    defer self.release(io);
    return self.machine.backupStatus(allocator);
}

pub fn exportRoomKeys(self: *Client, io: std.Io, allocator: std.mem.Allocator, room_id: ?[]const u8, passphrase: []const u8, rounds: u32) StateError![]u8 {
    try self.lock(io);
    defer self.release(io);
    return self.machine.exportRoomKeys(allocator, room_id, passphrase, rounds);
}

pub fn importRoomKeys(self: *Client, io: std.Io, file: []const u8, passphrase: []const u8) (Machine.Error || error{Canceled})!backup.ImportResult {
    try self.lock(io);
    defer self.release(io);
    return self.machine.importRoomKeys(file, passphrase);
}

const default_key_type = "m.secret_storage.default_key";

/// Owned ID of the default secret storage key. An event without one counts as not found.
fn defaultKeyId(http: *matrix.HttpClient, allocator: std.mem.Allocator, session: *const matrix.auth.Session, options: endpoints.GetOptions) endpoints.Error!endpoints.LookupOutcome {
    const outcome = try endpoints.accountData(http, allocator, session, default_key_type, options);
    if (outcome != .found) return outcome;
    defer allocator.free(outcome.found);
    const doc = matrix.parseJson(allocator, outcome.found) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    const id = doc.value.object.get("key") orelse return .not_found;
    if (id != .string or id.string.len == 0 or !endpoints.isValidPathSegment(id.string)) return .not_found;
    return .{ .found = try allocator.dupe(u8, id.string) };
}

fn openStorage(
    http: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    recovery_key: []const u8,
    options: endpoints.GetOptions,
) FlushError!backup.OpenOutcome {
    const key_id = switch (try defaultKeyId(http, allocator, session, options)) {
        .found => |id| id,
        .not_found => return .no_secret_storage,
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    };
    defer allocator.free(key_id);
    const event_type = try std.mem.concat(allocator, u8, &.{ "m.secret_storage.key.", key_id });
    defer allocator.free(event_type);
    const content = switch (try endpoints.accountData(http, allocator, session, event_type, options)) {
        .found => |content| content,
        .not_found => return .{ .failed = .unsupported_secret_storage },
        .failed => |reason| return .{ .failed = .{ .http = reason } },
    };
    defer allocator.free(content);
    return .{ .opened = backup.RecoveryKey.open(allocator, recovery_key, key_id, content) catch |err| switch (err) {
        error.CryptoError, error.InvalidArgument => return .{ .failed = .wrong_recovery_key },
        error.InvalidState, error.InvalidJson => return .{ .failed = .unsupported_secret_storage },
        else => |other| return other,
    } };
}

/// Leaves `out` empty if the secret is not stored, or not for this key.
fn fetchSecret(
    http: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    key: *const backup.RecoveryKey,
    secret: backup.Secret,
    out: *[]u8,
    options: endpoints.GetOptions,
) FlushError!?backup.Failure {
    const content = switch (try endpoints.accountData(http, allocator, session, secret.name(), options)) {
        .found => |content| content,
        .not_found => return null,
        .failed => |reason| return .{ .http = reason },
    };
    defer allocator.free(content);
    out.* = key.decrypt(allocator, secret.name(), content) catch |err| switch (err) {
        error.InvalidState => return null,
        error.CryptoError, error.InvalidJson => return .{ .invalid_secret = secret },
        else => |other| return other,
    };
    return null;
}

fn putAccountData(
    http: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    event_type: []const u8,
    content_json: []const u8,
    options: endpoints.Options,
) endpoints.Error!?backup.Failure {
    switch (try endpoints.setAccountData(http, allocator, session, event_type, content_json, options)) {
        .ok => |body| allocator.free(body),
        .failed => |reason| return .{ .http = reason },
    }
    return null;
}

/// `begin` with the failure type of the backup functions.
fn beginBackup(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
) (error{ Canceled, OutOfMemory } || Machine.Error)!?backup.Failure {
    var failure = try self.begin(io, allocator, session, deadline) orelse return null;
    defer failure.deinit(allocator);
    return if (failure.reason == .session_mismatch) .session_mismatch else .{ .http = .{ .transport = .timeout } };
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

/// Order in which a flush sends requests. Encrypting a room message sends the key requests that are
/// pending, so they go first. A backup that fails must not hold back anything else.
const Pass = enum {
    keys,
    room_messages,
    backup,

    fn of(kind: []const u8) Pass {
        if (std.mem.eql(u8, kind, @tagName(Machine.RequestKind.room_message))) return .room_messages;
        if (std.mem.eql(u8, kind, @tagName(Machine.RequestKind.keys_backup))) return .backup;
        return .keys;
    }
};

/// Requires the lock.
fn flushOutgoingRequestsLocked(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
    max_body_bytes: usize,
    passes: []const Pass,
) FlushError!FlushOutcome {
    const requests_json = try self.machine.outgoingRequests(allocator);
    defer allocator.free(requests_json);

    const http_opts: endpoints.Options = .{ .max_body_bytes = max_body_bytes, .timeout = deadline };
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
    return self.dispatchRequestListWithCount(io, allocator, http, session, requests_json, http_opts, null, &sent_count);
}

fn dispatchRequestListWithCount(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    requests_json: []const u8,
    http_opts: endpoints.Options,
    /// Null sends every request in the given order.
    pass: ?Pass,
    sent_count: *usize,
) FlushError!?FlushFailure {
    const parsed = try parseRequests(allocator, requests_json);
    defer parsed.deinit();

    for (parsed.value) |req| {
        if (pass) |wanted| if (Pass.of(req.kind) != wanted) continue;
        if (try self.dispatchRequest(io, allocator, http, session, req, http_opts, sent_count)) |failure| return failure;
    }
    return null;
}

fn parseRequests(allocator: std.mem.Allocator, requests_json: []const u8) error{ OutOfMemory, InvalidBackendOutput }!std.json.Parsed([]const OutgoingRequest) {
    return std.json.parseFromSlice([]const OutgoingRequest, allocator, requests_json, .{
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidBackendOutput,
    };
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

    var zeroing: matrix.ZeroingAllocator = .{ .child = allocator };
    const body_json = try std.json.Stringify.valueAlloc(zeroing.allocator(), req.body, .{});
    defer zeroing.allocator().free(body_json);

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
            const result = try self.sendRoomEventLocked(io, allocator, http, session, .{
                .room_id = req.room_id orelse "",
                .event_type = req.event_type orelse "",
                .transaction_id = req.id,
                .content_json = body_json,
            }, .{
                .max_body_bytes = http_opts.max_body_bytes,
                .timeout = http_opts.timeout,
            });
            switch (result) {
                .sent => |sent| {
                    defer allocator.free(sent.event_id);
                    break :blk .{ .ok = try std.json.Stringify.valueAlloc(allocator, sent, .{}) };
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
        .keys_backup => blk: {
            const version = req.version orelse {
                failed = true;
                return failure;
            };
            break :blk try endpoints.uploadRoomKeys(http, allocator, session, version, body_json, http_opts);
        },
        .signing_keys_upload => {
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
    self.machine.markRequestAsSent(req.id, kind, response_json) catch |err| switch (err) {
        // The answer lacks a field that this endpoint requires.
        error.InvalidJson => {
            failure.reason = .{ .http = .invalid_response };
            failed = true;
            return failure;
        },
        else => return err,
    };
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
