//! Caller-driven E2EE session driver built on `matrix_crypto.Machine`,
//! `matrix.HttpClient`, and `matrix.auth.Session`.
//! No SDK threads, callbacks, or hidden queues. Operations taking `io` are
//! serialized per `Client` with an internal mutex.
const std = @import("std");
const Client = @This();
const matrix = @import("matrix");
const Machine = @import("Machine.zig").Machine;
const endpoints = @import("endpoints.zig");

machine: *Machine,
mutex: std.Io.Mutex = .init,

pub const RequestOptions = struct {
    max_body_bytes: usize = endpoints.default_max_body_bytes,
    timeout: std.Io.Timeout = matrix.HttpClient.default_timeout,
};

pub const SendOptions = struct {
    /// Recipient user IDs. When null, fetched from `GET /_matrix/client/v3/rooms/{roomId}/joined_members`.
    recipients: ?[]const []const u8 = null,
    /// Applies to each HTTP response.
    max_body_bytes: usize = endpoints.default_max_body_bytes,
    /// Total deadline covering membership lookup, key requests, room key sharing, and send.
    timeout: std.Io.Timeout = matrix.HttpClient.default_timeout,
    /// Opt-in bounded retries for `GET .../joined_members`. Mutations are always single-attempt.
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

        pub fn deinit(self: *Reason, allocator: std.mem.Allocator) void {
            switch (self.*) {
                .http => |*failure| failure.deinit(),
                .unsupported_request => |name| allocator.free(name),
                .invalid_request => {},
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
    http: endpoints.Failure,
    flush: FlushFailure,

    pub fn deinit(self: *SendFailure, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .invalid_request => {},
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
pub const DecryptError = error{OutOfMemory} || Machine.Error;

const OutgoingRequest = struct {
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
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);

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
/// A request is acknowledged via `markRequestAsSent` only after HTTP 200.
/// Failed requests remain pending in the machine for retry after caller action (e.g. token refresh).
/// Unsupported request kinds return `.failed` with `.unsupported_request` without acknowledging.
pub fn flushOutgoingRequests(
    self: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    options: RequestOptions,
) FlushError!FlushOutcome {
    try self.mutex.lock(io);
    defer self.mutex.unlock(io);
    const deadline = options.timeout.toDeadline(io);
    return self.flushOutgoingRequestsLocked(allocator, http, session, deadline, options.max_body_bytes);
}

/// Encrypts and sends an `m.room.message` (`msgtype: m.text`) event without ever falling back to plaintext.
/// Reuses caller-provided `txn_id` cleanly.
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

/// Ensures recipients are tracked, flushes pending key requests, claims missing Olm sessions,
/// shares the Megolm room key, encrypts `content_json`, and sends `m.room.encrypted` using `txn_id`.
/// Never falls back to plaintext.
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
    if (!matrix.send.isValid(.{ .room_id = room_id, .transaction_id = txn_id, .body = "" })) {
        return .{ .failed = .invalid_request };
    }
    if (!endpoints.isValidPathSegment(event_type)) return .{ .failed = .invalid_request };
    if (!endpoints.isJsonObject(content_json)) return .{ .failed = .invalid_request };

    try self.mutex.lock(io);
    defer self.mutex.unlock(io);

    const deadline = options.timeout.toDeadline(io);
    const http_opts: endpoints.Options = .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    };

    var fetched_members: ?endpoints.JoinedMembers = null;
    defer if (fetched_members) |*m| m.deinit(allocator);

    const recipient_ids: []const []const u8 = if (options.recipients) |provided| blk: {
        for (provided) |uid| {
            _ = matrix.UserId.parseHistorical(uid) catch return .{ .failed = .invalid_request };
        }
        break :blk provided;
    } else blk: {
        var joined_out = try endpoints.joinedMembers(http, allocator, session, room_id, .{
            .max_body_bytes = options.max_body_bytes,
            .timeout = deadline,
            .retry = options.retry,
        });
        switch (joined_out) {
            .failed => |reason| {
                joined_out = .{ .joined = .{ .user_ids = &.{} } };
                return .{ .failed = .{ .http = reason } };
            },
            .joined => |members| {
                fetched_members = members;
                break :blk members.user_ids;
            },
        }
    };

    const users_json = try std.json.Stringify.valueAlloc(allocator, recipient_ids, .{});
    defer allocator.free(users_json);

    try self.machine.updateTrackedUsers(users_json);

    var flush_out = try self.flushOutgoingRequestsLocked(allocator, http, session, deadline, options.max_body_bytes);
    switch (flush_out) {
        .flushed => {},
        .failed => |failure| {
            flush_out = .{ .flushed = 0 };
            return .{ .failed = .{ .flush = failure } };
        },
    }

    const missing_json = try self.machine.getMissingSessions(allocator, users_json);
    defer allocator.free(missing_json);
    if (try self.dispatchRequestList(allocator, http, session, missing_json, http_opts)) |failure| {
        return .{ .failed = .{ .flush = failure } };
    }

    const share_json = try self.machine.shareRoomKey(allocator, room_id, users_json);
    defer allocator.free(share_json);
    if (try self.dispatchRequestList(allocator, http, session, share_json, http_opts)) |failure| {
        return .{ .failed = .{ .flush = failure } };
    }

    const encrypted_json = try self.machine.encryptRoomEvent(allocator, room_id, event_type, content_json);
    defer allocator.free(encrypted_json);

    var send_out = try endpoints.sendEncryptedEvent(http, allocator, session, room_id, txn_id, encrypted_json, http_opts);
    switch (send_out) {
        .sent => |event_id| return .{ .sent = event_id },
        .failed => |reason| {
            send_out = .{ .sent = &.{} };
            return .{ .failed = .{ .http = reason } };
        },
    }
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

fn flushOutgoingRequestsLocked(
    self: *Client,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
    max_body_bytes: usize,
) FlushError!FlushOutcome {
    const requests_json = try self.machine.outgoingRequests(allocator);
    defer allocator.free(requests_json);

    var sent_count: usize = 0;
    if (try self.dispatchRequestListWithCount(allocator, http, session, requests_json, .{
        .max_body_bytes = max_body_bytes,
        .timeout = deadline,
    }, &sent_count)) |failure| {
        return .{ .failed = failure };
    }
    return .{ .flushed = sent_count };
}

fn dispatchRequestList(
    self: *Client,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    requests_json: []const u8,
    http_opts: endpoints.Options,
) FlushError!?FlushFailure {
    var sent_count: usize = 0;
    return self.dispatchRequestListWithCount(allocator, http, session, requests_json, http_opts, &sent_count);
}

fn dispatchRequestListWithCount(
    self: *Client,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    requests_json: []const u8,
    http_opts: endpoints.Options,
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
        const kind = std.meta.stringToEnum(Machine.RequestKind, req.kind) orelse {
            const id_copy = try allocator.dupe(u8, req.id);
            errdefer allocator.free(id_copy);
            const kind_copy = try allocator.dupe(u8, req.kind);
            return .{
                .sent_count = sent_count.*,
                .request_id = id_copy,
                .kind = null,
                .reason = .{ .unsupported_request = kind_copy },
            };
        };

        const body_json = try std.json.Stringify.valueAlloc(allocator, req.body, .{});
        defer allocator.free(body_json);

        var outcome: endpoints.JsonOutcome = switch (kind) {
            .keys_upload => try endpoints.uploadKeys(http, allocator, session, body_json, http_opts),
            .keys_query => try endpoints.queryKeys(http, allocator, session, body_json, http_opts),
            .keys_claim => try endpoints.claimKeys(http, allocator, session, body_json, http_opts),
            .to_device => blk: {
                const event_type = req.event_type orelse {
                    return .{
                        .sent_count = sent_count.*,
                        .request_id = try allocator.dupe(u8, req.id),
                        .kind = kind,
                        .reason = .invalid_request,
                    };
                };
                break :blk try endpoints.sendToDevice(http, allocator, session, event_type, req.id, body_json, http_opts);
            },
            .signature_upload, .room_message, .keys_backup => {
                const id_copy = try allocator.dupe(u8, req.id);
                errdefer allocator.free(id_copy);
                const kind_copy = try allocator.dupe(u8, req.kind);
                return .{
                    .sent_count = sent_count.*,
                    .request_id = id_copy,
                    .kind = kind,
                    .reason = .{ .unsupported_request = kind_copy },
                };
            },
        };
        defer outcome.deinit(allocator);

        switch (outcome) {
            .failed => |reason| {
                const id_copy = try allocator.dupe(u8, req.id);
                outcome = .{ .ok = &.{} }; // Ownership moved to returned failure.
                return .{
                    .sent_count = sent_count.*,
                    .request_id = id_copy,
                    .kind = kind,
                    .reason = .{ .http = reason },
                };
            },
            .ok => |resp_json| {
                try self.machine.markRequestAsSent(req.id, kind, resp_json);
                sent_count.* += 1;
            },
        }
    }
    return null;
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
