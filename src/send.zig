//! Matrix v1.19 `PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}` for messages and calls,
//! guarded by `GET /_matrix/client/v3/rooms/{roomId}/state/m.room.encryption/`.
const std = @import("std");
const calls = @import("calls.zig");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const media_events = @import("media_events.zig");
const secret = @import("secret.zig");
const sticky = @import("sticky.zig");
const SyncClient = @import("SyncClient.zig");
const errors = @import("errors.zig");
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");

pub const default_max_body_bytes: usize = 64 * 1024;

pub const MessageType = enum { text, notice, emote };

/// Slices are borrowed for the duration of the call.
pub const TextMessage = struct {
    room_id: []const u8,
    /// Nonempty UTF-8 without NUL, and not `.` or `..`. See `newTransactionId`.
    /// Reuse it, with the same device, room and content, to repeat a send whose result is unknown:
    /// the server then returns the first event ID. Use a new one for every other message.
    transaction_id: []const u8,
    msgtype: MessageType = .text,
    /// UTF-8.
    body: []const u8,
    /// UTF-8 HTML, sent as `org.matrix.custom.html`. The SDK does not check or escape it. `body`
    /// must still hold the plain text, for clients that show no HTML.
    formatted_body: ?[]const u8 = null,
    /// Null omits `m.mentions`, and older clients and servers then search `body` for names. The
    /// specification recommends to always set this, to `.{}` if the message mentions nobody.
    mentions: ?Mentions = null,
};

/// The users to notify, as `m.mentions`. Slices are borrowed for the duration of the call.
pub const Mentions = struct {
    /// Each passes `UserId.parseHistorical`.
    user_ids: []const []const u8 = &.{},
    /// Mentions the whole room, if the sender has the power level for it.
    room: bool = false,

    pub fn jsonStringify(self: Mentions, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        if (self.user_ids.len != 0) {
            try w.objectField("user_ids");
            try w.write(self.user_ids);
        }
        if (self.room) {
            try w.objectField("room");
            try w.write(true);
        }
        try w.endObject();
    }
};

/// Slices are borrowed for the duration of the call.
pub const MediaMessage = struct {
    room_id: []const u8,
    /// As in `TextMessage`.
    transaction_id: []const u8,
    /// Must pass `MediaContent.validate`, with a plain source and no encrypted thumbnail.
    content: media_events.MediaContent,
};

/// Slices are borrowed for the duration of the call.
pub const EventMessage = struct {
    room_id: []const u8,
    /// As in `TextMessage`.
    transaction_id: []const u8,
    /// Nonempty UTF-8 without NUL, and not `.` or `..`. Neither `m.room.encrypted` nor `m.room.redaction`.
    event_type: []const u8,
    /// A JSON object, sent unchanged.
    content_json: []const u8,
    /// Makes the event sticky. Positive. The server shortens it to `sticky.max_duration_ms`.
    sticky_duration_ms: ?u64 = null,
};

/// Slices are borrowed for the duration of the call.
pub const CallMessage = struct {
    room_id: []const u8,
    /// As in `TextMessage`.
    transaction_id: []const u8,
    content: calls.Content,
};

pub const Options = struct {
    /// Applies to each response.
    max_body_bytes: usize = default_max_body_bytes,
    /// Covers the encryption check and the send together.
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    /// This session created the room, so it counts as joined while `SyncClient.store` does not list it.
    /// The server is still asked about encryption. What the store lists takes precedence.
    created_room: bool = false,
};

pub const Sent = struct {
    /// Validated with `EventId.parse`.
    event_id: []u8,
};

/// The message may have been sent after `transport`, `response_too_large`, `invalid_response`
/// and 5xx statuses. No other failure sent it.
pub const Failure = union(enum) {
    /// The room has an `m.room.encryption` event, in the store or on the server.
    encrypted_room,
    /// `SyncClient.store` does not list the room as joined. See `Options.created_room`.
    not_joined,
    /// The server did not say whether the room is encrypted.
    encryption_check: CheckFailure,
    /// The room ID, transaction ID, event type or content failed local validation.
    invalid_request,
    invalid_base_url,
    insecure_base_url,
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: errors.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: HttpStatus,
    response_too_large,
    /// HTTP 200 response without a valid event ID.
    invalid_response,
    transport: errors.TransportFailure,

    pub fn deinit(self: *Failure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            .encryption_check => |*reason| reason.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

const HttpStatus = errors.HttpStatus;

pub const CheckFailure = union(enum) {
    /// As in `Failure`. `M_NOT_FOUND` with status 404 is not a failure.
    matrix_error: errors.MatrixHttpError,
    http_status: HttpStatus,
    response_too_large,
    transport: errors.TransportFailure,

    pub fn deinit(self: *CheckFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const Outcome = union(enum) {
    sent: Sent,
    failed: Failure,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .sent => |sent| allocator.free(sent.event_id),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `Canceled` and `OutOfMemory` leave the result unknown, as `Failure` describes for `transport`.
/// `ConcurrencyUnavailable` means that the message was not sent.
pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Random hexadecimal text for a new message. Keep it until the result of the send is known.
pub fn newTransactionId(io: std.Io) [32]u8 {
    var random: [16]u8 = undefined;
    io.random(&random);
    return std.fmt.bytesToHex(random, .lower);
}

/// Sends one unencrypted text message as `client.session`. Never retries or follows redirects.
///
/// Refuses before any network I/O unless `client.store` lists the room as joined and without
/// encryption, except as `Options.created_room` allows. The store cannot prove that a room is unencrypted, because a filter, a malformed
/// event or an incomplete restore can hide the event. So each call also asks the server, and sends
/// only if it answers 404 `M_NOT_FOUND`. Matrix has no conditional send: a room encrypted between
/// that answer and the send still receives plaintext.
///
/// May run on another thread while `SyncClient.next` runs, if `allocator` is thread-safe.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned `Outcome` and must call `deinit`.
pub fn sendText(
    client: *SyncClient,
    allocator: std.mem.Allocator,
    message: TextMessage,
    options: Options,
) Error!Outcome {
    if (!isValid(message)) return .{ .failed = .invalid_request };
    const content = try textContentAlloc(allocator, message);
    defer allocator.free(content);
    return sendContent(client, allocator, message_path, message.room_id, message.transaction_id, content, null, options);
}

/// Encodes the JSON content of the `m.room.message` event. Does not validate `message`.
/// Caller owns the returned bytes.
pub fn textContentAlloc(allocator: std.mem.Allocator, message: TextMessage) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{
        .msgtype = switch (message.msgtype) {
            inline else => |kind| "m." ++ @tagName(kind),
        },
        .body = message.body,
        .format = if (message.formatted_body == null) null else @as(?[]const u8, "org.matrix.custom.html"),
        .formatted_body = message.formatted_body,
        .@"m.mentions" = message.mentions,
    }, .{ .emit_null_optional_fields = false });
}

/// Sends one unencrypted media message, such as `m.image`, that refers to media uploaded with
/// `media.upload`. Has the contract of `sendText`, including its refusal of encrypted rooms.
///
/// Refuses encrypted media and encrypted thumbnails as `invalid_request`, because the event would
/// reveal their keys. Use `matrix_crypto.Client.sendEncryptedMedia` for them.
pub fn sendMedia(
    client: *SyncClient,
    allocator: std.mem.Allocator,
    message: MediaMessage,
    options: Options,
) Error!Outcome {
    if (!isValid(.{ .room_id = message.room_id, .transaction_id = message.transaction_id, .body = "" }) or hasKeys(message.content))
        return .{ .failed = .invalid_request };
    const content = media_events.toJsonAlloc(allocator, message.content) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidMediaEvent => return .{ .failed = .invalid_request },
    };
    defer allocator.free(content);
    return sendContent(client, allocator, message_path, message.room_id, message.transaction_id, content, null, options);
}

/// Sends one call event, such as `m.call.invite`. Has the contract of `sendText`, including its
/// refusal of encrypted rooms: there, pass `calls.toJsonAlloc` to
/// `matrix_crypto.Client.sendEncryptedEvent`.
pub fn sendCall(
    client: *SyncClient,
    allocator: std.mem.Allocator,
    message: CallMessage,
    options: Options,
) Error!Outcome {
    if (!isValid(.{ .room_id = message.room_id, .transaction_id = message.transaction_id, .body = "" }))
        return .{ .failed = .invalid_request };
    const content = calls.toJsonAlloc(allocator, message.content) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidCall => return .{ .failed = .invalid_request },
    };
    defer allocator.free(content);
    // The types hold only unreserved characters.
    const path = switch (message.content.message) {
        inline else => |_, tag| "/send/m.call." ++ @tagName(tag) ++ "/",
    };
    return sendContent(client, allocator, path, message.room_id, message.transaction_id, content, null, options);
}

/// Sends one unencrypted message event of any type, such as `m.reaction` or an `m.replace` edit. Has
/// the contract of `sendText`, including its refusal of encrypted rooms: there, use
/// `matrix_crypto.Client.sendEncryptedEvent`. Redact with `rooms.redact`.
///
/// Never put the keys of encrypted media, such as a `file` or `thumbnail_file` object, in
/// `content_json`: the SDK cannot detect them here, and the server would read them.
pub fn sendEvent(
    client: *SyncClient,
    allocator: std.mem.Allocator,
    message: EventMessage,
    options: Options,
) Error!Outcome {
    if (!isValid(.{ .room_id = message.room_id, .transaction_id = message.transaction_id, .body = "" }) or
        !isMessageType(message.event_type) or !(sticky.Query{ .duration_ms = message.sticky_duration_ms }).isValid() or !try json.isObject(allocator, message.content_json))
        return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/send/{f}/", .{uri.escaped(message.event_type)});
    defer allocator.free(path);
    return sendContent(client, allocator, path, message.room_id, message.transaction_id, message.content_json, message.sticky_duration_ms, options);
}

fn isMessageType(event_type: []const u8) bool {
    if (std.mem.eql(u8, event_type, "m.room.encrypted") or std.mem.eql(u8, event_type, "m.room.redaction")) return false;
    return event_type.len != 0 and uri.isSegment(event_type);
}

fn hasKeys(content: media_events.MediaContent) bool {
    if (content.source == .encrypted) return true;
    const info = content.info orelse return false;
    const source = info.thumbnail_source orelse return false;
    return source == .encrypted;
}

const message_path = "/send/m.room.message/";

/// Sends validated, serialized content to `send_path`, `/send/{eventType}/`, if neither the store nor
/// the server knows the room as encrypted.
fn sendContent(
    client: *SyncClient,
    allocator: std.mem.Allocator,
    send_path: []const u8,
    room_id: []const u8,
    transaction_id: []const u8,
    content: []const u8,
    sticky_duration_ms: ?u64,
    options: Options,
) Error!Outcome {
    if (try storeRefusal(client, room_id, options.created_room)) |reason| return .{ .failed = reason };

    const session = client.session;
    const rooms_url = endpoint.url(allocator, session.base_url, session.scheme_policy, "/_matrix/client/v3/rooms/") catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(rooms_url);
    if (!secret.isValidToken(session.access_token)) return .{ .failed = .invalid_access_token };
    const auth_header = try endpoint.formatBearerHeader(allocator, session.access_token);
    defer secret.freeSecret(allocator, auth_header);
    const headers: []const HttpClient.Header = &.{.{ .name = "authorization", .value = auth_header }};
    const credential_policy = endpoint.credentialPolicy(session.scheme_policy);
    const deadline = options.timeout.toDeadline(client.http.client.io);

    const check_url = try roomUrl(allocator, rooms_url, room_id, "/state/m.room.encryption/", "");
    defer allocator.free(check_url);
    if (try serverRefusal(client.http, allocator, check_url, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .headers = headers,
        .credential_policy = credential_policy,
    })) |reason| return .{ .failed = reason };
    // A concurrent sync may have learned more during the check.
    if (try storeRefusal(client, room_id, options.created_room)) |reason| return .{ .failed = reason };

    const base = try roomUrl(allocator, rooms_url, room_id, send_path, transaction_id);
    defer allocator.free(base);
    const with_sticky = if (sticky_duration_ms != null)
        try std.fmt.allocPrint(allocator, "{s}{f}", .{ base, sticky.Query{ .duration_ms = sticky_duration_ms } })
    else
        null;
    defer if (with_sticky) |owned| allocator.free(owned);
    const target = with_sticky orelse base;
    var response = client.http.put(allocator, target, content, .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .headers = headers,
        .credential_policy = credential_policy,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = errors.map(err) } },
    };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try errors.statusFailure(Failure, allocator, response) };

    const doc = json.parse(struct { event_id: json.String }, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    const event_id = identifiers.EventId.parse(doc.value.event_id.bytes) catch return .{ .failed = .invalid_response };
    return .{ .sent = .{ .event_id = try allocator.dupe(u8, event_id.bytes) } };
}

/// Null when the store lists the room as joined and knows no encryption event, or does not list it yet
/// and `created` is set.
fn storeRefusal(client: *SyncClient, room_id: []const u8, created: bool) std.Io.Cancelable!?Failure {
    const io = client.http.client.io;
    try client.store_mutex.lock(io);
    defer client.store_mutex.unlock(io);
    const room = client.store.room(room_id) orelse return if (created) null else .not_joined;
    // Encryption cannot be turned off, so the event counts whatever its content.
    if (room.stateEvent("m.room.encryption", "") != null) return .encrypted_room;
    return if (room.membership == .join) null else .not_joined;
}

/// Null only when the server answers that the room has no encryption event.
fn serverRefusal(http: *HttpClient, allocator: std.mem.Allocator, url: []const u8, options: HttpClient.GetOptions) Error!?Failure {
    var response = http.get(allocator, url, options) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .encryption_check = .response_too_large },
        else => return .{ .encryption_check = .{ .transport = errors.map(err) } },
    };
    defer response.deinit(allocator);
    if (response.status == 200) return .encrypted_room;
    var reason = try errors.statusFailure(CheckFailure, allocator, response);
    if (reason == .matrix_error and response.status == 404 and std.mem.eql(u8, reason.matrix_error.value.errcode, "M_NOT_FOUND")) {
        reason.deinit();
        return null;
    }
    return .{ .encryption_check = reason };
}

pub fn isValid(message: TextMessage) bool {
    _ = identifiers.RoomId.parse(message.room_id) catch return false;
    const id = message.transaction_id;
    if (id.len == 0 or std.mem.findScalar(u8, id, 0) != null or !std.unicode.utf8ValidateSlice(id)) return false;
    // Proxies remove dot segments, even percent-encoded ones, which would change the endpoint.
    if (std.mem.eql(u8, id, ".") or std.mem.eql(u8, id, "..")) return false;
    if (message.formatted_body) |html| if (!std.unicode.utf8ValidateSlice(html)) return false;
    if (message.mentions) |mentions| for (mentions.user_ids) |user| {
        _ = UserId.parseHistorical(user) catch return false;
    };
    return std.unicode.utf8ValidateSlice(message.body);
}

fn roomUrl(allocator: std.mem.Allocator, rooms_url: []const u8, room_id: []const u8, action: []const u8, last_segment: []const u8) error{OutOfMemory}![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeRoomUrl(&out.writer, rooms_url, room_id, action, last_segment) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeRoomUrl(w: *std.Io.Writer, rooms_url: []const u8, room_id: []const u8, action: []const u8, last_segment: []const u8) std.Io.Writer.Error!void {
    try w.writeAll(rooms_url);
    try uri.encode(w, room_id);
    try w.writeAll(action);
    try uri.encode(w, last_segment);
}
