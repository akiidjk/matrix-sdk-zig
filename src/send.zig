//! Matrix v1.19 `PUT /_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId}`.
const std = @import("std");
const discovery = @import("discovery.zig");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");
const Encryption = @import("SyncStore.zig").Encryption;
const transport_error = @import("transport_error.zig");
const uri = @import("uri.zig");

pub const default_max_body_bytes: usize = 64 * 1024;

pub const MessageType = enum { text, notice, emote };

/// Slices are borrowed for the duration of the call.
pub const TextMessage = struct {
    room_id: []const u8,
    /// Take it from `SyncStore.encryption` for the same room, right before sending.
    /// Anything but `.unencrypted` fails before any network I/O.
    encryption: Encryption,
    /// Nonempty UTF-8 without NUL, and not `.` or `..`. See `newTransactionId`.
    /// Reuse it, with the same device, room and content, to repeat a send whose result is unknown:
    /// the server then returns the first event ID. Use a new one for every other message.
    transaction_id: []const u8,
    msgtype: MessageType = .text,
    /// UTF-8.
    body: []const u8,
};

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const Sent = struct {
    /// Validated with `EventId.parse`.
    event_id: []u8,
};

/// The message was not sent after `encrypted_room`, `unknown_room_state`, `invalid_request`,
/// `invalid_base_url`, `insecure_base_url` and `invalid_access_token`. After `transport`,
/// `response_too_large`, `invalid_send_response` and 5xx statuses it may have been.
pub const Failure = union(enum) {
    encrypted_room,
    unknown_room_state,
    /// The room ID, transaction ID or body failed local validation.
    invalid_request,
    invalid_base_url,
    insecure_base_url,
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: transport_error.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: u16,
    response_too_large,
    /// HTTP 200 response without a valid event ID.
    invalid_send_response,
    transport: transport_error.TransportFailure,

    pub fn deinit(self: *Failure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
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

/// Cancellation leaves the result unknown, as `Failure` describes for `transport`.
pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Random hexadecimal text for a new message. Keep it until the result of the send is known.
pub fn newTransactionId(io: std.Io) [32]u8 {
    var random: [16]u8 = undefined;
    io.random(&random);
    return std.fmt.bytesToHex(random, .lower);
}

/// Sends one unencrypted text message. Never retries or follows redirects.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned `Outcome` and must call `deinit`.
pub fn sendText(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    access_token: []const u8,
    scheme_policy: discovery.SchemePolicy,
    message: TextMessage,
    options: Options,
) Error!Outcome {
    switch (message.encryption) {
        .unencrypted => {},
        .encrypted => return .{ .failed = .encrypted_room },
        .unknown => return .{ .failed = .unknown_room_state },
    }
    if (!isValid(message)) return .{ .failed = .invalid_request };

    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writePath(&path.writer, message) catch return error.OutOfMemory;
    const target = endpoint.url(allocator, base_url, scheme_policy, path.written()) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target);
    if (!secret.isValidToken(access_token)) return .{ .failed = .invalid_access_token };

    const msgtype = switch (message.msgtype) {
        inline else => |kind| "m." ++ @tagName(kind),
    };
    const content = try std.json.Stringify.valueAlloc(allocator, .{ .msgtype = msgtype, .body = message.body }, .{});
    defer allocator.free(content);
    const auth_header = try endpoint.formatBearerHeader(allocator, access_token);
    defer secret.freeSecret(allocator, auth_header);

    var response = client.put(allocator, target, content, .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = &.{.{ .name = "authorization", .value = auth_header }},
        .credential_policy = endpoint.credentialPolicy(scheme_policy),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try transport_error.statusFailure(Failure, allocator, response) };

    const doc = json.parse(struct { event_id: json.String }, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_send_response },
    };
    defer doc.deinit();
    const event_id = identifiers.EventId.parse(doc.value.event_id.bytes) catch return .{ .failed = .invalid_send_response };
    return .{ .sent = .{ .event_id = try allocator.dupe(u8, event_id.bytes) } };
}

fn isValid(message: TextMessage) bool {
    _ = identifiers.RoomId.parse(message.room_id) catch return false;
    const id = message.transaction_id;
    if (id.len == 0 or std.mem.findScalar(u8, id, 0) != null or !std.unicode.utf8ValidateSlice(id)) return false;
    // Proxies remove dot segments, even percent-encoded ones, which would change the endpoint.
    if (std.mem.eql(u8, id, ".") or std.mem.eql(u8, id, "..")) return false;
    return std.unicode.utf8ValidateSlice(message.body);
}

fn writePath(w: *std.Io.Writer, message: TextMessage) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/client/v3/rooms/");
    try uri.encode(w, message.room_id);
    try w.writeAll("/send/m.room.message/");
    try uri.encode(w, message.transaction_id);
}
