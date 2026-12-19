//! Matrix v1.19 room creation, membership, typing, receipts, read markers and filter upload.
//!
//! Every function sends one authenticated request, without retries or redirects. It validates its
//! input before connecting and zeroes the temporary `Authorization` header buffer before freeing it.
//! The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");
const ServerName = @import("ServerName.zig");
const Session = @import("auth.zig").Session;
const transport_error = @import("transport_error.zig");
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");

pub const default_max_body_bytes: usize = 64 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

/// The server may have applied the request after `transport`, `response_too_large`,
/// `invalid_response` and 5xx statuses. No other failure applied it.
pub const Failure = union(enum) {
    /// An argument failed local validation.
    invalid_request,
    invalid_base_url,
    insecure_base_url,
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: transport_error.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: transport_error.HttpStatus,
    response_too_large,
    /// HTTP 200 response that is not a JSON object or lacks a valid ID.
    invalid_response,
    transport: transport_error.TransportFailure,

    pub fn deinit(self: *Failure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const Outcome = union(enum) {
    done,
    failed: Failure,

    pub fn deinit(self: *Outcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
        self.* = undefined;
    }
};

pub const RoomOutcome = union(enum) {
    /// Validated with `RoomId.parse`.
    room_id: []u8,
    failed: Failure,

    pub fn deinit(self: *RoomOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .room_id => |id| allocator.free(id),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const FilterOutcome = union(enum) {
    /// Pass it to `sync.Options.filter` or `SyncClient.NextOptions.filter`.
    filter_id: []u8,
    failed: Failure,

    pub fn deinit(self: *FilterOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .filter_id => |id| allocator.free(id),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `Canceled` and `OutOfMemory` leave the result unknown, as `Failure` describes for `transport`.
/// `ConcurrencyUnavailable` means that nothing was sent.
pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

pub const Preset = enum { private_chat, trusted_private_chat, public_chat };

/// Whether the room directory lists the room.
pub const Visibility = enum { public, private };

/// For `CreateRequest.initial_state`. The room is encrypted from the start, so `send.sendText` refuses it.
pub const encryption_state = "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";

/// Null fields are omitted, so the server applies its default. Slices are borrowed for the duration of the call.
pub const CreateRequest = struct {
    name: ?[]const u8 = null,
    topic: ?[]const u8 = null,
    /// Only the part of the alias between `#` and `:`.
    room_alias_name: ?[]const u8 = null,
    preset: ?Preset = null,
    visibility: ?Visibility = null,
    /// Marks the invites as a direct chat.
    is_direct: bool = false,
    /// User IDs accepted by `UserId.parseHistorical`.
    invite: []const []const u8 = &.{},
    /// One JSON object per state event, sent unchanged.
    initial_state: []const []const u8 = &.{},
};

/// `POST /_matrix/client/v3/createRoom`. Repeating it after an unknown result can create a second room.
pub fn create(client: *HttpClient, allocator: std.mem.Allocator, session: Session, request: CreateRequest, options: Options) Error!RoomOutcome {
    if (!try isValidCreate(allocator, request)) return .{ .failed = .invalid_request };
    const body = try stringify(allocator, .{
        .name = request.name,
        .topic = request.topic,
        .room_alias_name = request.room_alias_name,
        .preset = request.preset,
        .visibility = request.visibility,
        .is_direct = if (request.is_direct) true else null,
        .invite = if (request.invite.len != 0) request.invite else null,
        .initial_state = if (request.initial_state.len != 0) RawObjects{ .items = request.initial_state } else null,
    });
    defer allocator.free(body);
    return requestRoomId(client, allocator, session, "/_matrix/client/v3/createRoom", body, options);
}

fn isValidCreate(allocator: std.mem.Allocator, request: CreateRequest) error{OutOfMemory}!bool {
    if (!isText(request.name) or !isText(request.topic) or !isText(request.room_alias_name)) return false;
    if (request.room_alias_name) |name| if (name.len == 0 or std.mem.findAny(u8, name, ":\x00") != null) return false;
    for (request.invite) |user| _ = UserId.parseHistorical(user) catch return false;
    for (request.initial_state) |event| if (!try isObject(allocator, event)) return false;
    return true;
}

pub const JoinRequest = struct {
    /// A room ID or alias.
    room: []const u8,
    /// Server names through which to join, for a room the homeserver does not know.
    via: []const []const u8 = &.{},
    reason: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/join/{roomIdOrAlias}`.
pub fn join(client: *HttpClient, allocator: std.mem.Allocator, session: Session, request: JoinRequest, options: Options) Error!RoomOutcome {
    if (!isValidJoin(request)) return .{ .failed = .invalid_request };
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writeJoinPath(&path.writer, request) catch return error.OutOfMemory;
    const body = try stringify(allocator, .{ .reason = request.reason });
    defer allocator.free(body);
    return requestRoomId(client, allocator, session, path.written(), body, options);
}

fn isValidJoin(request: JoinRequest) bool {
    if (!isRoomId(request.room)) _ = identifiers.RoomAlias.parse(request.room) catch return false;
    for (request.via) |server| _ = ServerName.parse(server) catch return false;
    return isText(request.reason);
}

fn writeJoinPath(w: *std.Io.Writer, request: JoinRequest) std.Io.Writer.Error!void {
    try w.print("/_matrix/client/v3/join/{f}", .{uri.escaped(request.room)});
    for (request.via, 0..) |server, i| try w.print("{s}via={f}", .{ if (i == 0) "?" else "&", uri.escaped(server) });
}

/// `POST /_matrix/client/v3/rooms/{roomId}/leave`. Also rejects an invite.
pub fn leave(client: *HttpClient, allocator: std.mem.Allocator, session: Session, room_id: []const u8, reason: ?[]const u8, options: Options) Error!Outcome {
    if (!isRoomId(room_id) or !isText(reason)) return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/leave", .{uri.escaped(room_id)});
    defer allocator.free(path);
    return perform(client, allocator, session, .post, path, .{ .reason = reason }, options);
}

pub const InviteRequest = struct {
    room_id: []const u8,
    /// Must pass `UserId.parseHistorical`.
    user_id: []const u8,
    reason: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/rooms/{roomId}/invite`.
pub fn invite(client: *HttpClient, allocator: std.mem.Allocator, session: Session, request: InviteRequest, options: Options) Error!Outcome {
    if (!isRoomId(request.room_id) or !isText(request.reason)) return .{ .failed = .invalid_request };
    _ = UserId.parseHistorical(request.user_id) catch return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/invite", .{uri.escaped(request.room_id)});
    defer allocator.free(path);
    return perform(client, allocator, session, .post, path, .{ .user_id = request.user_id, .reason = request.reason }, options);
}

pub const Typing = struct {
    room_id: []const u8,
    typing: bool,
    /// How long the server shows the user as typing. Not sent when `typing` is false.
    timeout_ms: u64 = 30_000,
};

/// `PUT /_matrix/client/v3/rooms/{roomId}/typing/{userId}` for the session's user.
pub fn setTyping(client: *HttpClient, allocator: std.mem.Allocator, session: Session, typing: Typing, options: Options) Error!Outcome {
    if (!isRoomId(typing.room_id)) return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/typing/{f}", .{ uri.escaped(typing.room_id), uri.escaped(session.user_id) });
    defer allocator.free(path);
    const body = .{ .typing = typing.typing, .timeout = if (typing.typing) @as(?u64, typing.timeout_ms) else null };
    return perform(client, allocator, session, .put, path, body, options);
}

pub const ReceiptKind = enum {
    /// `m.read`, visible to the room.
    read,
    /// `m.read.private`, visible only to the user.
    read_private,
};

pub const Receipt = struct {
    room_id: []const u8,
    /// The newest event read.
    event_id: []const u8,
    kind: ReceiptKind = .read,
    /// `main` or the event ID of a thread root. Null applies to the whole room.
    thread_id: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/rooms/{roomId}/receipt/{receiptType}/{eventId}`.
pub fn sendReceipt(client: *HttpClient, allocator: std.mem.Allocator, session: Session, receipt: Receipt, options: Options) Error!Outcome {
    if (!isRoomId(receipt.room_id) or !isEventId(receipt.event_id)) return .{ .failed = .invalid_request };
    if (receipt.thread_id) |id| if (!std.mem.eql(u8, id, "main") and !isEventId(id)) return .{ .failed = .invalid_request };
    const kind = switch (receipt.kind) {
        .read => "m.read",
        .read_private => "m.read.private",
    };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/receipt/{s}/{f}", .{ uri.escaped(receipt.room_id), kind, uri.escaped(receipt.event_id) });
    defer allocator.free(path);
    return perform(client, allocator, session, .post, path, .{ .thread_id = receipt.thread_id }, options);
}

/// Event IDs of the room.
pub const ReadMarkers = struct {
    room_id: []const u8,
    /// `m.fully_read`, visible only to the user.
    fully_read: []const u8,
    /// Also sends an `m.read` receipt.
    read: ?[]const u8 = null,
    /// Also sends an `m.read.private` receipt.
    read_private: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/rooms/{roomId}/read_markers`.
pub fn setReadMarkers(client: *HttpClient, allocator: std.mem.Allocator, session: Session, markers: ReadMarkers, options: Options) Error!Outcome {
    if (!isRoomId(markers.room_id)) return .{ .failed = .invalid_request };
    for ([_]?[]const u8{ markers.fully_read, markers.read, markers.read_private }) |optional| {
        if (optional) |id| if (!isEventId(id)) return .{ .failed = .invalid_request };
    }
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/read_markers", .{uri.escaped(markers.room_id)});
    defer allocator.free(path);
    const body = .{ .@"m.fully_read" = markers.fully_read, .@"m.read" = markers.read, .@"m.read.private" = markers.read_private };
    return perform(client, allocator, session, .post, path, body, options);
}

/// `POST /_matrix/client/v3/user/{userId}/filter` for the session's user.
/// `filter` is a JSON object sent unchanged.
pub fn uploadFilter(client: *HttpClient, allocator: std.mem.Allocator, session: Session, filter: []const u8, options: Options) Error!FilterOutcome {
    if (!try isObject(allocator, filter)) return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/user/{f}/filter", .{uri.escaped(session.user_id)});
    defer allocator.free(path);
    var result = try send(client, allocator, session, .post, path, filter, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = try parse(struct { filter_id: json.String }, allocator, response.body) orelse return .{ .failed = .invalid_response };
    defer doc.deinit();
    const id = doc.value.filter_id.bytes;
    // Sync would read an ID that starts with `{` as an inline filter.
    if (id.len == 0 or id[0] == '{') return .{ .failed = .invalid_response };
    return .{ .filter_id = try allocator.dupe(u8, id) };
}

const rooms_path = "/_matrix/client/v3/rooms/";

fn isRoomId(id: []const u8) bool {
    return if (identifiers.RoomId.parse(id)) |_| true else |_| false;
}

fn isEventId(id: []const u8) bool {
    return if (identifiers.EventId.parse(id)) |_| true else |_| false;
}

fn isText(optional: ?[]const u8) bool {
    return std.unicode.utf8ValidateSlice(optional orelse return true);
}

fn isObject(allocator: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!bool {
    const doc = try parse(std.json.Value, allocator, bytes) orelse return false;
    defer doc.deinit();
    return doc.value == .object;
}

/// Null when `bytes` is not a `T`.
fn parse(comptime T: type, allocator: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!?std.json.Parsed(T) {
    return json.parse(T, allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}

/// Validated JSON objects, written without decoding.
const RawObjects = struct {
    items: []const []const u8,

    pub fn jsonStringify(self: RawObjects, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginArray();
        for (self.items) |item| try w.print("{s}", .{item});
        try w.endArray();
    }
};

/// Omits null fields.
fn stringify(allocator: std.mem.Allocator, value: anytype) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(allocator, value, .{ .emit_null_optional_fields = false });
}

fn requestRoomId(client: *HttpClient, allocator: std.mem.Allocator, session: Session, path: []const u8, body: []const u8, options: Options) Error!RoomOutcome {
    var result = try send(client, allocator, session, .post, path, body, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = try parse(struct { room_id: json.String }, allocator, response.body) orelse return .{ .failed = .invalid_response };
    defer doc.deinit();
    const id = doc.value.room_id.bytes;
    if (!isRoomId(id)) return .{ .failed = .invalid_response };
    return .{ .room_id = try allocator.dupe(u8, id) };
}

/// Sends `value` as JSON to an endpoint that answers with an empty object.
fn perform(client: *HttpClient, allocator: std.mem.Allocator, session: Session, method: Method, path: []const u8, value: anytype, options: Options) Error!Outcome {
    const body = try stringify(allocator, value);
    defer allocator.free(body);
    var result = try send(client, allocator, session, method, path, body, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = try parse(struct {}, allocator, response.body) orelse return .{ .failed = .invalid_response };
    doc.deinit();
    return .done;
}

const Method = enum { post, put };

const Result = union(enum) {
    /// Status 200.
    ok: HttpClient.Response,
    failed: Failure,
};

/// `path` is already percent-encoded.
fn send(client: *HttpClient, allocator: std.mem.Allocator, session: Session, method: Method, path: []const u8, body: []const u8, options: Options) Error!Result {
    const target = endpoint.url(allocator, session.base_url, session.scheme_policy, path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target);
    if (!secret.isValidToken(session.access_token)) return .{ .failed = .invalid_access_token };
    const auth_header = try endpoint.formatBearerHeader(allocator, session.access_token);
    defer secret.freeSecret(allocator, auth_header);

    const post_options: HttpClient.PostOptions = .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = &.{.{ .name = "authorization", .value = auth_header }},
        .credential_policy = endpoint.credentialPolicy(session.scheme_policy),
    };
    var response = (switch (method) {
        .post => client.post(allocator, target, body, post_options),
        .put => client.put(allocator, target, body, post_options),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    if (response.status == 200) return .{ .ok = response };
    defer response.deinit(allocator);
    return .{ .failed = try transport_error.statusFailure(Failure, allocator, response) };
}
