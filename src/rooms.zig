//! Matrix v1.19 room creation, upgrades, membership, moderation, member and state access, redaction,
//! typing, receipts, read markers and filter upload.
//!
//! Every function sends one authenticated request, without retries or redirects. Only `setUserLevel`
//! sends two, a read and then a write. Each function validates its input before connecting and zeroes
//! the temporary `Authorization` header buffer before freeing it.
//! The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const community_events = @import("community_events.zig");
const endpoint = @import("endpoint.zig");
const Event = @import("Event.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const Sent = @import("send.zig").Sent;
const ServerName = @import("ServerName.zig");
const Session = @import("auth.zig").Session;
const sync = @import("sync.zig");
const SyncStore = @import("SyncStore.zig");
const errors = @import("errors.zig");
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
    matrix_error: errors.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    /// HTTP 200 response that is not a JSON object or lacks a valid ID.
    invalid_response,
    transport: errors.TransportFailure,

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

pub const UpgradeOutcome = union(enum) {
    upgraded: struct {
        /// Validated with `RoomId.parse`.
        replacement_room: []u8,
    },
    failed: Failure,

    pub fn deinit(self: *UpgradeOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .upgraded => |upgraded| allocator.free(upgraded.replacement_room),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const EventOutcome = union(enum) {
    sent: Sent,
    failed: Failure,

    pub fn deinit(self: *EventOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .sent => |sent| allocator.free(sent.event_id),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const StateOutcome = union(enum) {
    /// The content JSON object of the state event, as the server sent it.
    content: []u8,
    failed: Failure,

    pub fn deinit(self: *StateOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .content => |bytes| allocator.free(bytes),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Owns the response body and the events that borrow it.
pub const Members = struct {
    body: []u8,
    doc: std.json.Parsed(MembersDoc),

    const MembersDoc = struct { chunk: []const sync.RawEvent };

    pub fn deinit(self: *Members, allocator: std.mem.Allocator) void {
        self.doc.deinit();
        allocator.free(self.body);
        self.* = undefined;
    }

    /// `m.room.member` events, undecoded until `RawEvent.decode`. Valid until `deinit`.
    pub fn events(self: *const Members) []const sync.RawEvent {
        return self.doc.value.chunk;
    }
};

pub const MembersOutcome = union(enum) {
    members: Members,
    failed: Failure,

    pub fn deinit(self: *MembersOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .members => |*found| found.deinit(allocator),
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

/// For `CreateRequest.creation_content`, so that the room is a Space.
pub const space_creation_content = "{\"type\":\"m.space\"}";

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
    /// Identifier of at most 32 characters. The server picks its default version when null.
    room_version: ?[]const u8 = null,
    /// A JSON object merged into `m.room.create`, for example `space_creation_content`. Sent unchanged.
    creation_content: ?[]const u8 = null,
    /// A JSON object merged into the initial `m.room.power_levels`. Sent unchanged.
    power_level_content_override: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/createRoom`. Repeating it after an unknown result can create a second room.
pub fn create(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: CreateRequest, options: Options) Error!RoomOutcome {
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
        .room_version = request.room_version,
        .creation_content = if (request.creation_content) |bytes| json.RawObject{ .bytes = bytes } else null,
        .power_level_content_override = if (request.power_level_content_override) |bytes| json.RawObject{ .bytes = bytes } else null,
    });
    defer allocator.free(body);
    return requestRoomId(client, allocator, session, "/_matrix/client/v3/createRoom", body, options);
}

fn isValidCreate(allocator: std.mem.Allocator, request: CreateRequest) error{OutOfMemory}!bool {
    if (!isText(request.name) or !isText(request.topic) or !isText(request.room_alias_name)) return false;
    if (request.room_alias_name) |name| if (name.len == 0 or std.mem.findAny(u8, name, ":\x00") != null) return false;
    for (request.invite) |user| _ = UserId.parseHistorical(user) catch return false;
    for (request.initial_state) |event| if (!try json.isObject(allocator, event)) return false;
    if (request.room_version) |version| if (version.len == 0 or version.len > 32 or !isText(version)) return false;
    for ([_]?[]const u8{ request.creation_content, request.power_level_content_override }) |optional| {
        if (optional) |bytes| if (!try json.isObject(allocator, bytes)) return false;
    }
    return true;
}

pub const UpgradeRequest = struct {
    room_id: []const u8,
    /// Nonempty UTF-8 without NUL. The server answers `M_UNSUPPORTED_ROOM_VERSION` for a version it
    /// does not support.
    new_version: []const u8,
};

/// `POST /_matrix/client/v3/rooms/{roomId}/upgrade`. Replaces the room with a new one and needs the
/// power level to send `m.room.tombstone`. Repeating it after an unknown result can create a second
/// room.
pub fn upgrade(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: UpgradeRequest, options: Options) Error!UpgradeOutcome {
    const version = request.new_version;
    if (!isRoomId(request.room_id) or version.len == 0 or std.mem.findScalar(u8, version, 0) != null or !isText(version))
        return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/upgrade", .{uri.escaped(request.room_id)});
    defer allocator.free(path);
    const body = try stringify(allocator, .{ .new_version = version });
    defer allocator.free(body);
    var result = try send(client, allocator, session, .post, path, body, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = try parse(struct { replacement_room: json.String }, allocator, response.body) orelse return .{ .failed = .invalid_response };
    defer doc.deinit();
    const id = doc.value.replacement_room.bytes;
    if (!isRoomId(id)) return .{ .failed = .invalid_response };
    return .{ .upgraded = .{ .replacement_room = try allocator.dupe(u8, id) } };
}

pub const JoinRequest = struct {
    /// A room ID or alias.
    room: []const u8,
    /// Server names through which to join, for a room the homeserver does not know.
    via: []const []const u8 = &.{},
    reason: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/join/{roomIdOrAlias}`.
pub fn join(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: JoinRequest, options: Options) Error!RoomOutcome {
    if (!isValidJoin(request)) return .{ .failed = .invalid_request };
    return joinOrKnock(client, allocator, session, "join", request, options);
}

pub const KnockRequest = JoinRequest;

/// `POST /_matrix/client/v3/knock/{roomIdOrAlias}`. The room must allow knocking.
pub fn knock(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: KnockRequest, options: Options) Error!RoomOutcome {
    if (!isValidJoin(request)) return .{ .failed = .invalid_request };
    return joinOrKnock(client, allocator, session, "knock", request, options);
}

fn joinOrKnock(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, action: []const u8, request: JoinRequest, options: Options) Error!RoomOutcome {
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writeJoinPath(&path.writer, action, request) catch return error.OutOfMemory;
    const body = try stringify(allocator, .{ .reason = request.reason });
    defer allocator.free(body);
    return requestRoomId(client, allocator, session, path.written(), body, options);
}

fn isValidJoin(request: JoinRequest) bool {
    if (!isRoomId(request.room)) _ = identifiers.RoomAlias.parse(request.room) catch return false;
    for (request.via) |server| _ = ServerName.parse(server) catch return false;
    return isText(request.reason);
}

fn writeJoinPath(w: *std.Io.Writer, action: []const u8, request: JoinRequest) std.Io.Writer.Error!void {
    try w.print("/_matrix/client/v3/{s}/{f}", .{ action, uri.escaped(request.room) });
    for (request.via, 0..) |server, i| try w.print("{s}via={f}", .{ if (i == 0) "?" else "&", uri.escaped(server) });
}

/// `POST /_matrix/client/v3/rooms/{roomId}/leave`. Also rejects an invite.
pub fn leave(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: []const u8, reason: ?[]const u8, options: Options) Error!Outcome {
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
pub fn invite(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: InviteRequest, options: Options) Error!Outcome {
    if (!isRoomId(request.room_id) or !isText(request.reason)) return .{ .failed = .invalid_request };
    _ = UserId.parseHistorical(request.user_id) catch return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/invite", .{uri.escaped(request.room_id)});
    defer allocator.free(path);
    return perform(client, allocator, session, .post, path, .{ .user_id = request.user_id, .reason = request.reason }, options);
}

pub const ModerationRequest = struct {
    room_id: []const u8,
    /// Must pass `UserId.parseHistorical`.
    user_id: []const u8,
    reason: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/rooms/{roomId}/kick`. Needs the power level to kick.
pub fn kick(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: ModerationRequest, options: Options) Error!Outcome {
    return moderate(client, allocator, session, "kick", request, options);
}

/// `POST /_matrix/client/v3/rooms/{roomId}/ban`. Needs the power level to ban.
pub fn ban(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: ModerationRequest, options: Options) Error!Outcome {
    return moderate(client, allocator, session, "ban", request, options);
}

/// `POST /_matrix/client/v3/rooms/{roomId}/unban`. Needs the power level to ban.
pub fn unban(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: ModerationRequest, options: Options) Error!Outcome {
    return moderate(client, allocator, session, "unban", request, options);
}

fn moderate(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, action: []const u8, request: ModerationRequest, options: Options) Error!Outcome {
    if (!isRoomId(request.room_id) or !isText(request.reason)) return .{ .failed = .invalid_request };
    _ = UserId.parseHistorical(request.user_id) catch return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/{s}", .{ uri.escaped(request.room_id), action });
    defer allocator.free(path);
    return perform(client, allocator, session, .post, path, .{ .user_id = request.user_id, .reason = request.reason }, options);
}

pub const Membership = enum { join, invite, knock, leave, ban };

pub const MembersRequest = struct {
    room_id: []const u8,
    /// Nonempty sync or `/messages` token. The server uses the current state when null.
    at: ?[]const u8 = null,
    /// Only members with this membership.
    membership: ?Membership = null,
    /// Only members without this membership.
    not_membership: ?Membership = null,
};

/// `GET /_matrix/client/v3/rooms/{roomId}/members`. The default `Options.max_body_bytes` can be
/// too small for a large room.
pub fn members(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: MembersRequest, options: Options) Error!MembersOutcome {
    if (!isRoomId(request.room_id)) return .{ .failed = .invalid_request };
    if (request.at) |token| if (token.len == 0) return .{ .failed = .invalid_request };
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writeMembersPath(&path.writer, request) catch return error.OutOfMemory;
    var result = try send(client, allocator, session, .get, path.written(), "", options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    errdefer response.deinit(allocator);
    // Like sync, so that a malformed event, such as one with duplicate keys, stays isolated in its `RawEvent`.
    const doc = json.bounded(decodeMembers, allocator, response.body, error.ValueTooLong) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            response.deinit(allocator);
            return .{ .failed = .invalid_response };
        },
    };
    const body = response.body;
    response.body = &.{}; // Now owned by the outcome.
    response.deinit(allocator);
    return .{ .members = .{ .body = body, .doc = doc } };
}

fn decodeMembers(allocator: std.mem.Allocator, body: []const u8) json.Error!std.json.Parsed(Members.MembersDoc) {
    return std.json.parseFromSlice(Members.MembersDoc, allocator, body, .{ .ignore_unknown_fields = true });
}

fn writeMembersPath(w: *std.Io.Writer, request: MembersRequest) std.Io.Writer.Error!void {
    try w.print(rooms_path ++ "{f}/members", .{uri.escaped(request.room_id)});
    var separator: u8 = '?';
    if (request.at) |token| {
        try w.print("{c}at={f}", .{ separator, uri.escaped(token) });
        separator = '&';
    }
    if (request.membership) |kind| {
        try w.print("{c}membership={s}", .{ separator, @tagName(kind) });
        separator = '&';
    }
    if (request.not_membership) |kind| try w.print("{c}not_membership={s}", .{ separator, @tagName(kind) });
}

pub const StateRequest = struct {
    room_id: []const u8,
    /// Nonempty UTF-8 without NUL, and not `.` or `..`.
    event_type: []const u8,
    /// UTF-8 without NUL, and not `.` or `..`. Empty for the usual single state event.
    state_key: []const u8 = "",
};

/// `GET /_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}`. The server answers 404
/// `M_NOT_FOUND` when the room has no such state.
pub fn getState(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: StateRequest, options: Options) Error!StateOutcome {
    if (!isValidState(request.room_id, request.event_type, request.state_key)) return .{ .failed = .invalid_request };
    const path = try statePath(allocator, request.room_id, request.event_type, request.state_key);
    defer allocator.free(path);
    var result = try send(client, allocator, session, .get, path, "", options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    errdefer response.deinit(allocator);
    if (!try json.isObject(allocator, response.body)) {
        response.deinit(allocator);
        return .{ .failed = .invalid_response };
    }
    const body = response.body;
    response.body = &.{}; // Now owned by the outcome.
    response.deinit(allocator);
    return .{ .content = body };
}

pub const PutStateRequest = struct {
    room_id: []const u8,
    /// As `StateRequest.event_type`.
    event_type: []const u8,
    /// As `StateRequest.state_key`.
    state_key: []const u8 = "",
    /// A JSON object, sent unchanged.
    content: []const u8,
};

/// `PUT /_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}`. Repeating it after an
/// unknown result can send a second state event.
pub fn putState(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: PutStateRequest, options: Options) Error!EventOutcome {
    if (!isValidState(request.room_id, request.event_type, request.state_key) or !try json.isObject(allocator, request.content))
        return .{ .failed = .invalid_request };
    const path = try statePath(allocator, request.room_id, request.event_type, request.state_key);
    defer allocator.free(path);
    return requestEventId(client, allocator, session, path, request.content, options);
}

pub const UserLevelRequest = struct {
    room_id: []const u8,
    /// Must pass `UserId.parseHistorical`.
    user_id: []const u8,
    /// From -(2^53 - 1) to 2^53 - 1.
    level: i64,
};

/// Only `sent` and `failed` can have changed the room.
pub const UserLevelOutcome = union(enum) {
    sent: Sent,
    /// The user created the room or is an additional creator. From room version 12 on, the level of
    /// creators is infinite and cannot be set.
    creator,
    /// The store has no usable `m.room.create` for the room, the user has not joined it, or the SDK
    /// does not know the room version.
    unknown_creators,
    /// The current power levels could not be read. `invalid_response` also means that they are
    /// malformed for the room version, and 404 `M_NOT_FOUND` that the room has none.
    read_failed: Failure,
    /// Invalid input, or the write failed. `Failure` says when it may have been applied.
    failed: Failure,

    pub fn deinit(self: *UserLevelOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .sent => |sent| allocator.free(sent.event_id),
            .creator, .unknown_creators => {},
            .read_failed, .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Sets the power level of one user. Reads the current `m.room.power_levels` with `getState`, changes
/// the user's entry and sends everything else back with `putState`. `options` apply to each request.
///
/// `store` only provides the room version and creators. It stays unchanged until the next sync. Do not
/// change it during the call. Matrix has no conditional write, so a change that someone else makes
/// between the two requests is lost.
pub fn setUserLevel(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, store: *const SyncStore, request: UserLevelRequest, options: Options) Error!UserLevelOutcome {
    if (!isRoomId(request.room_id) or @abs(request.level) > std.math.maxInt(u53)) return .{ .failed = .invalid_request };
    _ = UserId.parseHistorical(request.user_id) catch return .{ .failed = .invalid_request };
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const create_event = try createEvent(arena, store, request.room_id) orelse return .unknown_creators;
    const version = create_event.room_version;
    if (version == .unknown) return .unknown_creators;
    if (version.hasAdditionalCreators() and create_event.isCreator(request.user_id)) return .creator;

    const event_type = "m.room.power_levels";
    var current = try getState(client, allocator, session, .{ .room_id = request.room_id, .event_type = event_type }, options);
    const bytes = switch (current) {
        .content => |bytes| bytes,
        .failed => |reason| return .{ .read_failed = reason },
    };
    defer current.deinit(allocator);
    const doc = try parse(std.json.Value, arena, bytes) orelse return .{ .read_failed = .invalid_response };
    var content = doc.value;
    var raw: std.json.ObjectMap = .empty;
    try raw.put(arena, "type", .{ .string = event_type });
    try raw.put(arena, "state_key", .{ .string = "" });
    try raw.put(arena, "content", content);
    const event = Event.fromValue(.{ .object = raw }) catch return .{ .read_failed = .invalid_response };
    _ = community_events.PowerLevels.parse(event, version) catch return .{ .read_failed = .invalid_response };

    const users = try content.object.getOrPut(arena, "users");
    if (!users.found_existing) users.value_ptr.* = .{ .object = .empty };
    try users.value_ptr.object.put(arena, request.user_id, .{ .integer = request.level });
    const changed = try stringify(arena, content);
    return switch (try putState(client, allocator, session, .{ .room_id = request.room_id, .event_type = event_type, .content = changed }, options)) {
        .sent => |sent| .{ .sent = sent },
        .failed => |reason| .{ .failed = reason },
    };
}

/// Null unless the user has joined the room and its `m.room.create` is valid. The result lives in `arena`.
fn createEvent(arena: std.mem.Allocator, store: *const SyncStore, room_id: []const u8) error{OutOfMemory}!?community_events.Create {
    const room = store.rooms.getPtr(room_id) orelse return null;
    if (room.membership != .join) return null;
    const raw = room.stateEvent("m.room.create", "") orelse return null;
    const event = raw.decode(arena) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvent => return null,
    };
    return community_events.Create.parse(event.value) catch null;
}

pub const RedactRequest = struct {
    room_id: []const u8,
    /// The event to redact.
    event_id: []const u8,
    /// Nonempty UTF-8 without NUL, and not `.` or `..`. See `send.newTransactionId`.
    transaction_id: []const u8,
    /// UTF-8. Redactions are never encrypted, so the server can read it, also in an encrypted room.
    reason: ?[]const u8 = null,
};

/// `PUT /_matrix/client/v3/rooms/{roomId}/redact/{eventId}/{txnId}`. Repeating it with the same
/// device and transaction ID is idempotent: the server returns the first event ID.
pub fn redact(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: RedactRequest, options: Options) Error!EventOutcome {
    const txn = request.transaction_id;
    if (!isRoomId(request.room_id) or !isEventId(request.event_id) or txn.len == 0 or !uri.isSegment(txn) or !isText(request.reason))
        return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, rooms_path ++ "{f}/redact/{f}/{f}", .{ uri.escaped(request.room_id), uri.escaped(request.event_id), uri.escaped(txn) });
    defer allocator.free(path);
    const body = try stringify(allocator, .{ .reason = request.reason });
    defer allocator.free(body);
    return requestEventId(client, allocator, session, path, body, options);
}

fn requestEventId(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, path: []const u8, body: []const u8, options: Options) Error!EventOutcome {
    var result = try send(client, allocator, session, .put, path, body, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = try parse(struct { event_id: json.String }, allocator, response.body) orelse return .{ .failed = .invalid_response };
    defer doc.deinit();
    const id = doc.value.event_id.bytes;
    if (!isEventId(id)) return .{ .failed = .invalid_response };
    return .{ .sent = .{ .event_id = try allocator.dupe(u8, id) } };
}

fn isValidState(room_id: []const u8, event_type: []const u8, state_key: []const u8) bool {
    return isRoomId(room_id) and event_type.len != 0 and uri.isSegment(event_type) and uri.isSegment(state_key);
}

/// The state key is left out when empty, as the specification allows.
fn statePath(allocator: std.mem.Allocator, room_id: []const u8, event_type: []const u8, state_key: []const u8) error{OutOfMemory}![]u8 {
    if (state_key.len == 0) return std.fmt.allocPrint(allocator, rooms_path ++ "{f}/state/{f}", .{ uri.escaped(room_id), uri.escaped(event_type) });
    return std.fmt.allocPrint(allocator, rooms_path ++ "{f}/state/{f}/{f}", .{ uri.escaped(room_id), uri.escaped(event_type), uri.escaped(state_key) });
}

pub const Typing = struct {
    room_id: []const u8,
    typing: bool,
    /// How long the server shows the user as typing. Not sent when `typing` is false.
    timeout_ms: u64 = 30_000,
};

/// `PUT /_matrix/client/v3/rooms/{roomId}/typing/{userId}` for the session's user.
pub fn setTyping(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, typing: Typing, options: Options) Error!Outcome {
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
pub fn sendReceipt(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, receipt: Receipt, options: Options) Error!Outcome {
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
pub fn setReadMarkers(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, markers: ReadMarkers, options: Options) Error!Outcome {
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
pub fn uploadFilter(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, filter: []const u8, options: Options) Error!FilterOutcome {
    if (!try json.isObject(allocator, filter)) return .{ .failed = .invalid_request };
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

fn requestRoomId(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, path: []const u8, body: []const u8, options: Options) Error!RoomOutcome {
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

fn perform(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, method: endpoint.Method, path: []const u8, value: anytype, options: Options) Error!Outcome {
    return endpoint.perform(Outcome, client, allocator, session, method, path, value, requestOptions(options));
}

fn send(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, method: endpoint.Method, path: []const u8, body: []const u8, options: Options) Error!endpoint.Result(Failure) {
    return endpoint.send(Failure, client, allocator, session, method, path, body, requestOptions(options));
}

fn requestOptions(options: Options) endpoint.Options {
    return .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout };
}
