//! Matrix v1.19 room directory: room aliases, the visibility of a room and the published room list.
//!
//! Every function sends one authenticated request, without retries or redirects. It validates its
//! input before connecting and zeroes the temporary `Authorization` header buffer before freeing it.
//! The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const room_summary = @import("room_summary.zig");
const rooms = @import("rooms.zig");
const ServerName = @import("ServerName.zig");
const Session = @import("auth.zig").Session;
const sync = @import("sync.zig");
const uri = @import("uri.zig");

pub const default_max_body_bytes: usize = 16 * 1024 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const Failure = rooms.Failure;
pub const Error = endpoint.Error;
pub const Room = room_summary.Room;

pub const Resolved = struct {
    arena: std.heap.ArenaAllocator,
    /// Validated with `RoomId.parse`.
    room_id: []const u8,
    /// Servers that know the alias, usable as `rooms.JoinRequest.via`. Invalid names are left out.
    servers: []const []const u8,

    pub fn deinit(self: *Resolved) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const Aliases = struct {
    arena: std.heap.ArenaAllocator,
    /// Aliases that `RoomAlias.parse` accepts. The others are left out.
    items: []const []const u8,

    pub fn deinit(self: *Aliases) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const ResolveOutcome = union(enum) {
    resolved: Resolved,
    failed: Failure,

    pub fn deinit(self: *ResolveOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

pub const AliasesOutcome = union(enum) {
    aliases: Aliases,
    failed: Failure,

    pub fn deinit(self: *AliasesOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

pub const VisibilityOutcome = union(enum) {
    visibility: rooms.Visibility,
    failed: Failure,

    pub fn deinit(self: *VisibilityOutcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
        self.* = undefined;
    }
};

/// Unset fields are omitted. Slices are borrowed for the duration of the call.
pub const PublicRoomsRequest = struct {
    /// The server whose directory to list. Null is the homeserver.
    server: ?[]const u8 = null,
    /// At least 1.
    limit: ?u32 = null,
    /// A `next_batch` or `prev_batch` of an earlier page. Keep every other field unchanged while paging.
    since: ?[]const u8 = null,
    /// Matched against room metadata such as name, topic and alias.
    search_term: ?[]const u8 = null,
    /// A null item selects rooms without a type. Null instead of a list selects every type.
    room_types: ?[]const ?[]const u8 = null,
    /// Every network of the application services. Excludes `third_party_instance_id`.
    include_all_networks: ?bool = null,
    third_party_instance_id: ?[]const u8 = null,
};

/// Independent of the response body. A page can be empty while `next_batch` is present.
pub const Page = struct {
    arena: std.heap.ArenaAllocator,
    /// In server order.
    rooms: []const Room,
    /// Null when no rooms follow.
    next_batch: ?[]const u8,
    /// Null on the first page.
    prev_batch: ?[]const u8,
    total_room_count_estimate: ?u64,
    /// Entries skipped because they lack a valid required field.
    malformed_rooms: usize,

    pub fn deinit(self: *Page) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const PublicRoomsOutcome = union(enum) {
    page: Page,
    failed: Failure,

    pub fn deinit(self: *PublicRoomsOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

/// `GET /_matrix/client/v3/directory/room/{roomAlias}`.
pub fn resolveAlias(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, alias: []const u8, options: Options) Error!ResolveOutcome {
    if (!isAlias(alias)) return .{ .failed = .invalid_request };
    const path = try aliasPath(allocator, alias);
    defer allocator.free(path);
    var result = try send(client, allocator, session, .get, path, "", options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const resolved = parseResolved(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDirectoryResponse => return .{ .failed = .invalid_response },
    };
    return .{ .resolved = resolved };
}

/// `PUT /_matrix/client/v3/directory/room/{roomAlias}`. A taken alias fails with status 409.
pub fn createAlias(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, alias: []const u8, room_id: []const u8, options: Options) Error!rooms.Outcome {
    if (!isAlias(alias) or !isRoomId(room_id)) return .{ .failed = .invalid_request };
    const path = try aliasPath(allocator, alias);
    defer allocator.free(path);
    return perform(client, allocator, session, .put, path, .{ .room_id = room_id }, options);
}

/// `DELETE /_matrix/client/v3/directory/room/{roomAlias}`.
pub fn deleteAlias(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, alias: []const u8, options: Options) Error!rooms.Outcome {
    if (!isAlias(alias)) return .{ .failed = .invalid_request };
    const path = try aliasPath(allocator, alias);
    defer allocator.free(path);
    return perform(client, allocator, session, .delete, path, null, options);
}

/// `GET /_matrix/client/v3/rooms/{roomId}/aliases`: the aliases of the room on the homeserver.
/// The `m.room.canonical_alias` state holds the curated ones.
pub fn localAliases(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: []const u8, options: Options) Error!AliasesOutcome {
    if (!isRoomId(room_id)) return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/rooms/{f}/aliases", .{uri.escaped(room_id)});
    defer allocator.free(path);
    var result = try send(client, allocator, session, .get, path, "", options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const aliases = parseAliases(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDirectoryResponse => return .{ .failed = .invalid_response },
    };
    return .{ .aliases = aliases };
}

/// `GET /_matrix/client/v3/directory/list/room/{roomId}`: whether the published room list has the room.
pub fn getVisibility(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: []const u8, options: Options) Error!VisibilityOutcome {
    if (!isRoomId(room_id)) return .{ .failed = .invalid_request };
    const path = try visibilityPath(allocator, room_id);
    defer allocator.free(path);
    var result = try send(client, allocator, session, .get, path, "", options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const Wire = struct { visibility: json.String };
    const wire = parseBody(Wire, arena.allocator(), response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDirectoryResponse => return .{ .failed = .invalid_response },
    };
    const visibility = std.meta.stringToEnum(rooms.Visibility, wire.visibility.bytes) orelse return .{ .failed = .invalid_response };
    return .{ .visibility = visibility };
}

/// `PUT /_matrix/client/v3/directory/list/room/{roomId}`. `public` publishes the room in the room list.
pub fn setVisibility(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: []const u8, visibility: rooms.Visibility, options: Options) Error!rooms.Outcome {
    if (!isRoomId(room_id)) return .{ .failed = .invalid_request };
    const path = try visibilityPath(allocator, room_id);
    defer allocator.free(path);
    return perform(client, allocator, session, .put, path, .{ .visibility = visibility }, options);
}

/// `POST /_matrix/client/v3/publicRooms`: one page of the published room list.
pub fn publicRooms(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: PublicRoomsRequest, options: Options) Error!PublicRoomsOutcome {
    if (!isValid(request)) return .{ .failed = .invalid_request };
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writePublicRoomsPath(&path.writer, request.server) catch return error.OutOfMemory;
    const Filter = struct { generic_search_term: ?[]const u8, room_types: ?[]const ?[]const u8 };
    const filtered = request.search_term != null or request.room_types != null;
    const body = try std.json.Stringify.valueAlloc(allocator, .{
        .limit = request.limit,
        .since = request.since,
        .filter = if (filtered) Filter{ .generic_search_term = request.search_term, .room_types = request.room_types } else null,
        .include_all_networks = request.include_all_networks,
        .third_party_instance_id = request.third_party_instance_id,
    }, .{ .emit_null_optional_fields = false });
    defer allocator.free(body);
    var result = try send(client, allocator, session, .post, path.written(), body, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const page = parsePage(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDirectoryResponse => return .{ .failed = .invalid_response },
    };
    return .{ .page = page };
}

pub const ParseError = error{ InvalidDirectoryResponse, OutOfMemory };

/// Parses a 200 response body of the room list. Never fails because of a single room.
pub fn parsePage(allocator: std.mem.Allocator, body: []const u8) ParseError!Page {
    return json.bounded(decodePage, allocator, body, error.InvalidDirectoryResponse);
}

fn decodePage(allocator: std.mem.Allocator, body: []const u8) ParseError!Page {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    // Entries stay raw at first, so a malformed one does not reject the page.
    const Envelope = struct {
        chunk: []const sync.RawEvent,
        next_batch: ?json.String = null,
        prev_batch: ?json.String = null,
        total_room_count_estimate: ?sync.RawEvent = null,
    };
    const envelope = try parseBody(Envelope, a, body);
    for ([_]?json.String{ envelope.next_batch, envelope.prev_batch }) |optional| {
        if (optional) |token| if (token.bytes.len == 0) return error.InvalidDirectoryResponse;
    }
    var found: std.ArrayList(Room) = .empty;
    for (envelope.chunk) |raw| {
        const doc = json.parse(std.json.Value, a, raw.bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        try found.append(a, room_summary.decode(doc.value) orelse continue);
    }
    return .{
        .arena = arena,
        .rooms = found.items,
        .next_batch = if (envelope.next_batch) |token| token.bytes else null,
        .prev_batch = if (envelope.prev_batch) |token| token.bytes else null,
        .total_room_count_estimate = if (envelope.total_room_count_estimate) |count| std.fmt.parseUnsigned(u64, count.bytes, 10) catch null else null,
        .malformed_rooms = envelope.chunk.len - found.items.len,
    };
}

fn parseResolved(allocator: std.mem.Allocator, body: []const u8) ParseError!Resolved {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    const Wire = struct { room_id: json.String, servers: []const json.LenientString = &.{} };
    const wire = try parseBody(Wire, a, body);
    _ = identifiers.RoomId.parse(wire.room_id.bytes) catch return error.InvalidDirectoryResponse;
    var servers: std.ArrayList([]const u8) = .empty;
    for (wire.servers) |server| {
        const name = server.bytes orelse continue;
        _ = ServerName.parse(name) catch continue;
        try servers.append(a, name);
    }
    return .{ .arena = arena, .room_id = wire.room_id.bytes, .servers = servers.items };
}

fn parseAliases(allocator: std.mem.Allocator, body: []const u8) ParseError!Aliases {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    const Wire = struct { aliases: []const json.LenientString };
    const wire = try parseBody(Wire, a, body);
    var items: std.ArrayList([]const u8) = .empty;
    for (wire.aliases) |item| {
        const alias = item.bytes orelse continue;
        if (isAlias(alias)) try items.append(a, alias);
    }
    return .{ .arena = arena, .items = items.items };
}

/// The result lives in the arena `a` and does not borrow `body`.
fn parseBody(comptime T: type, a: std.mem.Allocator, body: []const u8) ParseError!T {
    return std.json.parseFromSliceLeaky(T, a, body, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDirectoryResponse,
    };
}

fn send(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, method: endpoint.Method, path: []const u8, body: []const u8, options: Options) Error!endpoint.Result(Failure) {
    return endpoint.send(Failure, client, allocator, session, method, path, body, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    });
}

fn perform(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, method: endpoint.Method, path: []const u8, value: anytype, options: Options) Error!rooms.Outcome {
    return endpoint.perform(rooms.Outcome, client, allocator, session, method, path, value, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    });
}

fn isAlias(alias: []const u8) bool {
    _ = identifiers.RoomAlias.parse(alias) catch return false;
    return true;
}

fn isRoomId(room_id: []const u8) bool {
    _ = identifiers.RoomId.parse(room_id) catch return false;
    return true;
}

fn isText(optional: ?[]const u8) bool {
    return std.unicode.utf8ValidateSlice(optional orelse return true);
}

fn isToken(optional: ?[]const u8) bool {
    const bytes = optional orelse return true;
    return bytes.len != 0 and isText(bytes);
}

fn isValid(request: PublicRoomsRequest) bool {
    if (request.server) |server| _ = ServerName.parse(server) catch return false;
    if (request.limit) |limit| if (limit == 0) return false;
    if (!isToken(request.since) or !isToken(request.third_party_instance_id) or !isText(request.search_term)) return false;
    for (request.room_types orelse &.{}) |room_type| if (!isText(room_type)) return false;
    return request.third_party_instance_id == null or request.include_all_networks != true;
}

fn aliasPath(allocator: std.mem.Allocator, alias: []const u8) error{OutOfMemory}![]u8 {
    return std.fmt.allocPrint(allocator, "/_matrix/client/v3/directory/room/{f}", .{uri.escaped(alias)});
}

fn visibilityPath(allocator: std.mem.Allocator, room_id: []const u8) error{OutOfMemory}![]u8 {
    return std.fmt.allocPrint(allocator, "/_matrix/client/v3/directory/list/room/{f}", .{uri.escaped(room_id)});
}

fn writePublicRoomsPath(w: *std.Io.Writer, server: ?[]const u8) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/client/v3/publicRooms");
    if (server) |name| try w.print("?server={f}", .{uri.escaped(name)});
}

test "fuzz room directory responses" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            const gpa = std.testing.allocator;
            if (parsePage(gpa, input)) |parsed| {
                var page = parsed;
                page.deinit();
            } else |_| {}
            if (parseResolved(gpa, input)) |parsed| {
                var resolved = parsed;
                resolved.deinit();
            } else |_| {}
            if (parseAliases(gpa, input)) |parsed| {
                var aliases = parsed;
                aliases.deinit();
            } else |_| {}
        }
    }.check, &.{
        "{\"chunk\":[{\"room_id\":\"!a:x\",\"num_joined_members\":1,\"world_readable\":true,\"guest_can_join\":true}],\"next_batch\":\"n\"}",
        "{\"room_id\":\"!r:x\",\"servers\":[\"x\"]}",
        "{\"aliases\":[\"#a:x\"]}",
    });
}
