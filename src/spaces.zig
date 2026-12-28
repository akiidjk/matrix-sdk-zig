//! Matrix v1.19 Spaces: `GET /_matrix/client/v1/rooms/{roomId}/hierarchy`, which also covers rooms the
//! user has not joined, changes to the children of a Space, and lookups in the state of joined rooms
//! in a `SyncStore`.
const std = @import("std");
const community_events = @import("community_events.zig");
const endpoint = @import("endpoint.zig");
const Event = @import("Event.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const permissions = @import("permissions.zig");
const room_summary = @import("room_summary.zig");
const string = room_summary.string;
const rooms_api = @import("rooms.zig");
const secret = @import("secret.zig");
const ServerName = @import("ServerName.zig");
const Session = @import("auth.zig").Session;
const sync = @import("sync.zig");
const SyncStore = @import("SyncStore.zig");
const errors = @import("errors.zig");
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");
const RoomId = identifiers.RoomId;
const SpaceChild = community_events.SpaceChild;
const SpaceParent = community_events.SpaceParent;
const Value = std.json.Value;

pub const default_max_body_bytes: usize = 16 * 1024 * 1024;

/// Slices are borrowed for the duration of the call.
pub const HierarchyRequest = struct {
    room_id: []const u8,
    /// `next_batch` of the previous page. Keep `max_depth` and `suggested_only` unchanged between pages.
    from: ?[]const u8 = null,
    /// At least 1. The server applies its own default and maximum.
    limit: ?u32 = null,
    /// 0 returns only the room itself. The server applies its own default and maximum.
    max_depth: ?u32 = null,
    /// Only follow children marked as suggested.
    suggested_only: bool = false,
};

pub const HierarchyOptions = struct {
    max_body_bytes: usize = default_max_body_bytes,
    /// Total deadline including retries.
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

/// A room as the server describes it. Optional fields of the wrong type read as absent.
pub const HierarchyRoom = struct {
    room_id: RoomId,
    num_joined_members: u64,
    world_readable: bool,
    guest_can_join: bool,
    name: ?[]const u8,
    topic: ?[]const u8,
    avatar_url: ?[]const u8,
    canonical_alias: ?identifiers.RoomAlias,
    room_type: ?[]const u8,
    /// `.public` when absent, as specified.
    join_rule: community_events.JoinRule,
    /// Rooms whose members may join a restricted room.
    allowed_room_ids: []const RoomId,
    room_version: ?community_events.RoomVersion,
    /// The encryption algorithm. Null does not prove that the room is unencrypted.
    encryption: ?[]const u8,
    /// Ordered by `SpaceChild.lessThan`, without malformed events and removed children.
    /// The server can list children here that it does not return as rooms.
    children: []const SpaceChild,
    raw: Value,

    pub fn isSpace(self: HierarchyRoom) bool {
        return std.mem.eql(u8, self.room_type orelse return false, "m.space");
    }
};

/// Independent of the response body.
pub const HierarchyPage = struct {
    arena: std.heap.ArenaAllocator,
    /// In server order, which is depth first. The same room can appear more than once.
    rooms: []const HierarchyRoom,
    /// Null when no rooms remain.
    next_batch: ?[]const u8,
    /// Entries skipped because they lack a valid required field.
    malformed_rooms: usize,

    pub fn deinit(self: *HierarchyPage) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const ParseError = error{ InvalidHierarchyResponse, OutOfMemory };

/// Parses a 200 response body.
pub fn parsePage(allocator: std.mem.Allocator, body: []const u8) ParseError!HierarchyPage {
    return json.bounded(decodePage, allocator, body, error.InvalidHierarchyResponse);
}

fn decodePage(allocator: std.mem.Allocator, body: []const u8) ParseError!HierarchyPage {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    // Entries stay raw at first, so a malformed one does not reject the page.
    const Envelope = struct { rooms: []const sync.RawEvent, next_batch: ?json.String = null };
    const envelope = std.json.parseFromSliceLeaky(Envelope, a, body, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidHierarchyResponse,
    };
    if (envelope.next_batch) |token| if (token.bytes.len == 0) return error.InvalidHierarchyResponse;
    var rooms: std.ArrayList(HierarchyRoom) = .empty;
    for (envelope.rooms) |raw| {
        const doc = json.parse(Value, a, raw.bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        try rooms.append(a, try decodeRoom(a, doc.value) orelse continue);
    }
    return .{
        .arena = arena,
        .rooms = rooms.items,
        .next_batch = if (envelope.next_batch) |token| token.bytes else null,
        .malformed_rooms = envelope.rooms.len - rooms.items.len,
    };
}

fn decodeRoom(a: std.mem.Allocator, raw: Value) error{OutOfMemory}!?HierarchyRoom {
    const room = room_summary.decode(raw) orelse return null;
    var children: std.ArrayList(SpaceChild) = .empty;
    for (array(raw, "children_state") orelse return null) |item| {
        const event = Event.fromValue(item) catch continue;
        const link = SpaceChild.parse(event) catch continue;
        try children.append(a, link orelse continue);
    }
    std.mem.sort(SpaceChild, children.items, {}, SpaceChild.lessThan);
    var allowed: std.ArrayList(RoomId) = .empty;
    for (array(raw, "allowed_room_ids") orelse &.{}) |item| {
        if (item == .string) try allowed.append(a, RoomId.parse(item.string) catch continue);
    }
    return .{
        .room_id = room.room_id,
        .num_joined_members = room.num_joined_members,
        .world_readable = room.world_readable,
        .guest_can_join = room.guest_can_join,
        .name = room.name,
        .topic = room.topic,
        .avatar_url = room.avatar_url,
        .canonical_alias = room.canonical_alias,
        .room_type = room.room_type,
        .join_rule = room.join_rule,
        .allowed_room_ids = allowed.items,
        .room_version = if (string(raw, "room_version")) |text| community_events.RoomVersion.parse(text) else null,
        .encryption = string(raw, "encryption"),
        .children = children.items,
        .raw = raw,
    };
}

fn array(object: Value, name: []const u8) ?[]const Value {
    const value = object.object.get(name) orelse return null;
    return if (value == .array) value.array.items else null;
}

pub const Failure = rooms_api.Failure;

pub const HierarchyOutcome = union(enum) {
    page: HierarchyPage,
    failed: Failure,

    pub fn deinit(self: *HierarchyOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

pub const HierarchyError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Requests one page of the rooms below a space that the user can see. Never follows redirects.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned outcome and must call `deinit`.
pub fn hierarchy(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    request: HierarchyRequest,
    options: HierarchyOptions,
) HierarchyError!HierarchyOutcome {
    if (!isValid(request)) return .{ .failed = .invalid_request };
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writePath(&path.writer, request) catch return error.OutOfMemory;
    const target = endpoint.url(allocator, session.base_url, session.scheme_policy, path.written()) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target);
    if (!secret.isValidToken(session.access_token)) return .{ .failed = .invalid_access_token };
    const auth_header = try endpoint.formatBearerHeader(allocator, session.access_token);
    defer secret.freeSecret(allocator, auth_header);

    var response = client.get(allocator, target, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
        .headers = &.{.{ .name = "authorization", .value = auth_header }},
        .credential_policy = endpoint.credentialPolicy(session.scheme_policy),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = errors.map(err) } },
    };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try errors.statusFailure(Failure, allocator, response) };
    const page = parsePage(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidHierarchyResponse => return .{ .failed = .invalid_response },
    };
    return .{ .page = page };
}

/// Slices are borrowed for the duration of the call.
pub const AddChildRequest = struct {
    space_id: []const u8,
    /// The room or Space to add.
    room_id: []const u8,
    /// Names of servers through which others can join the child. At least one.
    via: []const []const u8,
    /// Sorts the children: one to 50 bytes between U+0020 and U+007E. Children without it come last.
    order: ?[]const u8 = null,
    suggested: bool = false,
};

/// Adds a child to a Space with one `rooms.putState` of `m.space.child`. Replaces the whole event of an
/// existing child, so repeat its `order` and `suggested` to keep them. Does not check that
/// `space_id` is a Space, and does not send `m.space.parent` to the child.
pub fn addChild(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: AddChildRequest, options: rooms_api.Options) rooms_api.Error!rooms_api.EventOutcome {
    if (!isValidChild(request)) return .{ .failed = .invalid_request };
    const content = try std.json.Stringify.valueAlloc(allocator, .{
        .via = request.via,
        .order = request.order,
        .suggested = if (request.suggested) true else null,
    }, .{ .emit_null_optional_fields = false });
    defer allocator.free(content);
    return putChild(client, allocator, session, request.space_id, request.room_id, content, options);
}

pub const RemoveChildRequest = struct { space_id: []const u8, room_id: []const u8 };

/// Removes a child from a Space with one `rooms.putState` of an empty `m.space.child`, also if it is
/// not a child. The room itself and its `m.space.parent` stay.
pub fn removeChild(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: RemoveChildRequest, options: rooms_api.Options) rooms_api.Error!rooms_api.EventOutcome {
    _ = RoomId.parse(request.room_id) catch return .{ .failed = .invalid_request };
    return putChild(client, allocator, session, request.space_id, request.room_id, "{}", options);
}

fn putChild(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, space_id: []const u8, room_id: []const u8, content: []const u8, options: rooms_api.Options) rooms_api.Error!rooms_api.EventOutcome {
    return rooms_api.putState(client, allocator, session, .{
        .room_id = space_id,
        .event_type = "m.space.child",
        .state_key = room_id,
        .content = content,
    }, options);
}

fn isValidChild(request: AddChildRequest) bool {
    _ = RoomId.parse(request.room_id) catch return false;
    if (request.via.len == 0) return false;
    for (request.via) |server| _ = ServerName.parse(server) catch return false;
    const order = request.order orelse return true;
    if (order.len == 0 or order.len > 50) return false;
    for (order) |byte| if (!std.ascii.isPrint(byte)) return false;
    return true;
}

fn isValid(request: HierarchyRequest) bool {
    _ = RoomId.parse(request.room_id) catch return false;
    if (request.from) |token| if (token.len == 0) return false;
    if (request.limit) |limit| if (limit == 0) return false;
    return true;
}

fn writePath(w: *std.Io.Writer, request: HierarchyRequest) std.Io.Writer.Error!void {
    try w.print("/_matrix/client/v1/rooms/{f}/hierarchy", .{uri.escaped(request.room_id)});
    var separator: u8 = '?';
    if (request.suggested_only) {
        try w.print("{c}suggested_only=true", .{separator});
        separator = '&';
    }
    if (request.limit) |limit| {
        try w.print("{c}limit={d}", .{ separator, limit });
        separator = '&';
    }
    if (request.max_depth) |depth| {
        try w.print("{c}max_depth={d}", .{ separator, depth });
        separator = '&';
    }
    if (request.from) |token| try w.print("{c}from={f}", .{ separator, uri.escaped(token) });
}

pub const WalkOptions = struct {
    /// 0 returns only the root.
    max_depth: ?usize = null,
    /// Only follow children marked as suggested.
    suggested_only: bool = false,
};

pub const Expansion = enum {
    /// The children follow this node.
    expanded,
    /// Not a joined space, so the store knows no children.
    leaf,
    /// A space whose children follow another of its nodes. This also breaks cycles.
    repeated,
    /// A space at `WalkOptions.max_depth`.
    truncated,
};

pub const Node = struct {
    room_id: []const u8,
    /// Index in `Tree.nodes`. Null for the root.
    parent: ?usize,
    depth: usize,
    /// The parent's `m.space.child` event, with `via` for joining the room. Null for the root.
    link: ?SpaceChild,
    expansion: Expansion,
};

/// Independent of the store.
pub const Tree = struct {
    arena: std.heap.ArenaAllocator,
    /// Depth first from the root, siblings ordered by `SpaceChild.lessThan`.
    /// A room has one node for each expanded space that lists it.
    nodes: []const Node,

    pub fn deinit(self: *Tree) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Walks the joined spaces below `root`. Each space is expanded once, where it is closest to the
/// root, so a depth limit never hides a room within reach. Skips malformed events and removed
/// children. `hierarchy` can return the children of spaces that are not joined.
pub fn walk(allocator: std.mem.Allocator, store: *const SyncStore, root: []const u8, options: WalkOptions) error{OutOfMemory}!Tree {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();

    // Breadth first, to find how close each room is to the root.
    const Found = struct { depth: usize, is_space: bool = false, expanded: bool = false, children: []const SpaceChild = &.{} };
    var found: std.array_hash_map.String(Found) = .empty;
    const root_id = try a.dupe(u8, root);
    try found.put(a, root_id, .{ .depth = 0 });
    var next: usize = 0;
    while (next < found.count()) : (next += 1) {
        const space = try joinedSpace(allocator, store, found.keys()[next]) orelse continue;
        const depth = found.values()[next].depth;
        found.values()[next].is_space = true;
        if (depth == options.max_depth) continue;
        const children = try childrenOf(a, space, options.suggested_only);
        found.values()[next].children = children;
        for (children) |link| {
            const slot = try found.getOrPut(a, link.room_id.bytes);
            if (!slot.found_existing) slot.value_ptr.* = .{ .depth = depth + 1 };
        }
    }

    // Then depth first. The stack is explicit because room members decide how deep the tree is.
    const Pending = struct { room_id: []const u8, parent: ?usize = null, link: ?SpaceChild = null };
    var nodes: std.ArrayList(Node) = .empty;
    var stack: std.ArrayList(Pending) = .empty;
    try stack.append(a, .{ .room_id = root_id });
    while (stack.pop()) |pending| {
        const depth = if (pending.parent) |index| nodes.items[index].depth + 1 else 0;
        const room = found.getPtr(pending.room_id).?;
        const expansion: Expansion = if (!room.is_space)
            .leaf
        else if (room.depth == options.max_depth)
            .truncated
        else if (room.expanded or room.depth != depth)
            .repeated
        else
            .expanded;
        const index = nodes.items.len;
        try nodes.append(a, .{ .room_id = pending.room_id, .parent = pending.parent, .depth = depth, .link = pending.link, .expansion = expansion });
        if (expansion != .expanded) continue;
        room.expanded = true;
        var i = room.children.len;
        while (i > 0) {
            i -= 1;
            const link = room.children[i];
            try stack.append(a, .{ .room_id = link.room_id.bytes, .parent = index, .link = link });
        }
    }
    return .{ .arena = arena, .nodes = nodes.items };
}

/// Independent of the store.
pub const Parents = struct {
    arena: std.heap.ArenaAllocator,
    /// Ordered by room ID.
    items: []const SpaceParent,

    /// The main space of the room. Among several, the lowest room ID wins, as specified.
    pub fn canonical(self: Parents) ?SpaceParent {
        for (self.items) |item| if (item.canonical) return item;
        return null;
    }

    pub fn deinit(self: *Parents) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// The valid parents of a joined room. `own_user` is the user the store belongs to.
/// An `m.space.parent` event counts when the space lists the room, or when the sender of the event may
/// currently add children to the space. It does not count when the store cannot prove either, because
/// the space is not joined or lazy loading left out the sender's membership.
pub fn parents(allocator: std.mem.Allocator, store: *const SyncStore, own_user: UserId, room_id: []const u8) error{OutOfMemory}!Parents {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    var items: std.ArrayList(SpaceParent) = .empty;
    if (joinedRoom(store, room_id)) |room| {
        for (room.state.keys(), room.state.values()) |key, raw| {
            if (!std.mem.eql(u8, key.event_type, "m.space.parent")) continue;
            const claim = try decode(SpaceParent, a, raw) orelse continue;
            const space = try joinedSpace(allocator, store, claim.room_id.bytes) orelse continue;
            if (try hasChild(allocator, space, room_id) or try mayAddChild(allocator, space, own_user, claim.sender, room_id))
                try items.append(a, claim);
        }
    }
    std.mem.sort(SpaceParent, items.items, {}, struct {
        fn lessThan(_: void, x: SpaceParent, y: SpaceParent) bool {
            return std.mem.lessThan(u8, x.room_id.bytes, y.room_id.bytes);
        }
    }.lessThan);
    return .{ .arena = arena, .items = items.items };
}

/// Stripped state is unproven and the state of a left room is stale, so neither counts.
fn joinedRoom(store: *const SyncStore, room_id: []const u8) ?*const SyncStore.Room {
    const room = store.room(room_id) orelse return null;
    return if (room.membership == .join) room else null;
}

fn joinedSpace(allocator: std.mem.Allocator, store: *const SyncStore, room_id: []const u8) error{OutOfMemory}!?*const SyncStore.Room {
    const room = joinedRoom(store, room_id) orelse return null;
    const raw = room.stateEvent("m.room.create", "") orelse return null;
    var event = raw.decode(allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvent => return null,
    };
    defer event.deinit();
    const create = community_events.Create.parse(event.value) catch return null;
    return if (create.isSpace()) room else null;
}

fn childrenOf(a: std.mem.Allocator, space: *const SyncStore.Room, suggested_only: bool) error{OutOfMemory}![]const SpaceChild {
    var children: std.ArrayList(SpaceChild) = .empty;
    for (space.state.keys(), space.state.values()) |key, raw| {
        if (!std.mem.eql(u8, key.event_type, "m.space.child")) continue;
        const link = try decode(SpaceChild, a, raw) orelse continue;
        if (link.suggested or !suggested_only) try children.append(a, link);
    }
    std.mem.sort(SpaceChild, children.items, {}, SpaceChild.lessThan);
    return children.items;
}

fn hasChild(allocator: std.mem.Allocator, space: *const SyncStore.Room, room_id: []const u8) error{OutOfMemory}!bool {
    const raw = space.stateEvent("m.space.child", room_id) orelse return false;
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    return try decode(SpaceChild, scratch.allocator(), raw) != null;
}

fn mayAddChild(allocator: std.mem.Allocator, space: *const SyncStore.Room, own_user: UserId, sender: ?UserId, room_id: []const u8) error{OutOfMemory}!bool {
    const actor = sender orelse return false;
    return try permissions.check(allocator, space, own_user, actor, .{ .send_state = .{ .event_type = "m.space.child", .state_key = room_id } }) == .allowed;
}

/// Null for a malformed event or a link without a usable `via`. The result lives in the arena `a`.
fn decode(comptime T: type, a: std.mem.Allocator, raw: sync.RawEvent) error{OutOfMemory}!?T {
    const event = raw.decode(a) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvent => return null,
    };
    return T.parse(event.value) catch null;
}
