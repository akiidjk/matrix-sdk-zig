//! In-memory account state built from `/sync` batches. Not thread-safe.
const std = @import("std");
const SyncStore = @This();
const json = @import("json.zig");
const redaction = @import("redaction.zig");
const sliding_sync = @import("sliding_sync.zig");
const StickyEvent = @import("sticky.zig").StickyEvent;
const sync = @import("sync.zig");
const RawEvent = sync.RawEvent;

allocator: std.mem.Allocator,
/// The `since` token of the next request. Null before the first batch.
next_batch: ?[]u8 = null,
/// Keyed by room ID. Left rooms stay with their last known state.
rooms: std.array_hash_map.String(Room) = .empty,
/// Global account data. The state key is always empty.
account_data: EventMap = .empty,

// ponytail: duplicates older than this window pass through; unique event IDs in storage remove the limit.
pub const recent_event_count = 256;

/// Sticky events kept per room. Beyond that, senders with the most events lose those that expire first.
pub const max_sticky_events = 512;

pub const EventKey = struct { event_type: []const u8, state_key: []const u8 = "" };

/// Latest event per key. Keys and events stay valid until the next `apply`.
pub const EventMap = std.array_hash_map.Custom(EventKey, RawEvent, struct {
    pub fn hash(_: @This(), key: EventKey) u32 {
        var hasher = std.hash.Wyhash.init(key.event_type.len);
        hasher.update(key.event_type);
        hasher.update(key.state_key);
        return @truncate(hasher.final());
    }

    pub fn eql(_: @This(), a: EventKey, b: EventKey, _: usize) bool {
        return std.mem.eql(u8, a.event_type, b.event_type) and std.mem.eql(u8, a.state_key, b.state_key);
    }
}, true);

pub const Membership = enum { join, invite, knock, leave };

pub const Room = struct {
    membership: Membership,
    /// Stripped state, which the inviting server does not prove, while `membership` is `invite` or `knock`.
    /// Incomplete for `m.room.member` when the filter lazy-loads members.
    /// An event can still fail to decode if a room member sent malformed content.
    state: EventMap = .empty,
    account_data: EventMap = .empty,
    heroes: []const []const u8 = &.{},
    joined_member_count: u64 = 0,
    invited_member_count: u64 = 0,
    highlight_count: u64 = 0,
    notification_count: u64 = 0,
    recent_event_ids: std.ArrayList([]const u8) = .empty,
    /// In order of arrival. Expired events stay until the next `applyAt`, so check `StickyEvent.isActive`.
    sticky: std.ArrayList(StickyEvent) = .empty,

    pub fn stateEvent(self: *const Room, event_type: []const u8, state_key: []const u8) ?RawEvent {
        return self.state.get(.{ .event_type = event_type, .state_key = state_key });
    }

    fn deinit(self: *Room, allocator: std.mem.Allocator) void {
        freeEvents(&self.state, allocator);
        self.state.deinit(allocator);
        freeEvents(&self.account_data, allocator);
        self.account_data.deinit(allocator);
        freeStrings(allocator, self.heroes);
        for (self.recent_event_ids.items) |id| allocator.free(id);
        self.recent_event_ids.deinit(allocator);
        for (self.sticky.items) |event| freeSticky(allocator, event);
        self.sticky.deinit(allocator);
    }

    fn isStripped(self: Room) bool {
        return self.membership == .invite or self.membership == .knock;
    }
};

/// Events the server omitted between two batches. Fetch them with `messages.get`,
/// backward from `to` to `from`. A room seen for the first time has one for its earlier history.
pub const Gap = struct {
    /// Empty when the history goes back to the start of the room.
    from: []const u8,
    /// Null when the server sent no `prev_batch`.
    to: ?[]const u8,
};

/// The latest event for a key.
pub const Write = struct { key: EventKey, event: RawEvent };

pub const TimelineEvent = struct { event_id: []const u8, event: RawEvent };

pub const RoomChange = struct {
    room_id: []const u8,
    membership: Membership,
    /// Drop all previous state before applying `state`.
    resets_state: bool = false,
    /// In order. A later write replaces an earlier one with the same key.
    /// A timeline redaction of a current event is a write of the stripped event.
    state: []const Write = &.{},
    account_data: []const Write = &.{},
    /// Null fields are unchanged.
    summary: sync.Summary = .{},
    /// Null when unchanged.
    unread: ?sync.UnreadCounts = null,
    /// Precedes `timeline`.
    gap: ?Gap = null,
    /// New events in server order, without duplicates or events that lack a type or event ID.
    timeline: []const TimelineEvent = &.{},
    /// IDs of events that are no longer sticky, because they expired or were redacted, or because the
    /// user left the room. Apply before `sticky`.
    sticky_removed: []const []const u8 = &.{},
    /// New sticky events, including those that `timeline` holds too.
    sticky: []const StickyEvent = &.{},
};

/// Everything a persistent store needs to follow this one. Save it in one transaction before the
/// next sync request, which makes the server delete `to_device`.
/// Borrows the batch and its response body.
pub const Changes = struct {
    arena: std.heap.ArenaAllocator,
    /// The checkpoint these changes start from. Null for an initial sync.
    since: ?[]const u8,
    /// The checkpoint after these changes.
    next_batch: []const u8,
    rooms: []const RoomChange,
    /// Global account data, in order.
    account_data: []const Write,
    to_device: []const RawEvent,
    /// Events skipped because their envelope could not be read.
    malformed_events: usize,

    pub fn deinit(self: *Changes) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const ApplyError = error{
    /// `since` is not the checkpoint of this store, so the batch is replayed or out of order.
    StaleBatch,
    OutOfMemory,
};

pub fn init(allocator: std.mem.Allocator) SyncStore {
    return .{ .allocator = allocator };
}

pub fn deinit(self: *SyncStore) void {
    if (self.next_batch) |token| self.allocator.free(token);
    for (self.rooms.keys(), self.rooms.values()) |id, *value| {
        self.allocator.free(id);
        value.deinit(self.allocator);
    }
    self.rooms.deinit(self.allocator);
    freeEvents(&self.account_data, self.allocator);
    self.account_data.deinit(self.allocator);
    self.* = undefined;
}

pub const SavedRoom = struct {
    membership: Membership,
    heroes: []const []const u8 = &.{},
    joined_member_count: u64 = 0,
    invited_member_count: u64 = 0,
    highlight_count: u64 = 0,
    notification_count: u64 = 0,
};

pub const RestoreError = error{ UnknownRoom, OutOfMemory };

/// The `restore` functions rebuild a store from saved `Changes`. They copy their arguments.
/// Call them on a new store, rooms first and the checkpoint last. Discard the store if one fails.
pub fn restoreRoom(self: *SyncStore, room_id: []const u8, saved: SavedRoom) error{OutOfMemory}!void {
    const gpa = self.allocator;
    try self.rooms.ensureUnusedCapacity(gpa, 1);
    std.debug.assert(!self.rooms.contains(room_id));
    const heroes = try gpa.alloc([]const u8, saved.heroes.len);
    var copied: usize = 0;
    errdefer {
        for (heroes[0..copied]) |hero| gpa.free(hero);
        gpa.free(heroes);
    }
    for (heroes, saved.heroes) |*copy, hero| {
        copy.* = try gpa.dupe(u8, hero);
        copied += 1;
    }
    self.rooms.putAssumeCapacityNoClobber(try gpa.dupe(u8, room_id), .{
        .membership = saved.membership,
        .heroes = heroes,
        .joined_member_count = saved.joined_member_count,
        .invited_member_count = saved.invited_member_count,
        .highlight_count = saved.highlight_count,
        .notification_count = saved.notification_count,
    });
}

pub fn restoreState(self: *SyncStore, room_id: []const u8, write: Write) RestoreError!void {
    const target = self.rooms.getPtr(room_id) orelse return error.UnknownRoom;
    return self.restoreEvent(&target.state, write);
}

/// Restores global account data when `room_id` is null.
pub fn restoreAccountData(self: *SyncStore, room_id: ?[]const u8, write: Write) RestoreError!void {
    const map = if (room_id) |id| &(self.rooms.getPtr(id) orelse return error.UnknownRoom).account_data else &self.account_data;
    return self.restoreEvent(map, write);
}

/// Call at most `recent_event_count` times per room, oldest event first.
pub fn restoreEventId(self: *SyncStore, room_id: []const u8, event_id: []const u8) RestoreError!void {
    const target = self.rooms.getPtr(room_id) orelse return error.UnknownRoom;
    try target.recent_event_ids.ensureUnusedCapacity(self.allocator, 1);
    target.recent_event_ids.appendAssumeCapacity(try self.allocator.dupe(u8, event_id));
}

/// Keeps the times, so what passed since the save counts.
pub fn restoreSticky(self: *SyncStore, room_id: []const u8, event: StickyEvent) RestoreError!void {
    const target = self.rooms.getPtr(room_id) orelse return error.UnknownRoom;
    try target.sticky.ensureUnusedCapacity(self.allocator, 1);
    target.sticky.appendAssumeCapacity(packSticky(try self.allocator.alloc(u8, stickyLen(event)), event));
}

pub fn restoreCheckpoint(self: *SyncStore, next_batch: []const u8) error{OutOfMemory}!void {
    std.debug.assert(self.next_batch == null);
    self.next_batch = try self.allocator.dupe(u8, next_batch);
}

fn restoreEvent(self: *SyncStore, map: *EventMap, write: Write) error{OutOfMemory}!void {
    try map.ensureUnusedCapacity(self.allocator, 1);
    const bytes = try self.allocator.alloc(u8, packedLen(write));
    putEvents(map, self.allocator, &.{pack(bytes, write)});
}

/// Valid until the next `apply`.
pub fn room(self: *const SyncStore, room_id: []const u8) ?*const Room {
    return self.rooms.getPtr(room_id);
}

/// Applies the batch returned for a request sent with `since`, then advances `next_batch`.
/// On error the visible state and `next_batch` are unchanged.
///
/// Without the time it cannot tell when sticky events expire, so it adds none. See `applyAt`.
pub fn apply(self: *SyncStore, since: ?[]const u8, batch: *const sync.Batch) ApplyError!Changes {
    return self.applyInner(since, batch, null);
}

/// Like `apply`, and keeps sticky events. `now_ms` is the wall clock when the batch arrived, in
/// milliseconds since the epoch. Rooms whose sticky events expired are in the changes even if the batch
/// does not name them.
pub fn applyAt(self: *SyncStore, since: ?[]const u8, batch: *const sync.Batch, now_ms: u64) ApplyError!Changes {
    return self.applyInner(since, batch, now_ms);
}

fn applyInner(self: *SyncStore, since: ?[]const u8, batch: *const sync.Batch, now_ms: ?u64) ApplyError!Changes {
    const in_order = if (self.next_batch) |token| since != null and std.mem.eql(u8, token, since.?) else since == null;
    if (!in_order) return error.StaleBatch;

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    errdefer arena.deinit();
    // Everything that can fail happens here. `commit` only moves ownership.
    var stage: Stage = .{ .store = self, .arena = arena.allocator(), .now_ms = now_ms };
    errdefer stage.abort();

    const next_batch = try stage.dupe(batch.next_batch);
    try self.account_data.ensureUnusedCapacity(self.allocator, batch.account_data.events.len);
    const account_data = try stage.keyed(batch.account_data.events, .account_data);
    const owned_account_data = try stage.own(account_data.items);
    const rooms = &batch.rooms;
    const room_count = rooms.join.map.count() + rooms.invite.map.count() + rooms.knock.map.count() + rooms.leave.map.count();
    try self.rooms.ensureUnusedCapacity(self.allocator, room_count);
    var expired: std.ArrayList([]const u8) = .empty;
    if (now_ms) |now| for (self.rooms.keys(), self.rooms.values()) |id, known| {
        const gone = for (known.sticky.items) |event| {
            if (!event.isActive(now)) break true;
        } else false;
        if (gone and !rooms.join.map.contains(id) and !rooms.invite.map.contains(id) and !rooms.knock.map.contains(id) and !rooms.leave.map.contains(id))
            try expired.append(stage.arena, try stage.arena.dupe(u8, id));
    };
    try stage.rooms.ensureTotalCapacityPrecise(stage.arena, room_count + expired.items.len);
    for (expired.items) |id| _ = try stage.room(id, self.rooms.getPtr(id).?.membership, .{}, null, .{}, .{}, @splat(.{}));

    for (rooms.join.map.keys(), rooms.join.map.values()) |id, joined| {
        const staged = try stage.room(id, .join, joined.state, joined.state_after, joined.timeline, joined.account_data, .{ joined.sticky, joined.msc4354_sticky });
        staged.change.summary = joined.summary;
        if (joined.summary.@"m.heroes") |heroes| {
            try stage.owned_lists.ensureUnusedCapacity(stage.arena, 1);
            const copies = try self.allocator.alloc([]const u8, heroes.len);
            stage.owned_lists.appendAssumeCapacity(copies);
            for (copies, heroes) |*copy, hero| copy.* = try stage.dupe(hero);
            staged.heroes = copies;
        }
        staged.change.unread = joined.unread_notifications;
    }
    // A room listed twice would be staged twice, so the first section wins.
    for (rooms.invite.map.keys(), rooms.invite.map.values()) |id, invited| {
        if (rooms.join.map.contains(id)) continue;
        _ = try stage.room(id, .invite, invited.invite_state, null, .{}, .{}, @splat(.{}));
    }
    for (rooms.knock.map.keys(), rooms.knock.map.values()) |id, knocked| {
        if (rooms.join.map.contains(id) or rooms.invite.map.contains(id)) continue;
        _ = try stage.room(id, .knock, knocked.knock_state, null, .{}, .{}, @splat(.{}));
    }
    for (rooms.leave.map.keys(), rooms.leave.map.values()) |id, left| {
        if (rooms.join.map.contains(id) or rooms.invite.map.contains(id) or rooms.knock.map.contains(id)) continue;
        _ = try stage.room(id, .leave, left.state, left.state_after, left.timeline, left.account_data, @splat(.{}));
    }

    const changes = try stage.arena.alloc(RoomChange, stage.rooms.items.len);
    for (changes, stage.rooms.items) |*change, staged| change.* = staged.change;
    // Copied because the commit frees the old checkpoint, which the caller may have passed.
    const saved_since = if (since) |token| try stage.arena.dupe(u8, token) else null;

    for (stage.rooms.items) |*staged| staged.commit(self);
    putEvents(&self.account_data, self.allocator, owned_account_data);
    if (self.next_batch) |token| self.allocator.free(token);
    self.next_batch = next_batch;
    return .{
        .arena = arena,
        .since = saved_since,
        .next_batch = batch.next_batch,
        .rooms = changes,
        .account_data = account_data.items,
        .to_device = batch.to_device.events,
        .malformed_events = stage.malformed,
    };
}

const StagedRoom = struct {
    change: RoomChange,
    new_id: ?[]u8,
    new_room: Room,
    state: []const Write = &.{},
    account_data: []const Write = &.{},
    event_ids: []const []const u8 = &.{},
    heroes: ?[]const []const u8 = null,
    /// Null when the sticky events do not change.
    sticky: ?*const StagedSticky = null,

    const StagedSticky = struct {
        /// One per known event.
        kept: []const bool,
        added: []const StickyEvent,
    };

    fn commit(self: *StagedRoom, store: *SyncStore) void {
        const gpa = store.allocator;
        if (self.new_id) |id| store.rooms.putAssumeCapacityNoClobber(id, self.new_room);
        const target = store.rooms.getPtr(self.change.room_id).?;
        if (self.change.resets_state) freeEvents(&target.state, gpa);
        target.membership = self.change.membership;
        putEvents(&target.state, gpa, self.state);
        putEvents(&target.account_data, gpa, self.account_data);

        const ids = &target.recent_event_ids;
        ids.appendSliceAssumeCapacity(self.event_ids);
        const excess = ids.items.len -| recent_event_count;
        for (ids.items[0..excess]) |id| gpa.free(id);
        ids.replaceRangeAssumeCapacity(0, excess, &.{});

        if (self.sticky) |sticky| {
            var count: usize = 0;
            for (target.sticky.items, sticky.kept) |event, keep| {
                if (keep) {
                    target.sticky.items[count] = event;
                    count += 1;
                } else freeSticky(gpa, event);
            }
            target.sticky.items.len = count;
            target.sticky.appendSliceAssumeCapacity(sticky.added);
        }

        if (self.heroes) |heroes| {
            freeStrings(gpa, target.heroes);
            target.heroes = heroes;
        }
        if (self.change.summary.@"m.joined_member_count") |count| target.joined_member_count = count;
        if (self.change.summary.@"m.invited_member_count") |count| target.invited_member_count = count;
        if (self.change.unread) |unread| {
            target.highlight_count = unread.highlight_count;
            target.notification_count = unread.notification_count;
        }
    }
};

/// Allocations made for a batch that is not committed yet.
const Stage = struct {
    store: *SyncStore,
    arena: std.mem.Allocator,
    rooms: std.ArrayList(StagedRoom) = .empty,
    owned: std.ArrayList([]u8) = .empty,
    owned_lists: std.ArrayList([]const []const u8) = .empty,
    malformed: usize = 0,
    now_ms: ?u64,

    fn abort(self: *Stage) void {
        const gpa = self.store.allocator;
        for (self.owned.items) |bytes| gpa.free(bytes);
        for (self.owned_lists.items) |list| gpa.free(list);
        for (self.rooms.items) |*staged| {
            if (staged.new_id == null) continue;
            // Only capacity was reserved here. The contents are in `owned`.
            staged.new_room.state.deinit(gpa);
            staged.new_room.account_data.deinit(gpa);
            staged.new_room.recent_event_ids.deinit(gpa);
            staged.new_room.sticky.deinit(gpa);
        }
    }

    fn alloc(self: *Stage, len: usize) ![]u8 {
        try self.owned.ensureUnusedCapacity(self.arena, 1);
        const bytes = try self.store.allocator.alloc(u8, len);
        self.owned.appendAssumeCapacity(bytes);
        return bytes;
    }

    fn dupe(self: *Stage, bytes: []const u8) ![]u8 {
        const copy = try self.alloc(bytes.len);
        @memcpy(copy, bytes);
        return copy;
    }

    fn room(
        self: *Stage,
        id: []const u8,
        membership: Membership,
        state: sync.Events,
        state_after: ?sync.Events,
        timeline: sync.Timeline,
        account_data: sync.Events,
        sticky: [2]sync.Events,
    ) !*StagedRoom {
        const gpa = self.store.allocator;
        const known = self.store.rooms.getPtr(id);
        const new_id = if (known == null) try self.dupe(id) else null;
        // Capacity for every room was reserved by `apply`.
        const staged = self.rooms.addOneAssumeCapacity();
        staged.* = .{
            .change = .{ .room_id = id, .membership = membership },
            .new_id = new_id,
            .new_room = .{ .membership = membership },
        };
        const target = known orelse &staged.new_room;
        // Stripped state is a replaceable preview, and rejoining a left room clears stale pre-leave state.
        staged.change.resets_state = target.isStripped() or staged.new_room.isStripped() or
            (known != null and target.membership == .leave and staged.new_room.membership == .join);

        const source = state_after orelse state;
        try target.state.ensureUnusedCapacity(gpa, source.events.len + timeline.events.len + 1);
        try target.account_data.ensureUnusedCapacity(gpa, account_data.events.len);
        try target.recent_event_ids.ensureUnusedCapacity(gpa, timeline.events.len);
        const room_data = try self.keyed(account_data.events, .account_data);
        staged.account_data = try self.own(room_data.items);
        staged.change.account_data = room_data.items;

        if (timeline.limited) {
            // Stripped state alone means no event of the room was seen. A room invited again keeps
            // its event IDs, and paging it from the start would save old events out of order.
            const first_seen = if (known) |it| it.isStripped() and it.recent_event_ids.items.len == 0 else true;
            if (first_seen) {
                if (timeline.prev_batch) |to| staged.change.gap = .{ .from = "", .to = to };
            } else if (!known.?.isStripped()) {
                // Copied because the commit frees the token.
                if (self.store.next_batch) |from| {
                    // Unwrap escaped `/v3/sync` tokens, and omit `from` for Sliding Sync checkpoints
                    // because `pos` is not a `/messages` stream token.
                    if (sliding_sync.wireV3Since(from)) |wire_from| {
                        staged.change.gap = .{
                            .from = try self.arena.dupe(u8, wire_from),
                            .to = timeline.prev_batch,
                        };
                    } else {
                        staged.change.gap = .{ .from = "", .to = timeline.prev_batch };
                    }
                }
            }
        }

        var state_writes = try self.keyed(source.events, .state);
        if (staged.change.resets_state) {
            // Encryption is permanent, but the homeserver can send an invite and a join at any time.
            // First, so a newer event replaces it.
            const key: EventKey = .{ .event_type = "m.room.encryption" };
            if (target.state.get(key)) |event| try state_writes.insert(self.arena, 0, .{
                .key = key,
                // Copied because the commit frees it.
                .event = .{ .bytes = try self.arena.dupe(u8, event.bytes) },
            });
        }
        var events: std.ArrayList(TimelineEvent) = .empty;
        var ids: std.array_hash_map.String(void) = .empty;
        var redactions: std.ArrayList(RawEvent) = .empty;
        for (timeline.events) |raw| {
            const header = try self.parseHeader(raw) orelse continue;
            const event_id = if (header.event_id) |value| value.bytes else {
                self.malformed += 1;
                continue;
            };
            // The server's order is authoritative for state, even for an event already shown.
            if (state_after == null) if (header.state_key) |state_key| try state_writes.append(self.arena, .{
                .key = .{ .event_type = header.type.bytes, .state_key = state_key.bytes },
                .event = raw,
            });
            if (header.state_key == null and std.mem.eql(u8, header.type.bytes, "m.room.redaction")) try redactions.append(self.arena, raw);
            if (contains(target.recent_event_ids.items, event_id) or ids.contains(event_id)) continue;
            try ids.put(self.arena, try self.dupe(event_id), {});
            try events.append(self.arena, .{ .event_id = event_id, .event = raw });
        }
        staged.change.timeline = events.items;
        staged.event_ids = ids.keys();
        const known_state: EventMap = if (staged.change.resets_state) .empty else target.state;
        // `Changes` keeps `self.arena`, so temporary allocations go elsewhere.
        var lookup = std.heap.ArenaAllocator.init(gpa);
        defer lookup.deinit();
        const targets = if (redactions.items.len != 0) try self.redact(lookup.allocator(), known_state, &state_writes, redactions.items) else Targets.empty;
        try self.stick(lookup.allocator(), staged, target, .{ sticky[0].events, sticky[1].events, timeline.events }, targets);
        staged.state = try self.own(state_writes.items);
        staged.change.state = state_writes.items;
        return staged;
    }

    /// Applies redactions to the state that results from `writes`. The server decides who may redact.
    /// Their position does not matter, because a target that is no longer current is overwritten anyway.
    /// Returns the redaction of each redacted event ID, borrowed from `lookup`.
    // ponytail: scans the whole room state once per batch with redactions; index event IDs if large rooms suffer.
    fn redact(self: *Stage, lookup: std.mem.Allocator, known: EventMap, writes: *std.ArrayList(Write), redactions: []const RawEvent) !Targets {
        const create_key: EventKey = .{ .event_type = "m.room.create" };
        var create = known.get(create_key);
        for (writes.items) |write| {
            if (std.mem.eql(u8, write.key.event_type, create_key.event_type) and write.key.state_key.len == 0) create = write.event;
        }
        const version = try redaction.roomVersion(lookup, create);
        var targets: Targets = .empty;
        for (redactions) |raw| {
            const id = try redaction.target(lookup, raw, version) orelse continue;
            try targets.put(lookup, id, raw);
        }
        if (targets.count() == 0) return targets;

        for (writes.items) |*write| {
            if (try self.redacted(write.event, targets, version)) |event| write.event = event;
        }
        // These come first, so newer events for the same key replace them.
        var stripped: std.ArrayList(Write) = .empty;
        for (known.keys(), known.values()) |key, raw| {
            const event = try self.redacted(raw, targets, version) orelse continue;
            // The commit frees the stored key, but `Changes` outlives it.
            try stripped.append(self.arena, .{ .event = event, .key = .{
                .event_type = try self.arena.dupe(u8, key.event_type),
                .state_key = try self.arena.dupe(u8, key.state_key),
            } });
        }
        try writes.insertSlice(self.arena, 0, stripped.items);
        return targets;
    }

    /// Finds the sticky events that remain after this batch. `sources` can repeat events, and later ones
    /// lose, as do those already known, so that a repeated event never lasts longer.
    fn stick(self: *Stage, lookup: std.mem.Allocator, staged: *StagedRoom, target: *Room, sources: [3][]const RawEvent, targets: Targets) !void {
        const gpa = self.store.allocator;
        const known = target.sticky.items;
        const joined = staged.change.membership == .join;
        var seen: std.array_hash_map.String(void) = .empty;
        var candidates: std.ArrayList(Candidate) = .empty;
        for (known, 0..) |event, index| {
            if (!joined or targets.contains(event.event_id)) continue;
            if (self.now_ms) |now| if (!event.isActive(now)) continue;
            try seen.put(lookup, event.event_id, {});
            try candidates.append(lookup, .{ .event = event, .known = index });
        }
        if (joined) if (self.now_ms) |now| for (sources, 0..) |events, source| for (events) |raw| {
            const from_timeline = source == 2;
            // Spares decoding every timeline event once more.
            if (from_timeline and std.mem.find(u8, raw.bytes, "sticky") == null) continue;
            const event = try StickyEvent.parse(lookup, raw, now) orelse {
                if (!from_timeline) self.malformed += 1;
                continue;
            };
            if (targets.contains(event.event_id) or (try seen.getOrPut(lookup, event.event_id)).found_existing) continue;
            try candidates.append(lookup, .{ .event = event });
        };
        if (known.len == 0 and candidates.items.len == 0) return;
        if (candidates.items.len > max_sticky_events) limitSticky(&candidates);

        const kept = try self.arena.alloc(bool, known.len);
        @memset(kept, false);
        var added: std.ArrayList(StickyEvent) = .empty;
        var owned: std.ArrayList(StickyEvent) = .empty;
        for (candidates.items) |candidate| {
            if (candidate.known) |index| {
                kept[index] = true;
                continue;
            }
            var event = candidate.event;
            try owned.append(self.arena, packSticky(try self.alloc(stickyLen(event)), event));
            event.event_id = try self.arena.dupe(u8, event.event_id);
            event.sender = try self.arena.dupe(u8, event.sender);
            try added.append(self.arena, event);
        }
        var removed: std.ArrayList([]const u8) = .empty;
        // Copied because the commit frees them.
        for (known, kept) |event, keep| if (!keep) try removed.append(self.arena, try self.arena.dupe(u8, event.event_id));
        try target.sticky.ensureUnusedCapacity(gpa, owned.items.len);
        const sticky = try self.arena.create(StagedRoom.StagedSticky);
        sticky.* = .{ .kept = kept, .added = owned.items };
        staged.sticky = sticky;
        staged.change.sticky = added.items;
        staged.change.sticky_removed = removed.items;
    }

    fn redacted(self: *Stage, raw: RawEvent, targets: Targets, version: ?u8) !?RawEvent {
        // Freed per event, so scanning a large room does not add up.
        var scratch = std.heap.ArenaAllocator.init(self.store.allocator);
        defer scratch.deinit();
        const Envelope = struct { event_id: json.String };
        const envelope = std.json.parseFromSliceLeaky(Envelope, scratch.allocator(), raw.bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        const because = targets.get(envelope.event_id.bytes) orelse return null;
        const event = try redaction.apply(scratch.allocator(), raw, because, version) orelse return null;
        return .{ .bytes = try self.arena.dupe(u8, event.bytes) };
    }

    /// Copies writes for the store. The originals outlive the commit for `Changes`.
    fn own(self: *Stage, writes: []const Write) ![]const Write {
        const copies = try self.arena.alloc(Write, writes.len);
        for (copies, writes) |*copy, write| copy.* = pack(try self.alloc(packedLen(write)), write);
        return copies;
    }

    fn keyed(self: *Stage, events: []const RawEvent, kind: enum { state, account_data }) !std.ArrayList(Write) {
        var writes: std.ArrayList(Write) = .empty;
        for (events) |raw| {
            const header = try self.parseHeader(raw) orelse continue;
            const state_key = switch (kind) {
                .account_data => "",
                .state => if (header.state_key) |value| value.bytes else {
                    self.malformed += 1;
                    continue;
                },
            };
            try writes.append(self.arena, .{ .key = .{ .event_type = header.type.bytes, .state_key = state_key }, .event = raw });
        }
        return writes;
    }

    const Header = struct { type: json.String, event_id: ?json.String = null, state_key: ?json.String = null };

    /// Leaves the content unchecked, so state never goes stale because of content that fails to decode.
    fn parseHeader(self: *Stage, raw: RawEvent) !?Header {
        const header = std.json.parseFromSliceLeaky(Header, self.arena, raw.bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                self.malformed += 1;
                return null;
            },
        };
        if (header.type.bytes.len == 0) {
            self.malformed += 1;
            return null;
        }
        return header;
    }
};

/// Redaction events by the event ID they redact.
const Targets = std.array_hash_map.String(RawEvent);

const Candidate = struct {
    event: StickyEvent,
    /// Index in `Room.sticky`.
    known: ?usize = null,
    /// Counts the events of the same sender that expire later.
    rank: usize = 0,
};

/// Drops events above the limit, so that a sender with many events cannot displace those of others.
/// Changes the order.
fn limitSticky(candidates: *std.ArrayList(Candidate)) void {
    const Order = struct {
        fn bySender(_: void, a: Candidate, b: Candidate) bool {
            const order = std.mem.order(u8, a.event.sender, b.event.sender)
                .differ() orelse std.math.order(b.event.expires_at_ms, a.event.expires_at_ms)
                .differ() orelse std.mem.order(u8, a.event.event_id, b.event.event_id);
            return order == .lt;
        }

        fn byRank(_: void, a: Candidate, b: Candidate) bool {
            return a.rank < b.rank;
        }
    };
    const items = candidates.items;
    std.mem.sortUnstable(Candidate, items, {}, Order.bySender);
    for (items[1..], items[0 .. items.len - 1]) |*item, previous| {
        if (std.mem.eql(u8, item.event.sender, previous.event.sender)) item.rank = previous.rank + 1;
    }
    std.mem.sort(Candidate, items, {}, Order.byRank);
    candidates.shrinkRetainingCapacity(max_sticky_events);
}

fn stickyLen(event: StickyEvent) usize {
    return event.event_id.len + event.sender.len + event.event.bytes.len;
}

/// Copies the event into one allocation. See `freeSticky`.
fn packSticky(bytes: []u8, event: StickyEvent) StickyEvent {
    const sender_end = event.event_id.len + event.sender.len;
    @memcpy(bytes[0..event.event_id.len], event.event_id);
    @memcpy(bytes[event.event_id.len..sender_end], event.sender);
    @memcpy(bytes[sender_end..], event.event.bytes);
    var copy = event;
    copy.event_id = bytes[0..event.event_id.len];
    copy.sender = bytes[event.event_id.len..sender_end];
    copy.event = .{ .bytes = bytes[sender_end..] };
    return copy;
}

fn freeSticky(allocator: std.mem.Allocator, event: StickyEvent) void {
    allocator.free(event.event_id.ptr[0..stickyLen(event)]);
}

fn packedLen(write: Write) usize {
    return write.key.event_type.len + write.key.state_key.len + write.event.bytes.len;
}

/// Copies the key and event into one allocation. See `freeEntry`.
fn pack(bytes: []u8, write: Write) Write {
    const event_type = write.key.event_type;
    const key_end = event_type.len + write.key.state_key.len;
    @memcpy(bytes[0..event_type.len], event_type);
    @memcpy(bytes[event_type.len..key_end], write.key.state_key);
    @memcpy(bytes[key_end..], write.event.bytes);
    return .{
        .key = .{ .event_type = bytes[0..event_type.len], .state_key = bytes[event_type.len..key_end] },
        .event = .{ .bytes = bytes[key_end..] },
    };
}

/// Takes ownership of packed entries.
fn putEvents(map: *EventMap, allocator: std.mem.Allocator, entries: []const Write) void {
    for (entries) |entry| {
        const slot = map.getOrPutAssumeCapacity(entry.key);
        if (slot.found_existing) freeEntry(allocator, slot.key_ptr.*, slot.value_ptr.*);
        slot.key_ptr.* = entry.key;
        slot.value_ptr.* = entry.event;
    }
}

fn freeEvents(map: *EventMap, allocator: std.mem.Allocator) void {
    for (map.keys(), map.values()) |key, event| freeEntry(allocator, key, event);
    map.clearRetainingCapacity();
}

fn freeEntry(allocator: std.mem.Allocator, key: EventKey, event: RawEvent) void {
    allocator.free(key.event_type.ptr[0 .. key.event_type.len + key.state_key.len + event.bytes.len]);
}

fn freeStrings(allocator: std.mem.Allocator, strings: []const []const u8) void {
    for (strings) |string| allocator.free(string);
    allocator.free(strings);
}

fn contains(haystack: []const []const u8, needle: []const u8) bool {
    for (haystack) |item| if (std.mem.eql(u8, item, needle)) return true;
    return false;
}
