//! Keeps a `SyncStore` up to date for one session. The caller owns the loop.
const std = @import("std");
const SyncClient = @This();
const HttpClient = @import("HttpClient.zig");
const Session = @import("auth.zig").Session;
const sync = @import("sync.zig");
const sliding_sync = @import("sliding_sync.zig");
const SyncStore = @import("SyncStore.zig");

http: *HttpClient,
/// Borrowed. Do not call `Session.refresh` while `next`, `nextSliding`, `sendText`, `sendMedia`,
/// `sendCall` or `sendEvent` runs.
session: *const Session,
/// `next` and `nextSliding` change it, so do not read it from other threads while they run.
store: SyncStore,
/// Lets `sendText`, `sendMedia`, `sendCall` and `sendEvent` read `store` while sync runs.
store_mutex: std.Io.Mutex = .init,
/// In-memory MSC4186 `pos` for the active connection. Null before the first sliding sync or after reset.
sliding_pos: ?[]u8 = null,
/// Durable MSC4186 `extensions.to_device.since` token, kept across `M_UNKNOWN_POS` resets and restarts.
sliding_to_device_since: ?[]u8 = null,

/// See `matrix.send.sendText`.
pub const sendText = @import("send.zig").sendText;
/// See `matrix.send.sendMedia`.
pub const sendMedia = @import("send.zig").sendMedia;
/// See `matrix.send.sendCall`.
pub const sendCall = @import("send.zig").sendCall;
/// See `matrix.send.sendEvent`.
pub const sendEvent = @import("send.zig").sendEvent;

/// Slices are borrowed for the duration of the call.
pub const NextOptions = struct {
    /// Long-poll duration. The initial sync never waits.
    timeout_ms: u32 = 30_000,
    /// See `sync.Options.filter`. Keep it constant, or rooms can miss state that the old filter excluded.
    filter: ?[]const u8 = null,
    set_presence: ?sync.Presence = null,
    max_body_bytes: usize = sync.default_max_body_bytes,
    /// See `sync.Options.timeout`.
    timeout: ?std.Io.Timeout = null,
    retry: HttpClient.RetryPolicy = .default,
};

/// Slices are borrowed for the duration of the call.
pub const SlidingNextOptions = struct {
    /// Long-poll duration. The initial sliding sync of a connection (`sliding_pos == null`) never waits.
    timeout_ms: u32 = 30_000,
    set_presence: ?sync.Presence = null,
    conn_id: ?[]const u8 = null,
    txn_id: ?[]const u8 = null,
    lists: []const sliding_sync.List = &.{},
    room_subscriptions: []const sliding_sync.RoomSubscription = &.{},
    extensions: sliding_sync.ExtensionsRequest = .{},
    max_body_bytes: usize = sliding_sync.default_max_body_bytes,
    timeout: ?std.Io.Timeout = null,
};

pub const ListOp = struct {
    op: []u8,
    range: ?sliding_sync.Range = null,
    room_ids: [][]u8 = &.{},
    room_id: ?[]u8 = null,
    index: ?u64 = null,
};

pub const ListCount = struct {
    name: []u8,
    count: u64,
    ops: []ListOp = &.{},
};

pub const HeroMeta = struct {
    user_id: []u8,
    displayname: ?[]u8 = null,
    avatar_url: ?[]u8 = null,
};

/// Per-room MSC4186 metadata preserved alongside the converted `sync.Batch`.
pub const RoomMeta = struct {
    room_id: []u8,
    name: ?[]u8 = null,
    avatar: ?[]u8 = null,
    is_dm: ?bool = null,
    initial: bool = false,
    num_live: ?u64 = null,
    bump_stamp: ?u64 = null,
    unstable_expanded_timeline: bool = false,
    heroes: ?[]HeroMeta = null,
};

pub const Update = struct {
    /// Holds what the store does not keep: to-device, presence, ephemeral and device list data.
    response: sync.Response,
    /// Borrows `response`.
    changes: SyncStore.Changes,

    pub fn deinit(self: *Update, allocator: std.mem.Allocator) void {
        self.changes.deinit();
        self.response.deinit(allocator);
        self.* = undefined;
    }
};

pub const SlidingUpdate = struct {
    update: Update,
    /// True when this response opened a fresh MSC4186 connection (`pos == null` on the request,
    /// i.e. initial sync, restart, or recovery after `M_UNKNOWN_POS`). Because servers omit
    /// device-list deltas across connection resets, callers using E2EE must invalidate tracked
    /// users (e.g. `matrix_crypto.Client.markAllTrackedUsersAsDirty`) before sending encrypted events.
    connection_reset: bool,
    /// Total room count reported by the server for each list in `lists`.
    lists: []ListCount,
    /// Per-room MSC4186 metadata (`name`, `avatar`, `is_dm`, `bump_stamp`, `num_live`, `heroes`).
    rooms: []RoomMeta,

    pub fn listCount(self: SlidingUpdate, name: []const u8) ?u64 {
        for (self.lists) |item| if (std.mem.eql(u8, item.name, name)) return item.count;
        return null;
    }

    pub fn roomMeta(self: SlidingUpdate, room_id: []const u8) ?RoomMeta {
        for (self.rooms) |item| if (std.mem.eql(u8, item.room_id, room_id)) return item;
        return null;
    }

    /// Releases sliding-specific metadata (`lists`, `rooms`) and transfers ownership of `update`.
    pub fn intoUpdate(self: *SlidingUpdate, allocator: std.mem.Allocator) Update {
        const update = self.update;
        freeListCounts(allocator, self.lists);
        freeRoomMeta(allocator, self.rooms);
        self.* = undefined;
        return update;
    }

    pub fn deinit(self: *SlidingUpdate, allocator: std.mem.Allocator) void {
        freeListCounts(allocator, self.lists);
        freeRoomMeta(allocator, self.rooms);
        self.update.deinit(allocator);
        self.* = undefined;
    }
};

pub const Outcome = union(enum) {
    updated: Update,
    /// The store is unchanged and the next call resumes from the same point. Wait before retrying.
    failed: sync.Failure,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .updated => |*update| update.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const SlidingOutcome = union(enum) {
    updated: SlidingUpdate,
    /// The store is unchanged. On `M_UNKNOWN_POS`, `sliding_pos` has been cleared while preserving
    /// `sliding_to_device_since` so the next `nextSliding` starts a fresh connection cleanly.
    failed: sliding_sync.Failure,

    pub fn deinit(self: *SlidingOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .updated => |*update| update.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// The allocator also backs the store.
pub fn init(allocator: std.mem.Allocator, http: *HttpClient, session: *const Session) SyncClient {
    return .{ .http = http, .session = session, .store = .init(allocator) };
}

pub fn deinit(self: *SyncClient) void {
    const allocator = self.store.allocator;
    if (self.sliding_pos) |pos| allocator.free(pos);
    if (self.sliding_to_device_since) |td| allocator.free(td);
    self.store.deinit();
    self.* = undefined;
}

/// Drops the active MSC4186 `pos` so the next `nextSliding` opens a fresh sliding sync connection,
/// keeping `sliding_to_device_since` intact so queued to-device messages are not lost.
pub fn resetSlidingSession(self: *SyncClient) void {
    if (self.sliding_pos) |pos| {
        self.store.allocator.free(pos);
        self.sliding_pos = null;
    }
}

/// Replaces `self.store` with a committed store (e.g. reloaded from SQLite after a failed crypto
/// or database commit) and resets both in-memory sliding sync cursors so the next `nextSliding`
/// resumes strictly from the committed checkpoint without acknowledging uncommitted to-device messages.
/// Acquires `store_mutex` so concurrent `sendText` / `sendMedia` / `sendEvent` calls cannot race.
pub fn restoreFromStore(self: *SyncClient, io: std.Io, store: SyncStore) error{Canceled}!void {
    try self.store_mutex.lock(io);
    defer self.store_mutex.unlock(io);
    const allocator = self.store.allocator;
    if (self.sliding_pos) |pos| {
        allocator.free(pos);
        self.sliding_pos = null;
    }
    if (self.sliding_to_device_since) |td| {
        allocator.free(td);
        self.sliding_to_device_since = null;
    }
    self.store.deinit();
    self.store = store;
}

/// Requests and applies one `/v3/sync` batch. Call it again after handling the update, never concurrently.
/// Handle `response.batch().to_device` first: the next call makes the server delete those messages.
/// On error or cancellation the store is unchanged. Free the outcome with the allocator passed to `init`.
pub fn next(self: *SyncClient, options: NextOptions) sync.Error!Outcome {
    const allocator = self.store.allocator;
    const store_since = self.store.next_batch;
    // Never forward an MSC4186 checkpoint token to `/v3/sync`, and unwrap any escaped leading-NUL token.
    const wire_since = if (store_since) |token| sliding_sync.wireV3Since(token) else null;
    var outcome = try self.session.sync(self.http, allocator, .{
        .since = wire_since,
        .timeout_ms = if (wire_since == null) 0 else options.timeout_ms,
        .filter = options.filter,
        .set_presence = options.set_presence,
        .use_state_after = true,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
    });
    switch (outcome) {
        .failed => |reason| return .{ .failed = reason },
        .synced => |*response| {
            errdefer response.deinit(allocator);
            // Escape a `/v3/sync` token that starts with NUL so it cannot collide with MSC4186 checkpoints.
            if (try sliding_sync.encodeV3CheckpointAlloc(response.doc.arena.allocator(), response.doc.value.next_batch)) |escaped| {
                response.doc.value.next_batch = escaped;
            }
            const io = self.http.client.io;
            const now_ms: u64 = @intCast(@max(0, std.Io.Clock.real.now(io).toMilliseconds()));
            try self.store_mutex.lock(io);
            defer self.store_mutex.unlock(io);
            const changes = self.store.applyAt(store_since, response.batch(), now_ms) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.StaleBatch => unreachable, // `store_since` is the checkpoint.
            };
            self.resetSlidingSession();
            return .{ .updated = .{ .response = response.*, .changes = changes } };
        },
    }
}

/// Requests and applies one MSC4186 Simplified Sliding Sync batch. Call it again after handling
/// the update, never concurrently. Automatically restores `to_device.since` from a persisted
/// MSC4186 checkpoint on the first call, and resets `sliding_pos` (preserving `to_device.since`)
/// when the server returns `M_UNKNOWN_POS`.
///
/// Downstream failure contract: `nextSliding` advances its in-memory `store`, `sliding_pos`, and
/// `sliding_to_device_since` before returning `.updated`. Do NOT call `nextSliding` again after a
/// failed `processSyncChanges` or SQLite commit: retry the downstream commit with the returned
/// `SlidingUpdate`, or reload `SyncStore` from SQLite and pass it to `restoreFromStore` first so
/// uncommitted to-device messages are never acknowledged.
pub fn nextSliding(self: *SyncClient, options: SlidingNextOptions) sliding_sync.Error!SlidingOutcome {
    const allocator = self.store.allocator;
    const store_since = self.store.next_batch;
    const connection_reset = self.sliding_pos == null;

    // Seed durable `to_device.since` once from a restored MSC4186 checkpoint in `SyncStore`.
    var restored_td: ?[]u8 = null;
    defer if (restored_td) |td| allocator.free(td);
    const active_td: ?[]const u8 = if (self.sliding_to_device_since) |td| td else blk: {
        const token = store_since orelse break :blk null;
        if (try sliding_sync.decodeCheckpointAlloc(allocator, token)) |cp| {
            allocator.free(cp.pos);
            restored_td = cp.to_device_since;
            break :blk restored_td;
        }
        break :blk null;
    };

    var extensions = options.extensions;
    const td_enabled = if (extensions.to_device) |td| td.enabled else false;
    if (extensions.to_device) |*td| {
        if (td.enabled and td.since == null) td.since = active_td;
    }

    var outcome = try sliding_sync.syncOnce(self.http, allocator, self.session, .{
        .pos = self.sliding_pos,
        .timeout_ms = if (connection_reset) 0 else options.timeout_ms,
        .set_presence = options.set_presence,
        .conn_id = options.conn_id,
        .txn_id = options.txn_id,
        .lists = options.lists,
        .room_subscriptions = options.room_subscriptions,
        .extensions = extensions,
    }, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    });
    switch (outcome) {
        .failed => |reason| {
            if (reason.isUnknownPos()) self.resetSlidingSession();
            return .{ .failed = reason };
        },
        .synced => |*sliding_response| {
            var sliding_owned = true;
            errdefer if (sliding_owned) sliding_response.deinit(allocator);
            const batch = sliding_response.batch();

            // Validate `extensions.to_device` against what was requested before touching state.
            var next_td_src: ?[]const u8 = active_td;
            if (batch.extensions.to_device) |td| {
                const has_payload = td.events.len > 0 or td.next_batch != null;
                if (!td_enabled and has_payload) {
                    sliding_response.deinit(allocator);
                    sliding_owned = false;
                    return .{ .failed = .invalid_response };
                }
                if (td_enabled) {
                    if (td.next_batch) |nb| {
                        if (nb.len == 0) {
                            sliding_response.deinit(allocator);
                            sliding_owned = false;
                            return .{ .failed = .invalid_response };
                        }
                        next_td_src = nb;
                    } else if (td.events.len > 0) {
                        // Receiving to-device events without a `next_batch` cursor makes them unacknowledgeable.
                        sliding_response.deinit(allocator);
                        sliding_owned = false;
                        return .{ .failed = .invalid_response };
                    }
                }
            }

            const next_pos = try allocator.dupe(u8, batch.pos);
            errdefer allocator.free(next_pos);

            const next_td: ?[]u8 = if (next_td_src) |td| try allocator.dupe(u8, td) else null;
            errdefer if (next_td) |td| allocator.free(td);

            const checkpoint = try sliding_sync.encodeCheckpointAlloc(allocator, next_pos, next_td);
            defer allocator.free(checkpoint);

            const list_counts = try copyListCounts(allocator, batch.lists.map);
            errdefer freeListCounts(allocator, list_counts);

            const room_metas = try copyRoomMeta(allocator, batch.rooms.map);
            errdefer freeRoomMeta(allocator, room_metas);

            // Once `toSyncResponse` succeeds, `sliding_response` is consumed and owned by `sync_response`.
            var sync_response = try sliding_sync.toSyncResponse(allocator, sliding_response, self.session.user_id, checkpoint, &self.store);
            sliding_owned = false;
            errdefer sync_response.deinit(allocator);

            const io = self.http.client.io;
            const now_ms: u64 = @intCast(@max(0, std.Io.Clock.real.now(io).toMilliseconds()));
            try self.store_mutex.lock(io);
            defer self.store_mutex.unlock(io);
            const changes = self.store.applyAt(store_since, sync_response.batch(), now_ms) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.StaleBatch => unreachable,
            };

            if (self.sliding_pos) |old| allocator.free(old);
            self.sliding_pos = next_pos;
            if (self.sliding_to_device_since) |old| allocator.free(old);
            self.sliding_to_device_since = next_td;

            return .{ .updated = .{
                .update = .{ .response = sync_response, .changes = changes },
                .connection_reset = connection_reset,
                .lists = list_counts,
                .rooms = room_metas,
            } };
        },
    }
}

fn copyListCounts(allocator: std.mem.Allocator, map: std.StringArrayHashMapUnmanaged(sliding_sync.ListResponse)) std.mem.Allocator.Error![]ListCount {
    const items = try allocator.alloc(ListCount, map.count());
    var filled: usize = 0;
    errdefer {
        for (items[0..filled]) |item| deinitListCount(allocator, item);
        allocator.free(items);
    }
    for (map.keys(), map.values()) |name, list| {
        const owned_name = try allocator.dupe(u8, name);
        errdefer allocator.free(owned_name);
        const owned_ops = try copyListOps(allocator, list.ops);
        items[filled] = .{ .name = owned_name, .count = list.count, .ops = owned_ops };
        filled += 1;
    }
    return items;
}

fn copyListOps(allocator: std.mem.Allocator, ops: []const sliding_sync.ListOp) std.mem.Allocator.Error![]ListOp {
    const out = try allocator.alloc(ListOp, ops.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |item| deinitListOp(allocator, item);
        allocator.free(out);
    }
    for (ops) |op| {
        const owned_op = try allocator.dupe(u8, op.op);
        errdefer allocator.free(owned_op);
        const owned_rid = if (op.room_id) |rid| try allocator.dupe(u8, rid) else null;
        errdefer if (owned_rid) |rid| allocator.free(rid);
        const owned_rids = try allocator.alloc([]u8, op.room_ids.len);
        var r_filled: usize = 0;
        errdefer {
            for (owned_rids[0..r_filled]) |rid| allocator.free(rid);
            allocator.free(owned_rids);
        }
        for (op.room_ids) |rid| {
            owned_rids[r_filled] = try allocator.dupe(u8, rid);
            r_filled += 1;
        }
        out[filled] = .{
            .op = owned_op,
            .range = op.range,
            .room_ids = owned_rids,
            .room_id = owned_rid,
            .index = op.index,
        };
        filled += 1;
    }
    return out;
}

fn deinitListOp(allocator: std.mem.Allocator, op: ListOp) void {
    allocator.free(op.op);
    if (op.room_id) |rid| allocator.free(rid);
    for (op.room_ids) |rid| allocator.free(rid);
    allocator.free(op.room_ids);
}

fn deinitListCount(allocator: std.mem.Allocator, item: ListCount) void {
    allocator.free(item.name);
    for (item.ops) |op| deinitListOp(allocator, op);
    allocator.free(item.ops);
}

fn freeListCounts(allocator: std.mem.Allocator, items: []ListCount) void {
    for (items) |item| deinitListCount(allocator, item);
    allocator.free(items);
}

fn copyRoomMeta(allocator: std.mem.Allocator, map: std.StringArrayHashMapUnmanaged(sliding_sync.Room)) std.mem.Allocator.Error![]RoomMeta {
    const items = try allocator.alloc(RoomMeta, map.count());
    var filled: usize = 0;
    errdefer {
        for (items[0..filled]) |item| deinitRoomMeta(allocator, item);
        allocator.free(items);
    }
    for (map.keys(), map.values()) |room_id, room| {
        const owned_id = try allocator.dupe(u8, room_id);
        errdefer allocator.free(owned_id);
        const owned_name = if (room.name) |n| try allocator.dupe(u8, n) else null;
        errdefer if (owned_name) |n| allocator.free(n);
        const owned_avatar = if (room.avatar) |av| try allocator.dupe(u8, av) else null;
        errdefer if (owned_avatar) |av| allocator.free(av);
        const owned_heroes: ?[]HeroMeta = if (room.heroes) |heroes| blk: {
            const copy = try allocator.alloc(HeroMeta, heroes.len);
            var h_filled: usize = 0;
            errdefer {
                for (copy[0..h_filled]) |hero| deinitHeroMeta(allocator, hero);
                allocator.free(copy);
            }
            for (heroes) |hero| {
                const uid = try allocator.dupe(u8, hero.user_id);
                errdefer allocator.free(uid);
                const dn = if (hero.displayName()) |d| try allocator.dupe(u8, d) else null;
                errdefer if (dn) |d| allocator.free(d);
                const av = if (hero.avatar_url) |u| try allocator.dupe(u8, u) else null;
                copy[h_filled] = .{ .user_id = uid, .displayname = dn, .avatar_url = av };
                h_filled += 1;
            }
            break :blk copy;
        } else null;
        items[filled] = .{
            .room_id = owned_id,
            .name = owned_name,
            .avatar = owned_avatar,
            .is_dm = room.is_dm,
            .initial = room.initial,
            .num_live = room.num_live,
            .bump_stamp = room.bump_stamp,
            .unstable_expanded_timeline = room.unstable_expanded_timeline,
            .heroes = owned_heroes,
        };
        filled += 1;
    }
    return items;
}

fn deinitHeroMeta(allocator: std.mem.Allocator, hero: HeroMeta) void {
    allocator.free(hero.user_id);
    if (hero.displayname) |dn| allocator.free(dn);
    if (hero.avatar_url) |av| allocator.free(av);
}

fn freeHeroes(allocator: std.mem.Allocator, heroes: []HeroMeta) void {
    for (heroes) |hero| deinitHeroMeta(allocator, hero);
    allocator.free(heroes);
}

fn deinitRoomMeta(allocator: std.mem.Allocator, item: RoomMeta) void {
    allocator.free(item.room_id);
    if (item.name) |n| allocator.free(n);
    if (item.avatar) |av| allocator.free(av);
    if (item.heroes) |heroes| freeHeroes(allocator, heroes);
}

fn freeRoomMeta(allocator: std.mem.Allocator, items: []RoomMeta) void {
    for (items) |item| deinitRoomMeta(allocator, item);
    allocator.free(items);
}
