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

pub const ListCount = struct {
    name: []u8,
    count: u64,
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
    /// Total room count reported by the server for each list in `lists`.
    lists: []ListCount,

    pub fn listCount(self: SlidingUpdate, name: []const u8) ?u64 {
        for (self.lists) |item| if (std.mem.eql(u8, item.name, name)) return item.count;
        return null;
    }

    pub fn deinit(self: *SlidingUpdate, allocator: std.mem.Allocator) void {
        freeListCounts(allocator, self.lists);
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

/// Requests and applies one `/v3/sync` batch. Call it again after handling the update, never concurrently.
/// Handle `response.batch().to_device` first: the next call makes the server delete those messages.
/// On error or cancellation the store is unchanged. Free the outcome with the allocator passed to `init`.
pub fn next(self: *SyncClient, options: NextOptions) sync.Error!Outcome {
    const allocator = self.store.allocator;
    const store_since = self.store.next_batch;
    // Never forward an MSC4186 checkpoint token to `/v3/sync`.
    const wire_since = if (store_since) |token| (if (sliding_sync.isCheckpoint(token)) null else token) else null;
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
pub fn nextSliding(self: *SyncClient, options: SlidingNextOptions) sliding_sync.Error!SlidingOutcome {
    const allocator = self.store.allocator;
    const store_since = self.store.next_batch;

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
    if (extensions.to_device) |*td| {
        if (td.enabled and td.since == null) td.since = active_td;
    }

    var outcome = try sliding_sync.syncOnce(self.http, allocator, self.session, .{
        .pos = self.sliding_pos,
        .timeout_ms = if (self.sliding_pos == null) 0 else options.timeout_ms,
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
            const next_pos = try allocator.dupe(u8, batch.pos);
            errdefer allocator.free(next_pos);

            const next_td_src: ?[]const u8 = if (batch.extensions.to_device) |td|
                (if (td.next_batch) |nb| (if (nb.len > 0) nb else active_td) else active_td)
            else
                active_td;
            const next_td: ?[]u8 = if (next_td_src) |td| try allocator.dupe(u8, td) else null;
            errdefer if (next_td) |td| allocator.free(td);

            const checkpoint = try sliding_sync.encodeCheckpointAlloc(allocator, next_pos, next_td);
            defer allocator.free(checkpoint);

            const list_counts = try copyListCounts(allocator, batch.lists.map);
            errdefer freeListCounts(allocator, list_counts);

            // Once `toSyncResponse` succeeds, `sliding_response` is consumed and owned by `sync_response`.
            var sync_response = try sliding_sync.toSyncResponse(allocator, sliding_response, self.session.user_id, checkpoint);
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
                .lists = list_counts,
            } };
        },
    }
}

fn copyListCounts(allocator: std.mem.Allocator, map: std.StringArrayHashMapUnmanaged(sliding_sync.ListResponse)) std.mem.Allocator.Error![]ListCount {
    const items = try allocator.alloc(ListCount, map.count());
    var filled: usize = 0;
    errdefer {
        for (items[0..filled]) |item| allocator.free(item.name);
        allocator.free(items);
    }
    for (map.keys(), map.values()) |name, list| {
        items[filled] = .{ .name = try allocator.dupe(u8, name), .count = list.count };
        filled += 1;
    }
    return items;
}

fn freeListCounts(allocator: std.mem.Allocator, items: []ListCount) void {
    for (items) |item| allocator.free(item.name);
    allocator.free(items);
}
