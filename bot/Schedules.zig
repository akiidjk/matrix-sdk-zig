//! What `Context.schedule` planned and has not finished yet.
const std = @import("std");
const matrix = @import("matrix");
const Values = @import("Values.zig");
const Schedules = @This();
const log = std.log.scoped(.matrix_bot);

allocator: std.mem.Allocator,
entries: std.ArrayList(Entry) = .empty,
/// Counts the calls of `begin`.
round: u64 = 0,

pub const max_open = 4096;
pub const max_id_len = 256;
/// For the JSON, in bytes.
pub const max_data_len = 16 * 1024;
/// Protects the homeserver, because the bot syncs before each time.
pub const min_interval_ms = 1000;

pub const Timing = struct {
    /// In milliseconds since the Unix epoch, on the clock of the bot:
    /// `std.Io.Clock.real.now(ctx.io).toMilliseconds()` is now. A time in the past is due at once.
    at_ms: i64,
    /// Repeats at `at_ms` plus every multiple of it, until canceled. At least `min_schedule_interval_ms`. A
    /// day with a change of the clock in the time zone still counts as 24 hours.
    every_ms: ?u64 = null,
    catch_up: CatchUp = .once,

    pub fn isValid(self: Timing) bool {
        if (self.every_ms) |every_ms| if (every_ms < min_interval_ms) return false;
        return self.catch_up != .within_ms or self.catch_up.within_ms != 0;
    }
};

/// What to do about times that passed while the bot was stopped, offline or busy.
pub const CatchUp = union(enum) {
    /// Run one time for all of them. `Scheduled.due_ms` is the first one.
    once,
    /// Run for each of them, oldest first.
    all,
    /// Run only for the latest one, and only if it passed at most this long ago. Positive. After a crash during the
    /// handler this can be a later one than before, with other transaction IDs. Even without a break the
    /// bot is late by the duration of a request, or longer after a slow handler.
    within_ms: u64,
};

/// Valid until the handler returns.
pub const Scheduled = struct {
    /// As given to `Context.schedule`.
    id: []const u8,
    /// The time that this call is for, which can be long ago. See `CatchUp`.
    due_ms: i64,
    // Internal from here on.
    values: *Values,
    arena: std.mem.Allocator,
    json: []const u8,

    /// The `data` given to `Context.schedule`. Like `Data.get`, ignores fields that `T` lacks. After
    /// `OutOfMemory` a bot with a database stops, and the next start runs the schedule again.
    pub fn data(self: Scheduled, comptime T: type) (Values.Failure || error{UnreadableValue})!T {
        return std.json.parseFromSliceLeaky(T, self.arena, self.json, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => self.values.fail(err),
            else => error.UnreadableValue,
        };
    }
};

/// Saved as JSON.
pub const Record = struct {
    room_id: []const u8,
    id: []const u8,
    /// JSON.
    data: []const u8,
    every_ms: ?u64,
    catch_up: CatchUp,
    /// Tells it from others with the same ID, for transaction IDs.
    nonce: u64,
};

pub const Entry = struct {
    /// Owned. The key and then the JSON of the `Record`.
    bytes: []const u8,
    key_len: usize,
    due_ms: i64,
    timing: struct { every_ms: ?u64, catch_up: CatchUp },
    nonce: u64,
    /// The round in which it was added or taken.
    round: u64,

    pub fn key(self: Entry) []const u8 {
        return self.bytes[0..self.key_len];
    }

    pub fn json(self: Entry) []const u8 {
        return self.bytes[self.key_len..];
    }

    /// Copied, because the handler can replace the entry.
    pub fn record(self: Entry, arena: std.mem.Allocator) error{OutOfMemory}!Record {
        return parse(arena, self.json()) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => unreachable, // `add` made it, or `restore` checked it.
        };
    }

    /// The time to run for at `now_ms`, once `due_ms` has passed. Null to skip it.
    pub fn occurrence(self: Entry, now_ms: i64) ?i64 {
        const limit = switch (self.timing.catch_up) {
            .once, .all => return self.due_ms,
            .within_ms => |limit| limit,
        };
        const latest = if (self.timing.every_ms) |every_ms| advance(self.due_ms, every_ms, @divFloor(@as(i128, now_ms) - self.due_ms, every_ms)) else self.due_ms;
        return if (@as(i128, now_ms) - latest > limit) null else latest;
    }

    /// When it is due again after it ran or was skipped at `now_ms`. Null for never.
    pub fn next(self: Entry, now_ms: i64) ?i64 {
        const every_ms = self.timing.every_ms orelse return null;
        const count = if (self.timing.catch_up == .all) 1 else @divFloor(@as(i128, now_ms) - self.due_ms, every_ms) + 1;
        return advance(self.due_ms, every_ms, count);
    }

    fn advance(due_ms: i64, every_ms: u64, count: i128) i64 {
        return @intCast(@min(std.math.maxInt(i64), due_ms + count * every_ms));
    }
};

pub fn deinit(self: *Schedules) void {
    for (self.entries.items) |entry| self.allocator.free(entry.bytes);
    self.entries.deinit(self.allocator);
}

/// `room_id` must be valid. Starts with its length, so that no other pair gives the same key.
pub fn keyAlloc(arena: std.mem.Allocator, room_id: []const u8, id: []const u8) error{OutOfMemory}![]const u8 {
    const len: u8 = @intCast(room_id.len);
    return std.mem.concat(arena, u8, &.{ &.{len}, room_id, id });
}

pub fn find(self: *const Schedules, key: []const u8) ?usize {
    return for (self.entries.items, 0..) |entry, index| {
        if (std.mem.eql(u8, entry.key(), key)) break index;
    } else null;
}

/// Saves it and replaces an earlier one with the same room and ID. On error the earlier one stays. The current
/// round leaves it out.
pub fn add(self: *Schedules, values: *Values, arena: std.mem.Allocator, due_ms: i64, record: Record) (Values.Failure || error{TooManyOpen})!void {
    const key = try keyAlloc(arena, record.room_id, record.id);
    const known = self.find(key);
    if (known == null and self.entries.items.len >= max_open) return error.TooManyOpen;
    const json = try std.json.Stringify.valueAlloc(arena, record, .{});
    const entry = try self.initEntry(key, json, due_ms, record);
    errdefer self.allocator.free(entry.bytes);
    try self.entries.ensureUnusedCapacity(self.allocator, 1);
    try values.saveTimer(.schedule, key, due_ms, json);
    if (known) |index| {
        self.allocator.free(self.entries.items[index].bytes);
        self.entries.items[index] = entry;
    } else self.entries.appendAssumeCapacity(entry);
}

pub fn isValidId(id: []const u8) bool {
    return id.len != 0 and id.len <= max_id_len and std.unicode.utf8ValidateSlice(id);
}

/// Takes one from the database, while there are fewer than `max_open`. Ignores a damaged one, which stays there.
pub fn restore(self: *Schedules, key: []const u8, due_ms: i64, json: []const u8) error{OutOfMemory}!void {
    var arena: std.heap.ArenaAllocator = .init(self.allocator);
    defer arena.deinit();
    const record = parse(arena.allocator(), json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return log.warn("ignored a damaged schedule in the database", .{}),
    };
    // The key is what `Context.cancelSchedule` and a repeated handler look for.
    if (!isValidId(record.id) or !std.mem.eql(u8, key, try keyAlloc(arena.allocator(), record.room_id, record.id)) or
        record.data.len > max_data_len or !try std.json.validate(arena.allocator(), record.data))
        return log.warn("ignored a damaged schedule in the database", .{});
    const entry = try self.initEntry(key, json, due_ms, record);
    errdefer self.allocator.free(entry.bytes);
    try self.entries.append(self.allocator, entry);
}

fn parse(arena: std.mem.Allocator, json: []const u8) !Record {
    const record = try std.json.parseFromSliceLeaky(Record, arena, json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    _ = try matrix.RoomId.parse(record.room_id);
    const timing: Timing = .{ .at_ms = 0, .every_ms = record.every_ms, .catch_up = record.catch_up };
    return if (timing.isValid()) record else error.InvalidTiming;
}

fn initEntry(self: *Schedules, key: []const u8, json: []const u8, due_ms: i64, record: Record) error{OutOfMemory}!Entry {
    return .{
        .bytes = try std.mem.concat(self.allocator, u8, &.{ key, json }),
        .key_len = key.len,
        .due_ms = due_ms,
        .timing = .{ .every_ms = record.every_ms, .catch_up = record.catch_up },
        .nonce = record.nonce,
        .round = self.round,
    };
}

/// Starts a round, in which `take` returns each entry at most once.
pub fn begin(self: *Schedules) void {
    self.round += 1;
}

/// The first entry that is due. Valid until the next change, so copy what must outlive a handler.
pub fn take(self: *Schedules, now_ms: i64) ?Entry {
    var first: ?*Entry = null;
    for (self.entries.items) |*entry| {
        if (entry.round == self.round or entry.due_ms > now_ms) continue;
        if (first == null or entry.due_ms < first.?.due_ms) first = entry;
    }
    const entry = first orelse return null;
    entry.round = self.round;
    return entry.*;
}

/// Finishes what `take` returned, unless a handler canceled or replaced it in the meantime.
pub fn finish(self: *Schedules, values: *Values, key: []const u8, nonce: u64, next_ms: ?i64) Values.Failure!void {
    const index = self.find(key) orelse return;
    const entry = &self.entries.items[index];
    if (entry.nonce != nonce) return;
    const due_ms = next_ms orelse return self.remove(values, index);
    try values.saveTimer(.schedule, key, due_ms, entry.json());
    entry.due_ms = due_ms;
}

pub fn remove(self: *Schedules, values: *Values, index: usize) Values.Failure!void {
    try values.deleteTimer(.schedule, self.entries.items[index].key());
    self.allocator.free(self.entries.orderedRemove(index).bytes);
}
