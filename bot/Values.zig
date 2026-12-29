//! What `Context.data` keeps, in memory or in the database of `runWithStore`.
const std = @import("std");
const Values = @This();
const log = std.log.scoped(.matrix_bot);

allocator: std.mem.Allocator,
/// Unused with a database. The key is a slot, and the value holds the slot and then the JSON.
memory: std.array_hash_map.String([]const u8) = .empty,
database: ?Database = null,
/// Keep the event pending even when a handler ignores a failed database operation.
failure: ?error{ StorageFailed, OutOfMemory } = null,

/// For a namespace and a key, in bytes. Two IDs of rooms or users fit.
pub const max_key_len = 1024;
/// For the JSON of a value, in bytes.
pub const max_value_len = 1024 * 1024;

pub const DataError = error{
    /// The namespace, the key or the JSON of the value is too long, or the value has no JSON form, as an
    /// infinite number. Nothing changed.
    InvalidRequest,
    /// The database failed, and the log has the reason. The bot stops after this event. The next start
    /// handles it again, within `Options.max_recovered_age_ms`. A poll that ended is lost.
    StorageFailed,
    OutOfMemory,
};

/// One namespace of `Context.data`. Valid until the handler returns.
pub const Data = struct {
    values: *Values,
    arena: std.mem.Allocator,
    namespace: []const u8,

    /// Null if there is no such value. Fails with `UnreadableValue` if there is one that is not a `T`, and
    /// `put` or `delete` can then replace or remove it. Fields that `T` lacks are ignored, and its fields
    /// with a default can be missing. The result is a copy that is valid until the handler returns.
    pub fn get(self: Data, comptime T: type, key: []const u8) (DataError || error{UnreadableValue})!?T {
        try self.check(key);
        const json = try self.values.read(self.arena, self.namespace, key) orelse return null;
        return std.json.parseFromSliceLeaky(T, self.arena, json, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => self.values.fail(error.OutOfMemory),
            else => error.UnreadableValue,
        };
    }

    /// Adds or replaces a value, which is copied. A database has it on disk when this returns, whatever
    /// happens to the handler afterwards. On error the earlier value stays.
    pub fn put(self: Data, key: []const u8, value: anytype) DataError!void {
        try self.check(key);
        const json = std.json.Stringify.valueAlloc(self.arena, value, .{}) catch |err| return self.values.fail(err);
        if (json.len > max_value_len or !(std.json.validate(self.arena, json) catch |err| return self.values.fail(err))) return error.InvalidRequest;
        return self.values.write(self.arena, self.namespace, key, json);
    }

    /// Does nothing if there is no such value.
    pub fn delete(self: Data, key: []const u8) DataError!void {
        try self.check(key);
        return self.values.remove(self.arena, self.namespace, key);
    }

    fn check(self: Data, key: []const u8) error{InvalidRequest}!void {
        if (self.namespace.len > max_key_len or key.len > max_key_len) return error.InvalidRequest;
    }
};

/// Hides the type of the store, which this module does not import, from `Context`.
pub const Database = struct {
    store: *anyopaque,
    get: *const fn (*anyopaque, std.mem.Allocator, []const u8, []const u8) anyerror!?[]const u8,
    put: *const fn (*anyopaque, std.mem.Allocator, []const u8, []const u8, []const u8) anyerror!void,
    delete: *const fn (*anyopaque, std.mem.Allocator, []const u8, []const u8) anyerror!void,

    /// Borrows `store`.
    pub fn init(comptime Store: type, store: *Store) Database {
        const typed = struct {
            fn cast(erased: *anyopaque) *Store {
                return @ptrCast(@alignCast(erased));
            }
            fn get(erased: *anyopaque, arena: std.mem.Allocator, namespace: []const u8, key: []const u8) anyerror!?[]const u8 {
                return cast(erased).getBotValue(arena, namespace, key);
            }
            fn put(erased: *anyopaque, arena: std.mem.Allocator, namespace: []const u8, key: []const u8, json: []const u8) anyerror!void {
                return cast(erased).putBotValue(arena, namespace, key, json);
            }
            fn delete(erased: *anyopaque, arena: std.mem.Allocator, namespace: []const u8, key: []const u8) anyerror!void {
                return cast(erased).deleteBotValue(arena, namespace, key);
            }
        };
        return .{ .store = store, .get = typed.get, .put = typed.put, .delete = typed.delete };
    }
};

pub fn deinit(self: *Values) void {
    for (self.memory.values()) |entry| self.allocator.free(entry);
    self.memory.deinit(self.allocator);
}

/// Copied, because a later write in the same handler frees the entry.
fn read(self: *Values, arena: std.mem.Allocator, namespace: []const u8, key: []const u8) DataError!?[]const u8 {
    if (self.database) |database| return database.get(database.store, arena, namespace, key) catch |err| return self.fail(err);
    const name = try slotAlloc(arena, namespace, key, "");
    const entry = self.memory.get(name) orelse return null;
    return try arena.dupe(u8, entry[name.len..]);
}

fn write(self: *Values, arena: std.mem.Allocator, namespace: []const u8, key: []const u8, json: []const u8) DataError!void {
    if (self.database) |database| return database.put(database.store, arena, namespace, key, json) catch |err| return self.fail(err);
    const entry = try slotAlloc(self.allocator, namespace, key, json);
    errdefer self.allocator.free(entry);
    const slot = try self.memory.getOrPut(self.allocator, entry[0 .. entry.len - json.len]);
    if (slot.found_existing) self.allocator.free(slot.value_ptr.*);
    slot.key_ptr.* = entry[0 .. entry.len - json.len];
    slot.value_ptr.* = entry;
}

fn remove(self: *Values, arena: std.mem.Allocator, namespace: []const u8, key: []const u8) DataError!void {
    if (self.database) |database| return database.delete(database.store, arena, namespace, key) catch |err| return self.fail(err);
    const removed = self.memory.fetchSwapRemove(try slotAlloc(arena, namespace, key, "")) orelse return;
    self.allocator.free(removed.value);
}

/// Starts with the length of the namespace, so that no other pair gives the same slot.
fn slotAlloc(allocator: std.mem.Allocator, namespace: []const u8, key: []const u8, json: []const u8) error{OutOfMemory}![]const u8 {
    const len: u16 = @intCast(namespace.len); // `Data.check` limits it.
    return std.mem.concat(allocator, u8, &.{ std.mem.asBytes(&len), namespace, key, json });
}

fn fail(self: *Values, err: anyerror) DataError {
    if (err == error.OutOfMemory) {
        if (self.database != null) self.failure = error.OutOfMemory;
        return error.OutOfMemory;
    }
    self.failure = error.StorageFailed;
    log.warn("the database failed: {t}", .{err});
    return error.StorageFailed;
}
