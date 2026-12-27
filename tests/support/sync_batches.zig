//! Synthetic batches and comparisons shared by the store tests.
const std = @import("std");
const matrix = @import("matrix");
const SyncStore = matrix.SyncStore;

pub const Applied = struct {
    doc: std.json.Parsed(matrix.sync.Batch),
    changes: SyncStore.Changes,

    pub fn deinit(self: *Applied) void {
        self.changes.deinit();
        self.doc.deinit();
    }
};

pub fn apply(store: *SyncStore, since: ?[]const u8, body: []const u8) !Applied {
    const doc = try matrix.sync.parseBatch(store.allocator, body);
    errdefer doc.deinit();
    return .{ .changes = try store.apply(since, &doc.value), .doc = doc };
}

pub fn applyAt(store: *SyncStore, now_ms: u64, body: []const u8) !Applied {
    const doc = try matrix.sync.parseBatch(store.allocator, body);
    errdefer doc.deinit();
    return .{ .changes = try store.applyAt(store.next_batch, &doc.value, now_ms), .doc = doc };
}

pub fn step(store: *SyncStore, since: ?[]const u8, body: []const u8) !void {
    var applied = try apply(store, since, body);
    applied.deinit();
}

pub fn joined(comptime next_batch: []const u8, comptime room: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next_batch ++ "\",\"rooms\":{\"join\":{\"!r\":" ++ room ++ "}}}";
}

pub fn name(comptime id: []const u8, comptime value: []const u8) []const u8 {
    return "{\"type\":\"m.room.name\",\"state_key\":\"\",\"event_id\":\"" ++ id ++ "\",\"content\":{\"name\":\"" ++ value ++ "\"}}";
}

pub fn message(comptime id: []const u8) []const u8 {
    return "{\"type\":\"m.room.message\",\"event_id\":\"" ++ id ++ "\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"synthetic\"}}";
}

pub fn create(comptime version: []const u8) []const u8 {
    return "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$create\",\"content\":{\"room_version\":\"" ++ version ++ "\"}}";
}

/// `m.space.child` for `!child:x`.
pub fn child(comptime id: []const u8) []const u8 {
    return "{\"type\":\"m.space.child\",\"state_key\":\"!child:x\",\"event_id\":\"" ++ id ++ "\",\"content\":{\"via\":[\"x\"]}}";
}

/// Names `target` in both places, as servers do for compatibility.
pub fn redaction(comptime id: []const u8, comptime target: []const u8) []const u8 {
    return "{\"type\":\"m.room.redaction\",\"event_id\":\"" ++ id ++ "\",\"redacts\":\"" ++ target ++ "\",\"content\":{\"redacts\":\"" ++ target ++ "\"}}";
}

/// A version 11 room with one Space child.
pub const space = joined("s1", "{\"state\":{\"events\":[" ++ create("11") ++ "," ++ child("$c1") ++ "]}}");

pub const initial = joined("s1", "{\"summary\":{\"m.heroes\":[\"@b:x\"],\"m.joined_member_count\":2},\"state\":{\"events\":[" ++ name("$n1", "one") ++
    "]},\"timeline\":{\"prev_batch\":\"p0\",\"events\":[" ++ message("$m1") ++ "]},\"unread_notifications\":{\"notification_count\":3}," ++
    "\"account_data\":{\"events\":[{\"type\":\"m.tag\",\"content\":{}}]}}");

fn expectSameEvents(expected: SyncStore.EventMap, actual: SyncStore.EventMap) !void {
    try std.testing.expectEqual(expected.count(), actual.count());
    for (expected.keys(), expected.values()) |key, event| try std.testing.expectEqualStrings(event.bytes, actual.get(key).?.bytes);
}

pub fn expectSameStore(expected: *const SyncStore, actual: *const SyncStore) !void {
    try std.testing.expectEqualStrings(expected.next_batch.?, actual.next_batch.?);
    try expectSameEvents(expected.account_data, actual.account_data);
    try std.testing.expectEqual(expected.rooms.count(), actual.rooms.count());
    for (expected.rooms.keys(), expected.rooms.values()) |id, want| {
        const got = actual.room(id).?;
        try std.testing.expectEqual(want.membership, got.membership);
        try expectSameEvents(want.state, got.state);
        try expectSameEvents(want.account_data, got.account_data);
        try std.testing.expectEqualDeep(want.heroes, got.heroes);
        try std.testing.expectEqualDeep(want.recent_event_ids.items, got.recent_event_ids.items);
        try std.testing.expectEqualDeep(want.sticky.items, got.sticky.items);
        try std.testing.expectEqual(want.joined_member_count, got.joined_member_count);
        try std.testing.expectEqual(want.invited_member_count, got.invited_member_count);
        try std.testing.expectEqual(want.highlight_count, got.highlight_count);
        try std.testing.expectEqual(want.notification_count, got.notification_count);
    }
}

/// Covers state, gaps, stripped state, membership changes and global data.
pub const history = [_][]const u8{
    initial,
    joined("s2", "{\"summary\":{\"m.invited_member_count\":4},\"state\":{\"events\":[" ++ name("$n2", "two") ++ "]},\"timeline\":{\"events\":[" ++ name("$n3", "three") ++ "," ++ message("$m1") ++ "]}}"),
    "{\"next_batch\":\"s3\",\"account_data\":{\"events\":[{\"type\":\"m.direct\",\"content\":{}}]},\"to_device\":{\"events\":[{\"type\":\"x\"}]}," ++
        "\"rooms\":{\"invite\":{\"!i\":{\"invite_state\":{\"events\":[" ++ name("$i", "preview") ++ "]}}},\"leave\":{\"!r\":{\"state_after\":{\"events\":[" ++ name("$n4", "four") ++ "]},\"timeline\":{\"events\":[" ++ name("$n5", "ignored") ++ "]}}}}}",
    "{\"next_batch\":\"s4\",\"rooms\":{\"join\":{\"!i\":{\"summary\":{\"m.heroes\":[]},\"unread_notifications\":{\"highlight_count\":1}}},\"invite\":{\"!r\":{\"invite_state\":{\"events\":[]}}}}}",
};
