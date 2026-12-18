const std = @import("std");
const matrix = @import("matrix");
const SyncStore = matrix.SyncStore;
const batches = @import("support/sync_batches.zig");
const apply = batches.apply;
const step = batches.step;
const joined = batches.joined;
const name = batches.name;
const message = batches.message;
const initial = batches.initial;
const history = batches.history;
const expectSameStore = batches.expectSameStore;

fn expectName(store: *const SyncStore, expected: []const u8) !void {
    var event = try store.room("!r").?.stateEvent("m.room.name", "").?.decode(std.testing.allocator);
    defer event.deinit();
    try std.testing.expectEqualStrings(expected, event.value.raw.object.get("content").?.object.get("name").?.string);
}

test "an initial batch creates rooms without reporting a gap" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    var applied = try apply(&store, null, initial);
    defer applied.deinit();
    try std.testing.expectEqualStrings("s1", store.next_batch.?);
    try expectName(&store, "one");
    const room = store.room("!r").?;
    try std.testing.expectEqualStrings("@b:x", room.heroes[0]);
    try std.testing.expectEqual(3, room.notification_count);
    try std.testing.expect(room.account_data.contains(.{ .event_type = "m.tag" }));
    try std.testing.expectEqual(1, applied.changes.rooms.len);
    try std.testing.expect(applied.changes.rooms[0].gap == null);
    try std.testing.expectEqual(1, applied.changes.rooms[0].timeline.len);
}

test "incremental state comes from state then timeline" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, initial);
    try step(&store, "s1", joined("s2", "{\"state\":{\"events\":[" ++ name("$n2", "two") ++ "]},\"timeline\":{\"events\":[" ++ name("$n3", "three") ++ "," ++ name("$n4", "four") ++ "]}}"));
    try expectName(&store, "four");
    // Omitted summary and unread fields are unchanged.
    const room = store.room("!r").?;
    try std.testing.expectEqual(1, room.heroes.len);
    try std.testing.expectEqual(2, room.joined_member_count);
    try std.testing.expectEqual(3, room.notification_count);
}

test "state_after is the only source of state, even when empty" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, initial);
    var applied = try apply(&store, "s1", joined("s2", "{\"state_after\":{\"events\":[]},\"timeline\":{\"events\":[" ++ name("$n2", "two") ++ "]}}"));
    defer applied.deinit();
    try std.testing.expectEqual(1, applied.changes.rooms[0].timeline.len);
    try expectName(&store, "one");
    try step(&store, "s2", joined("s3", "{\"state_after\":{\"events\":[" ++ name("$n3", "three") ++ "]},\"timeline\":{\"events\":[" ++ name("$n2", "two") ++ "]}}"));
    try expectName(&store, "three");
}

test "a limited batch in a known room reports the gap bounds" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, initial);
    var applied = try apply(&store, "s1", joined("s2", "{\"timeline\":{\"limited\":true,\"prev_batch\":\"p1\",\"events\":[" ++ message("$m9") ++ "]}}"));
    defer applied.deinit();
    const gap = applied.changes.rooms[0].gap.?;
    try std.testing.expectEqualStrings("p1", gap.to.?);
    try std.testing.expectEqualStrings("s1", gap.from);
}

test "duplicate events are delivered once" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, initial);
    var applied = try apply(&store, "s1", joined("s2", "{\"timeline\":{\"events\":[" ++ message("$m1") ++ "," ++ message("$m2") ++ "," ++ message("$m2") ++ "]}}"));
    defer applied.deinit();
    const timeline = applied.changes.rooms[0].timeline;
    try std.testing.expectEqual(1, timeline.len);
    try std.testing.expectEqualStrings(message("$m2"), timeline[0].event.bytes);
}

test "the duplicate window keeps the most recent events" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    var body: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer body.deinit();
    try body.writer.writeAll("{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[");
    for (0..300) |i| try body.writer.print("{s}{{\"type\":\"x\",\"event_id\":\"$e{d}\",\"content\":{{}}}}", .{ if (i == 0) "" else ",", i });
    try body.writer.writeAll("]}}}}}");
    try step(&store, null, body.written());
    var applied = try apply(&store, "s1", joined("s2", "{\"timeline\":{\"events\":[" ++ message("$e44") ++ "," ++ message("$e299") ++ "," ++ message("$e43") ++ "]}}"));
    defer applied.deinit();
    const timeline = applied.changes.rooms[0].timeline;
    try std.testing.expectEqual(1, timeline.len);
    try std.testing.expectEqualStrings(message("$e43"), timeline[0].event.bytes);
}

test "replayed and out-of-order batches are refused" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try std.testing.expectError(error.StaleBatch, apply(&store, "s0", initial));
    try step(&store, null, initial);
    try std.testing.expectError(error.StaleBatch, apply(&store, null, initial));
    try std.testing.expectError(error.StaleBatch, apply(&store, "s0", joined("s9", "{}")));
    try std.testing.expectEqualStrings("s1", store.next_batch.?);
}

test "stripped state never mixes with real room state" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    const preview = comptime "{\"events\":[" ++ name("$s", "preview") ++ ",{\"type\":\"m.room.topic\",\"state_key\":\"\",\"content\":{}}]}";
    try step(&store, null, "{\"next_batch\":\"s1\",\"rooms\":{\"invite\":{\"!r\":{\"invite_state\":" ++ preview ++ "}}}}");
    try std.testing.expectEqual(.invite, store.room("!r").?.membership);
    try expectName(&store, "preview");

    var applied = try apply(&store, "s1", joined("s2", "{\"timeline\":{\"limited\":true,\"prev_batch\":\"p\",\"events\":[]},\"state\":{\"events\":[" ++ name("$n", "real") ++ "]}}"));
    defer applied.deinit();
    // The room history starts here, so nothing was missed.
    try std.testing.expect(applied.changes.rooms[0].gap == null);
    try expectName(&store, "real");
    try std.testing.expect(store.room("!r").?.stateEvent("m.room.topic", "") == null);

    try step(&store, "s2", comptime "{\"next_batch\":\"s3\",\"rooms\":{\"leave\":{\"!r\":{\"timeline\":{\"events\":[" ++ name("$l", "last") ++ "]}}}}}");
    try std.testing.expectEqual(.leave, store.room("!r").?.membership);
    try expectName(&store, "last");
    try step(&store, "s3", comptime "{\"next_batch\":\"s4\",\"rooms\":{\"knock\":{\"!r\":{\"knock_state\":" ++ preview ++ "}}}}");
    try std.testing.expectEqual(.knock, store.room("!r").?.membership);
    try expectName(&store, "preview");
}

test "unreadable events are counted and unreadable content still replaces state" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    const deep = "{\"type\":\"m.room.name\",\"state_key\":\"\",\"event_id\":\"$d\",\"content\":{\"name\":" ++ @as([200]u8, @splat('[')) ++ @as([200]u8, @splat(']')) ++ "}}";
    try step(&store, null, initial);
    var applied = try apply(&store, "s1", joined("s2", "{\"state\":{\"events\":[" ++ message("$nokey") ++ "]},\"timeline\":{\"events\":[7,{\"type\":\"\"},{\"type\":\"x\"}," ++ deep ++ "," ++ message("$ok") ++ "]}}"));
    defer applied.deinit();
    try std.testing.expectEqual(4, applied.changes.malformed_events);
    try std.testing.expectEqual(2, applied.changes.rooms[0].timeline.len);
    const event = store.room("!r").?.stateEvent("m.room.name", "").?;
    try std.testing.expectError(error.InvalidEvent, event.decode(std.testing.allocator));
}

test "a failed apply leaves the store unchanged and can be retried" {
    const update = comptime "{\"next_batch\":\"s2\",\"account_data\":{\"events\":[{\"type\":\"m.direct\",\"content\":{\"v\":2}}]},\"rooms\":{\"join\":{" ++
        "\"!r\":{\"summary\":{\"m.heroes\":[\"@c:x\",\"@d:x\"]},\"state\":{\"events\":[" ++ name("$n2", "two") ++ "]},\"timeline\":{\"events\":[" ++ message("$m2") ++ "," ++ name("$n3", "three") ++ "]}}," ++
        "\"!new\":{\"state\":{\"events\":[" ++ name("$n4", "new") ++ "]},\"timeline\":{\"events\":[" ++ message("$m3") ++ "]},\"account_data\":{\"events\":[{\"type\":\"m.tag\",\"content\":{}}]}}}," ++
        "\"invite\":{\"!i\":{\"invite_state\":{\"events\":[" ++ name("$n5", "invited") ++ "]}}}}}";
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        {
            var store = SyncStore.init(failing.allocator());
            defer store.deinit();
            try step(&store, null, initial);
            const doc = try matrix.sync.parseBatch(std.testing.allocator, update);
            defer doc.deinit();

            failing.fail_index = failing.alloc_index + fail_index;
            failing.resize_fail_index = failing.resize_index;
            if (store.apply("s1", &doc.value)) |result| {
                var changes = result;
                changes.deinit();
                try std.testing.expect(!failing.has_induced_failure);
                try expectName(&store, "three");
                try std.testing.expectEqual(3, store.rooms.count());
                break;
            } else |err| try std.testing.expectEqual(error.OutOfMemory, err);

            try std.testing.expectEqualStrings("s1", store.next_batch.?);
            try std.testing.expectEqual(1, store.rooms.count());
            try std.testing.expectEqual(0, store.account_data.count());
            try std.testing.expectEqualStrings("@b:x", store.room("!r").?.heroes[0]);
            try expectName(&store, "one");

            failing.fail_index = std.math.maxInt(usize);
            var changes = try store.apply("s1", &doc.value);
            defer changes.deinit();
            try std.testing.expectEqual(2, changes.rooms[0].timeline.len);
            try expectName(&store, "three");
        }
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
    try std.testing.expect(fail_index > 20);
}

test "a room listed in several sections is applied once" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    var applied = try apply(&store, null,
        \\{"next_batch":"s1","rooms":{"join":{"!r":{}},"invite":{"!r":{}},"knock":{"!r":{}},"leave":{"!r":{}}}}
    );
    defer applied.deinit();
    try std.testing.expectEqual(1, applied.changes.rooms.len);
    try std.testing.expectEqual(.join, store.room("!r").?.membership);
}

/// Stands in for a database: it only sees `Changes`.
const Saved = struct {
    const Writes = std.array_hash_map.String([]const u8);
    const Room = struct {
        info: SyncStore.SavedRoom,
        state: Writes = .empty,
        account_data: Writes = .empty,
        event_ids: std.ArrayList([]const u8) = .empty,
    };

    arena: std.heap.ArenaAllocator,
    next_batch: ?[]const u8 = null,
    rooms: std.array_hash_map.String(Room) = .empty,
    account_data: Writes = .empty,

    fn put(a: std.mem.Allocator, map: *Writes, writes: []const SyncStore.Write) !void {
        for (writes) |write| {
            const key = try std.mem.concat(a, u8, &.{ write.key.event_type, "|", write.key.state_key });
            try map.put(a, key, try a.dupe(u8, write.event.bytes));
        }
    }

    fn save(self: *Saved, changes: SyncStore.Changes) !void {
        const a = self.arena.allocator();
        if (self.next_batch) |token| try std.testing.expectEqualStrings(token, changes.since.?) else try std.testing.expect(changes.since == null);
        self.next_batch = try a.dupe(u8, changes.next_batch);
        try put(a, &self.account_data, changes.account_data);
        for (changes.rooms) |change| {
            const slot = try self.rooms.getOrPut(a, try a.dupe(u8, change.room_id));
            if (!slot.found_existing) slot.value_ptr.* = .{ .info = .{ .membership = change.membership } };
            const room = slot.value_ptr;
            room.info.membership = change.membership;
            if (change.resets_state) room.state.clearRetainingCapacity();
            try put(a, &room.state, change.state);
            try put(a, &room.account_data, change.account_data);
            for (change.timeline) |event| try room.event_ids.append(a, try a.dupe(u8, event.event_id));
            if (change.summary.@"m.heroes") |heroes| {
                const copies = try a.alloc([]const u8, heroes.len);
                for (copies, heroes) |*copy, hero| copy.* = try a.dupe(u8, hero.bytes);
                room.info.heroes = copies;
            }
            if (change.summary.@"m.joined_member_count") |count| room.info.joined_member_count = count.value;
            if (change.summary.@"m.invited_member_count") |count| room.info.invited_member_count = count.value;
            if (change.unread) |unread| {
                room.info.highlight_count = unread.highlight_count.value;
                room.info.notification_count = unread.notification_count.value;
            }
        }
    }

    fn writeOf(key: []const u8, bytes: []const u8) SyncStore.Write {
        const split = std.mem.findScalar(u8, key, '|').?;
        return .{ .key = .{ .event_type = key[0..split], .state_key = key[split + 1 ..] }, .event = .{ .bytes = bytes } };
    }

    fn load(self: *const Saved, allocator: std.mem.Allocator) !SyncStore {
        var store = SyncStore.init(allocator);
        errdefer store.deinit();
        for (self.rooms.keys(), self.rooms.values()) |id, room| {
            try store.restoreRoom(id, room.info);
            for (room.state.keys(), room.state.values()) |key, bytes| try store.restoreState(id, writeOf(key, bytes));
            for (room.account_data.keys(), room.account_data.values()) |key, bytes| try store.restoreAccountData(id, writeOf(key, bytes));
            for (room.event_ids.items[room.event_ids.items.len -| SyncStore.recent_event_count..]) |event_id| try store.restoreEventId(id, event_id);
        }
        for (self.account_data.keys(), self.account_data.values()) |key, bytes| try store.restoreAccountData(null, writeOf(key, bytes));
        if (self.next_batch) |token| try store.restoreCheckpoint(token);
        return store;
    }
};

test "a store rebuilt from saved changes matches the original after every batch" {
    const allocator = std.testing.allocator;
    var store = SyncStore.init(allocator);
    defer store.deinit();
    var saved: Saved = .{ .arena = .init(allocator) };
    defer saved.arena.deinit();
    for (history, 0..) |body, i| {
        // Passing the store's own token must stay safe after it is replaced.
        var applied = try apply(&store, store.next_batch, body);
        defer applied.deinit();
        try saved.save(applied.changes);
        try std.testing.expectEqual(@intFromBool(i == 2), applied.changes.to_device.len);
        var restored = try saved.load(allocator);
        defer restored.deinit();
        try expectSameStore(&store, &restored);
    }
    try std.testing.expectEqual(.join, store.room("!i").?.membership);
    try std.testing.expectEqual(0, store.room("!i").?.state.count());

    // The restored store keeps deduplicating and syncing.
    var restored = try saved.load(allocator);
    defer restored.deinit();
    var next = try apply(&restored, "s4", joined("s5", "{\"timeline\":{\"events\":[" ++ message("$m1") ++ "," ++ message("$m7") ++ "]}}"));
    defer next.deinit();
    try std.testing.expectEqual(1, next.changes.rooms[0].timeline.len);
    try std.testing.expectEqualStrings("$m7", next.changes.rooms[0].timeline[0].event_id);
}

test "restoring cleans up after every allocation failure and rejects unknown rooms" {
    var saved: Saved = .{ .arena = .init(std.testing.allocator) };
    defer saved.arena.deinit();
    {
        var store = SyncStore.init(std.testing.allocator);
        defer store.deinit();
        for (history[0..3]) |body| {
            var applied = try apply(&store, store.next_batch, body);
            defer applied.deinit();
            try saved.save(applied.changes);
        }
    }
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator, source: *const Saved) !void {
            var store = try source.load(allocator);
            store.deinit();
        }
    }.run, .{&saved});

    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    const write: SyncStore.Write = .{ .key = .{ .event_type = "x" }, .event = .{ .bytes = "{}" } };
    try std.testing.expectError(error.UnknownRoom, store.restoreState("!r", write));
    try std.testing.expectError(error.UnknownRoom, store.restoreAccountData("!r", write));
    try std.testing.expectError(error.UnknownRoom, store.restoreEventId("!r", "$1"));
}

test "only a joined room with complete state and no encryption event is unencrypted" {
    const create = "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$c\",\"content\":{}}";
    // Content is irrelevant: a room never stops being encrypted, even after a redaction or an invalid update.
    const encryption = "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$e\",\"content\":{}}";
    const full = comptime joined("s1", "{\"state\":{\"events\":[" ++ create ++ "]}}");

    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try std.testing.expectEqual(.unknown, store.encryption("!r"));
    try step(&store, null, full);
    try std.testing.expectEqual(.unencrypted, store.encryption("!r"));
    try std.testing.expectEqual(.unknown, store.encryption("!other"));
    try step(&store, "s1", comptime "{\"next_batch\":\"s2\",\"rooms\":{\"leave\":{\"!r\":{}}}}");
    try std.testing.expectEqual(.unknown, store.encryption("!r"));
    try step(&store, "s2", comptime joined("s3", "{\"timeline\":{\"events\":[" ++ encryption ++ "]}}"));
    try std.testing.expectEqual(.encrypted, store.encryption("!r"));
    try step(&store, "s3", comptime "{\"next_batch\":\"s4\",\"rooms\":{\"leave\":{\"!r\":{}}}}");
    try std.testing.expectEqual(.encrypted, store.encryption("!r"));

    // A filter that drops m.room.create leaves the state incomplete.
    var filtered = SyncStore.init(std.testing.allocator);
    defer filtered.deinit();
    try step(&filtered, null, initial);
    try std.testing.expectEqual(.unknown, filtered.encryption("!r"));

    var invited = SyncStore.init(std.testing.allocator);
    defer invited.deinit();
    try step(&invited, null, comptime "{\"next_batch\":\"s1\",\"rooms\":{\"invite\":{\"!r\":{\"invite_state\":{\"events\":[" ++ create ++ "]}}}}}");
    try std.testing.expectEqual(.unknown, invited.encryption("!r"));
}
