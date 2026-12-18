const std = @import("std");
const matrix = @import("matrix");
const SyncStore = matrix.SyncStore;

const Applied = struct {
    doc: std.json.Parsed(matrix.sync.Batch),
    changes: SyncStore.Changes,

    fn deinit(self: *Applied) void {
        self.changes.deinit();
        self.doc.deinit();
    }
};

fn apply(store: *SyncStore, since: ?[]const u8, body: []const u8) !Applied {
    const doc = try matrix.sync.parseBatch(store.allocator, body);
    errdefer doc.deinit();
    return .{ .changes = try store.apply(since, &doc.value), .doc = doc };
}

fn step(store: *SyncStore, since: ?[]const u8, body: []const u8) !void {
    var applied = try apply(store, since, body);
    applied.deinit();
}

fn joined(comptime next_batch: []const u8, comptime room: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next_batch ++ "\",\"rooms\":{\"join\":{\"!r\":" ++ room ++ "}}}";
}

fn name(comptime id: []const u8, comptime value: []const u8) []const u8 {
    return "{\"type\":\"m.room.name\",\"state_key\":\"\",\"event_id\":\"" ++ id ++ "\",\"content\":{\"name\":\"" ++ value ++ "\"}}";
}

fn message(comptime id: []const u8) []const u8 {
    return "{\"type\":\"m.room.message\",\"event_id\":\"" ++ id ++ "\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"synthetic\"}}";
}

fn expectName(store: *const SyncStore, expected: []const u8) !void {
    var event = try store.room("!r").?.stateEvent("m.room.name", "").?.decode(std.testing.allocator);
    defer event.deinit();
    try std.testing.expectEqualStrings(expected, event.value.raw.object.get("content").?.object.get("name").?.string);
}

const initial = joined("s1", "{\"summary\":{\"m.heroes\":[\"@b:x\"],\"m.joined_member_count\":2},\"state\":{\"events\":[" ++ name("$n1", "one") ++
    "]},\"timeline\":{\"limited\":true,\"prev_batch\":\"p0\",\"events\":[" ++ message("$m1") ++ "]},\"unread_notifications\":{\"notification_count\":3}," ++
    "\"account_data\":{\"events\":[{\"type\":\"m.tag\",\"content\":{}}]}}");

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
    try std.testing.expectEqualStrings(message("$m2"), timeline[0].bytes);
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
    try std.testing.expectEqualStrings(message("$e43"), timeline[0].bytes);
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
