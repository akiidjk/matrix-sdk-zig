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
const create = batches.create;
const child = batches.child;
const redaction = batches.redaction;
const space = batches.space;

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

test "a room seen first with a limited timeline reports a gap back to its start" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    const truncated = "{\"timeline\":{\"limited\":true,\"prev_batch\":\"p0\",\"events\":[" ++ comptime message("$m5") ++ "]}}";
    {
        var applied = try apply(&store, null, comptime joined("s1", truncated));
        defer applied.deinit();
        const gap = applied.changes.rooms[0].gap.?;
        try std.testing.expectEqualStrings("", gap.from);
        try std.testing.expectEqualStrings("p0", gap.to.?);
    }
    // A room that appears in a later batch has history from before the checkpoint too.
    var applied = try apply(&store, "s1", "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"!new\":" ++ truncated ++ "}}}");
    defer applied.deinit();
    const gap = applied.changes.rooms[0].gap.?;
    try std.testing.expectEqualStrings("", gap.from);
    try std.testing.expectEqualStrings("p0", gap.to.?);
}

test "a room seen first without a token or a limit reports no gap" {
    for ([_][]const u8{
        comptime joined("s1", "{\"timeline\":{\"limited\":true,\"events\":[]}}"),
        comptime joined("s1", "{\"timeline\":{\"prev_batch\":\"p0\",\"events\":[]}}"),
    }) |body| {
        var store = SyncStore.init(std.testing.allocator);
        defer store.deinit();
        var applied = try apply(&store, null, body);
        defer applied.deinit();
        try std.testing.expect(applied.changes.rooms[0].gap == null);
    }
}

test "a room invited again after its history was seen reports no gap" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, initial);
    try step(&store, "s1", "{\"next_batch\":\"s2\",\"rooms\":{\"invite\":{\"!r\":{\"invite_state\":{\"events\":[]}}}}}");
    var applied = try apply(&store, "s2", comptime joined("s3", "{\"timeline\":{\"limited\":true,\"prev_batch\":\"p\",\"events\":[]}}"));
    defer applied.deinit();
    // Paging back to the start would save unseen old events after the ones already seen.
    try std.testing.expect(applied.changes.rooms[0].gap == null);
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
    // Only a preview was known, so the whole history before the join is still missing.
    try std.testing.expectEqualStrings("", applied.changes.rooms[0].gap.?.from);
    try std.testing.expectEqualStrings("p", applied.changes.rooms[0].gap.?.to.?);
    try expectName(&store, "real");
    try std.testing.expect(store.room("!r").?.stateEvent("m.room.topic", "") == null);

    try step(&store, "s2", comptime "{\"next_batch\":\"s3\",\"rooms\":{\"leave\":{\"!r\":{\"timeline\":{\"events\":[" ++ name("$l", "last") ++ "]}}}}}");
    try std.testing.expectEqual(.leave, store.room("!r").?.membership);
    try expectName(&store, "last");
    try step(&store, "s3", comptime "{\"next_batch\":\"s4\",\"rooms\":{\"knock\":{\"!r\":{\"knock_state\":" ++ preview ++ "}}}}");
    try std.testing.expectEqual(.knock, store.room("!r").?.membership);
    try expectName(&store, "preview");
}

test "a room stays encrypted when stripped state replaces its state" {
    const encryption = "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$e\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":7}}";
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    var saved: Saved = .{ .arena = .init(std.testing.allocator) };
    defer saved.arena.deinit();
    // A homeserver can send any of these, although the user never left the room.
    for (comptime [_][]const u8{
        joined("s1", "{\"state\":{\"events\":[" ++ encryption ++ "," ++ name("$n", "real") ++ "]}}"),
        "{\"next_batch\":\"s2\",\"rooms\":{\"invite\":{\"!r\":{\"invite_state\":{\"events\":[]}}}}}",
        "{\"next_batch\":\"s3\",\"rooms\":{\"knock\":{\"!r\":{\"knock_state\":{\"events\":[]}}}}}",
        joined("s4", "{\"state\":{\"events\":[]}}"),
        "{\"next_batch\":\"s5\",\"rooms\":{\"leave\":{\"!r\":{}}}}",
        joined("s6", "{\"state_after\":{\"events\":[]}}"),
    }) |body| {
        var applied = try apply(&store, store.next_batch, body);
        defer applied.deinit();
        try saved.save(applied.changes);
        var loaded = try saved.load(std.testing.allocator);
        defer loaded.deinit();
        try expectSameStore(&store, &loaded);
        try std.testing.expectEqualStrings(encryption, store.room("!r").?.stateEvent("m.room.encryption", "").?.bytes);
    }
    try std.testing.expect(store.room("!r").?.stateEvent("m.room.name", "") == null);

    // A newer event still replaces the kept one.
    const newer = "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$f\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";
    try step(&store, "s6", "{\"next_batch\":\"s7\",\"rooms\":{\"invite\":{\"!r\":{\"invite_state\":{\"events\":[]}}}}}");
    try step(&store, "s7", joined("s8", "{\"state\":{\"events\":[" ++ newer ++ "]}}"));
    try std.testing.expectEqualStrings(newer, store.room("!r").?.stateEvent("m.room.encryption", "").?.bytes);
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

fn expectChild(store: *const SyncStore, event_id: []const u8, linked: bool) !void {
    var event = try store.room("!r").?.stateEvent("m.space.child", "!child:x").?.decode(std.testing.allocator);
    defer event.deinit();
    try std.testing.expectEqualStrings(event_id, event.value.event_id.?.bytes);
    try std.testing.expectEqual(linked, event.value.raw.object.get("content").?.object.contains("via"));
}

fn timelineOf(comptime next_batch: []const u8, comptime events: []const u8) []const u8 {
    return joined(next_batch, "{\"timeline\":{\"events\":[" ++ events ++ "]}}");
}

fn stateAfter(comptime state: []const u8, comptime events: []const u8) []const u8 {
    return joined("s2", "{\"state_after\":{\"events\":[" ++ state ++ "]},\"timeline\":{\"events\":[" ++ events ++ "]}}");
}

test "a redaction strips the current state event it names" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, space);
    try expectChild(&store, "$c1", true);
    var applied = try apply(&store, "s1", comptime timelineOf("s2", redaction("$x", "$c1")));
    defer applied.deinit();
    try expectChild(&store, "$c1", false);
    // Reported as a write, so a persistent store follows.
    const change = applied.changes.rooms[0];
    try std.testing.expectEqual(1, change.timeline.len);
    try std.testing.expectEqual(1, change.state.len);
    const write = change.state[0];
    try std.testing.expectEqualStrings("!child:x", write.key.state_key);
    try std.testing.expectEqualStrings(store.room("!r").?.stateEvent("m.space.child", "!child:x").?.bytes, write.event.bytes);
    var event = try write.event.decode(std.testing.allocator);
    defer event.deinit();
    const because = event.value.raw.object.get("unsigned").?.object.get("redacted_because").?;
    try std.testing.expectEqualStrings("$x", because.object.get("event_id").?.string);
}

test "a redaction affects only the event that ends up current" {
    const cases = comptime [_]struct { body: []const u8, id: []const u8, linked: bool }{
        .{ .body = timelineOf("s2", child("$c2") ++ "," ++ redaction("$x", "$c2")), .id = "$c2", .linked = false },
        // The target was already replaced, or is replaced later.
        .{ .body = timelineOf("s2", child("$c2") ++ "," ++ redaction("$x", "$c1")), .id = "$c2", .linked = true },
        .{ .body = timelineOf("s2", redaction("$x", "$c1") ++ "," ++ child("$c2")), .id = "$c2", .linked = true },
        .{ .body = timelineOf("s2", redaction("$x", "$other")), .id = "$c1", .linked = true },
        // `state_after` decides which event is current. A redaction is not state, so it still applies to that event.
        .{ .body = stateAfter("", child("$c2") ++ "," ++ redaction("$x", "$c2")), .id = "$c1", .linked = true },
        .{ .body = stateAfter("", redaction("$x", "$c1")), .id = "$c1", .linked = false },
        .{ .body = stateAfter(child("$c2"), redaction("$x", "$c1")), .id = "$c2", .linked = true },
        .{ .body = stateAfter(child("$c2"), redaction("$x", "$c2")), .id = "$c2", .linked = false },
        .{
            .body = "{\"next_batch\":\"s2\",\"rooms\":{\"leave\":{\"!r\":{\"timeline\":{\"events\":[" ++ redaction("$x", "$c1") ++ "]}}}}}",
            .id = "$c1",
            .linked = false,
        },
    };
    for (cases) |case| {
        errdefer std.debug.print("{s}\n", .{case.body});
        var store = SyncStore.init(std.testing.allocator);
        defer store.deinit();
        try step(&store, null, space);
        try step(&store, "s1", case.body);
        try expectChild(&store, case.id, case.linked);
    }
}

test "the room version decides where a redaction names its target" {
    const top = "\"redacts\":\"$c1\",\"content\":{}";
    const content = "\"content\":{\"redacts\":\"$c1\"}";
    const top_conflict = "\"redacts\":\"$c1\",\"content\":{\"redacts\":\"$own\"}";
    const content_conflict = "\"redacts\":\"$own\",\"content\":{\"redacts\":\"$c1\"}";
    // A missing `room_version` means version 1.
    const v1 = "{\"type\":\"m.room.create\",\"state_key\":\"\",\"content\":{}}";
    const v10 = comptime create("10");
    const v11 = comptime create("11");
    const next = comptime create("org.example.next");
    const no_create = comptime name("$n", "n");
    const cases = [_]struct { state: []const u8, fields: []const u8, applies: bool }{
        .{ .state = v1, .fields = top, .applies = true },
        .{ .state = v1, .fields = content, .applies = false },
        .{ .state = v10, .fields = top_conflict, .applies = true },
        .{ .state = v10, .fields = content_conflict, .applies = false },
        .{ .state = v11, .fields = content, .applies = true },
        .{ .state = v11, .fields = top, .applies = false },
        .{ .state = v11, .fields = content_conflict, .applies = true },
        .{ .state = v11, .fields = top_conflict, .applies = false },
        .{ .state = next, .fields = content_conflict, .applies = true },
        .{ .state = comptime create("01"), .fields = content_conflict, .applies = true },
        .{ .state = comptime create("1_0"), .fields = content_conflict, .applies = true },
        // Without the version, conflicting targets are not trusted.
        .{ .state = no_create, .fields = top, .applies = true },
        .{ .state = no_create, .fields = content, .applies = true },
        .{ .state = no_create, .fields = top_conflict, .applies = false },
        .{ .state = no_create, .fields = content_conflict, .applies = false },
        .{ .state = v11, .fields = "\"content\":{\"redacts\":1}", .applies = false },
        .{ .state = v11, .fields = "\"content\":[]", .applies = false },
        .{ .state = v11, .fields = "\"state_key\":\"\"," ++ content, .applies = false },
    };
    const gpa = std.testing.allocator;
    for (cases) |case| {
        errdefer std.debug.print("{s}\n{s}\n", .{ case.state, case.fields });
        const state = try std.mem.concat(gpa, u8, &.{ "{\"state\":{\"events\":[", case.state, ",", comptime child("$c1"), "]}" });
        defer gpa.free(state);
        const timeline = try std.mem.concat(gpa, u8, &.{ "\"timeline\":{\"events\":[{\"type\":\"m.room.redaction\",\"event_id\":\"$x\",", case.fields, "}]}}" });
        defer gpa.free(timeline);
        // The version is known from an earlier batch, then from the same one.
        for ([_][]const []const u8{ &.{ state, "}", "{", timeline }, &.{ state, ",", "", timeline } }, 0..) |parts, same_batch| {
            var store = SyncStore.init(gpa);
            defer store.deinit();
            const first = try std.mem.concat(gpa, u8, if (same_batch == 1) parts else parts[0..2]);
            defer gpa.free(first);
            try stepRoom(&store, "s1", first);
            if (same_batch == 0) {
                const second = try std.mem.concat(gpa, u8, parts[2..]);
                defer gpa.free(second);
                try stepRoom(&store, "s2", second);
            }
            try expectChild(&store, "$c1", !case.applies);
        }
    }
}

fn stepRoom(store: *SyncStore, next_batch: []const u8, room: []const u8) !void {
    const body = try std.mem.concat(std.testing.allocator, u8, &.{ "{\"next_batch\":\"", next_batch, "\",\"rooms\":{\"join\":{\"!r\":", room, "}}}" });
    defer std.testing.allocator.free(body);
    try step(store, store.next_batch, body);
}

test "redaction keeps what the room version protects" {
    const levels =
        \\{"ban":1,"events":{},"events_default":1,"invite":1,"kick":1,"notifications":{},"redact":1,"state_default":1,"users":{},"users_default":1}
    ;
    const levels_kept =
        \\{"ban":1,"events":{},"events_default":1,"kick":1,"redact":1,"state_default":1,"users":{},"users_default":1}
    ;
    const levels_kept_11 =
        \\{"ban":1,"events":{},"events_default":1,"invite":1,"kick":1,"redact":1,"state_default":1,"users":{},"users_default":1}
    ;
    const member =
        \\{"displayname":"n","join_authorised_via_users_server":"@a:x","membership":"join","third_party_invite":{"display_name":"n","signed":{"token":"t"}}}
    ;
    const member_kept_9 =
        \\{"membership":"join","join_authorised_via_users_server":"@a:x"}
    ;
    const member_kept_11 =
        \\{"membership":"join","join_authorised_via_users_server":"@a:x","third_party_invite":{"signed":{"token":"t"}}}
    ;
    const rules =
        \\{"allow":[],"join_rule":"restricted","x":1}
    ;
    const cases = [_]struct { version: []const u8, type: []const u8, content: []const u8, kept: []const u8 }{
        .{ .version = "1", .type = "m.room.name", .content = "{\"name\":\"n\"}", .kept = "{}" },
        .{ .version = "12", .type = "m.room.name", .content = "{\"name\":\"n\"}", .kept = "{}" },
        .{ .version = "12", .type = "m.room.name", .content = "7", .kept = "{}" },
        .{ .version = "5", .type = "m.room.aliases", .content = "{\"aliases\":[],\"x\":1}", .kept = "{\"aliases\":[]}" },
        .{ .version = "6", .type = "m.room.aliases", .content = "{\"aliases\":[]}", .kept = "{}" },
        .{ .version = "7", .type = "m.room.join_rules", .content = rules, .kept = "{\"join_rule\":\"restricted\"}" },
        .{ .version = "8", .type = "m.room.join_rules", .content = rules, .kept = "{\"allow\":[],\"join_rule\":\"restricted\"}" },
        .{ .version = "8", .type = "m.room.member", .content = member, .kept = "{\"membership\":\"join\"}" },
        .{ .version = "9", .type = "m.room.member", .content = member, .kept = member_kept_9 },
        .{ .version = "10", .type = "m.room.member", .content = member, .kept = member_kept_9 },
        .{ .version = "11", .type = "m.room.member", .content = member, .kept = member_kept_11 },
        .{ .version = "11", .type = "m.room.member", .content = "{\"membership\":\"join\",\"third_party_invite\":1}", .kept = "{\"membership\":\"join\"}" },
        .{ .version = "10", .type = "m.room.power_levels", .content = levels, .kept = levels_kept },
        .{ .version = "11", .type = "m.room.power_levels", .content = levels, .kept = levels_kept_11 },
        .{ .version = "12", .type = "m.room.power_levels", .content = levels, .kept = levels_kept_11 },
        .{ .version = "org.example.next", .type = "m.room.power_levels", .content = levels, .kept = levels_kept_11 },
        .{ .version = "1", .type = "m.room.history_visibility", .content = "{\"history_visibility\":\"shared\",\"x\":1}", .kept = "{\"history_visibility\":\"shared\"}" },
        .{ .version = "10", .type = "m.room.create", .content = "{\"creator\":\"@a:x\",\"room_version\":\"10\"}", .kept = "{\"creator\":\"@a:x\"}" },
        .{ .version = "11", .type = "m.room.create", .content = "{\"room_version\":\"11\",\"type\":\"m.space\"}", .kept = "{\"room_version\":\"11\",\"type\":\"m.space\"}" },
    };
    const gpa = std.testing.allocator;
    for (cases) |case| {
        errdefer std.debug.print("version {s}: {s}\n", .{ case.version, case.type });
        const room = try std.mem.concat(gpa, u8, &.{
            "{\"state\":{\"events\":[{\"type\":\"m.room.create\",\"state_key\":\"\",\"content\":{\"room_version\":\"",  case.version,
            "\"}},{\"type\":\"",                                                                                        case.type,
            "\",\"state_key\":\"\",\"event_id\":\"$t\",\"sender\":\"@a:x\",\"room_id\":\"!r\",\"origin_server_ts\":5,", "\"origin\":\"x\",\"membership\":\"join\",\"prev_content\":{\"secret\":1},\"unsigned\":{\"prev_content\":{\"secret\":1}},\"content\":",
            case.content,                                                                                               "}]},\"timeline\":{\"events\":[",
            comptime redaction("$x", "$t"),                                                                             "]}}",
        });
        defer gpa.free(room);
        var store = SyncStore.init(gpa);
        defer store.deinit();
        try stepRoom(&store, "s1", room);
        var event = try store.room("!r").?.stateEvent(case.type, "").?.decode(gpa);
        defer event.deinit();
        const raw = event.value.raw.object;
        const kept = try std.json.Stringify.valueAlloc(gpa, raw.get("content").?, .{});
        defer gpa.free(kept);
        try std.testing.expectEqualStrings(case.kept, kept);
        for ([_][]const u8{ "event_id", "sender", "room_id", "origin_server_ts", "state_key" }) |key| try std.testing.expect(raw.contains(key));
        try std.testing.expect(!raw.contains("prev_content"));
        try std.testing.expect(!raw.get("unsigned").?.object.contains("prev_content"));
        const legacy = if (std.fmt.parseInt(u8, case.version, 10)) |version| version < 11 else |_| false;
        for ([_][]const u8{ "origin", "membership" }) |key| try std.testing.expectEqual(legacy, raw.contains(key));
    }
}

test "undecodable content neither blocks a redaction nor spoils its result" {
    const deep = @as([200]u8, @splat('[')) ++ @as([200]u8, @splat(']'));
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, space);
    try step(&store, "s1", comptime timelineOf("s2", "{\"type\":\"m.space.child\",\"state_key\":\"!child:x\",\"event_id\":\"$c2\",\"content\":{\"via\":" ++ deep ++ "}}," ++
        "{\"type\":\"m.room.redaction\",\"event_id\":\"$x\",\"content\":{\"redacts\":\"$c2\",\"reason\":" ++ deep ++ "}}"));
    try expectChild(&store, "$c2", false);
}

fn nested(comptime depth: usize) []const u8 {
    return comptime &(@as([depth]u8, @splat('[')) ++ @as([depth]u8, @splat(']')));
}

fn redactedMarker(arena: std.mem.Allocator, event: matrix.sync.RawEvent) !std.json.ObjectMap {
    // The standard parser has no nesting limit.
    const value = try std.json.parseFromSliceLeaky(std.json.Value, arena, event.bytes, .{});
    return value.object.get("unsigned").?.object.get("redacted_because").?.object;
}

test "deep retained content does not discard a valid redaction marker" {
    const deep = comptime nested(200);
    const deep_create = "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$create\",\"content\":{\"room_version\":\"11\",\"x\":" ++ deep ++ "}}";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, comptime joined("s1", "{\"state\":{\"events\":[" ++ deep_create ++ "]}}"));
    try step(&store, "s1", comptime timelineOf("s2", redaction("$x", "$create")));
    const event = store.room("!r").?.stateEvent("m.room.create", "").?;
    try std.testing.expect(std.mem.containsAtLeast(u8, event.bytes, 1, deep));
    const marker = try redactedMarker(arena.allocator(), event);
    try std.testing.expectEqualStrings("$x", (marker.get("event_id") orelse return error.MarkerDropped).string);
}

test "a hostile redaction leaves an empty marker" {
    // The reason sits four levels deep in the redacted event, whose limit is 128.
    const cases = [_]struct { reason: []const u8, kept: bool }{
        .{ .reason = nested(124), .kept = true },
        .{ .reason = nested(125), .kept = false },
        .{ .reason = nested(200), .kept = false },
        .{ .reason = "{\"a\":1,\"a\":2}", .kept = false },
        .{ .reason = "[{\"a\":1,\"\\u0061\":2}]", .kept = false },
    };
    const gpa = std.testing.allocator;
    for (cases) |case| {
        errdefer std.debug.print("reason: {s}\n", .{case.reason});
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var store = SyncStore.init(gpa);
        defer store.deinit();
        try step(&store, null, space);
        try stepRoom(&store, "s2", try std.mem.concat(arena.allocator(), u8, &.{
            "{\"timeline\":{\"events\":[{\"type\":\"m.room.redaction\",\"event_id\":\"$x\",\"content\":{\"redacts\":\"$c1\",\"reason\":",
            case.reason,
            "}}]}}",
        }));
        try expectChild(&store, "$c1", false);
        const marker = try redactedMarker(arena.allocator(), store.room("!r").?.stateEvent("m.space.child", "!child:x").?);
        try std.testing.expectEqual(case.kept, marker.count() != 0);
    }
}

test "only an object marks a create event without a version as redacted" {
    const v1 = "{\"aliases\":[]}";
    const cases = [_]struct { marker: []const u8, kept: []const u8 }{
        .{ .marker = "null", .kept = v1 },
        .{ .marker = "1", .kept = v1 },
        .{ .marker = "\"$x\"", .kept = v1 },
        .{ .marker = "[]", .kept = v1 },
        .{ .marker = "{}", .kept = "{}" },
    };
    const gpa = std.testing.allocator;
    for (cases) |case| {
        errdefer std.debug.print("marker: {s}\n", .{case.marker});
        const room = try std.mem.concat(gpa, u8, &.{
            "{\"state\":{\"events\":[{\"type\":\"m.room.create\",\"state_key\":\"\",\"content\":{},\"unsigned\":{\"redacted_because\":",
            case.marker,
            "}},{\"type\":\"m.room.aliases\",\"state_key\":\"x\",\"event_id\":\"$t\",\"content\":{\"aliases\":[]}}]},\"timeline\":{\"events\":[",
            comptime redaction("$x", "$t"),
            "]}}",
        });
        defer gpa.free(room);
        var store = SyncStore.init(gpa);
        defer store.deinit();
        try stepRoom(&store, "s1", room);
        var event = try store.room("!r").?.stateEvent("m.room.aliases", "x").?.decode(gpa);
        defer event.deinit();
        const kept = try std.json.Stringify.valueAlloc(gpa, event.value.raw.object.get("content").?, .{});
        defer gpa.free(kept);
        try std.testing.expectEqualStrings(case.kept, kept);
    }
}

test "changes do not retain the memory used to apply redactions" {
    const gpa = std.testing.allocator;
    const numbers = try gpa.alloc(u8, 2000);
    defer gpa.free(numbers);
    for (numbers, 0..) |*byte, index| byte.* = if (index % 2 == 0) ',' else '1';
    const room = try std.mem.concat(gpa, u8, &.{
        "{\"timeline\":{\"events\":[{\"type\":\"m.room.redaction\",\"event_id\":\"$x\",\"content\":{\"redacts\":\"$c1\",\"reason\":[1",
        numbers,
        "]}}]}}",
    });
    defer gpa.free(room);
    const body = try std.mem.concat(gpa, u8, &.{ "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"!r\":", room, "}}}" });
    defer gpa.free(body);

    // A small and a large room: neither the marker nor the scan of unrelated state may add up.
    var retained: [2]usize = undefined;
    for (&retained, [_]usize{ 0, 5000 }) |*capacity, unrelated| {
        var store = SyncStore.init(gpa);
        defer store.deinit();
        try step(&store, null, space);
        for (0..unrelated) |index| {
            var buffer: [16]u8 = undefined;
            const state_key = try std.fmt.bufPrint(&buffer, "{d}", .{index});
            // The escape makes decoding the event ID allocate.
            try store.restoreState("!r", .{
                .key = .{ .event_type = "x", .state_key = state_key },
                .event = .{ .bytes = "{\"type\":\"x\",\"event_id\":\"\\u0024unrelated\",\"content\":{}}" },
            });
        }
        var applied = try apply(&store, "s1", body);
        defer applied.deinit();
        try expectChild(&store, "$c1", false);
        capacity.* = applied.changes.arena.queryCapacity();
    }
    try std.testing.expectEqual(retained[0], retained[1]);
    try std.testing.expect(retained[0] < 4 * body.len);
}

test "redacting the create event of an old room keeps its redaction format" {
    var store = SyncStore.init(std.testing.allocator);
    defer store.deinit();
    try step(&store, null, comptime joined("s1", "{\"state\":{\"events\":[" ++ create("10") ++ "," ++ child("$c1") ++ "]}}"));
    try step(&store, "s1", comptime timelineOf("s2", redaction("$x", "$create")));
    try step(&store, "s2", comptime timelineOf("s3", "{\"type\":\"m.room.redaction\",\"event_id\":\"$y\",\"redacts\":\"$own\",\"content\":{\"redacts\":\"$c1\"}}"));
    try expectChild(&store, "$c1", true);
    try step(&store, "s3", comptime timelineOf("s4", redaction("$z", "$c1")));
    try expectChild(&store, "$c1", false);
}

test "a failed redaction leaves the store unchanged and can be retried" {
    const body = comptime timelineOf("s2", name("$n2", "two") ++ "," ++ redaction("$x", "$n2") ++ "," ++ redaction("$y", "$c1") ++ "," ++
        // Covers the fallback for a hostile redaction.
        "{\"type\":\"x\",\"state_key\":\"\",\"event_id\":\"$h\",\"content\":{}}," ++
        "{\"type\":\"m.room.redaction\",\"event_id\":\"$z\",\"content\":{\"redacts\":\"$h\",\"a\":1,\"a\":2}}");
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
        {
            var store = SyncStore.init(failing.allocator());
            defer store.deinit();
            try step(&store, null, space);
            const doc = try matrix.sync.parseBatch(std.testing.allocator, body);
            defer doc.deinit();
            failing.fail_index = failing.alloc_index + fail_index;
            failing.resize_fail_index = failing.resize_index;
            if (store.apply("s1", &doc.value)) |result| {
                var changes = result;
                changes.deinit();
                try std.testing.expect(!failing.has_induced_failure);
                try expectChild(&store, "$c1", false);
                break;
            } else |err| try std.testing.expectEqual(error.OutOfMemory, err);

            try std.testing.expectEqualStrings("s1", store.next_batch.?);
            try expectChild(&store, "$c1", true);
            try std.testing.expect(store.room("!r").?.stateEvent("m.room.name", "") == null);

            failing.fail_index = std.math.maxInt(usize);
            var changes = try store.apply("s1", &doc.value);
            defer changes.deinit();
            try expectChild(&store, "$c1", false);
        }
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
    try std.testing.expect(fail_index > 5);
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
                for (copies, heroes) |*copy, hero| copy.* = try a.dupe(u8, hero);
                room.info.heroes = copies;
            }
            if (change.summary.@"m.joined_member_count") |count| room.info.joined_member_count = count;
            if (change.summary.@"m.invited_member_count") |count| room.info.invited_member_count = count;
            if (change.unread) |unread| {
                room.info.highlight_count = unread.highlight_count;
                room.info.notification_count = unread.notification_count;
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
