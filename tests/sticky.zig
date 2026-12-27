const std = @import("std");
const matrix = @import("matrix");
const batches = @import("support/sync_batches.zig");
const oom = @import("support/oom.zig");
const SyncStore = matrix.SyncStore;
const sticky = matrix.sticky;
const gpa = std.testing.allocator;

const Options = struct {
    sender: []const u8 = "@bob:x",
    key: []const u8 = "k",
    sent: u64 = 1000,
    duration: u64 = 5000,
    remaining: []const u8 = "\"sticky_duration_remaining_ms\":5000",
    extra: []const u8 = "",
};

fn event(comptime id: []const u8, comptime options: Options) []const u8 {
    return std.fmt.comptimePrint("{{\"type\":\"m.rtc.member\",\"event_id\":\"{s}\",\"sender\":\"{s}\",\"origin_server_ts\":{d},\"sticky\":{{\"duration_ms\":{d}}},\"unsigned\":{{{s}}},\"content\":{{\"sticky_key\":\"{s}\"}}{s}}}", .{ id, options.sender, options.sent, options.duration, options.remaining, options.key, options.extra });
}

fn section(comptime events: []const u8) []const u8 {
    return "\"sticky\":{\"events\":[" ++ events ++ "]}";
}

fn timeline(comptime events: []const u8) []const u8 {
    return "\"timeline\":{\"events\":[" ++ events ++ "]}";
}

fn step(store: *SyncStore, now_ms: u64, body: []const u8) !void {
    var applied = try batches.applyAt(store, now_ms, body);
    applied.deinit();
}

fn expectIds(expected: []const []const u8, events: []const sticky.StickyEvent) !void {
    try std.testing.expectEqual(expected.len, events.len);
    for (expected, events) |id, found| try std.testing.expectEqualStrings(id, found.event_id);
}

test "sticky events arrive outside the timeline and only once" {
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    {
        var applied = try batches.applyAt(&store, 100, comptime batches.joined("s1", "{" ++ section(event("$1", .{}) ++ "," ++ event("$1", .{})) ++ "," ++ timeline(event("$2", .{ .sent = 2000 }) ++ "," ++ event("$1", .{}) ++ "," ++ batches.message("$3")) ++ "}"));
        defer applied.deinit();
        const change = applied.changes.rooms[0];
        try expectIds(&.{ "$1", "$2" }, change.sticky);
        try std.testing.expectEqual(0, change.sticky_removed.len);
        // The timeline is complete by itself.
        try std.testing.expectEqual(3, change.timeline.len);
        try std.testing.expectEqual(0, applied.changes.malformed_events);
    }
    const room = store.room("!r").?;
    try expectIds(&.{ "$1", "$2" }, room.sticky.items);
    const first = room.sticky.items[0];
    try std.testing.expectEqualStrings("@bob:x", first.sender);
    try std.testing.expectEqual(100, first.received_at_ms);
    try std.testing.expectEqual(5100, first.expires_at_ms);
    try std.testing.expect(!first.isActive(99) and first.isActive(100) and first.isActive(5099) and !first.isActive(5100));

    // A repeated event is not new and does not last longer. The unstable names work too.
    const unstable = "{\"type\":\"x\",\"event_id\":\"$4\",\"sender\":\"@bob:x\",\"origin_server_ts\":1,\"msc4354_sticky\":{\"duration_ms\":9},\"unsigned\":{\"msc4354_sticky_duration_ttl_ms\":9},\"content\":{}}";
    var applied = try batches.applyAt(&store, 200, comptime batches.joined("s2", "{\"msc4354_sticky\":{\"events\":[" ++ event("$1", .{}) ++ "," ++ unstable ++ "]}}"));
    defer applied.deinit();
    try expectIds(&.{"$4"}, applied.changes.rooms[0].sticky);
    try std.testing.expectEqual(5100, room.sticky.items[0].expires_at_ms);
}

test "events that are not sticky, or no longer, are not kept" {
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    const list = comptime event("$1", .{ .remaining = "" }) ++ "," ++
        event("$2", .{ .remaining = "\"sticky_duration_remaining_ms\":0" }) ++ "," ++
        event("$3", .{ .remaining = "\"sticky_duration_remaining_ms\":-1" }) ++ "," ++
        event("$4", .{ .duration = 0 }) ++ "," ++
        event("$5", .{ .extra = ",\"state_key\":\"\"" }) ++ "," ++
        event("$6", .{ .remaining = "\"sticky_duration_remaining_ms\":5000,\"redacted_because\":{}" }) ++ ",7";
    var applied = try batches.applyAt(&store, 0, comptime batches.joined("s1", "{" ++ section(list) ++ "}"));
    defer applied.deinit();
    try std.testing.expectEqual(0, applied.changes.rooms[0].sticky.len);
    try std.testing.expectEqual(7, applied.changes.malformed_events);
    // Without a clock nothing can be kept, but the sync itself works.
    var clockless = try batches.apply(&store, "s1", comptime batches.joined("s2", "{" ++ section(event("$1", .{})) ++ "}"));
    defer clockless.deinit();
    try std.testing.expectEqual(0, store.room("!r").?.sticky.items.len);
    // No server keeps an event sticky for more than an hour.
    try step(&store, 0, comptime batches.joined("s3", "{" ++ section(event("$8", .{ .remaining = "\"sticky_duration_remaining_ms\":9000000" })) ++ "}"));
    try std.testing.expectEqual(3600000, store.room("!r").?.sticky.items[0].expires_at_ms);
}

test "a redaction ends stickiness in the same batch and in later ones" {
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    try step(&store, 0, comptime batches.joined("s1", "{\"state\":{\"events\":[" ++ batches.create("11") ++ "]}," ++ section(event("$1", .{}) ++ "," ++ event("$2", .{})) ++ "," ++ timeline(batches.redaction("$x", "$2")) ++ "}"));
    try expectIds(&.{"$1"}, store.room("!r").?.sticky.items);
    var applied = try batches.applyAt(&store, 1, comptime batches.joined("s2", "{" ++ timeline(batches.redaction("$y", "$1")) ++ "}"));
    defer applied.deinit();
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{"$1"}), applied.changes.rooms[0].sticky_removed);
    try std.testing.expectEqual(0, store.room("!r").?.sticky.items.len);
}

test "expired events are removed even when their room is quiet" {
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    try step(&store, 0, comptime batches.joined("s1", "{" ++ section(event("$1", .{}) ++ "," ++ event("$2", .{ .remaining = "\"sticky_duration_remaining_ms\":9000" })) ++ "}"));
    try step(&store, 4999, "{\"next_batch\":\"s2\"}");
    try expectIds(&.{ "$1", "$2" }, store.room("!r").?.sticky.items);
    {
        var applied = try batches.applyAt(&store, 5000, "{\"next_batch\":\"s3\"}");
        defer applied.deinit();
        try std.testing.expectEqual(1, applied.changes.rooms.len);
        const change = applied.changes.rooms[0];
        try std.testing.expectEqualStrings("!r", change.room_id);
        try std.testing.expectEqual(.join, change.membership);
        try std.testing.expectEqualDeep(@as([]const []const u8, &.{"$1"}), change.sticky_removed);
    }
    // A clock that goes back does not bring the event back.
    try step(&store, 10, "{\"next_batch\":\"s4\"}");
    try expectIds(&.{"$2"}, store.room("!r").?.sticky.items);
    // Nobody updates the events of a room after leaving it.
    try step(&store, 11, "{\"next_batch\":\"s5\",\"rooms\":{\"leave\":{\"!r\":{}}}}");
    try std.testing.expectEqual(0, store.room("!r").?.sticky.items.len);
}

test "a sender with many events cannot displace those of others" {
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    const w = &body.writer;
    try w.writeAll("{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"!r\":{\"sticky\":{\"events\":[" ++ comptime event("$bob", .{ .remaining = "\"sticky_duration_remaining_ms\":1" }));
    for (0..SyncStore.max_sticky_events + 10) |index|
        try w.print(",{{\"type\":\"x\",\"event_id\":\"$m{d}\",\"sender\":\"@mallory:x\",\"origin_server_ts\":1,\"sticky\":{{\"duration_ms\":1}},\"unsigned\":{{\"sticky_duration_remaining_ms\":{d}}},\"content\":{{}}}}", .{ index, index + 100 });
    try w.writeAll("]}}}}}");
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    try step(&store, 0, body.written());
    const kept = store.room("!r").?.sticky.items;
    try std.testing.expectEqual(SyncStore.max_sticky_events, kept.len);
    var found = false;
    for (kept) |item| {
        if (std.mem.eql(u8, item.event_id, "$bob")) found = true;
        // The events that expire first went.
        try std.testing.expect(!std.mem.eql(u8, item.event_id, "$m0"));
    }
    try std.testing.expect(found);
}

test "the winner of a key does not depend on the order of arrival" {
    const list = [_][]const u8{
        comptime event("$a", .{ .sent = 3000, .duration = 1000 }),
        comptime event("$b", .{ .sent = 1000, .duration = 4000 }),
        comptime event("$c", .{ .sent = 2000, .duration = 3000 }),
        comptime event("$d", .{ .sent = 1000, .duration = 1000, .key = "other" }),
        comptime event("$e", .{ .sent = 1, .duration = 1, .sender = "@carol:x" }),
    };
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var entries: [list.len]sticky.Entry = undefined;
    for (list, &entries) |json, *entry| {
        const found = (try sticky.StickyEvent.parse(arena.allocator(), .{ .bytes = json }, 0)).?;
        const decoded = try matrix.Event.fromValue((try matrix.parseJson(arena.allocator(), json)).value);
        entry.* = (try sticky.Entry.init(gpa, found, decoded)).?;
        try std.testing.expect(!entry.encrypted);
    }
    for (0..entries.len) |shift| {
        var copy = entries;
        std.mem.rotate(sticky.Entry, &copy, shift);
        const winners = sticky.resolve(&copy);
        try std.testing.expectEqual(3, winners.len);
        // $b and $c are meant to expire together, so the higher ID wins.
        for (winners, [_][]const u8{ "$c", "$d", "$e" }) |winner, id| try std.testing.expectEqualStrings(id, winner.event_id);
    }
}

test "an entry comes from the decrypted content and the sender of the envelope" {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const outer = "{\"type\":\"m.room.encrypted\",\"event_id\":\"$1\",\"sender\":\"@bob:x\",\"origin_server_ts\":5,\"sticky\":{\"duration_ms\":6},\"unsigned\":{\"sticky_duration_remaining_ms\":6},\"content\":{}}";
    const found = (try sticky.StickyEvent.parse(a, .{ .bytes = outer }, 0)).?;
    const Case = struct { []const u8, bool };
    for ([_]Case{
        .{ "{\"type\":\"m.rtc.member\",\"sender\":\"@bob:x\",\"content\":{\"sticky_key\":\"k\"}}", true },
        .{ "{\"type\":\"m.rtc.member\",\"sender\":\"@bob:x\",\"content\":{\"msc4354_sticky_key\":\"k\"}}", true },
        .{ "{\"type\":\"m.rtc.member\",\"sender\":\"@eve:x\",\"content\":{\"sticky_key\":\"k\"}}", false },
        .{ "{\"type\":\"m.rtc.member\",\"sender\":\"@bob:x\",\"content\":{\"sticky_key\":1}}", false },
        .{ "{\"type\":\"m.rtc.member\",\"sender\":\"@bob:x\",\"content\":{}}", false },
    }) |case| {
        const entry = try sticky.Entry.init(gpa, found, try matrix.Event.fromValue((try matrix.parseJson(a, case[0])).value));
        try std.testing.expectEqual(case[1], entry != null);
        if (entry) |value| {
            try std.testing.expectEqualStrings("m.rtc.member", value.event_type);
            try std.testing.expectEqualStrings("k", value.sticky_key);
            try std.testing.expectEqual(11, value.intended_expiry_ms);
            try std.testing.expect(value.encrypted);
        }
    }
}

test "sticky events expire when the wall clock jumps backwards" {
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    try step(&store, 1000, comptime batches.joined("s1", "{" ++ section(event("$1", .{})) ++ "}"));
    try expectIds(&.{"$1"}, store.room("!r").?.sticky.items);
    var applied = try batches.applyAt(&store, 500, "{\"next_batch\":\"s2\"}");
    defer applied.deinit();
    try std.testing.expectEqual(1, applied.changes.rooms.len);
    try std.testing.expectEqualStrings("!r", applied.changes.rooms[0].room_id);
    try std.testing.expectEqual(1, applied.changes.rooms[0].sticky_removed.len);
    try std.testing.expectEqualStrings("$1", applied.changes.rooms[0].sticky_removed[0]);
    try expectIds(&.{}, store.room("!r").?.sticky.items);
}

test "applying sticky events cleans up after every allocation failure" {
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var store: SyncStore = .init(allocator);
            defer store.deinit();
            try step(&store, 0, comptime batches.joined("s1", "{" ++ section(event("$1", .{}) ++ "," ++ event("$2", .{})) ++ "}"));
            const before = store.room("!r").?.sticky.items[0];
            const next = comptime batches.joined("s2", "{" ++ section(event("$3", .{})) ++ "," ++ timeline(batches.redaction("$x", "$2")) ++ "}");
            step(&store, 1, next) catch |err| {
                try expectIds(&.{ "$1", "$2" }, store.room("!r").?.sticky.items);
                try std.testing.expectEqualDeep(before, store.room("!r").?.sticky.items[0]);
                return err;
            };
        }
    }.run, .{});
}
