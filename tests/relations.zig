const std = @import("std");
const matrix = @import("matrix");
const batches = @import("support/sync_batches.zig");
const r = @import("support/relation_events.zig");

const alice = "@alice:example.org";
const bob = "@bob:example.org";

fn expectViewOf(events: []const []const u8, check: *const fn (*const matrix.RelationView) anyerror!void) !void {
    var decoded = r.Events.init();
    defer decoded.deinit();
    for (events) |bytes| try decoded.add(bytes);
    var view = try decoded.view();
    defer view.deinit();
    try check(&view);
}

test "a view reconciles replies, edits, reactions, threads and redactions" {
    try expectViewOf(&r.history, r.expectHistory);
}

test "repeated events count once" {
    var twice: [r.history.len * 2][]const u8 = undefined;
    for (r.history, 0..) |bytes, i| twice[2 * i ..][0..2].* = .{ bytes, bytes };
    try expectViewOf(&twice, r.expectHistory);
}

test "a sync timeline feeds a view across batches with repeated events" {
    var store = matrix.SyncStore.init(std.testing.allocator);
    defer store.deinit();
    var decoded = r.Events.init();
    defer decoded.deinit();
    const split = 7;
    // The second response repeats the whole history, as an overlapping timeline would.
    for ([_]struct { next: []const u8, events: []const []const u8 }{
        .{ .next = "s1", .events = r.history[0..split] },
        .{ .next = "s2", .events = &r.history },
    }) |batch| {
        const joined = try std.mem.join(std.testing.allocator, ",", batch.events);
        defer std.testing.allocator.free(joined);
        const body = try std.fmt.allocPrint(std.testing.allocator, "{{\"next_batch\":\"{s}\",\"rooms\":{{\"join\":{{\"!r\":{{\"timeline\":{{\"events\":[{s}]}}}}}}}}}}", .{ batch.next, joined });
        defer std.testing.allocator.free(body);
        var applied = try batches.apply(&store, store.next_batch, body);
        defer applied.deinit();
        for (applied.changes.rooms[0].timeline) |entry| try decoded.add(entry.event.bytes);
    }
    try std.testing.expectEqual(r.history.len, decoded.list.items.len);
    var view = try decoded.view();
    defer view.deinit();
    try r.expectHistory(&view);
}

test "redacting an edit falls back to the previous version, then to the original" {
    try expectViewOf(&.{ r.root, r.first_edit, r.second_edit, r.redaction("$x", "6", "$edit2") }, struct {
        fn check(view: *const matrix.RelationView) !void {
            try r.expectBody(view, "$root", "first edit");
        }
    }.check);
    try expectViewOf(&.{ r.root, r.first_edit, r.redactionV11("$x", "6", "$edit1") }, struct {
        fn check(view: *const matrix.RelationView) !void {
            try r.expectBody(view, "$root", "original");
        }
    }.check);
}

test "a redacted message has no content, even when it was edited" {
    const check = struct {
        fn check(view: *const matrix.RelationView) !void {
            try std.testing.expect(view.content("$root") == null);
            try std.testing.expect(view.content("$reply") == null);
            try std.testing.expect(view.replyTo("$reply") == null);
        }
    }.check;
    try expectViewOf(&.{ r.root, r.reply, r.first_edit, r.redaction("$x1", "4", "$root"), r.redactionV11("$x2", "5", "$reply") }, check);
    // The server strips events that were redacted before delivery.
    try expectViewOf(&.{
        "{\"type\":\"m.room.message\",\"event_id\":\"$root\",\"sender\":\"" ++ alice ++ "\",\"content\":{},\"unsigned\":{\"redacted_because\":{\"type\":\"m.room.redaction\"}}}",
        r.first_edit,
        "{\"type\":\"m.room.message\",\"event_id\":\"$reply\",\"sender\":\"" ++ bob ++ "\",\"content\":{},\"unsigned\":{\"redacted_because\":{\"type\":\"m.room.redaction\"}}}",
    }, check);
}

test "invalid edits are ignored" {
    const nested = r.edit("$nested", alice, "4", "$edit1", "edit of an edit");
    const no_new_content = r.text("$bare", alice, "5", "no new content", "{\"rel_type\":\"m.replace\",\"event_id\":\"$root\"}");
    const other_type = "{\"type\":\"org.example.note\",\"event_id\":\"$type\",\"sender\":\"" ++ alice ++
        "\",\"origin_server_ts\":6,\"content\":{\"m.new_content\":{\"body\":\"other type\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$root\"}}}";
    try expectViewOf(&.{ r.root, r.first_edit, r.forged_edit, nested, no_new_content, other_type }, struct {
        fn check(view: *const matrix.RelationView) !void {
            try r.expectBody(view, "$root", "first edit");
        }
    }.check);
}

test "events that are missing or have malformed relations stay harmless" {
    try expectViewOf(&.{
        r.text("$orphan", bob, "1", "orphan", r.replyRelation("$gone")),
        r.edit("$late", alice, "2", "$gone", "edit"),
        r.redaction("$x", "3", "$also_gone"),
        r.text("$a", bob, "4", "a", "42"),
        r.text("$b", bob, "5", "b", "{\"rel_type\":\"m.thread\",\"event_id\":7}"),
        r.text("$c", bob, "6", "c", "{\"m.in_reply_to\":\"$orphan\"}"),
        "{\"type\":\"m.reaction\",\"event_id\":\"$d\",\"sender\":\"" ++ bob ++ "\",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$orphan\"}}}",
        "7",
    }, struct {
        fn check(view: *const matrix.RelationView) !void {
            try std.testing.expect(view.content("$gone") == null);
            try std.testing.expectEqualStrings("$gone", view.replyTo("$orphan").?);
            try std.testing.expect(view.replyTo("$gone") == null);
            try std.testing.expect(view.replyTo("$c") == null);
            try std.testing.expectEqual(0, view.reactionCount("$orphan", ""));
            try std.testing.expectEqual(0, view.threadCount("$gone"));
            try r.expectBody(view, "$a", "a");
            try r.expectBody(view, "$b", "b");
        }
    }.check);
}

test "building a view cleans up after every allocation failure" {
    var decoded = r.Events.init();
    defer decoded.deinit();
    for (r.history) |bytes| try decoded.add(bytes);
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator, events: []const std.json.Value) !void {
            var view = try matrix.RelationView.init(allocator, events);
            view.deinit();
        }
    }.run, .{decoded.list.items});
}
