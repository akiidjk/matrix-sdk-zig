//! Synthetic Spaces shared by the offline and SQLite tests.
//!
//!     !root:x ─ !b:x (order " ")
//!             ├ !team:x (order "aaaa") ─ !shared:x (not joined)
//!             │                        ├ !deep:x (also in the root)
//!             │                        └ !b:x (also in the root)
//!             ├ !deep:x (order "first") ─ !leaf:x
//!             │                         └ !root:x (cycle)
//!             ├ !e:x (older)
//!             └ !d:x (newer)
const std = @import("std");
const matrix = @import("matrix");
const SyncStore = matrix.SyncStore;
const spaces = matrix.spaces;

pub const alice = "@alice:x";

pub fn event(comptime kind: []const u8, comptime key: []const u8, comptime sender: []const u8, comptime ts: []const u8, comptime content: []const u8) []const u8 {
    return "{\"type\":\"" ++ kind ++ "\",\"state_key\":\"" ++ key ++ "\",\"sender\":\"" ++ sender ++
        "\",\"origin_server_ts\":" ++ ts ++ ",\"content\":" ++ content ++ "}";
}

pub fn child(comptime id: []const u8, comptime ts: []const u8, comptime extra: []const u8) []const u8 {
    return event("m.space.child", id, alice, ts, "{\"via\":[\"x\"]" ++ extra ++ "}");
}

pub fn parent(comptime id: []const u8, comptime sender: []const u8, comptime extra: []const u8) []const u8 {
    return event("m.space.parent", id, sender, "1", "{\"via\":[\"x\"]" ++ extra ++ "}");
}

pub const space_create = event("m.room.create", "", alice, "1", "{\"room_version\":\"11\",\"type\":\"m.space\"}");
pub const room_create = event("m.room.create", "", alice, "1", "{\"room_version\":\"11\"}");

fn join(comptime items: []const []const u8) []const u8 {
    comptime var list: []const u8 = "";
    inline for (items, 0..) |item, i| list = list ++ (if (i == 0) "" else ",") ++ item;
    return list;
}

/// One entry of the `join` or `leave` section.
pub fn room(comptime id: []const u8, comptime events: []const []const u8) []const u8 {
    return "\"" ++ id ++ "\":{\"state\":{\"events\":[" ++ join(events) ++ "]}}";
}

pub fn batch(comptime next_batch: []const u8, comptime section: []const u8, comptime rooms: []const []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next_batch ++ "\",\"rooms\":{\"" ++ section ++ "\":{" ++ join(rooms) ++ "}}}";
}

pub const tree = batch("s1", "join", &.{
    room("!root:x", &.{
        space_create,
        child("!d:x", "1640741000000", ""),
        child("!e:x", "1640641000000", ""),
        child("!deep:x", "1640841000000", ",\"order\":\"first\""),
        child("!team:x", "1640141000000", ",\"order\":\"aaaa\",\"suggested\":true"),
        child("!b:x", "1640341000000", ",\"order\":\" \",\"suggested\":true"),
        event("m.space.child", "!removed:x", alice, "1", "{}"),
        event("m.space.child", "not a room", alice, "1", "{\"via\":[\"x\"]}"),
        event("m.space.child", "!broken:x", alice, "1", "7"),
    }),
    room("!team:x", &.{ space_create, child("!shared:x", "1", ""), child("!deep:x", "2", ""), child("!b:x", "3", "") }),
    room("!deep:x", &.{ space_create, child("!leaf:x", "1", ""), child("!root:x", "2", "") }),
    room("!b:x", &.{
        room_create,
        // Only spaces have children.
        child("!ignored:x", "1", ""),
        parent("!team:x", "@bob:x", ",\"canonical\":true"),
        parent("!root:x", "@bob:x", ",\"canonical\":true"),
        parent("!deep:x", "@bob:x", ",\"canonical\":true"),
    }),
});

pub fn expectWalk(store: *const SyncStore, root: []const u8, options: spaces.WalkOptions, expected: []const u8) !void {
    var result = try spaces.walk(std.testing.allocator, store, root, options);
    defer result.deinit();
    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    for (result.nodes, 0..) |node, i| {
        try out.writer.print("{s}{d} {s} {t}", .{ if (i == 0) "" else "\n", node.depth, node.room_id, node.expansion });
        if (node.parent) |index| {
            try std.testing.expect(index < i);
            try std.testing.expectEqual(node.depth, result.nodes[index].depth + 1);
            try std.testing.expectEqualStrings(node.room_id, node.link.?.room_id.bytes);
        } else try std.testing.expect(i == 0 and node.link == null);
    }
    try std.testing.expectEqualStrings(expected, out.written());
}

pub fn expectParents(store: *const SyncStore, room_id: []const u8, expected: []const []const u8, canonical: ?[]const u8) !void {
    var result = try spaces.parents(std.testing.allocator, store, try matrix.UserId.parse(alice), room_id);
    defer result.deinit();
    try std.testing.expectEqual(expected.len, result.items.len);
    for (expected, result.items) |want, got| try std.testing.expectEqualStrings(want, got.room_id.bytes);
    const found: ?[]const u8 = if (result.canonical()) |item| item.room_id.bytes else null;
    try std.testing.expectEqualDeep(canonical, found);
}

pub fn expectTree(store: *const SyncStore) !void {
    try expectWalk(store, "!root:x", .{},
        \\0 !root:x expanded
        \\1 !b:x leaf
        \\1 !team:x expanded
        \\2 !shared:x leaf
        \\2 !deep:x repeated
        \\2 !b:x leaf
        \\1 !deep:x expanded
        \\2 !leaf:x leaf
        \\2 !root:x repeated
        \\1 !e:x leaf
        \\1 !d:x leaf
    );
    try expectParents(store, "!b:x", &.{ "!root:x", "!team:x" }, "!root:x");
}
