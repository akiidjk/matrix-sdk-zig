//! Effective content and relation counts for the events of one room.
//!
//! The view borrows strings and JSON from the events passed to `init`, so their
//! trees must outlive it; the slice itself need not. It is a snapshot: build a new
//! one after the events change. All events must belong to the same room, and
//! encrypted ones must already be decrypted. Redactions are trusted as delivered,
//! because the homeserver enforces who may redact.
const std = @import("std");
const RelationView = @This();
const relations = @import("relations.zig");
const Value = std.json.Value;

arena: std.heap.ArenaAllocator,
events: std.StringHashMapUnmanaged(Entry) = .empty,
/// Named by a redaction, or already stripped by the server.
redacted: std.StringHashMapUnmanaged(void) = .empty,
threads: std.StringHashMapUnmanaged(usize) = .empty,
/// Target, then key, then the senders who reacted with it.
reactions: std.StringHashMapUnmanaged(std.StringHashMapUnmanaged(std.StringHashMapUnmanaged(void))) = .empty,

const Entry = struct {
    event: std.json.ObjectMap,
    relation: relations.Relation,
    /// The newest valid edit.
    edit: ?struct { ts: i64, id: []const u8, content: Value } = null,
};

/// Events without a string `event_id` are ignored. The first copy of a repeated
/// ID wins, but a redaction seen on any copy applies.
pub fn init(allocator: std.mem.Allocator, events: []const Value) error{OutOfMemory}!RelationView {
    var self: RelationView = .{ .arena = .init(allocator) };
    errdefer self.arena.deinit();
    const arena = self.arena.allocator();

    for (events) |event| {
        if (event != .object) continue;
        const id = string(event.object, "event_id") orelse continue;
        const relation = relations.decode(event);
        if (relation == .redaction) try self.redacted.put(arena, relation.redaction, {});
        if (object(event.object, "unsigned")) |unsigned| {
            if (unsigned.contains("redacted_because")) try self.redacted.put(arena, id, {});
        }
        const slot = try self.events.getOrPut(arena, id);
        if (!slot.found_existing) slot.value_ptr.* = .{ .event = event.object, .relation = relation };
    }

    // Every target and redaction is known now, so input order no longer matters.
    var iterator = self.events.iterator();
    while (iterator.next()) |slot| {
        const id = slot.key_ptr.*;
        const entry = slot.value_ptr.*;
        if (self.redacted.contains(id)) continue;
        switch (entry.relation) {
            .edit => |edit| self.applyEdit(id, entry.event, edit.target, edit.new_content),
            .reaction => |reaction| {
                const sender = string(entry.event, "sender") orelse continue;
                if (self.relType(reaction.target)) |kind| {
                    if (std.mem.eql(u8, kind, "m.annotation") or std.mem.eql(u8, kind, "m.replace")) continue;
                }
                const keys = try self.reactions.getOrPutValue(arena, reaction.target, .empty);
                const senders = try keys.value_ptr.getOrPutValue(arena, reaction.key, .empty);
                try senders.value_ptr.put(arena, sender, {});
            },
            .thread => |thread| {
                if (self.relType(thread.root) != null) continue;
                const count = try self.threads.getOrPutValue(arena, thread.root, 0);
                count.value_ptr.* += 1;
            },
            .none, .reply, .redaction => {},
        }
    }
    // Only copy winning edits whose relationship needs to be restored or removed.
    var entries = self.events.valueIterator();
    while (entries.next()) |entry| {
        const edit = if (entry.edit) |*edit| edit else continue;
        const original = object(entry.event, "content") orelse continue;
        const relation = original.get("m.relates_to");
        if (relation == null and !edit.content.object.contains("m.relates_to")) continue;
        var effective = try edit.content.object.clone(arena);
        if (relation) |value| {
            try effective.put(arena, "m.relates_to", value);
        } else {
            _ = effective.orderedRemove("m.relates_to");
        }
        edit.content = .{ .object = effective };
    }
    return self;
}

pub fn deinit(self: *RelationView) void {
    self.arena.deinit();
    self.* = undefined;
}

/// The content to display: the newest valid edit with the original relationship, else the
/// event's own. Null when the event is redacted, unknown or has no object content.
pub fn content(self: *const RelationView, event_id: []const u8) ?Value {
    if (self.redacted.contains(event_id)) return null;
    const entry = self.events.get(event_id) orelse return null;
    if (entry.edit) |edit| return edit.content;
    const own = entry.event.get("content") orelse return null;
    return if (own == .object) own else null;
}

/// Distinct senders who reacted to the event with `key`.
pub fn reactionCount(self: *const RelationView, event_id: []const u8, key: []const u8) usize {
    const keys = self.reactions.get(event_id) orelse return 0;
    const senders = keys.get(key) orelse return 0;
    return senders.count();
}

/// Unredacted thread events known for this root, which itself may be unknown.
pub fn threadCount(self: *const RelationView, event_id: []const u8) usize {
    return self.threads.get(event_id) orelse 0;
}

/// The event this one explicitly replies to, inside or outside a thread.
pub fn replyTo(self: *const RelationView, event_id: []const u8) ?[]const u8 {
    if (self.redacted.contains(event_id)) return null;
    const entry = self.events.get(event_id) orelse return null;
    return switch (entry.relation) {
        .reply => |target| target,
        .thread => |thread| thread.reply_to,
        else => null,
    };
}

/// The `rel_type` of a known event. Redaction strips it.
fn relType(self: *const RelationView, event_id: []const u8) ?[]const u8 {
    if (self.redacted.contains(event_id)) return null;
    const entry = self.events.get(event_id) orelse return null;
    const own = object(entry.event, "content") orelse return null;
    const relates_to = object(own, "m.relates_to") orelse return null;
    return string(relates_to, "rel_type");
}

fn applyEdit(self: *RelationView, id: []const u8, event: std.json.ObjectMap, target_id: []const u8, new_content: Value) void {
    const target = self.events.getPtr(target_id) orelse return;
    if (new_content != .object or event.contains("state_key") or target.event.contains("state_key")) return;
    if (self.relType(target_id)) |kind| if (std.mem.eql(u8, kind, "m.replace")) return;
    inline for (.{ "sender", "type" }) |field| {
        const own = string(event, field) orelse return;
        const original = string(target.event, field) orelse return;
        if (!std.mem.eql(u8, own, original)) return;
    }
    const ts = timestamp(event) orelse return;
    if (target.edit) |best| {
        if (ts < best.ts or (ts == best.ts and std.mem.lessThan(u8, id, best.id))) return;
    }
    target.edit = .{ .ts = ts, .id = id, .content = new_content };
}

fn object(map: std.json.ObjectMap, key: []const u8) ?std.json.ObjectMap {
    const value = map.get(key) orelse return null;
    return if (value == .object) value.object else null;
}

fn string(map: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = map.get(key) orelse return null;
    return if (value == .string) value.string else null;
}

/// `parseJson` keeps numbers as text; other parsers yield integers.
fn timestamp(event: std.json.ObjectMap) ?i64 {
    return switch (event.get("origin_server_ts") orelse return null) {
        .integer => |number| number,
        .number_string => |text| std.fmt.parseInt(i64, text, 10) catch null,
        else => null,
    };
}

fn parseTest(source: []const u8) !std.json.Parsed(Value) {
    return std.json.parseFromSlice(Value, std.testing.allocator, source, .{ .parse_numbers = false });
}

fn expectBody(view: *const RelationView, event_id: []const u8, expected: []const u8) !void {
    const found = view.content(event_id) orelse return error.MissingContent;
    try std.testing.expectEqualStrings(expected, found.object.get("body").?.string);
}

test "the newest edit wins by timestamp, then event ID, in any input order" {
    const parsed = try parseTest(
        \\[
        \\{"type":"m.room.message","event_id":"$b","sender":"@a:x","origin_server_ts":3,"content":{"m.new_content":{"body":"tie winner"},"m.relates_to":{"rel_type":"m.replace","event_id":"$o"}}},
        \\{"type":"m.room.message","event_id":"$z","sender":"@a:x","origin_server_ts":2,"content":{"m.new_content":{"body":"older"},"m.relates_to":{"rel_type":"m.replace","event_id":"$o"}}},
        \\{"type":"m.room.message","event_id":"$a","sender":"@a:x","origin_server_ts":3,"content":{"m.new_content":{"body":"tie loser"},"m.relates_to":{"rel_type":"m.replace","event_id":"$o"}}},
        \\{"type":"m.room.message","event_id":"$no-ts","sender":"@a:x","content":{"m.new_content":{"body":"undated"},"m.relates_to":{"rel_type":"m.replace","event_id":"$o"}}},
        \\{"type":"m.room.message","event_id":"$o","sender":"@a:x","origin_server_ts":1,"content":{"body":"original"}}
        \\]
    );
    defer parsed.deinit();
    var view = try RelationView.init(std.testing.allocator, parsed.value.array.items);
    defer view.deinit();
    try expectBody(&view, "$o", "tie winner");
}

const rules_fixture =
    \\[
    \\{"type":"m.room.topic","state_key":"","event_id":"$state","sender":"@a:x","origin_server_ts":1,"content":{"body":"state"}},
    \\{"type":"m.room.topic","event_id":"$state-edit","sender":"@a:x","origin_server_ts":2,"content":{"m.new_content":{"body":"no"},"m.relates_to":{"rel_type":"m.replace","event_id":"$state"}}},
    \\{"type":"m.room.message","event_id":"$o","sender":"@a:x","origin_server_ts":1,"content":{"body":"original"}},
    \\{"type":"m.room.message","event_id":"$e","sender":"@a:x","origin_server_ts":2,"content":{"body":"* new","m.new_content":{"body":"new"},"m.relates_to":{"rel_type":"m.replace","event_id":"$o"}}},
    \\{"type":"m.reaction","event_id":"$r","sender":"@a:x","content":{"m.relates_to":{"rel_type":"m.annotation","event_id":"$o","key":"+"}}},
    \\{"type":"m.reaction","event_id":"$on-edit","sender":"@a:x","content":{"m.relates_to":{"rel_type":"m.annotation","event_id":"$e","key":"+"}}},
    \\{"type":"m.reaction","event_id":"$on-reaction","sender":"@a:x","content":{"m.relates_to":{"rel_type":"m.annotation","event_id":"$r","key":"+"}}},
    \\{"type":"m.room.message","event_id":"$t","sender":"@a:x","content":{"body":"thread","m.relates_to":{"rel_type":"m.thread","event_id":"$e"}}},
    \\{"type":"m.room.message","event_id":"$gone","sender":"@a:x","content":{"body":"gone"}},
    \\{"type":"m.room.message","event_id":"$gone","sender":"@a:x","content":{},"unsigned":{"redacted_because":{}}},
    \\{"type":"m.room.redaction","event_id":"$x","redacts":"$o","content":{}},
    \\{"type":"m.room.redaction","event_id":"$xx","redacts":"$x","content":{}}
    \\]
;

test "state events, relations to relations and redacted copies" {
    const parsed = try parseTest(rules_fixture);
    defer parsed.deinit();
    var view = try RelationView.init(std.testing.allocator, parsed.value.array.items);
    defer view.deinit();
    try expectBody(&view, "$state", "state");
    try std.testing.expectEqual(0, view.reactionCount("$e", "+"));
    try std.testing.expectEqual(0, view.reactionCount("$r", "+"));
    try std.testing.expectEqual(0, view.threadCount("$e"));
    try std.testing.expect(view.content("$gone") == null);
    // Redacting a redaction restores nothing.
    try std.testing.expect(view.content("$o") == null);
    try std.testing.expectEqual(1, view.reactionCount("$o", "+"));
}

test "every allocation failure is reported without leaks" {
    const parsed = try parseTest(rules_fixture);
    defer parsed.deinit();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator, events: []const Value) !void {
            var view = try RelationView.init(allocator, events);
            view.deinit();
        }
    }.run, .{parsed.value.array.items});
}

test "effective content preserves only the original relationship" {
    const parsed = try parseTest(
        \\[
        \\{"type":"m.room.message","event_id":"$o","sender":"@a:x","content":{"m.relates_to":{"m.in_reply_to":{"event_id":"$parent"}}}},
        \\{"type":"m.room.message","event_id":"$e","sender":"@a:x","origin_server_ts":2,"content":{"m.new_content":{"m.relates_to":{}},"m.relates_to":{"rel_type":"m.replace","event_id":"$o"}}}
        \\]
    );
    defer parsed.deinit();
    var view = try RelationView.init(std.testing.allocator, parsed.value.array.items);
    defer view.deinit();
    try std.testing.expect(view.content("$o").?.object.get("m.relates_to").?.object.contains("m.in_reply_to"));
}
