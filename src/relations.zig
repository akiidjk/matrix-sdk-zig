//! Matrix v1.19 event relationships, decoded from a full event.
const std = @import("std");
const EventId = @import("identifiers.zig").EventId;
const Value = std.json.Value;

/// Strings and values borrow the decoded event.
///
/// Describes only what one event claims. Whoever applies it checks what needs
/// the target: same room; for edits also same sender and type, a target that is
/// neither a state event nor an edit; no annotation of an edit or annotation;
/// no thread rooted at an event with a `rel_type`.
pub const Relation = union(enum) {
    none,
    reply: []const u8,
    edit: struct { target: []const u8, new_content: Value },
    reaction: struct { target: []const u8, key: []const u8 },
    /// `reply_to` is a genuine reply, never the fallback for unthreaded clients.
    thread: struct { root: []const u8, reply_to: ?[]const u8 },
    /// The redacted event.
    redaction: []const u8,
};

/// Ignores relationships that do not match the schema. An encrypted edit needs
/// the decrypted `m.new_content` next to the cleartext `m.relates_to`.
pub fn decode(event: Value) Relation {
    const kind = string(field(event, "type")) orelse return .none;
    const content = field(event, "content") orelse return .none;
    if (content != .object) return .none;
    if (std.mem.eql(u8, kind, "m.room.redaction")) {
        // Room version 11 moved `redacts` into content.
        const redacts = field(content, "redacts") orelse field(event, "redacts");
        return .{ .redaction = eventId(redacts) orelse return .none };
    }
    const relates_to = field(content, "m.relates_to") orelse return .none;
    const in_reply_to = field(relates_to, "m.in_reply_to");
    const reply_to = if (in_reply_to) |value| eventId(field(value, "event_id")) else null;
    const plain: Relation = if (reply_to) |id| .{ .reply = id } else .none;
    const rel_type = string(field(relates_to, "rel_type") orelse return plain) orelse return .none;
    const target = eventId(field(relates_to, "event_id"));
    if (std.mem.eql(u8, rel_type, "m.replace")) {
        const new_content = field(content, "m.new_content") orelse return .none;
        if (new_content != .object or field(event, "state_key") != null) return .none;
        return .{ .edit = .{ .target = target orelse return .none, .new_content = new_content } };
    }
    if (std.mem.eql(u8, rel_type, "m.annotation")) {
        if (!std.mem.eql(u8, kind, "m.reaction")) return .none;
        const key = string(field(relates_to, "key")) orelse return .none;
        return .{ .reaction = .{ .target = target orelse return .none, .key = key } };
    }
    if (std.mem.eql(u8, rel_type, "m.thread")) {
        const falling_back = field(relates_to, "is_falling_back") orelse Value{ .bool = false };
        const genuine = falling_back == .bool and !falling_back.bool;
        return .{ .thread = .{ .root = target orelse return .none, .reply_to = if (genuine) reply_to else null } };
    }
    // A rich reply stands beside relationship types this SDK does not know.
    return plain;
}

fn field(value: Value, name: []const u8) ?Value {
    return if (value == .object) value.object.get(name) else null;
}

fn string(value: ?Value) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}

fn eventId(value: ?Value) ?[]const u8 {
    const id = EventId.parse(string(value) orelse return null) catch return null;
    return id.bytes;
}

fn expectRelation(expected: Relation, input: []const u8) !void {
    const doc = try std.json.parseFromSlice(Value, std.testing.allocator, input, .{});
    defer doc.deinit();
    const actual = decode(doc.value);
    try std.testing.expectEqualStrings(@tagName(expected), @tagName(actual));
    switch (expected) {
        .none => {},
        .reply => |id| try std.testing.expectEqualStrings(id, actual.reply),
        .redaction => |id| try std.testing.expectEqualStrings(id, actual.redaction),
        .edit => |edit| {
            try std.testing.expectEqualStrings(edit.target, actual.edit.target);
            try std.testing.expect(actual.edit.new_content == .object);
            try std.testing.expectEqualStrings("new", actual.edit.new_content.object.get("body").?.string);
        },
        .reaction => |reaction| {
            try std.testing.expectEqualStrings(reaction.target, actual.reaction.target);
            try std.testing.expectEqualStrings(reaction.key, actual.reaction.key);
        },
        .thread => |thread| {
            try std.testing.expectEqualStrings(thread.root, actual.thread.root);
            if (thread.reply_to) |id| {
                try std.testing.expectEqualStrings(id, actual.thread.reply_to.?);
            } else try std.testing.expectEqual(null, actual.thread.reply_to);
        },
    }
}

fn message(comptime relates_to: []const u8) []const u8 {
    return "{\"type\":\"m.room.message\",\"content\":{\"body\":\"b\",\"m.relates_to\":" ++ relates_to ++ "}}";
}

test "replies" {
    const reply: Relation = .{ .reply = "$a" };
    try expectRelation(reply, message(
        \\{"m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(reply, message(
        \\{"rel_type":"org.example.unknown","event_id":"$b","m.in_reply_to":{"event_id":"$a"}}
    ));
}

test "edits" {
    const edit: Relation = .{ .edit = .{ .target = "$a", .new_content = .null } };
    try expectRelation(edit,
        \\{"type":"m.room.message","content":{"m.new_content":{"body":"new"},
        \\"m.relates_to":{"rel_type":"m.replace","event_id":"$a","m.in_reply_to":{"event_id":"$b"}}}}
    );
    // Missing or non-object new content, state events.
    try expectRelation(.none, message(
        \\{"rel_type":"m.replace","event_id":"$a"}
    ));
    try expectRelation(.none,
        \\{"type":"m.room.message","content":{"m.new_content":"new",
        \\"m.relates_to":{"rel_type":"m.replace","event_id":"$a"}}}
    );
    try expectRelation(.none,
        \\{"type":"m.room.topic","state_key":"","content":{"m.new_content":{"body":"new"},
        \\"m.relates_to":{"rel_type":"m.replace","event_id":"$a"}}}
    );
}

test "reactions" {
    try expectRelation(.{ .reaction = .{ .target = "$a", .key = "👍" } },
        \\{"type":"m.reaction","content":{"m.relates_to":{"rel_type":"m.annotation","event_id":"$a","key":"👍"}}}
    );
    try expectRelation(.none,
        \\{"type":"m.reaction","content":{"m.relates_to":{"rel_type":"m.annotation","event_id":"$a"}}}
    );
    try expectRelation(.none,
        \\{"type":"m.reaction","content":{"m.relates_to":{"rel_type":"m.annotation","event_id":"$a","key":1}}}
    );
    // Other annotation types are counted apart from reactions.
    try expectRelation(.none, message(
        \\{"rel_type":"m.annotation","event_id":"$a","key":"ok"}
    ));
}

test "threads separate the fallback from a genuine reply" {
    const bare: Relation = .{ .thread = .{ .root = "$r", .reply_to = null } };
    const replied: Relation = .{ .thread = .{ .root = "$r", .reply_to = "$a" } };
    try expectRelation(bare, message(
        \\{"rel_type":"m.thread","event_id":"$r"}
    ));
    try expectRelation(bare, message(
        \\{"rel_type":"m.thread","event_id":"$r","is_falling_back":true,"m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(replied, message(
        \\{"rel_type":"m.thread","event_id":"$r","is_falling_back":false,"m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(replied, message(
        \\{"rel_type":"m.thread","event_id":"$r","m.in_reply_to":{"event_id":"$a"}}
    ));
    // Malformed optional parts keep the thread but claim no reply.
    try expectRelation(bare, message(
        \\{"rel_type":"m.thread","event_id":"$r","is_falling_back":"no","m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(bare, message(
        \\{"rel_type":"m.thread","event_id":"$r","m.in_reply_to":"$a"}
    ));
}

test "redactions" {
    const redaction: Relation = .{ .redaction = "$a" };
    try expectRelation(redaction,
        \\{"type":"m.room.redaction","content":{"redacts":"$a"}}
    );
    try expectRelation(redaction,
        \\{"type":"m.room.redaction","redacts":"$a","content":{}}
    );
    try expectRelation(redaction,
        \\{"type":"m.room.redaction","redacts":"$b","content":{"redacts":"$a"}}
    );
    try expectRelation(.none,
        \\{"type":"m.room.redaction","redacts":"$b","content":{"redacts":1}}
    );
    try expectRelation(.none,
        \\{"type":"m.room.redaction","content":{}}
    );
    try expectRelation(.none,
        \\{"type":"m.room.message","content":{"redacts":"$a"}}
    );
}

test "malformed and unrelated events" {
    for ([_][]const u8{
        "null",
        "[]",
        "{}",
        \\{"type":1,"content":{}}
        ,
        \\{"type":"m.room.message"}
        ,
        \\{"type":"m.room.message","content":[]}
        ,
        \\{"content":{"m.relates_to":{"m.in_reply_to":{"event_id":"$a"}}}}
        ,
        message("1"),
        message("{}"),
        message(
            \\{"m.in_reply_to":{}}
        ),
        message(
            \\{"m.in_reply_to":{"event_id":1}}
        ),
        message(
            \\{"m.in_reply_to":{"event_id":"a"}}
        ),
        message(
            \\{"rel_type":1,"event_id":"$r","m.in_reply_to":{"event_id":"$a"}}
        ),
        message(
            \\{"rel_type":"m.thread","m.in_reply_to":{"event_id":"$a"}}
        ),
        message(
            \\{"rel_type":"m.thread","event_id":""}
        ),
        message(
            \\{"rel_type":"org.example.unknown","event_id":"$a"}
        ),
    }) |input| try expectRelation(.none, input);
}
