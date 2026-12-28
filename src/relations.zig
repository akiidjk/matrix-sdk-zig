//! Matrix event relationships: decoded from a full event (v1.19), and encoded as content (v1.20).
const std = @import("std");
const EventId = @import("identifiers.zig").EventId;
const send = @import("send.zig");
const UserId = @import("UserId.zig");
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

/// `InvalidRelation` means an invalid event or user ID, or text that is not UTF-8.
pub const BuildError = error{ InvalidRelation, OutOfMemory };

/// The text of a reply, thread message or edit. Slices are borrowed for the duration of the call.
pub const Message = struct {
    msgtype: send.MessageType = .text,
    /// UTF-8.
    body: []const u8,
    /// UTF-8 HTML, sent as `org.matrix.custom.html`. Not checked or escaped, as in `send.TextMessage`.
    formatted_body: ?[]const u8 = null,
    /// Always sent. Nobody is added: list the sender of a replied-to event here to notify them.
    mentions: send.Mentions = .{},
};

/// Encodes `m.room.message` content that replies to `event_id`, without a quote of it.
///
/// As for every builder here, the caller owns the returned JSON object. Pass it as `content_json` to
/// `SyncClient.sendEvent`, or to `matrix_crypto.Client.sendEncryptedEvent` in an encrypted room.
/// Whether the target is suitable is not checked, see `Relation`.
pub fn replyContentAlloc(allocator: std.mem.Allocator, event_id: []const u8, message: Message) BuildError![]u8 {
    try checkEventId(event_id);
    return messageAlloc(allocator, message, .{ .@"m.in_reply_to" = .{ .event_id = event_id } });
}

/// Encodes `m.reaction` content. `key` is usually an emoji, with U+FE0F where Unicode allows it.
pub fn reactionContentAlloc(allocator: std.mem.Allocator, event_id: []const u8, key: []const u8) BuildError![]u8 {
    try checkEventId(event_id);
    try checkText(key);
    return stringify(allocator, .{ .@"m.relates_to" = .{ .rel_type = "m.annotation", .event_id = event_id, .key = key } });
}

/// Slices are borrowed for the duration of the call.
pub const Thread = struct {
    /// An event without a relationship of its own. To continue a thread, pass the root of that thread.
    root: []const u8,
    target: union(enum) {
        /// The newest known message of the thread, or the root if there is none. Clients without
        /// threads show the message as a reply to it.
        latest: []const u8,
        /// A genuine reply to this message of the thread.
        reply_to: []const u8,
    },
};

/// Encodes `m.room.message` content for a thread. The first message starts the thread.
pub fn threadContentAlloc(allocator: std.mem.Allocator, thread: Thread, message: Message) BuildError![]u8 {
    const target = switch (thread.target) {
        inline else => |id| id,
    };
    try checkEventId(thread.root);
    try checkEventId(target);
    return messageAlloc(allocator, message, .{
        .rel_type = "m.thread",
        .event_id = thread.root,
        .is_falling_back = thread.target == .latest,
        .@"m.in_reply_to" = .{ .event_id = target },
    });
}

/// Slices are borrowed for the duration of the call.
pub const Edit = struct {
    /// The original event, never an earlier edit of it.
    event_id: []const u8,
    /// The mentions of the version being replaced. Those users are not notified again.
    previous_mentions: send.Mentions,
};

/// Encodes `m.room.message` content that replaces an own message. `message` is the complete new
/// version, with all its mentions. The original keeps its reply or thread relationship.
///
/// Clients without edits show the text after `* `, so the text is sent twice.
pub fn editContentAlloc(allocator: std.mem.Allocator, edit: Edit, message: Message) BuildError![]u8 {
    try checkEventId(edit.event_id);
    try checkMessage(message);
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var added: std.ArrayList([]const u8) = .empty;
    for (message.mentions.user_ids) |user| {
        for (edit.previous_mentions.user_ids) |previous| {
            if (std.mem.eql(u8, user, previous)) break;
        } else try added.append(a, user);
    }
    const msgtype = msgtypeName(message.msgtype);
    return stringify(allocator, .{
        .msgtype = msgtype,
        .body = try std.mem.concat(a, u8, &.{ "* ", message.body }),
        .format = format(message),
        .formatted_body = if (message.formatted_body) |html| try std.mem.concat(a, u8, &.{ "* ", html }) else null,
        .@"m.mentions" = send.Mentions{
            .user_ids = added.items,
            .room = message.mentions.room and !edit.previous_mentions.room,
        },
        .@"m.new_content" = .{
            .msgtype = msgtype,
            .body = message.body,
            .format = format(message),
            .formatted_body = message.formatted_body,
            .@"m.mentions" = message.mentions,
        },
        .@"m.relates_to" = .{ .rel_type = "m.replace", .event_id = edit.event_id },
    });
}

fn messageAlloc(allocator: std.mem.Allocator, message: Message, relates_to: anytype) BuildError![]u8 {
    try checkMessage(message);
    return stringify(allocator, .{
        .msgtype = msgtypeName(message.msgtype),
        .body = message.body,
        .format = format(message),
        .formatted_body = message.formatted_body,
        .@"m.mentions" = message.mentions,
        .@"m.relates_to" = relates_to,
    });
}

fn checkEventId(id: []const u8) error{InvalidRelation}!void {
    _ = EventId.parse(id) catch return error.InvalidRelation;
}

fn checkText(text: []const u8) error{InvalidRelation}!void {
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidRelation;
}

fn checkMessage(message: Message) error{InvalidRelation}!void {
    try checkText(message.body);
    if (message.formatted_body) |html| try checkText(html);
    try checkMentions(message.mentions);
}

fn checkMentions(mentions: send.Mentions) error{InvalidRelation}!void {
    for (mentions.user_ids) |user| _ = UserId.parseHistorical(user) catch return error.InvalidRelation;
}

fn msgtypeName(msgtype: send.MessageType) []const u8 {
    return switch (msgtype) {
        inline else => |kind| "m." ++ @tagName(kind),
    };
}

fn format(message: Message) ?[]const u8 {
    return if (message.formatted_body == null) null else "org.matrix.custom.html";
}

fn stringify(allocator: std.mem.Allocator, value: anytype) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(allocator, value, .{ .emit_null_optional_fields = false });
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

fn messageEvent(comptime relates_to: []const u8) []const u8 {
    return "{\"type\":\"m.room.message\",\"content\":{\"body\":\"b\",\"m.relates_to\":" ++ relates_to ++ "}}";
}

test "replies" {
    const reply: Relation = .{ .reply = "$a" };
    try expectRelation(reply, messageEvent(
        \\{"m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(reply, messageEvent(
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
    try expectRelation(.none, messageEvent(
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
    try expectRelation(.none, messageEvent(
        \\{"rel_type":"m.annotation","event_id":"$a","key":"ok"}
    ));
}

test "threads separate the fallback from a genuine reply" {
    const bare: Relation = .{ .thread = .{ .root = "$r", .reply_to = null } };
    const replied: Relation = .{ .thread = .{ .root = "$r", .reply_to = "$a" } };
    try expectRelation(bare, messageEvent(
        \\{"rel_type":"m.thread","event_id":"$r"}
    ));
    try expectRelation(bare, messageEvent(
        \\{"rel_type":"m.thread","event_id":"$r","is_falling_back":true,"m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(replied, messageEvent(
        \\{"rel_type":"m.thread","event_id":"$r","is_falling_back":false,"m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(replied, messageEvent(
        \\{"rel_type":"m.thread","event_id":"$r","m.in_reply_to":{"event_id":"$a"}}
    ));
    // Malformed optional parts keep the thread but claim no reply.
    try expectRelation(bare, messageEvent(
        \\{"rel_type":"m.thread","event_id":"$r","is_falling_back":"no","m.in_reply_to":{"event_id":"$a"}}
    ));
    try expectRelation(bare, messageEvent(
        \\{"rel_type":"m.thread","event_id":"$r","m.in_reply_to":"$a"}
    ));
}

fn expectContent(expected: Relation, event_type: []const u8, expected_content: []const u8, content: []const u8) !void {
    try std.testing.expectEqualStrings(expected_content, content);
    const event = try std.fmt.allocPrint(std.testing.allocator, "{{\"type\":\"{s}\",\"content\":{s}}}", .{ event_type, content });
    defer std.testing.allocator.free(event);
    try expectRelation(expected, event);
}

test "reply content round trips without a quote" {
    const content = try replyContentAlloc(std.testing.allocator, "$a", .{ .msgtype = .notice, .body = "yes \"b\"\n" });
    defer std.testing.allocator.free(content);
    try expectContent(.{ .reply = "$a" }, "m.room.message",
        \\{"msgtype":"m.notice","body":"yes \"b\"\n","m.mentions":{},"m.relates_to":{"m.in_reply_to":{"event_id":"$a"}}}
    , content);
}

test "reply content carries HTML and mentions" {
    const content = try replyContentAlloc(std.testing.allocator, "$a", .{
        .body = "hi Bob",
        .formatted_body = "<b>hi</b> Bob",
        .mentions = .{ .user_ids = &.{"@bob:example.org"}, .room = true },
    });
    defer std.testing.allocator.free(content);
    try expectContent(.{ .reply = "$a" }, "m.room.message",
        \\{"msgtype":"m.text","body":"hi Bob","format":"org.matrix.custom.html","formatted_body":"<b>hi</b> Bob","m.mentions":{"user_ids":["@bob:example.org"],"room":true},"m.relates_to":{"m.in_reply_to":{"event_id":"$a"}}}
    , content);
}

test "content that would not decode as intended is refused" {
    const a = std.testing.allocator;
    const ok: Message = .{ .body = "b" };
    for ([_][]const u8{ "", "a", "$", "$\xff", "$a\x00" }) |id|
        try std.testing.expectError(error.InvalidRelation, replyContentAlloc(a, id, ok));
    for ([_]Message{
        .{ .body = "\xff" },
        .{ .body = "b", .formatted_body = "\xff" },
        .{ .body = "b", .mentions = .{ .user_ids = &.{"bob"} } },
    }) |bad| try std.testing.expectError(error.InvalidRelation, replyContentAlloc(a, "$a", bad));
}

test "reaction content round trips" {
    const a = std.testing.allocator;
    const content = try reactionContentAlloc(a, "$a", "👍");
    defer a.free(content);
    try expectContent(.{ .reaction = .{ .target = "$a", .key = "👍" } }, "m.reaction",
        \\{"m.relates_to":{"rel_type":"m.annotation","event_id":"$a","key":"👍"}}
    , content);
    try std.testing.expectError(error.InvalidRelation, reactionContentAlloc(a, "a", "👍"));
    try std.testing.expectError(error.InvalidRelation, reactionContentAlloc(a, "$a", "\xff"));
}

test "thread content separates the fallback from a genuine reply" {
    const a = std.testing.allocator;
    const fallback = try threadContentAlloc(a, .{ .root = "$r", .target = .{ .latest = "$l" } }, .{ .body = "b" });
    defer a.free(fallback);
    try expectContent(.{ .thread = .{ .root = "$r", .reply_to = null } }, "m.room.message",
        \\{"msgtype":"m.text","body":"b","m.mentions":{},"m.relates_to":{"rel_type":"m.thread","event_id":"$r","is_falling_back":true,"m.in_reply_to":{"event_id":"$l"}}}
    , fallback);
    const reply = try threadContentAlloc(a, .{ .root = "$r", .target = .{ .reply_to = "$a" } }, .{
        .body = "b",
        .formatted_body = "<b>b</b>",
        .mentions = .{ .user_ids = &.{"@bob:example.org"} },
    });
    defer a.free(reply);
    try expectContent(.{ .thread = .{ .root = "$r", .reply_to = "$a" } }, "m.room.message",
        \\{"msgtype":"m.text","body":"b","format":"org.matrix.custom.html","formatted_body":"<b>b</b>","m.mentions":{"user_ids":["@bob:example.org"]},"m.relates_to":{"rel_type":"m.thread","event_id":"$r","is_falling_back":false,"m.in_reply_to":{"event_id":"$a"}}}
    , reply);
    for ([_]Thread{
        .{ .root = "r", .target = .{ .latest = "$l" } },
        .{ .root = "$r", .target = .{ .latest = "" } },
        .{ .root = "$r", .target = .{ .reply_to = "a" } },
    }) |bad| try std.testing.expectError(error.InvalidRelation, threadContentAlloc(a, bad, .{ .body = "b" }));
}

test "edit content keeps the fallback apart from the new content" {
    const a = std.testing.allocator;
    const plain = try editContentAlloc(a, .{ .event_id = "$a", .previous_mentions = .{} }, .{ .msgtype = .emote, .body = "new" });
    defer a.free(plain);
    try expectContent(.{ .edit = .{ .target = "$a", .new_content = .null } }, "m.room.message",
        \\{"msgtype":"m.emote","body":"* new","m.mentions":{},"m.new_content":{"msgtype":"m.emote","body":"new","m.mentions":{}},"m.relates_to":{"rel_type":"m.replace","event_id":"$a"}}
    , plain);
    const html = try editContentAlloc(a, .{ .event_id = "$a", .previous_mentions = .{} }, .{ .body = "new", .formatted_body = "<b>new</b>" });
    defer a.free(html);
    try expectContent(.{ .edit = .{ .target = "$a", .new_content = .null } }, "m.room.message",
        \\{"msgtype":"m.text","body":"* new","format":"org.matrix.custom.html","formatted_body":"* <b>new</b>","m.mentions":{},"m.new_content":{"msgtype":"m.text","body":"new","format":"org.matrix.custom.html","formatted_body":"<b>new</b>","m.mentions":{}},"m.relates_to":{"rel_type":"m.replace","event_id":"$a"}}
    , html);
    try std.testing.expectError(error.InvalidRelation, editContentAlloc(a, .{ .event_id = "a", .previous_mentions = .{} }, .{ .body = "b" }));
    try std.testing.expectError(error.InvalidRelation, editContentAlloc(a, .{ .event_id = "$a", .previous_mentions = .{} }, .{ .body = "\xff" }));
}

test "an edit notifies only users that the replaced version did not mention" {
    const a = std.testing.allocator;
    const Case = struct { previous: send.Mentions, now: send.Mentions, expected: []const u8 };
    const alice = "@alice:example.org";
    const bob = "@bob:example.org";
    for ([_]Case{
        .{ .previous = .{ .user_ids = &.{alice} }, .now = .{ .user_ids = &.{ alice, bob }, .room = true }, .expected =
        \\"m.mentions":{"user_ids":["@bob:example.org"],"room":true},"m.new_content":{"msgtype":"m.text","body":"b","m.mentions":{"user_ids":["@alice:example.org","@bob:example.org"],"room":true}}
        },
        .{ .previous = .{ .user_ids = &.{ alice, bob }, .room = true }, .now = .{ .user_ids = &.{bob}, .room = true }, .expected =
        \\"m.mentions":{},"m.new_content":{"msgtype":"m.text","body":"b","m.mentions":{"user_ids":["@bob:example.org"],"room":true}}
        },
    }) |case| {
        const content = try editContentAlloc(a, .{ .event_id = "$a", .previous_mentions = case.previous }, .{ .body = "b", .mentions = case.now });
        defer a.free(content);
        const expected = try std.fmt.allocPrint(a, "{{\"msgtype\":\"m.text\",\"body\":\"* b\",{s},\"m.relates_to\":{{\"rel_type\":\"m.replace\",\"event_id\":\"$a\"}}}}", .{case.expected});
        defer a.free(expected);
        try std.testing.expectEqualStrings(expected, content);
    }
}

test "builders release everything on allocation failure and own their result" {
    const Check = struct {
        fn run(a: std.mem.Allocator) !void {
            var id = "$a".*;
            var body = "body".*;
            const mentions: send.Mentions = .{ .user_ids = &.{ "@alice:example.org", "@bob:example.org" } };
            const message: Message = .{ .body = &body, .formatted_body = "<b>body</b>", .mentions = mentions };
            const reply = try replyContentAlloc(a, &id, message);
            defer a.free(reply);
            const reaction = try reactionContentAlloc(a, &id, &body);
            defer a.free(reaction);
            const thread = try threadContentAlloc(a, .{ .root = &id, .target = .{ .latest = &id } }, message);
            defer a.free(thread);
            const edit = try editContentAlloc(a, .{ .event_id = &id, .previous_mentions = .{} }, message);
            defer a.free(edit);
            // The results outlive changes to the borrowed input.
            @memset(&id, 'x');
            @memset(&body, 'x');
            for ([_][]const u8{ reply, reaction, thread, edit }) |content| {
                try std.testing.expect(std.mem.find(u8, content, "\"$a\"") != null);
                try std.testing.expect(std.mem.find(u8, content, "body\"") != null);
                try std.testing.expect(std.mem.find(u8, content, "xx") == null);
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Check.run, .{});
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
        messageEvent("1"),
        messageEvent("{}"),
        messageEvent(
            \\{"m.in_reply_to":{}}
        ),
        messageEvent(
            \\{"m.in_reply_to":{"event_id":1}}
        ),
        messageEvent(
            \\{"m.in_reply_to":{"event_id":"a"}}
        ),
        messageEvent(
            \\{"rel_type":1,"event_id":"$r","m.in_reply_to":{"event_id":"$a"}}
        ),
        messageEvent(
            \\{"rel_type":"m.thread","m.in_reply_to":{"event_id":"$a"}}
        ),
        messageEvent(
            \\{"rel_type":"m.thread","event_id":""}
        ),
        messageEvent(
            \\{"rel_type":"org.example.unknown","event_id":"$a"}
        ),
    }) |input| try expectRelation(.none, input);
}
