//! Synthetic M9 room history shared by the offline and SQLite relation tests.
const std = @import("std");
const matrix = @import("matrix");

const alice = "@alice:example.org";
const bob = "@bob:example.org";

fn event(comptime kind: []const u8, comptime id: []const u8, comptime sender: []const u8, comptime ts: []const u8, comptime rest: []const u8) []const u8 {
    return "{\"type\":\"" ++ kind ++ "\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"" ++ sender ++
        "\",\"origin_server_ts\":" ++ ts ++ "," ++ rest ++ "}";
}

pub fn text(comptime id: []const u8, comptime sender: []const u8, comptime ts: []const u8, comptime body: []const u8, comptime relates_to: []const u8) []const u8 {
    return event("m.room.message", id, sender, ts, "\"content\":{\"msgtype\":\"m.text\",\"body\":\"" ++ body ++ "\"" ++
        (if (relates_to.len == 0) "" else ",\"m.relates_to\":" ++ relates_to) ++ "}");
}

pub fn edit(comptime id: []const u8, comptime sender: []const u8, comptime ts: []const u8, comptime target: []const u8, comptime body: []const u8) []const u8 {
    return event("m.room.message", id, sender, ts, "\"content\":{\"msgtype\":\"m.text\",\"body\":\"* " ++ body ++
        "\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"" ++ body ++
        "\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"" ++ target ++ "\"}}");
}

pub fn reaction(comptime id: []const u8, comptime sender: []const u8, comptime ts: []const u8, comptime target: []const u8, comptime key: []const u8) []const u8 {
    return event("m.reaction", id, sender, ts, "\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"" ++
        target ++ "\",\"key\":\"" ++ key ++ "\"}}");
}

pub fn replyRelation(comptime target: []const u8) []const u8 {
    return "{\"m.in_reply_to\":{\"event_id\":\"" ++ target ++ "\"}}";
}

pub fn threadRelation(comptime thread_root: []const u8, comptime reply_to: []const u8, comptime falling_back: bool) []const u8 {
    return "{\"rel_type\":\"m.thread\",\"event_id\":\"" ++ thread_root ++ "\",\"is_falling_back\":" ++
        (if (falling_back) "true" else "false") ++ ",\"m.in_reply_to\":{\"event_id\":\"" ++ reply_to ++ "\"}}";
}

/// Room versions before 11.
pub fn redaction(comptime id: []const u8, comptime ts: []const u8, comptime target: []const u8) []const u8 {
    return event("m.room.redaction", id, alice, ts, "\"redacts\":\"" ++ target ++ "\",\"content\":{}");
}

/// Room version 11 and later.
pub fn redactionV11(comptime id: []const u8, comptime ts: []const u8, comptime target: []const u8) []const u8 {
    return event("m.room.redaction", id, alice, ts, "\"content\":{\"redacts\":\"" ++ target ++ "\"}");
}

pub const root = text("$root", alice, "1", "original", "");
pub const reply = text("$reply", bob, "2", "reply", replyRelation("$root"));
pub const first_edit = edit("$edit1", alice, "3", "$root", "first edit");
pub const forged_edit = edit("$forged", bob, "4", "$root", "forged");
pub const second_edit = edit("$edit2", alice, "5", "$root", "second edit");
pub const bob_up = reaction("$up1", bob, "6", "$root", "👍");
pub const alice_up = reaction("$up2", alice, "7", "$root", "👍");
/// Federation can deliver a second annotation with the same sender and key.
pub const bob_up_again = reaction("$up3", bob, "8", "$root", "👍");
pub const bob_party = reaction("$party", bob, "9", "$root", "🎉");
pub const thread_first = text("$t1", bob, "10", "thread one", threadRelation("$root", "$root", true));
pub const thread_second = text("$t2", alice, "11", "thread two", threadRelation("$root", "$t1", true));
pub const thread_reply = text("$t3", bob, "12", "thread reply", threadRelation("$root", "$t1", false));
pub const unreact = redaction("$x1", "13", "$up2");
pub const unthread = redactionV11("$x2", "14", "$t2");

pub const history = [_][]const u8{
    root,         reply,     first_edit,   forged_edit,   second_edit,  bob_up,  alice_up,
    bob_up_again, bob_party, thread_first, thread_second, thread_reply, unreact, unthread,
};

/// Decoded events in the order added. Keep it alive while a view uses them.
pub const Events = struct {
    arena: std.heap.ArenaAllocator,
    list: std.ArrayList(std.json.Value) = .empty,

    pub fn init() Events {
        return .{ .arena = .init(std.testing.allocator) };
    }

    pub fn deinit(self: *Events) void {
        self.arena.deinit();
    }

    pub fn add(self: *Events, bytes: []const u8) !void {
        const doc = try matrix.parseJson(self.arena.allocator(), bytes);
        try self.list.append(self.arena.allocator(), doc.value);
    }

    pub fn view(self: *const Events) !matrix.RelationView {
        return matrix.RelationView.init(std.testing.allocator, self.list.items);
    }
};

pub fn expectBody(view: *const matrix.RelationView, event_id: []const u8, expected: []const u8) !void {
    const content = view.content(event_id) orelse return error.MissingContent;
    try std.testing.expectEqualStrings(expected, content.object.get("body").?.string);
}

/// The state of `history` once every event is known.
pub fn expectHistory(view: *const matrix.RelationView) !void {
    try expectBody(view, "$root", "second edit");
    try expectBody(view, "$reply", "reply");
    try std.testing.expectEqualStrings("$root", view.replyTo("$reply").?);
    try std.testing.expectEqual(1, view.reactionCount("$root", "👍"));
    try std.testing.expectEqual(1, view.reactionCount("$root", "🎉"));
    try std.testing.expectEqual(0, view.reactionCount("$root", "👎"));
    try std.testing.expectEqual(0, view.reactionCount("$reply", "👍"));
    try std.testing.expectEqual(2, view.threadCount("$root"));
    try std.testing.expectEqual(0, view.threadCount("$t1"));
    // A thread fallback is not a reply; an explicit reply inside a thread is.
    try std.testing.expect(view.replyTo("$t1") == null);
    try std.testing.expectEqualStrings("$t1", view.replyTo("$t3").?);
    try std.testing.expect(view.content("$t2") == null);
    try std.testing.expect(view.content("$up2") == null);
    try std.testing.expect(view.replyTo("$root") == null);
}
