const std = @import("std");
const matrix = @import("matrix");
const ce = matrix.community_events;

const alice = "@alice:example.org";
const bob = "@bob:example.org";

/// Power levels from room version 10 on must be integers.
const strict = ce.RoomVersion.parse("10");

/// Owns the decoded tree that every parsed view borrows from.
const Fixture = struct {
    doc: std.json.Parsed(std.json.Value),
    event: matrix.Event,

    fn init(json: []const u8) !Fixture {
        const doc = try matrix.parseJson(std.testing.allocator, json);
        errdefer doc.deinit();
        return .{ .doc = doc, .event = try matrix.Event.fromValue(doc.value) };
    }

    fn deinit(self: Fixture) void {
        self.doc.deinit();
    }
};

fn state(comptime kind: []const u8, comptime state_key: []const u8, comptime content: []const u8) []const u8 {
    return "{\"type\":\"" ++ kind ++ "\",\"state_key\":\"" ++ state_key ++ "\",\"sender\":\"" ++ alice ++
        "\",\"event_id\":\"$e:example.org\",\"origin_server_ts\":1,\"content\":" ++ content ++ "}";
}

fn expectServers(expected: []const []const u8, list: ce.ServerList) !void {
    try std.testing.expectEqual(expected.len, list.len());
    var it = list.iterator();
    for (expected) |name| try std.testing.expectEqualStrings(name, it.next().?.bytes);
    try std.testing.expectEqual(null, it.next());
}

test "a space child names its room, servers, order and hint, and keeps unknown fields" {
    const f = try Fixture.init(state("m.space.child", "!child:example.org",
        \\{"via":["a.example.org","b.example.org:8448"],"order":"01 ~","suggested":true,"org.example.flag":[1,{"x":null}]}
    ));
    defer f.deinit();
    const child = (try ce.SpaceChild.parse(f.event)).?;
    try std.testing.expectEqualStrings("!child:example.org", child.room_id.bytes);
    try std.testing.expectEqualStrings(alice, child.sender.?.bytes);
    try expectServers(&.{ "a.example.org", "b.example.org:8448" }, child.via);
    try std.testing.expectEqualStrings("01 ~", child.order.?);
    try std.testing.expect(child.suggested);
    try std.testing.expect(child.content.object.get("org.example.flag").?.array.items.len == 2);
    // Strings borrow the caller's tree.
    try std.testing.expect(child.order.?.ptr == child.content.object.get("order").?.string.ptr);
}

test "a child is not part of the space without usable via, and removal is not an error" {
    inline for ([_][]const u8{
        "{}",
        \\{"via":[]}
        ,
        \\{"via":"a.example.org"}
        ,
        \\{"via":null}
        ,
        \\{"via":["a.example.org",1]}
        ,
        \\{"via":["a.example.org","bad host"]}
        ,
        \\{"via":{"0":"a.example.org"}}
        ,
        \\{"via":[65]}
        ,
    }) |content| {
        const f = try Fixture.init(state("m.space.child", "!child:example.org", content));
        defer f.deinit();
        try std.testing.expectEqual(null, try ce.SpaceChild.parse(f.event));
    }
}

test "invalid order and suggested values count as omitted" {
    const long: [51]u8 = @splat('x');
    const cases = [_][]const u8{
        state("m.space.child", "!c:example.org",
            \\{"via":["a.example.org"],"order":"","suggested":"yes"}
        ),
        state("m.space.child", "!c:example.org",
            \\{"via":["a.example.org"],"order":"tab\there","suggested":1}
        ),
        state("m.space.child", "!c:example.org",
            \\{"via":["a.example.org"],"order":"caf\u00e9"}
        ),
        state("m.space.child", "!c:example.org",
            \\{"via":["a.example.org"],"order":"\u007f"}
        ),
        state("m.space.child", "!c:example.org",
            \\{"via":["a.example.org"],"order":5}
        ),
        state("m.space.child", "!c:example.org", "{\"via\":[\"a.example.org\"],\"order\":\"" ++ long ++ "\"}"),
    };
    for (cases) |json| {
        const f = try Fixture.init(json);
        defer f.deinit();
        const child = (try ce.SpaceChild.parse(f.event)).?;
        try std.testing.expectEqual(null, child.order);
        try std.testing.expect(!child.suggested);
    }
    // The limits themselves are valid.
    const f = try Fixture.init(state("m.space.child", "!c:example.org", "{\"via\":[\"a.example.org\"],\"order\":\"" ++ @as([50]u8, @splat('~')) ++ "\"}"));
    defer f.deinit();
    try std.testing.expectEqual(50, (try ce.SpaceChild.parse(f.event)).?.order.?.len);
}

test "children are ordered by valid order, then timestamp, then room ID" {
    // The example of the specification, and its expected result.
    const doc = try matrix.parseJson(std.testing.allocator,
        \\[{"type":"m.space.child","state_key":"!b:example.org","origin_server_ts":1640341000000,"content":{"order":" ","via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!a:example.org","origin_server_ts":1640141000000,"content":{"order":"aaaa","via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!c:example.org","origin_server_ts":1640841000000,"content":{"order":"first","via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!e:example.org","origin_server_ts":1640641000000,"content":{"via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!d:example.org","origin_server_ts":1640741000000,"content":{"via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!g:example.org","origin_server_ts":1640741000000,"content":{"order":5,"via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!f:example.org","origin_server_ts":1640741000000,"content":{"via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!h:example.org","origin_server_ts":1640141000000,"content":{"order":"aaaa","via":["example.org"]}},
        \\ {"type":"m.space.child","state_key":"!i:example.org","content":{"via":["example.org"]}}]
    );
    defer doc.deinit();
    var children: [9]ce.SpaceChild = undefined;
    for (doc.value.array.items, &children) |value, *child| child.* = (try ce.SpaceChild.parse(try matrix.Event.fromValue(value))).?;
    try std.testing.expectEqual(1640341000000, children[0].origin_server_ts.?);
    try std.testing.expectEqual(null, children[8].origin_server_ts);
    std.mem.sort(ce.SpaceChild, &children, {}, ce.SpaceChild.lessThan);
    const expected = [_][]const u8{ "!b", "!a", "!h", "!c", "!e", "!d", "!f", "!g", "!i" };
    for (expected, children) |prefix, child| try std.testing.expectEqualStrings(prefix, child.room_id.bytes[0..2]);
}

test "a timestamp must be a nonnegative integer" {
    inline for (.{ "-0", "-1", "1.5", "\"5\"", "null", "1e3" }) |ts| {
        const f = try Fixture.init("{\"type\":\"m.space.child\",\"state_key\":\"!c:example.org\",\"origin_server_ts\":" ++ ts ++ ",\"content\":{\"via\":[\"a.example.org\"]}}");
        defer f.deinit();
        try std.testing.expectEqual(null, (try ce.SpaceChild.parse(f.event)).?.origin_server_ts);
    }
}

test "space events reject other event types and state keys that are not room IDs" {
    const f = try Fixture.init(state("m.room.topic", "!c:example.org", "{\"via\":[\"a.example.org\"]}"));
    defer f.deinit();
    try std.testing.expectError(error.WrongEventType, ce.SpaceChild.parse(f.event));
    try std.testing.expectError(error.WrongEventType, ce.SpaceParent.parse(f.event));
    inline for ([_][]const u8{
        state("m.space.child", "", "{\"via\":[\"a.example.org\"]}"),
        state("m.space.child", "#alias:example.org", "{\"via\":[\"a.example.org\"]}"),
        state("m.space.parent", "$event:example.org", "{\"via\":[\"a.example.org\"]}"),
        "{\"type\":\"m.space.child\",\"content\":{\"via\":[\"a.example.org\"]}}",
        "{\"type\":\"m.space.parent\",\"content\":{\"via\":[\"a.example.org\"]}}",
    }) |json| {
        const g = try Fixture.init(json);
        defer g.deinit();
        if (std.mem.indexOf(u8, json, "m.space.child") != null) {
            try std.testing.expectError(error.InvalidStateKey, ce.SpaceChild.parse(g.event));
        } else try std.testing.expectError(error.InvalidStateKey, ce.SpaceParent.parse(g.event));
    }
}

test "a space parent carries canonical and accepts room IDs without a server part" {
    const f = try Fixture.init(state("m.space.parent", "!hash_of_create_event",
        \\{"via":["example.org"],"canonical":true,"org.example":"kept"}
    ));
    defer f.deinit();
    const parent = (try ce.SpaceParent.parse(f.event)).?;
    try std.testing.expectEqualStrings("!hash_of_create_event", parent.room_id.bytes);
    try expectServers(&.{"example.org"}, parent.via);
    try std.testing.expect(parent.canonical);
    try std.testing.expectEqualStrings("kept", parent.content.object.get("org.example").?.string);

    inline for ([_][]const u8{ "{\"via\":[\"example.org\"]}", "{\"via\":[\"example.org\"],\"canonical\":\"true\"}" }) |content| {
        const g = try Fixture.init("{\"type\":\"m.space.parent\",\"state_key\":\"!p:example.org\",\"content\":" ++ content ++ "}");
        defer g.deinit();
        try std.testing.expect(!(try ce.SpaceParent.parse(g.event)).?.canonical);
    }
    const removed = try Fixture.init(state("m.space.parent", "!p:example.org", "{}"));
    defer removed.deinit();
    try std.testing.expectEqual(null, try ce.SpaceParent.parse(removed.event));
}

test "room versions classify the rules that later evaluation switches on" {
    const cases = [_]struct { text: []const u8, known: ?u8, legacy: bool, creator_field: bool, additional: bool }{
        .{ .text = "1", .known = 1, .legacy = true, .creator_field = true, .additional = false },
        .{ .text = "9", .known = 9, .legacy = true, .creator_field = true, .additional = false },
        .{ .text = "10", .known = 10, .legacy = false, .creator_field = true, .additional = false },
        .{ .text = "11", .known = 11, .legacy = false, .creator_field = false, .additional = false },
        .{ .text = "12", .known = 12, .legacy = false, .creator_field = false, .additional = true },
        .{ .text = "13", .known = null, .legacy = false, .creator_field = false, .additional = false },
        .{ .text = "01", .known = null, .legacy = false, .creator_field = false, .additional = false },
        .{ .text = "", .known = null, .legacy = false, .creator_field = false, .additional = false },
        .{ .text = "org.example.custom", .known = null, .legacy = false, .creator_field = false, .additional = false },
    };
    for (cases) |case| {
        const version = ce.RoomVersion.parse(case.text);
        if (case.known) |n| {
            try std.testing.expectEqual(n, version.known);
        } else try std.testing.expectEqualStrings(case.text, version.unknown);
        try std.testing.expectEqual(case.legacy, version.legacyPowerLevelStrings());
        try std.testing.expectEqual(case.creator_field, version.hasCreatorField());
        try std.testing.expectEqual(case.additional, version.hasAdditionalCreators());
    }
}

test "a create event defaults to room version 1 and needs its creator field there" {
    const f = try Fixture.init(state("m.room.create", "", "{\"creator\":\"" ++ bob ++ "\"}"));
    defer f.deinit();
    const create = try ce.Create.parse(f.event);
    try std.testing.expectEqual(1, create.room_version.known);
    try std.testing.expect(create.federate);
    try std.testing.expectEqualStrings(bob, create.creator.?.bytes);
    try std.testing.expect(create.isCreator(bob));
    try std.testing.expect(!create.isCreator(alice));
    try std.testing.expect(!create.isSpace());
    try std.testing.expectEqual(null, create.room_type);
    try std.testing.expectEqual(null, create.predecessor);

    inline for ([_][]const u8{ "{}", "{\"creator\":\"alice\"}", "{\"creator\":5}", "{\"room_version\":\"10\"}", "{\"room_version\":5,\"creator\":\"" ++ bob ++ "\"}" }) |content| {
        const g = try Fixture.init(state("m.room.create", "", content));
        defer g.deinit();
        try std.testing.expectError(error.InvalidContent, ce.Create.parse(g.event));
    }
}

test "room versions 11 and later take the creator from the sender" {
    const f = try Fixture.init(state("m.room.create", "",
        \\{"room_version":"11","creator":"@mallory:example.org","m.federate":false,"type":"m.space","org.example":{"k":1},
        \\ "additional_creators":["@carol:example.org"],
        \\ "predecessor":{"room_id":"!old:example.org","event_id":"$last:example.org"}}
    ));
    defer f.deinit();
    const create = try ce.Create.parse(f.event);
    try std.testing.expectEqual(11, create.room_version.known);
    try std.testing.expectEqual(null, create.creator);
    try std.testing.expect(!create.federate);
    try std.testing.expect(create.isSpace());
    try std.testing.expectEqualStrings("m.space", create.room_type.?);
    try std.testing.expect(create.isCreator(alice));
    // Neither the legacy field nor additional_creators count before room version 12.
    try std.testing.expect(!create.isCreator("@mallory:example.org"));
    try std.testing.expect(!create.isCreator("@carol:example.org"));
    try std.testing.expectEqual(0, create.additionalCreators().count());
    try std.testing.expectEqualStrings("!old:example.org", create.predecessor.?.room_id.bytes);
    try std.testing.expectEqualStrings("$last:example.org", create.predecessor.?.event_id.?.bytes);
    try std.testing.expectEqual(1, create.content.object.get("org.example").?.object.count());
}

test "room version 12 creators are the sender and the additional creators" {
    const f = try Fixture.init(state("m.room.create", "",
        \\{"room_version":"12","additional_creators":["@bob:example.org","@carol:example.org"]}
    ));
    defer f.deinit();
    const create = try ce.Create.parse(f.event);
    try std.testing.expect(create.isCreator(alice));
    try std.testing.expect(create.isCreator(bob));
    try std.testing.expect(create.isCreator("@carol:example.org"));
    try std.testing.expect(!create.isCreator("@dave:example.org"));
    var it = create.additionalCreators();
    try std.testing.expectEqual(2, it.count());
    try std.testing.expectEqualStrings(bob, it.next().?.bytes);
    try std.testing.expectEqualStrings("@carol:example.org", it.next().?.bytes);
    try std.testing.expectEqual(null, it.next());

    const alone = try Fixture.init(state("m.room.create", "", "{\"room_version\":\"12\"}"));
    defer alone.deinit();
    const only_sender = try ce.Create.parse(alone.event);
    try std.testing.expect(only_sender.isCreator(alice));
    try std.testing.expect(!only_sender.isCreator(bob));
}

test "invalid additional creators reject the create event only from room version 12" {
    inline for ([_][]const u8{
        "\"additional_creators\":\"@bob:example.org\"",
        "\"additional_creators\":[\"@bob:example.org\",5]",
        "\"additional_creators\":[\"bob\"]",
        "\"additional_creators\":[\"@bad\\u0000:example.org\"]",
        "\"additional_creators\":null",
    }) |field| {
        const v12 = try Fixture.init(state("m.room.create", "", "{\"room_version\":\"12\"," ++ field ++ "}"));
        defer v12.deinit();
        try std.testing.expectError(error.InvalidContent, ce.Create.parse(v12.event));
        const v11 = try Fixture.init(state("m.room.create", "", "{\"room_version\":\"11\"," ++ field ++ "}"));
        defer v11.deinit();
        const create = try ce.Create.parse(v11.event);
        try std.testing.expectEqual(0, create.additionalCreators().count());
    }
}

test "an unknown room version parses without creators or version specific fields" {
    const f = try Fixture.init(state("m.room.create", "", "{\"room_version\":\"org.example.13\",\"additional_creators\":[\"@bob:example.org\"],\"creator\":\"" ++ bob ++ "\"}"));
    defer f.deinit();
    const create = try ce.Create.parse(f.event);
    try std.testing.expectEqualStrings("org.example.13", create.room_version.unknown);
    try std.testing.expect(!create.isCreator(alice));
    try std.testing.expect(!create.isCreator(bob));
}

test "malformed optional create fields fall back instead of failing the event" {
    inline for ([_][]const u8{
        "{\"room_version\":\"11\",\"type\":5,\"m.federate\":\"no\",\"predecessor\":\"!old:example.org\"}",
        "{\"room_version\":\"11\",\"type\":null,\"m.federate\":null,\"predecessor\":{\"event_id\":\"$a\"}}",
        "{\"room_version\":\"11\",\"predecessor\":{\"room_id\":5}}",
    }) |content| {
        const f = try Fixture.init(state("m.room.create", "", content));
        defer f.deinit();
        const create = try ce.Create.parse(f.event);
        try std.testing.expectEqual(null, create.room_type);
        try std.testing.expect(create.federate);
        try std.testing.expectEqual(null, create.predecessor);
    }
    // A malformed deprecated event_id leaves the usable room_id.
    const f = try Fixture.init(state("m.room.create", "", "{\"room_version\":\"11\",\"predecessor\":{\"room_id\":\"!old:example.org\",\"event_id\":5}}"));
    defer f.deinit();
    const predecessor = (try ce.Create.parse(f.event)).predecessor.?;
    try std.testing.expectEqualStrings("!old:example.org", predecessor.room_id.bytes);
    try std.testing.expectEqual(null, predecessor.event_id);
}

test "create events must have an empty state key" {
    const f = try Fixture.init(state("m.room.create", "x", "{\"room_version\":\"11\"}"));
    defer f.deinit();
    try std.testing.expectError(error.InvalidStateKey, ce.Create.parse(f.event));
    const g = try Fixture.init("{\"type\":\"m.room.create\",\"content\":{\"room_version\":\"11\"},\"sender\":\"" ++ alice ++ "\"}");
    defer g.deinit();
    try std.testing.expectError(error.InvalidStateKey, ce.Create.parse(g.event));
    const h = try Fixture.init(state("m.room.name", "", "{}"));
    defer h.deinit();
    try std.testing.expectError(error.WrongEventType, ce.Create.parse(h.event));
}

test "member events decode every membership and the acting relation" {
    const names = [_]struct { text: []const u8, value: ce.Membership }{
        .{ .text = "invite", .value = .invite },
        .{ .text = "join", .value = .join },
        .{ .text = "knock", .value = .knock },
        .{ .text = "leave", .value = .leave },
        .{ .text = "ban", .value = .ban },
    };
    inline for (names) |case| {
        const f = try Fixture.init(state("m.room.member", bob, "{\"membership\":\"" ++ case.text ++ "\"}"));
        defer f.deinit();
        const member = try ce.Member.parse(f.event);
        try std.testing.expectEqual(case.value, member.membership);
        try std.testing.expectEqualStrings(bob, member.user_id.bytes);
        try std.testing.expectEqualStrings(alice, member.sender.?.bytes);
        try std.testing.expect(!member.isSelf());
    }
    const own = try Fixture.init(state("m.room.member", alice, "{\"membership\":\"leave\"}"));
    defer own.deinit();
    try std.testing.expect((try ce.Member.parse(own.event)).isSelf());
}

test "member profile fields are optional and unknown fields stay in the content" {
    const f = try Fixture.init(state("m.room.member", bob,
        \\{"membership":"join","displayname":"Bob","avatar_url":"mxc://example.org/abc","reason":"hi","is_direct":true,
        \\ "join_authorised_via_users_server":"@alice:example.org","third_party_invite":{"signed":{}},"org.example":1}
    ));
    defer f.deinit();
    const member = try ce.Member.parse(f.event);
    try std.testing.expectEqualStrings("Bob", member.displayname.?);
    try std.testing.expectEqualStrings("mxc://example.org/abc", member.avatar_url.?);
    try std.testing.expectEqualStrings("hi", member.reason.?);
    try std.testing.expectEqual(true, member.is_direct);
    try std.testing.expectEqualStrings(alice, member.join_authorised_via.?.bytes);
    try std.testing.expect(member.has_third_party_invite);
    try std.testing.expect(member.content.object.contains("org.example"));

    // Wrong shapes of optional fields read as absent.
    const g = try Fixture.init(state("m.room.member", bob,
        \\{"membership":"join","displayname":null,"avatar_url":5,"reason":[],"is_direct":"yes","join_authorised_via_users_server":"bob","third_party_invite":"x"}
    ));
    defer g.deinit();
    const bare = try ce.Member.parse(g.event);
    try std.testing.expectEqual(null, bare.displayname);
    try std.testing.expectEqual(null, bare.avatar_url);
    try std.testing.expectEqual(null, bare.reason);
    try std.testing.expectEqual(null, bare.is_direct);
    try std.testing.expectEqual(null, bare.join_authorised_via);
    try std.testing.expect(!bare.has_third_party_invite);
}

test "member events with an unknown or missing membership or a bad target are malformed" {
    inline for ([_][]const u8{ "{}", "{\"membership\":\"JOIN\"}", "{\"membership\":\"joined\"}", "{\"membership\":1}", "{\"membership\":null}", "{\"membership\":[\"join\"]}" }) |content| {
        const f = try Fixture.init(state("m.room.member", bob, content));
        defer f.deinit();
        try std.testing.expectError(error.InvalidContent, ce.Member.parse(f.event));
    }
    inline for ([_][]const u8{ "", "bob", "!r:example.org", "@bob" }) |key| {
        const f = try Fixture.init("{\"type\":\"m.room.member\",\"state_key\":\"" ++ key ++ "\",\"content\":{\"membership\":\"join\"}}");
        defer f.deinit();
        try std.testing.expectError(error.InvalidStateKey, ce.Member.parse(f.event));
    }
    // Historical identifiers are valid targets.
    const f = try Fixture.init(state("m.room.member", "@Old.User:example.org", "{\"membership\":\"leave\"}"));
    defer f.deinit();
    _ = try ce.Member.parse(f.event);
}

test "join rules decode every rule and keep unknown rules readable" {
    const names = [_]struct { text: []const u8, value: ce.JoinRule }{
        .{ .text = "public", .value = .public },
        .{ .text = "invite", .value = .invite },
        .{ .text = "knock", .value = .knock },
        .{ .text = "private", .value = .private },
        .{ .text = "restricted", .value = .restricted },
        .{ .text = "knock_restricted", .value = .knock_restricted },
        .{ .text = "org.example.rule", .value = .unknown },
        .{ .text = "PUBLIC", .value = .unknown },
    };
    inline for (names) |case| {
        const f = try Fixture.init(state("m.room.join_rules", "", "{\"join_rule\":\"" ++ case.text ++ "\"}"));
        defer f.deinit();
        const rules = try ce.JoinRules.parse(f.event);
        try std.testing.expectEqual(case.value, rules.rule);
        try std.testing.expectEqualStrings(case.text, rules.rule_name);
        try std.testing.expectEqual(0, rules.allowedRooms().count());
    }
    inline for ([_][]const u8{ "{}", "{\"join_rule\":5}", "{\"join_rule\":null}" }) |content| {
        const f = try Fixture.init(state("m.room.join_rules", "", content));
        defer f.deinit();
        try std.testing.expectError(error.InvalidContent, ce.JoinRules.parse(f.event));
    }
    const f = try Fixture.init(state("m.room.join_rules", "k", "{\"join_rule\":\"public\"}"));
    defer f.deinit();
    try std.testing.expectError(error.InvalidStateKey, ce.JoinRules.parse(f.event));
}

test "restricted rooms list the rooms whose members may join and skip conditions nobody can satisfy" {
    const f = try Fixture.init(state("m.room.join_rules", "",
        \\{"join_rule":"restricted","org.example":true,"allow":[
        \\ {"type":"m.room_membership","room_id":"!space:example.org","extra":1},
        \\ {"type":"m.room_membership"},
        \\ {"type":"m.room_membership","room_id":5},
        \\ {"type":"m.room_membership","room_id":"#alias:example.org"},
        \\ {"type":"org.example.other","room_id":"!other:example.org"},
        \\ "!not-an-object:example.org",
        \\ null,
        \\ {"type":"m.room_membership","room_id":"!second_hash"}]}
    ));
    defer f.deinit();
    const rules = try ce.JoinRules.parse(f.event);
    try std.testing.expectEqual(ce.JoinRule.restricted, rules.rule);
    var it = rules.allowedRooms();
    try std.testing.expectEqualStrings("!space:example.org", it.next().?.bytes);
    try std.testing.expectEqualStrings("!second_hash", it.next().?.bytes);
    try std.testing.expectEqual(null, it.next());
    try std.testing.expectEqual(8, rules.content.object.get("allow").?.array.items.len);
    try std.testing.expect(rules.content.object.contains("org.example"));

    // A malformed allow list makes the room effectively invite-only.
    inline for ([_][]const u8{ "{\"join_rule\":\"restricted\",\"allow\":\"!a:example.org\"}", "{\"join_rule\":\"restricted\",\"allow\":{}}", "{\"join_rule\":\"restricted\"}" }) |content| {
        const g = try Fixture.init(state("m.room.join_rules", "", content));
        defer g.deinit();
        try std.testing.expectEqual(0, (try ce.JoinRules.parse(g.event)).allowedRooms().count());
    }
}

test "empty power levels use the specification defaults" {
    const f = try Fixture.init(state("m.room.power_levels", "", "{}"));
    defer f.deinit();
    const levels = try ce.PowerLevels.parse(f.event, strict);
    try std.testing.expectEqual(null, levels.ban);
    try std.testing.expectEqual(50, levels.banLevel());
    try std.testing.expectEqual(50, levels.kickLevel());
    try std.testing.expectEqual(50, levels.redactLevel());
    try std.testing.expectEqual(0, levels.inviteLevel());
    try std.testing.expectEqual(0, levels.userLevel(alice));
    try std.testing.expectEqual(0, levels.eventLevel("m.room.message", false));
    try std.testing.expectEqual(50, levels.eventLevel("m.room.topic", true));
    try std.testing.expectEqual(50, levels.notificationLevel("room").?);
    try std.testing.expectEqual(null, levels.notificationLevel("org.example"));
    try std.testing.expectEqual(0, levels.users.count());
}

test "power levels decode a typical room and answer level queries" {
    const f = try Fixture.init(state("m.room.power_levels", "",
        \\{"ban":60,"kick":55,"invite":10,"redact":70,"state_default":80,"events_default":5,"users_default":-1,
        \\ "users":{"@alice:example.org":100,"@bob:example.org":50},
        \\ "events":{"m.room.name":50,"m.room.tombstone":150,"m.room.message":0,"m.space.child":20},
        \\ "notifications":{"room":75,"org.example":5},"org.example.unknown":{"x":[1]}}
    ));
    defer f.deinit();
    const levels = try ce.PowerLevels.parse(f.event, strict);
    try std.testing.expectEqual(60, levels.banLevel());
    try std.testing.expectEqual(55, levels.kickLevel());
    try std.testing.expectEqual(10, levels.inviteLevel());
    try std.testing.expectEqual(70, levels.redactLevel());
    try std.testing.expectEqual(-1, levels.users_default.?);
    try std.testing.expectEqual(100, levels.userLevel(alice));
    try std.testing.expectEqual(50, levels.userLevel(bob));
    try std.testing.expectEqual(-1, levels.userLevel("@carol:example.org"));
    try std.testing.expectEqual(150, levels.eventLevel("m.room.tombstone", true));
    try std.testing.expectEqual(0, levels.eventLevel("m.room.message", false));
    try std.testing.expectEqual(20, levels.eventLevel("m.space.child", true));
    try std.testing.expectEqual(80, levels.eventLevel("m.room.topic", true));
    try std.testing.expectEqual(5, levels.eventLevel("m.sticker", false));
    try std.testing.expectEqual(75, levels.notificationLevel("room").?);
    try std.testing.expectEqual(5, levels.notificationLevel("org.example").?);
    try std.testing.expectEqual(2, levels.users.count());
    try std.testing.expect(levels.content.object.contains("org.example.unknown"));

    var seen: i64 = 0;
    var it = levels.users.iterator();
    while (it.next()) |entry| seen += entry.level;
    try std.testing.expectEqual(150, seen);
}

test "power levels reject non-integers in every position" {
    inline for ([_][]const u8{
        "{\"ban\":\"50\"}",
        "{\"ban\":50.0}",
        "{\"ban\":5e1}",
        "{\"ban\":1.5}",
        "{\"ban\":null}",
        "{\"ban\":true}",
        "{\"kick\":[50]}",
        "{\"users_default\":\"x\"}",
        "{\"events_default\":{}}",
        "{\"state_default\":9007199254740992}",
        "{\"invite\":-9007199254740992}",
        "{\"redact\":18446744073709551616}",
        "{\"events\":[]}",
        "{\"events\":{\"m.room.name\":\"50\"}}",
        "{\"events\":{\"m.room.name\":50.5}}",
        "{\"notifications\":{\"room\":\"50\"}}",
        "{\"notifications\":5}",
        "{\"users\":[]}",
        "{\"users\":null}",
        "{\"users\":{\"@alice:example.org\":\"100\"}}",
        "{\"users\":{\"@alice:example.org\":100.0}}",
        "{\"users\":{\"alice\":100}}",
        "{\"users\":{\"@alice\":100}}",
        "{\"users\":{\"!room:example.org\":100}}",
    }) |content| {
        const f = try Fixture.init(state("m.room.power_levels", "", content));
        defer f.deinit();
        try std.testing.expectError(error.InvalidContent, ce.PowerLevels.parse(f.event, strict));
    }
}

test "power levels accept the canonical JSON integer bounds" {
    const f = try Fixture.init(state("m.room.power_levels", "",
        \\{"ban":9007199254740991,"kick":-9007199254740991,"users":{"@alice:example.org":9007199254740991}}
    ));
    defer f.deinit();
    const levels = try ce.PowerLevels.parse(f.event, strict);
    try std.testing.expectEqual(9007199254740991, levels.banLevel());
    try std.testing.expectEqual(-9007199254740991, levels.kickLevel());
    try std.testing.expectEqual(9007199254740991, levels.userLevel(alice));
}

/// Keeps the tree alive for the levels that borrow it.
const Levels = struct {
    fixture: Fixture,
    levels: ce.PowerLevels,

    fn deinit(self: Levels) void {
        self.fixture.deinit();
    }
};

fn levelsIn(comptime version: []const u8, comptime content: []const u8) !Levels {
    const f = try Fixture.init(state("m.room.power_levels", "", content));
    errdefer f.deinit();
    return .{ .fixture = f, .levels = try ce.PowerLevels.parse(f.event, ce.RoomVersion.parse(version)) };
}

fn accepts(comptime version: []const u8, comptime content: []const u8) bool {
    const f = Fixture.init(state("m.room.power_levels", "", content)) catch return false;
    defer f.deinit();
    _ = ce.PowerLevels.parse(f.event, ce.RoomVersion.parse(version)) catch return false;
    return true;
}

test "stringified power levels are accepted in room versions 1 to 9 only" {
    const content =
        \\{"ban":"60","users_default":"-5","events_default":3,"events":{"m.room.name":"40"},
        \\ "notifications":{"room":"20"},"users":{"@alice:example.org":"100","@bob:example.org":50}}
    ;
    const f = try Fixture.init(state("m.room.power_levels", "", content));
    defer f.deinit();
    inline for (.{ "10", "11", "12", "13", "org.example", "" }) |version| {
        try std.testing.expectError(error.InvalidContent, ce.PowerLevels.parse(f.event, ce.RoomVersion.parse(version)));
    }
    inline for (.{ "1", "5", "6", "9" }) |version| {
        const levels = try ce.PowerLevels.parse(f.event, ce.RoomVersion.parse(version));
        try std.testing.expectEqual(60, levels.banLevel());
        try std.testing.expectEqual(-5, levels.userLevel("@carol:example.org"));
        try std.testing.expectEqual(3, levels.eventLevel("m.room.message", false));
        try std.testing.expectEqual(40, levels.eventLevel("m.room.name", true));
        try std.testing.expectEqual(20, levels.notificationLevel("room").?);
        try std.testing.expectEqual(100, levels.userLevel(alice));
        try std.testing.expectEqual(50, levels.userLevel(bob));
        // The raw content still holds the strings as sent.
        try std.testing.expectEqualStrings("60", levels.content.object.get("ban").?.string);
    }
}

test "legacy strings follow the grammar of the specification" {
    inline for (.{ "\"100\"", "\"000100\"", "\"+100\"", "\"-100\"", "\" 100 \"", "\" 00100 \"", "\" +100 \"", "\" -100 \"", "\"\\t\\n100\\r \"", "\"-0\"", "\"+0\"" }) |text| {
        try std.testing.expect(accepts("9", "{\"ban\":" ++ text ++ "}"));
        try std.testing.expect(!accepts("10", "{\"ban\":" ++ text ++ "}"));
    }
    inline for (.{ "\"\"", "\" \"", "\"+\"", "\"-\"", "\"++5\"", "\"+-5\"", "\"5 5\"", "\"5.0\"", "\"5e1\"", "\"0x10\"", "\"1_0\"", "\"abc\"", "\"\\u00a05\"", "\"9007199254740992\"", "\"-9007199254740992\"", "\"99999999999999999999\"" }) |text| {
        try std.testing.expect(!accepts("9", "{\"ban\":" ++ text ++ "}"));
    }
    // Versions 1 to 5 have no Canonical JSON bounds, but stay within i64.
    try std.testing.expect(accepts("5", "{\"ban\":\"9007199254740992\"}"));
    try std.testing.expect(!accepts("5", "{\"ban\":\"9223372036854775808\"}"));
    const biggest = try levelsIn("5", "{\"ban\":\"9223372036854775807\"}");
    defer biggest.deinit();
    try std.testing.expectEqual(std.math.maxInt(i64), biggest.levels.banLevel());
}

test "floating point power levels are truncated in room versions 1 to 5 only" {
    // The example of the specification: 50.57 is 50 and 5.114698E4 is 51146.
    const content =
        \\{"ban":50,"events":{"m.room.power_levels":100.0},"events_default":0,"state_default":5.114698E4,
        \\ "users":{"@alice:example.org":100,"@bob:example.org":50.57,"@carol:example.org":-50.99},"users_default":1e1}
    ;
    const loaded = try levelsIn("1", content);
    defer loaded.deinit();
    const levels = loaded.levels;
    try std.testing.expectEqual(50, levels.userLevel(bob));
    try std.testing.expectEqual(-50, levels.userLevel("@carol:example.org"));
    try std.testing.expectEqual(51146, levels.eventLevel("m.room.topic", true));
    try std.testing.expectEqual(100, levels.eventLevel("m.room.power_levels", true));
    try std.testing.expectEqual(10, levels.userLevel("@dave:example.org"));
    inline for (.{ .{ "5", "5e0", 5 }, .{ "1", "0.9", 0 }, .{ "1", "1e18", 1_000_000_000_000_000_000 } }) |case| {
        const one = try levelsIn(case[0], "{\"ban\":" ++ case[1] ++ "}");
        defer one.deinit();
        try std.testing.expectEqual(case[2], one.levels.banLevel());
    }
    for ([_][]const u8{ "6", "9", "10", "12", "13", "org.example" }) |version| {
        const f = try Fixture.init(state("m.room.power_levels", "", "{\"ban\":50.57}"));
        defer f.deinit();
        try std.testing.expectError(error.InvalidContent, ce.PowerLevels.parse(f.event, ce.RoomVersion.parse(version)));
    }
    // Whole floats are floats too, as are exponents: only versions 1 to 5 allow them.
    inline for (.{ "50.0", "5e1", "5E1", "50.0e0" }) |text| {
        try std.testing.expect(accepts("5", "{\"ban\":" ++ text ++ "}"));
        try std.testing.expect(!accepts("6", "{\"ban\":" ++ text ++ "}"));
    }
    // Outside binary64, or beyond i64 once truncated.
    inline for (.{ "1e999", "-1e999", "1e19", "-1e19", "9223372036854775808" }) |text| {
        try std.testing.expect(!accepts("1", "{\"ban\":" ++ text ++ "}"));
    }
    // A float cannot be a string, and a string needs a version that accepts it.
    try std.testing.expect(!accepts("1", "{\"ban\":\"50.5\"}"));
    try std.testing.expect(!accepts("1", "{\"ban\":null}"));
}

test "an event decoded by the standard JSON parser behaves like one from parseJson" {
    // The standard parser yields integer and float values, parseJson number strings.
    const doc = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, state("m.room.power_levels", "", "{\"ban\":50.5,\"kick\":60,\"users\":{\"@alice:example.org\":100}}"), .{});
    defer doc.deinit();
    const event = try matrix.Event.fromValue(doc.value);
    const levels = try ce.PowerLevels.parse(event, ce.RoomVersion.parse("5"));
    try std.testing.expectEqual(50, levels.banLevel());
    try std.testing.expectEqual(60, levels.kickLevel());
    try std.testing.expectEqual(100, levels.userLevel(alice));
    try std.testing.expectError(error.InvalidContent, ce.PowerLevels.parse(event, ce.RoomVersion.parse("6")));
}

test "listing a room creator in users is detectable for room version 12" {
    const create_event = try Fixture.init(state("m.room.create", "", "{\"room_version\":\"12\",\"additional_creators\":[\"@bob:example.org\"]}"));
    defer create_event.deinit();
    const create = try ce.Create.parse(create_event.event);
    const listing_sender = try Fixture.init(state("m.room.power_levels", "", "{\"users\":{\"@alice:example.org\":100}}"));
    defer listing_sender.deinit();
    const listing_additional = try Fixture.init(state("m.room.power_levels", "", "{\"users\":{\"@carol:example.org\":1,\"@bob:example.org\":100}}"));
    defer listing_additional.deinit();
    const clean = try Fixture.init(state("m.room.power_levels", "", "{\"users\":{\"@carol:example.org\":100}}"));
    defer clean.deinit();
    try std.testing.expect((try ce.PowerLevels.parse(listing_sender.event, strict)).listsCreator(create));
    try std.testing.expect((try ce.PowerLevels.parse(listing_additional.event, strict)).listsCreator(create));
    try std.testing.expect(!(try ce.PowerLevels.parse(clean.event, strict)).listsCreator(create));
}

test "power level events must have an empty state key" {
    const f = try Fixture.init(state("m.room.power_levels", "x", "{}"));
    defer f.deinit();
    try std.testing.expectError(error.InvalidStateKey, ce.PowerLevels.parse(f.event, strict));
    const g = try Fixture.init(state("m.room.topic", "", "{}"));
    defer g.deinit();
    try std.testing.expectError(error.WrongEventType, ce.PowerLevels.parse(g.event, strict));
}

test "a malformed event leaves its neighbors in the same state list readable" {
    const doc = try matrix.parseJson(std.testing.allocator, comptime "[" ++
        state("m.space.child", "!a:example.org", "{\"via\":[\"a.example.org\"]}") ++ "," ++
        state("m.space.child", "!b:example.org", "{\"via\":5}") ++ "," ++
        state("m.space.child", "not a room", "{\"via\":[\"a.example.org\"]}") ++ "," ++
        "{\"type\":\"m.space.child\",\"state_key\":\"!d:example.org\",\"content\":[]}," ++
        "42," ++
        state("m.room.member", bob, "{\"membership\":\"bogus\"}") ++ "," ++
        state("m.space.child", "!e:example.org", "{\"via\":[\"e.example.org\"],\"order\":\"2\"}") ++
        "]");
    defer doc.deinit();
    var children: usize = 0;
    var failed: usize = 0;
    for (doc.value.array.items) |value| {
        const event = matrix.Event.fromValue(value) catch {
            failed += 1;
            continue;
        };
        if (std.mem.eql(u8, event.event_type, "m.space.child")) {
            const child = ce.SpaceChild.parse(event) catch {
                failed += 1;
                continue;
            };
            if (child != null) children += 1;
        } else if (ce.Member.parse(event)) |_| {
            return error.TestUnexpectedResult;
        } else |_| failed += 1;
    }
    try std.testing.expectEqual(2, children);
    try std.testing.expectEqual(4, failed);
}

test "negative zero and integer underflow follow room number rules" {
    try std.testing.expect(accepts("5", "{\"ban\":-0}"));
    try std.testing.expect(!accepts("6", "{\"ban\":-0}"));
    try std.testing.expect(accepts("5", "{\"ban\":-9223372036854775808}"));
    try std.testing.expect(!accepts("5", "{\"ban\":-9223372036854775809}"));
}
