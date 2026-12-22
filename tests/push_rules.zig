const std = @import("std");
const matrix = @import("matrix");
const push = matrix.push_rules;
const oom = @import("support/oom.zig");
const batches = @import("support/sync_batches.zig");
const TestServer = @import("support/TestServer.zig");
const gpa = std.testing.allocator;
const SyncStore = matrix.SyncStore;

const predefined = @embedFile("fixtures/push_rules.json");
const room_id = "!r:x";

/// Owns the trees of one evaluation.
const Case = struct {
    arena: std.heap.ArenaAllocator = .init(gpa),

    fn deinit(self: *Case) void {
        self.arena.deinit();
    }

    fn value(self: *Case, json: []const u8) !std.json.Value {
        return (try matrix.parseJson(self.arena.allocator(), json)).value;
    }

    fn event(self: *Case, json: []const u8) !matrix.Event {
        return matrix.Event.fromValue(try self.value(json));
    }

    fn rules(self: *Case, json: []const u8) !push.Ruleset {
        return push.Ruleset.parse(try self.value(json));
    }
};

fn context() !push.Context {
    return .{ .own_user = try matrix.UserId.parse("@alice:x"), .room_id = room_id };
}

fn message(comptime content: []const u8) []const u8 {
    return "{\"type\":\"m.room.message\",\"sender\":\"@bob:x\",\"content\":" ++ content ++ "}";
}

fn text(comptime body: []const u8) []const u8 {
    return message("{\"msgtype\":\"m.text\",\"body\":\"" ++ body ++ "\"}");
}

/// A ruleset with one override rule that notifies when `conditions` hold.
fn override(comptime conditions: []const u8) []const u8 {
    return "{\"global\":{\"override\":[{\"rule_id\":\"r\",\"default\":false,\"enabled\":true,\"actions\":[\"notify\"],\"conditions\":" ++ conditions ++ "}]}}";
}

fn expectMatch(rules_json: []const u8, event_json: []const u8, ctx: push.Context, expected: bool) !void {
    var case: Case = .{};
    defer case.deinit();
    const found = push.evaluate(try case.rules(rules_json), try case.event(event_json), ctx);
    std.testing.expectEqual(expected, found != null) catch |err| {
        std.debug.print("rules: {s}\nevent: {s}\n", .{ rules_json, event_json });
        return err;
    };
}

/// Plain data of a match, which outlives the trees of the case.
const Summary = struct { notify: bool, highlight: bool, sound: enum { none, default, ring, other } };

fn expectRule(event_json: []const u8, ctx: push.Context, expected: ?[]const u8) !?Summary {
    var case: Case = .{};
    defer case.deinit();
    const found = push.evaluate(try case.rules(predefined), try case.event(event_json), ctx);
    if (expected) |id| {
        try std.testing.expectEqualStrings(id, found.?.rule_id);
    } else try std.testing.expect(found == null);
    const actions = (found orelse return null).actions;
    const sound = actions.sound() orelse "";
    return .{
        .notify = actions.notify(),
        .highlight = actions.highlight(),
        .sound = if (sound.len == 0) .none else std.meta.stringToEnum(@FieldType(Summary, "sound"), sound) orelse .other,
    };
}

test "the predefined rules classify common events" {
    const ctx = try context();
    const plain = (try expectRule(text("hello"), ctx, ".m.rule.message")).?;
    try std.testing.expect(plain.notify and !plain.highlight and plain.sound == .none);
    const notice = (try expectRule(message("{\"msgtype\":\"m.notice\",\"body\":\"n\"}"), ctx, ".m.rule.suppress_notices")).?;
    try std.testing.expect(!notice.notify);
    const mention = (try expectRule(message("{\"msgtype\":\"m.text\",\"body\":\"hi\",\"m.mentions\":{\"user_ids\":[\"@alice:x\"]}}"), ctx, ".m.rule.is_user_mention")).?;
    try std.testing.expect(mention.notify and mention.highlight);
    try std.testing.expectEqual(.default, mention.sound);
    const call = (try expectRule("{\"type\":\"m.call.invite\",\"sender\":\"@bob:x\",\"content\":{}}", ctx, ".m.rule.call")).?;
    try std.testing.expectEqual(.ring, call.sound);
    _ = try expectRule("{\"type\":\"m.room.member\",\"sender\":\"@bob:x\",\"state_key\":\"@alice:x\",\"content\":{\"membership\":\"invite\"}}", ctx, ".m.rule.invite_for_me");
    _ = try expectRule("{\"type\":\"m.room.member\",\"sender\":\"@bob:x\",\"state_key\":\"@carol:x\",\"content\":{\"membership\":\"invite\"}}", ctx, ".m.rule.member_event");
    _ = try expectRule("{\"type\":\"m.room.tombstone\",\"sender\":\"@bob:x\",\"state_key\":\"\",\"content\":{}}", ctx, ".m.rule.tombstone");
    // Without a state key the tombstone rule does not apply.
    _ = try expectRule("{\"type\":\"m.room.tombstone\",\"sender\":\"@bob:x\",\"content\":{}}", ctx, null);
    _ = try expectRule("{\"type\":\"m.reaction\",\"sender\":\"@bob:x\",\"content\":{}}", ctx, ".m.rule.reaction");
    _ = try expectRule(message("{\"msgtype\":\"m.text\",\"body\":\"* e\",\"m.relates_to\":{\"rel_type\":\"m.replace\"}}"), ctx, ".m.rule.suppress_edits");
    _ = try expectRule("{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:x\",\"content\":{}}", ctx, ".m.rule.encrypted");
    var pair = ctx;
    pair.member_count = 2;
    _ = try expectRule(text("hello"), pair, ".m.rule.room_one_to_one");
    _ = try expectRule("{\"type\":\"m.room.encrypted\",\"sender\":\"@bob:x\",\"content\":{}}", pair, ".m.rule.encrypted_room_one_to_one");
}

test "events of the own user never notify" {
    _ = try expectRule("{\"type\":\"m.room.message\",\"sender\":\"@alice:x\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"b\"}}", try context(), null);
}

test "the first enabled rule wins, by kind and then by position" {
    const rules =
        \\{"global":{
        \\"underride":[{"rule_id":"under","default":false,"enabled":true,"actions":[],"conditions":[]}],
        \\"sender":[{"rule_id":"@bob:x","default":false,"enabled":true,"actions":[]}],
        \\"room":[{"rule_id":"!r:x","default":false,"enabled":true,"actions":[]}],
        \\"content":[{"rule_id":"off","default":false,"enabled":false,"actions":[],"pattern":"tea"},
        \\  {"rule_id":"first","default":false,"enabled":true,"actions":[],"pattern":"tea"},
        \\  {"rule_id":"second","default":false,"enabled":true,"actions":[],"pattern":"time"}],
        \\"override":[{"rule_id":"over","default":false,"enabled":true,"actions":[],"conditions":[{"kind":"event_match","key":"content.body","pattern":"now"}]}]
        \\}}
    ;
    var case: Case = .{};
    defer case.deinit();
    const ruleset = try case.rules(rules);
    var ctx = try context();
    const Expect = struct { event: []const u8, kind: push.Kind, id: []const u8 };
    for ([_]Expect{
        .{ .event = text("tea time now"), .kind = .override, .id = "over" },
        .{ .event = text("tea time"), .kind = .content, .id = "first" },
        .{ .event = text("time"), .kind = .content, .id = "second" },
        .{ .event = text("x"), .kind = .room, .id = "!r:x" },
    }) |expected| {
        const found = push.evaluate(ruleset, try case.event(expected.event), ctx).?;
        try std.testing.expectEqual(expected.kind, found.kind);
        try std.testing.expectEqualStrings(expected.id, found.rule_id);
    }
    ctx.room_id = "!other:x";
    try std.testing.expectEqualStrings("@bob:x", push.evaluate(ruleset, try case.event(text("x")), ctx).?.rule_id);
    const carol = "{\"type\":\"m.room.message\",\"sender\":\"@carol:x\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"x\"}}";
    try std.testing.expectEqualStrings("under", push.evaluate(ruleset, try case.event(carol), ctx).?.rule_id);
}

test "an enabled master rule that the server lists first silences everything" {
    var case: Case = .{};
    defer case.deinit();
    const ruleset = try case.rules(
        \\{"global":{"override":[{"rule_id":".m.rule.master","default":true,"enabled":true,"actions":[],"conditions":[]},
        \\{"rule_id":"mine","default":false,"enabled":true,"actions":["notify"],"conditions":[]}]}}
    );
    const found = push.evaluate(ruleset, try case.event(text("x")), try context()).?;
    try std.testing.expectEqualStrings(".m.rule.master", found.rule_id);
    try std.testing.expect(!found.actions.notify());
}

test "legacy mention rules are skipped for events with intentional mentions" {
    const rules =
        \\{"global":{"override":[{"rule_id":".m.rule.roomnotif","default":true,"enabled":true,"actions":["notify"],"conditions":[]}],
        \\"content":[{"rule_id":".m.rule.contains_user_name","default":true,"enabled":true,"actions":["notify"],"pattern":"alice"}]}}
    ;
    try expectMatch(rules, text("alice"), try context(), true);
    try expectMatch(rules, message("{\"msgtype\":\"m.text\",\"body\":\"alice\",\"m.mentions\":{}}"), try context(), false);
}

test "event_match globs the whole value without regard to case" {
    const rules = override("[{\"kind\":\"event_match\",\"key\":\"content.topic\",\"pattern\":\"lunc?*\"}]");
    const ctx = try context();
    for ([_]struct { []const u8, bool }{
        .{ "\"Lunch plans\"", true },
        .{ "\"LUNCH\"", true },
        .{ "\"lunc\"", false },
        .{ "\" lunch\"", false },
        .{ "null", false },
        .{ "7", false },
    }) |case| {
        const event = try std.fmt.allocPrint(gpa, "{{\"type\":\"m.room.topic\",\"content\":{{\"topic\":{s}}}}}", .{case[0]});
        defer gpa.free(event);
        try expectMatch(rules, event, ctx, case[1]);
    }
    const any = override("[{\"kind\":\"event_match\",\"key\":\"content.topic\",\"pattern\":\"*\"}]");
    try expectMatch(any, "{\"type\":\"a\",\"content\":{\"topic\":\"\"}}", ctx, true);
    try expectMatch(any, "{\"type\":\"a\",\"content\":{}}", ctx, false);
    try expectMatch(any, "{\"type\":\"a\",\"content\":{\"topic\":false}}", ctx, false);
    // `?` stands for one character, not one byte.
    const one = override("[{\"kind\":\"event_match\",\"key\":\"content.topic\",\"pattern\":\"a?c\"}]");
    try expectMatch(one, "{\"type\":\"a\",\"content\":{\"topic\":\"a\u{e9}c\"}}", ctx, true);
}

test "event_match on content.body matches between word boundaries" {
    const rules = override("[{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"ex*ple\"}]");
    const ctx = try context();
    try expectMatch(rules, text("An example event."), ctx, true);
    try expectMatch(rules, text("exple"), ctx, true);
    try expectMatch(rules, text("An exciting triple-whammy"), ctx, true);
    try expectMatch(rules, text("counterexample"), ctx, false);
    try expectMatch(rules, text("examples"), ctx, false);
    try expectMatch(rules, text("example_1"), ctx, false);
    const room = override("[{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"@room\"}]");
    try expectMatch(room, text("hello @ROOM!"), ctx, true);
    try expectMatch(room, text("@rooms"), ctx, false);
    // Only ASCII letters, digits and `_` are word characters.
    const cat = override("[{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"cat\"}]");
    try expectMatch(cat, text("\u{e9}cat"), ctx, true);
    try expectMatch(cat, text("bobcat"), ctx, false);
    try expectMatch(cat, text("bobcat cat"), ctx, true);
}

test "property paths escape dots and backslashes and keep other backslashes" {
    const ctx = try context();
    const Path = struct { key: []const u8, content: []const u8 };
    for ([_]Path{
        .{ .key = "content.m\\\\.relates_to", .content = "{\"m.relates_to\":\"v\"}" },
        .{ .key = "content.m\\\\\\\\foo", .content = "{\"m\\\\foo\":\"v\"}" },
        .{ .key = "content.m\\\\x", .content = "{\"m\\\\x\":\"v\"}" },
        .{ .key = "content.a.b", .content = "{\"a\":{\"b\":\"v\"}}" },
        .{ .key = "content.tail\\\\", .content = "{\"tail\\\\\":\"v\"}" },
    }) |case| {
        const replaced = try std.mem.replaceOwned(u8, gpa, override("[{\"kind\":\"event_match\",\"key\":\"KEY\",\"pattern\":\"v\"}]"), "KEY", case.key);
        defer gpa.free(replaced);
        const event = try std.fmt.allocPrint(gpa, "{{\"type\":\"a\",\"content\":{s}}}", .{case.content});
        defer gpa.free(event);
        try expectMatch(replaced, event, ctx, true);
    }
    // An unescaped dot always separates.
    try expectMatch(override("[{\"kind\":\"event_match\",\"key\":\"content.a.b\",\"pattern\":\"v\"}]"), "{\"type\":\"a\",\"content\":{\"a.b\":\"v\"}}", ctx, false);
    // Events from sync carry no room ID, so the context supplies it.
    try expectMatch(override("[{\"kind\":\"event_match\",\"key\":\"room_id\",\"pattern\":\"!r:x\"}]"), text("x"), ctx, true);
}

test "event_property_is and event_property_contains compare type and value" {
    const ctx = try context();
    const Value = struct { rule: []const u8, event: []const u8, expected: bool };
    for ([_]Value{
        .{ .rule = "true", .event = "true", .expected = true },
        .{ .rule = "true", .event = "\"true\"", .expected = false },
        .{ .rule = "true", .event = "1", .expected = false },
        .{ .rule = "null", .event = "null", .expected = true },
        .{ .rule = "\"A\"", .event = "\"a\"", .expected = false },
        .{ .rule = "1", .event = "1", .expected = true },
        .{ .rule = "1", .event = "1.0", .expected = false },
        .{ .rule = "1", .event = "\"1\"", .expected = false },
        .{ .rule = "9007199254740991", .event = "9007199254740991", .expected = true },
        .{ .rule = "-9007199254740991", .event = "-9007199254740991", .expected = true },
        .{ .rule = "9007199254740992", .event = "9007199254740992", .expected = false },
        .{ .rule = "1.5", .event = "1.5", .expected = false },
        .{ .rule = "{}", .event = "{}", .expected = false },
    }) |case| {
        inline for (.{ .{ "event_property_is", "{s}" }, .{ "event_property_contains", "[[],{{}},{s}]" } }) |kind| {
            const rules = try std.fmt.allocPrint(gpa, "{{\"global\":{{\"override\":[{{\"rule_id\":\"r\",\"default\":false,\"enabled\":true,\"actions\":[],\"conditions\":[{{\"kind\":\"{s}\",\"key\":\"content.v\",\"value\":{s}}}]}}]}}}}", .{ kind[0], case.rule });
            defer gpa.free(rules);
            const value = try std.fmt.allocPrint(gpa, kind[1], .{case.event});
            defer gpa.free(value);
            const event = try std.fmt.allocPrint(gpa, "{{\"type\":\"a\",\"content\":{{\"v\":{s}}}}}", .{value});
            defer gpa.free(event);
            try expectMatch(rules, event, ctx, case.expected);
        }
    }
    const absent = override("[{\"kind\":\"event_property_is\",\"key\":\"content.v\",\"value\":null}]");
    try expectMatch(absent, "{\"type\":\"a\",\"content\":{}}", ctx, false);
    const contains = override("[{\"kind\":\"event_property_contains\",\"key\":\"content.v\",\"value\":\"a\"}]");
    try expectMatch(contains, "{\"type\":\"a\",\"content\":{\"v\":\"a\"}}", ctx, false);
    try expectMatch(contains, "{\"type\":\"a\",\"content\":{\"v\":[\"aa\"]}}", ctx, false);
}

test "room_member_count compares with an optional prefix" {
    var ctx = try context();
    ctx.member_count = 10;
    const Is = struct { []const u8, bool };
    for ([_]Is{
        .{ "10", true },                     .{ "==10", true }, .{ "<11", true },  .{ "<10", false },
        .{ ">9", true },                     .{ ">10", false }, .{ ">=10", true }, .{ "<=9", false },
        .{ "<=10", true },                   .{ "", false },    .{ "=10", false }, .{ "=>1", false },
        .{ "1_0", false },                   .{ "+10", false }, .{ " 10", false }, .{ "==", false },
        .{ "<99999999999999999999", false },
    }) |case| {
        const rules = try std.fmt.allocPrint(gpa, "{{\"global\":{{\"override\":[{{\"rule_id\":\"r\",\"default\":false,\"enabled\":true,\"actions\":[],\"conditions\":[{{\"kind\":\"room_member_count\",\"is\":\"{s}\"}}]}}]}}}}", .{case[0]});
        defer gpa.free(rules);
        try expectMatch(rules, text("x"), ctx, case[1]);
    }
    try expectMatch(override("[{\"kind\":\"room_member_count\",\"is\":\">=0\"}]"), text("x"), try context(), false);
}

fn stateEvent(case: *Case, comptime kind: []const u8, sender: []const u8, content: []const u8) !matrix.Event {
    return case.event(try std.fmt.allocPrint(case.arena.allocator(), "{{\"type\":\"" ++ kind ++ "\",\"sender\":\"{s}\",\"state_key\":\"\",\"content\":{s}}}", .{ sender, content }));
}

test "sender_notification_permission reads the power levels and creators" {
    var case: Case = .{};
    defer case.deinit();
    const ce = matrix.community_events;
    const rules = try case.rules(override("[{\"kind\":\"sender_notification_permission\",\"key\":\"room\"}]"));
    const other = try case.rules(override("[{\"kind\":\"sender_notification_permission\",\"key\":\"org.example\"}]"));
    const zero = try case.rules(override("[{\"kind\":\"sender_notification_permission\",\"key\":\"zero\"}]"));
    const create = try ce.Create.parse(try stateEvent(&case, "m.room.create", "@creator:x", "{\"room_version\":\"12\",\"additional_creators\":[\"@second:x\"]}"));
    const old = try ce.Create.parse(try stateEvent(&case, "m.room.create", "@creator:x", "{\"room_version\":\"11\"}"));
    const levels = try ce.PowerLevels.parse(try stateEvent(&case, "m.room.power_levels", "@creator:x", "{\"users\":{\"@mod:x\":50,\"@low:x\":49},\"notifications\":{\"zero\":0}}"), create.room_version);
    var ctx = try context();
    const from = struct {
        fn from(c: *Case, sender: []const u8) !matrix.Event {
            return stateEvent(c, "m.room.message", sender, "{\"msgtype\":\"m.text\",\"body\":\"x\"}");
        }
    }.from;
    // Without power levels the condition cannot be decided.
    try std.testing.expect(push.evaluate(rules, try from(&case, "@mod:x"), ctx) == null);
    ctx.power_levels = levels;
    try std.testing.expect(push.evaluate(rules, try from(&case, "@mod:x"), ctx) != null);
    try std.testing.expect(push.evaluate(rules, try from(&case, "@low:x"), ctx) == null);
    try std.testing.expect(push.evaluate(other, try from(&case, "@mod:x"), ctx) != null);
    try std.testing.expect(push.evaluate(other, try from(&case, "@low:x"), ctx) == null);
    try std.testing.expect(push.evaluate(zero, try from(&case, "@nobody:x"), ctx) != null);
    try std.testing.expect(push.evaluate(rules, try from(&case, "@creator:x"), ctx) == null);
    ctx.create = old;
    try std.testing.expect(push.evaluate(rules, try from(&case, "@creator:x"), ctx) == null);
    ctx.create = create;
    for ([_][]const u8{ "@creator:x", "@second:x" }) |sender|
        try std.testing.expect(push.evaluate(rules, try from(&case, sender), ctx) != null);
    ctx.power_levels = null;
    try std.testing.expect(push.evaluate(rules, try from(&case, "@creator:x"), ctx) != null);
    try std.testing.expect(push.evaluate(rules, try stateEvent(&case, "m.room.message", "@mod:x", "{}"), ctx) == null);
}

test "contains_display_name finds the literal name between word boundaries" {
    const rules = override("[{\"kind\":\"contains_display_name\"}]");
    var ctx = try context();
    try expectMatch(rules, text("hi Al*"), ctx, false);
    ctx.display_name = "Al*";
    try expectMatch(rules, text("hi al*!"), ctx, true);
    try expectMatch(rules, text("hi Alan"), ctx, false);
    ctx.display_name = "Al";
    try expectMatch(rules, text("Alan"), ctx, false);
    try expectMatch(rules, text("(al)"), ctx, true);
    ctx.display_name = "";
    try expectMatch(rules, text("anything"), ctx, false);
    ctx.display_name = "a";
    try expectMatch(rules, message("{\"msgtype\":\"a\",\"body\":\"\"}"), ctx, false);
}

test "unknown and malformed conditions never match" {
    const ctx = try context();
    for ([_][]const u8{
        "[{\"kind\":\"org.example.new\"}]",
        "[{\"kind\":\"event_match\",\"key\":\"type\"}]",
        "[{\"kind\":\"event_match\",\"key\":1,\"pattern\":\"*\"}]",
        "[{\"kind\":\"event_property_is\",\"key\":\"type\"}]",
        "[{\"kind\":\"room_member_count\"}]",
        "[{\"kind\":\"sender_notification_permission\"}]",
        "[{}]",
        "[1]",
    }) |conditions| {
        const rules = try std.fmt.allocPrint(gpa, "{{\"global\":{{\"override\":[{{\"rule_id\":\"r\",\"default\":false,\"enabled\":true,\"actions\":[],\"conditions\":{s}}}]}}}}", .{conditions});
        defer gpa.free(rules);
        try expectMatch(rules, text("x"), ctx, false);
    }
}

test "actions ignore historical and unknown values" {
    var case: Case = .{};
    defer case.deinit();
    const ruleset = try case.rules(
        \\{"global":{"underride":[{"rule_id":"r","default":false,"enabled":true,"conditions":[],"actions":
        \\["dont_notify","coalesce","org.example",{"set_tweak":"sound","value":7},{"set_tweak":"highlight","value":"yes"},{"set_tweak":"org.example","value":1},4]}]}}
    );
    const found = push.evaluate(ruleset, try case.event(text("x")), try context()).?;
    try std.testing.expect(!found.actions.notify() and !found.actions.highlight() and found.actions.sound() == null);
    var actions = found.actions.iterator();
    var others: usize = 0;
    while (actions.next()) |action| {
        try std.testing.expect(action == .other);
        others += 1;
    }
    try std.testing.expectEqual(5, others);

    const flagged = try case.rules(
        \\{"global":{"underride":[{"rule_id":"r","default":false,"enabled":true,"conditions":[],"actions":
        \\["notify",{"set_tweak":"highlight"},{"set_tweak":"sound","value":"bing"}]}]}}
    );
    const loud = push.evaluate(flagged, try case.event(text("x")), try context()).?;
    try std.testing.expect(loud.actions.notify() and loud.actions.highlight());
    try std.testing.expectEqualStrings("bing", loud.actions.sound().?);
    const quiet = try case.rules(
        \\{"global":{"underride":[{"rule_id":"r","default":false,"enabled":true,"conditions":[],"actions":[{"set_tweak":"highlight","value":false}]}]}}
    );
    try std.testing.expect(!push.evaluate(quiet, try case.event(text("x")), try context()).?.actions.highlight());
}

test "a malformed rule is skipped and the others stay" {
    var case: Case = .{};
    defer case.deinit();
    const ruleset = try case.rules(
        \\{"global":{"room":{},"override":[
        \\1,
        \\{"default":false,"enabled":true,"actions":[]},
        \\{"rule_id":"","default":false,"enabled":true,"actions":[]},
        \\{"rule_id":"a","enabled":true,"actions":[]},
        \\{"rule_id":"b","default":false,"enabled":"true","actions":[]},
        \\{"rule_id":"c","default":false,"enabled":true,"actions":"notify"},
        \\{"rule_id":"d","default":false,"enabled":true,"actions":[],"conditions":{}},
        \\{"rule_id":"ok","default":false,"enabled":true,"actions":[]}
        \\],"content":[{"rule_id":"e","default":false,"enabled":true,"actions":[]}]}}
    );
    var rules = ruleset.iterator(.override);
    try std.testing.expectEqualStrings("ok", rules.next().?.rule_id);
    try std.testing.expect(rules.next() == null);
    for ([_]push.Kind{ .content, .room, .sender, .underride }) |kind| {
        var empty = ruleset.iterator(kind);
        try std.testing.expect(empty.next() == null);
    }
    for ([_][]const u8{ "[]", "{}", "{\"global\":[]}" }) |bad|
        try std.testing.expectError(error.InvalidRuleset, case.rules(bad));
}

const room_batch =
    \\{"next_batch":"1","rooms":{"join":{"!r:x":{"summary":{"m.joined_member_count":2},"state":{"events":[
    \\{"type":"m.room.create","state_key":"","sender":"@creator:x","event_id":"$c","content":{"room_version":"12"}},
    \\{"type":"m.room.power_levels","state_key":"","sender":"@creator:x","event_id":"$p","content":{"users":{"@bob:x":50}}},
    \\{"type":"m.room.member","state_key":"@alice:x","sender":"@alice:x","event_id":"$m","content":{"membership":"join","displayname":"Ally"}}
    \\]}}}}}
;

test "roomContext reads the joined room and owns what it returns" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null, room_batch);
    var own = "@alice:x".*;
    var id = room_id.*;
    var found = try push.roomContext(gpa, store.rooms.getPtr(room_id).?, &id, try matrix.UserId.parse(&own));
    defer found.deinit();
    @memset(&own, 0);
    @memset(&id, 0);
    try batches.step(&store, "1",
        \\{"next_batch":"2","rooms":{"join":{"!r:x":{"state":{"events":[
        \\{"type":"m.room.member","state_key":"@alice:x","sender":"@alice:x","event_id":"$n","content":{"membership":"join","displayname":"Other"}}]}}}}}
    );
    const ctx = found.context;
    try std.testing.expectEqualStrings("@alice:x", ctx.own_user.bytes);
    try std.testing.expectEqualStrings(room_id, ctx.room_id);
    try std.testing.expectEqualStrings("Ally", ctx.display_name.?);
    try std.testing.expectEqual(2, ctx.member_count.?);
    try std.testing.expectEqual(50, ctx.power_levels.?.userLevel("@bob:x"));
    try std.testing.expect(ctx.create.?.isCreator("@creator:x"));
}

test "roomContext counts the joined members of a room without a summary" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    // Synapse sends a summary only to clients that lazy-load members.
    try batches.step(&store, null,
        \\{"next_batch":"1","rooms":{"join":{"!r:x":{"state":{"events":[
        \\{"type":"m.room.member","state_key":"@alice:x","sender":"@alice:x","event_id":"$a","content":{"membership":"join"}},
        \\{"type":"m.room.member","state_key":"@bob:x","sender":"@bob:x","event_id":"$b","content":{"membership":"join"}},
        \\{"type":"m.room.member","state_key":"@carol:x","sender":"@carol:x","event_id":"$c","content":{"membership":"leave"}},
        \\{"type":"m.room.member","state_key":"@dan:x","sender":"@dan:x","event_id":"$d","content":{}}]}}}}}
    );
    var found = try push.roomContext(gpa, store.rooms.getPtr(room_id).?, room_id, try matrix.UserId.parse("@alice:x"));
    defer found.deinit();
    try std.testing.expectEqual(2, found.context.member_count.?);
}

test "roomContext needs no more memory for a room with more members" {
    var used: [2]usize = undefined;
    for (&used, [_]usize{ 10, 1000 }) |*bytes, members| {
        var store: matrix.SyncStore = .init(gpa);
        defer store.deinit();
        try store.restoreRoom(room_id, .{ .membership = .join });
        for (0..members) |i| {
            var key: [32]u8 = undefined;
            try store.restoreState(room_id, .{
                .key = .{ .event_type = "m.room.member", .state_key = try std.fmt.bufPrint(&key, "@u{d:0>4}:x", .{i}) },
                .event = .{ .bytes = "{\"type\":\"m.room.member\",\"state_key\":\"@u:x\",\"sender\":\"@u:x\",\"event_id\":\"$m\",\"content\":{\"membership\":\"join\"}}" },
            });
        }
        var counting = std.testing.FailingAllocator.init(gpa, .{});
        var found = try push.roomContext(counting.allocator(), store.room(room_id).?, room_id, try matrix.UserId.parse("@alice:x"));
        defer found.deinit();
        try std.testing.expectEqual(members, found.context.member_count.?);
        bytes.* = counting.allocated_bytes;
    }
    // Not equal everywhere: whether a buffer grows in place depends on the platform.
    try std.testing.expect(used[1] <= 2 * used[0]);
}

test "roomContext leaves what the room does not show unknown" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null,
        \\{"next_batch":"1","rooms":{"invite":{"!r:x":{"invite_state":{"events":[
        \\{"type":"m.room.power_levels","state_key":"","sender":"@bob:x","content":{}},
        \\{"type":"m.room.member","state_key":"@alice:x","sender":"@bob:x","content":{"membership":"invite","displayname":1}}]}}}}}
    );
    var found = try push.roomContext(gpa, store.rooms.getPtr(room_id).?, room_id, try matrix.UserId.parse("@alice:x"));
    defer found.deinit();
    try std.testing.expect(found.context.display_name == null and found.context.member_count == null);
    try std.testing.expect(found.context.power_levels == null and found.context.create == null);
}

test "roomContext cleans up after every allocation failure" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null, room_batch);
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator, stored: *const SyncStore) !void {
            var found = try push.roomContext(allocator, stored.rooms.getPtr(room_id).?, room_id, try matrix.UserId.parse("@alice:x"));
            found.deinit();
        }
    }.run, .{&store});
}

test "a long untrusted body and pattern are matched without backtracking" {
    const body = try gpa.alloc(u8, 32 * 1024);
    defer gpa.free(body);
    @memset(body, 'a');
    const content = try std.fmt.allocPrint(gpa, "{{\"type\":\"m.room.message\",\"sender\":\"@bob:x\",\"content\":{{\"body\":\"{s}\",\"msgtype\":\"m.text\"}}}}", .{body});
    defer gpa.free(content);
    // Exponential for a backtracking matcher.
    try expectMatch(override("[{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b\"}]"), content, try context(), false);
}

const token = "synthetic-token";
const rules_path = "/_matrix/client/v3/pushrules/";
const rule_body = "{\"rule_id\":\"r\",\"default\":false,\"enabled\":true,\"actions\":[\"notify\"],\"pattern\":\"tea\"}";

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "[]");
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    if (!std.mem.eql(u8, state.lastMethod(), "GET")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.endsWith(u8, target, "/pushrules/")) return TestServer.replyJson(w, "200 OK", predefined);
    return TestServer.replyJson(w, "200 OK", rule_body);
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,
    session: matrix.auth.Session,

    fn init(self: *Fixture) !void {
        try self.server.start(std.testing.io, handle);
        errdefer self.server.deinit();
        self.client = .init(gpa, std.testing.io);
        errdefer self.client.deinit();
        self.session = try self.newSession("");
    }

    fn deinit(self: *Fixture) void {
        self.session.deinit(gpa);
        self.client.deinit();
        self.server.deinit();
    }

    fn newSession(self: *Fixture, prefix: []const u8) !matrix.auth.Session {
        var buf: [128]u8 = undefined;
        return .init(gpa, .{
            .base_url = try self.server.url(&buf, prefix),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:x",
            .access_token = token,
        });
    }

    fn usePath(self: *Fixture, prefix: []const u8) !void {
        const session = try self.newSession(prefix);
        self.session.deinit(gpa);
        self.session = session;
    }

    fn expectRequest(self: *Fixture, method: []const u8, target: []const u8, body: []const u8) !void {
        try std.testing.expectEqualStrings(method, self.server.lastMethod());
        try std.testing.expectEqualStrings(target, self.server.lastTarget());
        try std.testing.expectEqualStrings(body, self.server.lastBody());
    }
};

test "push rules are read all at once or one by one" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var all = try push.getAll(&fixture.client, gpa, &fixture.session, .{});
    defer all.deinit(gpa);
    try fixture.expectRequest("GET", rules_path, "");
    var overrides = all.rules.ruleset.iterator(.override);
    try std.testing.expectEqualStrings(".m.rule.master", overrides.next().?.rule_id);

    var one = try push.get(&fixture.client, gpa, &fixture.session, .{ .kind = .content, .rule_id = "a b%?" }, .{});
    defer one.deinit(gpa);
    try fixture.expectRequest("GET", rules_path ++ "global/content/a%20b%25%3F", "");
    try std.testing.expectEqualStrings("tea", one.found.rule.pattern.?);
    var predefined_rule = try push.get(&fixture.client, gpa, &fixture.session, .{ .kind = .override, .rule_id = ".m.rule.master" }, .{});
    defer predefined_rule.deinit(gpa);
    try fixture.expectRequest("GET", rules_path ++ "global/override/.m.rule.master", "");
}

test "push rule writes send exact requests" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const client = &fixture.client;

    var added = try push.put(client, gpa, &fixture.session, .{
        .kind = .override,
        .rule_id = "mine",
        .actions = &.{ .notify, .{ .sound = "bing" }, .{ .highlight = true }, .{ .highlight = false } },
        .conditions = &.{
            .{ .event_match = .{ .key = "content.body", .pattern = "tea*" } },
            .{ .event_property_is = .{ .key = "content.v", .value = .{ .integer = 1 } } },
            .{ .event_property_contains = .{ .key = "content.l", .value = .{ .string = "a" } } },
            .contains_display_name,
            .{ .room_member_count = "<=10" },
            .{ .sender_notification_permission = "room" },
        },
        .before = "other/1",
    }, .{});
    defer added.deinit(gpa);
    try std.testing.expect(added == .failed and added.failed == .invalid_request);
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));

    var full = try push.put(client, gpa, &fixture.session, .{
        .kind = .override,
        .rule_id = "mine",
        .actions = &.{ .notify, .{ .sound = "bing" }, .{ .highlight = true }, .{ .highlight = false } },
        .conditions = &.{
            .{ .event_match = .{ .key = "content.body", .pattern = "tea*" } },
            .{ .event_property_is = .{ .key = "content.v", .value = .{ .integer = 1 } } },
            .{ .event_property_contains = .{ .key = "content.l", .value = .{ .string = "a" } } },
            .contains_display_name,
            .{ .room_member_count = "<=10" },
            .{ .sender_notification_permission = "room" },
        },
        .before = "b&c",
        .after = "d",
    }, .{});
    defer full.deinit(gpa);
    try std.testing.expect(full == .done);
    try fixture.expectRequest("PUT", rules_path ++ "global/override/mine?before=b%26c&after=d", "{\"actions\":[\"notify\",{\"set_tweak\":\"sound\",\"value\":\"bing\"},{\"set_tweak\":\"highlight\"},{\"set_tweak\":\"highlight\",\"value\":false}]," ++
        "\"conditions\":[{\"kind\":\"event_match\",\"key\":\"content.body\",\"pattern\":\"tea*\"},{\"kind\":\"event_property_is\",\"key\":\"content.v\",\"value\":1}," ++
        "{\"kind\":\"event_property_contains\",\"key\":\"content.l\",\"value\":\"a\"},{\"kind\":\"contains_display_name\"},{\"kind\":\"room_member_count\",\"is\":\"<=10\"}," ++
        "{\"kind\":\"sender_notification_permission\",\"key\":\"room\"}]}");

    // Synapse requires the conditions of override and underride rules, even when there are none.
    var bare = try push.put(client, gpa, &fixture.session, .{ .kind = .underride, .rule_id = "u", .actions = &.{} }, .{});
    defer bare.deinit(gpa);
    try fixture.expectRequest("PUT", rules_path ++ "global/underride/u", "{\"actions\":[],\"conditions\":[]}");

    var content = try push.put(client, gpa, &fixture.session, .{ .kind = .content, .rule_id = "c", .actions = &.{.notify}, .pattern = "tea" }, .{});
    defer content.deinit(gpa);
    try fixture.expectRequest("PUT", rules_path ++ "global/content/c", "{\"actions\":[\"notify\"],\"pattern\":\"tea\"}");

    var muted = try push.put(client, gpa, &fixture.session, .{ .kind = .room, .rule_id = "!r a:x", .actions = &.{} }, .{});
    defer muted.deinit(gpa);
    try fixture.expectRequest("PUT", rules_path ++ "global/room/%21r%20a%3Ax", "{\"actions\":[]}");
}

test "push rule changes address one rule" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const client = &fixture.client;
    var removed = try push.delete(client, gpa, &fixture.session, .{ .kind = .sender, .rule_id = "@bob:x" }, .{});
    defer removed.deinit(gpa);
    try std.testing.expect(removed == .done);
    try fixture.expectRequest("DELETE", rules_path ++ "global/sender/%40bob%3Ax", "");
    var disabled = try push.setEnabled(client, gpa, &fixture.session, .{ .kind = .override, .rule_id = ".m.rule.master" }, false, .{});
    defer disabled.deinit(gpa);
    try fixture.expectRequest("PUT", rules_path ++ "global/override/.m.rule.master/enabled", "{\"enabled\":false}");
    var quiet = try push.setActions(client, gpa, &fixture.session, .{ .kind = .underride, .rule_id = ".m.rule.message" }, &.{.notify}, .{});
    defer quiet.deinit(gpa);
    try fixture.expectRequest("PUT", rules_path ++ "global/underride/.m.rule.message/actions", "{\"actions\":[\"notify\"]}");
}

test "push rule requests are validated before connecting" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const client = &fixture.client;
    const session = fixture.session;
    for ([_][]const u8{ "", "a/b", "a\\b", ".", "..", "\xff", "a\x00" }) |id| {
        const ref: push.RuleRef = .{ .kind = .override, .rule_id = id };
        var got = try push.get(client, gpa, &session, ref, .{});
        defer got.deinit(gpa);
        try std.testing.expect(got.failed == .invalid_request);
        var set = try push.setEnabled(client, gpa, &session, ref, true, .{});
        defer set.deinit(gpa);
        try std.testing.expect(set.failed == .invalid_request);
    }
    var reserved = try push.delete(client, gpa, &session, .{ .kind = .override, .rule_id = ".m.rule.master" }, .{});
    defer reserved.deinit(gpa);
    try std.testing.expect(reserved.failed == .invalid_request);
    const nothing: std.json.Value = .{ .object = .empty };
    for ([_]push.PutRequest{
        .{ .kind = .override, .rule_id = ".mine", .actions = &.{} },
        .{ .kind = .content, .rule_id = "c", .actions = &.{} },
        .{ .kind = .room, .rule_id = "!r:x", .actions = &.{}, .pattern = "a" },
        .{ .kind = .sender, .rule_id = "@a:x", .actions = &.{}, .conditions = &.{.contains_display_name} },
        .{ .kind = .override, .rule_id = "o", .actions = &.{}, .before = ".m.rule.master" },
        .{ .kind = .override, .rule_id = "o", .actions = &.{}, .after = "" },
        .{ .kind = .override, .rule_id = "o", .actions = &.{.{ .sound = "\xff" }} },
        .{ .kind = .override, .rule_id = "o", .actions = &.{.{ .other = .{ .bool = true } }} },
        .{ .kind = .override, .rule_id = "o", .actions = &.{}, .conditions = &.{.{ .unknown = nothing }} },
        .{ .kind = .override, .rule_id = "o", .actions = &.{}, .conditions = &.{.{ .event_property_is = .{ .key = "k", .value = .{ .float = 1.5 } } }} },
        .{ .kind = .override, .rule_id = "o", .actions = &.{}, .conditions = &.{.{ .event_property_is = .{ .key = "k", .value = .{ .integer = 1 << 53 } } }} },
        .{ .kind = .override, .rule_id = "o", .actions = &.{}, .conditions = &.{.{ .event_match = .{ .key = "\xff", .pattern = "a" } }} },
    }) |invalid| {
        var outcome = try push.put(client, gpa, &session, invalid, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "push rule requests classify failures and honor deadlines and cancellation" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const client = &fixture.client;
    const ref: push.RuleRef = .{ .kind = .content, .rule_id = "r" };
    const Case_ = struct { path: []const u8, expected: std.meta.Tag(push.Failure) };
    for ([_]Case_{
        .{ .path = "/forbidden", .expected = .matrix_error },
        .{ .path = "/redirect", .expected = .http_status },
        .{ .path = "/malformed", .expected = .invalid_response },
    }) |case| {
        try fixture.usePath(case.path);
        var all = try push.getAll(client, gpa, &fixture.session, .{});
        defer all.deinit(gpa);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(all.failed));
        var one = try push.get(client, gpa, &fixture.session, ref, .{});
        defer one.deinit(gpa);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(one.failed));
        var removed = try push.delete(client, gpa, &fixture.session, ref, .{});
        defer removed.deinit(gpa);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(removed.failed));
    }
    try fixture.usePath("/stall");
    var outcome = try push.getAll(client, gpa, &fixture.session, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
    });
    defer outcome.deinit(gpa);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
    try fixture.server.releaseStall();
    var future = try std.testing.io.concurrent(push.delete, .{ client, gpa, &fixture.session, ref, push.Options{} });
    try fixture.server.expectCanceledAfterStall(&future, gpa);
    try fixture.server.releaseStall();
}

test "push rule requests clean up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/forbidden" }) |prefix| {
        try fixture.usePath(prefix);
        try oom.sweep(struct {
            fn run(allocator: std.mem.Allocator, target: *Fixture) !void {
                const ref: push.RuleRef = .{ .kind = .content, .rule_id = "r" };
                var all = try push.getAll(&target.client, allocator, &target.session, .{});
                all.deinit(allocator);
                var one = try push.get(&target.client, allocator, &target.session, ref, .{});
                one.deinit(allocator);
                var added = try push.put(&target.client, allocator, &target.session, .{ .kind = .content, .rule_id = "c", .actions = &.{.notify}, .pattern = "a", .before = "b" }, .{});
                added.deinit(allocator);
                var removed = try push.delete(&target.client, allocator, &target.session, ref, .{});
                removed.deinit(allocator);
            }
        }.run, .{&fixture});
    }
}
