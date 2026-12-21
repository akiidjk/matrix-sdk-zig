const std = @import("std");
const matrix = @import("matrix");
const permissions = matrix.permissions;
const Action = permissions.Action;
const Decision = permissions.Decision;
const SyncStore = matrix.SyncStore;
const step = @import("support/sync_batches.zig").step;

const alice = "@alice:x";
const bob = "@bob:x";
const carol = "@carol:x";
const dave = "@dave:y";

fn user(text: []const u8) matrix.UserId {
    return matrix.UserId.parse(text) catch unreachable;
}

fn create(comptime version: []const u8, comptime extra: []const u8) []const u8 {
    return event("m.room.create", "", "{\"creator\":\"" ++ alice ++ "\",\"room_version\":\"" ++ version ++ "\"" ++ extra ++ "}");
}

/// Sent by alice.
fn event(comptime kind: []const u8, comptime key: []const u8, comptime content: []const u8) []const u8 {
    return "{\"type\":\"" ++ kind ++ "\",\"state_key\":\"" ++ key ++ "\",\"sender\":\"" ++ alice ++
        "\",\"event_id\":\"$" ++ kind ++ key ++ "\",\"content\":" ++ content ++ "}";
}

fn member(comptime id: []const u8, comptime membership: []const u8) []const u8 {
    return event("m.room.member", id, "{\"membership\":\"" ++ membership ++ "\"}");
}

fn rule(comptime name: []const u8) []const u8 {
    return event("m.room.join_rules", "", "{\"join_rule\":\"" ++ name ++ "\"}");
}

fn levels(comptime content: []const u8) []const u8 {
    return event("m.room.power_levels", "", content);
}

/// A store with the room `!r:x`, seen by alice.
const Fixture = struct {
    store: SyncStore,

    fn init(membership: SyncStore.Membership, comptime state: []const []const u8) !Fixture {
        comptime var events: []const u8 = "";
        inline for (state, 0..) |item, i| events = events ++ (if (i == 0) "" else ",") ++ item;
        const list = "{\"events\":[" ++ events ++ "]}";
        const body = switch (membership) {
            .join => "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"!r:x\":{\"state\":" ++ list ++ "}}}}",
            .leave => "{\"next_batch\":\"s1\",\"rooms\":{\"leave\":{\"!r:x\":{\"state\":" ++ list ++ "}}}}",
            .invite => "{\"next_batch\":\"s1\",\"rooms\":{\"invite\":{\"!r:x\":{\"invite_state\":" ++ list ++ "}}}}",
            .knock => "{\"next_batch\":\"s1\",\"rooms\":{\"knock\":{\"!r:x\":{\"knock_state\":" ++ list ++ "}}}}",
        };
        var self: Fixture = .{ .store = SyncStore.init(std.testing.allocator) };
        errdefer self.store.deinit();
        try step(&self.store, null, body);
        return self;
    }

    fn deinit(self: *Fixture) void {
        self.store.deinit();
    }

    fn expect(self: *const Fixture, expected: Decision, actor: []const u8, action: Action) !void {
        const actual = try permissions.check(std.testing.allocator, self.store.room("!r:x").?, user(alice), user(actor), action);
        std.testing.expectEqual(expected, actual) catch |err| {
            std.debug.print("{s} {t}\n", .{ actor, action });
            return err;
        };
    }

    fn expectLevels(self: *const Fixture, expected: Decision, actor: []const u8, content: []const u8) !void {
        const doc = try matrix.parseJson(std.testing.allocator, content);
        defer doc.deinit();
        self.expect(expected, actor, .{ .set_power_levels = doc.value }) catch |err| {
            std.debug.print("{s}\n", .{content});
            return err;
        };
    }
};

const message: Action = .{ .send_message = "m.room.message" };
const space_child: Action = .{ .send_state = .{ .event_type = "m.space.child", .state_key = "!child:x" } };

test "messages and state need membership and the level of the event type" {
    var f = try Fixture.init(.join, &.{
        create("11", ""), member(alice, "join"), member(bob, "join"), member(carol, "leave"), member("@low:x", "join"),
        levels(
            \\{"users":{"@alice:x":50,"@bob:x":49,"@carol:x":100,"@low:x":-1,"@dave:y":50},"events":{"m.reaction":49,"m.room.topic":10,"m.space.child":50}}
        ),
    });
    defer f.deinit();
    try f.expect(.allowed, bob, message);
    try f.expect(.denied, "@low:x", message);
    try f.expect(.allowed, bob, .{ .send_message = "m.reaction" });
    try f.expect(.denied, "@low:x", .{ .send_message = "m.reaction" });
    try f.expect(.denied, carol, message);
    try f.expect(.unknown, dave, message);
    // `state_default` is 50.
    try f.expect(.allowed, alice, .{ .send_state = .{ .event_type = "m.room.name" } });
    try f.expect(.denied, bob, .{ .send_state = .{ .event_type = "m.room.name" } });
    try f.expect(.allowed, bob, .{ .send_state = .{ .event_type = "m.room.topic" } });
    // The check that a space parent claim needs.
    try f.expect(.allowed, alice, space_child);
    try f.expect(.denied, bob, space_child);
    try f.expect(.denied, carol, space_child);
    try f.expect(.unknown, dave, space_child);
    // Too low a level denies whatever the unknown membership is.
    try f.expect(.denied, "@absent:x", space_child);
    // Only their owner may set user state keys.
    try f.expect(.allowed, bob, .{ .send_state = .{ .event_type = "m.room.topic", .state_key = bob } });
    try f.expect(.denied, bob, .{ .send_state = .{ .event_type = "m.room.topic", .state_key = alice } });
    // The create event is final, and membership depends on the content.
    try f.expect(.denied, alice, .{ .send_state = .{ .event_type = "m.room.create" } });
    try f.expect(.unknown, alice, .{ .send_state = .{ .event_type = "m.room.member", .state_key = alice } });
    // Third-party invites follow the invite level.
    try f.expect(.allowed, bob, .{ .send_state = .{ .event_type = "m.room.third_party_invite", .state_key = "token" } });
}

test "types that are special as state follow their own rules as messages" {
    inline for (.{ .{ "1", true }, .{ "5", true }, .{ "6", false }, .{ "11", false } }) |case| {
        errdefer std.debug.print("version {s}\n", .{case[0]});
        var f = try Fixture.init(.join, &.{
            create(case[0], ""), member(alice, "join"), member(bob, "join"), member(carol, "leave"),
            levels(
                \\{"invite":30,"events":{"m.room.third_party_invite":10,"m.room.power_levels":20},"users":{"@alice:x":30,"@bob:x":15,"@carol:x":100}}
            ),
        });
        defer f.deinit();
        try f.expect(.denied, alice, .{ .send_message = "m.room.create" });
        // Membership without a state key names nobody.
        try f.expect(.denied, alice, .{ .send_message = "m.room.member" });
        try f.expect(if (case[1]) .denied else .allowed, alice, .{ .send_message = "m.room.aliases" });
        try f.expect(.allowed, alice, .{ .send_message = "m.room.third_party_invite" });
        try f.expect(.denied, bob, .{ .send_message = "m.room.third_party_invite" });
        try f.expect(.denied, carol, .{ .send_message = "m.room.third_party_invite" });
        // Even a sufficient level leaves the content to decide.
        try f.expect(.unknown, alice, .{ .send_message = "m.room.power_levels" });
        try f.expect(.denied, bob, .{ .send_message = "m.room.power_levels" });
        try f.expect(.denied, carol, .{ .send_message = "m.room.power_levels" });
    }
}

test "invite, kick, ban and unban compare levels at the thresholds" {
    var f = try Fixture.init(.join, &.{
        create("11", ""),          member(alice, "join"),       member(bob, "join"),         member("@peer:x", "join"),
        member("@in:x", "invite"), member("@kn:x", "knock"),    member("@out:x", "leave"),   member("@bad:x", "ban"),
        member("@worse:x", "ban"), member("@kicker:x", "join"), member("@banner:x", "join"),
        levels(
            \\{"invite":30,"kick":40,"ban":50,"users":{"@alice:x":50,"@bob:x":29,"@peer:x":50,"@worse:x":50,"@kicker:x":40,"@banner:x":49}}
        ),
    });
    defer f.deinit();
    try f.expect(.allowed, alice, .{ .invite = user("@out:x") });
    try f.expect(.allowed, alice, .{ .invite = user("@in:x") });
    try f.expect(.allowed, alice, .{ .invite = user("@kn:x") });
    try f.expect(.denied, alice, .{ .invite = user(bob) });
    try f.expect(.denied, alice, .{ .invite = user("@bad:x") });
    try f.expect(.unknown, alice, .{ .invite = user(dave) });
    try f.expect(.denied, bob, .{ .invite = user("@out:x") });
    try f.expect(.denied, "@out:x", .{ .invite = user("@in:x") });

    try f.expect(.allowed, "@kicker:x", .{ .kick = user(bob) });
    try f.expect(.denied, bob, .{ .kick = user("@in:x") });
    try f.expect(.allowed, alice, .{ .kick = user("@in:x") });
    try f.expect(.allowed, alice, .{ .kick = user("@kn:x") });
    try f.expect(.denied, alice, .{ .kick = user("@peer:x") });
    try f.expect(.denied, alice, .{ .kick = user("@out:x") });
    try f.expect(.denied, alice, .{ .kick = user("@bad:x") });
    try f.expect(.unknown, alice, .{ .kick = user(dave) });
    // Kicking oneself is leaving.
    try f.expect(.allowed, bob, .{ .kick = user(bob) });

    // A ban does not depend on the membership of the target.
    try f.expect(.allowed, alice, .{ .ban = user(bob) });
    try f.expect(.allowed, alice, .{ .ban = user(dave) });
    try f.expect(.denied, alice, .{ .ban = user("@peer:x") });
    try f.expect(.denied, alice, .{ .ban = user(alice) });
    try f.expect(.denied, "@banner:x", .{ .ban = user(bob) });

    try f.expect(.allowed, alice, .{ .unban = user("@bad:x") });
    try f.expect(.denied, alice, .{ .unban = user("@worse:x") });
    try f.expect(.denied, alice, .{ .unban = user(bob) });
    try f.expect(.unknown, alice, .{ .unban = user(dave) });
    try f.expect(.denied, "@banner:x", .{ .unban = user("@bad:x") });
}

test "unban needs the kick level too" {
    var f = try Fixture.init(.join, &.{
        create("11", ""), member(alice, "join"), member(bob, "ban"), levels("{\"ban\":10,\"kick\":60,\"users\":{\"@alice:x\":50}}"),
    });
    defer f.deinit();
    try f.expect(.allowed, alice, .{ .ban = user(carol) });
    try f.expect(.denied, alice, .{ .unban = user(bob) });
}

test "join and knock follow the join rule, the membership and the room version" {
    const Case = struct { version: []const u8, rule: []const u8, join: Decision, invited_join: Decision, knock: Decision };
    const cases = [_]Case{
        .{ .version = "11", .rule = "public", .join = .allowed, .invited_join = .allowed, .knock = .denied },
        .{ .version = "11", .rule = "invite", .join = .denied, .invited_join = .allowed, .knock = .denied },
        .{ .version = "11", .rule = "private", .join = .denied, .invited_join = .denied, .knock = .denied },
        .{ .version = "11", .rule = "org.example", .join = .denied, .invited_join = .denied, .knock = .denied },
        .{ .version = "6", .rule = "knock", .join = .denied, .invited_join = .denied, .knock = .denied },
        .{ .version = "7", .rule = "knock", .join = .denied, .invited_join = .allowed, .knock = .allowed },
        .{ .version = "7", .rule = "restricted", .join = .denied, .invited_join = .denied, .knock = .denied },
        // A room without conditions admits nobody.
        .{ .version = "8", .rule = "restricted", .join = .denied, .invited_join = .allowed, .knock = .denied },
        .{ .version = "9", .rule = "knock_restricted", .join = .denied, .invited_join = .denied, .knock = .denied },
        .{ .version = "10", .rule = "knock_restricted", .join = .denied, .invited_join = .allowed, .knock = .allowed },
    };
    inline for (cases) |case| {
        errdefer std.debug.print("{s} {s}\n", .{ case.version, case.rule });
        var f = try Fixture.init(.join, &.{
            create(case.version, ""), rule(case.rule), member(bob, "leave"), member(carol, "invite"), member("@bad:x", "ban"),
        });
        defer f.deinit();
        try f.expect(case.join, bob, .join);
        try f.expect(case.invited_join, carol, .join);
        try f.expect(.denied, "@bad:x", .join);
        try f.expect(case.knock, bob, .knock);
        try f.expect(.denied, carol, .knock);
        try f.expect(.denied, "@bad:x", .knock);
        try f.expect(.denied, alice, .knock);
    }
}

test "only the server can tell whether a restricted join will be authorized" {
    var f = try Fixture.init(.join, &.{
        create("8", ""), member(bob, "leave"), member(carol, "invite"), member("@bad:x", "ban"),
        event("m.room.join_rules", "",
            \\{"join_rule":"restricted","allow":[{"type":"m.room_membership","room_id":"!other:x"}]}
        ),
    });
    defer f.deinit();
    try f.expect(.unknown, bob, .join);
    try f.expect(.allowed, carol, .join);
    try f.expect(.denied, "@bad:x", .join);
}

test "allow entries that cannot be satisfied leave a restricted room invite-only" {
    inline for (.{ .{ "8", "restricted" }, .{ "10", "knock_restricted" } }) |case| {
        var f = try Fixture.init(.join, &.{
            create(case[0], ""), member(bob, "leave"), member(carol, "invite"),
            event("m.room.join_rules", "", "{\"join_rule\":\"" ++ case[1] ++
                "\",\"allow\":[1,{},{\"type\":\"m.room_membership\"},{\"type\":\"m.room_membership\",\"room_id\":\"bad\"}," ++
                "{\"type\":\"org.example\",\"room_id\":\"!other:x\"}]}"),
        });
        defer f.deinit();
        try f.expect(.denied, bob, .join);
        try f.expect(.allowed, carol, .join);
    }
}

test "knocking needs room version 7 even when the join rule is unknown" {
    inline for (.{ .{ "1", Decision.denied }, .{ "6", Decision.denied }, .{ "7", Decision.unknown } }) |case| {
        inline for (comptime [_][]const u8{ event("m.room.topic", "", "{}"), event("m.room.join_rules", "", "{}") }) |state| {
            var f = try Fixture.init(.join, &.{ create(case[0], ""), member(bob, "leave"), state });
            defer f.deinit();
            try f.expect(case[1], bob, .knock);
        }
    }
}

test "leave needs a membership to give up" {
    var f = try Fixture.init(.join, &.{ create("11", ""), member(bob, "invite"), member(carol, "leave"), member("@bad:x", "ban"), member("@kn:x", "knock") });
    defer f.deinit();
    try f.expect(.allowed, alice, .leave);
    try f.expect(.allowed, bob, .leave);
    try f.expect(.allowed, "@kn:x", .leave);
    try f.expect(.denied, carol, .leave);
    try f.expect(.denied, "@bad:x", .leave);
    try f.expect(.unknown, dave, .leave);
}

test "redaction needs the redact level only for events of others" {
    inline for (.{ "1", "3", "11" }) |version| {
        var f = try Fixture.init(.join, &.{
            create(version, ""), member(alice, "join"), member(bob, "join"), member(carol, "join"),
            levels(
                \\{"redact":60,"events":{"m.room.redaction":10},"users":{"@alice:x":60,"@bob:x":59}}
            ),
        });
        defer f.deinit();
        try f.expect(.allowed, alice, .{ .redact = user(bob) });
        try f.expect(.allowed, bob, .{ .redact = user(bob) });
        try f.expect(.denied, bob, .{ .redact = user(alice) });
        try f.expect(.denied, carol, .{ .redact = user(carol) });
        // The author of the target decides, and a plain send does not name one.
        try f.expect(.allowed, alice, .{ .send_message = "m.room.redaction" });
        try f.expect(.unknown, bob, .{ .send_message = "m.room.redaction" });
        try f.expect(.denied, carol, .{ .send_message = "m.room.redaction" });
    }
}

test "room version 12 creators outrank every level and each other never" {
    const state = comptime [_][]const u8{ member(alice, "join"), member(bob, "join"), member(carol, "join"), levels("{\"ban\":9007199254740991,\"events\":{\"m.space.child\":9007199254740991},\"users\":{\"@carol:x\":9007199254740991}}") };
    var f = try Fixture.init(.join, &([_][]const u8{create("12", ",\"additional_creators\":[\"@bob:x\"]")} ++ state));
    defer f.deinit();
    inline for (.{ alice, bob }) |creator| {
        try f.expect(.allowed, creator, space_child);
        try f.expect(.allowed, creator, .{ .ban = user(carol) });
        try f.expect(.denied, carol, .{ .ban = user(creator) });
    }
    try f.expect(.denied, alice, .{ .kick = user(bob) });
    try f.expect(.denied, bob, .{ .ban = user(alice) });
    try f.expectLevels(.allowed, alice, "{\"users\":{\"@carol:x\":0}}");
    try f.expectLevels(.denied, alice, "{\"users\":{\"@alice:x\":100}}");
    try f.expectLevels(.denied, alice, "{\"users\":{\"@bob:x\":100}}");

    // Creators had no special power before.
    var g = try Fixture.init(.join, &([_][]const u8{create("11", ",\"additional_creators\":[\"@bob:x\"]")} ++ state));
    defer g.deinit();
    try g.expect(.denied, alice, space_child);
    try g.expect(.denied, bob, space_child);
}

test "power level changes stay within the level of the sender" {
    var f = try Fixture.init(.join, &.{
        create("11", ""), member(alice, "join"), member(bob, "join"),
        levels(
            \\{"ban":50,"kick":60,"events":{"m.room.name":60,"m.room.topic":50},"notifications":{"room":60},"users":{"@alice:x":50,"@bob:x":49,"@carol:x":50,"@dave:y":40}}
        ),
    });
    defer f.deinit();
    const same =
        \\{"ban":50,"kick":60,"events":{"m.room.name":60,"m.room.topic":50},"notifications":{"room":60},"users":{"@alice:x":50,"@bob:x":49,"@carol:x":50,"@dave:y":40}}
    ;
    try f.expectLevels(.allowed, alice, same);
    // `m.room.power_levels` itself needs 50.
    try f.expectLevels(.denied, bob, same);
    const Edit = struct { from: []const u8, to: []const u8, expected: Decision };
    for ([_]Edit{
        .{ .from = "\"ban\":50", .to = "\"ban\":10", .expected = .allowed },
        .{ .from = "\"ban\":50", .to = "\"ban\":51", .expected = .denied },
        .{ .from = "\"ban\":50", .to = "\"ban\":50,\"invite\":50", .expected = .allowed },
        .{ .from = "\"ban\":50", .to = "\"ban\":50,\"users_default\":51", .expected = .denied },
        .{ .from = "\"ban\":50,", .to = "", .expected = .allowed },
        .{ .from = "\"kick\":60,", .to = "", .expected = .denied },
        .{ .from = "\"kick\":60", .to = "\"kick\":50", .expected = .denied },
        .{ .from = "\"m.room.name\":60", .to = "\"m.room.name\":50", .expected = .denied },
        .{ .from = "\"m.room.name\":60,", .to = "", .expected = .denied },
        .{ .from = "\"m.room.topic\":50", .to = "\"m.room.topic\":0", .expected = .allowed },
        .{ .from = "\"m.room.topic\":50", .to = "\"m.room.topic\":51", .expected = .denied },
        .{ .from = "\"m.room.topic\":50", .to = "\"m.room.topic\":50,\"new\":50", .expected = .allowed },
        .{ .from = "\"m.room.topic\":50", .to = "\"m.room.topic\":50,\"new\":51", .expected = .denied },
        .{ .from = "\"room\":60", .to = "\"room\":50", .expected = .denied },
        .{ .from = "\"room\":60", .to = "\"room\":60,\"new\":51", .expected = .denied },
        // Peers are out of reach, but the sender may demote themselves.
        .{ .from = "\"@carol:x\":50", .to = "\"@carol:x\":0", .expected = .denied },
        .{ .from = "\"@carol:x\":50,", .to = "", .expected = .denied },
        .{ .from = "\"@alice:x\":50", .to = "\"@alice:x\":0", .expected = .allowed },
        .{ .from = "\"@alice:x\":50,", .to = "", .expected = .allowed },
        .{ .from = "\"@alice:x\":50", .to = "\"@alice:x\":51", .expected = .denied },
        .{ .from = "\"@bob:x\":49", .to = "\"@bob:x\":50", .expected = .allowed },
        .{ .from = "\"@bob:x\":49", .to = "\"@bob:x\":51", .expected = .denied },
        .{ .from = ",\"@dave:y\":40", .to = "", .expected = .allowed },
        .{ .from = "\"@dave:y\":40", .to = "\"@dave:y\":40,\"@new:x\":50", .expected = .allowed },
        .{ .from = "\"@dave:y\":40", .to = "\"@dave:y\":40,\"@new:x\":51", .expected = .denied },
        // Malformed content.
        .{ .from = "\"ban\":50", .to = "\"ban\":\"50\"", .expected = .denied },
        .{ .from = "\"@bob:x\":49", .to = "\"bob\":49", .expected = .denied },
    }) |edit| {
        const content = try std.mem.replaceOwned(u8, std.testing.allocator, same, edit.from, edit.to);
        defer std.testing.allocator.free(content);
        try std.testing.expect(!std.mem.eql(u8, content, same));
        try f.expectLevels(edit.expected, alice, content);
    }
    try f.expectLevels(.denied, alice, "[]");
}

test "notification levels are protected from room version 6 and strings accepted before 10" {
    inline for (.{ .{ "5", Decision.allowed, Decision.allowed }, .{ "6", Decision.denied, Decision.allowed }, .{ "10", Decision.denied, Decision.denied } }) |case| {
        var f = try Fixture.init(.join, &.{ create(case[0], ""), member(alice, "join"), levels("{\"notifications\":{\"room\":60},\"users\":{\"@alice:x\":50}}") });
        defer f.deinit();
        try f.expectLevels(case[1], alice, "{\"notifications\":{\"room\":0},\"users\":{\"@alice:x\":50}}");
        try f.expectLevels(case[2], alice, "{\"notifications\":{\"room\":60},\"users\":{\"@alice:x\":\"50\"}}");
    }
}

test "aliases state belongs to its server until room version 6" {
    inline for (.{ .{ "1", Decision.allowed }, .{ "5", Decision.allowed }, .{ "6", Decision.denied } }) |case| {
        var f = try Fixture.init(.join, &.{ create(case[0], ""), member(bob, "join"), member(carol, "leave"), levels("{}") });
        defer f.deinit();
        // The old rules allow aliases before they look at the membership of the sender.
        try f.expect(case[1], carol, .{ .send_state = .{ .event_type = "m.room.aliases", .state_key = "x" } });
        try f.expect(case[1], bob, .{ .send_state = .{ .event_type = "m.room.aliases", .state_key = "x" } });
        try f.expect(.denied, bob, .{ .send_state = .{ .event_type = "m.room.aliases", .state_key = "y" } });
    }
}

test "a room that is not federated denies users of other servers" {
    var f = try Fixture.init(.join, &.{ create("11", ",\"m.federate\":false"), rule("public"), member(dave, "join"), member(bob, "join"), levels("{}") });
    defer f.deinit();
    try f.expect(.allowed, bob, message);
    try f.expect(.denied, dave, message);
    try f.expect(.denied, "@new:y", .join);
}

test "missing or malformed state is unknown unless the rest decides" {
    var f = try Fixture.init(.join, &.{ create("11", ""), member(bob, "leave"), member(carol, "org.example") });
    defer f.deinit();
    try f.expect(.unknown, alice, message);
    try f.expect(.unknown, alice, space_child);
    try f.expect(.unknown, alice, .{ .redact = user(alice) });
    try f.expectLevels(.unknown, alice, "{}");
    try f.expectLevels(.denied, alice, "{\"ban\":\"x\"}");
    try f.expect(.denied, bob, message);
    try f.expect(.unknown, bob, .join);
    try f.expect(.unknown, carol, .leave);

    var g = try Fixture.init(.join, &.{ create("11", ""), rule("public"), levels("{\"ban\":\"50\"}") });
    defer g.deinit();
    try g.expect(.unknown, alice, message);
    // A public room still refuses banned users, and members can be lazy-loaded.
    try g.expect(.unknown, bob, .join);

    // Creators do not need the power levels to be known.
    var h = try Fixture.init(.join, &.{create("12", "")});
    defer h.deinit();
    try h.expect(.allowed, alice, space_child);
    try h.expect(.allowed, alice, .{ .ban = user(bob) });
}

test "without a recognized room version everything is unknown" {
    const rest = comptime [_][]const u8{ rule("public"), member(alice, "join"), member(bob, "leave"), levels("{}") };
    inline for (comptime [_][]const u8{ create("13", ""), create("org.example", ""), event("m.room.create", "", "{\"room_version\":11}"), event("m.room.topic", "", "{}") }) |first| {
        var f = try Fixture.init(.join, &([_][]const u8{first} ++ rest));
        defer f.deinit();
        try f.expect(.unknown, alice, message);
        try f.expect(.unknown, alice, .leave);
        try f.expect(.unknown, bob, message);
        try f.expect(.unknown, bob, .join);
        try f.expectLevels(.unknown, alice, "{}");
    }
}

test "a redacted create event hides the room version before 11, other redacted state still counts" {
    const redacted = ",\"unsigned\":{\"redacted_because\":{}}}";
    var f = try Fixture.init(.join, &.{
        "{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"@alice:x\",\"event_id\":\"$c\",\"content\":{\"creator\":\"@alice:x\"}" ++ redacted,
        rule("public"),
        levels("{}"),
    });
    defer f.deinit();
    try f.expect(.unknown, alice, message);

    var g = try Fixture.init(.join, &.{
        create("10", ""),                                                   member(bob, "join"), rule("public"),
        levels("{\"invite\":100,\"kick\":10,\"users\":{\"@alice:x\":50}}"),
    });
    defer g.deinit();
    try g.expect(.denied, alice, .{ .invite = user(carol) });
    try step(&g.store, "s1",
        \\{"next_batch":"s2","rooms":{"join":{"!r:x":{"timeline":{"events":[
        \\{"type":"m.room.redaction","event_id":"$1","sender":"@alice:x","redacts":"$m.room.power_levels","content":{}},
        \\{"type":"m.room.redaction","event_id":"$2","sender":"@alice:x","redacts":"$m.room.member@bob:x","content":{}},
        \\{"type":"m.room.redaction","event_id":"$3","sender":"@alice:x","redacts":"$m.room.join_rules","content":{}}]}}}}}
    );
    // Before version 11 redaction drops the invite level, which then defaults to 0.
    try g.expect(.unknown, alice, .{ .invite = user(carol) });
    try g.expect(.allowed, bob, message);
    try g.expect(.allowed, alice, .{ .kick = user(bob) });
    try g.expect(.allowed, bob, .join);
}

test "only an object in redacted_because marks the create event as redacted" {
    inline for (.{ .{ "null", Decision.allowed }, .{ "false", Decision.allowed }, .{ "\"$r\"", Decision.allowed }, .{ "[]", Decision.allowed }, .{ "{}", Decision.unknown } }) |case| {
        errdefer std.debug.print("{s}\n", .{case[0]});
        var f = try Fixture.init(.join, &.{
            "{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":\"@alice:x\",\"event_id\":\"$c\",\"content\":{\"creator\":\"@alice:x\"},\"unsigned\":{\"redacted_because\":" ++ case[0] ++ "}}",
            levels("{}"),
        });
        defer f.deinit();
        // Without a room version the room has version 1.
        try f.expect(case[1], alice, message);
    }
}

test "invites and knocks decide only what the own user may do" {
    var f = try Fixture.init(.invite, &.{ create("12", ""), rule("invite"), member(bob, "join"), levels("{\"users\":{\"@bob:x\":100}}") });
    defer f.deinit();
    try f.expect(.allowed, alice, .join);
    try f.expect(.allowed, alice, .leave);
    try f.expect(.denied, alice, .knock);
    try f.expect(.denied, alice, message);
    try f.expect(.denied, alice, .{ .invite = user(carol) });
    // The inviting server could claim anything about others.
    try f.expect(.unknown, bob, space_child);

    var bare = try Fixture.init(.invite, &.{create("11", "")});
    defer bare.deinit();
    try bare.expect(.unknown, alice, .join);
    try bare.expect(.allowed, alice, .leave);

    var knocked = try Fixture.init(.knock, &.{ create("11", ""), rule("knock") });
    defer knocked.deinit();
    try knocked.expect(.denied, alice, .join);
    try knocked.expect(.allowed, alice, .leave);
    try knocked.expect(.allowed, alice, .knock);
}

test "a left room keeps only the own membership and the immutable create event" {
    var left = try Fixture.init(.leave, &.{ create("11", ""), rule("public"), member(alice, "leave"), member(bob, "join"), levels("{}") });
    defer left.deinit();
    try left.expect(.denied, alice, message);
    try left.expect(.denied, alice, .leave);
    try left.expect(.unknown, alice, .join);
    try left.expect(.unknown, bob, message);

    var banned = try Fixture.init(.leave, &.{ create("11", ""), rule("public"), member(alice, "ban") });
    defer banned.deinit();
    try banned.expect(.denied, alice, .join);
    try banned.expect(.denied, alice, .knock);

    // The stored event can be older than the section that lists the room.
    var stale = try Fixture.init(.leave, &.{ create("11", ""), member(alice, "join") });
    defer stale.deinit();
    try stale.expect(.denied, alice, message);
    try stale.expect(.unknown, alice, .join);
}

test "a check releases everything when allocation fails" {
    var f = try Fixture.init(.join, &.{ create("11", ""), rule("public"), member(bob, "join"), levels("{\"users\":{\"@alice:x\":50}}") });
    defer f.deinit();
    const doc = try matrix.parseJson(std.testing.allocator, "{\"ban\":40}");
    defer doc.deinit();
    const actions = [_]Action{ .{ .kick = user(bob) }, .{ .set_power_levels = doc.value } };
    for (actions) |action| try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(gpa: std.mem.Allocator, room: *const SyncStore.Room, wanted: Action) !void {
            try std.testing.expectEqual(Decision.allowed, try permissions.check(gpa, room, user(alice), user(alice), wanted));
        }
    }.run, .{ f.store.room("!r:x").?, action });
}
