const std = @import("std");
const matrix = @import("matrix");
const account_data = matrix.account_data;
const rooms = matrix.rooms;
const spaces = matrix.spaces;
const SyncStore = matrix.SyncStore;
const batches = @import("support/sync_batches.zig");
const fixtures = @import("support/space_rooms.zig");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");

const token = "synthetic_tok_access";
const api = "/_matrix/client/v3/";
const room_id = "!r/a:example.org";
const room_path = api ++ "rooms/%21r%2Fa%3Aexample.org";
const default_body = "{\"room_id\":\"!new:example.org\",\"filter_id\":\"66 6\",\"event_id\":\"$new:example.org\",\"replacement_room\":\"!next\",\"chunk\":[{\"type\":\"m.room.member\",\"state_key\":\"@b:x\"}]}";

/// A member event with a duplicate key next to a valid one.
const dupes_body = "{\"chunk\":[{\"type\":\"m.room.member\",\"state_key\":\"@a:x\",\"state_key\":\"@c:x\"},{\"type\":\"m.room.member\",\"state_key\":\"@b:x\"}]}";

/// Power levels by first path segment. Writes there succeed, except under `/levels-limited`.
const levels_bodies = [_][2][]const u8{
    .{ "/levels/", "{\"ban\":50,\"org.x\":{\"big\":12345678901234567890,\"list\":[1.50,null,{\"k\":\"\\u00e9\"}]},\"users\":{\"@admin:x\":100,\"@b:x\":0},\"events\":{\"m.room.name\":50,\"org.x.event\":75},\"notifications\":{\"room\":20,\"org.x\":3},\"users_default\":0}" },
    .{ "/levels-legacy/", "{\"users\":{\"@admin:x\":\" +100 \",\"@b:x\":\"7\"},\"ban\":50.0}" },
    .{ "/levels-empty/", "{\"ban\":60}" },
    .{ "/levels-array/", "{\"users\":[]}" },
    .{ "/levels-text/", "{\"users\":{\"@admin:x\":\"100\"}}" },
    .{ "/levels-limited/", "{}" },
};

/// The first path segment selects a failure.
fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
    const reads = std.mem.eql(u8, state.lastMethod(), "GET");
    if (!reads and !std.mem.eql(u8, state.lastHeader("content-type") orelse "", "application/json")) return error.UnexpectedContentType;
    if (reads and state.lastHeader("content-type") != null) return error.UnexpectedContentType;
    if (reads) for (levels_bodies) |entry| {
        if (std.mem.startsWith(u8, target, entry[0]) and std.mem.endsWith(u8, target, "/state/m.room.power_levels")) return TestServer.replyJson(w, "200 OK", entry[1]);
    };
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/missing")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/limited") or std.mem.startsWith(u8, target, "/levels-limited")) {
        const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}";
        try w.print("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        return true;
    }
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/array")) return TestServer.replyJson(w, "200 OK", "[]");
    if (std.mem.startsWith(u8, target, "/wrong-type")) return TestServer.replyJson(w, "200 OK", "{\"room_id\":[33],\"filter_id\":7,\"event_id\":[1],\"replacement_room\":[33],\"chunk\":7}");
    if (std.mem.startsWith(u8, target, "/wrong-id")) return TestServer.replyJson(w, "200 OK", "{\"room_id\":\"#a:x\",\"filter_id\":\"{}\",\"event_id\":\"x\",\"replacement_room\":\"#a:x\",\"chunk\":{}}");
    if (std.mem.startsWith(u8, target, "/long")) return TestServer.replyJson(w, "200 OK", "{\"extra\":\"" ++ @as([200]u8, @splat('x')) ++ "\"}");
    if (std.mem.startsWith(u8, target, "/dupes")) return TestServer.replyJson(w, "200 OK", dupes_body);
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    return TestServer.replyJson(w, "200 OK", default_body);
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,
    session: matrix.auth.Session,

    fn init(self: *Fixture) !void {
        try self.server.start(std.testing.io, handle);
        errdefer self.server.deinit();
        self.client = .init(std.testing.allocator, std.testing.io);
        errdefer self.client.deinit();
        self.session = try self.newSession("", token);
    }

    fn deinit(self: *Fixture) void {
        self.session.deinit(std.testing.allocator);
        self.client.deinit();
        self.server.deinit();
    }

    fn newSession(self: *Fixture, prefix: []const u8, access_token: []const u8) !matrix.auth.Session {
        var buf: [128]u8 = undefined;
        return .init(std.testing.allocator, .{
            .base_url = try self.server.url(&buf, prefix),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice/b:example.org",
            .access_token = access_token,
        });
    }

    fn usePath(self: *Fixture, prefix: []const u8) !void {
        const session = try self.newSession(prefix, token);
        self.session.deinit(std.testing.allocator);
        self.session = session;
    }

    fn expectRequest(self: *Fixture, method: []const u8, target: []const u8, body: []const u8) !void {
        try std.testing.expectEqualStrings(method, self.server.lastMethod());
        try std.testing.expectEqualStrings(target, self.server.lastTarget());
        try std.testing.expectEqualStrings(body, self.server.lastBody());
    }
};

/// Every endpoint, with its smallest valid request.
const Call = enum {
    create,
    join,
    leave,
    invite,
    typing,
    receipt,
    read_markers,
    filter,
    knock,
    kick,
    ban,
    unban,
    members,
    get_state,
    put_state,
    add_child,
    remove_child,
    redact,
    get_account_data,
    set_account_data,
    get_room_account_data,
    set_room_account_data,
    upgrade,

    /// Returns null on success.
    fn run(call: Call, fixture: *Fixture, session: matrix.auth.Session, allocator: std.mem.Allocator, options: rooms.Options) rooms.Error!?rooms.Failure {
        const http = &fixture.client;
        return switch (call) {
            .create => failure(allocator, try rooms.create(http, allocator, &session, .{}, options)),
            .join => failure(allocator, try rooms.join(http, allocator, &session, .{ .room = room_id }, options)),
            .leave => failure(allocator, try rooms.leave(http, allocator, &session, room_id, null, options)),
            .invite => failure(allocator, try rooms.invite(http, allocator, &session, .{ .room_id = room_id, .user_id = "@b:x" }, options)),
            .typing => failure(allocator, try rooms.setTyping(http, allocator, &session, .{ .room_id = room_id, .typing = false }, options)),
            .receipt => failure(allocator, try rooms.sendReceipt(http, allocator, &session, .{ .room_id = room_id, .event_id = "$e" }, options)),
            .read_markers => failure(allocator, try rooms.setReadMarkers(http, allocator, &session, .{ .room_id = room_id, .fully_read = "$e" }, options)),
            .filter => failure(allocator, try rooms.uploadFilter(http, allocator, &session, "{}", options)),
            .knock => failure(allocator, try rooms.knock(http, allocator, &session, .{ .room = room_id }, options)),
            .kick => failure(allocator, try rooms.kick(http, allocator, &session, .{ .room_id = room_id, .user_id = "@b:x" }, options)),
            .ban => failure(allocator, try rooms.ban(http, allocator, &session, .{ .room_id = room_id, .user_id = "@b:x" }, options)),
            .unban => failure(allocator, try rooms.unban(http, allocator, &session, .{ .room_id = room_id, .user_id = "@b:x" }, options)),
            .members => failure(allocator, try rooms.members(http, allocator, &session, .{ .room_id = room_id }, options)),
            .get_state => failure(allocator, try rooms.getState(http, allocator, &session, .{ .room_id = room_id, .event_type = "m.room.topic" }, options)),
            .put_state => failure(allocator, try rooms.putState(http, allocator, &session, .{ .room_id = room_id, .event_type = "m.room.topic", .content = "{}" }, options)),
            .add_child => failure(allocator, try spaces.addChild(http, allocator, &session, .{ .space_id = room_id, .room_id = "!c", .via = &.{"x"}, .order = "a", .suggested = true }, options)),
            .remove_child => failure(allocator, try spaces.removeChild(http, allocator, &session, .{ .space_id = room_id, .room_id = "!c" }, options)),
            .redact => failure(allocator, try rooms.redact(http, allocator, &session, .{ .room_id = room_id, .event_id = "$e", .transaction_id = "t" }, options)),
            .get_account_data => failure(allocator, try account_data.get(http, allocator, &session, "m.direct", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout })),
            .set_account_data => failure(allocator, try account_data.set(http, allocator, &session, "m.direct", "{}", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout })),
            .get_room_account_data => failure(allocator, try account_data.getRoom(http, allocator, &session, room_id, "m.tag", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout })),
            .set_room_account_data => failure(allocator, try account_data.setRoom(http, allocator, &session, room_id, "m.tag", "{}", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout })),
            .upgrade => failure(allocator, try rooms.upgrade(http, allocator, &session, .{ .room_id = room_id, .new_version = "12" }, options)),
        };
    }

    fn failure(allocator: std.mem.Allocator, result: anytype) ?rooms.Failure {
        var outcome = result;
        if (outcome == .failed) return outcome.failed;
        outcome.deinit(allocator);
        return null;
    }
};

test "create sends only the chosen options and returns the room ID" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var empty = try rooms.create(&fixture.client, allocator, &fixture.session, .{}, .{});
    defer empty.deinit(allocator);
    try std.testing.expectEqualStrings("!new:example.org", empty.room_id);
    try fixture.expectRequest("POST", api ++ "createRoom", "{}");

    try fixture.usePath("/base");
    var full = try rooms.create(&fixture.client, allocator, &fixture.session, .{
        .name = "A \"room\"",
        .topic = "t\n",
        .room_alias_name = "caf\u{e9}",
        .preset = .trusted_private_chat,
        .visibility = .public,
        .is_direct = true,
        .invite = &.{ "@bob:example.org", "@Carol:example.org" },
        .initial_state = &.{ rooms.encryption_state, " {\"type\":\"x\",\"content\":{\"n\":1.0}}" },
    }, .{});
    defer full.deinit(allocator);
    try std.testing.expectEqualStrings("!new:example.org", full.room_id);
    try fixture.expectRequest("POST", "/base" ++ api ++ "createRoom", "{\"name\":\"A \\\"room\\\"\",\"topic\":\"t\\n\",\"room_alias_name\":\"caf\u{e9}\"," ++
        "\"preset\":\"trusted_private_chat\",\"visibility\":\"public\",\"is_direct\":true,\"invite\":[\"@bob:example.org\",\"@Carol:example.org\"]," ++
        "\"initial_state\":[{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}, {\"type\":\"x\",\"content\":{\"n\":1.0}}]}");
}

test "join, leave and invite encode their identifiers" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    var by_id = try rooms.join(http, allocator, &fixture.session, .{ .room = room_id }, .{});
    defer by_id.deinit(allocator);
    try std.testing.expectEqualStrings("!new:example.org", by_id.room_id);
    try fixture.expectRequest("POST", api ++ "join/%21r%2Fa%3Aexample.org", "{}");
    var by_alias = try rooms.join(http, allocator, &fixture.session, .{
        .room = "#a b:example.org",
        .via = &.{ "one.example", "[::1]:8448" },
        .reason = "hi \"there\"",
    }, .{});
    defer by_alias.deinit(allocator);
    try fixture.expectRequest("POST", api ++ "join/%23a%20b%3Aexample.org?via=one.example&via=%5B%3A%3A1%5D%3A8448", "{\"reason\":\"hi \\\"there\\\"\"}");

    var left = try rooms.leave(http, allocator, &fixture.session, room_id, null, .{});
    defer left.deinit(allocator);
    try std.testing.expect(left == .done);
    try fixture.expectRequest("POST", room_path ++ "/leave", "{}");
    var reasoned = try rooms.leave(http, allocator, &fixture.session, room_id, "bye", .{});
    defer reasoned.deinit(allocator);
    try fixture.expectRequest("POST", room_path ++ "/leave", "{\"reason\":\"bye\"}");

    var invited = try rooms.invite(http, allocator, &fixture.session, .{ .room_id = room_id, .user_id = "@Bob:example.org", .reason = "r" }, .{});
    defer invited.deinit(allocator);
    try std.testing.expect(invited == .done);
    try fixture.expectRequest("POST", room_path ++ "/invite", "{\"user_id\":\"@Bob:example.org\",\"reason\":\"r\"}");
}

test "typing, receipts and read markers match the specification" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    const typing_path = room_path ++ "/typing/%40alice%2Fb%3Aexample.org";
    for ([_]rooms.Typing{
        .{ .room_id = room_id, .typing = true, .timeout_ms = 5_000 },
        .{ .room_id = room_id, .typing = true },
        .{ .room_id = room_id, .typing = false, .timeout_ms = 30_000 },
    }, [_][]const u8{ "{\"typing\":true,\"timeout\":5000}", "{\"typing\":true,\"timeout\":30000}", "{\"typing\":false}" }) |typing, body| {
        var outcome = try rooms.setTyping(http, allocator, &fixture.session, typing, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .done);
        try fixture.expectRequest("PUT", typing_path, body);
    }

    for ([_]rooms.Receipt{
        .{ .room_id = room_id, .event_id = "$e/1:example.org" },
        .{ .room_id = room_id, .event_id = "$e", .kind = .read_private, .thread_id = "main" },
        .{ .room_id = room_id, .event_id = "$e", .thread_id = "$root" },
    }, [_][]const u8{ "/receipt/m.read/%24e%2F1%3Aexample.org", "/receipt/m.read.private/%24e", "/receipt/m.read/%24e" }, [_][]const u8{
        "{}", "{\"thread_id\":\"main\"}", "{\"thread_id\":\"$root\"}",
    }) |receipt, suffix, body| {
        var outcome = try rooms.sendReceipt(http, allocator, &fixture.session, receipt, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .done);
        const target = try std.mem.concat(allocator, u8, &.{ room_path, suffix });
        defer allocator.free(target);
        try fixture.expectRequest("POST", target, body);
    }

    for ([_]rooms.ReadMarkers{
        .{ .room_id = room_id, .fully_read = "$a" },
        .{ .room_id = room_id, .fully_read = "$a", .read = "$b", .read_private = "$c" },
    }, [_][]const u8{ "{\"m.fully_read\":\"$a\"}", "{\"m.fully_read\":\"$a\",\"m.read\":\"$b\",\"m.read.private\":\"$c\"}" }) |markers, body| {
        var outcome = try rooms.setReadMarkers(http, allocator, &fixture.session, markers, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .done);
        try fixture.expectRequest("POST", room_path ++ "/read_markers", body);
    }
}

test "uploadFilter sends the filter unchanged and returns its ID" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const filter = "{ \"room\": {\"timeline\":{\"limit\":1}} }";
    var outcome = try rooms.uploadFilter(&fixture.client, allocator, &fixture.session, filter, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("66 6", outcome.filter_id);
    try fixture.expectRequest("POST", api ++ "user/%40alice%2Fb%3Aexample.org/filter", filter);
}

test "create sends the version, creation content and power level override unchanged" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var space = try rooms.create(&fixture.client, allocator, &fixture.session, .{
        .room_version = "11",
        .creation_content = rooms.space_creation_content,
        .power_level_content_override = " {\"events_default\":100,\"users\":{}}",
    }, .{});
    defer space.deinit(allocator);
    try std.testing.expectEqualStrings("!new:example.org", space.room_id);
    try fixture.expectRequest("POST", api ++ "createRoom", "{\"room_version\":\"11\",\"creation_content\":{\"type\":\"m.space\"}," ++
        "\"power_level_content_override\": {\"events_default\":100,\"users\":{}}}");
}

test "knock encodes the room and via servers" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var by_id = try rooms.knock(&fixture.client, allocator, &fixture.session, .{ .room = room_id }, .{});
    defer by_id.deinit(allocator);
    try std.testing.expectEqualStrings("!new:example.org", by_id.room_id);
    try fixture.expectRequest("POST", api ++ "knock/%21r%2Fa%3Aexample.org", "{}");
    var by_alias = try rooms.knock(&fixture.client, allocator, &fixture.session, .{
        .room = "#a b:example.org",
        .via = &.{ "one.example", "[::1]:8448" },
        .reason = "let me \"in\"",
    }, .{});
    defer by_alias.deinit(allocator);
    try fixture.expectRequest("POST", api ++ "knock/%23a%20b%3Aexample.org?via=one.example&via=%5B%3A%3A1%5D%3A8448", "{\"reason\":\"let me \\\"in\\\"\"}");
}

test "kick, ban and unban send the user and optional reason" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    inline for (.{ .{ rooms.kick, "/kick" }, .{ rooms.ban, "/ban" }, .{ rooms.unban, "/unban" } }) |action| {
        var plain = try action[0](http, allocator, &fixture.session, .{ .room_id = room_id, .user_id = "@b:x" }, .{});
        defer plain.deinit(allocator);
        try std.testing.expect(plain == .done);
        try fixture.expectRequest("POST", room_path ++ action[1], "{\"user_id\":\"@b:x\"}");
        var reasoned = try action[0](http, allocator, &fixture.session, .{ .room_id = room_id, .user_id = "@Bob/c:example.org", .reason = "spam \"x\"" }, .{});
        defer reasoned.deinit(allocator);
        try std.testing.expect(reasoned == .done);
        try fixture.expectRequest("POST", room_path ++ action[1], "{\"user_id\":\"@Bob/c:example.org\",\"reason\":\"spam \\\"x\\\"\"}");
    }
}

test "members sends only the chosen filters and keeps the events undecoded" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    var all = try rooms.members(http, allocator, &fixture.session, .{ .room_id = room_id }, .{});
    defer all.deinit(allocator);
    try std.testing.expectEqual(1, all.members.events().len);
    try std.testing.expectEqualStrings("{\"type\":\"m.room.member\",\"state_key\":\"@b:x\"}", all.members.events()[0].bytes);
    try fixture.expectRequest("GET", room_path ++ "/members", "");

    var filtered = try rooms.members(http, allocator, &fixture.session, .{ .room_id = room_id, .at = "t1 2", .membership = .join }, .{});
    defer filtered.deinit(allocator);
    try fixture.expectRequest("GET", room_path ++ "/members?at=t1%202&membership=join", "");
    var excluded = try rooms.members(http, allocator, &fixture.session, .{ .room_id = room_id, .membership = .knock, .not_membership = .ban }, .{});
    defer excluded.deinit(allocator);
    try fixture.expectRequest("GET", room_path ++ "/members?membership=knock&not_membership=ban", "");
    var left = try rooms.members(http, allocator, &fixture.session, .{ .room_id = room_id, .not_membership = .leave }, .{});
    defer left.deinit(allocator);
    try fixture.expectRequest("GET", room_path ++ "/members?not_membership=leave", "");
}

test "members keeps a member with duplicate keys apart from its siblings" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/dupes");

    var listed = try rooms.members(&fixture.client, allocator, &fixture.session, .{ .room_id = room_id }, .{});
    defer listed.deinit(allocator);
    try std.testing.expectEqual(2, listed.members.events().len);
    try std.testing.expectEqualStrings("{\"type\":\"m.room.member\",\"state_key\":\"@b:x\"}", listed.members.events()[1].bytes);
}

test "state is read and written under an encoded type and state key" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    var topic = try rooms.getState(http, allocator, &fixture.session, .{ .room_id = room_id, .event_type = "m.room.topic" }, .{});
    defer topic.deinit(allocator);
    try std.testing.expectEqualStrings(default_body, topic.content);
    try fixture.expectRequest("GET", room_path ++ "/state/m.room.topic", "");
    var child = try rooms.getState(http, allocator, &fixture.session, .{ .room_id = room_id, .event_type = "m.space.child", .state_key = "!c/d:x" }, .{});
    defer child.deinit(allocator);
    try fixture.expectRequest("GET", room_path ++ "/state/m.space.child/%21c%2Fd%3Ax", "");

    var set_topic = try rooms.putState(http, allocator, &fixture.session, .{ .room_id = room_id, .event_type = "m.room.topic", .content = "{\"topic\":\"t\"}" }, .{});
    defer set_topic.deinit(allocator);
    try std.testing.expectEqualStrings("$new:example.org", set_topic.sent.event_id);
    try fixture.expectRequest("PUT", room_path ++ "/state/m.room.topic", "{\"topic\":\"t\"}");
    var set_child = try rooms.putState(http, allocator, &fixture.session, .{
        .room_id = room_id,
        .event_type = "m.space.child",
        .state_key = "!c:x",
        .content = " {\"via\":[\"x\"],\"order\":1.0}",
    }, .{});
    defer set_child.deinit(allocator);
    try std.testing.expectEqualStrings("$new:example.org", set_child.sent.event_id);
    try fixture.expectRequest("PUT", room_path ++ "/state/m.space.child/%21c%3Ax", " {\"via\":[\"x\"],\"order\":1.0}");
}

test "a Space child is added with its servers and removed with an empty object" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const child_path = room_path ++ "/state/m.space.child/%21c%2Fd%3Ax";

    var added = try spaces.addChild(http, allocator, &fixture.session, .{ .space_id = room_id, .room_id = "!c/d:x", .via = &.{ "x", "[::1]:8448" } }, .{});
    defer added.deinit(allocator);
    try std.testing.expectEqualStrings("$new:example.org", added.sent.event_id);
    try fixture.expectRequest("PUT", child_path, "{\"via\":[\"x\",\"[::1]:8448\"]}");

    var ordered = try spaces.addChild(http, allocator, &fixture.session, .{ .space_id = room_id, .room_id = "!hash", .via = &.{"x"}, .order = " \"~", .suggested = true }, .{});
    defer ordered.deinit(allocator);
    try fixture.expectRequest("PUT", room_path ++ "/state/m.space.child/%21hash", "{\"via\":[\"x\"],\"order\":\" \\\"~\",\"suggested\":true}");

    var removed = try spaces.removeChild(http, allocator, &fixture.session, .{ .space_id = room_id, .room_id = "!c/d:x" }, .{});
    defer removed.deinit(allocator);
    try std.testing.expectEqualStrings("$new:example.org", removed.sent.event_id);
    try fixture.expectRequest("PUT", child_path, "{}");
    try std.testing.expectEqual(3, fixture.server.requests.load(.acquire));
}

test "invalid Space children are refused before connecting" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    for ([_]spaces.AddChildRequest{
        .{ .space_id = "#a:x", .room_id = "!c", .via = &.{"x"} },
        .{ .space_id = room_id, .room_id = "#c:x", .via = &.{"x"} },
        .{ .space_id = room_id, .room_id = "", .via = &.{"x"} },
        .{ .space_id = room_id, .room_id = "!c", .via = &.{} },
        .{ .space_id = room_id, .room_id = "!c", .via = &.{ "x", "not a server" } },
        .{ .space_id = room_id, .room_id = "!c", .via = &.{"x"}, .order = "" },
        .{ .space_id = room_id, .room_id = "!c", .via = &.{"x"}, .order = "\x1f" },
        .{ .space_id = room_id, .room_id = "!c", .via = &.{"x"}, .order = "\x7f" },
        .{ .space_id = room_id, .room_id = "!c", .via = &.{"x"}, .order = &@as([51]u8, @splat('a')) },
    }) |invalid| try expectRefused(allocator, spaces.addChild(http, allocator, &fixture.session, invalid, .{}));
    for ([_]spaces.RemoveChildRequest{
        .{ .space_id = "#a:x", .room_id = "!c" },
        .{ .space_id = room_id, .room_id = "" },
        .{ .space_id = room_id, .room_id = "#c:x" },
    }) |invalid| try expectRefused(allocator, spaces.removeChild(http, allocator, &fixture.session, invalid, .{}));
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

fn createEvent(comptime version: []const u8, comptime extra: []const u8) []const u8 {
    return fixtures.event("m.room.create", "", "@owner:x", "1", "{\"room_version\":\"" ++ version ++ "\"" ++ extra ++ "}");
}

fn storeWith(comptime section: []const u8, comptime events: []const []const u8) !SyncStore {
    var store: SyncStore = .init(std.testing.allocator);
    errdefer store.deinit();
    try batches.step(&store, null, comptime fixtures.batch("s1", section, &.{fixtures.room(room_id, events)}));
    return store;
}

const levels_path = room_path ++ "/state/m.room.power_levels";

test "setUserLevel changes one user and keeps everything else" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const Case = struct { version: []const u8, path: []const u8, user: []const u8, level: i64, body: []const u8 };
    var requests: usize = 0;
    inline for (comptime [_]Case{
        .{ .version = "12", .path = "/levels", .user = "@b:x", .level = 50, .body = "{\"ban\":50,\"org.x\":{\"big\":12345678901234567890,\"list\":[1.50,null,{\"k\":\"é\"}]},\"users\":{\"@admin:x\":100,\"@b:x\":50},\"events\":{\"m.room.name\":50,\"org.x.event\":75},\"notifications\":{\"room\":20,\"org.x\":3},\"users_default\":0}" },
        .{ .version = "11", .path = "/levels-empty", .user = "@new/é:x", .level = -9007199254740991, .body = "{\"ban\":60,\"users\":{\"@new/é:x\":-9007199254740991}}" },
        // Creators have no special level before version 12, whatever `additional_creators` says.
        .{ .version = "11", .path = "/levels-empty", .user = "@owner:x", .level = 9007199254740991, .body = "{\"ban\":60,\"users\":{\"@owner:x\":9007199254740991}}" },
        .{ .version = "11", .path = "/levels-empty", .user = "@second:x", .level = 1, .body = "{\"ban\":60,\"users\":{\"@second:x\":1}}" },
        .{ .version = "1", .path = "/levels-legacy", .user = "@b:x", .level = 8, .body = "{\"users\":{\"@admin:x\":\" +100 \",\"@b:x\":8},\"ban\":50.0}" },
    }) |case| {
        var store = try storeWith("join", &.{createEvent(case.version, ",\"creator\":\"@owner:x\",\"additional_creators\":[\"@second:x\"]")});
        defer store.deinit();
        try fixture.usePath(case.path);
        var outcome = try rooms.setUserLevel(&fixture.client, allocator, &fixture.session, &store, .{ .room_id = room_id, .user_id = case.user, .level = case.level }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("$new:example.org", outcome.sent.event_id);
        try fixture.expectRequest("PUT", case.path ++ levels_path, case.body);
        requests += 2;
        try std.testing.expectEqual(requests, fixture.server.requests.load(.acquire));
    }
}

test "setUserLevel refuses creators, unproven creators and invalid input before connecting" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const Tag = std.meta.Tag(rooms.UserLevelOutcome);
    const Case = struct { section: []const u8 = "join", events: []const []const u8, user: []const u8 = "@b:x", expected: Tag };
    inline for (comptime [_]Case{
        .{ .events = &.{createEvent("12", "")}, .user = "@owner:x", .expected = .creator },
        .{ .events = &.{createEvent("12", ",\"additional_creators\":[\"@other:x\",\"@b:x\"]")}, .expected = .creator },
        .{ .events = &.{createEvent("12", ",\"additional_creators\":\"@b:x\"")}, .expected = .unknown_creators },
        .{ .events = &.{createEvent("org.example.next", "")}, .expected = .unknown_creators },
        .{ .events = &.{fixtures.event("m.room.topic", "", "@owner:x", "1", "{}")}, .expected = .unknown_creators },
        .{ .events = &.{"{\"type\":\"m.room.create\",\"state_key\":\"\",\"content\":{\"room_version\":\"12\"}}"}, .expected = .unknown_creators },
        .{ .section = "leave", .events = &.{createEvent("12", "")}, .expected = .unknown_creators },
    }) |case| {
        var store = try storeWith(case.section, case.events);
        defer store.deinit();
        var outcome = try rooms.setUserLevel(http, allocator, &fixture.session, &store, .{ .room_id = room_id, .user_id = case.user, .level = 50 }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome));
    }

    var store = try storeWith("join", &.{createEvent("12", "")});
    defer store.deinit();
    var unknown = try rooms.setUserLevel(http, allocator, &fixture.session, &store, .{ .room_id = "!unknown", .user_id = "@b:x", .level = 50 }, .{});
    defer unknown.deinit(allocator);
    try std.testing.expect(unknown == .unknown_creators);
    for ([_]rooms.UserLevelRequest{
        .{ .room_id = "#a:x", .user_id = "@b:x", .level = 50 },
        .{ .room_id = room_id, .user_id = "b", .level = 50 },
        .{ .room_id = room_id, .user_id = "@\xff:x", .level = 50 },
        .{ .room_id = room_id, .user_id = "@b:x", .level = 9007199254740992 },
        .{ .room_id = room_id, .user_id = "@b:x", .level = std.math.minInt(i64) },
    }) |invalid| try expectRefused(allocator, rooms.setUserLevel(http, allocator, &fixture.session, &store, invalid, .{}));
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "setUserLevel tells a failed read from a failed write and retries neither" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var store = try storeWith("join", &.{createEvent("12", "")});
    defer store.deinit();
    const Case = struct { path: []const u8, requests: usize = 1, outcome: std.meta.Tag(rooms.UserLevelOutcome) = .read_failed, reason: std.meta.Tag(rooms.Failure) };
    var requests: usize = 0;
    for ([_]Case{
        .{ .path = "/missing", .reason = .matrix_error },
        .{ .path = "/limited", .reason = .matrix_error },
        .{ .path = "/drop", .reason = .transport },
        .{ .path = "/array", .reason = .invalid_response },
        .{ .path = "/levels-array", .reason = .invalid_response },
        // Version 12 does not accept a level written as a string.
        .{ .path = "/levels-text", .reason = .invalid_response },
        .{ .path = "/levels-limited", .requests = 2, .outcome = .failed, .reason = .matrix_error },
    }) |case| {
        try fixture.usePath(case.path);
        var outcome = try rooms.setUserLevel(&fixture.client, allocator, &fixture.session, &store, .{ .room_id = room_id, .user_id = "@b:x", .level = 50 }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.outcome, std.meta.activeTag(outcome));
        const reason = switch (outcome) {
            .read_failed, .failed => |reason| reason,
            else => unreachable,
        };
        try std.testing.expectEqual(case.reason, std.meta.activeTag(reason));
        if (std.mem.endsWith(u8, case.path, "limited")) try std.testing.expectEqualStrings("0", reason.matrix_error.retry_after.?);
        requests += case.requests;
        try std.testing.expectEqual(requests, fixture.server.requests.load(.acquire));
    }
}

test "setUserLevel cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var store = try storeWith("join", &.{createEvent("12", ",\"additional_creators\":[\"@second:x\"]")});
    defer store.deinit();
    for ([_][]const u8{ "/levels", "/levels-empty", "/levels-array", "/levels-limited", "/limited" }) |path| {
        try fixture.usePath(path);
        try oom.sweep(struct {
            fn run(allocator: std.mem.Allocator, target: *Fixture, rooms_store: *const SyncStore) !void {
                var outcome = try rooms.setUserLevel(&target.client, allocator, &target.session, rooms_store, .{ .room_id = room_id, .user_id = "@b:x", .level = 50 }, .{});
                outcome.deinit(allocator);
            }
        }.run, .{ &fixture, &store });
    }
}

test "redact puts an encoded path and an optional reason" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const path = room_path ++ "/redact/%24e%2Fv%3Ax/txn%201%2F%3F%23";
    var request: rooms.RedactRequest = .{ .room_id = room_id, .event_id = "$e/v:x", .transaction_id = "txn 1/?#" };

    var plain = try rooms.redact(http, allocator, &fixture.session, request, .{});
    defer plain.deinit(allocator);
    try std.testing.expectEqualStrings("$new:example.org", plain.sent.event_id);
    try fixture.expectRequest("PUT", path, "{}");

    request.reason = "a \"b\"";
    var reasoned = try rooms.redact(http, allocator, &fixture.session, request, .{});
    defer reasoned.deinit(allocator);
    try std.testing.expectEqualStrings("$new:example.org", reasoned.sent.event_id);
    try fixture.expectRequest("PUT", path, "{\"reason\":\"a \\\"b\\\"\"}");
}

test "account data is read and written for the session's user" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const path = api ++ "user/%40alice%2Fb%3Aexample.org/account_data/m.a%2Fb";

    var stored = try account_data.set(http, allocator, &fixture.session, "m.a/b", " {\"n\":1.0}", .{});
    defer stored.deinit(allocator);
    try std.testing.expect(stored == .done);
    try fixture.expectRequest("PUT", path, " {\"n\":1.0}");
    var loaded = try account_data.get(http, allocator, &fixture.session, "m.a/b", .{});
    defer loaded.deinit(allocator);
    try std.testing.expectEqualStrings(default_body, loaded.content);
    try fixture.expectRequest("GET", path, "");
    try fixture.usePath("/missing");
    var missing = try account_data.get(http, allocator, &fixture.session, "m.a/b", .{});
    defer missing.deinit(allocator);
    try std.testing.expect(missing == .not_found);

    const requests = fixture.server.accepted.load(.acquire);
    for ([_][2][]const u8{ .{ "", "{}" }, .{ "..", "{}" }, .{ "a\x00", "{}" }, .{ "\xff", "{}" }, .{ "t", "" }, .{ "t", "[]" }, .{ "t", "{} {}" } }) |bad| {
        var outcome = try account_data.set(http, allocator, &fixture.session, bad[0], bad[1], .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    for ([_][]const u8{ "", ".", "a\x00" }) |bad| {
        var outcome = try account_data.get(http, allocator, &fixture.session, bad, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    try std.testing.expectEqual(requests, fixture.server.accepted.load(.acquire));
}

test "room account data is read and written for the session's user" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const path = api ++ "user/%40alice%2Fb%3Aexample.org/rooms/%21r%2Fa%3Aexample.org/account_data/m.a%2Fb";

    var stored = try account_data.setRoom(http, allocator, &fixture.session, room_id, "m.a/b", " {\"n\":1.0}", .{});
    defer stored.deinit(allocator);
    try std.testing.expect(stored == .done);
    try fixture.expectRequest("PUT", path, " {\"n\":1.0}");
    var loaded = try account_data.getRoom(http, allocator, &fixture.session, room_id, "m.a/b", .{});
    defer loaded.deinit(allocator);
    try std.testing.expectEqualStrings(default_body, loaded.content);
    try fixture.expectRequest("GET", path, "");
    try fixture.usePath("/missing");
    var missing = try account_data.getRoom(http, allocator, &fixture.session, room_id, "m.a/b", .{});
    defer missing.deinit(allocator);
    try std.testing.expect(missing == .not_found);

    const requests = fixture.server.accepted.load(.acquire);
    for ([_][3][]const u8{
        .{ "", "t", "{}" },
        .{ "#a:x", "t", "{}" },
        .{ "!a\x00", "t", "{}" },
        .{ room_id, "", "{}" },
        .{ room_id, ".", "{}" },
        .{ room_id, "..", "{}" },
        .{ room_id, "a\x00", "{}" },
        .{ room_id, "\xff", "{}" },
    }) |bad| {
        try expectRefused(allocator, account_data.setRoom(http, allocator, &fixture.session, bad[0], bad[1], bad[2], .{}));
        try expectRefused(allocator, account_data.getRoom(http, allocator, &fixture.session, bad[0], bad[1], .{}));
    }
    for ([_][]const u8{ "", "[]", "{", "{} {}" }) |bad|
        try expectRefused(allocator, account_data.setRoom(http, allocator, &fixture.session, room_id, "t", bad, .{}));
    var foreign = fixture.session;
    var user_id = "alice".*;
    foreign.user_id = &user_id;
    try expectRefused(allocator, account_data.setRoom(http, allocator, &foreign, room_id, "t", "{}", .{}));
    try expectRefused(allocator, account_data.getRoom(http, allocator, &foreign, room_id, "t", .{}));
    try std.testing.expectEqual(requests, fixture.server.accepted.load(.acquire));
}

test "upgrade sends the new version and returns the replacement room" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    var outcome = try rooms.upgrade(http, allocator, &fixture.session, .{ .room_id = room_id, .new_version = "org.\"x\"" }, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("!next", outcome.upgraded.replacement_room);
    try fixture.expectRequest("POST", room_path ++ "/upgrade", "{\"new_version\":\"org.\\\"x\\\"\"}");

    const requests = fixture.server.accepted.load(.acquire);
    for ([_]rooms.UpgradeRequest{
        .{ .room_id = "", .new_version = "12" },
        .{ .room_id = "#a:x", .new_version = "12" },
        .{ .room_id = room_id, .new_version = "" },
        .{ .room_id = room_id, .new_version = "1\x00" },
        .{ .room_id = room_id, .new_version = "\xff" },
    }) |bad| try expectRefused(allocator, rooms.upgrade(http, allocator, &fixture.session, bad, .{}));
    try std.testing.expectEqual(requests, fixture.server.accepted.load(.acquire));
}

test "every endpoint classifies failures after one attempt" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const Case = struct { path: []const u8, options: rooms.Options = .{}, expected: std.meta.Tag(rooms.Failure), status: u16 = 0 };
    var requests: usize = 0;
    for (std.enums.values(Call)) |call| {
        for ([_]Case{
            .{ .path = "/forbidden", .expected = .matrix_error, .status = 403 },
            .{ .path = "/missing", .expected = .matrix_error, .status = 404 },
            .{ .path = "/limited", .expected = .matrix_error, .status = 429 },
            .{ .path = "/gateway", .expected = .http_status, .status = 502 },
            .{ .path = "/redirect", .expected = .http_status, .status = 307 },
            .{ .path = "/array", .expected = .invalid_response },
            .{ .path = "/drop", .expected = .transport },
            .{ .path = "/long", .options = .{ .max_body_bytes = 100 }, .expected = .response_too_large },
        }) |case| {
            // Not a failure there.
            if ((call == .get_account_data or call == .get_room_account_data) and std.mem.eql(u8, case.path, "/missing")) continue;
            try fixture.usePath(case.path);
            var reason = (try call.run(&fixture, fixture.session, allocator, case.options)).?;
            defer reason.deinit();
            try std.testing.expectEqual(case.expected, std.meta.activeTag(reason));
            switch (reason) {
                .matrix_error => |err| {
                    try std.testing.expectEqual(case.status, err.value.status);
                    if (case.status == 429) try std.testing.expectEqualStrings("0", err.retry_after.?);
                },
                .http_status => |status| try std.testing.expectEqual(case.status, status.status),
                else => {},
            }
            requests += 1;
            try std.testing.expectEqual(requests, fixture.server.requests.load(.acquire));
        }

        var revoked = try fixture.newSession("", "revoked");
        defer revoked.deinit(allocator);
        var reason = (try call.run(&fixture, revoked, allocator, .{})).?;
        defer reason.deinit();
        try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", reason.matrix_error.value.errcode);
        requests += 1;
    }
    for ([_]Call{ .create, .join, .knock, .filter, .members, .put_state, .add_child, .remove_child, .redact, .upgrade }) |call| for ([_][]const u8{ "/wrong-type", "/wrong-id", "/long" }) |path| {
        try fixture.usePath(path);
        var reason = (try call.run(&fixture, fixture.session, allocator, .{})).?;
        defer reason.deinit();
        try std.testing.expect(reason == .invalid_response);
    };
}

fn expectRefused(allocator: std.mem.Allocator, result: anytype) !void {
    var outcome = try result;
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .failed and outcome.failed == .invalid_request);
}

test "invalid requests and sessions are refused before connecting" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const session = fixture.session;

    for ([_]rooms.CreateRequest{
        .{ .name = "\xff" },
        .{ .topic = "\xff" },
        .{ .room_alias_name = "" },
        .{ .room_alias_name = "a:example.org" },
        .{ .room_alias_name = "a\x00" },
        .{ .invite = &.{ "@b:x", "b" } },
        .{ .initial_state = &.{"[]"} },
        .{ .initial_state = &.{"{}],\"preset\":\"public_chat\",\"x\":[{}"} },
        .{ .room_version = "" },
        .{ .room_version = "\xff" },
        .{ .room_version = "123456789012345678901234567890123" },
        .{ .creation_content = "[]" },
        .{ .creation_content = "{" },
        .{ .creation_content = "{}],\"preset\":\"public_chat\",\"x\":[{}" },
        .{ .power_level_content_override = "1" },
        .{ .power_level_content_override = "{} {}" },
    }) |invalid| try expectRefused(allocator, rooms.create(http, allocator, &session, invalid, .{}));
    for ([_]rooms.JoinRequest{
        .{ .room = "" },
        .{ .room = "@a:example.org" },
        .{ .room = "#a" },
        .{ .room = room_id, .via = &.{"bad host"} },
        .{ .room = room_id, .reason = "\xff" },
    }) |invalid| try expectRefused(allocator, rooms.join(http, allocator, &session, invalid, .{}));
    for ([_]rooms.JoinRequest{
        .{ .room = "" },
        .{ .room = "@a:example.org" },
        .{ .room = "#a" },
        .{ .room = room_id, .via = &.{"bad host"} },
        .{ .room = room_id, .reason = "\xff" },
    }) |invalid| try expectRefused(allocator, rooms.knock(http, allocator, &session, invalid, .{}));
    for ([_]rooms.ModerationRequest{
        .{ .room_id = "", .user_id = "@b:x" },
        .{ .room_id = "#a:x", .user_id = "@b:x" },
        .{ .room_id = room_id, .user_id = "b" },
        .{ .room_id = room_id, .user_id = "@b:x", .reason = "\xff" },
    }) |invalid| {
        try expectRefused(allocator, rooms.kick(http, allocator, &session, invalid, .{}));
        try expectRefused(allocator, rooms.ban(http, allocator, &session, invalid, .{}));
        try expectRefused(allocator, rooms.unban(http, allocator, &session, invalid, .{}));
    }
    for ([_]rooms.MembersRequest{ .{ .room_id = "" }, .{ .room_id = room_id, .at = "" } }) |invalid|
        try expectRefused(allocator, rooms.members(http, allocator, &session, invalid, .{}));
    for ([_]rooms.StateRequest{
        .{ .room_id = "", .event_type = "m.room.topic" },
        .{ .room_id = room_id, .event_type = "" },
        .{ .room_id = room_id, .event_type = "\xff" },
        .{ .room_id = room_id, .event_type = "t", .state_key = "\xff" },
        .{ .room_id = room_id, .event_type = "." },
        .{ .room_id = room_id, .event_type = ".." },
        .{ .room_id = room_id, .event_type = "a\x00" },
        .{ .room_id = room_id, .event_type = "t", .state_key = "." },
        .{ .room_id = room_id, .event_type = "t", .state_key = ".." },
        .{ .room_id = room_id, .event_type = "t", .state_key = "a\x00" },
    }) |invalid| try expectRefused(allocator, rooms.getState(http, allocator, &session, invalid, .{}));
    for ([_]rooms.PutStateRequest{
        .{ .room_id = "", .event_type = "t", .content = "{}" },
        .{ .room_id = room_id, .event_type = "", .content = "{}" },
        .{ .room_id = room_id, .event_type = "t", .state_key = "\xff", .content = "{}" },
        .{ .room_id = room_id, .event_type = "t", .content = "" },
        .{ .room_id = room_id, .event_type = "t", .content = "[]" },
        .{ .room_id = room_id, .event_type = "t", .content = "{} {}" },
        .{ .room_id = room_id, .event_type = ".", .content = "{}" },
        .{ .room_id = room_id, .event_type = "..", .content = "{}" },
        .{ .room_id = room_id, .event_type = "a\x00", .content = "{}" },
        .{ .room_id = room_id, .event_type = "t", .state_key = ".", .content = "{}" },
        .{ .room_id = room_id, .event_type = "t", .state_key = "..", .content = "{}" },
        .{ .room_id = room_id, .event_type = "t", .state_key = "a\x00", .content = "{}" },
    }) |invalid| try expectRefused(allocator, rooms.putState(http, allocator, &session, invalid, .{}));
    for ([_]rooms.RedactRequest{
        .{ .room_id = "", .event_id = "$e", .transaction_id = "t" },
        .{ .room_id = room_id, .event_id = "", .transaction_id = "t" },
        .{ .room_id = room_id, .event_id = "e", .transaction_id = "t" },
        .{ .room_id = room_id, .event_id = "$e", .transaction_id = "" },
        .{ .room_id = room_id, .event_id = "$e", .transaction_id = "." },
        .{ .room_id = room_id, .event_id = "$e", .transaction_id = ".." },
        .{ .room_id = room_id, .event_id = "$e", .transaction_id = "a\x00" },
        .{ .room_id = room_id, .event_id = "$e", .transaction_id = "\xff" },
        .{ .room_id = room_id, .event_id = "$e", .transaction_id = "t", .reason = "\xff" },
    }) |invalid| try expectRefused(allocator, rooms.redact(http, allocator, &session, invalid, .{}));
    try expectRefused(allocator, rooms.leave(http, allocator, &session, "#a:x", null, .{}));
    try expectRefused(allocator, rooms.leave(http, allocator, &session, room_id, "\xff", .{}));
    try expectRefused(allocator, rooms.invite(http, allocator, &session, .{ .room_id = "r", .user_id = "@b:x" }, .{}));
    try expectRefused(allocator, rooms.invite(http, allocator, &session, .{ .room_id = room_id, .user_id = "b" }, .{}));
    try expectRefused(allocator, rooms.invite(http, allocator, &session, .{ .room_id = room_id, .user_id = "@b:x", .reason = "\xff" }, .{}));
    try expectRefused(allocator, rooms.setTyping(http, allocator, &session, .{ .room_id = "", .typing = true }, .{}));
    for ([_]rooms.Receipt{
        .{ .room_id = "", .event_id = "$e" },
        .{ .room_id = room_id, .event_id = "e" },
        .{ .room_id = room_id, .event_id = "$e", .thread_id = "" },
    }) |invalid| try expectRefused(allocator, rooms.sendReceipt(http, allocator, &session, invalid, .{}));
    for ([_]rooms.ReadMarkers{
        .{ .room_id = "", .fully_read = "$e" },
        .{ .room_id = room_id, .fully_read = "" },
        .{ .room_id = room_id, .fully_read = "$e", .read = "x" },
        .{ .room_id = room_id, .fully_read = "$e", .read_private = "x" },
    }) |invalid| try expectRefused(allocator, rooms.setReadMarkers(http, allocator, &session, invalid, .{}));
    for ([_][]const u8{ "", "[]", "{", "{} {}" }) |invalid| try expectRefused(allocator, rooms.uploadFilter(http, allocator, &session, invalid, .{}));

    for (std.enums.values(Call)) |call| {
        var copy = session;
        var base_url = "http://example.org".*;
        copy.base_url = &base_url;
        try std.testing.expect((try call.run(&fixture, copy, allocator, .{})).? == .insecure_base_url);
        copy.base_url = base_url[0..4];
        try std.testing.expect((try call.run(&fixture, copy, allocator, .{})).? == .invalid_base_url);
        copy = session;
        var bad_token = "a\r\nb".*;
        copy.access_token = &bad_token;
        try std.testing.expect((try call.run(&fixture, copy, allocator, .{})).? == .invalid_access_token);
    }
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "requests honor their deadline and cancellation" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/stall");
    for (std.enums.values(Call)) |call| {
        var reason = (try call.run(&fixture, fixture.session, allocator, .{
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } },
        })).?;
        defer reason.deinit();
        try std.testing.expectEqual(.timeout, reason.transport);
        try fixture.server.releaseStall();
    }

    var created = try std.testing.io.concurrent(rooms.create, .{ &fixture.client, allocator, &fixture.session, rooms.CreateRequest{}, rooms.Options{} });
    try fixture.server.expectCanceledAfterStall(&created, allocator);
    try fixture.server.releaseStall();
    var typing = try std.testing.io.concurrent(rooms.setTyping, .{ &fixture.client, allocator, &fixture.session, rooms.Typing{ .room_id = room_id, .typing = true }, rooms.Options{} });
    try fixture.server.expectCanceledAfterStall(&typing, allocator);
    try fixture.server.releaseStall();
    var listed = try std.testing.io.concurrent(rooms.members, .{ &fixture.client, allocator, &fixture.session, rooms.MembersRequest{ .room_id = room_id }, rooms.Options{} });
    try fixture.server.expectCanceledAfterStall(&listed, allocator);
    try fixture.server.releaseStall();
    var written = try std.testing.io.concurrent(rooms.putState, .{ &fixture.client, allocator, &fixture.session, rooms.PutStateRequest{ .room_id = room_id, .event_type = "t", .content = "{}" }, rooms.Options{} });
    try fixture.server.expectCanceledAfterStall(&written, allocator);
    try fixture.server.releaseStall();
    var redacted = try std.testing.io.concurrent(rooms.redact, .{ &fixture.client, allocator, &fixture.session, rooms.RedactRequest{ .room_id = room_id, .event_id = "$e", .transaction_id = "t" }, rooms.Options{} });
    try fixture.server.expectCanceledAfterStall(&redacted, allocator);
    try fixture.server.releaseStall();
}

test "requests clean up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/limited", "/gateway" }) |path| {
        try fixture.usePath(path);
        for (std.enums.values(Call)) |call| {
            try oom.sweep(struct {
                fn run(allocator: std.mem.Allocator, target: *Fixture, endpoint: Call) !void {
                    var reason = try endpoint.run(target, target.session, allocator, .{}) orelse return;
                    reason.deinit();
                }
            }.run, .{ &fixture, call });
        }
    }
    try fixture.usePath("");
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator, target: *Fixture) !void {
            var created = try rooms.create(&target.client, allocator, &target.session, .{
                .name = "n",
                .initial_state = &.{rooms.encryption_state},
                .room_version = "11",
                .creation_content = rooms.space_creation_content,
                .power_level_content_override = "{}",
            }, .{});
            created.deinit(allocator);
            var knocked = try rooms.knock(&target.client, allocator, &target.session, .{ .room = "#a:x", .via = &.{"x"}, .reason = "r" }, .{});
            knocked.deinit(allocator);
            var listed = try rooms.members(&target.client, allocator, &target.session, .{ .room_id = room_id, .at = "t", .membership = .join, .not_membership = .ban }, .{});
            listed.deinit(allocator);
            var read = try rooms.getState(&target.client, allocator, &target.session, .{ .room_id = room_id, .event_type = "t", .state_key = "k" }, .{});
            read.deinit(allocator);
            var written = try rooms.putState(&target.client, allocator, &target.session, .{ .room_id = room_id, .event_type = "t", .state_key = "k", .content = "{}" }, .{});
            written.deinit(allocator);
            var redacted = try rooms.redact(&target.client, allocator, &target.session, .{ .room_id = room_id, .event_id = "$e", .transaction_id = "t", .reason = "r" }, .{});
            redacted.deinit(allocator);
            var stored = try account_data.set(&target.client, allocator, &target.session, "t", "{}", .{});
            stored.deinit(allocator);
            var loaded = try account_data.get(&target.client, allocator, &target.session, "t", .{});
            loaded.deinit(allocator);
            var joined = try rooms.join(&target.client, allocator, &target.session, .{ .room = "#a:x", .via = &.{"x"}, .reason = "r" }, .{});
            joined.deinit(allocator);
        }
    }.run, .{&fixture});
}

test "members cleans up after every allocation failure with duplicate keys" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/dupes");
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator, target: *Fixture) !void {
            var listed = try rooms.members(&target.client, allocator, &target.session, .{ .room_id = room_id }, .{});
            listed.deinit(allocator);
        }
    }.run, .{&fixture});
}
