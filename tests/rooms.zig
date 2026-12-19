const std = @import("std");
const matrix = @import("matrix");
const rooms = matrix.rooms;
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");

const token = "synthetic_tok_access";
const api = "/_matrix/client/v3/";
const room_id = "!r/a:example.org";
const room_path = api ++ "rooms/%21r%2Fa%3Aexample.org";

/// The first path segment selects a failure.
fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
    if (!std.mem.eql(u8, state.lastHeader("content-type") orelse "", "application/json")) return error.UnexpectedContentType;
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/missing")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/limited")) {
        const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}";
        try w.print("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        return true;
    }
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/array")) return TestServer.replyJson(w, "200 OK", "[]");
    if (std.mem.startsWith(u8, target, "/wrong-type")) return TestServer.replyJson(w, "200 OK", "{\"room_id\":[33],\"filter_id\":7}");
    if (std.mem.startsWith(u8, target, "/wrong-id")) return TestServer.replyJson(w, "200 OK", "{\"room_id\":\"#a:x\",\"filter_id\":\"{}\"}");
    if (std.mem.startsWith(u8, target, "/long")) return TestServer.replyJson(w, "200 OK", "{\"extra\":\"" ++ @as([200]u8, @splat('x')) ++ "\"}");
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    return TestServer.replyJson(w, "200 OK", "{\"room_id\":\"!new:example.org\",\"filter_id\":\"66 6\"}");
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

    /// Returns null on success.
    fn run(call: Call, fixture: *Fixture, session: matrix.auth.Session, allocator: std.mem.Allocator, options: rooms.Options) rooms.Error!?rooms.Failure {
        const http = &fixture.client;
        return switch (call) {
            .create => failure(allocator, try rooms.create(http, allocator, session, .{}, options)),
            .join => failure(allocator, try rooms.join(http, allocator, session, .{ .room = room_id }, options)),
            .leave => failure(allocator, try rooms.leave(http, allocator, session, room_id, null, options)),
            .invite => failure(allocator, try rooms.invite(http, allocator, session, .{ .room_id = room_id, .user_id = "@b:x" }, options)),
            .typing => failure(allocator, try rooms.setTyping(http, allocator, session, .{ .room_id = room_id, .typing = false }, options)),
            .receipt => failure(allocator, try rooms.sendReceipt(http, allocator, session, .{ .room_id = room_id, .event_id = "$e" }, options)),
            .read_markers => failure(allocator, try rooms.setReadMarkers(http, allocator, session, .{ .room_id = room_id, .fully_read = "$e" }, options)),
            .filter => failure(allocator, try rooms.uploadFilter(http, allocator, session, "{}", options)),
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

    var empty = try rooms.create(&fixture.client, allocator, fixture.session, .{}, .{});
    defer empty.deinit(allocator);
    try std.testing.expectEqualStrings("!new:example.org", empty.room_id);
    try fixture.expectRequest("POST", api ++ "createRoom", "{}");

    try fixture.usePath("/base");
    var full = try rooms.create(&fixture.client, allocator, fixture.session, .{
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

    var by_id = try rooms.join(http, allocator, fixture.session, .{ .room = room_id }, .{});
    defer by_id.deinit(allocator);
    try std.testing.expectEqualStrings("!new:example.org", by_id.room_id);
    try fixture.expectRequest("POST", api ++ "join/%21r%2Fa%3Aexample.org", "{}");
    var by_alias = try rooms.join(http, allocator, fixture.session, .{
        .room = "#a b:example.org",
        .via = &.{ "one.example", "[::1]:8448" },
        .reason = "hi \"there\"",
    }, .{});
    defer by_alias.deinit(allocator);
    try fixture.expectRequest("POST", api ++ "join/%23a%20b%3Aexample.org?via=one.example&via=%5B%3A%3A1%5D%3A8448", "{\"reason\":\"hi \\\"there\\\"\"}");

    var left = try rooms.leave(http, allocator, fixture.session, room_id, null, .{});
    defer left.deinit(allocator);
    try std.testing.expect(left == .done);
    try fixture.expectRequest("POST", room_path ++ "/leave", "{}");
    var reasoned = try rooms.leave(http, allocator, fixture.session, room_id, "bye", .{});
    defer reasoned.deinit(allocator);
    try fixture.expectRequest("POST", room_path ++ "/leave", "{\"reason\":\"bye\"}");

    var invited = try rooms.invite(http, allocator, fixture.session, .{ .room_id = room_id, .user_id = "@Bob:example.org", .reason = "r" }, .{});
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
        var outcome = try rooms.setTyping(http, allocator, fixture.session, typing, .{});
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
        var outcome = try rooms.sendReceipt(http, allocator, fixture.session, receipt, .{});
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
        var outcome = try rooms.setReadMarkers(http, allocator, fixture.session, markers, .{});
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
    var outcome = try rooms.uploadFilter(&fixture.client, allocator, fixture.session, filter, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("66 6", outcome.filter_id);
    try fixture.expectRequest("POST", api ++ "user/%40alice%2Fb%3Aexample.org/filter", filter);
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
    for ([_]Call{ .create, .join, .filter }) |call| for ([_][]const u8{ "/wrong-type", "/wrong-id", "/long" }) |path| {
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
    }) |invalid| try expectRefused(allocator, rooms.create(http, allocator, session, invalid, .{}));
    for ([_]rooms.JoinRequest{
        .{ .room = "" },
        .{ .room = "@a:example.org" },
        .{ .room = "#a" },
        .{ .room = room_id, .via = &.{"bad host"} },
        .{ .room = room_id, .reason = "\xff" },
    }) |invalid| try expectRefused(allocator, rooms.join(http, allocator, session, invalid, .{}));
    try expectRefused(allocator, rooms.leave(http, allocator, session, "#a:x", null, .{}));
    try expectRefused(allocator, rooms.leave(http, allocator, session, room_id, "\xff", .{}));
    try expectRefused(allocator, rooms.invite(http, allocator, session, .{ .room_id = "r", .user_id = "@b:x" }, .{}));
    try expectRefused(allocator, rooms.invite(http, allocator, session, .{ .room_id = room_id, .user_id = "b" }, .{}));
    try expectRefused(allocator, rooms.invite(http, allocator, session, .{ .room_id = room_id, .user_id = "@b:x", .reason = "\xff" }, .{}));
    try expectRefused(allocator, rooms.setTyping(http, allocator, session, .{ .room_id = "", .typing = true }, .{}));
    for ([_]rooms.Receipt{
        .{ .room_id = "", .event_id = "$e" },
        .{ .room_id = room_id, .event_id = "e" },
        .{ .room_id = room_id, .event_id = "$e", .thread_id = "" },
    }) |invalid| try expectRefused(allocator, rooms.sendReceipt(http, allocator, session, invalid, .{}));
    for ([_]rooms.ReadMarkers{
        .{ .room_id = "", .fully_read = "$e" },
        .{ .room_id = room_id, .fully_read = "" },
        .{ .room_id = room_id, .fully_read = "$e", .read = "x" },
        .{ .room_id = room_id, .fully_read = "$e", .read_private = "x" },
    }) |invalid| try expectRefused(allocator, rooms.setReadMarkers(http, allocator, session, invalid, .{}));
    for ([_][]const u8{ "", "[]", "{", "{} {}" }) |invalid| try expectRefused(allocator, rooms.uploadFilter(http, allocator, session, invalid, .{}));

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

    var created = try std.testing.io.concurrent(rooms.create, .{ &fixture.client, allocator, fixture.session, rooms.CreateRequest{}, rooms.Options{} });
    try fixture.server.expectCanceledAfterStall(&created, allocator);
    try fixture.server.releaseStall();
    var typing = try std.testing.io.concurrent(rooms.setTyping, .{ &fixture.client, allocator, fixture.session, rooms.Typing{ .room_id = room_id, .typing = true }, rooms.Options{} });
    try fixture.server.expectCanceledAfterStall(&typing, allocator);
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
            var created = try rooms.create(&target.client, allocator, target.session, .{ .name = "n", .initial_state = &.{rooms.encryption_state} }, .{});
            created.deinit(allocator);
            var joined = try rooms.join(&target.client, allocator, target.session, .{ .room = "#a:x", .via = &.{"x"}, .reason = "r" }, .{});
            joined.deinit(allocator);
        }
    }.run, .{&fixture});
}
