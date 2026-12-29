const std = @import("std");
const matrix = @import("matrix");
const messages = matrix.messages;
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");

const token = "synthetic_tok_access";
const path = "/_matrix/client/v3/rooms/%21r%2Fa%3Aexample.org/messages";
const request: messages.Request = .{ .room_id = "!r/a:example.org", .from = "t1", .dir = .backward };
const page_body =
    \\{"start":"t1","end":"t0","chunk":[{"type":"m.room.message","event_id":"$2","content":{"msgtype":"m.text","body":"b"}},
    \\ 7, {"type":"x","event_id":"$1","content":{}}],"state":[{"type":"m.room.member","state_key":"@a:x","event_id":"$m","content":{}}]}
;

fn replyWithRetryAfter(w: *std.Io.Writer, status: []const u8, body: []const u8) !bool {
    try w.print("HTTP/1.1 {s}\r\nRetry-After: 7\r\nContent-Length: {d}\r\n\r\n{s}", .{ status, body.len, body });
    return true;
}

test "parsePage keeps events undecoded, so a hostile one does not hide the others" {
    const deep = &(@as([1000]u8, @splat('[')) ++ @as([1000]u8, @splat(']')));
    const doc = try messages.parsePage(std.testing.allocator, "{\"start\":\"s\",\"chunk\":[" ++ deep ++ ",{\"type\":1},{\"type\":\"ok\",\"content\":{}}],\"extra\":{}}");
    defer doc.deinit();
    const page = doc.value;
    try std.testing.expectEqualStrings("s", page.start);
    try std.testing.expect(page.end == null);
    try std.testing.expectEqual(0, page.state.len);
    try std.testing.expectEqual(3, page.chunk.len);
    try std.testing.expectEqualStrings(deep, page.chunk[0].bytes);
    for (page.chunk[0..2]) |event| try std.testing.expectError(error.InvalidEvent, event.decode(std.testing.allocator));
    var ok = try page.chunk[2].decode(std.testing.allocator);
    defer ok.deinit();
    try std.testing.expectEqualStrings("ok", ok.value.event_type);
}

test "parsePage rejects malformed envelopes" {
    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"start\":\"s\"}",
        "{\"chunk\":[]}",
        "{\"start\":[65],\"chunk\":[]}",
        "{\"start\":\"s\",\"chunk\":{}}",
        "{\"start\":\"s\",\"chunk\":[],\"end\":1}",
        "{\"start\":\"s\",\"chunk\":[],\"end\":\"\"}",
        "{\"start\":\"s\",\"chunk\":[]} trailing",
        "{\"start\":\"s\",\"chunk\":[{]}",
    }) |body| try std.testing.expectError(error.InvalidMessagesResponse, messages.parsePage(std.testing.allocator, body));
}

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/missing")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/limited"))
        return replyWithRetryAfter(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.startsWith(u8, target, "/retry") and state.requests.load(.acquire) == 1)
        return TestServer.replyJson(w, "503 Service Unavailable", "{}");
    if (std.mem.startsWith(u8, target, "/gateway")) return replyWithRetryAfter(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "{\"chunk\":[]}");
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    return TestServer.replyJson(w, "200 OK", page_body);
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
            .user_id = "@alice:example.org",
            .access_token = access_token,
        });
    }

    fn usePath(self: *Fixture, prefix: []const u8) !void {
        const session = try self.newSession(prefix, token);
        self.session.deinit(std.testing.allocator);
        self.session = session;
    }
};

test "get encodes its query and the outcome owns the page" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var first = try messages.get(&fixture.client, allocator, &fixture.session, request, .{});
    defer first.deinit(allocator);
    try std.testing.expectEqualStrings(path ++ "?dir=b&from=t1", fixture.server.lastTarget());

    // The `from` of a gap that goes back to the start of the room.
    var unbounded = request;
    unbounded.to = "";
    var whole = try messages.get(&fixture.client, allocator, &fixture.session, unbounded, .{});
    defer whole.deinit(allocator);
    try std.testing.expect(whole == .received);
    try std.testing.expectEqualStrings(path ++ "?dir=b&from=t1", fixture.server.lastTarget());

    try fixture.usePath("/base");
    var second = try messages.get(&fixture.client, allocator, &fixture.session, .{
        .room_id = request.room_id,
        .from = "t&1",
        .dir = .forward,
        .to = "s=2",
        .limit = 50,
        .filter = "{\"a\":\"&\"}",
    }, .{});
    defer second.deinit(allocator);
    try std.testing.expectEqualStrings("/base" ++ path ++ "?dir=f&from=t%261&to=s%3D2&limit=50&filter=%7B%22a%22%3A%22%26%22%7D", fixture.server.lastTarget());

    const page = first.received.page();
    try std.testing.expectEqualStrings("t1", page.start);
    try std.testing.expectEqualStrings("t0", page.end.?);
    try std.testing.expectEqual(3, page.chunk.len);
    try std.testing.expectEqual(1, page.state.len);
    var event = try page.chunk[0].decode(allocator);
    defer event.deinit();
    try std.testing.expectEqualStrings("b", event.value.content.message.body);
}

test "get classifies failures after one attempt" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const Case = struct { path: []const u8, options: messages.Options = .{}, expected: std.meta.Tag(messages.Failure), status: u16 = 0 };
    for ([_]Case{
        .{ .path = "/forbidden", .expected = .matrix_error, .status = 403 },
        .{ .path = "/missing", .expected = .matrix_error, .status = 404 },
        .{ .path = "/limited", .expected = .matrix_error, .status = 429 },
        .{ .path = "/gateway", .expected = .http_status, .status = 502 },
        .{ .path = "/redirect", .expected = .http_status, .status = 302 },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "/drop", .expected = .transport },
        .{ .path = "", .options = .{ .max_body_bytes = 100 }, .expected = .response_too_large },
    }, 1..) |case, count| {
        try fixture.usePath(case.path);
        var outcome = try messages.get(&fixture.client, allocator, &fixture.session, request, case.options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
        switch (outcome.failed) {
            .matrix_error => |err| {
                try std.testing.expectEqual(case.status, err.value.status);
                if (case.status == 429) try std.testing.expectEqualStrings("7", err.retry_after.?);
            },
            .http_status => |status| {
                try std.testing.expectEqual(case.status, status.status);
                if (case.status == 502) try std.testing.expectEqualStrings("7", status.retry_after.?);
            },
            else => {},
        }
        try std.testing.expectEqual(count, fixture.server.requests.load(.acquire));
    }

    var revoked = try fixture.newSession("", "revoked");
    defer revoked.deinit(allocator);
    var outcome = try messages.get(&fixture.client, allocator, &revoked, request, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", outcome.failed.matrix_error.value.errcode);
}

test "callers can read the token of a request as a slice" {
    const token_of_request: []const u8 = request.from;
    try std.testing.expectEqualStrings("t1", token_of_request);
}

test "getFirst starts at either end of the room without a token" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var oldest = try messages.getFirst(&fixture.client, allocator, &fixture.session, .{ .room_id = request.room_id, .dir = .forward, .limit = 1 }, .{});
    defer oldest.deinit(allocator);
    try std.testing.expect(oldest == .received);
    try std.testing.expectEqualStrings(path ++ "?dir=f&limit=1", fixture.server.lastTarget());
    var newest = try messages.getFirst(&fixture.client, allocator, &fixture.session, .{ .room_id = request.room_id, .dir = .backward, .filter = "{}" }, .{});
    defer newest.deinit(allocator);
    try std.testing.expect(newest == .received);
    try std.testing.expectEqualStrings(path ++ "?dir=b&filter=%7B%7D", fixture.server.lastTarget());

    const requests = fixture.server.requests.load(.acquire);
    for ([_]messages.FirstRequest{
        .{ .room_id = "#alias:example.org", .dir = .forward },
        .{ .room_id = request.room_id, .dir = .forward, .filter = "" },
    }) |invalid| {
        var outcome = try messages.getFirst(&fixture.client, allocator, &fixture.session, invalid, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    try std.testing.expectEqual(requests, fixture.server.requests.load(.acquire));
}

test "get refuses invalid requests and sessions before connecting" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var cases: [3]messages.Request = @splat(request);
    cases[0].room_id = "#alias:example.org";
    cases[1].from = "";
    cases[2].filter = "";
    for (cases) |invalid| {
        var outcome = try messages.get(&fixture.client, allocator, &fixture.session, invalid, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }

    var session = fixture.session;
    var insecure = "http://example.org".*;
    session.base_url = &insecure;
    var outcome = try messages.get(&fixture.client, allocator, &session, request, .{});
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome.failed == .insecure_base_url);
    session = fixture.session;
    var bad_token = "a\r\nb".*;
    session.access_token = &bad_token;
    var bad = try messages.get(&fixture.client, allocator, &session, request, .{});
    defer bad.deinit(allocator);
    try std.testing.expect(bad.failed == .invalid_access_token);
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "get retries only when asked" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/retry");
    var outcome = try messages.get(&fixture.client, allocator, &fixture.session, request, .{ .retry = .{ .max_retries = 1, .initial_delay_ms = 0 } });
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .received);
    try std.testing.expectEqual(2, fixture.server.requests.load(.acquire));
}

test "get honors its deadline and cancellation" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/stall");

    var outcome = try messages.get(&fixture.client, allocator, &fixture.session, request, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
    });
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
    try fixture.server.releaseStall();

    var future = try std.testing.io.concurrent(messages.get, .{ &fixture.client, allocator, &fixture.session, request, messages.Options{} });
    try fixture.server.expectCanceledAfterStall(&future, allocator);
    try fixture.server.releaseStall();
}

test "get cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/limited" }) |prefix| {
        try fixture.usePath(prefix);
        try oom.sweep(struct {
            fn run(allocator: std.mem.Allocator, target: *Fixture) !void {
                var outcome = try messages.get(&target.client, allocator, &target.session, request, .{});
                outcome.deinit(allocator);
            }
        }.run, .{&fixture});
    }
}
