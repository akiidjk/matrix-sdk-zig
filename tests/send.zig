const std = @import("std");
const matrix = @import("matrix");
const send = matrix.send;
const TestServer = @import("support/TestServer.zig");

const token = "synthetic_tok_access";
const target_prefix = "/_matrix/client/v3/rooms/%21r%2Fa%3Aexample.org/send/m.room.message/";
const message: send.TextMessage = .{
    .room_id = "!r/a:example.org",
    .encryption = .unencrypted,
    .transaction_id = "txn 1/?#",
    .body = "synthetic \"body\"\n",
};

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "PUT")) return error.UnexpectedMethod;
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
    if (std.mem.startsWith(u8, target, "/limited"))
        return TestServer.replyJson(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/missing-id")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/bad-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"!room\"}");
    if (std.mem.startsWith(u8, target, "/number-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":[36,120]}");
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$sent\",\"extra\":1}");
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,

    fn init(self: *Fixture) !void {
        try self.server.start(std.testing.io, handle);
        self.client = .init(std.testing.allocator, std.testing.io);
    }

    fn deinit(self: *Fixture) void {
        self.client.deinit();
        self.server.deinit();
    }

    fn request(self: *Fixture, allocator: std.mem.Allocator, path: []const u8, text: send.TextMessage, options: send.Options) !send.Outcome {
        var buf: [128]u8 = undefined;
        return send.sendText(&self.client, allocator, try self.server.url(&buf, path), token, .allow_loopback_http, text, options);
    }
};

test "sendText puts the message content and returns the event ID" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const bodies = [_][]const u8{
        "{\"msgtype\":\"m.text\",\"body\":\"synthetic \\\"body\\\"\\n\"}",
        "{\"msgtype\":\"m.notice\",\"body\":\"synthetic \\\"body\\\"\\n\"}",
        "{\"msgtype\":\"m.emote\",\"body\":\"synthetic \\\"body\\\"\\n\"}",
    };
    for ([_]send.MessageType{ .text, .notice, .emote }, bodies) |kind, body| {
        var text = message;
        text.msgtype = kind;
        var outcome = try fixture.request(allocator, "/base", text, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("$sent", outcome.sent.event_id);
        try std.testing.expectEqualStrings(body, fixture.server.lastBody());
        try std.testing.expectEqualStrings("application/json", fixture.server.lastHeader("content-type").?);
        // The same transaction ID always gives the same path, which is what makes a resend idempotent.
        try std.testing.expectEqualStrings("/base" ++ target_prefix ++ "txn%201%2F%3F%23", fixture.server.lastTarget());
    }
}

test "Session.sendText uses the session homeserver and token" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var buf: [128]u8 = undefined;
    for ([_][]const u8{ token, "revoked" }) |access_token| {
        var session = try matrix.auth.Session.init(allocator, .{
            .base_url = try fixture.server.url(&buf, ""),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:example.org",
            .access_token = access_token,
        });
        defer session.deinit(allocator);
        var outcome = try session.sendText(&fixture.client, allocator, message, .{});
        defer outcome.deinit(allocator);
        if (std.mem.eql(u8, access_token, token)) {
            try std.testing.expectEqualStrings("$sent", outcome.sent.event_id);
        } else try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", outcome.failed.matrix_error.value.errcode);
    }
}

test "sendText classifies failures after one attempt" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const Case = struct { path: []const u8, options: send.Options = .{}, expected: std.meta.Tag(send.Failure) };
    for ([_]Case{
        .{ .path = "/limited", .expected = .matrix_error },
        .{ .path = "/gateway", .expected = .http_status },
        .{ .path = "/redirect", .expected = .http_status },
        .{ .path = "/missing-id", .expected = .invalid_send_response },
        .{ .path = "/bad-id", .expected = .invalid_send_response },
        .{ .path = "/number-id", .expected = .invalid_send_response },
        .{ .path = "/drop", .expected = .transport },
        .{ .path = "", .options = .{ .max_body_bytes = 4 }, .expected = .response_too_large },
    }, 1..) |case, requests| {
        var outcome = try fixture.request(allocator, case.path, message, case.options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
        try std.testing.expectEqual(requests, fixture.server.requests.load(.acquire));
    }
}

test "sendText refuses unsafe or invalid messages before connecting" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const Case = struct { text: send.TextMessage, expected: std.meta.Tag(send.Failure) };
    var cases: [10]Case = @splat(.{ .text = message, .expected = .invalid_request });
    cases[0].text.encryption = .encrypted;
    cases[0].expected = .encrypted_room;
    cases[1].text.encryption = .unknown;
    cases[1].expected = .unknown_room_state;
    cases[2].text.room_id = "#alias:example.org";
    cases[3].text.room_id = "";
    cases[4].text.transaction_id = "";
    cases[5].text.transaction_id = ".";
    cases[6].text.transaction_id = "..";
    cases[7].text.transaction_id = "a\x00b";
    cases[8].text.transaction_id = "\xff";
    cases[9].text.body = "\xff";
    for (cases) |case| {
        var outcome = try fixture.request(allocator, "", case.text, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
    }

    var insecure = try send.sendText(&fixture.client, allocator, "http://example.org", token, .allow_loopback_http, message, .{});
    defer insecure.deinit(allocator);
    try std.testing.expect(insecure.failed == .insecure_base_url);
    var bad_url = try send.sendText(&fixture.client, allocator, "nope", token, .https_only, message, .{});
    defer bad_url.deinit(allocator);
    try std.testing.expect(bad_url.failed == .invalid_base_url);
    var bad_token = try send.sendText(&fixture.client, allocator, "https://example.org", "a\r\nb", .https_only, message, .{});
    defer bad_token.deinit(allocator);
    try std.testing.expect(bad_token.failed == .invalid_access_token);

    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "sendText honors its deadline and cancellation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var outcome = try fixture.request(allocator, "/stall", message, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
    });
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
    try fixture.server.releaseStall();

    var buf: [128]u8 = undefined;
    const url = try fixture.server.url(&buf, "/stall");
    var future = try io.concurrent(send.sendText, .{ &fixture.client, allocator, url, token, .allow_loopback_http, message, send.Options{} });
    try fixture.server.expectCanceledAfterStall(&future, allocator);
    try fixture.server.releaseStall();
}

test "sendText cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/limited" }) |path| {
        // Zig 0.17.0-safe sweep; see "login flow parsing and requests clean up after every allocation failure".
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
            const result = fixture.request(failing.allocator(), path, message, .{});
            if (result) |outcome| {
                var owned = outcome;
                owned.deinit(failing.allocator());
            } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            if (!failing.has_induced_failure) break;
            try std.testing.expect(std.meta.isError(result));
        }
    }
}

test "new transaction IDs differ and are accepted" {
    const first = send.newTransactionId(std.testing.io);
    const second = send.newTransactionId(std.testing.io);
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
    for (first) |byte| try std.testing.expect(std.ascii.isHex(byte));
}
