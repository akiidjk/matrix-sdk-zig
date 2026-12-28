const std = @import("std");
const matrix = @import("matrix");
const send = matrix.send;
const SyncClient = matrix.SyncClient;
const TestServer = @import("support/TestServer.zig");
const oom = @import("support/oom.zig");
const step = @import("support/sync_batches.zig").step;

const token = "synthetic_tok_access";
const room_path = "/_matrix/client/v3/rooms/%21r%2Fa%3Aexample.org";
const check_path = room_path ++ "/state/m.room.encryption/";
const send_path = room_path ++ "/send/m.room.message/";
const message: send.TextMessage = .{
    .room_id = "!r/a:example.org",
    .transaction_id = "txn 1/?#",
    .body = "synthetic \"body\"\n",
};

/// Counts sends in `target_hits`.
fn handle(io: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
    if (std.mem.eql(u8, state.lastMethod(), "GET")) {
        if (!std.mem.endsWith(u8, target, check_path)) return error.UnexpectedTarget;
        return handleCheck(io, target, w, state);
    }
    if (!std.mem.eql(u8, state.lastMethod(), "PUT")) return error.UnexpectedMethod;
    const previous_sends = state.target_hits.fetchAdd(1, .acq_rel);
    if (std.mem.startsWith(u8, target, "/retry-once")) {
        if (!std.mem.eql(u8, target, "/retry-once" ++ send_path ++ "txn%201%2F%3F%23")) return error.ChangedTransactionId;
        if (previous_sends == 0) return retryResponse(w, "429 Too Many Requests", "0", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":10000}");
    }
    if (std.mem.startsWith(u8, target, "/retry-header")) return retryResponse(w, "503 Service Unavailable", "1", "oops");
    if (std.mem.startsWith(u8, target, "/retry-matrix")) return retryResponse(w, "429 Too Many Requests", "invalid", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":125}");
    if (std.mem.startsWith(u8, target, "/retry-unknown-503")) return retryResponse(w, "503 Service Unavailable", "invalid", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Slow\",\"retry_after_ms\":125}");
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/expired")) return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Expired\"}");
    if (std.mem.startsWith(u8, target, "/limited"))
        return retryResponse(w, "429 Too Many Requests", "0", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/missing-id")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/bad-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"!room\"}");
    if (std.mem.startsWith(u8, target, "/number-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":[36,120]}");
    if (std.mem.startsWith(u8, target, "/long-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$" ++ @as([200]u8, @splat('x')) ++ "\"}");
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) return redirect(w);
    if (std.mem.startsWith(u8, target, "/slow")) try io.sleep(.fromMilliseconds(600), .awake);
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$sent\",\"extra\":1}");
}

fn handleCheck(io: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (std.mem.startsWith(u8, target, "/check-expired")) return retryResponse(w, "401 Unauthorized", "1", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Expired\"}");
    const not_found = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"Event not found.\"}";
    if (std.mem.startsWith(u8, target, "/check-encrypted")) return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}");
    if (std.mem.startsWith(u8, target, "/check-redacted")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/check-garbage")) return TestServer.replyJson(w, "200 OK", "oops");
    if (std.mem.startsWith(u8, target, "/check-forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/check-unrecognized")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/check-plain-404")) return TestServer.replyJson(w, "404 Not Found", "{}");
    if (std.mem.startsWith(u8, target, "/check-wrong-status")) return TestServer.replyJson(w, "400 Bad Request", not_found);
    if (std.mem.startsWith(u8, target, "/check-limited")) return retryResponse(w, "429 Too Many Requests", "invalid", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":250}");
    if (std.mem.startsWith(u8, target, "/check-gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/check-redirect")) return redirect(w);
    if (std.mem.startsWith(u8, target, "/check-drop")) return false;
    if (std.mem.startsWith(u8, target, "/slow")) try io.sleep(.fromMilliseconds(400), .awake);
    if (std.mem.startsWith(u8, target, "/check-stall")) state.stall();
    return TestServer.replyJson(w, "404 Not Found", not_found);
}

fn retryResponse(w: *std.Io.Writer, status: []const u8, header: []const u8, body: []const u8) !bool {
    try w.print("HTTP/1.1 {s}\r\nRetry-After: {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ status, header, body.len, body });
    return true;
}

fn redirect(w: *std.Io.Writer) !bool {
    try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
    return true;
}

const Fixture = struct {
    server: TestServer,
    http: matrix.HttpClient,
    session: matrix.auth.Session,
    /// Starts with `message.room_id` restored as joined and no state, like an incomplete saved account.
    client: SyncClient,

    fn init(self: *Fixture) !void {
        const allocator = std.testing.allocator;
        try self.server.start(std.testing.io, handle);
        errdefer self.server.deinit();
        self.http = .init(allocator, std.testing.io);
        errdefer self.http.deinit();
        var buf: [128]u8 = undefined;
        self.session = try newSession(try self.server.url(&buf, ""), token);
        errdefer self.session.deinit(allocator);
        self.client = .init(allocator, &self.http, &self.session);
        errdefer self.client.deinit();
        try self.client.store.restoreRoom(message.room_id, .{ .membership = .join });
    }

    fn deinit(self: *Fixture) void {
        self.client.deinit();
        self.session.deinit(std.testing.allocator);
        self.http.deinit();
        self.server.deinit();
    }

    fn newSession(base_url: []const u8, access_token: []const u8) !matrix.auth.Session {
        return .init(std.testing.allocator, .{
            .base_url = base_url,
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:example.org",
            .access_token = access_token,
        });
    }

    fn usePath(self: *Fixture, path: []const u8) !void {
        var buf: [128]u8 = undefined;
        const session = try newSession(try self.server.url(&buf, path), token);
        self.session.deinit(std.testing.allocator);
        self.session = session;
    }

    fn expectFailure(self: *Fixture, text: send.TextMessage, expected: std.meta.Tag(send.Failure)) !void {
        var outcome = try self.client.sendText(std.testing.allocator, text, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed);
        try std.testing.expectEqual(expected, std.meta.activeTag(outcome.failed));
    }

    fn expectCounts(self: *Fixture, requests: usize, sends: usize) !void {
        try std.testing.expectEqual(requests, self.server.requests.load(.acquire));
        try std.testing.expectEqual(sends, self.server.target_hits.load(.acquire));
    }
};

test "sendText checks the room, puts the message content and returns the event ID" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/base");

    const bodies = [_][]const u8{
        "{\"msgtype\":\"m.text\",\"body\":\"synthetic \\\"body\\\"\\n\"}",
        "{\"msgtype\":\"m.notice\",\"body\":\"synthetic \\\"body\\\"\\n\"}",
        "{\"msgtype\":\"m.emote\",\"body\":\"synthetic \\\"body\\\"\\n\"}",
    };
    for ([_]send.MessageType{ .text, .notice, .emote }, bodies, 1..) |kind, body, count| {
        var text = message;
        text.msgtype = kind;
        var outcome = try fixture.client.sendText(allocator, text, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("$sent", outcome.sent.event_id);
        try std.testing.expectEqualStrings(body, fixture.server.lastBody());
        try std.testing.expectEqualStrings("application/json", fixture.server.lastHeader("content-type").?);
        // The same transaction ID always gives the same path, which is what makes a resend idempotent.
        try std.testing.expectEqualStrings("/base" ++ send_path ++ "txn%201%2F%3F%23", fixture.server.lastTarget());
        // The check is never cached.
        try fixture.expectCounts(2 * count, count);
    }
}

test "sendText puts a formatted body and mentions" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const plain = "{\"msgtype\":\"m.text\",\"body\":\"hi\"";
    for ([_]struct { ?[]const u8, ?send.Mentions, []const u8 }{
        .{ "<b>\"hi\"</b>", null, ",\"format\":\"org.matrix.custom.html\",\"formatted_body\":\"<b>\\\"hi\\\"</b>\"}" },
        .{ null, .{}, ",\"m.mentions\":{}}" },
        .{ null, .{ .user_ids = &.{ "@a:example.org", "@B c:example.org" } }, ",\"m.mentions\":{\"user_ids\":[\"@a:example.org\",\"@B c:example.org\"]}}" },
        .{ null, .{ .room = true }, ",\"m.mentions\":{\"room\":true}}" },
    }) |case| {
        var text = message;
        text.body = "hi";
        text.formatted_body = case[0];
        text.mentions = case[1];
        var outcome = try fixture.client.sendText(allocator, text, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .sent);
        const body = fixture.server.lastBody();
        try std.testing.expect(std.mem.startsWith(u8, body, plain));
        try std.testing.expectEqualStrings(case[2], body[plain.len..]);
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
        .{ .path = "/missing-id", .expected = .invalid_response },
        .{ .path = "/bad-id", .expected = .invalid_response },
        .{ .path = "/number-id", .expected = .invalid_response },
        .{ .path = "/drop", .expected = .transport },
        .{ .path = "/long-id", .options = .{ .max_body_bytes = 128 }, .expected = .response_too_large },
    }, 1..) |case, count| {
        try fixture.usePath(case.path);
        var outcome = try fixture.client.sendText(allocator, message, case.options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
        try fixture.expectCounts(2 * count, count);
    }
}

test "sendText refuses invalid messages and sessions before connecting" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var cases: [10]send.TextMessage = @splat(message);
    cases[0].room_id = "#alias:example.org";
    cases[1].room_id = "";
    cases[2].transaction_id = "";
    cases[3].transaction_id = ".";
    cases[4].transaction_id = "..";
    cases[5].transaction_id = "a\x00b";
    cases[6].transaction_id = "\xff";
    cases[7].body = "\xff";
    cases[8].formatted_body = "\xff";
    cases[9].mentions = .{ .user_ids = &.{ "@a:example.org", "b" } };
    for (cases) |text| try fixture.expectFailure(text, .invalid_request);

    const valid = fixture.session;
    defer fixture.session = valid;
    var base_url = "http://example.org".*;
    fixture.session.base_url = &base_url;
    try fixture.expectFailure(message, .insecure_base_url);
    fixture.session.base_url = base_url[0..4];
    try fixture.expectFailure(message, .invalid_base_url);
    fixture.session = valid;
    var bad_token = "a\r\nb".*;
    fixture.session.access_token = &bad_token;
    var outcome = try fixture.client.sendText(allocator, message, .{});
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome.failed == .invalid_access_token);

    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

const encryption = "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$e\",\"content\":{}}";

fn batch(comptime next_batch: []const u8, comptime section: []const u8, comptime room_id: []const u8, comptime room: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next_batch ++ "\",\"rooms\":{\"" ++ section ++ "\":{\"" ++ room_id ++ "\":" ++ room ++ "}}}";
}

test "sendText refuses rooms known as encrypted or not joined before connecting" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const store = &fixture.client.store;
    const id = message.room_id;

    // Another joined room never vouches for the target.
    var other = message;
    other.room_id = "!other:example.org";
    try fixture.expectFailure(other, .not_joined);

    try step(store, null, comptime batch("s1", "leave", id, "{}"));
    try fixture.expectFailure(message, .not_joined);
    inline for (.{ "invite", "knock" }, .{ "s1", "s2" }, .{ "s2", "s3" }) |section, since, next| {
        try step(store, since, comptime batch(next, section, id, "{}"));
        try fixture.expectFailure(message, .not_joined);
    }

    // The message value existed before the room became encrypted. The content of the event, here redacted, is irrelevant.
    try step(store, "s3", comptime batch("s4", "join", id, "{\"timeline\":{\"events\":[" ++ encryption ++ "]}}"));
    try fixture.expectFailure(message, .encrypted_room);
    try step(store, "s4", comptime batch("s5", "leave", id, "{}"));
    try fixture.expectFailure(message, .encrypted_room);

    try store.restoreRoom("!saved:example.org", .{ .membership = .join });
    try store.restoreState("!saved:example.org", .{ .key = .{ .event_type = "m.room.encryption" }, .event = .{ .bytes = encryption } });
    var saved = message;
    saved.room_id = "!saved:example.org";
    try fixture.expectFailure(saved, .encrypted_room);

    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "a room that the session created counts as joined only until the store lists it" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const store = &fixture.client.store;
    store.deinit();
    store.* = .init(std.testing.allocator);
    try fixture.expectFailure(message, .not_joined);
    var sent = try fixture.client.sendText(std.testing.allocator, message, .{ .created_room = true });
    defer sent.deinit(std.testing.allocator);
    try std.testing.expect(sent == .sent);
    // The encryption check comes first.
    try std.testing.expectEqual(2, fixture.server.requests.load(.acquire));

    try step(store, null, comptime batch("s1", "leave", message.room_id, "{}"));
    var left = try fixture.client.sendText(std.testing.allocator, message, .{ .created_room = true });
    defer left.deinit(std.testing.allocator);
    try std.testing.expect(left.failed == .not_joined);
    try std.testing.expectEqual(2, fixture.server.requests.load(.acquire));
}

test "sendText refuses an encrypted room after an invite replaced its state" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const store = &fixture.client.store;
    // The server then claims that the room is not encrypted.
    try step(store, null, batch("s1", "join", message.room_id, "{\"state\":{\"events\":[" ++ encryption ++ "]}}"));
    try step(store, "s1", batch("s2", "invite", message.room_id, "{\"invite_state\":{\"events\":[]}}"));
    try step(store, "s2", batch("s3", "join", message.room_id, "{\"state\":{\"events\":[]}}"));
    try fixture.expectFailure(message, .encrypted_room);
    try fixture.expectCounts(0, 0);
}

test "sendText asks the server when the store misses the encryption event" {
    const create = "{\"type\":\"m.room.create\",\"state_key\":\"\",\"event_id\":\"$c\",\"content\":{}}";
    const id = message.room_id;
    // Each store looks complete, or is as empty as an interrupted restore leaves it.
    inline for (comptime [_]?[]const u8{
        null, // Restored without any state.
        "{\"state\":{\"events\":[" ++ create ++ "]}}", // A filter dropped the encryption event.
        "{\"state\":{\"events\":[" ++ create ++ ",{\"type\":\"m.room.encryption\",\"event_id\":\"$e\",\"content\":{}}]}}", // No state key.
        "{\"state\":{\"events\":[" ++ create ++ ",{\"type\":\"m.room.encryption\",\"state_key\":0,\"event_id\":\"$e\"}]}}",
        "{\"state_after\":{\"events\":[" ++ create ++ "]},\"timeline\":{\"events\":[" ++ encryption ++ "]}}", // The timeline disagrees.
    }) |room| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.deinit();
        try fixture.usePath("/check-encrypted");
        if (room) |json| try step(&fixture.client.store, null, batch("s1", "join", id, json));
        try fixture.expectFailure(message, .encrypted_room);
        try fixture.expectCounts(1, 0);
    }
}

test "sendText sends nothing when the encryption check fails" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    for ([_][]const u8{ "/check-redacted", "/check-garbage" }, 1..) |path, requests| {
        try fixture.usePath(path);
        try fixture.expectFailure(message, .encrypted_room);
        try fixture.expectCounts(requests, 0);
    }
    const Case = struct { path: []const u8, options: send.Options = .{}, expected: std.meta.Tag(send.CheckFailure) };
    for ([_]Case{
        .{ .path = "/check-forbidden", .expected = .matrix_error },
        .{ .path = "/check-unrecognized", .expected = .matrix_error },
        .{ .path = "/check-wrong-status", .expected = .matrix_error },
        .{ .path = "/check-limited", .expected = .matrix_error },
        .{ .path = "/check-plain-404", .expected = .http_status },
        .{ .path = "/check-gateway", .expected = .http_status },
        .{ .path = "/check-redirect", .expected = .http_status },
        .{ .path = "/check-drop", .expected = .transport },
        .{ .path = "", .options = .{ .max_body_bytes = 4 }, .expected = .response_too_large },
    }, 3..) |case, requests| {
        try fixture.usePath(case.path);
        var outcome = try fixture.client.sendText(allocator, message, case.options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed.encryption_check));
        try fixture.expectCounts(requests, 0);
    }
}

test "sendText notices encryption synced during the check" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/check-stall");

    var future = try io.concurrent(SyncClient.sendText, .{ &fixture.client, allocator, message, send.Options{} });
    defer if (future.cancel(io)) |result| {
        var owned = result;
        owned.deinit(allocator);
    } else |_| {};
    try fixture.server.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    try step(&fixture.client.store, null, comptime batch("s1", "join", message.room_id, "{\"timeline\":{\"events\":[" ++ encryption ++ "]}}"));
    try fixture.server.releaseStall();
    const outcome = try future.await(io);
    try std.testing.expect(outcome == .failed and outcome.failed == .encrypted_room);
    try fixture.expectCounts(1, 0);
}

test "sendText honors its deadline and cancellation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const short: send.Options = .{ .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } } };
    for ([_][]const u8{ "/check-stall", "/stall" }, 0..) |path, sends| {
        try fixture.usePath(path);
        var outcome = try fixture.client.sendText(allocator, message, short);
        defer outcome.deinit(allocator);
        const failure = if (sends == 0) outcome.failed.encryption_check.transport else outcome.failed.transport;
        try std.testing.expectEqual(.timeout, failure);
        try fixture.server.releaseStall();

        var future = try io.concurrent(SyncClient.sendText, .{ &fixture.client, allocator, message, send.Options{} });
        try fixture.server.expectCanceledAfterStall(&future, allocator);
        try fixture.server.releaseStall();
        try std.testing.expectEqual(2 * sends, fixture.server.target_hits.load(.acquire));
    }
}

test "the check and the send share one deadline" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    // The check takes 400 ms and the send 600 ms, so each alone would fit. A busy machine can run the timer late.
    try fixture.usePath("/slow");
    var outcome = try fixture.client.sendText(allocator, message, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(700), .clock = .awake } },
    });
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
}

test "sendText cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/limited", "/retry-header", "/check-forbidden", "/check-encrypted" }) |path| {
        try fixture.usePath(path);
        // Zig 0.17.0-safe sweep; see "login flow parsing and requests clean up after every allocation failure".
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
            const result = fixture.client.sendText(failing.allocator(), message, .{});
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

test "retry uses the same transaction ID and honors the HTTP delay before the Matrix delay" {
    const gpa = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/retry-once");
    var outcome = try matrix.Outbox.sendWithRetry(&fixture.client, gpa, message, .{
        .policy = .{ .max_retries = 1, .max_server_delay_ms = 25 },
    });
    defer outcome.deinit(gpa);
    try std.testing.expect(outcome == .sent);
    try std.testing.expectEqualStrings("$sent", outcome.sent.event_id);
    try fixture.expectCounts(4, 2);
}

test "retry stops for terminal failures, expired tokens, server delay caps and deadlines" {
    const gpa = std.testing.allocator;
    const cases = [_]struct {
        path: []const u8,
        options: matrix.Outbox.RetryOptions = .{ .policy = .{ .max_retries = 2, .initial_delay_ms = 0 } },
        failure: std.meta.Tag(send.Failure),
        status: ?u16 = null,
        sends: usize = 1,
    }{
        .{ .path = "/forbidden", .failure = .matrix_error, .status = 403 },
        .{ .path = "/check-encrypted", .failure = .encrypted_room, .sends = 0 },
        .{ .path = "/expired", .failure = .matrix_error, .status = 401 },
        .{ .path = "/check-expired", .failure = .encryption_check, .status = 401, .sends = 0 },
        .{
            .path = "/retry-header",
            .options = .{ .policy = .{ .max_retries = 2, .max_server_delay_ms = 999 } },
            .failure = .http_status,
            .status = 503,
        },
        .{
            .path = "/retry-header",
            .options = .{
                .policy = .{ .max_retries = 2 },
                .send_options = .{ .timeout = .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } } },
            },
            .failure = .http_status,
            .status = 503,
        },
    };
    for (cases) |case| {
        var fixture: Fixture = undefined;
        try fixture.init();
        defer fixture.deinit();
        try fixture.usePath(case.path);
        const io = std.testing.io;
        const start = std.Io.Clock.awake.now(io);
        var outcome = try matrix.Outbox.sendWithRetry(&fixture.client, gpa, message, case.options);
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(case.failure, std.meta.activeTag(outcome.failed));
        if (case.status) |status| switch (outcome.failed) {
            .matrix_error => |reason| try std.testing.expectEqual(status, reason.value.status),
            .http_status => |reason| {
                try std.testing.expectEqual(status, reason.status);
                try std.testing.expectEqualStrings("1", reason.retry_after.?);
                try std.testing.expect(start.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 500);
            },
            .encryption_check => |check| try std.testing.expectEqual(status, check.matrix_error.value.status),
            else => unreachable,
        };
        try fixture.expectCounts(1 + case.sends, case.sends);
    }
}

test "retry delay preserves both hints and falls back to equal jitter" {
    const gpa = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/retry-once");
    var outcome = try fixture.client.sendText(gpa, message, .{});
    defer outcome.deinit(gpa);
    try std.testing.expectEqualStrings("0", outcome.failed.matrix_error.retry_after.?);
    try std.testing.expectEqual(10_000, outcome.failed.matrix_error.value.retry_after_ms.?);
    const policy: matrix.RetryPolicy = .{ .max_retries = 4, .initial_delay_ms = 100, .max_delay_ms = 300 };
    try std.testing.expectEqual(0, matrix.Outbox.retryDelayMs(outcome.failed, policy, 0, 0, 0).?);
    try std.testing.expectEqual(100, matrix.Outbox.retryDelayMs(.{ .transport = .connection_failed }, policy, 1, 0, 0).?);
    try std.testing.expectEqual(300, matrix.Outbox.retryDelayMs(.{ .transport = .connection_failed }, policy, 3, 0, std.math.maxInt(u64)).?);
    try fixture.usePath("/retry-matrix");
    var matrix_only = try fixture.client.sendText(gpa, message, .{});
    defer matrix_only.deinit(gpa);
    try std.testing.expectEqual(125, matrix.Outbox.retryDelayMs(matrix_only.failed, policy, 0, 0, 0).?);
    // Non-M_LIMIT_EXCEEDED 5xx ignores retry_after_ms and falls back to equal jitter.
    try fixture.usePath("/retry-unknown-503");
    var non_limit = try fixture.client.sendText(gpa, message, .{});
    defer non_limit.deinit(gpa);
    try std.testing.expectEqual(50, matrix.Outbox.retryDelayMs(non_limit.failed, policy, 0, 0, 0).?);
    // Encryption check 429 M_LIMIT_EXCEEDED also honors retry_after_ms.
    try fixture.usePath("/check-limited");
    var check_limited = try fixture.client.sendText(gpa, message, .{});
    defer check_limited.deinit(gpa);
    try std.testing.expectEqual(250, matrix.Outbox.retryDelayMs(check_limited.failed, policy, 0, 0, 0).?);
}

test "retry backoff is interrupted by cancellation" {
    const gpa = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/retry-header");
    const io = std.testing.io;
    var future = try io.concurrent(matrix.Outbox.sendWithRetry, .{ &fixture.client, gpa, message, matrix.Outbox.RetryOptions{
        .policy = .{ .max_retries = 2 },
        .send_options = .{ .timeout = .none },
    } });
    var joined = false;
    defer if (!joined) {
        if (future.cancel(io)) |value| {
            var outcome = value;
            outcome.deinit(gpa);
        } else |_| {}
    };
    const wait = std.Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(2), .clock = .awake });
    while (fixture.server.target_hits.load(.acquire) == 0) {
        if (wait.durationFromNow(io).raw.nanoseconds <= 0) return error.NoSend;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try io.sleep(.fromMilliseconds(75), .awake);
    const start = std.Io.Clock.awake.now(io);
    const result = future.cancel(io);
    joined = true;
    if (result) |value| {
        var outcome = value;
        outcome.deinit(gpa);
        return error.RetryWasNotCanceled;
    } else |err| try std.testing.expectEqual(error.Canceled, err);
    try std.testing.expect(start.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 500);
    try fixture.expectCounts(2, 1);
}

test "retry cleans up intermediate failures on allocation failure and exhaustion" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/limited");
    try oom.sweep(struct {
        fn run(gpa: std.mem.Allocator, client: *SyncClient) !void {
            var outcome = try matrix.Outbox.sendWithRetry(client, gpa, message, .{ .policy = .{ .max_retries = 1 } });
            defer outcome.deinit(gpa);
            try std.testing.expectEqual(429, outcome.failed.matrix_error.value.status);
        }
    }.run, .{&fixture.client});
}

const calls = matrix.calls;
const invite: send.CallMessage = .{
    .room_id = message.room_id,
    .transaction_id = message.transaction_id,
    .content = .{
        .call_id = "c1",
        .party_id = "p1",
        .message = .{ .invite = .{ .offer = .{ .type = "offer", .sdp = "v=0 192.0.2.1" }, .lifetime_ms = 90000 } },
    },
};

fn expectCallFailure(fixture: *Fixture, call: send.CallMessage, expected: std.meta.Tag(send.Failure)) !void {
    var outcome = try fixture.client.sendCall(std.testing.allocator, call, .{});
    defer outcome.deinit(std.testing.allocator);
    try std.testing.expect(outcome == .failed);
    try std.testing.expectEqual(expected, std.meta.activeTag(outcome.failed));
}

test "sendCall checks the room and puts the call event under its type" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var outcome = try fixture.client.sendCall(allocator, invite, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("$sent", outcome.sent.event_id);
    try std.testing.expectEqualStrings(room_path ++ "/send/m.call.invite/txn%201%2F%3F%23", fixture.server.lastTarget());
    try std.testing.expectEqualStrings(
        "{\"call_id\":\"c1\",\"party_id\":\"p1\",\"version\":\"1\",\"offer\":{\"type\":\"offer\",\"sdp\":\"v=0 192.0.2.1\"},\"lifetime\":90000}",
        fixture.server.lastBody(),
    );
    try fixture.expectCounts(2, 1);
}

test "sendCall never sends into an encrypted or unjoined room, or invalid content" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var other = invite;
    other.room_id = "!other:example.org";
    try expectCallFailure(&fixture, other, .not_joined);
    var invalid = invite;
    invalid.content.party_id = "a b";
    try expectCallFailure(&fixture, invalid, .invalid_request);
    var dotted = invite;
    dotted.transaction_id = "..";
    try expectCallFailure(&fixture, dotted, .invalid_request);
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));

    try fixture.usePath("/check-encrypted");
    try expectCallFailure(&fixture, invite, .encrypted_room);
    try fixture.usePath("/check-forbidden");
    try expectCallFailure(&fixture, invite, .encryption_check);
    try fixture.expectCounts(2, 0);

    try step(&fixture.client.store, null, comptime batch("s1", "join", message.room_id, "{\"timeline\":{\"events\":[" ++ encryption ++ "]}}"));
    try fixture.usePath("");
    try expectCallFailure(&fixture, invite, .encrypted_room);
    try fixture.expectCounts(2, 0);
}

test "sendCall cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = fixture.client.sendCall(failing.allocator(), invite, .{});
        if (result) |outcome| {
            var owned = outcome;
            owned.deinit(failing.allocator());
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) break;
        try std.testing.expect(std.meta.isError(result));
    }
}

const reaction: send.EventMessage = .{
    .room_id = message.room_id,
    .transaction_id = message.transaction_id,
    .event_type = "m.reaction",
    .content_json = " {\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$e\",\"key\":\"+\"}, \"n\":1.0}",
};

fn expectEventFailure(fixture: *Fixture, event: send.EventMessage, expected: std.meta.Tag(send.Failure)) !void {
    var outcome = try fixture.client.sendEvent(std.testing.allocator, event, .{});
    defer outcome.deinit(std.testing.allocator);
    try std.testing.expect(outcome == .failed);
    try std.testing.expectEqual(expected, std.meta.activeTag(outcome.failed));
}

test "sendEvent checks the room and puts the content unchanged under its encoded type" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var event = reaction;
    event.event_type = "org.example/a b?#";
    var outcome = try fixture.client.sendEvent(allocator, event, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("$sent", outcome.sent.event_id);
    try std.testing.expectEqualStrings(room_path ++ "/send/org.example%2Fa%20b%3F%23/txn%201%2F%3F%23", fixture.server.lastTarget());
    try std.testing.expectEqualStrings(reaction.content_json, fixture.server.lastBody());
    try std.testing.expectEqualStrings("application/json", fixture.server.lastHeader("content-type").?);
    try fixture.expectCounts(2, 1);
}

test "sendEvent asks for a sticky event" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var event = reaction;
    event.sticky_duration_ms = 60000;
    var outcome = try fixture.client.sendEvent(allocator, event, .{});
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .sent);
    try std.testing.expectStringEndsWith(fixture.server.lastTarget(), "/txn%201%2F%3F%23?sticky_duration_ms=60000&org.matrix.msc4354.sticky_duration_ms=60000");

    event.sticky_duration_ms = 0;
    try expectEventFailure(&fixture, event, .invalid_request);
    try fixture.expectCounts(2, 1);
}

test "sendEvent refuses invalid events before connecting" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var cases: [14]send.EventMessage = @splat(reaction);
    cases[0].room_id = "#alias:example.org";
    cases[1].transaction_id = "";
    cases[2].transaction_id = "..";
    cases[3].event_type = "";
    cases[4].event_type = ".";
    cases[5].event_type = "..";
    cases[6].event_type = "a\x00";
    cases[7].event_type = "\xff";
    cases[8].event_type = "m.room.encrypted";
    cases[9].event_type = "m.room.redaction";
    cases[10].content_json = "";
    cases[11].content_json = "[]";
    cases[12].content_json = "{} {}";
    cases[13].content_json = "{\"a\":\"\xff\"}";
    for (cases) |event| try expectEventFailure(&fixture, event, .invalid_request);
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "sendEvent has the refusals and failures of sendText" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var other = reaction;
    other.room_id = "!other:example.org";
    try expectEventFailure(&fixture, other, .not_joined);
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));

    try fixture.usePath("/check-encrypted");
    try expectEventFailure(&fixture, reaction, .encrypted_room);
    try fixture.usePath("/forbidden");
    try expectEventFailure(&fixture, reaction, .matrix_error);
    try fixture.expectCounts(3, 1);

    try step(&fixture.client.store, null, comptime batch("s1", "join", message.room_id, "{\"timeline\":{\"events\":[" ++ encryption ++ "]}}"));
    try fixture.usePath("");
    try expectEventFailure(&fixture, reaction, .encrypted_room);
    try fixture.expectCounts(3, 1);
}

test "sendEvent cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = fixture.client.sendEvent(failing.allocator(), reaction, .{});
        if (result) |outcome| {
            var owned = outcome;
            owned.deinit(failing.allocator());
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) break;
        try std.testing.expect(std.meta.isError(result));
    }
}
