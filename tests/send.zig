const std = @import("std");
const matrix = @import("matrix");
const send = matrix.send;
const SyncClient = matrix.SyncClient;
const TestServer = @import("support/TestServer.zig");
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
    _ = state.target_hits.fetchAdd(1, .acq_rel);
    if (std.mem.startsWith(u8, target, "/limited"))
        return TestServer.replyJson(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/missing-id")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/bad-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"!room\"}");
    if (std.mem.startsWith(u8, target, "/number-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":[36,120]}");
    if (std.mem.startsWith(u8, target, "/long-id")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$" ++ @as([200]u8, @splat('x')) ++ "\"}");
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) return redirect(w);
    if (std.mem.startsWith(u8, target, "/slow")) try io.sleep(.fromMilliseconds(300), .awake);
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$sent\",\"extra\":1}");
}

fn handleCheck(io: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const not_found = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"Event not found.\"}";
    if (std.mem.startsWith(u8, target, "/check-encrypted")) return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}");
    if (std.mem.startsWith(u8, target, "/check-redacted")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/check-garbage")) return TestServer.replyJson(w, "200 OK", "oops");
    if (std.mem.startsWith(u8, target, "/check-forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/check-unrecognized")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/check-plain-404")) return TestServer.replyJson(w, "404 Not Found", "{}");
    if (std.mem.startsWith(u8, target, "/check-wrong-status")) return TestServer.replyJson(w, "400 Bad Request", not_found);
    if (std.mem.startsWith(u8, target, "/check-limited")) return TestServer.replyJson(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\"}");
    if (std.mem.startsWith(u8, target, "/check-gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/check-redirect")) return redirect(w);
    if (std.mem.startsWith(u8, target, "/check-drop")) return false;
    if (std.mem.startsWith(u8, target, "/slow")) try io.sleep(.fromMilliseconds(100), .awake);
    if (std.mem.startsWith(u8, target, "/check-stall")) state.stall();
    return TestServer.replyJson(w, "404 Not Found", not_found);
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

    var cases: [8]send.TextMessage = @splat(message);
    cases[0].room_id = "#alias:example.org";
    cases[1].room_id = "";
    cases[2].transaction_id = "";
    cases[3].transaction_id = ".";
    cases[4].transaction_id = "..";
    cases[5].transaction_id = "a\x00b";
    cases[6].transaction_id = "\xff";
    cases[7].body = "\xff";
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
    // The check takes 100 ms and the send 300 ms, so each alone would fit.
    try fixture.usePath("/slow");
    var outcome = try fixture.client.sendText(allocator, message, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(350), .clock = .awake } },
    });
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
}

test "sendText cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/limited", "/check-forbidden", "/check-encrypted" }) |path| {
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
