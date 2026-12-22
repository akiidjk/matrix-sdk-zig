const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const sync = matrix.sync;

const full_body = @embedFile("fixtures/sync_response.json");

fn replyWithRetryAfter(w: *std.Io.Writer, status: []const u8, body: []const u8) !bool {
    try w.print("HTTP/1.1 {s}\r\nRetry-After: 7\r\nContent-Length: {d}\r\n\r\n{s}", .{ status, body.len, body });
    return true;
}

test "parseBatch decodes every v1.19 section" {
    const doc = try sync.parseBatch(std.testing.allocator, full_body);
    defer doc.deinit();
    const batch = doc.value;
    try std.testing.expectEqualStrings("s72595_4483_1934", batch.next_batch);
    try std.testing.expectEqual(1, batch.presence.events.len);
    try std.testing.expectEqual(1, batch.account_data.events.len);
    try std.testing.expectEqual(1, batch.to_device.events.len);
    try std.testing.expectEqualStrings("@alice:example.com", batch.device_lists.changed[0]);
    try std.testing.expectEqualStrings("@bob:example.com", batch.device_lists.left[0]);
    try std.testing.expectEqual(20, batch.device_one_time_keys_count.map.get("signed_curve25519").?);
    try std.testing.expectEqualStrings("signed_curve25519", batch.device_unused_fallback_key_types.?[0]);

    const joined = batch.rooms.join.map.get("!726s6s6q:example.com").?;
    try std.testing.expectEqual(2, joined.summary.@"m.heroes".?.len);
    try std.testing.expectEqual(2, joined.summary.@"m.joined_member_count".?);
    try std.testing.expectEqual(0, joined.summary.@"m.invited_member_count".?);
    try std.testing.expectEqual(1, joined.state.events.len);
    try std.testing.expect(joined.state_after == null);
    try std.testing.expect(joined.timeline.limited);
    try std.testing.expectEqualStrings("t34-23535_0_0", joined.timeline.prev_batch.?);
    try std.testing.expectEqual(1, joined.ephemeral.events.len);
    try std.testing.expectEqual(1, joined.account_data.events.len);
    try std.testing.expectEqual(5, joined.unread_notifications.?.notification_count);
    try std.testing.expectEqual(3, joined.unread_thread_notifications.map.get("$threadroot").?.highlight_count);

    var message = try joined.timeline.events[1].decode(std.testing.allocator);
    defer message.deinit();
    try std.testing.expectEqualStrings("This is an example text message", message.value.content.message.body);
    try std.testing.expect(message.value.state_key == null);

    var name = try batch.rooms.invite.map.get("!696r7674:example.com").?.invite_state.events[0].decode(std.testing.allocator);
    defer name.deinit();
    try std.testing.expectEqualStrings("", name.value.state_key.?);

    try std.testing.expectEqual(1, batch.rooms.knock.map.get("!223asd456:example.com").?.knock_state.events.len);
    // An empty state_after is distinct from an absent one.
    try std.testing.expectEqual(0, batch.rooms.leave.map.get("!left:example.com").?.state_after.?.events.len);
}

test "parseBatch needs only next_batch" {
    const doc = try sync.parseBatch(std.testing.allocator, "{\"next_batch\":\"s1\"}");
    defer doc.deinit();
    try std.testing.expectEqual(0, doc.value.rooms.join.map.count());
    try std.testing.expect(doc.value.device_unused_fallback_key_types == null);
}

test "parseBatch reads null optional fields as absent" {
    const doc = try sync.parseBatch(std.testing.allocator,
        \\{"next_batch":"s","device_unused_fallback_key_types":null,"rooms":{"join":{"!r":{"timeline":{"prev_batch":null},"summary":{"m.heroes":null,"m.joined_member_count":null}}}}}
    );
    defer doc.deinit();
    try std.testing.expect(doc.value.device_unused_fallback_key_types == null);
    const joined = doc.value.rooms.join.map.get("!r").?;
    try std.testing.expect(joined.timeline.prev_batch == null);
    try std.testing.expect(joined.summary.@"m.heroes" == null and joined.summary.@"m.joined_member_count" == null);
}

test "hostile events cannot make a batch unreadable" {
    const deep = "{\"type\":\"x\",\"content\":{\"a\":" ++ @as([300]u8, @splat('[')) ++ @as([300]u8, @splat(']')) ++ "}}";
    const body = "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[ " ++ deep ++
        " , {\"type\":\"x\",\"type\":\"y\",\"content\":{}}, 7, null, {\"type\":\"ok\",\"content\":{}}]}}}}}";
    const doc = try sync.parseBatch(std.testing.allocator, body);
    defer doc.deinit();
    const events = doc.value.rooms.join.map.get("!r").?.timeline.events;
    try std.testing.expectEqual(5, events.len);
    try std.testing.expectEqualStrings(deep, events[0].bytes);
    for (events[0..4]) |event| try std.testing.expectError(error.InvalidEvent, event.decode(std.testing.allocator));
    var ok = try events[4].decode(std.testing.allocator);
    defer ok.deinit();
    try std.testing.expectEqualStrings("ok", ok.value.event_type);
}

test "parseBatch rejects malformed envelopes" {
    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"next_batch\":\"\"}",
        "{\"next_batch\":[65]}",
        "{\"next_batch\":\"s\",\"next_batch\":\"t\"}",
        "{\"next_batch\":\"s\"} trailing",
        "{\"next_batch\":\"s\",\"rooms\":[]}",
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"limited\":\"yes\"}}}}}",
        "{\"next_batch\":\"s\",\"device_one_time_keys_count\":{\"a\":-1}}",
        "{\"next_batch\":\"s\",\"device_one_time_keys_count\":{\"a\":\"1\"}}",
        "{\"next_batch\":\"s\",\"to_device\":{\"events\":[{]}}",
        "{\"next_batch\":\"s\",\"device_lists\":{\"changed\":[[65]]}}",
        "{\"next_batch\":\"s\",\"device_unused_fallback_key_types\":[[65]]}",
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"prev_batch\":[65]}}}}}",
        // The scanner announces the mismatched bracket as a token, which `skipValue` must never see.
        "{\"next_batch\":\"s\",\"to_device\":{\"events\":[1}}",
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[{}}}}}}",
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r\":{\"summary\":{\"m.heroes\":[[65]]}}}}}",
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r\":{\"summary\":{\"m.joined_member_count\":\"1\"}}}}}",
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r\":{\"unread_notifications\":{\"highlight_count\":1.0}}}}}",
    }) |body| try std.testing.expectError(error.InvalidSyncResponse, sync.parseBatch(std.testing.allocator, body));
}

test "a redacted message keeps its envelope" {
    const raw: sync.RawEvent = .{ .bytes =
        \\{"type":"m.room.message","event_id":"$r","sender":"@a:example.org","content":{},"unsigned":{"redacted_because":{}}}
    };
    var event = try raw.decode(std.testing.allocator);
    defer event.deinit();
    try std.testing.expect(event.value.content == .unknown);
    try std.testing.expectEqualStrings("$r", event.value.event_id.?.bytes);
}

test "batch and event decoding clean up after every allocation failure" {
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator) !void {
            const doc = try sync.parseBatch(allocator, full_body);
            defer doc.deinit();
            var event = try doc.value.account_data.events[0].decode(allocator);
            defer event.deinit();
        }
    }.run, .{});
}

const TestServer = @import("support/TestServer.zig");
const token = "synthetic_tok_access";
const sync_target = "/_matrix/client/v3/sync?timeout=";

fn handleSync(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\",\"soft_logout\":true}");
    if (std.mem.startsWith(u8, target, "/limited"))
        return replyWithRetryAfter(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":1500}");
    if (std.mem.startsWith(u8, target, "/retry") and state.requests.load(.acquire) == 1)
        return TestServer.replyJson(w, "503 Service Unavailable", "{}");
    if (std.mem.startsWith(u8, target, "/gateway")) return replyWithRetryAfter(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "{\"rooms\":{}}");
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: " ++ sync_target ++ "0\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    return TestServer.replyJson(w, "200 OK", full_body);
}

/// Skips the checks of `Session.init`, to test those of `sync`.
fn borrowed(base_url: []const u8, access_token: []const u8, scheme_policy: matrix.auth.SchemePolicy) matrix.auth.Session {
    return .{ .base_url = @constCast(base_url), .scheme_policy = scheme_policy, .user_id = @constCast("@alice:example.org"), .access_token = @constCast(access_token) };
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,

    fn init(self: *Fixture) !void {
        try self.server.start(std.testing.io, handleSync);
        self.client = .init(std.testing.allocator, std.testing.io);
    }

    fn deinit(self: *Fixture) void {
        self.client.deinit();
        self.server.deinit();
    }

    fn request(self: *Fixture, allocator: std.mem.Allocator, path: []const u8, options: sync.Options) !sync.Outcome {
        var buf: [128]u8 = undefined;
        return sync.sync(&self.client, allocator, &borrowed(try self.server.url(&buf, path), token, .allow_loopback_http), options);
    }
};

test "sync encodes its query and the outcome owns the batch" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var first = try fixture.request(allocator, "", .{});
    defer first.deinit(allocator);
    try std.testing.expectEqualStrings(sync_target ++ "0", fixture.server.lastTarget());
    try std.testing.expectEqualStrings("s72595_4483_1934", first.synced.batch().next_batch);

    var second = try fixture.request(allocator, "/base", .{
        .since = first.synced.batch().next_batch,
        .timeout_ms = 30_000,
        .filter = "{\"a\":\"&\"}",
        .full_state = true,
        .set_presence = .offline,
        .use_state_after = true,
    });
    defer second.deinit(allocator);
    try std.testing.expectEqualStrings("/base" ++ sync_target ++ "30000&since=s72595_4483_1934&filter=%7B%22a%22%3A%22%26%22%7D" ++
        "&full_state=true&set_presence=offline&use_state_after=true", fixture.server.lastTarget());
    try std.testing.expect(second == .synced);
}

test "Session.sync uses the session homeserver and token" {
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
        var outcome = try session.sync(&fixture.client, allocator, .{});
        defer outcome.deinit(allocator);
        if (std.mem.eql(u8, access_token, token)) {
            try std.testing.expect(outcome == .synced);
        } else {
            const err = outcome.failed.matrix_error.value;
            try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", err.errcode);
            try std.testing.expect(err.raw.object.get("soft_logout").?.bool);
        }
    }
}

test "sync classifies failures" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    const Case = struct { path: []const u8, options: sync.Options = .{}, expected: std.meta.Tag(sync.Failure), status: u16 = 0 };
    for ([_]Case{
        .{ .path = "/limited", .expected = .matrix_error, .status = 429 },
        .{ .path = "/gateway", .expected = .http_status, .status = 502 },
        .{ .path = "/redirect", .expected = .http_status, .status = 302 },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "", .options = .{ .max_body_bytes = 100 }, .expected = .response_too_large },
    }) |case| {
        var outcome = try fixture.request(allocator, case.path, case.options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
        switch (outcome.failed) {
            .matrix_error => |err| {
                try std.testing.expectEqual(case.status, err.value.status);
                try std.testing.expectEqual(1500, err.value.retry_after_ms.?);
                try std.testing.expectEqualStrings("7", err.retry_after.?);
            },
            .http_status => |status| {
                try std.testing.expectEqual(case.status, status.status);
                if (case.status == 502) try std.testing.expectEqualStrings("7", status.retry_after.?);
            },
            else => {},
        }
    }

    const before = fixture.server.requests.load(.acquire);
    var insecure = try sync.sync(&fixture.client, allocator, &borrowed("http://example.org", token, .allow_loopback_http), .{});
    defer insecure.deinit(allocator);
    try std.testing.expect(insecure.failed == .insecure_base_url);
    var bad_url = try sync.sync(&fixture.client, allocator, &borrowed("nope", token, .https_only), .{});
    defer bad_url.deinit(allocator);
    try std.testing.expect(bad_url.failed == .invalid_base_url);
    var bad_token = try sync.sync(&fixture.client, allocator, &borrowed("https://example.org", "a\r\nb", .https_only), .{});
    defer bad_token.deinit(allocator);
    try std.testing.expect(bad_token.failed == .invalid_access_token);
    try std.testing.expectEqual(before, fixture.server.requests.load(.acquire));
}

test "sync retries only when asked" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var outcome = try fixture.request(allocator, "/retry", .{ .retry = .{ .max_retries = 1, .initial_delay_ms = 0 } });
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .synced);
    try std.testing.expectEqual(2, fixture.server.requests.load(.acquire));
}

test "a long poll honors its deadline and cancellation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var outcome = try fixture.request(allocator, "/stall", .{
        .timeout_ms = 30_000,
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
    });
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
    try fixture.server.releaseStall();

    // Default deadline: cancellation must not wait for it.
    var buf: [128]u8 = undefined;
    const url = try fixture.server.url(&buf, "/stall");
    const options: sync.Options = .{ .timeout_ms = 30_000 };
    const session = borrowed(url, token, .allow_loopback_http);
    var future = try io.concurrent(sync.sync, .{ &fixture.client, allocator, &session, options });
    try fixture.server.expectCanceledAfterStall(&future, allocator);
    try fixture.server.releaseStall();
}

test "sync cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/limited" }) |path| {
        // Zig 0.17.0-safe sweep; see "login flow parsing and requests clean up after every allocation failure".
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
            const result = fixture.request(failing.allocator(), path, .{ .since = "s1" });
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
