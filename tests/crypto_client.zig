const std = @import("std");
const matrix = @import("matrix");
const crypto = @import("matrix_crypto");
const endpoints = crypto.endpoints;
const Client = crypto.Client;
const TestServer = @import("support/TestServer.zig");

const alice = "@alice:example.org";
const alice_device = "ALICE";
const bob = "@bob:example.org";
const bob_device = "BOB";
const room_id = "!room:example.org";
const encoded_room = "%21room%3Aexample.org";
const passphrase = "synthetic-client-passphrase";

fn makeSession(allocator: std.mem.Allocator, server: *const TestServer, base_path: []const u8, token: []const u8) !matrix.auth.Session {
    var buf: [128]u8 = undefined;
    return .init(allocator, .{
        .base_url = try server.url(&buf, base_path),
        .scheme_policy = .allow_loopback_http,
        .user_id = alice,
        .access_token = token,
        .device_id = alice_device,
    });
}

fn endpointHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/keys/upload")) {
        return TestServer.replyJson(w, "200 OK", "{\"one_time_key_counts\":{\"signed_curve25519\":1}}");
    }
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/keys/query")) {
        return TestServer.replyJson(w, "200 OK", "{\"device_keys\":{},\"failures\":{}}");
    }
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/keys/claim")) {
        return TestServer.replyJson(w, "200 OK", "{\"one_time_keys\":{},\"failures\":{}}");
    }
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/sendToDevice/m.room.encrypted/txn%2F1%3Aa%20b")) {
        return TestServer.replyJson(w, "200 OK", "{}");
    }
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
        if (state.target_hits.fetchAdd(1, .acq_rel) == 0) {
            return TestServer.replyJson(w, "503 Service Unavailable", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"retry me\"}");
        }
        return TestServer.replyJson(w, "200 OK", "{\"joined\":{\"@alice:example.org\":{\"display_name\":\"Alice\"},\"@bob:example.org\":{\"display_name\":\"Bob\"}}}");
    }
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/tx%2F99")) {
        return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$enc1:example.org\"}");
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/keys/upload")) {
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}");
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/keys/query")) {
        const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":1234}";
        try w.print("HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 5\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        return true;
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/keys/claim")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/redirected\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
        state.stall();
        return false;
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/bad-resp")) {
        return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"not-an-event-id\"}");
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/fail-503")) {
        return TestServer.replyJson(w, "503 Service Unavailable", "boom");
    }
    return error.UnexpectedTarget;
}

test "endpoints send exact methods, percent-encoded paths, auth headers, and bodies" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, endpointHandler);
    defer server.deinit();

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try makeSession(allocator, &server, "/sub", "tok-synth-123");
    defer session.deinit(allocator);

    // keys/upload
    {
        var out = try endpoints.uploadKeys(&http, allocator, &session, "{\"device_keys\":{}}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings("/sub/_matrix/client/v3/keys/upload", server.lastTarget());
        try std.testing.expectEqualStrings("Bearer tok-synth-123", server.lastHeader("authorization").?);
        try std.testing.expectEqualStrings("application/json", server.lastHeader("content-type").?);
        try std.testing.expectEqualStrings("{\"device_keys\":{}}", server.lastBody());
        try std.testing.expectEqualStrings("{\"one_time_key_counts\":{\"signed_curve25519\":1}}", out.ok);
    }

    // keys/query
    {
        var out = try endpoints.queryKeys(&http, allocator, &session, "{\"device_keys\":{\"@bob:example.org\":[]}}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings("/sub/_matrix/client/v3/keys/query", server.lastTarget());
        try std.testing.expectEqualStrings("{\"device_keys\":{\"@bob:example.org\":[]}}", server.lastBody());
    }

    // keys/claim
    {
        var out = try endpoints.claimKeys(&http, allocator, &session, "{\"one_time_keys\":{}}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings("/sub/_matrix/client/v3/keys/claim", server.lastTarget());
    }

    // sendToDevice with percent-encoded eventType and txnId
    {
        var out = try endpoints.sendToDevice(&http, allocator, &session, "m.room.encrypted", "txn/1:a b", "{\"messages\":{}}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .ok);
        try std.testing.expectEqualStrings("PUT", server.lastMethod());
        try std.testing.expectEqualStrings("/sub/_matrix/client/v3/sendToDevice/m.room.encrypted/txn%2F1%3Aa%20b", server.lastTarget());
        try std.testing.expectEqualStrings("Bearer tok-synth-123", server.lastHeader("authorization").?);
        try std.testing.expectEqualStrings("{\"messages\":{}}", server.lastBody());
    }

    // joined_members with opt-in GET retries (first hit returns 503, second succeeds)
    {
        var out = try endpoints.joinedMembers(&http, allocator, &session, room_id, .{
            .retry = .{ .max_retries = 1, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .joined);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
        try std.testing.expectEqualStrings("GET", server.lastMethod());
        try std.testing.expectEqualStrings("/sub/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members", server.lastTarget());
        try std.testing.expectEqual(@as(usize, 2), out.joined.user_ids.len);
        try std.testing.expectEqualStrings(alice, out.joined.user_ids[0]);
        try std.testing.expectEqualStrings(bob, out.joined.user_ids[1]);
    }

    // sendEncryptedEvent with percent-encoded roomId and txnId
    {
        var out = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, "tx/99", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .sent);
        try std.testing.expectEqualStrings("PUT", server.lastMethod());
        try std.testing.expectEqualStrings("/sub/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/tx%2F99", server.lastTarget());
        try std.testing.expectEqualStrings("$enc1:example.org", out.sent);
    }
}

test "endpoints validate inputs before connecting and preserve HTTP/Matrix errors" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, endpointHandler);
    defer server.deinit();

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();

    // HTTPS-only policy rejects plaintext http:// before connecting.
    {
        var buf: [128]u8 = undefined;
        var insecure_session: matrix.auth.Session = .{
            .base_url = try allocator.dupe(u8, try server.url(&buf, "")),
            .scheme_policy = .https_only,
            .user_id = try allocator.dupe(u8, alice),
            .access_token = try allocator.dupe(u8, "tok"),
        };
        defer insecure_session.deinit(allocator);

        var out = try endpoints.uploadKeys(&http, allocator, &insecure_session, "{}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .insecure_base_url);
        try std.testing.expectEqual(@as(usize, 0), server.requests.load(.acquire));
    }

    var session = try makeSession(allocator, &server, "", "tok");
    defer session.deinit(allocator);

    // Invalid txnId / eventType / roomId / non-object content rejected before I/O.
    for ([_][]const u8{ "", ".", "..", "a\x00b", "\xff" }) |bad_seg| {
        var td = try endpoints.sendToDevice(&http, allocator, &session, bad_seg, "ok", "{}", .{});
        defer td.deinit(allocator);
        try std.testing.expect(td == .failed and td.failed == .invalid_request);

        var td2 = try endpoints.sendToDevice(&http, allocator, &session, "m.dummy", bad_seg, "{}", .{});
        defer td2.deinit(allocator);
        try std.testing.expect(td2 == .failed and td2.failed == .invalid_request);

        var ev = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, bad_seg, "{}", .{});
        defer ev.deinit(allocator);
        try std.testing.expect(ev == .failed and ev.failed == .invalid_request);
    }
    var bad_room = try endpoints.joinedMembers(&http, allocator, &session, "not-a-room", .{});
    defer bad_room.deinit(allocator);
    try std.testing.expect(bad_room == .failed and bad_room.failed == .invalid_request);
    var bad_body = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, "ok", "[]", .{});
    defer bad_body.deinit(allocator);
    try std.testing.expect(bad_body == .failed and bad_body.failed == .invalid_request);
    try std.testing.expectEqual(@as(usize, 0), server.requests.load(.acquire));

    // 401 M_UNKNOWN_TOKEN preserved.
    {
        var out = try endpoints.uploadKeys(&http, allocator, &session, "{}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 401), out.failed.matrix_error.value.status);
        try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", out.failed.matrix_error.value.errcode);
    }

    // 429 M_LIMIT_EXCEEDED preserves retry_after_ms and Retry-After header.
    {
        var out = try endpoints.queryKeys(&http, allocator, &session, "{}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 429), out.failed.matrix_error.value.status);
        try std.testing.expectEqual(@as(?u64, 1234), out.failed.matrix_error.value.retry_after_ms);
        try std.testing.expectEqualStrings("5", out.failed.matrix_error.retry_after.?);
    }

    // 302 redirect is NOT followed.
    {
        var out = try endpoints.claimKeys(&http, allocator, &session, "{}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 302), out.failed.http_status.status);
    }

    // 503 non-Matrix response is single-attempt on PUT (even though status is retryable for GET).
    {
        const before = server.requests.load(.acquire);
        var out = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, "fail-503", "{}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 503), out.failed.http_status.status);
        try std.testing.expectEqual(before + 1, server.requests.load(.acquire));
    }

    // 200 with invalid event_id fails with invalid_response.
    {
        var out = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, "bad-resp", "{}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .invalid_response);
    }

    // Deadline timeout on stalled GET.
    {
        var out = try endpoints.joinedMembers(&http, allocator, &session, room_id, .{
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .transport);
        try std.testing.expectEqual(endpoints.TransportFailure.timeout, out.failed.transport);
        try server.releaseStall();
    }

    // Cancellation on stalled GET.
    {
        var future = try io.concurrent(endpoints.joinedMembers, .{ &http, allocator, &session, room_id, endpoints.GetOptions{} });
        try server.expectCanceledAfterStall(&future, allocator);
        try server.releaseStall();
    }
}

test "failed flushOutgoingRequests does not acknowledge and preserves 401 M_UNKNOWN_TOKEN" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, endpointHandler);
    defer server.deinit();

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try makeSession(allocator, &server, "", "expired-tok");
    defer session.deinit(allocator);

    const machine = try crypto.Machine.openMemory(alice, alice_device);
    defer machine.deinit() catch @panic("crypto shutdown failed");
    var client = Client.init(machine);

    var outcome = try client.flushOutgoingRequests(io, allocator, &http, &session, .{});
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .failed);
    try std.testing.expectEqual(@as(usize, 0), outcome.failed.sent_count);
    try std.testing.expectEqual(crypto.RequestKind.keys_upload, outcome.failed.kind.?);
    try std.testing.expect(outcome.failed.reason == .http);
    try std.testing.expect(outcome.failed.reason.http == .matrix_error);
    try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", outcome.failed.reason.http.matrix_error.value.errcode);

    // Request must STILL be pending in outgoingRequests.
    const pending = try machine.outgoingRequests(allocator);
    defer allocator.free(pending);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, pending, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.array.items.len > 0);
    try std.testing.expectEqualStrings("keys_upload", parsed.value.array.items[0].object.get("kind").?.string);

    // sendEncryptedText must also fail without sending any PUT /rooms/.../send.
    const reqs_before = server.requests.load(.acquire);
    var send_out = try client.sendEncryptedText(io, allocator, &http, &session, room_id, "txn-nope", "secret", .{
        .recipients = &.{bob},
    });
    defer send_out.deinit(allocator);
    try std.testing.expect(send_out == .failed);
    try std.testing.expect(std.mem.find(u8, server.lastTarget(), "/send/") == null);
    try std.testing.expectEqual(reqs_before + 1, server.requests.load(.acquire));
}

test "processSyncChanges reads matrix.sync.Batch and preserves provenance tags" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const machine = try crypto.Machine.openMemory(bob, bob_device);
    defer machine.deinit() catch @panic("crypto shutdown failed");
    var client = Client.init(machine);

    const raw_batch =
        \\{
        \\  "next_batch": "s1",
        \\  "to_device": {
        \\    "events": [
        \\      {"sender":"@alice:example.org","type":"m.dummy","content":{}},
        \\      {"sender":"@alice:example.org","type":"m.room.encrypted","content":{"algorithm":"m.olm.v1.curve25519-aes-sha2","sender_key":"invalid","ciphertext":{}}}
        \\    ]
        \\  },
        \\  "device_lists": {
        \\    "changed": ["@alice:example.org"],
        \\    "left": ["@carol:example.org"]
        \\  },
        \\  "device_one_time_keys_count": {"signed_curve25519": 42},
        \\  "device_unused_fallback_key_types": ["signed_curve25519"]
        \\}
    ;
    const doc = try matrix.sync.parseBatch(allocator, raw_batch);
    defer doc.deinit();

    const processed = try client.processSyncChanges(io, allocator, &doc.value);
    defer allocator.free(processed);
    const parsed = try matrix.parseJson(allocator, processed);
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 2), parsed.value.array.items.len);
    try std.testing.expectEqualStrings("plain_text", parsed.value.array.items[0].object.get("status").?.string);
    try std.testing.expectEqualStrings("invalid", parsed.value.array.items[1].object.get("status").?.string);
}

// Synthetic Matrix loopback server with full body support (keys/upload exceeds 16 KiB).
const SyntheticHomeserver = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    listener: std.Io.net.Server,
    task: std.Io.Future(void) = undefined,
    stopping: std.atomic.Value(bool) = .init(false),
    mutex: std.Io.Mutex = .init,
    device_keys: std.StringHashMapUnmanaged(std.StringHashMapUnmanaged([]u8)) = .empty,
    otks: std.StringHashMapUnmanaged(std.StringHashMapUnmanaged(std.StringHashMapUnmanaged([]u8))) = .empty,
    to_device_queues: std.StringHashMapUnmanaged(std.ArrayList([]u8)) = .empty,
    room_events: std.ArrayList([]u8) = .empty,
    event_counter: usize = 0,
    send_count: usize = 0,

    fn start(self: *SyntheticHomeserver, io: std.Io, allocator: std.mem.Allocator) !void {
        const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
        self.* = .{
            .io = io,
            .allocator = allocator,
            .listener = try addr.listen(io, .{ .reuse_address = true }),
        };
        errdefer self.listener.deinit(io);
        self.task = try io.concurrent(serve, .{self});
    }

    fn deinit(self: *SyntheticHomeserver) void {
        self.stopping.store(true, .release);
        self.task.cancel(self.io);
        self.listener.deinit(self.io);

        var dk_it = self.device_keys.iterator();
        while (dk_it.next()) |user_entry| {
            var dev_it = user_entry.value_ptr.iterator();
            while (dev_it.next()) |dev_entry| {
                self.allocator.free(dev_entry.key_ptr.*);
                self.allocator.free(dev_entry.value_ptr.*);
            }
            user_entry.value_ptr.deinit(self.allocator);
            self.allocator.free(user_entry.key_ptr.*);
        }
        self.device_keys.deinit(self.allocator);

        var otk_it = self.otks.iterator();
        while (otk_it.next()) |user_entry| {
            var dev_it = user_entry.value_ptr.iterator();
            while (dev_it.next()) |dev_entry| {
                var key_it = dev_entry.value_ptr.iterator();
                while (key_it.next()) |k| {
                    self.allocator.free(k.key_ptr.*);
                    self.allocator.free(k.value_ptr.*);
                }
                dev_entry.value_ptr.deinit(self.allocator);
                self.allocator.free(dev_entry.key_ptr.*);
            }
            user_entry.value_ptr.deinit(self.allocator);
            self.allocator.free(user_entry.key_ptr.*);
        }
        self.otks.deinit(self.allocator);

        var td_it = self.to_device_queues.iterator();
        while (td_it.next()) |entry| {
            for (entry.value_ptr.items) |ev| self.allocator.free(ev);
            entry.value_ptr.deinit(self.allocator);
            self.allocator.free(entry.key_ptr.*);
        }
        self.to_device_queues.deinit(self.allocator);

        for (self.room_events.items) |ev| self.allocator.free(ev);
        self.room_events.deinit(self.allocator);
    }

    fn url(self: *const SyntheticHomeserver, buf: []u8) ![]const u8 {
        return std.fmt.bufPrint(buf, "http://127.0.0.1:{d}", .{self.listener.socket.address.getPort()});
    }

    fn serve(self: *SyntheticHomeserver) void {
        while (!self.stopping.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch return;
            defer stream.close(self.io);
            self.handleConn(stream) catch {};
        }
    }

    fn handleConn(self: *SyntheticHomeserver, stream: std.Io.net.Stream) !void {
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = stream.reader(self.io, &rbuf);
        var writer = stream.writer(self.io, &wbuf);

        while (true) {
            var head: std.ArrayList(u8) = .empty;
            defer head.deinit(self.allocator);
            while (true) {
                var b: [1]u8 = undefined;
                reader.interface.readSliceAll(&b) catch |err| switch (err) {
                    error.EndOfStream => return,
                    else => return err,
                };
                try head.append(self.allocator, b[0]);
                if (head.items.len >= 4 and std.mem.eql(u8, head.items[head.items.len - 4 ..], "\r\n\r\n")) break;
            }
            const line_end = std.mem.find(u8, head.items, "\r\n") orelse return;
            var parts = std.mem.splitScalar(u8, head.items[0..line_end], ' ');
            const method = parts.next() orelse return;
            const target = parts.next() orelse return;
            const headers = head.items[line_end + 2 .. head.items.len - 2];

            var body_len: usize = 0;
            var auth_user: []const u8 = "";
            var lines = std.mem.splitSequence(u8, headers, "\r\n");
            while (lines.next()) |line| {
                const colon = std.mem.findScalar(u8, line, ':') orelse continue;
                const name = line[0..colon];
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                    body_len = try std.fmt.parseInt(usize, val, 10);
                } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
                    if (std.mem.eql(u8, val, "Bearer tok-alice")) auth_user = alice;
                    if (std.mem.eql(u8, val, "Bearer tok-bob")) auth_user = bob;
                }
            }
            const body = try self.allocator.alloc(u8, body_len);
            defer self.allocator.free(body);
            if (body_len > 0) try reader.interface.readSliceAll(body);

            var resp_body = try self.dispatch(method, target, auth_user, body);
            defer self.allocator.free(resp_body);
            try writer.interface.print("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ resp_body.len, resp_body });
            try writer.interface.flush();
            _ = &resp_body;
        }
    }

    fn dispatch(self: *SyntheticHomeserver, method: []const u8, target: []const u8, sender: []const u8, body: []const u8) ![]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/_matrix/client/v3/keys/upload")) {
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            if (parsed.object.get("device_keys")) |dk| {
                const dev = dk.object.get("device_id").?.string;
                const uid = dk.object.get("user_id").?.string;
                const gop = try self.device_keys.getOrPut(self.allocator, uid);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try self.allocator.dupe(u8, uid);
                    gop.value_ptr.* = .empty;
                }
                const dgop = try gop.value_ptr.getOrPut(self.allocator, dev);
                if (dgop.found_existing) {
                    self.allocator.free(dgop.value_ptr.*);
                } else {
                    dgop.key_ptr.* = try self.allocator.dupe(u8, dev);
                }
                dgop.value_ptr.* = try std.json.Stringify.valueAlloc(self.allocator, dk, .{});
            }
            var signed_count: usize = 0;
            if (parsed.object.get("one_time_keys")) |ok| {
                const dev = if (std.mem.eql(u8, sender, alice)) alice_device else bob_device;
                const u_gop = try self.otks.getOrPut(self.allocator, sender);
                if (!u_gop.found_existing) {
                    u_gop.key_ptr.* = try self.allocator.dupe(u8, sender);
                    u_gop.value_ptr.* = .empty;
                }
                const d_gop = try u_gop.value_ptr.getOrPut(self.allocator, dev);
                if (!d_gop.found_existing) {
                    d_gop.key_ptr.* = try self.allocator.dupe(u8, dev);
                    d_gop.value_ptr.* = .empty;
                }
                var it = ok.object.iterator();
                while (it.next()) |entry| {
                    const k_gop = try d_gop.value_ptr.getOrPut(self.allocator, entry.key_ptr.*);
                    if (k_gop.found_existing) {
                        self.allocator.free(k_gop.value_ptr.*);
                    } else {
                        k_gop.key_ptr.* = try self.allocator.dupe(u8, entry.key_ptr.*);
                    }
                    k_gop.value_ptr.* = try std.json.Stringify.valueAlloc(self.allocator, entry.value_ptr.*, .{});
                }
                signed_count = d_gop.value_ptr.count();
            }
            return std.json.Stringify.valueAlloc(self.allocator, .{
                .one_time_key_counts = .{ .signed_curve25519 = signed_count },
            }, .{});
        }

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/_matrix/client/v3/keys/query")) {
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            var dk_out: std.json.ObjectMap = .empty;
            var it = parsed.object.get("device_keys").?.object.iterator();
            while (it.next()) |entry| {
                var dev_out: std.json.ObjectMap = .empty;
                if (self.device_keys.get(entry.key_ptr.*)) |devs| {
                    var dit = devs.iterator();
                    while (dit.next()) |dentry| {
                        const val = try std.json.parseFromSliceLeaky(std.json.Value, a, dentry.value_ptr.*, .{});
                        try dev_out.put(a, dentry.key_ptr.*, val);
                    }
                }
                try dk_out.put(a, entry.key_ptr.*, .{ .object = dev_out });
            }
            return std.json.Stringify.valueAlloc(self.allocator, .{
                .device_keys = std.json.Value{ .object = dk_out },
                .failures = std.json.Value{ .object = .empty },
            }, .{});
        }

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/_matrix/client/v3/keys/claim")) {
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            var out_users: std.json.ObjectMap = .empty;
            var uit = parsed.object.get("one_time_keys").?.object.iterator();
            while (uit.next()) |uentry| {
                var out_devs: std.json.ObjectMap = .empty;
                var dit = uentry.value_ptr.object.iterator();
                while (dit.next()) |dentry| {
                    if (self.otks.getPtr(uentry.key_ptr.*)) |devs| {
                        if (devs.getPtr(dentry.key_ptr.*)) |keys| {
                            var kit = keys.iterator();
                            if (kit.next()) |kentry| {
                                const kname = kentry.key_ptr.*;
                                const kval_json = kentry.value_ptr.*;
                                const kval = try std.json.parseFromSliceLeaky(std.json.Value, a, kval_json, .{});
                                var claimed: std.json.ObjectMap = .empty;
                                try claimed.put(a, try a.dupe(u8, kname), kval);
                                try out_devs.put(a, dentry.key_ptr.*, .{ .object = claimed });
                                _ = keys.remove(kname);
                                self.allocator.free(kname);
                                self.allocator.free(kval_json);
                            }
                        }
                    }
                }
                try out_users.put(a, uentry.key_ptr.*, .{ .object = out_devs });
            }
            return std.json.Stringify.valueAlloc(self.allocator, .{
                .one_time_keys = std.json.Value{ .object = out_users },
                .failures = std.json.Value{ .object = .empty },
            }, .{});
        }

        if (std.mem.eql(u8, method, "PUT") and std.mem.startsWith(u8, target, "/_matrix/client/v3/sendToDevice/")) {
            const rest = target["/_matrix/client/v3/sendToDevice/".len..];
            const slash = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidTarget;
            const event_type = rest[0..slash];
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            var uit = parsed.object.get("messages").?.object.iterator();
            while (uit.next()) |uentry| {
                var dit = uentry.value_ptr.object.iterator();
                while (dit.next()) |dentry| {
                    const key = try std.fmt.allocPrint(a, "{s}|{s}", .{ uentry.key_ptr.*, dentry.key_ptr.* });
                    const gop = try self.to_device_queues.getOrPut(self.allocator, key);
                    if (!gop.found_existing) {
                        gop.key_ptr.* = try self.allocator.dupe(u8, key);
                        gop.value_ptr.* = .empty;
                    }
                    const ev_json = try std.json.Stringify.valueAlloc(self.allocator, .{
                        .sender = sender,
                        .type = event_type,
                        .content = dentry.value_ptr.*,
                    }, .{});
                    try gop.value_ptr.append(self.allocator, ev_json);
                }
            }
            return self.allocator.dupe(u8, "{}");
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
            return self.allocator.dupe(u8, "{\"joined\":{\"@alice:example.org\":{},\"@bob:example.org\":{}}}");
        }

        if (std.mem.eql(u8, method, "PUT") and std.mem.startsWith(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/")) {
            self.event_counter += 1;
            self.send_count += 1;
            const event_id = try std.fmt.allocPrint(a, "$enc-{d}:example.org", .{self.event_counter});
            const content_val = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            const ev_json = try std.json.Stringify.valueAlloc(self.allocator, .{
                .type = "m.room.encrypted",
                .sender = sender,
                .event_id = event_id,
                .origin_server_ts = self.event_counter,
                .content = content_val,
            }, .{});
            try self.room_events.append(self.allocator, ev_json);
            return std.json.Stringify.valueAlloc(self.allocator, .{ .event_id = event_id }, .{});
        }

        return error.UnexpectedTarget;
    }

    fn takeToDeviceBatch(self: *SyntheticHomeserver, allocator: std.mem.Allocator, user: []const u8, device: []const u8) ![]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        const key = try std.fmt.allocPrint(allocator, "{s}|{s}", .{ user, device });
        defer allocator.free(key);
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        try out.writer.writeAll("{\"next_batch\":\"s1\",\"to_device\":{\"events\":[");
        if (self.to_device_queues.getPtr(key)) |queue| {
            for (queue.items, 0..) |ev, i| {
                if (i > 0) try out.writer.writeByte(',');
                try out.writer.writeAll(ev);
                self.allocator.free(ev);
            }
            queue.clearRetainingCapacity();
        }
        try out.writer.writeAll("]}}");
        return out.toOwnedSlice();
    }
};

test "full synthetic loopback round-trip encrypts, delivers to-device, decrypts, and survives restart" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var alice_tmp = std.testing.tmpDir(.{});
    defer alice_tmp.cleanup();
    var bob_tmp = std.testing.tmpDir(.{});
    defer bob_tmp.cleanup();
    const alice_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/crypto", .{alice_tmp.sub_path});
    defer allocator.free(alice_path);
    const bob_path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/crypto", .{bob_tmp.sub_path});
    defer allocator.free(bob_path);

    var server: SyntheticHomeserver = undefined;
    try server.start(io, allocator);
    defer server.deinit();
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf);

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var alice_session = try matrix.auth.Session.init(allocator, .{
        .base_url = base_url,
        .scheme_policy = .allow_loopback_http,
        .user_id = alice,
        .access_token = "tok-alice",
        .device_id = alice_device,
    });
    defer alice_session.deinit(allocator);
    var bob_session = try matrix.auth.Session.init(allocator, .{
        .base_url = base_url,
        .scheme_policy = .allow_loopback_http,
        .user_id = bob,
        .access_token = "tok-bob",
        .device_id = bob_device,
    });
    defer bob_session.deinit(allocator);

    const alice_machine = try crypto.Machine.openSqlite(alice_path, passphrase, alice, alice_device);
    defer alice_machine.deinit() catch @panic("crypto shutdown failed");
    var bob_machine: ?*crypto.Machine = try crypto.Machine.openSqlite(bob_path, passphrase, bob, bob_device);
    defer if (bob_machine) |m| m.deinit() catch @panic("crypto shutdown failed");

    var alice_client = Client.init(alice_machine);
    var bob_client = Client.init(bob_machine.?);

    // Bob uploads his keys first so Alice can query & claim them.
    var bob_flush = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
    defer bob_flush.deinit(allocator);
    try std.testing.expect(bob_flush == .flushed and bob_flush.flushed >= 1);

    // Alice sends first encrypted text (fetches joined_members, uploads keys, queries, claims, shares room key, encrypts, sends).
    var first_send = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, room_id, "txn-first", "hello encrypted world", .{});
    defer first_send.deinit(allocator);
    try std.testing.expect(first_send == .sent);
    try std.testing.expectEqualStrings("$enc-1:example.org", first_send.sent);

    // Bob receives to-device via processSyncChanges.
    const td_batch = try server.takeToDeviceBatch(allocator, bob, bob_device);
    defer allocator.free(td_batch);
    const parsed_batch = try matrix.sync.parseBatch(allocator, td_batch);
    defer parsed_batch.deinit();
    const processed = try bob_client.processSyncChanges(io, allocator, &parsed_batch.value);
    defer allocator.free(processed);
    const parsed_proc = try matrix.parseJson(allocator, processed);
    defer parsed_proc.deinit();
    try std.testing.expectEqual(@as(usize, 1), parsed_proc.value.array.items.len);
    try std.testing.expectEqualStrings("decrypted", parsed_proc.value.array.items[0].object.get("status").?.string);

    // Bob decrypts Alice's encrypted room event and inspects encryption_info.
    const first_raw: matrix.sync.RawEvent = .{ .bytes = server.room_events.items[0] };
    var first_dec = try bob_client.decryptRoomEvent(allocator, room_id, first_raw);
    defer first_dec.deinit(allocator);
    try std.testing.expectEqualStrings("m.room.message", first_dec.event.object.get("type").?.string);
    try std.testing.expectEqualStrings("hello encrypted world", first_dec.event.object.get("content").?.object.get("body").?.string);
    try std.testing.expect(first_dec.encryption_info == .object);
    try std.testing.expectEqualStrings(alice, first_dec.encryption_info.object.get("sender").?.string);

    // Alice sends a follow-up message reusing the existing Megolm session.
    var second_send = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, room_id, "txn-second", "follow-up message", .{
        .recipients = &.{ alice, bob },
    });
    defer second_send.deinit(allocator);
    try std.testing.expect(second_send == .sent);
    try std.testing.expectEqualStrings("$enc-2:example.org", second_send.sent);

    // Reopen Bob's passphrase-protected SQLite crypto store and decrypt both events.
    const old_bob = bob_machine.?;
    bob_machine = null;
    try old_bob.deinit();
    bob_machine = try crypto.Machine.openSqlite(bob_path, passphrase, bob, bob_device);
    bob_client = Client.init(bob_machine.?);

    var replay_first = try bob_client.decryptRoomEvent(allocator, room_id, first_raw);
    defer replay_first.deinit(allocator);
    try std.testing.expectEqualStrings("hello encrypted world", replay_first.event.object.get("content").?.object.get("body").?.string);

    const second_raw: matrix.sync.RawEvent = .{ .bytes = server.room_events.items[1] };
    var replay_second = try bob_client.decryptRoomEvent(allocator, room_id, second_raw);
    defer replay_second.deinit(allocator);
    try std.testing.expectEqualStrings("follow-up message", replay_second.event.object.get("content").?.object.get("body").?.string);
}

test "endpoints and Client survive allocation failures without leaking" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, endpointHandler);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try makeSession(allocator, &server, "/sub", "tok-oom");
    defer session.deinit(allocator);

    const raw_batch =
        \\{"next_batch":"s1","device_lists":{"changed":["@alice:example.org"],"left":[]},"device_one_time_keys_count":{"signed_curve25519":1}}
    ;
    const doc = try matrix.sync.parseBatch(allocator, raw_batch);
    defer doc.deinit();

    var result: anyerror!void = undefined;
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(out: *anyerror!void, s_http: *matrix.HttpClient, s_session: *const matrix.auth.Session, s_batch: *const matrix.sync.Batch, s_io: std.Io) void {
            out.* = sweep(s_http, s_session, s_batch, s_io);
        }

        fn sweep(s_http: *matrix.HttpClient, s_session: *const matrix.auth.Session, s_batch: *const matrix.sync.Batch, s_io: std.Io) !void {
            const machine = try crypto.Machine.openMemory(alice, alice_device);
            defer machine.deinit() catch @panic("crypto shutdown failed");
            var client = Client.init(machine);

            try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseSync, .{ &client, s_io, s_batch });
            try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseEndpoints, .{ s_http, s_session });
        }

        fn exerciseSync(alloc: std.mem.Allocator, client: *Client, s_io: std.Io, batch: *const matrix.sync.Batch) !void {
            const out = try client.processSyncChanges(s_io, alloc, batch);
            alloc.free(out);
        }

        fn exerciseEndpoints(alloc: std.mem.Allocator, s_http: *matrix.HttpClient, s_session: *const matrix.auth.Session) !void {
            var up = try endpoints.uploadKeys(s_http, alloc, s_session, "{}", .{});
            up.deinit(alloc);
            var send = try endpoints.sendEncryptedEvent(s_http, alloc, s_session, room_id, "tx/99", "{}", .{});
            send.deinit(alloc);
        }
    }.run, .{ &result, &http, &session, &doc.value, io });
    worker.join();
    try result;
}
