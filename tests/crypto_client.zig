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

fn makeSession(allocator: std.mem.Allocator, server: *const TestServer, base_path: []const u8, user_id: []const u8, device_id: ?[]const u8, token: []const u8) !matrix.auth.Session {
    var buf: [128]u8 = undefined;
    return .init(allocator, .{
        .base_url = try server.url(&buf, base_path),
        .scheme_policy = .allow_loopback_http,
        .user_id = user_id,
        .access_token = token,
        .device_id = device_id,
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
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/rooms/" ++ encoded_room ++ "/state/m.room.encryption/")) {
        if (state.target_hits.fetchAdd(1, .acq_rel) == 0) {
            return TestServer.replyJson(w, "503 Service Unavailable", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"retry me\"}");
        }
        return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_ms\":604800000,\"rotation_period_msgs\":100}");
    }
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
        return TestServer.replyJson(w, "200 OK", "{\"joined\":{\"@alice:example.org\":{\"display_name\":\"Alice\"},\"@bob:example.org\":{\"display_name\":\"Bob\"}}}");
    }
    if (std.mem.eql(u8, target, "/sub/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/tx%2F99")) {
        return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$enc1:example.org\"}");
    }
    if (std.mem.eql(u8, target, "/badmem/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
        return TestServer.replyJson(w, "200 OK", "{\"joined\":{\"@alice:example.org\":{},\"not-a-user\":{}}}");
    }
    if (std.mem.eql(u8, target, "/errcodejm/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
        return TestServer.replyJson(w, "200 OK", "{\"joined\":{},\"errcode\":\"M_UNKNOWN\"}");
    }
    if (std.mem.eql(u8, target, "/wrap200/_matrix/client/v3/keys/upload")) {
        return TestServer.replyJson(w, "200 OK", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"wrapped\"}");
    }
    if (std.mem.eql(u8, target, "/wrapnum200/_matrix/client/v3/keys/upload")) {
        return TestServer.replyJson(w, "200 OK", "{\"errcode\":123}");
    }
    if (std.mem.eql(u8, target, "/dropconn/_matrix/client/v3/keys/upload")) {
        return false; // Close connection without sending a response.
    }
    if (std.mem.eql(u8, target, "/stall/_matrix/client/v3/keys/upload")) {
        state.stall();
        return false;
    }
    if (std.mem.eql(u8, target, "/badjson200/_matrix/client/v3/keys/upload")) {
        return TestServer.replyJson(w, "200 OK", "not-json");
    }
    if (std.mem.eql(u8, target, "/err403/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
        return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"not in room\"}");
    }
    if (std.mem.eql(u8, target, "/err500/_matrix/client/v3/keys/upload")) {
        return TestServer.replyJson(w, "500 Internal Server Error", "boom");
    }
    if (std.mem.eql(u8, target, "/unenc/_matrix/client/v3/rooms/" ++ encoded_room ++ "/state/m.room.encryption/")) {
        return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"not encrypted\"}");
    }
    if (std.mem.eql(u8, target, "/unsup/_matrix/client/v3/rooms/" ++ encoded_room ++ "/state/m.room.encryption/")) {
        return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"org.example.future\"}");
    }
    if (std.mem.eql(u8, target, "/badrot/_matrix/client/v3/rooms/" ++ encoded_room ++ "/state/m.room.encryption/")) {
        return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":\"1\"}");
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
    var session = try makeSession(allocator, &server, "/sub", alice, alice_device, "tok-synth-123");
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

    // roomEncryption with opt-in GET retries (503 -> 200)
    {
        var out = try endpoints.roomEncryption(&http, allocator, &session, room_id, .{
            .retry = .{ .max_retries = 1, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer out.deinit();
        try std.testing.expect(out == .encrypted);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
        try std.testing.expectEqual(@as(?u64, 604800000), out.encrypted.rotation_period_ms);
        try std.testing.expectEqual(@as(?u64, 100), out.encrypted.rotation_period_msgs);
    }

    // joined_members
    {
        var out = try endpoints.joinedMembers(&http, allocator, &session, room_id, .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .joined);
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

test "endpoints validate JSON, room encryption, member IDs cleanly without leaks, and preserve errors" {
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

        const s = &insecure_session;
        inline for (.{
            .{ endpoints.uploadKeys, .{ "{}", endpoints.Options{} } },
            .{ endpoints.uploadSigningKeys, .{ "{}", null, endpoints.Options{} } },
            .{ endpoints.sendToDevice, .{ "m.dummy", "t", "{}", endpoints.Options{} } },
            .{ endpoints.roomEncryption, .{ room_id, endpoints.GetOptions{} } },
            .{ endpoints.joinedMembers, .{ room_id, endpoints.GetOptions{} } },
            .{ endpoints.sendRoomEvent, .{ room_id, "m.room.message", "t", "{}", endpoints.Options{} } },
            .{ endpoints.backupVersion, .{ null, endpoints.GetOptions{} } },
            .{ endpoints.deleteBackupVersion, .{ "1", endpoints.Options{} } },
            .{ endpoints.uploadRoomKeys, .{ "1", "{}", endpoints.Options{} } },
            .{ endpoints.setAccountData, .{ "org.example", "{}", endpoints.Options{} } },
        }) |call| {
            var out = try @call(.auto, call[0], .{ &http, allocator, s } ++ call[1]);
            defer if (@typeInfo(@TypeOf(@TypeOf(out).deinit)).@"fn".param_types.len == 1) out.deinit() else out.deinit(allocator);
            try std.testing.expect(out == .failed and out.failed == .insecure_base_url);
        }
        try std.testing.expectEqual(@as(usize, 0), server.requests.load(.acquire));
    }

    var session = try makeSession(allocator, &server, "", alice, alice_device, "tok");
    defer session.deinit(allocator);

    // Malformed / non-object JSON rejected BEFORE connecting on all JSON mutation endpoints.
    for ([_][]const u8{ "[]", "{}{}", "{bad}", "" }) |bad_json| {
        var up = try endpoints.uploadKeys(&http, allocator, &session, bad_json, .{});
        defer up.deinit(allocator);
        try std.testing.expect(up == .failed and up.failed == .invalid_request);
        var q = try endpoints.queryKeys(&http, allocator, &session, bad_json, .{});
        defer q.deinit(allocator);
        try std.testing.expect(q == .failed and q.failed == .invalid_request);
        var c = try endpoints.claimKeys(&http, allocator, &session, bad_json, .{});
        defer c.deinit(allocator);
        try std.testing.expect(c == .failed and c.failed == .invalid_request);
        var td = try endpoints.sendToDevice(&http, allocator, &session, "m.dummy", "ok", bad_json, .{});
        defer td.deinit(allocator);
        try std.testing.expect(td == .failed and td.failed == .invalid_request);
        var ev = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, "ok", bad_json, .{});
        defer ev.deinit(allocator);
        try std.testing.expect(ev == .failed and ev.failed == .invalid_request);
    }

    // Invalid path segments rejected before I/O.
    for ([_][]const u8{ "", ".", "..", "a\x00b", "\xff" }) |bad_seg| {
        var td = try endpoints.sendToDevice(&http, allocator, &session, bad_seg, "ok", "{}", .{});
        defer td.deinit(allocator);
        try std.testing.expect(td == .failed and td.failed == .invalid_request);
        var ev = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, bad_seg, "{}", .{});
        defer ev.deinit(allocator);
        try std.testing.expect(ev == .failed and ev.failed == .invalid_request);
    }
    var bad_room = try endpoints.joinedMembers(&http, allocator, &session, "not-a-room", .{});
    defer bad_room.deinit(allocator);
    try std.testing.expect(bad_room == .failed and bad_room.failed == .invalid_request);
    try std.testing.expectEqual(@as(usize, 0), server.requests.load(.acquire));

    // Invalid member ID after a valid member ID must free prior allocations without leaking.
    {
        var badmem_session = try makeSession(allocator, &server, "/badmem", alice, alice_device, "tok");
        defer badmem_session.deinit(allocator);
        var out = try endpoints.joinedMembers(&http, allocator, &badmem_session, room_id, .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .invalid_response);
    }

    // The error of a refused member list reaches the caller.
    {
        var forbidden = try makeSession(allocator, &server, "/err403", alice, alice_device, "tok");
        defer forbidden.deinit(allocator);
        var out = try endpoints.joinedMembers(&http, allocator, &forbidden, room_id, .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .matrix_error);
        try std.testing.expectEqualStrings("M_FORBIDDEN", out.failed.matrix_error.value.errcode);
    }

    // Top-level errcode key on HTTP 200 joined_members is rejected.
    {
        var errcode_jm = try makeSession(allocator, &server, "/errcodejm", alice, alice_device, "tok");
        defer errcode_jm.deinit(allocator);
        var out = try endpoints.joinedMembers(&http, allocator, &errcode_jm, room_id, .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .invalid_response);
    }

    // roomEncryption failure cases: 404 M_NOT_FOUND, unsupported algorithm, invalid rotation token.
    {
        var unenc = try makeSession(allocator, &server, "/unenc", alice, alice_device, "tok");
        defer unenc.deinit(allocator);
        var out = try endpoints.roomEncryption(&http, allocator, &unenc, room_id, .{});
        defer out.deinit();
        try std.testing.expect(out == .failed and out.failed == .not_encrypted);

        var unsup = try makeSession(allocator, &server, "/unsup", alice, alice_device, "tok");
        defer unsup.deinit(allocator);
        var out2 = try endpoints.roomEncryption(&http, allocator, &unsup, room_id, .{});
        defer out2.deinit();
        try std.testing.expect(out2 == .failed and out2.failed == .unsupported_encryption);

        var badrot = try makeSession(allocator, &server, "/badrot", alice, alice_device, "tok");
        defer badrot.deinit(allocator);
        var out3 = try endpoints.roomEncryption(&http, allocator, &badrot, room_id, .{});
        defer out3.deinit();
        try std.testing.expect(out3 == .failed and out3.failed == .invalid_response);
    }

    // 401 M_UNKNOWN_TOKEN, 429 retry metadata, 302 no redirect, 503 single-attempt PUT, invalid event_id.
    {
        var out = try endpoints.uploadKeys(&http, allocator, &session, "{}", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 401), out.failed.matrix_error.value.status);
        try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", out.failed.matrix_error.value.errcode);

        var q = try endpoints.queryKeys(&http, allocator, &session, "{}", .{});
        defer q.deinit(allocator);
        try std.testing.expect(q == .failed and q.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 429), q.failed.matrix_error.value.status);
        try std.testing.expectEqual(@as(?u64, 1234), q.failed.matrix_error.value.retry_after_ms);
        try std.testing.expectEqualStrings("5", q.failed.matrix_error.retry_after.?);

        var c = try endpoints.claimKeys(&http, allocator, &session, "{}", .{});
        defer c.deinit(allocator);
        try std.testing.expect(c == .failed and c.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 302), c.failed.http_status.status);

        const before = server.requests.load(.acquire);
        var s503 = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, "fail-503", "{}", .{});
        defer s503.deinit(allocator);
        try std.testing.expect(s503 == .failed and s503.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 503), s503.failed.http_status.status);
        try std.testing.expectEqual(before + 1, server.requests.load(.acquire));

        var bad = try endpoints.sendEncryptedEvent(&http, allocator, &session, room_id, "bad-resp", "{}", .{});
        defer bad.deinit(allocator);
        try std.testing.expect(bad == .failed and bad.failed == .invalid_response);
    }

    // Deadline timeout & cancellation on stalled GET.
    {
        var out = try endpoints.joinedMembers(&http, allocator, &session, room_id, .{
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, out.failed.transport);
        try server.releaseStall();

        var future = try io.concurrent(endpoints.joinedMembers, .{ &http, allocator, &session, room_id, endpoints.GetOptions{} });
        try server.expectCanceledAfterStall(&future, allocator);
        try server.releaseStall();
    }
}

test "session mismatch and expired deadlines fail before any network I/O" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, endpointHandler);
    defer server.deinit();

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();

    const machine = try crypto.Machine.openMemory(alice, alice_device);
    defer machine.deinit() catch @panic("crypto shutdown failed");
    var client = Client.init(allocator, machine);
    defer client.deinit();

    // Wrong user, wrong device, missing device.
    var wrong_user = try makeSession(allocator, &server, "/sub", bob, alice_device, "tok");
    defer wrong_user.deinit(allocator);
    var wrong_dev = try makeSession(allocator, &server, "/sub", alice, "OTHER", "tok");
    defer wrong_dev.deinit(allocator);
    var no_dev = try makeSession(allocator, &server, "/sub", alice, null, "tok");
    defer no_dev.deinit(allocator);

    for ([_]*const matrix.auth.Session{ &wrong_user, &wrong_dev, &no_dev }) |sess| {
        var f = try client.flushOutgoingRequests(io, allocator, &http, sess, .{});
        defer f.deinit(allocator);
        try std.testing.expect(f == .failed and f.failed.reason == .session_mismatch);

        var s = try client.sendEncryptedText(io, allocator, &http, sess, .{ .room_id = room_id, .transaction_id = "t1", .body = "hi" }, .{});
        defer s.deinit(allocator);
        try std.testing.expect(s == .failed and s.failed == .session_mismatch);
    }
    try std.testing.expectEqual(@as(usize, 0), server.requests.load(.acquire));

    // Already-expired deadline stops before making any HTTP call.
    var ok_session = try makeSession(allocator, &server, "/sub", alice, alice_device, "tok");
    defer ok_session.deinit(allocator);
    const expired_deadline: std.Io.Timeout = .{ .deadline = std.Io.Clock.Timestamp.now(io, .awake) };
    var f_to = try client.flushOutgoingRequests(io, allocator, &http, &ok_session, .{ .timeout = expired_deadline });
    defer f_to.deinit(allocator);
    try std.testing.expect(f_to == .failed and f_to.failed.reason == .http and f_to.failed.reason.http == .transport);
    try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, f_to.failed.reason.http.transport);

    var s_to = try client.sendEncryptedText(io, allocator, &http, &ok_session, .{ .room_id = room_id, .transaction_id = "t2", .body = "hi" }, .{ .timeout = expired_deadline });
    defer s_to.deinit(allocator);
    try std.testing.expect(s_to == .failed and s_to.failed == .http and s_to.failed.http == .transport);
    try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, s_to.failed.http.transport);
    try std.testing.expectEqual(@as(usize, 0), server.requests.load(.acquire));

    // Lock contention honors caller's deadline while another call is stalled in flight.
    var stall_session = try makeSession(allocator, &server, "/stall", alice, alice_device, "tok");
    defer stall_session.deinit(allocator);
    var holder = try io.concurrent(Client.flushOutgoingRequests, .{
        &client,
        io,
        allocator,
        &http,
        &stall_session,
        Client.RequestOptions{},
    });
    defer {
        server.releaseStall() catch {};
        if (holder.cancel(io)) |result| {
            var owned = result;
            owned.deinit(allocator);
        } else |_| {}
    }
    try server.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });

    const wait_start = std.Io.Clock.Timestamp.now(io, .awake);
    var waiter = try client.flushOutgoingRequests(io, allocator, &http, &ok_session, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } },
    });
    defer waiter.deinit(allocator);
    try std.testing.expect(waiter == .failed and waiter.failed.reason == .http and waiter.failed.reason.http == .transport);
    try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, waiter.failed.reason.http.transport);

    var waiter_send = try client.sendEncryptedText(io, allocator, &http, &ok_session, .{ .room_id = room_id, .transaction_id = "t-contend", .body = "hi" }, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } },
    });
    defer waiter_send.deinit(allocator);
    try std.testing.expect(waiter_send == .failed and waiter_send.failed == .http and waiter_send.failed.http == .transport);
    try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, waiter_send.failed.http.transport);

    // Both waiters must time out promptly at ~50ms, well before the holder's 30s default timeout.
    const elapsed_ns = std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds - wait_start.raw.nanoseconds;
    try std.testing.expect(@divTrunc(elapsed_ns, std.time.ns_per_ms) < 5_000);

    try server.releaseStall();
    const holder_out = try holder.await(io);
    try std.testing.expect(holder_out == .failed and holder_out.failed.reason == .http and holder_out.failed.reason.http == .transport);

    // Send one sentinel request to flush any queued connections on the single-threaded server;
    // total requests must equal exactly 2 (holder + sentinel), proving neither waiter hit HTTP.
    var sentinel = try endpoints.joinedMembers(&http, allocator, &ok_session, room_id, .{});
    defer sentinel.deinit(allocator);
    try std.testing.expect(sentinel == .joined);
    try std.testing.expectEqual(@as(usize, 2), server.requests.load(.acquire));
}

test "failed flushOutgoingRequests never acknowledges on 401, 500, wrapped-errcode 200, or invalid JSON 200" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, endpointHandler);
    defer server.deinit();

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    const machine = try crypto.Machine.openMemory(alice, alice_device);
    defer machine.deinit() catch @panic("crypto shutdown failed");
    var client = Client.init(allocator, machine);
    defer client.deinit();

    const cases = [_]struct { path: []const u8, kind: enum { matrix, invalid, transport, status500 } }{
        .{ .path = "", .kind = .matrix },
        .{ .path = "/err500", .kind = .status500 },
        .{ .path = "/wrap200", .kind = .invalid },
        .{ .path = "/wrapnum200", .kind = .invalid },
        .{ .path = "/badjson200", .kind = .invalid },
        .{ .path = "/dropconn", .kind = .transport },
    };

    for (cases) |case| {
        var session = try makeSession(allocator, &server, case.path, alice, alice_device, "tok");
        defer session.deinit(allocator);

        var outcome = try client.flushOutgoingRequests(io, allocator, &http, &session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed);
        try std.testing.expectEqual(@as(usize, 0), outcome.failed.sent_count);
        try std.testing.expectEqual(crypto.RequestKind.keys_upload, outcome.failed.kind.?);
        switch (case.kind) {
            .matrix => {
                try std.testing.expect(outcome.failed.reason.http == .matrix_error);
                try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", outcome.failed.reason.http.matrix_error.value.errcode);
            },
            .invalid => try std.testing.expect(outcome.failed.reason.http == .invalid_response),
            .transport => try std.testing.expect(outcome.failed.reason.http == .transport),
            .status500 => try std.testing.expectEqual(@as(u16, 500), outcome.failed.reason.http.http_status.status),
        }

        // Request must still be pending after every failure kind.
        const pending = try machine.outgoingRequests(allocator);
        defer allocator.free(pending);
        const parsed = try matrix.parseJson(allocator, pending);
        defer parsed.deinit();
        try std.testing.expect(parsed.value.array.items.len > 0);
        try std.testing.expectEqualStrings("keys_upload", parsed.value.array.items[0].object.get("kind").?.string);
    }

    // Same user/device after token refresh succeeds.
    var refreshed = try makeSession(allocator, &server, "/sub", alice, alice_device, "tok-refreshed");
    defer refreshed.deinit(allocator);
    var ok_flush = try client.flushOutgoingRequests(io, allocator, &http, &refreshed, .{});
    defer ok_flush.deinit(allocator);
    try std.testing.expect(ok_flush == .flushed and ok_flush.flushed >= 1);
}

test "processSyncChanges preserves provenance tags and reflects device list / OTK changes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const machine = try crypto.Machine.openMemory(bob, bob_device);
    defer machine.deinit() catch @panic("crypto shutdown failed");
    var client = Client.init(allocator, machine);
    defer client.deinit();

    // Acknowledge initial keys_upload so outgoingRequests is empty.
    {
        const initial_req = try machine.outgoingRequests(allocator);
        defer allocator.free(initial_req);
        const doc = try matrix.parseJson(allocator, initial_req);
        defer doc.deinit();
        const req = doc.value.array.items[0].object;
        const count = req.get("body").?.object.get("one_time_keys").?.object.count();
        const resp = try std.fmt.allocPrint(allocator, "{{\"one_time_key_counts\":{{\"signed_curve25519\":{d}}}}}", .{count});
        defer allocator.free(resp);
        try machine.markRequestAsSent(req.get("id").?.string, .keys_upload, resp);
    }

    // Reporting 0 unclaimed OTKs + changed user must trigger a new keys_upload outgoing request.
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
        \\  "device_one_time_keys_count": {"signed_curve25519": 0},
        \\  "device_unused_fallback_key_types": []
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

    const outgoing = try machine.outgoingRequests(allocator);
    defer allocator.free(outgoing);
    const out_parsed = try matrix.parseJson(allocator, outgoing);
    defer out_parsed.deinit();
    var saw_upload = false;
    for (out_parsed.value.array.items) |item| {
        if (std.mem.eql(u8, item.object.get("kind").?.string, "keys_upload")) saw_upload = true;
    }
    try std.testing.expect(saw_upload);
}

test "processSyncChanges refuses more to-device events than any server sends" {
    const allocator = std.testing.allocator;
    const machine = try crypto.Machine.openMemory(bob, bob_device);
    defer machine.deinit() catch @panic("crypto shutdown failed");
    var client = Client.init(allocator, machine);
    defer client.deinit();
    const events = try allocator.alloc(matrix.sync.RawEvent, 65_537);
    defer allocator.free(events);
    @memset(events, .{ .bytes = "{}" });
    try std.testing.expectError(error.InvalidArgument, client.processSyncChanges(std.testing.io, allocator, &.{ .next_batch = "s", .to_device = .{ .events = events } }));
}

// Synthetic Matrix loopback server with full body support (keys/upload exceeds 16 KiB)
// and configurable fault injection, encryption settings, and room membership.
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
    /// Target and body of every request.
    traffic: std.ArrayList(u8) = .empty,
    txn_event_ids: std.StringHashMapUnmanaged([]u8) = .empty,
    event_counter: usize = 0,
    send_count: usize = 0,
    to_device_count: usize = 0,
    to_device_to_bob_count: usize = 0,
    encryption_json: []const u8 = "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}",
    joined_json: []const u8 = "{\"joined\":{\"@alice:example.org\":{},\"@bob:example.org\":{}}}",
    fail_claim_once: bool = false,
    fail_to_device_once: bool = false,
    drop_next_put_response: bool = false,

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

        var txn_it = self.txn_event_ids.iterator();
        while (txn_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*);
        }
        self.txn_event_ids.deinit(self.allocator);

        for (self.room_events.items) |ev| self.allocator.free(ev);
        self.room_events.deinit(self.allocator);
        self.traffic.deinit(self.allocator);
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

            const resp = try self.dispatch(method, target, auth_user, body);
            defer self.allocator.free(resp.body);
            if (resp.drop) return;
            try writer.interface.print("HTTP/1.1 {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ resp.status, resp.body.len, resp.body });
            try writer.interface.flush();
        }
    }

    const Reply = struct { status: []const u8 = "200 OK", body: []u8, drop: bool = false };

    fn dispatch(self: *SyntheticHomeserver, method: []const u8, target: []const u8, sender: []const u8, body: []const u8) !Reply {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        try self.traffic.print(self.allocator, "{s} {s}\n{s}\n", .{ method, target, body });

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
            return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{
                .one_time_key_counts = .{ .signed_curve25519 = signed_count },
            }, .{}) };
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
            return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{
                .device_keys = std.json.Value{ .object = dk_out },
                .failures = std.json.Value{ .object = .empty },
            }, .{}) };
        }

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/_matrix/client/v3/keys/claim")) {
            if (self.fail_claim_once) {
                self.fail_claim_once = false;
                return .{ .status = "500 Internal Server Error", .body = try self.allocator.dupe(u8, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"claim failed\"}") };
            }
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
            return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{
                .one_time_keys = std.json.Value{ .object = out_users },
                .failures = std.json.Value{ .object = .empty },
            }, .{}) };
        }

        if (std.mem.eql(u8, method, "PUT") and std.mem.startsWith(u8, target, "/_matrix/client/v3/sendToDevice/")) {
            if (self.fail_to_device_once) {
                self.fail_to_device_once = false;
                return .{ .status = "500 Internal Server Error", .body = try self.allocator.dupe(u8, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"to_device failed\"}") };
            }
            self.to_device_count += 1;
            const rest = target["/_matrix/client/v3/sendToDevice/".len..];
            const slash = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidTarget;
            const event_type = rest[0..slash];
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            var uit = parsed.object.get("messages").?.object.iterator();
            while (uit.next()) |uentry| {
                if (std.mem.eql(u8, uentry.key_ptr.*, bob)) self.to_device_to_bob_count += 1;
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
            return .{ .body = try self.allocator.dupe(u8, "{}") };
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/state/m.room.encryption/")) {
            return .{ .body = try self.allocator.dupe(u8, self.encryption_json) };
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
            return .{ .body = try self.allocator.dupe(u8, self.joined_json) };
        }

        if (std.mem.eql(u8, method, "PUT") and std.mem.startsWith(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/")) {
            const txn = target[("/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/").len..];
            if (self.txn_event_ids.get(txn)) |existing_id| {
                return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{ .event_id = existing_id }, .{}) };
            }
            self.event_counter += 1;
            self.send_count += 1;
            const event_id = try std.fmt.allocPrint(self.allocator, "$enc-{d}:example.org", .{self.event_counter});
            var txn_owned = false;
            errdefer if (!txn_owned) self.allocator.free(event_id);
            const txn_copy = try self.allocator.dupe(u8, txn);
            errdefer if (!txn_owned) self.allocator.free(txn_copy);
            try self.txn_event_ids.put(self.allocator, txn_copy, event_id);
            txn_owned = true;

            const content_val = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            const ev_json = try std.json.Stringify.valueAlloc(self.allocator, .{
                .type = "m.room.encrypted",
                .sender = sender,
                .event_id = event_id,
                .origin_server_ts = self.event_counter,
                .content = content_val,
            }, .{});
            try self.room_events.append(self.allocator, ev_json);
            if (self.drop_next_put_response) {
                self.drop_next_put_response = false;
                return .{ .body = try self.allocator.dupe(u8, ""), .drop = true };
            }
            return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{ .event_id = event_id }, .{}) };
        }

        // The delayed event goes into the room at once.
        if (std.mem.eql(u8, method, "PUT") and std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/delayed_event/m.room.encrypted/t-leave")) {
            const request = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            try self.room_events.append(self.allocator, try std.json.Stringify.valueAlloc(self.allocator, .{
                .type = "m.room.encrypted",
                .sender = sender,
                .event_id = "$delayed:example.org",
                .origin_server_ts = 1,
                .content = request.object.get("content").?,
            }, .{}));
            return .{ .body = try self.allocator.dupe(u8, "{\"delay_id\":\"d1\"}") };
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

    fn sessionIdAt(self: *SyntheticHomeserver, allocator: std.mem.Allocator, index: usize) ![]u8 {
        const doc = try matrix.parseJson(allocator, self.room_events.items[index]);
        defer doc.deinit();
        return allocator.dupe(u8, doc.value.object.get("content").?.object.get("session_id").?.string);
    }
};

test "full synthetic loopback round-trip rotates keys per room settings, tracks membership, retries txn_id, and survives restart" {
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

    // Start with default rotation_period_msgs = 100; message 1 creates session 1.
    server.encryption_json = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":100}";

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

    var alice_client = Client.init(allocator, alice_machine);
    defer alice_client.deinit();
    var bob_client = Client.init(allocator, bob_machine.?);
    defer bob_client.deinit();

    var bob_flush = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
    defer bob_flush.deinit(allocator);
    try std.testing.expect(bob_flush == .flushed and bob_flush.flushed >= 1);

    // Empty / non-member room membership fails explicitly before sending.
    server.joined_json = "{\"joined\":{}}";
    var empty_send = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-empty", .body = "nope" }, .{});
    defer empty_send.deinit(allocator);
    try std.testing.expect(empty_send == .failed and empty_send.failed == .invalid_membership);
    server.joined_json = "{\"joined\":{\"@bob:example.org\":{}}}";
    var missing_self = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-noself", .body = "nope" }, .{});
    defer missing_self.deinit(allocator);
    try std.testing.expect(missing_self == .failed and missing_self.failed == .invalid_membership);
    try std.testing.expectEqual(@as(usize, 0), server.send_count);

    // Restore both members; fail /keys/claim once -> must abort without sending encrypted event.
    server.joined_json = "{\"joined\":{\"@alice:example.org\":{},\"@bob:example.org\":{}}}";
    server.fail_claim_once = true;
    var claim_fail = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-claim-fail", .body = "blocked" }, .{});
    defer claim_fail.deinit(allocator);
    try std.testing.expect(claim_fail == .failed and claim_fail.failed == .flush);
    try std.testing.expectEqual(@as(usize, 0), server.send_count);

    // Fail /sendToDevice once -> must abort without sending encrypted event.
    server.fail_to_device_once = true;
    var td_fail = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-td-fail", .body = "blocked" }, .{});
    defer td_fail.deinit(allocator);
    try std.testing.expect(td_fail == .failed and td_fail.failed == .flush);
    try std.testing.expectEqual(@as(usize, 0), server.send_count);

    // First real send succeeds.
    var first_send = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-first", .body = "hello encrypted world" }, .{});
    defer first_send.deinit(allocator);
    try std.testing.expect(first_send == .sent);
    try std.testing.expectEqualStrings("$enc-1:example.org", first_send.sent.event_id);
    const session_1 = try server.sessionIdAt(allocator, 0);
    defer allocator.free(session_1);

    // Tighten room m.room.encryption to rotation_period_msgs = 1: message 2 must rotate immediately!
    server.encryption_json = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":1}";

    // Second send drops the PUT response; caller retries with SAME txn_id and gets SAME event_id.
    server.drop_next_put_response = true;
    var dropped = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-second", .body = "follow-up message" }, .{});
    defer dropped.deinit(allocator);
    try std.testing.expect(dropped == .failed and dropped.failed == .http and dropped.failed.http == .transport);
    var retry_send = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-second", .body = "follow-up message" }, .{});
    defer retry_send.deinit(allocator);
    try std.testing.expect(retry_send == .sent);
    try std.testing.expectEqualStrings("$enc-2:example.org", retry_send.sent.event_id);
    const session_2 = try server.sessionIdAt(allocator, 1);
    defer allocator.free(session_2);
    // Tightening from 100 -> 1 invalidated session 1 and rotated to a new Megolm session!
    try std.testing.expect(!std.mem.eql(u8, session_1, session_2));

    // Bob receives both room keys via processSyncChanges and decrypts both events.
    const td_batch = try server.takeToDeviceBatch(allocator, bob, bob_device);
    defer allocator.free(td_batch);
    const parsed_batch = try matrix.sync.parseBatch(allocator, td_batch);
    defer parsed_batch.deinit();
    const processed = try bob_client.processSyncChanges(io, allocator, &parsed_batch.value);
    defer allocator.free(processed);
    const parsed_proc = try matrix.parseJson(allocator, processed);
    defer parsed_proc.deinit();
    try std.testing.expect(parsed_proc.value.array.items.len >= 2);
    for (parsed_proc.value.array.items) |entry| {
        try std.testing.expectEqualStrings("decrypted", entry.object.get("status").?.string);
    }

    const first_raw: matrix.sync.RawEvent = .{ .bytes = server.room_events.items[0] };
    var first_dec = try bob_client.decryptRoomEvent(io, allocator, room_id, first_raw);
    defer first_dec.deinit(allocator);
    try std.testing.expectEqualStrings("hello encrypted world", first_dec.event.object.get("content").?.object.get("body").?.string);
    try std.testing.expectEqualStrings(alice, first_dec.encryption_info.object.get("sender").?.string);
    try std.testing.expectEqual(.unsigned_device, first_dec.sender_trust);

    // Reopen Bob's passphrase-protected SQLite store and decrypt both events.
    const old_bob = bob_machine.?;
    bob_machine = null;
    try old_bob.deinit();
    bob_machine = try crypto.Machine.openSqlite(bob_path, passphrase, bob, bob_device);
    bob_client.deinit();
    bob_client = Client.init(allocator, bob_machine.?);

    var replay_first = try bob_client.decryptRoomEvent(io, allocator, room_id, first_raw);
    defer replay_first.deinit(allocator);
    try std.testing.expectEqualStrings("hello encrypted world", replay_first.event.object.get("content").?.object.get("body").?.string);
    const second_raw: matrix.sync.RawEvent = .{ .bytes = server.room_events.items[1] };
    var replay_second = try bob_client.decryptRoomEvent(io, allocator, room_id, second_raw);
    defer replay_second.deinit(allocator);
    try std.testing.expectEqualStrings("follow-up message", replay_second.event.object.get("content").?.object.get("body").?.string);

    // Decryption waits for the operation that holds the client, so only cancellation ends it here.
    bob_client.busy = true;
    var blocked = try io.concurrent(Client.decryptRoomEvent, .{ &bob_client, io, allocator, room_id, first_raw });
    if (blocked.cancel(io)) |result| {
        var owned = result;
        owned.deinit(allocator);
        return error.DecryptedWithoutLock;
    } else |err| try std.testing.expectEqual(error.Canceled, err);
    bob_client.busy = false;

    // Exercise decryptRoomEvent allocation failures on a REAL encrypted RawEvent (success path).
    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(alloc: std.mem.Allocator, client: *Client, raw: matrix.sync.RawEvent) !void {
            var dec = try client.decryptRoomEvent(std.testing.io, alloc, room_id, raw);
            dec.deinit(alloc);
        }
    }.run, .{ &bob_client, first_raw });

    // Departed member (Bob leaves -> only Alice joined): self-only room encrypts cleanly
    // AND sends NO fresh room key to Bob!
    const bob_td_before = server.to_device_to_bob_count;
    server.joined_json = "{\"joined\":{\"@alice:example.org\":{}}}";
    var solo_send = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-solo", .body = "alice only" }, .{});
    defer solo_send.deinit(allocator);
    try std.testing.expect(solo_send == .sent);
    try std.testing.expectEqual(bob_td_before, server.to_device_to_bob_count);
}

test "sendEncryptedMedia refuses plain media and encrypts attachment keys" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: SyntheticHomeserver = undefined;
    try server.start(io, allocator);
    defer server.deinit();
    server.encryption_json = "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}";
    server.joined_json = "{\"joined\":{\"@alice:example.org\":{},\"@bob:example.org\":{}}}";
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf);

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var alice_session = try matrix.auth.Session.init(allocator, .{ .base_url = base_url, .scheme_policy = .allow_loopback_http, .user_id = alice, .access_token = "tok-alice", .device_id = alice_device });
    defer alice_session.deinit(allocator);
    var bob_session = try matrix.auth.Session.init(allocator, .{ .base_url = base_url, .scheme_policy = .allow_loopback_http, .user_id = bob, .access_token = "tok-bob", .device_id = bob_device });
    defer bob_session.deinit(allocator);
    const alice_machine = try crypto.Machine.openMemory(alice, alice_device);
    defer alice_machine.deinit() catch @panic("crypto shutdown failed");
    const bob_machine = try crypto.Machine.openMemory(bob, bob_device);
    defer bob_machine.deinit() catch @panic("crypto shutdown failed");
    var alice_client = Client.init(allocator, alice_machine);
    defer alice_client.deinit();
    var bob_client = Client.init(allocator, bob_machine);
    defer bob_client.deinit();

    var url = "mxc://example.org/media".*;
    const encrypted: matrix.encrypted_media.EncryptedFile = .{ .url = &url, .key = @splat(0x5a), .iv = @splat(1), .sha256 = @splat(2) };
    const plain = try matrix.MxcUri.parse(&url);
    const valid: matrix.media_events.MediaContent = .{
        .msgtype = .image,
        .body = "a.png",
        .source = .{ .encrypted = encrypted },
        .info = .{ .mimetype = "image/png", .thumbnail_source = .{ .encrypted = encrypted } },
    };

    // Refused before locking: these calls would block on the held lock until the deadline.
    alice_client.busy = true;
    var cases: [4]matrix.media_events.MediaContent = @splat(valid);
    cases[0].source = .{ .plain = plain };
    cases[1] = .{ .msgtype = .file, .body = "b", .source = .{ .plain = plain } };
    cases[2].info.?.thumbnail_source = .{ .plain = plain };
    cases[3].body = "\xff";
    for (cases) |content| {
        var refused = try alice_client.sendEncryptedMedia(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "t", .content = content }, .{});
        defer refused.deinit(allocator);
        try std.testing.expect(refused.failed == .invalid_request);
    }
    var bad_txn = try alice_client.sendEncryptedMedia(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "..", .content = valid }, .{});
    defer bad_txn.deinit(allocator);
    try std.testing.expect(bad_txn.failed == .invalid_request);
    alice_client.busy = false;
    try std.testing.expectEqual(0, server.room_events.items.len);

    var bob_flush = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
    defer bob_flush.deinit(allocator);
    try std.testing.expect(bob_flush == .flushed);
    var sent = try alice_client.sendEncryptedMedia(io, allocator, &http, &alice_session, .{ .room_id = room_id, .transaction_id = "txn-media", .content = valid }, .{});
    defer sent.deinit(allocator);
    try std.testing.expectEqualStrings("$enc-1:example.org", sent.sent.event_id);
    const raw = server.room_events.items[0];
    try std.testing.expect(std.mem.find(u8, raw, "mxc://") == null);

    const to_device = try server.takeToDeviceBatch(allocator, bob, bob_device);
    defer allocator.free(to_device);
    const batch = try matrix.sync.parseBatch(allocator, to_device);
    defer batch.deinit();
    allocator.free(try bob_client.processSyncChanges(io, allocator, &batch.value));
    var decrypted = try bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = raw });
    defer decrypted.deinit(allocator);
    try std.testing.expectEqualStrings("m.room.message", decrypted.event.object.get("type").?.string);
    var received = try matrix.media_events.parseFromValue(allocator, decrypted.event.object.get("content").?);
    defer received.deinit(allocator);
    try std.testing.expectEqualDeep(valid, received);
}

const RelationRoom = struct {
    server: SyntheticHomeserver = undefined,
    http: matrix.HttpClient = undefined,
    alice_session: matrix.auth.Session = undefined,
    bob_session: matrix.auth.Session = undefined,
    alice_machine: *crypto.Machine = undefined,
    bob_machine: *crypto.Machine = undefined,
    alice_client: Client = undefined,
    bob_client: Client = undefined,
    url_buf: [128]u8 = undefined,

    fn start(self: *RelationRoom, io: std.Io, allocator: std.mem.Allocator) !void {
        try self.server.start(io, allocator);
        errdefer self.server.deinit();
        const base_url = try self.server.url(&self.url_buf);
        self.http = .init(allocator, io);
        errdefer self.http.deinit();
        self.alice_session = try .init(allocator, .{ .base_url = base_url, .scheme_policy = .allow_loopback_http, .user_id = alice, .access_token = "tok-alice", .device_id = alice_device });
        errdefer self.alice_session.deinit(allocator);
        self.bob_session = try .init(allocator, .{ .base_url = base_url, .scheme_policy = .allow_loopback_http, .user_id = bob, .access_token = "tok-bob", .device_id = bob_device });
        errdefer self.bob_session.deinit(allocator);
        self.alice_machine = try crypto.Machine.openMemory(alice, alice_device);
        errdefer self.alice_machine.deinit() catch {};
        self.bob_machine = try crypto.Machine.openMemory(bob, bob_device);
        self.alice_client = Client.init(allocator, self.alice_machine);
        self.bob_client = Client.init(allocator, self.bob_machine);
        var flush = try self.bob_client.flushOutgoingRequests(io, allocator, &self.http, &self.bob_session, .{});
        defer flush.deinit(allocator);
        if (flush != .flushed) return error.FlushFailed;
    }

    fn deinit(self: *RelationRoom, allocator: std.mem.Allocator) void {
        self.alice_client.deinit();
        self.bob_client.deinit();
        self.bob_machine.deinit() catch @panic("crypto shutdown failed");
        self.alice_machine.deinit() catch @panic("crypto shutdown failed");
        self.bob_session.deinit(allocator);
        self.alice_session.deinit(allocator);
        self.http.deinit();
        self.server.deinit();
    }

    /// Returns the event ID, owned by the caller.
    fn send(self: *RelationRoom, io: std.Io, allocator: std.mem.Allocator, event_type: []const u8, txn: []const u8, content: []const u8) ![]u8 {
        var out = try self.alice_client.sendEncryptedEvent(io, allocator, &self.http, &self.alice_session, .{ .room_id = room_id, .event_type = event_type, .transaction_id = txn, .content_json = content }, .{});
        defer out.deinit(allocator);
        if (out != .sent) return error.SendFailed;
        return allocator.dupe(u8, out.sent.event_id);
    }

    fn shareKeysWithBob(self: *RelationRoom, io: std.Io, allocator: std.mem.Allocator) !void {
        const batch = try self.server.takeToDeviceBatch(allocator, bob, bob_device);
        defer allocator.free(batch);
        const parsed = try matrix.sync.parseBatch(allocator, batch);
        defer parsed.deinit();
        allocator.free(try self.bob_client.processSyncChanges(io, allocator, &parsed.value));
    }
};

test "encrypted relations keep m.relates_to in cleartext and reconcile after decryption" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: RelationRoom = .{};
    try env.start(io, allocator);
    defer env.deinit(allocator);

    const root_id = try env.send(io, allocator, "m.room.message", "t-root", "{\"msgtype\":\"m.text\",\"body\":\"secret original\"}");
    defer allocator.free(root_id);
    const reply_content = try std.fmt.allocPrint(arena, "{{\"msgtype\":\"m.text\",\"body\":\"secret reply\",\"m.relates_to\":{{\"m.in_reply_to\":{{\"event_id\":\"{s}\"}}}}}}", .{root_id});
    const reply_id = try env.send(io, allocator, "m.room.message", "t-reply", reply_content);
    defer allocator.free(reply_id);
    const edit_content = try std.fmt.allocPrint(arena, "{{\"msgtype\":\"m.text\",\"body\":\"* secret edited\",\"m.new_content\":{{\"msgtype\":\"m.text\",\"body\":\"secret edited\"}},\"m.relates_to\":{{\"rel_type\":\"m.replace\",\"event_id\":\"{s}\"}}}}", .{root_id});
    const edit_id = try env.send(io, allocator, "m.room.message", "t-edit", edit_content);
    defer allocator.free(edit_id);
    const reaction_content = try std.fmt.allocPrint(arena, "{{\"m.relates_to\":{{\"rel_type\":\"m.annotation\",\"event_id\":\"{s}\",\"key\":\"👍\"}}}}", .{root_id});
    const reaction_id = try env.send(io, allocator, "m.reaction", "t-react", reaction_content);
    defer allocator.free(reaction_id);
    const thread_content = try std.fmt.allocPrint(arena, "{{\"msgtype\":\"m.text\",\"body\":\"secret thread\",\"m.relates_to\":{{\"rel_type\":\"m.thread\",\"event_id\":\"{0s}\",\"is_falling_back\":false,\"m.in_reply_to\":{{\"event_id\":\"{0s}\"}}}}}}", .{root_id});
    const thread_id = try env.send(io, allocator, "m.room.message", "t-thread", thread_content);
    defer allocator.free(thread_id);

    // The homeserver sees the relation but neither the replacement content nor any body.
    try std.testing.expectEqual(@as(usize, 5), env.server.room_events.items.len);
    const rel_types = [_]?[]const u8{ null, null, "m.replace", "m.annotation", "m.thread" };
    for (env.server.room_events.items, 0..) |raw, index| {
        try std.testing.expect(std.mem.find(u8, raw, "m.new_content") == null);
        try std.testing.expect(std.mem.find(u8, raw, "secret") == null);
        const parsed = try matrix.parseJson(allocator, raw);
        defer parsed.deinit();
        const content = parsed.value.object.get("content").?.object;
        try std.testing.expectEqualStrings("m.room.encrypted", parsed.value.object.get("type").?.string);
        try std.testing.expect(content.get("ciphertext") != null);
        const relation = content.get("m.relates_to");
        if (index == 1) {
            try std.testing.expectEqualStrings(root_id, relation.?.object.get("m.in_reply_to").?.object.get("event_id").?.string);
        } else if (rel_types[index]) |kind| {
            try std.testing.expectEqualStrings(kind, relation.?.object.get("rel_type").?.string);
            try std.testing.expectEqualStrings(root_id, relation.?.object.get("event_id").?.string);
        } else if (index == 0) {
            try std.testing.expect(relation == null);
        }
    }

    try env.shareKeysWithBob(io, allocator);
    var decrypted: [5]Client.DecryptedRoomEvent = undefined;
    var decrypted_count: usize = 0;
    defer for (decrypted[0..decrypted_count]) |*event| event.deinit(allocator);
    var events: [6]std.json.Value = undefined;
    for (env.server.room_events.items, 0..) |raw, index| {
        decrypted[index] = try env.bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = raw });
        decrypted_count += 1;
        events[index] = decrypted[index].event;
    }
    const redaction = try std.fmt.allocPrint(arena, "{{\"type\":\"m.room.redaction\",\"event_id\":\"$redact:example.org\",\"sender\":\"{s}\",\"origin_server_ts\":99,\"content\":{{\"redacts\":\"{s}\"}}}}", .{ alice, edit_id });
    const redaction_value = try matrix.parseJson(arena, redaction);
    events[5] = redaction_value.value;

    var with_edit = try matrix.RelationView.init(allocator, events[0..5]);
    defer with_edit.deinit();
    try std.testing.expectEqualStrings("secret edited", with_edit.content(root_id).?.object.get("body").?.string);
    try std.testing.expectEqualStrings(root_id, with_edit.replyTo(reply_id).?);
    try std.testing.expectEqual(@as(usize, 1), with_edit.reactionCount(root_id, "👍"));
    try std.testing.expectEqual(@as(usize, 1), with_edit.threadCount(root_id));
    try std.testing.expectEqualStrings(root_id, with_edit.replyTo(thread_id).?);

    var redacted = try matrix.RelationView.init(allocator, &events);
    defer redacted.deinit();
    try std.testing.expectEqualStrings("secret original", redacted.content(root_id).?.object.get("body").?.string);
    try std.testing.expect(redacted.content(edit_id) == null);
}

test "every call event crosses an encrypted room without plaintext and decodes after decryption" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var env: RelationRoom = .{};
    try env.start(io, allocator);
    defer env.deinit(allocator);

    const calls = matrix.calls;
    const streams = [_]calls.Stream{.{ .id = "stream-secret", .purpose = .@"m.usermedia" }};
    const sdp = "v=0 192.0.2.1";
    const messages = [_]calls.Content.Message{
        .{ .invite = .{ .offer = .{ .type = "offer", .sdp = sdp }, .lifetime_ms = 90000, .streams = &streams, .capabilities = .{ .dtmf = true } } },
        .{ .candidates = &.{.{ .candidate = "candidate 192.0.2.1", .sdp_mid = "0" }} },
        .{ .answer = .{ .answer = .{ .type = "answer", .sdp = sdp } } },
        .{ .select_answer = "party-secret" },
        .reject,
        .{ .hangup = .user_busy },
        .{ .negotiate = .{ .description = .{ .type = "offer", .sdp = sdp }, .lifetime_ms = 90000 } },
        .{ .sdp_stream_metadata_changed = &streams },
    };
    comptime std.debug.assert(messages.len == @typeInfo(calls.Content.Message).@"union".field_names.len);
    for (messages, 0..) |message, index| {
        const outgoing: calls.Content = .{ .call_id = "call-secret", .party_id = "p1", .message = message };
        const content = try calls.toJsonAlloc(allocator, outgoing);
        defer allocator.free(content);
        var txn: [8]u8 = undefined;
        allocator.free(try env.send(io, allocator, outgoing.eventType(), try std.fmt.bufPrint(&txn, "t{d}", .{index}), content));
    }

    try std.testing.expectEqual(messages.len, env.server.room_events.items.len);
    for ([_][]const u8{ "m.call", "192.0.2.1", "call-secret", "party-secret", "stream-secret", "user_busy" }) |secret|
        try std.testing.expect(std.mem.find(u8, env.server.traffic.items, secret) == null);

    try env.shareKeysWithBob(io, allocator);
    for (messages, env.server.room_events.items) |message, raw| {
        var decrypted = try env.bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = raw });
        defer decrypted.deinit(allocator);
        const call = (try calls.Call.parse(try matrix.Event.fromValue(decrypted.event))).?;
        try std.testing.expectEqualStrings("call-secret", call.call_id);
        try std.testing.expectEqualStrings(@tagName(message), @tagName(call.body));
        switch (call.body) {
            .invite => |invite| {
                try std.testing.expectEqualStrings(sdp, invite.offer.sdp);
                try std.testing.expectEqual(true, invite.capabilities.?.dtmf);
            },
            .select_answer => |party| try std.testing.expectEqualStrings("party-secret", party),
            else => {},
        }
    }
}

test "an encrypted sticky membership and its delayed leave show the server no plaintext" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var env: RelationRoom = .{};
    try env.start(io, allocator);
    defer env.deinit(allocator);

    const rtc = matrix.rtc;
    const leave = try rtc.membershipJsonAlloc(arena, .{ .sticky_leave = .{ .slot_id = "m.call#ROOM", .member_id = "member-secret" } });
    var event: Client.RoomEvent = .{
        .room_id = room_id,
        .event_type = "m.rtc.member",
        .transaction_id = "t-join",
        .content_json = "{\"slot_id\":\"m.call#ROOM\",\"sticky_key\":\"member-secret\",\"application\":{\"type\":\"m.call\"},\"member\":{\"id\":\"member-secret\",\"membership\":\"join\"},\"rtc_transports\":[]}",
        .sticky_duration_ms = 0,
    };
    var refused = try env.alice_client.sendEncryptedEvent(io, allocator, &env.http, &env.alice_session, event, .{});
    defer refused.deinit(allocator);
    try std.testing.expect(refused.failed == .invalid_request);

    event.sticky_duration_ms = 60000;
    var sent = try env.alice_client.sendEncryptedEvent(io, allocator, &env.http, &env.alice_session, event, .{});
    defer sent.deinit(allocator);
    try std.testing.expect(sent == .sent);
    try std.testing.expect(std.mem.find(u8, env.server.traffic.items, "/send/m.room.encrypted/t-join?sticky_duration_ms=60000&org.matrix.msc4354.sticky_duration_ms=60000\n") != null);

    event.transaction_id = "t-leave";
    event.content_json = leave;
    var prepared = try env.alice_client.prepareEncryptedDelayedEvent(io, allocator, &env.http, &env.alice_session, event, .{});
    defer prepared.deinit(allocator);
    // Preparing sends nothing to the room.
    try std.testing.expectEqual(1, env.server.room_events.items.len);
    var scheduled = try matrix.delayed_events.schedule(&env.http, allocator, &env.alice_session, .{
        .mode = .stable,
        .room_id = room_id,
        .event_type = "m.room.encrypted",
        .transaction_id = "t-leave",
        .content_json = prepared.content_json,
        .delay_ms = 10000,
        .sticky_duration_ms = 60000,
    }, .{});
    defer scheduled.deinit(allocator);
    try std.testing.expectEqualStrings("d1", scheduled.delay_id);
    for ([_][]const u8{ "m.rtc.member", "member-secret", "m.call" }) |secret|
        try std.testing.expect(std.mem.find(u8, env.server.traffic.items, secret) == null);

    try env.shareKeysWithBob(io, allocator);
    var decrypted = try env.bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = env.server.room_events.items[1] });
    defer decrypted.deinit(allocator);
    try std.testing.expectEqualStrings("m.rtc.member", decrypted.event.object.get("type").?.string);
    try std.testing.expectEqualStrings("member-secret", decrypted.event.object.get("content").?.object.get("member").?.object.get("id").?.string);
}

test "preparing a delayed event fails in a room without encryption and cleans up after every allocation failure" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var env: RelationRoom = .{};
    try env.start(io, allocator);
    defer env.deinit(allocator);
    const event: Client.RoomEvent = .{ .room_id = room_id, .event_type = "m.rtc.member", .transaction_id = "t", .content_json = "{}" };

    env.server.encryption_json = "{}";
    var refused = try env.alice_client.prepareEncryptedDelayedEvent(io, allocator, &env.http, &env.alice_session, event, .{});
    defer refused.deinit(allocator);
    try std.testing.expect(refused == .failed);
    try std.testing.expectEqual(0, env.server.to_device_count);
    env.server.encryption_json = "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}";

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (env.alice_client.prepareEncryptedDelayedEvent(io, failing.allocator(), &env.http, &env.alice_session, event, .{})) |outcome| {
            var owned = outcome;
            owned.deinit(failing.allocator());
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) break;
    }
}

test "decryption takes m.relates_to from the cleartext content only" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var env: RelationRoom = .{};
    try env.start(io, allocator);
    defer env.deinit(allocator);

    const edit_id = try env.send(io, allocator, "m.room.message", "t-edit", "{\"msgtype\":\"m.text\",\"body\":\"* e\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"e\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$payload:example.org\"}}");
    defer allocator.free(edit_id);
    try env.shareKeysWithBob(io, allocator);

    const Case = struct { relation: ?[]const u8, target: ?[]const u8, new_content: bool };
    const cases = [_]Case{
        .{ .relation = "{\"rel_type\":\"m.replace\",\"event_id\":\"$cleartext:example.org\"}", .target = "$cleartext:example.org", .new_content = false },
        .{ .relation = null, .target = null, .new_content = false },
        .{ .relation = "{\"rel_type\":\"m.replace\",\"event_id\":\"$payload:example.org\"}", .target = "$payload:example.org", .new_content = true },
    };
    for (cases) |case| {
        const raw_event = try matrix.parseJson(arena, env.server.room_events.items[0]);
        const content = &raw_event.value.object.getPtr("content").?.object;
        _ = content.orderedRemove("m.relates_to");
        if (case.relation) |relation| try content.put(arena, "m.relates_to", (try matrix.parseJson(arena, relation)).value);
        if (case.new_content) try content.put(arena, "m.new_content", (try matrix.parseJson(arena, "{\"body\":\"forged\"}")).value);
        const bytes = try std.json.Stringify.valueAlloc(arena, raw_event.value, .{});

        var decrypted = try env.bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = bytes });
        defer decrypted.deinit(allocator);
        const plain = decrypted.event.object.get("content").?.object;
        if (case.target) |target| {
            try std.testing.expectEqualStrings(target, plain.get("m.relates_to").?.object.get("event_id").?.string);
        } else {
            try std.testing.expect(plain.get("m.relates_to") == null);
        }
        // The ciphertext alone supplies the replacement.
        try std.testing.expectEqualStrings("e", plain.get("m.new_content").?.object.get("body").?.string);
    }
}

test "endpoints and Client survive allocation failures without leaking" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, endpointHandler);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try makeSession(allocator, &server, "/sub", alice, alice_device, "tok-oom");
    defer session.deinit(allocator);
    var badmem_session = try makeSession(allocator, &server, "/badmem", alice, alice_device, "tok-oom");
    defer badmem_session.deinit(allocator);

    const raw_batch =
        \\{"next_batch":"s1","device_lists":{"changed":["@alice:example.org"],"left":[]},"device_one_time_keys_count":{"signed_curve25519":1}}
    ;
    const doc = try matrix.sync.parseBatch(allocator, raw_batch);
    defer doc.deinit();

    var result: anyerror!void = undefined;
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(
            out: *anyerror!void,
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
            s_badmem: *const matrix.auth.Session,
            s_batch: *const matrix.sync.Batch,
            s_io: std.Io,
        ) void {
            out.* = sweep(s_http, s_session, s_badmem, s_batch, s_io);
        }

        fn sweep(
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
            s_badmem: *const matrix.auth.Session,
            s_batch: *const matrix.sync.Batch,
            s_io: std.Io,
        ) !void {
            const machine = try crypto.Machine.openMemory(alice, alice_device);
            defer machine.deinit() catch @panic("crypto shutdown failed");
            var client = Client.init(std.testing.allocator, machine);
            defer client.deinit();

            try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseSync, .{ &client, s_io, s_batch });
            try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseEndpoints, .{ s_http, s_session, s_badmem });
            try std.testing.checkAllAllocationFailures(std.testing.allocator, exerciseFlushAndDecrypt, .{ &client, s_io, s_http, s_session });
        }

        fn exerciseSync(alloc: std.mem.Allocator, client: *Client, s_io: std.Io, batch: *const matrix.sync.Batch) !void {
            const out = try client.processSyncChanges(s_io, alloc, batch);
            alloc.free(out);
        }

        fn exerciseEndpoints(
            alloc: std.mem.Allocator,
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
            s_badmem: *const matrix.auth.Session,
        ) !void {
            var up = try endpoints.uploadKeys(s_http, alloc, s_session, "{}", .{});
            up.deinit(alloc);
            var enc = try endpoints.roomEncryption(s_http, alloc, s_session, room_id, .{});
            enc.deinit();
            var jm = try endpoints.joinedMembers(s_http, alloc, s_session, room_id, .{});
            jm.deinit(alloc);
            var bad_jm = try endpoints.joinedMembers(s_http, alloc, s_badmem, room_id, .{});
            bad_jm.deinit(alloc);
            var send = try endpoints.sendEncryptedEvent(s_http, alloc, s_session, room_id, "tx/99", "{}", .{});
            send.deinit(alloc);
        }

        fn exerciseFlushAndDecrypt(
            alloc: std.mem.Allocator,
            client: *Client,
            s_io: std.Io,
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
        ) !void {
            var flushed = try client.flushOutgoingRequests(s_io, alloc, s_http, s_session, .{});
            flushed.deinit(alloc);
            if (client.decryptRoomEvent(s_io, alloc, room_id, .{ .bytes = "{}" })) |dec| {
                var owned = dec;
                owned.deinit(alloc);
            } else |err| {
                if (err == error.OutOfMemory) return error.OutOfMemory;
            }
        }
    }.run, .{ &result, &http, &session, &badmem_session, &doc.value, io });
    worker.join();
    try result;
}
