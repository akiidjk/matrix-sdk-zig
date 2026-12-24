const std = @import("std");
const matrix = @import("matrix");
const Outbox = matrix.Outbox;
const send = matrix.send;
const SyncClient = matrix.SyncClient;
const TestServer = @import("support/TestServer.zig");

const allocator = std.testing.allocator;

test "enqueue preserves FIFO order, owns copies, and filters by status and room" {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();

    var room_buf = "!room1:example.org".*;
    var txn_buf = "txn-1".*;
    var body_buf = "hello\nworld".*;

    const p1 = try outbox.enqueue(.{
        .room_id = &room_buf,
        .transaction_id = &txn_buf,
        .msgtype = .text,
        .body = &body_buf,
    });
    @memset(&room_buf, 'X');
    @memset(&txn_buf, 'Y');
    @memset(&body_buf, 'Z');

    const p2 = try outbox.enqueue(.{
        .room_id = "!room2:example.org",
        .transaction_id = "txn-2",
        .msgtype = .notice,
        .body = "notice text",
    });
    const p3 = try outbox.enqueue(.{
        .room_id = "!room1:example.org",
        .transaction_id = "txn-3",
        .msgtype = .emote,
        .body = "waves",
    });

    try std.testing.expectEqual(@as(i64, 1), p1);
    try std.testing.expectEqual(@as(i64, 2), p2);
    try std.testing.expectEqual(@as(i64, 3), p3);
    try std.testing.expectEqual(@as(usize, 3), outbox.count());

    const first = outbox.get("txn-1").?;
    try std.testing.expectEqualStrings("!room1:example.org", first.room_id);
    try std.testing.expectEqualStrings("txn-1", first.transaction_id);
    try std.testing.expectEqual(send.MessageType.text, first.msgtype);
    try std.testing.expectEqualStrings("hello\nworld", first.body);
    try std.testing.expectEqual(Outbox.Status.pending, first.status);
    try std.testing.expect(first.event_id == null);

    const text_msg = first.textMessage();
    try std.testing.expectEqualStrings("!room1:example.org", text_msg.room_id);
    try std.testing.expectEqualStrings("txn-1", text_msg.transaction_id);
    try std.testing.expectEqual(send.MessageType.text, text_msg.msgtype);
    try std.testing.expectEqualStrings("hello\nworld", text_msg.body);

    const all = try outbox.list(allocator);
    defer allocator.free(all);
    try std.testing.expectEqual(@as(usize, 3), all.len);
    try std.testing.expectEqualStrings("txn-1", all[0].transaction_id);
    try std.testing.expectEqualStrings("txn-2", all[1].transaction_id);
    try std.testing.expectEqualStrings("txn-3", all[2].transaction_id);

    const room1 = try outbox.forRoom(allocator, "!room1:example.org");
    defer allocator.free(room1);
    try std.testing.expectEqual(@as(usize, 2), room1.len);
    try std.testing.expectEqualStrings("txn-1", room1[0].transaction_id);
    try std.testing.expectEqualStrings("txn-3", room1[1].transaction_id);

    const missing_room = try outbox.forRoom(allocator, "!none:example.org");
    defer allocator.free(missing_room);
    try std.testing.expectEqual(@as(usize, 0), missing_room.len);
}

test "enqueue rejects invalid messages and duplicate transaction IDs without mutation" {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();

    const bad_messages = [_]send.TextMessage{
        .{ .room_id = "not-a-room", .transaction_id = "t1", .body = "hi" },
        .{ .room_id = "!r:example.org", .transaction_id = "", .body = "hi" },
        .{ .room_id = "!r:example.org", .transaction_id = ".", .body = "hi" },
        .{ .room_id = "!r:example.org", .transaction_id = "..", .body = "hi" },
        .{ .room_id = "!r:example.org", .transaction_id = "a\x00b", .body = "hi" },
        .{ .room_id = "!r:example.org", .transaction_id = "\xff", .body = "hi" },
        .{ .room_id = "!r:example.org", .transaction_id = "t1", .body = "\xff" },
    };
    for (bad_messages) |msg| {
        try std.testing.expectError(error.InvalidMessage, outbox.enqueue(msg));
    }
    try std.testing.expectEqual(@as(usize, 0), outbox.count());

    _ = try outbox.enqueue(.{ .room_id = "!r:example.org", .transaction_id = "dup", .body = "original" });
    try std.testing.expectError(error.DuplicateTransactionId, outbox.enqueue(.{
        .room_id = "!other:example.org",
        .transaction_id = "dup",
        .msgtype = .emote,
        .body = "different",
    }));
    try std.testing.expectEqual(@as(usize, 1), outbox.count());
    const stored = outbox.get("dup").?;
    try std.testing.expectEqualStrings("!r:example.org", stored.room_id);
    try std.testing.expectEqualStrings("original", stored.body);
}

test "state transitions enforce pending-only rules and valid event IDs" {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();

    _ = try outbox.enqueue(.{ .room_id = "!r:example.org", .transaction_id = "t1", .body = "one" });
    _ = try outbox.enqueue(.{ .room_id = "!r:example.org", .transaction_id = "t2", .body = "two" });

    try std.testing.expectError(error.InvalidEventId, outbox.markSent("t1", "not-an-event"));
    try std.testing.expectError(error.UnknownTransactionId, outbox.markSent("missing", "$e1"));
    try std.testing.expectError(error.UnknownTransactionId, outbox.markFailed("missing"));

    try outbox.markSent("t1", "$e1:example.org");
    try std.testing.expectError(error.InvalidTransition, outbox.markSent("t1", "$e2:example.org"));
    try std.testing.expectError(error.InvalidTransition, outbox.markFailed("t1"));

    try outbox.markFailed("t2");
    try std.testing.expectError(error.InvalidTransition, outbox.markSent("t2", "$e3:example.org"));
    try std.testing.expectError(error.InvalidTransition, outbox.markFailed("t2"));

    const e1 = outbox.get("t1").?;
    try std.testing.expectEqual(Outbox.Status.sent, e1.status);
    try std.testing.expectEqualStrings("$e1:example.org", e1.event_id.?);

    const e2 = outbox.get("t2").?;
    try std.testing.expectEqual(Outbox.Status.failed, e2.status);
    try std.testing.expect(e2.event_id == null);

    const pend = try outbox.pending(allocator);
    defer allocator.free(pend);
    try std.testing.expectEqual(@as(usize, 0), pend.len);
}

test "remove preserves order, updates index, and never reuses positions" {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();

    const p1 = try outbox.enqueue(.{ .room_id = "!r:example.org", .transaction_id = "t1", .body = "one" });
    const p2 = try outbox.enqueue(.{ .room_id = "!r:example.org", .transaction_id = "t2", .body = "two" });
    const p3 = try outbox.enqueue(.{ .room_id = "!r:example.org", .transaction_id = "t3", .body = "three" });
    try std.testing.expectEqual(@as(i64, 1), p1);
    try std.testing.expectEqual(@as(i64, 2), p2);
    try std.testing.expectEqual(@as(i64, 3), p3);

    try std.testing.expect(!outbox.remove("missing"));
    try std.testing.expect(outbox.remove("t2"));
    try std.testing.expect(!outbox.remove("t2"));
    try std.testing.expect(outbox.get("t2") == null);
    try std.testing.expectEqualStrings("three", outbox.get("t3").?.body);

    try std.testing.expect(outbox.remove("t3"));
    const p4 = try outbox.enqueue(.{ .room_id = "!r:example.org", .transaction_id = "t4", .body = "four" });
    try std.testing.expectEqual(@as(i64, 4), p4);

    const all = try outbox.list(allocator);
    defer allocator.free(all);
    try std.testing.expectEqual(@as(usize, 2), all.len);
    try std.testing.expectEqualStrings("t1", all[0].transaction_id);
    try std.testing.expectEqualStrings("t4", all[1].transaction_id);
}

test "restore orders by position, advances next_position, and rejects invalid entries" {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();

    try outbox.restore(.{
        .position = 10,
        .room_id = "!r:example.org",
        .transaction_id = "t10",
        .msgtype = .notice,
        .body = "tenth",
        .status = .sent,
        .event_id = "$e10",
    });
    try outbox.restore(.{
        .position = 3,
        .room_id = "!r:example.org",
        .transaction_id = "t3",
        .msgtype = .text,
        .body = "third",
        .status = .pending,
        .event_id = null,
    });
    try outbox.restore(.{
        .position = 7,
        .room_id = "!r:example.org",
        .transaction_id = "t7",
        .msgtype = .emote,
        .body = "seventh",
        .status = .failed,
        .event_id = null,
    });

    // Rejects invalid invariants and duplicates.
    try std.testing.expectError(error.InvalidEntry, outbox.restore(.{
        .position = 0,
        .room_id = "!r:example.org",
        .transaction_id = "bad-pos",
        .msgtype = .text,
        .body = "x",
        .status = .pending,
    }));
    try std.testing.expectError(error.InvalidEntry, outbox.restore(.{
        .position = 4,
        .room_id = "!r:example.org",
        .transaction_id = "sent-no-id",
        .msgtype = .text,
        .body = "x",
        .status = .sent,
        .event_id = null,
    }));
    try std.testing.expectError(error.InvalidEntry, outbox.restore(.{
        .position = 4,
        .room_id = "!r:example.org",
        .transaction_id = "pending-with-id",
        .msgtype = .text,
        .body = "x",
        .status = .pending,
        .event_id = "$e4",
    }));
    try std.testing.expectError(error.DuplicateTransactionId, outbox.restore(.{
        .position = 4,
        .room_id = "!r:example.org",
        .transaction_id = "t3",
        .msgtype = .text,
        .body = "dup",
        .status = .pending,
    }));
    try std.testing.expectError(error.DuplicatePosition, outbox.restore(.{
        .position = 7,
        .room_id = "!r:example.org",
        .transaction_id = "t7-dup",
        .msgtype = .text,
        .body = "dup",
        .status = .pending,
    }));

    const next_pos = try outbox.enqueue(.{
        .room_id = "!r:example.org",
        .transaction_id = "t11",
        .body = "eleventh",
    });
    try std.testing.expectEqual(@as(i64, 11), next_pos);

    const all = try outbox.list(allocator);
    defer allocator.free(all);
    try std.testing.expectEqual(@as(usize, 4), all.len);
    try std.testing.expectEqual(@as(i64, 3), all[0].position);
    try std.testing.expectEqual(@as(i64, 7), all[1].position);
    try std.testing.expectEqual(@as(i64, 10), all[2].position);
    try std.testing.expectEqual(@as(i64, 11), all[3].position);
    try std.testing.expectEqualStrings("third", outbox.get("t3").?.body);
    try std.testing.expectEqualStrings("tenth", outbox.get("t10").?.body);
}

test "restoring at max position prevents position reuse on duplicate restore or enqueue" {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();

    const max_pos = std.math.maxInt(i64);
    try outbox.restore(.{
        .position = max_pos,
        .room_id = "!r:example.org",
        .transaction_id = "t-max",
        .msgtype = .text,
        .body = "last",
        .status = .pending,
    });
    try std.testing.expectError(error.DuplicatePosition, outbox.restore(.{
        .position = max_pos,
        .room_id = "!r:example.org",
        .transaction_id = "t-max-dup",
        .msgtype = .text,
        .body = "dup",
        .status = .pending,
    }));
    try std.testing.expectError(error.PositionExhausted, outbox.enqueue(.{
        .room_id = "!r:example.org",
        .transaction_id = "t-after-max",
        .body = "overflow",
    }));
    try std.testing.expectEqual(@as(usize, 1), outbox.count());
}

test "classifyFailure separates retryable and terminal send failures" {
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.encrypted_room));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.not_joined));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.invalid_request));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.invalid_base_url));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.insecure_base_url));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.invalid_access_token));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.{ .http_status = .{ .status = 403 } }));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.{ .http_status = .{ .status = 307 } }));

    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.{ .transport = .connection_failed }));
    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.response_too_large));
    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.invalid_response));
    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.{ .http_status = .{ .status = 429 } }));
    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.{ .http_status = .{ .status = 502 } }));
    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.{ .encryption_check = .{ .transport = .timeout } }));
    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.{ .encryption_check = .response_too_large }));
    try std.testing.expectEqual(Outbox.FailureDisposition.retryable, Outbox.classifyFailure(.{ .encryption_check = .{ .http_status = .{ .status = 503 } } }));
    try std.testing.expectEqual(Outbox.FailureDisposition.terminal, Outbox.classifyFailure(.{ .encryption_check = .{ .http_status = .{ .status = 403 } } }));

    // Matrix error payload cases.
    const cases = [_]struct {
        status: u16,
        json: []const u8,
        expected: Outbox.FailureDisposition,
    }{
        .{ .status = 429, .json = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\"}", .expected = .retryable },
        .{ .status = 500, .json = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Oops\"}", .expected = .retryable },
        .{ .status = 401, .json = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Expired\"}", .expected = .retryable },
        .{ .status = 403, .json = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}", .expected = .terminal },
        .{ .status = 400, .json = "{\"errcode\":\"M_BAD_JSON\",\"error\":\"Bad\"}", .expected = .terminal },
    };
    for (cases) |case| {
        const parsed = try matrix.parseJson(allocator, case.json);
        var m_err = matrix.MatrixError.fromValue(case.status, parsed.value) catch unreachable;
        _ = &m_err;
        // Build a MatrixHttpError via parsed.
        var http_err: @FieldType(send.Failure, "matrix_error") = .{
            .parsed = parsed,
            .value = m_err,
        };
        defer http_err.deinit();
        try std.testing.expectEqual(case.expected, Outbox.classifyFailure(.{ .matrix_error = http_err }));
        try std.testing.expectEqual(case.expected, Outbox.classifyFailure(.{ .encryption_check = .{ .matrix_error = http_err } }));
    }
}

fn handleLoopback(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (std.mem.eql(u8, state.lastMethod(), "GET")) {
        return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"Event not found.\"}");
    }
    if (!std.mem.eql(u8, state.lastMethod(), "PUT")) return error.UnexpectedMethod;
    const hit = state.target_hits.fetchAdd(1, .acq_rel);
    if (hit == 0) {
        return TestServer.replyJson(w, "502 Bad Gateway", "temporary");
    }
    if (!std.mem.endsWith(u8, target, "/send/m.room.message/txn-retry-1")) return error.UnexpectedTarget;
    return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$replayed:example.org\"}");
}

test "outbox retries a failed send with the same transaction ID and marks terminal failures" {
    var server: TestServer = undefined;
    try server.start(std.testing.io, handleLoopback);
    defer server.deinit();

    var http = matrix.HttpClient.init(allocator, std.testing.io);
    defer http.deinit();
    var url_buf: [128]u8 = undefined;
    var session = try matrix.auth.Session.init(allocator, .{
        .base_url = try server.url(&url_buf, ""),
        .scheme_policy = .allow_loopback_http,
        .user_id = "@alice:example.org",
        .access_token = "synthetic_tok_access",
    });
    defer session.deinit(allocator);

    var client = SyncClient.init(allocator, &http, &session);
    defer client.deinit();
    try client.store.restoreRoom("!r:example.org", .{ .membership = .join });

    var outbox = Outbox.init(allocator);
    defer outbox.deinit();
    _ = try outbox.enqueue(.{
        .room_id = "!r:example.org",
        .transaction_id = "txn-retry-1",
        .body = "durable hello",
    });

    // First attempt hits 502 -> stays pending with the same transaction_id.
    {
        const entry = outbox.get("txn-retry-1").?;
        var outcome = try client.sendText(allocator, entry.textMessage(), .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outbox.Status.pending, try outbox.recordOutcome("txn-retry-1", outcome));
    }
    // Second attempt uses the exact same transaction_id -> succeeds and transitions to sent.
    {
        const entry = outbox.get("txn-retry-1").?;
        var outcome = try client.sendText(allocator, entry.textMessage(), .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outbox.Status.sent, try outbox.recordOutcome("txn-retry-1", outcome));
    }
    const sent = outbox.get("txn-retry-1").?;
    try std.testing.expectEqual(Outbox.Status.sent, sent.status);
    try std.testing.expectEqualStrings("$replayed:example.org", sent.event_id.?);
    try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));

    // Terminal refusal (not joined) transitions to failed without hitting the server.
    _ = try outbox.enqueue(.{
        .room_id = "!unjoined:example.org",
        .transaction_id = "txn-fail-1",
        .body = "cannot send",
    });
    {
        const entry = outbox.get("txn-fail-1").?;
        var outcome = try client.sendText(allocator, entry.textMessage(), .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outbox.Status.failed, try outbox.recordOutcome("txn-fail-1", outcome));
    }
    try std.testing.expectEqual(Outbox.Status.failed, outbox.get("txn-fail-1").?.status);
    try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
}

test "an entry owns its formatted body and mentions" {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();
    var html = "<b>x</b>".*;
    var user = "@a:example.org".*;
    var users = [_][]const u8{&user};
    const queued: matrix.send.TextMessage = .{
        .room_id = "!r:example.org",
        .transaction_id = "t",
        .body = "x",
        .formatted_body = &html,
        .mentions = .{ .user_ids = &users, .room = true },
    };
    _ = try outbox.enqueue(queued);
    @memset(&html, 'X');
    @memset(&user, 'Y');
    users[0] = "";
    const text = outbox.get("t").?.textMessage();
    try std.testing.expectEqualStrings("<b>x</b>", text.formatted_body.?);
    try std.testing.expectEqualDeep(matrix.send.Mentions{ .user_ids = &.{"@a:example.org"}, .room = true }, text.mentions.?);
}

test "outbox cleans up cleanly on every allocation failure" {
    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            var outbox = Outbox.init(alloc);
            defer outbox.deinit();
            _ = try outbox.enqueue(.{
                .room_id = "!r:example.org",
                .transaction_id = "txn-1",
                .body = "first",
                .formatted_body = "<b>first</b>",
                .mentions = .{ .user_ids = &.{ "@a:example.org", "@b:example.org" } },
            });
            try outbox.restore(.{
                .position = 5,
                .room_id = "!r:example.org",
                .transaction_id = "txn-5",
                .msgtype = .notice,
                .body = "fifth",
                .status = .sent,
                .event_id = "$e5",
            });
            try outbox.markSent("txn-1", "$e1");
            const all = try outbox.list(alloc);
            defer alloc.free(all);
            const pend = try outbox.pending(alloc);
            defer alloc.free(pend);
            const room = try outbox.forRoom(alloc, "!r:example.org");
            defer alloc.free(room);
        }
    }.run, .{});
}

test "remote echoes reconcile pending, sent and failed entries in their own room" {
    try std.testing.checkAllAllocationFailures(allocator, reconcileBatch, .{});
}

fn reconcileBatch(gpa: std.mem.Allocator) !void {
    var outbox = Outbox.init(allocator);
    defer outbox.deinit();
    for ([_][]const u8{ "pending", "sent", "failed", "keep-txn", "keep-event", "keep-number", "keep-unsigned" }) |txn| {
        _ = try outbox.enqueue(.{ .room_id = "!r", .transaction_id = txn, .body = "synthetic" });
    }
    try outbox.markSent("sent", "$sent");
    try outbox.markFailed("failed");
    try outbox.markSent("keep-event", "$other");
    var store = matrix.SyncStore.init(allocator);
    defer store.deinit();
    var applied = try @import("support/sync_batches.zig").apply(&store, null,
        \\{"next_batch":"s","rooms":{"join":{
        \\  "!r":{"timeline":{"events":[
        \\    {"type":"m.room.message","event_id":"$pending","unsigned":{"transaction_id":"pend\u0069ng"}},
        \\    {"type":"m.room.message","event_id":"$sent"},
        \\    {"type":"m.room.message","event_id":"$failed","unsigned":{"transaction_id":"failed"}},
        \\    {"type":"m.room.message","event_id":"$number","unsigned":{"transaction_id":[107,101,101,112,45,110,117,109,98,101,114]}},
        \\    {"type":"m.room.message","event_id":"$unsigned","unsigned":"keep-unsigned"}
        \\  ]}},
        \\  "!other":{"timeline":{"events":[{"type":"m.room.message","event_id":"$other","unsigned":{"transaction_id":"keep-txn"}}]}}
        \\}}}
    );
    defer applied.deinit();

    const count = outbox.reconcileChanges(gpa, applied.changes) catch |err| {
        try std.testing.expectEqual(7, outbox.count());
        try std.testing.expectEqual(.pending, outbox.get("pending").?.status);
        try std.testing.expectEqual(.sent, outbox.get("sent").?.status);
        try std.testing.expectEqual(.failed, outbox.get("failed").?.status);
        return err;
    };
    try std.testing.expectEqual(3, count);
    try std.testing.expectEqual(0, try outbox.reconcileChanges(allocator, applied.changes));
    const remaining = try outbox.list(allocator);
    defer allocator.free(remaining);
    try std.testing.expectEqual(4, remaining.len);
    for (remaining, [_][]const u8{ "keep-txn", "keep-event", "keep-number", "keep-unsigned" }, 4..) |item, txn, position| {
        try std.testing.expectEqualStrings(txn, item.transaction_id);
        try std.testing.expectEqual(@as(i64, @intCast(position)), outbox.get(txn).?.position);
    }
    try std.testing.expectEqual(8, try outbox.enqueue(.{ .room_id = "!r", .transaction_id = "next", .body = "synthetic" }));
}

test "malformed raw events have no transaction ID" {
    for ([_][]const u8{ "{", "[]", "{\"unsigned\":{\"transaction_id\":\"\"}}", "{\"unsigned\":{\"transaction_id\":\"t\"}}x", "{\"unsigned\":{\"transaction_id\":\"a\",\"transaction_id\":\"b\"}}" }) |bytes| {
        const raw: matrix.sync.RawEvent = .{ .bytes = bytes };
        try std.testing.expectEqual(null, try raw.transactionIdAlloc(allocator));
    }
}
