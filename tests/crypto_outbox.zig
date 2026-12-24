const std = @import("std");
const matrix = @import("matrix");
const crypto = @import("matrix_crypto");
const Client = crypto.Client;
const endpoints = crypto.endpoints;
const CryptoOutbox = crypto.Outbox;
const replay = crypto.replay;
const oom = @import("support/oom.zig");
const hs = @import("support/ReplayHomeserver.zig");
const ReplayHomeserver = hs.ReplayHomeserver;
const alice = hs.alice;
const alice_device = hs.alice_device;
const bob = hs.bob;
const bob_device = hs.bob_device;
const room_id = hs.room_id;

fn makeMatrixHttpError(
    allocator: std.mem.Allocator,
    status: u16,
    json: []const u8,
    retry_after: ?[]const u8,
) !matrix.errors.MatrixHttpError {
    const parsed = try matrix.parseJson(allocator, json);
    const value = matrix.MatrixError.fromValue(status, parsed.value) catch unreachable;
    var out: matrix.errors.MatrixHttpError = .{
        .parsed = parsed,
        .value = value,
    };
    errdefer out.deinit();
    if (retry_after) |header| {
        out.retry_after = try out.parsed.arena.allocator().dupe(u8, header);
    }
    return out;
}

fn makeSendMatrixError(
    allocator: std.mem.Allocator,
    status: u16,
    json: []const u8,
) !@FieldType(matrix.send.Failure, "matrix_error") {
    const parsed = try matrix.parseJson(allocator, json);
    const value = matrix.MatrixError.fromValue(status, parsed.value) catch unreachable;
    return .{ .parsed = parsed, .value = value };
}

test "classifyFailure separates permanent message/room errors from unrelated flush and session errors" {
    const allocator = std.testing.allocator;

    // Message/room-level terminal variants.
    try std.testing.expectEqual(matrix.Outbox.FailureDisposition.terminal, CryptoOutbox.classifyFailure(.invalid_request));
    try std.testing.expectEqual(matrix.Outbox.FailureDisposition.terminal, CryptoOutbox.classifyFailure(.invalid_membership));

    // Session mismatch is not a permanent rejection of the queued message: keep pending, stop auto-retry.
    try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFailure(.session_mismatch));

    // Endpoint terminal variants: direct .http is terminal for the message, while nested .flush
    // keeps the queued user message pending (never permanently failing a message for key-queue errors).
    const terminal_endpoints = [_]endpoints.Failure{
        .invalid_request,
        .invalid_base_url,
        .insecure_base_url,
        .invalid_access_token,
        .not_encrypted,
        .unsupported_encryption,
        .{ .http_status = .{ .status = 302 } },
        .{ .http_status = .{ .status = 307 } },
        .{ .http_status = .{ .status = 400 } },
        .{ .http_status = .{ .status = 401 } },
        .{ .http_status = .{ .status = 403 } },
        .{ .http_status = .{ .status = 404 } },
        .{ .http_status = .{ .status = 408 } },
    };
    for (terminal_endpoints) |ep| {
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.terminal, CryptoOutbox.classifyEndpointFailure(ep));
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.terminal, CryptoOutbox.classifyFailure(.{ .http = ep }));
        const flush_failure: Client.FlushFailure = .{
            .sent_count = 0,
            .request_id = &.{},
            .kind = .keys_upload,
            .reason = .{ .http = ep },
        };
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.terminal, CryptoOutbox.classifyFlushFailure(flush_failure));
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFailure(.{ .flush = flush_failure }));
    }

    // Endpoint retryable variants (both direct .http and nested .flush).
    const retryable_endpoints = [_]endpoints.Failure{
        .{ .transport = .connection_failed },
        .{ .transport = .timeout },
        .{ .transport = .truncated_response },
        .{ .transport = .tls_failed },
        .response_too_large,
        .invalid_response,
        .{ .http_status = .{ .status = 429 } },
        .{ .http_status = .{ .status = 500 } },
        .{ .http_status = .{ .status = 502 } },
        .{ .http_status = .{ .status = 503 } },
        .{ .http_status = .{ .status = 504 } },
        .{ .http_status = .{ .status = 599 } },
    };
    for (retryable_endpoints) |ep| {
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyEndpointFailure(ep));
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFailure(.{ .http = ep }));
        const flush_failure: Client.FlushFailure = .{
            .sent_count = 1,
            .request_id = &.{},
            .kind = .to_device,
            .reason = .{ .http = ep },
        };
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFlushFailure(flush_failure));
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFailure(.{ .flush = flush_failure }));
    }

    // Flush-specific non-HTTP reasons never permanently fail the user's message.
    for ([_]Client.FlushFailure.Reason{
        .invalid_request,
        .session_mismatch,
        .invalid_membership,
        .{ .unsupported_request = @constCast("keys_backup") },
    }) |reason| {
        const flush_failure: Client.FlushFailure = .{
            .sent_count = 0,
            .request_id = &.{},
            .kind = null,
            .reason = reason,
        };
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.terminal, CryptoOutbox.classifyFlushFailure(flush_failure));
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFailure(.{ .flush = flush_failure }));
    }

    // M7.3 signatures_rejected is already acknowledged by Client, so both flush and message stay retryable.
    {
        const sig_rejected: Client.FlushFailure = .{
            .sent_count = 0,
            .request_id = &.{},
            .kind = .signature_upload,
            .reason = .{ .signatures_rejected = @constCast("{\"failures\":{}}") },
        };
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFlushFailure(sig_rejected));
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFailure(.{ .flush = sig_rejected }));
    }

    // Matrix error payload matrix — direct .http cross-checked directly against matrix.Outbox.classifyFailure.
    const matrix_cases = [_]struct {
        status: u16,
        json: []const u8,
        expected: matrix.Outbox.FailureDisposition,
    }{
        .{ .status = 401, .json = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Expired\"}", .expected = .retryable },
        .{ .status = 401, .json = "{\"errcode\":\"M_MISSING_TOKEN\",\"error\":\"Missing\"}", .expected = .terminal },
        .{ .status = 429, .json = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":500}", .expected = .retryable },
        .{ .status = 429, .json = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Slow\"}", .expected = .retryable },
        .{ .status = 500, .json = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Boom\"}", .expected = .retryable },
        .{ .status = 503, .json = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Down\"}", .expected = .retryable },
        .{ .status = 400, .json = "{\"errcode\":\"M_BAD_JSON\",\"error\":\"Bad\"}", .expected = .terminal },
        .{ .status = 403, .json = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}", .expected = .terminal },
        .{ .status = 404, .json = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"Gone\"}", .expected = .terminal },
    };
    for (matrix_cases) |case| {
        var crypto_err = try makeMatrixHttpError(allocator, case.status, case.json, null);
        defer crypto_err.deinit();
        var core_err = try makeSendMatrixError(allocator, case.status, case.json);
        defer core_err.deinit();

        const core_disp = matrix.Outbox.classifyFailure(.{ .matrix_error = core_err });
        try std.testing.expectEqual(case.expected, core_disp);
        try std.testing.expectEqual(core_disp, CryptoOutbox.classifyFailure(.{ .http = .{ .matrix_error = crypto_err } }));
        try std.testing.expectEqual(core_disp, CryptoOutbox.classifyFlushFailure(.{
            .sent_count = 0,
            .request_id = &.{},
            .kind = .keys_claim,
            .reason = .{ .http = .{ .matrix_error = crypto_err } },
        }));
        try std.testing.expectEqual(matrix.Outbox.FailureDisposition.retryable, CryptoOutbox.classifyFailure(.{ .flush = .{
            .sent_count = 0,
            .request_id = &.{},
            .kind = .keys_claim,
            .reason = .{ .http = .{ .matrix_error = crypto_err } },
        } }));
    }
}

test "retryDelayMs matches matrix.Outbox precedence, caps, 401 stop, non-transient flush stop, and signatures_rejected backoff" {
    const allocator = std.testing.allocator;
    const policy: matrix.RetryPolicy = .{
        .max_retries = 3,
        .initial_delay_ms = 200,
        .max_delay_ms = 1000,
        .max_server_delay_ms = 5000,
    };
    const now_ms: i64 = 1_700_000_000_000;

    // Terminal failure, session_mismatch, non-transient flush errors, or exhausted retries return null.
    try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .http = .not_encrypted }, policy, 0, now_ms, 0));
    try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.session_mismatch, policy, 0, now_ms, 0));
    try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .flush = .{
        .sent_count = 0,
        .request_id = &.{},
        .kind = .keys_upload,
        .reason = .{ .http = .{ .http_status = .{ .status = 400 } } },
    } }, policy, 0, now_ms, 0));
    try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .flush = .{
        .sent_count = 0,
        .request_id = &.{},
        .kind = null,
        .reason = .{ .unsupported_request = @constCast("keys_backup") },
    } }, policy, 0, now_ms, 0));
    try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .flush = .{
        .sent_count = 0,
        .request_id = &.{},
        .kind = .room_message,
        .reason = .invalid_membership,
    } }, policy, 0, now_ms, 0));
    try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .http = .{ .transport = .timeout } }, policy, 3, now_ms, 0));

    // signatures_rejected returns equal-jitter backoff so sendWithRetry can retry cleanly.
    {
        const sig_rejected: Client.SendFailure = .{ .flush = .{
            .sent_count = 0,
            .request_id = &.{},
            .kind = .signature_upload,
            .reason = .{ .signatures_rejected = @constCast("{\"failures\":{}}") },
        } };
        const expected = policy.backoffDelayMs(0, 99);
        try std.testing.expectEqual(@as(?u64, expected), CryptoOutbox.retryDelayMs(sig_rejected, policy, 0, now_ms, 99));
        try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(sig_rejected, policy, 3, now_ms, 99));
    }

    // 401 M_UNKNOWN_TOKEN returns null immediately (direct and nested flush) for caller session refresh.
    {
        var unauth = try makeMatrixHttpError(allocator, 401, "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}", "1");
        defer unauth.deinit();
        try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .http = .{ .matrix_error = unauth } }, policy, 0, now_ms, 0));
        try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .flush = .{
            .sent_count = 0,
            .request_id = &.{},
            .kind = .to_device,
            .reason = .{ .http = .{ .matrix_error = unauth } },
        } }, policy, 0, now_ms, 0));
    }

    // HTTP Retry-After takes precedence over Matrix retry_after_ms.
    {
        var limited = try makeMatrixHttpError(allocator, 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":123}", "2");
        defer limited.deinit();
        try std.testing.expectEqual(@as(?u64, 2000), CryptoOutbox.retryDelayMs(.{ .http = .{ .matrix_error = limited } }, policy, 0, now_ms, 0));
        try std.testing.expectEqual(@as(?u64, 2000), CryptoOutbox.retryDelayMs(.{ .flush = .{
            .sent_count = 0,
            .request_id = &.{},
            .kind = .keys_query,
            .reason = .{ .http = .{ .matrix_error = limited } },
        } }, policy, 0, now_ms, 0));
    }

    // Retry-After exceeding max_server_delay_ms stops retries instead of falling back to retry_after_ms or jitter.
    {
        var capped = try makeMatrixHttpError(allocator, 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":100}", "6");
        defer capped.deinit();
        try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .http = .{ .matrix_error = capped } }, policy, 0, now_ms, 0));
    }

    // Malformed Retry-After falls back to Matrix retry_after_ms on 429 M_LIMIT_EXCEEDED.
    {
        var fallback = try makeMatrixHttpError(allocator, 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":450}", "not-a-delay");
        defer fallback.deinit();
        try std.testing.expectEqual(@as(?u64, 450), CryptoOutbox.retryDelayMs(.{ .http = .{ .matrix_error = fallback } }, policy, 0, now_ms, 0));
    }

    // Matrix retry_after_ms exceeding max_server_delay_ms returns null.
    {
        var too_long = try makeMatrixHttpError(allocator, 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":5001}", null);
        defer too_long.deinit();
        try std.testing.expectEqual(@as(?u64, null), CryptoOutbox.retryDelayMs(.{ .http = .{ .matrix_error = too_long } }, policy, 0, now_ms, 0));
    }

    // 503 with Retry-After header (seconds or HTTP-date) honors it; without header uses equal-jitter backoff matching RetryPolicy.backoffDelayMs.
    {
        const with_header: Client.SendFailure = .{ .http = .{ .http_status = .{ .status = 503, .retry_after = "3" } } };
        try std.testing.expectEqual(@as(?u64, 3000), CryptoOutbox.retryDelayMs(with_header, policy, 0, now_ms, 42));

        // Wed, 21 Oct 2015 07:28:00 GMT == 1_445_412_480s; 2 seconds ahead of 1_445_412_478_000ms.
        const with_http_date: Client.SendFailure = .{ .http = .{ .http_status = .{ .status = 503, .retry_after = "Wed, 21 Oct 2015 07:28:00 GMT" } } };
        try std.testing.expectEqual(@as(?u64, 2000), CryptoOutbox.retryDelayMs(with_http_date, policy, 0, 1_445_412_478_000, 42));

        const no_header: Client.SendFailure = .{ .http = .{ .http_status = .{ .status = 503 } } };
        const expected_jitter = policy.backoffDelayMs(1, 0x1234_5678_9abc_def0);
        try std.testing.expectEqual(@as(?u64, expected_jitter), CryptoOutbox.retryDelayMs(no_header, policy, 1, now_ms, 0x1234_5678_9abc_def0));
    }
}

test "sendWithRetry handles all MessageTypes, retries 503/429 with same txn_id, preserves pending on flush errors, enforces overall deadline, and cancels cleanly" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var server: ReplayHomeserver = undefined;
    try server.start(io, allocator);
    defer server.deinit();
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf);

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var alice_session = try hs.makeSession(allocator, base_url, alice, alice_device, "tok-alice");
    defer alice_session.deinit(allocator);
    var bob_session = try hs.makeSession(allocator, base_url, bob, bob_device, "tok-bob");
    defer bob_session.deinit(allocator);

    const alice_machine = try crypto.Machine.openMemory(alice, alice_device);
    defer alice_machine.deinit() catch @panic("crypto shutdown failed");
    const bob_machine = try crypto.Machine.openMemory(bob, bob_device);
    defer bob_machine.deinit() catch @panic("crypto shutdown failed");
    var alice_client = Client.init(allocator, alice_machine);
    defer alice_client.deinit();
    var bob_client = Client.init(allocator, bob_machine);
    defer bob_client.deinit();

    var bob_flush = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
    defer bob_flush.deinit(allocator);
    try std.testing.expect(bob_flush == .flushed);

    // 1. Non-transient 400 on /keys/upload stops auto-retry immediately AND keeps outbox entry pending (M1).
    {
        server.fail_upload_status = "400 Bad Request";
        server.fail_upload_body = "{\"errcode\":\"M_BAD_JSON\",\"error\":\"bad upload\"}";
        server.fail_upload_remaining = 3;
        var outbox = matrix.Outbox.init(allocator);
        defer outbox.deinit();
        _ = try outbox.enqueue(.{ .room_id = room_id, .transaction_id = "txn-400-flush", .body = "keep pending" });

        const uploads_before = server.upload_attempts;
        var out = try CryptoOutbox.sendEntryWithRetry(&alice_client, io, allocator, &http, &alice_session, outbox.get("txn-400-flush").?, .{
            .policy = .{ .max_retries = 3, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .flush);
        try std.testing.expectEqual(uploads_before + 1, server.upload_attempts);
        try std.testing.expectEqual(@as(usize, 0), server.sendAttempts());
        // Entry stays pending rather than permanently failing on an unrelated key-upload error.
        try std.testing.expectEqual(matrix.Outbox.Status.pending, try CryptoOutbox.recordOutcome(&outbox, "txn-400-flush", out));
        server.fail_upload_remaining = 0;
    }

    // 2. 401 M_UNKNOWN_TOKEN during key upload flush returns immediately (1 attempt, no retry) and keeps pending.
    {
        server.fail_upload_status = "401 Unauthorized";
        server.fail_upload_body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}";
        server.fail_upload_remaining = 3;
        var outbox = matrix.Outbox.init(allocator);
        defer outbox.deinit();
        _ = try outbox.enqueue(.{ .room_id = room_id, .transaction_id = "txn-401-flush", .body = "refresh first" });

        const uploads_before = server.upload_attempts;
        var out = try CryptoOutbox.sendEntryWithRetry(&alice_client, io, allocator, &http, &alice_session, outbox.get("txn-401-flush").?, .{
            .policy = .{ .max_retries = 3, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .flush);
        try std.testing.expectEqual(uploads_before + 1, server.upload_attempts);
        try std.testing.expectEqual(@as(usize, 0), server.sendAttempts());
        try std.testing.expectEqual(matrix.Outbox.Status.pending, try CryptoOutbox.recordOutcome(&outbox, "txn-401-flush", out));
        server.fail_upload_remaining = 0;
    }

    // 3. Transient 503 during sendToDevice flush + 429 M_LIMIT_EXCEEDED on encrypted PUT recover with same txn_id.
    {
        server.fail_to_device_status = "503 Service Unavailable";
        server.fail_to_device_body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"busy\"}";
        server.fail_to_device_remaining = 1;

        server.fail_send_status = "429 Too Many Requests";
        server.fail_send_body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":10}";
        server.fail_send_retry_after = null;
        server.fail_send_remaining = 1;

        var outbox = matrix.Outbox.init(allocator);
        defer outbox.deinit();
        _ = try outbox.enqueue(.{
            .room_id = room_id,
            .transaction_id = "txn-text-1",
            .msgtype = .text,
            .body = "hello m.text",
        });

        var out = try CryptoOutbox.sendEntryWithRetry(&alice_client, io, allocator, &http, &alice_session, outbox.get("txn-text-1").?, .{
            .policy = .{ .max_retries = 3, .initial_delay_ms = 1, .max_delay_ms = 10, .max_server_delay_ms = 500 },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .sent);
        try std.testing.expectEqualStrings("$enc-1:example.org", out.sent.event_id);
        try std.testing.expectEqual(@as(usize, 2), server.sendAttempts());
        try std.testing.expectEqual(matrix.Outbox.Status.sent, try CryptoOutbox.recordOutcome(&outbox, "txn-text-1", out));

        // Already-sent entry is refused by sendEntry / sendEntryWithRetry before any I/O.
        const attempts_before = server.sendAttempts();
        var dup_out = try CryptoOutbox.sendEntry(&alice_client, io, allocator, &http, &alice_session, outbox.get("txn-text-1").?, .{});
        defer dup_out.deinit(allocator);
        try std.testing.expect(dup_out == .failed and dup_out.failed == .invalid_request);
        try std.testing.expectEqual(attempts_before, server.sendAttempts());
    }

    // 4. Send m.notice and m.emote and verify Bob decrypts all 3 msgtypes accurately.
    {
        var notice_out = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
            .room_id = room_id,
            .transaction_id = "txn-notice-2",
            .msgtype = .notice,
            .body = "bot notice",
        }, .{});
        defer notice_out.deinit(allocator);
        try std.testing.expect(notice_out == .sent);

        var emote_out = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
            .room_id = room_id,
            .transaction_id = "txn-emote-3",
            .msgtype = .emote,
            .body = "waves encrypted",
        }, .{});
        defer emote_out.deinit(allocator);
        try std.testing.expect(emote_out == .sent);

        const batch_json = try server.buildSyncBatch(allocator, "s1", bob, bob_device, 0, 3, true);
        defer allocator.free(batch_json);
        const batch_doc = try matrix.sync.parseBatch(allocator, batch_json);
        defer batch_doc.deinit();
        const processed = try bob_client.processSyncChanges(io, allocator, &batch_doc.value);
        defer allocator.free(processed);

        const expected = [_][2][]const u8{
            .{ "m.text", "hello m.text" },
            .{ "m.notice", "bot notice" },
            .{ "m.emote", "waves encrypted" },
        };
        for (expected, 0..) |pair, i| {
            var dec = try bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = server.room_events.items[i] });
            defer dec.deinit(allocator);
            const content = dec.event.object.get("content").?.object;
            try std.testing.expectEqualStrings(pair[0], content.get("msgtype").?.string);
            try std.testing.expectEqualStrings(pair[1], content.get("body").?.string);
        }
    }

    // 5. 401 M_UNKNOWN_TOKEN on encrypted PUT returns immediately (no retry), then token refresh + replay succeeds.
    {
        const before = server.sendAttempts();
        server.fail_send_status = "401 Unauthorized";
        server.fail_send_body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}";
        server.fail_send_remaining = 1;

        var outbox = matrix.Outbox.init(allocator);
        defer outbox.deinit();
        _ = try outbox.enqueue(.{ .room_id = room_id, .transaction_id = "txn-401-put", .body = "after refresh" });

        var fail_out = try CryptoOutbox.sendEntryWithRetry(&alice_client, io, allocator, &http, &alice_session, outbox.get("txn-401-put").?, .{
            .policy = .{ .max_retries = 3, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer fail_out.deinit(allocator);
        try std.testing.expect(fail_out == .failed and fail_out.failed == .http and fail_out.failed.http == .matrix_error);
        try std.testing.expectEqual(@as(u16, 401), fail_out.failed.http.matrix_error.value.status);
        try std.testing.expectEqual(before + 1, server.sendAttempts());
        try std.testing.expectEqual(matrix.Outbox.Status.pending, try CryptoOutbox.recordOutcome(&outbox, "txn-401-put", fail_out));

        // Caller refreshes token and replays the exact same txn_id.
        server.expected_alice_token = "tok-alice-2";
        var refreshed_session = try hs.makeSession(allocator, base_url, alice, alice_device, "tok-alice-2");
        defer refreshed_session.deinit(allocator);
        var ok_out = try CryptoOutbox.sendEntryWithRetry(&alice_client, io, allocator, &http, &refreshed_session, outbox.get("txn-401-put").?, .{
            .policy = .{ .max_retries = 2, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer ok_out.deinit(allocator);
        try std.testing.expect(ok_out == .sent);
        try std.testing.expectEqual(matrix.Outbox.Status.sent, try CryptoOutbox.recordOutcome(&outbox, "txn-401-put", ok_out));
        server.expected_alice_token = "tok-alice";
    }

    // 6. Terminal failure (.not_encrypted): refuses plaintext, does NOT retry, marks outbox failed.
    {
        server.encryption_status = "404 Not Found";
        server.encryption_json = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"not encrypted\"}";
        defer {
            server.encryption_status = "200 OK";
            server.encryption_json = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":100}";
        }
        const before = server.sendAttempts();
        var outbox = matrix.Outbox.init(allocator);
        defer outbox.deinit();
        _ = try outbox.enqueue(.{ .room_id = room_id, .transaction_id = "txn-unenc", .body = "never plaintext" });

        var out = try CryptoOutbox.sendEntryWithRetry(&alice_client, io, allocator, &http, &alice_session, outbox.get("txn-unenc").?, .{
            .policy = .{ .max_retries = 3, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .http and out.failed.http == .not_encrypted);
        try std.testing.expectEqual(before, server.sendAttempts());
        try std.testing.expectEqual(matrix.Outbox.Status.failed, try CryptoOutbox.recordOutcome(&outbox, "txn-unenc", out));
    }

    // 7. Deterministic cancellation during backoff interrupts cleanly without leaks (L1).
    {
        const before = server.sendAttempts();
        server.fail_send_status = "503 Service Unavailable";
        server.fail_send_body = "slow";
        server.fail_send_retry_after = "5";
        server.fail_send_remaining = 2;
        defer {
            server.fail_send_retry_after = null;
            server.fail_send_remaining = 0;
        }

        const msg: matrix.send.TextMessage = .{
            .room_id = room_id,
            .transaction_id = "txn-cancel",
            .body = "cancel during backoff",
        };
        const opts: CryptoOutbox.RetryOptions = .{
            .policy = .{ .max_retries = 2, .max_server_delay_ms = 10_000 },
        };
        var future = try io.concurrent(CryptoOutbox.sendWithRetry, .{
            &alice_client,
            io,
            allocator,
            &http,
            &alice_session,
            msg,
            opts,
        });
        // Wait deterministically until attempt 1 reached the server and returned 503 into backoff.
        while (server.sendAttempts() == before) {
            try io.sleep(.fromMilliseconds(2), .awake);
        }
        try io.sleep(.fromMilliseconds(20), .awake);
        const result = future.cancel(io);
        if (result) |outcome| {
            var owned = outcome;
            owned.deinit(allocator);
            return error.ExpectedCanceled;
        } else |err| {
            try std.testing.expectEqual(error.Canceled, err);
        }
        try std.testing.expectEqual(before + 1, server.sendAttempts());
    }

    // 8. Overall deadline spans every attempt and bounds a hanging retry (M2).
    {
        const before = server.sendAttempts();
        // Attempt 1 fails with 429 + 750ms Matrix retry_after_ms, then attempt 2 hangs for 5000ms.
        // With an overall 1500ms timeout, attempt 2 must time out around ~1500ms total, NOT ~2250ms+.
        server.fail_send_status = "429 Too Many Requests";
        server.fail_send_body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":750}";
        server.fail_send_retry_after = null;
        server.fail_send_remaining = 1;
        server.delay_send_ms = 5000;
        server.delay_send_on_attempt = before + 2;
        server.cancel_delay.store(false, .release);
        defer {
            server.cancel_delay.store(true, .release);
            while (server.in_delay.load(.acquire)) {
                io.sleep(.fromMilliseconds(5), .awake) catch break;
            }
            server.cancel_delay.store(false, .release);
            server.fail_send_remaining = 0;
            server.delay_send_ms = 0;
            server.delay_send_on_attempt = 0;
        }

        const start = std.Io.Clock.awake.now(io);
        var out = try CryptoOutbox.sendWithRetry(&alice_client, io, allocator, &http, &alice_session, .{
            .room_id = room_id,
            .transaction_id = "txn-overall-deadline",
            .body = "bounded overall",
        }, .{
            .send_options = .{ .timeout = .{ .duration = .{ .raw = .fromMilliseconds(1500), .clock = .awake } } },
            .policy = .{ .max_retries = 2, .max_server_delay_ms = 10_000 },
        });
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        defer out.deinit(allocator);

        try std.testing.expect(out == .failed and out.failed == .http and out.failed.http == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, out.failed.http.transport);
        try std.testing.expectEqual(before + 2, server.sendAttempts());
        // If attempt 2 received a fresh 1500ms timeout after the 750ms backoff, elapsed would be >= 2250ms.
        try std.testing.expect(elapsed_ms < 2100);
    }

    // 9. sendWithRetry snapshots room_id and transaction_id so freeing caller buffers during backoff does not UAF (M4).
    {
        const before = server.sendAttempts();
        server.fail_send_status = "429 Too Many Requests";
        server.fail_send_body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"slow\",\"retry_after_ms\":200}";
        server.fail_send_retry_after = null;
        server.fail_send_remaining = 1;
        defer server.fail_send_remaining = 0;

        const heap_room = try allocator.dupe(u8, room_id);
        const heap_txn = try allocator.dupe(u8, "txn-snapshot-m4");
        var freed = false;
        defer if (!freed) {
            allocator.free(heap_room);
            allocator.free(heap_txn);
        };

        var future = try io.concurrent(CryptoOutbox.sendWithRetry, .{
            &alice_client,
            io,
            allocator,
            &http,
            &alice_session,
            matrix.send.TextMessage{
                .room_id = heap_room,
                .transaction_id = heap_txn,
                .body = "snapshot survives free",
            },
            CryptoOutbox.RetryOptions{
                .policy = .{ .max_retries = 2, .max_server_delay_ms = 5000 },
            },
        });
        while (server.sendAttempts() == before) {
            try io.sleep(.fromMilliseconds(2), .awake);
        }
        // Overwrite and free caller-owned slices while sendWithRetry is sleeping in backoff.
        @memset(heap_room, 'X');
        @memset(heap_txn, 'Y');
        allocator.free(heap_room);
        allocator.free(heap_txn);
        freed = true;

        var out = try future.await(io);
        defer out.deinit(allocator);
        try std.testing.expect(out == .sent);
        try std.testing.expectEqual(before + 2, server.sendAttempts());
        try std.testing.expect(server.txn_event_ids.get("txn-snapshot-m4") != null);
    }

    // 10. Deadline shorter than backoff delay returns the last outcome immediately without a second attempt.
    {
        const before = server.sendAttempts();
        server.fail_send_status = "503 Service Unavailable";
        server.fail_send_body = "busy";
        server.fail_send_retry_after = "2";
        server.fail_send_remaining = 2;
        defer {
            server.fail_send_retry_after = null;
            server.fail_send_remaining = 0;
        }

        var out = try CryptoOutbox.sendWithRetry(&alice_client, io, allocator, &http, &alice_session, .{
            .room_id = room_id,
            .transaction_id = "txn-deadline",
            .body = "short deadline",
        }, .{
            .send_options = .{ .timeout = .{ .duration = .{ .raw = .fromMilliseconds(400), .clock = .awake } } },
            .policy = .{ .max_retries = 2, .max_server_delay_ms = 10_000 },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .http and out.failed.http == .http_status);
        try std.testing.expectEqual(@as(u16, 503), out.failed.http.http_status.status);
        try std.testing.expectEqual(before + 1, server.sendAttempts());
    }
}

test "replay.processAndCommit preserves processed_to_device on commit failure and post-commit flush error, supports 4-arg commitFn, and works with applyUpdate" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var server: ReplayHomeserver = undefined;
    try server.start(io, allocator);
    defer server.deinit();
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf);

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var alice_session = try hs.makeSession(allocator, base_url, alice, alice_device, "tok-alice");
    defer alice_session.deinit(allocator);
    var bob_session = try hs.makeSession(allocator, base_url, bob, bob_device, "tok-bob");
    defer bob_session.deinit(allocator);

    const alice_machine = try crypto.Machine.openMemory(alice, alice_device);
    defer alice_machine.deinit() catch @panic("crypto shutdown failed");
    const bob_machine = try crypto.Machine.openMemory(bob, bob_device);
    defer bob_machine.deinit() catch @panic("crypto shutdown failed");
    var alice_client = Client.init(allocator, alice_machine);
    defer alice_client.deinit();
    var bob_client = Client.init(allocator, bob_machine);
    defer bob_client.deinit();

    var bob_flush = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
    defer bob_flush.deinit(allocator);
    try std.testing.expect(bob_flush == .flushed);

    // Alice sends a message so Bob has an Olm-encrypted to-device room key waiting.
    var s1 = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
        .room_id = room_id,
        .transaction_id = "replay-offline-1",
        .body = "hello replay contract",
    }, .{});
    defer s1.deinit(allocator);
    try std.testing.expect(s1 == .sent);

    // 1. H3: commitFn failure returns .commit_failed with intact decrypted processed_to_device and skips flush.
    {
        const batch_json = try server.buildSyncBatch(allocator, "b1", bob, bob_device, 0, 1, true);
        defer allocator.free(batch_json);
        const doc = try matrix.sync.parseBatch(allocator, batch_json);
        defer doc.deinit();
        var store = matrix.SyncStore.init(allocator);
        defer store.deinit();
        var changes = try store.apply(null, &doc.value);
        defer changes.deinit();

        const FailCommit = struct {
            saw_processed: bool = false,
            fn commit(self: *@This(), _: std.mem.Allocator, _: matrix.SyncStore.Changes, processed: []const u8) error{DatabaseBusy}!void {
                self.saw_processed = std.mem.find(u8, processed, "\"status\":\"decrypted\"") != null;
                return error.DatabaseBusy;
            }
        };
        var fail_ctx: FailCommit = .{};
        var outcome = try replay.processAndCommit(
            &bob_client,
            io,
            allocator,
            &doc.value,
            changes,
            &fail_ctx,
            FailCommit.commit,
            .{ .http = &http, .session = &bob_session },
        );
        defer outcome.deinit(allocator);
        try std.testing.expect(fail_ctx.saw_processed);
        try std.testing.expect(outcome == .commit_failed);
        try std.testing.expectEqual(error.DatabaseBusy, outcome.commit_failed.err);
        // Decrypted to-device payload is preserved for the caller rather than dropped!
        try std.testing.expect(std.mem.find(u8, outcome.commit_failed.processed_to_device, "\"status\":\"decrypted\"") != null);
    }

    // 2. H2: Post-commit flush returning a Zig error (e.g. OutOfMemory after commit)
    // still returns .committed with .flush = .{ .err = error.OutOfMemory } and preserves processed_to_device!
    {
        const fresh_machine = try crypto.Machine.openMemory(alice, alice_device);
        defer fresh_machine.deinit() catch @panic("crypto shutdown failed");
        var fresh_client = Client.init(allocator, fresh_machine);
        defer fresh_client.deinit();

        const batch_json = "{\"next_batch\":\"s-h2\"}";
        const doc = try matrix.sync.parseBatch(allocator, batch_json);
        defer doc.deinit();
        var store = matrix.SyncStore.init(allocator);
        defer store.deinit();
        var changes = try store.apply(null, &doc.value);
        defer changes.deinit();

        const PostCommitOom = struct {
            child: std.mem.Allocator,
            committed: bool = false,

            fn allocInterface(self: *@This()) std.mem.Allocator {
                return .{ .ptr = self, .vtable = &.{
                    .alloc = alloc,
                    .resize = resize,
                    .remap = remap,
                    .free = free,
                } };
            }
            fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (self.committed) return null;
                return self.child.rawAlloc(len, alignment, ret_addr);
            }
            fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (self.committed and new_len > memory.len) return false;
                return self.child.rawResize(memory, alignment, new_len, ret_addr);
            }
            fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                if (self.committed and new_len > memory.len) return null;
                return self.child.rawRemap(memory, alignment, new_len, ret_addr);
            }
            fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                self.child.rawFree(memory, alignment, ret_addr);
            }
            fn commit(self: *@This(), _: std.mem.Allocator, _: matrix.SyncStore.Changes) error{Unreachable}!void {
                self.committed = true;
            }
        };
        var oom_ctx: PostCommitOom = .{ .child = allocator };
        var outcome = try replay.processAndCommit(
            &fresh_client,
            io,
            oom_ctx.allocInterface(),
            &doc.value,
            changes,
            &oom_ctx,
            PostCommitOom.commit,
            .{ .http = &http, .session = &alice_session },
        );
        defer outcome.deinit(allocator);
        try std.testing.expect(oom_ctx.committed);
        try std.testing.expect(outcome == .committed);
        try std.testing.expect(outcome.committed.flush == .err);
        try std.testing.expectEqual(error.OutOfMemory, outcome.committed.flush.err);
        try std.testing.expectEqualStrings("[]", outcome.committed.processed_to_device);
    }

    // 3. H2: Post-commit flush returning a .failed FlushOutcome (HTTP 503) returns .committed with .flush = .outcome(.failed).
    {
        const fresh_machine = try crypto.Machine.openMemory(alice, alice_device);
        defer fresh_machine.deinit() catch @panic("crypto shutdown failed");
        var fresh_client = Client.init(allocator, fresh_machine);
        defer fresh_client.deinit();

        server.fail_upload_status = "503 Service Unavailable";
        server.fail_upload_body = "down";
        server.fail_upload_remaining = 1;
        defer server.fail_upload_remaining = 0;

        const doc = try matrix.sync.parseBatch(allocator, "{\"next_batch\":\"s-503\"}");
        defer doc.deinit();
        var store = matrix.SyncStore.init(allocator);
        defer store.deinit();
        var changes = try store.apply(null, &doc.value);
        defer changes.deinit();

        const Noop = struct {
            fn commit(_: @This(), _: std.mem.Allocator, _: matrix.SyncStore.Changes) void {}
        };
        var outcome = try replay.processAndCommit(
            &fresh_client,
            io,
            allocator,
            &doc.value,
            changes,
            Noop{},
            Noop.commit,
            .{ .http = &http, .session = &alice_session },
        );
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .committed);
        try std.testing.expect(outcome.committed.flush == .outcome and outcome.committed.flush.outcome == .failed);
    }

    // 4. L4: replay.applyUpdate exercised end-to-end offline with matrix.SyncClient.next.
    {
        const sync_json = try server.buildSyncBatch(allocator, "s-apply-update", bob, bob_device, 0, 1, false);
        defer allocator.free(sync_json);
        server.sync_response_json = sync_json;
        defer server.sync_response_json = null;

        var syncer = matrix.SyncClient.init(allocator, &http, &bob_session);
        defer syncer.deinit();
        var next_out = try syncer.next(.{});
        defer next_out.deinit(allocator);
        try std.testing.expect(next_out == .updated);

        const CaptureCommit = struct {
            saw_batch: ?[]const u8 = null,
            saw_processed_len: usize = 0,
            fn commit(self: *@This(), _: std.mem.Allocator, changes: matrix.SyncStore.Changes, processed: []const u8) void {
                self.saw_batch = changes.next_batch;
                self.saw_processed_len = processed.len;
            }
        };
        var capture: CaptureCommit = .{};
        var outcome = try replay.applyUpdate(
            &bob_client,
            io,
            allocator,
            &next_out.updated,
            &capture,
            CaptureCommit.commit,
            .{ .http = &http, .session = &bob_session },
        );
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .committed);
        try std.testing.expectEqualStrings("s-apply-update", capture.saw_batch.?);
        try std.testing.expect(capture.saw_processed_len >= 2);
        try std.testing.expect(outcome.committed.flush == .outcome and outcome.committed.flush.outcome == .flushed);
    }
}

test "key rotation on member leave/rejoin, explicit invalidation, and tighter rotation settings" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var server: ReplayHomeserver = undefined;
    try server.start(io, allocator);
    defer server.deinit();
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf);

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var alice_session = try hs.makeSession(allocator, base_url, alice, alice_device, "tok-alice");
    defer alice_session.deinit(allocator);
    var bob_session = try hs.makeSession(allocator, base_url, bob, bob_device, "tok-bob");
    defer bob_session.deinit(allocator);

    const alice_machine = try crypto.Machine.openMemory(alice, alice_device);
    defer alice_machine.deinit() catch @panic("crypto shutdown failed");
    const bob_machine = try crypto.Machine.openMemory(bob, bob_device);
    defer bob_machine.deinit() catch @panic("crypto shutdown failed");
    var alice_client = Client.init(allocator, alice_machine);
    defer alice_client.deinit();
    var bob_client = Client.init(allocator, bob_machine);
    defer bob_client.deinit();

    var bob_flush = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
    defer bob_flush.deinit(allocator);
    try std.testing.expect(bob_flush == .flushed);

    // Message 1: Alice + Bob joined -> session 1.
    var s1 = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
        .room_id = room_id,
        .transaction_id = "rot-1",
        .body = "before leave",
    }, .{});
    defer s1.deinit(allocator);
    try std.testing.expect(s1 == .sent);
    const session_1 = try server.sessionIdAt(allocator, 0);
    defer allocator.free(session_1);

    // Bob syncs and decrypts message 1.
    {
        const b1 = try server.buildSyncBatch(allocator, "b1", bob, bob_device, 0, 1, true);
        defer allocator.free(b1);
        const doc = try matrix.sync.parseBatch(allocator, b1);
        defer doc.deinit();
        const p = try bob_client.processSyncChanges(io, allocator, &doc.value);
        allocator.free(p);
        var dec = try bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = server.room_events.items[0] });
        defer dec.deinit(allocator);
        try std.testing.expectEqualStrings("before leave", dec.event.object.get("content").?.object.get("body").?.string);
    }

    // Bob leaves -> Alice sends message 2 -> MUST rotate to a new Megolm session_id and NOT share key to Bob!
    const bob_td_before_leave = server.to_device_to_bob_count;
    server.joined_json = "{\"joined\":{\"@alice:example.org\":{}}}";
    var s2 = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
        .room_id = room_id,
        .transaction_id = "rot-2",
        .body = "secret while bob left",
    }, .{});
    defer s2.deinit(allocator);
    try std.testing.expect(s2 == .sent);
    const session_2 = try server.sessionIdAt(allocator, 1);
    defer allocator.free(session_2);
    try std.testing.expect(!std.mem.eql(u8, session_1, session_2));
    try std.testing.expectEqual(bob_td_before_leave, server.to_device_to_bob_count);

    // Bob CANNOT decrypt message 2 (no key for session_2).
    try std.testing.expectError(error.CryptoError, bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = server.room_events.items[1] }));

    // Bob rejoins -> Alice sends message 3 -> Bob receives key and decrypts message 3, still cannot decrypt message 2.
    server.joined_json = "{\"joined\":{\"@alice:example.org\":{},\"@bob:example.org\":{}}}";
    var s3 = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
        .room_id = room_id,
        .transaction_id = "rot-3",
        .body = "welcome back bob",
    }, .{});
    defer s3.deinit(allocator);
    try std.testing.expect(s3 == .sent);
    try std.testing.expect(server.to_device_to_bob_count > bob_td_before_leave);
    const session_3 = try server.sessionIdAt(allocator, 2);
    defer allocator.free(session_3);

    {
        const b2 = try server.buildSyncBatch(allocator, "b2", bob, bob_device, 1, 3, true);
        defer allocator.free(b2);
        const doc = try matrix.sync.parseBatch(allocator, b2);
        defer doc.deinit();
        const p = try bob_client.processSyncChanges(io, allocator, &doc.value);
        allocator.free(p);

        var dec3 = try bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = server.room_events.items[2] });
        defer dec3.deinit(allocator);
        try std.testing.expectEqualStrings("welcome back bob", dec3.event.object.get("content").?.object.get("body").?.string);

        try std.testing.expectError(error.CryptoError, bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = server.room_events.items[1] }));
    }

    // Explicit invalidateGroupSession rotates to a fresh session_id.
    try alice_machine.invalidateGroupSession(room_id);
    var s4 = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
        .room_id = room_id,
        .transaction_id = "rot-4",
        .body = "after explicit invalidation",
    }, .{});
    defer s4.deinit(allocator);
    try std.testing.expect(s4 == .sent);
    const session_4 = try server.sessionIdAt(allocator, 3);
    defer allocator.free(session_4);
    try std.testing.expect(!std.mem.eql(u8, session_3, session_4));

    // Tighter m.room.encryption rotation_period_msgs (100 -> 1) forces immediate rotation.
    server.encryption_json = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":1}";
    var s5 = try alice_client.sendEncryptedText(io, allocator, &http, &alice_session, .{
        .room_id = room_id,
        .transaction_id = "rot-5",
        .body = "after tightened settings",
    }, .{});
    defer s5.deinit(allocator);
    try std.testing.expect(s5 == .sent);
    const session_5 = try server.sessionIdAt(allocator, 4);
    defer allocator.free(session_5);
    try std.testing.expect(!std.mem.eql(u8, session_4, session_5));

    // Bob syncs rotated keys and decrypts both messages 4 and 5 cleanly.
    {
        const b3 = try server.buildSyncBatch(allocator, "b3", bob, bob_device, 3, 5, true);
        defer allocator.free(b3);
        const doc = try matrix.sync.parseBatch(allocator, b3);
        defer doc.deinit();
        const p = try bob_client.processSyncChanges(io, allocator, &doc.value);
        allocator.free(p);
        for ([_][]const u8{ "after explicit invalidation", "after tightened settings" }, 3..) |expected_body, idx| {
            var dec = try bob_client.decryptRoomEvent(io, allocator, room_id, .{ .bytes = server.room_events.items[idx] });
            defer dec.deinit(allocator);
            try std.testing.expectEqualStrings(expected_body, dec.event.object.get("content").?.object.get("body").?.string);
        }
    }
}

test "CryptoOutbox and replay clean up on every allocation failure including retries, key sharing, and flush errors" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // Pure encodeMessageContent + recordOutcome OOM sweep.
    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            const msg: matrix.send.TextMessage = .{
                .room_id = room_id,
                .transaction_id = "oom-1",
                .msgtype = .emote,
                .body = "hello \"oom\"",
                .formatted_body = "<b>hello</b>",
                .mentions = .{ .room = true },
            };
            const json = try CryptoOutbox.encodeMessageContent(alloc, msg);
            defer alloc.free(json);
            try std.testing.expectEqualStrings(
                \\{"msgtype":"m.emote","body":"hello \"oom\"","format":"org.matrix.custom.html","formatted_body":"<b>hello</b>","m.mentions":{"room":true}}
            , json);

            var outbox = matrix.Outbox.init(alloc);
            defer outbox.deinit();
            _ = try outbox.enqueue(msg);
            const event_id = try alloc.dupe(u8, "$ev-oom:example.org");
            var outcome: Client.SendOutcome = .{ .sent = .{ .event_id = event_id } };
            defer outcome.deinit(alloc);
            _ = try CryptoOutbox.recordOutcome(&outbox, "oom-1", outcome);
        }
    }.run, .{});

    // Loopback sendWithRetry (with Bob joined + transient 503 retry + FlushFailure cleanup) and replay OOM sweep (M5).
    var server: ReplayHomeserver = undefined;
    try server.start(io, allocator);
    defer server.deinit();
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf);

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var alice_session = try hs.makeSession(allocator, base_url, alice, alice_device, "tok-alice");
    defer alice_session.deinit(allocator);
    var bob_session = try hs.makeSession(allocator, base_url, bob, bob_device, "tok-bob");
    defer bob_session.deinit(allocator);

    // Bob uploads keys so Alice's send exercises real key sharing + to-device dispatch under OOM.
    const bob_machine = try crypto.Machine.openMemory(bob, bob_device);
    defer bob_machine.deinit() catch @panic("crypto shutdown failed");
    var bob_client = Client.init(allocator, bob_machine);
    defer bob_client.deinit();
    var bob_flush = try bob_client.flushOutgoingRequests(io, allocator, &http, &bob_session, .{});
    bob_flush.deinit(allocator);

    const raw_batch =
        \\{"next_batch":"s-oom","rooms":{"join":{"!room:example.org":{"timeline":{"events":[{"type":"m.room.encrypted","event_id":"$e1","content":{}}]}}}}}
    ;
    const batch_doc = try matrix.sync.parseBatch(allocator, raw_batch);
    defer batch_doc.deinit();

    var result: anyerror!void = undefined;
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(
            out: *anyerror!void,
            srv: *ReplayHomeserver,
            s_io: std.Io,
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
            s_batch: *const matrix.sync.Batch,
        ) void {
            out.* = sweep(srv, s_io, s_http, s_session, s_batch);
        }

        fn sweep(
            srv: *ReplayHomeserver,
            s_io: std.Io,
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
            s_batch: *const matrix.sync.Batch,
        ) !void {
            const machine = try crypto.Machine.openMemory(alice, alice_device);
            defer machine.deinit() catch @panic("crypto shutdown failed");
            var client = Client.init(std.testing.allocator, machine);
            defer client.deinit();

            var flushed = try client.flushOutgoingRequests(s_io, std.testing.allocator, s_http, s_session, .{});
            flushed.deinit(std.testing.allocator);

            // First sweep covers key sharing + to-device FlushFailure; second sweep starts with the
            // room key already shared so failing allocations reach the encrypted PUT and retry path (M5).
            try oom.sweep(exerciseSendRetry, .{ srv, &client, s_io, s_http, s_session });
            try oom.sweep(exerciseSendRetry, .{ srv, &client, s_io, s_http, s_session });
            try oom.sweep(exerciseReplay, .{ &client, s_io, s_http, s_session, s_batch });
            try oom.sweep(exerciseReplayCommitError, .{ &client, s_io, s_batch });
        }

        fn exerciseSendRetry(
            alloc: std.mem.Allocator,
            srv: *ReplayHomeserver,
            client: *Client,
            s_io: std.Io,
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
        ) !void {
            // Force a transient 503 on send (and a transient 503 on to-device if room key sharing runs)
            // so retry cleanup and FlushFailure ownership are exercised under allocation failures.
            srv.fail_to_device_status = "503 Service Unavailable";
            srv.fail_to_device_body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"busy\"}";
            srv.fail_to_device_remaining = 1;
            srv.fail_send_status = "503 Service Unavailable";
            srv.fail_send_body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"busy\"}";
            srv.fail_send_remaining = 1;
            defer {
                srv.fail_to_device_remaining = 0;
                srv.fail_send_remaining = 0;
            }
            var outcome = try CryptoOutbox.sendWithRetry(client, s_io, alloc, s_http, s_session, .{
                .room_id = room_id,
                .transaction_id = "oom-send",
                .msgtype = .notice,
                .body = "oom retry test",
            }, .{
                .policy = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
            });
            outcome.deinit(alloc);
        }

        fn exerciseReplay(
            alloc: std.mem.Allocator,
            client: *Client,
            s_io: std.Io,
            s_http: *matrix.HttpClient,
            s_session: *const matrix.auth.Session,
            s_batch: *const matrix.sync.Batch,
        ) !void {
            var store = matrix.SyncStore.init(alloc);
            defer store.deinit();
            var changes = try store.apply(null, s_batch);
            defer changes.deinit();

            const Noop = struct {
                fn commit(_: @This(), _: std.mem.Allocator, _: matrix.SyncStore.Changes) void {}
            };
            var res = try replay.processAndCommit(
                client,
                s_io,
                alloc,
                s_batch,
                changes,
                Noop{},
                Noop.commit,
                .{ .http = s_http, .session = s_session },
            );
            defer res.deinit(alloc);
            if (res == .committed and res.committed.flush == .err) {
                return res.committed.flush.err;
            }
        }

        fn exerciseReplayCommitError(
            alloc: std.mem.Allocator,
            client: *Client,
            s_io: std.Io,
            s_batch: *const matrix.sync.Batch,
        ) !void {
            var store = matrix.SyncStore.init(alloc);
            defer store.deinit();
            var changes = try store.apply(null, s_batch);
            defer changes.deinit();

            const FailCommit = struct {
                fn commit(_: @This(), _: std.mem.Allocator, _: matrix.SyncStore.Changes) error{SimulatedCrash}!void {
                    return error.SimulatedCrash;
                }
            };
            var res = try replay.processAndCommit(
                client,
                s_io,
                alloc,
                s_batch,
                changes,
                FailCommit{},
                FailCommit.commit,
                null,
            );
            defer res.deinit(alloc);
            try std.testing.expect(res == .commit_failed);
            try std.testing.expectEqual(error.SimulatedCrash, res.commit_failed.err);
        }
    }.run, .{ &result, &server, io, &http, &alice_session, &batch_doc.value });
    worker.join();
    try result;
}
