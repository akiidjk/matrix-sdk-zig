const std = @import("std");
const matrix = @import("matrix");

const TestServer = @import("support/TestServer.zig");

test "RetryPolicy enforces safe repeatable operations, error classification and bounded jittered backoff" {
    const RetryPolicy = matrix.RetryPolicy;

    try std.testing.expectEqual(@as(u8, 0), RetryPolicy.none.max_retries);
    try std.testing.expectEqual(RetryPolicy.none, RetryPolicy{});
    try std.testing.expect(RetryPolicy.default.max_retries > 0);

    // Safe repeatable operations are eligible; unsafe methods and non-repeatable bodies are rejected.
    const safe_get: RetryPolicy.Operation = .{ .method = .GET, .repeatable_body = true };
    try std.testing.expect(safe_get.isRetryable());
    try std.testing.expect((RetryPolicy.Operation{ .method = .HEAD, .repeatable_body = true }).isRetryable());
    try std.testing.expect(!(RetryPolicy.Operation{ .method = .GET, .repeatable_body = false }).isRetryable());
    for ([_]std.http.Method{ .POST, .PUT, .DELETE, .PATCH, .CONNECT }) |method| {
        try std.testing.expect(!(RetryPolicy.Operation{ .method = method, .repeatable_body = true }).isRetryable());
    }

    // Retryable statuses vs non-retryable statuses.
    for ([_]u16{ 408, 429, 502, 503, 504 }) |status| {
        try std.testing.expect(RetryPolicy.isRetryableStatus(status));
    }
    for ([_]u16{ 200, 204, 301, 302, 400, 401, 403, 404, 405, 409, 413, 422, 500, 501 }) |status| {
        try std.testing.expect(!RetryPolicy.isRetryableStatus(status));
    }

    // Retryable transport errors vs non-retryable errors.
    const policy: RetryPolicy = .{ .max_retries = 3, .initial_delay_ms = 100, .max_delay_ms = 350 };
    const unsafe_post: RetryPolicy.Operation = .{ .method = .POST, .repeatable_body = true };
    try std.testing.expect(policy.shouldRetryError(safe_get, error.ConnectionFailed));
    try std.testing.expect(policy.shouldRetryError(safe_get, error.TruncatedResponse));
    try std.testing.expect(!policy.shouldRetryError(unsafe_post, error.ConnectionFailed));
    try std.testing.expect(!RetryPolicy.none.shouldRetryError(safe_get, error.ConnectionFailed));

    for ([_]matrix.HttpClient.Error{
        error.Canceled,
        error.TlsFailed,
        error.InvalidUrl,
        error.UnsupportedScheme,
        error.InvalidHeader,
        error.UnsupportedOptions,
        error.InsecureCredentials,
        error.InvalidResponse,
        error.ResponseTooLarge,
        error.UnsupportedContentEncoding,
        error.TooManyRedirects,
        error.InvalidRedirect,
        error.InsecureRedirect,
        error.Timeout,
        error.ConcurrencyUnavailable,
        error.OutOfMemory,
    }) |err| {
        try std.testing.expect(!policy.shouldRetryError(safe_get, err));
    }

    // Deterministic bounded exponential backoff with equal jitter: [ceiling/2, ceiling].
    try std.testing.expectEqual(@as(u64, 50), policy.backoffDelayMs(0, 0));
    try std.testing.expectEqual(@as(u64, 100), policy.backoffDelayMs(0, std.math.maxInt(u64)));
    try std.testing.expectEqual(@as(u64, 100), policy.backoffDelayMs(1, 0));
    try std.testing.expectEqual(@as(u64, 200), policy.backoffDelayMs(1, std.math.maxInt(u64)));
    // Attempt 2: 100 * 4 = 400 capped at max_delay_ms = 350 -> [175, 350].
    try std.testing.expectEqual(@as(u64, 175), policy.backoffDelayMs(2, 0));
    try std.testing.expectEqual(@as(u64, 350), policy.backoffDelayMs(2, std.math.maxInt(u64)));
    // Huge retry index never overflows and stays capped at max_delay_ms.
    try std.testing.expectEqual(@as(u64, 175), policy.backoffDelayMs(255, 0));
    try std.testing.expectEqual(@as(u64, 350), policy.backoffDelayMs(255, std.math.maxInt(u64)));
    // Distinct random seeds vary within the jitter window.
    const mid = policy.backoffDelayMs(1, @as(u64, 1) << 63);
    try std.testing.expect(mid > 100 and mid < 200);
    // Zero delay policy produces 0.
    const zero: RetryPolicy = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 100 };
    try std.testing.expectEqual(@as(u64, 0), zero.backoffDelayMs(0, std.math.maxInt(u64)));
}

test "Retry-After accepts delay seconds and IMF-fixdate" {
    const RetryPolicy = matrix.RetryPolicy;

    // delay-seconds (RFC 9110 §10.2.3)
    try std.testing.expectEqual(@as(?u64, 0), RetryPolicy.parseRetryAfterMs("0", 0));
    try std.testing.expectEqual(@as(?u64, 5_000), RetryPolicy.parseRetryAfterMs("5", 0));
    try std.testing.expectEqual(@as(?u64, 120_000), RetryPolicy.parseRetryAfterMs(" \t120 ", 0));
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), RetryPolicy.parseRetryAfterMs("999999999999999999999999", 0));
    for ([_][]const u8{ "", "   ", "-1", "+5", "1.5", "1_000", "5s", "abc" }) |invalid| {
        try std.testing.expectEqual(@as(?u64, null), RetryPolicy.parseRetryAfterMs(invalid, 0));
    }

    // IMF-fixdate HTTP-date (RFC 9110 §5.6.7): Sun, 06 Nov 1994 08:49:37 GMT == 784_111_777 s
    const ref_ms: i64 = 784_111_777 * 1000;
    try std.testing.expectEqual(@as(?u64, 3_500), RetryPolicy.parseRetryAfterMs("Sun, 06 Nov 1994 08:49:37 GMT", ref_ms - 3_500));
    try std.testing.expectEqual(@as(?u64, 0), RetryPolicy.parseRetryAfterMs("Sun, 06 Nov 1994 08:49:37 GMT", ref_ms));
    try std.testing.expectEqual(@as(?u64, 0), RetryPolicy.parseRetryAfterMs("Sun, 06 Nov 1994 08:49:37 GMT", ref_ms + 10_000));
    // Leap day 2024-02-29 00:00:00 GMT == 1_709_164_800 s
    try std.testing.expectEqual(@as(?u64, 1_000), RetryPolicy.parseRetryAfterMs("Thu, 29 Feb 2024 00:00:00 GMT", 1_709_164_799 * 1000));
    for ([_][]const u8{
        "Sun, 06 Nov 1994 08:49:37 UTC",
        "Foo, 06 Nov 1994 08:49:37 GMT",
        "Sun, 29 Feb 2025 00:00:00 GMT",
        "Sun, 29 Feb 2100 00:00:00 GMT",
        "Sun, 31 Apr 2026 00:00:00 GMT",
        "Sun, 00 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 08:60:00 GMT",
        "Sun, 06 Nov 1994 08:49:60 GMT",
    }) |invalid_date| {
        try std.testing.expectEqual(@as(?u64, null), RetryPolicy.parseRetryAfterMs(invalid_date, 0));
    }
}

test "Matrix retry_after_ms must be an unsigned integer on M_LIMIT_EXCEEDED" {
    const RetryPolicy = matrix.RetryPolicy;
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(
        @as(?u64, 1_200),
        try RetryPolicy.parseMatrixRetryAfterMs(allocator, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":1200,\"extra\":[1,2]}"),
    );
    try std.testing.expectEqual(
        @as(?u64, 0),
        try RetryPolicy.parseMatrixRetryAfterMs(allocator, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":0}"),
    );
    try std.testing.expectEqual(
        @as(?u64, std.math.maxInt(u64)),
        try RetryPolicy.parseMatrixRetryAfterMs(allocator, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":999999999999999999999999}"),
    );
    const deep = @as([140]u8, @splat('[')) ++ @as([140]u8, @splat(']'));
    for ([_][]const u8{
        "",
        "<html>429</html>",
        "{",
        "{\"errcode\":\"M_UNKNOWN\",\"error\":\"Other\",\"retry_after_ms\":1200}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"No delay\"}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Neg\",\"retry_after_ms\":-1}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Float\",\"retry_after_ms\":1.5}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Exp\",\"retry_after_ms\":1e3}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Str\",\"retry_after_ms\":\"1200\"}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Null\",\"retry_after_ms\":null}",
        "{\"errcode\":[77],\"error\":\"Bytes\",\"retry_after_ms\":1200}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"retry_after_ms\":100,\"retry_after_ms\":200}",
        "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"retry_after_ms\":100,\"extra\":" ++ deep ++ "}",
    }) |body| {
        try std.testing.expectEqual(@as(?u64, null), try RetryPolicy.parseMatrixRetryAfterMs(allocator, body));
    }
}

test "Retry-After takes precedence over Matrix delays and respects the server delay cap" {
    const RetryPolicy = matrix.RetryPolicy;
    const allocator = std.testing.allocator;
    const policy: RetryPolicy = .{ .max_retries = 2, .initial_delay_ms = 100, .max_delay_ms = 200, .max_server_delay_ms = 5_000 };
    const safe_get: RetryPolicy.Operation = .{ .method = .GET, .repeatable_body = true };
    const unsafe_post: RetryPolicy.Operation = .{ .method = .POST, .repeatable_body = true };

    // Retry-After takes precedence over retry_after_ms (including Retry-After: 0 and values > max_delay_ms)
    const body_500 = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":500}";
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision{ .retry = 2_000 },
        try policy.decideResponse(allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("2"),
        }, 0, 0),
    );
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision{ .retry = 0 },
        try policy.decideResponse(allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("0"),
        }, 0, 0),
    );
    // Invalid Retry-After falls back to retry_after_ms on 429
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision{ .retry = 500 },
        try policy.decideResponse(allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("not-valid"),
        }, 0, 0),
    );
    // Absent Retry-After uses retry_after_ms on 429
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision{ .retry = 500 },
        try policy.decideResponse(allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
        }, 0, 0),
    );
    // 503 honors Retry-After; falls back to backoff when absent
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision{ .retry = 3_000 },
        try policy.decideResponse(allocator, safe_get, 0, .{
            .status = 503,
            .body = @constCast("busy"),
            .retry_after = @constCast("3"),
        }, 0, 0),
    );
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision{ .retry = 50 },
        try policy.decideResponse(allocator, safe_get, 0, .{
            .status = 503,
            .body = @constCast("busy"),
        }, 0, 0),
    );
    // Server delay above max_server_delay_ms stops retrying instead of retrying early
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision.return_response,
        try policy.decideResponse(allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("6"),
        }, 0, 0),
    );
    // Unsafe operation never retries even on 429
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision.return_response,
        try policy.decideResponse(allocator, unsafe_post, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("1"),
        }, 0, 0),
    );
    // Exhausted retries return final response
    try std.testing.expectEqual(
        RetryPolicy.ResponseDecision.return_response,
        try policy.decideResponse(allocator, safe_get, 2, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("1"),
        }, 0, 0),
    );
}

test "HttpClient.get defaults to one attempt and retries rate limits and transient failures when opted in" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            const hit = state.target_hits.fetchAdd(1, .acq_rel) + 1;
            if (std.mem.eql(u8, target, "/default-503")) {
                try w.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy");
                return true;
            }
            if (std.mem.eql(u8, target, "/429-body-delay")) {
                if (hit == 1) {
                    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":15}";
                    try w.print(
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                        .{ body.len, body },
                    );
                    return true;
                }
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nrecovered");
                return true;
            }
            if (std.mem.eql(u8, target, "/429-header-precedence")) {
                if (hit == 1) {
                    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":5000}";
                    try w.print(
                        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                        .{ body.len, body },
                    );
                    return true;
                }
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfast");
                return true;
            }
            if (std.mem.eql(u8, target, "/transient-statuses")) {
                if (hit == 1) {
                    try w.writeAll("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\n\r\nbad");
                    return true;
                }
                if (hit == 2) {
                    try w.writeAll("HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 4\r\n\r\nslow");
                    return true;
                }
                if (hit == 3) {
                    try w.writeAll("HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 3\r\n\r\ntmo");
                    return false;
                }
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return true;
            }
            if (std.mem.eql(u8, target, "/truncated-then-ok")) {
                if (hit == 1) {
                    try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
                    return false;
                }
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfull");
                return true;
            }
            if (std.mem.eql(u8, target, "/drop-then-ok")) {
                if (hit == 1) return false;
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nrebound");
                return true;
            }
            if (std.mem.eql(u8, target, "/always-truncated")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
                return false;
            }
            if (std.mem.eql(u8, target, "/always-503")) {
                try w.print(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nattempt-{d}",
                    .{hit},
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/long-retry-after")) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Later\"}";
                try w.print(
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const fast_retry: matrix.RetryPolicy = .{ .max_retries = 3, .initial_delay_ms = 0, .max_delay_ms = 0 };

    // Backward-compatible default makes strictly 1 attempt.
    server.target_hits.store(0, .release);
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/default-503"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 503), resp.status);
        try std.testing.expectEqualStrings("busy", resp.body);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }

    // 429 with Matrix retry_after_ms recovers on retry.
    server.target_hits.store(0, .release);
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/429-body-delay"), .{ .retry = fast_retry });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("recovered", resp.body);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
    }

    // Retry-After: 0 takes precedence over retry_after_ms: 5000.
    server.target_hits.store(0, .release);
    {
        const start = std.Io.Clock.awake.now(io);
        var resp = try client.get(allocator, try server.url(&url_buf, "/429-header-precedence"), .{ .retry = fast_retry });
        defer resp.deinit(allocator);
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("fast", resp.body);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
        try std.testing.expect(elapsed_ms < 2000);
    }

    // Transient 502 -> 504 -> 408 -> 200 recovers within max_retries = 3.
    server.target_hits.store(0, .release);
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/transient-statuses"), .{ .retry = fast_retry });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("ok", resp.body);
        try std.testing.expectEqual(@as(usize, 4), server.target_hits.load(.acquire));
    }

    // TruncatedResponse and ConnectionFailed recover when retried.
    server.target_hits.store(0, .release);
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/truncated-then-ok"), .{ .retry = fast_retry });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("full", resp.body);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
    }
    server.target_hits.store(0, .release);
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/drop-then-ok"), .{ .retry = fast_retry });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("rebound", resp.body);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
    }

    // Exhausted retries on a transient transport error surface the final error after 1 + max_retries attempts.
    server.target_hits.store(0, .release);
    try std.testing.expectError(
        error.TruncatedResponse,
        client.get(allocator, try server.url(&url_buf, "/always-truncated"), .{
            .retry = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
        }),
    );
    try std.testing.expectEqual(@as(usize, 3), server.target_hits.load(.acquire));

    // Exhausted retries preserve final status, headers and body with exact 1 + max_retries attempts.
    server.target_hits.store(0, .release);
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/always-503"), .{
            .retry = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
        });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 503), resp.status);
        try std.testing.expectEqualStrings("text/plain", resp.content_type.?);
        try std.testing.expectEqualStrings("attempt-3", resp.body);
        try std.testing.expectEqual(@as(usize, 3), server.target_hits.load(.acquire));
    }

    // Server delay above max_server_delay_ms stops immediately and preserves the 429 response.
    server.target_hits.store(0, .release);
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/long-retry-after"), .{
            .retry = .{ .max_retries = 3, .initial_delay_ms = 0, .max_delay_ms = 0, .max_server_delay_ms = 1_000 },
        });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 429), resp.status);
        try std.testing.expectEqualStrings("120", resp.retry_after.?);
        try std.testing.expectEqualStrings("{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Later\"}", resp.body);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }
}

test "HttpClient cleans up intermediate retry responses on every allocation failure" {
    const io = std.testing.io;
    const handler = struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            const hit = state.target_hits.fetchAdd(1, .acq_rel) + 1;
            if (hit == 1) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":0}";
                try w.print(
                    "HTTP/1.1 429 Too Many Requests\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Location: /retry\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            try w.writeAll(
                "HTTP/1.1 200 OK\r\n" ++
                    "Content-Type: text/plain\r\n" ++
                    "Content-Length: 2\r\n\r\nok",
            );
            return true;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(std.testing.allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "/retry-oom");

    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(failing: std.mem.Allocator, c: *matrix.HttpClient, s: *TestServer, target_url: []const u8) !void {
            s.target_hits.store(0, .release);
            var resp = try c.get(failing, target_url, .{
                .retry = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
            });
            defer resp.deinit(failing);
            try std.testing.expectEqual(@as(u16, 200), resp.status);
            try std.testing.expectEqualStrings("ok", resp.body);
        }
    }.run, .{ &client, &server, url });
}

test "retry respects server delay and enforces a single overall deadline across attempts, redirects and waits" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/respect-delay")) {
                const hit = state.target_hits.fetchAdd(1, .acq_rel) + 1;
                if (hit == 1) {
                    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Wait\",\"retry_after_ms\":80}";
                    try w.print(
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                        .{ body.len, body },
                    );
                    return true;
                }
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return true;
            }
            if (std.mem.eql(u8, target, "/budget-two-waits")) {
                _ = state.target_hits.fetchAdd(1, .acq_rel);
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Wait\",\"retry_after_ms\":500}";
                try w.print(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/delay-exceeds-deadline")) {
                _ = state.target_hits.fetchAdd(1, .acq_rel);
                try w.writeAll("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/redir-start")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /redir-flaky\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/redir-flaky")) {
                const hit = state.target_hits.fetchAdd(1, .acq_rel) + 1;
                if (hit == 1) {
                    try w.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy");
                    return true;
                }
                state.stall();
                return false;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;

    // Respects server delay (does not retry early before retry_after_ms).
    server.target_hits.store(0, .release);
    {
        const start = std.Io.Clock.awake.now(io);
        var resp = try client.get(allocator, try server.url(&url_buf, "/respect-delay"), .{
            .retry = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
        });
        defer resp.deinit(allocator);
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
        try std.testing.expect(elapsed_ms >= 75);
    }

    // Shared deadline spans multiple attempts and waits: one 500ms wait fits in 950ms, two cannot.
    server.target_hits.store(0, .release);
    try std.testing.expectError(
        error.Timeout,
        client.get(allocator, try server.url(&url_buf, "/budget-two-waits"), .{
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(950), .clock = .awake } },
            .retry = .{ .max_retries = 5, .initial_delay_ms = 0, .max_delay_ms = 0 },
        }),
    );
    try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));

    // Server delay within max_server_delay_ms but beyond remaining deadline times out without a second attempt.
    server.target_hits.store(0, .release);
    {
        const start = std.Io.Clock.awake.now(io);
        try std.testing.expectError(
            error.Timeout,
            client.get(allocator, try server.url(&url_buf, "/delay-exceeds-deadline"), .{
                .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
                .retry = .{ .max_retries = 3, .initial_delay_ms = 0, .max_delay_ms = 0, .max_server_delay_ms = 30_000 },
            }),
        );
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
        try std.testing.expect(elapsed_ms < 1000);
    }

    // Single overall deadline spans redirects + retry backoff + stalled second attempt.
    server.target_hits.store(0, .release);
    {
        const start = std.Io.Clock.awake.now(io);
        try std.testing.expectError(
            error.Timeout,
            client.get(allocator, try server.url(&url_buf, "/redir-start"), .{
                .redirects = .{ .follow = 2 },
                .timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } },
                .retry = .{ .max_retries = 3, .initial_delay_ms = 40, .max_delay_ms = 40 },
            }),
        );
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
        try std.testing.expect(elapsed_ms < 2000);
        try server.releaseStall();
    }
}

test "external cancellation interrupts retry backoff and in-flight requests without retrying" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const BackoffDiag = struct {
        var iter_start_ms: std.atomic.Value(i64) = .init(0);
        var req2_elapsed_ms: std.atomic.Value(i64) = .init(-1);
    };
    const handler = struct {
        fn handle(handler_io: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/backoff")) {
                if (state.requests.load(.acquire) >= 2) {
                    const now_ms = std.Io.Clock.awake.now(handler_io).toMilliseconds();
                    BackoffDiag.req2_elapsed_ms.store(now_ms - BackoffDiag.iter_start_ms.load(.acquire), .release);
                }
                try w.writeAll("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 0\r\n\r\n");
                try w.flush();
                state.stall_entered.set(handler_io);
                return true;
            }
            if (std.mem.eql(u8, target, "/stall")) {
                state.stall();
                return false;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const Runner = struct {
        fn run(
            c: *matrix.HttpClient,
            alloc: std.mem.Allocator,
            target_url: []const u8,
            timeout: std.Io.Timeout,
        ) matrix.HttpClient.Error!matrix.HttpClient.Response {
            return c.get(alloc, target_url, .{
                .timeout = timeout,
                .retry = .{ .max_retries = 3, .initial_delay_ms = 100, .max_delay_ms = 1000 },
            });
        }
    };

    // Cancel during backoff with timeout = .none and with a finite timeout.
    for ([_]std.Io.Timeout{
        .none,
        .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
    }, 0..) |timeout, iter| {
        server.requests.store(0, .release);
        server.stall_entered.reset();
        BackoffDiag.req2_elapsed_ms.store(-1, .release);
        const url = try server.url(&url_buf, "/backoff");
        const start = std.Io.Clock.awake.now(io);
        BackoffDiag.iter_start_ms.store(start.toMilliseconds(), .release);
        var future = try io.concurrent(Runner.run, .{ &client, allocator, url, timeout });
        try server.expectCanceledAfterStall(&future, allocator);
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        const requests = server.requests.load(.acquire);
        if (requests != 1 or elapsed_ms >= 2000) {
            std.debug.print(
                "\n[backoff-cancel-diag] iter={d} requests={d} elapsed_ms={d} req2_elapsed_ms={d}\n",
                .{ iter, requests, elapsed_ms, BackoffDiag.req2_elapsed_ms.load(.acquire) },
            );
        }
        try std.testing.expectEqual(@as(usize, 1), requests);
        try std.testing.expect(elapsed_ms < 2000);
    }

    // Cancel while stalled mid-request never triggers a retry.
    server.requests.store(0, .release);
    server.stall_entered.reset();
    server.release_stall.reset();
    server.stall_exited.reset();
    {
        const url = try server.url(&url_buf, "/stall");
        var future = try io.concurrent(Runner.run, .{ &client, allocator, url, .none });
        try server.expectCanceledAfterStall(&future, allocator);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }
}

test "external cancellation during long Retry-After stays fast even when io.sleep is uninterruptible" {
    const base_io = std.testing.io;
    const allocator = std.testing.allocator;

    const UninterruptibleSleep = struct {
        var sleep_entered: std.Io.Event = .unset;
        var track_entry: std.atomic.Value(bool) = .init(false);

        fn sleep(userdata: ?*anyopaque, timeout: std.Io.Timeout) std.Io.Cancelable!void {
            if (track_entry.load(.acquire)) {
                sleep_entered.set(base_io);
            }
            const prev = base_io.swapCancelProtection(.blocked);
            defer _ = base_io.swapCancelProtection(prev);
            base_io.vtable.sleep(userdata, timeout) catch unreachable;
        }
    };

    var wrapped_vtable = base_io.vtable.*;
    wrapped_vtable.sleep = UninterruptibleSleep.sleep;
    const wrapped_io: std.Io = .{ .userdata = base_io.userdata, .vtable = &wrapped_vtable };

    const handler = struct {
        fn handle(handler_io: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/backoff")) {
                try w.writeAll("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 0\r\n\r\n");
                try w.flush();
                state.stall_entered.set(handler_io);
                return true;
            }
            if (std.mem.eql(u8, target, "/respect-delay")) {
                const hit = state.target_hits.fetchAdd(1, .acq_rel) + 1;
                if (hit == 1) {
                    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Wait\",\"retry_after_ms\":80}";
                    try w.print(
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                        .{ body.len, body },
                    );
                    return true;
                }
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return true;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(base_io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, wrapped_io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const Runner = struct {
        fn run(
            c: *matrix.HttpClient,
            alloc: std.mem.Allocator,
            target_url: []const u8,
            timeout: std.Io.Timeout,
        ) matrix.HttpClient.Error!matrix.HttpClient.Response {
            return c.get(alloc, target_url, .{
                .timeout = timeout,
                .retry = .{ .max_retries = 3, .initial_delay_ms = 100, .max_delay_ms = 1000 },
            });
        }
    };

    for ([_]std.Io.Timeout{
        .none,
        .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
    }) |timeout| {
        server.requests.store(0, .release);
        server.stall_entered.reset();
        UninterruptibleSleep.sleep_entered.reset();
        UninterruptibleSleep.track_entry.store(true, .release);
        defer UninterruptibleSleep.track_entry.store(false, .release);

        const url = try server.url(&url_buf, "/backoff");
        const start = std.Io.Clock.awake.now(base_io);
        var future = try base_io.concurrent(Runner.run, .{ &client, allocator, url, timeout });
        const stall_res = server.stall_entered.waitTimeout(base_io, .{
            .duration = .{ .raw = .fromSeconds(2), .clock = .awake },
        });
        const sleep_res = UninterruptibleSleep.sleep_entered.waitTimeout(base_io, .{
            .duration = .{ .raw = .fromSeconds(2), .clock = .awake },
        });
        if (future.cancel(base_io)) |result| {
            var owned = result;
            owned.deinit(allocator);
            try stall_res;
            try sleep_res;
            return error.TestUnexpectedResult;
        } else |err| {
            try stall_res;
            try sleep_res;
            try std.testing.expectEqual(error.Canceled, err);
        }
        const elapsed_ms = start.untilNow(base_io, .awake).toMilliseconds();
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
        try std.testing.expect(elapsed_ms < 2000);
    }

    // Even with uninterruptible sleep slices, normal Retry-After / retry_after_ms delays are still honored.
    server.target_hits.store(0, .release);
    UninterruptibleSleep.track_entry.store(false, .release);
    {
        const start = std.Io.Clock.awake.now(base_io);
        var resp = try client.get(allocator, try server.url(&url_buf, "/respect-delay"), .{
            .retry = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
        });
        defer resp.deinit(allocator);
        const elapsed_ms = start.untilNow(base_io, .awake).toMilliseconds();
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
        try std.testing.expect(elapsed_ms >= 75);
    }
}

test "opt-in retry stops on permanent status, protocol and redirect errors" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            _ = state.target_hits.fetchAdd(1, .acq_rel);
            if (std.mem.eql(u8, target, "/400")) {
                try w.writeAll("HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad");
                return true;
            }
            if (std.mem.eql(u8, target, "/401")) {
                try w.writeAll("HTTP/1.1 401 Unauthorized\r\nContent-Length: 4\r\n\r\nauth");
                return true;
            }
            if (std.mem.eql(u8, target, "/403")) {
                try w.writeAll("HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\ndeny");
                return true;
            }
            if (std.mem.eql(u8, target, "/404")) {
                try w.writeAll("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nmiss");
                return true;
            }
            if (std.mem.eql(u8, target, "/500")) {
                try w.writeAll("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\n\r\nerr");
                return true;
            }
            if (std.mem.eql(u8, target, "/big")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789");
                return true;
            }
            if (std.mem.eql(u8, target, "/bad-http")) {
                try w.writeAll("NOT HTTP\r\n\r\n");
                return false;
            }
            if (std.mem.eql(u8, target, "/bad-redirect")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: ws://127.0.0.1/x\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/loop-redirect")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /loop-redirect\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    const retry: matrix.RetryPolicy = .{ .max_retries = 3, .initial_delay_ms = 0, .max_delay_ms = 0 };
    var url_buf: [128]u8 = undefined;

    for ([_]struct { path: []const u8, status: u16 }{
        .{ .path = "/400", .status = 400 },
        .{ .path = "/401", .status = 401 },
        .{ .path = "/403", .status = 403 },
        .{ .path = "/404", .status = 404 },
        .{ .path = "/500", .status = 500 },
    }) |case| {
        server.target_hits.store(0, .release);
        var resp = try client.get(allocator, try server.url(&url_buf, case.path), .{ .retry = retry });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(case.status, resp.status);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }

    server.target_hits.store(0, .release);
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try server.url(&url_buf, "/big"), .{ .max_body_bytes = 4, .retry = retry }),
    );
    try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));

    server.target_hits.store(0, .release);
    try std.testing.expectError(
        error.InvalidResponse,
        client.get(allocator, try server.url(&url_buf, "/bad-http"), .{ .retry = retry }),
    );
    try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));

    server.target_hits.store(0, .release);
    try std.testing.expectError(
        error.InvalidRedirect,
        client.get(allocator, try server.url(&url_buf, "/bad-redirect"), .{ .redirects = .{ .follow = 2 }, .retry = retry }),
    );
    try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));

    server.target_hits.store(0, .release);
    try std.testing.expectError(
        error.TooManyRedirects,
        client.get(allocator, try server.url(&url_buf, "/loop-redirect"), .{ .redirects = .{ .follow = 1 }, .retry = retry }),
    );
    try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));

    // Validation errors fail before any retry or network connection.
    try std.testing.expectError(error.InvalidUrl, client.get(allocator, "http://user:pass@127.0.0.1/", .{ .retry = retry }));
    try std.testing.expectError(error.UnsupportedScheme, client.get(allocator, "ftp://127.0.0.1/", .{ .retry = retry }));
}

test "TLS handshake failure is never retried" {
    const io = std.testing.io;
    var client = matrix.HttpClient.init(std.testing.allocator, io);
    defer client.deinit();
    const allocator = std.testing.allocator;
    var url_buf: [128]u8 = undefined;
    const retry = matrix.RetryPolicy.default;
    const TlsProbe = struct {
        accepted: std.atomic.Value(usize) = .init(0),
        fn run(listener: *std.Io.net.Server, probe_io: std.Io, probe: *@This()) void {
            while (true) {
                const stream = listener.accept(probe_io) catch return;
                defer stream.close(probe_io);
                _ = probe.accepted.fetchAdd(1, .acq_rel);
                var read_buf: [64]u8 = undefined;
                var reader = stream.reader(probe_io, &read_buf);
                var first: [3]u8 = undefined;
                reader.interface.readSliceAll(&first) catch return;
                var write_buf: [64]u8 = undefined;
                var writer = stream.writer(probe_io, &write_buf);
                writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok") catch return;
                writer.interface.flush() catch return;
            }
        }
    };
    var tls_probe: TlsProbe = .{};
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var tls_listener = try addr.listen(io, .{ .reuse_address = true });
    defer tls_listener.deinit(io);
    var tls_task = try io.concurrent(TlsProbe.run, .{ &tls_listener, io, &tls_probe });
    defer tls_task.cancel(io);

    const https_url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/tls", .{tls_listener.socket.address.getPort()});
    try std.testing.expectError(
        error.TlsFailed,
        client.get(allocator, https_url, .{
            .timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } },
            .retry = retry,
        }),
    );
    try std.testing.expectEqual(@as(usize, 1), tls_probe.accepted.load(.acquire));
}

test "every retryable status respects Retry-After" {
    const policy = matrix.RetryPolicy.default;
    for ([_]u16{ 408, 429, 502, 503, 504 }) |status| {
        const decision = try policy.decideResponse(std.testing.allocator, .{ .method = .GET }, 0, .{
            .status = status,
            .body = &.{},
            .retry_after = @constCast("10"),
        }, 0, 0);
        try std.testing.expectEqual(matrix.RetryPolicy.ResponseDecision{ .retry = 10_000 }, decision);
    }
}

test "Retry-After accepts the two legacy HTTP date formats" {
    const now = 784_111_777_000 - 3500;
    for ([_][]const u8{ "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994" }) |date| {
        try std.testing.expectEqual(@as(?u64, 3500), matrix.RetryPolicy.parseRetryAfterMs(date, now));
    }
}

test "GET retries replay validated custom headers to the same origin without redirects" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (!std.mem.eql(u8, target, "/auth-retry")) return error.UnexpectedTarget;
            if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer synthetic_retry_token")) {
                return error.MissingAuth;
            }
            if (!std.mem.eql(u8, state.lastHeader("x-client") orelse "", "retry-probe")) {
                return error.MissingCustomHeader;
            }
            const hit = state.target_hits.fetchAdd(1, .acq_rel) + 1;
            if (hit == 1) {
                try w.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy");
                return true;
            }
            try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            return true;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const headers = [_]matrix.HttpClient.Header{
        .{ .name = "Authorization", .value = "Bearer synthetic_retry_token" },
        .{ .name = "X-Client", .value = "retry-probe" },
    };
    var resp = try client.get(allocator, try server.url(&url_buf, "/auth-retry"), .{
        .headers = &headers,
        .credential_policy = .allow_loopback_http,
        .retry = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
    });
    defer resp.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("ok", resp.body);
    try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
}
