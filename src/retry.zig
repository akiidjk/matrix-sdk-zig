//! Decides which HTTP requests `HttpClient` repeats.
const std = @import("std");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const RetryPolicy = @import("RetryPolicy.zig");

pub const Operation = struct {
    method: std.http.Method,
    repeatable_body: bool = true,

    /// Retries are allowed only when both the HTTP method is safe (RFC 9110 §9.2.1)
    /// and the request payload can be replayed identically.
    pub fn isRetryable(self: Operation) bool {
        return self.method.safe() and self.repeatable_body;
    }
};

pub fn isRetryableStatus(status: u16) bool {
    return switch (status) {
        408, 429, 502, 503, 504 => true,
        else => false,
    };
}

pub fn shouldRetryError(policy: RetryPolicy, operation: Operation, err: HttpClient.Error) bool {
    if (policy.max_retries == 0 or !operation.isRetryable()) return false;
    return switch (err) {
        error.ConnectionFailed, error.TruncatedResponse => true,
        error.InvalidUrl,
        error.UnsupportedScheme,
        error.InvalidHeader,
        error.UnsupportedOptions,
        error.InsecureCredentials,
        error.TlsFailed,
        error.InvalidResponse,
        error.ResponseTooLarge,
        error.UnsupportedContentEncoding,
        error.TooManyRedirects,
        error.InvalidRedirect,
        error.InsecureRedirect,
        error.Timeout,
        error.Canceled,
        error.ConcurrencyUnavailable,
        error.OutOfMemory,
        => false,
    };
}

pub const ResponseDecision = union(enum) {
    /// Return the response to the caller without retrying.
    return_response,
    /// Free the intermediate response, sleep for the given milliseconds, and retry.
    retry: u64,
};

/// Decides whether a received HTTP response should be retried and after what delay.
/// Honors HTTP `Retry-After` on retryable responses, falling back to Matrix `retry_after_ms` on 429.
/// Returns `.return_response` instead of retrying early when a server-supplied delay exceeds `max_server_delay_ms`.
pub fn decideResponse(
    policy: RetryPolicy,
    allocator: std.mem.Allocator,
    operation: Operation,
    retries_used: u8,
    response: HttpClient.Response,
    now_epoch_ms: i64,
    random_u64: u64,
) std.mem.Allocator.Error!ResponseDecision {
    if (!operation.isRetryable() or retries_used >= policy.max_retries or !isRetryableStatus(response.status)) {
        return .return_response;
    }

    var server_delay_ms = if (response.retry_after) |header| RetryPolicy.parseRetryAfterMs(header, now_epoch_ms) else null;
    if (server_delay_ms == null and response.status == 429) {
        server_delay_ms = try parseMatrixRetryAfterMs(allocator, response.body);
    }

    if (server_delay_ms) |delay_ms| {
        if (delay_ms > policy.max_server_delay_ms) return .return_response;
        return .{ .retry = delay_ms };
    }
    return .{ .retry = policy.backoffDelayMs(retries_used, random_u64) };
}

const RateLimitBody = struct {
    errcode: json.String,
    retry_after_ms: RetryAfterMs = .{},

    const RetryAfterMs = struct {
        ms: ?u64 = null,

        pub fn jsonParse(_: std.mem.Allocator, source: anytype, _: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!RetryAfterMs {
            const raw = switch (try source.next()) {
                .number => |digits| digits,
                else => return error.UnexpectedToken,
            };
            const value = parseDecimalSaturating(raw) orelse return error.UnexpectedToken;
            return .{ .ms = value };
        }
    };
};

/// Extracts `retry_after_ms` from a Matrix `M_LIMIT_EXCEEDED` JSON response body.
/// Returns `null` for non-JSON, non-`M_LIMIT_EXCEEDED`, missing, or malformed values.
pub fn parseMatrixRetryAfterMs(allocator: std.mem.Allocator, body: []const u8) std.mem.Allocator.Error!?u64 {
    if (body.len == 0) return null;
    const parsed = json.parse(RateLimitBody, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer parsed.deinit();

    if (!std.mem.eql(u8, parsed.value.errcode.bytes, "M_LIMIT_EXCEEDED")) return null;
    return parsed.value.retry_after_ms.ms;
}

pub fn parseDecimalSaturating(text: []const u8) ?u64 {
    if (text.len == 0) return null;
    var acc: u64 = 0;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
        acc = std.math.mul(u64, acc, 10) catch std.math.maxInt(u64);
        acc = acc +| @as(u64, ch - '0');
    }
    return acc;
}

test "parseMatrixRetryAfterMs cleans up on every allocation failure" {
    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":250}";
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(failing: std.mem.Allocator) !void {
            try std.testing.expectEqual(@as(?u64, 250), try parseMatrixRetryAfterMs(failing, body));
        }
    }.run, .{});
}

test "only safe repeatable operations and transient failures are retried" {
    // Safe repeatable operations are eligible; unsafe methods and non-repeatable bodies are rejected.
    const safe_get: Operation = .{ .method = .GET, .repeatable_body = true };
    try std.testing.expect(safe_get.isRetryable());
    try std.testing.expect((Operation{ .method = .HEAD, .repeatable_body = true }).isRetryable());
    try std.testing.expect(!(Operation{ .method = .GET, .repeatable_body = false }).isRetryable());
    for ([_]std.http.Method{ .POST, .PUT, .DELETE, .PATCH, .CONNECT }) |method| {
        try std.testing.expect(!(Operation{ .method = method, .repeatable_body = true }).isRetryable());
    }

    // Retryable statuses vs non-retryable statuses.
    for ([_]u16{ 408, 429, 502, 503, 504 }) |status| {
        try std.testing.expect(isRetryableStatus(status));
    }
    for ([_]u16{ 200, 204, 301, 302, 400, 401, 403, 404, 405, 409, 413, 422, 500, 501 }) |status| {
        try std.testing.expect(!isRetryableStatus(status));
    }

    // Retryable transport errors vs non-retryable errors.
    const policy: RetryPolicy = .{ .max_retries = 3, .initial_delay_ms = 100, .max_delay_ms = 350 };
    const unsafe_post: Operation = .{ .method = .POST, .repeatable_body = true };
    try std.testing.expect(shouldRetryError(policy, safe_get, error.ConnectionFailed));
    try std.testing.expect(shouldRetryError(policy, safe_get, error.TruncatedResponse));
    try std.testing.expect(!shouldRetryError(policy, unsafe_post, error.ConnectionFailed));
    try std.testing.expect(!shouldRetryError(.none, safe_get, error.ConnectionFailed));

    for ([_]HttpClient.Error{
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
        try std.testing.expect(!shouldRetryError(policy, safe_get, err));
    }
}

test "Matrix retry_after_ms must be an unsigned integer on M_LIMIT_EXCEEDED" {
    const allocator = std.testing.allocator;
    try std.testing.expectEqual(
        @as(?u64, 1_200),
        try parseMatrixRetryAfterMs(allocator, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":1200,\"extra\":[1,2]}"),
    );
    try std.testing.expectEqual(
        @as(?u64, 0),
        try parseMatrixRetryAfterMs(allocator, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":0}"),
    );
    try std.testing.expectEqual(
        @as(?u64, std.math.maxInt(u64)),
        try parseMatrixRetryAfterMs(allocator, "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":999999999999999999999999}"),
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
        try std.testing.expectEqual(@as(?u64, null), try parseMatrixRetryAfterMs(allocator, body));
    }
}

test "Retry-After takes precedence over Matrix delays and respects the server delay cap" {
    const allocator = std.testing.allocator;
    const policy: RetryPolicy = .{ .max_retries = 2, .initial_delay_ms = 100, .max_delay_ms = 200, .max_server_delay_ms = 5_000 };
    const safe_get: Operation = .{ .method = .GET, .repeatable_body = true };
    const unsafe_post: Operation = .{ .method = .POST, .repeatable_body = true };

    // Retry-After takes precedence over retry_after_ms (including Retry-After: 0 and values > max_delay_ms)
    const body_500 = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":500}";
    try std.testing.expectEqual(
        ResponseDecision{ .retry = 2_000 },
        try decideResponse(policy, allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("2"),
        }, 0, 0),
    );
    try std.testing.expectEqual(
        ResponseDecision{ .retry = 0 },
        try decideResponse(policy, allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("0"),
        }, 0, 0),
    );
    // Invalid Retry-After falls back to retry_after_ms on 429
    try std.testing.expectEqual(
        ResponseDecision{ .retry = 500 },
        try decideResponse(policy, allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("not-valid"),
        }, 0, 0),
    );
    // Absent Retry-After uses retry_after_ms on 429
    try std.testing.expectEqual(
        ResponseDecision{ .retry = 500 },
        try decideResponse(policy, allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
        }, 0, 0),
    );
    // 503 honors Retry-After; falls back to backoff when absent
    try std.testing.expectEqual(
        ResponseDecision{ .retry = 3_000 },
        try decideResponse(policy, allocator, safe_get, 0, .{
            .status = 503,
            .body = @constCast("busy"),
            .retry_after = @constCast("3"),
        }, 0, 0),
    );
    try std.testing.expectEqual(
        ResponseDecision{ .retry = 50 },
        try decideResponse(policy, allocator, safe_get, 0, .{
            .status = 503,
            .body = @constCast("busy"),
        }, 0, 0),
    );
    // Server delay above max_server_delay_ms stops retrying instead of retrying early
    try std.testing.expectEqual(
        ResponseDecision.return_response,
        try decideResponse(policy, allocator, safe_get, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("6"),
        }, 0, 0),
    );
    // Unsafe operation never retries even on 429
    try std.testing.expectEqual(
        ResponseDecision.return_response,
        try decideResponse(policy, allocator, unsafe_post, 0, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("1"),
        }, 0, 0),
    );
    // Exhausted retries return final response
    try std.testing.expectEqual(
        ResponseDecision.return_response,
        try decideResponse(policy, allocator, safe_get, 2, .{
            .status = 429,
            .body = @constCast(body_500),
            .retry_after = @constCast("1"),
        }, 0, 0),
    );
}

test "every retryable status respects Retry-After" {
    const policy = RetryPolicy.default;
    for ([_]u16{ 408, 429, 502, 503, 504 }) |status| {
        const decision = try decideResponse(policy, std.testing.allocator, .{ .method = .GET }, 0, .{
            .status = status,
            .body = &.{},
            .retry_after = @constCast("10"),
        }, 0, 0);
        try std.testing.expectEqual(ResponseDecision{ .retry = 10_000 }, decision);
    }
}
