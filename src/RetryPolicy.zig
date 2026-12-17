const std = @import("std");

const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");

const RetryPolicy = @This();
/// Maximum retry attempts after the initial attempt. `0` disables retries (1 total attempt).
max_retries: u8 = 0,
/// Base delay for the first retry when the server does not supply a retry delay.
initial_delay_ms: u32 = 250,
/// Upper bound for computed exponential backoff with jitter.
max_delay_ms: u32 = 10_000,
/// Upper bound on server-supplied `Retry-After` / `retry_after_ms` delays to wait before retrying.
/// Longer server delays stop retries and return the server response intact instead of retrying early.
max_server_delay_ms: u32 = 30_000,

/// Disables retries (single attempt, backward-compatible default).
pub const none: RetryPolicy = .{};
/// Bounded opt-in retry policy for safe repeatable requests.
pub const default: RetryPolicy = .{ .max_retries = 3 };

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

pub fn shouldRetryError(self: RetryPolicy, operation: Operation, err: HttpClient.Error) bool {
    if (self.max_retries == 0 or !operation.isRetryable()) return false;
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

/// Computes bounded exponential backoff with equal jitter in `[ceiling / 2, ceiling]`,
/// where `ceiling = min(max_delay_ms, initial_delay_ms * 2^retry_index)`.
pub fn backoffDelayMs(self: RetryPolicy, retry_index: u8, random_u64: u64) u64 {
    const initial_ms: u64 = self.initial_delay_ms;
    const max_ms: u64 = self.max_delay_ms;
    if (initial_ms == 0 or max_ms == 0) return 0;

    const ceiling: u64 = if (retry_index >= 64)
        max_ms
    else blk: {
        const shift: u6 = @intCast(retry_index);
        const scaled = std.math.shl(u128, @as(u128, initial_ms), shift);
        break :blk @intCast(@min(scaled, @as(u128, max_ms)));
    };

    const half = ceiling / 2;
    const span = ceiling - half;
    const jitter: u64 = @intCast((@as(u128, random_u64) * (@as(u128, span) + 1)) >> 64);
    return half + jitter;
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
    self: RetryPolicy,
    allocator: std.mem.Allocator,
    operation: Operation,
    retries_used: u8,
    response: HttpClient.Response,
    now_epoch_ms: i64,
    random_u64: u64,
) std.mem.Allocator.Error!ResponseDecision {
    if (!operation.isRetryable() or retries_used >= self.max_retries or !isRetryableStatus(response.status)) {
        return .return_response;
    }

    var server_delay_ms = if (response.retry_after) |header| parseRetryAfterMs(header, now_epoch_ms) else null;
    if (server_delay_ms == null and response.status == 429) {
        server_delay_ms = try parseMatrixRetryAfterMs(allocator, response.body);
    }

    if (server_delay_ms) |delay_ms| {
        if (delay_ms > self.max_server_delay_ms) return .return_response;
        return .{ .retry = delay_ms };
    }
    return .{ .retry = self.backoffDelayMs(retries_used, random_u64) };
}

/// Parses an RFC 9110 §10.2.3 `Retry-After` header (`delay-seconds` or HTTP-date) into milliseconds.
/// Returns `null` when absent or malformed. Past HTTP-dates return `0`. Huge values saturate to `maxInt(u64)`.
pub fn parseRetryAfterMs(header_value: []const u8, now_epoch_ms: i64) ?u64 {
    const trimmed = std.mem.trim(u8, header_value, " \t");
    if (trimmed.len == 0) return null;

    if (parseDecimalSaturating(trimmed)) |seconds| {
        return std.math.mul(u64, seconds, 1000) catch std.math.maxInt(u64);
    }

    const epoch_s = parseHttpDate(trimmed, now_epoch_ms) orelse return null;
    const target_ms: i128 = @as(i128, epoch_s) * 1000;
    if (target_ms <= now_epoch_ms) return 0;
    return std.math.cast(u64, target_ms - now_epoch_ms) orelse std.math.maxInt(u64);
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

fn parseDecimalSaturating(text: []const u8) ?u64 {
    if (text.len == 0) return null;
    var acc: u64 = 0;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
        acc = std.math.mul(u64, acc, 10) catch std.math.maxInt(u64);
        acc = acc +| @as(u64, ch - '0');
    }
    return acc;
}

// RFC 9110 §5.6.7 requires recipients to accept both legacy date formats.
fn parseHttpDate(text: []const u8, now_ms: i64) ?i64 {
    if (text.len == 29) return parseImfFixdateEpochSeconds(text);
    var normalized: [29]u8 = undefined;
    if (text.len == 24 and text[3] == ' ' and text[7] == ' ' and text[10] == ' ' and text[19] == ' ') {
        // Sun Nov  6 08:49:37 1994
        normalized = text[0..3].* ++ ", ".* ++ text[8..10].* ++ " ".* ++ text[4..7].* ++ " ".* ++ text[20..24].* ++ " ".* ++ text[11..19].* ++ " GMT".*;
        if (normalized[5] == ' ') normalized[5] = '0';
    } else {
        // Sunday, 06-Nov-94 08:49:37 GMT
        const comma = std.mem.findScalar(u8, text, ',') orelse return null;
        const day = text[0..comma];
        for ([_][]const u8{ "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" }) |name| {
            if (std.mem.eql(u8, day, name)) break;
        } else return null;
        const rest = text[comma..];
        if (rest.len != 24 or rest[1] != ' ' or rest[4] != '-' or rest[8] != '-') return null;
        const short = parseFixedDigits(u16, rest[9..11]) orelse return null;
        const epoch: std.time.epoch.EpochSeconds = .{ .secs = @intCast(std.math.clamp(@divFloor(now_ms, 1000), 0, 253402300799)) };
        const current = epoch.getEpochDay().calculateYearDay().year;
        const year = (current + 50 - short) / 100 * 100 + short;
        if (year > 9999) return null;
        _ = std.fmt.bufPrint(&normalized, "{s}, {s} {s} {d}{s}", .{ day[0..3], rest[2..4], rest[5..8], year, rest[11..] }) catch return null;
    }
    return parseImfFixdateEpochSeconds(&normalized);
}

fn parseImfFixdateEpochSeconds(text: []const u8) ?i64 {
    // RFC 9110 §5.6.7 IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    if (text.len != 29) return null;
    if (!isWeekday(text[0..3])) return null;
    if (!std.mem.eql(u8, text[3..5], ", ")) return null;
    if (text[7] != ' ' or text[11] != ' ' or text[16] != ' ') return null;
    if (text[19] != ':' or text[22] != ':') return null;
    if (!std.mem.eql(u8, text[25..29], " GMT")) return null;

    const day = parseFixedDigits(u8, text[5..7]) orelse return null;
    const month = parseMonth(text[8..11]) orelse return null;
    const year = parseFixedDigits(u16, text[12..16]) orelse return null;
    const hour = parseFixedDigits(u8, text[17..19]) orelse return null;
    const minute = parseFixedDigits(u8, text[20..22]) orelse return null;
    const second = parseFixedDigits(u8, text[23..25]) orelse return null;

    if (day == 0 or day > std.time.epoch.getDaysInMonth(year, month)) return null;
    if (hour > 23 or minute > 59 or second > 59) return null;

    const days = daysFromCivil(year, month.numeric(), day);
    return days * std.time.epoch.secs_per_day +
        @as(i64, hour) * 3600 +
        @as(i64, minute) * 60 +
        @as(i64, second);
}

fn isWeekday(name: []const u8) bool {
    const names = [_][]const u8{ "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
    for (names) |day| {
        if (std.mem.eql(u8, name, day)) return true;
    }
    return false;
}

fn parseMonth(name: []const u8) ?std.time.epoch.Month {
    const months = [_]struct { name: []const u8, value: std.time.epoch.Month }{
        .{ .name = "Jan", .value = .jan },
        .{ .name = "Feb", .value = .feb },
        .{ .name = "Mar", .value = .mar },
        .{ .name = "Apr", .value = .apr },
        .{ .name = "May", .value = .may },
        .{ .name = "Jun", .value = .jun },
        .{ .name = "Jul", .value = .jul },
        .{ .name = "Aug", .value = .aug },
        .{ .name = "Sep", .value = .sep },
        .{ .name = "Oct", .value = .oct },
        .{ .name = "Nov", .value = .nov },
        .{ .name = "Dec", .value = .dec },
    };
    for (months) |entry| {
        if (std.mem.eql(u8, name, entry.name)) return entry.value;
    }
    return null;
}

fn parseFixedDigits(comptime T: type, text: []const u8) ?T {
    var acc: T = 0;
    for (text) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
        acc = acc * 10 + @as(T, ch - '0');
    }
    return acc;
}

/// Converts a Gregorian calendar date to signed days since 1970-01-01 (Howard Hinnant's algorithm).
fn daysFromCivil(year: u16, month: u4, day: u8) i64 {
    const y: i64 = @as(i64, year) - @intFromBool(month <= 2);
    const era = @divFloor(y, 400);
    const yoe: u64 = @intCast(y - era * 400);
    const m: u64 = month;
    const doy: u64 = (153 * (if (m > 2) m - 3 else m + 9) + 2) / 5 + day - 1;
    const doe: u64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + @as(i64, @intCast(doe)) - 719468;
}

test "parseMatrixRetryAfterMs cleans up on every allocation failure" {
    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":250}";
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(failing: std.mem.Allocator) !void {
            try std.testing.expectEqual(@as(?u64, 250), try parseMatrixRetryAfterMs(failing, body));
        }
    }.run, .{});
}

test "daysFromCivil matches Unix epoch reference dates" {
    try std.testing.expectEqual(@as(i64, 0), daysFromCivil(1970, 1, 1));
    try std.testing.expectEqual(@as(i64, 19_782), daysFromCivil(2024, 2, 29));
    try std.testing.expectEqual(@as(?i64, 1_445_412_480), parseImfFixdateEpochSeconds("Wed, 21 Oct 2015 07:28:00 GMT"));
}
