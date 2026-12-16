const std = @import("std");
const MatrixError = @This();
const Value = std.json.Value;
const json = @import("json.zig");

status: u16,
errcode: []const u8,
message: []const u8,
retry_after_ms: ?u64,
raw: Value,

pub const ParseError = error{InvalidErrorResponse};

const ErrorResponse = struct {
    errcode: json.String,
    @"error": json.String,
    retry_after_ms: RetryDelay = .{},
};

const RetryDelay = struct {
    ms: ?u64 = null,

    pub fn jsonParseFromValue(_: std.mem.Allocator, value: Value, _: std.json.ParseOptions) error{UnexpectedToken}!RetryDelay {
        return .{ .ms = switch (value) {
            .integer => |n| std.math.cast(u64, n) orelse return error.UnexpectedToken,
            .number_string => |text| std.fmt.parseInt(u64, text, 10) catch return error.UnexpectedToken,
            else => return error.UnexpectedToken,
        } };
    }
};

/// Borrows the JSON tree. HTTP Retry-After takes precedence over retry_after_ms.
pub fn fromValue(status: u16, value: Value) ParseError!MatrixError {
    const response = json.borrow(ErrorResponse, value) catch return error.InvalidErrorResponse;
    if (response.errcode.bytes.len == 0) return error.InvalidErrorResponse;
    return .{
        .status = status,
        .errcode = response.errcode.bytes,
        .message = response.@"error".bytes,
        .retry_after_ms = response.retry_after_ms.ms,
        .raw = value,
    };
}
