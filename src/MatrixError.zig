const std = @import("std");
const MatrixError = @This();
const Value = std.json.Value;

status: u16,
errcode: []const u8,
message: []const u8,
retry_after_ms: ?u64,
raw: Value,

pub const ParseError = error{InvalidErrorResponse};

/// Borrows the JSON tree. HTTP Retry-After takes precedence over retry_after_ms.
pub fn fromValue(status: u16, value: Value) ParseError!MatrixError {
    if (value != .object) return error.InvalidErrorResponse;
    const code = value.object.get("errcode") orelse return error.InvalidErrorResponse;
    const message = value.object.get("error") orelse return error.InvalidErrorResponse;
    if (code != .string or code.string.len == 0 or message != .string) return error.InvalidErrorResponse;
    const retry = if (value.object.get("retry_after_ms")) |ms| switch (ms) {
        .integer => std.math.cast(u64, ms.integer) orelse return error.InvalidErrorResponse,
        .number_string => std.fmt.parseInt(u64, ms.number_string, 10) catch return error.InvalidErrorResponse,
        else => return error.InvalidErrorResponse,
    } else null;
    return .{ .status = status, .errcode = code.string, .message = message.string, .retry_after_ms = retry, .raw = value };
}
