const std = @import("std");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const MatrixError = @import("MatrixError.zig");

pub const MatrixHttpError = struct {
    /// Owns the parsed JSON tree referenced by `value`.
    parsed: std.json.Parsed(std.json.Value),
    /// Decoded Matrix standard error response; valid until `deinit`.
    value: MatrixError,
    /// HTTP Retry-After header, owned by `parsed` when present.
    retry_after: ?[]const u8 = null,

    pub fn deinit(self: *MatrixHttpError) void {
        self.parsed.deinit();
        self.* = undefined;
    }
};

pub const HttpStatus = struct {
    status: u16,
    /// HTTP Retry-After header, valid until the owning failure is deinitialized.
    retry_after: ?[]const u8 = null,
    allocator: std.mem.Allocator = .failing,

    fn init(allocator: std.mem.Allocator, response: HttpClient.Response) error{OutOfMemory}!HttpStatus {
        return .{
            .status = response.status,
            .retry_after = if (response.retry_after) |header| try allocator.dupe(u8, header) else null,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *HttpStatus) void {
        if (self.retry_after) |header| self.allocator.free(header);
        self.* = undefined;
    }
};

/// Maps a non-200 response to `Failure.matrix_error` or `Failure.http_status`.
pub fn statusFailure(comptime Failure: type, allocator: std.mem.Allocator, response: HttpClient.Response) std.mem.Allocator.Error!Failure {
    const keeps_retry_after = @FieldType(Failure, "http_status") == HttpStatus;
    if (response.status >= 400 and response.body.len != 0) {
        if (try parseMatrixErrorResponse(allocator, response.status, response.body)) |parsed| {
            var matrix_err = parsed;
            errdefer matrix_err.deinit();
            if (keeps_retry_after) {
                if (response.retry_after) |header| matrix_err.retry_after = try matrix_err.parsed.arena.allocator().dupe(u8, header);
            }
            return .{ .matrix_error = matrix_err };
        }
    }
    if (keeps_retry_after) return .{ .http_status = try HttpStatus.init(allocator, response) };
    return .{ .http_status = response.status };
}

/// HTTP 404 with `M_UNRECOGNIZED`: the server does not implement the endpoint.
pub fn isUnrecognized(err: MatrixHttpError) bool {
    return err.value.status == 404 and std.mem.eql(u8, err.value.errcode, "M_UNRECOGNIZED");
}

fn parseMatrixErrorResponse(
    allocator: std.mem.Allocator,
    status: u16,
    body: []const u8,
) std.mem.Allocator.Error!?MatrixHttpError {
    const parsed = json.parse(std.json.Value, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    const value = MatrixError.fromValue(status, parsed.value) catch {
        parsed.deinit();
        return null;
    };
    return .{
        .parsed = parsed,
        .value = value,
    };
}

pub const TransportFailure = enum {
    connection_failed,
    tls_failed,
    invalid_response,
    truncated_response,
    unsupported_content_encoding,
    too_many_redirects,
    invalid_redirect,
    insecure_redirect,
    timeout,
    unsupported_host,
};

pub fn map(err: HttpClient.Error) TransportFailure {
    return switch (err) {
        error.ConnectionFailed => .connection_failed,
        error.TlsFailed => .tls_failed,
        error.InvalidResponse => .invalid_response,
        error.TruncatedResponse => .truncated_response,
        error.UnsupportedContentEncoding => .unsupported_content_encoding,
        error.TooManyRedirects => .too_many_redirects,
        error.InvalidRedirect => .invalid_redirect,
        error.InsecureRedirect => .insecure_redirect,
        error.Timeout => .timeout,
        error.InvalidUrl, error.UnsupportedScheme => .unsupported_host,
        error.InvalidHeader,
        error.UnsupportedOptions,
        error.InsecureCredentials,
        error.ResponseTooLarge,
        error.Canceled,
        error.ConcurrencyUnavailable,
        error.OutOfMemory,
        => unreachable,
    };
}
