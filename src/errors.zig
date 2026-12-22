//! Errors shared by every request of `matrix` and `matrix_crypto`.
//!
//! Requests report a failed exchange in a `Failure` union whose `matrix_error`, `http_status` and
//! `transport` payloads are always the types of this file. Its `invalid_response` variant always
//! means a successful status with a body that the SDK rejected.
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
    /// Owns `retry_after`.
    allocator: std.mem.Allocator = .failing,

    /// Copies what the failure needs from `response`.
    pub fn init(allocator: std.mem.Allocator, response: HttpClient.Response) error{OutOfMemory}!HttpStatus {
        const header = response.retry_after orelse return .{ .status = response.status };
        return .{ .status = response.status, .retry_after = try allocator.dupe(u8, header), .allocator = allocator };
    }

    pub fn deinit(self: *HttpStatus) void {
        if (self.retry_after) |header| self.allocator.free(header);
        self.* = undefined;
    }
};

/// Maps a non-200 response to `Failure.matrix_error` or `Failure.http_status`. Keeps the Retry-After header.
pub fn statusFailure(comptime Failure: type, allocator: std.mem.Allocator, response: HttpClient.Response) std.mem.Allocator.Error!Failure {
    if (response.status >= 400 and response.body.len != 0) {
        if (try parseMatrixErrorResponse(allocator, response.status, response.body)) |parsed| {
            var matrix_err = parsed;
            errdefer matrix_err.deinit();
            if (response.retry_after) |header| matrix_err.retry_after = try matrix_err.parsed.arena.allocator().dupe(u8, header);
            return .{ .matrix_error = matrix_err };
        }
    }
    return .{ .http_status = try .init(allocator, response) };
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

/// Maps an error of `HttpClient` that `Failure.transport` describes. Handle `Canceled`,
/// `ConcurrencyUnavailable`, `OutOfMemory` and `ResponseTooLarge` before. The caller must have
/// validated the headers and options.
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
