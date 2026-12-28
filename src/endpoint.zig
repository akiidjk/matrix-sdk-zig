//! Internal helpers for homeserver endpoints. Not part of the public module.
const std = @import("std");
const discovery = @import("discovery.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");
const Session = @import("auth.zig").Session;
const errors = @import("errors.zig");

const bearer_prefix = "Bearer ";

/// Validates and normalizes `raw_base_url`, then appends `path`.
pub fn url(
    allocator: std.mem.Allocator,
    raw_base_url: []const u8,
    policy: discovery.SchemePolicy,
    path: []const u8,
) discovery.BaseUrlError![]u8 {
    const normalized = try discovery.validateBaseUrl(allocator, raw_base_url, policy);
    defer allocator.free(normalized);

    const out = try allocator.alloc(u8, normalized.len + path.len);
    @memcpy(out[0..normalized.len], normalized);
    @memcpy(out[normalized.len..], path);
    return out;
}

pub fn credentialPolicy(policy: discovery.SchemePolicy) HttpClient.CredentialPolicy {
    return switch (policy) {
        .https_only => .https_only,
        .allow_loopback_http => .allow_loopback_http,
    };
}

/// Exact-sized `Bearer <token>` header value so no reallocation leaves unzeroed copies behind.
/// Free with `freeSecret`.
pub fn formatBearerHeader(allocator: std.mem.Allocator, access_token: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, bearer_prefix.len + access_token.len);
    @memcpy(out[0..bearer_prefix.len], bearer_prefix);
    @memcpy(out[bearer_prefix.len..], access_token);
    return out;
}

pub const Method = enum { get, post, put, delete };

pub const Options = struct {
    max_body_bytes: usize,
    timeout: std.Io.Timeout,
    /// For the response, when it must be zeroed. Failures always use the main allocator.
    response_allocator: ?std.mem.Allocator = null,
    /// Only for `get`.
    retry: HttpClient.RetryPolicy = .none,
    /// Returns status 401 as `ok` too, because its body can be a UIA challenge.
    unauthorized_is_ok: bool = false,
    /// Sends no credentials, for an endpoint that needs no login.
    anonymous: bool = false,
};

pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

pub fn Result(comptime Failure: type) type {
    return union(enum) {
        /// Status 200, or 401 with `Options.unauthorized_is_ok`.
        ok: HttpClient.Response,
        failed: Failure,
    };
}

/// One request, authenticated unless `options.anonymous` is set, without redirects, and without retries unless `options.retry` allows them.
/// `path` is already percent-encoded. `get` and `delete` send no body. A successful response is freed with `options.response_allocator`,
/// or with `allocator` without one.
pub fn send(
    comptime Failure: type,
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    method: Method,
    path: []const u8,
    body: []const u8,
    options: Options,
) Error!Result(Failure) {
    const target = url(allocator, session.base_url, session.scheme_policy, path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target);
    if (!options.anonymous and !secret.isValidToken(session.access_token)) return .{ .failed = .invalid_access_token };
    const auth_header: []u8 = if (options.anonymous) &.{} else try formatBearerHeader(allocator, session.access_token);
    defer secret.freeSecret(allocator, auth_header);

    const credentials = [_]HttpClient.Header{.{ .name = "authorization", .value = auth_header }};
    const headers: []const HttpClient.Header = if (options.anonymous) &.{} else &credentials;
    const post_options: HttpClient.PostOptions = .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = headers,
        .credential_policy = credentialPolicy(session.scheme_policy),
    };
    const response_allocator = options.response_allocator orelse allocator;
    var response = (switch (method) {
        .get => client.get(response_allocator, target, .{
            .max_body_bytes = options.max_body_bytes,
            .timeout = options.timeout,
            .retry = options.retry,
            .headers = headers,
            .credential_policy = post_options.credential_policy,
        }),
        .post => client.post(response_allocator, target, body, post_options),
        .put => client.put(response_allocator, target, body, post_options),
        .delete => client.delete(response_allocator, target, post_options),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = errors.map(err) } },
    };
    if (response.status == 200 or (response.status == 401 and options.unauthorized_is_ok)) return .{ .ok = response };
    defer response.deinit(response_allocator);
    return .{ .failed = try errors.statusFailure(Failure, allocator, response) };
}

/// Sends `value` as JSON to an endpoint that answers with an empty object. A null `value` sends no
/// body. `Outcome` has the fields `done` and `failed`.
pub fn perform(
    comptime Outcome: type,
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    method: Method,
    path: []const u8,
    value: anytype,
    options: Options,
) Error!Outcome {
    const body: []u8 = if (@TypeOf(value) == @TypeOf(null)) &.{} else try std.json.Stringify.valueAlloc(allocator, value, .{ .emit_null_optional_fields = false });
    defer allocator.free(body);
    var result = try send(@FieldType(Outcome, "failed"), client, allocator, session, method, path, body, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = json.parse(struct {}, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    doc.deinit();
    return .done;
}
