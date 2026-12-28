//! Matrix v1.19 native OAuth 2.0 authentication: server metadata (MSC2965, RFC 8414), the
//! authorization code grant with PKCE (RFC 6749, RFC 7636, RFC 9207), the device authorization
//! grant (RFC 8628), revocation (RFC 7009) and dynamic client registration (RFC 7591).
const std = @import("std");
const DeviceId = @import("identifiers.zig").DeviceId;
const discovery = @import("discovery.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const errors = @import("errors.zig");
const uri = @import("uri.zig");
const ServerName = @import("ServerName.zig");
const ZeroingAllocator = @import("secret.zig").ZeroingAllocator;
const freeSecret = @import("secret.zig").freeSecret;
const isValidToken = @import("secret.zig").isValidToken;

pub const default_max_metadata_bytes: usize = 64 * 1024;
pub const default_max_token_bytes: usize = 64 * 1024;
pub const default_max_revocation_bytes: usize = 64 * 1024;
pub const default_max_registration_bytes: usize = 64 * 1024;
pub const form_content_type: []const u8 = "application/x-www-form-urlencoded";
const auth_metadata_path = "/_matrix/client/v1/auth_metadata";
const api_scope = "urn:matrix:client:api:*";
const device_code_grant = "urn:ietf:params:oauth:grant-type:device_code";
const device_scope_prefix = "urn:matrix:client:device:";

pub const SchemePolicy = discovery.SchemePolicy;
const TransportFailure = errors.TransportFailure;
const MatrixHttpError = errors.MatrixHttpError;

/// Authorization server metadata. Endpoints are kept exactly as the server sent them.
pub const AuthMetadata = struct {
    issuer: []u8,
    authorization_endpoint: []u8,
    token_endpoint: []u8,
    revocation_endpoint: ?[]u8 = null,
    registration_endpoint: ?[]u8 = null,
    account_management_uri: ?[]u8 = null,
    device_authorization_endpoint: ?[]u8 = null,
    response_types_supported: [][]u8,
    grant_types_supported: [][]u8,
    code_challenge_methods_supported: [][]u8,
    account_management_actions_supported: [][]u8 = &.{},
    prompt_values_supported: [][]u8 = &.{},

    pub fn deinit(self: *AuthMetadata, allocator: std.mem.Allocator) void {
        allocator.free(self.issuer);
        allocator.free(self.authorization_endpoint);
        allocator.free(self.token_endpoint);
        if (self.revocation_endpoint) |value| allocator.free(value);
        if (self.registration_endpoint) |value| allocator.free(value);
        if (self.account_management_uri) |value| allocator.free(value);
        if (self.device_authorization_endpoint) |value| allocator.free(value);
        freeStrings(allocator, self.response_types_supported);
        freeStrings(allocator, self.grant_types_supported);
        freeStrings(allocator, self.code_challenge_methods_supported);
        freeStrings(allocator, self.account_management_actions_supported);
        freeStrings(allocator, self.prompt_values_supported);
        self.* = undefined;
    }

    pub fn supportsRefreshToken(self: AuthMetadata) bool {
        return contains(self.grant_types_supported, "refresh_token");
    }

    /// Whether `requestDeviceAuthorization` can work: the server names the endpoint and the grant.
    pub fn supportsDeviceAuthorization(self: AuthMetadata) bool {
        return self.device_authorization_endpoint != null and contains(self.grant_types_supported, device_code_grant);
    }

    pub fn supportsAccountManagementAction(self: AuthMetadata, action: []const u8) bool {
        return contains(self.account_management_actions_supported, action);
    }

    pub fn supportsPrompt(self: AuthMetadata, prompt: []const u8) bool {
        return contains(self.prompt_values_supported, prompt);
    }
};

fn contains(list: []const []const u8, target: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, target)) return true;
    }
    return false;
}

fn freeStrings(allocator: std.mem.Allocator, list: [][]u8) void {
    for (list) |item| allocator.free(item);
    allocator.free(list);
}

fn dupeStrings(allocator: std.mem.Allocator, items: []const json.String) std.mem.Allocator.Error![][]u8 {
    const out = try allocator.alloc([]u8, items.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |item| allocator.free(item);
        allocator.free(out);
    }
    for (items, out) |item, *slot| {
        slot.* = try allocator.dupe(u8, item.bytes);
        filled += 1;
    }
    return out;
}

/// An optional member that must be a string when present; `null` is rejected.
const OptionalString = struct {
    value: ?[]const u8 = null,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!OptionalString {
        return .{ .value = (try json.String.jsonParse(allocator, source, options)).bytes };
    }
};

/// An optional member that must be a plain non-negative integer when present.
const OptionalUnsigned = struct {
    value: ?u64 = null,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!OptionalUnsigned {
        if (try source.peekNextTokenType() != .number) return error.UnexpectedToken;
        const text = switch (try source.nextAllocMax(allocator, .alloc_if_needed, options.max_value_len.?)) {
            inline .number, .allocated_number => |bytes| bytes,
            else => unreachable,
        };
        return .{ .value = std.fmt.parseUnsigned(u64, text, 10) catch return error.UnexpectedToken };
    }
};

const RawMetadata = struct {
    issuer: json.String,
    authorization_endpoint: json.String,
    token_endpoint: json.String,
    revocation_endpoint: OptionalString = .{},
    registration_endpoint: OptionalString = .{},
    account_management_uri: OptionalString = .{},
    device_authorization_endpoint: OptionalString = .{},
    response_types_supported: []const json.String,
    grant_types_supported: []const json.String,
    code_challenge_methods_supported: []const json.String,
    account_management_actions_supported: []const json.String = &.{},
    prompt_values_supported: []const json.String = &.{},
};

const QueryRule = enum { allow_query, reject_query };
const EndpointError = error{ InvalidEndpoint, InsecureEndpoint, OutOfMemory };

/// Applies the `discovery.validateBaseUrl` rules (scheme policy, host, userinfo, fragment,
/// dot segments) to an endpoint, which unlike a base URL may carry a query.
fn checkEndpoint(allocator: std.mem.Allocator, url: []const u8, policy: SchemePolicy, rule: QueryRule) EndpointError!void {
    if (!uri.isAbsolute(url) or std.mem.findScalar(u8, url, '#') != null) return error.InvalidEndpoint;
    const end = switch (rule) {
        .allow_query => std.mem.findScalar(u8, url, '?') orelse url.len,
        .reject_query => url.len,
    };
    const normalized = discovery.validateBaseUrl(allocator, url[0..end], policy) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidBaseUrl => error.InvalidEndpoint,
        error.InsecureBaseUrl => error.InsecureEndpoint,
    };
    allocator.free(normalized);
}

pub const ParseAuthMetadataError = error{ InvalidMetadata, ResponseTooLarge, OutOfMemory };

/// Parses a `GET /_matrix/client/v1/auth_metadata` 200 body into caller-owned `AuthMetadata`.
/// Requires the `code` response type, the `authorization_code` grant and `S256`. Ignores unknown
/// fields and rejects duplicate keys, deep nesting, oversized input and unsafe endpoint URLs.
pub fn parseAuthMetadata(
    allocator: std.mem.Allocator,
    body: []const u8,
    max_bytes: usize,
    scheme_policy: SchemePolicy,
) ParseAuthMetadataError!AuthMetadata {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidMetadata;
    const doc = json.parse(RawMetadata, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidMetadata,
    };
    defer doc.deinit();
    const raw = doc.value;

    const endpoints = [_]struct { url: ?[]const u8, rule: QueryRule = .allow_query }{
        .{ .url = raw.issuer.bytes, .rule = .reject_query },
        .{ .url = raw.authorization_endpoint.bytes },
        .{ .url = raw.token_endpoint.bytes },
        .{ .url = raw.revocation_endpoint.value },
        .{ .url = raw.registration_endpoint.value },
        .{ .url = raw.account_management_uri.value },
        .{ .url = raw.device_authorization_endpoint.value },
    };
    for (endpoints) |endpoint| {
        checkEndpoint(allocator, endpoint.url orelse continue, scheme_policy, endpoint.rule) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidEndpoint, error.InsecureEndpoint => error.InvalidMetadata,
        };
    }
    for ([_]struct { list: []const json.String, required: []const u8 }{
        .{ .list = raw.response_types_supported, .required = "code" },
        .{ .list = raw.grant_types_supported, .required = "authorization_code" },
        .{ .list = raw.code_challenge_methods_supported, .required = "S256" },
    }) |check| {
        for (check.list) |item| {
            if (std.mem.eql(u8, item.bytes, check.required)) break;
        } else return error.InvalidMetadata;
    }

    var out: AuthMetadata = .{
        .issuer = &.{},
        .authorization_endpoint = &.{},
        .token_endpoint = &.{},
        .response_types_supported = &.{},
        .grant_types_supported = &.{},
        .code_challenge_methods_supported = &.{},
    };
    errdefer out.deinit(allocator);
    out.issuer = try allocator.dupe(u8, raw.issuer.bytes);
    out.authorization_endpoint = try allocator.dupe(u8, raw.authorization_endpoint.bytes);
    out.token_endpoint = try allocator.dupe(u8, raw.token_endpoint.bytes);
    if (raw.revocation_endpoint.value) |value| out.revocation_endpoint = try allocator.dupe(u8, value);
    if (raw.registration_endpoint.value) |value| out.registration_endpoint = try allocator.dupe(u8, value);
    if (raw.account_management_uri.value) |value| out.account_management_uri = try allocator.dupe(u8, value);
    if (raw.device_authorization_endpoint.value) |value| out.device_authorization_endpoint = try allocator.dupe(u8, value);
    out.response_types_supported = try dupeStrings(allocator, raw.response_types_supported);
    out.grant_types_supported = try dupeStrings(allocator, raw.grant_types_supported);
    out.code_challenge_methods_supported = try dupeStrings(allocator, raw.code_challenge_methods_supported);
    out.account_management_actions_supported = try dupeStrings(allocator, raw.account_management_actions_supported);
    out.prompt_values_supported = try dupeStrings(allocator, raw.prompt_values_supported);
    return out;
}

pub const MetadataFailure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    /// HTTP 200 response that `parseAuthMetadata` rejected.
    invalid_response,
    transport: TransportFailure,

    pub fn deinit(self: *MetadataFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const AuthMetadataOutcome = union(enum) {
    metadata: AuthMetadata,
    failed: MetadataFailure,

    pub fn deinit(self: *AuthMetadataOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .metadata => |*metadata| metadata.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    /// True for HTTP 404 with `M_UNRECOGNIZED`: the homeserver has no OAuth 2.0 API, so fall
    /// back to `auth.getLoginFlows`.
    pub fn oauthUnsupported(self: AuthMetadataOutcome) bool {
        return self == .failed and self.failed == .matrix_error and
            errors.isUnrecognized(self.failed.matrix_error);
    }
};

pub const AuthMetadataOptions = struct {
    /// Applies to `base_url` and to every endpoint in the response.
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_metadata_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const AuthMetadataError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Queries unauthenticated `GET <base_url>/_matrix/client/v1/auth_metadata`. Never follows
/// redirects. Caller owns the returned outcome and must call `deinit`.
pub fn getAuthMetadata(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    options: AuthMetadataOptions,
) AuthMetadataError!AuthMetadataOutcome {
    const normalized = discovery.validateBaseUrl(allocator, base_url, options.scheme_policy) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(normalized);
    const url = try std.mem.concat(allocator, u8, &.{ normalized, auth_metadata_path });
    defer allocator.free(url);

    var response = client.get(allocator, url, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .redirects = .none,
        .retry = options.retry,
    }) catch |err| return .{ .failed = try requestFailure(MetadataFailure, err) };
    defer response.deinit(allocator);

    if (response.status != 200) return .{ .failed = try errors.statusFailure(MetadataFailure, allocator, response) };
    const metadata = parseAuthMetadata(allocator, response.body, options.max_body_bytes, options.scheme_policy) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidMetadata => return .{ .failed = .invalid_response },
    };
    return .{ .metadata = metadata };
}

fn requestFailure(comptime Failure: type, err: HttpClient.Error) error{ Canceled, ConcurrencyUnavailable, OutOfMemory }!Failure {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
        error.ResponseTooLarge => .response_too_large,
        else => .{ .transport = errors.map(err) },
    };
}

pub const PkceError = error{InvalidVerifier};

const base64 = std.base64.url_safe_no_pad.Encoder;

/// A PKCE `S256` pair. Keep `verifier` secret until the code exchange, then call `deinit`.
pub const Pkce = struct {
    verifier: [43]u8,
    challenge: [43]u8,

    pub fn generate(io: std.Io) Pkce {
        var random: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &random);
        io.random(&random);
        var out: Pkce = undefined;
        _ = base64.encode(&out.verifier, &random);
        out.challenge = pkceChallenge(&out.verifier) catch unreachable;
        return out;
    }

    /// Zeroes `verifier`.
    pub fn deinit(self: *Pkce) void {
        std.crypto.secureZero(u8, &self.verifier);
    }

    /// Never prints the verifier. `{any}` bypasses this and prints it.
    pub fn format(self: Pkce, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("Pkce{{ verifier=[REDACTED], challenge={s} }}", .{self.challenge});
    }
};

/// The `S256` challenge of an RFC 7636 verifier: 43 to 128 unreserved characters.
pub fn pkceChallenge(verifier: []const u8) PkceError![43]u8 {
    if (verifier.len < 43 or verifier.len > 128) return error.InvalidVerifier;
    for (verifier) |byte| {
        if (!uri.isUnreserved(byte)) return error.InvalidVerifier;
    }
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(verifier, &digest, .{});
    var out: [43]u8 = undefined;
    _ = base64.encode(&out, &digest);
    return out;
}

pub const ScopeError = error{ InvalidDeviceId, OutOfMemory };

/// The scope for full client API access from `device_id`. Caller owns the returned slice.
pub fn buildMatrixScope(allocator: std.mem.Allocator, device_id: []const u8) ScopeError![]u8 {
    if (device_id.len == 0) return error.InvalidDeviceId;
    for (device_id) |byte| {
        if (!uri.isUnreserved(byte)) return error.InvalidDeviceId;
    }
    return std.mem.concat(allocator, u8, &.{ api_scope, " ", device_scope_prefix, device_id });
}

/// RFC 6749 `VSCHAR`: nonempty printable ASCII, spaces included.
fn isVschar(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    for (bytes) |byte| {
        if (byte < 0x20 or byte > 0x7e) return false;
    }
    return true;
}

/// Nonempty UTF-8 without control characters.
fn isText(bytes: []const u8) bool {
    if (bytes.len == 0 or !std.unicode.utf8ValidateSlice(bytes)) return false;
    for (bytes) |byte| {
        if (byte < 0x20 or byte == 0x7f) return false;
    }
    return true;
}

/// An OAuth redirection URI: safe to open and without a fragment (RFC 6749 §3.1.2).
fn isRedirectUri(bytes: []const u8) bool {
    return uri.isSafeRedirect(bytes) and std.mem.findScalar(u8, bytes, '#') == null;
}

const Field = struct { name: []const u8, value: ?[]const u8 };

/// Writes `name=value` pairs joined by `&`, percent-encoded. Null values are skipped.
fn writeForm(w: *std.Io.Writer, fields: []const Field) std.Io.Writer.Error!void {
    var separator: []const u8 = "";
    for (fields) |field| {
        const value = field.value orelse continue;
        try w.writeAll(separator);
        try w.writeAll(field.name);
        try w.writeByte('=');
        try uri.encode(w, value);
        separator = "&";
    }
}

/// Sizes the buffer first so no reallocation leaves unzeroed secret copies behind.
/// Free with `freeSecret`.
fn formBody(allocator: std.mem.Allocator, fields: []const Field) std.mem.Allocator.Error![]u8 {
    var counter: std.Io.Writer.Discarding = .init(&.{});
    writeForm(&counter.writer, fields) catch unreachable;
    const out = try allocator.alloc(u8, @intCast(counter.fullCount()));
    var fixed: std.Io.Writer = .fixed(out);
    writeForm(&fixed, fields) catch unreachable;
    std.debug.assert(fixed.end == out.len);
    return out;
}

pub const AuthorizationUrlParams = struct {
    client_id: []const u8,
    redirect_uri: []const u8,
    /// See `buildMatrixScope`.
    scope: []const u8,
    /// An unguessable value, new for every attempt, checked by `parseAuthorizationCallback`.
    state: []const u8,
    /// `Pkce.challenge`.
    code_challenge: []const u8,
    /// Applies to the authorization endpoint.
    scheme_policy: SchemePolicy = .https_only,
    login_hint: ?[]const u8 = null,
    prompt: ?[]const u8 = null,
};

pub const AuthorizationUrlError = error{
    InvalidEndpoint,
    InsecureEndpoint,
    InvalidClientId,
    InvalidRedirectUri,
    InvalidScope,
    InvalidState,
    InvalidCodeChallenge,
    InvalidLoginHint,
    InvalidPrompt,
    OutOfMemory,
};

/// Builds the authorization code request URL to open in the user agent. Caller owns the slice.
pub fn buildAuthorizationUrl(
    allocator: std.mem.Allocator,
    authorization_endpoint: []const u8,
    params: AuthorizationUrlParams,
) AuthorizationUrlError![]u8 {
    try checkEndpoint(allocator, authorization_endpoint, params.scheme_policy, .allow_query);
    if (!isVschar(params.client_id)) return error.InvalidClientId;
    if (!isRedirectUri(params.redirect_uri)) return error.InvalidRedirectUri;
    if (!isVschar(params.scope)) return error.InvalidScope;
    if (!isVschar(params.state)) return error.InvalidState;
    if (params.code_challenge.len != 43) return error.InvalidCodeChallenge;
    for (params.code_challenge) |byte| {
        if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return error.InvalidCodeChallenge;
    }
    if (params.login_hint) |value| if (!isText(value)) return error.InvalidLoginHint;
    if (params.prompt) |value| if (!isVschar(value)) return error.InvalidPrompt;

    return urlWithQuery(allocator, authorization_endpoint, &.{
        .{ .name = "response_type", .value = "code" },
        // `parseAuthorizationCallback` reads the query only, so ask for it explicitly.
        .{ .name = "response_mode", .value = "query" },
        .{ .name = "client_id", .value = params.client_id },
        .{ .name = "redirect_uri", .value = params.redirect_uri },
        .{ .name = "scope", .value = params.scope },
        .{ .name = "state", .value = params.state },
        .{ .name = "code_challenge", .value = params.code_challenge },
        .{ .name = "code_challenge_method", .value = "S256" },
        .{ .name = "login_hint", .value = params.login_hint },
        .{ .name = "prompt", .value = params.prompt },
    });
}

/// Adds `fields` to the query that `url` may already have. At least one must have a value.
fn urlWithQuery(allocator: std.mem.Allocator, url: []const u8, fields: []const Field) error{OutOfMemory}![]u8 {
    const separator: []const u8 = if (std.mem.findScalar(u8, url, '?') == null)
        "?"
    else if (std.mem.endsWith(u8, url, "?") or std.mem.endsWith(u8, url, "&"))
        ""
    else
        "&";

    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    out.writer.print("{s}{s}", .{ url, separator }) catch return error.OutOfMemory;
    writeForm(&out.writer, fields) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

pub const AccountManagementUrlParams = struct {
    /// Such as `org.matrix.devices_list` or `org.matrix.device_delete`.
    action: []const u8,
    /// For the actions on one device.
    device_id: ?[]const u8 = null,
    /// Applies to the account management URI.
    scheme_policy: SchemePolicy = .https_only,
};

pub const AccountManagementUrlError = error{
    /// The metadata has no `account_management_uri`.
    MissingAccountManagementUri,
    InvalidEndpoint,
    InsecureEndpoint,
    /// Not in `account_management_actions_supported`, as the specification requires.
    UnsupportedAction,
    InvalidDeviceId,
    OutOfMemory,
};

/// Builds the URL on which the user can perform `params.action` in a browser. For the start page, open
/// `metadata.account_management_uri` itself. Caller owns the returned slice.
pub fn accountManagementUrlAlloc(
    allocator: std.mem.Allocator,
    metadata: AuthMetadata,
    params: AccountManagementUrlParams,
) AccountManagementUrlError![]u8 {
    const url = metadata.account_management_uri orelse return error.MissingAccountManagementUri;
    try checkEndpoint(allocator, url, params.scheme_policy, .allow_query);
    if (!metadata.supportsAccountManagementAction(params.action)) return error.UnsupportedAction;
    if (params.device_id) |id| _ = DeviceId.parse(id) catch return error.InvalidDeviceId;
    return urlWithQuery(allocator, url, &.{
        .{ .name = "action", .value = params.action },
        .{ .name = "device_id", .value = params.device_id },
    });
}

pub const AuthorizationCode = struct {
    code: []u8,

    pub fn deinit(self: *AuthorizationCode, allocator: std.mem.Allocator) void {
        freeSecret(allocator, self.code);
        self.* = undefined;
    }

    /// Never prints the code. `{any}` bypasses this and prints it.
    pub fn format(_: AuthorizationCode, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("AuthorizationCode{ code=[REDACTED] }");
    }
};

/// An OAuth 2.0 error response. All strings are untrusted server text.
pub const OAuthErrorInfo = struct {
    err: []u8,
    description: ?[]u8 = null,
    uri: ?[]u8 = null,

    pub fn deinit(self: *OAuthErrorInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.err);
        if (self.description) |value| allocator.free(value);
        if (self.uri) |value| allocator.free(value);
        self.* = undefined;
    }
};

pub const AuthorizationCallback = union(enum) {
    authorized: AuthorizationCode,
    oauth_error: OAuthErrorInfo,

    pub fn deinit(self: *AuthorizationCallback, allocator: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*value| value.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const CallbackError = error{
    InvalidCallbackUrl,
    DuplicateParameter,
    MissingState,
    StateMismatch,
    IssuerMismatch,
    MissingCode,
    OutOfMemory,
};

fn decodeParam(allocator: std.mem.Allocator, encoded: []const u8) error{ InvalidCallbackUrl, OutOfMemory }![]u8 {
    return uri.decodeAlloc(allocator, encoded, true) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidEncoding => error.InvalidCallbackUrl,
    };
}

/// Constant time in the contents: compares digests, so lengths do not leak through timing either.
fn secretEql(a: []const u8, b: []const u8) bool {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var left: [Sha256.digest_length]u8 = undefined;
    var right: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(a, &left, .{});
    Sha256.hash(b, &right, .{});
    return std.crypto.timing_safe.eql([Sha256.digest_length]u8, left, right);
}

/// Reads the redirect back from the authorization server. Checks `state` first, then the RFC 9207
/// `iss` parameter when both it and `expected_issuer` (`AuthMetadata.issuer`) are present.
/// Caller owns the returned value and must call `deinit`.
pub fn parseAuthorizationCallback(
    allocator: std.mem.Allocator,
    callback_url: []const u8,
    expected_state: []const u8,
    expected_issuer: ?[]const u8,
) CallbackError!AuthorizationCallback {
    if (!uri.isAbsolute(callback_url)) return error.InvalidCallbackUrl;
    const query = uri.query(callback_url);
    const encoded_state = try uri.queryParam(query, "state");
    const encoded_code = try uri.queryParam(query, "code");
    const encoded_error = try uri.queryParam(query, "error");
    const encoded_issuer = try uri.queryParam(query, "iss");

    {
        const state = try decodeParam(allocator, encoded_state orelse return error.MissingState);
        defer freeSecret(allocator, state);
        if (expected_state.len == 0 or !secretEql(state, expected_state)) return error.StateMismatch;
    }
    if (encoded_issuer) |encoded| if (expected_issuer) |expected| {
        const issuer = try decodeParam(allocator, encoded);
        defer allocator.free(issuer);
        if (!std.mem.eql(u8, issuer, expected)) return error.IssuerMismatch;
    };

    if (encoded_error) |encoded| {
        if (encoded_code != null) return error.InvalidCallbackUrl;
        const description = try uri.queryParam(query, "error_description");
        const error_uri = try uri.queryParam(query, "error_uri");

        var info: OAuthErrorInfo = .{ .err = try decodeParam(allocator, encoded) };
        errdefer info.deinit(allocator);
        if (description) |value| if (value.len != 0) {
            info.description = try decodeParam(allocator, value);
        };
        if (error_uri) |value| if (value.len != 0) {
            info.uri = try decodeParam(allocator, value);
        };
        return .{ .oauth_error = info };
    }

    const code = try decodeParam(allocator, encoded_code orelse return error.MissingCode);
    errdefer freeSecret(allocator, code);
    if (!isVschar(code)) return error.InvalidCallbackUrl;
    return .{ .authorized = .{ .code = code } };
}

/// Caller-owned tokens from the token endpoint. Release with `deinit`, which zeroes both.
pub const OAuthTokens = struct {
    /// Nonempty visible ASCII (0x21..0x7e), usable with `auth.Session.init`.
    access_token: []u8,
    /// Same constraints. When null after a refresh, keep using the previous refresh token.
    refresh_token: ?[]u8 = null,
    expires_in_s: ?u64 = null,
    scope: ?[]u8 = null,

    pub fn deinit(self: *OAuthTokens, allocator: std.mem.Allocator) void {
        freeSecret(allocator, self.access_token);
        if (self.refresh_token) |token| freeSecret(allocator, token);
        if (self.scope) |scope| allocator.free(scope);
        self.* = undefined;
    }

    /// `expires_in_s` in milliseconds, saturating at the `u64` maximum.
    pub fn expiresInMs(self: OAuthTokens) ?u64 {
        const seconds = self.expires_in_s orelse return null;
        return std.math.mul(u64, seconds, std.time.ms_per_s) catch std.math.maxInt(u64);
    }

    /// Never prints tokens. `{any}` bypasses this and prints secrets.
    pub fn format(self: OAuthTokens, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("OAuthTokens{{ access_token=[REDACTED], refresh_token={s}, expires_in_s={?d}, scope={?s} }}", .{
            if (self.refresh_token != null) "[REDACTED]" else "null",
            self.expires_in_s,
            self.scope,
        });
    }
};

const RawTokenResponse = struct {
    access_token: json.String,
    token_type: json.String,
    refresh_token: OptionalString = .{},
    expires_in: OptionalUnsigned = .{},
    scope: OptionalString = .{},
};

pub const ParseTokenResponseError = error{ InvalidTokenResponse, ResponseTooLarge, OutOfMemory };

/// Parses a token endpoint 200 body into caller-owned `OAuthTokens`. Requires a `Bearer` token.
/// Zeroes intermediate parser buffers; the caller still owns and must zero `body`.
pub fn parseTokenResponse(
    allocator: std.mem.Allocator,
    body: []const u8,
    max_bytes: usize,
) ParseTokenResponseError!OAuthTokens {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidTokenResponse;

    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const doc = json.parse(RawTokenResponse, zeroing.allocator(), body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidTokenResponse,
    };
    defer doc.deinit();
    const raw = doc.value;

    if (!std.ascii.eqlIgnoreCase(raw.token_type.bytes, "Bearer")) return error.InvalidTokenResponse;
    if (!isValidToken(raw.access_token.bytes)) return error.InvalidTokenResponse;
    if (raw.refresh_token.value) |token| if (!isValidToken(token)) return error.InvalidTokenResponse;
    if (raw.scope.value) |scope| if (std.mem.findScalar(u8, scope, 0) != null) return error.InvalidTokenResponse;

    const access_token = try allocator.dupe(u8, raw.access_token.bytes);
    errdefer freeSecret(allocator, access_token);
    const refresh_token = if (raw.refresh_token.value) |token| try allocator.dupe(u8, token) else null;
    errdefer if (refresh_token) |token| freeSecret(allocator, token);
    const scope = if (raw.scope.value) |value| try allocator.dupe(u8, value) else null;

    return .{
        .access_token = access_token,
        .refresh_token = refresh_token,
        .expires_in_s = raw.expires_in.value,
        .scope = scope,
    };
}

/// A non-200 response carrying an RFC 6749 §5.2 error.
pub const OAuthHttpError = struct {
    status: u16,
    info: OAuthErrorInfo,
    /// HTTP Retry-After header.
    retry_after: ?[]const u8 = null,

    pub fn deinit(self: *OAuthHttpError, allocator: std.mem.Allocator) void {
        if (self.retry_after) |header| allocator.free(header);
        self.info.deinit(allocator);
        self.* = undefined;
    }
};

const RawErrorResponse = struct {
    @"error": json.String,
    error_description: std.json.Value = .null,
    error_uri: std.json.Value = .null,
};

/// Returns null when `body` is not an OAuth error. Ignores malformed optional members.
fn parseErrorResponse(allocator: std.mem.Allocator, body: []const u8) std.mem.Allocator.Error!?OAuthErrorInfo {
    const doc = json.parse(RawErrorResponse, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer doc.deinit();
    const raw = doc.value;
    if (raw.@"error".bytes.len == 0) return null;

    var info: OAuthErrorInfo = .{ .err = try allocator.dupe(u8, raw.@"error".bytes) };
    errdefer info.deinit(allocator);
    if (raw.error_description == .string) info.description = try allocator.dupe(u8, raw.error_description.string);
    if (raw.error_uri == .string) info.uri = try allocator.dupe(u8, raw.error_uri.string);
    return info;
}

fn errorResponseFailure(comptime Failure: type, allocator: std.mem.Allocator, response: HttpClient.Response) std.mem.Allocator.Error!Failure {
    if (response.status >= 400 and response.body.len != 0) {
        if (try parseErrorResponse(allocator, response.body)) |parsed| {
            var info = parsed;
            errdefer info.deinit(allocator);
            const retry_after = if (response.retry_after) |header| try allocator.dupe(u8, header) else null;
            return .{ .oauth_error = .{ .status = response.status, .info = info, .retry_after = retry_after } };
        }
    }
    return .{ .http_status = try .init(allocator, response) };
}

pub const TokenFailure = union(enum) {
    invalid_endpoint,
    insecure_endpoint,
    /// A request field failed local validation; nothing was sent.
    invalid_request,
    oauth_error: OAuthHttpError,
    /// Non-200 HTTP response without a valid OAuth error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    /// HTTP 200 response that `parseTokenResponse` rejected.
    invalid_response,
    transport: TransportFailure,

    pub fn deinit(self: *TokenFailure, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .oauth_error => |*err| err.deinit(allocator),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const TokenOutcome = union(enum) {
    tokens: OAuthTokens,
    failed: TokenFailure,

    pub fn deinit(self: *TokenOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*value| value.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const TokenOptions = struct {
    /// Applies to the token endpoint.
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_token_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const TokenError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Secrets are borrowed.
pub const CodeExchangeRequest = struct {
    client_id: []const u8,
    /// `AuthorizationCode.code`.
    code: []const u8,
    /// Must equal the one in the authorization URL.
    redirect_uri: []const u8,
    /// `Pkce.verifier`.
    code_verifier: []const u8,

    /// Never prints secrets. `{any}` bypasses this and prints them.
    pub fn format(self: CodeExchangeRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("CodeExchangeRequest{{ client_id={s}, code=[REDACTED], redirect_uri={s}, code_verifier=[REDACTED] }}", .{
            self.client_id,
            self.redirect_uri,
        });
    }
};

/// Secrets are borrowed.
pub const OAuthRefreshRequest = struct {
    client_id: []const u8,
    refresh_token: []const u8,

    /// Never prints the token. `{any}` bypasses this and prints it.
    pub fn format(self: OAuthRefreshRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("OAuthRefreshRequest{{ client_id={s}, refresh_token=[REDACTED] }}", .{self.client_id});
    }
};

/// Exchanges an authorization code. Validates everything before network I/O, never retries or
/// follows redirects and zeroes the request and response bodies. Caller owns the outcome.
pub fn exchangeAuthorizationCode(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    token_endpoint: []const u8,
    request: CodeExchangeRequest,
    options: TokenOptions,
) TokenError!TokenOutcome {
    return exchangeAuthorizationCodeWith(client, allocator, token_endpoint, request, options);
}

fn exchangeAuthorizationCodeWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    token_endpoint: []const u8,
    request: CodeExchangeRequest,
    options: TokenOptions,
) TokenError!TokenOutcome {
    const valid = isVschar(request.client_id) and isVschar(request.code) and isRedirectUri(request.redirect_uri) and
        if (pkceChallenge(request.code_verifier)) |_| true else |_| false;
    return requestTokens(transport, allocator, token_endpoint, valid, &.{
        .{ .name = "grant_type", .value = "authorization_code" },
        .{ .name = "code", .value = request.code },
        .{ .name = "redirect_uri", .value = request.redirect_uri },
        .{ .name = "client_id", .value = request.client_id },
        .{ .name = "code_verifier", .value = request.code_verifier },
    }, options);
}

/// Refreshes OAuth tokens, with the same guarantees as `exchangeAuthorizationCode`.
/// Persist the returned refresh token before using the new access token.
pub fn refreshOAuthToken(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    token_endpoint: []const u8,
    request: OAuthRefreshRequest,
    options: TokenOptions,
) TokenError!TokenOutcome {
    return refreshOAuthTokenWith(client, allocator, token_endpoint, request, options);
}

fn refreshOAuthTokenWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    token_endpoint: []const u8,
    request: OAuthRefreshRequest,
    options: TokenOptions,
) TokenError!TokenOutcome {
    const valid = isVschar(request.client_id) and isValidToken(request.refresh_token);
    return requestTokens(transport, allocator, token_endpoint, valid, &.{
        .{ .name = "grant_type", .value = "refresh_token" },
        .{ .name = "refresh_token", .value = request.refresh_token },
        .{ .name = "client_id", .value = request.client_id },
    }, options);
}

fn requestTokens(
    transport: anytype,
    allocator: std.mem.Allocator,
    token_endpoint: []const u8,
    valid_request: bool,
    fields: []const Field,
    options: TokenOptions,
) TokenError!TokenOutcome {
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    var response = switch (try postForm(transport, allocator, zeroing.allocator(), token_endpoint, valid_request, fields, options)) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(zeroing.allocator());
    const tokens = parseTokenResponse(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidTokenResponse => return .{ .failed = .invalid_response },
    };
    return .{ .tokens = tokens };
}

const FormResult = union(enum) { ok: HttpClient.Response, failed: TokenFailure };

/// Returns a response with status 200, owned by `zeroing`.
fn postForm(
    transport: anytype,
    allocator: std.mem.Allocator,
    zeroing: std.mem.Allocator,
    endpoint: []const u8,
    valid_request: bool,
    fields: []const Field,
    options: TokenOptions,
) TokenError!FormResult {
    checkEndpoint(allocator, endpoint, options.scheme_policy, .allow_query) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEndpoint => return .{ .failed = .invalid_endpoint },
        error.InsecureEndpoint => return .{ .failed = .insecure_endpoint },
    };
    if (!valid_request) return .{ .failed = .invalid_request };

    const body = try formBody(allocator, fields);
    defer freeSecret(allocator, body);
    var response = transport.post(zeroing, endpoint, body, .{
        .content_type = form_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    }) catch |err| return .{ .failed = try requestFailure(TokenFailure, err) };
    if (response.status == 200) return .{ .ok = response };
    defer response.deinit(zeroing);
    return .{ .failed = try errorResponseFailure(TokenFailure, allocator, response) };
}

pub const DeviceAuthorizationRequest = struct {
    client_id: []const u8,
    /// See `buildMatrixScope`.
    scope: []const u8,
};

/// What the authorization server issued for one login. Release with `deinit`, which zeroes the codes.
pub const DeviceAuthorization = struct {
    /// Secret. Only for `pollDeviceToken`.
    device_code: []u8,
    /// Display it, so that the user can compare or type it on the verification page.
    user_code: []u8,
    /// `https`, or `http` on loopback.
    verification_uri: []u8,
    /// As `verification_uri`, but contains the user code.
    verification_uri_complete: ?[]u8 = null,
    /// Lifetime of both codes.
    expires_in_s: u64,
    /// Wait at least this long between two polls. Never 0.
    interval_s: u64 = default_poll_interval_s,

    pub fn deinit(self: *DeviceAuthorization, allocator: std.mem.Allocator) void {
        freeSecret(allocator, self.device_code);
        freeSecret(allocator, self.user_code);
        allocator.free(self.verification_uri);
        if (self.verification_uri_complete) |url| freeSecret(allocator, url);
        self.* = undefined;
    }

    /// Never prints the codes. `{any}` bypasses this and prints them.
    pub fn format(self: DeviceAuthorization, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("DeviceAuthorization{{ device_code=[REDACTED], user_code=[REDACTED], verification_uri={s}, expires_in_s={d}, interval_s={d} }}", .{
            self.verification_uri,
            self.expires_in_s,
            self.interval_s,
        });
    }
};

const default_poll_interval_s = 5;

const RawDeviceAuthorization = struct {
    device_code: json.String,
    user_code: json.String,
    verification_uri: json.String,
    verification_uri_complete: OptionalString = .{},
    expires_in: OptionalUnsigned,
    interval: OptionalUnsigned = .{ .value = default_poll_interval_s },
};

fn parseDeviceAuthorization(allocator: std.mem.Allocator, body: []const u8) error{ InvalidDeviceAuthorization, OutOfMemory }!DeviceAuthorization {
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const doc = json.parse(RawDeviceAuthorization, zeroing.allocator(), body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDeviceAuthorization,
    };
    defer doc.deinit();
    const raw = doc.value;
    if (!isVschar(raw.device_code.bytes) or !isText(raw.user_code.bytes)) return error.InvalidDeviceAuthorization;
    if (!uri.isSecureHttp(raw.verification_uri.bytes)) return error.InvalidDeviceAuthorization;
    if (raw.verification_uri_complete.value) |url| if (!uri.isSecureHttp(url)) return error.InvalidDeviceAuthorization;

    const device_code = try allocator.dupe(u8, raw.device_code.bytes);
    errdefer freeSecret(allocator, device_code);
    const user_code = try allocator.dupe(u8, raw.user_code.bytes);
    errdefer freeSecret(allocator, user_code);
    const verification_uri = try allocator.dupe(u8, raw.verification_uri.bytes);
    errdefer allocator.free(verification_uri);
    return .{
        .device_code = device_code,
        .user_code = user_code,
        .verification_uri = verification_uri,
        .verification_uri_complete = if (raw.verification_uri_complete.value) |url| try allocator.dupe(u8, url) else null,
        .expires_in_s = raw.expires_in.value.?,
        .interval_s = @max(1, raw.interval.value.?),
    };
}

pub const DeviceAuthorizationOutcome = union(enum) {
    authorization: DeviceAuthorization,
    failed: TokenFailure,

    pub fn deinit(self: *DeviceAuthorizationOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*value| value.deinit(allocator),
        }
        self.* = undefined;
    }
};

/// Starts the device authorization grant (RFC 8628) at `AuthMetadata.device_authorization_endpoint`,
/// for a login that the user approves on another device. `options` applies to that endpoint. The
/// client must be registered with `ClientMetadata.device_authorization`. Same guarantees as
/// `exchangeAuthorizationCode`.
///
/// Display the user code, then call `pollDeviceToken`. For `qr_login`, send the URIs to the existing
/// device in a `Message.protocol`.
pub fn requestDeviceAuthorization(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    device_authorization_endpoint: []const u8,
    request: DeviceAuthorizationRequest,
    options: TokenOptions,
) TokenError!DeviceAuthorizationOutcome {
    return requestDeviceAuthorizationWith(client, allocator, device_authorization_endpoint, request, options);
}

fn requestDeviceAuthorizationWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    device_authorization_endpoint: []const u8,
    request: DeviceAuthorizationRequest,
    options: TokenOptions,
) TokenError!DeviceAuthorizationOutcome {
    const valid = isVschar(request.client_id) and isVschar(request.scope);
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    var response = switch (try postForm(transport, allocator, zeroing.allocator(), device_authorization_endpoint, valid, &.{
        .{ .name = "client_id", .value = request.client_id },
        .{ .name = "scope", .value = request.scope },
    }, options)) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(zeroing.allocator());
    return .{ .authorization = parseDeviceAuthorization(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDeviceAuthorization => return .{ .failed = .invalid_response },
    } };
}

/// The device code is borrowed.
pub const DeviceTokenRequest = struct {
    client_id: []const u8,
    /// `DeviceAuthorization.device_code`.
    device_code: []const u8,

    /// Never prints the code. `{any}` bypasses this and prints it.
    pub fn format(self: DeviceTokenRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("DeviceTokenRequest{{ client_id={s}, device_code=[REDACTED] }}", .{self.client_id});
    }
};

pub const DeviceTokenOutcome = union(enum) {
    tokens: OAuthTokens,
    /// The user has not decided yet. Poll again after the interval.
    authorization_pending,
    /// As `authorization_pending`, but add 5 seconds to the interval, for all later polls too.
    slow_down,
    /// The user refused. Do not poll again.
    access_denied,
    /// The codes expired. Start again with `requestDeviceAuthorization`.
    expired_token,
    /// After a transport failure, wait longer before the next poll. The server can have issued tokens
    /// that got lost, which later polls then report as an `oauth_error`.
    failed: TokenFailure,

    pub fn deinit(self: *DeviceTokenOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            inline .tokens, .failed => |*value| value.deinit(allocator),
            else => {},
        }
        self.* = undefined;
    }
};

/// Asks the token endpoint once whether the user approved the login. The caller waits
/// `DeviceAuthorization.interval_s` before each call and stops after `expires_in_s`. Same guarantees
/// as `exchangeAuthorizationCode`.
pub fn pollDeviceToken(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    token_endpoint: []const u8,
    request: DeviceTokenRequest,
    options: TokenOptions,
) TokenError!DeviceTokenOutcome {
    return pollDeviceTokenWith(client, allocator, token_endpoint, request, options);
}

fn pollDeviceTokenWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    token_endpoint: []const u8,
    request: DeviceTokenRequest,
    options: TokenOptions,
) TokenError!DeviceTokenOutcome {
    const valid = isVschar(request.client_id) and isVschar(request.device_code);
    var outcome = try requestTokens(transport, allocator, token_endpoint, valid, &.{
        .{ .name = "grant_type", .value = device_code_grant },
        .{ .name = "device_code", .value = request.device_code },
        .{ .name = "client_id", .value = request.client_id },
    }, options);
    switch (outcome) {
        .tokens => |tokens| return .{ .tokens = tokens },
        .failed => |reason| {
            // Some servers answer 403 instead of 400.
            if (reason != .oauth_error or reason.oauth_error.status >= 500) return .{ .failed = reason };
            inline for (.{ .authorization_pending, .slow_down, .access_denied, .expired_token }) |state| {
                if (std.mem.eql(u8, reason.oauth_error.info.err, @tagName(state))) {
                    outcome.deinit(allocator);
                    return state;
                }
            }
            return .{ .failed = reason };
        },
    }
}

pub const TokenTypeHint = enum { access_token, refresh_token };

/// The token is borrowed.
pub const RevokeRequest = struct {
    token: []const u8,
    client_id: ?[]const u8 = null,
    token_type_hint: ?TokenTypeHint = null,

    /// Never prints the token. `{any}` bypasses this and prints it.
    pub fn format(self: RevokeRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("RevokeRequest{{ token=[REDACTED], client_id={?s}, token_type_hint={s} }}", .{
            self.client_id,
            if (self.token_type_hint) |hint| @tagName(hint) else "null",
        });
    }
};

pub const RevokeFailure = union(enum) {
    invalid_endpoint,
    insecure_endpoint,
    /// The token or client ID failed local validation; nothing was sent.
    invalid_request,
    oauth_error: OAuthHttpError,
    /// Non-200 HTTP response without a valid OAuth error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    transport: TransportFailure,

    pub fn deinit(self: *RevokeFailure, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .oauth_error => |*err| err.deinit(allocator),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const RevokeOutcome = union(enum) {
    revoked,
    failed: RevokeFailure,

    pub fn deinit(self: *RevokeOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .revoked => {},
            .failed => |*reason| reason.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const RevokeOptions = struct {
    /// Applies to the revocation endpoint.
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_revocation_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const RevokeError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Revokes an access or refresh token (RFC 7009). Validates before network I/O, never retries or
/// follows redirects and zeroes the request body. Any 200 means revoked, whatever its body.
pub fn revokeToken(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    revocation_endpoint: []const u8,
    request: RevokeRequest,
    options: RevokeOptions,
) RevokeError!RevokeOutcome {
    return revokeTokenWith(client, allocator, revocation_endpoint, request, options);
}

fn revokeTokenWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    revocation_endpoint: []const u8,
    request: RevokeRequest,
    options: RevokeOptions,
) RevokeError!RevokeOutcome {
    checkEndpoint(allocator, revocation_endpoint, options.scheme_policy, .allow_query) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEndpoint => return .{ .failed = .invalid_endpoint },
        error.InsecureEndpoint => return .{ .failed = .insecure_endpoint },
    };
    if (!isValidToken(request.token)) return .{ .failed = .invalid_request };
    if (request.client_id) |id| if (!isVschar(id)) return .{ .failed = .invalid_request };

    const body = try formBody(allocator, &.{
        .{ .name = "token", .value = request.token },
        .{ .name = "token_type_hint", .value = if (request.token_type_hint) |hint| @tagName(hint) else null },
        .{ .name = "client_id", .value = request.client_id },
    });
    defer freeSecret(allocator, body);
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    var response = transport.post(zeroing.allocator(), revocation_endpoint, body, .{
        .content_type = form_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    }) catch |err| return .{ .failed = try requestFailure(RevokeFailure, err) };
    defer response.deinit(zeroing.allocator());

    if (response.status != 200) return .{ .failed = try errorResponseFailure(RevokeFailure, allocator, response) };
    return .revoked;
}

pub const ApplicationType = enum { web, native };

/// The metadata of a public client, borrowed for the duration of the call. Localized values such as
/// `client_name#fr` are not supported.
pub const ClientMetadata = struct {
    /// An `https` page about the client, without userinfo. Every other `https` URI must be on its host
    /// or a subdomain of it.
    client_uri: []const u8,
    /// At least one, without a fragment. `web` allows `https` only. `native` also allows `http` on
    /// `localhost`, `127.0.0.1` or `[::1]` without a port, and a private-use scheme that starts with
    /// the host of `client_uri` in reverse order, without an authority, such as `com.example.app:/`.
    redirect_uris: []const []const u8,
    application_type: ApplicationType,
    client_name: ?[]const u8 = null,
    logo_uri: ?[]const u8 = null,
    tos_uri: ?[]const u8 = null,
    policy_uri: ?[]const u8 = null,
    /// Also asks for the grant of `requestDeviceAuthorization`.
    device_authorization: bool = false,
};

/// Caller-owned. The server can register less than the request asked for, and the lists are null when
/// it does not say what it registered.
pub const ClientRegistration = struct {
    client_id: []u8,
    redirect_uris: ?[][]u8 = null,
    grant_types: ?[][]u8 = null,

    pub fn deinit(self: *ClientRegistration, allocator: std.mem.Allocator) void {
        allocator.free(self.client_id);
        if (self.redirect_uris) |list| freeStrings(allocator, list);
        if (self.grant_types) |list| freeStrings(allocator, list);
        self.* = undefined;
    }
};

pub const RegistrationFailure = union(enum) {
    invalid_endpoint,
    insecure_endpoint,
    /// The metadata failed local validation; nothing was sent.
    invalid_request,
    oauth_error: OAuthHttpError,
    /// A response other than 201 without a valid OAuth error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    /// HTTP 201 response without a valid `client_id`, or with none of the requested redirect URIs.
    invalid_response,
    transport: TransportFailure,

    pub fn deinit(self: *RegistrationFailure, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .oauth_error => |*err| err.deinit(allocator),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const RegistrationOutcome = union(enum) {
    registration: ClientRegistration,
    failed: RegistrationFailure,

    pub fn deinit(self: *RegistrationOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*value| value.deinit(allocator),
        }
        self.* = undefined;
    }
};

pub const RegistrationOptions = struct {
    /// Applies to the registration endpoint.
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_registration_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const RegistrationError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Registers a public client at `AuthMetadata.registration_endpoint` (RFC 7591, without
/// authentication). Validates before network I/O, never retries or follows redirects, zeroes the
/// response and ignores a client secret in it. Caller owns the outcome.
///
/// Register at the start of each authorization flow and store the `client_id` with the session,
/// because refreshing and revoking its tokens need it.
pub fn registerClient(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    registration_endpoint: []const u8,
    metadata: ClientMetadata,
    options: RegistrationOptions,
) RegistrationError!RegistrationOutcome {
    return registerClientWith(client, allocator, registration_endpoint, metadata, options);
}

fn registerClientWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    registration_endpoint: []const u8,
    metadata: ClientMetadata,
    options: RegistrationOptions,
) RegistrationError!RegistrationOutcome {
    checkEndpoint(allocator, registration_endpoint, options.scheme_policy, .allow_query) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEndpoint => return .{ .failed = .invalid_endpoint },
        error.InsecureEndpoint => return .{ .failed = .insecure_endpoint },
    };
    if (!isValidMetadata(metadata)) return .{ .failed = .invalid_request };

    const grant_types = [_][]const u8{ "authorization_code", "refresh_token", device_code_grant };
    const body = try std.json.Stringify.valueAlloc(allocator, .{
        .client_uri = metadata.client_uri,
        .client_name = metadata.client_name,
        .logo_uri = metadata.logo_uri,
        .tos_uri = metadata.tos_uri,
        .policy_uri = metadata.policy_uri,
        .redirect_uris = metadata.redirect_uris,
        .application_type = metadata.application_type,
        .token_endpoint_auth_method = "none",
        .response_types = [_][]const u8{"code"},
        .grant_types = grant_types[0..if (metadata.device_authorization) 3 else 2],
    }, .{ .emit_null_optional_fields = false });
    defer allocator.free(body);
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    var response = transport.post(zeroing.allocator(), registration_endpoint, body, .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    }) catch |err| return .{ .failed = try requestFailure(RegistrationFailure, err) };
    defer response.deinit(zeroing.allocator());

    if (response.status != 201) return .{ .failed = try errorResponseFailure(RegistrationFailure, allocator, response) };
    const registration = parseRegistration(allocator, response.body, metadata.redirect_uris) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidRegistration => return .{ .failed = .invalid_response },
    };
    return .{ .registration = registration };
}

const RawRegistration = struct {
    client_id: json.String,
    redirect_uris: ?[]const json.String = null,
    grant_types: ?[]const json.String = null,
};

/// Unknown members, a client secret among them, are never copied out of `body`.
fn parseRegistration(
    allocator: std.mem.Allocator,
    body: []const u8,
    requested: []const []const u8,
) error{ InvalidRegistration, OutOfMemory }!ClientRegistration {
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const doc = json.parse(RawRegistration, zeroing.allocator(), body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRegistration,
    };
    defer doc.deinit();
    const raw = doc.value;

    if (!isVschar(raw.client_id.bytes)) return error.InvalidRegistration;
    if (raw.redirect_uris) |registered| {
        const kept = for (registered) |item| {
            if (contains(requested, item.bytes)) break true;
        } else false;
        if (!kept) return error.InvalidRegistration;
    }

    var out: ClientRegistration = .{ .client_id = try allocator.dupe(u8, raw.client_id.bytes) };
    errdefer out.deinit(allocator);
    if (raw.redirect_uris) |list| out.redirect_uris = try dupeStrings(allocator, list);
    if (raw.grant_types) |list| out.grant_types = try dupeStrings(allocator, list);
    return out;
}

fn isValidMetadata(metadata: ClientMetadata) bool {
    const host = httpsHost(metadata.client_uri) orelse return false;
    if (metadata.client_name) |name| if (!isText(name)) return false;
    for ([_]?[]const u8{ metadata.logo_uri, metadata.tos_uri, metadata.policy_uri }) |optional| {
        if (optional) |url| if (!isBelow(url, host)) return false;
    }
    for (metadata.redirect_uris) |url| {
        if (std.mem.findScalar(u8, url, '#') != null) return false;
        if (isBelow(url, host)) continue;
        if (metadata.application_type == .web or !isAppRedirect(url, host)) return false;
    }
    return metadata.redirect_uris.len != 0;
}

/// The authority of an absolute URL with this scheme prefix.
fn authorityAfter(url: []const u8, prefix: []const u8) ?[]const u8 {
    if (!uri.isAbsolute(url) or !std.ascii.startsWithIgnoreCase(url, prefix)) return null;
    const rest = url[prefix.len..];
    return rest[0 .. std.mem.findAny(u8, rest, "/?#") orelse rest.len];
}

/// The host of an `https` URL without userinfo. `ServerName` accepts no character that a user agent
/// could read as the end of the host, such as a backslash.
fn httpsHost(url: []const u8) ?[]const u8 {
    const authority = authorityAfter(url, "https://") orelse return null;
    return (ServerName.parse(authority) catch return null).host;
}

/// Whether `url` is an `https` URL on `base` or on a subdomain of it.
fn isBelow(url: []const u8, base: []const u8) bool {
    const host = httpsHost(url) orelse return false;
    if (!std.ascii.endsWithIgnoreCase(host, base)) return false;
    return host.len == base.len or host[host.len - base.len - 1] == '.';
}

/// The redirect URIs that only a native client may use: loopback `http` and private-use schemes.
fn isAppRedirect(url: []const u8, host: []const u8) bool {
    if (authorityAfter(url, "http://")) |authority| {
        for ([_][]const u8{ "localhost", "127.0.0.1", "[::1]" }) |loopback| {
            if (std.ascii.eqlIgnoreCase(authority, loopback)) return true;
        }
        return false;
    }
    // Also refuses `http` and `https` without an authority, and schemes that run script.
    if (!uri.isSafeRedirect(url)) return false;
    const colon = std.mem.findScalar(u8, url, ':') orelse return false;
    if (std.mem.startsWith(u8, url[colon + 1 ..], "//")) return false;

    // The scheme must start with the labels of the host in reverse order.
    var scheme = url[0..colon];
    var labels = std.mem.splitBackwardsScalar(u8, host, '.');
    var separator: []const u8 = "";
    while (labels.next()) |label| : (separator = ".") {
        scheme = std.mem.cutPrefix(u8, scheme, separator) orelse return false;
        if (!std.ascii.startsWithIgnoreCase(scheme, label)) return false;
        scheme = scheme[label.len..];
    }
    return scheme.len == 0 or scheme[0] == '.';
}

const test_metadata =
    \\{"issuer":"https://auth.example.org/","authorization_endpoint":"https://auth.example.org/authorize",
    \\"token_endpoint":"https://auth.example.org/token","response_types_supported":["code"],
    \\"grant_types_supported":["authorization_code"],"code_challenge_methods_supported":["S256"]}
;
const test_tokens =
    \\{"access_token":"synthetic_tok_access","token_type":"bEaReR","expires_in":299,
    \\"refresh_token":"synthetic_tok_refresh","scope":"urn:matrix:client:api:*","extra":{"a":[1]}}
;
const test_device =
    \\{"device_code":"synthetic_tok device","user_code":"\u0073ynthetic_tok_USER","verification_uri":"https://auth.example.org/link",
    \\"verification_uri_complete":"https://auth.example.org/link?code=synthetic_tok_USER","expires_in":1200,"interval":7}
;
const test_poll: DeviceTokenRequest = .{ .client_id = "synthetic-client", .device_code = "synthetic_tok_device" };
const test_endpoint = "https://auth.example.org/oauth2/token";
const test_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const test_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const test_exchange: CodeExchangeRequest = .{
    .client_id = "synthetic-client",
    .code = "synthetic_tok_code",
    .redirect_uri = "zatrix:/oauth?a=1",
    .code_verifier = test_verifier,
};
const test_refresh: OAuthRefreshRequest = .{ .client_id = "synthetic-client", .refresh_token = "synthetic_tok_old" };

/// Replaces the first `needle` of `base` and expects the parser to reject the result.
fn expectBadMetadata(base: []const u8, needle: []const u8, replacement: []const u8) !void {
    const allocator = std.testing.allocator;
    try std.testing.expect(std.mem.indexOf(u8, base, needle) != null);
    const size = std.mem.replacementSize(u8, base, needle, replacement);
    const body = try allocator.alloc(u8, size);
    defer allocator.free(body);
    _ = std.mem.replace(u8, base, needle, replacement, body);
    try std.testing.expectError(error.InvalidMetadata, parseAuthMetadata(allocator, body, default_max_metadata_bytes, .https_only));
}

test "parseAuthMetadata rejects malformed, incomplete and unsafe documents" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "", "{", "[]", "null", "{} {}", "{}" }) |body| {
        try std.testing.expectError(error.InvalidMetadata, parseAuthMetadata(allocator, body, default_max_metadata_bytes, .https_only));
    }
    try std.testing.expectError(error.ResponseTooLarge, parseAuthMetadata(allocator, test_metadata, 16, .https_only));

    for ([_][]const u8{
        "issuer",                   "authorization_endpoint", "token_endpoint",
        "response_types_supported", "grant_types_supported",  "code_challenge_methods_supported",
    }) |field| {
        var name_buf: [64]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "\"{s}\":", .{field});
        try expectBadMetadata(test_metadata, name, "\"renamed\":");
    }
    try expectBadMetadata(test_metadata, "[\"code\"]", "[\"token\"]");
    try expectBadMetadata(test_metadata, "[\"code\"]", "\"code\"");
    try expectBadMetadata(test_metadata, "[\"code\"]", "[\"code\",1]");
    try expectBadMetadata(test_metadata, "[\"authorization_code\"]", "[\"implicit\"]");
    try expectBadMetadata(test_metadata, "[\"S256\"]", "[\"plain\"]");
    try expectBadMetadata(test_metadata, "\"https://auth.example.org/token\"", "42");
    try expectBadMetadata(test_metadata, "{\"issuer\"", "{\"issuer\":\"https://a.example\",\"issuer\"");
    try expectBadMetadata(test_metadata, "{\"issuer\"", "{\"x\":" ++ @as([200]u8, @splat('[')) ++ @as([200]u8, @splat(']')) ++ ",\"issuer\"");
    for ([_][]const u8{ "null", "\"\"", "1", "\"http://auth.example.org/r\"", "\"https://u@auth.example.org/r\"", "\"https://auth.example.org/r#f\"" }) |value| {
        var buf: [256]u8 = undefined;
        for ([_][]const u8{ "revocation_endpoint", "registration_endpoint", "account_management_uri", "device_authorization_endpoint" }) |field| {
            const replacement = try std.fmt.bufPrint(&buf, "{{\"{s}\":{s},\"issuer\"", .{ field, value });
            try expectBadMetadata(test_metadata, "{\"issuer\"", replacement);
        }
    }
    for ([_][]const u8{
        "http://auth.example.org/",       "https://auth.example.org/?q=1", "https://auth.example.org/#f",
        "https://user@auth.example.org/", "ftp://auth.example.org/",       "https://auth.example.org/a b",
    }) |issuer| {
        var buf: [64]u8 = undefined;
        try expectBadMetadata(test_metadata, "https://auth.example.org/\"", try std.fmt.bufPrint(&buf, "{s}\"", .{issuer}));
    }
}

test "parseAuthMetadata allows loopback http only when opted in" {
    const allocator = std.testing.allocator;
    const body =
        \\{"issuer":"http://127.0.0.1:8080/","authorization_endpoint":"http://localhost:8080/authorize?kind=a",
        \\"token_endpoint":"http://127.0.0.1:8080/token","response_types_supported":["code"],
        \\"grant_types_supported":["authorization_code"],"code_challenge_methods_supported":["S256"]}
    ;
    try std.testing.expectError(error.InvalidMetadata, parseAuthMetadata(allocator, body, default_max_metadata_bytes, .https_only));
    var metadata = try parseAuthMetadata(allocator, body, default_max_metadata_bytes, .allow_loopback_http);
    metadata.deinit(allocator);
}

test "PKCE matches the RFC 7636 vector, validates verifiers, redacts and wipes" {
    try std.testing.expectEqualStrings(test_challenge, &(try pkceChallenge(test_verifier)));
    _ = try pkceChallenge("a-._~a-._~a-._~a-._~a-._~a-._~a-._~a-._~abc");
    _ = try pkceChallenge(&@as([128]u8, @splat('a')));
    for ([_][]const u8{ "", &@as([42]u8, @splat('a')), &@as([129]u8, @splat('a')), &@as([42]u8, @splat('a')) ++ "+", &@as([42]u8, @splat('a')) ++ " ", &@as([42]u8, @splat('a')) ++ "\x00" }) |bad| {
        try std.testing.expectError(error.InvalidVerifier, pkceChallenge(bad));
    }

    var first = Pkce.generate(std.testing.io);
    var second = Pkce.generate(std.testing.io);
    defer second.deinit();
    try std.testing.expect(!std.mem.eql(u8, &first.verifier, &second.verifier));
    try std.testing.expectEqualStrings(&(try pkceChallenge(&first.verifier)), &first.challenge);
    var buf: [256]u8 = undefined;
    const printed = try std.fmt.bufPrint(&buf, "{f}", .{first});
    try std.testing.expect(std.mem.indexOf(u8, printed, &first.verifier) == null);
    try std.testing.expect(std.mem.indexOf(u8, printed, "[REDACTED]") != null);
    first.deinit();
    try std.testing.expect(std.mem.allEqual(u8, &first.verifier, 0));
}

test "buildMatrixScope binds a URL-safe device ID" {
    const allocator = std.testing.allocator;
    const scope = try buildMatrixScope(allocator, "Ab0._~-");
    defer allocator.free(scope);
    try std.testing.expectEqualStrings("urn:matrix:client:api:* urn:matrix:client:device:Ab0._~-", scope);
    for ([_][]const u8{ "", "a b", "a:b", "a/b", "é", "a\x00" }) |bad| {
        try std.testing.expectError(error.InvalidDeviceId, buildMatrixScope(allocator, bad));
    }
}

test "buildAuthorizationUrl encodes every parameter and validates them" {
    const allocator = std.testing.allocator;
    const params: AuthorizationUrlParams = .{
        .client_id = "client 1",
        .redirect_uri = "zatrix:/oauth?a=1",
        .scope = "urn:matrix:client:api:* urn:matrix:client:device:D",
        .state = "s&t=1",
        .code_challenge = test_challenge,
    };
    const expected = "response_type=code&response_mode=query&client_id=client%201&redirect_uri=zatrix%3A%2Foauth%3Fa%3D1" ++
        "&scope=urn%3Amatrix%3Aclient%3Aapi%3A%2A%20urn%3Amatrix%3Aclient%3Adevice%3AD&state=s%26t%3D1" ++
        "&code_challenge=" ++ test_challenge ++ "&code_challenge_method=S256";
    const url = try buildAuthorizationUrl(allocator, "https://auth.example.org/authorize", params);
    defer allocator.free(url);
    try std.testing.expectEqualStrings("https://auth.example.org/authorize?" ++ expected, url);

    var optional = params;
    optional.login_hint = "mxid:@alice:example.org";
    optional.prompt = "create";
    for ([_][2][]const u8{ .{ "?k=v", "&" }, .{ "?", "" }, .{ "?k=v&", "" } }) |case| {
        var endpoint_buf: [64]u8 = undefined;
        const endpoint = try std.fmt.bufPrint(&endpoint_buf, "https://auth.example.org/authorize{s}", .{case[0]});
        const appended = try buildAuthorizationUrl(allocator, endpoint, optional);
        defer allocator.free(appended);
        try std.testing.expect(std.mem.startsWith(u8, appended, endpoint));
        const rest = appended[endpoint.len..];
        try std.testing.expect(std.mem.startsWith(u8, rest, case[1]));
        try std.testing.expect(std.mem.startsWith(u8, rest[case[1].len..], "response_type=code&"));
        try std.testing.expect(std.mem.endsWith(u8, appended, "&login_hint=mxid%3A%40alice%3Aexample.org&prompt=create"));
    }

    try std.testing.expectError(error.InsecureEndpoint, buildAuthorizationUrl(allocator, "http://127.0.0.1/a", params));
    try std.testing.expectError(error.InvalidEndpoint, buildAuthorizationUrl(allocator, "https://auth.example.org/a#f", params));
    try std.testing.expectError(error.InvalidEndpoint, buildAuthorizationUrl(allocator, "https://u@auth.example.org/a", params));
    var loopback = params;
    loopback.scheme_policy = .allow_loopback_http;
    allocator.free(try buildAuthorizationUrl(allocator, "http://127.0.0.1/a", loopback));

    const cases = [_]struct { field: []const u8, value: []const u8, err: AuthorizationUrlError }{
        .{ .field = "client_id", .value = "", .err = error.InvalidClientId },
        .{ .field = "client_id", .value = "a\n", .err = error.InvalidClientId },
        .{ .field = "redirect_uri", .value = "javascript:x", .err = error.InvalidRedirectUri },
        .{ .field = "redirect_uri", .value = "https://app.example.org/#f", .err = error.InvalidRedirectUri },
        .{ .field = "scope", .value = "", .err = error.InvalidScope },
        .{ .field = "state", .value = "", .err = error.InvalidState },
        .{ .field = "state", .value = "a\x00", .err = error.InvalidState },
        .{ .field = "code_challenge", .value = "short", .err = error.InvalidCodeChallenge },
        .{ .field = "code_challenge", .value = &@as([43]u8, @splat('~')), .err = error.InvalidCodeChallenge },
        .{ .field = "login_hint", .value = "", .err = error.InvalidLoginHint },
        .{ .field = "prompt", .value = "a\r", .err = error.InvalidPrompt },
    };
    for (cases) |case| {
        var bad = params;
        inline for (.{ "client_id", "redirect_uri", "scope", "state", "code_challenge", "login_hint", "prompt" }) |name| {
            if (std.mem.eql(u8, name, case.field)) @field(bad, name) = case.value;
        }
        try std.testing.expectError(case.err, buildAuthorizationUrl(allocator, "https://auth.example.org/a", bad));
    }
}

test "parseAuthorizationCallback returns the code or OAuth error after checking state and issuer" {
    const allocator = std.testing.allocator;
    const issuer = "https://auth.example.org/";
    var ok = try parseAuthorizationCallback(
        allocator,
        "zatrix:/oauth?code=synthetic_tok%2Bcode&state=s+1&iss=https%3A%2F%2Fauth.example.org%2F#code=other",
        "s 1",
        issuer,
    );
    defer ok.deinit(allocator);
    try std.testing.expectEqualStrings("synthetic_tok+code", ok.authorized.code);
    var buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("AuthorizationCode{ code=[REDACTED] }", try std.fmt.bufPrint(&buf, "{f}", .{ok.authorized}));

    var denied = try parseAuthorizationCallback(
        allocator,
        "zatrix:/oauth?error=access_denied&error_description=Not+allowed&error_uri=https%3A%2F%2Fe.example&state=s",
        "s",
        null,
    );
    defer denied.deinit(allocator);
    try std.testing.expectEqualStrings("access_denied", denied.oauth_error.err);
    try std.testing.expectEqualStrings("Not allowed", denied.oauth_error.description.?);
    try std.testing.expectEqualStrings("https://e.example", denied.oauth_error.uri.?);

    var bare = try parseAuthorizationCallback(allocator, "zatrix:/oauth?error=x&error_description=&state=s&iss=anything", "s", null);
    defer bare.deinit(allocator);
    try std.testing.expect(bare.oauth_error.description == null and bare.oauth_error.uri == null);

    const cases = [_]struct { url: []const u8, err: CallbackError }{
        .{ .url = "not a url", .err = error.InvalidCallbackUrl },
        .{ .url = "zatrix:/oauth?code=c", .err = error.MissingState },
        .{ .url = "zatrix:/oauth#code=c&state=s", .err = error.MissingState },
        .{ .url = "zatrix:/oauth?code=c&state=x", .err = error.StateMismatch },
        .{ .url = "zatrix:/oauth?code=c&state=ss", .err = error.StateMismatch },
        .{ .url = "zatrix:/oauth?error=e&state=x", .err = error.StateMismatch },
        .{ .url = "zatrix:/oauth?code=c&state=%zz", .err = error.InvalidCallbackUrl },
        .{ .url = "zatrix:/oauth?code=c&state=s&state=s", .err = error.DuplicateParameter },
        .{ .url = "zatrix:/oauth?code=c&code=c&state=s", .err = error.DuplicateParameter },
        .{ .url = "zatrix:/oauth?error=e&error=e&state=s", .err = error.DuplicateParameter },
        .{ .url = "zatrix:/oauth?code=c&state=s&iss=a&iss=a", .err = error.DuplicateParameter },
        .{ .url = "zatrix:/oauth?code=c&state=s&iss=https%3A%2F%2Fevil.example%2F", .err = error.IssuerMismatch },
        .{ .url = "zatrix:/oauth?error=e&state=s&iss=https%3A%2F%2Fauth.example.org", .err = error.IssuerMismatch },
        .{ .url = "zatrix:/oauth?state=s", .err = error.MissingCode },
        .{ .url = "zatrix:/oauth?state=s&code=", .err = error.InvalidCallbackUrl },
        .{ .url = "zatrix:/oauth?state=s&code=%0a", .err = error.InvalidCallbackUrl },
        .{ .url = "zatrix:/oauth?state=s&code=c&error=e", .err = error.InvalidCallbackUrl },
        .{ .url = "zatrix:/oauth?state=s&error=%00", .err = error.InvalidCallbackUrl },
    };
    for (cases) |case| try std.testing.expectError(case.err, parseAuthorizationCallback(allocator, case.url, "s", issuer));
    try std.testing.expectError(error.InvalidCallbackUrl, parseAuthorizationCallback(allocator, "zatrix:/oauth?state=&code=c", "", null));
    try std.testing.expectError(error.StateMismatch, parseAuthorizationCallback(allocator, "zatrix:/oauth?state=x&code=c", "", null));
}

test "parseTokenResponse decodes tokens, redacts them and saturates the lifetime" {
    const allocator = std.testing.allocator;
    var tokens = try parseTokenResponse(allocator, test_tokens, default_max_token_bytes);
    defer tokens.deinit(allocator);
    try std.testing.expectEqualStrings("synthetic_tok_access", tokens.access_token);
    try std.testing.expectEqualStrings("synthetic_tok_refresh", tokens.refresh_token.?);
    try std.testing.expectEqual(@as(?u64, 299), tokens.expires_in_s);
    try std.testing.expectEqual(@as(?u64, 299_000), tokens.expiresInMs());
    try std.testing.expect(std.mem.startsWith(u8, tokens.scope.?, "urn:matrix:client:api:*"));
    var buf: [512]u8 = undefined;
    const printed = try std.fmt.bufPrint(&buf, "{f}", .{tokens});
    try std.testing.expect(std.mem.indexOf(u8, printed, "synthetic_tok") == null);

    var minimal = try parseTokenResponse(allocator, "{\"access_token\":\"a\",\"token_type\":\"Bearer\"}", default_max_token_bytes);
    defer minimal.deinit(allocator);
    try std.testing.expect(minimal.refresh_token == null and minimal.expires_in_s == null and minimal.scope == null);
    try std.testing.expect(minimal.expiresInMs() == null);
    var huge = try parseTokenResponse(allocator, "{\"access_token\":\"a\",\"token_type\":\"BEARER\",\"expires_in\":18446744073709551615}", default_max_token_bytes);
    defer huge.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), huge.expiresInMs());
}

test "parseTokenResponse rejects malformed, oversized and unsafe responses" {
    const allocator = std.testing.allocator;
    const prefix = "{\"access_token\":\"a\",\"token_type\":\"Bearer\",";
    for ([_][]const u8{
        "",
        "{",
        "[]",
        "{\"token_type\":\"Bearer\"}",
        "{\"access_token\":\"a\"}",
        "{\"access_token\":\"a\",\"token_type\":\"mac\"}",
        "{\"access_token\":\"a\",\"token_type\":1}",
        "{\"access_token\":\"\",\"token_type\":\"Bearer\"}",
        "{\"access_token\":\"a b\",\"token_type\":\"Bearer\"}",
        "{\"access_token\":[97],\"token_type\":\"Bearer\"}",
        prefix ++ "\"refresh_token\":\"\"}",
        prefix ++ "\"refresh_token\":null}",
        prefix ++ "\"expires_in\":-1}",
        prefix ++ "\"expires_in\":1.5}",
        prefix ++ "\"expires_in\":1e3}",
        prefix ++ "\"expires_in\":\"60\"}",
        prefix ++ "\"expires_in\":18446744073709551616}",
        prefix ++ "\"scope\":1}",
        prefix ++ "\"scope\":\"a\\u0000\"}",
        prefix ++ "\"access_token\":\"b\"}",
        prefix ++ "\"x\":{\"a\":1,\"a\":1}}",
        prefix ++ "\"x\":" ++ @as([200]u8, @splat('[')) ++ @as([200]u8, @splat(']')) ++ "}",
        prefix ++ "\"x\":1} {}",
    }) |body| {
        try std.testing.expectError(error.InvalidTokenResponse, parseTokenResponse(allocator, body, default_max_token_bytes));
    }
    try std.testing.expectError(error.ResponseTooLarge, parseTokenResponse(allocator, test_tokens, 8));
}

const StubTransport = struct {
    status: u16 = 200,
    body: []const u8 = "",
    retry_after: ?[]const u8 = null,
    err: ?HttpClient.Error = null,
    calls: usize = 0,
    sent_buf: [1024]u8 = undefined,
    sent_len: usize = 0,
    url_buf: [256]u8 = undefined,
    url_len: usize = 0,
    content_type: ?[]const u8 = null,
    headers_len: usize = 0,
    max_body_bytes: usize = 0,
    timeout: ?std.Io.Timeout = null,

    fn sent(self: *const StubTransport) []const u8 {
        return self.sent_buf[0..self.sent_len];
    }

    fn post(
        self: *StubTransport,
        allocator: std.mem.Allocator,
        url: []const u8,
        body: []const u8,
        options: HttpClient.PostOptions,
    ) HttpClient.Error!HttpClient.Response {
        self.calls += 1;
        @memcpy(self.sent_buf[0..body.len], body);
        self.sent_len = body.len;
        @memcpy(self.url_buf[0..url.len], url);
        self.url_len = url.len;
        self.content_type = options.content_type;
        self.headers_len = options.headers.len;
        self.max_body_bytes = options.max_body_bytes;
        self.timeout = options.timeout;
        if (self.err) |err| return err;
        if (self.body.len > options.max_body_bytes) return error.ResponseTooLarge;
        const response_body = try allocator.dupe(u8, self.body);
        errdefer allocator.free(response_body);
        const retry_after = if (self.retry_after) |value| try allocator.dupe(u8, value) else null;
        return .{ .status = self.status, .body = response_body, .retry_after = retry_after };
    }
};

test "code exchange and refresh send exact form bodies once without headers" {
    const allocator = std.testing.allocator;
    const deadline = std.Io.Timeout.toDeadline(.{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }, std.testing.io);
    {
        var stub: StubTransport = .{ .body = test_tokens };
        var outcome = try exchangeAuthorizationCodeWith(&stub, allocator, test_endpoint, test_exchange, .{ .timeout = deadline, .max_body_bytes = 4096 });
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("synthetic_tok_access", outcome.tokens.access_token);
        try std.testing.expectEqualStrings(
            "grant_type=authorization_code&code=synthetic_tok_code&redirect_uri=zatrix%3A%2Foauth%3Fa%3D1" ++
                "&client_id=synthetic-client&code_verifier=" ++ test_verifier,
            stub.sent(),
        );
        try std.testing.expectEqualStrings(test_endpoint, stub.url_buf[0..stub.url_len]);
        try std.testing.expectEqualStrings("application/x-www-form-urlencoded", stub.content_type.?);
        try std.testing.expectEqual(@as(usize, 0), stub.headers_len);
        try std.testing.expectEqual(@as(usize, 4096), stub.max_body_bytes);
        try std.testing.expect(std.meta.eql(deadline, stub.timeout.?));
        try std.testing.expectEqual(@as(usize, 1), stub.calls);
    }
    {
        var stub: StubTransport = .{ .body = test_tokens };
        var outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, .{ .client_id = "c d", .refresh_token = "r+&=" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .tokens);
        try std.testing.expectEqualStrings("grant_type=refresh_token&refresh_token=r%2B%26%3D&client_id=c%20d", stub.sent());
    }
    {
        var stub: StubTransport = .{ .body = test_device };
        var outcome = try requestDeviceAuthorizationWith(&stub, allocator, test_endpoint, .{ .client_id = "c d", .scope = "urn:x y" }, .{ .timeout = deadline });
        defer outcome.deinit(allocator);
        const issued = outcome.authorization;
        try std.testing.expectEqualStrings("synthetic_tok device", issued.device_code);
        try std.testing.expectEqualStrings("synthetic_tok_USER", issued.user_code);
        try std.testing.expectEqualStrings("https://auth.example.org/link", issued.verification_uri);
        try std.testing.expectEqualStrings("https://auth.example.org/link?code=synthetic_tok_USER", issued.verification_uri_complete.?);
        try std.testing.expectEqual(1200, issued.expires_in_s);
        try std.testing.expectEqual(7, issued.interval_s);
        try std.testing.expectEqualStrings("client_id=c%20d&scope=urn%3Ax%20y", stub.sent());
        try std.testing.expectEqualStrings(form_content_type, stub.content_type.?);
        try std.testing.expectEqual(0, stub.headers_len);
        try std.testing.expect(std.meta.eql(deadline, stub.timeout.?));
        try std.testing.expectEqual(1, stub.calls);
        var printed: [256]u8 = undefined;
        try std.testing.expect(std.mem.find(u8, try std.fmt.bufPrint(&printed, "{f}", .{issued}), "synthetic_tok") == null);
    }
    {
        var stub: StubTransport = .{ .body = test_tokens };
        const request: DeviceTokenRequest = .{ .client_id = "c", .device_code = "synthetic_tok device" };
        var outcome = try pollDeviceTokenWith(&stub, allocator, test_endpoint, request, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("synthetic_tok_access", outcome.tokens.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_refresh", outcome.tokens.refresh_token.?);
        try std.testing.expectEqualStrings("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=synthetic_tok%20device&client_id=c", stub.sent());
        try std.testing.expectEqual(1, stub.calls);
        var printed: [256]u8 = undefined;
        try std.testing.expect(std.mem.find(u8, try std.fmt.bufPrint(&printed, "{f}", .{request}), "synthetic_tok") == null);
    }
    var buf: [256]u8 = undefined;
    for ([_][]const u8{
        try std.fmt.bufPrint(&buf, "{f}", .{test_exchange}),
    }) |printed| {
        try std.testing.expect(std.mem.indexOf(u8, printed, "synthetic_tok") == null);
        try std.testing.expect(std.mem.indexOf(u8, printed, test_verifier) == null);
    }
    const printed = try std.fmt.bufPrint(&buf, "{f}", .{test_refresh});
    try std.testing.expect(std.mem.indexOf(u8, printed, "synthetic_tok") == null);
}

test "token requests validate everything before network I/O" {
    const allocator = std.testing.allocator;
    var stub: StubTransport = .{};
    const endpoints = [_]struct { url: []const u8, tag: std.meta.Tag(TokenFailure) }{
        .{ .url = "http://127.0.0.1/token", .tag = .insecure_endpoint },
        .{ .url = "auth.example.org/token", .tag = .invalid_endpoint },
        .{ .url = "https://auth.example.org/token#f", .tag = .invalid_endpoint },
        .{ .url = "https://u:p@auth.example.org/token", .tag = .invalid_endpoint },
    };
    for (endpoints) |case| {
        var outcome = try exchangeAuthorizationCodeWith(&stub, allocator, case.url, test_exchange, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.tag, std.meta.activeTag(outcome.failed));
    }
    var exchanges: [6]CodeExchangeRequest = @splat(test_exchange);
    exchanges[0].client_id = "";
    exchanges[1].code = "";
    exchanges[2].code = "a\n";
    exchanges[3].redirect_uri = "file:///tmp/x";
    exchanges[4].redirect_uri = "zatrix:/x#f";
    exchanges[5].code_verifier = "short";
    for (exchanges) |request| {
        var outcome = try exchangeAuthorizationCodeWith(&stub, allocator, test_endpoint, request, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    for ([_]OAuthRefreshRequest{
        .{ .client_id = "", .refresh_token = "r" },
        .{ .client_id = "c", .refresh_token = "" },
        .{ .client_id = "c", .refresh_token = "a b" },
    }) |request| {
        var outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, request, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    {
        var outcome = try refreshOAuthTokenWith(&stub, allocator, "http://example.org/token", test_refresh, .{ .scheme_policy = .allow_loopback_http });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .insecure_endpoint);
    }
    for (endpoints) |case| {
        var started = try requestDeviceAuthorizationWith(&stub, allocator, case.url, .{ .client_id = "c", .scope = "s" }, .{});
        defer started.deinit(allocator);
        try std.testing.expectEqual(case.tag, std.meta.activeTag(started.failed));
        var polled = try pollDeviceTokenWith(&stub, allocator, case.url, .{ .client_id = "c", .device_code = "d" }, .{});
        defer polled.deinit(allocator);
        try std.testing.expectEqual(case.tag, std.meta.activeTag(polled.failed));
    }
    for ([_][2][]const u8{ .{ "", "x" }, .{ "c", "" }, .{ "c\n", "x" }, .{ "c", "x\n" } }) |pair| {
        var started = try requestDeviceAuthorizationWith(&stub, allocator, test_endpoint, .{ .client_id = pair[0], .scope = pair[1] }, .{});
        defer started.deinit(allocator);
        try std.testing.expect(started.failed == .invalid_request);
        var polled = try pollDeviceTokenWith(&stub, allocator, test_endpoint, .{ .client_id = pair[0], .device_code = pair[1] }, .{});
        defer polled.deinit(allocator);
        try std.testing.expect(polled.failed == .invalid_request);
    }
    try std.testing.expectEqual(@as(usize, 0), stub.calls);
}

test "a device token poll tells waiting from refusal, expiry and failure" {
    const allocator = std.testing.allocator;
    const State = std.meta.Tag(DeviceTokenOutcome);
    for ([_]State{ .authorization_pending, .slow_down, .access_denied, .expired_token }) |state| {
        var buf: [128]u8 = undefined;
        const body = try std.fmt.bufPrint(&buf, "{{\"error\":\"{t}\",\"error_description\":\"Synthetic\"}}", .{state});
        for ([_]u16{ 400, 403 }) |status| {
            var stub: StubTransport = .{ .status = status, .body = body, .retry_after = "7" };
            var outcome = try pollDeviceTokenWith(&stub, allocator, test_endpoint, test_poll, .{});
            defer outcome.deinit(allocator);
            try std.testing.expectEqual(state, std.meta.activeTag(outcome));
            try std.testing.expectEqual(1, stub.calls);
        }
        var stub: StubTransport = .{ .status = 503, .body = body };
        var outcome = try pollDeviceTokenWith(&stub, allocator, test_endpoint, test_poll, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(503, outcome.failed.oauth_error.status);
    }
    const Case = struct { stub: StubTransport, expected: std.meta.Tag(TokenFailure) };
    for ([_]Case{
        .{ .stub = .{ .status = 400, .body = "{\"error\":\"invalid_grant\"}" }, .expected = .oauth_error },
        .{ .stub = .{ .status = 400, .body = "oops" }, .expected = .http_status },
        // Only an error response can mean that the user has not decided yet.
        .{ .stub = .{ .body = "{\"error\":\"authorization_pending\"}" }, .expected = .invalid_response },
        .{ .stub = .{ .err = error.Timeout }, .expected = .transport },
    }) |case| {
        var stub = case.stub;
        var outcome = try pollDeviceTokenWith(&stub, allocator, test_endpoint, test_poll, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
    }
    for ([_]HttpClient.Error{ error.Canceled, error.OutOfMemory }) |err| {
        var stub: StubTransport = .{ .err = err };
        try std.testing.expectError(err, pollDeviceTokenWith(&stub, allocator, test_endpoint, test_poll, .{}));
        try std.testing.expectError(err, requestDeviceAuthorizationWith(&stub, allocator, test_endpoint, .{ .client_id = "c", .scope = "s" }, .{}));
    }
}

test "a device authorization needs its codes, a safe page and a lifetime" {
    const allocator = std.testing.allocator;
    const start = "{\"device_code\":\"d\",\"user_code\":\"u\",\"verification_uri\":\"https://a.example/\"";
    const Good = struct { body: []const u8, interval_s: u64 };
    for ([_]Good{
        .{ .body = start ++ ",\"expires_in\":60}", .interval_s = 5 },
        .{ .body = start ++ ",\"expires_in\":60,\"interval\":0,\"extra\":[1]}", .interval_s = 1 },
    }) |case| {
        var stub: StubTransport = .{ .body = case.body };
        var outcome = try requestDeviceAuthorizationWith(&stub, allocator, test_endpoint, .{ .client_id = "c", .scope = "s" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.interval_s, outcome.authorization.interval_s);
        try std.testing.expect(outcome.authorization.verification_uri_complete == null);
    }
    for ([_][]const u8{
        "",
        "[]",
        start ++ "}",
        start ++ ",\"expires_in\":-1}",
        start ++ ",\"expires_in\":\"60\"}",
        start ++ ",\"expires_in\":null}",
        start ++ ",\"expires_in\":60,\"interval\":1.5}",
        start ++ ",\"expires_in\":60,\"expires_in\":61}",
        start ++ ",\"expires_in\":60,\"verification_uri_complete\":\"javascript:1\"}",
        "{\"device_code\":\"\",\"user_code\":\"u\",\"verification_uri\":\"https://a.example/\",\"expires_in\":60}",
        "{\"device_code\":\"d\",\"user_code\":\"u\\u0007\",\"verification_uri\":\"https://a.example/\",\"expires_in\":60}",
        "{\"device_code\":\"d\",\"user_code\":\"u\",\"verification_uri\":\"http://a.example/\",\"expires_in\":60}",
        "{\"device_code\":\"d\",\"user_code\":\"u\",\"verification_uri\":\"httpx://a.example/\",\"expires_in\":60}",
    }) |body| {
        var stub: StubTransport = .{ .body = body };
        var outcome = try requestDeviceAuthorizationWith(&stub, allocator, test_endpoint, .{ .client_id = "c", .scope = "s" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_response);
    }
    var refused: StubTransport = .{ .status = 400, .body = "{\"error\":\"unauthorized_client\"}" };
    var outcome = try requestDeviceAuthorizationWith(&refused, allocator, test_endpoint, .{ .client_id = "c", .scope = "s" }, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("unauthorized_client", outcome.failed.oauth_error.info.err);
}

test "token failures keep the Retry-After header" {
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        retryAfterFailures(failing.allocator()) catch |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        try std.testing.expect(fail_index > 0);
        return;
    }
}

fn retryAfterFailures(allocator: std.mem.Allocator) !void {
    var limited: StubTransport = .{ .status = 429, .body = "{\"error\":\"slow_down\",\"error_description\":\"Wait\"}", .retry_after = "7" };
    var refused = try refreshOAuthTokenWith(&limited, allocator, test_endpoint, test_refresh, .{});
    defer refused.deinit(allocator);
    try std.testing.expectEqualStrings("7", refused.failed.oauth_error.retry_after.?);

    var unavailable: StubTransport = .{ .status = 503, .retry_after = "9" };
    var down = try refreshOAuthTokenWith(&unavailable, allocator, test_endpoint, test_refresh, .{});
    defer down.deinit(allocator);
    try std.testing.expectEqualStrings("9", down.failed.http_status.retry_after.?);
}

test "token requests classify OAuth errors, statuses, bad bodies and transport failures" {
    const allocator = std.testing.allocator;
    {
        var stub: StubTransport = .{ .status = 400, .body = "{\"error\":\"invalid_grant\",\"error_description\":\"Expired\",\"error_uri\":7}" };
        var outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, test_refresh, .{});
        defer outcome.deinit(allocator);
        const failure = outcome.failed.oauth_error;
        try std.testing.expectEqual(@as(u16, 400), failure.status);
        try std.testing.expectEqualStrings("invalid_grant", failure.info.err);
        try std.testing.expectEqualStrings("Expired", failure.info.description.?);
        try std.testing.expect(failure.info.uri == null);
        try std.testing.expectEqual(@as(usize, 1), stub.calls);
    }
    for ([_]StubTransport{
        .{ .status = 302, .body = "{\"error\":\"x\"}" },
        .{ .status = 201, .body = test_tokens },
        .{ .status = 400, .body = "" },
        .{ .status = 500, .body = "oops" },
        .{ .status = 400, .body = "{\"error\":\"\"}" },
        .{ .status = 400, .body = "{\"errcode\":\"M_UNKNOWN\"}" },
    }) |case| {
        var stub = case;
        var outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, test_refresh, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.status, outcome.failed.http_status.status);
    }
    {
        var stub: StubTransport = .{ .body = "{}" };
        var outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, test_refresh, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_response);
    }
    {
        var stub: StubTransport = .{ .body = test_tokens };
        var outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, test_refresh, .{ .max_body_bytes = 8 });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .response_too_large);
    }
    {
        var stub: StubTransport = .{ .err = error.TlsFailed };
        var outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, test_refresh, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(TransportFailure.tls_failed, outcome.failed.transport);
    }
    for ([_]HttpClient.Error{ error.Canceled, error.ConcurrencyUnavailable, error.OutOfMemory }) |err| {
        var stub: StubTransport = .{ .err = err };
        try std.testing.expectError(err, refreshOAuthTokenWith(&stub, allocator, test_endpoint, test_refresh, .{}));
    }
}

test "revokeToken sends RFC 7009 form bodies and classifies responses" {
    const allocator = std.testing.allocator;
    const endpoint = "https://auth.example.org/oauth2/revoke";
    {
        var stub: StubTransport = .{};
        var outcome = try revokeTokenWith(&stub, allocator, endpoint, .{ .token = "synthetic_tok&1" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .revoked);
        try std.testing.expectEqualStrings("token=synthetic_tok%261", stub.sent());
        try std.testing.expectEqualStrings(form_content_type, stub.content_type.?);
        try std.testing.expectEqual(@as(usize, 0), stub.headers_len);
    }
    {
        const request: RevokeRequest = .{ .token = "synthetic_tok", .client_id = "c", .token_type_hint = .refresh_token };
        var stub: StubTransport = .{ .body = "{\"ignored\":true}" };
        var outcome = try revokeTokenWith(&stub, allocator, endpoint, request, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .revoked);
        try std.testing.expectEqualStrings("token=synthetic_tok&token_type_hint=refresh_token&client_id=c", stub.sent());
        var buf: [256]u8 = undefined;
        const printed = try std.fmt.bufPrint(&buf, "{f}", .{request});
        try std.testing.expect(std.mem.indexOf(u8, printed, "synthetic_tok") == null);
    }
    {
        var stub: StubTransport = .{ .status = 503, .body = "down" };
        var outcome = try revokeTokenWith(&stub, allocator, endpoint, .{ .token = "t" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 503), outcome.failed.http_status.status);
    }
    {
        var stub: StubTransport = .{ .status = 400, .body = "{\"error\":\"unsupported_token_type\"}" };
        var outcome = try revokeTokenWith(&stub, allocator, endpoint, .{ .token = "t" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("unsupported_token_type", outcome.failed.oauth_error.info.err);
    }
    {
        var stub: StubTransport = .{ .err = error.Timeout };
        var outcome = try revokeTokenWith(&stub, allocator, endpoint, .{ .token = "t" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(TransportFailure.timeout, outcome.failed.transport);
    }
    var stub: StubTransport = .{};
    for ([_]RevokeRequest{ .{ .token = "" }, .{ .token = "a b" }, .{ .token = "t", .client_id = "" } }) |request| {
        var outcome = try revokeTokenWith(&stub, allocator, endpoint, request, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    {
        var outcome = try revokeTokenWith(&stub, allocator, "http://127.0.0.1/revoke", .{ .token = "t" }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .insecure_endpoint);
    }
    try std.testing.expectEqual(@as(usize, 0), stub.calls);
}

test "OAuth secrets do not survive in allocator memory" {
    var backing: [64 * 1024]u8 = undefined;
    @memset(&backing, 0);
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    const allocator = fba.allocator();
    {
        var stub: StubTransport = .{ .body = test_tokens };
        var outcome = try exchangeAuthorizationCodeWith(&stub, allocator, test_endpoint, test_exchange, .{});
        outcome.deinit(allocator);
        outcome = try refreshOAuthTokenWith(&stub, allocator, test_endpoint, test_refresh, .{});
        outcome.deinit(allocator);
        var polled = try pollDeviceTokenWith(&stub, allocator, test_endpoint, test_poll, .{});
        polled.deinit(allocator);
        var device: StubTransport = .{ .body = test_device };
        var started = try requestDeviceAuthorizationWith(&device, allocator, test_endpoint, .{ .client_id = "c", .scope = "s" }, .{});
        started.deinit(allocator);
        device = .{ .status = 400, .body = "{\"error\":\"authorization_pending\"}" };
        polled = try pollDeviceTokenWith(&device, allocator, test_endpoint, test_poll, .{});
        polled.deinit(allocator);
        var revoked = try revokeTokenWith(&stub, allocator, test_endpoint, .{ .token = "synthetic_tok_revoke" }, .{});
        revoked.deinit(allocator);
        var callback = try parseAuthorizationCallback(allocator, "zatrix:/o?code=synthetic_tok_cb&state=synthetic_tok_state", "synthetic_tok_state", null);
        callback.deinit(allocator);
        try std.testing.expectError(
            error.InvalidCallbackUrl,
            parseAuthorizationCallback(allocator, "zatrix:/o?code=synthetic_tok%0a&state=s", "s", null),
        );
    }
    try std.testing.expect(std.mem.indexOf(u8, &backing, "synthetic_tok") == null);
    try std.testing.expect(std.mem.indexOf(u8, &backing, test_verifier) == null);
}

// Manual sweep: `std.testing.checkAllAllocationFailures` trips NondeterministicMemoryUsage on
// Zig 0.17.0 when JSON parsing uses arenas.
fn expectCleanOnOom(comptime func: fn (std.mem.Allocator) anyerror!void) !void {
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
            .fail_index = fail_index,
            .resize_fail_index = 0,
        });
        const result = func(failing.allocator());
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        try std.testing.expectEqual(failing.allocations, failing.deallocations);
        if (result) |_| {
            if (failing.has_induced_failure) return error.SwallowedOutOfMemoryError;
            try std.testing.expect(fail_index > 0);
            return;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
        }
    }
}

test "OAuth parsing, builders and requests clean up after every allocation failure" {
    try expectCleanOnOom(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var metadata = try parseAuthMetadata(allocator, test_metadata, default_max_metadata_bytes, .https_only);
            metadata.deinit(allocator);
        }
    }.run);
    try expectCleanOnOom(struct {
        fn run(allocator: std.mem.Allocator) !void {
            allocator.free(try buildMatrixScope(allocator, "D"));
            allocator.free(try buildAuthorizationUrl(allocator, "https://auth.example.org/a", .{
                .client_id = "c",
                .redirect_uri = "zatrix:/o",
                .scope = "s",
                .state = "s",
                .code_challenge = test_challenge,
            }));
            var ok = try parseAuthorizationCallback(allocator, "zatrix:/o?code=c&state=s&iss=i", "s", "i");
            ok.deinit(allocator);
            var denied = try parseAuthorizationCallback(allocator, "zatrix:/o?error=e&error_description=d&error_uri=u&state=s", "s", null);
            denied.deinit(allocator);
        }
    }.run);
    try expectCleanOnOom(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .body = test_tokens };
            var outcome = try exchangeAuthorizationCodeWith(&stub, allocator, test_endpoint, test_exchange, .{});
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome == .tokens);
        }
    }.run);
    try expectCleanOnOom(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .body = test_device };
            var started = try requestDeviceAuthorizationWith(&stub, allocator, test_endpoint, .{ .client_id = "c", .scope = "s" }, .{});
            defer started.deinit(allocator);
            try std.testing.expect(started == .authorization);
            stub = .{ .status = 400, .body = "{\"error\":\"slow_down\",\"error_description\":\"d\"}" };
            var polled = try pollDeviceTokenWith(&stub, allocator, test_endpoint, test_poll, .{});
            defer polled.deinit(allocator);
            try std.testing.expect(polled == .slow_down);
        }
    }.run);
    try expectCleanOnOom(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .status = 400, .body = "{\"error\":\"e\",\"error_description\":\"d\",\"error_uri\":\"u\"}" };
            var outcome = try revokeTokenWith(&stub, allocator, test_endpoint, .{ .token = "t" }, .{});
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome.failed == .oauth_error);
        }
    }.run);
}

const test_client: ClientMetadata = .{
    .client_uri = "https://example.com/",
    .redirect_uris = &.{"com.example:/cb"},
    .application_type = .native,
};

test "client registration leaves no secret in allocator memory" {
    const response: StubTransport = .{
        .status = 201,
        .body = "{\"client_id\":\"c\",\"client_secret\":\"synthetic_tok_secret\",\"registration_access_token\":\"synthetic_tok_access\"," ++
            "\"redirect_uris\":[\"com.example:/cb\"],\"grant_types\":[\"authorization_code\"]}",
    };
    var backing: [64 * 1024]u8 = undefined;
    @memset(&backing, 0);
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var stub = response;
    var outcome = try registerClientWith(&stub, fba.allocator(), test_endpoint, test_client, .{});
    try std.testing.expect(outcome == .registration);
    outcome.deinit(fba.allocator());
    try std.testing.expect(std.mem.find(u8, &backing, "synthetic_tok") == null);
}

test "client registration cleans up after every allocation failure" {
    try expectCleanOnOom(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .status = 201, .body = "{\"client_id\":\"c\",\"redirect_uris\":[\"com.example:/cb\"],\"grant_types\":[\"a\",\"b\"]}" };
            var outcome = try registerClientWith(&stub, allocator, test_endpoint, test_client, .{});
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome == .registration);
        }
    }.run);
    try expectCleanOnOom(struct {
        fn run(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .status = 400, .body = "{\"error\":\"e\",\"error_description\":\"d\"}", .retry_after = "1" };
            var outcome = try registerClientWith(&stub, allocator, test_endpoint, test_client, .{});
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome.failed == .oauth_error);
        }
    }.run);
}

test "fuzz client registration response" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            var registration = parseRegistration(std.testing.allocator, input, &.{"com.example:/cb"}) catch return;
            registration.deinit(std.testing.allocator);
        }
    }.check, &.{"{\"client_id\":\"c\",\"redirect_uris\":[\"com.example:/cb\"],\"grant_types\":[\"refresh_token\"]}"});
}
