const std = @import("std");
const discovery = @import("discovery.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const MatrixError = @import("MatrixError.zig");
const transport_error = @import("transport_error.zig");

pub const default_max_login_flows_bytes: usize = 64 * 1024;
const login_path = "/_matrix/client/v3/login";

pub const SchemePolicy = discovery.SchemePolicy;
pub const TransportFailure = transport_error.TransportFailure;

pub const IdentityProvider = struct {
    id: []u8,
    name: []u8,
    icon: ?[]u8 = null,
    brand: ?[]u8 = null,

    pub fn deinit(self: *IdentityProvider, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.name);
        if (self.icon) |value| allocator.free(value);
        if (self.brand) |value| allocator.free(value);
        self.* = undefined;
    }
};

pub const TokenFlow = struct {
    get_login_token: bool = false,
};

pub const SsoFlow = struct {
    identity_providers: []IdentityProvider = &.{},
    oauth_aware_preferred: bool = false,

    pub fn deinit(self: *SsoFlow, allocator: std.mem.Allocator) void {
        for (self.identity_providers) |*provider| provider.deinit(allocator);
        allocator.free(self.identity_providers);
        self.* = undefined;
    }
};

pub const LoginFlow = union(enum) {
    password,
    token: TokenFlow,
    sso: SsoFlow,
    unknown: []u8,

    pub fn flowType(self: LoginFlow) []const u8 {
        return switch (self) {
            .password => "m.login.password",
            .token => "m.login.token",
            .sso => "m.login.sso",
            .unknown => |name| name,
        };
    }

    pub fn deinit(self: *LoginFlow, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .password, .token => {},
            .sso => |*sso| sso.deinit(allocator),
            .unknown => |name| allocator.free(name),
        }
        self.* = undefined;
    }
};

pub const LoginFlows = struct {
    flows: []LoginFlow,

    /// Releases all buffers owned by `LoginFlows` using the allocator that created it.
    pub fn deinit(self: *LoginFlows, allocator: std.mem.Allocator) void {
        for (self.flows) |*flow| flow.deinit(allocator);
        allocator.free(self.flows);
        self.* = undefined;
    }

    pub fn supportsPassword(self: LoginFlows) bool {
        for (self.flows) |flow| {
            if (flow == .password) return true;
        }
        return false;
    }

    pub fn tokenFlow(self: LoginFlows) ?TokenFlow {
        for (self.flows) |flow| {
            if (flow == .token) return flow.token;
        }
        return null;
    }

    /// Returns the first `m.login.sso` flow, if present.
    /// Borrows `identity_providers` from this `LoginFlows` until `LoginFlows.deinit`;
    /// do not call `deinit` on the returned `SsoFlow`.
    pub fn ssoFlow(self: LoginFlows) ?SsoFlow {
        for (self.flows) |flow| {
            if (flow == .sso) return flow.sso;
        }
        return null;
    }

    pub fn supportsType(self: LoginFlows, flow_type: []const u8) bool {
        for (self.flows) |flow| {
            if (std.mem.eql(u8, flow.flowType(), flow_type)) return true;
        }
        return false;
    }
};

pub const MatrixHttpError = struct {
    /// Owns the parsed JSON tree referenced by `value`.
    parsed: std.json.Parsed(std.json.Value),
    /// Decoded Matrix standard error response; valid until `deinit`.
    value: MatrixError,

    pub fn deinit(self: *MatrixHttpError) void {
        self.parsed.deinit();
        self.* = undefined;
    }
};

pub const ErrorReason = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: u16,
    response_too_large,
    /// HTTP 200 response that was empty, invalid JSON, or failed login-flow schema checks.
    invalid_login_flows,
    transport: TransportFailure,

    pub fn deinit(self: *ErrorReason) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .invalid_base_url,
            .insecure_base_url,
            .http_status,
            .response_too_large,
            .invalid_login_flows,
            .transport,
            => {},
        }
        self.* = undefined;
    }
};

pub const LoginFlowsOutcome = union(enum) {
    flows: LoginFlows,
    failed: ErrorReason,

    /// Releases all buffers owned by this outcome using the allocator passed to `getLoginFlows`.
    pub fn deinit(self: *LoginFlowsOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .flows => |*flows| flows.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    /// Returns true when the server returned HTTP 404 with Matrix errcode `M_UNRECOGNIZED`,
    /// indicating legacy login is unsupported while leaving `.failed.matrix_error` intact.
    pub fn legacyAuthUnsupported(self: LoginFlowsOutcome) bool {
        return switch (self) {
            .flows => false,
            .failed => |reason| switch (reason) {
                .matrix_error => |err| err.value.status == 404 and
                    std.mem.eql(u8, err.value.errcode, "M_UNRECOGNIZED"),
                else => false,
            },
        };
    }
};

pub const LoginFlowsOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_login_flows_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const ParseError = error{ InvalidLoginFlows, ResponseTooLarge, OutOfMemory };
pub const GetLoginFlowsError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Builds `<normalized_base_url>/_matrix/client/v3/login`, preserving any base path.
/// Caller owns the returned slice.
pub fn loginUrl(
    allocator: std.mem.Allocator,
    raw_base_url: []const u8,
    policy: SchemePolicy,
) discovery.BaseUrlError![]u8 {
    const normalized = try discovery.validateBaseUrl(allocator, raw_base_url, policy);
    defer allocator.free(normalized);

    const out = try allocator.alloc(u8, normalized.len + login_path.len);
    @memcpy(out[0..normalized.len], normalized);
    @memcpy(out[normalized.len..], login_path);
    return out;
}

const RawLoginFlowsResponse = struct {
    flows: []const RawFlow,
};

const RawFlow = struct {
    type: json.String,
    get_login_token: JsonBoolField = .absent,
    identity_providers: IdentityProvidersField = .absent,
    oauth_aware_preferred: JsonBoolField = .absent,
};

const JsonBoolField = union(enum) {
    absent,
    valid: bool,
    invalid,

    pub fn jsonParse(
        _: std.mem.Allocator,
        source: anytype,
        _: std.json.ParseOptions,
    ) std.json.ParseError(@TypeOf(source.*))!JsonBoolField {
        return switch (try source.peekNextTokenType()) {
            .true => blk: {
                _ = try source.next();
                break :blk .{ .valid = true };
            },
            .false => blk: {
                _ = try source.next();
                break :blk .{ .valid = false };
            },
            else => blk: {
                try source.skipValue();
                break :blk .invalid;
            },
        };
    }
};

const JsonStringField = union(enum) {
    absent,
    valid: []const u8,
    invalid,

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) std.json.ParseError(@TypeOf(source.*))!JsonStringField {
        if (try source.peekNextTokenType() != .string) {
            try source.skipValue();
            return .invalid;
        }
        return .{ .valid = try std.json.innerParse([]const u8, allocator, source, options) };
    }
};

const RawIdentityProvider = struct {
    id: JsonStringField = .absent,
    name: JsonStringField = .absent,
    icon: JsonStringField = .absent,
    brand: JsonStringField = .absent,
};

const IdentityProvidersField = union(enum) {
    absent,
    valid: []const RawIdentityProvider,
    invalid,

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) std.json.ParseError(@TypeOf(source.*))!IdentityProvidersField {
        if (try source.peekNextTokenType() != .array_begin) {
            try source.skipValue();
            return .invalid;
        }
        _ = try source.next();
        var list: std.ArrayList(RawIdentityProvider) = .empty;
        var valid = true;
        while (try source.peekNextTokenType() != .array_end) {
            if (!valid or try source.peekNextTokenType() != .object_begin) {
                try source.skipValue();
                valid = false;
                continue;
            }
            const item = try std.json.innerParse(RawIdentityProvider, allocator, source, options);
            try list.append(allocator, item);
        }
        _ = try source.next();
        if (!valid) return .invalid;
        return .{ .valid = list.items };
    }
};

/// Parses a `GET /_matrix/client/v3/login` JSON response body into caller-owned `LoginFlows`.
/// Rejects malformed shapes, duplicate keys, deep nesting and oversized input.
pub fn parseLoginFlows(
    allocator: std.mem.Allocator,
    body: []const u8,
    max_bytes: usize,
) ParseError!LoginFlows {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidLoginFlows;

    const doc = json.parse(RawLoginFlowsResponse, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidLoginFlows,
    };
    defer doc.deinit();

    const raw_flows = doc.value.flows;
    for (raw_flows) |raw| try validateRawFlow(raw);

    const out = try allocator.alloc(LoginFlow, raw_flows.len);
    var built: usize = 0;
    errdefer {
        for (out[0..built]) |*flow| flow.deinit(allocator);
        allocator.free(out);
    }

    for (raw_flows, out) |raw, *slot| {
        slot.* = try buildLoginFlow(allocator, raw);
        built += 1;
    }
    return .{ .flows = out };
}

/// Queries unauthenticated `GET <base_url>/_matrix/client/v3/login` for legacy login flows.
/// Defaults to HTTPS-only; pass `.scheme_policy = .allow_loopback_http` for local loopback servers.
/// Preserves any base path, disables redirects and enforces `options.timeout` and `options.max_body_bytes`.
/// Caller owns the returned `LoginFlowsOutcome` and must call `deinit`.
pub fn getLoginFlows(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    options: LoginFlowsOptions,
) GetLoginFlowsError!LoginFlowsOutcome {
    return getLoginFlowsWith(client, allocator, base_url, options);
}

fn getLoginFlowsWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    options: LoginFlowsOptions,
) GetLoginFlowsError!LoginFlowsOutcome {
    const target_url = loginUrl(allocator, base_url, options.scheme_policy) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target_url);

    var response = transport.get(allocator, target_url, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .redirects = .none,
        .retry = options.retry,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    defer response.deinit(allocator);

    if (response.status != 200) {
        if (response.status >= 400 and response.body.len != 0) {
            if (try parseMatrixErrorResponse(allocator, response.status, response.body)) |matrix_err| {
                return .{ .failed = .{ .matrix_error = matrix_err } };
            }
        }
        return .{ .failed = .{ .http_status = response.status } };
    }

    const flows = parseLoginFlows(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidLoginFlows => return .{ .failed = .invalid_login_flows },
    };
    return .{ .flows = flows };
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

fn isValidNonEmptyText(bytes: []const u8) bool {
    return bytes.len != 0 and std.mem.findScalar(u8, bytes, 0) == null;
}

fn isValidTextField(field: JsonStringField, required: bool) bool {
    return switch (field) {
        .absent => !required,
        .valid => |bytes| isValidNonEmptyText(bytes),
        .invalid => false,
    };
}

fn validateRawFlow(raw: RawFlow) error{InvalidLoginFlows}!void {
    const kind = raw.type.bytes;
    if (!isValidNonEmptyText(kind)) return error.InvalidLoginFlows;

    if (std.mem.eql(u8, kind, "m.login.password")) {
        return;
    }
    if (std.mem.eql(u8, kind, "m.login.token")) {
        if (raw.get_login_token == .invalid) return error.InvalidLoginFlows;
        return;
    }
    if (std.mem.eql(u8, kind, "m.login.sso")) {
        if (raw.oauth_aware_preferred == .invalid) return error.InvalidLoginFlows;
        switch (raw.identity_providers) {
            .absent => {},
            .invalid => return error.InvalidLoginFlows,
            .valid => |providers| {
                for (providers) |provider| {
                    if (!isValidTextField(provider.id, true) or
                        !isValidTextField(provider.name, true) or
                        !isValidTextField(provider.icon, false) or
                        !isValidTextField(provider.brand, false))
                    {
                        return error.InvalidLoginFlows;
                    }
                }
            },
        }
    }
}

fn buildLoginFlow(allocator: std.mem.Allocator, raw: RawFlow) std.mem.Allocator.Error!LoginFlow {
    const kind = raw.type.bytes;
    if (std.mem.eql(u8, kind, "m.login.password")) {
        return .password;
    }
    if (std.mem.eql(u8, kind, "m.login.token")) {
        return .{ .token = .{
            .get_login_token = switch (raw.get_login_token) {
                .absent => false,
                .valid => |enabled| enabled,
                .invalid => unreachable,
            },
        } };
    }
    if (std.mem.eql(u8, kind, "m.login.sso")) {
        const oauth_aware_preferred = switch (raw.oauth_aware_preferred) {
            .absent => false,
            .valid => |preferred| preferred,
            .invalid => unreachable,
        };
        const raw_providers = switch (raw.identity_providers) {
            .absent => return .{ .sso = .{ .oauth_aware_preferred = oauth_aware_preferred } },
            .valid => |items| items,
            .invalid => unreachable,
        };
        if (raw_providers.len == 0) {
            return .{ .sso = .{ .oauth_aware_preferred = oauth_aware_preferred } };
        }

        const providers = try allocator.alloc(IdentityProvider, raw_providers.len);
        var filled: usize = 0;
        errdefer {
            for (providers[0..filled]) |*provider| provider.deinit(allocator);
            allocator.free(providers);
        }

        for (raw_providers, providers) |item, *dest| {
            const id = try allocator.dupe(u8, item.id.valid);
            errdefer allocator.free(id);
            const name = try allocator.dupe(u8, item.name.valid);
            errdefer allocator.free(name);
            const icon = if (item.icon == .valid) try allocator.dupe(u8, item.icon.valid) else null;
            errdefer if (icon) |v| allocator.free(v);
            const brand = if (item.brand == .valid) try allocator.dupe(u8, item.brand.valid) else null;
            dest.* = .{
                .id = id,
                .name = name,
                .icon = icon,
                .brand = brand,
            };
            filled += 1;
        }
        return .{ .sso = .{
            .identity_providers = providers,
            .oauth_aware_preferred = oauth_aware_preferred,
        } };
    }
    return .{ .unknown = try allocator.dupe(u8, kind) };
}

const StubTransport = struct {
    expected_url: []const u8 = "https://hs.example.org/_matrix/client/v3/login",
    result: union(enum) {
        ok: struct { status: u16, body: []const u8 },
        err: HttpClient.Error,
    },
    observed_redirects: ?HttpClient.RedirectPolicy = null,
    observed_headers_len: ?usize = null,
    observed_timeout: ?std.Io.Timeout = null,
    observed_retry: ?HttpClient.RetryPolicy = null,
    observed_max_bytes: ?usize = null,

    fn get(
        self: *@This(),
        allocator: std.mem.Allocator,
        url: []const u8,
        options: HttpClient.GetOptions,
    ) HttpClient.Error!HttpClient.Response {
        self.observed_redirects = options.redirects;
        self.observed_headers_len = options.headers.len;
        self.observed_timeout = options.timeout;
        self.observed_retry = options.retry;
        self.observed_max_bytes = options.max_body_bytes;
        if (!std.mem.eql(u8, self.expected_url, url)) return error.InvalidUrl;
        return switch (self.result) {
            .err => |e| e,
            .ok => |ok| blk: {
                if (ok.body.len > options.max_body_bytes) return error.ResponseTooLarge;
                break :blk .{
                    .status = ok.status,
                    .body = try allocator.dupe(u8, ok.body),
                };
            },
        };
    }
};

test "getLoginFlows forwards normalized path, no redirects, no headers, deadline, size and retry" {
    var stub: StubTransport = .{
        .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/login",
        .result = .{ .ok = .{ .status = 200, .body = "{\"flows\":[{\"type\":\"m.login.password\"}]}" } },
    };
    const deadline = std.Io.Timeout.toDeadline(.{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }, std.testing.io);
    const retry: HttpClient.RetryPolicy = .{ .max_retries = 2, .initial_delay_ms = 50, .max_delay_ms = 200 };

    var outcome = try getLoginFlowsWith(&stub, std.testing.allocator, "HTTPS://Matrix.Example.Org:8448/Sub/Path/", .{
        .max_body_bytes = 4096,
        .timeout = deadline,
        .retry = retry,
    });
    defer outcome.deinit(std.testing.allocator);

    try std.testing.expect(outcome == .flows);
    try std.testing.expect(outcome.flows.supportsPassword());
    try std.testing.expectEqual(HttpClient.RedirectPolicy.none, stub.observed_redirects.?);
    try std.testing.expectEqual(@as(usize, 0), stub.observed_headers_len.?);
    try std.testing.expectEqual(@as(usize, 4096), stub.observed_max_bytes.?);
    try std.testing.expect(std.meta.eql(deadline, stub.observed_timeout.?));
    try std.testing.expectEqual(retry, stub.observed_retry.?);
}

test "getLoginFlows classifies transport, cancellation, concurrency and non-200 status outcomes" {
    const transport_cases = [_]struct { err: HttpClient.Error, expected: TransportFailure }{
        .{ .err = error.ConnectionFailed, .expected = .connection_failed },
        .{ .err = error.TlsFailed, .expected = .tls_failed },
        .{ .err = error.InvalidResponse, .expected = .invalid_response },
        .{ .err = error.TruncatedResponse, .expected = .truncated_response },
        .{ .err = error.UnsupportedContentEncoding, .expected = .unsupported_content_encoding },
        .{ .err = error.Timeout, .expected = .timeout },
    };
    for (transport_cases) |c| {
        var stub: StubTransport = .{ .result = .{ .err = c.err } };
        var outcome = try getLoginFlowsWith(&stub, std.testing.allocator, "https://hs.example.org", .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .transport);
        try std.testing.expectEqual(c.expected, outcome.failed.transport);
    }

    {
        var stub: StubTransport = .{ .result = .{ .err = error.Canceled } };
        try std.testing.expectError(error.Canceled, getLoginFlowsWith(&stub, std.testing.allocator, "https://hs.example.org", .{}));
    }
    {
        var stub: StubTransport = .{ .result = .{ .err = error.ConcurrencyUnavailable } };
        try std.testing.expectError(error.ConcurrencyUnavailable, getLoginFlowsWith(&stub, std.testing.allocator, "https://hs.example.org", .{}));
    }
    {
        var stub: StubTransport = .{ .result = .{ .err = error.ResponseTooLarge } };
        var outcome = try getLoginFlowsWith(&stub, std.testing.allocator, "https://hs.example.org", .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
    }
    // 3xx with Matrix-like JSON body stays http_status (not matrix_error)
    {
        var stub: StubTransport = .{
            .result = .{ .ok = .{ .status = 302, .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"moved\"}" } },
        };
        var outcome = try getLoginFlowsWith(&stub, std.testing.allocator, "https://hs.example.org", .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 302), outcome.failed.http_status);
    }
    // 204 No Content is non-200 http_status
    {
        var stub: StubTransport = .{
            .result = .{ .ok = .{ .status = 204, .body = "" } },
        };
        var outcome = try getLoginFlowsWith(&stub, std.testing.allocator, "https://hs.example.org", .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 204), outcome.failed.http_status);
    }
}

test "getLoginFlows cleans up after every allocation failure with deterministic transport" {
    const rich_flows_body =
        \\{"flows":[
        \\  {"type":"m.login.password"},
        \\  {"type":"m.login.token","get_login_token":true},
        \\  {"type":"m.login.sso","oauth_aware_preferred":true,"identity_providers":[
        \\    {"id":"oidc-github","name":"GitHub","icon":"mxc://example.org/icon","brand":"github"},
        \\    {"id":"corp-saml","name":"Company SSO"}
        \\  ]},
        \\  {"type":"org.example.custom_login"}
        \\]}
    ;
    const rate_limit_body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":500}";

    const checkOom = struct {
        // Exercises every allocation failure point until completion while asserting zero leaks and
        // no swallowed OOMs. Avoids std.testing.checkAllAllocationFailures' strict pre-count check,
        // which can hit NondeterministicMemoryUsage on Zig 0.17.0 when ArenaAllocator slab counts
        // vary by 1 across DebugAllocator address layouts.
        fn run(comptime func: anytype) !void {
            var fail_index: usize = 0;
            while (true) : (fail_index += 1) {
                var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
                    .fail_index = fail_index,
                    .resize_fail_index = 0,
                });
                if (func(failing.allocator())) |_| {
                    if (failing.has_induced_failure) return error.SwallowedOutOfMemoryError;
                    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
                    try std.testing.expectEqual(failing.allocations, failing.deallocations);
                    try std.testing.expect(fail_index > 0);
                    return;
                } else |err| {
                    try std.testing.expectEqual(error.OutOfMemory, err);
                    try std.testing.expect(failing.has_induced_failure);
                    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
                    try std.testing.expectEqual(failing.allocations, failing.deallocations);
                }
            }
        }
    }.run;

    try checkOom(struct {
        fn call(failing: std.mem.Allocator) !void {
            var ok_stub: StubTransport = .{
                .result = .{ .ok = .{ .status = 200, .body = rich_flows_body } },
            };
            var ok_outcome = try getLoginFlowsWith(&ok_stub, failing, "https://hs.example.org", .{});
            defer ok_outcome.deinit(failing);
            try std.testing.expect(ok_outcome == .flows);
            try std.testing.expectEqual(@as(usize, 4), ok_outcome.flows.flows.len);
        }
    }.call);

    try checkOom(struct {
        fn call(failing: std.mem.Allocator) !void {
            var err_stub: StubTransport = .{
                .result = .{ .ok = .{ .status = 429, .body = rate_limit_body } },
            };
            var err_outcome = try getLoginFlowsWith(&err_stub, failing, "https://hs.example.org", .{});
            defer err_outcome.deinit(failing);
            try std.testing.expect(err_outcome == .failed and err_outcome.failed == .matrix_error);
        }
    }.call);
}
