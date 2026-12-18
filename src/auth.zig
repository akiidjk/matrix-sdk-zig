const std = @import("std");
const auth = @This();
const discovery = @import("discovery.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const transport_error = @import("transport_error.zig");
const uia = @import("uia.zig");
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");
const DeviceId = @import("identifiers.zig").DeviceId;

pub const default_max_login_flows_bytes: usize = 64 * 1024;
pub const default_max_login_response_bytes: usize = 64 * 1024;
pub const default_max_whoami_bytes: usize = 64 * 1024;
pub const default_max_logout_bytes: usize = 64 * 1024;
pub const default_max_refresh_bytes: usize = 64 * 1024;
pub const default_max_register_bytes: usize = 64 * 1024;
const login_path = "/_matrix/client/v3/login";
const sso_redirect_path = "/_matrix/client/v3/login/sso/redirect";
const whoami_path = "/_matrix/client/v3/account/whoami";
const logout_path = "/_matrix/client/v3/logout";
const logout_all_path = "/_matrix/client/v3/logout/all";
const refresh_path = "/_matrix/client/v3/refresh";
const register_path = "/_matrix/client/v3/register";
const register_available_path = "/_matrix/client/v3/register/available";
const bearer_prefix = "Bearer ";
const statusFailure = transport_error.statusFailure;
const isUnrecognized = transport_error.isUnrecognized;
const ZeroingAllocator = @import("secret.zig").ZeroingAllocator;
const freeSecret = @import("secret.zig").freeSecret;
const isValidToken = @import("secret.zig").isValidToken;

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

pub const MatrixHttpError = transport_error.MatrixHttpError;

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
        return self == .failed and self.failed == .matrix_error and isUnrecognized(self.failed.matrix_error);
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
    return endpointUrl(allocator, raw_base_url, policy, login_path);
}

fn endpointUrl(
    allocator: std.mem.Allocator,
    raw_base_url: []const u8,
    policy: SchemePolicy,
    path: []const u8,
) discovery.BaseUrlError![]u8 {
    const normalized = try discovery.validateBaseUrl(allocator, raw_base_url, policy);
    defer allocator.free(normalized);

    const out = try allocator.alloc(u8, normalized.len + path.len);
    @memcpy(out[0..normalized.len], normalized);
    @memcpy(out[normalized.len..], path);
    return out;
}

pub const SsoRedirectUrlError = error{ InvalidBaseUrl, InsecureBaseUrl, InvalidRedirectUrl, InvalidIdpId, OutOfMemory };

/// Builds the legacy SSO URL `<base_url>/_matrix/client/v3/login/sso/redirect{/idp_id}?redirectUrl=...`
/// to open in a user agent. The homeserver sends the user back to `redirect_url` with a `loginToken`
/// parameter: read it with `extractSsoLoginTokenAlloc` and submit it with `login` and `.token`.
/// `redirect_url` may be `https`, loopback `http` or an app scheme such as `zatrix:/sso`.
/// Caller owns the returned slice.
pub fn ssoRedirectUrl(
    allocator: std.mem.Allocator,
    raw_base_url: []const u8,
    policy: SchemePolicy,
    redirect_url: []const u8,
    idp_id: ?[]const u8,
) SsoRedirectUrlError![]u8 {
    const base_url = try discovery.validateBaseUrl(allocator, raw_base_url, policy);
    defer allocator.free(base_url);
    if (!uri.isSafeRedirect(redirect_url)) return error.InvalidRedirectUrl;
    if (idp_id) |id| {
        // `.` and `..` would be collapsed as path segments by the user agent, even when encoded.
        if (!isValidText(id) or std.mem.findAny(u8, id, "\r\n") != null or
            std.mem.eql(u8, id, ".") or std.mem.eql(u8, id, "..")) return error.InvalidIdpId;
    }

    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeSsoUrl(&out.writer, base_url, redirect_url, idp_id) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeSsoUrl(w: *std.Io.Writer, base_url: []const u8, redirect_url: []const u8, idp_id: ?[]const u8) std.Io.Writer.Error!void {
    try w.writeAll(base_url);
    try w.writeAll(sso_redirect_path);
    if (idp_id) |id| {
        try w.writeByte('/');
        try uri.encode(w, id);
    }
    try w.writeAll("?redirectUrl=");
    try uri.encode(w, redirect_url);
}

pub const ExtractSsoTokenError = error{ InvalidCallbackUrl, MissingLoginToken, DuplicateLoginToken, InvalidLoginToken, OutOfMemory };

/// Returns the percent-decoded `loginToken` query parameter of the SSO callback URL.
/// The token is a one-time credential: the caller owns the slice and should wipe it with
/// `std.crypto.secureZero` before freeing it.
pub fn extractSsoLoginTokenAlloc(allocator: std.mem.Allocator, callback_url: []const u8) ExtractSsoTokenError![]u8 {
    if (!uri.isAbsolute(callback_url)) return error.InvalidCallbackUrl;
    const encoded = uri.queryParam(uri.query(callback_url), "loginToken") catch return error.DuplicateLoginToken;
    return uri.decodeAlloc(allocator, encoded orelse return error.MissingLoginToken, false) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidEncoding => error.InvalidLoginToken,
    };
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

    if (response.status != 200) return .{ .failed = try statusFailure(ErrorReason, allocator, response) };

    const flows = parseLoginFlows(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidLoginFlows => return .{ .failed = .invalid_login_flows },
    };
    return .{ .flows = flows };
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

pub const UserIdentifier = union(enum) {
    /// `m.id.user`: a full Matrix user ID or a localpart.
    user: []const u8,
    /// `m.id.thirdparty`: a canonicalised third-party identifier.
    thirdparty: struct { medium: []const u8, address: []const u8 },
    /// `m.id.phone`: an ISO 3166-1 alpha-2 country code and a phone number.
    phone: struct { country: []const u8, phone: []const u8 },

    pub fn identifierType(self: UserIdentifier) []const u8 {
        return switch (self) {
            .user => "m.id.user",
            .thirdparty => "m.id.thirdparty",
            .phone => "m.id.phone",
        };
    }

    fn isValid(self: UserIdentifier) bool {
        return switch (self) {
            .user => |user| isValidText(user),
            .thirdparty => |id| isValidText(id.medium) and isValidText(id.address),
            .phone => |id| isValidText(id.country) and isValidText(id.phone),
        };
    }

    fn writeJson(self: UserIdentifier, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        try w.objectField("type");
        try w.write(self.identifierType());
        switch (self) {
            .user => |user| {
                try w.objectField("user");
                try w.write(user);
            },
            .thirdparty => |id| {
                try w.objectField("medium");
                try w.write(id.medium);
                try w.objectField("address");
                try w.write(id.address);
            },
            .phone => |id| {
                try w.objectField("country");
                try w.write(id.country);
                try w.objectField("phone");
                try w.write(id.phone);
            },
        }
        try w.endObject();
    }
};

/// Secrets are borrowed. Every field must be nonempty UTF-8 without NUL.
/// Matrix v1.19 places no further restriction on passwords, so other control
/// characters are allowed and JSON-escaped.
pub const LoginCredentials = union(enum) {
    password: struct { identifier: UserIdentifier, password: []const u8 },
    token: struct { token: []const u8 },

    pub fn loginType(self: LoginCredentials) []const u8 {
        return switch (self) {
            .password => "m.login.password",
            .token => "m.login.token",
        };
    }

    /// Prints the login type and identifier type only. `{any}` bypasses this and prints secrets.
    pub fn format(self: LoginCredentials, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .password => |p| try w.print("m.login.password(identifier={s}, password=[REDACTED])", .{p.identifier.identifierType()}),
            .token => try w.writeAll("m.login.token(token=[REDACTED])"),
        }
    }

    fn isValid(self: LoginCredentials) bool {
        return switch (self) {
            .password => |p| p.identifier.isValid() and isValidText(p.password),
            .token => |t| isValidText(t.token),
        };
    }
};

pub const LoginRequest = struct {
    credentials: LoginCredentials,
    /// Must pass `DeviceId.parse` when set.
    device_id: ?[]const u8 = null,
    initial_device_display_name: ?[]const u8 = null,
    /// Sends `"refresh_token": true` only when set.
    refresh_token: bool = false,

    /// Never prints secrets or the display name. `{any}` bypasses this and prints secrets.
    pub fn format(self: LoginRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("LoginRequest{{ credentials={f}, device_id={?s}, refresh_token={} }}", .{
            self.credentials,
            self.device_id,
            self.refresh_token,
        });
    }

    fn isValid(self: LoginRequest) bool {
        if (!self.credentials.isValid()) return false;
        if (self.device_id) |id| _ = DeviceId.parse(id) catch return false;
        if (self.initial_device_display_name) |name| if (!isValidText(name)) return false;
        return true;
    }

    fn writeJson(self: LoginRequest, writer: *std.Io.Writer) std.json.Stringify.Error!void {
        var w: std.json.Stringify = .{ .writer = writer };
        try w.beginObject();
        try w.objectField("type");
        try w.write(self.credentials.loginType());
        switch (self.credentials) {
            .password => |p| {
                try w.objectField("identifier");
                try p.identifier.writeJson(&w);
                try w.objectField("password");
                try w.write(p.password);
            },
            .token => |t| {
                try w.objectField("token");
                try w.write(t.token);
            },
        }
        if (self.device_id) |id| {
            try w.objectField("device_id");
            try w.write(id);
        }
        if (self.initial_device_display_name) |name| {
            try w.objectField("initial_device_display_name");
            try w.write(name);
        }
        if (self.refresh_token) {
            try w.objectField("refresh_token");
            try w.write(true);
        }
        try w.endObject();
    }
};

/// Sizes the buffer first so no reallocation leaves unzeroed secret copies behind.
/// Free with `freeSecret`.
fn serializeExact(allocator: std.mem.Allocator, request: anytype) std.mem.Allocator.Error![]u8 {
    var counter: std.Io.Writer.Discarding = .init(&.{});
    request.writeJson(&counter.writer) catch unreachable;
    const out = try allocator.alloc(u8, @intCast(counter.fullCount()));
    var fixed: std.Io.Writer = .fixed(out);
    request.writeJson(&fixed) catch unreachable;
    std.debug.assert(fixed.end == out.len);
    return out;
}

/// Caller-owned result of a successful login. Release with `deinit`, which zeroes the tokens.
pub const LoginSession = struct {
    /// Validated with `UserId.parseHistorical` so accounts with historical localparts can log in.
    user_id: []u8,
    /// Nonempty visible ASCII (0x21..0x7e), safe to send in an `Authorization: Bearer` header.
    access_token: []u8,
    /// Validated with `DeviceId.parse`.
    device_id: []u8,
    /// Same constraints as `access_token`.
    refresh_token: ?[]u8 = null,
    expires_in_ms: ?u64 = null,
    /// Untrusted, unvalidated `well_known.m.homeserver.base_url`. Validate it with `discovery`
    /// before use. A malformed `well_known` object is ignored and leaves this null.
    well_known_base_url: ?[]u8 = null,

    pub fn deinit(self: *LoginSession, allocator: std.mem.Allocator) void {
        allocator.free(self.user_id);
        freeSecret(allocator, self.access_token);
        allocator.free(self.device_id);
        if (self.refresh_token) |token| freeSecret(allocator, token);
        if (self.well_known_base_url) |url| allocator.free(url);
        self.* = undefined;
    }

    /// Borrows `user_id` until `deinit`.
    pub fn userId(self: LoginSession) UserId {
        return UserId.parseHistorical(self.user_id) catch unreachable;
    }

    /// Never prints tokens. `{any}` bypasses this and prints secrets.
    pub fn format(self: LoginSession, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("LoginSession{{ user_id={s}, device_id={s}, access_token=[REDACTED], refresh_token={s}, expires_in_ms={?d} }}", .{
            self.user_id,
            self.device_id,
            if (self.refresh_token != null) "[REDACTED]" else "null",
            self.expires_in_ms,
        });
    }
};

pub const LoginFailure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The request failed local validation; nothing was sent.
    invalid_request,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: u16,
    response_too_large,
    /// HTTP 200 response that was empty, invalid JSON, or failed login response schema checks.
    invalid_login_response,
    transport: TransportFailure,

    pub fn deinit(self: *LoginFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const LoginOutcome = union(enum) {
    authenticated: LoginSession,
    failed: LoginFailure,

    pub fn deinit(self: *LoginOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .authenticated => |*session| session.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    /// Returns true for HTTP 404 with errcode `M_UNRECOGNIZED`, leaving `.failed.matrix_error` intact.
    pub fn legacyAuthUnsupported(self: LoginOutcome) bool {
        return self == .failed and self.failed == .matrix_error and isUnrecognized(self.failed.matrix_error);
    }
};

pub const LoginOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_login_response_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const ParseLoginResponseError = error{ InvalidLoginResponse, ResponseTooLarge, OutOfMemory };
pub const LoginError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

const RawLoginResponse = struct {
    user_id: json.String,
    access_token: json.String,
    device_id: json.String,
    refresh_token: JsonStringField = .absent,
    expires_in_ms: JsonUnsignedField = .absent,
    well_known: JsonObjectField(struct {
        @"m.homeserver": JsonObjectField(struct { base_url: JsonStringField = .absent }) = .absent,
    }) = .absent,
};

const JsonUnsignedField = union(enum) {
    absent,
    valid: u64,
    invalid,

    pub fn jsonParse(
        allocator: std.mem.Allocator,
        source: anytype,
        options: std.json.ParseOptions,
    ) std.json.ParseError(@TypeOf(source.*))!JsonUnsignedField {
        if (try source.peekNextTokenType() != .number) {
            try source.skipValue();
            return .invalid;
        }
        const text = switch (try source.nextAllocMax(allocator, .alloc_if_needed, options.max_value_len.?)) {
            inline .number, .allocated_number => |bytes| bytes,
            else => unreachable,
        };
        // Rejects signs, fractions and exponents, which JSON numbers allow but Matrix integers here do not.
        return .{ .valid = std.fmt.parseUnsigned(u64, text, 10) catch return .invalid };
    }
};

fn JsonObjectField(comptime T: type) type {
    return union(enum) {
        absent,
        valid: T,
        invalid,

        pub fn jsonParse(
            allocator: std.mem.Allocator,
            source: anytype,
            options: std.json.ParseOptions,
        ) std.json.ParseError(@TypeOf(source.*))!@This() {
            if (try source.peekNextTokenType() != .object_begin) {
                try source.skipValue();
                return .invalid;
            }
            return .{ .valid = try std.json.innerParse(T, allocator, source, options) };
        }
    };
}

/// Parses a `POST /_matrix/client/v3/login` 200 response body into a caller-owned `LoginSession`.
/// Ignores unknown fields and rejects malformed shapes, duplicate keys, deep nesting and oversized input.
/// Zeroes intermediate parser buffers that hold tokens; the caller still owns and must zero `body`.
pub fn parseLoginResponse(
    allocator: std.mem.Allocator,
    body: []const u8,
    max_bytes: usize,
) ParseLoginResponseError!LoginSession {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidLoginResponse;

    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const doc = json.parse(RawLoginResponse, zeroing.allocator(), body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidLoginResponse,
    };
    defer doc.deinit();
    const raw = doc.value;

    _ = UserId.parseHistorical(raw.user_id.bytes) catch return error.InvalidLoginResponse;
    _ = DeviceId.parse(raw.device_id.bytes) catch return error.InvalidLoginResponse;
    if (!isValidToken(raw.access_token.bytes)) return error.InvalidLoginResponse;
    const raw_refresh: ?[]const u8 = switch (raw.refresh_token) {
        .absent => null,
        .valid => |token| if (isValidToken(token)) token else return error.InvalidLoginResponse,
        .invalid => return error.InvalidLoginResponse,
    };
    const expires_in_ms: ?u64 = switch (raw.expires_in_ms) {
        .absent => null,
        .valid => |ms| ms,
        .invalid => return error.InvalidLoginResponse,
    };
    const raw_base_url: ?[]const u8 = switch (raw.well_known) {
        .valid => |wk| switch (wk.@"m.homeserver") {
            .valid => |hs| switch (hs.base_url) {
                .valid => |url| if (isValidText(url)) url else null,
                else => null,
            },
            else => null,
        },
        else => null,
    };

    const user_id = try allocator.dupe(u8, raw.user_id.bytes);
    errdefer allocator.free(user_id);
    const access_token = try allocator.dupe(u8, raw.access_token.bytes);
    errdefer freeSecret(allocator, access_token);
    const device_id = try allocator.dupe(u8, raw.device_id.bytes);
    errdefer allocator.free(device_id);
    const refresh_token = if (raw_refresh) |token| try allocator.dupe(u8, token) else null;
    errdefer if (refresh_token) |token| freeSecret(allocator, token);
    const well_known_base_url = if (raw_base_url) |url| try allocator.dupe(u8, url) else null;

    return .{
        .user_id = user_id,
        .access_token = access_token,
        .device_id = device_id,
        .refresh_token = refresh_token,
        .expires_in_ms = expires_in_ms,
        .well_known_base_url = well_known_base_url,
    };
}

/// Submits unauthenticated `POST <base_url>/_matrix/client/v3/login` with `m.login.password` or `m.login.token`.
/// Validates the URL and request before network I/O. Defaults to HTTPS-only; pass
/// `.scheme_policy = .allow_loopback_http` for local loopback servers. Never retries and never follows redirects.
/// Zeroes the serialized request and the response body before freeing them.
/// Caller owns the returned `LoginOutcome` and must call `deinit`.
pub fn login(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    request: LoginRequest,
    options: LoginOptions,
) LoginError!LoginOutcome {
    return loginWith(client, allocator, base_url, request, options);
}

fn loginWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    request: LoginRequest,
    options: LoginOptions,
) LoginError!LoginOutcome {
    const target_url = loginUrl(allocator, base_url, options.scheme_policy) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target_url);
    if (!request.isValid()) return .{ .failed = .invalid_request };

    const body = try serializeExact(allocator, request);
    defer freeSecret(allocator, body);

    var response_zeroing: ZeroingAllocator = .{ .child = allocator };
    var response = transport.post(response_zeroing.allocator(), target_url, body, .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    defer response.deinit(response_zeroing.allocator());

    if (response.status != 200) return .{ .failed = try statusFailure(LoginFailure, allocator, response) };

    const session = parseLoginResponse(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidLoginResponse => return .{ .failed = .invalid_login_response },
    };
    return .{ .authenticated = session };
}

/// Caller-owned identity returned by `GET /_matrix/client/v3/account/whoami`.
pub const Whoami = struct {
    /// Validated with `UserId.parseHistorical`.
    user_id: []u8,
    /// Validated with `DeviceId.parse` when present (may be omitted for application service or legacy tokens).
    device_id: ?[]u8 = null,
    is_guest: bool = false,

    pub fn deinit(self: *Whoami, allocator: std.mem.Allocator) void {
        allocator.free(self.user_id);
        if (self.device_id) |id| allocator.free(id);
        self.* = undefined;
    }

    /// Borrows `user_id` until `deinit`.
    pub fn userId(self: Whoami) UserId {
        return UserId.parseHistorical(self.user_id) catch unreachable;
    }
};

pub const WhoamiFailure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The access token failed local validation; nothing was sent.
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: u16,
    response_too_large,
    /// HTTP 200 response that was empty, invalid JSON, or failed whoami response schema checks.
    invalid_whoami_response,
    transport: TransportFailure,

    pub fn deinit(self: *WhoamiFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const WhoamiOutcome = union(enum) {
    authenticated: Whoami,
    failed: WhoamiFailure,

    pub fn deinit(self: *WhoamiOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .authenticated => |*info| info.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const WhoamiOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_whoami_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const ParseWhoamiResponseError = error{ InvalidWhoamiResponse, ResponseTooLarge, OutOfMemory };
pub const WhoamiError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

const RawWhoamiResponse = struct {
    user_id: json.String,
    device_id: JsonStringField = .absent,
    is_guest: JsonBoolField = .absent,
};

/// Parses a `GET /_matrix/client/v3/account/whoami` 200 response body into caller-owned `Whoami`.
/// Ignores unknown fields and rejects malformed shapes, duplicate keys, deep nesting and oversized input.
pub fn parseWhoamiResponse(
    allocator: std.mem.Allocator,
    body: []const u8,
    max_bytes: usize,
) ParseWhoamiResponseError!Whoami {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidWhoamiResponse;

    const doc = json.parse(RawWhoamiResponse, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidWhoamiResponse,
    };
    defer doc.deinit();
    const raw = doc.value;

    _ = UserId.parseHistorical(raw.user_id.bytes) catch return error.InvalidWhoamiResponse;
    const raw_device_id: ?[]const u8 = switch (raw.device_id) {
        .absent => null,
        .valid => |id| blk: {
            _ = DeviceId.parse(id) catch return error.InvalidWhoamiResponse;
            break :blk id;
        },
        .invalid => return error.InvalidWhoamiResponse,
    };
    const is_guest: bool = switch (raw.is_guest) {
        .absent => false,
        .valid => |flag| flag,
        .invalid => return error.InvalidWhoamiResponse,
    };

    const user_id = try allocator.dupe(u8, raw.user_id.bytes);
    errdefer allocator.free(user_id);
    const device_id = if (raw_device_id) |id| try allocator.dupe(u8, id) else null;

    return .{
        .user_id = user_id,
        .device_id = device_id,
        .is_guest = is_guest,
    };
}

/// Queries authenticated `GET <base_url>/_matrix/client/v3/account/whoami` using `Authorization: Bearer <access_token>`.
/// Validates the URL and access token before network I/O. Defaults to HTTPS-only; pass
/// `.scheme_policy = .allow_loopback_http` for local loopback servers. Never follows redirects.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned `WhoamiOutcome` and must call `deinit`.
pub fn whoami(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    access_token: []const u8,
    options: WhoamiOptions,
) WhoamiError!WhoamiOutcome {
    return whoamiWith(client, allocator, base_url, access_token, options);
}

fn whoamiWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    access_token: []const u8,
    options: WhoamiOptions,
) WhoamiError!WhoamiOutcome {
    const target_url = endpointUrl(allocator, base_url, options.scheme_policy, whoami_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target_url);
    if (!isValidToken(access_token)) return .{ .failed = .invalid_access_token };

    const auth_header = try formatBearerHeader(allocator, access_token);
    defer freeSecret(allocator, auth_header);

    var response = transport.get(allocator, target_url, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .redirects = .none,
        .retry = options.retry,
        .headers = &.{.{ .name = "authorization", .value = auth_header }},
        .credential_policy = credentialPolicy(options.scheme_policy),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    defer response.deinit(allocator);

    if (response.status != 200) return .{ .failed = try statusFailure(WhoamiFailure, allocator, response) };

    const info = parseWhoamiResponse(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidWhoamiResponse => return .{ .failed = .invalid_whoami_response },
    };
    return .{ .authenticated = info };
}

pub const LogoutFailure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The access token failed local validation; nothing was sent.
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: u16,
    response_too_large,
    /// HTTP 200 response that was empty, invalid JSON, or not a JSON object.
    invalid_logout_response,
    transport: TransportFailure,

    pub fn deinit(self: *LogoutFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const LogoutOutcome = union(enum) {
    logged_out,
    failed: LogoutFailure,

    pub fn deinit(self: *LogoutOutcome) void {
        switch (self.*) {
            .logged_out => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    /// Returns true for HTTP 404 with errcode `M_UNRECOGNIZED`, leaving `.failed.matrix_error` intact.
    pub fn legacyAuthUnsupported(self: LogoutOutcome) bool {
        return self == .failed and self.failed == .matrix_error and isUnrecognized(self.failed.matrix_error);
    }
};

pub const LogoutOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_logout_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const LogoutError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Invalidates the current access token via `POST <base_url>/_matrix/client/v3/logout`.
/// Validates the URL and access token before network I/O. Defaults to HTTPS-only; pass
/// `.scheme_policy = .allow_loopback_http` for local loopback servers. Never retries and never follows redirects.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned `LogoutOutcome` and must call `deinit`.
pub fn logout(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    access_token: []const u8,
    options: LogoutOptions,
) LogoutError!LogoutOutcome {
    return logoutWith(client, allocator, base_url, access_token, logout_path, options);
}

/// Invalidates all access tokens for the user via `POST <base_url>/_matrix/client/v3/logout/all`.
/// Validates the URL and access token before network I/O. Defaults to HTTPS-only; pass
/// `.scheme_policy = .allow_loopback_http` for local loopback servers. Never retries and never follows redirects.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned `LogoutOutcome` and must call `deinit`.
pub fn logoutAll(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    access_token: []const u8,
    options: LogoutOptions,
) LogoutError!LogoutOutcome {
    return logoutWith(client, allocator, base_url, access_token, logout_all_path, options);
}

fn logoutWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    access_token: []const u8,
    path: []const u8,
    options: LogoutOptions,
) LogoutError!LogoutOutcome {
    const target_url = endpointUrl(allocator, base_url, options.scheme_policy, path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target_url);
    if (!isValidToken(access_token)) return .{ .failed = .invalid_access_token };

    const auth_header = try formatBearerHeader(allocator, access_token);
    defer freeSecret(allocator, auth_header);

    var response = transport.post(allocator, target_url, "{}", .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = &.{.{ .name = "authorization", .value = auth_header }},
        .credential_policy = credentialPolicy(options.scheme_policy),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    defer response.deinit(allocator);

    if (response.status != 200) return .{ .failed = try statusFailure(LogoutFailure, allocator, response) };
    if (response.body.len > options.max_body_bytes) return .{ .failed = .response_too_large };
    if (response.body.len == 0) return .{ .failed = .invalid_logout_response };

    const doc = json.parse(struct {}, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_logout_response },
    };
    doc.deinit();
    return .logged_out;
}

/// Caller-owned rotated tokens returned by `POST /_matrix/client/v3/refresh`.
/// Release with `deinit`, which zeroes both tokens.
pub const RefreshTokens = struct {
    /// Nonempty visible ASCII (0x21..0x7e), safe to send in an `Authorization: Bearer` header.
    access_token: []u8,
    /// Rotated refresh token when returned by the server. When null, the previous refresh token remains usable.
    refresh_token: ?[]u8 = null,
    /// Access token lifetime in milliseconds. When null, the access token does not expire.
    expires_in_ms: ?u64 = null,

    pub fn deinit(self: *RefreshTokens, allocator: std.mem.Allocator) void {
        freeSecret(allocator, self.access_token);
        if (self.refresh_token) |token| freeSecret(allocator, token);
        self.* = undefined;
    }

    /// Never prints tokens. `{any}` bypasses this and prints secrets.
    pub fn format(self: RefreshTokens, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print(
            "RefreshTokens{{ access_token=[REDACTED], refresh_token={s}, expires_in_ms={?d} }}",
            .{ if (self.refresh_token != null) "[REDACTED]" else "null", self.expires_in_ms },
        );
    }
};

pub const RefreshFailure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The refresh token was absent on the session or failed local validation; nothing was sent.
    invalid_refresh_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: u16,
    response_too_large,
    /// HTTP 200 response that was empty, invalid JSON, or failed refresh response schema checks.
    invalid_refresh_response,
    transport: TransportFailure,

    pub fn deinit(self: *RefreshFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const RefreshOutcome = union(enum) {
    refreshed: RefreshTokens,
    failed: RefreshFailure,

    pub fn deinit(self: *RefreshOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .refreshed => |*tokens| tokens.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    /// Returns true for HTTP 404 with errcode `M_UNRECOGNIZED`, leaving `.failed.matrix_error` intact.
    pub fn legacyAuthUnsupported(self: RefreshOutcome) bool {
        return self == .failed and self.failed == .matrix_error and isUnrecognized(self.failed.matrix_error);
    }
};

pub const RefreshOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_refresh_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const ParseRefreshResponseError = error{ InvalidRefreshResponse, ResponseTooLarge, OutOfMemory };
pub const RefreshError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

const RawRefreshResponse = struct {
    access_token: json.String,
    refresh_token: JsonStringField = .absent,
    expires_in_ms: JsonUnsignedField = .absent,
};

/// Parses a `POST /_matrix/client/v3/refresh` 200 response body into caller-owned `RefreshTokens`.
/// Ignores unknown fields and rejects malformed shapes, duplicate keys, deep nesting and oversized input.
/// Zeroes intermediate parser buffers that hold tokens; the caller still owns and must zero `body`.
pub fn parseRefreshResponse(
    allocator: std.mem.Allocator,
    body: []const u8,
    max_bytes: usize,
) ParseRefreshResponseError!RefreshTokens {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidRefreshResponse;

    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const doc = json.parse(RawRefreshResponse, zeroing.allocator(), body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRefreshResponse,
    };
    defer doc.deinit();
    const raw = doc.value;

    if (!isValidToken(raw.access_token.bytes)) return error.InvalidRefreshResponse;
    const raw_refresh: ?[]const u8 = switch (raw.refresh_token) {
        .absent => null,
        .valid => |token| if (isValidToken(token)) token else return error.InvalidRefreshResponse,
        .invalid => return error.InvalidRefreshResponse,
    };
    const expires_in_ms: ?u64 = switch (raw.expires_in_ms) {
        .absent => null,
        .valid => |ms| ms,
        .invalid => return error.InvalidRefreshResponse,
    };

    const access_token = try allocator.dupe(u8, raw.access_token.bytes);
    errdefer freeSecret(allocator, access_token);
    const refresh_token = if (raw_refresh) |token| try allocator.dupe(u8, token) else null;

    return .{
        .access_token = access_token,
        .refresh_token = refresh_token,
        .expires_in_ms = expires_in_ms,
    };
}

/// Refreshes an access token via unauthenticated `POST <base_url>/_matrix/client/v3/refresh`.
/// Validates the URL and refresh token before network I/O. Defaults to HTTPS-only; pass
/// `.scheme_policy = .allow_loopback_http` for local loopback servers. Never retries and never follows redirects.
/// Zeroes the serialized request and the response body before freeing them.
/// Caller owns the returned `RefreshOutcome` and must call `deinit`.
pub fn refresh(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    refresh_token: []const u8,
    options: RefreshOptions,
) RefreshError!RefreshOutcome {
    return refreshWith(client, allocator, base_url, refresh_token, options);
}

fn writeRefreshRequestJson(refresh_token: []const u8, writer: *std.Io.Writer) std.json.Stringify.Error!void {
    var w: std.json.Stringify = .{ .writer = writer };
    try w.beginObject();
    try w.objectField("refresh_token");
    try w.write(refresh_token);
    try w.endObject();
}

/// Sizes the buffer first so no reallocation leaves unzeroed secret copies behind.
/// Free with `freeSecret`.
fn serializeRefreshRequest(allocator: std.mem.Allocator, refresh_token: []const u8) std.mem.Allocator.Error![]u8 {
    var counter: std.Io.Writer.Discarding = .init(&.{});
    writeRefreshRequestJson(refresh_token, &counter.writer) catch unreachable;
    const out = try allocator.alloc(u8, @intCast(counter.fullCount()));
    var fixed: std.Io.Writer = .fixed(out);
    writeRefreshRequestJson(refresh_token, &fixed) catch unreachable;
    std.debug.assert(fixed.end == out.len);
    return out;
}

fn refreshWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    refresh_token: []const u8,
    options: RefreshOptions,
) RefreshError!RefreshOutcome {
    const target_url = endpointUrl(allocator, base_url, options.scheme_policy, refresh_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target_url);
    if (!isValidToken(refresh_token)) return .{ .failed = .invalid_refresh_token };

    const body = try serializeRefreshRequest(allocator, refresh_token);
    defer freeSecret(allocator, body);

    var response_zeroing: ZeroingAllocator = .{ .child = allocator };
    var response = transport.post(response_zeroing.allocator(), target_url, body, .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    defer response.deinit(response_zeroing.allocator());

    if (response.status != 200) return .{ .failed = try statusFailure(RefreshFailure, allocator, response) };

    const tokens = parseRefreshResponse(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidRefreshResponse => return .{ .failed = .invalid_refresh_response },
    };
    return .{ .refreshed = tokens };
}

/// Whether `GET /_matrix/client/v3/register/available` found the username unused, or why it did not say.
pub const AvailabilityFailure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The username failed local validation; nothing was sent.
    invalid_username,
    /// Includes `400 M_USER_IN_USE`, `M_INVALID_USERNAME` and `M_EXCLUSIVE`.
    matrix_error: MatrixHttpError,
    http_status: u16,
    response_too_large,
    invalid_response,
    transport: TransportFailure,

    pub fn deinit(self: *AvailabilityFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const AvailabilityOutcome = union(enum) {
    available: bool,
    failed: AvailabilityFailure,

    pub fn deinit(self: *AvailabilityOutcome) void {
        switch (self.*) {
            .available => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    pub fn legacyAuthUnsupported(self: AvailabilityOutcome) bool {
        return self == .failed and self.failed == .matrix_error and isUnrecognized(self.failed.matrix_error);
    }
};

pub const AvailabilityOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_register_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const AvailabilityError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Queries unauthenticated `GET <base_url>/_matrix/client/v3/register/available?username=...`.
/// Validates the URL and username before network I/O and never follows redirects.
/// Caller owns the returned outcome and must call `deinit`.
pub fn checkUsernameAvailable(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    username: []const u8,
    options: AvailabilityOptions,
) AvailabilityError!AvailabilityOutcome {
    return checkUsernameAvailableWith(client, allocator, base_url, username, options);
}

fn checkUsernameAvailableWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    username: []const u8,
    options: AvailabilityOptions,
) AvailabilityError!AvailabilityOutcome {
    const endpoint = endpointUrl(allocator, base_url, options.scheme_policy, register_available_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(endpoint);
    if (!isValidUsername(username)) return .{ .failed = .invalid_username };

    var target_url: std.Io.Writer.Allocating = .init(allocator);
    defer target_url.deinit();
    writeAvailableUrl(&target_url.writer, endpoint, username) catch return error.OutOfMemory;

    var response = transport.get(allocator, target_url.written(), .{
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

    if (response.status != 200) return .{ .failed = try statusFailure(AvailabilityFailure, allocator, response) };

    const doc = json.parse(struct { available: bool }, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    return .{ .available = doc.value.available };
}

fn writeAvailableUrl(w: *std.Io.Writer, endpoint: []const u8, username: []const u8) std.Io.Writer.Error!void {
    try w.writeAll(endpoint);
    try w.writeAll("?username=");
    try uri.encode(w, username);
}

pub const RegisterKind = enum { user, guest };

/// Slices and secrets are borrowed. With no fields set, the server answers with a UIA challenge
/// (or registers directly if it needs none).
pub const RegisterRequest = struct {
    kind: RegisterKind = .user,
    /// Nonempty UTF-8 without NUL, CR or LF when set.
    username: ?[]const u8 = null,
    /// Nonempty UTF-8 without NUL when set.
    password: ?[]const u8 = null,
    /// Must pass `DeviceId.parse` when set.
    device_id: ?[]const u8 = null,
    initial_device_display_name: ?[]const u8 = null,
    /// Asks the server to create the account without logging in: success is `.registered`.
    inhibit_login: bool = false,
    refresh_token: bool = false,
    auth: ?uia.UiaAuth = null,

    /// Never prints the username, password, display name or auth secrets.
    /// `{any}` bypasses this and prints secrets.
    pub fn format(self: RegisterRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("RegisterRequest{{ kind={t}, password={s}, device_id={?s}, inhibit_login={}, refresh_token={}, auth=", .{
            self.kind,
            if (self.password != null) "[REDACTED]" else "null",
            self.device_id,
            self.inhibit_login,
            self.refresh_token,
        });
        if (self.auth) |auth_data| try auth_data.format(w) else try w.writeAll("null");
        try w.writeAll(" }");
    }

    fn isValid(self: RegisterRequest) bool {
        if (self.username) |name| if (!isValidUsername(name)) return false;
        if (self.password) |password| if (!isValidText(password)) return false;
        if (self.device_id) |id| _ = DeviceId.parse(id) catch return false;
        if (self.initial_device_display_name) |name| if (!isValidText(name)) return false;
        if (self.auth) |auth_data| if (!auth_data.isValid()) return false;
        return true;
    }

    fn writeJson(self: RegisterRequest, writer: *std.Io.Writer) std.json.Stringify.Error!void {
        var w: std.json.Stringify = .{ .writer = writer };
        try w.beginObject();
        if (self.username) |name| {
            try w.objectField("username");
            try w.write(name);
        }
        if (self.password) |password| {
            try w.objectField("password");
            try w.write(password);
        }
        if (self.device_id) |id| {
            try w.objectField("device_id");
            try w.write(id);
        }
        if (self.initial_device_display_name) |name| {
            try w.objectField("initial_device_display_name");
            try w.write(name);
        }
        if (self.inhibit_login) {
            try w.objectField("inhibit_login");
            try w.write(true);
        }
        if (self.refresh_token) {
            try w.objectField("refresh_token");
            try w.write(true);
        }
        if (self.auth) |auth_data| {
            try w.objectField("auth");
            try auth_data.writeJson(&w);
        }
        try w.endObject();
    }
};

fn isValidUsername(bytes: []const u8) bool {
    return isValidText(bytes) and std.mem.findAny(u8, bytes, "\r\n") == null;
}

/// Caller-owned account created with `inhibit_login`, so no session was issued.
pub const RegisteredUser = struct {
    /// Validated with `UserId.parseHistorical`.
    user_id: []u8,

    pub fn deinit(self: *RegisteredUser, allocator: std.mem.Allocator) void {
        allocator.free(self.user_id);
        self.* = undefined;
    }

    /// Borrows `user_id` until `deinit`.
    pub fn userId(self: RegisteredUser) UserId {
        return UserId.parseHistorical(self.user_id) catch unreachable;
    }
};

pub const RegisterFailure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The request failed local validation; nothing was sent.
    invalid_request,
    matrix_error: MatrixHttpError,
    http_status: u16,
    response_too_large,
    invalid_register_response,
    transport: TransportFailure,

    pub fn deinit(self: *RegisterFailure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const RegisterOutcome = union(enum) {
    authenticated: LoginSession,
    /// The request set `inhibit_login`.
    registered: RegisteredUser,
    /// Another UIA stage is needed: repeat the request with `auth` set. `auth.session` can borrow
    /// from this challenge, so keep this outcome alive until that call returns.
    uia_required: uia.UiaChallenge,
    failed: RegisterFailure,

    pub fn deinit(self: *RegisterOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .authenticated => |*session| session.deinit(allocator),
            .registered => |*user| user.deinit(allocator),
            .uia_required => |*challenge| challenge.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    /// Returns true for HTTP 404 with errcode `M_UNRECOGNIZED`, leaving `.failed.matrix_error` intact.
    pub fn legacyAuthUnsupported(self: RegisterOutcome) bool {
        return self == .failed and self.failed == .matrix_error and isUnrecognized(self.failed.matrix_error);
    }
};

pub const RegisterOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_body_bytes: usize = default_max_register_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const RegisterError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Submits unauthenticated `POST <base_url>/_matrix/client/v3/register` (`?kind=guest` for guests).
/// Validates the URL and request before network I/O. Never retries and never follows redirects.
/// HTTP 401 with a UIA challenge is `.uia_required`. Zeroes the serialized request and the response body.
/// Caller owns the returned `RegisterOutcome` and must call `deinit`.
pub fn register(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    request: RegisterRequest,
    options: RegisterOptions,
) RegisterError!RegisterOutcome {
    return registerWith(client, allocator, base_url, request, options);
}

fn registerWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    request: RegisterRequest,
    options: RegisterOptions,
) RegisterError!RegisterOutcome {
    const path = switch (request.kind) {
        .user => register_path,
        .guest => register_path ++ "?kind=guest",
    };
    const target_url = endpointUrl(allocator, base_url, options.scheme_policy, path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target_url);
    if (!request.isValid()) return .{ .failed = .invalid_request };

    const body = try serializeExact(allocator, request);
    defer freeSecret(allocator, body);

    var response_zeroing: ZeroingAllocator = .{ .child = allocator };
    var response = transport.post(response_zeroing.allocator(), target_url, body, .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = transport_error.map(err) } },
    };
    defer response.deinit(response_zeroing.allocator());

    if (response.status == 401) {
        if (uia.parseUiaChallenge(allocator, response.body, options.max_body_bytes)) |challenge| {
            return .{ .uia_required = challenge };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // An ordinary 401 error: classified below.
            error.InvalidUiaChallenge, error.ResponseTooLarge => {},
        }
    }
    if (response.status != 200) return .{ .failed = try statusFailure(RegisterFailure, allocator, response) };

    if (request.inhibit_login) {
        const user = parseRegisteredUser(allocator, response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRegisterResponse => return .{ .failed = .invalid_register_response },
        };
        return .{ .registered = user };
    }
    const session = parseLoginResponse(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidLoginResponse => return .{ .failed = .invalid_register_response },
    };
    return .{ .authenticated = session };
}

fn parseRegisteredUser(allocator: std.mem.Allocator, body: []const u8) error{ InvalidRegisterResponse, OutOfMemory }!RegisteredUser {
    // A server that ignores `inhibit_login` sends tokens: wipe the parser's copies.
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const doc = json.parse(struct { user_id: json.String }, zeroing.allocator(), body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRegisterResponse,
    };
    defer doc.deinit();
    const user_id = doc.value.user_id.bytes;
    _ = UserId.parseHistorical(user_id) catch return error.InvalidRegisterResponse;
    return .{ .user_id = try allocator.dupe(u8, user_id) };
}

pub const SessionInit = struct {
    base_url: []const u8,
    scheme_policy: SchemePolicy = .https_only,
    /// Must pass `UserId.parseHistorical`.
    user_id: []const u8,
    /// Must be nonempty visible ASCII (0x21..0x7e).
    access_token: []const u8,
    /// Must pass `DeviceId.parse` when set.
    device_id: ?[]const u8 = null,
    /// Must be nonempty visible ASCII (0x21..0x7e) when set.
    refresh_token: ?[]const u8 = null,
    expires_in_ms: ?u64 = null,
};

pub const SessionInitError = error{
    InvalidBaseUrl,
    InsecureBaseUrl,
    InvalidUserId,
    InvalidDeviceId,
    InvalidAccessToken,
    InvalidRefreshToken,
    OutOfMemory,
};

pub const SessionRequestOptions = struct {
    max_body_bytes: usize = default_max_whoami_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const SessionLogoutOptions = struct {
    max_body_bytes: usize = default_max_logout_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const SessionRefreshOptions = struct {
    max_body_bytes: usize = default_max_refresh_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const SessionRefreshOutcome = union(enum) {
    refreshed,
    failed: RefreshFailure,

    pub fn deinit(self: *SessionRefreshOutcome) void {
        switch (self.*) {
            .refreshed => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }

    /// Returns true for HTTP 404 with errcode `M_UNRECOGNIZED`, leaving `.failed.matrix_error` intact.
    pub fn legacyAuthUnsupported(self: SessionRefreshOutcome) bool {
        return self == .failed and self.failed == .matrix_error and isUnrecognized(self.failed.matrix_error);
    }
};

/// Caller-owned authenticated Matrix session bound to a normalized homeserver `base_url`.
/// Release with `deinit`, which zeroes `access_token` and `refresh_token`.
pub const Session = struct {
    /// Normalized homeserver base URL without a trailing slash.
    base_url: []u8,
    scheme_policy: SchemePolicy,
    /// Validated with `UserId.parseHistorical`.
    user_id: []u8,
    /// Nonempty visible ASCII (0x21..0x7e), safe to send in an `Authorization: Bearer` header.
    access_token: []u8,
    /// Validated with `DeviceId.parse` when present.
    device_id: ?[]u8 = null,
    /// Same constraints as `access_token`.
    refresh_token: ?[]u8 = null,
    expires_in_ms: ?u64 = null,

    /// Constructs a validated, caller-owned session from borrowed values (for example when
    /// restoring persisted credentials or an existing access token).
    pub fn init(allocator: std.mem.Allocator, config: SessionInit) SessionInitError!Session {
        _ = UserId.parseHistorical(config.user_id) catch return error.InvalidUserId;
        if (config.device_id) |id| _ = DeviceId.parse(id) catch return error.InvalidDeviceId;
        if (!isValidToken(config.access_token)) return error.InvalidAccessToken;
        if (config.refresh_token) |token| if (!isValidToken(token)) return error.InvalidRefreshToken;

        const base_url = discovery.validateBaseUrl(allocator, config.base_url, config.scheme_policy) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidBaseUrl => return error.InvalidBaseUrl,
            error.InsecureBaseUrl => return error.InsecureBaseUrl,
        };
        errdefer allocator.free(base_url);

        const user_id = try allocator.dupe(u8, config.user_id);
        errdefer allocator.free(user_id);
        const access_token = try allocator.dupe(u8, config.access_token);
        errdefer freeSecret(allocator, access_token);
        const device_id = if (config.device_id) |id| try allocator.dupe(u8, id) else null;
        errdefer if (device_id) |id| allocator.free(id);
        const refresh_token = if (config.refresh_token) |token| try allocator.dupe(u8, token) else null;

        return .{
            .base_url = base_url,
            .scheme_policy = config.scheme_policy,
            .user_id = user_id,
            .access_token = access_token,
            .device_id = device_id,
            .refresh_token = refresh_token,
            .expires_in_ms = config.expires_in_ms,
        };
    }

    /// Creates an independent `Session` from a `LoginSession` and homeserver base URL.
    /// The caller still owns `login_session` and should release it with `LoginSession.deinit`.
    pub fn fromLogin(
        allocator: std.mem.Allocator,
        base_url: []const u8,
        scheme_policy: SchemePolicy,
        login_session: LoginSession,
    ) SessionInitError!Session {
        return init(allocator, .{
            .base_url = base_url,
            .scheme_policy = scheme_policy,
            .user_id = login_session.user_id,
            .access_token = login_session.access_token,
            .device_id = login_session.device_id,
            .refresh_token = login_session.refresh_token,
            .expires_in_ms = login_session.expires_in_ms,
        });
    }

    pub fn deinit(self: *Session, allocator: std.mem.Allocator) void {
        allocator.free(self.base_url);
        allocator.free(self.user_id);
        freeSecret(allocator, self.access_token);
        if (self.device_id) |id| allocator.free(id);
        if (self.refresh_token) |token| freeSecret(allocator, token);
        self.* = undefined;
    }

    /// Borrows `user_id` until `deinit`.
    pub fn userId(self: Session) UserId {
        return UserId.parseHistorical(self.user_id) catch unreachable;
    }

    /// Never prints tokens. `{any}` bypasses this and prints secrets.
    pub fn format(self: Session, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print(
            "Session{{ base_url={s}, user_id={s}, device_id={?s}, access_token=[REDACTED], refresh_token={s}, expires_in_ms={?d} }}",
            .{
                self.base_url,
                self.user_id,
                self.device_id,
                if (self.refresh_token != null) "[REDACTED]" else "null",
                self.expires_in_ms,
            },
        );
    }

    pub fn whoami(
        self: Session,
        client: *HttpClient,
        allocator: std.mem.Allocator,
        options: SessionRequestOptions,
    ) WhoamiError!WhoamiOutcome {
        return self.whoamiWith(client, allocator, options);
    }

    fn whoamiWith(
        self: Session,
        transport: anytype,
        allocator: std.mem.Allocator,
        options: SessionRequestOptions,
    ) WhoamiError!WhoamiOutcome {
        return auth.whoamiWith(transport, allocator, self.base_url, self.access_token, .{
            .scheme_policy = self.scheme_policy,
            .max_body_bytes = options.max_body_bytes,
            .timeout = options.timeout,
            .retry = options.retry,
        });
    }

    pub fn logout(
        self: Session,
        client: *HttpClient,
        allocator: std.mem.Allocator,
        options: SessionLogoutOptions,
    ) LogoutError!LogoutOutcome {
        return self.logoutWith(client, allocator, options);
    }

    fn logoutWith(
        self: Session,
        transport: anytype,
        allocator: std.mem.Allocator,
        options: SessionLogoutOptions,
    ) LogoutError!LogoutOutcome {
        return auth.logoutWith(transport, allocator, self.base_url, self.access_token, logout_path, .{
            .scheme_policy = self.scheme_policy,
            .max_body_bytes = options.max_body_bytes,
            .timeout = options.timeout,
        });
    }

    pub fn logoutAll(
        self: Session,
        client: *HttpClient,
        allocator: std.mem.Allocator,
        options: SessionLogoutOptions,
    ) LogoutError!LogoutOutcome {
        return self.logoutAllWith(client, allocator, options);
    }

    fn logoutAllWith(
        self: Session,
        transport: anytype,
        allocator: std.mem.Allocator,
        options: SessionLogoutOptions,
    ) LogoutError!LogoutOutcome {
        return auth.logoutWith(transport, allocator, self.base_url, self.access_token, logout_all_path, .{
            .scheme_policy = self.scheme_policy,
            .max_body_bytes = options.max_body_bytes,
            .timeout = options.timeout,
        });
    }

    /// Refreshes this session in place via `POST /_matrix/client/v3/refresh`.
    /// Must be called with the same `allocator` used to create `self`, and requires exclusive
    /// access to `self` (do not run concurrently with `whoami`, `logout`, `logoutAll` or other readers).
    /// On `.refreshed`, swaps the new tokens atomically, zeroes and frees the replaced token buffers
    /// (invalidating previously borrowed token slices and by-value copies of `Session`), preserves the
    /// previous `refresh_token` if omitted by the server, and updates `expires_in_ms` (clearing it if omitted).
    /// On `.failed` or error, leaves `self` unchanged.
    pub fn refresh(
        self: *Session,
        client: *HttpClient,
        allocator: std.mem.Allocator,
        options: SessionRefreshOptions,
    ) RefreshError!SessionRefreshOutcome {
        return self.refreshWith(client, allocator, options);
    }

    fn refreshWith(
        self: *Session,
        transport: anytype,
        allocator: std.mem.Allocator,
        options: SessionRefreshOptions,
    ) RefreshError!SessionRefreshOutcome {
        const current_refresh = self.refresh_token orelse return .{ .failed = .invalid_refresh_token };
        const outcome = try auth.refreshWith(transport, allocator, self.base_url, current_refresh, .{
            .scheme_policy = self.scheme_policy,
            .max_body_bytes = options.max_body_bytes,
            .timeout = options.timeout,
        });
        switch (outcome) {
            .refreshed => |tokens| {
                // Swap without allocating so rotation cannot fail after the server issued new tokens.
                freeSecret(allocator, self.access_token);
                self.access_token = tokens.access_token;
                if (tokens.refresh_token) |new_refresh| {
                    freeSecret(allocator, current_refresh);
                    self.refresh_token = new_refresh;
                }
                self.expires_in_ms = tokens.expires_in_ms;
                return .refreshed;
            },
            .failed => |reason| return .{ .failed = reason },
        }
    }
};

fn credentialPolicy(policy: SchemePolicy) HttpClient.CredentialPolicy {
    return switch (policy) {
        .https_only => .https_only,
        .allow_loopback_http => .allow_loopback_http,
    };
}

/// Exact-sized `Bearer <token>` header value so no reallocation leaves unzeroed copies behind.
/// Free with `freeSecret`.
fn formatBearerHeader(allocator: std.mem.Allocator, access_token: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, bearer_prefix.len + access_token.len);
    @memcpy(out[0..bearer_prefix.len], bearer_prefix);
    @memcpy(out[bearer_prefix.len..], access_token);
    return out;
}

fn isValidText(bytes: []const u8) bool {
    return isValidNonEmptyText(bytes) and std.unicode.utf8ValidateSlice(bytes);
}

const StubTransport = struct {
    expected_url: []const u8 = "https://hs.example.org/_matrix/client/v3/login",
    result: union(enum) {
        ok: struct { status: u16, body: []const u8 },
        err: HttpClient.Error,
    },
    observed_redirects: ?HttpClient.RedirectPolicy = null,
    observed_headers_len: ?usize = null,
    observed_credential_policy: ?HttpClient.CredentialPolicy = null,
    observed_timeout: ?std.Io.Timeout = null,
    observed_retry: ?HttpClient.RetryPolicy = null,
    observed_max_bytes: ?usize = null,
    observed_content_type: ?[]const u8 = null,
    get_calls: usize = 0,
    post_calls: usize = 0,
    body_buf: [1024]u8 = undefined,
    body_len: usize = 0,
    auth_header_buf: [256]u8 = undefined,
    auth_header_len: usize = 0,

    fn sentBody(self: *const @This()) []const u8 {
        return self.body_buf[0..self.body_len];
    }

    fn authHeader(self: *const @This()) []const u8 {
        return self.auth_header_buf[0..self.auth_header_len];
    }

    fn captureHeaders(self: *@This(), headers: []const HttpClient.Header) void {
        self.observed_headers_len = headers.len;
        self.auth_header_len = 0;
        for (headers) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "authorization")) {
                @memcpy(self.auth_header_buf[0..header.value.len], header.value);
                self.auth_header_len = header.value.len;
            }
        }
    }

    fn post(
        self: *@This(),
        allocator: std.mem.Allocator,
        url: []const u8,
        body: []const u8,
        options: HttpClient.PostOptions,
    ) HttpClient.Error!HttpClient.Response {
        self.post_calls += 1;
        self.observed_content_type = options.content_type;
        self.captureHeaders(options.headers);
        self.observed_credential_policy = options.credential_policy;
        self.observed_timeout = options.timeout;
        self.observed_max_bytes = options.max_body_bytes;
        @memcpy(self.body_buf[0..body.len], body);
        self.body_len = body.len;
        return self.respond(allocator, url, options.max_body_bytes);
    }

    fn respond(self: *@This(), allocator: std.mem.Allocator, url: []const u8, max_body_bytes: usize) HttpClient.Error!HttpClient.Response {
        if (!std.mem.eql(u8, self.expected_url, url)) return error.InvalidUrl;
        return switch (self.result) {
            .err => |e| e,
            .ok => |ok| blk: {
                if (ok.body.len > max_body_bytes) return error.ResponseTooLarge;
                break :blk .{
                    .status = ok.status,
                    .body = try allocator.dupe(u8, ok.body),
                };
            },
        };
    }

    fn get(
        self: *@This(),
        allocator: std.mem.Allocator,
        url: []const u8,
        options: HttpClient.GetOptions,
    ) HttpClient.Error!HttpClient.Response {
        self.get_calls += 1;
        self.observed_redirects = options.redirects;
        self.captureHeaders(options.headers);
        self.observed_credential_policy = options.credential_policy;
        self.observed_timeout = options.timeout;
        self.observed_retry = options.retry;
        self.observed_max_bytes = options.max_body_bytes;
        return self.respond(allocator, url, options.max_body_bytes);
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

const minimal_login_response = "{\"user_id\":\"@alice:example.org\",\"access_token\":\"synthetic_tok_access\",\"device_id\":\"SYNTHDEV\"}";

fn expectSerialized(expected: []const u8, request: LoginRequest) !void {
    const body = try serializeExact(std.testing.allocator, request);
    defer freeSecret(std.testing.allocator, body);
    try std.testing.expectEqualStrings(expected, body);
}

test "LoginRequest serializes every identifier, credential type and optional field" {
    try expectSerialized(
        \\{"type":"m.login.password","identifier":{"type":"m.id.user","user":"alice"},"password":"synthetic-password"}
    , .{ .credentials = .{ .password = .{ .identifier = .{ .user = "alice" }, .password = "synthetic-password" } } });
    try expectSerialized(
        \\{"type":"m.login.password","identifier":{"type":"m.id.thirdparty","medium":"email","address":"alice@example.org"},"password":"p"}
    , .{ .credentials = .{ .password = .{
        .identifier = .{ .thirdparty = .{ .medium = "email", .address = "alice@example.org" } },
        .password = "p",
    } } });
    try expectSerialized(
        \\{"type":"m.login.password","identifier":{"type":"m.id.phone","country":"GB","phone":"07700900000"},"password":"p"}
    , .{ .credentials = .{ .password = .{
        .identifier = .{ .phone = .{ .country = "GB", .phone = "07700900000" } },
        .password = "p",
    } } });
    try expectSerialized(
        \\{"type":"m.login.token","token":"synthetic_tok_login","device_id":"SYNTHDEV","initial_device_display_name":"Zig \"SDK\" é","refresh_token":true}
    , .{
        .credentials = .{ .token = .{ .token = "synthetic_tok_login" } },
        .device_id = "SYNTHDEV",
        .initial_device_display_name = "Zig \"SDK\" é",
        .refresh_token = true,
    });
    // JSON escaping of quotes, backslashes and control characters in user and password.
    try expectSerialized(
        \\{"type":"m.login.password","identifier":{"type":"m.id.user","user":"@a\"b\\c:example.org"},"password":"p\"w\\d\n\t\u0001é"}
    , .{ .credentials = .{ .password = .{ .identifier = .{ .user = "@a\"b\\c:example.org" }, .password = "p\"w\\d\n\t\x01é" } } });
}

test "login rejects invalid requests and URLs before network I/O" {
    const valid_identifier: UserIdentifier = .{ .user = "alice" };
    const bad_text = [_][]const u8{ "", "a\x00b", "\xff", "\xed\xa0\x80" };
    var requests: std.ArrayList(LoginRequest) = .empty;
    defer requests.deinit(std.testing.allocator);
    for (bad_text) |bad| {
        try requests.appendSlice(std.testing.allocator, &.{
            .{ .credentials = .{ .password = .{ .identifier = valid_identifier, .password = bad } } },
            .{ .credentials = .{ .password = .{ .identifier = .{ .user = bad }, .password = "p" } } },
            .{ .credentials = .{ .password = .{ .identifier = .{ .thirdparty = .{ .medium = bad, .address = "a@example.org" } }, .password = "p" } } },
            .{ .credentials = .{ .password = .{ .identifier = .{ .thirdparty = .{ .medium = "email", .address = bad } }, .password = "p" } } },
            .{ .credentials = .{ .password = .{ .identifier = .{ .phone = .{ .country = bad, .phone = "1" } }, .password = "p" } } },
            .{ .credentials = .{ .password = .{ .identifier = .{ .phone = .{ .country = "GB", .phone = bad } }, .password = "p" } } },
            .{ .credentials = .{ .token = .{ .token = bad } } },
            .{ .credentials = .{ .token = .{ .token = "t" } }, .device_id = bad },
            .{ .credentials = .{ .token = .{ .token = "t" } }, .initial_device_display_name = bad },
        });
    }
    for (requests.items) |request| {
        var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
        var outcome = try loginWith(&stub, std.testing.allocator, "https://hs.example.org", request, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_request);
        try std.testing.expectEqual(@as(usize, 0), stub.post_calls);
    }

    const valid: LoginRequest = .{ .credentials = .{ .token = .{ .token = "t" } } };
    const url_cases = [_]struct { url: []const u8, policy: SchemePolicy, tag: std.meta.Tag(LoginFailure) }{
        .{ .url = "http://127.0.0.1:8008", .policy = .https_only, .tag = .insecure_base_url },
        .{ .url = "http://hs.example.org", .policy = .allow_loopback_http, .tag = .insecure_base_url },
        .{ .url = "https://user:pw@hs.example.org", .policy = .https_only, .tag = .invalid_base_url },
        .{ .url = "not a url", .policy = .https_only, .tag = .invalid_base_url },
    };
    for (url_cases) |c| {
        var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
        var outcome = try loginWith(&stub, std.testing.allocator, c.url, valid, .{ .scheme_policy = c.policy });
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed);
        try std.testing.expectEqual(c.tag, std.meta.activeTag(outcome.failed));
        try std.testing.expectEqual(@as(usize, 0), stub.post_calls);
    }
}

test "login formatting redacts passwords and tokens" {
    const allocator = std.testing.allocator;
    const secrets = [_][]const u8{ "synthetic-password", "synthetic_tok_login", "synthetic_tok_access", "synthetic_tok_refresh" };

    const password_request: LoginRequest = .{
        .credentials = .{ .password = .{ .identifier = .{ .user = "alice" }, .password = secrets[0] } },
        .device_id = "SYNTHDEV",
        .refresh_token = true,
    };
    const token_request: LoginRequest = .{ .credentials = .{ .token = .{ .token = secrets[1] } } };
    var session = try parseLoginResponse(allocator,
        \\{"user_id":"@alice:example.org","access_token":"synthetic_tok_access","device_id":"SYNTHDEV","refresh_token":"synthetic_tok_refresh","expires_in_ms":60000}
    , default_max_login_response_bytes);
    defer session.deinit(allocator);

    const outputs = [_][]u8{
        try std.fmt.allocPrint(allocator, "{f}", .{password_request}),
        try std.fmt.allocPrint(allocator, "{f}", .{password_request.credentials}),
        try std.fmt.allocPrint(allocator, "{f}", .{token_request}),
        try std.fmt.allocPrint(allocator, "{f}", .{token_request.credentials}),
        try std.fmt.allocPrint(allocator, "{f}", .{session}),
    };
    defer for (outputs) |out| allocator.free(out);
    for (outputs) |out| {
        try std.testing.expect(std.mem.indexOf(u8, out, "[REDACTED]") != null);
        for (secrets) |secret| try std.testing.expect(std.mem.indexOf(u8, out, secret) == null);
    }
    try std.testing.expectEqualStrings(
        "LoginRequest{ credentials=m.login.password(identifier=m.id.user, password=[REDACTED]), device_id=SYNTHDEV, refresh_token=true }",
        outputs[0],
    );
    try std.testing.expectEqualStrings(
        "LoginSession{ user_id=@alice:example.org, device_id=SYNTHDEV, access_token=[REDACTED], refresh_token=[REDACTED], expires_in_ms=60000 }",
        outputs[4],
    );
}

test "parseLoginResponse decodes required, optional and unknown fields" {
    const allocator = std.testing.allocator;
    {
        var session = try parseLoginResponse(allocator, minimal_login_response, default_max_login_response_bytes);
        defer session.deinit(allocator);
        try std.testing.expectEqualStrings("@alice:example.org", session.user_id);
        try std.testing.expectEqualStrings("alice", session.userId().localpart);
        try std.testing.expectEqualStrings("synthetic_tok_access", session.access_token);
        try std.testing.expectEqualStrings("SYNTHDEV", session.device_id);
        try std.testing.expect(session.refresh_token == null);
        try std.testing.expect(session.expires_in_ms == null);
        try std.testing.expect(session.well_known_base_url == null);
    }
    {
        var session = try parseLoginResponse(allocator,
            \\{"home_server":"example.org","org.example.extra":{"nested":[1,{"x":null}]},
            \\ "user_id":"@Alice:example.org","access_token":"tok\/en","device_id":"DEV",
            \\ "refresh_token":"synthetic_tok_refresh","expires_in_ms":18446744073709551615,
            \\ "well_known":{"m.homeserver":{"base_url":"https://matrix.example.org/"},"m.identity_server":{"base_url":"https://id.example.org"}}}
        , default_max_login_response_bytes);
        defer session.deinit(allocator);
        try std.testing.expectEqualStrings("@Alice:example.org", session.user_id);
        try std.testing.expectEqualStrings("tok/en", session.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_refresh", session.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), session.expires_in_ms);
        try std.testing.expectEqualStrings("https://matrix.example.org/", session.well_known_base_url.?);
    }
    // Malformed advisory well_known is ignored rather than discarding the issued session.
    for ([_][]const u8{
        "null",                                           "\"https://x\"",                       "[]",
        "{}",                                             "{\"m.homeserver\":null}",             "{\"m.homeserver\":\"https://x\"}",
        "{\"m.homeserver\":{}}",                          "{\"m.homeserver\":{\"base_url\":1}}", "{\"m.homeserver\":{\"base_url\":\"\"}}",
        "{\"m.homeserver\":{\"base_url\":\"a\\u0000\"}}",
    }) |well_known| {
        var buf: [256]u8 = undefined;
        const body = try std.fmt.bufPrint(&buf, "{{\"user_id\":\"@a:x\",\"access_token\":\"t\",\"device_id\":\"D\",\"well_known\":{s}}}", .{well_known});
        var session = try parseLoginResponse(allocator, body, default_max_login_response_bytes);
        defer session.deinit(allocator);
        try std.testing.expect(session.well_known_base_url == null);
    }
}

test "parseLoginResponse rejects malformed, oversized and unsafe responses" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.ResponseTooLarge, parseLoginResponse(allocator, minimal_login_response, 16));

    const deep = @as([140]u8, @splat('[')) ++ @as([140]u8, @splat(']'));
    const prefix = "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t\"";
    for ([_][]const u8{
        "",
        "  ",
        "{",
        "[]",
        "null",
        "{}",
        minimal_login_response ++ " trailing",
        "{\"access_token\":\"t\",\"device_id\":\"D\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\"}",
        "{\"user_id\":\"@a:x\",\"access_token\":\"t\"}",
        "{\"user_id\":null,\"access_token\":\"t\",\"device_id\":\"D\"}",
        "{\"user_id\":\"@a:x\",\"access_token\":[116],\"device_id\":\"D\"}",
        "{\"user_id\":\"@a:x\",\"access_token\":\"t\",\"device_id\":1}",
        "{\"user_id\":\"alice\",\"access_token\":\"t\",\"device_id\":\"D\"}",
        "{\"user_id\":\"@a:bad host\",\"access_token\":\"t\",\"device_id\":\"D\"}",
        "{\"user_id\":\"@a:x\",\"access_token\":\"t\",\"device_id\":\"\"}",
        "{\"user_id\":\"@a:x\",\"access_token\":\"t\",\"device_id\":\"D\\u0000\"}",
        "{\"user_id\":\"@a:x\",\"access_token\":\"\",\"device_id\":\"D\"}",
        prefix ++ ",\"access_token\":\"t\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t\\r\\nX-Injected: 1\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t\\n\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t\\u0000\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t\\u0001\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t\\u007f\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t ok\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\" t\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t \"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"t\\t\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\",\"access_token\":\"tok é\"}",
        prefix ++ ",\"refresh_token\":null}",
        prefix ++ ",\"refresh_token\":\"\"}",
        prefix ++ ",\"refresh_token\":1}",
        prefix ++ ",\"refresh_token\":\"r\\r\"}",
        prefix ++ ",\"refresh_token\":\"r\\u0000\"}",
        prefix ++ ",\"refresh_token\":\"r\\u007f\"}",
        prefix ++ ",\"refresh_token\":\"r \"}",
        prefix ++ ",\"refresh_token\":\"r é\"}",
        prefix ++ ",\"expires_in_ms\":-1}",
        prefix ++ ",\"expires_in_ms\":-0}",
        prefix ++ ",\"expires_in_ms\":1.5}",
        prefix ++ ",\"expires_in_ms\":1.0}",
        prefix ++ ",\"expires_in_ms\":1e3}",
        prefix ++ ",\"expires_in_ms\":18446744073709551616}",
        prefix ++ ",\"expires_in_ms\":\"1000\"}",
        prefix ++ ",\"expires_in_ms\":true}",
        prefix ++ ",\"expires_in_ms\":null}",
        prefix ++ ",\"extra\":{\"a\":1,\"a\":2}}",
        prefix ++ ",\"well_known\":{\"m.homeserver\":{\"base_url\":\"a\",\"base_url\":\"b\"}}}",
        prefix ++ ",\"extra\":" ++ deep ++ "}",
    }) |bad| {
        try std.testing.expectError(error.InvalidLoginResponse, parseLoginResponse(allocator, bad, default_max_login_response_bytes));
    }
}

test "login forwards POST JSON body, path, deadline and size without headers or retries" {
    var stub: StubTransport = .{
        .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/login",
        .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } },
    };
    const deadline = std.Io.Timeout.toDeadline(.{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }, std.testing.io);
    var outcome = try loginWith(&stub, std.testing.allocator, "HTTPS://Matrix.Example.Org:8448/Sub/Path/", .{
        .credentials = .{ .token = .{ .token = "synthetic_tok_login" } },
    }, .{ .max_body_bytes = 4096, .timeout = deadline });
    defer outcome.deinit(std.testing.allocator);

    try std.testing.expect(outcome == .authenticated);
    try std.testing.expectEqualStrings("SYNTHDEV", outcome.authenticated.device_id);
    try std.testing.expectEqual(@as(usize, 1), stub.post_calls);
    try std.testing.expectEqualStrings(HttpClient.json_content_type, stub.observed_content_type.?);
    try std.testing.expectEqualStrings("{\"type\":\"m.login.token\",\"token\":\"synthetic_tok_login\"}", stub.sentBody());
    try std.testing.expectEqual(@as(usize, 0), stub.observed_headers_len.?);
    try std.testing.expectEqual(@as(usize, 4096), stub.observed_max_bytes.?);
    try std.testing.expect(std.meta.eql(deadline, stub.observed_timeout.?));
    try std.testing.expect(stub.observed_redirects == null and stub.observed_retry == null);

    // Loopback HTTP requires the explicit opt-in.
    var loopback: StubTransport = .{
        .expected_url = "http://127.0.0.1:8008/_matrix/client/v3/login",
        .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } },
    };
    var loopback_outcome = try loginWith(&loopback, std.testing.allocator, "http://127.0.0.1:8008", .{
        .credentials = .{ .token = .{ .token = "t" } },
    }, .{ .scheme_policy = .allow_loopback_http });
    defer loopback_outcome.deinit(std.testing.allocator);
    try std.testing.expect(loopback_outcome == .authenticated);
}

test "login classifies Matrix errors, statuses, malformed bodies and transport failures" {
    const request: LoginRequest = .{ .credentials = .{ .token = .{ .token = "t" } } };
    const Expect = union(enum) { matrix: struct { status: u16, errcode: []const u8 }, status: u16, tag: std.meta.Tag(LoginFailure) };
    const cases = [_]struct { status: u16, body: []const u8, expect: Expect }{
        .{ .status = 403, .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid password\"}", .expect = .{ .matrix = .{ .status = 403, .errcode = "M_FORBIDDEN" } } },
        .{ .status = 403, .body = "{\"errcode\":\"M_USER_DEACTIVATED\",\"error\":\"Deactivated\"}", .expect = .{ .matrix = .{ .status = 403, .errcode = "M_USER_DEACTIVATED" } } },
        .{ .status = 400, .body = "{\"errcode\":\"M_BAD_JSON\",\"error\":\"Bad\"}", .expect = .{ .matrix = .{ .status = 400, .errcode = "M_BAD_JSON" } } },
        .{ .status = 429, .body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":10}", .expect = .{ .matrix = .{ .status = 429, .errcode = "M_LIMIT_EXCEEDED" } } },
        .{ .status = 404, .body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}", .expect = .{ .matrix = .{ .status = 404, .errcode = "M_UNRECOGNIZED" } } },
        .{ .status = 302, .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"moved\"}", .expect = .{ .status = 302 } },
        .{ .status = 502, .body = "Bad Gateway", .expect = .{ .status = 502 } },
        .{ .status = 401, .body = "", .expect = .{ .status = 401 } },
        .{ .status = 200, .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"x\"}", .expect = .{ .tag = .invalid_login_response } },
        .{ .status = 200, .body = "", .expect = .{ .tag = .invalid_login_response } },
    };
    for (cases) |c| {
        var stub: StubTransport = .{ .result = .{ .ok = .{ .status = c.status, .body = c.body } } };
        var outcome = try loginWith(&stub, std.testing.allocator, "https://hs.example.org", request, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed);
        switch (c.expect) {
            .matrix => |m| {
                try std.testing.expect(outcome.failed == .matrix_error);
                try std.testing.expectEqual(m.status, outcome.failed.matrix_error.value.status);
                try std.testing.expectEqualStrings(m.errcode, outcome.failed.matrix_error.value.errcode);
                try std.testing.expectEqual(m.status == 404, outcome.legacyAuthUnsupported());
            },
            .status => |status| {
                try std.testing.expect(outcome.failed == .http_status);
                try std.testing.expectEqual(status, outcome.failed.http_status);
            },
            .tag => |tag| try std.testing.expectEqual(tag, std.meta.activeTag(outcome.failed)),
        }
    }

    const transport_cases = [_]struct { err: HttpClient.Error, expected: TransportFailure }{
        .{ .err = error.ConnectionFailed, .expected = .connection_failed },
        .{ .err = error.TlsFailed, .expected = .tls_failed },
        .{ .err = error.TruncatedResponse, .expected = .truncated_response },
        .{ .err = error.Timeout, .expected = .timeout },
    };
    for (transport_cases) |c| {
        var stub: StubTransport = .{ .result = .{ .err = c.err } };
        var outcome = try loginWith(&stub, std.testing.allocator, "https://hs.example.org", request, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .transport);
        try std.testing.expectEqual(c.expected, outcome.failed.transport);
        try std.testing.expectEqual(@as(usize, 1), stub.post_calls);
    }
    {
        var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
        var outcome = try loginWith(&stub, std.testing.allocator, "https://hs.example.org", request, .{ .max_body_bytes = 8 });
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
    }
    for ([_]HttpClient.Error{ error.Canceled, error.ConcurrencyUnavailable }) |err| {
        var stub: StubTransport = .{ .result = .{ .err = err } };
        try std.testing.expectError(err, loginWith(&stub, std.testing.allocator, "https://hs.example.org", request, .{}));
    }
}

test "login cleans up after every allocation failure" {
    const full_response =
        \\{"user_id":"@alice:example.org","access_token":"synthetic_tok_access","device_id":"SYNTHDEV",
        \\ "refresh_token":"synthetic_tok_refresh","expires_in_ms":60000,
        \\ "well_known":{"m.homeserver":{"base_url":"https://matrix.example.org"}}}
    ;
    const checkOom = struct {
        // Same Zig 0.17.0-safe sweep as the getLoginFlows OOM test above.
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
            var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 200, .body = full_response } } };
            var outcome = try loginWith(&stub, failing, "https://hs.example.org", .{
                .credentials = .{ .password = .{ .identifier = .{ .user = "alice" }, .password = "synthetic-password" } },
                .device_id = "SYNTHDEV",
                .refresh_token = true,
            }, .{});
            defer outcome.deinit(failing);
            try std.testing.expect(outcome == .authenticated);
            try std.testing.expect(outcome.authenticated.well_known_base_url != null);
        }
    }.call);

    try checkOom(struct {
        fn call(failing: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 403, .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid password\"}" } } };
            var outcome = try loginWith(&stub, failing, "https://hs.example.org", .{
                .credentials = .{ .token = .{ .token = "synthetic_tok_login" } },
            }, .{});
            defer outcome.deinit(failing);
            try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        }
    }.call);
}

const minimal_whoami_response = "{\"user_id\":\"@alice:example.org\"}";
const full_whoami_response = "{\"user_id\":\"@Alice:example.org\",\"device_id\":\"SYNTHDEV\",\"is_guest\":true,\"org.example.extra\":{\"nested\":[1]}}";

test "parseWhoamiResponse decodes minimal, full and historical responses" {
    const allocator = std.testing.allocator;
    {
        var who = try parseWhoamiResponse(allocator, minimal_whoami_response, default_max_whoami_bytes);
        defer who.deinit(allocator);
        try std.testing.expectEqualStrings("@alice:example.org", who.user_id);
        try std.testing.expectEqualStrings("alice", who.userId().localpart);
        try std.testing.expect(who.device_id == null);
        try std.testing.expect(!who.is_guest);
    }
    {
        var who = try parseWhoamiResponse(allocator, full_whoami_response, default_max_whoami_bytes);
        defer who.deinit(allocator);
        try std.testing.expectEqualStrings("@Alice:example.org", who.user_id);
        try std.testing.expectEqualStrings("Alice", who.userId().localpart);
        try std.testing.expectEqualStrings("SYNTHDEV", who.device_id.?);
        try std.testing.expect(who.is_guest);
    }
}

test "parseWhoamiResponse rejects malformed, oversized and duplicate-key responses" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.ResponseTooLarge, parseWhoamiResponse(allocator, minimal_whoami_response, 10));

    const deep = @as([140]u8, @splat('[')) ++ @as([140]u8, @splat(']'));
    for ([_][]const u8{
        "",
        "  ",
        "{",
        "[]",
        "null",
        "{}",
        minimal_whoami_response ++ " trailing",
        "{\"device_id\":\"SYNTHDEV\"}",
        "{\"user_id\":null}",
        "{\"user_id\":123}",
        "{\"user_id\":\"alice\"}",
        "{\"user_id\":\"@a:bad host\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":null}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"\"}",
        "{\"user_id\":\"@a:x\",\"device_id\":1}",
        "{\"user_id\":\"@a:x\",\"device_id\":\"D\\u0000\"}",
        "{\"user_id\":\"@a:x\",\"is_guest\":null}",
        "{\"user_id\":\"@a:x\",\"is_guest\":\"true\"}",
        "{\"user_id\":\"@a:x\",\"is_guest\":1}",
        "{\"user_id\":\"@a:x\",\"user_id\":\"@b:x\"}",
        "{\"user_id\":\"@a:x\",\"extra\":{\"k\":1,\"k\":2}}",
        "{\"user_id\":\"@a:x\",\"extra\":" ++ deep ++ "}",
    }) |bad| {
        try std.testing.expectError(error.InvalidWhoamiResponse, parseWhoamiResponse(allocator, bad, default_max_whoami_bytes));
    }
}

test "whoami validates URL and token before network I/O" {
    var stub: StubTransport = .{ .result = .{ .err = error.ConnectionFailed } };
    const cases = [_]struct { url: []const u8, token: []const u8, policy: SchemePolicy, expected: std.meta.Tag(WhoamiFailure) }{
        .{ .url = "not-a-url", .token = "synthetic_tok", .policy = .https_only, .expected = .invalid_base_url },
        .{ .url = "http://127.0.0.1:8008", .token = "synthetic_tok", .policy = .https_only, .expected = .insecure_base_url },
        .{ .url = "http://hs.example.org", .token = "synthetic_tok", .policy = .allow_loopback_http, .expected = .insecure_base_url },
        .{ .url = "https://hs.example.org", .token = "", .policy = .https_only, .expected = .invalid_access_token },
        .{ .url = "https://hs.example.org", .token = "bad\r\ntok", .policy = .https_only, .expected = .invalid_access_token },
        .{ .url = "https://hs.example.org", .token = "bad tok", .policy = .https_only, .expected = .invalid_access_token },
        .{ .url = "https://hs.example.org", .token = "toké", .policy = .https_only, .expected = .invalid_access_token },
    };
    for (cases) |c| {
        var outcome = try whoamiWith(&stub, std.testing.allocator, c.url, c.token, .{ .scheme_policy = c.policy });
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed);
        try std.testing.expectEqual(c.expected, std.meta.activeTag(outcome.failed));
    }
    try std.testing.expectEqual(@as(usize, 0), stub.get_calls);
}

test "whoami forwards normalized path, Bearer header, credential policy, deadline, size and retry" {
    var stub: StubTransport = .{
        .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/account/whoami",
        .result = .{ .ok = .{ .status = 200, .body = full_whoami_response } },
    };
    const deadline = std.Io.Timeout.toDeadline(.{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }, std.testing.io);
    const retry: HttpClient.RetryPolicy = .{ .max_retries = 2, .initial_delay_ms = 50, .max_delay_ms = 200 };

    var outcome = try whoamiWith(&stub, std.testing.allocator, "HTTPS://Matrix.Example.Org:8448/Sub/Path/", "synthetic_tok_access", .{
        .max_body_bytes = 4096,
        .timeout = deadline,
        .retry = retry,
    });
    defer outcome.deinit(std.testing.allocator);

    try std.testing.expect(outcome == .authenticated);
    try std.testing.expectEqualStrings("@Alice:example.org", outcome.authenticated.user_id);
    try std.testing.expectEqualStrings("SYNTHDEV", outcome.authenticated.device_id.?);
    try std.testing.expect(outcome.authenticated.is_guest);
    try std.testing.expectEqual(@as(usize, 1), stub.get_calls);
    try std.testing.expectEqual(HttpClient.RedirectPolicy.none, stub.observed_redirects.?);
    try std.testing.expectEqual(@as(usize, 1), stub.observed_headers_len.?);
    try std.testing.expectEqualStrings("Bearer synthetic_tok_access", stub.authHeader());
    try std.testing.expectEqual(HttpClient.CredentialPolicy.https_only, stub.observed_credential_policy.?);
    try std.testing.expectEqual(@as(usize, 4096), stub.observed_max_bytes.?);
    try std.testing.expect(std.meta.eql(deadline, stub.observed_timeout.?));
    try std.testing.expectEqual(retry, stub.observed_retry.?);

    var loopback: StubTransport = .{
        .expected_url = "http://127.0.0.1:8008/_matrix/client/v3/account/whoami",
        .result = .{ .ok = .{ .status = 200, .body = minimal_whoami_response } },
    };
    var loopback_outcome = try whoamiWith(&loopback, std.testing.allocator, "http://127.0.0.1:8008", "synthetic_tok", .{
        .scheme_policy = .allow_loopback_http,
    });
    defer loopback_outcome.deinit(std.testing.allocator);
    try std.testing.expect(loopback_outcome == .authenticated);
    try std.testing.expectEqual(HttpClient.CredentialPolicy.allow_loopback_http, loopback.observed_credential_policy.?);
}

test "whoami classifies Matrix errors, statuses, malformed bodies, transport failures and OOM" {
    const Expect = union(enum) { matrix: struct { status: u16, errcode: []const u8 }, status: u16, tag: std.meta.Tag(WhoamiFailure) };
    const cases = [_]struct { status: u16, body: []const u8, expect: Expect }{
        .{ .status = 401, .body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\",\"soft_logout\":false}", .expect = .{ .matrix = .{ .status = 401, .errcode = "M_UNKNOWN_TOKEN" } } },
        .{ .status = 401, .body = "{\"errcode\":\"M_MISSING_TOKEN\",\"error\":\"Missing token\"}", .expect = .{ .matrix = .{ .status = 401, .errcode = "M_MISSING_TOKEN" } } },
        .{ .status = 429, .body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":10}", .expect = .{ .matrix = .{ .status = 429, .errcode = "M_LIMIT_EXCEEDED" } } },
        .{ .status = 302, .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"moved\"}", .expect = .{ .status = 302 } },
        .{ .status = 502, .body = "Bad Gateway", .expect = .{ .status = 502 } },
        .{ .status = 200, .body = "", .expect = .{ .tag = .invalid_whoami_response } },
        .{ .status = 200, .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"x\"}", .expect = .{ .tag = .invalid_whoami_response } },
    };
    for (cases) |c| {
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/account/whoami",
            .result = .{ .ok = .{ .status = c.status, .body = c.body } },
        };
        var outcome = try whoamiWith(&stub, std.testing.allocator, "https://hs.example.org", "synthetic_tok", .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed);
        switch (c.expect) {
            .matrix => |m| {
                try std.testing.expect(outcome.failed == .matrix_error);
                try std.testing.expectEqual(m.status, outcome.failed.matrix_error.value.status);
                try std.testing.expectEqualStrings(m.errcode, outcome.failed.matrix_error.value.errcode);
            },
            .status => |status| {
                try std.testing.expect(outcome.failed == .http_status);
                try std.testing.expectEqual(status, outcome.failed.http_status);
            },
            .tag => |tag| try std.testing.expectEqual(tag, std.meta.activeTag(outcome.failed)),
        }
    }

    for ([_]HttpClient.Error{ error.Canceled, error.ConcurrencyUnavailable }) |err| {
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/account/whoami",
            .result = .{ .err = err },
        };
        try std.testing.expectError(err, whoamiWith(&stub, std.testing.allocator, "https://hs.example.org", "synthetic_tok", .{}));
    }

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
            .fail_index = fail_index,
            .resize_fail_index = 0,
        });
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/account/whoami",
            .result = .{ .ok = .{ .status = 200, .body = full_whoami_response } },
        };
        if (whoamiWith(&stub, failing.allocator(), "https://hs.example.org", "synthetic_tok", .{})) |outcome| {
            var owned = outcome;
            owned.deinit(failing.allocator());
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expect(fail_index > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
}

test "logout and logoutAll validate URL and token before network I/O" {
    var stub: StubTransport = .{ .result = .{ .err = error.ConnectionFailed } };
    const cases = [_]struct { url: []const u8, token: []const u8, policy: SchemePolicy, expected: std.meta.Tag(LogoutFailure) }{
        .{ .url = "not-a-url", .token = "synthetic_tok", .policy = .https_only, .expected = .invalid_base_url },
        .{ .url = "http://127.0.0.1:8008", .token = "synthetic_tok", .policy = .https_only, .expected = .insecure_base_url },
        .{ .url = "http://hs.example.org", .token = "synthetic_tok", .policy = .allow_loopback_http, .expected = .insecure_base_url },
        .{ .url = "https://hs.example.org", .token = "", .policy = .https_only, .expected = .invalid_access_token },
        .{ .url = "https://hs.example.org", .token = "bad\r\ntok", .policy = .https_only, .expected = .invalid_access_token },
        .{ .url = "https://hs.example.org", .token = "bad tok", .policy = .https_only, .expected = .invalid_access_token },
    };
    for (cases) |c| {
        var single = try logoutWith(&stub, std.testing.allocator, c.url, c.token, logout_path, .{ .scheme_policy = c.policy });
        defer single.deinit();
        try std.testing.expect(single == .failed);
        try std.testing.expectEqual(c.expected, std.meta.activeTag(single.failed));

        var all = try logoutWith(&stub, std.testing.allocator, c.url, c.token, logout_all_path, .{ .scheme_policy = c.policy });
        defer all.deinit();
        try std.testing.expect(all == .failed);
        try std.testing.expectEqual(c.expected, std.meta.activeTag(all.failed));
    }
    try std.testing.expectEqual(@as(usize, 0), stub.post_calls);
}

test "logout and logoutAll forward POST JSON empty object, Bearer header, credential policy and deadline" {
    const deadline = std.Io.Timeout.toDeadline(.{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }, std.testing.io);
    {
        var stub: StubTransport = .{
            .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/logout",
            .result = .{ .ok = .{ .status = 200, .body = "{\"org.example.extra\":true}" } },
        };
        var outcome = try logoutWith(&stub, std.testing.allocator, "HTTPS://Matrix.Example.Org:8448/Sub/Path/", "synthetic_tok_access", logout_path, .{
            .max_body_bytes = 2048,
            .timeout = deadline,
        });
        defer outcome.deinit();
        try std.testing.expect(outcome == .logged_out);
        try std.testing.expectEqual(@as(usize, 1), stub.post_calls);
        try std.testing.expectEqualStrings(HttpClient.json_content_type, stub.observed_content_type.?);
        try std.testing.expectEqualStrings("{}", stub.sentBody());
        try std.testing.expectEqual(@as(usize, 1), stub.observed_headers_len.?);
        try std.testing.expectEqualStrings("Bearer synthetic_tok_access", stub.authHeader());
        try std.testing.expectEqual(HttpClient.CredentialPolicy.https_only, stub.observed_credential_policy.?);
        try std.testing.expectEqual(@as(usize, 2048), stub.observed_max_bytes.?);
        try std.testing.expect(std.meta.eql(deadline, stub.observed_timeout.?));
        try std.testing.expect(stub.observed_redirects == null and stub.observed_retry == null);
    }
    {
        var stub: StubTransport = .{
            .expected_url = "http://127.0.0.1:8008/_matrix/client/v3/logout/all",
            .result = .{ .ok = .{ .status = 200, .body = "{}" } },
        };
        var outcome = try logoutWith(&stub, std.testing.allocator, "http://127.0.0.1:8008", "synthetic_tok_access", logout_all_path, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit();
        try std.testing.expect(outcome == .logged_out);
        try std.testing.expectEqual(@as(usize, 1), stub.post_calls);
        try std.testing.expectEqualStrings("{}", stub.sentBody());
        try std.testing.expectEqual(HttpClient.CredentialPolicy.allow_loopback_http, stub.observed_credential_policy.?);
    }
}

test "logout classifies Matrix errors, legacy unsupported, malformed 200 bodies, transport failures and OOM" {
    const deep = @as([140]u8, @splat('[')) ++ @as([140]u8, @splat(']'));
    const Expect = union(enum) { matrix: struct { status: u16, errcode: []const u8 }, status: u16, tag: std.meta.Tag(LogoutFailure) };
    const cases = [_]struct { status: u16, body: []const u8, expect: Expect }{
        .{ .status = 401, .body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}", .expect = .{ .matrix = .{ .status = 401, .errcode = "M_UNKNOWN_TOKEN" } } },
        .{ .status = 404, .body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"OAuth only\"}", .expect = .{ .matrix = .{ .status = 404, .errcode = "M_UNRECOGNIZED" } } },
        .{ .status = 429, .body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":10}", .expect = .{ .matrix = .{ .status = 429, .errcode = "M_LIMIT_EXCEEDED" } } },
        .{ .status = 302, .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"moved\"}", .expect = .{ .status = 302 } },
        .{ .status = 502, .body = "Bad Gateway", .expect = .{ .status = 502 } },
        .{ .status = 200, .body = "", .expect = .{ .tag = .invalid_logout_response } },
        .{ .status = 200, .body = "[]", .expect = .{ .tag = .invalid_logout_response } },
        .{ .status = 200, .body = "null", .expect = .{ .tag = .invalid_logout_response } },
        .{ .status = 200, .body = "{} trailing", .expect = .{ .tag = .invalid_logout_response } },
        .{ .status = 200, .body = "{\"a\":1,\"a\":2}", .expect = .{ .tag = .invalid_logout_response } },
        .{ .status = 200, .body = "{\"a\":" ++ deep ++ "}", .expect = .{ .tag = .invalid_logout_response } },
    };
    for (cases) |c| {
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/logout",
            .result = .{ .ok = .{ .status = c.status, .body = c.body } },
        };
        var outcome = try logoutWith(&stub, std.testing.allocator, "https://hs.example.org", "synthetic_tok", logout_path, .{});
        defer outcome.deinit();
        try std.testing.expect(outcome == .failed);
        switch (c.expect) {
            .matrix => |m| {
                try std.testing.expect(outcome.failed == .matrix_error);
                try std.testing.expectEqual(m.status, outcome.failed.matrix_error.value.status);
                try std.testing.expectEqualStrings(m.errcode, outcome.failed.matrix_error.value.errcode);
                try std.testing.expectEqual(m.status == 404, outcome.legacyAuthUnsupported());
            },
            .status => |status| {
                try std.testing.expect(outcome.failed == .http_status);
                try std.testing.expectEqual(status, outcome.failed.http_status);
                try std.testing.expect(!outcome.legacyAuthUnsupported());
            },
            .tag => |tag| try std.testing.expectEqual(tag, std.meta.activeTag(outcome.failed)),
        }
    }

    {
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/logout",
            .result = .{ .ok = .{ .status = 200, .body = "{\"extra\":\"1234567890\"}" } },
        };
        var outcome = try logoutWith(&stub, std.testing.allocator, "https://hs.example.org", "synthetic_tok", logout_path, .{ .max_body_bytes = 4 });
        defer outcome.deinit();
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
    }

    for ([_]HttpClient.Error{ error.Canceled, error.ConcurrencyUnavailable }) |err| {
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/logout",
            .result = .{ .err = err },
        };
        try std.testing.expectError(err, logoutWith(&stub, std.testing.allocator, "https://hs.example.org", "synthetic_tok", logout_path, .{}));
    }

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
            .fail_index = fail_index,
            .resize_fail_index = 0,
        });
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/logout",
            .result = .{ .ok = .{ .status = 200, .body = "{}" } },
        };
        if (logoutWith(&stub, failing.allocator(), "https://hs.example.org", "synthetic_tok", logout_path, .{})) |outcome| {
            var owned = outcome;
            owned.deinit();
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expect(fail_index > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
}

test "authenticated requests zero temporary Authorization header buffer" {
    const token = "synthetic_bearer_secret_wipe_check";
    var backing: [512]u8 = undefined;
    @memset(&backing, 0xaa);
    var fba = std.heap.FixedBufferAllocator.init(&backing);

    var stub: StubTransport = .{
        .expected_url = "https://hs.example.org/_matrix/client/v3/logout",
        .result = .{ .err = error.ConnectionFailed },
    };
    var outcome = try logoutWith(&stub, fba.allocator(), "https://hs.example.org", token, logout_path, .{});
    defer outcome.deinit();
    try std.testing.expect(outcome == .failed and outcome.failed == .transport);
    try std.testing.expect(std.mem.find(u8, &backing, token) == null);
}

test "Session validates inputs, normalizes base_url, promotes LoginSession and delegates operations" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidBaseUrl, Session.init(allocator, .{
        .base_url = "not-a-url",
        .user_id = "@alice:example.org",
        .access_token = "synthetic_tok",
    }));
    try std.testing.expectError(error.InsecureBaseUrl, Session.init(allocator, .{
        .base_url = "http://127.0.0.1:8008",
        .user_id = "@alice:example.org",
        .access_token = "synthetic_tok",
    }));
    try std.testing.expectError(error.InvalidUserId, Session.init(allocator, .{
        .base_url = "https://hs.example.org",
        .user_id = "alice",
        .access_token = "synthetic_tok",
    }));
    try std.testing.expectError(error.InvalidDeviceId, Session.init(allocator, .{
        .base_url = "https://hs.example.org",
        .user_id = "@alice:example.org",
        .device_id = "",
        .access_token = "synthetic_tok",
    }));
    try std.testing.expectError(error.InvalidAccessToken, Session.init(allocator, .{
        .base_url = "https://hs.example.org",
        .user_id = "@alice:example.org",
        .access_token = "bad tok",
    }));
    try std.testing.expectError(error.InvalidRefreshToken, Session.init(allocator, .{
        .base_url = "https://hs.example.org",
        .user_id = "@alice:example.org",
        .access_token = "synthetic_tok",
        .refresh_token = "bad\ntok",
    }));

    var login_session = try parseLoginResponse(allocator,
        \\{"user_id":"@Alice:example.org","access_token":"synthetic_tok_access","device_id":"SYNTHDEV","refresh_token":"synthetic_tok_refresh","expires_in_ms":60000}
    , default_max_login_response_bytes);
    defer login_session.deinit(allocator);

    var session = try Session.fromLogin(allocator, "HTTPS://Matrix.Example.Org:8448/Sub/Path/", .https_only, login_session);
    defer session.deinit(allocator);
    try std.testing.expectEqualStrings("https://matrix.example.org:8448/Sub/Path", session.base_url);
    try std.testing.expectEqual(SchemePolicy.https_only, session.scheme_policy);
    try std.testing.expectEqualStrings("@Alice:example.org", session.user_id);
    try std.testing.expectEqualStrings("Alice", session.userId().localpart);
    try std.testing.expectEqualStrings("SYNTHDEV", session.device_id.?);
    try std.testing.expectEqualStrings("synthetic_tok_access", session.access_token);
    try std.testing.expectEqualStrings("synthetic_tok_refresh", session.refresh_token.?);
    try std.testing.expectEqual(@as(?u64, 60000), session.expires_in_ms);

    // Token-only session without device_id is also valid.
    var restored = try Session.init(allocator, .{
        .base_url = "http://127.0.0.1:8008/",
        .scheme_policy = .allow_loopback_http,
        .user_id = "@alice:matrix.test",
        .access_token = "synthetic_restored_tok",
    });
    defer restored.deinit(allocator);
    try std.testing.expectEqualStrings("http://127.0.0.1:8008", restored.base_url);
    try std.testing.expect(restored.device_id == null);

    var who_stub: StubTransport = .{
        .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/account/whoami",
        .result = .{ .ok = .{ .status = 200, .body = full_whoami_response } },
    };
    var who = try session.whoamiWith(&who_stub, allocator, .{});
    defer who.deinit(allocator);
    try std.testing.expect(who == .authenticated);
    try std.testing.expectEqualStrings("Bearer synthetic_tok_access", who_stub.authHeader());

    var out_stub: StubTransport = .{
        .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/logout",
        .result = .{ .ok = .{ .status = 200, .body = "{}" } },
    };
    var out = try session.logoutWith(&out_stub, allocator, .{});
    defer out.deinit();
    try std.testing.expect(out == .logged_out);
    try std.testing.expectEqualStrings("Bearer synthetic_tok_access", out_stub.authHeader());

    var all_stub: StubTransport = .{
        .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/logout/all",
        .result = .{ .ok = .{ .status = 200, .body = "{}" } },
    };
    var all = try session.logoutAllWith(&all_stub, allocator, .{});
    defer all.deinit();
    try std.testing.expect(all == .logged_out);
    try std.testing.expectEqualStrings("Bearer synthetic_tok_access", all_stub.authHeader());
}

test "Session redacts tokens in format, zeroes secrets on deinit and cleans up on OOM" {
    const access = "synthetic_session_access_secret";
    const refresh_tok = "synthetic_session_refresh_secret";

    var backing: [1024]u8 = undefined;
    @memset(&backing, 0xaa);
    var fba = std.heap.FixedBufferAllocator.init(&backing);

    var session = try Session.init(fba.allocator(), .{
        .base_url = "https://hs.example.org",
        .user_id = "@alice:example.org",
        .device_id = "SYNTHDEV",
        .access_token = access,
        .refresh_token = refresh_tok,
        .expires_in_ms = 60000,
    });
    var fmt_buf: [256]u8 = undefined;
    const formatted = try std.fmt.bufPrint(&fmt_buf, "{f}", .{session});
    try std.testing.expect(std.mem.find(u8, formatted, access) == null);
    try std.testing.expect(std.mem.find(u8, formatted, refresh_tok) == null);
    try std.testing.expect(std.mem.find(u8, formatted, "access_token=[REDACTED]") != null);
    try std.testing.expect(std.mem.find(u8, formatted, "refresh_token=[REDACTED]") != null);

    session.deinit(fba.allocator());
    try std.testing.expect(std.mem.find(u8, &backing, access) == null);
    try std.testing.expect(std.mem.find(u8, &backing, refresh_tok) == null);

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
            .fail_index = fail_index,
            .resize_fail_index = 0,
        });
        if (Session.init(failing.allocator(), .{
            .base_url = "https://hs.example.org/base/",
            .user_id = "@alice:example.org",
            .device_id = "SYNTHDEV",
            .access_token = access,
            .refresh_token = refresh_tok,
            .expires_in_ms = 60000,
        })) |created| {
            var owned = created;
            owned.deinit(failing.allocator());
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expect(fail_index > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
}

const minimal_refresh_response = "{\"access_token\":\"synthetic_tok_access_v2\"}";
const full_refresh_response =
    \\{"access_token":"synthetic_tok_access_v2","refresh_token":"synthetic_tok_refresh_v2","expires_in_ms":120000,"org.example.extra":{"k":[1]}}
;

test "parseRefreshResponse decodes minimal and full responses and zeroes/redacts tokens" {
    const allocator = std.testing.allocator;
    {
        var tokens = try parseRefreshResponse(allocator, minimal_refresh_response, default_max_refresh_bytes);
        defer tokens.deinit(allocator);
        try std.testing.expectEqualStrings("synthetic_tok_access_v2", tokens.access_token);
        try std.testing.expect(tokens.refresh_token == null);
        try std.testing.expect(tokens.expires_in_ms == null);
    }
    {
        var tokens = try parseRefreshResponse(allocator, full_refresh_response, default_max_refresh_bytes);
        defer tokens.deinit(allocator);
        try std.testing.expectEqualStrings("synthetic_tok_access_v2", tokens.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_refresh_v2", tokens.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, 120000), tokens.expires_in_ms);

        var fmt_buf: [256]u8 = undefined;
        const formatted = try std.fmt.bufPrint(&fmt_buf, "{f}", .{tokens});
        try std.testing.expect(std.mem.find(u8, formatted, "synthetic_tok_access_v2") == null);
        try std.testing.expect(std.mem.find(u8, formatted, "synthetic_tok_refresh_v2") == null);
        try std.testing.expect(std.mem.find(u8, formatted, "access_token=[REDACTED]") != null);
        try std.testing.expect(std.mem.find(u8, formatted, "refresh_token=[REDACTED]") != null);
    }
    {
        const access = "synthetic_refresh_wipe_access_01";
        const refresh_tok = "synthetic_refresh_wipe_refresh_02";
        var backing: [2048]u8 = undefined;
        @memset(&backing, 0xaa);
        var fba = std.heap.FixedBufferAllocator.init(&backing);
        var tokens = try parseRefreshResponse(
            fba.allocator(),
            "{\"access_token\":\"" ++ access ++ "\",\"refresh_token\":\"" ++ refresh_tok ++ "\"}",
            default_max_refresh_bytes,
        );
        tokens.deinit(fba.allocator());
        try std.testing.expect(std.mem.find(u8, &backing, access) == null);
        try std.testing.expect(std.mem.find(u8, &backing, refresh_tok) == null);
    }
}

test "parseRefreshResponse rejects malformed, oversized and unsafe responses" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.ResponseTooLarge, parseRefreshResponse(allocator, minimal_refresh_response, 10));

    const deep = @as([140]u8, @splat('[')) ++ @as([140]u8, @splat(']'));
    const prefix = "{\"access_token\":\"t\"";
    for ([_][]const u8{
        "",
        "  ",
        "{",
        "[]",
        "null",
        "{}",
        minimal_refresh_response ++ " trailing",
        "{\"refresh_token\":\"r\"}",
        "{\"access_token\":null}",
        "{\"access_token\":\"\"}",
        "{\"access_token\":1}",
        "{\"access_token\":\"t\\r\\nX: 1\"}",
        "{\"access_token\":\"t ok\"}",
        "{\"access_token\":\"t\\u007f\"}",
        "{\"access_token\":\"tok é\"}",
        prefix ++ ",\"access_token\":\"t2\"}",
        prefix ++ ",\"refresh_token\":null}",
        prefix ++ ",\"refresh_token\":\"\"}",
        prefix ++ ",\"refresh_token\":1}",
        prefix ++ ",\"refresh_token\":\"r \"}",
        prefix ++ ",\"refresh_token\":\"r\\n\"}",
        prefix ++ ",\"expires_in_ms\":-1}",
        prefix ++ ",\"expires_in_ms\":-0}",
        prefix ++ ",\"expires_in_ms\":1.5}",
        prefix ++ ",\"expires_in_ms\":1e3}",
        prefix ++ ",\"expires_in_ms\":18446744073709551616}",
        prefix ++ ",\"expires_in_ms\":\"1000\"}",
        prefix ++ ",\"expires_in_ms\":true}",
        prefix ++ ",\"expires_in_ms\":null}",
        prefix ++ ",\"extra\":{\"a\":1,\"a\":2}}",
        prefix ++ ",\"extra\":" ++ deep ++ "}",
    }) |bad| {
        try std.testing.expectError(error.InvalidRefreshResponse, parseRefreshResponse(allocator, bad, default_max_refresh_bytes));
    }
}

test "refresh validates URL and token before I/O, sends JSON POST without headers or retries, and wipes buffers" {
    {
        var stub: StubTransport = .{ .result = .{ .err = error.ConnectionFailed } };
        const cases = [_]struct { url: []const u8, token: []const u8, policy: SchemePolicy, expected: std.meta.Tag(RefreshFailure) }{
            .{ .url = "not-a-url", .token = "synthetic_ref", .policy = .https_only, .expected = .invalid_base_url },
            .{ .url = "http://127.0.0.1:8008", .token = "synthetic_ref", .policy = .https_only, .expected = .insecure_base_url },
            .{ .url = "http://hs.example.org", .token = "synthetic_ref", .policy = .allow_loopback_http, .expected = .insecure_base_url },
            .{ .url = "https://hs.example.org", .token = "", .policy = .https_only, .expected = .invalid_refresh_token },
            .{ .url = "https://hs.example.org", .token = "bad\ntok", .policy = .https_only, .expected = .invalid_refresh_token },
            .{ .url = "https://hs.example.org", .token = "bad tok", .policy = .https_only, .expected = .invalid_refresh_token },
        };
        for (cases) |c| {
            var outcome = try refreshWith(&stub, std.testing.allocator, c.url, c.token, .{ .scheme_policy = c.policy });
            defer outcome.deinit(std.testing.allocator);
            try std.testing.expect(outcome == .failed);
            try std.testing.expectEqual(c.expected, std.meta.activeTag(outcome.failed));
        }
        try std.testing.expectEqual(@as(usize, 0), stub.post_calls);
    }

    const deadline = std.Io.Timeout.toDeadline(.{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }, std.testing.io);
    {
        var stub: StubTransport = .{
            .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = 200, .body = full_refresh_response } },
        };
        var outcome = try refreshWith(&stub, std.testing.allocator, "HTTPS://Matrix.Example.Org:8448/Sub/Path/", "synthetic_tok_refresh", .{
            .max_body_bytes = 4096,
            .timeout = deadline,
        });
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .refreshed);
        try std.testing.expectEqualStrings("synthetic_tok_access_v2", outcome.refreshed.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_refresh_v2", outcome.refreshed.refresh_token.?);
        try std.testing.expectEqual(@as(usize, 1), stub.post_calls);
        try std.testing.expectEqualStrings(HttpClient.json_content_type, stub.observed_content_type.?);
        try std.testing.expectEqualStrings("{\"refresh_token\":\"synthetic_tok_refresh\"}", stub.sentBody());
        try std.testing.expectEqual(@as(usize, 0), stub.observed_headers_len.?);
        try std.testing.expectEqual(@as(usize, 4096), stub.observed_max_bytes.?);
        try std.testing.expect(std.meta.eql(deadline, stub.observed_timeout.?));
        try std.testing.expect(stub.observed_redirects == null and stub.observed_retry == null);
    }

    // Request and response secret buffers are zeroed even on failure.
    {
        const req_secret = "synthetic_refresh_req_secret_wipe";
        const resp_secret = "synthetic_refresh_resp_secret_wipe";
        var backing: [2048]u8 = undefined;
        @memset(&backing, 0xaa);
        var fba = std.heap.FixedBufferAllocator.init(&backing);
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = 200, .body = "{\"access_token\":\"" ++ resp_secret ++ "\",\"expires_in_ms\":-1}" } },
        };
        var outcome = try refreshWith(&stub, fba.allocator(), "https://hs.example.org", req_secret, .{});
        defer outcome.deinit(fba.allocator());
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_refresh_response);
        try std.testing.expect(std.mem.find(u8, &backing, req_secret) == null);
        try std.testing.expect(std.mem.find(u8, &backing, resp_secret) == null);
    }
}

test "refresh classifies Matrix errors, legacy unsupported, transport failures and OOM" {
    const Expect = union(enum) { matrix: struct { status: u16, errcode: []const u8 }, status: u16, tag: std.meta.Tag(RefreshFailure) };
    const cases = [_]struct { status: u16, body: []const u8, expect: Expect }{
        .{ .status = 401, .body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid refresh token\"}", .expect = .{ .matrix = .{ .status = 401, .errcode = "M_UNKNOWN_TOKEN" } } },
        .{ .status = 404, .body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"OAuth only\"}", .expect = .{ .matrix = .{ .status = 404, .errcode = "M_UNRECOGNIZED" } } },
        .{ .status = 429, .body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":10}", .expect = .{ .matrix = .{ .status = 429, .errcode = "M_LIMIT_EXCEEDED" } } },
        .{ .status = 302, .body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"moved\"}", .expect = .{ .status = 302 } },
        .{ .status = 502, .body = "Bad Gateway", .expect = .{ .status = 502 } },
        .{ .status = 200, .body = "", .expect = .{ .tag = .invalid_refresh_response } },
    };
    for (cases) |c| {
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = c.status, .body = c.body } },
        };
        var outcome = try refreshWith(&stub, std.testing.allocator, "https://hs.example.org", "synthetic_ref", .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed);
        switch (c.expect) {
            .matrix => |m| {
                try std.testing.expect(outcome.failed == .matrix_error);
                try std.testing.expectEqual(m.status, outcome.failed.matrix_error.value.status);
                try std.testing.expectEqualStrings(m.errcode, outcome.failed.matrix_error.value.errcode);
                try std.testing.expectEqual(m.status == 404, outcome.legacyAuthUnsupported());
            },
            .status => |status| {
                try std.testing.expect(outcome.failed == .http_status);
                try std.testing.expectEqual(status, outcome.failed.http_status);
            },
            .tag => |tag| try std.testing.expectEqual(tag, std.meta.activeTag(outcome.failed)),
        }
    }

    for ([_]HttpClient.Error{ error.Canceled, error.ConcurrencyUnavailable }) |err| {
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/refresh",
            .result = .{ .err = err },
        };
        try std.testing.expectError(err, refreshWith(&stub, std.testing.allocator, "https://hs.example.org", "synthetic_ref", .{}));
    }

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{
            .fail_index = fail_index,
            .resize_fail_index = 0,
        });
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = 200, .body = full_refresh_response } },
        };
        if (refreshWith(&stub, failing.allocator(), "https://hs.example.org", "synthetic_ref", .{})) |outcome| {
            var owned = outcome;
            owned.deinit(failing.allocator());
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expect(fail_index > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
}

test "Session.refresh rotates tokens atomically, zeroes replaced secrets and preserves session on failure" {
    const allocator = std.testing.allocator;

    // Session without refresh_token fails locally before I/O.
    {
        var session = try Session.init(allocator, .{
            .base_url = "https://hs.example.org",
            .user_id = "@alice:example.org",
            .access_token = "synthetic_access_v1",
        });
        defer session.deinit(allocator);
        var stub: StubTransport = .{ .result = .{ .err = error.ConnectionFailed } };
        var outcome = try session.refreshWith(&stub, allocator, .{});
        defer outcome.deinit();
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_refresh_token);
        try std.testing.expectEqual(@as(usize, 0), stub.post_calls);
    }

    // Rotation replaces access_token + refresh_token + expires_in_ms and zeroes replaced secrets.
    {
        const old_access = "synthetic_old_access_wipe_01";
        const old_refresh = "synthetic_old_refresh_wipe_02";
        var backing: [4096]u8 = undefined;
        @memset(&backing, 0xaa);
        var fba = std.heap.FixedBufferAllocator.init(&backing);

        var session = try Session.init(fba.allocator(), .{
            .base_url = "https://hs.example.org/Sub/",
            .user_id = "@alice:example.org",
            .device_id = "SYNTHDEV",
            .access_token = old_access,
            .refresh_token = old_refresh,
            .expires_in_ms = 60000,
        });
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/Sub/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = 200, .body = full_refresh_response } },
        };
        var outcome = try session.refreshWith(&stub, fba.allocator(), .{});
        defer outcome.deinit();
        try std.testing.expect(outcome == .refreshed);
        try std.testing.expectEqualStrings("synthetic_tok_access_v2", session.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_refresh_v2", session.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, 120000), session.expires_in_ms);
        try std.testing.expect(std.mem.find(u8, &backing, old_access) == null);
        try std.testing.expect(std.mem.find(u8, &backing, old_refresh) == null);
        session.deinit(fba.allocator());
    }

    // Omitted refresh_token preserves previous refresh_token; omitted expires_in_ms clears expiry.
    {
        var session = try Session.init(allocator, .{
            .base_url = "https://hs.example.org",
            .user_id = "@alice:example.org",
            .device_id = "SYNTHDEV",
            .access_token = "synthetic_access_v1",
            .refresh_token = "synthetic_refresh_reusable",
            .expires_in_ms = 60000,
        });
        defer session.deinit(allocator);
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = 200, .body = minimal_refresh_response } },
        };
        var outcome = try session.refreshWith(&stub, allocator, .{});
        defer outcome.deinit();
        try std.testing.expect(outcome == .refreshed);
        try std.testing.expectEqualStrings("synthetic_tok_access_v2", session.access_token);
        try std.testing.expectEqualStrings("synthetic_refresh_reusable", session.refresh_token.?);
        try std.testing.expect(session.expires_in_ms == null);
    }

    // Failure leaves session intact and reports legacyAuthUnsupported when 404 M_UNRECOGNIZED.
    {
        var session = try Session.init(allocator, .{
            .base_url = "https://hs.example.org",
            .user_id = "@alice:example.org",
            .device_id = "SYNTHDEV",
            .access_token = "synthetic_access_v1",
            .refresh_token = "synthetic_refresh_v1",
            .expires_in_ms = 60000,
        });
        defer session.deinit(allocator);
        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = 404, .body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"OAuth only\"}" } },
        };
        var outcome = try session.refreshWith(&stub, allocator, .{});
        defer outcome.deinit();
        try std.testing.expect(outcome == .failed);
        try std.testing.expect(outcome.legacyAuthUnsupported());
        try std.testing.expectEqualStrings("synthetic_access_v1", session.access_token);
        try std.testing.expectEqualStrings("synthetic_refresh_v1", session.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, 60000), session.expires_in_ms);
    }

    // OOM sweep keeps session intact on every allocation failure and matches init/refresh/deinit allocator.
    var offset: usize = 0;
    while (true) : (offset += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{
            .fail_index = std.math.maxInt(usize),
            .resize_fail_index = std.math.maxInt(usize),
        });
        var session = try Session.init(failing.allocator(), .{
            .base_url = "https://hs.example.org",
            .user_id = "@alice:example.org",
            .device_id = "SYNTHDEV",
            .access_token = "synthetic_access_v1",
            .refresh_token = "synthetic_refresh_v1",
            .expires_in_ms = 60000,
        });
        failing.fail_index = failing.allocations + offset;
        failing.resize_fail_index = 0;

        var stub: StubTransport = .{
            .expected_url = "https://hs.example.org/_matrix/client/v3/refresh",
            .result = .{ .ok = .{ .status = 200, .body = full_refresh_response } },
        };
        if (session.refreshWith(&stub, failing.allocator(), .{})) |outcome| {
            var owned = outcome;
            try std.testing.expect(owned == .refreshed);
            owned.deinit();
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqualStrings("synthetic_tok_access_v2", session.access_token);
            try std.testing.expectEqualStrings("synthetic_tok_refresh_v2", session.refresh_token.?);
            session.deinit(failing.allocator());
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expect(offset > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqualStrings("synthetic_access_v1", session.access_token);
            try std.testing.expectEqualStrings("synthetic_refresh_v1", session.refresh_token.?);
            try std.testing.expectEqual(@as(?u64, 60000), session.expires_in_ms);
            session.deinit(failing.allocator());
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
}

test "ssoRedirectUrl preserves the base path and percent-encodes the redirect URL and IdP id" {
    const allocator = std.testing.allocator;
    const plain = try ssoRedirectUrl(allocator, "HTTPS://HS.example.org/base/", .https_only, "zatrix:/sso?a=1&b=%20", null);
    defer allocator.free(plain);
    try std.testing.expectEqualStrings(
        "https://hs.example.org/base/_matrix/client/v3/login/sso/redirect?redirectUrl=zatrix%3A%2Fsso%3Fa%3D1%26b%3D%2520",
        plain,
    );
    const idp = try ssoRedirectUrl(allocator, "http://127.0.0.1:8008", .allow_loopback_http, "http://[::1]:5000/cb#x", "a/b c?é");
    defer allocator.free(idp);
    try std.testing.expectEqualStrings(
        "http://127.0.0.1:8008/_matrix/client/v3/login/sso/redirect/a%2Fb%20c%3F%C3%A9?redirectUrl=http%3A%2F%2F%5B%3A%3A1%5D%3A5000%2Fcb%23x",
        idp,
    );
}

test "ssoRedirectUrl rejects unsafe base URLs, redirect URLs and IdP ids" {
    const allocator = std.testing.allocator;
    const ok = "https://app.example.org/cb";
    try std.testing.expectError(error.InsecureBaseUrl, ssoRedirectUrl(allocator, "http://127.0.0.1", .https_only, ok, null));
    try std.testing.expectError(error.InvalidBaseUrl, ssoRedirectUrl(allocator, "hs.example.org", .https_only, ok, null));
    for ([_][]const u8{
        "",                   "/relative",                    "app.example.org",          "javascript:alert(1)",
        "JavaScript:x",       "data:text/html,x",             "vbscript:x",               "file:///etc/passwd",
        "http://example.org", "http://localhost@example.org", "http://user@127.0.0.1/cb", "https://user@app.example.org/cb",
        "https:/nohost",      "zatrix:/a b",                  "zatrix:/a\n",              "zatrix:/\x00",
    }) |redirect| {
        try std.testing.expectError(error.InvalidRedirectUrl, ssoRedirectUrl(allocator, "https://hs.example.org", .https_only, redirect, null));
    }
    for ([_][]const u8{ "", ".", "..", "a\x00", "a\r", "a\n", "\xff" }) |idp| {
        try std.testing.expectError(error.InvalidIdpId, ssoRedirectUrl(allocator, "https://hs.example.org", .https_only, ok, idp));
    }
}

test "extractSsoLoginTokenAlloc decodes exactly one loginToken before the fragment" {
    const allocator = std.testing.allocator;
    const token = try extractSsoLoginTokenAlloc(allocator, "zatrix:/sso?x=1&loginToken=syn%2Bth+etic%3d#loginToken=other");
    defer {
        std.crypto.secureZero(u8, token);
        allocator.free(token);
    }
    try std.testing.expectEqualStrings("syn+th+etic=", token);

    const cases = [_]struct { url: []const u8, err: ExtractSsoTokenError }{
        .{ .url = "", .err = error.InvalidCallbackUrl },
        .{ .url = "no-scheme?loginToken=a", .err = error.InvalidCallbackUrl },
        .{ .url = "zatrix:/sso?loginToken=a b", .err = error.InvalidCallbackUrl },
        .{ .url = "zatrix:/sso", .err = error.MissingLoginToken },
        .{ .url = "zatrix:/sso#?loginToken=a", .err = error.MissingLoginToken },
        .{ .url = "zatrix:/sso?logintoken=a", .err = error.MissingLoginToken },
        .{ .url = "zatrix:/sso?loginToken=a&loginToken=a", .err = error.DuplicateLoginToken },
        .{ .url = "zatrix:/sso?loginToken=", .err = error.InvalidLoginToken },
        .{ .url = "zatrix:/sso?loginToken", .err = error.InvalidLoginToken },
        .{ .url = "zatrix:/sso?loginToken=%", .err = error.InvalidLoginToken },
        .{ .url = "zatrix:/sso?loginToken=%4", .err = error.InvalidLoginToken },
        .{ .url = "zatrix:/sso?loginToken=%+1", .err = error.InvalidLoginToken },
        .{ .url = "zatrix:/sso?loginToken=%00", .err = error.InvalidLoginToken },
        .{ .url = "zatrix:/sso?loginToken=%ff", .err = error.InvalidLoginToken },
    };
    for (cases) |case| try std.testing.expectError(case.err, extractSsoLoginTokenAlloc(allocator, case.url));
}

fn expectNoLeaksUnderOom(comptime func: fn (std.mem.Allocator) anyerror!void) !void {
    // Not checkAllAllocationFailures: see the getLoginFlows OOM sweep above.
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (func(failing.allocator())) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expect(fail_index > 0);
            return;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        }
    }
}

const available_url = "https://hs.example.org/_matrix/client/v3/register/available?username=alice";
const register_url = "https://hs.example.org/_matrix/client/v3/register";
const registered_body = "{\"user_id\":\"@alice:example.org\"}";
const uia_body = "{\"flows\":[{\"stages\":[\"m.login.registration_token\",\"m.login.dummy\"]}],\"session\":\"synthetic-session\"}";

test "checkUsernameAvailable validates the URL and username before network I/O" {
    for ([_][]const u8{ "", "a\x00b", "a\rb", "a\nb", "\xff" }) |username| {
        var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 200, .body = "{\"available\":true}" } } };
        var outcome = try checkUsernameAvailableWith(&stub, std.testing.allocator, "https://hs.example.org", username, .{});
        defer outcome.deinit();
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_username);
        try std.testing.expectEqual(0, stub.get_calls);
    }
    for ([_]struct { url: []const u8, tag: std.meta.Tag(AvailabilityFailure) }{
        .{ .url = "http://127.0.0.1:8008", .tag = .insecure_base_url },
        .{ .url = "not a url", .tag = .invalid_base_url },
    }) |case| {
        var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 200, .body = "{\"available\":true}" } } };
        var outcome = try checkUsernameAvailableWith(&stub, std.testing.allocator, case.url, "alice", .{});
        defer outcome.deinit();
        try std.testing.expectEqual(case.tag, std.meta.activeTag(outcome.failed));
        try std.testing.expectEqual(0, stub.get_calls);
    }
}

test "checkUsernameAvailable encodes the username and forwards GET options without redirects" {
    var stub: StubTransport = .{
        .expected_url = "https://matrix.example.org/Sub/_matrix/client/v3/register/available?username=a%20b%26c%3D%C3%A9",
        .result = .{ .ok = .{ .status = 200, .body = "{\"available\":true,\"org.example\":1}" } },
    };
    const retry: HttpClient.RetryPolicy = .{ .max_retries = 2, .initial_delay_ms = 1, .max_delay_ms = 2 };
    var outcome = try checkUsernameAvailableWith(&stub, std.testing.allocator, "https://matrix.example.org/Sub/", "a b&c=é", .{
        .max_body_bytes = 512,
        .retry = retry,
    });
    defer outcome.deinit();
    try std.testing.expect(outcome.available);
    try std.testing.expectEqual(HttpClient.RedirectPolicy.none, stub.observed_redirects.?);
    try std.testing.expectEqual(retry, stub.observed_retry.?);
    try std.testing.expectEqual(512, stub.observed_max_bytes.?);
    try std.testing.expectEqual(0, stub.observed_headers_len.?);
}

test "checkUsernameAvailable classifies responses, Matrix errors and transport failures" {
    const Tag = std.meta.Tag(AvailabilityFailure);
    const deep = @as([200]u8, @splat('[')) ++ @as([200]u8, @splat(']'));
    for ([_][]const u8{
        "",
        "{}",
        "[]",
        "{\"available\":1}",
        "{\"available\":\"true\"}",
        "{\"available\":null}",
        "{\"available\":true,\"available\":true}",
        "{\"available\":true} true",
        "{\"available\":true,\"x\":" ++ deep ++ "}",
    }) |body| {
        var stub: StubTransport = .{ .expected_url = available_url, .result = .{ .ok = .{ .status = 200, .body = body } } };
        var outcome = try checkUsernameAvailableWith(&stub, std.testing.allocator, "https://hs.example.org", "alice", .{});
        defer outcome.deinit();
        try std.testing.expectEqual(Tag.invalid_response, std.meta.activeTag(outcome.failed));
    }
    for ([_]struct { status: u16, errcode: []const u8 }{
        .{ .status = 400, .errcode = "M_USER_IN_USE" },
        .{ .status = 400, .errcode = "M_INVALID_USERNAME" },
        .{ .status = 400, .errcode = "M_EXCLUSIVE" },
        .{ .status = 404, .errcode = "M_UNRECOGNIZED" },
    }) |case| {
        var buf: [128]u8 = undefined;
        const body = try std.fmt.bufPrint(&buf, "{{\"errcode\":\"{s}\",\"error\":\"x\"}}", .{case.errcode});
        var stub: StubTransport = .{ .expected_url = available_url, .result = .{ .ok = .{ .status = case.status, .body = body } } };
        var outcome = try checkUsernameAvailableWith(&stub, std.testing.allocator, "https://hs.example.org", "alice", .{});
        defer outcome.deinit();
        try std.testing.expectEqualStrings(case.errcode, outcome.failed.matrix_error.value.errcode);
        try std.testing.expectEqual(case.status == 404, outcome.legacyAuthUnsupported());
    }
    {
        var stub: StubTransport = .{ .expected_url = available_url, .result = .{ .err = error.Timeout } };
        var outcome = try checkUsernameAvailableWith(&stub, std.testing.allocator, "https://hs.example.org", "alice", .{});
        defer outcome.deinit();
        try std.testing.expectEqual(TransportFailure.timeout, outcome.failed.transport);
    }
    {
        var stub: StubTransport = .{ .expected_url = available_url, .result = .{ .err = error.Canceled } };
        try std.testing.expectError(error.Canceled, checkUsernameAvailableWith(&stub, std.testing.allocator, "https://hs.example.org", "alice", .{}));
    }
    {
        var stub: StubTransport = .{ .expected_url = available_url, .result = .{ .ok = .{ .status = 200, .body = "{\"available\":true}" } } };
        var outcome = try checkUsernameAvailableWith(&stub, std.testing.allocator, "https://hs.example.org", "alice", .{ .max_body_bytes = 4 });
        defer outcome.deinit();
        try std.testing.expectEqual(Tag.response_too_large, std.meta.activeTag(outcome.failed));
    }
}

fn expectRegisterBody(expected: []const u8, request: RegisterRequest) !void {
    const body = try serializeExact(std.testing.allocator, request);
    defer freeSecret(std.testing.allocator, body);
    try std.testing.expectEqualStrings(expected, body);
}

test "RegisterRequest serializes optional fields and UIA stages" {
    try expectRegisterBody("{}", RegisterRequest{});
    try expectRegisterBody("{}", RegisterRequest{ .kind = .guest });
    try expectRegisterBody(
        \\{"username":"a\"b","password":"p\\w\n","device_id":"SYNTHDEV","initial_device_display_name":"Zig","inhibit_login":true,"refresh_token":true,"auth":{"type":"m.login.registration_token","token":"synthetic-token","session":"s"}}
    , RegisterRequest{
        .username = "a\"b",
        .password = "p\\w\n",
        .device_id = "SYNTHDEV",
        .initial_device_display_name = "Zig",
        .inhibit_login = true,
        .refresh_token = true,
        .auth = .{ .registration_token = .{ .token = "synthetic-token", .session = "s" } },
    });
    try expectRegisterBody(
        \\{"auth":{"type":"m.login.dummy"}}
    , RegisterRequest{ .auth = .{ .dummy = .{} } });
}

test "register rejects invalid URLs and requests before network I/O" {
    var requests: std.ArrayList(RegisterRequest) = .empty;
    defer requests.deinit(std.testing.allocator);
    for ([_][]const u8{ "", "a\x00b", "\xff" }) |bad| {
        try requests.appendSlice(std.testing.allocator, &.{
            .{ .username = bad },
            .{ .password = bad },
            .{ .device_id = bad },
            .{ .initial_device_display_name = bad },
            .{ .auth = .{ .dummy = .{ .session = bad } } },
            .{ .auth = .{ .registration_token = .{ .token = bad } } },
        });
    }
    try requests.appendSlice(std.testing.allocator, &.{ .{ .username = "a\rb" }, .{ .username = "a\nb" } });
    for (requests.items) |request| {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", request, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_request);
        try std.testing.expectEqual(0, stub.post_calls);
    }
    for ([_]struct { url: []const u8, tag: std.meta.Tag(RegisterFailure) }{
        .{ .url = "http://127.0.0.1:8008", .tag = .insecure_base_url },
        .{ .url = "https://user:pw@hs.example.org", .tag = .invalid_base_url },
    }) |case| {
        var stub: StubTransport = .{ .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
        var outcome = try registerWith(&stub, std.testing.allocator, case.url, .{}, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expectEqual(case.tag, std.meta.activeTag(outcome.failed));
        try std.testing.expectEqual(0, stub.post_calls);
    }
}

test "register posts JSON to the user or guest endpoint and decodes the session or the bare user" {
    const request: RegisterRequest = .{ .username = "alice", .password = "synthetic-password" };
    {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org/", request, .{ .max_body_bytes = 4096 });
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("SYNTHDEV", outcome.authenticated.device_id);
        try std.testing.expectEqualStrings("{\"username\":\"alice\",\"password\":\"synthetic-password\"}", stub.sentBody());
        try std.testing.expectEqualStrings(HttpClient.json_content_type, stub.observed_content_type.?);
        try std.testing.expectEqual(0, stub.observed_headers_len.?);
        try std.testing.expectEqual(4096, stub.observed_max_bytes.?);
        try std.testing.expect(stub.observed_redirects == null and stub.observed_retry == null);
    }
    {
        var stub: StubTransport = .{ .expected_url = register_url ++ "?kind=guest", .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{ .kind = .guest }, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .authenticated);
        try std.testing.expectEqualStrings("{}", stub.sentBody());
    }
    {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 200, .body = registered_body } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{ .inhibit_login = true }, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("alice", outcome.registered.userId().localpart);
    }
    // Without `inhibit_login` a bare `user_id` is not a session.
    {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 200, .body = registered_body } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{}, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_register_response);
    }
    for ([_][]const u8{ "", "{}", "[]", "{\"user_id\":1}", "{\"user_id\":[65]}", "{\"user_id\":\"alice\"}", "{\"user_id\":\"@a:b\",\"user_id\":\"@a:b\"}" }) |body| {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 200, .body = body } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{ .inhibit_login = true }, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_register_response);
    }
}

test "register separates UIA challenges from Matrix errors, statuses and transport failures" {
    {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 401, .body = uia_body } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{}, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expectEqualStrings("synthetic-session", outcome.uia_required.session.?);
        try std.testing.expectEqualStrings("m.login.registration_token", outcome.uia_required.nextStageForFlow(0).?);
    }
    for ([_]struct { status: u16, body: []const u8, errcode: ?[]const u8 }{
        .{ .status = 401, .body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"x\"}", .errcode = "M_UNKNOWN_TOKEN" },
        .{ .status = 401, .body = "{\"flows\":1}", .errcode = null },
        .{ .status = 401, .body = "", .errcode = null },
        // Only HTTP 401 carries UIA.
        .{ .status = 403, .body = uia_body, .errcode = null },
        .{ .status = 403, .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Registration has been disabled\"}", .errcode = "M_FORBIDDEN" },
        .{ .status = 400, .body = "{\"errcode\":\"M_USER_IN_USE\",\"error\":\"x\"}", .errcode = "M_USER_IN_USE" },
        .{ .status = 404, .body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"x\"}", .errcode = "M_UNRECOGNIZED" },
        .{ .status = 302, .body = "", .errcode = null },
    }) |case| {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = case.status, .body = case.body } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{}, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed);
        if (case.errcode) |errcode| {
            try std.testing.expectEqualStrings(errcode, outcome.failed.matrix_error.value.errcode);
        } else {
            try std.testing.expectEqual(case.status, outcome.failed.http_status);
        }
        try std.testing.expectEqual(case.status == 404, outcome.legacyAuthUnsupported());
        try std.testing.expectEqual(1, stub.post_calls);
    }
    {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .err = error.ConnectionFailed } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{}, .{});
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expectEqual(TransportFailure.connection_failed, outcome.failed.transport);
        try std.testing.expectEqual(1, stub.post_calls);
    }
    for ([_]HttpClient.Error{ error.Canceled, error.ConcurrencyUnavailable }) |err| {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .err = err } };
        try std.testing.expectError(err, registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{}, .{}));
    }
    {
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 401, .body = uia_body } } };
        var outcome = try registerWith(&stub, std.testing.allocator, "https://hs.example.org", .{}, .{ .max_body_bytes = 8 });
        defer outcome.deinit(std.testing.allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
    }
}

test "register formatting redacts the password and UIA secrets" {
    var buf: [256]u8 = undefined;
    const request: RegisterRequest = .{
        .username = "synthetic-name",
        .password = "synthetic-password",
        .initial_device_display_name = "synthetic-display",
        .auth = .{ .registration_token = .{ .token = "synthetic-token" } },
    };
    const text = try std.fmt.bufPrint(&buf, "{f}", .{request});
    try std.testing.expect(std.mem.find(u8, text, "synthetic") == null);
    try std.testing.expect(std.mem.find(u8, text, "m.login.registration_token(token=[REDACTED])") != null);
}

/// Checks that no freed or live byte of the backing buffer still holds `secret`.
fn expectWiped(buffer: []const u8, secret: []const u8) !void {
    try std.testing.expect(std.mem.find(u8, buffer, secret) == null);
}

test "register wipes the serialized request, response and parser buffers" {
    const responses = [_]struct { status: u16, body: []const u8, request: RegisterRequest }{
        .{
            .status = 200,
            .body = "{\"user_id\":\"@alice:example.org\",\"access_token\":\"secretresponsetoken\",\"device_id\":\"D\",\"refresh_token\":\"secretrefreshtoken\"}",
            .request = .{},
        },
        // A server that ignores `inhibit_login` still sends tokens.
        .{
            .status = 200,
            .body = "{\"user_id\":\"@alice:example.org\",\"access_token\":\"secretresponsetoken\"}",
            .request = .{ .inhibit_login = true },
        },
        .{ .status = 401, .body = uia_body, .request = .{} },
    };
    for (responses) |case| {
        var backing: [32 * 1024]u8 = undefined;
        @memset(&backing, 0);
        var fba = std.heap.FixedBufferAllocator.init(&backing);
        var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = case.status, .body = case.body } } };
        var request = case.request;
        request.password = "secretpassword";
        request.auth = .{ .registration_token = .{ .token = "secretuiatoken" } };
        var outcome = try registerWith(&stub, fba.allocator(), "https://hs.example.org", request, .{});
        outcome.deinit(fba.allocator());
        for ([_][]const u8{ "secretpassword", "secretuiatoken", "secretresponsetoken", "secretrefreshtoken" }) |secret| {
            try expectWiped(&backing, secret);
        }
    }
}

test "checkUsernameAvailable and register clean up after every allocation failure" {
    try expectNoLeaksUnderOom(struct {
        fn call(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .expected_url = available_url, .result = .{ .ok = .{ .status = 200, .body = "{\"available\":true}" } } };
            var outcome = try checkUsernameAvailableWith(&stub, allocator, "https://hs.example.org", "alice", .{});
            defer outcome.deinit();
            try std.testing.expect(outcome == .available);
        }
    }.call);
    try expectNoLeaksUnderOom(struct {
        fn call(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 401, .body = uia_body } } };
            var outcome = try registerWith(&stub, allocator, "https://hs.example.org", .{ .password = "p" }, .{});
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome == .uia_required);
        }
    }.call);
    try expectNoLeaksUnderOom(struct {
        fn call(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 200, .body = minimal_login_response } } };
            var outcome = try registerWith(&stub, allocator, "https://hs.example.org", .{}, .{});
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome == .authenticated);
        }
    }.call);
    try expectNoLeaksUnderOom(struct {
        fn call(allocator: std.mem.Allocator) !void {
            var stub: StubTransport = .{ .expected_url = register_url, .result = .{ .ok = .{ .status = 200, .body = registered_body } } };
            var outcome = try registerWith(&stub, allocator, "https://hs.example.org", .{ .inhibit_login = true }, .{});
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome == .registered);
        }
    }.call);
}
