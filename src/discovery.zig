const std = @import("std");
const root = @import("root.zig");
const HttpClient = @import("HttpClient.zig");
const ServerName = @import("ServerName.zig");

pub const default_max_well_known_bytes: usize = 64 * 1024;
pub const default_max_versions_bytes: usize = 64 * 1024;
pub const default_well_known_redirects: HttpClient.RedirectPolicy = .{ .follow = 5 };
pub const max_base_url_bytes: usize = 2048;

const well_known_path = "/.well-known/matrix/client";
const versions_path = "/_matrix/client/versions";

pub const SchemePolicy = enum {
    /// Require `https://`. Rejects `http://` even on loopback hosts.
    https_only,
    /// Allow `https://`, and allow `http://` only for explicit loopback hosts
    /// (`localhost` or `127.0.0.0/8`). Non-loopback `http://` is still rejected.
    allow_loopback_http,
};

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

pub const PromptReason = union(enum) {
    http_status: u16,
    empty_body,
    response_too_large,
    invalid_json,
    missing_homeserver,
    missing_base_url,
    transport: TransportFailure,
};

pub const ErrorReason = union(enum) {
    invalid_base_url,
    insecure_base_url,
    http_status: u16,
    response_too_large,
    invalid_versions,
    transport: TransportFailure,
};

pub const UnstableFeature = struct {
    name: []u8,
    enabled: bool,
};

pub const Versions = struct {
    versions: [][]u8,
    unstable_features: []UnstableFeature,

    /// Releases all buffers owned by `Versions` using the allocator that created it.
    pub fn deinit(self: *Versions, allocator: std.mem.Allocator) void {
        for (self.versions) |item| allocator.free(item);
        allocator.free(self.versions);
        for (self.unstable_features) |feature| allocator.free(feature.name);
        allocator.free(self.unstable_features);
        self.* = undefined;
    }

    pub fn supportsVersion(self: Versions, target: []const u8) bool {
        for (self.versions) |item| {
            if (std.mem.eql(u8, item, target)) return true;
        }
        return false;
    }

    pub fn supportsUnstableFeature(self: Versions, name: []const u8) bool {
        for (self.unstable_features) |feature| {
            if (feature.enabled and std.mem.eql(u8, feature.name, name)) return true;
        }
        return false;
    }
};

pub const Homeserver = struct {
    /// Validated, normalized homeserver base URL without trailing slash (preserves base path).
    base_url: []u8,
    /// Verified `/_matrix/client/versions` payload.
    versions: Versions,

    /// Releases all buffers owned by `Homeserver` using the allocator that created it.
    pub fn deinit(self: *Homeserver, allocator: std.mem.Allocator) void {
        allocator.free(self.base_url);
        self.versions.deinit(allocator);
        self.* = undefined;
    }
};

pub const WellKnownOutcome = union(enum) {
    /// Normalized HTTPS `m.homeserver.base_url` ready for `/_matrix/client/versions` validation.
    homeserver_url: []u8,
    /// Matrix v1.19 `IGNORE`: well-known endpoint returned HTTP 404.
    ignore,
    /// Matrix v1.19 `FAIL_PROMPT`: well-known data was unavailable, empty, invalid or missing `m.homeserver.base_url`.
    fail_prompt: PromptReason,
    /// Matrix v1.19 `FAIL_ERROR`: `m.homeserver.base_url` failed validation or used a disallowed scheme.
    fail_error: ErrorReason,

    pub fn deinit(self: *WellKnownOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .homeserver_url => |url| allocator.free(url),
            .ignore, .fail_prompt, .fail_error => {},
        }
        self.* = undefined;
    }
};

pub const ValidationOutcome = union(enum) {
    valid: Homeserver,
    failed: ErrorReason,

    pub fn deinit(self: *ValidationOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .valid => |*homeserver| homeserver.deinit(allocator),
            .failed => {},
        }
        self.* = undefined;
    }
};

pub const Outcome = union(enum) {
    /// Well-known discovery succeeded and `/_matrix/client/versions` verified.
    discovered: Homeserver,
    /// Matrix v1.19 `IGNORE`: well-known endpoint returned HTTP 404.
    ignore,
    /// Matrix v1.19 `FAIL_PROMPT`: well-known lookup failed or lacked usable homeserver configuration.
    fail_prompt: PromptReason,
    /// Matrix v1.19 `FAIL_ERROR`: discovered homeserver URL failed validation or `/_matrix/client/versions`.
    fail_error: ErrorReason,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .discovered => |*homeserver| homeserver.deinit(allocator),
            .ignore, .fail_prompt, .fail_error => {},
        }
        self.* = undefined;
    }
};

pub const DiscoverOptions = struct {
    max_well_known_bytes: usize = default_max_well_known_bytes,
    max_versions_bytes: usize = default_max_versions_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    well_known_redirects: HttpClient.RedirectPolicy = default_well_known_redirects,
};

pub const ValidateOptions = struct {
    scheme_policy: SchemePolicy = .https_only,
    max_versions_bytes: usize = default_max_versions_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const WellKnownUrlError = error{ InvalidServerName, OutOfMemory };
pub const BaseUrlError = error{ InvalidBaseUrl, InsecureBaseUrl, OutOfMemory };
pub const VersionsError = error{ InvalidVersions, ResponseTooLarge, OutOfMemory };
pub const ValidateError = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };
pub const DiscoverError = error{ InvalidServerName, Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Builds `https://<server>/.well-known/matrix/client` from a validated `ServerName`.
/// Caller owns the returned slice.
pub fn wellKnownUrl(allocator: std.mem.Allocator, server: ServerName) WellKnownUrlError![]u8 {
    const parsed = ServerName.parse(server.bytes) catch return error.InvalidServerName;
    if (parsed.port) |port| {
        if (port == 0) return error.InvalidServerName;
    }
    return std.fmt.allocPrint(allocator, "https://{s}{s}", .{ server.bytes, well_known_path });
}

/// Validates and normalizes a homeserver base URL according to `policy`.
/// Lowercases scheme and ASCII host, strips trailing slashes and preserves any base path.
/// Rejects userinfo, query, fragment, dot segments, control bytes and disallowed schemes.
/// Caller owns the returned slice.
pub fn validateBaseUrl(
    allocator: std.mem.Allocator,
    raw_url: []const u8,
    policy: SchemePolicy,
) BaseUrlError![]u8 {
    if (raw_url.len == 0 or raw_url.len > max_base_url_bytes) return error.InvalidBaseUrl;
    for (raw_url) |byte| {
        if (byte <= 0x20 or byte >= 0x7f or byte == '\\') return error.InvalidBaseUrl;
    }

    const uri = std.Uri.parse(raw_url) catch return error.InvalidBaseUrl;
    const is_https = std.ascii.eqlIgnoreCase(uri.scheme, "https");
    const is_http = std.ascii.eqlIgnoreCase(uri.scheme, "http");
    if (!is_https and !is_http) return error.InvalidBaseUrl;

    if (uri.user != null or uri.password != null) return error.InvalidBaseUrl;
    if (uri.query != null or uri.fragment != null) return error.InvalidBaseUrl;
    if (uri.port) |port| {
        if (port == 0) return error.InvalidBaseUrl;
    }

    const host_component = uri.host orelse return error.InvalidBaseUrl;
    const raw_host = switch (host_component) {
        .raw, .percent_encoded => |slice| slice,
    };
    if (raw_host.len == 0 or std.mem.findScalar(u8, raw_host, '%') != null) {
        return error.InvalidBaseUrl;
    }

    var host_buf: [std.Io.net.HostName.max_len]u8 = undefined;
    const validated_host = std.Io.net.HostName.fromUri(uri, &host_buf) catch return error.InvalidBaseUrl;
    try validateHostNumericRules(validated_host.bytes);

    const raw_path = switch (uri.path) {
        .raw, .percent_encoded => |slice| slice,
    };
    if (raw_path.len > 0 and raw_path[0] != '/') return error.InvalidBaseUrl;
    const trimmed_path = std.mem.trimEnd(u8, raw_path, "/");
    try validateBasePath(trimmed_path);

    if (is_http) {
        switch (policy) {
            .https_only => return error.InsecureBaseUrl,
            .allow_loopback_http => if (!isLoopbackHost(validated_host.bytes)) return error.InsecureBaseUrl,
        }
    }

    const scheme: []const u8 = if (is_https) "https" else "http";
    var port_buf: [6]u8 = undefined;
    const port_suffix: []const u8 = if (uri.port) |port|
        std.fmt.bufPrint(&port_buf, ":{d}", .{port}) catch unreachable
    else
        "";

    const total_len = scheme.len + 3 + validated_host.bytes.len + port_suffix.len + trimmed_path.len;
    const out = try allocator.alloc(u8, total_len);
    var pos: usize = 0;

    @memcpy(out[pos .. pos + scheme.len], scheme);
    pos += scheme.len;
    @memcpy(out[pos .. pos + 3], "://");
    pos += 3;
    for (validated_host.bytes) |ch| {
        out[pos] = std.ascii.toLower(ch);
        pos += 1;
    }
    @memcpy(out[pos .. pos + port_suffix.len], port_suffix);
    pos += port_suffix.len;
    @memcpy(out[pos .. pos + trimmed_path.len], trimmed_path);
    return out;
}

/// Builds `<normalized_base_url>/_matrix/client/versions`, preserving any base path.
/// Caller owns the returned slice.
pub fn versionsUrl(
    allocator: std.mem.Allocator,
    raw_base_url: []const u8,
    policy: SchemePolicy,
) BaseUrlError![]u8 {
    const normalized = try validateBaseUrl(allocator, raw_base_url, policy);
    defer allocator.free(normalized);
    return appendVersionsPath(allocator, normalized);
}

/// Evaluates an HTTP response from `/.well-known/matrix/client` per Matrix v1.19 §4.1.
/// Ignores `Content-Type`, tolerates unknown fields and enforces HTTPS-only `m.homeserver.base_url`.
/// Caller owns any `homeserver_url` returned in `WellKnownOutcome` and must call `deinit`.
pub fn parseWellKnownResponse(
    allocator: std.mem.Allocator,
    status: u16,
    body: []const u8,
    max_bytes: usize,
) std.mem.Allocator.Error!WellKnownOutcome {
    if (status == 404) return .ignore;
    if (status != 200) return .{ .fail_prompt = .{ .http_status = status } };
    if (body.len == 0) return .{ .fail_prompt = .empty_body };
    if (body.len > max_bytes) return .{ .fail_prompt = .response_too_large };

    const doc = root.parseJson(allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .fail_prompt = .invalid_json },
    };
    defer doc.deinit();

    if (doc.value != .object) return .{ .fail_prompt = .invalid_json };
    const homeserver_val = doc.value.object.get("m.homeserver") orelse return .{ .fail_prompt = .missing_homeserver };
    if (homeserver_val != .object) return .{ .fail_prompt = .missing_homeserver };

    const base_url_val = homeserver_val.object.get("base_url") orelse return .{ .fail_prompt = .missing_base_url };
    if (base_url_val != .string or base_url_val.string.len == 0) {
        return .{ .fail_prompt = .missing_base_url };
    }

    const normalized = validateBaseUrl(allocator, base_url_val.string, .https_only) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .fail_error = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .fail_error = .insecure_base_url },
    };
    return .{ .homeserver_url = normalized };
}

/// Parses a `GET /_matrix/client/versions` JSON response body into a caller-owned `Versions`.
/// Rejects empty `versions` arrays, malformed types, duplicate keys, deep nesting and oversized input.
pub fn parseVersions(
    allocator: std.mem.Allocator,
    body: []const u8,
    max_bytes: usize,
) VersionsError!Versions {
    if (body.len > max_bytes) return error.ResponseTooLarge;
    if (body.len == 0) return error.InvalidVersions;

    const doc = root.parseJson(allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidVersions,
    };
    defer doc.deinit();

    if (doc.value != .object) return error.InvalidVersions;
    const versions_val = doc.value.object.get("versions") orelse return error.InvalidVersions;
    if (versions_val != .array or versions_val.array.items.len == 0) return error.InvalidVersions;

    for (versions_val.array.items) |item| {
        if (item != .string or item.string.len == 0 or std.mem.findScalar(u8, item.string, 0) != null) {
            return error.InvalidVersions;
        }
    }

    var unstable_map: ?std.json.ObjectMap = null;
    if (doc.value.object.get("unstable_features")) |features_val| {
        if (features_val != .object) return error.InvalidVersions;
        var it = features_val.object.iterator();
        while (it.next()) |entry| {
            if (entry.key_ptr.*.len == 0 or std.mem.findScalar(u8, entry.key_ptr.*, 0) != null) {
                return error.InvalidVersions;
            }
            if (entry.value_ptr.* != .bool) return error.InvalidVersions;
        }
        unstable_map = features_val.object;
    }

    const versions_slice = try allocator.alloc([]u8, versions_val.array.items.len);
    var versions_filled: usize = 0;
    errdefer {
        for (versions_slice[0..versions_filled]) |item| allocator.free(item);
        allocator.free(versions_slice);
    }
    for (versions_val.array.items) |item| {
        versions_slice[versions_filled] = try allocator.dupe(u8, item.string);
        versions_filled += 1;
    }

    const feature_count = if (unstable_map) |map| map.count() else 0;
    const features_slice = try allocator.alloc(UnstableFeature, feature_count);
    var features_filled: usize = 0;
    errdefer {
        for (features_slice[0..features_filled]) |feature| allocator.free(feature.name);
        allocator.free(features_slice);
    }
    if (unstable_map) |map| {
        var it = map.iterator();
        while (it.next()) |entry| {
            features_slice[features_filled] = .{
                .name = try allocator.dupe(u8, entry.key_ptr.*),
                .enabled = entry.value_ptr.bool,
            };
            features_filled += 1;
        }
    }

    return .{
        .versions = versions_slice,
        .unstable_features = features_slice,
    };
}

/// Validates an explicit homeserver URL and verifies `GET <base_url>/_matrix/client/versions`.
/// Defaults to HTTPS-only; pass `.scheme_policy = .allow_loopback_http` for local Synapse on loopback.
/// Caller owns any `Homeserver` returned inside `ValidationOutcome` and must call `deinit`.
pub fn validateHomeserver(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    options: ValidateOptions,
) ValidateError!ValidationOutcome {
    return validateHomeserverWith(client, allocator, base_url, options);
}

/// Performs Matrix v1.19 homeserver discovery for `server`:
/// fetches `https://<server>/.well-known/matrix/client` (HTTPS only, bounded redirects),
/// classifies `IGNORE` / `FAIL_PROMPT` / `FAIL_ERROR`, validates the discovered HTTPS `base_url`
/// and verifies `/_matrix/client/versions` under one shared deadline.
/// Caller owns any `Homeserver` returned in `.discovered` and must call `deinit`.
pub fn discover(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    server: ServerName,
    options: DiscoverOptions,
) DiscoverError!Outcome {
    const overall_timeout = options.timeout.toDeadline(client.client.io);
    return discoverWith(client, allocator, server, .{
        .max_well_known_bytes = options.max_well_known_bytes,
        .max_versions_bytes = options.max_versions_bytes,
        .timeout = overall_timeout,
        .well_known_redirects = options.well_known_redirects,
    });
}

fn validateHomeserverWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    base_url: []const u8,
    options: ValidateOptions,
) ValidateError!ValidationOutcome {
    const normalized = validateBaseUrl(allocator, base_url, options.scheme_policy) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    return verifyNormalizedHomeserverWith(transport, allocator, normalized, options.max_versions_bytes, options.timeout);
}

fn verifyNormalizedHomeserverWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    normalized_base_url: []u8,
    max_versions_bytes: usize,
    timeout: std.Io.Timeout,
) ValidateError!ValidationOutcome {
    var owned_base_url: ?[]u8 = normalized_base_url;
    defer if (owned_base_url) |url| allocator.free(url);

    const target_url = try appendVersionsPath(allocator, normalized_base_url);
    defer allocator.free(target_url);

    var response = transport.get(allocator, target_url, .{
        .max_body_bytes = max_versions_bytes,
        .timeout = timeout,
        .redirects = .none,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = mapTransportError(err) } },
    };
    defer response.deinit(allocator);

    if (response.status != 200) {
        return .{ .failed = .{ .http_status = response.status } };
    }

    const versions = parseVersions(allocator, response.body, max_versions_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        error.InvalidVersions => return .{ .failed = .invalid_versions },
    };

    const base_url = owned_base_url.?;
    owned_base_url = null;
    return .{ .valid = .{
        .base_url = base_url,
        .versions = versions,
    } };
}

fn discoverWith(
    transport: anytype,
    allocator: std.mem.Allocator,
    server: ServerName,
    options: DiscoverOptions,
) DiscoverError!Outcome {
    const wk_url = try wellKnownUrl(allocator, server);
    defer allocator.free(wk_url);

    var wk_response = transport.get(allocator, wk_url, .{
        .max_body_bytes = options.max_well_known_bytes,
        .timeout = options.timeout,
        .redirects = options.well_known_redirects,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .fail_prompt = .response_too_large },
        else => return .{ .fail_prompt = .{ .transport = mapTransportError(err) } },
    };
    defer wk_response.deinit(allocator);

    const parsed = try parseWellKnownResponse(
        allocator,
        wk_response.status,
        wk_response.body,
        options.max_well_known_bytes,
    );
    const base_url = switch (parsed) {
        .homeserver_url => |url| url,
        .ignore => return .ignore,
        .fail_prompt => |reason| return .{ .fail_prompt = reason },
        .fail_error => |reason| return .{ .fail_error = reason },
    };

    const validation = try verifyNormalizedHomeserverWith(
        transport,
        allocator,
        base_url,
        options.max_versions_bytes,
        options.timeout,
    );
    return switch (validation) {
        .valid => |homeserver| .{ .discovered = homeserver },
        .failed => |reason| .{ .fail_error = reason },
    };
}

fn appendVersionsPath(allocator: std.mem.Allocator, normalized_base_url: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try allocator.alloc(u8, normalized_base_url.len + versions_path.len);
    @memcpy(out[0..normalized_base_url.len], normalized_base_url);
    @memcpy(out[normalized_base_url.len..], versions_path);
    return out;
}

fn validateHostNumericRules(host: []const u8) error{InvalidBaseUrl}!void {
    const has_trailing_dot = host[host.len - 1] == '.';
    const core = if (has_trailing_dot) host[0 .. host.len - 1] else host;
    if (core.len == 0) return error.InvalidBaseUrl;

    const last_dot = std.mem.findScalarLast(u8, core, '.');
    const last_label = if (last_dot) |idx| core[idx + 1 ..] else core;
    var last_all_digits = last_label.len > 0;
    for (last_label) |ch| {
        if (!std.ascii.isDigit(ch)) {
            last_all_digits = false;
            break;
        }
    }
    if (last_all_digits) {
        if (has_trailing_dot) return error.InvalidBaseUrl;
        _ = std.Io.net.Ip4Address.parse(host, 0) catch return error.InvalidBaseUrl;
    }
}

fn validateBasePath(path: []const u8) error{InvalidBaseUrl}!void {
    if (path.len == 0) return;
    if (path[0] != '/') return error.InvalidBaseUrl;
    var segments = std.mem.splitScalar(u8, path[1..], '/');
    while (segments.next()) |segment| {
        if (segment.len == 0) return error.InvalidBaseUrl;
        var i: usize = 0;
        var decoded_dot_only = true;
        var decoded_len: usize = 0;
        while (i < segment.len) {
            const byte = if (segment[i] == '%') blk: {
                if (i + 2 >= segment.len) return error.InvalidBaseUrl;
                const hi = std.fmt.charToDigit(segment[i + 1], 16) catch return error.InvalidBaseUrl;
                const lo = std.fmt.charToDigit(segment[i + 2], 16) catch return error.InvalidBaseUrl;
                const decoded = (hi << 4) | lo;
                if (decoded == 0 or decoded == '/' or decoded == '\\') return error.InvalidBaseUrl;
                i += 3;
                break :blk decoded;
            } else blk: {
                const raw = segment[i];
                i += 1;
                break :blk raw;
            };
            if (byte != '.') decoded_dot_only = false;
            decoded_len += 1;
        }
        if (decoded_dot_only and (decoded_len == 1 or decoded_len == 2)) return error.InvalidBaseUrl;
    }
}

fn isLoopbackHost(host: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(host, "localhost")) return true;
    if (std.Io.net.Ip4Address.parse(host, 0)) |ip4| {
        return ip4.bytes[0] == 127;
    } else |_| {}
    return false;
}

fn mapTransportError(err: HttpClient.Error) TransportFailure {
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
        error.ResponseTooLarge, error.Canceled, error.ConcurrencyUnavailable, error.OutOfMemory => unreachable,
    };
}

test "discoverWith orchestrates HTTPS well-known and /_matrix/client/versions end to end" {
    const allocator = std.testing.allocator;

    const StubStep = struct {
        expected_url: []const u8,
        expected_redirects: HttpClient.RedirectPolicy,
        result: union(enum) {
            ok: struct { status: u16, body: []const u8, content_type: ?[]const u8 = null },
            err: HttpClient.Error,
        },
    };
    const StubTransport = struct {
        steps: []const StubStep,
        index: usize = 0,
        observed_timeouts: [2]?std.Io.Timeout = .{ null, null },

        fn get(
            self: *@This(),
            alloc: std.mem.Allocator,
            url: []const u8,
            options: HttpClient.GetOptions,
        ) HttpClient.Error!HttpClient.Response {
            if (self.index >= self.steps.len) return error.ConnectionFailed;
            const step = self.steps[self.index];
            if (self.index < self.observed_timeouts.len) {
                self.observed_timeouts[self.index] = options.timeout;
            }
            self.index += 1;

            if (!std.mem.eql(u8, step.expected_url, url)) return error.InvalidUrl;
            if (!std.meta.eql(step.expected_redirects, options.redirects)) return error.InvalidRedirect;

            return switch (step.result) {
                .err => |e| e,
                .ok => |ok| blk: {
                    if (ok.body.len > options.max_body_bytes) return error.ResponseTooLarge;
                    const body = try alloc.dupe(u8, ok.body);
                    errdefer alloc.free(body);
                    const ct = if (ok.content_type) |val| try alloc.dupe(u8, val) else null;
                    break :blk .{ .status = ok.status, .body = body, .content_type = ct };
                },
            };
        }
    };

    const server = try ServerName.parse("example.org");

    // 1. Happy path: text/plain well-known with base path -> verifies /_matrix/client/versions preserving path
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{
                    .status = 200,
                    .content_type = "text/plain",
                    .body = "{\"m.homeserver\":{\"base_url\":\"https://Matrix.Example.org:8448/Sub/Path/\"}}",
                } },
            },
            .{
                .expected_url = "https://matrix.example.org:8448/Sub/Path/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .ok = .{
                    .status = 200,
                    .content_type = "application/json",
                    .body = "{\"versions\":[\"v1.19\"],\"unstable_features\":{\"org.matrix.msc1\":true}}",
                } },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        const deadline = std.Io.Timeout.toDeadline(.{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }, std.testing.io);
        var outcome = try discoverWith(&stub, allocator, server, .{ .timeout = deadline });
        defer outcome.deinit(allocator);

        try std.testing.expectEqual(@as(usize, 2), stub.index);
        try std.testing.expect(std.meta.eql(deadline, stub.observed_timeouts[0].?));
        try std.testing.expect(std.meta.eql(deadline, stub.observed_timeouts[1].?));
        try std.testing.expectEqualStrings("https://matrix.example.org:8448/Sub/Path", outcome.discovered.base_url);
        try std.testing.expect(outcome.discovered.versions.supportsVersion("v1.19"));
        try std.testing.expect(outcome.discovered.versions.supportsUnstableFeature("org.matrix.msc1"));
    }

    // 2. Well-known 404 -> IGNORE without querying versions
    {
        const steps = [_]StubStep{.{
            .expected_url = "https://example.org/.well-known/matrix/client",
            .expected_redirects = default_well_known_redirects,
            .result = .{ .ok = .{ .status = 404, .body = "not found" } },
        }};
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), stub.index);
        try std.testing.expectEqual(Outcome.ignore, outcome);
    }

    // 3. Well-known insecure redirect -> FAIL_PROMPT without querying versions
    {
        const steps = [_]StubStep{.{
            .expected_url = "https://example.org/.well-known/matrix/client",
            .expected_redirects = default_well_known_redirects,
            .result = .{ .err = error.InsecureRedirect },
        }};
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), stub.index);
        try std.testing.expectEqual(Outcome{ .fail_prompt = .{ .transport = .insecure_redirect } }, outcome);
    }

    // 4. Well-known plaintext HTTP base_url -> FAIL_ERROR without querying versions
    {
        const steps = [_]StubStep{.{
            .expected_url = "https://example.org/.well-known/matrix/client",
            .expected_redirects = default_well_known_redirects,
            .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"http://matrix.example.org\"}}" } },
        }};
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), stub.index);
        try std.testing.expectEqual(Outcome{ .fail_error = .insecure_base_url }, outcome);
    }

    // 5. Versions HTTP 503 -> FAIL_ERROR preserving status
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}}" } },
            },
            .{
                .expected_url = "https://hs.example.org/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .ok = .{ .status = 503, .body = "unavailable" } },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 2), stub.index);
        try std.testing.expectEqual(Outcome{ .fail_error = .{ .http_status = 503 } }, outcome);
    }

    // 6. Versions TLS failure -> FAIL_ERROR preserving transport failure
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}}" } },
            },
            .{
                .expected_url = "https://hs.example.org/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .err = error.TlsFailed },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outcome{ .fail_error = .{ .transport = .tls_failed } }, outcome);
    }

    // 7. Cancellation and concurrency errors propagate directly from either step
    {
        const steps = [_]StubStep{.{
            .expected_url = "https://example.org/.well-known/matrix/client",
            .expected_redirects = default_well_known_redirects,
            .result = .{ .err = error.Canceled },
        }};
        var stub: StubTransport = .{ .steps = &steps };
        try std.testing.expectError(error.Canceled, discoverWith(&stub, allocator, server, .{}));
    }
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}}" } },
            },
            .{
                .expected_url = "https://hs.example.org/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .err = error.Canceled },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        try std.testing.expectError(error.Canceled, discoverWith(&stub, allocator, server, .{}));
    }
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}}" } },
            },
            .{
                .expected_url = "https://hs.example.org/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .err = error.ConcurrencyUnavailable },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        try std.testing.expectError(error.ConcurrencyUnavailable, discoverWith(&stub, allocator, server, .{}));
    }

    // 8. Well-known and versions ResponseTooLarge map to FAIL_PROMPT and FAIL_ERROR respectively
    {
        const steps = [_]StubStep{.{
            .expected_url = "https://example.org/.well-known/matrix/client",
            .expected_redirects = default_well_known_redirects,
            .result = .{ .err = error.ResponseTooLarge },
        }};
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outcome{ .fail_prompt = .response_too_large }, outcome);
    }
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}}" } },
            },
            .{
                .expected_url = "https://hs.example.org/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .err = error.ResponseTooLarge },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outcome{ .fail_error = .response_too_large }, outcome);
    }

    // 9. Versions invalid schema and timeout map to FAIL_ERROR
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}}" } },
            },
            .{
                .expected_url = "https://hs.example.org/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .ok = .{ .status = 200, .body = "{\"versions\":[]}" } },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outcome{ .fail_error = .invalid_versions }, outcome);
    }
    {
        const steps = [_]StubStep{
            .{
                .expected_url = "https://example.org/.well-known/matrix/client",
                .expected_redirects = default_well_known_redirects,
                .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org\"}}" } },
            },
            .{
                .expected_url = "https://hs.example.org/_matrix/client/versions",
                .expected_redirects = .none,
                .result = .{ .err = error.Timeout },
            },
        };
        var stub: StubTransport = .{ .steps = &steps };
        var outcome = try discoverWith(&stub, allocator, server, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(Outcome{ .fail_error = .{ .transport = .timeout } }, outcome);
    }

    // 10. Allocation failures clean up across the full two-step discovery flow
    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(failing: std.mem.Allocator) !void {
            const steps = [_]StubStep{
                .{
                    .expected_url = "https://example.org/.well-known/matrix/client",
                    .expected_redirects = default_well_known_redirects,
                    .result = .{ .ok = .{ .status = 200, .body = "{\"m.homeserver\":{\"base_url\":\"https://hs.example.org/p/\"}}" } },
                },
                .{
                    .expected_url = "https://hs.example.org/p/_matrix/client/versions",
                    .expected_redirects = .none,
                    .result = .{ .ok = .{
                        .status = 200,
                        .body = "{\"versions\":[\"v1.18\",\"v1.19\"],\"unstable_features\":{\"org.matrix.a\":true,\"org.matrix.b\":false}}",
                    } },
                },
            };
            var stub: StubTransport = .{ .steps = &steps };
            var outcome = try discoverWith(&stub, failing, try ServerName.parse("example.org"), .{});
            defer outcome.deinit(failing);
        }
    }.run, .{});
}
