const std = @import("std");
const matrix = @import("matrix");
const oauth = matrix.oauth;
const auth = matrix.auth;

const TestServer = @import("support/TestServer.zig");

const metadata_fixture = @embedFile("fixtures/auth_metadata.json");
const token_fixture = @embedFile("fixtures/oauth_token_response.json");
const metadata_path = "/_matrix/client/v1/auth_metadata";
const unrecognized_body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Unrecognized request\"}";
const loopback: oauth.TokenOptions = .{ .scheme_policy = .allow_loopback_http };
const loopback_revoke: oauth.RevokeOptions = .{ .scheme_policy = .allow_loopback_http };
const loopback_metadata: oauth.AuthMetadataOptions = .{ .scheme_policy = .allow_loopback_http };
const exchange_request: oauth.CodeExchangeRequest = .{
    .client_id = "synthetic-client",
    .code = "synthetic_tok_code",
    .redirect_uri = "zatrix:/oauth",
    .code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
};
const refresh_request: oauth.OAuthRefreshRequest = .{ .client_id = "synthetic-client", .refresh_token = "synthetic_tok_old" };
const revoke_request: oauth.RevokeRequest = .{ .token = "synthetic_tok_revoke", .token_type_hint = .access_token };

test "parseAuthMetadata copies required and optional fields and answers capability queries" {
    const allocator = std.testing.allocator;
    var input = metadata_fixture.*;
    var metadata = try oauth.parseAuthMetadata(allocator, &input, oauth.default_max_metadata_bytes, .https_only);
    defer metadata.deinit(allocator);
    @memset(&input, 0);
    try std.testing.expectEqualStrings("https://auth.example.org/", metadata.issuer);
    try std.testing.expectEqualStrings("https://auth.example.org/authorize", metadata.authorization_endpoint);
    try std.testing.expectEqualStrings("https://auth.example.org/oauth2/token", metadata.token_endpoint);
    try std.testing.expectEqualStrings("https://auth.example.org/oauth2/revoke", metadata.revocation_endpoint.?);
    try std.testing.expectEqualStrings("https://auth.example.org/oauth2/registration", metadata.registration_endpoint.?);
    try std.testing.expectEqualStrings("https://auth.example.org/account?tenant=synthetic", metadata.account_management_uri.?);
    try std.testing.expectEqualStrings("https://auth.example.org/oauth2/device", metadata.device_authorization_endpoint.?);
    try std.testing.expect(metadata.supportsDeviceAuthorization());
    try std.testing.expect(metadata.supportsRefreshToken());
    try std.testing.expect(metadata.supportsAccountManagementAction("org.matrix.profile"));
    try std.testing.expect(!metadata.supportsAccountManagementAction("org.matrix.missing"));
    try std.testing.expect(metadata.supportsPrompt("create"));
    try std.testing.expect(!metadata.supportsPrompt("login"));

    var minimal = try oauth.parseAuthMetadata(allocator,
        \\{"issuer":"https://a.example","authorization_endpoint":"https://a.example/a","token_endpoint":"https://a.example/t",
        \\"response_types_supported":["code"],"grant_types_supported":["authorization_code"],
        \\"code_challenge_methods_supported":["S256"]}
    , oauth.default_max_metadata_bytes, .https_only);
    defer minimal.deinit(allocator);
    try std.testing.expect(minimal.revocation_endpoint == null);
    try std.testing.expect(minimal.registration_endpoint == null);
    try std.testing.expect(minimal.account_management_uri == null);
    try std.testing.expect(minimal.device_authorization_endpoint == null);
    try std.testing.expect(!minimal.supportsDeviceAuthorization());
    try std.testing.expect(!minimal.supportsRefreshToken());
    try std.testing.expectEqual(@as(usize, 0), minimal.account_management_actions_supported.len);
    try std.testing.expectEqual(@as(usize, 0), minimal.prompt_values_supported.len);
}

var metadata_attempts = std.atomic.Value(usize).init(0);

fn metadataHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
    const path = std.mem.cutSuffix(u8, target, metadata_path) orelse return error.UnexpectedTarget;
    if (std.mem.eql(u8, path, "") or std.mem.eql(u8, path, "/Synapse/Local")) return TestServer.replyJson(w, "200 OK", metadata_fixture);
    if (std.mem.eql(u8, path, "/retry-once")) {
        if (metadata_attempts.fetchAdd(1, .acq_rel) == 0) return TestServer.replyJson(w, "503 Service Unavailable", "{}");
        return TestServer.replyJson(w, "200 OK", metadata_fixture);
    }
    if (std.mem.eql(u8, path, "/legacy")) return TestServer.replyJson(w, "404 Not Found", unrecognized_body);
    if (std.mem.eql(u8, path, "/not-found")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"x\"}");
    if (std.mem.eql(u8, path, "/plain-404")) return TestServer.replyJson(w, "404 Not Found", "nope");
    if (std.mem.eql(u8, path, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: " ++ metadata_path ++ "\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, path, "/malformed")) return TestServer.replyJson(w, "200 OK", "{\"issuer\":\"https://a.example\"}");
    return error.UnexpectedTarget;
}

test "accountManagementUrlAlloc adds the action and device to the advertised URI" {
    const allocator = std.testing.allocator;
    var metadata = try oauth.parseAuthMetadata(allocator, metadata_fixture, oauth.default_max_metadata_bytes, .https_only);
    defer metadata.deinit(allocator);
    var actions = [_][]u8{ @constCast("org.matrix.devices_list"), @constCast("org.matrix.device_delete"), @constCast("a&b") };
    // Borrows from `metadata`, so only `metadata` is released.
    var case_metadata = metadata;
    case_metadata.account_management_actions_supported = &actions;

    const Case = struct { uri: []const u8, params: oauth.AccountManagementUrlParams, expected: []const u8 };
    for ([_]Case{
        .{ .uri = "https://a.example/account", .params = .{ .action = "org.matrix.devices_list" }, .expected = "https://a.example/account?action=org.matrix.devices_list" },
        .{ .uri = "https://a.example/account/?tenant=x", .params = .{ .action = "org.matrix.device_delete", .device_id = "A/B &=#\u{e9}" }, .expected = "https://a.example/account/?tenant=x&action=org.matrix.device_delete&device_id=A%2FB%20%26%3D%23%C3%A9" },
        .{ .uri = "https://a.example/?", .params = .{ .action = "a&b" }, .expected = "https://a.example/?action=a%26b" },
        .{ .uri = "http://127.0.0.1:1/a", .params = .{ .action = "a&b", .scheme_policy = .allow_loopback_http }, .expected = "http://127.0.0.1:1/a?action=a%26b" },
    }) |case| {
        case_metadata.account_management_uri = @constCast(case.uri);
        const url = try oauth.accountManagementUrlAlloc(allocator, case_metadata, case.params);
        defer allocator.free(url);
        try std.testing.expectEqualStrings(case.expected, url);
    }

    const Refused = struct { uri: ?[]const u8 = "https://a.example/", action: []const u8 = "a&b", device_id: ?[]const u8 = null, expected: oauth.AccountManagementUrlError };
    for ([_]Refused{
        .{ .uri = null, .expected = error.MissingAccountManagementUri },
        .{ .uri = "http://127.0.0.1/a", .expected = error.InsecureEndpoint },
        .{ .uri = "javascript:alert(1)", .expected = error.InvalidEndpoint },
        .{ .uri = "https://a.example/#a", .expected = error.InvalidEndpoint },
        .{ .action = "org.matrix.profile", .expected = error.UnsupportedAction },
        .{ .action = "", .expected = error.UnsupportedAction },
        .{ .device_id = "", .expected = error.InvalidDeviceId },
        .{ .device_id = "a\x00", .expected = error.InvalidDeviceId },
    }) |case| {
        case_metadata.account_management_uri = if (case.uri) |uri| @constCast(uri) else null;
        try std.testing.expectError(case.expected, oauth.accountManagementUrlAlloc(allocator, case_metadata, .{ .action = case.action, .device_id = case.device_id }));
    }
}

test "getAuthMetadata defaults to HTTPS, preserves the base path and classifies responses" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, metadataHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    {
        var outcome = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, ""), .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .insecure_base_url);
        var invalid = try oauth.getAuthMetadata(&client, allocator, "not a url", .{});
        defer invalid.deinit(allocator);
        try std.testing.expect(invalid == .failed and invalid.failed == .invalid_base_url);
        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }
    {
        var outcome = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/Synapse/Local/"), loopback_metadata);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("https://auth.example.org/oauth2/token", outcome.metadata.token_endpoint);
        try std.testing.expectEqualStrings("/Synapse/Local" ++ metadata_path, server.lastTarget());
        try std.testing.expect(server.lastHeader("authorization") == null);
        try std.testing.expect(!outcome.oauthUnsupported());
    }
    {
        metadata_attempts.store(0, .release);
        server.requests.store(0, .release);
        var single = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/retry-once"), loopback_metadata);
        defer single.deinit(allocator);
        try std.testing.expect(single == .failed and single.failed == .http_status and single.failed.http_status.status == 503);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));

        metadata_attempts.store(0, .release);
        server.requests.store(0, .release);
        var options = loopback_metadata;
        options.retry = .{ .max_retries = 1, .initial_delay_ms = 1, .max_delay_ms = 5 };
        var retried = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/retry-once"), options);
        defer retried.deinit(allocator);
        try std.testing.expect(retried == .metadata);
        try std.testing.expectEqual(@as(usize, 2), server.requests.load(.acquire));
    }
    {
        var legacy = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/legacy"), loopback_metadata);
        defer legacy.deinit(allocator);
        try std.testing.expect(legacy.oauthUnsupported());
        try std.testing.expectEqualStrings("M_UNRECOGNIZED", legacy.failed.matrix_error.value.errcode);

        var not_found = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/not-found"), loopback_metadata);
        defer not_found.deinit(allocator);
        try std.testing.expect(not_found.failed == .matrix_error and !not_found.oauthUnsupported());

        var plain = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/plain-404"), loopback_metadata);
        defer plain.deinit(allocator);
        try std.testing.expect(plain.failed == .http_status and !plain.oauthUnsupported());
    }
    {
        server.requests.store(0, .release);
        var redirect = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/redirect"), loopback_metadata);
        defer redirect.deinit(allocator);
        try std.testing.expect(redirect.failed == .http_status and redirect.failed.http_status.status == 302);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }
    {
        var malformed = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, "/malformed"), loopback_metadata);
        defer malformed.deinit(allocator);
        try std.testing.expect(malformed.failed == .invalid_response);
        var options = loopback_metadata;
        options.max_body_bytes = 16;
        var large = try oauth.getAuthMetadata(&client, allocator, try server.url(&url_buf, ""), options);
        defer large.deinit(allocator);
        try std.testing.expect(large.failed == .response_too_large);
    }
}

fn oauthHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
    if (std.mem.eql(u8, target, "/token")) return TestServer.replyJson(w, "200 OK", token_fixture);
    if (std.mem.eql(u8, target, "/revoke")) {
        try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, target, "/denied")) return TestServer.replyJson(w, "400 Bad Request", "{\"error\":\"invalid_grant\"}");
    if (std.mem.eql(u8, target, "/limited")) return TestServer.replyJson(w, "429 Too Many Requests", "{\"error\":\"slow_down\"}");
    if (std.mem.eql(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /token\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    return error.UnexpectedTarget;
}

test "token exchange, refresh and revocation POST form bodies once without redirects or credentials" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, oauthHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    {
        var outcome = try oauth.exchangeAuthorizationCode(&client, allocator, try server.url(&url_buf, "/token"), exchange_request, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .insecure_endpoint);
        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }
    {
        var outcome = try oauth.exchangeAuthorizationCode(&client, allocator, try server.url(&url_buf, "/token"), exchange_request, loopback);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("synthetic_tok_oauth_access", outcome.tokens.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_oauth_refresh", outcome.tokens.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, 299_000), outcome.tokens.expiresInMs());
        try std.testing.expectEqualStrings(oauth.form_content_type, server.lastHeader("content-type").?);
        try std.testing.expect(server.lastHeader("authorization") == null);
        try std.testing.expectEqualStrings(
            "grant_type=authorization_code&code=synthetic_tok_code&redirect_uri=zatrix%3A%2Foauth" ++
                "&client_id=synthetic-client&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            server.lastBody(),
        );
    }
    {
        var outcome = try oauth.refreshOAuthToken(&client, allocator, try server.url(&url_buf, "/token"), refresh_request, loopback);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .tokens);
        try std.testing.expectEqualStrings("grant_type=refresh_token&refresh_token=synthetic_tok_old&client_id=synthetic-client", server.lastBody());
    }
    {
        var outcome = try oauth.revokeToken(&client, allocator, try server.url(&url_buf, "/revoke"), revoke_request, loopback_revoke);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .revoked);
        try std.testing.expectEqualStrings("token=synthetic_tok_revoke&token_type_hint=access_token", server.lastBody());
        try std.testing.expectEqualStrings(oauth.form_content_type, server.lastHeader("content-type").?);
        try std.testing.expect(server.lastHeader("authorization") == null);
    }
    for ([_]struct { path: []const u8, status: u16, code: ?[]const u8 }{
        .{ .path = "/denied", .status = 400, .code = "invalid_grant" },
        .{ .path = "/limited", .status = 429, .code = "slow_down" },
        .{ .path = "/redirect", .status = 307, .code = null },
    }) |case| {
        const url = try server.url(&url_buf, case.path);
        server.requests.store(0, .release);
        var started = try oauth.requestDeviceAuthorization(&client, allocator, url, .{ .client_id = "c", .scope = "s" }, loopback);
        defer started.deinit(allocator);
        try std.testing.expectEqual(case.status, if (case.code == null) started.failed.http_status.status else started.failed.oauth_error.status);
        var polled = try oauth.pollDeviceToken(&client, allocator, url, .{ .client_id = "c", .device_code = "synthetic_tok_device" }, loopback);
        defer polled.deinit(allocator);
        try std.testing.expectEqual(case.status == 429, polled == .slow_down);
        try std.testing.expectEqual(2, server.requests.load(.acquire));
        try std.testing.expect(server.lastHeader("authorization") == null);
        server.requests.store(0, .release);
        var tokens = try oauth.refreshOAuthToken(&client, allocator, url, refresh_request, loopback);
        defer tokens.deinit(allocator);
        var revoked = try oauth.revokeToken(&client, allocator, url, revoke_request, loopback_revoke);
        defer revoked.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 2), server.requests.load(.acquire));
        if (case.code) |code| {
            try std.testing.expectEqualStrings(code, tokens.failed.oauth_error.info.err);
            try std.testing.expectEqual(case.status, tokens.failed.oauth_error.status);
            try std.testing.expectEqualStrings(code, revoked.failed.oauth_error.info.err);
        } else {
            try std.testing.expectEqual(case.status, tokens.failed.http_status.status);
            try std.testing.expectEqual(case.status, revoked.failed.http_status.status);
        }
    }
}

test "OAuth requests enforce timeouts and propagate cancellation" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, _: []const u8, _: *std.Io.Writer, state: *TestServer) !bool {
            state.stall();
            return false;
        }
    }.handle;
    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "");
    const short: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } };

    {
        var outcome = try oauth.getAuthMetadata(&client, allocator, url, .{ .scheme_policy = .allow_loopback_http, .timeout = short });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }
    try server.releaseStall();
    {
        var outcome = try oauth.exchangeAuthorizationCode(&client, allocator, url, exchange_request, .{ .scheme_policy = .allow_loopback_http, .timeout = short });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }
    try server.releaseStall();
    {
        var outcome = try oauth.revokeToken(&client, allocator, url, revoke_request, .{ .scheme_policy = .allow_loopback_http, .timeout = short });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }
    try server.releaseStall();

    const Runner = struct {
        fn metadata(c: *matrix.HttpClient, a: std.mem.Allocator, base: []const u8) oauth.AuthMetadataError!oauth.AuthMetadataOutcome {
            return oauth.getAuthMetadata(c, a, base, .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
        fn refresh(c: *matrix.HttpClient, a: std.mem.Allocator, endpoint: []const u8) oauth.TokenError!oauth.TokenOutcome {
            return oauth.refreshOAuthToken(c, a, endpoint, refresh_request, .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
        fn revoke(c: *matrix.HttpClient, a: std.mem.Allocator, endpoint: []const u8) oauth.RevokeError!oauth.RevokeOutcome {
            return oauth.revokeToken(c, a, endpoint, revoke_request, .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
    };
    var metadata = try io.concurrent(Runner.metadata, .{ &client, allocator, url });
    try server.expectCanceledAfterStall(&metadata, allocator);
    try server.releaseStall();
    var refresh = try io.concurrent(Runner.refresh, .{ &client, allocator, url });
    try server.expectCanceledAfterStall(&refresh, allocator);
    try server.releaseStall();
    var revoke = try io.concurrent(Runner.revoke, .{ &client, allocator, url });
    try server.expectCanceledAfterStall(&revoke, allocator);
    try server.releaseStall();
}

// Manual sweep, see `src/oauth.zig`.
fn expectCleanOnOom(context: anytype) !void {
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = context.run(failing.allocator());
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        try std.testing.expectEqual(failing.allocations, failing.deallocations);
        if (result) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expect(fail_index > 0);
            return;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
        }
    }
}

test "OAuth requests clean up after every allocation failure" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var metadata_server: TestServer = undefined;
    try metadata_server.start(io, metadataHandler);
    defer metadata_server.deinit();
    var oauth_server: TestServer = undefined;
    try oauth_server.start(io, oauthHandler);
    defer oauth_server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var metadata_buf: [128]u8 = undefined;
    var token_buf: [128]u8 = undefined;
    var denied_buf: [128]u8 = undefined;
    var revoke_buf: [128]u8 = undefined;

    const Metadata = struct {
        client: *matrix.HttpClient,
        url: []const u8,
        fn run(self: @This(), a: std.mem.Allocator) !void {
            var outcome = try oauth.getAuthMetadata(self.client, a, self.url, loopback_metadata);
            outcome.deinit(a);
        }
    };
    const Refresh = struct {
        client: *matrix.HttpClient,
        url: []const u8,
        fn run(self: @This(), a: std.mem.Allocator) !void {
            var outcome = try oauth.refreshOAuthToken(self.client, a, self.url, refresh_request, loopback);
            outcome.deinit(a);
        }
    };
    const Revoke = struct {
        client: *matrix.HttpClient,
        url: []const u8,
        fn run(self: @This(), a: std.mem.Allocator) !void {
            var outcome = try oauth.revokeToken(self.client, a, self.url, revoke_request, loopback_revoke);
            outcome.deinit(a);
        }
    };
    try expectCleanOnOom(Metadata{ .client = &client, .url = try metadata_server.url(&metadata_buf, "") });
    try expectCleanOnOom(Refresh{ .client = &client, .url = try oauth_server.url(&token_buf, "/token") });
    try expectCleanOnOom(Refresh{ .client = &client, .url = try oauth_server.url(&denied_buf, "/denied") });
    try expectCleanOnOom(Revoke{ .client = &client, .url = try oauth_server.url(&revoke_buf, "/revoke") });
}

fn ssoHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (std.mem.eql(u8, target, "/_matrix/client/v3/login/sso/redirect/oidc-github?redirectUrl=zatrix%3A%2Fsso%3Fattempt%3D1")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: zatrix:/sso?attempt=1&loginToken=synthetic_tok_sso%3D\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/login") and
        std.mem.eql(u8, state.lastBody(), "{\"type\":\"m.login.token\",\"token\":\"synthetic_tok_sso=\"}"))
    {
        return TestServer.replyJson(w, "200 OK", @embedFile("fixtures/login_response.json"));
    }
    return error.UnexpectedTarget;
}

test "legacy SSO goes from the redirect URL through the callback to a token login" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, ssoHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;
    const base_url = try server.url(&url_buf, "");

    const redirect = try auth.ssoRedirectUrl(allocator, base_url, .allow_loopback_http, "zatrix:/sso?attempt=1", "oidc-github");
    defer allocator.free(redirect);
    // Stands in for the user agent.
    var response = try client.get(allocator, redirect, .{});
    defer response.deinit(allocator);

    const token = try auth.extractSsoLoginTokenAlloc(allocator, response.location.?);
    defer {
        std.crypto.secureZero(u8, token);
        allocator.free(token);
    }
    var outcome = try auth.login(&client, allocator, base_url, .{ .credentials = .{ .token = .{ .token = token } } }, .{
        .scheme_policy = .allow_loopback_http,
    });
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .authenticated);
}

const registration_body =
    "{\"client_id\":\"synthetic-client\",\"client_secret\":\"synthetic_tok_secret\",\"registration_access_token\":\"synthetic_tok_access\"," ++
    "\"redirect_uris\":[\"https://app.example.com/callback\"],\"grant_types\":[\"authorization_code\"],\"org.example\":1}";
const web_client: oauth.ClientMetadata = .{
    .client_uri = "https://example.com/",
    .redirect_uris = &.{"https://app.example.com/callback"},
    .application_type = .web,
};
const native_client: oauth.ClientMetadata = .{
    .client_uri = "https://Example.com/app",
    .redirect_uris = &.{ "com.example.app:/callback", "com.example:/", "com.example:callback", "http://localhost/callback", "http://127.0.0.1/callback", "http://[::1]/callback", "https://example.com/cb?q=1" },
    .application_type = .native,
    .client_name = "Synthetic",
    .logo_uri = "https://cdn.EXAMPLE.com/logo.png",
    .tos_uri = "https://example.com:8443/tos",
    .policy_uri = "https://example.com/policy#top",
};
const loopback_register: oauth.RegistrationOptions = .{ .scheme_policy = .allow_loopback_http };

fn registrationHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
    if (std.mem.eql(u8, target, "/register")) return TestServer.replyJson(w, "201 Created", registration_body);
    if (std.mem.eql(u8, target, "/bare")) return TestServer.replyJson(w, "201 Created", "{\"client_id\":\"c\"}");
    if (std.mem.eql(u8, target, "/ok")) return TestServer.replyJson(w, "200 OK", "{\"client_id\":\"c\"}");
    if (std.mem.eql(u8, target, "/denied")) return TestServer.replyJson(w, "400 Bad Request", "{\"error\":\"invalid_redirect_uri\"}");
    if (std.mem.eql(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.eql(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /register\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, target, "/stall")) {
        state.stall();
        return false;
    }
    const bodies = [_][2][]const u8{
        .{ "/malformed", "[]" },
        .{ "/no-id", "{}" },
        .{ "/empty-id", "{\"client_id\":\"\"}" },
        .{ "/bad-id", "{\"client_id\":\"a\\n\"}" },
        .{ "/number-id", "{\"client_id\":1}" },
        .{ "/bad-list", "{\"client_id\":\"c\",\"grant_types\":\"authorization_code\"}" },
        .{ "/other-uris", "{\"client_id\":\"c\",\"redirect_uris\":[\"https://example.com/other\"]}" },
        .{ "/no-uris", "{\"client_id\":\"c\",\"redirect_uris\":[]}" },
    };
    for (bodies) |case| if (std.mem.eql(u8, target, case[0])) return TestServer.replyJson(w, "201 Created", case[1]);
    return error.UnexpectedTarget;
}

test "registerClient posts the metadata of a public client and reads what was registered" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, registrationHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    {
        var outcome = try oauth.registerClient(&client, allocator, try server.url(&url_buf, "/register"), web_client, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .insecure_endpoint);
        try std.testing.expectEqual(0, server.accepted.load(.acquire));
    }
    {
        var outcome = try oauth.registerClient(&client, allocator, try server.url(&url_buf, "/register"), web_client, loopback_register);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("synthetic-client", outcome.registration.client_id);
        try std.testing.expectEqualStrings("https://app.example.com/callback", outcome.registration.redirect_uris.?[0]);
        try std.testing.expectEqual(1, outcome.registration.grant_types.?.len);
        try std.testing.expectEqualStrings("application/json", server.lastHeader("content-type").?);
        try std.testing.expect(server.lastHeader("authorization") == null);
        try std.testing.expectEqualStrings(
            "{\"client_uri\":\"https://example.com/\",\"redirect_uris\":[\"https://app.example.com/callback\"],\"application_type\":\"web\"," ++
                "\"token_endpoint_auth_method\":\"none\",\"response_types\":[\"code\"],\"grant_types\":[\"authorization_code\",\"refresh_token\"]}",
            server.lastBody(),
        );
    }
    {
        var outcome = try oauth.registerClient(&client, allocator, try server.url(&url_buf, "/bare"), native_client, loopback_register);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.registration.redirect_uris == null and outcome.registration.grant_types == null);
        try std.testing.expectEqualStrings(
            "{\"client_uri\":\"https://Example.com/app\",\"client_name\":\"Synthetic\",\"logo_uri\":\"https://cdn.EXAMPLE.com/logo.png\"," ++
                "\"tos_uri\":\"https://example.com:8443/tos\",\"policy_uri\":\"https://example.com/policy#top\"," ++
                "\"redirect_uris\":[\"com.example.app:/callback\",\"com.example:/\",\"com.example:callback\",\"http://localhost/callback\"," ++
                "\"http://127.0.0.1/callback\",\"http://[::1]/callback\",\"https://example.com/cb?q=1\"],\"application_type\":\"native\"," ++
                "\"token_endpoint_auth_method\":\"none\",\"response_types\":[\"code\"],\"grant_types\":[\"authorization_code\",\"refresh_token\"]}",
            server.lastBody(),
        );
    }
    {
        var metadata = web_client;
        metadata.device_authorization = true;
        var outcome = try oauth.registerClient(&client, allocator, try server.url(&url_buf, "/register"), metadata, loopback_register);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .registration);
        try std.testing.expect(std.mem.endsWith(u8, server.lastBody(), "\"grant_types\":[\"authorization_code\",\"refresh_token\",\"urn:ietf:params:oauth:grant-type:device_code\"]}"));
    }
}

test "registerClient refuses invalid metadata before connecting" {
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(std.testing.io, registrationHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, std.testing.io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "/register");

    var invalid: std.ArrayList(oauth.ClientMetadata) = .empty;
    defer invalid.deinit(allocator);
    for ([_][]const u8{ "", "http://example.com/", "https://user@example.com/", "https://u:p@example.com/", "https:/example.com", "https://", "https://exa mple.com/", "https://evil.test\\.example.com/", "com.example:/" }) |bad| {
        var metadata = web_client;
        metadata.client_uri = bad;
        try invalid.append(allocator, metadata);
    }
    const elsewhere = [_][]const u8{ "", "http://example.com/a", "https://evilexample.com/a", "https://com/a", "https://example.com.evil.test/a", "https://user@example.com/a", "https://evil.test\\.example.com/a", "https://evil.test?.example.com/a", "https://%65xample.com/a" };
    for (elsewhere) |bad| {
        for ([_]usize{ 0, 1, 2 }) |field| {
            var metadata = web_client;
            switch (field) {
                0 => metadata.logo_uri = bad,
                1 => metadata.tos_uri = bad,
                else => metadata.policy_uri = bad,
            }
            try invalid.append(allocator, metadata);
        }
    }
    var no_redirects = web_client;
    no_redirects.redirect_uris = &.{};
    try invalid.append(allocator, no_redirects);
    var bad_name = web_client;
    bad_name.client_name = "\xff";
    try invalid.append(allocator, bad_name);
    const web_redirects = elsewhere ++ [_][]const u8{ "https://example.com/a#f", "http://localhost/", "com.example.app:/callback" };
    const native_redirects = elsewhere ++ [_][]const u8{
        "https://example.com/a#f",    "com.example.app:/a#f",       "example:/callback",             "com.examplex:/a",
        "com.example.app://callback", "https://localhost/callback", "http://localhost:1234/cb",      "http://localhost:/cb",
        "http://127.0.0.2/cb",        "http://user@localhost/cb",   "http://localhost.evil.test/cb", "com.example.app:/a b",
    };
    var lists: [web_redirects.len + native_redirects.len][2][]const u8 = undefined;
    for (web_redirects, lists[0..web_redirects.len]) |bad, *list| {
        // A valid URI first, so that every entry is checked.
        list.* = .{ "https://example.com/ok", bad };
        var metadata = web_client;
        metadata.redirect_uris = list;
        try invalid.append(allocator, metadata);
    }
    for (native_redirects, lists[web_redirects.len..]) |bad, *list| {
        list.* = .{ "com.example:/ok", bad };
        var metadata = native_client;
        metadata.redirect_uris = list;
        try invalid.append(allocator, metadata);
    }

    for (invalid.items) |metadata| {
        var outcome = try oauth.registerClient(&client, allocator, url, metadata, loopback_register);
        defer outcome.deinit(allocator);
        std.testing.expect(outcome == .failed and outcome.failed == .invalid_request) catch |err| {
            std.debug.print("accepted: {s} {s} {?s}\n", .{ metadata.client_uri, if (metadata.redirect_uris.len != 0) metadata.redirect_uris[metadata.redirect_uris.len - 1] else "", metadata.logo_uri });
            return err;
        };
    }
    for ([_][]const u8{ "nope", "https://a.example/r#f" }) |endpoint| {
        var outcome = try oauth.registerClient(&client, allocator, endpoint, web_client, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_endpoint);
    }
    try std.testing.expectEqual(0, server.accepted.load(.acquire));
}

test "registerClient classifies failures after one attempt" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, registrationHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    const Case = struct { path: []const u8, options: oauth.RegistrationOptions = loopback_register, expected: std.meta.Tag(oauth.RegistrationFailure) };
    for ([_]Case{
        .{ .path = "/ok", .expected = .http_status },
        .{ .path = "/denied", .expected = .oauth_error },
        .{ .path = "/gateway", .expected = .http_status },
        .{ .path = "/redirect", .expected = .http_status },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "/no-id", .expected = .invalid_response },
        .{ .path = "/empty-id", .expected = .invalid_response },
        .{ .path = "/bad-id", .expected = .invalid_response },
        .{ .path = "/number-id", .expected = .invalid_response },
        .{ .path = "/bad-list", .expected = .invalid_response },
        .{ .path = "/other-uris", .expected = .invalid_response },
        .{ .path = "/no-uris", .expected = .invalid_response },
        .{ .path = "/register", .options = .{ .scheme_policy = .allow_loopback_http, .max_body_bytes = 8 }, .expected = .response_too_large },
        .{ .path = "/stall", .options = .{ .scheme_policy = .allow_loopback_http, .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } } }, .expected = .transport },
    }, 1..) |case, count| {
        var outcome = try oauth.registerClient(&client, allocator, try server.url(&url_buf, case.path), web_client, case.options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
        try std.testing.expectEqual(count, server.requests.load(.acquire));
    }
    try server.releaseStall();
}
