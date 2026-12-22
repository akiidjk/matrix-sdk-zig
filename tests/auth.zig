const std = @import("std");
const matrix = @import("matrix");
const auth = matrix.auth;

const TestServer = @import("support/TestServer.zig");
const TlsProbe = @import("support/TlsProbe.zig");

test "loginUrl enforces scheme policy and preserves base path" {
    const allocator = std.testing.allocator;

    const valid_https = [_]struct { input: []const u8, expected: []const u8 }{
        .{
            .input = "https://matrix.example.org",
            .expected = "https://matrix.example.org/_matrix/client/v3/login",
        },
        .{
            .input = "https://matrix.example.org/",
            .expected = "https://matrix.example.org/_matrix/client/v3/login",
        },
        .{
            .input = "HTTPS://Matrix.Example.Org:8448/Sub/Path/",
            .expected = "https://matrix.example.org:8448/Sub/Path/_matrix/client/v3/login",
        },
        .{
            .input = "https://192.0.2.10/prefix",
            .expected = "https://192.0.2.10/prefix/_matrix/client/v3/login",
        },
    };
    for (valid_https) |c| {
        const url = try auth.loginUrl(allocator, c.input, .https_only);
        defer allocator.free(url);
        try std.testing.expectEqualStrings(c.expected, url);
    }

    for ([_][]const u8{
        "http://127.0.0.1:8008",
        "http://127.0.0.2:8008/Synapse/Local/",
        "HTTP://LOCALHOST:8008/matrix",
    }) |raw| {
        try std.testing.expectError(error.InsecureBaseUrl, auth.loginUrl(allocator, raw, .https_only));
        const url = try auth.loginUrl(allocator, raw, .allow_loopback_http);
        defer allocator.free(url);
        try std.testing.expect(std.mem.startsWith(u8, url, "http://"));
        try std.testing.expect(std.mem.endsWith(u8, url, "/_matrix/client/v3/login"));
    }

    for ([_][]const u8{
        "http://matrix.example.org",
        "http://192.168.1.10:8008",
        "http://0.0.0.0:8008",
    }) |raw| {
        try std.testing.expectError(error.InsecureBaseUrl, auth.loginUrl(allocator, raw, .allow_loopback_http));
    }

    for ([_][]const u8{
        "",
        "matrix.example.org",
        "https://alice:pw@example.org",
        "https://example.org?x=1",
        "https://example.org#frag",
        "https://example.org/a/../b",
        "https://example.org:0",
        "ws://127.0.0.1:8008",
    }) |bad| {
        try std.testing.expectError(error.InvalidBaseUrl, auth.loginUrl(allocator, bad, .allow_loopback_http));
    }
}

test "parseLoginFlows decodes known password, token, SSO metadata and unknown flow types" {
    const allocator = std.testing.allocator;

    {
        var input = @embedFile("fixtures/login_flows.json").*;
        var result = try auth.parseLoginFlows(allocator, &input, auth.default_max_login_flows_bytes);
        defer result.deinit(allocator);
        @memset(&input, 0);

        try std.testing.expectEqual(@as(usize, 4), result.flows.len);
        try std.testing.expect(result.supportsPassword());
        try std.testing.expect(result.supportsType("m.login.password"));
        try std.testing.expect(result.supportsType("m.login.token"));
        try std.testing.expect(result.supportsType("m.login.sso"));
        try std.testing.expect(result.supportsType("org.example.custom_login"));
        try std.testing.expect(!result.supportsType("org.example.missing"));

        try std.testing.expect(result.flows[0] == .password);

        const token = result.tokenFlow().?;
        try std.testing.expect(token.get_login_token);
        try std.testing.expect(result.flows[1] == .token);
        try std.testing.expect(result.flows[1].token.get_login_token);

        const sso = result.ssoFlow().?;
        try std.testing.expect(sso.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 2), sso.identity_providers.len);
        try std.testing.expectEqualStrings("oidc-github", sso.identity_providers[0].id);
        try std.testing.expectEqualStrings("GitHub", sso.identity_providers[0].name);
        try std.testing.expectEqualStrings("mxc://example.org/github-icon", sso.identity_providers[0].icon.?);
        try std.testing.expectEqualStrings("github", sso.identity_providers[0].brand.?);

        try std.testing.expectEqualStrings("corp-saml", sso.identity_providers[1].id);
        try std.testing.expectEqualStrings("Company SSO", sso.identity_providers[1].name);
        try std.testing.expect(sso.identity_providers[1].icon == null);
        try std.testing.expect(sso.identity_providers[1].brand == null);

        try std.testing.expect(result.flows[3] == .unknown);
        try std.testing.expectEqualStrings("org.example.custom_login", result.flows[3].unknown);
    }

    // Empty flows array is valid (e.g. legacy login disabled)
    {
        var empty = try auth.parseLoginFlows(allocator, "{\"flows\":[]}", auth.default_max_login_flows_bytes);
        defer empty.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 0), empty.flows.len);
        try std.testing.expect(!empty.supportsPassword());
        try std.testing.expect(empty.tokenFlow() == null);
        try std.testing.expect(empty.ssoFlow() == null);
    }

    // Default optional metadata on token and SSO flows
    {
        var defaults = try auth.parseLoginFlows(
            allocator,
            "{\"flows\":[{\"type\":\"m.login.token\"},{\"type\":\"m.login.sso\"},{\"type\":\"m.login.sso\",\"identity_providers\":[]}]}",
            auth.default_max_login_flows_bytes,
        );
        defer defaults.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 3), defaults.flows.len);
        try std.testing.expect(!defaults.flows[0].token.get_login_token);
        try std.testing.expectEqual(@as(usize, 0), defaults.flows[1].sso.identity_providers.len);
        try std.testing.expect(!defaults.flows[1].sso.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 0), defaults.flows[2].sso.identity_providers.len);
        try std.testing.expect(!defaults.flows[2].sso.oauth_aware_preferred);
    }

    // Explicit get_login_token: false
    {
        var token_false = try auth.parseLoginFlows(
            allocator,
            "{\"flows\":[{\"type\":\"m.login.token\",\"get_login_token\":false}]}",
            auth.default_max_login_flows_bytes,
        );
        defer token_false.deinit(allocator);
        try std.testing.expect(!token_false.tokenFlow().?.get_login_token);
    }

    // oauth_aware_preferred true/false preserved without identity_providers, with empty array, or before type;
    // unrelated oauth_aware_preferred fields on non-SSO and unknown flows are ignored.
    {
        var sso_flags = try auth.parseLoginFlows(
            allocator,
            "{\"flows\":[" ++
                "{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":true}," ++
                "{\"type\":\"m.login.sso\",\"identity_providers\":[],\"oauth_aware_preferred\":true}," ++
                "{\"oauth_aware_preferred\":true,\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"idp\",\"name\":\"IdP\"}]}," ++
                "{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":false}," ++
                "{\"type\":\"m.login.sso\",\"identity_providers\":[],\"oauth_aware_preferred\":false}," ++
                "{\"type\":\"m.login.password\",\"oauth_aware_preferred\":\"ignored\"}," ++
                "{\"type\":\"m.login.token\",\"oauth_aware_preferred\":1}," ++
                "{\"type\":\"org.example.future\",\"oauth_aware_preferred\":null}," ++
                "{\"type\":\"org.example.future2\",\"oauth_aware_preferred\":{\"nested\":[1,2]}}" ++
                "]}",
            auth.default_max_login_flows_bytes,
        );
        defer sso_flags.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 9), sso_flags.flows.len);

        try std.testing.expect(sso_flags.flows[0].sso.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 0), sso_flags.flows[0].sso.identity_providers.len);

        try std.testing.expect(sso_flags.flows[1].sso.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 0), sso_flags.flows[1].sso.identity_providers.len);

        try std.testing.expect(sso_flags.flows[2].sso.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 1), sso_flags.flows[2].sso.identity_providers.len);
        try std.testing.expectEqualStrings("idp", sso_flags.flows[2].sso.identity_providers[0].id);

        try std.testing.expect(!sso_flags.flows[3].sso.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 0), sso_flags.flows[3].sso.identity_providers.len);

        try std.testing.expect(!sso_flags.flows[4].sso.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 0), sso_flags.flows[4].sso.identity_providers.len);

        try std.testing.expect(sso_flags.flows[5] == .password);
        try std.testing.expect(sso_flags.flows[6] == .token);
        try std.testing.expectEqualStrings("org.example.future", sso_flags.flows[7].unknown);
        try std.testing.expectEqualStrings("org.example.future2", sso_flags.flows[8].unknown);
    }
}

test "parseLoginFlows rejects oversized, malformed, null-vs-omitted, duplicate and deeply nested payloads" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(
        error.ResponseTooLarge,
        auth.parseLoginFlows(allocator, "{\"flows\":[{\"type\":\"m.login.password\"}]}", 12),
    );

    const deep = @as([140]u8, @splat('[')) ++ @as([140]u8, @splat(']'));
    for ([_][]const u8{
        "",
        "   ",
        "{",
        "[]",
        "null",
        "\"flows\"",
        "{}",
        "{\"flows\":[]} trailing",
        "{\"flows\":null}",
        "{\"flows\":{}}",
        "{\"flows\":\"m.login.password\"}",
        "{\"flows\":[null]}",
        "{\"flows\":[\"m.login.password\"]}",
        "{\"flows\":[[]]}",
        "{\"flows\":[{}]}",
        "{\"flows\":[{\"type\":null}]}",
        "{\"flows\":[{\"type\":123}]}",
        "{\"flows\":[{\"type\":[109,46,108]}]}",
        "{\"flows\":[{\"type\":\"\"}]}",
        "{\"flows\":[{\"type\":\"m.login.password\\u0000\"}]}",
        // Token flow invalid metadata
        "{\"flows\":[{\"type\":\"m.login.token\",\"get_login_token\":null}]}",
        "{\"flows\":[{\"type\":\"m.login.token\",\"get_login_token\":\"true\"}]}",
        "{\"flows\":[{\"type\":\"m.login.token\",\"get_login_token\":1}]}",
        "{\"flows\":[{\"type\":\"m.login.token\",\"get_login_token\":[]}]}",
        "{\"flows\":[{\"get_login_token\":null,\"type\":\"m.login.token\"}]}",
        // SSO flow invalid metadata
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":null}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":{}}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":\"github\"}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[null]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[\"github\"]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"name\":\"GitHub\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"\",\"name\":\"GitHub\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\\u0000\",\"name\":\"GitHub\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":[103,104],\"name\":\"GitHub\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":[71]}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"GitHub\",\"icon\":null}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"GitHub\",\"icon\":\"\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"GitHub\",\"icon\":[109]}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"GitHub\",\"brand\":null}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"GitHub\",\"brand\":\"\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"GitHub\",\"brand\":123}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"gh\",\"name\":\"GitHub\",\"brand\":\"gh\\u0000\"}]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":null}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":\"true\"}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":1}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":[]}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":{}}]}",
        "{\"flows\":[{\"oauth_aware_preferred\":null,\"type\":\"m.login.sso\"}]}",
        // Duplicate keys and deep nesting
        "{\"flows\":[],\"flows\":[]}",
        "{\"flows\":[{\"type\":\"m.login.password\",\"type\":\"m.login.sso\"}]}",
        "{\"flows\":[{\"type\":\"m.login.token\",\"get_login_token\":false,\"get_login_token\":true}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"oauth_aware_preferred\":false,\"oauth_aware_preferred\":true}]}",
        "{\"flows\":[{\"type\":\"m.login.sso\",\"identity_providers\":[{\"id\":\"a\",\"id\":\"b\",\"name\":\"A\"}]}]}",
        "{\"flows\":[],\"extra\":{\"a\":1,\"\\u0061\":2}}",
        &deep,
        "{\"flows\":[],\"extra\":" ++ deep ++ "}",
    }) |bad| {
        try std.testing.expectError(error.InvalidLoginFlows, auth.parseLoginFlows(allocator, bad, auth.default_max_login_flows_bytes));
    }
}

test "parseLoginFlows skips large unknown arrays within a small allocation budget" {
    const extra: [8192]u8 = @bitCast(@as([4096][2]u8, @splat("0,".*)));
    var storage: [16384]u8 = undefined;
    var buffer = std.heap.FixedBufferAllocator.init(&storage);
    const allocator = buffer.allocator();
    const payload = "{\"flows\":[{\"type\":\"m.login.password\",\"extra\":[" ++ extra ++ "0]}],\"top\":[" ++ extra ++ "0]}";
    var result = try auth.parseLoginFlows(allocator, payload, payload.len);
    defer result.deinit(allocator);
    try std.testing.expect(result.supportsPassword());
}

test "getLoginFlows enforces scheme policy, preserves base path, disables redirects and classifies responses" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const fixture = @embedFile("fixtures/login_flows.json");

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/_matrix/client/v3/login") or
                std.mem.eql(u8, target, "/Synapse/Local/_matrix/client/v3/login"))
            {
                return TestServer.replyJson(w, "200 OK", fixture);
            }
            if (std.mem.eql(u8, target, "/rate-limited/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Too many requests\",\"retry_after_ms\":2500,\"org.example.scope\":\"login\"}";
                return TestServer.replyJson(w, "429 Too Many Requests", body);
            }
            if (std.mem.eql(u8, target, "/not-found-matrix/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Unrecognized request\"}";
                return TestServer.replyJson(w, "404 Not Found", body);
            }
            if (std.mem.eql(u8, target, "/bad-error-json/_matrix/client/v3/login")) {
                const body = "{\"error\":\"missing errcode\"}";
                return TestServer.replyJson(w, "400 Bad Request", body);
            }
            if (std.mem.eql(u8, target, "/error-on-200/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_UNKNOWN\",\"error\":\"unexpected 200 error\"}";
                return TestServer.replyJson(w, "200 OK", body);
            }
            if (std.mem.eql(u8, target, "/bad-gateway/_matrix/client/v3/login")) {
                try w.writeAll("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\nContent-Length: 11\r\n\r\nBad Gateway");
                return true;
            }
            if (std.mem.eql(u8, target, "/redirect/_matrix/client/v3/login")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /_matrix/client/v3/login\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/malformed/_matrix/client/v3/login")) {
                const body = "{\"flows\":[{}]}";
                return TestServer.replyJson(w, "200 OK", body);
            }
            if (std.mem.eql(u8, target, "/truncated/_matrix/client/v3/login")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 80\r\n\r\n{\"flows\":[{\"type\"");
                return false;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;

    // Default .https_only rejects loopback HTTP before connecting
    {
        const url = try server.url(&url_buf, "");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .insecure_base_url);
        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }

    // Non-loopback HTTP and malformed URLs are rejected before connecting even with .allow_loopback_http
    {
        var outcome = try auth.getLoginFlows(&client, allocator, "http://matrix.example.org", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .insecure_base_url);
        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }
    {
        var outcome = try auth.getLoginFlows(&client, allocator, "https://user:pass@127.0.0.1", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_base_url);
        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }

    // Base path preserved, unauthenticated GET, result outlives HttpClient and URL buffer
    {
        const url = try server.url(&url_buf, "/Synapse/Local/");
        var outcome = blk: {
            var transient = matrix.HttpClient.init(allocator, io);
            defer transient.deinit();
            break :blk try auth.getLoginFlows(&transient, allocator, url, .{
                .scheme_policy = .allow_loopback_http,
            });
        };
        defer outcome.deinit(allocator);
        @memset(&url_buf, 0);

        try std.testing.expect(outcome == .flows);
        try std.testing.expect(!outcome.legacyAuthUnsupported());
        try std.testing.expectEqualStrings("GET", server.lastMethod());
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/v3/login", server.lastTarget());
        try std.testing.expectEqual(@as(usize, 0), server.lastBody().len);
        try std.testing.expect(server.lastHeader("authorization") == null);
        try std.testing.expect(server.lastHeader("cookie") == null);
        try std.testing.expect(outcome.flows.supportsPassword());
        try std.testing.expect(outcome.flows.tokenFlow().?.get_login_token);
        try std.testing.expect(outcome.flows.ssoFlow().?.oauth_aware_preferred);
        try std.testing.expectEqual(@as(usize, 2), outcome.flows.ssoFlow().?.identity_providers.len);
        try std.testing.expect(outcome.flows.supportsType("org.example.custom_login"));
    }

    // Matrix HTTP 429 error preserves status, errcode, message, retry_after_ms and raw metadata and outlives HttpClient.
    // Run before `client` opens a pooled keep-alive connection against single-threaded TestServer.
    {
        const url = try server.url(&url_buf, "/rate-limited");
        var outcome = blk: {
            var transient = matrix.HttpClient.init(allocator, io);
            defer transient.deinit();
            break :blk try auth.getLoginFlows(&transient, allocator, url, .{
                .scheme_policy = .allow_loopback_http,
            });
        };
        defer outcome.deinit(allocator);
        @memset(&url_buf, 0);

        try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        const err = outcome.failed.matrix_error.value;
        try std.testing.expectEqual(@as(u16, 429), err.status);
        try std.testing.expectEqualStrings("M_LIMIT_EXCEEDED", err.errcode);
        try std.testing.expectEqualStrings("Too many requests", err.message);
        try std.testing.expectEqual(@as(?u64, 2500), err.retry_after_ms);
        try std.testing.expectEqualStrings("login", err.raw.object.get("org.example.scope").?.string);
    }

    // Root URL with and without trailing slash
    for ([_][]const u8{ "", "/" }) |suffix| {
        const url = try server.url(&url_buf, suffix);
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .flows);
        try std.testing.expect(!outcome.legacyAuthUnsupported());
        try std.testing.expectEqualStrings("/_matrix/client/v3/login", server.lastTarget());
    }

    // Matrix HTTP 404 M_UNRECOGNIZED signals legacy auth unsupported while preserving MatrixHttpError
    {
        const url = try server.url(&url_buf, "/not-found-matrix");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.legacyAuthUnsupported());
        try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 404), outcome.failed.matrix_error.value.status);
        try std.testing.expectEqualStrings("M_UNRECOGNIZED", outcome.failed.matrix_error.value.errcode);
    }

    // 400 with non-Matrix JSON falls back to plain http_status rather than matrix_error or invalid_response
    {
        const url = try server.url(&url_buf, "/bad-error-json");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 400), outcome.failed.http_status.status);
    }

    // 200 OK with a Matrix error body is treated as malformed login flows, not a Matrix HTTP error
    {
        const url = try server.url(&url_buf, "/error-on-200");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_response);
    }

    // Non-Matrix HTTP error preserves HTTP status
    {
        const url = try server.url(&url_buf, "/bad-gateway");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 502), outcome.failed.http_status.status);
    }

    // Redirect 302 is never followed
    {
        const before = server.requests.load(.acquire);
        const url = try server.url(&url_buf, "/redirect");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 302), outcome.failed.http_status.status);
        try std.testing.expectEqual(before + 1, server.requests.load(.acquire));
    }

    // Malformed 200 JSON body
    {
        const url = try server.url(&url_buf, "/malformed");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_response);
    }

    // Oversized body
    {
        const url = try server.url(&url_buf, "");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
            .max_body_bytes = 16,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
    }

    // Truncated body reports transport error
    {
        const url = try server.url(&url_buf, "/truncated");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.truncated_response, outcome.failed.transport);
    }
}

test "LoginFlowsOutcome.legacyAuthUnsupported matches only HTTP 404 M_UNRECOGNIZED and preserves MatrixHttpError" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/oauth-only/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Unrecognized request\",\"org.example.mode\":\"oauth_only\"}";
                return TestServer.replyJson(w, "404 Not Found", body);
            }
            if (std.mem.eql(u8, target, "/empty-flows/_matrix/client/v3/login")) {
                const body = "{\"flows\":[]}";
                return TestServer.replyJson(w, "200 OK", body);
            }
            if (std.mem.eql(u8, target, "/404-not-found/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"Not found\"}";
                return TestServer.replyJson(w, "404 Not Found", body);
            }
            if (std.mem.eql(u8, target, "/404-lowercase/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"m_unrecognized\",\"error\":\"Lowercase\"}";
                return TestServer.replyJson(w, "404 Not Found", body);
            }
            if (std.mem.eql(u8, target, "/405-unrecognized/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Method not allowed\"}";
                return TestServer.replyJson(w, "405 Method Not Allowed", body);
            }
            if (std.mem.eql(u8, target, "/400-unrecognized/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Bad request\"}";
                return TestServer.replyJson(w, "400 Bad Request", body);
            }
            if (std.mem.eql(u8, target, "/404-plain/_matrix/client/v3/login")) {
                try w.writeAll("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nNot Found");
                return true;
            }
            if (std.mem.eql(u8, target, "/404-non-matrix-json/_matrix/client/v3/login")) {
                const body = "{\"error\":\"missing errcode\"}";
                return TestServer.replyJson(w, "404 Not Found", body);
            }
            if (std.mem.eql(u8, target, "/429-limited/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":100}";
                return TestServer.replyJson(w, "429 Too Many Requests", body);
            }
            if (std.mem.eql(u8, target, "/malformed/_matrix/client/v3/login")) {
                const body = "{\"flows\":null}";
                return TestServer.replyJson(w, "200 OK", body);
            }
            if (std.mem.eql(u8, target, "/truncated/_matrix/client/v3/login")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 80\r\n\r\n{\"flows\":[");
                return false;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;

    // Positive: HTTP 404 + M_UNRECOGNIZED returns true and preserves MatrixHttpError including raw.
    {
        const url = try server.url(&url_buf, "/oauth-only");
        var outcome = blk: {
            var transient = matrix.HttpClient.init(allocator, io);
            defer transient.deinit();
            break :blk try auth.getLoginFlows(&transient, allocator, url, .{
                .scheme_policy = .allow_loopback_http,
            });
        };
        defer outcome.deinit(allocator);
        @memset(&url_buf, 0);

        try std.testing.expect(outcome.legacyAuthUnsupported());
        try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        const err = outcome.failed.matrix_error.value;
        try std.testing.expectEqual(@as(u16, 404), err.status);
        try std.testing.expectEqualStrings("M_UNRECOGNIZED", err.errcode);
        try std.testing.expectEqualStrings("Unrecognized request", err.message);
        try std.testing.expectEqualStrings("oauth_only", err.raw.object.get("org.example.mode").?.string);
    }

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    // Negatives: URL validation errors
    {
        var invalid_url = try auth.getLoginFlows(&client, allocator, "not-a-url", .{});
        defer invalid_url.deinit(allocator);
        try std.testing.expect(invalid_url == .failed and invalid_url.failed == .invalid_base_url);
        try std.testing.expect(!invalid_url.legacyAuthUnsupported());
    }
    {
        const url = try server.url(&url_buf, "/oauth-only");
        var insecure_url = try auth.getLoginFlows(&client, allocator, url, .{});
        defer insecure_url.deinit(allocator);
        try std.testing.expect(insecure_url == .failed and insecure_url.failed == .insecure_base_url);
        try std.testing.expect(!insecure_url.legacyAuthUnsupported());
    }

    // Negatives: .flows, non-matching Matrix errors, 404 without Matrix error, malformed 200, oversized, transport
    const negative_paths = [_][]const u8{
        "/empty-flows",
        "/404-not-found",
        "/404-lowercase",
        "/405-unrecognized",
        "/400-unrecognized",
        "/404-plain",
        "/404-non-matrix-json",
        "/429-limited",
        "/malformed",
        "/truncated",
    };
    for (negative_paths) |path| {
        const url = try server.url(&url_buf, path);
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(!outcome.legacyAuthUnsupported());
    }

    // Negative: response_too_large
    {
        const url = try server.url(&url_buf, "/oauth-only");
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
            .max_body_bytes = 8,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
        try std.testing.expect(!outcome.legacyAuthUnsupported());
    }
}

test "getLoginFlows requires TLS on HTTPS URLs and never falls back to plaintext" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    var probe: TlsProbe = undefined;
    try probe.start(io, "{\"flows\":[{\"type\":\"m.login.password\"}]}");
    defer probe.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}", .{probe.port()});

    var outcome = try auth.getLoginFlows(&client, allocator, url, .{
        .timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } },
    });
    defer outcome.deinit(allocator);

    try std.testing.expect(probe.sawTlsClientHello());
    try std.testing.expect(!probe.sawPlaintextHttp());
    try std.testing.expect(outcome == .failed and outcome.failed == .transport);
}

test "getLoginFlows enforces timeout and propagates external cancellation" {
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

    {
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }

    try server.releaseStall();

    const Runner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, base: []const u8) auth.GetLoginFlowsError!auth.LoginFlowsOutcome {
            return auth.getLoginFlows(c, alloc, base, .{
                .scheme_policy = .allow_loopback_http,
                .timeout = .none,
            });
        }
    };

    var future = try io.concurrent(Runner.run, .{ &client, allocator, url });
    try server.expectCanceledAfterStall(&future, allocator);
}

test "getLoginFlows forwards opt-in retry policy and keeps single attempt by default" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const fixture = @embedFile("fixtures/login_flows.json");

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (!std.mem.eql(u8, target, "/_matrix/client/v3/login")) return error.UnexpectedTarget;
            const hit = state.target_hits.fetchAdd(1, .acq_rel) + 1;
            if (hit == 1) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":0}";
                return TestServer.replyJson(w, "429 Too Many Requests", body);
            }
            return TestServer.replyJson(w, "200 OK", fixture);
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "");

    server.target_hits.store(0, .release);
    {
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 429), outcome.failed.matrix_error.value.status);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }

    server.target_hits.store(0, .release);
    {
        var outcome = try auth.getLoginFlows(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
            .retry = .{ .max_retries = 2, .initial_delay_ms = 0, .max_delay_ms = 0 },
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .flows);
        try std.testing.expect(!outcome.legacyAuthUnsupported());
        try std.testing.expect(outcome.flows.supportsPassword());
        try std.testing.expectEqual(@as(usize, 2), server.target_hits.load(.acquire));
    }
}

test "login flow parsing and requests clean up after every allocation failure" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const fixture = @embedFile("fixtures/login_flows.json");

    const checkOom = struct {
        // Exercises every allocation failure point until completion while asserting zero leaks and
        // no swallowed OOMs. Avoids std.testing.checkAllAllocationFailures' strict pre-count check,
        // which can hit NondeterministicMemoryUsage on Zig 0.17.0 when ArenaAllocator slab counts
        // vary by 1 across DebugAllocator address layouts.
        fn run(comptime func: anytype, extra_args: anytype) !void {
            var fail_index: usize = 0;
            while (true) : (fail_index += 1) {
                var failing = std.testing.FailingAllocator.init(allocator, .{
                    .fail_index = fail_index,
                    .resize_fail_index = 0,
                });
                if (@call(.auto, func, .{failing.allocator()} ++ extra_args)) |_| {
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
        fn run(failing: std.mem.Allocator) !void {
            var flows = try auth.parseLoginFlows(failing, fixture, auth.default_max_login_flows_bytes);
            defer flows.deinit(failing);
            const url = try auth.loginUrl(failing, "HTTPS://Matrix.Example.Org:8448/Sub/", .https_only);
            failing.free(url);
        }
    }.run, .{});

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/ok/_matrix/client/v3/login")) {
                return TestServer.replyJson(w, "200 OK", fixture);
            }
            if (std.mem.eql(u8, target, "/err/_matrix/client/v3/login")) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":500}";
                return TestServer.replyJson(w, "429 Too Many Requests", body);
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const ok_url = try server.url(&url_buf, "/ok");
    try checkOom(struct {
        fn run(failing: std.mem.Allocator, c: *matrix.HttpClient, target_url: []const u8) !void {
            var outcome = try auth.getLoginFlows(c, failing, target_url, .{
                .scheme_policy = .allow_loopback_http,
            });
            defer outcome.deinit(failing);
            try std.testing.expect(outcome == .flows);
            try std.testing.expect(!outcome.legacyAuthUnsupported());
        }
    }.run, .{ &client, ok_url });

    const err_url = try server.url(&url_buf, "/err");
    try checkOom(struct {
        fn run(failing: std.mem.Allocator, c: *matrix.HttpClient, target_url: []const u8) !void {
            var outcome = try auth.getLoginFlows(c, failing, target_url, .{
                .scheme_policy = .allow_loopback_http,
            });
            defer outcome.deinit(failing);
            try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        }
    }.run, .{ &client, err_url });
}

const login_fixture = @embedFile("fixtures/login_response.json");
const password_request: auth.LoginRequest = .{
    .credentials = .{ .password = .{ .identifier = .{ .user = "@alice:example.org" }, .password = "synthetic-password" } },
    .initial_device_display_name = "Synthetic device",
};
const token_request: auth.LoginRequest = .{
    .credentials = .{ .token = .{ .token = "synthetic_tok_login" } },
    .device_id = "SYNTHDEV",
    .refresh_token = true,
};

fn loginHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
    const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/login") orelse return error.UnexpectedTarget;
    if (std.mem.eql(u8, path, "") or std.mem.eql(u8, path, "/Synapse/Local")) return TestServer.replyJson(w, "200 OK", login_fixture);
    if (std.mem.eql(u8, path, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid username or password\"}");
    if (std.mem.eql(u8, path, "/limited")) return TestServer.replyJson(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Too many requests\",\"retry_after_ms\":0}");
    if (std.mem.eql(u8, path, "/unrecognized")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Unrecognized request\"}");
    if (std.mem.eql(u8, path, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /_matrix/client/v3/login\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, path, "/malformed")) return TestServer.replyJson(w, "200 OK", "{\"user_id\":\"@alice:example.org\",\"device_id\":\"D\"}");
    return error.UnexpectedTarget;
}

test "login submits password and token credentials as JSON POST and decodes the session" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, loginHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    // Default HTTPS-only policy rejects loopback HTTP before connecting.
    {
        var outcome = try auth.login(&client, allocator, try server.url(&url_buf, ""), password_request, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .insecure_base_url);
        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }

    const cases = [_]struct { path: []const u8, request: auth.LoginRequest, body: []const u8, target: []const u8 }{
        .{
            .path = "/Synapse/Local/",
            .request = password_request,
            .body = "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"@alice:example.org\"},\"password\":\"synthetic-password\",\"initial_device_display_name\":\"Synthetic device\"}",
            .target = "/Synapse/Local/_matrix/client/v3/login",
        },
        .{
            .path = "",
            .request = token_request,
            .body = "{\"type\":\"m.login.token\",\"token\":\"synthetic_tok_login\",\"device_id\":\"SYNTHDEV\",\"refresh_token\":true}",
            .target = "/_matrix/client/v3/login",
        },
    };
    for (cases) |c| {
        server.requests.store(0, .release);
        var outcome = try auth.login(&client, allocator, try server.url(&url_buf, c.path), c.request, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        @memset(&url_buf, 0);

        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings(c.target, server.lastTarget());
        try std.testing.expectEqualStrings("application/json", server.lastHeader("content-type").?);
        try std.testing.expect(server.lastHeader("authorization") == null);
        try std.testing.expectEqualStrings(c.body, server.lastBody());

        try std.testing.expect(outcome == .authenticated);
        const session = outcome.authenticated;
        try std.testing.expectEqualStrings("@alice:example.org", session.user_id);
        try std.testing.expectEqualStrings("example.org", session.userId().server.bytes);
        try std.testing.expectEqualStrings("synthetic_tok_access", session.access_token);
        try std.testing.expectEqualStrings("SYNTHDEV", session.device_id);
        try std.testing.expectEqualStrings("synthetic_tok_refresh", session.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, 60000), session.expires_in_ms);
        try std.testing.expectEqualStrings("https://matrix.example.org", session.well_known_base_url.?);
    }
}

test "login classifies Matrix errors, never follows redirects and never retries" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, loginHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    const matrix_cases = [_]struct { path: []const u8, status: u16, errcode: []const u8 }{
        .{ .path = "/forbidden", .status = 403, .errcode = "M_FORBIDDEN" },
        .{ .path = "/limited", .status = 429, .errcode = "M_LIMIT_EXCEEDED" },
        .{ .path = "/unrecognized", .status = 404, .errcode = "M_UNRECOGNIZED" },
    };
    for (matrix_cases) |c| {
        server.requests.store(0, .release);
        var outcome = try auth.login(&client, allocator, try server.url(&url_buf, c.path), password_request, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
        try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        try std.testing.expectEqual(c.status, outcome.failed.matrix_error.value.status);
        try std.testing.expectEqualStrings(c.errcode, outcome.failed.matrix_error.value.errcode);
        try std.testing.expectEqual(c.status == 404, outcome.legacyAuthUnsupported());
    }
    {
        server.requests.store(0, .release);
        var outcome = try auth.login(&client, allocator, try server.url(&url_buf, "/redirect"), token_request, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .http_status);
        try std.testing.expectEqual(@as(u16, 302), outcome.failed.http_status.status);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }
    {
        var outcome = try auth.login(&client, allocator, try server.url(&url_buf, "/malformed"), token_request, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_response);
    }
    {
        var outcome = try auth.login(&client, allocator, try server.url(&url_buf, ""), token_request, .{
            .scheme_policy = .allow_loopback_http,
            .max_body_bytes = 16,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
    }
}

test "login enforces timeout and propagates cancellation without retrying" {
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

    {
        var outcome = try auth.login(&client, allocator, url, password_request, .{
            .scheme_policy = .allow_loopback_http,
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }
    try server.releaseStall();
    try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));

    const Runner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, base: []const u8) auth.LoginError!auth.LoginOutcome {
            return auth.login(c, alloc, base, token_request, .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
    };
    var future = try io.concurrent(Runner.run, .{ &client, allocator, url });
    try server.expectCanceledAfterStall(&future, allocator);
    try std.testing.expectEqual(@as(usize, 2), server.requests.load(.acquire));
}

test "login cleans up after every allocation failure" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, loginHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var ok_buf: [128]u8 = undefined;
    var err_buf: [128]u8 = undefined;
    for ([_][]const u8{ try server.url(&ok_buf, ""), try server.url(&err_buf, "/forbidden") }) |url| {
        // Zig 0.17.0-safe sweep; see "login flow parsing and requests clean up after every allocation failure".
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
            if (auth.login(&client, failing.allocator(), url, password_request, .{ .scheme_policy = .allow_loopback_http })) |outcome| {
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
}

const whoami_fixture = @embedFile("fixtures/whoami_response.json");

fn sessionHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const method = state.lastMethod();
    if (std.mem.endsWith(u8, target, "/_matrix/client/v3/account/whoami")) {
        if (!std.mem.eql(u8, method, "GET")) return error.UnexpectedMethod;
        const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/account/whoami").?;
        if (std.mem.eql(u8, path, "/redirect")) {
            try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /_matrix/client/v3/account/whoami\r\nContent-Length: 0\r\n\r\n");
            return true;
        }
        if (std.mem.eql(u8, path, "/retry-once")) {
            if (state.requests.load(.acquire) == 1) {
                return TestServer.replyJson(w, "503 Service Unavailable", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"busy\"}");
            }
            if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer synthetic_tok_access")) {
                return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
            }
            return TestServer.replyJson(w, "200 OK", whoami_fixture);
        }
        if (std.mem.eql(u8, path, "/revoked")) {
            return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\",\"soft_logout\":false}");
        }
        if (std.mem.eql(u8, path, "/malformed")) {
            return TestServer.replyJson(w, "200 OK", "{\"device_id\":\"SYNTHDEV\"}");
        }
        if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer synthetic_tok_access")) {
            return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
        }
        if (std.mem.eql(u8, path, "") or std.mem.eql(u8, path, "/Synapse/Local")) {
            return TestServer.replyJson(w, "200 OK", whoami_fixture);
        }
        return error.UnexpectedTarget;
    }

    if (std.mem.endsWith(u8, target, "/_matrix/client/v3/logout") or std.mem.endsWith(u8, target, "/_matrix/client/v3/logout/all")) {
        if (!std.mem.eql(u8, method, "POST")) return error.UnexpectedMethod;
        if (!std.mem.eql(u8, state.lastHeader("content-type") orelse "", "application/json")) return error.UnexpectedHeader;
        if (!std.mem.eql(u8, state.lastBody(), "{}")) return error.UnexpectedBody;
        const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/logout/all") orelse
            std.mem.cutSuffix(u8, target, "/_matrix/client/v3/logout").?;
        if (std.mem.eql(u8, path, "/redirect")) {
            try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /_matrix/client/v3/logout\r\nContent-Length: 0\r\n\r\n");
            return true;
        }
        if (std.mem.eql(u8, path, "/limited")) {
            return TestServer.replyJson(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
        }
        if (std.mem.eql(u8, path, "/unrecognized")) {
            return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"OAuth only\"}");
        }
        if (std.mem.eql(u8, path, "/malformed")) {
            return TestServer.replyJson(w, "200 OK", "[]");
        }
        if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer synthetic_tok_access")) {
            return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
        }
        if (std.mem.eql(u8, path, "") or std.mem.eql(u8, path, "/Synapse/Local")) {
            return TestServer.replyJson(w, "200 OK", "{}");
        }
        return error.UnexpectedTarget;
    }

    return error.UnexpectedTarget;
}

test "Session lifecycle covers whoami, logout, logoutAll, HTTPS default and base paths" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, sessionHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    // Default HTTPS-only policy rejects loopback HTTP before connecting.
    {
        const plain_url = try server.url(&url_buf, "");
        try std.testing.expectError(error.InsecureBaseUrl, auth.Session.init(allocator, .{
            .base_url = plain_url,
            .user_id = "@alice:example.org",
            .access_token = "synthetic_tok_access",
        }));
        var who = try auth.whoami(&client, allocator, plain_url, "synthetic_tok_access", .{});
        defer who.deinit(allocator);
        try std.testing.expect(who == .failed and who.failed == .insecure_base_url);

        var out = try auth.logout(&client, allocator, plain_url, "synthetic_tok_access", .{});
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .insecure_base_url);

        var all = try auth.logoutAll(&client, allocator, plain_url, "synthetic_tok_access", .{});
        defer all.deinit(allocator);
        try std.testing.expect(all == .failed and all.failed == .insecure_base_url);

        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }

    var login_session = try auth.parseLoginResponse(allocator, login_fixture, auth.default_max_login_response_bytes);
    defer login_session.deinit(allocator);

    var session = try auth.Session.fromLogin(allocator, try server.url(&url_buf, "/Synapse/Local/"), .allow_loopback_http, login_session);
    defer session.deinit(allocator);

    {
        server.requests.store(0, .release);
        var who = try session.whoami(&client, allocator, .{});
        defer who.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
        try std.testing.expectEqualStrings("GET", server.lastMethod());
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/v3/account/whoami", server.lastTarget());
        try std.testing.expectEqualStrings("Bearer synthetic_tok_access", server.lastHeader("authorization").?);
        try std.testing.expect(who == .authenticated);
        try std.testing.expectEqualStrings("@alice:example.org", who.authenticated.user_id);
        try std.testing.expectEqualStrings("SYNTHDEV", who.authenticated.device_id.?);
        try std.testing.expect(!who.authenticated.is_guest);
    }

    {
        server.requests.store(0, .release);
        var out = try session.logout(&client, allocator, .{});
        defer out.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/v3/logout", server.lastTarget());
        try std.testing.expectEqualStrings("application/json", server.lastHeader("content-type").?);
        try std.testing.expectEqualStrings("Bearer synthetic_tok_access", server.lastHeader("authorization").?);
        try std.testing.expectEqualStrings("{}", server.lastBody());
        try std.testing.expect(out == .logged_out);
    }

    {
        server.requests.store(0, .release);
        var all = try session.logoutAll(&client, allocator, .{});
        defer all.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/v3/logout/all", server.lastTarget());
        try std.testing.expectEqualStrings("{}", server.lastBody());
        try std.testing.expect(all == .logged_out);
    }
}

test "whoami supports opt-in retries while whoami and logout reject redirects and classify errors" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, sessionHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    {
        server.requests.store(0, .release);
        var who = try auth.whoami(&client, allocator, try server.url(&url_buf, "/retry-once"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
            .retry = .{ .max_retries = 1, .initial_delay_ms = 1, .max_delay_ms = 5 },
        });
        defer who.deinit(allocator);
        try std.testing.expect(who == .authenticated);
        try std.testing.expectEqual(@as(usize, 2), server.requests.load(.acquire));
    }

    {
        server.requests.store(0, .release);
        var who = try auth.whoami(&client, allocator, try server.url(&url_buf, "/redirect"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer who.deinit(allocator);
        try std.testing.expect(who == .failed and who.failed == .http_status and who.failed.http_status.status == 302);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }

    {
        var who = try auth.whoami(&client, allocator, try server.url(&url_buf, "/revoked"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer who.deinit(allocator);
        try std.testing.expect(who == .failed and who.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 401), who.failed.matrix_error.value.status);
        try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", who.failed.matrix_error.value.errcode);
    }

    {
        var who = try auth.whoami(&client, allocator, try server.url(&url_buf, "/malformed"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer who.deinit(allocator);
        try std.testing.expect(who == .failed and who.failed == .invalid_response);
    }

    {
        var who = try auth.whoami(&client, allocator, try server.url(&url_buf, ""), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
            .max_body_bytes = 8,
        });
        defer who.deinit(allocator);
        try std.testing.expect(who == .failed and who.failed == .response_too_large);
    }

    {
        server.requests.store(0, .release);
        var out = try auth.logout(&client, allocator, try server.url(&url_buf, "/redirect"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .http_status and out.failed.http_status.status == 302);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }

    {
        server.requests.store(0, .release);
        var out = try auth.logout(&client, allocator, try server.url(&url_buf, "/limited"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 429), out.failed.matrix_error.value.status);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }

    {
        var all = try auth.logoutAll(&client, allocator, try server.url(&url_buf, "/unrecognized"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer all.deinit(allocator);
        try std.testing.expect(all.legacyAuthUnsupported());
    }

    {
        var out = try auth.logout(&client, allocator, try server.url(&url_buf, "/malformed"), "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .invalid_response);
    }
}

test "whoami and logout enforce timeout and propagate cancellation" {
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

    {
        var who = try auth.whoami(&client, allocator, url, "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
        });
        defer who.deinit(allocator);
        try std.testing.expect(who == .failed and who.failed == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, who.failed.transport);
    }
    try server.releaseStall();

    {
        var out = try auth.logout(&client, allocator, url, "synthetic_tok_access", .{
            .scheme_policy = .allow_loopback_http,
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
        });
        defer out.deinit(allocator);
        try std.testing.expect(out == .failed and out.failed == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, out.failed.transport);
    }
    try server.releaseStall();

    const WhoamiRunner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, base: []const u8) auth.WhoamiError!auth.WhoamiOutcome {
            return auth.whoami(c, alloc, base, "synthetic_tok_access", .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
    };
    var who_future = try io.concurrent(WhoamiRunner.run, .{ &client, allocator, url });
    try server.expectCanceledAfterStall(&who_future, allocator);
    try server.releaseStall();

    const LogoutRunner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, base: []const u8) auth.LogoutError!auth.LogoutOutcome {
            return auth.logout(c, alloc, base, "synthetic_tok_access", .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
    };
    var out_future = try io.concurrent(LogoutRunner.run, .{ &client, allocator, url });
    const entered = server.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    if (out_future.cancel(io)) |result| {
        var owned = result;
        owned.deinit(allocator);
        try entered;
        return error.TestUnexpectedResult;
    } else |err| {
        try entered;
        try std.testing.expectEqual(error.Canceled, err);
    }
    try server.releaseStall();
}

test "whoami and logout clean up after every allocation failure" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, sessionHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "");

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (auth.whoami(&client, failing.allocator(), url, "synthetic_tok_access", .{ .scheme_policy = .allow_loopback_http })) |outcome| {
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

    fail_index = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (auth.logout(&client, failing.allocator(), url, "synthetic_tok_access", .{ .scheme_policy = .allow_loopback_http })) |outcome| {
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

const refresh_fixture = @embedFile("fixtures/refresh_response.json");

fn refreshHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (std.mem.endsWith(u8, target, "/_matrix/client/v3/account/whoami")) {
        if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
        if (std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer synthetic_tok_access_v2")) {
            return TestServer.replyJson(w, "200 OK", whoami_fixture);
        }
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Expired token\"}");
    }
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
    const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/refresh") orelse return error.UnexpectedTarget;
    if (std.mem.eql(u8, path, "") or std.mem.eql(u8, path, "/Synapse/Local")) {
        if (!std.mem.eql(u8, state.lastBody(), "{\"refresh_token\":\"synthetic_tok_refresh\"}")) {
            return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid refresh token\"}");
        }
        return TestServer.replyJson(w, "200 OK", refresh_fixture);
    }
    if (std.mem.eql(u8, path, "/keep-refresh")) {
        return TestServer.replyJson(w, "200 OK", "{\"access_token\":\"synthetic_tok_access_v3\"}");
    }
    if (std.mem.eql(u8, path, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /_matrix/client/v3/refresh\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, path, "/limited")) {
        return TestServer.replyJson(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    }
    if (std.mem.eql(u8, path, "/unrecognized")) {
        return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"OAuth only\"}");
    }
    if (std.mem.eql(u8, path, "/malformed")) {
        return TestServer.replyJson(w, "200 OK", "{\"refresh_token\":\"only\"}");
    }
    return error.UnexpectedTarget;
}

test "refresh and Session.refresh rotate tokens over loopback HTTP, enforce HTTPS default and use rotated token" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, refreshHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    // Default HTTPS-only policy rejects loopback HTTP before connecting.
    {
        var outcome = try auth.refresh(&client, allocator, try server.url(&url_buf, ""), "synthetic_tok_refresh", .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .insecure_base_url);
        try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
    }

    var login_session = try auth.parseLoginResponse(allocator, login_fixture, auth.default_max_login_response_bytes);
    defer login_session.deinit(allocator);

    var session = try auth.Session.fromLogin(allocator, try server.url(&url_buf, "/Synapse/Local/"), .allow_loopback_http, login_session);
    defer session.deinit(allocator);

    {
        server.requests.store(0, .release);
        var outcome = try session.refresh(&client, allocator, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .refreshed);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/v3/refresh", server.lastTarget());
        try std.testing.expectEqualStrings("application/json", server.lastHeader("content-type").?);
        try std.testing.expect(server.lastHeader("authorization") == null);
        try std.testing.expectEqualStrings("{\"refresh_token\":\"synthetic_tok_refresh\"}", server.lastBody());
        try std.testing.expectEqualStrings("synthetic_tok_access_v2", session.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_refresh_v2", session.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, 120000), session.expires_in_ms);
    }

    // Subsequent whoami uses the newly rotated access_token.
    {
        var who = try session.whoami(&client, allocator, .{});
        defer who.deinit(allocator);
        try std.testing.expect(who == .authenticated);
        try std.testing.expectEqualStrings("Bearer synthetic_tok_access_v2", server.lastHeader("authorization").?);
    }

    // Omitted refresh_token preserves previous refresh token and clears expires_in_ms.
    {
        var keep = try auth.Session.init(allocator, .{
            .base_url = try server.url(&url_buf, "/keep-refresh"),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:example.org",
            .device_id = "SYNTHDEV",
            .access_token = "synthetic_tok_access",
            .refresh_token = "synthetic_tok_keep",
            .expires_in_ms = 60000,
        });
        defer keep.deinit(allocator);
        var outcome = try keep.refresh(&client, allocator, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .refreshed);
        try std.testing.expectEqualStrings("synthetic_tok_access_v3", keep.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_keep", keep.refresh_token.?);
        try std.testing.expect(keep.expires_in_ms == null);
    }

    // Failed Session.refresh over loopback HTTP leaves session tokens and expiry untouched.
    {
        var intact = try auth.Session.init(allocator, .{
            .base_url = try server.url(&url_buf, "/unrecognized"),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:example.org",
            .device_id = "SYNTHDEV",
            .access_token = "synthetic_tok_access",
            .refresh_token = "synthetic_tok_refresh",
            .expires_in_ms = 60000,
        });
        defer intact.deinit(allocator);
        var outcome = try intact.refresh(&client, allocator, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.legacyAuthUnsupported());
        try std.testing.expectEqualStrings("synthetic_tok_access", intact.access_token);
        try std.testing.expectEqualStrings("synthetic_tok_refresh", intact.refresh_token.?);
        try std.testing.expectEqual(@as(?u64, 60000), intact.expires_in_ms);
    }
}

test "refresh classifies errors, rejects redirects and retries, enforces timeout/cancellation and cleans up on OOM" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, refreshHandler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();
    var url_buf: [128]u8 = undefined;

    {
        var outcome = try auth.refresh(&client, allocator, try server.url(&url_buf, ""), "synthetic_wrong_refresh", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 401), outcome.failed.matrix_error.value.status);
        try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", outcome.failed.matrix_error.value.errcode);
    }
    {
        server.requests.store(0, .release);
        var outcome = try auth.refresh(&client, allocator, try server.url(&url_buf, "/redirect"), "synthetic_tok_refresh", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .http_status and outcome.failed.http_status.status == 302);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }
    {
        server.requests.store(0, .release);
        var outcome = try auth.refresh(&client, allocator, try server.url(&url_buf, "/limited"), "synthetic_tok_refresh", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .matrix_error);
        try std.testing.expectEqual(@as(u16, 429), outcome.failed.matrix_error.value.status);
        try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
    }
    {
        var outcome = try auth.refresh(&client, allocator, try server.url(&url_buf, "/unrecognized"), "synthetic_tok_refresh", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.legacyAuthUnsupported());
    }
    {
        var outcome = try auth.refresh(&client, allocator, try server.url(&url_buf, "/malformed"), "synthetic_tok_refresh", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_response);
    }
    {
        var outcome = try auth.refresh(&client, allocator, try server.url(&url_buf, ""), "synthetic_tok_refresh", .{
            .scheme_policy = .allow_loopback_http,
            .max_body_bytes = 12,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .response_too_large);
    }

    // OOM sweep on live loopback refresh.
    const ok_url = try server.url(&url_buf, "");
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (auth.refresh(&client, failing.allocator(), ok_url, "synthetic_tok_refresh", .{ .scheme_policy = .allow_loopback_http })) |outcome| {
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

    // Timeout and external cancellation.
    const stallHandler = struct {
        fn handle(_: std.Io, _: []const u8, _: *std.Io.Writer, state: *TestServer) !bool {
            state.stall();
            return false;
        }
    }.handle;
    var stall_server: TestServer = undefined;
    try stall_server.start(io, stallHandler);
    defer stall_server.deinit();
    const stall_url = try stall_server.url(&url_buf, "");

    {
        var outcome = try auth.refresh(&client, allocator, stall_url, "synthetic_tok_refresh", .{
            .scheme_policy = .allow_loopback_http,
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .transport);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }
    try stall_server.releaseStall();

    const Runner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, base: []const u8) auth.RefreshError!auth.RefreshOutcome {
            return auth.refresh(c, alloc, base, "synthetic_tok_refresh", .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
    };
    var future = try io.concurrent(Runner.run, .{ &client, allocator, stall_url });
    try stall_server.expectCanceledAfterStall(&future, allocator);
    try stall_server.releaseStall();
}
