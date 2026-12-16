const std = @import("std");
const matrix = @import("matrix");
const discovery = matrix.discovery;

const Handler = *const fn (io: std.Io, target: []const u8, writer: *std.Io.Writer, state: *ServerState) anyerror!bool;

const ServerState = struct {
    accepted: std.atomic.Value(usize) = .init(0),
    requests: std.atomic.Value(usize) = .init(0),
    stall_entered: std.Io.Event = .unset,
    release_stall: std.Io.Event = .unset,
    stall_exited: std.Io.Event = .unset,
    last_target_len: std.atomic.Value(usize) = .init(0),
    last_target_buf: [256]u8 = undefined,
    handler: Handler,

    fn recordTarget(self: *ServerState, target: []const u8) void {
        const len = @min(target.len, self.last_target_buf.len);
        @memcpy(self.last_target_buf[0..len], target[0..len]);
        self.last_target_len.store(len, .release);
    }

    fn lastTarget(self: *const ServerState) []const u8 {
        return self.last_target_buf[0..self.last_target_len.load(.acquire)];
    }
};

fn readRequestTarget(reader: *std.Io.Reader, target_buf: []u8) !?[]const u8 {
    var head: [4096]u8 = undefined;
    var len: usize = 0;
    while (true) {
        if (len >= head.len) return error.RequestTooLarge;
        var byte_buf: [1]u8 = undefined;
        reader.readSliceAll(&byte_buf) catch |err| switch (err) {
            error.EndOfStream => return if (len == 0) null else error.TruncatedRequest,
            else => return err,
        };
        head[len] = byte_buf[0];
        len += 1;
        if (len >= 4 and std.mem.eql(u8, head[len - 4 .. len], "\r\n\r\n")) break;
    }
    const line_end = std.mem.find(u8, head[0..len], "\r\n") orelse return error.InvalidRequest;
    var parts = std.mem.splitScalar(u8, head[0..line_end], ' ');
    const method = parts.next() orelse return error.InvalidRequest;
    if (!std.mem.eql(u8, method, "GET")) return error.UnexpectedMethod;
    const target = parts.next() orelse return error.InvalidRequest;
    if (target.len > target_buf.len) return error.TargetTooLong;
    @memcpy(target_buf[0..target.len], target);
    return target_buf[0..target.len];
}

fn serveLoop(server: *std.Io.net.Server, io: std.Io, state: *ServerState) void {
    while (true) {
        const stream = server.accept(io) catch return;
        defer stream.close(io);
        _ = state.accepted.fetchAdd(1, .acq_rel);

        var read_buf: [2048]u8 = undefined;
        var write_buf: [2048]u8 = undefined;
        var reader = stream.reader(io, &read_buf);
        var writer = stream.writer(io, &write_buf);

        while (true) {
            var target_buf: [256]u8 = undefined;
            const target = (readRequestTarget(&reader.interface, &target_buf) catch break) orelse break;
            _ = state.requests.fetchAdd(1, .acq_rel);
            state.recordTarget(target);
            const keep_alive = state.handler(io, target, &writer.interface, state) catch break;
            writer.interface.flush() catch break;
            if (!keep_alive) break;
        }
    }
}

test "wellKnownUrl builds HTTPS discovery URLs from ServerName" {
    const allocator = std.testing.allocator;

    const cases = [_]struct { server: []const u8, expected: []const u8 }{
        .{ .server = "example.org", .expected = "https://example.org/.well-known/matrix/client" },
        .{ .server = "Matrix.org:8448", .expected = "https://Matrix.org:8448/.well-known/matrix/client" },
        .{ .server = "192.0.2.10:8448", .expected = "https://192.0.2.10:8448/.well-known/matrix/client" },
        .{ .server = "[::1]:8448", .expected = "https://[::1]:8448/.well-known/matrix/client" },
    };
    for (cases) |c| {
        const server = try matrix.ServerName.parse(c.server);
        const url = try discovery.wellKnownUrl(allocator, server);
        defer allocator.free(url);
        try std.testing.expectEqualStrings(c.expected, url);
    }

    const user = try matrix.UserId.parse("@alice:example.org");
    const from_user = try discovery.wellKnownUrl(allocator, user.server);
    defer allocator.free(from_user);
    try std.testing.expectEqualStrings("https://example.org/.well-known/matrix/client", from_user);

    const port_zero = try matrix.ServerName.parse("example.org:0");
    try std.testing.expectError(error.InvalidServerName, discovery.wellKnownUrl(allocator, port_zero));

    const forged: matrix.ServerName = .{ .bytes = "evil.org/path#frag", .host = "evil.org", .port = null };
    try std.testing.expectError(error.InvalidServerName, discovery.wellKnownUrl(allocator, forged));
}

test "parseWellKnownResponse distinguishes IGNORE, FAIL_PROMPT, FAIL_ERROR and valid HTTPS base_url" {
    const allocator = std.testing.allocator;

    // 404 -> IGNORE regardless of body content or size
    {
        var outcome = try discovery.parseWellKnownResponse(allocator, 404, "not json at all", 4);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome.ignore, outcome);
    }

    // Non-200 (other than 404) -> FAIL_PROMPT with status preserved
    for ([_]u16{ 204, 302, 400, 403, 500, 502 }) |status| {
        var outcome = try discovery.parseWellKnownResponse(allocator, status, "{\"m.homeserver\":{\"base_url\":\"https://example.org\"}}", discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_prompt = .{ .http_status = status } }, outcome);
    }

    // Empty body on 200 -> FAIL_PROMPT
    {
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, "", discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_prompt = .empty_body }, outcome);
    }

    // Oversized body on 200 -> FAIL_PROMPT
    {
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, "{\"m.homeserver\":{\"base_url\":\"https://example.org\"}}", 16);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_prompt = .response_too_large }, outcome);
    }

    // Invalid JSON, duplicate keys, deep nesting, non-object root -> FAIL_PROMPT
    const deep = @as([140]u8, @splat('[')) ++ @as([140]u8, @splat(']'));
    for ([_][]const u8{
        "{",
        "   ",
        "[]",
        "null",
        "\"https://example.org\"",
        "{\"m.homeserver\":{\"base_url\":\"https://a.example\",\"base_url\":\"https://b.example\"}}",
        "{\"m.homeserver\":{\"base_url\":\"https://a.example\"}} trailing",
        &deep,
        "{\"m.homeserver\":{\"base_url\":\"https://example.org\"},\"extra\":" ++ deep ++ "}",
    }) |body| {
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, body, discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_prompt = .invalid_json }, outcome);
    }

    // Missing or non-object m.homeserver -> FAIL_PROMPT
    for ([_][]const u8{
        "{}",
        "{\"m.identity_server\":{\"base_url\":\"https://id.example.org\"}}",
        "{\"m.homeserver\":null}",
        "{\"m.homeserver\":\"https://example.org\"}",
        "{\"m.homeserver\":[]}",
    }) |body| {
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, body, discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_prompt = .missing_homeserver }, outcome);
    }

    // Missing, null, non-string or empty base_url -> FAIL_PROMPT
    for ([_][]const u8{
        "{\"m.homeserver\":{}}",
        "{\"m.homeserver\":{\"base_url\":null}}",
        "{\"m.homeserver\":{\"base_url\":123}}",
        "{\"m.homeserver\":{\"base_url\":[104,116,116,112]}}",
        "{\"m.homeserver\":{\"base_url\":true}}",
        "{\"m.homeserver\":{\"base_url\":\"\"}}",
    }) |body| {
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, body, discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_prompt = .missing_base_url }, outcome);
    }

    // Malformed / disallowed base_url -> FAIL_ERROR (invalid_base_url)
    for ([_][]const u8{
        "{\"m.homeserver\":{\"base_url\":\"not-a-url\"}}",
        "{\"m.homeserver\":{\"base_url\":\"   \"}}",
        "{\"m.homeserver\":{\"base_url\":\"ws://matrix.example.org\"}}",
        "{\"m.homeserver\":{\"base_url\":\"https://user:pass@matrix.example.org\"}}",
        "{\"m.homeserver\":{\"base_url\":\"https://matrix.example.org?x=1\"}}",
        "{\"m.homeserver\":{\"base_url\":\"https://matrix.example.org#frag\"}}",
        "{\"m.homeserver\":{\"base_url\":\"https://matrix.example.org/a/../b\"}}",
        "{\"m.homeserver\":{\"base_url\":\"https://matrix.example.org:0\"}}",
    }) |body| {
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, body, discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_error = .invalid_base_url }, outcome);
    }

    // Plaintext HTTP base_url in well-known (even loopback) -> FAIL_ERROR (insecure_base_url)
    for ([_][]const u8{
        "{\"m.homeserver\":{\"base_url\":\"http://matrix.example.org\"}}",
        "{\"m.homeserver\":{\"base_url\":\"http://127.0.0.1:8008\"}}",
        "{\"m.homeserver\":{\"base_url\":\"HTTP://localhost:8008\"}}",
    }) |body| {
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, body, discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.WellKnownOutcome{ .fail_error = .insecure_base_url }, outcome);
    }

    // Valid fixture normalizes scheme/host, strips trailing slash, preserves path case and ignores unknown keys
    {
        var input = @embedFile("fixtures/well_known.json").*;
        var outcome = try discovery.parseWellKnownResponse(allocator, 200, &input, discovery.default_max_well_known_bytes);
        defer outcome.deinit(allocator);
        @memset(&input, 0);
        try std.testing.expectEqualStrings("https://matrix.example.org:8448/Synapse/Main", outcome.homeserver_url);
    }
}

test "validateBaseUrl and versionsUrl enforce scheme policy and preserve base path" {
    const allocator = std.testing.allocator;

    const valid_https = [_]struct { input: []const u8, normalized: []const u8, versions: []const u8 }{
        .{
            .input = "https://matrix.example.org",
            .normalized = "https://matrix.example.org",
            .versions = "https://matrix.example.org/_matrix/client/versions",
        },
        .{
            .input = "https://matrix.example.org/",
            .normalized = "https://matrix.example.org",
            .versions = "https://matrix.example.org/_matrix/client/versions",
        },
        .{
            .input = "HTTPS://Matrix.Example.Org:8448/Sub/Path/",
            .normalized = "https://matrix.example.org:8448/Sub/Path",
            .versions = "https://matrix.example.org:8448/Sub/Path/_matrix/client/versions",
        },
        .{
            .input = "https://192.0.2.10/prefix",
            .normalized = "https://192.0.2.10/prefix",
            .versions = "https://192.0.2.10/prefix/_matrix/client/versions",
        },
        .{
            .input = "https://example.org/my%20matrix/",
            .normalized = "https://example.org/my%20matrix",
            .versions = "https://example.org/my%20matrix/_matrix/client/versions",
        },
    };
    for (valid_https) |c| {
        const norm = try discovery.validateBaseUrl(allocator, c.input, .https_only);
        defer allocator.free(norm);
        try std.testing.expectEqualStrings(c.normalized, norm);

        const ver = try discovery.versionsUrl(allocator, c.input, .https_only);
        defer allocator.free(ver);
        try std.testing.expectEqualStrings(c.versions, ver);
    }

    // Loopback HTTP is rejected by default (.https_only) and allowed only with .allow_loopback_http
    for ([_][]const u8{
        "http://127.0.0.1:8008",
        "http://127.0.0.1:8008/",
        "http://127.0.0.2:8008/local/synapse/",
        "HTTP://LOCALHOST:8008/matrix",
    }) |url| {
        try std.testing.expectError(error.InsecureBaseUrl, discovery.validateBaseUrl(allocator, url, .https_only));
        const norm = try discovery.validateBaseUrl(allocator, url, .allow_loopback_http);
        defer allocator.free(norm);
        try std.testing.expect(std.mem.startsWith(u8, norm, "http://"));
    }

    // Non-loopback HTTP is rejected even with .allow_loopback_http
    for ([_][]const u8{
        "http://matrix.example.org",
        "http://127.0.0.1.example.org:8008",
        "http://localhost.example.org:8008",
        "http://0.0.0.0:8008",
        "http://192.168.1.10:8008",
        "http://10.0.0.1:8008",
    }) |url| {
        try std.testing.expectError(error.InsecureBaseUrl, discovery.validateBaseUrl(allocator, url, .allow_loopback_http));
    }

    // Malformed / unsafe URLs are rejected under both policies
    const oversized = "https://example.org/" ++ @as([discovery.max_base_url_bytes]u8, @splat('a'));
    for ([_][]const u8{
        "",
        "matrix.example.org",
        "https://",
        "https://:8448",
        "https://example.org:0",
        "https://alice:pw@example.org",
        "https://example.org?foo=bar",
        "https://example.org?",
        "https://example.org#frag",
        "https://example.org#",
        "https://example.org/a/../b",
        "https://example.org/.",
        "https://example.org/%2e%2e/b",
        "https://example.org/foo%2fbar",
        "https://example.org/foo%00bar",
        "https://example.org/foo%ZZ",
        "https://example.org/a//b",
        "https://example.org\\@evil.org",
        "https://example.org/path\r\nX: 1",
        "https://%65xample.org",
        "https://256.1.1.1",
        "https://0177.0.0.1",
        "http://127.1:8008",
        "ftp://example.org",
        "ws://127.0.0.1:8008",
        oversized,
    }) |bad| {
        try std.testing.expectError(error.InvalidBaseUrl, discovery.validateBaseUrl(allocator, bad, .allow_loopback_http));
    }
}

test "parseVersions decodes owned versions and unstable_features and rejects malformed payloads" {
    const allocator = std.testing.allocator;

    {
        var input = @embedFile("fixtures/versions.json").*;
        var versions = try discovery.parseVersions(allocator, &input, discovery.default_max_versions_bytes);
        defer versions.deinit(allocator);
        @memset(&input, 0);

        try std.testing.expectEqual(@as(usize, 3), versions.versions.len);
        try std.testing.expect(versions.supportsVersion("r0.6.1"));
        try std.testing.expect(versions.supportsVersion("v1.19"));
        try std.testing.expect(!versions.supportsVersion("v1.99"));
        try std.testing.expectEqual(@as(usize, 2), versions.unstable_features.len);
        try std.testing.expect(versions.supportsUnstableFeature("org.matrix.e2e_cross_signing"));
        try std.testing.expect(!versions.supportsUnstableFeature("org.matrix.msc9999.disabled"));
        try std.testing.expect(!versions.supportsUnstableFeature("org.matrix.missing"));
    }

    // Minimal valid payload without unstable_features
    {
        var versions = try discovery.parseVersions(allocator, "{\"versions\":[\"v1.19\"]}", discovery.default_max_versions_bytes);
        defer versions.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), versions.versions.len);
        try std.testing.expectEqual(@as(usize, 0), versions.unstable_features.len);
    }

    // Oversized payload
    try std.testing.expectError(
        error.ResponseTooLarge,
        discovery.parseVersions(allocator, "{\"versions\":[\"v1.19\"]}", 8),
    );

    // Invalid payloads
    for ([_][]const u8{
        "",
        "{",
        "[]",
        "{}",
        "{\"versions\":[]}",
        "{\"versions\":\"v1.19\"}",
        "{\"versions\":[1]}",
        "{\"versions\":[\"\"]}",
        "{\"versions\":[\"v1.19\\u0000\"]}",
        "{\"versions\":[\"v1.19\"],\"versions\":[\"v1.18\"]}",
        "{\"versions\":[\"v1.19\"],\"unstable_features\":null}",
        "{\"versions\":[\"v1.19\"],\"unstable_features\":[]}",
        "{\"versions\":[\"v1.19\"],\"unstable_features\":{\"\":true}}",
        "{\"versions\":[\"v1.19\"],\"unstable_features\":{\"org.matrix\\u0000\":true}}",
        "{\"versions\":[\"v1.19\"],\"unstable_features\":{\"org.matrix.x\":\"yes\"}}",
    }) |bad| {
        try std.testing.expectError(error.InvalidVersions, discovery.parseVersions(allocator, bad, discovery.default_max_versions_bytes));
    }
}

test "validateHomeserver verifies /_matrix/client/versions on loopback preserving base path" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const versions_fixture = @embedFile("fixtures/versions.json");

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
            if (std.mem.eql(u8, target, "/_matrix/client/versions") or
                std.mem.eql(u8, target, "/Synapse/Local/_matrix/client/versions"))
            {
                try w.print(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                    .{ versions_fixture.len, versions_fixture },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/missing/_matrix/client/versions")) {
                try w.writeAll("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/redirect/_matrix/client/versions")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /_matrix/client/versions\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/bad-json/_matrix/client/versions")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"versions\":[]}");
                return true;
            }
            if (std.mem.eql(u8, target, "/truncated/_matrix/client/versions")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 80\r\n\r\n{\"versions\":[\"v1");
                return false;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var state: ServerState = .{ .handler = handler };
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var server_task = try io.concurrent(serveLoop, .{ &server, io, &state });
    defer server_task.cancel(io);

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    const port = server.socket.address.getPort();
    var url_buf: [128]u8 = undefined;

    // Default .https_only rejects loopback HTTP before connecting
    {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{port});
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .insecure_base_url }, outcome);
        try std.testing.expectEqual(@as(usize, 0), state.accepted.load(.acquire));
    }

    // Non-loopback HTTP and invalid URLs are rejected before connecting even with .allow_loopback_http
    {
        var outcome = try discovery.validateHomeserver(&client, allocator, "http://matrix.example.org", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .insecure_base_url }, outcome);
        try std.testing.expectEqual(@as(usize, 0), state.accepted.load(.acquire));
    }
    {
        var outcome = try discovery.validateHomeserver(&client, allocator, "https://user:pass@127.0.0.1", .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .invalid_base_url }, outcome);
        try std.testing.expectEqual(@as(usize, 0), state.accepted.load(.acquire));
    }

    // Explicit .allow_loopback_http validates base path preserving case and outliving HttpClient
    {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/Synapse/Local/", .{port});
        var outcome = blk: {
            var transient = matrix.HttpClient.init(allocator, io);
            defer transient.deinit();
            break :blk try discovery.validateHomeserver(&transient, allocator, url, .{
                .scheme_policy = .allow_loopback_http,
            });
        };
        defer outcome.deinit(allocator);
        @memset(&url_buf, 0);

        try std.testing.expect(outcome == .valid);
        const hs = outcome.valid;
        var expected_buf: [128]u8 = undefined;
        const expected = try std.fmt.bufPrint(&expected_buf, "http://127.0.0.1:{d}/Synapse/Local", .{port});
        try std.testing.expectEqualStrings(expected, hs.base_url);
        try std.testing.expect(hs.versions.supportsVersion("v1.19"));
        try std.testing.expect(hs.versions.supportsUnstableFeature("org.matrix.e2e_cross_signing"));
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/versions", state.lastTarget());
    }

    // Explicit .allow_loopback_http validates root (with and without trailing slash) without double slashes
    for ([_][]const u8{ "", "/" }) |suffix| {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}{s}", .{ port, suffix });
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .valid);
        var expected_buf: [128]u8 = undefined;
        const expected = try std.fmt.bufPrint(&expected_buf, "http://127.0.0.1:{d}", .{port});
        try std.testing.expectEqualStrings(expected, outcome.valid.base_url);
        try std.testing.expectEqualStrings("/_matrix/client/versions", state.lastTarget());
    }

    // Truncated body reports transport truncated_response
    {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/truncated", .{port});
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .{ .transport = .truncated_response } }, outcome);
    }

    // Non-200 status (including 302 redirect) fails validation preserving HTTP status
    {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/missing", .{port});
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .{ .http_status = 404 } }, outcome);
    }
    {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/redirect", .{port});
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .{ .http_status = 302 } }, outcome);
    }

    // Invalid versions schema fails with .invalid_versions
    {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/bad-json", .{port});
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .invalid_versions }, outcome);
    }

    // Bounded max_versions_bytes rejects oversized responses
    {
        const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{port});
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
            .max_versions_bytes = 16,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .response_too_large }, outcome);
    }
}

test "validateHomeserver respects timeout and propagates external cancellation" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(server_io: std.Io, _: []const u8, _: *std.Io.Writer, state: *ServerState) !bool {
            state.stall_entered.set(server_io);
            state.release_stall.wait(server_io) catch {};
            state.stall_exited.set(server_io);
            return false;
        }
    }.handle;

    var state: ServerState = .{ .handler = handler };
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var server_task = try io.concurrent(serveLoop, .{ &server, io, &state });
    defer {
        state.release_stall.set(io);
        server_task.cancel(io);
    }

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{server.socket.address.getPort()});

    // Deadline expiry returns .failed = .{ .transport = .timeout }
    {
        var outcome = try discovery.validateHomeserver(&client, allocator, url, .{
            .scheme_policy = .allow_loopback_http,
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.ValidationOutcome{ .failed = .{ .transport = .timeout } }, outcome);
    }

    // Wait for first stall handler to exit cleanly before resetting events for cancellation test
    state.release_stall.set(io);
    try state.stall_exited.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    state.stall_entered.reset();
    state.release_stall.reset();
    state.stall_exited.reset();

    const Runner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, base: []const u8) discovery.ValidateError!discovery.ValidationOutcome {
            return discovery.validateHomeserver(c, alloc, base, .{
                .scheme_policy = .allow_loopback_http,
                .timeout = .none,
            });
        }
    };

    var future = try io.concurrent(Runner.run, .{ &client, allocator, url });
    try state.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    const result = future.cancel(io);
    if (result) |outcome| {
        var owned = outcome;
        owned.deinit(allocator);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.Canceled, err);
    }
}

test "discover requires HTTPS for well-known and never silently falls back to plaintext HTTP" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const ProbeState = struct {
        saw_tls_client_hello: std.atomic.Value(bool) = .init(false),
        saw_plaintext_http: std.atomic.Value(bool) = .init(false),
    };
    const serveProbe = struct {
        fn run(server: *std.Io.net.Server, server_io: std.Io, probe: *ProbeState) void {
            const stream = server.accept(server_io) catch return;
            defer stream.close(server_io);
            var read_buf: [64]u8 = undefined;
            var reader = stream.reader(server_io, &read_buf);
            var first: [3]u8 = undefined;
            reader.interface.readSliceAll(&first) catch return;
            if (first[0] == 0x16 and first[1] == 0x03) {
                probe.saw_tls_client_hello.store(true, .release);
            } else if (std.mem.eql(u8, &first, "GET")) {
                probe.saw_plaintext_http.store(true, .release);
            }
            // Reply with plaintext HTTP 200 JSON; an HTTPS client must reject this, never parse it.
            var write_buf: [256]u8 = undefined;
            var writer = stream.writer(server_io, &write_buf);
            writer.interface.writeAll(
                "HTTP/1.1 200 OK\r\nContent-Length: 48\r\n\r\n{\"m.homeserver\":{\"base_url\":\"https://x.example\"}}",
            ) catch return;
            writer.interface.flush() catch {};
        }
    }.run;

    var probe: ProbeState = .{};
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var server_task = try io.concurrent(serveProbe, .{ &server, io, &probe });
    defer server_task.cancel(io);

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var name_buf: [64]u8 = undefined;
    const server_name_str = try std.fmt.bufPrint(&name_buf, "127.0.0.1:{d}", .{server.socket.address.getPort()});
    const server_name = try matrix.ServerName.parse(server_name_str);

    var outcome = try discovery.discover(&client, allocator, server_name, .{
        .timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } },
    });
    defer outcome.deinit(allocator);

    try std.testing.expect(probe.saw_tls_client_hello.load(.acquire));
    try std.testing.expect(!probe.saw_plaintext_http.load(.acquire));
    switch (outcome) {
        .fail_prompt => |reason| switch (reason) {
            .transport => {},
            else => return error.TestUnexpectedResult,
        },
        else => return error.TestUnexpectedResult,
    }

    // IPv6 literal ServerName fails cleanly as unsupported_host without panicking or falling back
    {
        const ipv6 = try matrix.ServerName.parse("[::1]:8448");
        var v6_outcome = try discovery.discover(&client, allocator, ipv6, .{});
        defer v6_outcome.deinit(allocator);
        try std.testing.expectEqual(discovery.Outcome{ .fail_prompt = .{ .transport = .unsupported_host } }, v6_outcome);
    }

    // Forged ServerName fails before touching the network
    {
        const forged: matrix.ServerName = .{ .bytes = "bad/host", .host = "bad", .port = null };
        try std.testing.expectError(error.InvalidServerName, discovery.discover(&client, allocator, forged, .{}));
    }
}

test "discovery cleans up after every allocation failure" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const well_known_fixture = @embedFile("fixtures/well_known.json");
    const versions_fixture = @embedFile("fixtures/versions.json");

    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(failing: std.mem.Allocator) !void {
            var wk = try discovery.parseWellKnownResponse(failing, 200, well_known_fixture, discovery.default_max_well_known_bytes);
            defer wk.deinit(failing);
            var ver = try discovery.parseVersions(failing, versions_fixture, discovery.default_max_versions_bytes);
            defer ver.deinit(failing);
            const url = try discovery.versionsUrl(failing, "HTTPS://Matrix.Example.Org:8448/Sub/", .https_only);
            failing.free(url);
        }
    }.run, .{});

    const handler = struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
            try w.print(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                .{ versions_fixture.len, versions_fixture },
            );
            return true;
        }
    }.handle;

    var state: ServerState = .{ .handler = handler };
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var server_task = try io.concurrent(serveLoop, .{ &server, io, &state });
    defer server_task.cancel(io);

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}/oom", .{server.socket.address.getPort()});

    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(failing: std.mem.Allocator, c: *matrix.HttpClient, target_url: []const u8) !void {
            var outcome = try discovery.validateHomeserver(c, failing, target_url, .{
                .scheme_policy = .allow_loopback_http,
            });
            defer outcome.deinit(failing);
            try std.testing.expect(outcome == .valid);
        }
    }.run, .{ &client, url });
}

test "discovery skips large unknown arrays within a small allocation budget" {
    const extra: [8192]u8 = @bitCast(@as([4096][2]u8, @splat("0,".*)));
    var storage: [16384]u8 = undefined;
    var buffer = std.heap.FixedBufferAllocator.init(&storage);
    const allocator = buffer.allocator();
    const versions = "{\"versions\":[\"v1.19\"],\"extra\":[" ++ extra ++ "0]}";
    var result = try discovery.parseVersions(allocator, versions, versions.len);
    defer result.deinit(allocator);
    try std.testing.expect(result.supportsVersion("v1.19"));
    const well_known = "{\"m.homeserver\":{\"base_url\":\"https://example.org\"},\"extra\":[" ++ extra ++ "0]}";
    var outcome = try discovery.parseWellKnownResponse(allocator, 200, well_known, well_known.len);
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings("https://example.org", outcome.homeserver_url);
}

test "typed discovery rejects ambiguous extension keys and non-string JSON" {
    for ([_][]const u8{
        \\{"versions":["v1"],"extra":{"a":1,"\u0061":2}}
        ,
        \\{"versions":["v1"],"extra":1,"extra":2}
        ,
        \\{"versions":[[118,49]]}
        ,
        \\{"versions":["v1"],"unstable_features":{"x":false,"x":true}}
        ,
    }) |body| try std.testing.expectError(error.InvalidVersions, discovery.parseVersions(std.testing.allocator, body, body.len));
}
