const std = @import("std");
const matrix = @import("matrix");

const TestServer = @import("support/TestServer.zig");
const TlsProbe = @import("support/TlsProbe.zig");

test "GET against explicit URL returns status, headers and owned body" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/_matrix/client/versions?probe=1")) {
                const body = "{\"versions\":[\"v1.19\"]}";
                try w.print(
                    "HTTP/1.1 200 OK\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Content-Length: {d}\r\n" ++
                        "\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/hints")) {
                try w.writeAll("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return true;
            }
            if (std.mem.eql(u8, target, "/empty")) {
                try w.writeAll("HTTP/1.1 204 No Content\r\n\r\n");
                return true;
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
    const url = try server.url(&url_buf, "/_matrix/client/versions?probe=1");
    var response = try client.get(allocator, url, .{});
    defer response.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("{\"versions\":[\"v1.19\"]}", response.body);
    try std.testing.expectEqualStrings("application/json", response.content_type.?);
    try std.testing.expectEqualStrings("/_matrix/client/versions?probe=1", server.lastTarget());

    const empty_url = try server.url(&url_buf, "/empty");
    var empty_resp = try client.get(allocator, empty_url, .{});
    defer empty_resp.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 204), empty_resp.status);
    try std.testing.expectEqualStrings("", empty_resp.body);

    const hints_url = try server.url(&url_buf, "/hints");
    var final = try client.get(allocator, hints_url, .{});
    defer final.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), final.status);
    try std.testing.expectEqualStrings("ok", final.body);
}

test "HttpClient reuses pooled keep-alive connection across sequential GET requests" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            try w.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ target.len, target });
            return true;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    for ([_][]const u8{ "/one", "/two", "/three" }) |path| {
        const url = try server.url(&url_buf, path);
        var resp = try client.get(allocator, url, .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings(path, resp.body);
    }

    try std.testing.expectEqual(@as(usize, 1), server.accepted.load(.acquire));
    try std.testing.expectEqual(@as(usize, 3), server.requests.load(.acquire));
}

test "bounded response enforces limits on fixed and chunked transfer encodings" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/fixed-exact")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
                return true;
            }
            if (std.mem.eql(u8, target, "/fixed-big")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello!");
                return true;
            }
            if (std.mem.eql(u8, target, "/chunked-exact")) {
                try w.writeAll(
                    "HTTP/1.1 200 OK\r\n" ++
                        "Transfer-Encoding: chunked\r\n" ++
                        "\r\n" ++
                        "2\r\nhe\r\n" ++
                        "3\r\nllo\r\n" ++
                        "0\r\n\r\n",
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/chunked-big")) {
                try w.writeAll(
                    "HTTP/1.1 200 OK\r\n" ++
                        "Transfer-Encoding: chunked\r\n" ++
                        "\r\n" ++
                        "3\r\nabc\r\n" ++
                        "3\r\ndef\r\n" ++
                        "0\r\n\r\n",
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/zero")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/eof-exact")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello");
                return false;
            }
            if (std.mem.eql(u8, target, "/eof-big")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello!");
                return false;
            }
            if (std.mem.eql(u8, target, "/gzip-64")) {
                // RFC 1952 gzip of 64 'a' bytes (24 bytes on wire, 64 bytes decompressed).
                const compressed = [_]u8{
                    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x02, 0xff, 0x4b, 0x4c, 0xa4, 0x0c, 0x00, 0x00,
                    0x55, 0x65, 0xb4, 0x89, 0x40, 0x00, 0x00, 0x00,
                };
                try w.print(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n",
                    .{compressed.len},
                );
                try w.writeAll(&compressed);
                return true;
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

    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/fixed-exact"), .{ .max_body_bytes = 5 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("hello", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try server.url(&url_buf, "/fixed-big"), .{ .max_body_bytes = 5 }),
    );
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/chunked-exact"), .{ .max_body_bytes = 5 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("hello", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try server.url(&url_buf, "/chunked-big"), .{ .max_body_bytes = 5 }),
    );
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/zero"), .{ .max_body_bytes = 0 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try server.url(&url_buf, "/chunked-exact"), .{ .max_body_bytes = 0 }),
    );
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/eof-exact"), .{ .max_body_bytes = 5 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("hello", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try server.url(&url_buf, "/eof-big"), .{ .max_body_bytes = 5 }),
    );
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/gzip-64"), .{ .max_body_bytes = 64 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings(&@as([64]u8, @splat('a')), resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try server.url(&url_buf, "/gzip-64"), .{ .max_body_bytes = 32 }),
    );
}

test "non-2xx responses preserve status, headers and body for MatrixError decoding" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/whoami")) {
                const body = "{\"errcode\":\"M_MISSING_TOKEN\",\"error\":\"Missing access token\"}";
                try w.print(
                    "HTTP/1.1 401 Unauthorized\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/limited")) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":1200}";
                try w.print(
                    "HTTP/1.1 429 Too Many Requests\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Retry-After: 5\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/gateway")) {
                const body = "<html>bad gateway</html>";
                try w.print(
                    "HTTP/1.1 502 Bad Gateway\r\n" ++
                        "Content-Type: text/html\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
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

    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/whoami"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 401), resp.status);
        const doc = try matrix.parseJson(allocator, resp.body);
        defer doc.deinit();
        const failure = try matrix.MatrixError.fromValue(resp.status, doc.value);
        try std.testing.expectEqual(@as(u16, 401), failure.status);
        try std.testing.expectEqualStrings("M_MISSING_TOKEN", failure.errcode);
        try std.testing.expectEqualStrings("Missing access token", failure.message);
    }

    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/limited"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 429), resp.status);
        try std.testing.expectEqualStrings("5", resp.retry_after.?);
        const doc = try matrix.parseJson(allocator, resp.body);
        defer doc.deinit();
        const failure = try matrix.MatrixError.fromValue(resp.status, doc.value);
        try std.testing.expectEqual(@as(u64, 1200), failure.retry_after_ms.?);
    }

    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/gateway"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 502), resp.status);
        try std.testing.expectEqualStrings("<html>bad gateway</html>", resp.body);
    }
}

test "redirect handling is fail-closed by default and validates hops when enabled" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/hop1")) {
                try w.writeAll(
                    "HTTP/1.1 302 Found\r\n" ++
                        "Location: /hop2\r\n" ++
                        "Content-Length: 5\r\n\r\nmoved",
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/hop2")) {
                try w.writeAll(
                    "HTTP/1.1 307 Temporary Redirect\r\n" ++
                        "Location: /final\r\n" ++
                        "Content-Length: 0\r\n\r\n",
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/final")) {
                _ = state.target_hits.fetchAdd(1, .acq_rel);
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return true;
            }
            if (std.mem.eql(u8, target, "/missing-location")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/bad-scheme")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: ws://127.0.0.1/x\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/userinfo")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: http://user:pass@127.0.0.1/x\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/big-redirect")) {
                // Claims a huge body that is never sent; client must close instead of draining it.
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 100000000\r\n\r\n");
                try w.flush();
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

    // Default policy (.none): returns 302 directly without following.
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/hop1"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 302), resp.status);
        try std.testing.expectEqualStrings("moved", resp.body);
        try std.testing.expectEqualStrings("/hop2", resp.location.?);
        try std.testing.expectEqual(@as(usize, 0), server.target_hits.load(.acquire));
    }

    // Opt-in follow with enough hops reaches /final.
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/hop1"), .{ .redirects = .{ .follow = 2 } });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("ok", resp.body);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }

    // Hop limit exceeded.
    try std.testing.expectError(
        error.TooManyRedirects,
        client.get(allocator, try server.url(&url_buf, "/hop1"), .{ .redirects = .{ .follow = 1 } }),
    );

    // Invalid redirect targets.
    try std.testing.expectError(
        error.InvalidRedirect,
        client.get(allocator, try server.url(&url_buf, "/missing-location"), .{ .redirects = .{ .follow = 2 } }),
    );
    try std.testing.expectError(
        error.InvalidRedirect,
        client.get(allocator, try server.url(&url_buf, "/bad-scheme"), .{ .redirects = .{ .follow = 2 } }),
    );
    try std.testing.expectError(
        error.InvalidRedirect,
        client.get(allocator, try server.url(&url_buf, "/userinfo"), .{ .redirects = .{ .follow = 2 } }),
    );

    // Redirect with huge declared body does not stall draining before following.
    {
        var resp = try client.get(allocator, try server.url(&url_buf, "/big-redirect"), .{
            .redirects = .{ .follow = 1 },
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } },
        });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("ok", resp.body);
    }
}

test "deadline aborts stalled headers and stalled bodies and client remains reusable" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/stall-head")) {
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-body")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello");
                try w.flush();
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-chunked")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
                try w.flush();
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/ok")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready");
                return true;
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
    const short_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };

    // Already expired deadline returns Timeout immediately.
    try std.testing.expectError(
        error.Timeout,
        client.get(allocator, try server.url(&url_buf, "/ok"), .{
            .timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } },
        }),
    );

    // Stalled before headers, stalled mid-fixed-body, and stalled mid-chunked-body all time out.
    for ([_][]const u8{ "/stall-head", "/stall-body", "/stall-chunked" }) |path| {
        const start = std.Io.Clock.awake.now(io);
        try std.testing.expectError(
            error.Timeout,
            client.get(allocator, try server.url(&url_buf, path), .{ .timeout = short_timeout }),
        );
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        try std.testing.expect(elapsed_ms < 2000);
        // Wait for the server handler to exit cleanly before resetting events for the next case.
        try server.releaseStall();
    }

    // The same HttpClient stays usable after timeouts.
    var resp = try client.get(allocator, try server.url(&url_buf, "/ok"), .{
        .timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } },
    });
    defer resp.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), resp.status);
    try std.testing.expectEqualStrings("ready", resp.body);
}

test "truncated Content-Length body fails instead of returning partial bytes" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
            return false;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "/truncated");
    try std.testing.expectError(error.TruncatedResponse, client.get(allocator, url, .{}));
}

test "invalid and non-HTTP URLs are rejected before connecting" {
    var client = matrix.HttpClient.init(std.testing.allocator, std.testing.io);
    defer client.deinit();

    for ([_][]const u8{ "", "not-a-url", "http:///missing-host", "http://user:pass@127.0.0.1/" }) |url| {
        try std.testing.expectError(error.InvalidUrl, client.get(std.testing.allocator, url, .{}));
    }
    for ([_][]const u8{ "ws://127.0.0.1/", "wss://example.org/", "ftp://example.org/file", "file:///etc/passwd" }) |url| {
        try std.testing.expectError(error.UnsupportedScheme, client.get(std.testing.allocator, url, .{}));
    }
}

test "external cancellation interrupts a stalled request cleanly" {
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
    const url = try server.url(&url_buf, "/stall");

    const Runner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, target_url: []const u8) matrix.HttpClient.Error!matrix.HttpClient.Response {
            return c.get(alloc, target_url, .{ .timeout = .none });
        }
    };

    var future = try io.concurrent(Runner.run, .{ &client, allocator, url });
    try server.expectCanceledAfterStall(&future, allocator);
}

test "Response owns its buffers independently of URL and HttpClient lifetime" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            try w.writeAll(
                "HTTP/1.1 302 Found\r\n" ++
                    "Content-Type: text/plain\r\n" ++
                    "Location: /other\r\n" ++
                    "Retry-After: 7\r\n" ++
                    "Content-Length: 4\r\n\r\ndata",
            );
            return true;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "/owned");

    var resp = blk: {
        var client = matrix.HttpClient.init(allocator, io);
        defer client.deinit();
        break :blk try client.get(allocator, url, .{});
    };
    defer resp.deinit(allocator);

    @memset(&url_buf, 0);
    try std.testing.expectEqual(@as(u16, 302), resp.status);
    try std.testing.expectEqualStrings("data", resp.body);
    try std.testing.expectEqualStrings("text/plain", resp.content_type.?);
    try std.testing.expectEqualStrings("/other", resp.location.?);
    try std.testing.expectEqualStrings("7", resp.retry_after.?);
}

test "HttpClient cleans up response allocations after every allocation failure" {
    const io = std.testing.io;
    const handler = struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            try w.writeAll(
                "HTTP/1.1 429 Too Many Requests\r\n" ++
                    "Content-Type: application/json\r\n" ++
                    "Location: /retry\r\n" ++
                    "Retry-After: 3\r\n" ++
                    "Content-Length: 2\r\n\r\n{}",
            );
            return true;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(std.testing.allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "/oom");

    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(failing: std.mem.Allocator, c: *matrix.HttpClient, target_url: []const u8) !void {
            var resp = try c.get(failing, target_url, .{});
            defer resp.deinit(failing);
        }
    }.run, .{ &client, url });
}

test "redirect into stalled target enforces the single overall deadline" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/to-stall")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /stalled\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/stalled")) {
                state.stall();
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
    const url = try server.url(&url_buf, "/to-stall");
    try std.testing.expectError(
        error.Timeout,
        client.get(allocator, url, .{
            .redirects = .{ .follow = 2 },
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } },
        }),
    );
}

test "POST sends borrowed bytes, JSON content type and custom headers with connection reuse" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/_matrix/client/v3/login")) {
                if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
                const resp_body = "{\"user_id\":\"@synthetic:example.test\"}";
                try w.print(
                    "HTTP/1.1 200 OK\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ resp_body.len, resp_body },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/empty-post")) {
                if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
                try w.writeAll("HTTP/1.1 204 No Content\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/large-post")) {
                if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return true;
            }
            if (std.mem.eql(u8, target, "/custom-ct")) {
                if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                return true;
            }
            if (std.mem.eql(u8, target, "/_matrix/client/v3/account/whoami")) {
                if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
                const resp_body = "{\"user_id\":\"@synthetic:example.test\"}";
                try w.print(
                    "HTTP/1.1 200 OK\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ resp_body.len, resp_body },
                );
                return true;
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

    // JSON POST with custom headers and explicit Authorization on loopback (opt-in).
    {
        var req_body = "{\"type\":\"m.login.dummy\",\"session\":\"synthetic_session\"}".*;
        var auth_value = "Bearer synthetic_token_001".*;
        const headers = [_]matrix.HttpClient.Header{
            .{ .name = "Authorization", .value = &auth_value },
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "User-Agent", .value = "MatrixSdkTest/0.1" },
            .{ .name = "X-Trace-Id", .value = "trace-42" },
        };
        const url = try server.url(&url_buf, "/_matrix/client/v3/login");
        var resp = try client.post(allocator, url, &req_body, .{
            .content_type = matrix.HttpClient.json_content_type,
            .headers = &headers,
            .credential_policy = .allow_loopback_http,
        });
        defer resp.deinit(allocator);

        // Zero caller-owned request buffers to verify Response does not borrow them.
        @memset(&req_body, 0);
        @memset(&auth_value, 0);

        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("{\"user_id\":\"@synthetic:example.test\"}", resp.body);
        try std.testing.expectEqualStrings("application/json", resp.content_type.?);
        try std.testing.expectEqualStrings("POST", server.lastMethod());
        try std.testing.expect(std.mem.eql(u8, server.lastBody(), "{\"type\":\"m.login.dummy\",\"session\":\"synthetic_session\"}"));
        try std.testing.expectEqualStrings("application/json", server.lastHeader("content-type").?);
        try std.testing.expectEqual(@as(usize, 1), server.countHeader("content-type"));
        try std.testing.expectEqualStrings("54", server.lastHeader("content-length").?);
        try std.testing.expect(std.mem.eql(u8, server.lastHeader("authorization") orelse "", "Bearer synthetic_token_001"));
        try std.testing.expectEqual(@as(usize, 1), server.countHeader("authorization"));
        try std.testing.expectEqualStrings("application/json", server.lastHeader("accept").?);
        try std.testing.expectEqualStrings("MatrixSdkTest/0.1", server.lastHeader("user-agent").?);
        try std.testing.expectEqual(@as(usize, 1), server.countHeader("user-agent"));
        try std.testing.expectEqualStrings("trace-42", server.lastHeader("x-trace-id").?);
    }

    // Authenticated GET reuses the same pooled connection and transmits Authorization and custom User-Agent once.
    {
        const headers = [_]matrix.HttpClient.Header{
            .{ .name = "Authorization", .value = "Bearer synthetic_token_002" },
            .{ .name = "User-Agent", .value = "MatrixSdkTest/0.2" },
        };
        const url = try server.url(&url_buf, "/_matrix/client/v3/account/whoami");
        var resp = try client.get(allocator, url, .{
            .headers = &headers,
            .credential_policy = .allow_loopback_http,
        });
        defer resp.deinit(allocator);

        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("GET", server.lastMethod());
        try std.testing.expect(server.lastBody().len == 0);
        try std.testing.expect(std.mem.eql(u8, server.lastHeader("authorization") orelse "", "Bearer synthetic_token_002"));
        try std.testing.expectEqual(@as(usize, 1), server.countHeader("authorization"));
        try std.testing.expectEqualStrings("MatrixSdkTest/0.2", server.lastHeader("user-agent").?);
        try std.testing.expectEqual(@as(usize, 1), server.countHeader("user-agent"));
    }

    // Empty body POST sends Content-Length: 0 and omits Content-Type when unset.
    {
        const url = try server.url(&url_buf, "/empty-post");
        var resp = try client.post(allocator, url, "", .{});
        defer resp.deinit(allocator);

        try std.testing.expectEqual(@as(u16, 204), resp.status);
        try std.testing.expectEqualStrings("", resp.body);
        try std.testing.expectEqualStrings("0", server.lastHeader("content-length").?);
        try std.testing.expectEqual(@as(?[]const u8, null), server.lastHeader("content-type"));
        try std.testing.expect(server.lastBody().len == 0);
    }

    // Multi-buffer borrowed POST body transmits exact bytes verbatim.
    {
        var large_body: [4096]u8 = undefined;
        for (&large_body, 0..) |*byte, i| {
            byte.* = @intCast('a' + (i % 26));
        }
        const url = try server.url(&url_buf, "/large-post");
        var resp = try client.post(allocator, url, &large_body, .{
            .content_type = "application/octet-stream",
        });
        defer resp.deinit(allocator);

        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("4096", server.lastHeader("content-length").?);
        try std.testing.expect(std.mem.eql(u8, server.lastBody(), &large_body));
    }

    // Content-Type provided in headers works when PostOptions.content_type is null.
    {
        const url = try server.url(&url_buf, "/custom-ct");
        var resp = try client.post(allocator, url, "{}", .{
            .headers = &.{.{ .name = "Content-Type", .value = "application/json; charset=utf-8" }},
        });
        defer resp.deinit(allocator);

        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("application/json; charset=utf-8", server.lastHeader("content-type").?);
        try std.testing.expectEqual(@as(usize, 1), server.countHeader("content-type"));
    }

    // All 5 sequential GET/POST requests reused one keep-alive TCP connection.
    try std.testing.expectEqual(@as(usize, 1), server.accepted.load(.acquire));
    try std.testing.expectEqual(@as(usize, 5), server.requests.load(.acquire));
}

test "POST never retries or follows redirects and preserves non-2xx responses" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            _ = state.target_hits.fetchAdd(1, .acq_rel);
            if (std.mem.eql(u8, target, "/redirect-307")) {
                try w.writeAll(
                    "HTTP/1.1 307 Temporary Redirect\r\n" ++
                        "Location: /other\r\n" ++
                        "Content-Length: 5\r\n\r\nmoved",
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/rate-limited")) {
                const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\",\"retry_after_ms\":0}";
                try w.print(
                    "HTTP/1.1 429 Too Many Requests\r\n" ++
                        "Retry-After: 0\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/unavailable")) {
                try w.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy");
                return true;
            }
            if (std.mem.eql(u8, target, "/unauthorized")) {
                const body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid credentials\"}";
                try w.print(
                    "HTTP/1.1 401 Unauthorized\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Content-Length: {d}\r\n\r\n{s}",
                    .{ body.len, body },
                );
                return true;
            }
            if (std.mem.eql(u8, target, "/drop")) {
                return false;
            }
            if (std.mem.eql(u8, target, "/truncated")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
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

    // 307 redirect is returned directly without following.
    server.target_hits.store(0, .release);
    {
        var resp = try client.post(allocator, try server.url(&url_buf, "/redirect-307"), "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
        });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 307), resp.status);
        try std.testing.expectEqualStrings("/other", resp.location.?);
        try std.testing.expectEqualStrings("moved", resp.body);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }

    // 429 and 503 are never automatically replayed on POST.
    server.target_hits.store(0, .release);
    {
        var resp = try client.post(allocator, try server.url(&url_buf, "/rate-limited"), "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
        });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 429), resp.status);
        try std.testing.expectEqualStrings("0", resp.retry_after.?);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }
    server.target_hits.store(0, .release);
    {
        var resp = try client.post(allocator, try server.url(&url_buf, "/unavailable"), "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
        });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 503), resp.status);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }

    // Non-2xx JSON body stays decodable via MatrixError.
    server.target_hits.store(0, .release);
    {
        var resp = try client.post(allocator, try server.url(&url_buf, "/unauthorized"), "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
        });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 401), resp.status);
        const doc = try matrix.parseJson(allocator, resp.body);
        defer doc.deinit();
        const failure = try matrix.MatrixError.fromValue(resp.status, doc.value);
        try std.testing.expectEqualStrings("M_FORBIDDEN", failure.errcode);
        try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
    }

    // Transport failures on POST are never replayed.
    server.target_hits.store(0, .release);
    try std.testing.expectError(
        error.TruncatedResponse,
        client.post(allocator, try server.url(&url_buf, "/truncated"), "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
        }),
    );
    try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));

    server.target_hits.store(0, .release);
    const drop_result = client.post(allocator, try server.url(&url_buf, "/drop"), "{}", .{
        .content_type = matrix.HttpClient.json_content_type,
    });
    try std.testing.expect(drop_result == error.ConnectionFailed or drop_result == error.TruncatedResponse);
    try std.testing.expectEqual(@as(usize, 1), server.target_hits.load(.acquire));
}

fn expectGetAndPostError(
    client: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    url: []const u8,
    expected: matrix.HttpClient.Error,
    headers: []const matrix.HttpClient.Header,
    credential_policy: matrix.HttpClient.CredentialPolicy,
) !void {
    try std.testing.expectError(expected, client.get(allocator, url, .{
        .headers = headers,
        .credential_policy = credential_policy,
    }));
    try std.testing.expectError(expected, client.post(allocator, url, "{}", .{
        .headers = headers,
        .credential_policy = credential_policy,
    }));
}

test "unsafe headers, overrides, duplicates, redirect forwarding and plaintext credentials are rejected before network" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, _: []const u8, _: *std.Io.Writer, _: *TestServer) !bool {
            return error.UnexpectedRequest;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "/never-reached");

    // Unsafe header names.
    for ([_][]const u8{
        "",
        "X Bad",
        "X\tBad",
        "X:Bad",
        ":method",
        "X-Bad\r\nInject",
        "X-Bad\r",
        "X-Bad\n",
        "X-Bad\x00",
        "X(Bad)",
        "X-B\xc3\xa4d",
    }) |bad_name| {
        try expectGetAndPostError(&client, allocator, url, error.InvalidHeader, &.{
            .{ .name = bad_name, .value = "ok" },
        }, .https_only);
    }

    // Unsafe header values.
    for ([_][]const u8{
        "ok\r\nX-Inject: 1",
        "ok\r",
        "ok\n",
        "ok\x00null",
        "ok\x07bell",
        "ok\x7fdel",
        "caf\xc3\xa9",
        " leading",
        "trailing ",
        "\tleading",
        "trailing\t",
        "Bearer ",
    }) |bad_value| {
        try expectGetAndPostError(&client, allocator, url, error.InvalidHeader, &.{
            .{ .name = "X-Test", .value = bad_value },
        }, .https_only);
    }

    // Empty values on required-value headers.
    for ([_][]const u8{ "Authorization", "Cookie", "Content-Type", "User-Agent" }) |name| {
        try expectGetAndPostError(&client, allocator, url, error.InvalidHeader, &.{
            .{ .name = name, .value = "" },
        }, .allow_loopback_http);
    }

    // Invalid PostOptions.content_type values.
    for ([_][]const u8{
        "",
        "   ",
        "json",
        "/json",
        "application/",
        "application/json\r\nEvil: 1",
        "application/json\x00",
        " application/json",
        "application/json ",
    }) |bad_ct| {
        try std.testing.expectError(error.InvalidHeader, client.post(allocator, url, "{}", .{
            .content_type = bad_ct,
        }));
    }

    // Forbidden framing/routing/transport-controlled header overrides.
    for ([_][]const u8{
        "Host",
        "host",
        "Content-Length",
        "content-length",
        "Transfer-Encoding",
        "Connection",
        "Keep-Alive",
        "Upgrade",
        "TE",
        "Trailer",
        "Expect",
        "Proxy-Connection",
        "Proxy-Authorization",
        "Accept-Encoding",
    }) |forbidden| {
        try expectGetAndPostError(&client, allocator, url, error.InvalidHeader, &.{
            .{ .name = forbidden, .value = "value" },
        }, .allow_loopback_http);
    }

    // Conflicting duplicate headers (case-insensitive) and Content-Type conflict.
    {
        const dup_auth = [_]matrix.HttpClient.Header{
            .{ .name = "Authorization", .value = "Bearer tok1" },
            .{ .name = "authorization", .value = "Bearer tok2" },
        };
        try expectGetAndPostError(&client, allocator, url, error.InvalidHeader, &dup_auth, .allow_loopback_http);

        const dup_custom = [_]matrix.HttpClient.Header{
            .{ .name = "X-Custom", .value = "one" },
            .{ .name = "x-custom", .value = "two" },
        };
        try expectGetAndPostError(&client, allocator, url, error.InvalidHeader, &dup_custom, .https_only);

        const ct_header = [_]matrix.HttpClient.Header{
            .{ .name = "Content-Type", .value = "application/json" },
        };
        try std.testing.expectError(error.InvalidHeader, client.post(allocator, url, "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
            .headers = &ct_header,
        }));
    }

    // Custom headers are incompatible with redirect following (never forwarded on redirects).
    {
        const custom = [_]matrix.HttpClient.Header{.{ .name = "X-Test", .value = "1" }};
        try std.testing.expectError(error.UnsupportedOptions, client.get(allocator, url, .{
            .redirects = .{ .follow = 1 },
            .headers = &custom,
        }));
        try std.testing.expectError(error.UnsupportedOptions, client.get(allocator, url, .{
            .redirects = .{ .follow = 0 },
            .headers = &custom,
        }));
        const auth = [_]matrix.HttpClient.Header{.{ .name = "Authorization", .value = "Bearer tok" }};
        try std.testing.expectError(error.UnsupportedOptions, client.get(allocator, url, .{
            .redirects = .{ .follow = 2 },
            .headers = &auth,
            .credential_policy = .allow_loopback_http,
        }));
    }

    // Credentials on plaintext HTTP are rejected by default even on loopback.
    for ([_]matrix.HttpClient.Header{
        .{ .name = "Authorization", .value = "Bearer synthetic_token" },
        .{ .name = "authorization", .value = "Bearer synthetic_token" },
        .{ .name = "Cookie", .value = "sid=synthetic" },
    }) |cred| {
        const hdrs = [_]matrix.HttpClient.Header{cred};
        try expectGetAndPostError(&client, allocator, url, error.InsecureCredentials, &hdrs, .https_only);
        try expectGetAndPostError(&client, allocator, "http://localhost:8008/x", error.InsecureCredentials, &hdrs, .https_only);
    }

    // Non-loopback plaintext HTTP is rejected even when .allow_loopback_http is set.
    {
        const auth = [_]matrix.HttpClient.Header{.{ .name = "Authorization", .value = "Bearer synthetic_token" }};
        for ([_][]const u8{
            "http://matrix.example.org/_matrix/client/v3/account/whoami",
            "http://192.168.1.10:8008/_matrix/client/v3/login",
            "http://127.0.0.1.example.org:8008/x",
            "http://localhost.example.org:8008/x",
            "http://0.0.0.0:8008/x",
            "http://127.1:8008/x",
            "http://0177.0.0.1:8008/x",
            "http://%6cocalhost:8008/x",
        }) |non_loopback| {
            try expectGetAndPostError(&client, allocator, non_loopback, error.InsecureCredentials, &auth, .allow_loopback_http);
        }
    }

    // Invalid and non-HTTP URLs are rejected before connecting on POST too.
    try std.testing.expectError(error.InvalidUrl, client.post(allocator, "http://user:pass@127.0.0.1/", "{}", .{}));
    try std.testing.expectError(error.InvalidUrl, client.post(allocator, "http://127.0.0.1:8008/bad\r\nX: 1", "{}", .{}));
    try std.testing.expectError(error.UnsupportedScheme, client.post(allocator, "ftp://127.0.0.1/", "{}", .{}));

    // None of the rejected requests ever opened a socket connection.
    try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
}

test "PUT sends its body once with credentials and without redirects" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/drop")) return false;
            const status = if (std.mem.eql(u8, target, "/busy")) "503 Service Unavailable" else if (std.mem.eql(u8, target, "/moved")) "308 Permanent Redirect\r\nLocation: /ok" else "200 OK";
            return TestServer.replyJson(w, status, "{}");
        }
    }.handle;
    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    const options: matrix.HttpClient.PostOptions = .{
        .content_type = matrix.HttpClient.json_content_type,
        .headers = &.{.{ .name = "authorization", .value = "Bearer synthetic" }},
        .credential_policy = .allow_loopback_http,
    };
    var url_buf: [128]u8 = undefined;
    for ([_][]const u8{ "/ok", "/busy", "/moved" }, [_]u16{ 200, 503, 308 }, 1..) |path, status, requests| {
        var response = try client.put(allocator, try server.url(&url_buf, path), "{\"a\":1}", options);
        defer response.deinit(allocator);
        try std.testing.expectEqual(status, response.status);
        try std.testing.expectEqualStrings("PUT", server.lastMethod());
        try std.testing.expectEqualStrings("{\"a\":1}", server.lastBody());
        try std.testing.expectEqualStrings("7", server.lastHeader("content-length").?);
        try std.testing.expectEqualStrings("application/json", server.lastHeader("content-type").?);
        try std.testing.expectEqualStrings("Bearer synthetic", server.lastHeader("authorization").?);
        try std.testing.expectEqual(requests, server.requests.load(.acquire));
    }
    const dropped = client.put(allocator, try server.url(&url_buf, "/drop"), "{}", options);
    try std.testing.expect(dropped == error.ConnectionFailed or dropped == error.TruncatedResponse);
    try std.testing.expectEqual(4, server.requests.load(.acquire));

    var plaintext = options;
    plaintext.credential_policy = .https_only;
    try std.testing.expectError(error.InsecureCredentials, client.put(allocator, try server.url(&url_buf, "/ok"), "{}", plaintext));
    try std.testing.expectEqual(4, server.requests.load(.acquire));
}

test "DELETE sends one request without a body, retries or redirects" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            const status = if (std.mem.eql(u8, target, "/busy")) "503 Service Unavailable" else if (std.mem.eql(u8, target, "/moved")) "307 Temporary Redirect\r\nLocation: /ok" else "200 OK";
            return TestServer.replyJson(w, status, "{}");
        }
    }.handle;
    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    const options: matrix.HttpClient.PostOptions = .{
        .headers = &.{.{ .name = "authorization", .value = "Bearer synthetic" }},
        .credential_policy = .allow_loopback_http,
    };
    var url_buf: [128]u8 = undefined;
    for ([_][]const u8{ "/ok", "/busy", "/moved" }, [_]u16{ 200, 503, 307 }, 1..) |path, status, requests| {
        var response = try client.delete(allocator, try server.url(&url_buf, path), options);
        defer response.deinit(allocator);
        try std.testing.expectEqual(status, response.status);
        try std.testing.expectEqualStrings("{}", response.body);
        try std.testing.expectEqualStrings("DELETE", server.lastMethod());
        try std.testing.expectEqualStrings("", server.lastBody());
        try std.testing.expectEqualStrings("Bearer synthetic", server.lastHeader("authorization").?);
        try std.testing.expectEqual(requests, server.requests.load(.acquire));
    }
    try std.testing.expectError(error.InsecureCredentials, client.delete(allocator, try server.url(&url_buf, "/ok"), .{ .headers = options.headers }));
    try std.testing.expectEqual(3, server.requests.load(.acquire));
}

test "POST enforces response limits, deadline, cancellation, cleanup and OOM recovery" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/big")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789");
                return true;
            }
            if (std.mem.eql(u8, target, "/stall")) {
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/ok")) {
                try w.writeAll(
                    "HTTP/1.1 200 OK\r\n" ++
                        "Content-Type: application/json\r\n" ++
                        "Location: /next\r\n" ++
                        "Retry-After: 2\r\n" ++
                        "Content-Length: 2\r\n\r\n{}",
                );
                return true;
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

    // Oversized POST response fails with ResponseTooLarge and leaves client reusable.
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.post(allocator, try server.url(&url_buf, "/big"), "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
            .max_body_bytes = 4,
        }),
    );

    // Already expired deadline returns Timeout immediately.
    try std.testing.expectError(
        error.Timeout,
        client.post(allocator, try server.url(&url_buf, "/ok"), "{}", .{
            .timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } },
        }),
    );

    // Stalled POST times out within deadline and cleans up connection.
    {
        const start = std.Io.Clock.awake.now(io);
        try std.testing.expectError(
            error.Timeout,
            client.post(allocator, try server.url(&url_buf, "/stall"), "{}", .{
                .content_type = matrix.HttpClient.json_content_type,
                .timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } },
            }),
        );
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        try std.testing.expect(elapsed_ms < 2000);
        try server.releaseStall();
    }

    // External cancellation interrupts a stalled POST cleanly.
    {
        const stall_url = try server.url(&url_buf, "/stall");
        const Runner = struct {
            fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, target_url: []const u8) matrix.HttpClient.Error!matrix.HttpClient.Response {
                return c.post(alloc, target_url, "{}", .{
                    .content_type = matrix.HttpClient.json_content_type,
                    .timeout = .none,
                });
            }
        };
        var future = try io.concurrent(Runner.run, .{ &client, allocator, stall_url });
        try server.expectCanceledAfterStall(&future, allocator);
        try server.releaseStall();
    }

    // Client remains usable and cleans up response allocations across every allocation failure.
    const ok_url = try server.url(&url_buf, "/ok");
    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(failing: std.mem.Allocator, c: *matrix.HttpClient, target_url: []const u8) !void {
            var resp = try c.post(failing, target_url, "{\"a\":1}", .{
                .content_type = matrix.HttpClient.json_content_type,
            });
            defer resp.deinit(failing);
            try std.testing.expectEqual(@as(u16, 200), resp.status);
            try std.testing.expectEqualStrings("{}", resp.body);
        }
    }.run, .{ &client, ok_url });
}

test "HTTPS POST with default https_only Authorization sends TLS ClientHello and rejects plaintext response" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    var probe: TlsProbe = undefined;
    try probe.start(io, "ok");
    defer probe.deinit();

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const https_url = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/auth", .{probe.port()});
    const auth = [_]matrix.HttpClient.Header{.{ .name = "Authorization", .value = "Bearer synthetic_token" }};

    // Passes credential validation under default .https_only, initiates TLS, and rejects the plaintext reply.
    try std.testing.expectError(
        error.TlsFailed,
        client.post(allocator, https_url, "{}", .{
            .content_type = matrix.HttpClient.json_content_type,
            .headers = &auth,
            .timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } },
        }),
    );
    try std.testing.expect(probe.sawTlsClientHello());
    try std.testing.expect(!probe.sawPlaintextHttp());
}

/// Forwards to `std.testing.io`, whose implementation receives the original userdata, so the state is global.
const TlsInitIo = struct {
    const real = std.testing.io;
    /// HTTPS setup reads the real-time clock once, immediately before it scans for root certificates.
    var scans: std.atomic.Value(usize) = .init(0);
    var scanning: std.Io.Event = .unset;
    var release: std.Io.Event = .unset;

    fn reset() void {
        scans.store(0, .release);
        scanning = .unset;
        release = .unset;
    }

    fn now(userdata: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
        if (clock == .real) {
            _ = scans.fetchAdd(1, .acq_rel);
            scanning.set(real);
            // Keep a cancellation pending for the scan itself.
            release.wait(real) catch real.recancel();
        }
        return real.vtable.now(userdata, clock);
    }

    /// Nothing listens there, so success means passing TLS setup and failing to connect.
    fn get(client: *matrix.HttpClient) matrix.HttpClient.Error!void {
        var response = try client.get(std.testing.allocator, "https://127.0.0.1:1/", .{ .timeout = .none });
        response.deinit(std.testing.allocator);
    }
};

test "concurrent first HTTPS requests load root certificates once and survive a canceled peer" {
    const real = std.testing.io;
    TlsInitIo.reset();
    var table = real.vtable.*;
    table.now = TlsInitIo.now;
    const io: std.Io = .{ .userdata = real.userdata, .vtable = &table };
    var client = matrix.HttpClient.init(std.testing.allocator, io);
    defer client.deinit();

    var first = try real.concurrent(TlsInitIo.get, .{&client});
    defer first.cancel(real) catch {};
    defer TlsInitIo.release.set(real);
    try TlsInitIo.scanning.waitTimeout(real, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    var second = try real.concurrent(TlsInitIo.get, .{&client});
    defer second.cancel(real) catch {};
    var canceled = try real.concurrent(TlsInitIo.get, .{&client});
    defer canceled.cancel(real) catch {};

    // Both must reach TLS setup while the first scan is blocked.
    try real.sleep(.fromMilliseconds(100), .awake);
    const scans_while_blocked = TlsInitIo.scans.load(.acquire);
    const cancel_result = canceled.cancel(real);
    TlsInitIo.release.set(real);
    try std.testing.expectError(error.ConnectionFailed, first.await(real));
    try std.testing.expectError(error.ConnectionFailed, second.await(real));
    try std.testing.expectError(error.Canceled, cancel_result);
    try std.testing.expectEqual(1, scans_while_blocked);
    try std.testing.expectEqual(1, TlsInitIo.scans.load(.acquire));
}

test "pending cancellation wins before the platform certificate scan allocates" {
    const real = std.testing.io;
    TlsInitIo.reset();
    TlsInitIo.release.set(real);
    var table = real.vtable.*;
    table.now = TlsInitIo.now;
    table.checkCancel = struct {
        fn check(userdata: ?*anyopaque) std.Io.Cancelable!void {
            if (TlsInitIo.scans.load(.acquire) != 0) return error.Canceled;
            return std.testing.io.vtable.checkCancel(userdata);
        }
    }.check;
    var failing: std.testing.FailingAllocator = .init(std.testing.allocator, .{ .fail_index = 0 });
    var client = matrix.HttpClient.init(failing.allocator(), .{ .userdata = real.userdata, .vtable = &table });
    defer client.deinit();
    try std.testing.expectError(error.Canceled, TlsInitIo.get(&client));
    try std.testing.expect(!failing.has_induced_failure);
    try std.testing.expectEqual(null, client.client.now);
}

test "HTTPS requests load root certificates again after a canceled or failed first load" {
    const real = std.testing.io;
    TlsInitIo.reset();
    var table = real.vtable.*;
    table.now = TlsInitIo.now;
    const io: std.Io = .{ .userdata = real.userdata, .vtable = &table };
    var failing: std.testing.FailingAllocator = .init(std.testing.allocator, .{ .fail_index = 0 });
    var client = matrix.HttpClient.init(failing.allocator(), io);
    defer client.deinit();

    var canceled = try real.concurrent(TlsInitIo.get, .{&client});
    defer canceled.cancel(real) catch {};
    defer TlsInitIo.release.set(real);
    try TlsInitIo.scanning.waitTimeout(real, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    try std.testing.expectError(error.Canceled, canceled.cancel(real));
    try std.testing.expectEqual(null, client.client.now);

    TlsInitIo.release.set(real);
    try std.testing.expectError(error.OutOfMemory, TlsInitIo.get(&client));
    try std.testing.expectEqual(null, client.client.now);

    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expectError(error.ConnectionFailed, TlsInitIo.get(&client));
    try std.testing.expectEqual(3, TlsInitIo.scans.load(.acquire));
}

test "PUT that cannot get a timer is never sent" {
    const real = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(real, struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            state.stall_entered.set(state.io);
            return TestServer.replyJson(w, "200 OK", "{}");
        }
    }.handle);
    defer server.deinit();

    const LimitedIo = struct {
        var tasks: usize = 0;
        var allowed: usize = 0;
        var received: *std.Io.Event = undefined;

        fn groupConcurrent(
            userdata: ?*anyopaque,
            group: *std.Io.Group,
            context: []const u8,
            alignment: std.mem.Alignment,
            start: *const fn (*const anyopaque) void,
        ) std.Io.ConcurrentError!void {
            if (tasks == allowed) {
                // Give a request that already started the time to reach the server.
                if (tasks != 0) received.waitTimeout(real, .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } }) catch {};
                return error.ConcurrencyUnavailable;
            }
            tasks += 1;
            return real.vtable.groupConcurrent(userdata, group, context, alignment, start);
        }
    };
    LimitedIo.received = &server.stall_entered;
    var table = real.vtable.*;
    table.groupConcurrent = LimitedIo.groupConcurrent;
    var client = matrix.HttpClient.init(allocator, .{ .userdata = real.userdata, .vtable = &table });
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "/");
    for (0..2) |allowed| {
        LimitedIo.tasks = 0;
        LimitedIo.allowed = allowed;
        try std.testing.expectError(error.ConcurrencyUnavailable, client.put(allocator, url, "{}", .{}));
        try std.testing.expectEqual(0, server.accepted.load(.acquire));
    }
}
