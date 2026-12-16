const std = @import("std");
const matrix = @import("matrix");

const TestServer = @import("support/TestServer.zig");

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
