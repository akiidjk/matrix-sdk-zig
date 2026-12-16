const std = @import("std");
const matrix = @import("matrix");

const Handler = *const fn (io: std.Io, target: []const u8, writer: *std.Io.Writer, state: *ServerState) anyerror!bool;

const ServerState = struct {
    accepted: std.atomic.Value(usize) = .init(0),
    requests: std.atomic.Value(usize) = .init(0),
    target_hits: std.atomic.Value(usize) = .init(0),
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

fn makeUrl(buf: []u8, port: u16, path: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "http://127.0.0.1:{d}{s}", .{ port, path });
}

test "GET against explicit URL returns status, headers and owned body" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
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

    var state: ServerState = .{ .handler = handler };
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var server_task = try io.concurrent(serveLoop, .{ &server, io, &state });
    defer server_task.cancel(io);

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try makeUrl(&url_buf, server.socket.address.getPort(), "/_matrix/client/versions?probe=1");
    var response = try client.get(allocator, url, .{});
    defer response.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("{\"versions\":[\"v1.19\"]}", response.body);
    try std.testing.expectEqualStrings("application/json", response.content_type.?);
    try std.testing.expectEqualStrings("/_matrix/client/versions?probe=1", state.lastTarget());

    const empty_url = try makeUrl(&url_buf, server.socket.address.getPort(), "/empty");
    var empty_resp = try client.get(allocator, empty_url, .{});
    defer empty_resp.deinit(allocator);

    try std.testing.expectEqual(@as(u16, 204), empty_resp.status);
    try std.testing.expectEqualStrings("", empty_resp.body);

    const hints_url = try makeUrl(&url_buf, server.socket.address.getPort(), "/hints");
    var final = try client.get(allocator, hints_url, .{});
    defer final.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 200), final.status);
    try std.testing.expectEqualStrings("ok", final.body);
}

test "HttpClient reuses pooled keep-alive connection across sequential GET requests" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
            try w.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ target.len, target });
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

    const port = server.socket.address.getPort();
    var url_buf: [128]u8 = undefined;
    for ([_][]const u8{ "/one", "/two", "/three" }) |path| {
        const url = try makeUrl(&url_buf, port, path);
        var resp = try client.get(allocator, url, .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings(path, resp.body);
    }

    try std.testing.expectEqual(@as(usize, 1), state.accepted.load(.acquire));
    try std.testing.expectEqual(@as(usize, 3), state.requests.load(.acquire));
}

test "bounded response enforces limits on fixed and chunked transfer encodings" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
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

    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/fixed-exact"), .{ .max_body_bytes = 5 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("hello", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try makeUrl(&url_buf, port, "/fixed-big"), .{ .max_body_bytes = 5 }),
    );
    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/chunked-exact"), .{ .max_body_bytes = 5 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("hello", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try makeUrl(&url_buf, port, "/chunked-big"), .{ .max_body_bytes = 5 }),
    );
    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/zero"), .{ .max_body_bytes = 0 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try makeUrl(&url_buf, port, "/chunked-exact"), .{ .max_body_bytes = 0 }),
    );
    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/eof-exact"), .{ .max_body_bytes = 5 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("hello", resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try makeUrl(&url_buf, port, "/eof-big"), .{ .max_body_bytes = 5 }),
    );
    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/gzip-64"), .{ .max_body_bytes = 64 });
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings(&@as([64]u8, @splat('a')), resp.body);
    }
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.get(allocator, try makeUrl(&url_buf, port, "/gzip-64"), .{ .max_body_bytes = 32 }),
    );
}

test "non-2xx responses preserve status, headers and body for MatrixError decoding" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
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

    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/whoami"), .{});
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
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/limited"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 429), resp.status);
        try std.testing.expectEqualStrings("5", resp.retry_after.?);
        const doc = try matrix.parseJson(allocator, resp.body);
        defer doc.deinit();
        const failure = try matrix.MatrixError.fromValue(resp.status, doc.value);
        try std.testing.expectEqual(@as(u64, 1200), failure.retry_after_ms.?);
    }

    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/gateway"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 502), resp.status);
        try std.testing.expectEqualStrings("<html>bad gateway</html>", resp.body);
    }
}

test "redirect handling is fail-closed by default and validates hops when enabled" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *ServerState) !bool {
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

    // Default policy (.none): returns 302 directly without following.
    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/hop1"), .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 302), resp.status);
        try std.testing.expectEqualStrings("moved", resp.body);
        try std.testing.expectEqualStrings("/hop2", resp.location.?);
        try std.testing.expectEqual(@as(usize, 0), state.target_hits.load(.acquire));
    }

    // Opt-in follow with enough hops reaches /final.
    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/hop1"), .{ .redirects = .{ .follow = 2 } });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("ok", resp.body);
        try std.testing.expectEqual(@as(usize, 1), state.target_hits.load(.acquire));
    }

    // Hop limit exceeded.
    try std.testing.expectError(
        error.TooManyRedirects,
        client.get(allocator, try makeUrl(&url_buf, port, "/hop1"), .{ .redirects = .{ .follow = 1 } }),
    );

    // Invalid redirect targets.
    try std.testing.expectError(
        error.InvalidRedirect,
        client.get(allocator, try makeUrl(&url_buf, port, "/missing-location"), .{ .redirects = .{ .follow = 2 } }),
    );
    try std.testing.expectError(
        error.InvalidRedirect,
        client.get(allocator, try makeUrl(&url_buf, port, "/bad-scheme"), .{ .redirects = .{ .follow = 2 } }),
    );
    try std.testing.expectError(
        error.InvalidRedirect,
        client.get(allocator, try makeUrl(&url_buf, port, "/userinfo"), .{ .redirects = .{ .follow = 2 } }),
    );

    // Redirect with huge declared body does not stall draining before following.
    {
        var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/big-redirect"), .{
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
        fn handle(server_io: std.Io, target: []const u8, w: *std.Io.Writer, state: *ServerState) !bool {
            if (std.mem.eql(u8, target, "/stall-head")) {
                state.stall_entered.set(server_io);
                state.release_stall.wait(server_io) catch {};
                state.stall_exited.set(server_io);
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-body")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello");
                try w.flush();
                state.stall_entered.set(server_io);
                state.release_stall.wait(server_io) catch {};
                state.stall_exited.set(server_io);
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-chunked")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
                try w.flush();
                state.stall_entered.set(server_io);
                state.release_stall.wait(server_io) catch {};
                state.stall_exited.set(server_io);
                return false;
            }
            if (std.mem.eql(u8, target, "/ok")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready");
                return true;
            }
            return error.UnexpectedTarget;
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

    const port = server.socket.address.getPort();
    var url_buf: [128]u8 = undefined;
    const short_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };

    // Already expired deadline returns Timeout immediately.
    try std.testing.expectError(
        error.Timeout,
        client.get(allocator, try makeUrl(&url_buf, port, "/ok"), .{
            .timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } },
        }),
    );

    // Stalled before headers, stalled mid-fixed-body, and stalled mid-chunked-body all time out.
    for ([_][]const u8{ "/stall-head", "/stall-body", "/stall-chunked" }) |path| {
        state.stall_entered.reset();
        state.release_stall.reset();
        state.stall_exited.reset();
        const start = std.Io.Clock.awake.now(io);
        try std.testing.expectError(
            error.Timeout,
            client.get(allocator, try makeUrl(&url_buf, port, path), .{ .timeout = short_timeout }),
        );
        const elapsed_ms = start.untilNow(io, .awake).toMilliseconds();
        try std.testing.expect(elapsed_ms < 2000);
        // Wait for the server handler to exit cleanly before resetting events for the next case.
        state.release_stall.set(io);
        try state.stall_exited.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    }

    // The same HttpClient stays usable after timeouts.
    var resp = try client.get(allocator, try makeUrl(&url_buf, port, "/ok"), .{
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
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
            try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
            return false;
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
    const url = try makeUrl(&url_buf, server.socket.address.getPort(), "/truncated");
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
        fn handle(server_io: std.Io, _: []const u8, _: *std.Io.Writer, state: *ServerState) !bool {
            state.stall_entered.set(server_io);
            state.release_stall.wait(server_io) catch {};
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
    const url = try makeUrl(&url_buf, server.socket.address.getPort(), "/stall");

    const Runner = struct {
        fn run(c: *matrix.HttpClient, alloc: std.mem.Allocator, target_url: []const u8) matrix.HttpClient.Error!matrix.HttpClient.Response {
            return c.get(alloc, target_url, .{ .timeout = .none });
        }
    };

    var req_future = try io.concurrent(Runner.run, .{ &client, allocator, url });
    try state.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    const result = req_future.cancel(io);
    if (result) |resp| {
        var owned = resp;
        owned.deinit(allocator);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.Canceled, err);
    }
}

test "Response owns its buffers independently of URL and HttpClient lifetime" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const handler = struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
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

    var state: ServerState = .{ .handler = handler };
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var server_task = try io.concurrent(serveLoop, .{ &server, io, &state });
    defer server_task.cancel(io);

    var url_buf: [128]u8 = undefined;
    const url = try makeUrl(&url_buf, server.socket.address.getPort(), "/owned");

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
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *ServerState) !bool {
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

    var state: ServerState = .{ .handler = handler };
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    var server_task = try io.concurrent(serveLoop, .{ &server, io, &state });
    defer server_task.cancel(io);

    var client = matrix.HttpClient.init(std.testing.allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try makeUrl(&url_buf, server.socket.address.getPort(), "/oom");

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
        fn handle(server_io: std.Io, target: []const u8, w: *std.Io.Writer, state: *ServerState) !bool {
            if (std.mem.eql(u8, target, "/to-stall")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /stalled\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/stalled")) {
                state.stall_entered.set(server_io);
                state.release_stall.wait(server_io) catch {};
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
    defer {
        state.release_stall.set(io);
        server_task.cancel(io);
    }

    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try makeUrl(&url_buf, server.socket.address.getPort(), "/to-stall");
    try std.testing.expectError(
        error.Timeout,
        client.get(allocator, url, .{
            .redirects = .{ .follow = 2 },
            .timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } },
        }),
    );
}
