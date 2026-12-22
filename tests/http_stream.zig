const std = @import("std");
const matrix = @import("matrix");

const HttpClient = matrix.HttpClient;
const TestServer = @import("support/TestServer.zig");

const payload_len = 100_000;
const payload: [payload_len]u8 = blk: {
    @setEvalBranchQuota(payload_len * 10);
    var bytes: [payload_len]u8 = undefined;
    var state: u32 = 1;
    for (&bytes) |*byte| {
        state = state *% 1_103_515_245 +% 12_345;
        byte.* = @truncate(state >> 16);
    }
    break :blk bytes;
};
/// RFC 1952 gzip of 64 'a' bytes.
const gzip_64 = [_]u8{
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0xff, 0x4b, 0x4c, 0xa4, 0x0c, 0x00, 0x00,
    0x55, 0x65, 0xb4, 0x89, 0x40, 0x00, 0x00, 0x00,
};
const limit_error = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow down\"}";
const short_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(200), .clock = .awake } };
const event_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } };

const Recorder = struct {
    thread: std.Thread.Id,
    calls: usize = 0,
    last: u64 = 0,
    total: ?u64 = null,
    monotonic: bool = true,
    same_thread: bool = true,
    /// Set on the first report.
    started: ?*std.Io.Event = null,

    fn init() Recorder {
        return .{ .thread = std.Thread.getCurrentId() };
    }

    fn callback(self: *Recorder) HttpClient.ProgressCallback {
        return .{ .context = self, .on_progress = onProgress };
    }

    fn onProgress(context: ?*anyopaque, progress: HttpClient.Progress) void {
        const self: *Recorder = @ptrCast(@alignCast(context.?));
        if (progress.bytes_transferred <= self.last) self.monotonic = false;
        if (std.Thread.getCurrentId() != self.thread) self.same_thread = false;
        self.calls += 1;
        self.last = progress.bytes_transferred;
        self.total = progress.total_bytes;
        if (self.started) |event| event.set(std.testing.io);
    }

    fn expect(self: *const Recorder, transferred: u64, total: ?u64) !void {
        try std.testing.expect(self.monotonic);
        try std.testing.expect(self.same_thread);
        try std.testing.expectEqual(transferred, self.last);
        try std.testing.expectEqual(total, self.total);
    }
};

/// Yields `data`, then fails or blocks in `std.Io`.
const FaultyReader = struct {
    data: []const u8,
    then: enum { fail, block },
    /// Set just before blocking.
    blocking: ?*std.Io.Event = null,
    interface: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *FaultyReader = @alignCast(@fieldParentPtr("interface", r));
        if (self.data.len == 0) {
            if (self.then == .block) {
                if (self.blocking) |event| event.set(std.testing.io);
                std.testing.io.sleep(.fromSeconds(30), .awake) catch {};
            }
            return error.ReadFailed;
        }
        const n = try w.write(self.data[0..limit.minInt(self.data.len)]);
        self.data = self.data[n..];
        return n;
    }
};

const Fixture = struct {
    server: TestServer,
    client: HttpClient,
    url_buf: [128]u8,

    fn start(self: *Fixture, handler: @FieldType(TestServer, "handler")) !void {
        try self.server.start(std.testing.io, handler);
        self.client = .init(std.testing.allocator, std.testing.io);
    }

    fn deinit(self: *Fixture) void {
        self.client.deinit();
        self.server.deinit();
    }

    fn url(self: *Fixture, path: []const u8) ![]const u8 {
        return self.server.url(&self.url_buf, path);
    }
};

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn writeChunked(w: *std.Io.Writer, body: []const u8) !void {
    var rest = body;
    while (rest.len != 0) {
        const n = @min(rest.len, 7001);
        try w.print("{x}\r\n", .{n});
        try w.writeAll(rest[0..n]);
        try w.writeAll("\r\n");
        rest = rest[n..];
    }
    try w.writeAll("0\r\n\r\n");
}

/// gzip of `payload` made of stored blocks.
fn writeStoredGzip(w: *std.Io.Writer) !void {
    try w.writeAll(&.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff });
    var rest: []const u8 = &payload;
    while (rest.len != 0) {
        const n: u16 = @intCast(@min(rest.len, 40_000));
        try w.writeByte(@intFromBool(n == rest.len));
        try w.writeInt(u16, n, .little);
        try w.writeInt(u16, ~n, .little);
        try w.writeAll(rest[0..n]);
        rest = rest[n..];
    }
    try w.writeInt(u32, std.hash.Crc32.hash(&payload), .little);
    try w.writeInt(u32, payload_len, .little);
}

const stored_gzip_len = 10 + 3 * 5 + payload_len + 8;

test "getStream preserves every byte of fixed, chunked, compressed and unframed bodies" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (eql(target, "/fixed")) {
                try w.print("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Disposition: inline; filename=\"a b.png\"\r\nContent-Length: {d}\r\n\r\n", .{payload_len});
                try w.writeAll(&payload);
            } else if (eql(target, "/chunked")) {
                try w.writeAll("HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\n\r\n");
                try writeChunked(w, &payload);
            } else if (eql(target, "/gzip")) {
                try w.print("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n", .{stored_gzip_len});
                try writeStoredGzip(w);
            } else if (eql(target, "/gzip-chunked")) {
                var body: [stored_gzip_len]u8 = undefined;
                var body_writer: std.Io.Writer = .fixed(&body);
                try writeStoredGzip(&body_writer);
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n");
                try writeChunked(w, body_writer.buffered());
            } else if (eql(target, "/unframed")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                try w.writeAll(&payload);
                return false;
            } else return error.UnexpectedTarget;
            return true;
        }
    }.handle);
    defer f.deinit();

    const cases = [_]struct { path: []const u8, status: u16 = 200, length: ?u64 = null, total: ?u64 = null }{
        .{ .path = "/fixed", .length = payload_len, .total = payload_len },
        .{ .path = "/chunked", .status = 206 },
        .{ .path = "/gzip", .length = stored_gzip_len },
        .{ .path = "/gzip-chunked" },
        .{ .path = "/unframed" },
    };
    // Timed requests run in a concurrent task and untimed ones inline.
    for ([_]std.Io.Timeout{ HttpClient.default_timeout, .none }) |timeout| {
        for (cases) |case| {
            var sink: std.Io.Writer.Allocating = .init(allocator);
            defer sink.deinit();
            var recorder: Recorder = .init();
            var response = try f.client.getStream(allocator, try f.url(case.path), &sink.writer, .{
                .max_body_bytes = payload_len,
                .timeout = timeout,
                .progress = recorder.callback(),
            });
            defer response.deinit(allocator);

            try std.testing.expectEqual(case.status, response.status);
            try std.testing.expectEqualSlices(u8, &payload, sink.written());
            try std.testing.expectEqual(payload_len, response.bytes_written);
            try std.testing.expectEqual(case.length, response.content_length);
            try std.testing.expectEqual(0, response.error_body.len);
            try recorder.expect(payload_len, case.total);
            try std.testing.expect(recorder.calls > 1);
            if (eql(case.path, "/fixed")) {
                try std.testing.expectEqualStrings("image/png", response.content_type.?);
                try std.testing.expectEqualStrings("inline; filename=\"a b.png\"", response.content_disposition.?);
            }
        }
    }
    // Every framed body was consumed to its end, so only the unframed ones cost a connection.
    try std.testing.expectEqual(2, f.server.accepted.load(.acquire));
}

test "getStream returns empty and bodiless responses without touching the writer" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            try w.print("HTTP/1.1 {s} X\r\n{s}\r\n", .{ target[1..], if (eql(target, "/200")) "Content-Length: 0\r\n" else "" });
            return true;
        }
    }.handle);
    defer f.deinit();
    for ([_]u16{ 200, 204, 304 }) |status| {
        var sink: std.Io.Writer = .failing;
        var recorder: Recorder = .init();
        var path_buf: [8]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "/{d}", .{status});
        var response = try f.client.getStream(allocator, try f.url(path), &sink, .{ .progress = recorder.callback() });
        defer response.deinit(allocator);
        try std.testing.expectEqual(status, response.status);
        try std.testing.expectEqual(0, response.bytes_written);
        try std.testing.expectEqual(0, response.error_body.len);
        try std.testing.expectEqual(0, recorder.calls);
    }
    try std.testing.expectEqual(1, f.server.accepted.load(.acquire));
}

test "getStream enforces max_body_bytes before and during the transfer" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (eql(target, "/fixed")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n" ++ @as([64]u8, @splat('a')));
            } else if (eql(target, "/gzip")) {
                try w.print("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {d}\r\n\r\n", .{gzip_64.len});
                try w.writeAll(&gzip_64);
            } else if (eql(target, "/chunked")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
                try writeChunked(w, &payload);
            } else return error.UnexpectedTarget;
            return true;
        }
    }.handle);
    defer f.deinit();

    const cases = [_]struct { path: []const u8, size: u64, limit: u64, starts: bool = false }{
        .{ .path = "/fixed", .size = 64, .limit = 63 },
        // The compressed length is below the limit, so only the decoded size can fail.
        .{ .path = "/gzip", .size = 64, .limit = 63 },
        .{ .path = "/chunked", .size = payload_len, .limit = 70_000, .starts = true },
        .{ .path = "/chunked", .size = payload_len, .limit = payload_len - 1, .starts = true },
    };
    for (cases, 0..) |case, i| {
        var sink: std.Io.Writer.Allocating = .init(allocator);
        defer sink.deinit();
        const url = try f.url(case.path);
        try std.testing.expectError(error.ResponseTooLarge, f.client.getStream(allocator, url, &sink.writer, .{
            .max_body_bytes = case.limit,
            .retry = .{ .max_retries = 2, .initial_delay_ms = 0 },
        }));
        try std.testing.expect(sink.written().len <= case.limit);
        try std.testing.expectEqual(case.starts, sink.written().len != 0);
        try std.testing.expectEqualSlices(u8, payload[0..if (case.starts) sink.written().len else 0], sink.written());

        sink.clearRetainingCapacity();
        var response = try f.client.getStream(allocator, url, &sink.writer, .{ .max_body_bytes = case.size });
        defer response.deinit(allocator);
        try std.testing.expectEqual(case.size, response.bytes_written);
        // The failed request closed its connection, so the next one opened another, which is then reused.
        try std.testing.expectEqual(i + 2, f.server.accepted.load(.acquire));
    }
}

test "getStream reports truncated and malformed bodies" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            const gzip_head = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ";
            if (eql(target, "/fixed")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
            } else if (eql(target, "/chunked")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nshort\r\n");
            } else if (eql(target, "/chunk-end")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nshortXX");
            } else if (eql(target, "/gzip")) {
                try w.writeAll(gzip_head ++ "24\r\n\r\n" ++ gzip_64[0..15]);
            } else if (eql(target, "/gzip-end")) {
                try w.writeAll(gzip_head ++ "30\r\n\r\n" ++ gzip_64);
            } else if (eql(target, "/gzip-members")) {
                try w.writeAll(gzip_head ++ "48\r\n\r\n" ++ gzip_64 ++ gzip_64);
            } else if (eql(target, "/gzip-data")) {
                try w.writeAll(gzip_head ++ "12\r\n\r\nnot gzipped!");
            } else if (eql(target, "/compress")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\nContent-Length: 1\r\n\r\nx");
            } else return error.UnexpectedTarget;
            return false;
        }
    }.handle);
    defer f.deinit();
    const cases = [_]struct { []const u8, HttpClient.StreamError }{
        .{ "/fixed", error.TruncatedResponse },
        .{ "/chunked", error.TruncatedResponse },
        .{ "/chunk-end", error.InvalidResponse },
        .{ "/gzip", error.TruncatedResponse },
        .{ "/gzip-end", error.TruncatedResponse },
        .{ "/gzip-members", error.InvalidResponse },
        .{ "/gzip-data", error.InvalidResponse },
        .{ "/compress", error.UnsupportedContentEncoding },
    };
    for (cases) |case| {
        var sink_buf: [128]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try std.testing.expectError(case[1], f.client.getStream(allocator, try f.url(case[0]), &sink, .{}));
    }
}

test "getStream keeps non-2xx bodies out of the writer" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            try w.print("HTTP/1.1 {s} X\r\nContent-Type: application/json\r\nRetry-After: 7\r\nLocation: /next\r\nContent-Length: {d}\r\n\r\n{s}", .{ target[1..], limit_error.len, limit_error });
            return true;
        }
    }.handle);
    defer f.deinit();
    for ([_][]const u8{ "/302", "/404", "/429", "/500" }) |path| {
        var sink: std.Io.Writer = .failing;
        var recorder: Recorder = .init();
        const url = try f.url(path);
        // The media limit does not apply to error bodies.
        var response = try f.client.getStream(allocator, url, &sink, .{
            .max_body_bytes = 1,
            .max_error_body_bytes = limit_error.len,
            .progress = recorder.callback(),
        });
        defer response.deinit(allocator);
        try std.testing.expectEqual(try std.fmt.parseInt(u16, path[1..], 10), response.status);
        try std.testing.expectEqualStrings(limit_error, response.error_body);
        try std.testing.expectEqualStrings("application/json", response.content_type.?);
        try std.testing.expectEqualStrings("7", response.retry_after.?);
        try std.testing.expectEqualStrings("/next", response.location.?);
        try std.testing.expectEqual(0, response.bytes_written);
        try std.testing.expectEqual(0, recorder.calls);

        try std.testing.expectError(error.ResponseTooLarge, f.client.getStream(allocator, url, &sink, .{
            .max_error_body_bytes = limit_error.len - 1,
        }));
    }
}

test "getStream validates requests before connecting and follows allowed redirects" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (eql(target, "/from")) {
                try w.writeAll("HTTP/1.1 307 X\r\nLocation: /to\r\nContent-Length: 0\r\n\r\n");
            } else try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nmedia");
            return true;
        }
    }.handle);
    defer f.deinit();
    const auth = [_]HttpClient.Header{.{ .name = "Authorization", .value = "Bearer synthetic" }};
    const bad_header = [_]HttpClient.Header{.{ .name = "Host", .value = "example.org" }};
    var sink_buf: [5]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    const url = try f.url("/from");
    try std.testing.expectError(error.InvalidUrl, f.client.getStream(allocator, "http://", &sink, .{}));
    try std.testing.expectError(error.UnsupportedScheme, f.client.getStream(allocator, "mxc://example.org/a", &sink, .{}));
    try std.testing.expectError(error.InvalidHeader, f.client.getStream(allocator, url, &sink, .{ .headers = &bad_header }));
    try std.testing.expectError(error.InsecureCredentials, f.client.getStream(allocator, url, &sink, .{ .headers = &auth }));
    try std.testing.expectError(error.UnsupportedOptions, f.client.getStream(allocator, url, &sink, .{
        .headers = &auth,
        .credential_policy = .allow_loopback_http,
        .redirects = .{ .follow = 1 },
    }));
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));

    try std.testing.expectError(error.TooManyRedirects, f.client.getStream(allocator, url, &sink, .{ .redirects = .{ .follow = 0 } }));
    var response = try f.client.getStream(allocator, url, &sink, .{ .redirects = .{ .follow = 1 } });
    defer response.deinit(allocator);
    try std.testing.expectEqualStrings("media", sink.buffered());
}

test "getStream retries only until the writer has received a byte" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
            const hit = server.target_hits.fetchAdd(1, .acq_rel);
            if (eql(target, "/transient")) {
                if (hit == 0) return TestServer.replyJson(w, "503 X", "{}");
                if (hit == 1) return TestServer.replyJson(w, "429 X", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"\",\"retry_after_ms\":1}");
                if (hit == 2) return false; // No response head.
                if (hit == 3) {
                    try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
                    return false;
                }
            } else if (hit == 0) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nmed");
                return false;
            }
            try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nmedia");
            return true;
        }
    }.handle);
    defer f.deinit();
    const retry: HttpClient.RetryPolicy = .{ .max_retries = 5, .initial_delay_ms = 1, .max_delay_ms = 1 };
    {
        var sink_buf: [5]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var recorder: Recorder = .init();
        var response = try f.client.getStream(allocator, try f.url("/transient"), &sink, .{
            .retry = retry,
            .progress = recorder.callback(),
        });
        defer response.deinit(allocator);
        try std.testing.expectEqual(200, response.status);
        try std.testing.expectEqualStrings("media", sink.buffered());
        try std.testing.expectEqual(5, response.bytes_written);
        try recorder.expect(5, 5);
        try std.testing.expectEqual(5, f.server.target_hits.load(.acquire));
    }
    f.server.target_hits.store(0, .release);
    var sink_buf: [16]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try std.testing.expectError(error.TruncatedResponse, f.client.getStream(allocator, try f.url("/cut"), &sink, .{ .retry = retry }));
    try std.testing.expectEqualStrings("med", sink.buffered());
    try std.testing.expectEqual(1, f.server.target_hits.load(.acquire));
}

fn stallMidBody(_: std.Io, target: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
    if (eql(target, "/ok")) return TestServer.replyJson(w, "200 OK", "ready");
    if (!eql(target, "/upload")) {
        try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello");
        try w.flush();
    }
    server.stall();
    return false;
}

test "deadlines interrupt stalled downloads and uploads and leave the client usable" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(stallMidBody);
    defer f.deinit();
    var sink_buf: [16]u8 = undefined;
    {
        var sink: std.Io.Writer = .fixed(&sink_buf);
        try std.testing.expectError(error.Timeout, f.client.getStream(allocator, try f.url("/ok"), &sink, .{
            .timeout = .{ .duration = .{ .raw = .zero, .clock = .awake } },
        }));
        try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
    }
    {
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var recorder: Recorder = .init();
        try std.testing.expectError(error.Timeout, f.client.getStream(allocator, try f.url("/body"), &sink, .{
            .timeout = short_timeout,
            .retry = .{ .max_retries = 3, .initial_delay_ms = 0 },
            .progress = recorder.callback(),
        }));
        try std.testing.expectEqualStrings("hello", sink.buffered());
        try recorder.expect(5, 100);
        try f.server.releaseStall();
    }
    // The server never answers a complete upload.
    for ([_]@TypeOf(&HttpClient.postStream){ &HttpClient.postStream, &HttpClient.putStream }) |send| {
        var source: std.Io.Reader = .fixed(&payload);
        try std.testing.expectError(error.Timeout, send(&f.client, allocator, try f.url("/upload"), &source, payload_len, .{ .timeout = short_timeout }));
        try f.server.releaseStall();
        // The caller's reader blocks in the middle of the body.
        var blocked: FaultyReader = .{ .data = payload[0..20_000], .then = .block };
        var recorder: Recorder = .init();
        try std.testing.expectError(error.Timeout, send(&f.client, allocator, try f.url("/upload"), &blocked.interface, payload_len, .{
            .timeout = short_timeout,
            .progress = recorder.callback(),
        }));
        try recorder.expect(16 * 1024, payload_len);
    }
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var response = try f.client.getStream(allocator, try f.url("/ok"), &sink, .{});
    defer response.deinit(allocator);
    try std.testing.expectEqualStrings("ready", sink.buffered());
}

/// Adapts streaming calls to a cancelable task and waits until they are in the middle of a body.
const Canceled = struct {
    started: std.Io.Event = .unset,

    fn get(self: *Canceled, f: *Fixture, url: []const u8, sink: *std.Io.Writer, timeout: std.Io.Timeout) HttpClient.StreamError!HttpClient.StreamResponse {
        var recorder: Recorder = .init();
        recorder.started = &self.started;
        return f.client.getStream(std.testing.allocator, url, sink, .{ .timeout = timeout, .progress = recorder.callback() });
    }

    fn expect(self: *Canceled, future: anytype, expected: anyerror) !void {
        const started = self.started.waitTimeout(std.testing.io, event_timeout);
        // Join even on timeout, before the caller releases what the task borrows.
        if (future.cancel(std.testing.io)) |result| {
            var owned = result;
            owned.deinit(std.testing.allocator);
            return error.TestUnexpectedResult;
        } else |err| {
            try started;
            try std.testing.expectEqual(expected, err);
        }
    }
};

test "cancellation interrupts downloads and uploads in the middle of a body" {
    const io = std.testing.io;
    var f: Fixture = undefined;
    try f.start(stallMidBody);
    defer f.deinit();
    for ([_]std.Io.Timeout{ HttpClient.default_timeout, .none }) |timeout| {
        {
            var sink_buf: [16]u8 = undefined;
            var sink: std.Io.Writer = .fixed(&sink_buf);
            var task: Canceled = .{};
            var future = try io.concurrent(Canceled.get, .{ &task, &f, try f.url("/body"), &sink, timeout });
            try task.expect(&future, error.Canceled);
            try std.testing.expectEqualStrings("hello", sink.buffered());
            try f.server.releaseStall();
        }
        inline for (.{ HttpClient.postStream, HttpClient.putStream }) |send| {
            var task: Canceled = .{};
            var source: FaultyReader = .{ .data = payload[0..20_000], .then = .block, .blocking = &task.started };
            var future = try io.concurrent(send, .{ &f.client, std.testing.allocator, try f.url("/upload"), &source.interface, payload_len, .{ .timeout = timeout } });
            // Without a deadline the reader itself observes the cancellation.
            try task.expect(&future, if (timeout == .none) error.ReadFailed else error.Canceled);
        }
        {
            var source: std.Io.Reader = .fixed(&payload);
            var future = try io.concurrent(HttpClient.putStream, .{ &f.client, std.testing.allocator, try f.url("/upload"), &source, payload_len, .{ .timeout = timeout } });
            try f.server.expectCanceledAfterStall(&future, std.testing.allocator);
            try f.server.releaseStall();
        }
    }
}

test "getStream propagates writer failures without retrying" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            try w.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{payload_len});
            try w.writeAll(&payload);
            return true;
        }
    }.handle);
    defer f.deinit();
    const url = try f.url("/");
    var sink_buf: [40_000]u8 = undefined;
    for ([_]std.Io.Timeout{ HttpClient.default_timeout, .none }, 1..) |timeout, round| {
        for ([_]usize{ 0, sink_buf.len }, 0..) |capacity, i| {
            var sink: std.Io.Writer = .fixed(sink_buf[0..capacity]);
            try std.testing.expectError(error.WriteFailed, f.client.getStream(allocator, url, &sink, .{
                .timeout = timeout,
                .retry = .{ .max_retries = 3, .initial_delay_ms = 0 },
            }));
            try std.testing.expectEqual((round - 1) * 2 + i + 1, f.server.requests.load(.acquire));
        }
    }
}

test "postStream and putStream send exact bodies and reuse the connection" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            return TestServer.replyJson(w, "200 OK", "{\"content_uri\":\"mxc://example.org/a\"}");
        }
    }.handle);
    defer f.deinit();
    const auth = [_]HttpClient.Header{.{ .name = "Authorization", .value = "Bearer synthetic" }};
    const url = try f.url("/upload");
    for ([_]std.Io.Timeout{ HttpClient.default_timeout, .none }) |timeout| {
        for ([_]std.http.Method{ .POST, .PUT }) |method| {
            for ([_]usize{ 0, 1, 16 * 1024, payload_len - 1 }) |len| {
                // The reader holds one byte more than the declared length.
                var source: std.Io.Reader = .fixed(payload[0 .. len + 1]);
                var recorder: Recorder = .init();
                const options: HttpClient.StreamSendOptions = .{
                    .content_type = "image/png",
                    .timeout = timeout,
                    .headers = &auth,
                    .credential_policy = .allow_loopback_http,
                    .progress = recorder.callback(),
                };
                var response = try if (method == .POST)
                    f.client.postStream(allocator, url, &source, len, options)
                else
                    f.client.putStream(allocator, url, &source, len, options);
                defer response.deinit(allocator);
                try std.testing.expectEqual(200, response.status);
                try std.testing.expectEqualStrings("{\"content_uri\":\"mxc://example.org/a\"}", response.body);
                try std.testing.expectEqualStrings(@tagName(method), f.server.lastMethod());
                try std.testing.expectEqualSlices(u8, payload[0..len], f.server.lastBody());
                var len_buf: [8]u8 = undefined;
                try std.testing.expectEqualStrings(try std.fmt.bufPrint(&len_buf, "{d}", .{len}), f.server.lastHeader("content-length").?);
                try std.testing.expectEqual(1, f.server.countHeader("content-length"));
                try std.testing.expectEqual(null, f.server.lastHeader("transfer-encoding"));
                try std.testing.expectEqualStrings("image/png", f.server.lastHeader("content-type").?);
                try std.testing.expectEqualStrings("Bearer synthetic", f.server.lastHeader("authorization").?);
                try std.testing.expectEqual(1, source.bufferedLen());
                try recorder.expect(len, if (len == 0) null else len);
                try std.testing.expectEqual((len + 16 * 1024 - 1) / (16 * 1024), recorder.calls);
            }
        }
    }
    try std.testing.expectEqual(1, f.server.accepted.load(.acquire));
}

test "uploads with a short or failing reader never complete" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            return TestServer.replyJson(w, "200 OK", "{}");
        }
    }.handle);
    defer f.deinit();
    const url = try f.url("/upload");
    for ([_]std.Io.Timeout{ HttpClient.default_timeout, .none }) |timeout| {
        for ([_]@TypeOf(&HttpClient.postStream){ &HttpClient.postStream, &HttpClient.putStream }) |send| {
            for ([_]usize{ 0, payload_len - 1 }) |len| {
                var short: std.Io.Reader = .fixed(payload[0..len]);
                try std.testing.expectError(error.UnexpectedEndOfStream, send(&f.client, allocator, url, &short, payload_len, .{ .timeout = timeout }));
                var failing: FaultyReader = .{ .data = payload[0..len], .then = .fail };
                try std.testing.expectError(error.ReadFailed, send(&f.client, allocator, url, &failing.interface, payload_len, .{ .timeout = timeout }));
            }
        }
    }
    // The server handles connections in order, so this answer proves that it accepted none of the above.
    var source: std.Io.Reader = .fixed("ok");
    var response = try f.client.postStream(allocator, url, &source, 2, .{});
    defer response.deinit(allocator);
    try std.testing.expectEqual(1, f.server.requests.load(.acquire));
    try std.testing.expectEqual(17, f.server.accepted.load(.acquire));
}

test "uploads make one attempt, keep error responses and validate before connecting" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (eql(target, "/drop")) return false;
            try w.print("HTTP/1.1 {s} X\r\nContent-Type: application/json\r\nLocation: /next\r\nRetry-After: 0\r\nContent-Length: {d}\r\n\r\n{s}", .{ target[1..], limit_error.len, limit_error });
            return true;
        }
    }.handle);
    defer f.deinit();
    const auth = [_]HttpClient.Header{.{ .name = "Authorization", .value = "Bearer synthetic" }};
    var requests: usize = 0;
    for ([_]@TypeOf(&HttpClient.postStream){ &HttpClient.postStream, &HttpClient.putStream }) |send| {
        var unread: std.Io.Reader = .fixed("media");
        const url = try f.url("/200");
        const accepted = f.server.accepted.load(.acquire);
        try std.testing.expectError(error.InsecureCredentials, send(&f.client, allocator, url, &unread, 5, .{ .headers = &auth }));
        try std.testing.expectError(error.InvalidHeader, send(&f.client, allocator, url, &unread, 5, .{ .content_type = "bad\r\n" }));
        try std.testing.expectError(error.InvalidUrl, send(&f.client, allocator, "http://", &unread, 5, .{}));
        try std.testing.expectEqual(accepted, f.server.accepted.load(.acquire));
        try std.testing.expectEqual(5, unread.bufferedLen());

        for ([_][]const u8{ "/307", "/413", "/429", "/503" }) |path| {
            var source: std.Io.Reader = .fixed("media");
            var response = try send(&f.client, allocator, try f.url(path), &source, 5, .{});
            defer response.deinit(allocator);
            requests += 1;
            try std.testing.expectEqual(try std.fmt.parseInt(u16, path[1..], 10), response.status);
            try std.testing.expectEqualStrings(limit_error, response.body);
            try std.testing.expectEqualStrings("/next", response.location.?);
            try std.testing.expectEqualStrings("0", response.retry_after.?);
            try std.testing.expectEqual(requests, f.server.requests.load(.acquire));
        }
        var source: std.Io.Reader = .fixed("media");
        try std.testing.expectError(error.ResponseTooLarge, send(&f.client, allocator, try f.url("/200"), &source, 5, .{ .max_body_bytes = 4 }));
        source = .fixed("media");
        try std.testing.expectError(error.TruncatedResponse, send(&f.client, allocator, try f.url("/drop"), &source, 5, .{}));
        requests += 2;
        try std.testing.expectEqual(requests, f.server.requests.load(.acquire));
    }
}

test "streaming requests clean up after every allocation failure" {
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            const headers = "Content-Type: a/b\r\nContent-Disposition: inline\r\nLocation: /x\r\nRetry-After: 3\r\n";
            if (eql(target, "/gzip")) {
                try w.writeAll("HTTP/1.1 200 OK\r\n" ++ headers ++ "Content-Encoding: gzip\r\nContent-Length: 24\r\n\r\n" ++ gzip_64);
            } else try w.writeAll("HTTP/1.1 404 X\r\n" ++ headers ++ "Content-Length: 2\r\n\r\n{}");
            return true;
        }
    }.handle);
    defer f.deinit();
    for ([_][]const u8{ "/gzip", "/missing" }) |path| {
        try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
            fn run(failing: std.mem.Allocator, client: *HttpClient, url: []const u8) !void {
                var sink_buf: [64]u8 = undefined;
                var sink: std.Io.Writer = .fixed(&sink_buf);
                var downloaded = try client.getStream(failing, url, &sink, .{});
                defer downloaded.deinit(failing);
                var source: std.Io.Reader = .fixed("media");
                var uploaded = try client.putStream(failing, url, &source, 5, .{});
                defer uploaded.deinit(failing);
            }
        }.run, .{ &f.client, try f.url(path) });
    }
}

test "streaming handles deflate round-trip and truncation, rejects unsolicited zstd, zero max_body_bytes and zero-byte upload reader" {
    const allocator = std.testing.allocator;
    // RFC 1950 zlib/deflate of "hello" (13 bytes).
    const deflate_hello = "\x78\x9c\xcb\x48\xcd\xc9\xc9\x07\x00\x06\x2c\x02\x15";
    // Real zstd frame decoding to "hello" (18 bytes).
    const zstd_hello = "\x28\xb5\x2f\xfd\x04\x58\x29\x00\x00hello\xa3\x6d\x9f\x88";
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (eql(target, "/deflate")) {
                try w.print("HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {d}\r\n\r\n{s}", .{ deflate_hello.len, deflate_hello });
                return true;
            }
            if (eql(target, "/deflate-cut")) {
                const cut = deflate_hello[0..8];
                try w.print("HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {d}\r\n\r\n{s}", .{ cut.len, cut });
                return true;
            }
            if (eql(target, "/zstd")) {
                try w.print("HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: {d}\r\n\r\n{s}", .{ zstd_hello.len, zstd_hello });
                return true;
            }
            if (eql(target, "/empty")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (eql(target, "/one-chunk")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n");
                return true;
            }
            try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            return true;
        }
    }.handle);
    defer f.deinit();

    {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        var resp = try f.client.getStream(allocator, try f.url("/deflate"), &out.writer, .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqualStrings("hello", out.written());
        try std.testing.expectEqual(@as(u64, 5), resp.bytes_written);
    }
    {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        try std.testing.expectError(
            error.TruncatedResponse,
            f.client.getStream(allocator, try f.url("/deflate-cut"), &out.writer, .{}),
        );
    }
    {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        try std.testing.expectError(
            error.UnsupportedContentEncoding,
            f.client.getStream(allocator, try f.url("/zstd"), &out.writer, .{}),
        );
    }
    {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        var resp = try f.client.getStream(allocator, try f.url("/empty"), &out.writer, .{ .max_body_bytes = 0 });
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u64, 0), resp.bytes_written);
    }
    {
        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        try std.testing.expectError(
            error.ResponseTooLarge,
            f.client.getStream(allocator, try f.url("/one-chunk"), &out.writer, .{ .max_body_bytes = 0 }),
        );
    }
    {
        var failing = std.Io.Reader.failing;
        var resp = try f.client.postStream(allocator, try f.url("/upload"), &failing, 0, .{});
        defer resp.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
    }
}
