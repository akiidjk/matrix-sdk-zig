const std = @import("std");
const matrix = @import("matrix");
const media = matrix.media;
const encrypted_media = matrix.encrypted_media;
const MediaContent = matrix.media_events.MediaContent;
const oom = @import("support/oom.zig");
const step = @import("support/sync_batches.zig").step;
const TestServer = @import("support/TestServer.zig");

const token = "synthetic_tok_access";
const mxc = "mxc://example.org:8448/Media_id-1";
const segments = "example.org%3A8448/Media_id-1";
const upload_path = "/_matrix/media/v3/upload";
const create_path = "/_matrix/media/v1/create";
const config_path = "/_matrix/client/v1/media/config";
const download_path = "/_matrix/client/v1/media/download/" ++ segments;
const thumbnail_path = "/_matrix/client/v1/media/thumbnail/" ++ segments;
const room_id = "!r/a:example.org";
const room_path = "/_matrix/client/v3/rooms/%21r%2Fa%3Aexample.org";
const file_name = "a b/\u{e9}?.png";
const encoded_name = "a%20b%2F%C3%A9%3F.png";

/// Spans several transfer chunks and ends inside a cipher block.
const payload: [100_001]u8 = blk: {
    @setEvalBranchQuota(1_000_000);
    var bytes: [100_001]u8 = undefined;
    var state: u32 = 1;
    for (&bytes) |*byte| {
        state = state *% 1_103_515_245 +% 12_345;
        byte.* = @truncate(state >> 16);
    }
    break :blk bytes;
};
const short_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } };
const quick_retry: matrix.HttpClient.RetryPolicy = .{ .max_retries = 2, .initial_delay_ms = 1, .max_delay_ms = 1 };

const errors = [_]struct { prefix: []const u8, status: []const u8, body: []const u8 }{
    .{ .prefix = "/too-large", .status = "413 Payload Too Large", .body = "{\"errcode\":\"M_TOO_LARGE\",\"error\":\"Big\"}" },
    .{ .prefix = "/missing", .status = "404 Not Found", .body = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}" },
    .{ .prefix = "/pending", .status = "504 Gateway Timeout", .body = "{\"errcode\":\"M_NOT_YET_UPLOADED\",\"error\":\"Later\"}" },
    .{ .prefix = "/exists", .status = "409 Conflict", .body = "{\"errcode\":\"M_CANNOT_OVERWRITE_MEDIA\",\"error\":\"Done\"}" },
    .{ .prefix = "/limited", .status = "429 Too Many Requests", .body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}" },
    .{ .prefix = "/gateway", .status = "502 Bad Gateway", .body = "oops" },
    .{ .prefix = "/redirect", .status = "307 Temporary Redirect", .body = "elsewhere" },
};

/// A content repository that keeps the last upload. The first path segment selects a failure.
fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const fixture: *Fixture = @alignCast(@fieldParentPtr("server", state));
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
    const has = struct {
        fn has(haystack: []const u8, needle: []const u8) bool {
            return std.mem.find(u8, haystack, needle) != null;
        }
    }.has;
    for (errors) |failure| if (std.mem.startsWith(u8, target, failure.prefix)) {
        try w.print("HTTP/1.1 {s}\r\nRetry-After: 0\r\nLocation: /elsewhere\r\nContent-Length: {d}\r\n\r\n{s}", .{ failure.status, failure.body.len, failure.body });
        return true;
    };
    if (std.mem.startsWith(u8, target, "/drop/")) return false;
    if (std.mem.startsWith(u8, target, "/stall/")) {
        state.stall();
        return false;
    }
    if (std.mem.startsWith(u8, target, "/flaky/") and state.target_hits.fetchAdd(1, .acq_rel) == 0)
        return TestServer.replyJson(w, "503 Service Unavailable", "{}");
    if (fixture.reply) |body| return TestServer.replyJson(w, "200 OK", body);

    const method = state.lastMethod();
    if (has(target, upload_path)) {
        fixture.store(state.lastBody());
        if (std.mem.eql(u8, method, "POST")) return TestServer.replyJson(w, "200 OK", "{\"content_uri\":\"" ++ mxc ++ "\",\"extra\":1}");
        if (std.mem.eql(u8, method, "PUT")) return TestServer.replyJson(w, "200 OK", "{}");
        return error.UnexpectedMethod;
    }
    if (std.mem.endsWith(u8, target, create_path) and std.mem.eql(u8, method, "POST"))
        return TestServer.replyJson(w, "200 OK", "{\"content_uri\":\"" ++ mxc ++ "\",\"unused_expires_at\":1647257217083}");
    if (std.mem.endsWith(u8, target, "/state/m.room.encryption/")) {
        if (std.mem.startsWith(u8, target, "/encrypted/")) return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}");
        return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    }
    if (has(target, "/send/m.room.message/") and std.mem.eql(u8, method, "PUT")) return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$sent\"}");
    if (!std.mem.eql(u8, method, "GET")) return error.UnexpectedMethod;
    if (std.mem.endsWith(u8, target, config_path)) return TestServer.replyJson(w, "200 OK", "{\"m.upload.size\":50000000}");
    if (!has(target, download_path) and !has(target, thumbnail_path)) return error.UnexpectedTarget;

    const body = fixture.stored[0..fixture.stored_len];
    try w.print("HTTP/1.1 {s}\r\nContent-Type: image/png\r\nContent-Disposition: inline; filename=\"x.png\"\r\nContent-Length: {d}\r\n\r\n", .{
        if (std.mem.startsWith(u8, target, "/partial/")) "206 Partial Content" else "200 OK", body.len,
    });
    if (std.mem.startsWith(u8, target, "/stall-body/")) {
        try w.writeAll(body[0..1]);
        try w.flush();
        state.stall();
        return false;
    }
    try w.writeAll(body);
    return true;
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,
    session: matrix.auth.Session,
    /// Replaces the body of every successful response.
    reply: ?[]const u8 = null,
    stored: [128 * 1024]u8 = undefined,
    stored_len: usize = 0,

    fn init(self: *Fixture) !void {
        self.reply = null;
        self.stored_len = 0;
        try self.server.start(std.testing.io, handle);
        errdefer self.server.deinit();
        self.client = .init(std.testing.allocator, std.testing.io);
        errdefer self.client.deinit();
        self.session = try self.newSession("", token);
    }

    fn deinit(self: *Fixture) void {
        self.session.deinit(std.testing.allocator);
        self.client.deinit();
        self.server.deinit();
    }

    fn newSession(self: *Fixture, prefix: []const u8, access_token: []const u8) !matrix.auth.Session {
        var buf: [128]u8 = undefined;
        return .init(std.testing.allocator, .{
            .base_url = try self.server.url(&buf, prefix),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:example.org",
            .access_token = access_token,
        });
    }

    fn usePath(self: *Fixture, prefix: []const u8) !void {
        const session = try self.newSession(prefix, token);
        self.session.deinit(std.testing.allocator);
        self.session = session;
    }

    fn store(self: *Fixture, bytes: []const u8) void {
        @memcpy(self.stored[0..bytes.len], bytes);
        self.stored_len = bytes.len;
    }

    fn expectRequest(self: *Fixture, method: []const u8, target: []const u8) !void {
        try std.testing.expectEqualStrings(method, self.server.lastMethod());
        try std.testing.expectEqualStrings(target, self.server.lastTarget());
        try std.testing.expectEqualStrings("Bearer " ++ token, self.server.lastHeader("authorization").?);
    }

    fn requests(self: *Fixture) usize {
        return self.server.requests.load(.acquire);
    }
};

const Recorder = struct {
    calls: usize = 0,
    last: u64 = 0,
    total: ?u64 = null,

    fn callback(self: *Recorder) matrix.HttpClient.ProgressCallback {
        return .{ .context = self, .on_progress = onProgress };
    }

    fn onProgress(context: ?*anyopaque, progress: matrix.HttpClient.Progress) void {
        const self: *Recorder = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        self.last = progress.bytes_transferred;
        self.total = progress.total_bytes;
    }

    fn expectComplete(self: Recorder) !void {
        try std.testing.expect(self.calls > 1);
        try std.testing.expectEqual(payload.len, self.last);
        try std.testing.expectEqual(payload.len, self.total);
    }
};

const sealed_plaintext = "synthetic attachment";

/// A fixed encrypted attachment whose ciphertext the server can serve.
const Sealed = struct {
    result: encrypted_media.EncryptAllocResult,
    file: encrypted_media.EncryptedFile,

    fn init(plaintext: []const u8) !Sealed {
        const allocator = std.testing.allocator;
        var result = try encrypted_media.encryptAlloc(allocator, std.testing.io, plaintext);
        errdefer result.deinit(allocator);
        return .{ .result = result, .file = try result.material.toEncryptedFile(allocator, try .parse(mxc)) };
    }

    fn deinit(self: *Sealed) void {
        self.result.deinit(std.testing.allocator);
        self.file.deinit(std.testing.allocator);
    }
};

/// Every endpoint, with its smallest valid request.
const Call = enum {
    config,
    create,
    upload,
    upload_created,
    upload_encrypted,
    upload_created_encrypted,
    download,
    thumbnail,
    download_encrypted,
    download_encrypted_alloc,

    /// Returns null on success. Checks that downloads that fail with an error status write nothing.
    fn run(call: Call, fixture: *Fixture, session: matrix.auth.Session, file: encrypted_media.EncryptedFile, allocator: std.mem.Allocator, timeout: std.Io.Timeout) media.EncryptError!?media.Failure {
        const http = &fixture.client;
        var reader: std.Io.Reader = .fixed(sealed_plaintext);
        const len = sealed_plaintext.len;
        var sink_buf: [64]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        const reason = switch (call) {
            .config => failure(allocator, try media.getConfig(http, allocator, &session, .{ .timeout = timeout })),
            .create => failure(allocator, try media.create(http, allocator, &session, .{ .timeout = timeout })),
            .upload => failure(allocator, try media.upload(http, allocator, &session, &reader, len, .{ .timeout = timeout, .filename = "a" })),
            .upload_created => failure(allocator, try media.uploadCreated(http, allocator, &session, mxc, &reader, len, .{ .timeout = timeout })),
            .upload_encrypted => failure(allocator, try media.uploadEncrypted(http, allocator, &session, &reader, len, .{ .timeout = timeout })),
            .upload_created_encrypted => failure(allocator, try media.uploadCreatedEncrypted(http, allocator, &session, mxc, &reader, len, .{ .timeout = timeout })),
            .download => failure(allocator, try media.download(http, allocator, &session, mxc, &sink, .{ .timeout = timeout })),
            .thumbnail => failure(allocator, try media.thumbnail(http, allocator, &session, mxc, &sink, .{ .width = 1, .height = 1, .timeout = timeout })),
            .download_encrypted => failure(allocator, try media.downloadEncrypted(http, allocator, &session, file, &sink, .{ .timeout = timeout })),
            .download_encrypted_alloc => failure(allocator, try media.downloadEncryptedAlloc(http, allocator, &session, file, .{ .timeout = timeout })),
        };
        if (reason) |r| if (r == .matrix_error or r == .http_status) std.debug.assert(sink.end == 0);
        return reason;
    }

    fn failure(allocator: std.mem.Allocator, result: anytype) ?media.Failure {
        var outcome = result;
        if (outcome == .failed) return outcome.failed;
        outcome.deinit(allocator);
        return null;
    }
};

test "getConfig decodes the optional upload limit and retries on request" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    try fixture.usePath("/base");
    var outcome = try media.getConfig(http, allocator, &fixture.session, .{});
    try std.testing.expectEqual(50_000_000, outcome.config.max_upload_size);
    try fixture.expectRequest("GET", "/base" ++ config_path);

    for ([_]struct { []const u8, ?u64 }{
        .{ "{}", null },
        .{ "{\"m.upload.size\":null,\"other\":[]}", null },
        .{ "{\"m.upload.size\":0}", 0 },
        .{ "{\"m.upload.size\":9007199254740991}", 9007199254740991 },
    }) |case| {
        fixture.reply = case[0];
        outcome = try media.getConfig(http, allocator, &fixture.session, .{});
        try std.testing.expectEqual(case[1], outcome.config.max_upload_size);
    }
    for ([_][]const u8{ "-1", "1.5", "1.0", "1e3", "\"5\"", "true", "9007199254740992", "99999999999999999999" }) |number| {
        var buf: [64]u8 = undefined;
        fixture.reply = try std.fmt.bufPrint(&buf, "{{\"m.upload.size\":{s}}}", .{number});
        outcome = try media.getConfig(http, allocator, &fixture.session, .{});
        try std.testing.expect(outcome.failed == .invalid_response);
    }
    fixture.reply = null;

    try fixture.usePath("/flaky");
    outcome = try media.getConfig(http, allocator, &fixture.session, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(503, outcome.failed.http_status.status);
    fixture.server.target_hits.store(0, .release);
    const retried = try media.getConfig(http, allocator, &fixture.session, .{ .retry = quick_retry });
    try std.testing.expectEqual(50_000_000, retried.config.max_upload_size);
    try std.testing.expectEqual(2, fixture.server.target_hits.load(.acquire));
}

test "create reserves a URI that uploadCreated fills" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    var created = try media.create(http, allocator, &fixture.session, .{});
    defer created.deinit(allocator);
    try std.testing.expectEqualStrings(mxc, created.created.content_uri);
    try std.testing.expectEqual(1647257217083, created.created.unused_expires_at);
    try fixture.expectRequest("POST", create_path);
    try std.testing.expectEqualStrings("application/json", fixture.server.lastHeader("content-type").?);
    try std.testing.expectEqualStrings("{}", fixture.server.lastBody());

    var reader: std.Io.Reader = .fixed(&payload);
    var uploaded = try media.uploadCreated(http, allocator, &fixture.session, created.created.content_uri, &reader, payload.len, .{
        .content_type = "image/png",
        .filename = file_name,
    });
    defer uploaded.deinit(allocator);
    try std.testing.expect(uploaded == .done);
    try fixture.expectRequest("PUT", upload_path ++ "/" ++ segments ++ "?filename=" ++ encoded_name);
    try std.testing.expectEqualStrings("image/png", fixture.server.lastHeader("content-type").?);
    try std.testing.expectEqualSlices(u8, &payload, fixture.server.lastBody());

    for ([_][]const u8{
        "{}",
        "[]",
        "{\"content_uri\":7}",
        "{\"content_uri\":\"https://example.org/a\"}",
        "{\"content_uri\":\"mxc://example.org/a/../b\"}",
        "{\"content_uri\":\"" ++ mxc ++ "\",\"unused_expires_at\":-1}",
        "{\"content_uri\":\"" ++ mxc ++ "\",\"unused_expires_at\":1.5}",
        "{\"content_uri\":\"" ++ mxc ++ "\",\"unused_expires_at\":9007199254740992}",
    }) |body| {
        fixture.reply = body;
        var outcome = try media.create(http, allocator, &fixture.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_response);
    }
    fixture.reply = "{\"content_uri\":\"" ++ mxc ++ "\"}";
    var endless = try media.create(http, allocator, &fixture.session, .{});
    defer endless.deinit(allocator);
    try std.testing.expectEqual(null, endless.created.unused_expires_at);
    fixture.reply = "[]";
    reader = .fixed("x");
    var invalid = try media.uploadCreated(http, allocator, &fixture.session, mxc, &reader, 1, .{});
    defer invalid.deinit(allocator);
    try std.testing.expect(invalid.failed == .invalid_response);
}

test "upload streams the content and returns its URI" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    var recorder: Recorder = .{};
    var reader: std.Io.Reader = .fixed(&payload);
    var outcome = try media.upload(http, allocator, &fixture.session, &reader, payload.len, .{
        .content_type = "text/plain; charset=utf-8",
        .filename = file_name,
        .max_upload_size = payload.len,
        .progress = recorder.callback(),
    });
    defer outcome.deinit(allocator);
    try std.testing.expectEqualStrings(mxc, outcome.uploaded);
    try fixture.expectRequest("POST", upload_path ++ "?filename=" ++ encoded_name);
    try std.testing.expectEqualStrings("text/plain; charset=utf-8", fixture.server.lastHeader("content-type").?);
    try std.testing.expectEqualSlices(u8, &payload, fixture.server.lastBody());
    try recorder.expectComplete();

    // Neither reads past the length nor needs any content.
    reader = .fixed("content|rest");
    for ([_]u64{ 7, 0 }, [_][]const u8{ "content", "" }) |len, body| {
        var partial = try media.upload(http, allocator, &fixture.session, &reader, len, .{});
        defer partial.deinit(allocator);
        try std.testing.expect(partial == .uploaded);
        try fixture.expectRequest("POST", upload_path);
        try std.testing.expectEqualStrings("application/octet-stream", fixture.server.lastHeader("content-type").?);
        try std.testing.expectEqualStrings(body, fixture.server.lastBody());
        try std.testing.expectEqualStrings("|rest", reader.buffered());
    }

    for ([_][]const u8{ "{}", "[]", "oops", "{\"content_uri\":[109]}", "{\"content_uri\":\"mxc://example.org/\"}" }) |body| {
        fixture.reply = body;
        reader = .fixed("x");
        var invalid = try media.upload(http, allocator, &fixture.session, &reader, 1, .{});
        defer invalid.deinit(allocator);
        try std.testing.expect(invalid.failed == .invalid_response);
    }
}

test "uploads report a reader that fails or ends early" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const session = fixture.session;
    const len = payload.len + 1;

    inline for (.{ .unexpected_end_of_stream, .read_failed }) |expected| {
        for (0..4) |i| {
            var fixed: std.Io.Reader = .fixed(&payload);
            var failing: std.Io.Reader = .failing;
            const reader = if (expected == .read_failed) &failing else &fixed;
            var reason = switch (i) {
                0 => (try media.upload(http, allocator, &session, reader, len, .{})).failed,
                1 => (try media.uploadCreated(http, allocator, &session, mxc, reader, len, .{})).failed,
                2 => (try media.uploadEncrypted(http, allocator, &session, reader, len, .{})).failed,
                else => (try media.uploadCreatedEncrypted(http, allocator, &session, mxc, reader, len, .{})).failed,
            };
            defer reason.deinit();
            try std.testing.expect(reason == expected);
        }
    }
    // The server never saw a complete request.
    try std.testing.expectEqual(0, fixture.requests());
}

test "download streams the media and returns its headers" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    fixture.store(&payload);

    for ([_]media.DownloadOptions{
        .{},
        .{ .file_name = file_name },
        .{ .timeout_ms = 5000 },
        .{ .file_name = "...", .timeout_ms = 0, .max_body_bytes = payload.len },
    }, [_][]const u8{ "", "/" ++ encoded_name, "?timeout_ms=5000", "/...?timeout_ms=0" }) |options, suffix| {
        var sink: std.Io.Writer.Allocating = .init(allocator);
        defer sink.deinit();
        var recorder: Recorder = .{};
        var with_progress = options;
        with_progress.progress = recorder.callback();
        var outcome = try media.download(&fixture.client, allocator, &fixture.session, mxc, &sink.writer, with_progress);
        defer outcome.deinit(allocator);
        const meta = outcome.downloaded;
        try std.testing.expectEqualStrings("image/png", meta.content_type.?);
        try std.testing.expectEqualStrings("inline; filename=\"x.png\"", meta.content_disposition.?);
        try std.testing.expectEqual(payload.len, meta.content_length);
        try std.testing.expectEqual(payload.len, meta.bytes_written);
        try std.testing.expectEqualSlices(u8, &payload, sink.written());
        try recorder.expectComplete();

        const target = try std.mem.concat(allocator, u8, &.{ download_path, suffix });
        defer allocator.free(target);
        try fixture.expectRequest("GET", target);
    }
}

test "downloads enforce their limits, retry on request and report a failed writer" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    fixture.store("media");

    var sink_buf: [16]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var too_large = try media.download(http, allocator, &fixture.session, mxc, &sink, .{ .max_body_bytes = 4 });
    defer too_large.deinit(allocator);
    try std.testing.expect(too_large.failed == .response_too_large);
    try std.testing.expectEqual(0, sink.end);

    var failing: std.Io.Writer = .failing;
    var unwritten = try media.download(http, allocator, &fixture.session, mxc, &failing, .{});
    defer unwritten.deinit(allocator);
    try std.testing.expect(unwritten.failed == .write_failed);

    try fixture.usePath("/flaky");
    var retried = try media.download(http, allocator, &fixture.session, mxc, &sink, .{ .retry = quick_retry });
    defer retried.deinit(allocator);
    try std.testing.expectEqual(5, retried.downloaded.bytes_written);
    try std.testing.expectEqualStrings("media", sink.buffered());
    try std.testing.expectEqual(2, fixture.server.target_hits.load(.acquire));

    // Only status 200 carries the whole media.
    try fixture.usePath("/partial");
    sink.end = 0;
    var partial = try media.download(http, allocator, &fixture.session, mxc, &sink, .{});
    defer partial.deinit(allocator);
    try std.testing.expectEqual(206, partial.failed.http_status.status);

    try fixture.usePath("/pending");
    sink.end = 0;
    var error_limit = try media.download(http, allocator, &fixture.session, mxc, &sink, .{ .max_error_body_bytes = 4 });
    defer error_limit.deinit(allocator);
    try std.testing.expect(error_limit.failed == .response_too_large);
    try std.testing.expectEqual(0, sink.end);
}

test "thumbnail encodes its options" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    fixture.store("thumbnail");

    for ([_]media.ThumbnailOptions{
        .{ .width = 64, .height = 48 },
        .{ .width = 1, .height = 2, .method = .crop, .animated = false },
        .{ .width = 1, .height = 2, .method = .scale, .timeout_ms = 7, .animated = true },
    }, [_][]const u8{
        thumbnail_path ++ "?width=64&height=48",
        thumbnail_path ++ "?width=1&height=2&method=crop&animated=false",
        thumbnail_path ++ "?width=1&height=2&method=scale&timeout_ms=7&animated=true",
    }) |options, target| {
        var sink_buf: [16]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var outcome = try media.thumbnail(&fixture.client, allocator, &fixture.session, mxc, &sink, options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("image/png", outcome.downloaded.content_type.?);
        try std.testing.expectEqualStrings("thumbnail", sink.buffered());
        try fixture.expectRequest("GET", target);
    }
}

test "encrypted uploads hide the file from the server and decrypt again" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;

    var previous_key: [encrypted_media.key_length]u8 = @splat(0);
    for ([_]bool{ false, true }) |created| {
        var recorder: Recorder = .{};
        var reader: std.Io.Reader = .fixed(&payload ++ "rest");
        const options: media.EncryptedUploadOptions = .{ .max_upload_size = payload.len, .progress = recorder.callback() };
        var uploaded = if (created)
            try media.uploadCreatedEncrypted(http, allocator, &fixture.session, mxc, &reader, payload.len, options)
        else
            try media.uploadEncrypted(http, allocator, &fixture.session, &reader, payload.len, options);
        defer uploaded.deinit(allocator);
        const file = uploaded.uploaded;
        try std.testing.expectEqualStrings(mxc, file.url);
        try std.testing.expect(!std.mem.eql(u8, &previous_key, &file.key));
        previous_key = file.key;
        try std.testing.expectEqualStrings("rest", reader.buffered());
        try recorder.expectComplete();

        if (created) {
            try fixture.expectRequest("PUT", upload_path ++ "/" ++ segments);
        } else try fixture.expectRequest("POST", upload_path);
        try std.testing.expectEqualStrings("application/octet-stream", fixture.server.lastHeader("content-type").?);
        const ciphertext = fixture.server.lastBody();
        try std.testing.expectEqual(payload.len, ciphertext.len);
        // About one byte in 256 matches by chance.
        var same: usize = 0;
        for (ciphertext, payload) |c, p| same += @intFromBool(c == p);
        try std.testing.expect(same < payload.len / 100);

        var staging: std.Io.Writer.Allocating = .init(allocator);
        defer staging.deinit();
        recorder = .{};
        var streamed = try media.downloadEncrypted(http, allocator, &fixture.session, file, &staging.writer, .{ .timeout_ms = 9, .progress = recorder.callback() });
        defer streamed.deinit(allocator);
        try std.testing.expectEqual(payload.len, streamed.downloaded.bytes_written);
        try std.testing.expectEqualSlices(u8, &payload, staging.written());
        try recorder.expectComplete();
        try fixture.expectRequest("GET", download_path ++ "?timeout_ms=9");

        var in_memory = try media.downloadEncryptedAlloc(http, allocator, &fixture.session, file, .{});
        defer in_memory.deinit(allocator);
        try std.testing.expectEqualSlices(u8, &payload, in_memory.decrypted);
        try fixture.expectRequest("GET", download_path);
    }
}

test "encrypted downloads reject altered, truncated and oversized ciphertext" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    var sealed = try Sealed.init(&payload);
    defer sealed.deinit();

    for (0..4) |case| {
        fixture.store(sealed.result.ciphertext);
        switch (case) {
            0 => fixture.stored[0] ^= 1,
            1 => fixture.stored[payload.len - 1] ^= 0x80,
            2 => fixture.stored_len -= 1,
            else => {
                fixture.stored[payload.len] = 0;
                fixture.stored_len += 1;
            },
        }
        var staging: std.Io.Writer.Allocating = .init(allocator);
        defer staging.deinit();
        var streamed = try media.downloadEncrypted(http, allocator, &fixture.session, sealed.file, &staging.writer, .{});
        defer streamed.deinit(allocator);
        try std.testing.expect(streamed.failed == .hash_mismatch);
        var in_memory = try media.downloadEncryptedAlloc(http, allocator, &fixture.session, sealed.file, .{});
        defer in_memory.deinit(allocator);
        try std.testing.expect(in_memory.failed == .hash_mismatch);
    }

    fixture.store(sealed.result.ciphertext);
    var staging: std.Io.Writer.Allocating = .init(allocator);
    defer staging.deinit();
    var streamed = try media.downloadEncrypted(http, allocator, &fixture.session, sealed.file, &staging.writer, .{ .max_body_bytes = payload.len - 1 });
    defer streamed.deinit(allocator);
    try std.testing.expect(streamed.failed == .response_too_large);
    var in_memory = try media.downloadEncryptedAlloc(http, allocator, &fixture.session, sealed.file, .{ .max_body_bytes = payload.len - 1 });
    defer in_memory.deinit(allocator);
    try std.testing.expect(in_memory.failed == .response_too_large);

    var failing: std.Io.Writer = .failing;
    var unwritten = try media.downloadEncrypted(http, allocator, &fixture.session, sealed.file, &failing, .{});
    defer unwritten.deinit(allocator);
    try std.testing.expect(unwritten.failed == .write_failed);

    // A retry starts before the first ciphertext byte, so it does not disturb the cipher.
    try fixture.usePath("/flaky");
    staging.clearRetainingCapacity();
    var retried = try media.downloadEncrypted(http, allocator, &fixture.session, sealed.file, &staging.writer, .{ .retry = quick_retry });
    defer retried.deinit(allocator);
    try std.testing.expect(retried == .downloaded);
    try std.testing.expectEqualSlices(u8, &payload, staging.written());
}

test "every endpoint classifies failures after one attempt" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var sealed = try Sealed.init(sealed_plaintext);
    defer sealed.deinit();

    var requests: usize = 0;
    for (std.enums.values(Call)) |call| {
        for ([_]struct { []const u8, u16, ?[]const u8 }{
            .{ "/too-large", 413, "M_TOO_LARGE" },
            .{ "/missing", 404, "M_NOT_FOUND" },
            .{ "/pending", 504, "M_NOT_YET_UPLOADED" },
            .{ "/exists", 409, "M_CANNOT_OVERWRITE_MEDIA" },
            .{ "/limited", 429, "M_LIMIT_EXCEEDED" },
            .{ "/gateway", 502, null },
            .{ "/redirect", 307, null },
        }) |case| {
            try fixture.usePath(case[0]);
            var reason = (try call.run(&fixture, fixture.session, sealed.file, allocator, media.default_transfer_timeout)).?;
            defer reason.deinit();
            if (case[2]) |errcode| {
                try std.testing.expectEqual(case[1], reason.matrix_error.value.status);
                try std.testing.expectEqualStrings(errcode, reason.matrix_error.value.errcode);
                try std.testing.expectEqualStrings("0", reason.matrix_error.retry_after.?);
            } else {
                try std.testing.expectEqual(case[1], reason.http_status.status);
                try std.testing.expectEqualStrings("0", reason.http_status.retry_after.?);
            }
            requests += 1;
            try std.testing.expectEqual(requests, fixture.requests());
        }
        try fixture.usePath("/drop");
        var dropped = (try call.run(&fixture, fixture.session, sealed.file, allocator, .none)).?;
        defer dropped.deinit();
        try std.testing.expect(dropped == .transport);

        var revoked = try fixture.newSession("", "revoked");
        defer revoked.deinit(allocator);
        var expired = (try call.run(&fixture, revoked, sealed.file, allocator, .none)).?;
        defer expired.deinit();
        try std.testing.expectEqualStrings("M_UNKNOWN_TOKEN", expired.matrix_error.value.errcode);
        requests += 2;
    }
}

fn expectFailed(allocator: std.mem.Allocator, expected: std.meta.Tag(media.Failure), result: anytype) !void {
    var outcome = try result;
    defer outcome.deinit(allocator);
    try std.testing.expect(outcome == .failed);
    try std.testing.expectEqual(expected, std.meta.activeTag(outcome.failed));
}

test "invalid requests and sessions are refused before connecting" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    const session = fixture.session;
    var sealed = try Sealed.init(sealed_plaintext);
    defer sealed.deinit();
    var reader: std.Io.Reader = .fixed("content");
    var sink: std.Io.Writer = .failing;

    for ([_]media.UploadOptions{
        .{ .content_type = "" },
        .{ .content_type = "image" },
        .{ .content_type = "image/png\r\nx: y" },
        .{ .filename = "" },
        .{ .filename = "a\x00b" },
        .{ .filename = "\xff" },
    }) |options| {
        try expectFailed(allocator, .invalid_request, media.upload(http, allocator, &session, &reader, 7, options));
        try expectFailed(allocator, .invalid_request, media.uploadCreated(http, allocator, &session, mxc, &reader, 7, options));
    }
    try expectFailed(allocator, .file_too_large, media.upload(http, allocator, &session, &reader, 7, .{ .max_upload_size = 6 }));
    try expectFailed(allocator, .file_too_large, media.uploadCreated(http, allocator, &session, mxc, &reader, 7, .{ .max_upload_size = 6 }));
    try expectFailed(allocator, .file_too_large, media.uploadEncrypted(http, allocator, &session, &reader, 7, .{ .max_upload_size = 6 }));
    try expectFailed(allocator, .file_too_large, media.uploadCreatedEncrypted(http, allocator, &session, mxc, &reader, 7, .{ .max_upload_size = 6 }));

    for ([_][]const u8{ "", "https://example.org/a", "mxc://example.org", "mxc://example.org/", "mxc://example.org/..", "mxc://example.org/a?b", "mxc://a/b/c" }) |bad| {
        try expectFailed(allocator, .invalid_request, media.uploadCreated(http, allocator, &session, bad, &reader, 7, .{}));
        try expectFailed(allocator, .invalid_request, media.uploadCreatedEncrypted(http, allocator, &session, bad, &reader, 7, .{}));
        try expectFailed(allocator, .invalid_request, media.download(http, allocator, &session, bad, &sink, .{}));
        try expectFailed(allocator, .invalid_request, media.thumbnail(http, allocator, &session, bad, &sink, .{ .width = 1, .height = 1 }));
        const url = try allocator.dupe(u8, bad);
        defer allocator.free(url);
        var file = sealed.file;
        file.url = url;
        try expectFailed(allocator, .invalid_request, media.downloadEncrypted(http, allocator, &session, file, &sink, .{}));
        try expectFailed(allocator, .invalid_request, media.downloadEncryptedAlloc(http, allocator, &session, file, .{}));
    }
    for ([_]media.DownloadOptions{
        .{ .file_name = "" },
        .{ .file_name = "." },
        .{ .file_name = ".." },
        .{ .file_name = "a\x00" },
        .{ .file_name = "\xff" },
        .{ .timeout_ms = 1 << 53 },
    }) |options| try expectFailed(allocator, .invalid_request, media.download(http, allocator, &session, mxc, &sink, options));
    for ([_]media.ThumbnailOptions{
        .{ .width = 0, .height = 1 },
        .{ .width = 1, .height = 0 },
        .{ .width = 1, .height = 1, .timeout_ms = 1 << 53 },
    }) |options| try expectFailed(allocator, .invalid_request, media.thumbnail(http, allocator, &session, mxc, &sink, options));
    // No refused upload consumed the reader.
    try std.testing.expectEqualStrings("content", reader.buffered());

    for (std.enums.values(Call)) |call| {
        var copy = session;
        var base_url = "http://example.org".*;
        copy.base_url = &base_url;
        try std.testing.expect((try call.run(&fixture, copy, sealed.file, allocator, .none)).? == .insecure_base_url);
        copy.base_url = base_url[0..4];
        try std.testing.expect((try call.run(&fixture, copy, sealed.file, allocator, .none)).? == .invalid_base_url);
        copy = session;
        copy.scheme_policy = .https_only;
        try std.testing.expect((try call.run(&fixture, copy, sealed.file, allocator, .none)).? == .insecure_base_url);
        copy = session;
        var bad_token = "a\r\nb".*;
        copy.access_token = &bad_token;
        try std.testing.expect((try call.run(&fixture, copy, sealed.file, allocator, .none)).? == .invalid_access_token);
    }
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "transfers honor their deadline and cancellation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const http = &fixture.client;
    var sealed = try Sealed.init(sealed_plaintext);
    defer sealed.deinit();
    fixture.store(sealed.result.ciphertext);

    for ([_][]const u8{ "/stall", "/stall-body" }) |path| {
        try fixture.usePath(path);
        for (std.enums.values(Call)) |call| {
            // Only downloads have a body to stall in.
            if (std.mem.eql(u8, path, "/stall-body") and @backingInt(call) < @backingInt(Call.download)) continue;
            var reason = (try call.run(&fixture, fixture.session, sealed.file, allocator, short_timeout)).?;
            defer reason.deinit();
            try std.testing.expectEqual(.timeout, reason.transport);
            try fixture.server.releaseStall();
        }

        var sink_buf: [64]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var downloading = try io.concurrent(media.download, .{ http, allocator, &fixture.session, mxc, &sink, media.DownloadOptions{} });
        try fixture.server.expectCanceledAfterStall(&downloading, allocator);
        try fixture.server.releaseStall();
        var decrypting = try io.concurrent(media.downloadEncrypted, .{ http, allocator, &fixture.session, sealed.file, &sink, media.EncryptedDownloadOptions{} });
        try fixture.server.expectCanceledAfterStall(&decrypting, allocator);
        try fixture.server.releaseStall();
    }

    try fixture.usePath("/stall");
    var reader: std.Io.Reader = .fixed("content");
    var uploading = try io.concurrent(media.uploadEncrypted, .{ http, allocator, &fixture.session, &reader, 7, media.EncryptedUploadOptions{} });
    try fixture.server.expectCanceledAfterStall(&uploading, allocator);
    try fixture.server.releaseStall();
}

test "requests clean up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var sealed = try Sealed.init(sealed_plaintext);
    defer sealed.deinit();
    for ([_][]const u8{ "", "/limited", "/gateway" }) |path| {
        try fixture.usePath(path);
        for (std.enums.values(Call)) |call| {
            fixture.store(sealed.result.ciphertext);
            try oom.sweep(struct {
                fn run(allocator: std.mem.Allocator, target: *Fixture, endpoint: Call, file: encrypted_media.EncryptedFile, succeeds: bool) !void {
                    var reason = try endpoint.run(target, target.session, file, allocator, .none) orelse
                        return std.testing.expect(succeeds);
                    reason.deinit();
                    try std.testing.expect(!succeeds);
                }
            }.run, .{ &fixture, call, sealed.file, path.len == 0 });
        }
    }
    // A mismatch frees the metadata and the ciphertext.
    try fixture.usePath("");
    fixture.store("tampered");
    for ([_]Call{ .download_encrypted, .download_encrypted_alloc }) |call| try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator, target: *Fixture, endpoint: Call, file: encrypted_media.EncryptedFile) !void {
            const reason = (try endpoint.run(target, target.session, file, allocator, .none)).?;
            try std.testing.expect(reason == .hash_mismatch);
        }
    }.run, .{ &fixture, call, sealed.file });
}

const plain_image: MediaContent = .{
    .msgtype = .image,
    .body = "synthetic caption",
    .filename = "a.png",
    .source = .{ .plain = matrix.MxcUri.parse(mxc) catch unreachable },
    .info = .{ .mimetype = "image/png", .size = 7, .w = 2, .h = 1 },
};

test "sendMedia sends plain media to rooms that are not encrypted" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var client: matrix.SyncClient = .init(allocator, &fixture.client, &fixture.session);
    defer client.deinit();
    try client.store.restoreRoom(room_id, .{ .membership = .join });

    const plain_file: MediaContent = .{ .msgtype = .file, .body = "b.pdf", .source = plain_image.source };
    for ([_]MediaContent{ plain_image, plain_file }, [_][]const u8{
        "{\"msgtype\":\"m.image\",\"body\":\"synthetic caption\",\"filename\":\"a.png\",\"url\":\"" ++ mxc ++ "\"," ++
            "\"info\":{\"mimetype\":\"image/png\",\"size\":7,\"w\":2,\"h\":1}}",
        "{\"msgtype\":\"m.file\",\"body\":\"b.pdf\",\"url\":\"" ++ mxc ++ "\"}",
    }, 1..) |content, body, count| {
        var outcome = try client.sendMedia(allocator, .{ .room_id = room_id, .transaction_id = "txn 1", .content = content }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("$sent", outcome.sent.event_id);
        try fixture.expectRequest("PUT", room_path ++ "/send/m.room.message/txn%201");
        try std.testing.expectEqualStrings("application/json", fixture.server.lastHeader("content-type").?);
        try std.testing.expectEqualStrings(body, fixture.server.lastBody());
        try std.testing.expectEqual(2 * count, fixture.requests());
    }

    try oom.sweep(struct {
        fn run(failing: std.mem.Allocator, target: *matrix.SyncClient) !void {
            var outcome = try target.sendMedia(failing, .{ .room_id = room_id, .transaction_id = "t", .content = plain_image }, .{});
            outcome.deinit(failing);
        }
    }.run, .{&client});
}

test "sendMedia refuses encrypted media, invalid content and encrypted rooms" {
    const allocator = std.testing.allocator;
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    var client: matrix.SyncClient = .init(allocator, &fixture.client, &fixture.session);
    defer client.deinit();
    try client.store.restoreRoom(room_id, .{ .membership = .join });
    var sealed = try Sealed.init(sealed_plaintext);
    defer sealed.deinit();

    const valid: matrix.send.MediaMessage = .{ .room_id = room_id, .transaction_id = "t", .content = plain_image };
    var cases: [6]matrix.send.MediaMessage = @splat(valid);
    cases[0].content.source = .{ .encrypted = sealed.file };
    cases[1].content.info.?.thumbnail_source = .{ .encrypted = sealed.file };
    cases[2].content.body = "\xff";
    cases[3].content.info.?.duration = 1;
    cases[4].transaction_id = "..";
    cases[5].room_id = "#alias:example.org";
    for (cases) |message| {
        var outcome = try client.sendMedia(allocator, message, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    var elsewhere = valid;
    elsewhere.room_id = "!other:example.org";
    var not_joined = try client.sendMedia(allocator, elsewhere, .{});
    defer not_joined.deinit(allocator);
    try std.testing.expect(not_joined.failed == .not_joined);
    try std.testing.expectEqual(0, fixture.requests());

    // The store misses the encryption event, but the server knows it.
    try fixture.usePath("/encrypted");
    var on_server = try client.sendMedia(allocator, valid, .{});
    defer on_server.deinit(allocator);
    try std.testing.expect(on_server.failed == .encrypted_room);
    try std.testing.expectEqual(1, fixture.requests());
    try fixture.usePath("/gateway");
    var unknown = try client.sendMedia(allocator, valid, .{});
    defer unknown.deinit(allocator);
    try std.testing.expect(unknown.failed == .encryption_check);
    try std.testing.expectEqual(2, fixture.requests());

    try fixture.usePath("");
    try step(&client.store, null, "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ++ room_id ++ "\":{\"timeline\":{\"events\":[" ++
        "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"event_id\":\"$e\",\"content\":{}}]}}}}}");
    var in_store = try client.sendMedia(allocator, valid, .{});
    defer in_store.deinit(allocator);
    try std.testing.expect(in_store.failed == .encrypted_room);
    try std.testing.expectEqual(2, fixture.requests());
}
