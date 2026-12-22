//! Transfers media between alice and bob on the disposable Synapse started by `infra/synapse/check.sh`.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const media = matrix.media;
const MediaCache = matrix.MediaCache;

/// Shared by every request of the probe.
const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(60), .clock = .awake } };

const octet_stream = "application/octet-stream";
const payload_bytes = 40 * 1024;

/// 32x32 RGB, one color. Synapse makes thumbnails only of images that Pillow can decode.
const png = "\x89PNG\r\n\x1a\n" ++
    "\x00\x00\x00\x0dIHDR\x00\x00\x00\x20\x00\x00\x00\x20\x08\x02\x00\x00\x00\xfc\x18\xed\xa3" ++
    "\x00\x00\x00\x2aIDAT\x78\xda\x63\x50\x68\x38\x40\x53\xc4\x30\x6a\xc1\xa8\x05\xa3\x16\x8c\x5a\x30\x6a\xc1\xa8\x05" ++
    "\xa3\x16\x8c\x5a\x30\x6a\xc1\xa8\x05\xa3\x16\x0c\x15\x0b\x00\x80\x39\x80\x4c\x1d\x6e\xda\x99" ++
    "\x00\x00\x00\x00IEND\xae\x42\x60\x82";

/// Reads the passwords of alice and bob from stdin, one per line.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedBaseUrl;
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');
    const alice_password = lines.next() orelse return error.MissingPassword;
    const bob_password = lines.next() orelse return error.MissingPassword;

    const random = matrix.send.newTransactionId(init.io);
    const cache_dir = try std.fs.path.join(init.gpa, &.{ init.environ_map.get("TMPDIR") orelse "/tmp", &random });
    defer init.gpa.free(cache_dir);
    defer std.Io.Dir.cwd().deleteTree(init.io, cache_dir) catch {};
    var cache = try MediaCache.open(init.gpa, init.io, cache_dir, .{});
    defer cache.deinit();

    const deadline = timeout.toDeadline(init.io);
    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();
    var alice: Account = undefined;
    try alice.init(init.gpa, &http, args[1], accounts.alice, alice_password, deadline);
    defer alice.deinit();
    var bob: Account = undefined;
    try bob.init(init.gpa, &http, args[1], accounts.bob, bob_password, deadline);
    defer bob.deinit();

    var payload: [payload_bytes]u8 = undefined;
    for (&payload, 0..) |*byte, i| byte.* = @truncate(i *% 31 +% i / 251);

    const content_uri = try uploadAndCache(init.io, &alice, &bob, &cache, &payload);
    defer init.gpa.free(content_uri);
    {
        var revoked: Account = undefined;
        try revoked.init(init.gpa, &http, args[1], accounts.bob, bob_password, deadline);
        defer revoked.deinit();
        try revoked.logout();
        try revoked.expectUnknownToken(content_uri);
    }
    try createThenUpload(&alice, &bob);
    try thumbnail(init.io, &alice, &bob, &cache);
    try sendFile(init.io, &alice, &bob, content_uri, &payload);
    try alice.logout();
    try bob.logout();
}

/// Returns the URI of the uploaded payload.
fn uploadAndCache(io: std.Io, alice: *Account, bob: *Account, cache: *MediaCache, payload: []const u8) ![]u8 {
    const gpa = alice.gpa;
    var config = try media.getConfig(alice.http, gpa, &alice.session, .{ .timeout = alice.timeout });
    defer config.deinit(gpa);
    if (config != .config) return error.ConfigFailed;
    const max_upload_size = config.config.max_upload_size orelse return error.MissingUploadLimit;
    if (max_upload_size == 0) return error.MissingUploadLimit;

    var progress: Progress = .{ .total = payload.len };
    const content_uri = try alice.upload(payload, .{
        .content_type = octet_stream,
        .filename = "sample file.bin",
        .max_upload_size = max_upload_size,
        .timeout = alice.timeout,
        .progress = progress.callback(),
    });
    errdefer gpa.free(content_uri);
    try progress.expectComplete();

    const key: MediaCache.Key = .{ .original = try .parse(content_uri) };
    {
        var buffer: [4096]u8 = undefined;
        var staging = try cache.beginWrite(io, key, octet_stream, &buffer);
        defer staging.abort();
        var outcome = try media.download(bob.http, gpa, &bob.session, content_uri, staging.writer(), .{ .timeout = bob.timeout });
        defer outcome.deinit(gpa);
        try expectMeta(outcome, payload.len, octet_stream);
        _ = try staging.commit(null);
    }
    var cached = try cache.getAlloc(gpa, io, key, payload.len) orelse return error.NotCached;
    defer cached.deinit(gpa);
    if (!std.mem.eql(u8, cached.bytes, payload)) return error.UnexpectedContent;
    if (!std.mem.eql(u8, cached.content_type orelse "", octet_stream)) return error.UnexpectedContentType;

    var streamed: std.Io.Writer.Allocating = .init(gpa);
    defer streamed.deinit();
    var meta = try cache.readToWriter(gpa, io, key, &streamed.writer, payload.len) orelse return error.NotCached;
    defer meta.deinit(gpa);
    if (meta.size != payload.len or !std.mem.eql(u8, streamed.written(), payload)) return error.UnexpectedContent;
    if (!std.mem.eql(u8, meta.content_type orelse "", octet_stream)) return error.UnexpectedContentType;

    var renamed: std.Io.Writer.Allocating = .init(gpa);
    defer renamed.deinit();
    var outcome = try media.download(bob.http, gpa, &bob.session, content_uri, &renamed.writer, .{ .file_name = "downloaded.bin", .timeout = bob.timeout });
    defer outcome.deinit(gpa);
    try expectMeta(outcome, payload.len, octet_stream);
    if (!std.mem.eql(u8, renamed.written(), payload)) return error.UnexpectedContent;
    const disposition = outcome.downloaded.content_disposition orelse return error.MissingContentDisposition;
    if (std.mem.find(u8, disposition, "downloaded.bin") == null) return error.UnexpectedContentDisposition;
    return content_uri;
}

fn createThenUpload(alice: *Account, bob: *Account) !void {
    const gpa = alice.gpa;
    var created = try media.create(alice.http, gpa, &alice.session, .{ .timeout = alice.timeout });
    defer created.deinit(gpa);
    if (created != .created) return error.CreateFailed;
    const content_uri = created.created.content_uri;

    const content = "synthetic content uploaded later";
    var reader: std.Io.Reader = .fixed(content);
    var uploaded = try media.uploadCreated(alice.http, gpa, &alice.session, content_uri, &reader, content.len, .{ .timeout = alice.timeout });
    defer uploaded.deinit(gpa);
    if (uploaded != .done) return error.UploadFailed;
    try bob.expectDownload(content_uri, content);

    const replacement = "synthetic replacement";
    reader = .fixed(replacement);
    var refused = try media.uploadCreated(alice.http, gpa, &alice.session, content_uri, &reader, replacement.len, .{ .timeout = alice.timeout });
    defer refused.deinit(gpa);
    if (refused != .failed) return error.MediaOverwritten;
    try expectMatrixError(refused.failed, 409, "M_CANNOT_OVERWRITE_MEDIA");
    try bob.expectDownload(content_uri, content);
}

fn thumbnail(io: std.Io, alice: *Account, bob: *Account, cache: *MediaCache) !void {
    const gpa = alice.gpa;
    const content_uri = try alice.upload(png, .{ .content_type = "image/png", .filename = "square.png", .timeout = alice.timeout });
    defer gpa.free(content_uri);

    const key: MediaCache.Key = .{ .thumbnail = .{ .uri = try .parse(content_uri), .width = 16, .height = 16, .method = .scale } };
    const size = size: {
        var buffer: [1024]u8 = undefined;
        var staging = try cache.beginWrite(io, key, "image/png", &buffer);
        defer staging.abort();
        var outcome = try media.thumbnail(bob.http, gpa, &bob.session, content_uri, staging.writer(), .{
            .width = 16,
            .height = 16,
            .method = .scale,
            .timeout = bob.timeout,
        });
        defer outcome.deinit(gpa);
        if (outcome != .downloaded) return error.ThumbnailFailed;
        const written = outcome.downloaded.bytes_written;
        if (written == 0) return error.EmptyThumbnail;
        try expectMeta(outcome, written, "image/png");
        _ = try staging.commit(null);
        break :size written;
    };
    var cached = try cache.getAlloc(gpa, io, key, size) orelse return error.NotCached;
    defer cached.deinit(gpa);
    if (cached.bytes.len != size or !std.mem.startsWith(u8, cached.bytes, png[0..8])) return error.UnexpectedContent;
    if (!std.mem.eql(u8, cached.content_type orelse "", "image/png")) return error.UnexpectedContentType;
    if (try cache.contains(io, .{ .original = try .parse(content_uri) })) return error.ThumbnailCachedAsOriginal;
}

fn sendFile(io: std.Io, alice: *Account, bob: *Account, content_uri: []const u8, payload: []const u8) !void {
    const gpa = alice.gpa;
    const room_id = room: {
        var created = try matrix.rooms.create(alice.http, gpa, &alice.session, .{ .preset = .private_chat, .invite = &.{accounts.bob_id} }, .{ .timeout = alice.timeout });
        errdefer created.deinit(gpa);
        if (created != .room_id) return error.RoomActionFailed;
        break :room created.room_id;
    };
    defer gpa.free(room_id);
    var joined = try matrix.rooms.join(bob.http, gpa, &bob.session, .{ .room = room_id }, .{ .timeout = bob.timeout });
    defer joined.deinit(gpa);
    if (joined != .room_id) return error.RoomActionFailed;
    try bob.syncUntilJoined(room_id, null);
    try alice.syncUntilJoined(room_id, null);

    const content: matrix.media_events.MediaContent = .{
        .msgtype = .file,
        .body = "sample file.bin",
        .filename = "sample file.bin",
        .source = .{ .plain = try .parse(content_uri) },
        .info = .{ .mimetype = octet_stream, .size = payload.len },
    };
    const transaction_id = matrix.send.newTransactionId(io);
    var outcome = try alice.syncer.sendMedia(gpa, .{ .room_id = room_id, .transaction_id = &transaction_id, .content = content }, .{ .timeout = alice.timeout });
    defer outcome.deinit(gpa);
    if (outcome != .sent) return error.SendFailed;

    var received = try bob.receiveMedia(room_id, outcome.sent.event_id);
    defer received.deinit(gpa);
    if (received.msgtype != .file or received.source != .plain) return error.UnexpectedContent;
    if (!std.mem.eql(u8, received.body, content.body)) return error.UnexpectedContent;
    const info = received.info orelse return error.UnexpectedContent;
    if (info.size != payload.len or !std.mem.eql(u8, info.mimetype orelse "", octet_stream)) return error.UnexpectedContent;
    try bob.expectDownload(received.source.plain.bytes, payload);

    try alice.enableEncryption(room_id);
    // Alice has not synced the event, so only the server knows about it.
    if (alice.syncer.store.room(room_id).?.stateEvent("m.room.encryption", "") != null) return error.StoreNotStale;
    try alice.expectEncryptedRoom(room_id, content);
    try alice.syncUntilJoined(room_id, "m.room.encryption");
    try alice.expectEncryptedRoom(room_id, content);

    try bob.leave(room_id);
    try alice.leave(room_id);
}

fn expectMeta(outcome: media.DownloadOutcome, size: u64, content_type: []const u8) !void {
    if (outcome != .downloaded) return error.DownloadFailed;
    const meta = outcome.downloaded;
    if (meta.bytes_written != size) return error.UnexpectedSize;
    if (!std.mem.eql(u8, meta.content_type orelse "", content_type)) return error.UnexpectedContentType;
}

fn expectMatrixError(reason: media.Failure, status: u16, errcode: []const u8) !void {
    if (reason != .matrix_error) return error.UnexpectedFailure;
    const err = reason.matrix_error.value;
    if (err.status != status or !std.mem.eql(u8, err.errcode, errcode)) return error.UnexpectedMatrixError;
}

const Progress = struct {
    total: u64,
    transferred: u64 = 0,
    reports: usize = 0,
    valid: bool = true,

    fn callback(self: *Progress) matrix.HttpClient.ProgressCallback {
        return .{ .context = self, .on_progress = onProgress };
    }

    fn onProgress(context: ?*anyopaque, progress: matrix.HttpClient.Progress) void {
        const self: *Progress = @ptrCast(@alignCast(context.?));
        if (progress.bytes_transferred <= self.transferred or progress.total_bytes != self.total) self.valid = false;
        self.transferred = progress.bytes_transferred;
        self.reports += 1;
    }

    fn expectComplete(self: Progress) !void {
        if (!self.valid or self.transferred != self.total or self.reports < 2) return error.UnexpectedProgress;
    }
};

const Account = struct {
    gpa: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: matrix.auth.Session,
    syncer: matrix.SyncClient,
    timeout: std.Io.Timeout,

    fn init(self: *Account, gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, user: []const u8, password: []const u8, deadline: std.Io.Timeout) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = user }, .password = password } },
            .refresh_token = false,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = deadline });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;
        self.* = .{
            .gpa = gpa,
            .http = http,
            .session = try .fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated),
            .syncer = .init(gpa, http, &self.session),
            .timeout = deadline,
        };
    }

    fn deinit(self: *Account) void {
        self.syncer.deinit();
        self.session.deinit(self.gpa);
    }

    fn logout(self: *Account) !void {
        var outcome = try self.session.logout(self.http, self.gpa, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .logged_out) return error.LogoutFailed;
    }

    fn upload(self: *Account, bytes: []const u8, options: media.UploadOptions) ![]u8 {
        var reader: std.Io.Reader = .fixed(bytes);
        var outcome = try media.upload(self.http, self.gpa, &self.session, &reader, bytes.len, options);
        switch (outcome) {
            .uploaded => |content_uri| return content_uri,
            .failed => |*reason| {
                reason.deinit();
                return error.UploadFailed;
            },
        }
    }

    fn expectDownload(self: *Account, content_uri: []const u8, expected: []const u8) !void {
        var body: std.Io.Writer.Allocating = .init(self.gpa);
        defer body.deinit();
        var outcome = try media.download(self.http, self.gpa, &self.session, content_uri, &body.writer, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        try expectMeta(outcome, expected.len, octet_stream);
        if (!std.mem.eql(u8, body.written(), expected)) return error.UnexpectedContent;
    }

    fn expectUnknownToken(self: *Account, content_uri: []const u8) !void {
        var body: std.Io.Writer.Allocating = .init(self.gpa);
        defer body.deinit();
        var outcome = try media.download(self.http, self.gpa, &self.session, content_uri, &body.writer, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .failed or body.written().len != 0) return error.RevokedTokenAccepted;
        try expectMatrixError(outcome.failed, 401, "M_UNKNOWN_TOKEN");
    }

    fn expectEncryptedRoom(self: *Account, room_id: []const u8, content: matrix.media_events.MediaContent) !void {
        var outcome = try self.syncer.sendMedia(self.gpa, .{ .room_id = room_id, .transaction_id = "refused", .content = content }, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .failed or outcome.failed != .encrypted_room) return error.UnsafeSend;
    }

    fn next(self: *Account) !matrix.SyncClient.Update {
        var outcome = try self.syncer.next(.{ .timeout_ms = 1000, .timeout = self.timeout });
        switch (outcome) {
            .updated => |update| return update,
            .failed => |*reason| {
                reason.deinit();
                return error.SyncFailed;
            },
        }
    }

    fn syncUntilJoined(self: *Account, room_id: []const u8, state_type: ?[]const u8) !void {
        for (0..10) |_| {
            var update = try self.next();
            update.deinit(self.gpa);
            const room = self.syncer.store.room(room_id) orelse continue;
            if (room.membership == .join and (state_type == null or room.stateEvent(state_type.?, "") != null)) return;
        }
        return error.RoomNotSynced;
    }

    fn receiveMedia(self: *Account, room_id: []const u8, event_id: []const u8) !matrix.media_events.MediaContent {
        for (0..10) |_| {
            var update = try self.next();
            defer update.deinit(self.gpa);
            for (update.changes.rooms) |room| {
                if (!std.mem.eql(u8, room.room_id, room_id)) continue;
                for (room.timeline) |entry| {
                    if (!std.mem.eql(u8, entry.event_id, event_id)) continue;
                    var event = try entry.event.decode(self.gpa);
                    defer event.deinit();
                    if (!std.mem.eql(u8, event.value.event_type, "m.room.message")) return error.UnexpectedEventType;
                    return matrix.media_events.parseFromValue(self.gpa, event.value.raw.object.get("content").?);
                }
            }
        }
        return error.MessageNotReceived;
    }

    fn leave(self: *Account, room_id: []const u8) !void {
        var outcome = try matrix.rooms.leave(self.http, self.gpa, &self.session, room_id, null, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .done) return error.RoomActionFailed;
    }

    /// The SDK has no endpoint for state events yet.
    fn enableEncryption(self: *Account, room_id: []const u8) !void {
        const url = try std.fmt.allocPrint(self.gpa, "{s}/_matrix/client/v3/rooms/{f}/state/m.room.encryption/", .{
            self.session.base_url,
            std.fmt.alt(std.Uri.Component{ .raw = room_id }, .formatPath),
        });
        defer self.gpa.free(url);
        const bearer = try std.fmt.allocPrint(self.gpa, "Bearer {s}", .{self.session.access_token});
        defer {
            std.crypto.secureZero(u8, bearer);
            self.gpa.free(bearer);
        }
        var response = try self.http.put(self.gpa, url, "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}", .{
            .content_type = matrix.HttpClient.json_content_type,
            .timeout = self.timeout,
            .headers = &.{.{ .name = "authorization", .value = bearer }},
            .credential_policy = .allow_loopback_http,
        });
        defer response.deinit(self.gpa);
        if (response.status != 200) return error.RoomActionFailed;
    }
};
