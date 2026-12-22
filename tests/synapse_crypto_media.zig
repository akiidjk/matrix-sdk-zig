//! Encrypted attachment exchange between alice and bob on the disposable Synapse started by `infra/synapse/check_crypto.sh`.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const crypto = @import("matrix_crypto");
const media = matrix.media;
const MediaCache = matrix.MediaCache;
const EncryptedFile = matrix.encrypted_media.EncryptedFile;
const MediaContent = matrix.media_events.MediaContent;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Shared by every request of the probe.
const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(90), .clock = .awake } };
const crypto_passphrase = "synthetic-synapse-crypto-passphrase";
const octet_stream = "application/octet-stream";
const plaintext_bytes = 40 * 1024;

/// Reads the passwords of alice and bob from stdin, one per line.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedBaseUrl;
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');

    const parent_dir = init.environ_map.get("TMPDIR") orelse "/tmp";
    const random = matrix.send.newTransactionId(init.io);
    const work_dir = try std.fs.path.join(init.gpa, &.{ parent_dir, &random });
    defer init.gpa.free(work_dir);
    const permissions: std.Io.File.Permissions = if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;
    try std.Io.Dir.cwd().createDir(init.io, work_dir, permissions);
    defer std.Io.Dir.cwd().deleteTree(init.io, work_dir) catch {};
    const cache_dir = try std.fs.path.join(init.gpa, &.{ work_dir, "media" });
    defer init.gpa.free(cache_dir);
    var cache = try MediaCache.open(init.gpa, init.io, cache_dir, .{});
    defer cache.deinit();

    const deadline = timeout.toDeadline(init.io);
    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();

    var alice: Account = undefined;
    try alice.init(init.gpa, &http, args[1], accounts.alice, lines.next() orelse return error.MissingPassword, work_dir, deadline);
    defer alice.deinit();
    var bob: Account = undefined;
    try bob.init(init.gpa, &http, args[1], accounts.bob, lines.next() orelse return error.MissingPassword, work_dir, deadline);
    defer bob.deinit();

    try exchange(init.io, &alice, &bob, &cache);
    try alice.logout();
    try bob.logout();
}

fn exchange(io: std.Io, alice: *Account, bob: *Account, cache: *MediaCache) !void {
    const gpa = alice.gpa;

    // Upload device and one-time keys for both accounts.
    try alice.flushCrypto(io);
    try bob.flushCrypto(io);

    const room_id = room: {
        var created = try matrix.rooms.create(alice.http, gpa, &alice.session, .{
            .invite = &.{accounts.bob_id},
            .initial_state = &.{
                \\{"type":"m.room.encryption","state_key":"","content":{"algorithm":"m.megolm.v1.aes-sha2"}}
            },
        }, .{ .timeout = alice.timeout });
        errdefer created.deinit(gpa);
        if (created != .room_id) return error.RoomActionFailed;
        break :room created.room_id;
    };
    defer gpa.free(room_id);
    var joined = try matrix.rooms.join(bob.http, gpa, &bob.session, .{ .room = room_id }, .{ .timeout = bob.timeout });
    defer joined.deinit(gpa);
    if (joined != .room_id) return error.RoomActionFailed;
    try bob.syncUntilJoined(io, room_id);
    try alice.syncUntilJoined(io, room_id);

    var plaintext: [plaintext_bytes]u8 = undefined;
    for (&plaintext, 0..) |*byte, i| byte.* = @truncate(i *% 31 +% i / 251);

    var uploaded = uploaded: {
        var progress: Progress = .{ .total = plaintext.len };
        var reader: std.Io.Reader = .fixed(&plaintext);
        var outcome = try media.uploadEncrypted(alice.http, gpa, &alice.session, &reader, plaintext.len, .{
            .timeout = alice.timeout,
            .progress = progress.callback(),
        });
        errdefer outcome.deinit(gpa);
        if (outcome != .uploaded) return error.UploadFailed;
        try progress.expectComplete();
        break :uploaded outcome;
    };
    defer uploaded.deinit(gpa);
    const file = &uploaded.uploaded;
    try alice.expectCiphertext(file.*, &plaintext);

    try alice.expectPlainRefused(io, room_id, file.url);

    const transaction_id = matrix.send.newTransactionId(io);
    var sent = try alice.crypto_client.sendEncryptedMedia(io, gpa, alice.http, &alice.session, .{ .room_id = room_id, .transaction_id = &transaction_id, .content = .{
        .msgtype = .file,
        .body = "sample file.bin",
        .filename = "sample file.bin",
        .source = .{ .encrypted = file.* },
        .info = .{ .mimetype = octet_stream, .size = plaintext.len },
    } }, .{ .timeout = alice.timeout });
    defer sent.deinit(gpa);
    if (sent != .sent) return error.EncryptedSendFailed;

    const raw = try bob.syncUntilEvent(io, room_id, sent.sent.event_id);
    defer gpa.free(raw);
    var content = try bob.decryptMedia(room_id, raw);
    defer content.deinit(gpa);
    if (content.msgtype != .file or content.source != .encrypted) return error.UnexpectedContent;
    if (!std.mem.eql(u8, content.body, "sample file.bin")) return error.UnexpectedContent;
    const info = content.info orelse return error.UnexpectedContent;
    if (info.size != plaintext.len or !std.mem.eql(u8, info.mimetype orelse "", octet_stream)) return error.UnexpectedContent;
    const received = &content.source.encrypted;
    if (!std.mem.eql(u8, received.url, file.url) or !std.mem.eql(u8, &received.sha256, &file.sha256)) return error.UnexpectedContent;

    try bob.decryptFromCache(io, cache, received.*, &plaintext);
    try bob.decryptWhileDownloading(received.*, &plaintext);
    try bob.decryptInMemory(received.*, &plaintext);

    received.sha256[0] ^= 1;
    try bob.expectHashMismatch(received.*);

    try bob.leave(room_id);
    try alice.leave(room_id);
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
    machine: *crypto.Machine,
    crypto_client: crypto.Client,
    timeout: std.Io.Timeout,

    fn init(self: *Account, gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, user: []const u8, password: []const u8, work_dir: []const u8, deadline: std.Io.Timeout) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = user }, .password = password } },
            .refresh_token = false,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = deadline });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;

        var session = try matrix.auth.Session.fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated);
        errdefer session.deinit(gpa);
        const device_id = session.device_id orelse return error.MissingDeviceId;

        const crypto_path = try std.fmt.allocPrint(gpa, "{s}/{s}-crypto", .{ work_dir, user });
        defer gpa.free(crypto_path);
        const machine = try crypto.Machine.openSqlite(crypto_path, crypto_passphrase, session.user_id, device_id);

        self.* = .{
            .gpa = gpa,
            .http = http,
            .session = session,
            .syncer = .init(gpa, http, &self.session),
            .machine = machine,
            .crypto_client = .init(gpa, machine),
            .timeout = deadline,
        };
    }

    fn deinit(self: *Account) void {
        self.crypto_client.deinit();
        self.syncer.deinit();
        self.machine.deinit() catch @panic("crypto shutdown failed");
        self.session.deinit(self.gpa);
    }

    fn logout(self: *Account) !void {
        var outcome = try self.session.logout(self.http, self.gpa, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .logged_out) return error.LogoutFailed;
    }

    fn leave(self: *Account, room_id: []const u8) !void {
        var outcome = try matrix.rooms.leave(self.http, self.gpa, &self.session, room_id, null, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .done) return error.RoomActionFailed;
    }

    fn flushCrypto(self: *Account, io: std.Io) !void {
        var outcome = try self.crypto_client.flushOutgoingRequests(io, self.gpa, self.http, &self.session, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .flushed) return error.CryptoFlushFailed;
    }

    fn syncOnce(self: *Account, io: std.Io) !matrix.SyncClient.Update {
        var outcome = try self.syncer.next(.{ .timeout_ms = 1000, .timeout = self.timeout });
        errdefer outcome.deinit(self.gpa);
        if (outcome != .updated) return error.SyncFailed;
        const processed = try self.crypto_client.processSyncChanges(io, self.gpa, outcome.updated.response.batch());
        self.gpa.free(processed);
        return outcome.updated;
    }

    fn syncUntilJoined(self: *Account, io: std.Io, room_id: []const u8) !void {
        for (0..15) |_| {
            var update = try self.syncOnce(io);
            update.deinit(self.gpa);
            if (self.syncer.store.room(room_id)) |room| if (room.membership == .join) return;
        }
        return error.RoomNotSynced;
    }

    fn syncUntilEvent(self: *Account, io: std.Io, room_id: []const u8, event_id: []const u8) ![]u8 {
        for (0..15) |_| {
            var update = try self.syncOnce(io);
            defer update.deinit(self.gpa);
            for (update.changes.rooms) |room| {
                if (!std.mem.eql(u8, room.room_id, room_id)) continue;
                for (room.timeline) |entry| {
                    if (std.mem.eql(u8, entry.event_id, event_id)) return self.gpa.dupe(u8, entry.event.bytes);
                }
            }
        }
        return error.EventNotReceived;
    }

    fn decryptMedia(self: *Account, room_id: []const u8, raw: []const u8) !MediaContent {
        var decrypted = try self.crypto_client.decryptRoomEvent(self.http.client.io, self.gpa, room_id, .{ .bytes = raw });
        defer decrypted.deinit(self.gpa);
        const event_type = decrypted.event.object.get("type") orelse return error.MissingType;
        if (event_type != .string or !std.mem.eql(u8, event_type.string, "m.room.message")) return error.UnexpectedEventType;
        const sender = decrypted.encryption_info.object.get("sender") orelse return error.MissingSender;
        if (sender != .string or !std.mem.eql(u8, sender.string, accounts.alice_id)) return error.UnexpectedSender;
        return matrix.media_events.parseFromValue(self.gpa, decrypted.event.object.get("content") orelse return error.MissingContent);
    }

    fn expectPlainRefused(self: *Account, io: std.Io, room_id: []const u8, content_uri: []const u8) !void {
        // Nothing listens there, so any request would fail with another reason.
        var offline = self.session;
        var base_url = "http://127.0.0.1:1".*;
        offline.base_url = &base_url;
        var outcome = try self.crypto_client.sendEncryptedMedia(io, self.gpa, self.http, &offline, .{ .room_id = room_id, .transaction_id = "refused", .content = .{
            .msgtype = .file,
            .body = "never plaintext",
            .source = .{ .plain = try .parse(content_uri) },
        } }, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .failed or outcome.failed != .invalid_request) return error.PlaintextNotRefused;
    }

    /// The server must hold exactly the ciphertext that `file` describes.
    fn expectCiphertext(self: *Account, file: EncryptedFile, plaintext: []const u8) !void {
        var body: std.Io.Writer.Allocating = .init(self.gpa);
        defer body.deinit();
        var outcome = try media.download(self.http, self.gpa, &self.session, file.url, &body.writer, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .downloaded) return error.DownloadFailed;
        const ciphertext = body.written();
        if (ciphertext.len != plaintext.len) return error.UnexpectedSize;
        if (std.mem.eql(u8, ciphertext, plaintext)) return error.PlaintextUploaded;
        var digest: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(ciphertext, &digest, .{});
        if (!std.mem.eql(u8, &digest, &file.sha256)) return error.UnexpectedDigest;
    }

    /// Caches the ciphertext and decrypts it after the cache has verified it.
    fn decryptFromCache(self: *Account, io: std.Io, cache: *MediaCache, file: EncryptedFile, plaintext: []const u8) !void {
        const key: MediaCache.Key = .{ .encrypted_blob = .{ .uri = try file.mxcUri(), .sha256 = file.sha256 } };
        {
            var buffer: [4096]u8 = undefined;
            var staging = try cache.beginWrite(io, key, octet_stream, &buffer);
            defer staging.abort();
            var outcome = try media.download(self.http, self.gpa, &self.session, file.url, staging.writer(), .{ .timeout = self.timeout });
            defer outcome.deinit(self.gpa);
            if (outcome != .downloaded) return error.DownloadFailed;
            _ = try staging.commit(file.sha256);
        }
        var cached = try cache.getAlloc(self.gpa, io, key, plaintext.len) orelse return error.NotCached;
        defer cached.deinit(self.gpa);
        if (std.mem.eql(u8, cached.bytes, plaintext)) return error.PlaintextCached;

        var material = file.toMaterial();
        defer material.deinit();
        var reader: std.Io.Reader = .fixed(cached.bytes);
        var decrypted: std.Io.Writer.Allocating = .init(self.gpa);
        defer decrypted.deinit();
        _ = try matrix.encrypted_media.decryptStream(material, &reader, &decrypted.writer);
        if (!std.mem.eql(u8, decrypted.written(), plaintext)) return error.UnexpectedContent;
    }

    fn decryptWhileDownloading(self: *Account, file: EncryptedFile, plaintext: []const u8) !void {
        var staging: std.Io.Writer.Allocating = .init(self.gpa);
        defer staging.deinit();
        var outcome = try media.downloadEncrypted(self.http, self.gpa, &self.session, file, &staging.writer, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .downloaded) return error.DownloadFailed;
        if (!std.mem.eql(u8, staging.written(), plaintext)) return error.UnexpectedContent;
    }

    fn decryptInMemory(self: *Account, file: EncryptedFile, plaintext: []const u8) !void {
        var outcome = try media.downloadEncryptedAlloc(self.http, self.gpa, &self.session, file, .{ .timeout = self.timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .decrypted) return error.DownloadFailed;
        if (!std.mem.eql(u8, outcome.decrypted, plaintext)) return error.UnexpectedContent;
    }

    fn expectHashMismatch(self: *Account, file: EncryptedFile) !void {
        var staging: std.Io.Writer.Allocating = .init(self.gpa);
        defer staging.deinit();
        var streamed = try media.downloadEncrypted(self.http, self.gpa, &self.session, file, &staging.writer, .{ .timeout = self.timeout });
        defer streamed.deinit(self.gpa);
        if (streamed != .failed or streamed.failed != .hash_mismatch) return error.TamperingNotDetected;
        var buffered = try media.downloadEncryptedAlloc(self.http, self.gpa, &self.session, file, .{ .timeout = self.timeout });
        defer buffered.deinit(self.gpa);
        if (buffered != .failed or buffered.failed != .hash_mismatch) return error.TamperingNotDetected;
    }
};
