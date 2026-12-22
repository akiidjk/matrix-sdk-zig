//! Backup, secret storage and history recovery of alice on a new device, on the disposable Synapse started by `infra/synapse/check_crypto.sh`.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const crypto = @import("matrix_crypto");

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } };
const crypto_passphrase = "synthetic-synapse-crypto-passphrase";
/// The room key is replaced before every second message.
const history = [_][]const u8{ "synthetic one", "synthetic two", "synthetic three", "synthetic four", "synthetic five" };

/// Reads the password of alice from the first line of stdin.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedBaseUrl;
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');
    const password = lines.next() orelse return error.MissingPassword;

    const parent_dir = init.environ_map.get("TMPDIR") orelse "/tmp";
    const random = matrix.send.newTransactionId(init.io);
    const work_dir = try std.fs.path.join(init.gpa, &.{ parent_dir, &random });
    defer init.gpa.free(work_dir);
    const permissions: std.Io.File.Permissions = if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;
    try std.Io.Dir.cwd().createDir(init.io, work_dir, permissions);
    defer std.Io.Dir.cwd().deleteTree(init.io, work_dir) catch {};

    const gpa = init.gpa;
    const io = init.io;
    var http = matrix.HttpClient.init(gpa, io);
    defer http.deinit();
    var first: Device = undefined;
    try first.init(io, gpa, &http, args[1], password, work_dir);
    defer first.deinit();
    try first.bootstrap(password);
    const room_id = try createRoom(&first);
    defer gpa.free(room_id);
    for (history, 0..) |body, index| {
        if (index % 2 == 0) try first.machine.?.invalidateGroupSession(room_id);
        const txn_id = matrix.send.newTransactionId(io);
        var sent = try first.client.sendEncryptedText(io, gpa, &http, &first.session, .{ .room_id = room_id, .transaction_id = &txn_id, .body = body }, .{ .timeout = timeout });
        defer sent.deinit(gpa);
        if (sent != .sent) return error.EncryptedSendFailed;
    }

    var key = try crypto.backup.RecoveryKey.create(gpa);
    defer key.deinit(gpa);
    const version = try first.setUpRecovery(&key);
    defer gpa.free(version);

    var second: Device = undefined;
    try second.init(io, gpa, &http, args[1], password, work_dir);
    defer second.deinit();
    if (try second.readHistory(room_id) != 0) return error.HistoryReadableTooEarly;
    {
        var other = try crypto.backup.RecoveryKey.create(gpa);
        defer other.deinit(gpa);
        var refused = try second.client.recover(io, gpa, &http, &second.session, other.recovery_key, .{ .timeout = timeout });
        defer refused.deinit(gpa);
        if (refused != .failed or refused.failed != .wrong_recovery_key) return error.WrongRecoveryKeyAccepted;
    }
    {
        var recovered = try second.client.recover(io, gpa, &http, &second.session, key.recovery_key, .{ .timeout = timeout });
        defer recovered.deinit(gpa);
        if (recovered != .recovered) return error.RecoveryFailed;
        if (recovered.recovered.backup != .recovered) return error.BackupNotRecovered;
        if (recovered.recovered.cross_signing != .recovered) return error.CrossSigningNotRecovered;
    }
    // One room first, then everything: the second download has nothing new.
    for ([_]?[]const u8{ room_id, null }, [_]usize{ 3, 0 }) |room, imported| {
        var restored = try second.client.restoreRoomKeys(io, gpa, &http, &second.session, .{ .room_id = room, .timeout = timeout });
        defer restored.deinit(gpa);
        if (restored != .restored) return error.RestoreFailed;
        if (restored.restored.imported != imported or restored.restored.total != 3 or restored.restored.failed != 0) return error.UnexpectedImport;
    }
    if (try second.readHistory(room_id) != history.len) return error.HistoryNotReadable;
    try second.reopen();
    if (try second.readHistory(room_id) != history.len) return error.HistoryLostAfterReopen;
    const status = try second.client.backupStatus(io, gpa);
    defer status.deinit();
    if (!std.mem.eql(u8, version, status.value.version orelse return error.BackupDisabledAfterReopen)) return error.WrongBackupVersion;
    if (status.value.total != 3 or status.value.backed_up != 3) return error.UnexpectedKeyCounts;
    try first.expectTrusted(&second);

    for ([_][]const u8{ "999999", version }, [_]std.meta.Tag(crypto.backup.DeleteOutcome){ .no_backup, .deleted }) |id, expected| {
        var deleted = try second.client.deleteBackup(io, gpa, &http, &second.session, id, .{ .timeout = timeout });
        defer deleted.deinit(gpa);
        // Tuwunel 2.1.1 answers 200 for an unknown version, although the specification asks for 404.
        if (deleted != expected and (accounts.is_synapse or deleted != .deleted)) return error.UnexpectedDeletion;
    }
    var gone = try second.client.serverBackup(io, gpa, &http, &second.session, .{ .timeout = timeout });
    defer gone.deinit(gpa);
    if (gone != .no_backup) return error.BackupNotDeleted;

    try second.logout();
    try first.logout();
}

fn createRoom(device: *Device) ![]u8 {
    const gpa = device.gpa;
    const url = try std.fmt.allocPrint(gpa, "{s}/_matrix/client/v3/createRoom", .{device.session.base_url});
    defer gpa.free(url);
    const bearer = try std.fmt.allocPrint(gpa, "Bearer {s}", .{device.session.access_token});
    defer {
        std.crypto.secureZero(u8, bearer);
        gpa.free(bearer);
    }
    var response = try device.http.post(gpa, url,
        \\{"initial_state":[{"type":"m.room.encryption","state_key":"","content":{"algorithm":"m.megolm.v1.aes-sha2"}}]}
    , .{
        .content_type = matrix.HttpClient.json_content_type,
        .timeout = timeout,
        .headers = &.{.{ .name = "authorization", .value = bearer }},
        .credential_policy = .allow_loopback_http,
    });
    defer response.deinit(gpa);
    if (response.status != 200) return error.RoomCreationFailed;
    const created = try matrix.parseJson(gpa, response.body);
    defer created.deinit();
    return gpa.dupe(u8, created.value.object.get("room_id").?.string);
}

const Device = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: matrix.auth.Session,
    crypto_path: []u8,
    machine: ?*crypto.Machine,
    client: crypto.Client,

    fn init(self: *Device, io: std.Io, gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, password: []const u8, work_dir: []const u8) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = accounts.alice }, .password = password } },
            .refresh_token = false,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;
        var session = try matrix.auth.Session.fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated);
        errdefer session.deinit(gpa);
        const device_id = session.device_id orelse return error.MissingDeviceId;
        const crypto_path = try std.fs.path.join(gpa, &.{ work_dir, device_id });
        errdefer gpa.free(crypto_path);
        const machine = try crypto.Machine.openSqlite(crypto_path, crypto_passphrase, session.user_id, device_id);
        self.* = .{ .io = io, .gpa = gpa, .http = http, .session = session, .crypto_path = crypto_path, .machine = machine, .client = .init(gpa, machine) };
    }

    fn deinit(self: *Device) void {
        self.client.deinit();
        if (self.machine) |machine| machine.deinit() catch @panic("crypto shutdown failed");
        self.gpa.free(self.crypto_path);
        self.session.deinit(self.gpa);
    }

    fn reopen(self: *Device) !void {
        const machine = self.machine.?;
        self.machine = null;
        try machine.deinit();
        self.machine = try crypto.Machine.openSqlite(self.crypto_path, crypto_passphrase, self.session.user_id, self.session.device_id.?);
        self.client.deinit();
        self.client = .init(self.gpa, self.machine.?);
    }

    /// Replaces the identity that an earlier probe may have left, which requires the password.
    fn bootstrap(self: *Device, password: []const u8) !void {
        var outcome = try self.client.bootstrapCrossSigning(self.io, self.gpa, self.http, &self.session, .{ .reset = true, .timeout = timeout });
        defer outcome.deinit(self.gpa);
        if (outcome == .uploaded) return;
        if (outcome != .uia_required) return error.BootstrapFailed;
        var repeated = try self.client.bootstrapCrossSigning(self.io, self.gpa, self.http, &self.session, .{ .reset = true, .timeout = timeout, .auth = .{ .password = .{
            .user = self.session.user_id,
            .password = password,
            .session = outcome.uia_required.session orelse return error.MissingUiaSession,
        } } });
        defer repeated.deinit(self.gpa);
        if (repeated != .uploaded) return error.BootstrapFailed;
    }

    /// An interrupted run on a real server leaves its backup, which blocks a new one.
    fn deleteOldBackup(self: *Device) !void {
        var found = try self.client.serverBackup(self.io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer found.deinit(self.gpa);
        if (found == .no_backup) return;
        if (found != .found) return error.BackupNotRead;
        var deleted = try self.client.deleteBackup(self.io, self.gpa, self.http, &self.session, found.found.version.fields().version, .{ .timeout = timeout });
        defer deleted.deinit(self.gpa);
        if (deleted != .deleted) return error.BackupNotDeleted;
    }

    /// Returns the owned backup version after uploading every room key and every secret.
    fn setUpRecovery(self: *Device, key: *const crypto.backup.RecoveryKey) ![]u8 {
        if (!accounts.is_synapse) try self.deleteOldBackup();
        var created = try self.client.createBackup(self.io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer created.deinit(self.gpa);
        if (created != .created) return error.BackupNotCreated;
        var stored = try self.client.setUpSecretStorage(self.io, self.gpa, self.http, &self.session, key, .{ .replace = !accounts.is_synapse, .timeout = timeout });
        defer stored.deinit(self.gpa);
        if (stored != .stored or stored.stored.count() != 4) return error.SecretsNotStored;
        var uploaded = try self.client.backUpRoomKeys(self.io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer uploaded.deinit(self.gpa);
        if (uploaded != .complete) return error.RoomKeysNotUploaded;

        var found = try self.client.serverBackup(self.io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer found.deinit(self.gpa);
        if (found != .found) return error.BackupNotFound;
        if (found.found.version.fields().count != 3) return error.UnexpectedServerCount;
        if (!(found.found.verification orelse return error.BackupNotVerified).is_trusted) return error.BackupNotTrusted;
        return self.gpa.dupe(u8, created.created);
    }

    /// Fetches the whole room history and returns how many messages this device can decrypt. Every
    /// other message must lack its key, and the decrypted ones must be `history`, newest first.
    fn readHistory(self: *Device, room_id: []const u8) !usize {
        var syncer: matrix.SyncClient = .init(self.gpa, self.http, &self.session);
        defer syncer.deinit();
        var outcome = try syncer.next(.{ .timeout_ms = 0, .timeout = timeout });
        switch (outcome) {
            .failed => |*reason| {
                reason.deinit();
                return error.SyncFailed;
            },
            .updated => {},
        }
        defer outcome.updated.deinit(self.gpa);
        var from = try self.gpa.dupe(u8, outcome.updated.response.batch().next_batch);
        defer self.gpa.free(from);

        var seen: usize = 0;
        var readable: usize = 0;
        while (true) {
            var answer = try matrix.messages.get(self.http, self.gpa, &self.session, .{ .room_id = room_id, .from = from, .dir = .backward, .limit = 3 }, .{ .timeout = timeout });
            defer answer.deinit(self.gpa);
            if (answer != .received) return error.HistoryNotFetched;
            const page = answer.received.page();
            for (page.chunk) |event| {
                const doc = try matrix.parseJson(self.gpa, event.bytes);
                defer doc.deinit();
                if (!std.mem.eql(u8, doc.value.object.get("type").?.string, "m.room.encrypted")) continue;
                seen += 1;
                if (seen > history.len) return error.UnexpectedMessage;
                var decrypted = self.client.decryptRoomEvent(self.io, self.gpa, room_id, event) catch |err| switch (err) {
                    error.CryptoError => continue,
                    else => return err,
                };
                defer decrypted.deinit(self.gpa);
                const body = decrypted.event.object.get("content").?.object.get("body").?.string;
                if (!std.mem.eql(u8, body, history[history.len - seen])) return error.WrongMessage;
                readable += 1;
            }
            const end = page.end orelse break;
            const next = try self.gpa.dupe(u8, end);
            self.gpa.free(from);
            from = next;
        }
        if (seen != history.len) return error.IncompleteHistory;
        return readable;
    }

    /// Queries our own devices. The recovered identity must have signed `other`.
    fn expectTrusted(self: *Device, other: *const Device) !void {
        const users = try std.json.Stringify.valueAlloc(self.gpa, &[_][]const u8{self.session.user_id}, .{});
        defer self.gpa.free(users);
        const requests = try self.machine.?.queryKeys(self.gpa, users);
        defer self.gpa.free(requests);
        try self.client.queueRequests(self.io, requests);
        var sent = try self.client.sendQueuedRequests(self.io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer sent.deinit(self.gpa);
        if (sent != .flushed) return error.KeyQueryFailed;
        const devices = try self.client.userDevices(self.io, self.gpa, self.session.user_id);
        defer devices.deinit();
        for (devices.value) |device| {
            if (std.mem.eql(u8, device.device_id, other.session.device_id.?) and device.is_cross_signing_trusted) return;
        }
        return error.RecoveredDeviceNotTrusted;
    }

    fn logout(self: *Device) !void {
        var outcome = try self.session.logout(self.http, self.gpa, .{ .timeout = timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .logged_out) return error.LogoutFailed;
    }
};
