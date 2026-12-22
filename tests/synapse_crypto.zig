//! Two-user E2EE exchange between alice and bob on the disposable Synapse started by `infra/synapse/check_crypto.sh`.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const Store = @import("matrix_sqlite").Store;
const crypto = @import("matrix_crypto");

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } };
const crypto_passphrase = "synthetic-synapse-crypto-passphrase";

comptime {
    // This probe is built like an application.
    if (@typeInfo(crypto.endpoints).@"struct".decl_names.len != 0) @compileError("matrix_crypto.endpoints is public");
}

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

    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();

    var alice: Account = undefined;
    try alice.init(init.io, init.gpa, &http, args[1], accounts.alice, lines.next() orelse return error.MissingPassword, work_dir);
    defer alice.deinit();
    var bob: Account = undefined;
    try bob.init(init.io, init.gpa, &http, args[1], accounts.bob, lines.next() orelse return error.MissingPassword, work_dir);
    defer bob.deinit();

    try exchange(init.io, &alice, &bob);
    try alice.logout();
    try bob.logout();
}

fn exchange(io: std.Io, alice: *Account, bob: *Account) !void {
    const gpa = alice.gpa;

    // Upload device and one-time keys for both accounts.
    try alice.flushCrypto(io);
    try bob.flushCrypto(io);

    // Create an encrypted room inviting Bob.
    const room_id = room: {
        const created = try alice.call(.POST, "createRoom", "{\"invite\":[\"" ++ accounts.bob_id ++ "\"]," ++
            \\"initial_state":[{"type":"m.room.encryption","state_key":"","content":{"algorithm":"m.megolm.v1.aes-sha2"}}]}
        );
        defer created.deinit();
        break :room try gpa.dupe(u8, created.value.object.get("room_id").?.string);
    };
    defer gpa.free(room_id);

    try bob.syncUntilJoined(io, room_id, .invite);
    const join_path = try std.fmt.allocPrint(gpa, "rooms/{f}/join", .{std.fmt.alt(std.Uri.Component{ .raw = room_id }, .formatPath)});
    defer gpa.free(join_path);
    (try bob.call(.POST, join_path, "{}")).deinit();
    try bob.syncUntilJoined(io, room_id, .join);
    try alice.syncUntilJoined(io, room_id, .join);

    // Plaintext sendText must still refuse the encrypted room.
    var refused = try bob.syncer.sendText(gpa, .{
        .room_id = room_id,
        .transaction_id = "refuse-plain",
        .body = "never plaintext",
    }, .{ .timeout = timeout });
    defer refused.deinit(gpa);
    if (refused != .failed or refused.failed != .encrypted_room) return error.PlaintextNotRefused;

    // Alice sends first encrypted text message via real Synapse endpoints.
    const txn1 = matrix.send.newTransactionId(io);
    var first_sent = try alice.crypto_client.sendEncryptedText(io, gpa, alice.http, &alice.session, .{ .room_id = room_id, .transaction_id = &txn1, .body = "hello synapse e2ee" }, .{
        .timeout = timeout,
    });
    defer first_sent.deinit(gpa);
    if (first_sent != .sent) return error.FirstEncryptedSendFailed;
    const first_event_id = first_sent.sent.event_id;

    // Bob syncs (processing crypto sync changes BEFORE saving checkpoint) and decrypts first message.
    const first_raw = try bob.syncUntilEvent(io, room_id, first_event_id);
    defer gpa.free(first_raw);
    try bob.expectDecrypted(room_id, first_raw, "hello synapse e2ee", accounts.alice_id);

    // Alice sends a follow-up encrypted message in the same session.
    const txn2 = matrix.send.newTransactionId(io);
    var second_sent = try alice.crypto_client.sendEncryptedText(io, gpa, alice.http, &alice.session, .{ .room_id = room_id, .transaction_id = &txn2, .body = "follow-up synapse e2ee" }, .{
        .timeout = timeout,
    });
    defer second_sent.deinit(gpa);
    if (second_sent != .sent) return error.SecondEncryptedSendFailed;
    const second_event_id = second_sent.sent.event_id;

    const second_raw = try bob.syncUntilEvent(io, room_id, second_event_id);
    defer gpa.free(second_raw);

    // Reopen Bob's passphrase-protected SQLite crypto store and decrypt both messages.
    try bob.reopenCrypto();
    try bob.expectDecrypted(room_id, first_raw, "hello synapse e2ee", accounts.alice_id);
    try bob.expectDecrypted(room_id, second_raw, "follow-up synapse e2ee", accounts.alice_id);
}

const Account = struct {
    gpa: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: matrix.auth.Session,
    syncer: matrix.SyncClient,
    sync_db: Store,
    crypto_path: []u8,
    machine: ?*crypto.Machine,
    crypto_client: crypto.Client,

    fn init(self: *Account, io: std.Io, gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, user: []const u8, password: []const u8, work_dir: []const u8) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = user }, .password = password } },
            .refresh_token = false,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;

        var session = try matrix.auth.Session.fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated);
        errdefer session.deinit(gpa);
        const device_id = session.device_id orelse return error.MissingDeviceId;

        const crypto_path = try std.fmt.allocPrint(gpa, "{s}/{s}-crypto", .{ work_dir, user });
        errdefer gpa.free(crypto_path);
        const sync_path = try std.fmt.allocPrint(gpa, "{s}/{s}-sync.db", .{ work_dir, user });
        defer gpa.free(sync_path);

        const machine = try crypto.Machine.openSqlite(crypto_path, crypto_passphrase, session.user_id, device_id);
        errdefer machine.deinit() catch {};

        var sync_db = try Store.open(io, gpa, sync_path, .{
            .user_id = session.user_id,
            .device_id = device_id,
        });
        errdefer sync_db.close();

        self.* = .{
            .gpa = gpa,
            .http = http,
            .session = session,
            .syncer = .init(gpa, http, &self.session),
            .sync_db = sync_db,
            .crypto_path = crypto_path,
            .machine = machine,
            .crypto_client = .init(gpa, machine),
        };
    }

    fn deinit(self: *Account) void {
        self.crypto_client.deinit();
        self.syncer.deinit();
        self.sync_db.close();
        if (self.machine) |machine| {
            self.machine = null;
            machine.deinit() catch @panic("crypto shutdown failed");
        }
        self.gpa.free(self.crypto_path);
        self.session.deinit(self.gpa);
    }

    fn reopenCrypto(self: *Account) !void {
        const device_id = self.session.device_id orelse return error.MissingDeviceId;
        if (self.machine) |machine| {
            self.machine = null;
            try machine.deinit();
        }
        const reopened = try crypto.Machine.openSqlite(self.crypto_path, crypto_passphrase, self.session.user_id, device_id);
        self.machine = reopened;
        self.crypto_client.deinit();
        self.crypto_client = .init(self.gpa, reopened);
    }

    fn flushCrypto(self: *Account, io: std.Io) !void {
        var out = try self.crypto_client.flushOutgoingRequests(io, self.gpa, self.http, &self.session, .{ .timeout = timeout });
        defer out.deinit(self.gpa);
        if (out != .flushed) return error.CryptoFlushFailed;
    }

    fn syncOnce(self: *Account, io: std.Io) !matrix.SyncClient.Update {
        var outcome = try self.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
        switch (outcome) {
            .failed => |*reason| {
                reason.deinit();
                return error.SyncFailed;
            },
            .updated => |*update| {
                errdefer update.deinit(self.gpa);
                // Process crypto sync changes BEFORE persisting the sync checkpoint.
                const processed = try self.crypto_client.processSyncChanges(io, self.gpa, update.response.batch());
                self.gpa.free(processed);
                try self.sync_db.save(self.gpa, update.changes);
                return update.*;
            },
        }
    }

    fn syncUntilJoined(self: *Account, io: std.Io, room_id: []const u8, membership: matrix.SyncStore.Membership) !void {
        for (0..15) |_| {
            var update = try self.syncOnce(io);
            update.deinit(self.gpa);
            if (self.syncer.store.room(room_id)) |room| {
                if (room.membership == membership) return;
            }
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
                    if (std.mem.eql(u8, entry.event_id, event_id)) {
                        return self.gpa.dupe(u8, entry.event.bytes);
                    }
                }
            }
        }
        return error.EventNotReceived;
    }

    fn expectDecrypted(self: *Account, room_id: []const u8, raw_bytes: []const u8, expected_body: []const u8, expected_sender: []const u8) !void {
        var decrypted = try self.crypto_client.decryptRoomEvent(self.http.client.io, self.gpa, room_id, .{ .bytes = raw_bytes });
        defer decrypted.deinit(self.gpa);
        const event_type = decrypted.event.object.get("type") orelse return error.MissingType;
        if (event_type != .string or !std.mem.eql(u8, event_type.string, "m.room.message")) return error.UnexpectedEventType;
        const content = decrypted.event.object.get("content") orelse return error.MissingContent;
        const msgtype = content.object.get("msgtype") orelse return error.MissingMsgtype;
        const body = content.object.get("body") orelse return error.MissingBody;
        if (!std.mem.eql(u8, msgtype.string, "m.text") or !std.mem.eql(u8, body.string, expected_body)) return error.UnexpectedBody;
        const sender = decrypted.encryption_info.object.get("sender") orelse return error.MissingSender;
        if (sender != .string or !std.mem.eql(u8, sender.string, expected_sender)) return error.UnexpectedSender;
    }

    fn logout(self: *Account) !void {
        var outcome = try self.session.logout(self.http, self.gpa, .{ .timeout = timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .logged_out) return error.LogoutFailed;
    }

    fn call(self: *Account, method: enum { POST, PUT }, path: []const u8, body: []const u8) !std.json.Parsed(std.json.Value) {
        const url = try std.fmt.allocPrint(self.gpa, "{s}/_matrix/client/v3/{s}", .{ self.session.base_url, path });
        defer self.gpa.free(url);
        const bearer = try std.fmt.allocPrint(self.gpa, "Bearer {s}", .{self.session.access_token});
        defer {
            std.crypto.secureZero(u8, bearer);
            self.gpa.free(bearer);
        }
        const options: matrix.HttpClient.PostOptions = .{
            .content_type = matrix.HttpClient.json_content_type,
            .timeout = timeout,
            .headers = &.{.{ .name = "authorization", .value = bearer }},
            .credential_policy = .allow_loopback_http,
        };
        var response = try switch (method) {
            .POST => self.http.post(self.gpa, url, body, options),
            .PUT => self.http.put(self.gpa, url, body, options),
        };
        defer response.deinit(self.gpa);
        if (response.status != 200) return error.RoomActionFailed;
        return matrix.parseJson(self.gpa, response.body);
    }
};
