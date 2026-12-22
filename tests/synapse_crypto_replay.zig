//! Live Synapse integration test for M7.5: encrypted outbox persistence, token refresh + txn_id
//! replay, two-store SQLite crash-replay (processSyncChanges -> crash before Store.save -> reopen
//! & replay), and Megolm key rotation on member leave/rejoin and explicit session invalidation.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const Store = @import("matrix_sqlite").Store;
const crypto = @import("matrix_crypto");

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } };
const crypto_passphrase = "synthetic-synapse-replay-passphrase";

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

    try runScenario(init.io, &alice, &bob);
    try alice.logout();
    try bob.logout();
}

fn runScenario(io: std.Io, alice: *Account, bob: *Account) !void {
    const gpa = alice.gpa;

    try alice.flushCrypto(io);
    try bob.flushCrypto(io);

    // Create an encrypted room inviting Bob.
    const room_id = blk: {
        var created = try matrix.rooms.create(alice.http, gpa, &alice.session, .{
            .preset = .private_chat,
            .invite = &.{accounts.bob_id},
            .initial_state = &.{matrix.rooms.encryption_state},
        }, .{ .timeout = timeout });
        errdefer created.deinit(gpa);
        if (created != .room_id) return error.CreateRoomFailed;
        break :blk created.room_id;
    };
    defer gpa.free(room_id);

    try bob.syncUntilMembership(io, room_id, .invite);
    {
        var joined = try matrix.rooms.join(bob.http, gpa, &bob.session, .{ .room = room_id }, .{ .timeout = timeout });
        defer joined.deinit(gpa);
        if (joined != .room_id) return error.JoinRoomFailed;
    }
    try bob.syncUntilMembership(io, room_id, .join);
    try alice.syncUntilMembership(io, room_id, .join);

    // --- 1. Persisted SQLite Outbox + Token Refresh + Replay Same txn_id + Reconciliation ---
    const txn1 = matrix.send.newTransactionId(io);
    _ = try alice.sync_db.enqueueOutbox(.{
        .room_id = room_id,
        .transaction_id = &txn1,
        .msgtype = .text,
        .body = "encrypted outbox replay",
    });

    const first_event_id = blk: {
        var outbox = try alice.sync_db.loadOutbox(gpa);
        defer outbox.deinit();
        var outcome = try crypto.Outbox.sendEntryWithRetry(&alice.crypto_client, io, gpa, alice.http, &alice.session, outbox.get(&txn1).?, .{
            .send_options = .{ .timeout = timeout },
            .policy = .{ .max_retries = 2, .initial_delay_ms = 50, .max_delay_ms = 500 },
        });
        errdefer outcome.deinit(gpa);
        if (outcome != .sent) return error.FirstOutboxSendFailed;
        break :blk outcome.sent.event_id;
    };
    defer gpa.free(first_event_id);

    // Simulate crash before markOutboxSent + session access-token refresh:
    // reopen BOTH Alice SQLite stores, refresh token, and replay the exact same txn_id.
    try alice.reopenBoth(io);
    try alice.refresh();
    {
        var outbox = try alice.sync_db.loadOutbox(gpa);
        defer outbox.deinit();
        const pending_entry = outbox.get(&txn1) orelse return error.OutboxEntryLost;
        if (pending_entry.status != .pending) return error.UnexpectedOutboxStatus;

        var replayed = try crypto.Outbox.sendEntryWithRetry(&alice.crypto_client, io, gpa, alice.http, &alice.session, pending_entry, .{
            .send_options = .{ .timeout = timeout },
            .policy = .{ .max_retries = 2, .initial_delay_ms = 50, .max_delay_ms = 500 },
        });
        defer replayed.deinit(gpa);
        if (replayed != .sent) return error.ReplayOutboxSendFailed;
        if (!std.mem.eql(u8, first_event_id, replayed.sent.event_id)) return error.DuplicateEventOnReplay;
    }

    // Sync Alice until her local echo reconciles the SQLite outbox to empty.
    const msg1_raw = try alice.syncUntilEvent(io, room_id, first_event_id);
    defer gpa.free(msg1_raw);
    {
        var remaining = try alice.sync_db.loadOutbox(gpa);
        defer remaining.deinit();
        if (remaining.count() != 0) return error.OutboxNotReconciled;

        var tl = try alice.sync_db.timeline(gpa, room_id, null, 100);
        defer tl.deinit();
        var count_for_first: usize = 0;
        for (tl.items) |row| {
            if (std.mem.eql(u8, row.event_id, first_event_id)) count_for_first += 1;
        }
        if (count_for_first != 1) return error.DuplicateTimelineEvent;
    }
    const session_1 = try extractSessionId(gpa, msg1_raw);
    defer gpa.free(session_1);

    // Also verify m.notice and m.emote in the encrypted room.
    const txn_notice = matrix.send.newTransactionId(io);
    const notice_event_id = blk: {
        var out = try alice.crypto_client.sendEncryptedText(io, gpa, alice.http, &alice.session, .{
            .room_id = room_id,
            .transaction_id = &txn_notice,
            .msgtype = .notice,
            .body = "encrypted notice",
        }, .{ .timeout = timeout });
        errdefer out.deinit(gpa);
        if (out != .sent) return error.NoticeSendFailed;
        break :blk out.sent.event_id;
    };
    defer gpa.free(notice_event_id);

    const txn_emote = matrix.send.newTransactionId(io);
    const emote_event_id = blk: {
        var out = try alice.crypto_client.sendEncryptedText(io, gpa, alice.http, &alice.session, .{
            .room_id = room_id,
            .transaction_id = &txn_emote,
            .msgtype = .emote,
            .body = "waves encrypted",
        }, .{ .timeout = timeout });
        errdefer out.deinit(gpa);
        if (out != .sent) return error.EmoteSendFailed;
        break :blk out.sent.event_id;
    };
    defer gpa.free(emote_event_id);

    // --- 2. Two-store SQLite Crash-Replay on Bob (crash after processSyncChanges, before Store.save) ---
    var simulated_crash = false;
    var saw_duplicate_utd = false;
    var bob_msg1_raw: ?[]u8 = null;
    defer if (bob_msg1_raw) |b| gpa.free(b);
    var bob_notice_raw: ?[]u8 = null;
    defer if (bob_notice_raw) |b| gpa.free(b);
    var bob_emote_raw: ?[]u8 = null;
    defer if (bob_emote_raw) |b| gpa.free(b);

    for (0..20) |_| {
        var outcome = try bob.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .updated) return error.BobSyncFailed;
        const update = &outcome.updated;

        if (!simulated_crash and update.response.batch().to_device.events.len > 0) {
            // Crash window: crypto SQLite absorbs the Olm to-device room key, then commit fails.
            // Prove ordering by asserting Bob can ALREADY decrypt msg1_raw inside commitFn!
            const CrashCtx = struct {
                bob: *Account,
                room_id: []const u8,
                raw_event: []const u8,
                key_already_stored: bool = false,
                fn fail(self: *@This(), _: std.mem.Allocator, _: matrix.SyncStore.Changes) error{SimulatedCrash}!void {
                    if (self.bob.expectDecrypted(self.room_id, self.raw_event, "m.text", "encrypted outbox replay", accounts.alice_id)) {
                        self.key_already_stored = true;
                    } else |_| {
                        self.key_already_stored = false;
                    }
                    return error.SimulatedCrash;
                }
            };
            var crash_ctx: CrashCtx = .{ .bob = bob, .room_id = room_id, .raw_event = msg1_raw };
            var fail_res = try crypto.replay.applyUpdate(&bob.crypto_client, io, gpa, update, &crash_ctx, CrashCtx.fail, bob.flushTarget());
            defer fail_res.deinit(gpa);
            if (fail_res != .commit_failed or fail_res.commit_failed.err != error.SimulatedCrash) {
                return error.ExpectedSimulatedCrash;
            }
            if (!crash_ctx.key_already_stored) return error.KeyNotStoredBeforeCommit;
            if (std.mem.find(u8, fail_res.commit_failed.processed_to_device, "\"status\":\"decrypted\"") == null) {
                return error.ExpectedDecryptedToDevice;
            }
            simulated_crash = true;
            // Reopen BOTH SQLite stores from disk (SDK store is still at the pre-crash checkpoint;
            // crypto store already persisted the to-device room key).
            try bob.reopenBoth(io);
            // Prove the persisted room key already decrypts msg1_raw BEFORE replaying the sync batch.
            try bob.expectDecrypted(room_id, msg1_raw, "m.text", "encrypted outbox replay", accounts.alice_id);
            continue;
        }

        var commit_res = try crypto.replay.applyUpdate(&bob.crypto_client, io, gpa, update, &bob.sync_db, Store.save, bob.flushTarget());
        defer commit_res.deinit(gpa);
        if (commit_res != .committed) return error.CommitFailed;
        if (simulated_crash and update.response.batch().to_device.events.len > 0) {
            if (std.mem.find(u8, commit_res.committed.processed_to_device, "\"status\":\"unable_to_decrypt\"") != null) {
                saw_duplicate_utd = true;
            }
        }

        for (update.changes.rooms) |room| {
            if (!std.mem.eql(u8, room.room_id, room_id)) continue;
            for (room.timeline) |ev| {
                if (std.mem.eql(u8, ev.event_id, first_event_id) and bob_msg1_raw == null) {
                    bob_msg1_raw = try gpa.dupe(u8, ev.event.bytes);
                } else if (std.mem.eql(u8, ev.event_id, notice_event_id) and bob_notice_raw == null) {
                    bob_notice_raw = try gpa.dupe(u8, ev.event.bytes);
                } else if (std.mem.eql(u8, ev.event_id, emote_event_id) and bob_emote_raw == null) {
                    bob_emote_raw = try gpa.dupe(u8, ev.event.bytes);
                }
            }
        }
        if (bob_msg1_raw != null and bob_notice_raw != null and bob_emote_raw != null) break;
    }
    if (!simulated_crash) return error.CrashWindowNotExercised;
    if (!saw_duplicate_utd) return error.ExpectedDuplicateToDeviceReplay;
    if (bob_msg1_raw == null or bob_notice_raw == null or bob_emote_raw == null) return error.EventsNotReceived;

    // Verify zero duplicate timeline rows in Bob's SQLite store and clean decryption after replay.
    {
        var tl = try bob.sync_db.timeline(gpa, room_id, null, 100);
        defer tl.deinit();
        var seen_first: usize = 0;
        for (tl.items) |row| {
            if (std.mem.eql(u8, row.event_id, first_event_id)) seen_first += 1;
        }
        if (seen_first != 1) return error.DuplicateBobTimelineEvent;
    }
    try bob.expectDecrypted(room_id, bob_msg1_raw.?, "m.text", "encrypted outbox replay", accounts.alice_id);
    try bob.expectDecrypted(room_id, bob_notice_raw.?, "m.notice", "encrypted notice", accounts.alice_id);
    try bob.expectDecrypted(room_id, bob_emote_raw.?, "m.emote", "waves encrypted", accounts.alice_id);

    // --- 3. Key Rotation: Bob leaves, Alice sends message 2 (new session_id), Bob rejoins ---
    {
        var left = try matrix.rooms.leave(bob.http, gpa, &bob.session, room_id, null, .{ .timeout = timeout });
        defer left.deinit(gpa);
        if (left != .done) return error.LeaveRoomFailed;
    }
    try bob.syncUntilMembership(io, room_id, .leave);

    const txn2 = matrix.send.newTransactionId(io);
    const second_event_id = blk: {
        var out = try alice.crypto_client.sendEncryptedText(io, gpa, alice.http, &alice.session, .{
            .room_id = room_id,
            .transaction_id = &txn2,
            .msgtype = .text,
            .body = "secret sent while bob left",
        }, .{ .timeout = timeout });
        errdefer out.deinit(gpa);
        if (out != .sent) return error.SecondSendFailed;
        break :blk out.sent.event_id;
    };
    defer gpa.free(second_event_id);

    const msg2_raw = try alice.syncUntilEvent(io, room_id, second_event_id);
    defer gpa.free(msg2_raw);
    const session_2 = try extractSessionId(gpa, msg2_raw);
    defer gpa.free(session_2);
    if (std.mem.eql(u8, session_1, session_2)) return error.SessionNotRotatedOnLeave;

    // Bob cannot decrypt message 2 sent while he had left.
    if (bob.crypto_client.decryptRoomEvent(io, gpa, room_id, .{ .bytes = msg2_raw })) |dec| {
        var owned = dec;
        owned.deinit(gpa);
        return error.LeftMemberDecryptedRotatedMessage;
    } else |err| {
        if (err != error.CryptoError and err != error.RoomKeyRequired) return err;
    }

    // Re-invite Bob and let him rejoin.
    {
        var inv = try matrix.rooms.invite(alice.http, gpa, &alice.session, .{
            .room_id = room_id,
            .user_id = accounts.bob_id,
        }, .{ .timeout = timeout });
        defer inv.deinit(gpa);
        if (inv != .done) return error.ReinviteFailed;
    }
    try bob.syncUntilMembership(io, room_id, .invite);
    {
        var joined = try matrix.rooms.join(bob.http, gpa, &bob.session, .{ .room = room_id }, .{ .timeout = timeout });
        defer joined.deinit(gpa);
        if (joined != .room_id) return error.RejoinFailed;
    }
    try bob.syncUntilMembership(io, room_id, .join);

    // Alice sends message 3 after Bob rejoins -> Bob decrypts message 3, still cannot decrypt message 2.
    const txn3 = matrix.send.newTransactionId(io);
    const third_event_id = blk: {
        var out = try alice.crypto_client.sendEncryptedText(io, gpa, alice.http, &alice.session, .{
            .room_id = room_id,
            .transaction_id = &txn3,
            .msgtype = .text,
            .body = "welcome back after rotation",
        }, .{ .timeout = timeout });
        errdefer out.deinit(gpa);
        if (out != .sent) return error.ThirdSendFailed;
        break :blk out.sent.event_id;
    };
    defer gpa.free(third_event_id);

    const bob_msg3_raw = try bob.syncUntilEvent(io, room_id, third_event_id);
    defer gpa.free(bob_msg3_raw);
    try bob.expectDecrypted(room_id, bob_msg3_raw, "m.text", "welcome back after rotation", accounts.alice_id);

    // Still must NOT decrypt message 2 (sent while left) even after receiving the rejoined session key!
    if (bob.crypto_client.decryptRoomEvent(io, gpa, room_id, .{ .bytes = msg2_raw })) |dec| {
        var owned = dec;
        owned.deinit(gpa);
        return error.RejoinedMemberDecryptedPriorSessionMessage;
    } else |err| {
        if (err != error.CryptoError and err != error.RoomKeyRequired) return err;
    }

    // Explicit invalidateGroupSession rotates to a fresh session_id that Bob receives and decrypts.
    const session_3 = try extractSessionId(gpa, bob_msg3_raw);
    defer gpa.free(session_3);
    try alice.machine.?.invalidateGroupSession(room_id);

    const txn4 = matrix.send.newTransactionId(io);
    const fourth_event_id = blk: {
        var out = try alice.crypto_client.sendEncryptedText(io, gpa, alice.http, &alice.session, .{
            .room_id = room_id,
            .transaction_id = &txn4,
            .msgtype = .text,
            .body = "after explicit invalidation",
        }, .{ .timeout = timeout });
        errdefer out.deinit(gpa);
        if (out != .sent) return error.FourthSendFailed;
        break :blk out.sent.event_id;
    };
    defer gpa.free(fourth_event_id);

    const bob_msg4_raw = try bob.syncUntilEvent(io, room_id, fourth_event_id);
    defer gpa.free(bob_msg4_raw);
    const session_4 = try extractSessionId(gpa, bob_msg4_raw);
    defer gpa.free(session_4);
    if (std.mem.eql(u8, session_3, session_4)) return error.SessionNotRotatedOnInvalidate;
    try bob.expectDecrypted(room_id, bob_msg4_raw, "m.text", "after explicit invalidation", accounts.alice_id);
}

fn extractSessionId(allocator: std.mem.Allocator, raw_event: []const u8) ![]u8 {
    const doc = try matrix.parseJson(allocator, raw_event);
    defer doc.deinit();
    const content = doc.value.object.get("content") orelse return error.MissingContent;
    const session_id = content.object.get("session_id") orelse return error.MissingSessionId;
    if (session_id != .string) return error.InvalidSessionId;
    return allocator.dupe(u8, session_id.string);
}

const Account = struct {
    gpa: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: matrix.auth.Session,
    syncer: matrix.SyncClient,
    sync_path: []u8,
    sync_db: Store,
    crypto_path: []u8,
    machine: ?*crypto.Machine,
    crypto_client: crypto.Client,

    fn init(
        self: *Account,
        io: std.Io,
        gpa: std.mem.Allocator,
        http: *matrix.HttpClient,
        base_url: []const u8,
        user: []const u8,
        password: []const u8,
        work_dir: []const u8,
    ) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = user }, .password = password } },
            .refresh_token = true,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;

        var session = try matrix.auth.Session.fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated);
        errdefer session.deinit(gpa);
        const device_id = session.device_id orelse return error.MissingDeviceId;

        const crypto_path = try std.fmt.allocPrint(gpa, "{s}/{s}-crypto", .{ work_dir, user });
        errdefer gpa.free(crypto_path);
        const sync_path = try std.fmt.allocPrint(gpa, "{s}/{s}-sync.db", .{ work_dir, user });
        errdefer gpa.free(sync_path);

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
            .sync_path = sync_path,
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
        self.gpa.free(self.sync_path);
        self.gpa.free(self.crypto_path);
        self.session.deinit(self.gpa);
    }

    fn reopenBoth(self: *Account, io: std.Io) !void {
        const device_id = self.session.device_id orelse return error.MissingDeviceId;
        self.syncer.store.deinit();
        self.sync_db.close();
        self.sync_db = try Store.open(io, self.gpa, self.sync_path, .{
            .user_id = self.session.user_id,
            .device_id = device_id,
        });
        self.syncer.store = try self.sync_db.load(self.gpa);

        if (self.machine) |machine| {
            self.machine = null;
            try machine.deinit();
        }
        const reopened = try crypto.Machine.openSqlite(self.crypto_path, crypto_passphrase, self.session.user_id, device_id);
        self.machine = reopened;
        self.crypto_client.deinit();
        self.crypto_client = .init(self.gpa, reopened);
    }

    fn refresh(self: *Account) !void {
        var outcome = try self.session.refresh(self.http, self.gpa, .{ .timeout = timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .refreshed) return error.RefreshFailed;
    }

    fn flushTarget(self: *Account) crypto.replay.FlushTarget {
        return .{
            .http = self.http,
            .session = &self.session,
            .options = .{ .timeout = timeout },
        };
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
                var commit_res = try crypto.replay.applyUpdate(&self.crypto_client, io, self.gpa, update, &self.sync_db, Store.save, self.flushTarget());
                defer commit_res.deinit(self.gpa);
                if (commit_res != .committed) return error.CommitFailed;
                return update.*;
            },
        }
    }

    fn syncUntilMembership(self: *Account, io: std.Io, room_id: []const u8, membership: matrix.SyncStore.Membership) !void {
        for (0..20) |_| {
            var update = try self.syncOnce(io);
            update.deinit(self.gpa);
            if (self.syncer.store.room(room_id)) |room| {
                if (room.membership == membership) return;
            }
        }
        return error.RoomNotSynced;
    }

    fn syncUntilEvent(self: *Account, io: std.Io, room_id: []const u8, event_id: []const u8) ![]u8 {
        for (0..20) |_| {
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

    fn expectDecrypted(
        self: *Account,
        room_id: []const u8,
        raw_bytes: []const u8,
        expected_msgtype: []const u8,
        expected_body: []const u8,
        expected_sender: []const u8,
    ) !void {
        var decrypted = try self.crypto_client.decryptRoomEvent(self.http.client.io, self.gpa, room_id, .{ .bytes = raw_bytes });
        defer decrypted.deinit(self.gpa);
        const event_type = decrypted.event.object.get("type") orelse return error.MissingType;
        if (event_type != .string or !std.mem.eql(u8, event_type.string, "m.room.message")) return error.UnexpectedEventType;
        const content = decrypted.event.object.get("content") orelse return error.MissingContent;
        const msgtype = content.object.get("msgtype") orelse return error.MissingMsgtype;
        const body = content.object.get("body") orelse return error.MissingBody;
        if (!std.mem.eql(u8, msgtype.string, expected_msgtype) or !std.mem.eql(u8, body.string, expected_body)) {
            return error.UnexpectedBody;
        }
        const sender = decrypted.encryption_info.object.get("sender") orelse return error.MissingSender;
        if (sender != .string or !std.mem.eql(u8, sender.string, expected_sender)) return error.UnexpectedSender;
    }

    fn logout(self: *Account) !void {
        var outcome = try self.session.logout(self.http, self.gpa, .{ .timeout = timeout });
        defer outcome.deinit(self.gpa);
        if (outcome != .logged_out) return error.LogoutFailed;
    }
};
