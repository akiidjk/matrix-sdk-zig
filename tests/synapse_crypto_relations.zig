//! Encrypted reply, edit, reaction, thread and redaction between alice and bob on the disposable Synapse started by
//! `infra/synapse/check_crypto.sh`, reconciled by `matrix.RelationView` after decryption.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const Store = @import("matrix_sqlite").Store;
const crypto = @import("matrix_crypto");

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } };
const crypto_passphrase = "synthetic-synapse-crypto-passphrase";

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
    try alice.flushCrypto(io);
    try bob.flushCrypto(io);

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

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const root_id = try sendEvent(io, arena, alice, room_id, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"live original\"}");
    const reply_id = try sendEvent(io, arena, alice, room_id, "m.room.message", try std.fmt.allocPrint(arena, "{{\"msgtype\":\"m.text\",\"body\":\"live reply\",\"m.relates_to\":{{\"m.in_reply_to\":{{\"event_id\":\"{s}\"}}}}}}", .{root_id}));
    const edit_id = try sendEvent(io, arena, alice, room_id, "m.room.message", try std.fmt.allocPrint(arena, "{{\"msgtype\":\"m.text\",\"body\":\"* live edited\",\"m.new_content\":{{\"msgtype\":\"m.text\",\"body\":\"live edited\"}},\"m.relates_to\":{{\"rel_type\":\"m.replace\",\"event_id\":\"{s}\"}}}}", .{root_id}));
    const reaction_id = try sendEvent(io, arena, alice, room_id, "m.reaction", try std.fmt.allocPrint(arena, "{{\"m.relates_to\":{{\"rel_type\":\"m.annotation\",\"event_id\":\"{s}\",\"key\":\"👍\"}}}}", .{root_id}));
    const thread_id = try sendEvent(io, arena, alice, room_id, "m.room.message", try std.fmt.allocPrint(arena, "{{\"msgtype\":\"m.text\",\"body\":\"live thread\",\"m.relates_to\":{{\"rel_type\":\"m.thread\",\"event_id\":\"{0s}\",\"is_falling_back\":false,\"m.in_reply_to\":{{\"event_id\":\"{0s}\"}}}}}}", .{root_id}));
    const ids = [_][]const u8{ root_id, reply_id, edit_id, reaction_id, thread_id };
    const rel_types = [_]?[]const u8{ null, null, "m.replace", "m.annotation", "m.thread" };

    // Bob decrypts before the edit is redacted, which would strip its ciphertext.
    const raws = try bob.syncUntilEvents(io, arena, room_id, &ids);
    var decrypted: [5]crypto.Client.DecryptedRoomEvent = undefined;
    var decrypted_count: usize = 0;
    defer for (decrypted[0..decrypted_count]) |*event| event.deinit(gpa);
    var events: [6]std.json.Value = undefined;
    for (raws, 0..) |raw, index| {
        // The homeserver only ever stores the relation, never the replacement or any body.
        if (std.mem.find(u8, raw, "m.new_content") != null or std.mem.find(u8, raw, "live ") != null) return error.PlaintextLeaked;
        const parsed = try matrix.parseJson(arena, raw);
        const encrypted = parsed.value.object.get("content").?.object;
        if (!std.mem.eql(u8, parsed.value.object.get("type").?.string, "m.room.encrypted")) return error.NotEncrypted;
        const relation = encrypted.get("m.relates_to");
        switch (index) {
            0 => if (relation != null) return error.UnexpectedRelation,
            1 => if (!std.mem.eql(u8, relation.?.object.get("m.in_reply_to").?.object.get("event_id").?.string, root_id)) return error.WrongRelation,
            else => {
                const object = relation.?.object;
                if (!std.mem.eql(u8, object.get("rel_type").?.string, rel_types[index].?)) return error.WrongRelation;
                if (!std.mem.eql(u8, object.get("event_id").?.string, root_id)) return error.WrongRelation;
            },
        }
        decrypted[index] = try bob.crypto_client.decryptRoomEvent(io, gpa, room_id, .{ .bytes = raw });
        decrypted_count += 1;
        events[index] = decrypted[index].event;
    }

    // Redactions are never encrypted: alice redacts the edit with a plain request.
    const redact_path = try std.fmt.allocPrint(arena, "rooms/{f}/redact/{f}/{s}", .{
        std.fmt.alt(std.Uri.Component{ .raw = room_id }, .formatPath),
        std.fmt.alt(std.Uri.Component{ .raw = edit_id }, .formatPath),
        &matrix.send.newTransactionId(io),
    });
    const redacted_call = try alice.call(.PUT, redact_path, "{}");
    const redaction_id = try gpa.dupe(u8, redacted_call.value.object.get("event_id").?.string);
    defer gpa.free(redaction_id);
    redacted_call.deinit();
    const redaction_raw = (try bob.syncUntilEvents(io, arena, room_id, &.{redaction_id}))[0];
    events[5] = (try matrix.parseJson(arena, redaction_raw)).value;
    if (!std.mem.eql(u8, events[5].object.get("type").?.string, "m.room.redaction")) return error.RedactionEncrypted;

    var before = try matrix.RelationView.init(gpa, events[0..5]);
    defer before.deinit();
    try expectBody(before.content(root_id), "live edited");
    if (!std.mem.eql(u8, before.replyTo(reply_id) orelse return error.MissingReply, root_id)) return error.WrongReply;
    if (before.reactionCount(root_id, "👍") != 1) return error.WrongReactionCount;
    if (before.threadCount(root_id) != 1) return error.WrongThreadCount;
    if (!std.mem.eql(u8, before.replyTo(thread_id) orelse return error.MissingReply, root_id)) return error.WrongReply;

    var after = try matrix.RelationView.init(gpa, &events);
    defer after.deinit();
    try expectBody(after.content(root_id), "live original");
    if (after.content(edit_id) != null) return error.RedactedEditVisible;
    if (after.reactionCount(root_id, "👍") != 1 or after.threadCount(root_id) != 1) return error.RedactionChangedOtherRelations;
}

fn expectBody(content: ?std.json.Value, expected: []const u8) !void {
    const value = content orelse return error.MissingContent;
    const body = value.object.get("body") orelse return error.MissingBody;
    if (!std.mem.eql(u8, body.string, expected)) return error.UnexpectedBody;
}

fn sendEvent(io: std.Io, arena: std.mem.Allocator, account: *Account, room_id: []const u8, event_type: []const u8, content: []const u8) ![]const u8 {
    const txn = matrix.send.newTransactionId(io);
    var sent = try account.crypto_client.sendEncryptedEvent(io, account.gpa, account.http, &account.session, .{ .room_id = room_id, .event_type = event_type, .transaction_id = &txn, .content_json = content }, .{ .timeout = timeout });
    defer sent.deinit(account.gpa);
    if (sent != .sent) return error.EncryptedSendFailed;
    return arena.dupe(u8, sent.sent.event_id);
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

    /// Syncs until every ID was seen in a joined room's timeline and returns the raw events in the order of `ids`.
    fn syncUntilEvents(self: *Account, io: std.Io, arena: std.mem.Allocator, room_id: []const u8, ids: []const []const u8) ![]const []const u8 {
        const found = try arena.alloc(?[]const u8, ids.len);
        @memset(found, null);
        for (0..15) |_| {
            var update = try self.syncOnce(io);
            defer update.deinit(self.gpa);
            for (update.changes.rooms) |room| {
                if (!std.mem.eql(u8, room.room_id, room_id)) continue;
                for (room.timeline) |entry| {
                    for (ids, 0..) |id, index| {
                        if (std.mem.eql(u8, entry.event_id, id)) found[index] = try arena.dupe(u8, entry.event.bytes);
                    }
                }
            }
            const complete = for (found) |entry| {
                if (entry == null) break false;
            } else true;
            if (complete) {
                const raws = try arena.alloc([]const u8, ids.len);
                for (found, raws) |entry, *raw| raw.* = entry.?;
                return raws;
            }
        }
        return error.EventNotReceived;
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
