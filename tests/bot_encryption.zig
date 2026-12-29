//! `matrix_bot` in encrypted rooms, with both databases on disk. Bob is a user of the bot, which runs as alice.
const std = @import("std");
const bot = @import("matrix_bot");
const matrix = @import("matrix");
const crypto = @import("matrix_crypto");
const Store = @import("matrix_sqlite").Store;
const hs = @import("support/ReplayHomeserver.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;
const room_id = hs.room_id;

const encryption_state = "{\"type\":\"m.room.encryption\",\"event_id\":\"$e\",\"sender\":\"@bob:example.org\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";
/// The first sync, which is history.
const encrypted_room = batch("s1", encryption_state);
const plain_room = batch("s1", "");

fn batch(comptime next: []const u8, comptime events: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next ++ "\",\"rooms\":{\"join\":{\"" ++ room_id ++ "\":{\"timeline\":{\"events\":[" ++ events ++ "]}}}}}";
}

/// A homeserver, the files of the bot and a device of bob.
const World = struct {
    server: hs.ReplayHomeserver = undefined,
    tmp: std.testing.TmpDir,
    arena: std.heap.ArenaAllocator,
    bob: crypto.Client,
    /// What the handlers noted.
    seen: std.ArrayList(u8) = .empty,
    encryption: bot.EncryptionOptions,
    db_path: []const u8,
    max_age_ms: ?u64 = null,
    handlers: bot.Handlers = .{ .message = noteMessage },
    entered: std.Io.Event = .unset,
    /// See `OldSender`.
    is_old_sender: bool = false,
    recovery_key: []const u8 = "",
    saved_keys: usize = 0,
    refuses_key: bool = false,

    /// Starts with a first run, which publishes the keys of the bot.
    fn start(self: *World, first: []const u8) !void {
        return self.startWith(first, hs.bob);
    }

    fn startWith(self: *World, first: []const u8, bob_id: []const u8) !void {
        std.testing.log_level = .err;
        self.* = .{
            .tmp = std.testing.tmpDir(.{}),
            .arena = .init(allocator),
            .bob = .init(allocator, try crypto.Machine.openMemory(bob_id, hs.bob_device)),
            .encryption = undefined,
            .db_path = undefined,
        };
        const a = self.arena.allocator();
        self.db_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/bot.db", .{self.tmp.sub_path});
        self.encryption = .{
            .path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/keys", .{self.tmp.sub_path}),
            .passphrase = hs.passphrase,
            .decrypted_data = .refuse,
        };
        try self.server.start(io, allocator);
        errdefer self.deinit();
        self.server.bob_id = bob_id;
        self.server.joined_json = try std.fmt.allocPrint(a, "{{\"joined\":{{\"@alice:example.org\":{{}},\"{s}\":{{}}}}}}", .{bob_id});
        try self.run(&.{first});
        var bob = try Bob.connect(self);
        defer bob.close();
        var flushed = try self.bob.flushOutgoingRequests(io, allocator, &bob.http, &bob.session, .{});
        defer flushed.deinit(allocator);
        try std.testing.expect(flushed == .flushed);
    }

    fn deinit(self: *World) void {
        self.server.deinit();
        const machine = self.bob.machine;
        self.bob.deinit();
        machine.deinit() catch @panic("crypto shutdown failed");
        self.seen.deinit(allocator);
        self.tmp.cleanup();
        self.arena.deinit();
    }

    fn botOptions(self: *World, url: *[64]u8) bot.Options {
        return .{
            .base_url = self.server.url(url) catch unreachable,
            .access_token = "tok-alice",
            .scheme_policy = .allow_loopback_http,
            .handlers = self.handlers,
            .user_data = self,
            .max_recovered_age_ms = self.max_age_ms,
        };
    }

    fn runAny(self: *World, batches: []const []const u8) bot.RunError!void {
        self.server.sync_batches = batches;
        var buf: [64]u8 = undefined;
        const options = self.botOptions(&buf);
        const commands = .{ .ping = .{ .run = ping }, .go = .{ .run = go } };
        if (!self.is_old_sender) return bot.runWithEncryption(allocator, io, options, commands, Store, self.db_path, crypto, self.encryption);
        OldSender.server = &self.server;
        return bot.runWithEncryption(allocator, io, options, commands, Store, self.db_path, OldSender, self.encryption);
    }

    /// Runs the bot until it has asked for a batch after the last one.
    fn run(self: *World, batches: []const []const u8) !void {
        try std.testing.expectError(error.Unauthorized, self.runAny(batches));
    }

    /// Runs the bot, which has already seen the first `count` batches.
    fn resumeAfter(self: *World, comptime count: usize, batches: []const []const u8) !void {
        try self.run(try std.mem.concat(self.arena.allocator(), []const u8, &.{ &@as([count][]const u8, @splat("{}")), batches }));
    }

    /// Bob sends an encrypted event to the room. Returns its place in `ReplayHomeserver.room_events`.
    fn send(self: *World, event_type: []const u8, content: []const u8) !usize {
        return self.sendTo(room_id, event_type, content);
    }

    fn sendTo(self: *World, room: []const u8, event_type: []const u8, content: []const u8) !usize {
        var bob = try Bob.connect(self);
        defer bob.close();
        const place = self.server.room_events.items.len;
        var outcome = try self.bob.sendEncryptedEvent(io, allocator, &bob.http, &bob.session, .{
            .room_id = room,
            .event_type = event_type,
            .transaction_id = try std.fmt.allocPrint(self.arena.allocator(), "bob{d}", .{place}),
            .content_json = content,
        }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .sent);
        return place;
    }

    fn sendText(self: *World, body: []const u8) !usize {
        return self.send("m.room.message", try std.fmt.allocPrint(self.arena.allocator(), "{{\"msgtype\":\"m.text\",\"body\":\"{s}\"}}", .{body}));
    }

    /// The keys that wait for the bot, once, and the given events.
    fn sync(self: *World, next: []const u8, with_keys: bool, events: []const []const u8) ![]const u8 {
        const a = self.arena.allocator();
        const list = try std.mem.join(a, ",", events);
        const rooms = if (events.len == 0) "" else try std.fmt.allocPrint(a, ",\"rooms\":{{\"join\":{{\"" ++ room_id ++ "\":{{\"timeline\":{{\"events\":[{s}]}}}}}}}}", .{list});
        var keys: []const u8 = "";
        if (with_keys) if (self.server.to_device_queues.getPtr(try std.fmt.allocPrint(a, "{s}|{s}", .{ hs.alice, self.server.alice_device_id }))) |queue| {
            keys = try std.mem.join(a, ",", queue.items);
            for (queue.items) |item| allocator.free(item);
            queue.clearRetainingCapacity();
        };
        return std.fmt.allocPrint(a, "{{\"next_batch\":\"{s}\",\"to_device\":{{\"events\":[{s}]}}{s}}}", .{ next, keys, rooms });
    }

    fn setUp(self: *World, setup: bot.IdentitySetup) bot.IdentityError!void {
        var buf: [64]u8 = undefined;
        return bot.setUpIdentity(allocator, io, self.botOptions(&buf), crypto, self.encryption, setup);
    }

    /// Notes the new key in `recovery_key`.
    fn saveKey(user_data: ?*anyopaque, key: []const u8) anyerror!void {
        const self: *World = @ptrCast(@alignCast(user_data.?));
        if (self.refuses_key) return error.SyntheticFailure;
        self.recovery_key = try self.arena.allocator().dupe(u8, key);
        self.saved_keys += 1;
    }

    fn recover(self: *World, key: []const u8) bot.IdentityError!bot.RecoveredIdentity {
        var buf: [64]u8 = undefined;
        return bot.recoverIdentity(allocator, io, self.botOptions(&buf), crypto, self.encryption, key);
    }

    fn verify(self: *World, user_id: []const u8, master_key: []const u8) bot.IdentityError!void {
        var buf: [64]u8 = undefined;
        return bot.verifyUser(allocator, io, self.botOptions(&buf), crypto, self.encryption, user_id, master_key);
    }

    fn resetBobIdentity(self: *World) !void {
        var bob = try Bob.connect(self);
        defer bob.close();
        var outcome = try self.bob.bootstrapCrossSigning(io, allocator, &bob.http, &bob.session, .{ .reset = true });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .uploaded or self.server.fault != null);
    }

    /// The public key that the server has. Empty without an identity.
    fn masterKey(self: *World, user_id: []const u8) ![]const u8 {
        const identity = self.server.identities.get(user_id) orelse return "";
        return self.arena.allocator().dupe(u8, identity.object.get("master_key").?.object.get("keys").?.object.values()[0].string);
    }

    /// The bot logs in again, without its old files.
    fn replaceDevice(self: *World) !void {
        const a = self.arena.allocator();
        self.server.alice_device_id = "ALICE2";
        self.db_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/bot2.db", .{self.tmp.sub_path});
        self.encryption.path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/keys2", .{self.tmp.sub_path});
    }

    /// Another client of the account of the bot does something.
    fn useOtherClient(self: *World, comptime function: anytype, options: anytype) !void {
        var url: [64]u8 = undefined;
        var http: matrix.HttpClient = .init(allocator, io);
        defer http.deinit();
        var session = try hs.makeSession(allocator, try self.server.url(&url), hs.alice, "OTHER", "tok-alice");
        defer session.deinit(allocator);
        const machine = try crypto.Machine.openMemory(hs.alice, "OTHER");
        defer machine.deinit() catch @panic("crypto shutdown failed");
        var client: crypto.Client = .init(allocator, machine);
        defer client.deinit();
        var outcome = try function(&client, io, allocator, &http, &session, options);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome != .failed);
    }

    /// Bob publishes a cross-signing identity. With `signs_device`, it signs the device of bob.
    fn createBobIdentity(self: *World, signs_device: bool) !void {
        if (!signs_device) self.server.fault = .{ .match = "signatures/upload", .status = "400 Bad Request" };
        defer self.server.fault = null;
        var bob = try Bob.connect(self);
        defer bob.close();
        var outcome = try self.bob.bootstrapCrossSigning(io, allocator, &bob.http, &bob.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(signs_device, outcome == .uploaded);
    }

    fn eventAt(self: *World, place: usize) []const u8 {
        return self.server.room_events.items[place];
    }

    /// Reads an event of the bot as bob does.
    fn read(self: *World, place: usize) !matrix.Event {
        const a = self.arena.allocator();
        const body = try self.server.buildSyncBatch(allocator, "x", hs.bob, hs.bob_device, 0, 0, true);
        defer allocator.free(body);
        const doc = try matrix.sync.parseBatch(allocator, body);
        defer doc.deinit();
        allocator.free(try self.bob.processSyncChanges(io, allocator, &doc.value));
        const decrypted = try self.bob.decryptRoomEvent(io, a, room_id, .{ .bytes = self.eventAt(place) });
        return matrix.Event.fromValue(decrypted.event);
    }

    fn expectSeen(self: *World, expected: []const u8) !void {
        try std.testing.expectEqualStrings(expected, self.seen.items);
        try std.testing.expectEqualStrings("", self.server.plaintext.items);
    }

    /// The bot has decided about every event, rather than still waiting for a key or a device.
    fn expectWaiting(self: *World, count: usize) !void {
        var db = try Store.open(io, allocator, self.db_path, .{ .user_id = hs.alice, .device_id = self.server.alice_device_id });
        defer db.close();
        var saved = try db.botTimers(allocator, .encrypted);
        defer saved.deinit();
        try std.testing.expectEqual(count, saved.items.len);
    }

    fn expectNotSaved(self: *World, text: []const u8) !void {
        for ([_][]const u8{ "bot.db", "bot.db-wal", "bot2.db", "bot2.db-wal" }) |name| {
            const bytes = self.tmp.dir.readFileAlloc(io, name, allocator, .unlimited) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            defer allocator.free(bytes);
            try std.testing.expect(std.mem.find(u8, bytes, text) == null);
        }
        var files: usize = 0;
        for ([_][]const u8{ "keys", "keys2" }) |name| {
            var dir = self.tmp.dir.openDir(io, name, .{ .iterate = true }) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            defer dir.close(io);
            var walker = try dir.walk(allocator);
            defer walker.deinit();
            while (try walker.next(io)) |entry| if (entry.kind == .file) {
                const bytes = try dir.readFileAlloc(io, entry.path, allocator, .unlimited);
                defer allocator.free(bytes);
                files += 1;
                try std.testing.expect(std.mem.find(u8, bytes, text) == null);
            };
        }
        try std.testing.expect(files != 0);
    }

    fn exec(self: *World, sql: []const u8) !void {
        var db = try Store.open(io, allocator, self.db_path, .{ .user_id = hs.alice, .device_id = hs.alice_device });
        defer db.close();
        try db.connection.exec(sql);
    }

    fn note(self: *World, comptime format: []const u8, args: anytype) !void {
        try self.seen.print(allocator, format ++ " ", args);
    }
};

/// The test server takes one connection at a time, so bob must hang up before the bot runs.
const Bob = struct {
    http: matrix.HttpClient,
    session: matrix.auth.Session,

    fn connect(world: *World) !Bob {
        var buf: [64]u8 = undefined;
        return .{
            .http = .init(allocator, io),
            .session = try hs.makeSession(allocator, try world.server.url(&buf), world.server.bob_id, hs.bob_device, "tok-bob"),
        };
    }

    fn close(self: *Bob) void {
        self.session.deinit(allocator);
        self.http.deinit();
    }
};

/// The real backend as it reports a sender that puts no device keys into its room keys (MSC4147), which `matrix_crypto`
/// always does: the device is unknown until the bot has asked for it.
const OldSender = struct {
    var server: *hs.ReplayHomeserver = undefined;

    pub const Machine = crypto.Machine;
    pub const replay = struct {
        pub fn applyUpdate(client: *Client, io_: std.Io, gpa: std.mem.Allocator, update: *const matrix.SyncClient.Update, db: *Store, comptime save: anytype, target: anytype) crypto.Client.ProcessSyncError!crypto.replay.Outcome(Store.SaveError) {
            return crypto.replay.applyUpdate(&client.real, io_, gpa, update, db, save, .{ .http = target.http, .session = target.session });
        }
    };
    pub const Client = struct {
        real: crypto.Client,
        machine: *Machine,

        pub fn init(gpa: std.mem.Allocator, machine: *Machine) Client {
            return .{ .real = .init(gpa, machine), .machine = machine };
        }

        pub fn deinit(self: *Client) void {
            self.real.deinit();
        }

        pub fn decryptRoomEvent(self: *Client, io_: std.Io, arena: std.mem.Allocator, room: []const u8, raw: matrix.sync.RawEvent) !crypto.Client.DecryptedRoomEvent {
            var decrypted = try self.real.decryptRoomEvent(io_, arena, room, raw);
            if (!server.has_queried_bob) decrypted.sender_trust = .unknown_device;
            return decrypted;
        }

        pub fn sendEncryptedEvent(self: *Client, io_: std.Io, arena: std.mem.Allocator, http: *matrix.HttpClient, session: *const matrix.auth.Session, event: anytype, options: anytype) !crypto.Client.SendOutcome {
            return self.real.sendEncryptedEvent(io_, arena, http, session, .{
                .room_id = event.room_id,
                .transaction_id = event.transaction_id,
                .event_type = event.event_type,
                .content_json = event.content_json,
            }, .{ .timeout = options.timeout });
        }

        pub fn sendEncryptedMedia(self: *Client, io_: std.Io, arena: std.mem.Allocator, http: *matrix.HttpClient, session: *const matrix.auth.Session, message: anytype, options: anytype) !crypto.Client.SendOutcome {
            return self.real.sendEncryptedMedia(io_, arena, http, session, .{
                .room_id = message.room_id,
                .transaction_id = message.transaction_id,
                .content = message.content,
            }, .{ .timeout = options.timeout });
        }
    };
};

fn ping(ctx: *bot.Context, _: struct {}) !void {
    try ctx.userData(World).note("ping", .{});
    try ctx.reply("pong");
}

var action: *const fn (*bot.Context) anyerror!void = undefined;

/// Notes the error of `action`, so that a failed expectation shows.
fn go(ctx: *bot.Context, _: struct {}) !void {
    if (action(ctx)) |_| try ctx.userData(World).note("done", .{}) else |err| try ctx.userData(World).note("{t}", .{err});
}

fn noteMessage(ctx: *bot.Context, message: bot.Message) !void {
    try ctx.userData(World).note("{s}{s}", .{ if (ctx.was_encrypted) "" else "plain:", message.body });
}

fn renamed(a: std.mem.Allocator, event: []const u8, event_id: []const u8) ![]const u8 {
    const start = std.mem.find(u8, event, "$enc-").?;
    const end = start + std.mem.findScalar(u8, event[start..], '"').?;
    return std.mem.concat(a, u8, &.{ event[0..start], event_id, event[end..] });
}

test "an encrypted command runs and gets an encrypted answer, and neither plaintext nor a replay runs one" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const place = try world.sendText("!ping");
    const forged = "{\"type\":\"m.room.message\",\"event_id\":\"$forged\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":1,\"content\":{\"msgtype\":\"m.text\",\"body\":\"!ping\"}}";
    const replayed = try renamed(world.arena.allocator(), world.eventAt(place), "$replayed");
    try world.resumeAfter(1, &.{
        try world.sync("s2", true, &.{ world.eventAt(place), forged, replayed }),
        try world.sync("s3", false, &.{try renamed(world.arena.allocator(), world.eventAt(place), "$later")}),
    });
    try world.expectSeen("ping plain:!ping ");
    try std.testing.expectEqual(place + 2, world.server.room_events.items.len);
    const answer = try world.read(place + 1);
    try std.testing.expectEqualStrings("pong", answer.content.message.body);
    try std.testing.expectEqualStrings("m.notice", answer.content.message.msgtype);
}

test "a command whose key comes after a restart runs once and leaves no plaintext on disk" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const place = try world.sendText("!ping");
    const secret = try world.sendText("synthetic-secret");
    try world.resumeAfter(1, &.{try world.sync("s2", false, &.{ world.eventAt(place), world.eventAt(secret) })});
    try world.expectSeen("");
    try world.resumeAfter(2, &.{ try world.sync("s3", true, &.{}), try world.sync("s4", true, &.{}) });
    try world.expectSeen("ping synthetic-secret ");
    try world.resumeAfter(4, &.{});
    try world.expectSeen("ping synthetic-secret ");
    try std.testing.expectEqualStrings("pong", (try world.read(secret + 1)).content.message.body);

    try world.expectNotSaved("synthetic-secret");
    try world.expectNotSaved("!ping");
}

test "a wait ends at the age limit" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const old = try world.sendText("old");
    try world.resumeAfter(1, &.{try world.sync("s2", false, &.{world.eventAt(old)})});
    world.max_age_ms = 1;
    try io.sleep(.fromMilliseconds(5), .awake);
    try world.resumeAfter(2, &.{try world.sync("s3", false, &.{})});
    world.max_age_ms = null;
    const last = try world.sendText("last");
    try world.resumeAfter(3, &.{try world.sync("s4", true, &.{world.eventAt(last)})});
    try world.expectSeen("last ");
}

test "a wait ends at a redaction and when the bot joins again" {
    var world: World = undefined;
    try world.start(batch("s1", "{\"type\":\"m.room.create\",\"event_id\":\"$c\",\"sender\":\"@bob:example.org\",\"state_key\":\"\",\"content\":{\"room_version\":\"11\"}}," ++ encryption_state));
    defer world.deinit();
    const redaction = "{\"type\":\"m.room.redaction\",\"event_id\":\"$r\",\"sender\":\"@bob:example.org\",\"content\":{\"redacts\":\"$enc-2:example.org\"}}";
    const join = "{\"type\":\"m.room.member\",\"event_id\":\"$j\",\"sender\":\"@alice:example.org\",\"state_key\":\"@alice:example.org\",\"content\":{\"membership\":\"join\"}}";

    // Before the bot joins again.
    const before = try world.sendText("before");
    try world.resumeAfter(1, &.{ try world.sync("s2", false, &.{world.eventAt(before)}), batch("s3", join) });
    const redacted = try world.sendText("redacted");
    try std.testing.expect(std.mem.find(u8, world.eventAt(redacted), "$enc-2:") != null);
    try world.resumeAfter(3, &.{ try world.sync("s4", false, &.{world.eventAt(redacted)}), batch("s5", redaction), try world.sync("s6", true, &.{}) });
    try world.expectSeen("");
    // The keys did arrive.
    const last = try world.sendText("last");
    try world.resumeAfter(6, &.{try world.sync("s7", true, &.{world.eventAt(last)})});
    try world.expectSeen("last ");
}

test "a restart respects the redaction saved after a key store commit" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const removed = try world.sendText("!ping");
    const kept = try world.sendText("kept");
    try world.resumeAfter(1, &.{try world.sync("s2", false, &.{ world.eventAt(removed), world.eventAt(kept) })});
    const redaction = "{\"type\":\"m.room.redaction\",\"event_id\":\"$r1\",\"sender\":\"@bob:example.org\",\"content\":{\"redacts\":\"$enc-1:example.org\"}}";
    const batches = [_][]const u8{ "{}", "{}", try world.sync("s3", true, &.{redaction}) };
    try world.exec("CREATE TRIGGER fail BEFORE UPDATE OF next_batch ON account BEGIN SELECT RAISE(ABORT, 'test'); END");
    try std.testing.expectError(error.StorageFailed, world.runAny(&batches));
    try world.expectSeen("");
    try world.exec("DROP TRIGGER fail");
    try world.run(&batches);
    try world.expectSeen("kept ");
}

test "a crash between the two databases loses no key and repeats no event" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const place = try world.sendText("!ping");
    const batches: []const []const u8 = &.{ "{}", try world.sync("s2", true, &.{world.eventAt(place)}) };
    try world.exec("CREATE TRIGGER fail BEFORE UPDATE OF next_batch ON account BEGIN SELECT RAISE(ABORT, 'test'); END");
    try std.testing.expectError(error.StorageFailed, world.runAny(batches));
    try world.expectSeen("");
    try world.exec("DROP TRIGGER fail");
    // After the handler, the event is still unfinished, so it runs again with the same transaction ID.
    try world.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    try std.testing.expectError(error.StorageFailed, world.runAny(batches));
    try world.exec("DROP TRIGGER fail");
    try world.resumeAfter(2, &.{});
    try world.expectSeen("ping ping ");
    try std.testing.expectEqual(2, world.server.sendAttempts() - (place + 1));
    try std.testing.expectEqual(place + 2, world.server.room_events.items.len);
}

test "media goes to an encrypted room only encrypted, and its keys nowhere else" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    action = struct {
        fn run(ctx: *bot.Context) !void {
            const source = try ctx.upload(ctx.room_id, "synthetic-bytes", .{ .content_type = "text/plain", .filename = "a.txt" });
            try std.testing.expect(source == .encrypted);
            const server = &ctx.userData(World).server;
            try std.testing.expectEqual("synthetic-bytes".len, server.upload.items.len);
            try std.testing.expect(!std.mem.eql(u8, "synthetic-bytes", server.upload.items));
            try ctx.sendMedia(ctx.room_id, .{ .msgtype = .file, .body = "a.txt", .source = source });
            const plain: matrix.media_events.Source = .{ .plain = try .parse("mxc://example.org/plain") };
            try std.testing.expectError(error.EncryptedRoom, ctx.sendMedia(ctx.room_id, .{ .msgtype = .file, .body = "x", .source = plain }));
        }
    }.run;
    const place = try world.sendText("!go");
    try world.resumeAfter(1, &.{try world.sync("s2", true, &.{world.eventAt(place)})});
    try world.expectSeen("done ");
    try std.testing.expectEqual(place + 2, world.server.room_events.items.len);
    const content = (try world.read(place + 1)).raw.object.get("content").?.object;
    try std.testing.expect(content.get("file") != null and content.get("url") == null);
}

test "a plain room gets plaintext but no keys of media, and a new encrypted room no plaintext" {
    var world: World = undefined;
    try world.start(plain_room);
    defer world.deinit();
    world.server.encryption_status = "404 Not Found";
    world.server.encryption_json = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}";
    action = struct {
        fn run(ctx: *bot.Context) !void {
            const server = &ctx.userData(World).server;
            try ctx.reply("hello");
            try std.testing.expect(std.mem.find(u8, server.plaintext.items, "hello") != null);
            server.plaintext.clearRetainingCapacity();
            var url = "mxc://example.org/media".*;
            const secret: matrix.media_events.Source = .{ .encrypted = .{ .url = &url, .key = @splat(1), .iv = @splat(0), .sha256 = @splat(0) } };
            try std.testing.expectError(error.EncryptedRoom, ctx.sendMedia(ctx.room_id, .{ .msgtype = .file, .body = "x", .source = secret }));

            server.encryption_status = "200 OK";
            server.encryption_json = "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}";
            const new = try ctx.createRoom(.{ .initial_state = &.{matrix.rooms.encryption_state} });
            try ctx.send(new, .{ .body = "secret" });
            try std.testing.expect(try ctx.upload(new, "x", .{}) == .encrypted);
        }
    }.run;
    const command = "{\"type\":\"m.room.message\",\"event_id\":\"$1\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":1,\"content\":{\"msgtype\":\"m.text\",\"body\":\"!go\"}}";
    try world.resumeAfter(1, &.{batch("s2", command)});
    try world.expectSeen("done ");
    try std.testing.expectEqual(1, world.server.room_events.items.len);
}

test "a room whose keys the bot holds gets no plaintext, whatever the server says" {
    var world: World = undefined;
    // The server hides the state event.
    try world.start(plain_room);
    defer world.deinit();
    action = struct {
        fn run(ctx: *bot.Context) !void {
            const server = &ctx.userData(World).server;
            server.encryption_status = "404 Not Found";
            server.encryption_json = "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}";
            try std.testing.expectError(error.EncryptedRoom, ctx.reply("secret"));
            try std.testing.expect(try ctx.upload(ctx.room_id, "secret", .{}) == .encrypted);
            server.encryption_status = "500 Internal Server Error";
            server.encryption_json = "{}";
            try std.testing.expectError(error.RequestFailed, ctx.reply("secret"));
        }
    }.run;
    const place = try world.sendText("!go");
    const forged = "{\"type\":\"m.room.message\",\"event_id\":\"$forged\",\"sender\":\"@bob:example.org\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"!ping\"}}";
    try world.resumeAfter(1, &.{try world.sync("s2", true, &.{ world.eventAt(place), forged })});
    try world.expectSeen("done plain:!ping ");
}

const lunch: matrix.polls.Start = .{ .question = "synthetic-question", .answers = &.{ .{ .id = "p", .text = "pizza" }, .{ .id = "s", .text = "salad" } } };

test "a poll and a menu count encrypted votes and choices only" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.encryption.decrypted_data = .store_unencrypted;
    world.handlers = .{ .choice = noteChoice, .poll_ended = noteResult };
    action = struct {
        fn run(ctx: *bot.Context) !void {
            try ctx.startPoll(ctx.room_id, lunch, 60 * 60 * 1000);
            try ctx.offerChoices(ctx.room_id, ctx.event_id.?, .{ .keys = &.{ "✅", "❌" }, .duration_ms = 60_000 });
        }
    }.run;
    const start = try world.sendText("!go");
    const first = try world.sync("s2", true, &.{world.eventAt(start)});

    // The bot sends the poll as event 2 and the reactions as 3 and 4.
    const vote = "{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$enc-2:example.org\"},\"org.matrix.msc3381.poll.response\":{\"answers\":[\"s\"]}}";
    const forged_vote = "{\"type\":\"org.matrix.msc3381.poll.response\",\"event_id\":\"$fv\",\"sender\":\"@carol:example.org\",\"origin_server_ts\":5,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$enc-2:example.org\"},\"org.matrix.msc3381.poll.response\":{\"answers\":[\"p\"]}}}";
    const choice = "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$enc-1:example.org\",\"key\":\"✅\"}}";
    const forged_choice = "{\"type\":\"m.reaction\",\"event_id\":\"$fc\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":5,\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$enc-1:example.org\",\"key\":\"❌\"}}}";
    // Written before the bot runs, because the menu lives for one run. Their IDs do not matter.
    const a = world.arena.allocator();
    const vote_event = try renamed(a, world.eventAt(try world.send("org.matrix.msc3381.poll.response", vote)), "$vote");
    const honest = try renamed(a, world.eventAt(try world.send("m.reaction", choice)), "$choice");
    // The server turns the visible copy of the choice into the other one.
    const changed = try std.mem.replaceOwned(u8, a, honest, "✅", "❌");
    world.server.event_counter = 1;
    try world.resumeAfter(1, &.{
        first,
        try world.sync("s3", false, &.{ forged_choice, forged_vote, try std.mem.replaceOwned(u8, a, changed, "$choice", "$changed") }),
        try world.sync("s4", false, &.{ honest, vote_event }),
    });
    try world.expectSeen("done choice:0 ");
    // Ends the poll in the next run.
    try world.exec("UPDATE bot_schedule SET due_at = 0 WHERE namespace = CAST('poll' AS BLOB)");
    try world.resumeAfter(4, &.{"{\"next_batch\":\"s5\"}"});
    try world.expectSeen("done choice:0 result:salad/1 ");
}

fn noteChoice(ctx: *bot.Context, choice: bot.Choice) !void {
    try ctx.userData(World).note("choice:{d}", .{choice.index});
}

fn noteResult(ctx: *bot.Context, result: bot.PollResult) !void {
    try std.testing.expect(result.is_closed);
    try ctx.userData(World).note("result:{s}/{d}", .{ result.winners[0].text, result.voters });
}

test "what an encrypted room contains reaches the open database only with consent" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.handlers = .{ .scheduled = struct {
        fn due(ctx: *bot.Context, scheduled: bot.Scheduled) !void {
            try ctx.send(ctx.room_id, .{ .body = try scheduled.data([]const u8) });
        }
    }.due };
    action = struct {
        fn run(ctx: *bot.Context) !void {
            const data = ctx.data("notes");
            const timing: bot.Timing = .{ .at_ms = 0 };
            if (ctx.userData(World).encryption.decrypted_data == .refuse) {
                try std.testing.expectError(error.UnencryptedStorage, data.put("k", "v"));
                try std.testing.expectError(error.UnencryptedStorage, ctx.schedule(ctx.room_id, "id", "due", timing));
                try std.testing.expectError(error.UnencryptedStorage, ctx.schedule("!plain:example.org", "id", "due", timing));
                try std.testing.expectError(error.UnencryptedStorage, ctx.startPoll(ctx.room_id, lunch, 1));
            } else {
                try data.put("k", "v");
                try ctx.schedule(ctx.room_id, "id", "due", timing);
            }
            try std.testing.expect((try data.get([]const u8, "k") == null) == (ctx.userData(World).encryption.decrypted_data == .refuse));
        }
    }.run;
    const first = try world.sendText("!go");
    try world.resumeAfter(1, &.{try world.sync("s2", true, &.{world.eventAt(first)})});
    try world.expectSeen("done ");
    try std.testing.expectEqual(first + 1, world.server.room_events.items.len);

    world.encryption.decrypted_data = .store_unencrypted;
    const second = try world.sendText("!go");
    try world.resumeAfter(2, &.{try world.sync("s3", true, &.{world.eventAt(second)})});
    try world.expectSeen("done done ");
    try std.testing.expectEqualStrings("due", (try world.read(second + 1)).content.message.body);
}

test "a crypto store opens only for its device and with its passphrase" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const right = world.encryption;
    world.encryption.passphrase = "wrong";
    try std.testing.expectError(error.EncryptionFailed, world.runAny(&.{}));
    world.encryption.passphrase = "";
    try std.testing.expectError(error.EncryptionFailed, world.runAny(&.{}));
    world.encryption = right;
    world.encryption.path = try std.fmt.allocPrint(world.arena.allocator(), ".zig-cache/tmp/{s}/other", .{world.tmp.sub_path});
    const other = try crypto.Machine.openSqlite(world.encryption.path, hs.passphrase, hs.alice, "OTHER");
    try other.deinit();
    try std.testing.expectError(error.EncryptionFailed, world.runAny(&.{}));
}

const plain_text = "{\"type\":\"m.room.message\",\"event_id\":\"$plain\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":1,\"content\":{\"msgtype\":\"m.text\",\"body\":\"x\"}}";

/// Sends an encrypted message for each plaintext one.
fn announce(ctx: *bot.Context, message: bot.Message) !void {
    try noteMessage(ctx, message);
    if (!ctx.was_encrypted) try ctx.send(ctx.room_id, .{ .body = "announcement" });
}

test "an event of an unknown device runs after another send has asked for the device" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.is_old_sender = true;
    world.handlers = .{ .message = announce };
    const place = try world.sendText("waited");
    world.server.has_queried_bob = false;
    // The bot has enough keys on the server, so it sends no request after this sync.
    const without_requests = "{\"next_batch\":\"s3\",\"device_one_time_keys_count\":{\"signed_curve25519\":50}}";
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{ world.eventAt(place), plain_text }), without_requests });
    try std.testing.expect(world.server.has_queried_bob);
    try world.expectSeen("plain:x waited ");
}

test "an event of an unknown device runs when the request for it succeeds and a later one fails" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.is_old_sender = true;
    world.handlers = .{ .message = announce };
    const place = try world.sendText("waited");
    // More members than one query can hold.
    var members: std.Io.Writer.Allocating = .init(world.arena.allocator());
    try members.writer.writeAll("{\"joined\":{\"@alice:example.org\":{},\"@bob:example.org\":{}");
    for (0..300) |index| try members.writer.print(",\"@user{d}:example.org\":{{}}", .{index});
    try members.writer.writeAll("}}");
    world.server.joined_json = members.written();
    world.server.has_queried_bob = false;
    // The first one of the announcement.
    world.server.fail_queries = 1;
    world.server.query_only_bob = true;
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{ world.eventAt(place), plain_text }), "{\"next_batch\":\"s3\"}" });
    try std.testing.expect(world.server.has_queried_bob);
    try world.expectSeen("plain:x waited ");
}

test "a waiting event makes at most one sync return at once" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.is_old_sender = true;
    const unknown = try world.sendText("unknown device");
    const with_key = try world.sync("s2", true, &.{world.eventAt(unknown)});
    const without_key = try std.mem.replaceOwned(u8, world.arena.allocator(), world.eventAt(unknown), "\"session_id\":\"", "\"session_id\":\"x");
    world.server.has_queried_bob = false;
    world.server.fail_queries = std.math.maxInt(usize);
    world.server.quick_syncs = 0;
    // Each of them makes the bot try again.
    const other = "{\"type\":\"org.example.other\",\"sender\":\"@bob:example.org\",\"content\":{}}";
    try world.resumeAfter(1, &.{
        with_key,
        "{\"next_batch\":\"s3\",\"to_device\":{\"events\":[" ++ other ++ "]}}",
        try std.mem.replaceOwned(u8, world.arena.allocator(), try world.sync("s4", false, &.{try renamed(world.arena.allocator(), without_key, "$no-key")}), "\"events\":[]", "\"events\":[" ++ other ++ "]"),
        "{\"next_batch\":\"s5\",\"to_device\":{\"events\":[" ++ other ++ "]}}",
        "{\"next_batch\":\"s6\",\"to_device\":{\"events\":[" ++ other ++ "]}}",
    });
    try world.expectSeen("");
    // The first one of the run, and the one that sends the request for the device.
    try std.testing.expectEqual(2, world.server.quick_syncs);
}

test "a redaction or a new join ends a wait even if the key comes in the same sync" {
    const inside = "{\"type\":\"m.room.redaction\",\"event_id\":\"$r1\",\"sender\":\"@bob:example.org\",\"content\":{\"redacts\":\"$enc-1:example.org\"}}";
    const outside = "{\"type\":\"m.room.redaction\",\"event_id\":\"$r2\",\"sender\":\"@bob:example.org\",\"redacts\":\"$enc-2:example.org\",\"content\":{}}";
    const join = "{\"type\":\"m.room.member\",\"event_id\":\"$j\",\"sender\":\"@alice:example.org\",\"state_key\":\"@alice:example.org\",\"content\":{\"membership\":\"join\"}}";
    const version_11 = batch("s1", "{\"type\":\"m.room.create\",\"event_id\":\"$c\",\"sender\":\"@bob:example.org\",\"state_key\":\"\",\"content\":{\"room_version\":\"11\"}}," ++ encryption_state);
    const cases = [_]struct { []const u8, []const []const u8, []const u8 }{
        // In version 11 the homeserver does not check the field outside of the content.
        .{ version_11, &.{ inside, outside }, "b c " },
        // The version is unknown, so either field can be the right one.
        .{ encrypted_room, &.{ inside, outside }, "c " },
        .{ version_11, &.{join}, "" },
    };
    for (cases) |case| {
        var world: World = undefined;
        try world.start(case[0]);
        defer world.deinit();
        const a = try world.sendText("a");
        const b = try world.sendText("b");
        const c = try world.sendText("c");
        try world.resumeAfter(1, &.{ try world.sync("s2", false, &.{ world.eventAt(a), world.eventAt(b), world.eventAt(c) }), try world.sync("s3", true, case[1]) });
        try world.expectSeen(case[2]);
    }
}

const plain_command = "{\"type\":\"m.room.message\",\"event_id\":\"$1\",\"sender\":\"@bob:example.org\",\"origin_server_ts\":1,\"content\":{\"msgtype\":\"m.text\",\"body\":\"!go\"}}";

fn answerEncryption(server: *hs.ReplayHomeserver, is_encrypted: bool) void {
    server.encryption_status = if (is_encrypted) "200 OK" else "404 Not Found";
    server.encryption_json = if (is_encrypted) "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}" else "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}";
}

test "without consent no poll or schedule is saved for a room that only the server knows to be encrypted" {
    var world: World = undefined;
    try world.start(plain_room);
    defer world.deinit();
    action = struct {
        fn run(ctx: *bot.Context) !void {
            const server = &ctx.userData(World).server;
            answerEncryption(server, true);
            const new = try ctx.createRoom(.{ .initial_state = &.{matrix.rooms.encryption_state} });
            // The room of the command has enabled encryption since the last sync.
            for ([_][]const u8{ new, ctx.room_id }) |target| {
                try std.testing.expectError(error.UnencryptedStorage, ctx.schedule(target, "id", "synthetic-question", .{ .at_ms = std.math.maxInt(i64) }));
                try std.testing.expectError(error.UnencryptedStorage, ctx.startPoll(target, lunch, 60_000));
            }
            // Nobody can say whether it is encrypted.
            try std.testing.expectError(error.UnencryptedStorage, ctx.schedule("!unknown:example.org", "id", "synthetic-question", .{ .at_ms = std.math.maxInt(i64) }));
        }
    }.run;
    try world.resumeAfter(1, &.{batch("s2", plain_command)});
    try world.expectSeen("done ");
    try std.testing.expectEqual(0, world.server.room_events.items.len);
    try world.expectNotSaved("synthetic-question");
}

test "without consent polls and schedules still work in a plain room" {
    var world: World = undefined;
    try world.start(plain_room);
    defer world.deinit();
    action = struct {
        fn run(ctx: *bot.Context) !void {
            answerEncryption(&ctx.userData(World).server, false);
            try ctx.schedule(ctx.room_id, "id", "x", .{ .at_ms = std.math.maxInt(i64) });
            try ctx.startPoll(ctx.room_id, lunch, 60_000);
        }
    }.run;
    try world.resumeAfter(1, &.{batch("s2", plain_command)});
    try std.testing.expectEqualStrings("done ", world.seen.items);
    try std.testing.expect(std.mem.find(u8, world.server.plaintext.items, "synthetic-question") != null);
}

test "an event whose reply target the server changed or removed reaches no handler" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.handlers = .{ .message = struct {
        fn run(ctx: *bot.Context, message: bot.Message) !void {
            try ctx.userData(World).note("{s}{s}", .{ if (std.mem.startsWith(u8, ctx.event_id.?, "$changed")) "changed:" else "", message.body });
        }
    }.run };
    const a = world.arena.allocator();
    const reply = world.eventAt(try world.send("m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"reply\",\"m.relates_to\":{\"m.in_reply_to\":{\"event_id\":\"$target\"}}}"));
    const thread = world.eventAt(try world.send("m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"thread\",\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$root\",\"is_falling_back\":true,\"m.in_reply_to\":{\"event_id\":\"$target\"}}}"));
    const changes = [_]struct { []const u8, []const u8, []const u8 }{
        .{ reply, "$target", "$other" },
        .{ reply, "{\"m.in_reply_to\":{\"event_id\":\"$target\"}}", "{}" },
        .{ thread, "$target", "$other" },
        .{ thread, "\"is_falling_back\":true", "\"is_falling_back\":false" },
    };
    var events: std.ArrayList([]const u8) = .empty;
    for (changes, 0..) |change, index| {
        const id = try std.fmt.allocPrint(a, "$changed{d}", .{index});
        const changed = try std.mem.replaceOwned(u8, a, change[0], change[1], change[2]);
        try std.testing.expect(!std.mem.eql(u8, changed, change[0]));
        try events.append(a, try renamed(a, changed, id));
    }
    try events.appendSlice(a, &.{ reply, thread });
    try world.resumeAfter(1, &.{try world.sync("s2", true, events.items)});
    try world.expectSeen("reply thread ");
}

test "a room that the server once called encrypted gets no plaintext in this run" {
    var world: World = undefined;
    try world.start(plain_room);
    defer world.deinit();
    action = struct {
        fn run(ctx: *bot.Context) !void {
            const server = &ctx.userData(World).server;
            const new = try ctx.createRoom(.{});
            answerEncryption(server, true);
            // Fails before the bot has a key of the room.
            server.fail_queries = 1;
            try std.testing.expectError(error.RequestFailed, ctx.reply("secret"));
            try std.testing.expect(try ctx.upload(new, "secret", .{}) == .encrypted);
            answerEncryption(server, false);
            for ([_][]const u8{ ctx.room_id, new }) |target| {
                try std.testing.expectError(error.EncryptedRoom, ctx.send(target, .{ .body = "secret" }));
                try std.testing.expect(try ctx.upload(target, "secret", .{}) == .encrypted);
            }
        }
    }.run;
    try world.resumeAfter(1, &.{batch("s2", plain_command)});
    try world.expectSeen("done ");
}

test "a damaged row runs neither a plaintext command nor another event" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const a = world.arena.allocator();
    var events: [4][]const u8 = undefined;
    for (events[0..3], [_][]const u8{ "wrong-key", "wrong-event", "intact" }) |*event, body| event.* = world.eventAt(try world.sendText(body));
    events[3] = plain_text;
    try world.resumeAfter(1, &.{try world.sync("s2", false, &events)});
    try world.expectSeen("plain:x ");
    try world.exec(try std.mem.concatWithSentinel(a, u8, &.{
        "UPDATE bot_schedule SET key = CAST('0' || CAST(key AS TEXT) AS BLOB) WHERE json LIKE '%$enc-1:%';",
        "UPDATE bot_schedule SET json = CAST(replace(CAST(json AS TEXT), '$enc-2:', '$other:') AS BLOB) WHERE json LIKE '%$enc-2:%';",
        "INSERT INTO bot_schedule (namespace, key, due_at, json) SELECT CAST('encrypted' AS BLOB), CAST(CAST(id AS TEXT) AS BLOB), 0, ",
        "CAST(json_object('room_id', '" ++ room_id ++ "', 'event_id', '$plain', 'position', id) AS BLOB) FROM timeline WHERE event_id = CAST('$plain' AS BLOB);",
    }, 0));
    try world.resumeAfter(2, &.{try world.sync("s3", true, &.{})});
    try world.expectSeen("plain:x intact ");
}

test "a waiting event does not run in a room that the bot has left" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const place = try world.sendText("waited");
    const leave = "{\"type\":\"m.room.member\",\"event_id\":\"$l\",\"sender\":\"@alice:example.org\",\"state_key\":\"@alice:example.org\",\"content\":{\"membership\":\"leave\"}}";
    try world.resumeAfter(1, &.{
        try world.sync("s2", false, &.{world.eventAt(place)}),
        try std.mem.replaceOwned(u8, world.arena.allocator(), try world.sync("s3", true, &.{leave}), "\"join\":{", "\"leave\":{"),
    });
    try world.expectSeen("");
}

test "junk in one room does not end the waits in another" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const a = world.arena.allocator();
    const wanted = try world.sendTo(hs.new_room_id, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"wanted\"}");
    const junk = try std.mem.replaceOwned(u8, a, world.eventAt(wanted), "\"session_id\":\"", "\"session_id\":\"x");
    const events = try a.alloc([]const u8, bot.max_waiting_events);
    for (events, 0..) |*event, index| event.* = try renamed(a, junk, try std.fmt.allocPrint(a, "$junk{d}", .{index}));
    try world.resumeAfter(1, &.{
        try std.mem.replaceOwned(u8, a, try world.sync("s2", false, &.{world.eventAt(wanted)}), room_id, hs.new_room_id),
        try world.sync("s3", false, events),
        try world.sync("s4", true, &.{}),
    });
    try world.expectSeen("wanted ");
}

test "an event under another sender reaches no handler" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.handlers = .{ .event = struct {
        fn run(ctx: *bot.Context, _: matrix.Event) !void {
            try ctx.userData(World).note("{s}", .{ctx.sender});
        }
    }.run };
    const a = world.arena.allocator();
    const event = world.eventAt(try world.sendText("x"));
    const changed = try std.mem.replaceOwned(u8, a, try renamed(a, event, "$changed"), "@bob:example.org", "@carol:example.org");
    try world.resumeAfter(1, &.{try world.sync("s2", true, &.{ changed, event })});
    try world.expectSeen("@bob:example.org ");
}

test "a retry canceled between the handlers leaves only the event handler" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.handlers = .{ .message = struct {
        fn run(ctx: *bot.Context, message: bot.Message) !void {
            const seen = ctx.userData(World);
            try noteMessage(ctx, message);
            seen.entered.set(ctx.io);
            try ctx.io.sleep(.fromMilliseconds(200), .awake);
        }
    }.run, .event = struct {
        fn run(ctx: *bot.Context, _: matrix.Event) !void {
            try ctx.userData(World).note("event", .{});
        }
    }.run };
    const place = try world.sendText("waited");
    const batches = [_][]const u8{ "{}", try world.sync("s2", false, &.{world.eventAt(place)}), try world.sync("s3", true, &.{}) };
    var future = try io.concurrent(World.runAny, .{ &world, &batches });
    const entered = world.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } });
    const result = future.cancel(io);
    try entered;
    try std.testing.expectError(error.Canceled, result);
    try world.expectSeen("waited ");
    try world.resumeAfter(3, &.{try world.sync("s4", false, &.{})});
    try world.expectSeen("waited event ");
}

/// Announces that the keys of bob have changed.
fn withBobChanged(a: std.mem.Allocator, sync: []const u8) ![]const u8 {
    return std.mem.concat(a, u8, &.{ "{\"device_lists\":{\"changed\":[\"@bob:example.org\"]},", sync[1..] });
}

test "the policy decides whether a device that its owner has not signed can run commands" {
    const cases = [_]struct { bot.SenderPolicy, []const u8 }{
        .{ .any_device, "unsigned signed " },
        .{ .signed_devices, "signed " },
        .{ .verified_users, "" },
    };
    for (cases) |case| {
        var world: World = undefined;
        try world.start(encrypted_room);
        defer world.deinit();
        world.encryption.senders = case[0];
        const a = world.arena.allocator();
        const unsigned = try world.sendText("unsigned");
        // The second sync sends the request for the devices of bob, which ends the wait.
        try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(unsigned)}), try world.sync("s3", false, &.{}) });
        try world.createBobIdentity(true);
        const signed = try world.sendText("signed");
        const last = try withBobChanged(a, try world.sync("s4", true, &.{world.eventAt(signed)}));
        // Old keys must not decide, so the event waits for an answer.
        world.server.fail_queries = 1;
        try world.resumeAfter(3, &.{ last, try world.sync("s5", false, &.{}) });
        try world.expectSeen(case[1]);
    }
}

const create_key: bot.IdentitySetup = .{ .recovery_key = .{ .create = World.saveKey } };

test "an identity and its key backup survive a restart, and a repeated setup changes neither" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    try world.setUp(create_key);
    const master_key = try world.masterKey(hs.alice);
    try std.testing.expect(master_key.len != 0);
    try std.testing.expect(world.server.account_data.contains("m.secret_storage.default_key"));

    const place = try world.sendText("!ping");
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(place)}), try world.sync("s3", false, &.{}) });
    try world.expectSeen("ping ");
    // The room keys of bob and of the bot.
    try std.testing.expectEqual(2, world.server.backup_keys.get(room_id).?.object.get("sessions").?.object.count());
    {
        const machine = try crypto.Machine.openSqlite(world.encryption.path, hs.passphrase, hs.alice, hs.alice_device);
        defer machine.deinit() catch @panic("crypto shutdown failed");
        try std.testing.expect((try machine.crossSigningStatus()).is_complete);
    }

    const bodies = world.server.account_bodies.items.len;
    try std.testing.expectError(error.RecoveryKeyExists, world.setUp(create_key));
    try std.testing.expectError(error.WrongRecoveryKey, world.setUp(.{ .recovery_key = .{ .existing = "synthetic" } }));
    try std.testing.expectEqual(bodies, world.server.account_bodies.items.len);
    try std.testing.expectEqual(1, world.saved_keys);
    try world.setUp(.{ .recovery_key = .{ .existing = world.recovery_key } });
    try std.testing.expectEqualStrings(master_key, try world.masterKey(hs.alice));

    try std.testing.expect(std.mem.find(u8, world.server.account_bodies.items, world.recovery_key) == null);
    try world.expectNotSaved(world.recovery_key);
}

test "setup refuses an unverifiable recovery key before writing secrets" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    try world.setUp(create_key);
    const data = &world.server.account_data;
    const id = data.get("m.secret_storage.default_key").?.object.get("key").?.string;
    const name = try std.mem.concat(world.arena.allocator(), u8, &.{ "m.secret_storage.key.", id });
    const description = &data.getPtr(name).?.object;
    try std.testing.expect(description.swapRemove("mac"));
    try std.testing.expect(description.swapRemove("iv"));
    var other = try crypto.backup.RecoveryKey.create(allocator);
    defer other.deinit(allocator);
    const writes = world.server.account_bodies.items.len;
    try std.testing.expectError(error.NoRecoveryKey, world.setUp(.{ .recovery_key = .{ .existing = other.recovery_key } }));
    try std.testing.expectEqual(writes, world.server.account_bodies.items.len);
}

test "a new device recovers the identity, the verified users and the room keys of a lost one" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    try world.createBobIdentity(true);
    try world.setUp(create_key);
    try world.verify(hs.bob, try world.masterKey(hs.bob));
    const old = try world.sendText("old");
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(old)}), try world.sync("s3", false, &.{}) });
    try world.expectSeen("old ");
    const master_key = try world.masterKey(hs.alice);

    try world.replaceDevice();
    try std.testing.expectError(error.IdentityExists, world.setUp(.{ .recovery_key = .{ .existing = world.recovery_key } }));
    try std.testing.expectError(error.WrongRecoveryKey, world.recover("synthetic"));
    const recovered = try world.recover(world.recovery_key);
    try std.testing.expectEqual(bot.RecoveredIdentity{ .backup = .recovered, .room_keys = 1 }, recovered);
    try std.testing.expectEqualStrings(master_key, try world.masterKey(hs.alice));
    // Safe to repeat.
    try std.testing.expectEqual(bot.RecoveredIdentity{ .backup = .recovered }, try world.recover(world.recovery_key));

    {
        const machine = try crypto.Machine.openSqlite(world.encryption.path, hs.passphrase, hs.alice, "ALICE2");
        defer machine.deinit() catch @panic("crypto shutdown failed");
        try std.testing.expect((try machine.crossSigningStatus()).is_complete);
        // Kept apart from the keys that decrypt, but the bot still knows that the room is encrypted.
        try std.testing.expect(!try machine.hasRoomKeys(room_id));
        const restored_path = try std.fs.path.join(allocator, &.{ world.encryption.path, "restored" });
        defer allocator.free(restored_path);
        const restored = try crypto.Machine.openSqlite(restored_path, hs.passphrase, hs.alice, "ALICE2");
        defer restored.deinit() catch @panic("crypto shutdown failed");
        try std.testing.expect(try restored.hasRoomKeys(room_id));
        const status = try restored.backupStatus(allocator);
        defer status.deinit();
        try std.testing.expect(status.value.version == null);
    }

    world.encryption.senders = .verified_users;
    try world.run(&.{encrypted_room});
    // Bob learns of the new device and shares the same room key with it, which the bot then trusts again.
    const news = try matrix.sync.parseBatch(allocator, "{\"next_batch\":\"x\",\"device_lists\":{\"changed\":[\"@alice:example.org\"]}}");
    defer news.deinit();
    allocator.free(try world.bob.processSyncChanges(io, allocator, &news.value));
    const new = try world.sendText("new");
    const session_of = "\"session_id\":\"";
    const id = struct {
        fn of(event: []const u8) []const u8 {
            const start = std.mem.find(u8, event, session_of).? + session_of.len;
            return event[start..][0..43];
        }
    }.of;
    try std.testing.expectEqualStrings(id(world.eventAt(old)), id(world.eventAt(new)));
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(new)}), try world.sync("s3", false, &.{}) });
    try world.expectSeen("old new ");
    // Neither a run nor a repeated recovery makes the old message run again under a new ID, but fresh ones do run.
    const a = world.arena.allocator();
    try world.resumeAfter(3, &.{try world.sync("s4", false, &.{try renamed(a, world.eventAt(old), "$replayed")})});
    try world.expectSeen("old new ");
    _ = try world.recover(world.recovery_key);
    const fresh = try world.sendText("fresh");
    try world.resumeAfter(4, &.{try world.sync("s5", true, &.{ try renamed(a, world.eventAt(old), "$again"), try renamed(a, world.eventAt(new), "$new-again"), world.eventAt(fresh) })});
    try world.expectSeen("old new fresh ");
    try world.expectNotSaved(world.recovery_key);
}

test "only verified_users rejects an intervening identity reset after losing the crypto store" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    try world.createBobIdentity(true);
    try world.setUp(create_key);
    try world.verify(hs.bob, try world.masterKey(hs.bob));
    try world.resetBobIdentity();
    try world.replaceDevice();
    _ = try world.recover(world.recovery_key);
    world.encryption.senders = .verified_users;
    try world.run(&.{encrypted_room});
    const first = try world.sendText("first");
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(first)}), try world.sync("s3", false, &.{}) });
    try world.expectSeen("");
    try world.expectWaiting(0);

    // The new store has never seen the identity that the previous device verified.
    world.encryption.senders = .signed_devices;
    const second = try world.sendText("second");
    try world.resumeAfter(3, &.{try world.sync("s4", true, &.{world.eventAt(second)})});
    try world.expectSeen("second ");
    world.encryption.senders = .any_device;
    const third = try world.sendText("third");
    try world.resumeAfter(4, &.{try world.sync("s5", true, &.{world.eventAt(third)})});
    try world.expectSeen("second third ");
}

test "only the owner of the expected master key becomes a verified user" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    const a = world.arena.allocator();
    world.encryption.senders = .verified_users;
    try world.createBobIdentity(true);
    const master_key = try world.masterKey(hs.bob);
    try std.testing.expectError(error.NoIdentity, world.verify(hs.bob, master_key));
    try world.setUp(create_key);
    try std.testing.expectError(error.WrongMasterKey, world.verify(hs.bob, try world.masterKey(hs.alice)));
    try std.testing.expectError(error.UnknownUser, world.verify("@carol:example.org", master_key));

    const before = try world.sendText("before");
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(before)}), try world.sync("s3", false, &.{}) });
    try world.expectSeen("");
    try world.verify(hs.bob, master_key);
    // The backend keeps the trust that it has saved with a room key, so the next key counts.
    const same_key = try world.sendText("same-key");
    try world.bob.machine.invalidateGroupSession(room_id);
    const verified = try world.sendText("verified");
    try world.resumeAfter(3, &.{try world.sync("s4", true, &.{ world.eventAt(same_key), world.eventAt(verified) })});
    try world.expectSeen("verified ");

    // Someone else could be behind a new identity.
    {
        var bob = try Bob.connect(&world);
        defer bob.close();
        var outcome = try world.bob.bootstrapCrossSigning(io, allocator, &bob.http, &bob.session, .{ .reset = true });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .uploaded);
        try world.bob.machine.invalidateGroupSession(room_id);
    }
    const replaced = try world.sendText("replaced");
    // A key that comes before the bot knows of the change is still from the device that the old identity signed.
    try world.resumeAfter(4, &.{ try withBobChanged(a, try world.sync("s5", false, &.{})), try world.sync("s6", true, &.{world.eventAt(replaced)}), try world.sync("s7", false, &.{}) });
    try world.expectSeen("verified ");
    try std.testing.expectError(error.WrongMasterKey, world.verify(hs.bob, master_key));
}

test "a setup asks for the password only if the homeserver does, and can be repeated after each failure" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.server.password = "synthetic-password";
    try std.testing.expectError(error.AuthenticationRequired, world.setUp(create_key));
    try std.testing.expectError(error.AuthenticationRequired, world.setUp(.{ .recovery_key = create_key.recovery_key, .password = "wrong" }));
    try std.testing.expectEqual(0, world.server.identity_uploads);
    const setup: bot.IdentitySetup = .{ .recovery_key = create_key.recovery_key, .password = "synthetic-password" };
    // The answer that gets lost must not leave an identity without its keys.
    world.server.lose_identity_reply = true;
    world.refuses_key = true;
    try std.testing.expectError(error.RecoveryKeyNotSaved, world.setUp(setup));
    const master_key = try world.masterKey(hs.alice);
    try std.testing.expect(master_key.len != 0);
    try std.testing.expectEqual(0, world.server.account_data.count());

    world.refuses_key = false;
    world.server.fault = .{ .match = "PUT /_matrix/client/v3/user/%40alice%3Aexample.org/account_data/m.secret_storage.default_key", .status = "403 Forbidden" };
    try std.testing.expectError(error.RequestFailed, world.setUp(setup));
    world.server.fault = null;
    try world.setUp(setup);
    try std.testing.expectEqual(2, world.saved_keys);
    try std.testing.expectEqualStrings(master_key, try world.masterKey(hs.alice));
    // The last saved key is the right one.
    try std.testing.expectEqual(.recovered, (try world.recover(world.recovery_key)).backup);
}

test "a setup never replaces an identity or a backup of another client" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    try std.testing.expectError(error.NoRecoveryKey, world.recover((try crypto.backup.RecoveryKey.create(world.arena.allocator())).recovery_key));
    try world.useOtherClient(crypto.Client.createBackup, crypto.backup.ReplaceOptions{});
    try std.testing.expectError(error.BackupExists, world.setUp(create_key));
    try std.testing.expectEqual(0, world.saved_keys);
    world.server.backup = null;
    try world.setUp(create_key);

    // Someone resets the identity elsewhere, and the bot still holds the old keys.
    try world.useOtherClient(crypto.Client.bootstrapCrossSigning, crypto.verification.BootstrapOptions{ .reset = true });
    const master_key = try world.masterKey(hs.alice);
    const uploads = world.server.identity_uploads;
    try std.testing.expectError(error.IdentityExists, world.setUp(.{ .recovery_key = .{ .existing = world.recovery_key } }));
    try std.testing.expectError(error.IdentityNotRecovered, world.recover(world.recovery_key));
    try std.testing.expectEqual(uploads, world.server.identity_uploads);
    try std.testing.expectEqualStrings(master_key, try world.masterKey(hs.alice));
}

test "after a verified user resets the identity, no policy accepts the room keys of before" {
    for (std.enums.values(bot.SenderPolicy)) |policy| {
        var world: World = undefined;
        try world.start(encrypted_room);
        defer world.deinit();
        const a = world.arena.allocator();
        world.encryption.senders = policy;
        try world.createBobIdentity(true);
        try world.setUp(create_key);
        try world.verify(hs.bob, try world.masterKey(hs.bob));
        const before = try world.sendText("before");
        // The bot asks for the devices of a verified user before it accepts them for the first time.
        try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(before)}), try world.sync("s3", false, &.{}) });
        try world.expectSeen("before ");

        // Whoever has the device can go on with the same room key.
        try world.resetBobIdentity();
        const same_sync = try world.sendText("same-sync");
        const later = try world.sendText("later");
        try world.resumeAfter(3, &.{
            try withBobChanged(a, try world.sync("s4", true, &.{world.eventAt(same_sync)})),
            try world.sync("s5", false, &.{world.eventAt(later)}),
            try world.sync("s6", false, &.{}),
        });
        try world.expectSeen("before ");
        try world.expectWaiting(0);
    }
}

test "no policy accepts an unsigned device of a verified user whose identity was replaced" {
    for (std.enums.values(bot.SenderPolicy)) |policy| {
        var world: World = undefined;
        try world.start(encrypted_room);
        defer world.deinit();
        const a = world.arena.allocator();
        world.encryption.senders = policy;
        try world.createBobIdentity(true);
        try world.setUp(create_key);
        try world.verify(hs.bob, try world.masterKey(hs.bob));
        world.server.fault = .{ .match = "signatures/upload", .status = "400 Bad Request" };
        try world.resetBobIdentity();
        world.server.fault = null;
        const forged = try world.sendText("forged");
        try world.resumeAfter(1, &.{ try withBobChanged(a, try world.sync("s2", false, &.{})), try world.sync("s3", true, &.{world.eventAt(forged)}), try world.sync("s4", false, &.{}) });
        try world.expectSeen("");
        try world.expectWaiting(0);
    }
}

test "a strict policy refuses a device that its owner has removed, also with its old room key" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.encryption.senders = .signed_devices;
    try world.createBobIdentity(true);
    const before = try world.sendText("before");
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(before)}), try world.sync("s3", false, &.{}) });
    const stolen = try world.sendText("stolen");
    const removed = world.server.device_keys.getPtr(hs.bob).?.fetchRemove(hs.bob_device).?;
    allocator.free(removed.key);
    allocator.free(removed.value);
    try world.resumeAfter(3, &.{ try withBobChanged(world.arena.allocator(), try world.sync("s4", true, &.{world.eventAt(stolen)})), try world.sync("s5", false, &.{}) });
    try world.expectSeen("before ");
    try world.expectWaiting(0);
}

test "an event waits while the homeserver of its sender is unreachable" {
    var world: World = undefined;
    const bob_id = "@bob:elsewhere.example";
    try world.startWith(encrypted_room, bob_id);
    defer world.deinit();
    const a = world.arena.allocator();
    world.encryption.senders = .signed_devices;
    // Makes the bot ask for the device of bob, which is not signed yet.
    const unsigned = try world.sendText("unsigned");
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(unsigned)}), try world.sync("s3", false, &.{}) });
    try world.createBobIdentity(true);
    const signed = try world.sendText("signed");
    world.server.unreachable_server = "elsewhere.example";
    const news = try std.mem.replaceOwned(u8, a, try withBobChanged(a, try world.sync("s4", true, &.{world.eventAt(signed)})), hs.bob, bob_id);
    try world.resumeAfter(3, &.{ news, try world.sync("s5", false, &.{}), try world.sync("s6", false, &.{}) });
    try world.expectSeen("");
    try world.expectWaiting(1);
    world.server.unreachable_server = null;
    // A new run does not wait to ask again.
    try world.resumeAfter(6, &.{ try world.sync("s7", false, &.{}), try world.sync("s8", false, &.{}) });
    try world.expectSeen("signed ");
}

test "a setup finishes if both the answer and the authentication session are lost" {
    for ([_]@FieldType(hs.ReplayHomeserver, "ended_session"){ .challenge, .unknown }) |answer| {
        var world: World = undefined;
        try world.start(encrypted_room);
        defer world.deinit();
        world.server.password = "synthetic-password";
        world.server.lose_identity_reply = true;
        world.server.ended_session = answer;
        try world.setUp(.{ .recovery_key = create_key.recovery_key, .password = "synthetic-password" });
        try std.testing.expectEqual(1, world.saved_keys);
    }
}

test "a lost answer to a new backup saves no recovery key, and deleting the empty backup helps" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    world.server.lose_backup_reply = true;
    try std.testing.expectError(error.BackupExists, world.setUp(create_key));
    try std.testing.expectEqual(0, world.saved_keys);
    world.server.backup = null;
    try world.setUp(create_key);
}

test "a recovered device sends no plaintext to a room of the old one, even if the homeserver denies the encryption" {
    var world: World = undefined;
    try world.start(encrypted_room);
    defer world.deinit();
    try world.setUp(create_key);
    const old = try world.sendText("old");
    try world.resumeAfter(1, &.{ try world.sync("s2", true, &.{world.eventAt(old)}), try world.sync("s3", false, &.{}) });
    try world.replaceDevice();
    try std.testing.expectEqual(1, (try world.recover(world.recovery_key)).room_keys);
    action = struct {
        fn run(ctx: *bot.Context) !void {
            answerEncryption(&ctx.userData(World).server, false);
            try std.testing.expectError(error.EncryptedRoom, ctx.reply("secret"));
        }
    }.run;
    try world.run(&.{ plain_room, batch("s2", plain_command) });
    try world.expectSeen("old plain:!go ");
}
