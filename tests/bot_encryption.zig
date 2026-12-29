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

    /// Starts with a first run, which publishes the keys of the bot.
    fn start(self: *World, first: []const u8) !void {
        std.testing.log_level = .err;
        self.* = .{
            .tmp = std.testing.tmpDir(.{}),
            .arena = .init(allocator),
            .bob = .init(allocator, try crypto.Machine.openMemory(hs.bob, hs.bob_device)),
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

    fn runAny(self: *World, batches: []const []const u8) bot.RunError!void {
        self.server.sync_batches = batches;
        var buf: [64]u8 = undefined;
        const options: bot.Options = .{
            .base_url = self.server.url(&buf) catch unreachable,
            .access_token = "tok-alice",
            .scheme_policy = .allow_loopback_http,
            .handlers = self.handlers,
            .user_data = self,
            .max_recovered_age_ms = self.max_age_ms,
        };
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
        if (with_keys) if (self.server.to_device_queues.getPtr(hs.alice ++ "|" ++ hs.alice_device)) |queue| {
            keys = try std.mem.join(a, ",", queue.items);
            for (queue.items) |item| allocator.free(item);
            queue.clearRetainingCapacity();
        };
        return std.fmt.allocPrint(a, "{{\"next_batch\":\"{s}\",\"to_device\":{{\"events\":[{s}]}}{s}}}", .{ next, keys, rooms });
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

    fn expectNotSaved(self: *World, text: []const u8) !void {
        for ([_][]const u8{ "bot.db", "bot.db-wal" }) |name| {
            const bytes = self.tmp.dir.readFileAlloc(io, name, allocator, .unlimited) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            defer allocator.free(bytes);
            try std.testing.expect(std.mem.find(u8, bytes, text) == null);
        }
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
            .session = try hs.makeSession(allocator, try world.server.url(&buf), hs.bob, hs.bob_device, "tok-bob"),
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
