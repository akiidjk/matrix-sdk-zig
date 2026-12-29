//! Runs a `matrix_bot` as alice for bob on a disposable homeserver: commands, reactions, a room in a Space, polls, a
//! restart and an encrypted room. Uses nothing specific to Synapse. `tests/support/bot_live.sh` runs it without Docker.
const std = @import("std");
const matrix = @import("matrix");
const bot = @import("matrix_bot");
const accounts = @import("accounts");
const crypto = @import("matrix_crypto");
const Store = @import("matrix_sqlite").Store;
const Account = @import("synapse_crypto_relations.zig").Account;

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } };
const via: []const []const u8 = &.{accounts.server};
const denial = "You are not allowed to run this command, or I could not check it.";
const yes = "✅";
const no = "❌";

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

    var arena_state: std.heap.ArenaAllocator = .init(init.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const parent_dir = init.environ_map.get("TMPDIR") orelse "/tmp";
    const work_dir = try std.fs.path.join(arena, &.{ parent_dir, &matrix.send.newTransactionId(init.io) });
    const permissions: std.Io.File.Permissions = if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;
    try std.Io.Dir.cwd().createDir(init.io, work_dir, permissions);
    defer std.Io.Dir.cwd().deleteTree(init.io, work_dir) catch {};

    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();
    // The bot opens the crypto store of its device, so alice only needs a token.
    var login = try matrix.auth.login(&http, init.gpa, args[1], .{
        .credentials = .{ .password = .{ .identifier = .{ .user = accounts.alice }, .password = alice_password } },
    }, .{ .scheme_policy = .allow_loopback_http, .timeout = timeout });
    defer login.deinit(init.gpa);
    if (login != .authenticated) return error.LoginFailed;
    var session = try matrix.auth.Session.fromLogin(init.gpa, args[1], .allow_loopback_http, login.authenticated);
    defer session.deinit(init.gpa);
    var bob: Account = undefined;
    try bob.init(init.io, init.gpa, &http, args[1], accounts.bob, bob_password, work_dir);
    defer bob.deinit();
    try bob.flushCrypto(init.io);

    var calls: Calls = .{};
    var runner: Runner = .{
        .gpa = init.gpa,
        .io = init.io,
        .options = .{
            .base_url = args[1],
            .access_token = session.access_token,
            .scheme_policy = .allow_loopback_http,
            .invites = .{ .users = &.{accounts.bob_id} },
            .handlers = .{ .reaction = noteReaction, .choice = noteChoice, .poll_ended = notePoll },
            .user_data = &calls,
        },
        .db_path = try std.fs.path.join(arena, &.{ work_dir, "bot.db" }),
        .encryption = .{
            .path = try std.fs.path.join(arena, &.{ work_dir, "bot-keys" }),
            .passphrase = "synthetic-bot-passphrase",
            .decrypted_data = .refuse,
        },
    };
    var user: User = .{ .a = arena, .io = init.io, .account = &bob };
    {
        defer if (runner.future != null) runner.stop() catch |err| std.debug.print("the bot returned {t}\n", .{err});
        try scenario(&user, &runner);
    }
    // Each event reached its handler once, across the restart too.
    try std.testing.expectEqual(Calls{ .say = 4, .count = 3, .create = 1, .poll = 2, .choose = 2, .reaction = 2, .choice = 2, .poll_ended = 2 }, calls);
    try bob.logout();
    var logout = try session.logout(&http, init.gpa, .{ .timeout = timeout });
    defer logout.deinit(init.gpa);
    if (logout != .logged_out) return error.LogoutFailed;
}

fn scenario(user: *User, runner: *Runner) !void {
    // Establish a cursor before creating any rooms. Earlier probes can leave redacted ciphertext.
    try user.sync();
    try runner.start();
    const room = try user.createRoom(&.{});
    try user.waitForBot(room);
    const creation = try parse(user.a, user.account.syncer.store.room(room).?.stateEvent("m.room.create", "").?.bytes);
    std.debug.print("bot probe: default room version {s}\n", .{creation.raw.object.get("content").?.object.get("room_version").?.string});

    step("typed commands and replies");
    try user.expectReply(room, try user.say(room, "!say \"two words\" 2"), "two words two words");
    const wrong = try user.waitForReply(room, try user.say(room, "!say word many"), null);
    if (std.mem.find(u8, wrong.body(), "!say") == null) return error.MissingUsage;
    try user.expectReply(room, try user.say(room, "!count"), "1");

    step("reactions and choices");
    const plain = try user.say(room, "synthetic text");
    try user.react(room, plain, "👍");
    try user.expectReply(room, plain, "saw 👍");
    const menu = try user.openMenu(room);
    try user.react(room, menu, no);
    try user.expectReply(room, menu, "chose 1");

    step("rooms and Spaces");
    const order = try user.say(room, "!create \"Synthetic room\"");
    const created = try user.waitForReply(room, order, null);
    var ids = std.mem.tokenizeScalar(u8, created.body(), ' ');
    const old_space = ids.next() orelse return error.MissingRoomId;
    const new_space = ids.next() orelse return error.MissingRoomId;
    const child = ids.next() orelse return error.MissingRoomId;
    _ = try user.waitFor(room, .{ .reaction = .{ .target = order, .key = yes } });
    for ([_][]const u8{ old_space, new_space, child }) |id| {
        try user.waitForMembership(id, .invite);
        try user.join(id);
        try user.waitForMembership(id, .join);
    }
    try user.expectHierarchy(old_space, &.{old_space});
    try user.expectHierarchy(new_space, &.{ new_space, child });
    // The bot gave bob level 50 there: enough for `count`, not for `create`.
    try user.expectReply(child, try user.say(child, "!create \"Synthetic room\""), denial);
    try user.expectReply(child, try user.say(child, "!count"), "2");

    step("poll and deadline");
    const first = try user.openPoll(room, 4);
    // The last vote counts.
    try user.vote(room, first, "pizza");
    try user.vote(room, first, "soup");
    try user.expectResult(room, first, 4, 20, "Soup");

    step("encrypted commands");
    const secret = try user.createRoom(&.{matrix.rooms.encryption_state});
    try user.waitForBot(secret);
    // Plaintext proves no sender, so it runs nothing. The next answer shows that the bot has read it.
    const forged = try user.sendPlain(secret, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"!say forged\"}");
    try user.expectReply(secret, try user.say(secret, "!say \"synthetic secret\""), "synthetic secret");
    if (user.find(secret, .{ .reply = .{ .target = forged } }) != null) return error.PlaintextCommandRan;
    const secret_menu = try user.openMenu(secret);
    _ = try user.sendPlain(secret, "m.reaction", try matrix.relations.reactionContentAlloc(user.a, secret_menu, yes));
    try user.expectReply(secret, secret_menu, "saw " ++ yes);
    try user.react(secret, secret_menu, yes);
    try user.expectReply(secret, secret_menu, "chose 0");

    step("restart");
    const second = try user.openPoll(room, 10);
    try runner.stop();
    try user.vote(room, second, "pizza");
    const counted = try user.say(room, "!count");
    const offline = try user.say(secret, "!say offline");
    // The poll ends while the bot is stopped.
    try user.io.sleep(.fromSeconds(11), .awake);
    try runner.start();
    try user.expectResult(room, second, 10, 60, "Pizza");
    try user.expectReply(room, counted, "3");
    try user.expectReply(secret, offline, "offline");
    // Whatever the bot repeated comes before this answer.
    try user.expectReply(secret, try user.say(secret, "!say online"), "online");
    try runner.stop();
}

/// Names no content, only the progress.
fn step(name: []const u8) void {
    std.debug.print("bot probe: {s}\n", .{name});
}

const commands = .{
    .say = .{ .run = say, .help = "Repeat a word" },
    .count = .{ .run = count, .help = "Count the calls", .min_level = 50 },
    .create = .{ .run = create, .help = "Create a room in a Space", .min_level = 100 },
    .poll = .{ .run = poll, .help = "Start a poll" },
    .choose = .{ .run = choose, .help = "Offer a choice" },
};

/// How often each handler ran. Read it only while the bot is stopped.
const Calls = struct {
    say: usize = 0,
    count: usize = 0,
    create: usize = 0,
    poll: usize = 0,
    choose: usize = 0,
    reaction: usize = 0,
    choice: usize = 0,
    poll_ended: usize = 0,
};

fn say(ctx: *bot.Context, args: struct { text: []const u8, times: u3 = 1 }) !void {
    ctx.userData(Calls).say += 1;
    const words = try ctx.allocator.alloc([]const u8, args.times);
    @memset(words, args.text);
    try ctx.reply(try std.mem.join(ctx.allocator, " ", words));
}

fn count(ctx: *bot.Context, _: struct {}) !void {
    ctx.userData(Calls).count += 1;
    const data = ctx.data("probe");
    const total = (try data.get(u32, "count") orelse 0) + 1;
    try data.put("count", total);
    try ctx.reply(try std.fmt.allocPrint(ctx.allocator, "{d}", .{total}));
}

fn create(ctx: *bot.Context, args: struct { name: []const u8 }) !void {
    ctx.userData(Calls).create += 1;
    const old_space = try ctx.createSpace(.{ .name = "Synthetic old Space" });
    const new_space = try ctx.createSpace(.{ .name = "Synthetic new Space" });
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(ctx.event_id.?, &digest, .{});
    const alias = std.fmt.bytesToHex(digest, .lower);
    const room = try ctx.createRoom(.{ .name = args.name, .room_alias_name = &alias });
    if (!std.mem.eql(u8, room, try ctx.findRoom(&alias) orelse return error.RoomNotFound)) return error.WrongRoom;
    const added = try matrix.spaces.addChild(ctx.client.http, ctx.allocator, ctx.client.session, .{ .space_id = old_space, .room_id = room, .via = via }, .{ .timeout = timeout });
    if (added != .sent) return error.ChildNotAdded;
    try ctx.moveRoom(room, .{ .from = old_space, .to = new_space });
    try ctx.setTopic(room, "Synthetic topic");
    try ctx.setUserLevel(room, ctx.sender, 50);
    try ctx.send(room, .{ .body = "Synthetic welcome" });
    for ([_][]const u8{ old_space, new_space, room }) |id| try ctx.invite(id, ctx.sender);
    try ctx.react(yes);
    try ctx.reply(try std.mem.join(ctx.allocator, " ", &.{ old_space, new_space, room }));
}

fn poll(ctx: *bot.Context, args: struct { seconds: u32 }) !void {
    ctx.userData(Calls).poll += 1;
    try ctx.startPoll(ctx.room_id, .{
        .question = "Synthetic question",
        .answers = &.{ .{ .id = "pizza", .text = "Pizza" }, .{ .id = "soup", .text = "Soup" } },
    }, @as(u64, args.seconds) * 1000);
    // Tells bob which event is the poll.
    try ctx.reply(ctx.lastEventId().?);
}

fn notePoll(ctx: *bot.Context, result: bot.PollResult) !void {
    ctx.userData(Calls).poll_ended += 1;
    if (!result.is_closed or result.voters != 1 or result.winners.len != 1) return error.UnexpectedResult;
    try ctx.reply(result.winners[0].text);
}

fn choose(ctx: *bot.Context, _: struct {}) !void {
    ctx.userData(Calls).choose += 1;
    try ctx.reply("choose");
    try ctx.offerChoices(ctx.room_id, ctx.lastEventId().?, .{ .keys = &.{ yes, no }, .user = ctx.sender, .duration_ms = 60 * 1000 });
}

fn noteChoice(ctx: *bot.Context, choice: bot.Choice) !void {
    ctx.userData(Calls).choice += 1;
    try ctx.reply(try std.fmt.allocPrint(ctx.allocator, "chose {d}", .{choice.index}));
}

fn noteReaction(ctx: *bot.Context, reaction: bot.Reaction) !void {
    ctx.userData(Calls).reaction += 1;
    try ctx.reply(try std.mem.concat(ctx.allocator, u8, &.{ "saw ", reaction.key }));
}

const Runner = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    options: bot.Options,
    db_path: []const u8,
    encryption: bot.EncryptionOptions,
    future: ?std.Io.Future(bot.RunError!void) = null,

    fn start(self: *Runner) !void {
        self.future = try self.io.concurrent(run, .{self});
    }

    fn run(self: *Runner) bot.RunError!void {
        return bot.runWithEncryption(self.gpa, self.io, self.options, commands, Store, self.db_path, crypto, self.encryption);
    }

    /// Fails if the bot had ended by itself.
    fn stop(self: *Runner) !void {
        var future = self.future.?;
        self.future = null;
        if (future.cancel(self.io)) |_| return error.BotReturned else |err| if (err != error.Canceled) return err;
    }
};

fn parse(arena: std.mem.Allocator, raw: []const u8) !matrix.Event {
    return .fromValue((try matrix.parseJson(arena, raw)).value);
}

/// What bob received, decrypted.
const Seen = struct {
    room: []const u8,
    raw: []const u8,
    event: matrix.Event,

    fn body(self: Seen) []const u8 {
        return self.event.raw.object.get("content").?.object.get("body").?.string;
    }

    fn sentMs(self: Seen) !i64 {
        // `matrix.parseJson` keeps numbers as text.
        return std.fmt.parseInt(i64, self.event.raw.object.get("origin_server_ts").?.number_string, 10);
    }
};

/// Bob. Everything lives until the end of the probe.
const User = struct {
    a: std.mem.Allocator,
    io: std.Io,
    account: *Account,
    seen: std.ArrayList(Seen) = .empty,
    waiting: std.ArrayList(Seen) = .empty,

    /// An event of the bot.
    const Wanted = union(enum) {
        /// Null matches any text.
        reply: struct { target: []const u8, body: ?[]const u8 = null },
        reaction: struct { target: []const u8, key: []const u8 },
        poll_end: []const u8,
    };

    fn sync(self: *User) !void {
        const gpa = self.account.gpa;
        const first = self.account.syncer.store.next_batch == null;
        var outcome = try self.account.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .updated) return error.SyncFailed;
        var applied = try crypto.replay.applyUpdate(&self.account.crypto_client, self.io, gpa, &outcome.updated, &self.account.sync_db, Store.save, .{
            .http = self.account.http,
            .session = &self.account.session,
            .options = .{ .timeout = timeout },
        });
        defer applied.deinit(gpa);
        if (applied != .committed) return error.CommitFailed;
        if (first) return;
        for (outcome.updated.changes.rooms) |room| for (room.timeline) |entry| {
            const raw = try self.a.dupe(u8, entry.event.bytes);
            const event = try parse(self.a, raw);
            const seen: Seen = .{ .room = try self.a.dupe(u8, room.room_id), .raw = raw, .event = event };
            try (if (std.mem.eql(u8, event.event_type, "m.room.encrypted")) &self.waiting else &self.seen).append(self.a, seen);
        };
        // The key of an event can come after it.
        var index: usize = 0;
        while (index < self.waiting.items.len) {
            var seen = self.waiting.items[index];
            const decrypted = self.account.crypto_client.decryptRoomEvent(self.io, self.a, seen.room, .{ .bytes = seen.raw }) catch |err| switch (err) {
                error.CryptoError, error.RoomKeyRequired => {
                    index += 1;
                    continue;
                },
                else => return err,
            };
            seen.event = try matrix.Event.fromValue(decrypted.event);
            try self.seen.append(self.a, seen);
            _ = self.waiting.orderedRemove(index);
        }
    }

    fn find(self: *User, room: []const u8, wanted: Wanted) ?Seen {
        for (self.seen.items) |seen| {
            if (!std.mem.eql(u8, seen.room, room) or !std.mem.eql(u8, seen.event.sender.?.bytes, accounts.alice_id)) continue;
            const relation = matrix.relations.decode(seen.event.raw);
            switch (wanted) {
                .reply => |reply| if (relation == .reply and std.mem.eql(u8, relation.reply, reply.target)) {
                    if (reply.body == null or std.mem.eql(u8, seen.body(), reply.body.?)) return seen;
                },
                .reaction => |reaction| if (relation == .reaction and std.mem.eql(u8, relation.reaction.target, reaction.target)) {
                    if (std.mem.eql(u8, relation.reaction.key, reaction.key)) return seen;
                },
                .poll_end => |target| if (std.mem.eql(u8, seen.event.event_type, matrix.polls.eventType(.end, .unstable))) {
                    const relates_to = seen.event.raw.object.get("content").?.object.get("m.relates_to") orelse continue;
                    if (std.mem.eql(u8, relates_to.object.get("event_id").?.string, target)) return seen;
                },
            }
        }
        return null;
    }

    fn waitFor(self: *User, room: []const u8, wanted: Wanted) !Seen {
        const start = std.Io.Clock.awake.now(self.io);
        while (start.durationTo(std.Io.Clock.awake.now(self.io)).toMilliseconds() < 60_000) {
            if (self.find(room, wanted)) |seen| return seen;
            try self.sync();
        }
        std.debug.print("bot probe: no {t} came\n", .{wanted});
        return error.EventNotReceived;
    }

    /// Checks that the answer is a notice that mentions bob, encrypted if the room is.
    fn waitForReply(self: *User, room: []const u8, target: []const u8, body: ?[]const u8) !Seen {
        const seen = try self.waitFor(room, .{ .reply = .{ .target = target, .body = body } });
        const content = seen.event.raw.object.get("content").?.object;
        if (!std.mem.eql(u8, content.get("msgtype").?.string, "m.notice")) return error.NotANotice;
        const users = content.get("m.mentions").?.object.get("user_ids") orelse return error.MissingMention;
        if (users.array.items.len != 1 or !std.mem.eql(u8, users.array.items[0].string, accounts.bob_id)) return error.WrongMention;
        const raw = try parse(self.a, seen.raw);
        if (self.isEncrypted(room) != std.mem.eql(u8, raw.event_type, "m.room.encrypted")) return error.WrongEncryption;
        if (self.isEncrypted(room) and std.mem.find(u8, seen.raw, seen.body()) != null) return error.PlaintextLeaked;
        return seen;
    }

    fn expectReply(self: *User, room: []const u8, target: []const u8, body: []const u8) !void {
        _ = try self.waitForReply(room, target, body);
    }

    fn isEncrypted(self: *User, room: []const u8) bool {
        return self.account.syncer.store.room(room).?.stateEvent("m.room.encryption", "") != null;
    }

    fn createRoom(self: *User, initial_state: []const []const u8) ![]const u8 {
        const out = try matrix.rooms.create(self.account.http, self.a, &self.account.session, .{
            .preset = .private_chat,
            .invite = &.{accounts.alice_id},
            .initial_state = initial_state,
        }, .{ .timeout = timeout });
        if (out != .room_id) return error.CreateRoomFailed;
        return out.room_id;
    }

    fn join(self: *User, room: []const u8) !void {
        const out = try matrix.rooms.join(self.account.http, self.a, &self.account.session, .{ .room = room, .via = via }, .{ .timeout = timeout });
        if (out != .room_id) return error.JoinFailed;
    }

    fn waitForMembership(self: *User, room: []const u8, membership: matrix.SyncStore.Membership) !void {
        for (0..30) |_| {
            if (self.account.syncer.store.room(room)) |stored| if (stored.membership == membership) return;
            try self.sync();
        }
        return error.RoomNotSynced;
    }

    /// The bot accepts the invite by itself.
    fn waitForBot(self: *User, room: []const u8) !void {
        for (0..30) |_| {
            if (self.account.syncer.store.room(room)) |stored| if (stored.stateEvent("m.room.member", accounts.alice_id)) |raw| {
                const member = try matrix.community_events.Member.parse((try raw.decode(self.a)).value);
                if (member.membership == .join) return;
            };
            try self.sync();
        }
        return error.BotNotJoined;
    }

    fn say(self: *User, room: []const u8, body: []const u8) ![]const u8 {
        return self.send(room, "m.room.message", try std.json.Stringify.valueAlloc(self.a, .{ .msgtype = "m.text", .body = body }, .{}));
    }

    fn react(self: *User, room: []const u8, target: []const u8, key: []const u8) !void {
        _ = try self.send(room, "m.reaction", try matrix.relations.reactionContentAlloc(self.a, target, key));
    }

    fn vote(self: *User, room: []const u8, target: []const u8, answer: []const u8) !void {
        _ = try self.send(room, matrix.polls.eventType(.response, .unstable), try matrix.polls.responseContentAlloc(self.a, .{ .event_id = target, .selections = &.{answer} }));
    }

    fn send(self: *User, room: []const u8, event_type: []const u8, content: []const u8) ![]const u8 {
        const txn = matrix.send.newTransactionId(self.io);
        if (self.isEncrypted(room)) {
            const out = try self.account.crypto_client.sendEncryptedEvent(self.io, self.a, self.account.http, &self.account.session, .{
                .room_id = room,
                .event_type = event_type,
                .transaction_id = &txn,
                .content_json = content,
            }, .{ .timeout = timeout });
            return if (out == .sent) out.sent.event_id else error.SendFailed;
        }
        const out = try self.account.syncer.sendEvent(self.a, .{ .room_id = room, .transaction_id = &txn, .event_type = event_type, .content_json = content }, .{ .timeout = timeout });
        return if (out == .sent) out.sent.event_id else error.SendFailed;
    }

    /// Bypasses the SDK, which never sends plaintext to an encrypted room.
    fn sendPlain(self: *User, room: []const u8, event_type: []const u8, content: []const u8) ![]const u8 {
        const path = try std.fmt.allocPrint(self.a, "rooms/{f}/send/{s}/{s}", .{ std.fmt.alt(std.Uri.Component{ .raw = room }, .formatPath), event_type, &matrix.send.newTransactionId(self.io) });
        const sent = try self.account.call(.PUT, path, content);
        defer sent.deinit();
        return self.a.dupe(u8, sent.value.object.get("event_id").?.string);
    }

    /// Returns the event with the menu once both keys are on it.
    fn openMenu(self: *User, room: []const u8) ![]const u8 {
        const menu = (try self.waitForReply(room, try self.say(room, "!choose"), "choose")).event.event_id.?.bytes;
        for ([_][]const u8{ yes, no }) |key| {
            const reaction = try self.waitFor(room, .{ .reaction = .{ .target = menu, .key = key } });
            const raw = try parse(self.a, reaction.raw);
            if (self.isEncrypted(room) != std.mem.eql(u8, raw.event_type, "m.room.encrypted")) return error.WrongEncryption;
        }
        return menu;
    }

    fn openPoll(self: *User, room: []const u8, seconds: u32) ![]const u8 {
        const command = try self.say(room, try std.fmt.allocPrint(self.a, "!poll {d}", .{seconds}));
        return (try self.waitForReply(room, command, null)).body();
    }

    /// By the clock of the server, the poll ends after `min_s` and before `max_s` seconds.
    fn expectResult(self: *User, room: []const u8, target: []const u8, min_s: i64, max_s: i64, winner: []const u8) !void {
        const end = try self.waitFor(room, .{ .poll_end = target });
        // It answers the poll of the bot itself, so it mentions nobody.
        _ = try self.waitFor(room, .{ .reply = .{ .target = target, .body = winner } });
        const start = for (self.seen.items) |seen| {
            if (std.mem.eql(u8, seen.event.event_id.?.bytes, target)) break seen;
        } else return error.PollNotReceived;
        const took = try end.sentMs() - try start.sentMs();
        if (took < min_s * 1000 or took > max_s * 1000) return error.WrongDeadline;
    }

    fn expectHierarchy(self: *User, space: []const u8, expected: []const []const u8) !void {
        const out = try matrix.spaces.hierarchy(self.account.http, self.a, &self.account.session, .{ .room_id = space }, .{ .timeout = timeout });
        if (out != .page) return error.HierarchyFailed;
        try std.testing.expectEqual(expected.len, out.page.rooms.len);
        for (expected, out.page.rooms) |id, found| try std.testing.expectEqualStrings(id, found.room_id.bytes);
    }
};
