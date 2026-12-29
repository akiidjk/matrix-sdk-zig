//! `matrix_bot` with a `matrix_sqlite` database across restarts, crashes and gaps.
const std = @import("std");
const bot = @import("matrix_bot");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;
const TestServer = @import("support/TestServer.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

/// What the wall and boot clocks say to a bot that runs with `FakeClock.start`. The others stay real, so requests
/// still time out.
const FakeClock = struct {
    var now_ms: std.atomic.Value(i64) = .init(0);
    var vtable: std.Io.VTable = undefined;

    fn start(ms: i64) std.Io {
        now_ms.store(ms, .monotonic);
        vtable = io.vtable.*;
        vtable.now = now;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }

    fn now(userdata: ?*anyopaque, clock: std.Io.Clock) std.Io.Timestamp {
        if (clock != .real and clock != .boot) return io.vtable.now(userdata, clock);
        return .{ .nanoseconds = @as(i96, now_ms.load(.monotonic)) * std.time.ns_per_ms };
    }
};

/// Serves batch `n` after token `s<n>`, then rejects the token, which ends the bot.
const Homeserver = struct {
    server: TestServer = undefined,
    batches: []const []const u8,
    pages: []const Page = &.{},
    stall_at_end: bool = false,
    /// Connections dropped before a history request succeeds.
    dropped_pages: usize = 0,
    /// Status of the answer to every join. Empty leaves it open.
    join_status: []const u8 = "200 OK",
    /// Membership of alice and of the bot, and the power levels, in every room. Null leaves the request open.
    alice: ?[]const u8 = "join",
    own: []const u8 = "join",
    levels: []const u8 = "{}",
    /// The timeout of each sync in milliseconds, each followed by a space. A sync without any room in its
    /// answer takes all of it on the `FakeClock`.
    timeouts: std.ArrayList(u8) = .empty,
    /// Order of the requests for sync, history, joins and sends.
    log: std.ArrayList(u8) = .empty,

    const Page = struct { from: []const u8, status: []const u8 = "200 OK", body: []const u8 };

    fn start(self: *Homeserver) !void {
        try self.server.start(io, handle);
    }

    fn deinit(self: *Homeserver) void {
        self.server.deinit();
        self.log.deinit(allocator);
        self.timeouts.deinit(allocator);
    }

    fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
        const self: *Homeserver = @alignCast(@fieldParentPtr("server", server));
        if (std.mem.endsWith(u8, target, "/account/whoami"))
            return TestServer.replyJson(w, "200 OK", "{\"user_id\":\"@bot:example.org\",\"device_id\":\"BOT\"}");
        if (std.mem.find(u8, target, "/sync?") != null) {
            const since = if (std.mem.find(u8, target, "&since=s")) |at| target[at + "&since=s".len] - '0' else 0;
            try self.log.print(allocator, "sync {d}\n", .{since});
            const wait = target[std.mem.find(u8, target, "?timeout=").? + "?timeout=".len ..];
            const timeout = wait[0..std.mem.findScalar(u8, wait, '&').?];
            try self.timeouts.print(allocator, "{s} ", .{timeout});
            if (since < self.batches.len and std.mem.find(u8, self.batches[since], "\"rooms\"") == null)
                _ = FakeClock.now_ms.fetchAdd(try std.fmt.parseInt(i64, timeout, 10), .monotonic);
            // The bot must not ask for this one again. A 403 ends it instead of a retry.
            if (since < self.batches.len and self.batches[since].len == 0) return TestServer.replyJson(w, "403 Forbidden", "{}");
            if (since < self.batches.len) return TestServer.replyJson(w, "200 OK", self.batches[since]);
            if (self.stall_at_end) {
                server.stall();
                return false;
            }
            return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"synthetic\"}");
        }
        if (std.mem.find(u8, target, "/messages?dir=b&from=")) |at| {
            const rest = target[at + "/messages?dir=b&from=".len ..];
            const from = rest[0..std.mem.findScalar(u8, rest, '&').?];
            try self.log.print(allocator, "messages {s}\n", .{from});
            if (self.dropped_pages != 0) {
                self.dropped_pages -= 1;
                return false;
            }
            for (self.pages) |known| if (std.mem.eql(u8, known.from, from)) return TestServer.replyJson(w, known.status, known.body);
            return error.UnexpectedTarget;
        }
        if (std.mem.startsWith(u8, target, "/_matrix/client/v3/join/")) {
            try self.log.print(allocator, "join\n", .{});
            if (self.join_status.len != 0) return TestServer.replyJson(w, self.join_status, "{\"room_id\":\"!r:example.org\"}");
            server.stall();
            return false;
        }
        if (std.mem.endsWith(u8, target, "/state/m.room.encryption/"))
            return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}");
        if (std.mem.find(u8, target, "/state/m.room.member/")) |at| {
            const membership = if (std.mem.find(u8, target[at..], "bot") != null) self.own else self.alice orelse {
                server.stall();
                return false;
            };
            var buf: [64]u8 = undefined;
            return TestServer.replyJson(w, "200 OK", try std.fmt.bufPrint(&buf, "{{\"membership\":\"{s}\"}}", .{membership}));
        }
        if (std.mem.endsWith(u8, target, "/state/m.room.power_levels")) return TestServer.replyJson(w, "200 OK", self.levels);
        if (!std.mem.eql(u8, server.lastMethod(), "PUT")) return error.UnexpectedTarget;
        try self.log.print(allocator, "send {s}\n", .{target[std.mem.findScalarLast(u8, target, '/').? + 1 ..]});
        return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$sent\"}");
    }
};

const Database = struct {
    tmp: std.testing.TmpDir,
    buf: [128]u8 = undefined,

    fn init() Database {
        return .{ .tmp = std.testing.tmpDir(.{}) };
    }

    fn path(self: *Database) []const u8 {
        return std.fmt.bufPrint(&self.buf, ".zig-cache/tmp/{s}/bot.db", .{self.tmp.sub_path}) catch unreachable;
    }

    fn open(self: *Database) !Store {
        return Store.open(io, allocator, self.path(), .{ .user_id = "@bot:example.org", .device_id = "BOT" });
    }

    fn exec(self: *Database, sql: []const u8) !void {
        var db = try self.open();
        defer db.close();
        try db.connection.exec(sql);
    }

    /// Saves a batch without handling it, like a bot that crashed right after the save.
    fn save(self: *Database, body: []const u8) !void {
        var db = try self.open();
        defer db.close();
        var store = try db.load(allocator);
        defer store.deinit();
        const doc = try matrix.sync.parseBatch(allocator, body);
        defer doc.deinit();
        var changes = try store.apply(store.next_batch, &doc.value);
        defer changes.deinit();
        try db.save(allocator, changes);
    }
};

const Transcript = struct {
    lines: std.ArrayList(u8) = .empty,
    entered: std.Io.Event = .unset,

    fn deinit(self: *Transcript) void {
        self.lines.deinit(allocator);
    }

    fn message(ctx: *bot.Context, value: bot.Message) !void {
        try ctx.userData(Transcript).lines.print(allocator, "{s} ", .{value.body});
    }

    fn event(ctx: *bot.Context, value: matrix.Event) !void {
        try ctx.userData(Transcript).lines.print(allocator, "{s} ", .{value.event_type});
    }

    fn invite(ctx: *bot.Context, _: matrix.community_events.Member) !void {
        try ctx.userData(Transcript).lines.print(allocator, "invite ", .{});
    }

    fn echo(ctx: *bot.Context, value: bot.Message) !void {
        try message(ctx, value);
        try ctx.reply(value.body);
    }

    fn replyToEvent(ctx: *bot.Context, _: matrix.Event) !void {
        try ctx.reply("generic");
    }

    fn slowEcho(ctx: *bot.Context, value: bot.Message) !void {
        try slow(ctx, value);
        try ctx.reply(value.body);
    }

    fn slow(ctx: *bot.Context, value: bot.Message) !void {
        ctx.userData(Transcript).entered.set(ctx.io);
        try ctx.io.sleep(.fromMilliseconds(300), .awake); // Until the test cancels the bot.
        try message(ctx, value);
    }
};

const Setup = struct {
    handlers: bot.Handlers = .{ .message = Transcript.message },
    max_age_ms: ?u64 = 60_000,
    gpa: std.mem.Allocator = allocator,
    invites: bot.InvitePolicy = .nobody,
    io: std.Io = io,
};

fn runBot(home: *Homeserver, database: *Database, seen: *Transcript, setup: Setup) bot.RunError!void {
    return runTable(home, database, seen, setup, .{});
}

fn runTable(home: *Homeserver, database: *Database, seen: *Transcript, setup: Setup, comptime commands: anytype) bot.RunError!void {
    var buf: [64]u8 = undefined;
    return bot.runWithStore(setup.gpa, setup.io, .{
        .base_url = home.server.url(&buf, "") catch unreachable,
        .access_token = "synthetic",
        .scheme_policy = .allow_loopback_http,
        .handlers = setup.handlers,
        .invites = setup.invites,
        .user_data = seen,
        .max_recovered_age_ms = setup.max_age_ms,
    }, commands, Store, database.path());
}

/// Runs a new bot process until it ends with `expected`, then checks what the handlers saw.
fn expectRun(home: *Homeserver, database: *Database, setup: Setup, expected: bot.RunError, bodies: []const u8) !void {
    std.testing.log_level = .err;
    var seen: Transcript = .{};
    defer seen.deinit();
    try home.start();
    defer home.deinit();
    try std.testing.expectError(expected, runBot(home, database, &seen, setup));
    try std.testing.expectEqualStrings(bodies, seen.lines.items);
}

fn joined(comptime token: []const u8, comptime timeline: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ token ++ "\",\"rooms\":{\"join\":{\"!r:example.org\":{\"timeline\":{" ++ timeline ++ "}}}}}";
}

fn events(comptime list: []const u8) []const u8 {
    return "\"events\":[" ++ list ++ "]";
}

fn limited(comptime prev_batch: []const u8, comptime list: []const u8) []const u8 {
    return "\"limited\":true,\"prev_batch\":\"" ++ prev_batch ++ "\"," ++ events(list);
}

fn page(comptime from: []const u8, comptime end: ?[]const u8, comptime list: []const u8) Homeserver.Page {
    const next = if (end) |token| "\"end\":\"" ++ token ++ "\"," else "";
    return .{ .from = from, .body = "{\"start\":\"" ++ from ++ "\"," ++ next ++ "\"chunk\":[" ++ list ++ "]}" };
}

/// A message whose body is its ID without the sigil. `fresh` is far in the future, so it never ages.
fn text(comptime name: []const u8, comptime sent: enum { fresh, old, unknown }) []const u8 {
    return "{\"type\":\"m.room.message\",\"event_id\":\"$" ++ name ++ "\",\"sender\":\"@alice:example.org\"," ++ switch (sent) {
        .fresh => "\"origin_server_ts\":4102444800000,",
        .old => "\"origin_server_ts\":1000,",
        .unknown => "",
    } ++ "\"content\":{\"msgtype\":\"m.text\",\"body\":\"" ++ name ++ "\"}}";
}

const own_join = "{\"type\":\"m.room.member\",\"event_id\":\"$join\",\"sender\":\"@bot:example.org\",\"state_key\":\"@bot:example.org\"," ++
    "\"origin_server_ts\":4102444800000,\"content\":{\"membership\":\"join\"}}";

const start = joined("s1", events(text("history", .fresh)));

test "a restart resumes the saved checkpoint and repeats no completed event" {
    var database = Database.init();
    defer database.tmp.cleanup();
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("a", .fresh) ++ "," ++ text("b", .fresh))) } };
    try expectRun(&first, &database, .{}, error.Unauthorized, "a b ");

    // The server repeats events that were already handled or skipped.
    var second: Homeserver = .{ .batches = &.{ "", "", joined("s3", events(text("history", .fresh) ++ "," ++ text("a", .fresh) ++ "," ++ text("c", .fresh))) } };
    try second.start();
    defer second.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try std.testing.expectError(error.Unauthorized, runBot(&second, &database, &seen, .{}));
    try std.testing.expectEqualStrings("c ", seen.lines.items);
    try std.testing.expectEqualStrings("sync 2\nsync 3\n", second.log.items);
}

test "nothing is handled before its batch is saved" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(start);
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE OF next_batch ON account BEGIN SELECT RAISE(ABORT, 'test'); END");
    const batches: []const []const u8 = &.{ "", joined("s2", events(text("a", .fresh))) };
    var failing: Homeserver = .{ .batches = batches };
    try expectRun(&failing, &database, .{}, error.StorageFailed, "");

    try database.exec("DROP TRIGGER fail");
    var repeated: Homeserver = .{ .batches = batches };
    try expectRun(&repeated, &database, .{}, error.Unauthorized, "a ");
}

test "a crash after the save leaves its events pending, in order and before the next sync" {
    var database = Database.init();
    defer database.tmp.cleanup();
    // The first batch is history even if the bot crashed before it could record that.
    try database.save(start);
    var idle: Homeserver = .{ .batches = &.{} };
    try expectRun(&idle, &database, .{}, error.Unauthorized, "");
    try database.save(joined("s2", events(text("a", .fresh) ++ "," ++ text("b", .fresh))));

    var home: Homeserver = .{ .batches = &.{ "", "", joined("s3", events(text("c", .fresh))) } };
    try expectRun(&home, &database, .{}, error.Unauthorized, "a b c ");
}

test "a crash inside a handler repeats the event with the same transaction ID" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(start);
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    var seen: Transcript = .{};
    defer seen.deinit();
    std.testing.log_level = .err;
    var home: Homeserver = .{ .batches = &.{ "", joined("s2", events(text("a", .fresh))) } };
    try home.start();
    defer home.deinit();
    const setup: Setup = .{ .handlers = .{ .message = Transcript.echo } };
    try std.testing.expectError(error.StorageFailed, runBot(&home, &database, &seen, setup));
    try database.exec("DROP TRIGGER fail");
    try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, setup));
    try std.testing.expectEqualStrings("a a ", seen.lines.items);

    var lines = std.mem.splitScalar(u8, home.log.items, '\n');
    try std.testing.expectEqualStrings("sync 1", lines.next().?);
    const sent = lines.next().?;
    try std.testing.expectStringStartsWith(sent, "send ");
    try std.testing.expectEqualStrings(sent, lines.next().?);
    try std.testing.expectEqualStrings("sync 2", lines.next().?);
}

test "a gap is recovered over pages and restarts before the events after it" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(start);
    const newest: Homeserver.Page = page("p3", "p2", text("c", .fresh) ++ "," ++ text("b", .fresh));
    var interrupted: Homeserver = .{
        .batches = &.{ "", joined("s2", limited("p3", text("d", .fresh))) },
        .pages = &.{ newest, .{ .from = "p2", .status = "401 Unauthorized", .body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"synthetic\"}" } },
    };
    try expectRun(&interrupted, &database, .{}, error.Unauthorized, "");

    var home: Homeserver = .{
        .batches = &.{},
        .dropped_pages = 1,
        .pages = &.{
            // An empty page does not end the gap, and the last one overlaps the saved history.
            page("p2", "p1", ""),
            page("p1", null, text("a", .fresh) ++ "," ++ text("history", .fresh)),
        },
    };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, .{}));
    try std.testing.expectEqualStrings("a b c d ", seen.lines.items);
    try std.testing.expectEqualStrings("messages p2\nmessages p2\nmessages p1\nsync 2\n", home.log.items);
}

test "old events are skipped and stop the recovery of a gap" {
    const batches: []const []const u8 = &.{ "", joined("s2", limited("p3", text("d", .fresh) ++ "," ++ text("late", .old))), joined("s3", events(text("live", .old))) };
    const pages: []const Homeserver.Page = &.{
        // One forged time does not hide the events before it.
        page("p3", "p2", text("c", .fresh) ++ "," ++ text("undated", .unknown) ++ "," ++ text("b", .old)),
        page("p2", "p1", text("a", .old)),
        page("p1", null, ""),
    };
    const cases = [_]struct { ?u64, []const u8, []const u8 }{
        // An event that arrives while the bot runs has no age limit, because clocks differ.
        .{ 60_000, "c d live ", "sync 1\nmessages p3\nmessages p2\nsync 2\nsync 3\n" },
        .{ null, "a b undated c d late live ", "sync 1\nmessages p3\nmessages p2\nmessages p1\nsync 2\nsync 3\n" },
    };
    std.testing.log_level = .err;
    for (cases) |case| {
        var database = Database.init();
        defer database.tmp.cleanup();
        try database.save(start);
        var home: Homeserver = .{ .batches = batches, .pages = pages };
        try home.start();
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, .{ .max_age_ms = case[0] }));
        try std.testing.expectEqualStrings(case[1], seen.lines.items);
        try std.testing.expectEqualStrings(case[2], home.log.items);
        // The rest of the range stays available to the application.
        var db = try database.open();
        defer db.close();
        var gaps = try db.gaps(allocator, "!r:example.org");
        defer gaps.deinit();
        try std.testing.expectEqual(@as(usize, if (case[0] == null) 0 else 1), gaps.items.len);
        // The remaining range is not requested again.
        var again: Homeserver = .{ .batches = &.{} };
        try expectRun(&again, &database, .{ .max_age_ms = case[0] }, error.Unauthorized, "");
    }
}

test "a gap is recovered only back to where the bot joined" {
    const empty = "{\"next_batch\":\"s1\"}";
    // The join is in the timeline, so the gap is history.
    var database = Database.init();
    defer database.tmp.cleanup();
    var visible: Homeserver = .{ .batches = &.{ empty, joined("s2", limited("p1", text("before", .fresh) ++ "," ++ own_join ++ "," ++ text("a", .fresh))) } };
    try expectRun(&visible, &database, .{}, error.Unauthorized, "a ");

    // The join is inside the gap.
    var other = Database.init();
    defer other.tmp.cleanup();
    var hidden: Homeserver = .{
        .batches = &.{ empty, joined("s2", limited("p2", text("b", .fresh))) },
        .pages = &.{page("p2", "p1", text("a", .fresh) ++ "," ++ own_join ++ "," ++ text("before", .fresh))},
    };
    try expectRun(&hidden, &other, .{}, error.Unauthorized, "a b ");
}

test "a gap that cannot be fetched does not stop the bot" {
    const forbidden: Homeserver.Page = .{ .from = "p1", .status = "403 Forbidden", .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"synthetic\"}" };
    const stuck: Homeserver.Page = page("p1", "p1", "");
    inline for (.{ forbidden, stuck, null }) |answer| {
        var database = Database.init();
        defer database.tmp.cleanup();
        try database.save(start);
        const batch = joined("s2", if (@TypeOf(answer) == Homeserver.Page) limited("p1", text("a", .fresh)) else "\"limited\":true," ++ events(text("a", .fresh)));
        var home: Homeserver = .{ .batches = &.{ "", batch }, .pages = if (@TypeOf(answer) == Homeserver.Page) &.{answer} else &.{} };
        try expectRun(&home, &database, .{}, error.Unauthorized, "a ");
    }
}

test "cancellation keeps the rest of a batch and does not repeat finished handlers" {
    std.testing.log_level = .err;
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(start);
    var home: Homeserver = .{ .stall_at_end = true, .batches = &.{ "", joined("s2", events(text("a", .fresh) ++ "," ++ text("b", .fresh))) } };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    var future = try io.concurrent(runBot, .{ &home, &database, &seen, Setup{ .handlers = .{ .message = Transcript.slow, .event = Transcript.event } } });
    const entered = seen.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    const result = future.cancel(io);
    try entered;
    try std.testing.expectError(error.Canceled, result);
    try std.testing.expectEqualStrings("a ", seen.lines.items);

    var next: Homeserver = .{ .batches = &.{} };
    try expectRun(&next, &database, .{ .handlers = .{ .message = Transcript.message, .event = Transcript.event } }, error.Unauthorized, "m.room.message b m.room.message ");
}

/// The transaction IDs of all sends, one per line.
fn sends(log: []const u8, buf: []u8) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    var lines = std.mem.splitScalar(u8, log, '\n');
    while (lines.next()) |line| if (std.mem.startsWith(u8, line, "send ")) w.print("{s}\n", .{line}) catch unreachable;
    return w.buffered();
}

test "both handlers of an event keep their own transaction IDs, however the run is interrupted" {
    std.testing.log_level = .err;
    const batches: []const []const u8 = &.{ "", joined("s2", events(text("a", .fresh))) };
    const both: Setup = .{ .handlers = .{ .message = Transcript.echo, .event = Transcript.replyToEvent } };
    var seen: Transcript = .{};
    defer seen.deinit();
    var bufs: [3][512]u8 = undefined;

    // Not interrupted, except that finishing the event fails, so the second run repeats all of it.
    var whole = Database.init();
    defer whole.tmp.cleanup();
    try whole.save(start);
    try whole.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    var home: Homeserver = .{ .batches = batches };
    try home.start();
    defer home.deinit();
    try std.testing.expectError(error.StorageFailed, runBot(&home, &whole, &seen, both));
    const expected = sends(home.log.items, &bufs[0]);
    var lines = std.mem.splitScalar(u8, expected, '\n');
    const specific = lines.next().?;
    try std.testing.expect(!std.mem.eql(u8, specific, lines.next().?));
    home.log.clearRetainingCapacity();
    try whole.exec("DROP TRIGGER fail");
    try std.testing.expectError(error.Unauthorized, runBot(&home, &whole, &seen, both));
    try std.testing.expectEqualStrings(expected, sends(home.log.items, &bufs[1]));

    // Canceled between the handlers.
    var split = Database.init();
    defer split.tmp.cleanup();
    try split.save(start);
    home.log.clearRetainingCapacity();
    seen.entered.reset();
    var future = try io.concurrent(runBot, .{ &home, &split, &seen, Setup{ .handlers = .{ .message = Transcript.slowEcho, .event = Transcript.replyToEvent } } });
    const entered = seen.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    const result = future.cancel(io);
    try entered;
    try std.testing.expectError(error.Canceled, result);
    try std.testing.expectError(error.Unauthorized, runBot(&home, &split, &seen, both));
    try std.testing.expectEqualStrings(expected, sends(home.log.items, &bufs[2]));
}

fn allActions(ctx: *bot.Context, value: bot.Message) !void {
    try Transcript.message(ctx, value);
    try ctx.reply("one");
    try ctx.react("x");
    try ctx.send(ctx.room_id, .{ .body = "two" });
    try ctx.edit(ctx.room_id, ctx.lastEventId().?, .{ .body = "three" });
    try ctx.redact(ctx.room_id, ctx.event_id.?);
}

test "a replay in a thread repeats every action with its transaction ID" {
    std.testing.log_level = .err;
    const threaded = "{\"type\":\"m.room.message\",\"event_id\":\"$a\",\"sender\":\"@alice:example.org\",\"origin_server_ts\":4102444800000,\"content\":" ++
        "{\"msgtype\":\"m.text\",\"body\":\"a\",\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$root\"}}}";
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(start);
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    var home: Homeserver = .{ .batches = &.{ "", joined("s2", events(threaded)) } };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    const setup: Setup = .{ .handlers = .{ .message = allActions, .event = Transcript.replyToEvent } };
    // SHA-256 of the event ID and the position of the action, as in earlier versions.
    const expected =
        \\send a25acf7c600a7db414e3d36718f9ba5281be20c56cf294cee83e32eb2844744b
        \\send ad0f50b8d10592383e92f2f15bc2ea67c4b4379a32c214b8c93183c7e80d3b18
        \\send c09f8f82745cf27803926bc3fcf88114104b423865174fe0f89651c75b9731e4
        \\send fb1acb0bcbdb481d5327c07d4785265772c07e2c412a2af41f83372ea168688b
        \\send b78333a73841ada9d2a54636bea08e2ff80ad8ec4b02678fa97ebda7886ac1af
        \\send f289cdd6590574c95fcb59b33d2526037a20938f3e572c1e6f0d3ef652545a50
        \\
    ;
    var buf: [1024]u8 = undefined;
    try std.testing.expectError(error.StorageFailed, runBot(&home, &database, &seen, setup));
    try std.testing.expectEqualStrings(expected, sends(home.log.items, &buf));
    // The server knows these IDs, so it sends nothing twice.
    home.log.clearRetainingCapacity();
    try database.exec("DROP TRIGGER fail");
    try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, setup));
    try std.testing.expectEqualStrings(expected, sends(home.log.items, &buf));
    try std.testing.expectEqualStrings("a a ", seen.lines.items);
}

test "a gap applies the age limit to its own room only" {
    // Arrives while the bot runs, so only the gap makes an event a recovered one.
    const batch = comptime "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{" ++
        "\"!r:example.org\":{\"timeline\":{" ++ limited("p1", text("old", .old) ++ "," ++ text("b", .fresh)) ++ "}}," ++
        "\"!other:example.org\":{\"timeline\":{" ++ events(text("other", .old)) ++ "}}," ++
        // What precedes the join was not missed.
        "\"!new:example.org\":{\"timeline\":{" ++ limited("p2", own_join ++ "," ++ text("new", .old)) ++ "}}}}}";
    var database = Database.init();
    defer database.tmp.cleanup();
    var home: Homeserver = .{ .batches = &.{ start, batch }, .pages = &.{page("p1", null, text("a", .fresh))} };
    try expectRun(&home, &database, .{}, error.Unauthorized, "a b other new ");
}

test "history before an escaped join is skipped" {
    const escaped = comptime blk: {
        const at = std.mem.find(u8, own_join, "m.room.member").?;
        break :blk own_join[0..at] ++ "m.room.\\u006dember" ++ own_join[at + "m.room.member".len ..];
    };
    const empty = "{\"next_batch\":\"s1\"}";
    var database = Database.init();
    defer database.tmp.cleanup();
    var in_timeline: Homeserver = .{ .batches = &.{ empty, joined("s2", events(text("before", .fresh) ++ "," ++ escaped ++ "," ++ text("a", .fresh))) } };
    try expectRun(&in_timeline, &database, .{}, error.Unauthorized, "a ");

    var other = Database.init();
    defer other.tmp.cleanup();
    var in_gap: Homeserver = .{
        .batches = &.{ empty, joined("s2", limited("p1", text("b", .fresh))) },
        .pages = &.{page("p1", null, text("a", .fresh) ++ "," ++ escaped ++ "," ++ text("before", .fresh))},
    };
    try expectRun(&in_gap, &other, .{}, error.Unauthorized, "a b ");
}

test "a saved invite is reported once, and again after a new invite" {
    const invite = "\"rooms\":{\"invite\":{\"!r:example.org\":{\"invite_state\":{\"events\":[" ++
        "{\"type\":\"m.room.member\",\"sender\":\"@alice:example.org\",\"state_key\":\"@bot:example.org\",\"content\":{\"membership\":\"invite\"}}]}}}}}";
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save("{\"next_batch\":\"s1\"," ++ invite);
    const setup: Setup = .{ .handlers = .{ .invite = Transcript.invite } };
    var first: Homeserver = .{ .batches = &.{ "", "{\"next_batch\":\"s2\"}" } };
    try expectRun(&first, &database, setup, error.Unauthorized, "invite ");
    var second: Homeserver = .{ .batches = &.{ "", "", "{\"next_batch\":\"s3\"," ++ invite } };
    try expectRun(&second, &database, setup, error.Unauthorized, "invite ");
}

fn invited(comptime token: []const u8) []const u8 {
    return invitedBy(token, "@alice:example.org");
}

fn invitedBy(comptime token: []const u8, comptime sender: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ token ++ "\",\"rooms\":{\"invite\":{\"!r:example.org\":{\"invite_state\":{\"events\":[" ++
        "{\"type\":\"m.room.member\",\"sender\":\"" ++ sender ++ "\",\"state_key\":\"@bot:example.org\",\"content\":{\"membership\":\"invite\"}}]}}}}}";
}

/// Runs a new bot process and checks the order of its requests.
fn expectRequests(database: *Database, home: *Homeserver, setup: Setup, bodies: []const u8, requests: []const u8) !void {
    std.testing.log_level = .err;
    var seen: Transcript = .{};
    defer seen.deinit();
    try home.start();
    defer home.deinit();
    try std.testing.expectError(error.Unauthorized, runBot(home, database, &seen, setup));
    try std.testing.expectEqualStrings(bodies, seen.lines.items);
    try std.testing.expectEqualStrings(requests, home.log.items);
}

const from_example: bot.InvitePolicy = .{ .server = "example.org" };

test "a refused invite stays refused across syncs and restarts" {
    var database = Database.init();
    defer database.tmp.cleanup();
    const refusing: Setup = .{ .handlers = .{ .invite = Transcript.invite }, .invites = .{ .users = &.{"@bob:example.org"} } };
    var first: Homeserver = .{ .batches = &.{ invited("s1"), invited("s2") } };
    try expectRequests(&database, &first, refusing, "invite invite ", "sync 0\nsync 1\nsync 2\n");
    var repeated: Homeserver = .{ .batches = &.{ "", "", invited("s3") } };
    try expectRequests(&database, &repeated, refusing, "invite ", "sync 2\nsync 3\n");

    // A new policy does not apply to invites that a run has already refused, only to later ones.
    const accepting: Setup = .{ .handlers = refusing.handlers, .invites = from_example };
    var changed: Homeserver = .{ .batches = &.{ "", "", "", "{\"next_batch\":\"s4\",\"rooms\":{\"leave\":{\"!r:example.org\":{}}}}", invited("s5") } };
    try expectRequests(&database, &changed, accepting, "invite ", "sync 3\nsync 4\njoin\nsync 5\n");
}

test "a sync settles an interrupted join before the bot joins again" {
    const setup: Setup = .{ .handlers = .{ .invite = Transcript.invite }, .invites = from_example };
    const cases = [_]struct { []const u8, []const u8, []const u8 }{
        .{ "{\"next_batch\":\"s2\"}", "invite ", "sync 1\njoin\nsync 2\n" },
        .{ "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"!r:example.org\":{}}}}", "", "sync 1\nsync 2\n" },
        .{ "{\"next_batch\":\"s2\",\"rooms\":{\"leave\":{\"!r:example.org\":{}}}}", "", "sync 1\nsync 2\n" },
    };
    for (cases) |case| {
        var database = Database.init();
        defer database.tmp.cleanup();
        // The run ends in the middle of the join.
        var canceled: Homeserver = .{ .batches = &.{invited("s1")}, .join_status = "" };
        try canceled.start();
        defer canceled.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        var future = try io.concurrent(runBot, .{ &canceled, &database, &seen, setup });
        const entered = canceled.server.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
        const result = future.cancel(io);
        try entered;
        try std.testing.expectError(error.Canceled, result);
        try std.testing.expectEqualStrings("", seen.lines.items);

        var rejected: Homeserver = .{ .batches = &.{ "", case[0] } };
        try expectRequests(&database, &rejected, setup, case[1], case[2]);
        var idle: Homeserver = .{ .batches = &.{} };
        try expectRequests(&database, &idle, setup, "", "sync 2\n");
    }
}

test "a token rejected by a join stops the bot and keeps the invite" {
    const setup: Setup = .{ .handlers = .{ .invite = Transcript.invite }, .invites = from_example };
    var database = Database.init();
    defer database.tmp.cleanup();
    var rejected: Homeserver = .{ .batches = &.{ invited("s1"), "{\"next_batch\":\"s2\"}" }, .join_status = "401 Unauthorized" };
    try expectRequests(&database, &rejected, setup, "", "sync 0\njoin\n");
    var next: Homeserver = .{ .batches = &.{ "", "{\"next_batch\":\"s2\"}" } };
    try expectRequests(&database, &next, setup, "invite ", "sync 1\njoin\nsync 2\n");
}

test "the database of another account is refused" {
    var database = Database.init();
    defer database.tmp.cleanup();
    var db = try Store.open(io, allocator, database.path(), .{ .user_id = "@bot:example.org", .device_id = "OTHER" });
    db.close();
    var home: Homeserver = .{ .batches = &.{} };
    try expectRun(&home, &database, .{}, error.StorageFailed, "");
}

test "recovery cleans up after every allocation failure" {
    std.testing.log_level = .err;
    var home: Homeserver = .{
        .batches = &.{ "", joined("s2", limited("p1", text("b", .fresh))) },
        .pages = &.{page("p1", null, text("a", .fresh) ++ "," ++ own_join)},
    };
    try home.start();
    defer home.deinit();
    var saved = Database.init();
    defer saved.tmp.cleanup();
    try saved.save(start);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        // Copying is much faster than creating a database.
        var database = Database.init();
        defer database.tmp.cleanup();
        try saved.tmp.dir.copyFile("bot.db", database.tmp.dir, "bot.db", io, .{});
        var seen: Transcript = .{};
        defer seen.deinit();
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = runBot(&home, &database, &seen, .{ .gpa = failing.allocator() });
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) {
            try std.testing.expectError(error.Unauthorized, result);
            try std.testing.expectEqualStrings("a b ", seen.lines.items);
            break;
        }
        try std.testing.expectError(error.OutOfMemory, result);
    }
    try std.testing.expect(fail_index > 0);
}

test "replaying a refused invite after a policy change does not join the room" {
    var database = Database.init();
    defer database.tmp.cleanup();
    var first: Homeserver = .{ .batches = &.{invited("s1")} };
    try expectRequests(&database, &first, .{}, "", "sync 0\nsync 1\n");
    var replay: Homeserver = .{ .batches = &.{ "", invited("s2") } };
    try expectRequests(&database, &replay, .{ .invites = from_example }, "", "sync 1\nsync 2\n");
}

test "a refusal lasts over further restarts until another user or a new invite" {
    const joining: Setup = .{ .handlers = .{ .invite = Transcript.invite }, .invites = from_example };
    const left = "{\"next_batch\":\"s4\",\"rooms\":{\"leave\":{\"!r:example.org\":{}}}}";
    const cases = [_]struct { []const []const u8, []const u8, []const u8 }{
        .{ &.{ "", "", "", invitedBy("s4", "@bob:example.org") }, "invite ", "sync 3\njoin\nsync 4\n" },
        .{ &.{ "", "", "", left, invited("s5") }, "invite ", "sync 3\nsync 4\njoin\nsync 5\n" },
    };
    for (cases) |case| {
        var database = Database.init();
        defer database.tmp.cleanup();
        var first: Homeserver = .{ .batches = &.{invited("s1")} };
        try expectRequests(&database, &first, .{}, "", "sync 0\nsync 1\n");
        var second: Homeserver = .{ .batches = &.{ "", invited("s2") } };
        try expectRequests(&database, &second, joining, "invite ", "sync 1\nsync 2\n");
        var third: Homeserver = .{ .batches = &.{ "", "", invited("s3") } };
        try expectRequests(&database, &third, joining, "invite ", "sync 2\nsync 3\n");
        var fresh: Homeserver = .{ .batches = case[0] };
        try expectRequests(&database, &fresh, joining, case[1], case[2]);
    }
}

test "a decision about an invite is kept even if its handler has to run again" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE OF bot_invited ON room WHEN new.bot_invited = 1 BEGIN SELECT RAISE(ABORT, 'test'); END");
    var crashed: Homeserver = .{ .batches = &.{invited("s1")} };
    try expectRun(&crashed, &database, .{ .handlers = .{ .invite = Transcript.invite } }, error.StorageFailed, "invite ");
    try database.exec("DROP TRIGGER fail");
    var next: Homeserver = .{ .batches = &.{ "", "{\"next_batch\":\"s2\"}" } };
    try expectRequests(&database, &next, .{ .handlers = .{ .invite = Transcript.invite }, .invites = from_example }, "invite ", "sync 1\nsync 2\n");
}

test "a join with a final answer is not repeated after a restart, an uncertain one is" {
    const setup: Setup = .{ .handlers = .{ .invite = Transcript.invite }, .invites = from_example };
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "200 OK", "sync 1\nsync 2\n" },
        .{ "403 Forbidden", "sync 1\nsync 2\n" },
        .{ "502 Bad Gateway", "sync 1\njoin\nsync 2\n" },
    };
    for (cases) |case| {
        var database = Database.init();
        defer database.tmp.cleanup();
        var first: Homeserver = .{ .batches = &.{invited("s1")}, .join_status = case[0] };
        try expectRequests(&database, &first, setup, "invite ", "sync 0\njoin\nsync 1\n");
        var replay: Homeserver = .{ .batches = &.{ "", invited("s2") } };
        try expectRequests(&database, &replay, setup, "invite ", case[1]);
    }
}

fn commandText(comptime name: []const u8, comptime body: []const u8) []const u8 {
    return "{\"type\":\"m.room.message\",\"event_id\":\"$" ++ name ++ "\",\"sender\":\"@alice:example.org\",\"origin_server_ts\":4102444800000," ++
        "\"content\":{\"msgtype\":\"m.text\",\"body\":\"" ++ body ++ "\"}}";
}

fn slowPing(ctx: *bot.Context, _: struct {}) !void {
    ctx.userData(Transcript).entered.set(ctx.io);
    try ctx.io.sleep(.fromMilliseconds(300), .awake); // Until the test cancels the bot.
    try ctx.userData(Transcript).lines.print(allocator, "ping ", .{});
    try ctx.reply("pong");
}

test "a command resumes like a handler and keeps its transaction ID" {
    std.testing.log_level = .err;
    const commands = .{ .ping = .{ .run = slowPing } };
    // Both the reply of the command and the usage error, then the generic handler of each.
    const batches: []const []const u8 = &.{ "", joined("s2", events(commandText("a", "!ping") ++ "," ++ commandText("b", "!ping x"))) };
    const setup: Setup = .{ .handlers = .{ .message = Transcript.message, .event = Transcript.replyToEvent } };
    var seen: Transcript = .{};
    defer seen.deinit();
    var bufs: [3][512]u8 = undefined;

    // Finishing the first event fails, so the second run repeats all of it.
    var whole = Database.init();
    defer whole.tmp.cleanup();
    try whole.save(start);
    try whole.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    var home: Homeserver = .{ .batches = batches };
    try home.start();
    defer home.deinit();
    try std.testing.expectError(error.StorageFailed, runTable(&home, &whole, &seen, setup, commands));
    const interrupted = sends(home.log.items, &bufs[0]);
    home.log.clearRetainingCapacity();
    try whole.exec("DROP TRIGGER fail");
    try std.testing.expectError(error.Unauthorized, runTable(&home, &whole, &seen, setup, commands));
    const expected = sends(home.log.items, &bufs[1]);
    try std.testing.expectStringStartsWith(expected, interrupted);
    try std.testing.expectEqualStrings("ping ping ", seen.lines.items);

    // Canceled during the command: the next run calls only the generic handler for that event.
    var split = Database.init();
    defer split.tmp.cleanup();
    try split.save(start);
    home.log.clearRetainingCapacity();
    seen.lines.clearRetainingCapacity();
    seen.entered.reset();
    var future = try io.concurrent(runPing, .{ &home, &split, &seen, setup });
    const entered = seen.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    const result = future.cancel(io);
    try entered;
    try std.testing.expectError(error.Canceled, result);
    try std.testing.expectError(error.Unauthorized, runTable(&home, &split, &seen, setup, commands));
    try std.testing.expectEqualStrings(expected, sends(home.log.items, &bufs[2]));
    try std.testing.expectEqualStrings("ping ", seen.lines.items);
}

fn runPing(home: *Homeserver, database: *Database, seen: *Transcript, setup: Setup) bot.RunError!void {
    return runTable(home, database, seen, setup, .{ .ping = .{ .run = slowPing } });
}

const moderator = "{\"users\":{\"@alice:example.org\":50}}";

/// A first batch whose room and power levels make alice a moderator.
const moderated = joined("s1", events("{\"type\":\"m.room.create\",\"event_id\":\"$create\",\"sender\":\"@bob:example.org\",\"state_key\":\"\",\"content\":{\"room_version\":\"11\"}}," ++
    "{\"type\":\"m.room.power_levels\",\"event_id\":\"$levels\",\"sender\":\"@bob:example.org\",\"state_key\":\"\",\"content\":" ++ moderator ++ "}"));

fn go(ctx: *bot.Context, _: struct {}) !void {
    try ctx.userData(Transcript).lines.print(allocator, "ran ", .{});
    try ctx.reply("done");
}

const restricted = .{ .go = .{ .run = go, .min_level = 50 } };

fn runRestricted(home: *Homeserver, database: *Database, seen: *Transcript, setup: Setup) bot.RunError!void {
    return runTable(home, database, seen, setup, restricted);
}

test "a command saved before a restart needs the permission that the sender has now" {
    std.testing.log_level = .err;
    for ([_]struct { alice: []const u8 = "join", own: []const u8 = "join", levels: []const u8 = moderator, expected: []const u8 = "" }{
        .{ .expected = "ran " },
        .{ .levels = "{}" },
        .{ .alice = "ban" },
        // The bot left while it was stopped, so the server answers with old state.
        .{ .own = "leave" },
    }) |case| {
        var database = Database.init();
        defer database.tmp.cleanup();
        try database.save(moderated);
        var idle: Homeserver = .{ .batches = &.{} };
        try expectRun(&idle, &database, .{}, error.Unauthorized, "");
        try database.save(joined("s2", events(commandText("a", "!go"))));

        var home: Homeserver = .{ .batches = &.{}, .alice = case.alice, .own = case.own, .levels = case.levels };
        try home.start();
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        try std.testing.expectError(error.Unauthorized, runRestricted(&home, &database, &seen, .{}));
        try std.testing.expectEqualStrings(case.expected, seen.lines.items);
    }
}

test "a denial and the command it denied never share a transaction ID" {
    std.testing.log_level = .err;
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(moderated);
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    var home: Homeserver = .{ .batches = &.{ "", joined("s2", events(commandText("a", "!go"))) } };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    const setup: Setup = .{ .handlers = .{ .event = Transcript.replyToEvent } };
    var ids: [3][2][]const u8 = undefined;
    var bufs: [3][512]u8 = undefined;
    for (&ids, &bufs, [_][]const u8{ "{}", "{}", moderator }) |*pair, *buf, levels| {
        home.levels = levels;
        home.log.clearRetainingCapacity();
        try std.testing.expectError(error.StorageFailed, runRestricted(&home, &database, &seen, setup));
        var lines = std.mem.tokenizeScalar(u8, sends(home.log.items, buf), '\n');
        for (pair) |*id| id.* = lines.next().?;
        try std.testing.expectEqual(null, lines.next());
    }
    try std.testing.expectEqualStrings("ran ", seen.lines.items);
    try std.testing.expectEqualStrings(ids[0][0], ids[1][0]);
    try std.testing.expect(!std.mem.eql(u8, ids[0][0], ids[2][0]));
    // The generic handler keeps its own ID.
    for (ids[1..]) |pair| try std.testing.expectEqualStrings(ids[0][1], pair[1]);
    try std.testing.expect(!std.mem.eql(u8, ids[0][0], ids[0][1]) and !std.mem.eql(u8, ids[2][0], ids[2][1]));
}

test "a command canceled during its permission check runs in full after a restart" {
    std.testing.log_level = .err;
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(moderated);
    var home: Homeserver = .{ .batches = &.{ "", joined("s2", events(commandText("a", "!go"))) }, .levels = moderator, .alice = null };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    const setup: Setup = .{ .handlers = .{ .event = Transcript.event } };
    var future = try io.concurrent(runRestricted, .{ &home, &database, &seen, setup });
    const entered = home.server.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    const result = future.cancel(io);
    try entered;
    try std.testing.expectError(error.Canceled, result);
    try std.testing.expectEqualStrings("", seen.lines.items);

    var restarted: Homeserver = .{ .batches = &.{}, .levels = moderator };
    try restarted.start();
    defer restarted.deinit();
    try std.testing.expectError(error.Unauthorized, runRestricted(&restarted, &database, &seen, setup));
    try std.testing.expectEqualStrings("ran m.room.message ", seen.lines.items);
}

/// Opens a poll of 200 ms, which the server names `$sent`, or for `wait` blocks the bot until it is over.
fn pollOrWait(ctx: *bot.Context, value: bot.Message) !void {
    if (std.mem.eql(u8, value.body, "wait")) return ctx.io.sleep(.fromMilliseconds(300), .awake);
    try ctx.startPoll(ctx.room_id, .{ .question = "Lunch?", .answers = &.{ .{ .id = "p", .text = "Pizza" }, .{ .id = "s", .text = "Soup" } } }, 200);
    try Transcript.message(ctx, value);
}

fn noteResult(ctx: *bot.Context, result: bot.PollResult) !void {
    try ctx.userData(Transcript).lines.print(allocator, "result {d} ", .{result.voters});
}

const polling: Setup = .{ .handlers = .{ .message = pollOrWait, .poll_ended = noteResult } };

test "votes over the age limit still count in an open poll" {
    var database = Database.init();
    defer database.tmp.cleanup();
    const old_vote = "{\"type\":\"org.matrix.msc3381.poll.response\",\"event_id\":\"$v\",\"sender\":\"@alice:example.org\",\"origin_server_ts\":1000,\"content\":" ++
        "{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$sent\"},\"org.matrix.msc3381.poll.response\":{\"answers\":[\"p\"]}}}";
    var home: Homeserver = .{
        .batches = &.{ start, joined("s2", events(text("a", .fresh))), joined("s3", limited("p", old_vote ++ "," ++ text("wait", .fresh))), joined("s4", events("")) },
        .pages = &.{page("p", null, "")},
    };
    try expectRun(&home, &database, polling, error.Unauthorized, "a result 1 ");
}

const Tally = struct { count: u32 = 0, last_event: []const u8 = "" };

/// Counts each event once even if the handler runs again.
fn tally(ctx: *bot.Context, value: bot.Message) !void {
    const tallies = ctx.data("tally");
    var now = try tallies.get(Tally, ctx.room_id) orelse Tally{};
    const repeated = std.mem.eql(u8, now.last_event, ctx.event_id.?);
    if (!repeated) {
        now = .{ .count = now.count + 1, .last_event = ctx.event_id.? };
        try tallies.put(ctx.room_id, now);
    }
    try ctx.userData(Transcript).lines.print(allocator, "{s}={d}{s} ", .{ value.body, now.count, if (repeated) " again" else "" });
}

fn total(ctx: *bot.Context, _: struct {}) !void {
    const found = try ctx.data("tally").get(Tally, ctx.room_id) orelse return ctx.userData(Transcript).lines.print(allocator, "none ", .{});
    try ctx.userData(Transcript).lines.print(allocator, "total {d} ", .{found.count});
}

fn clear(ctx: *bot.Context, _: struct {}) !void {
    try ctx.data("tally").delete(ctx.room_id);
}

/// Like `expectRun`, with commands that read and delete what `tally` writes.
fn expectTally(home: *Homeserver, database: *Database, expected: bot.RunError, lines: []const u8) !void {
    std.testing.log_level = .err;
    var seen: Transcript = .{};
    defer seen.deinit();
    try home.start();
    defer home.deinit();
    const commands = .{ .total = .{ .run = total }, .clear = .{ .run = clear } };
    try std.testing.expectError(expected, runTable(home, database, &seen, .{ .handlers = .{ .message = tally } }, commands));
    try std.testing.expectEqualStrings(lines, seen.lines.items);
}

test "bot data and its deletion last across restarts" {
    var database = Database.init();
    defer database.tmp.cleanup();
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("a", .fresh) ++ "," ++ text("b", .fresh))) } };
    try expectTally(&first, &database, error.Unauthorized, "a=1 b=2 ");
    var second: Homeserver = .{ .batches = &.{ "", "", joined("s3", events(commandText("c", "!total") ++ "," ++ commandText("d", "!clear"))) } };
    try expectTally(&second, &database, error.Unauthorized, "total 2 ");
    var third: Homeserver = .{ .batches = &.{ "", "", "", joined("s4", events(commandText("e", "!total") ++ "," ++ text("f", .fresh))) } };
    try expectTally(&third, &database, error.Unauthorized, "none f=1 ");
}

test "bot data written before a crash is there when the event is handled again" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(start);
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    var crashed: Homeserver = .{ .batches = &.{ "", joined("s2", events(text("a", .fresh))) } };
    try expectTally(&crashed, &database, error.StorageFailed, "a=1 ");
    try database.exec("DROP TRIGGER fail");
    // The value names the event that it includes, so the handler counts it once.
    var next: Homeserver = .{ .batches = &.{ "", "", joined("s3", events(text("b", .fresh))) } };
    try expectTally(&next, &database, error.Unauthorized, "a=1 again b=2 ");
}

fn ignoreFailure(ctx: *bot.Context, value: bot.Message) !void {
    try Transcript.message(ctx, value);
    ctx.data("tally").put(ctx.room_id, Tally{ .count = 7 }) catch |err| {
        try std.testing.expectEqual(error.StorageFailed, err);
        try ctx.userData(Transcript).lines.print(allocator, "failed ", .{});
    };
}

test "a failed write of bot data stops the bot and repeats the event, even if the handler ignores it" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(start);
    try database.exec("CREATE TRIGGER fail BEFORE INSERT ON bot_value BEGIN SELECT RAISE(ABORT, 'test'); END");
    const setup: Setup = .{ .handlers = .{ .message = ignoreFailure } };
    var failing: Homeserver = .{ .batches = &.{ "", joined("s2", events(text("a", .fresh) ++ "," ++ text("b", .fresh))) } };
    try expectRun(&failing, &database, setup, error.StorageFailed, "a failed ");
    try database.exec("DROP TRIGGER fail");
    var next: Homeserver = .{ .batches = &.{ "", "", joined("s3", events("")) } };
    try expectRun(&next, &database, setup, error.Unauthorized, "a b ");
}

fn repair(ctx: *bot.Context, value: bot.Message) !void {
    const tallies = ctx.data("tally");
    if (tallies.get(Tally, ctx.room_id)) |found| {
        try ctx.userData(Transcript).lines.print(allocator, "{s}:{?d} ", .{ value.body, if (found) |it| it.count else null });
    } else |err| {
        try ctx.userData(Transcript).lines.print(allocator, "{s}:{t} ", .{ value.body, err });
        try tallies.put(ctx.room_id, Tally{ .count = 5 });
    }
}

test "damaged bot data is reported as unreadable, does not stop the bot and can be replaced" {
    var database = Database.init();
    defer database.tmp.cleanup();
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("a", .fresh))) } };
    try expectTally(&first, &database, error.Unauthorized, "a=1 ");
    // Cut off, not JSON at all, empty, and of another type.
    for ([_][]const u8{ "X'7B'", "X'FF00'", "X''", "CAST('[1]' AS BLOB)" }, 0..) |damaged, index| {
        var copy = Database.init();
        defer copy.tmp.cleanup();
        try database.tmp.dir.copyFile("bot.db", copy.tmp.dir, "bot.db", io, .{});
        var buf: [96]u8 = undefined;
        try copy.exec(try std.fmt.bufPrint(&buf, "UPDATE bot_value SET json = {s}", .{damaged}));
        var home: Homeserver = .{ .batches = &.{ "", "", joined("s3", events(text("b", .fresh) ++ "," ++ text("c", .fresh))) } };
        errdefer std.debug.print("case {d}\n", .{index});
        try expectRun(&home, &copy, .{ .handlers = .{ .message = repair } }, error.Unauthorized, "b:UnreadableValue c:5 ");
    }
}

/// Tries to change the decision of the bot about the invite, by its namespace and the raw key.
fn tamper(ctx: *bot.Context, value: bot.Message) !void {
    const invites = ctx.data("invite");
    if (std.mem.eql(u8, value.body, "forge")) {
        try invites.put("!r:example.org", "@alice:example.org");
    } else {
        try std.testing.expectEqual(null, try invites.get([]const u8, "!r:example.org"));
        try invites.put("!r:example.org", "@bob:example.org");
        try invites.delete("!r:example.org");
    }
    try Transcript.message(ctx, value);
}

fn inOtherRoom(comptime token: []const u8, comptime list: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ token ++ "\",\"rooms\":{\"join\":{\"!other:example.org\":{\"timeline\":{" ++ comptime events(list) ++ "}}}}}";
}

test "bot data cannot reach the decisions about invites" {
    const setup: Setup = .{ .handlers = .{ .message = tamper, .invite = Transcript.invite }, .invites = from_example };
    {
        // A refused invite stays refused.
        var database = Database.init();
        defer database.tmp.cleanup();
        var refused: Homeserver = .{ .batches = &.{invited("s1")} };
        try expectRequests(&database, &refused, .{}, "", "sync 0\nsync 1\n");
        var home: Homeserver = .{ .batches = &.{ "", inOtherRoom("s2", text("reset", .fresh)), invited("s3") } };
        try expectRequests(&database, &home, setup, "reset invite ", "sync 1\nsync 2\nsync 3\n");
    }
    {
        // A decision cannot be made up, and the one of the bot leaves the value alone.
        var database = Database.init();
        defer database.tmp.cleanup();
        var home: Homeserver = .{ .batches = &.{ "{\"next_batch\":\"s1\"}", inOtherRoom("s2", text("forge", .fresh)), invited("s3"), joined("s4", events("")) } };
        try expectRequests(&database, &home, setup, "forge invite ", "sync 0\nsync 1\nsync 2\njoin\nsync 3\nsync 4\n");
        var db = try database.open();
        defer db.close();
        const kept = (try db.getBotValue(allocator, "invite", "!r:example.org")).?;
        defer allocator.free(kept);
        try std.testing.expectEqualStrings("\"@alice:example.org\"", kept);
    }
}

fn fillData(ctx: *bot.Context, value: bot.Message) !void {
    errdefer ctx.userData(Transcript).entered.set(ctx.io);
    const data = ctx.data("values");
    const large: [16384]u8 = @splat(97);
    try data.put("large", &large);
    const old = try data.get(u32, "a");
    data.put("a", @as(u32, 2)) catch |err| {
        // A failed write keeps the earlier value.
        if (try data.get(u32, "a") != old) return error.LostValue;
        return err;
    };
    try data.put("b", 1);
    try data.delete("b");
    try ctx.userData(Transcript).lines.print(allocator, "{s} {?d} {?d} ", .{ value.body, try data.get(u32, "a"), try data.get(u32, "b") });
}

test "saved bot data cleans up after every allocation failure" {
    std.testing.log_level = .err;
    var home: Homeserver = .{ .batches = &.{ "", joined("s2", events(text("a", .fresh))) } };
    try home.start();
    defer home.deinit();
    var saved = Database.init();
    defer saved.tmp.cleanup();
    try saved.save(start);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var database = Database.init();
        defer database.tmp.cleanup();
        try saved.tmp.dir.copyFile("bot.db", database.tmp.dir, "bot.db", io, .{});
        var seen: Transcript = .{};
        defer seen.deinit();
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = runBot(&home, &database, &seen, .{ .handlers = .{ .message = fillData }, .gpa = failing.allocator() });
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (seen.entered.isSet()) {
            try std.testing.expectError(error.OutOfMemory, result);
            var db = try database.open();
            defer db.close();
            var arena: std.heap.ArenaAllocator = .init(allocator);
            defer arena.deinit();
            try std.testing.expect(try db.nextBotItem(arena.allocator()) != null);
        }
        if (failing.has_induced_failure) continue;
        try std.testing.expectError(error.Unauthorized, result);
        try std.testing.expectEqualStrings("a 2 null ", seen.lines.items);
        break;
    }
    try std.testing.expect(fail_index > 0);
}

fn quiet(comptime token: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ token ++ "\"}";
}

/// Schedules `r` for every message, or cancels it for `cancel`, and sends what is due.
fn planner(comptime timing: bot.Timing) Setup {
    return .{ .io = FakeClock.start(100_000), .handlers = .{ .message = struct {
        fn message(ctx: *bot.Context, value: bot.Message) !void {
            if (std.mem.eql(u8, value.body, "cancel")) {
                const was_open = try ctx.cancelSchedule(ctx.room_id, "r");
                return ctx.userData(Transcript).lines.print(allocator, "cancel={} ", .{was_open});
            }
            try ctx.schedule(ctx.room_id, "r", @as([]const u8, value.body), timing);
            try Transcript.message(ctx, value);
        }
    }.message, .scheduled = sendDue } };
}

fn sendDue(ctx: *bot.Context, due: bot.Scheduled) !void {
    const body = try due.data([]const u8);
    try ctx.userData(Transcript).lines.print(allocator, "{s}@{d}={s} ", .{ due.id, due.due_ms, body });
    try ctx.send(ctx.room_id, .{ .body = body });
}

test "a reminder runs once at its time in a quiet room" {
    var database = Database.init();
    defer database.tmp.cleanup();
    var home: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))), quiet("s3"), quiet("s4") } };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    std.testing.log_level = .err;
    try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, planner(.{ .at_ms = 110_000 })));
    try std.testing.expectEqualStrings("tea r@110000=tea ", seen.lines.items);
    // The third sync ends when the reminder is due, and then nothing is left to wait for.
    try std.testing.expectEqualStrings("0 30000 10000 30000 30000 ", home.timeouts.items);
}

/// Runs a bot at a time of the `FakeClock` until the server rejects its token.
fn expectAt(ms: i64, home: *Homeserver, database: *Database, setup: Setup, expected: bot.RunError, lines: []const u8) !void {
    _ = FakeClock.start(ms);
    try expectRun(home, database, setup, expected, lines);
}

/// Like `expectAt`, and appends the transaction IDs of its sends to `ids`.
fn collectSends(ms: i64, batches: []const []const u8, database: *Database, setup: Setup, expected: bot.RunError, lines: []const u8, ids: *std.ArrayList(u8)) !void {
    std.testing.log_level = .err;
    _ = FakeClock.start(ms);
    var home: Homeserver = .{ .batches = batches };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try std.testing.expectError(expected, runBot(&home, database, &seen, setup));
    try std.testing.expectEqualStrings(lines, seen.lines.items);
    var buf: [1024]u8 = undefined;
    try ids.appendSlice(allocator, sends(home.log.items, &buf));
}

test "a reminder that came due while the bot was stopped is delivered after the restart, once" {
    var database = Database.init();
    defer database.tmp.cleanup();
    const setup = planner(.{ .at_ms = 110_000 });
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))) } };
    try expectAt(100_000, &first, &database, setup, error.Unauthorized, "tea ");
    var second: Homeserver = .{ .batches = &.{ "", "", quiet("s3"), quiet("s4") } };
    try expectAt(500_000, &second, &database, setup, error.Unauthorized, "r@110000=tea ");
    var third: Homeserver = .{ .batches = &.{ "", "", "", "", quiet("s5") } };
    try expectAt(600_000, &third, &database, setup, error.Unauthorized, "");
}

test "a missed schedule is caught up as its policy says, and then keeps its times" {
    const Case = struct { bot.Timing, []const u8 };
    inline for ([_]Case{
        .{ .{ .at_ms = 110_000, .every_ms = 10_000 }, "r@110000=tea r@150000=tea " },
        .{ .{ .at_ms = 110_000, .every_ms = 10_000, .catch_up = .all }, "r@110000=tea r@120000=tea r@130000=tea r@140000=tea r@150000=tea " },
        .{ .{ .at_ms = 110_000, .every_ms = 10_000, .catch_up = .{ .within_ms = 5_000 } }, "r@140000=tea r@150000=tea " },
        .{ .{ .at_ms = 110_000, .every_ms = 10_000, .catch_up = .{ .within_ms = 4_999 } }, "r@150000=tea " },
        .{ .{ .at_ms = 110_000, .catch_up = .{ .within_ms = 35_000 } }, "r@110000=tea " },
        .{ .{ .at_ms = 110_000, .catch_up = .{ .within_ms = 34_999 } }, "" },
    }) |case| {
        var database = Database.init();
        defer database.tmp.cleanup();
        const setup = planner(case[0]);
        var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))) } };
        try expectAt(100_000, &first, &database, setup, error.Unauthorized, "tea ");
        const backlog = case[0].catch_up == .all;
        // Each sync without a wait runs one of the backlog. The last one ends at 150000, or never in time.
        var second: Homeserver = .{ .batches = if (backlog) &.{ "", "", quiet("s3"), quiet("s4"), quiet("s5"), quiet("s6"), quiet("s7") } else &.{ "", "", quiet("s3"), quiet("s4") } };
        try expectAt(145_000, &second, &database, setup, error.Unauthorized, case[1]);
    }
}

test "a crash during a scheduled handler repeats it with its transaction ID, and no other occurrence shares one" {
    inline for (.{ null, 10_000 }) |every_ms| {
        var database = Database.init();
        defer database.tmp.cleanup();
        const setup = planner(.{ .at_ms = 110_000, .every_ms = every_ms });
        var ids: std.ArrayList(u8) = .empty;
        defer ids.deinit(allocator);
        try collectSends(100_000, &.{ start, joined("s2", events(text("tea", .fresh))) }, &database, setup, error.Unauthorized, "tea ", &ids);
        // Fails to record that it ran.
        try database.exec("CREATE TRIGGER once BEFORE DELETE ON bot_schedule BEGIN SELECT RAISE(ABORT, 'test'); END;" ++
            "CREATE TRIGGER again BEFORE UPDATE ON bot_schedule BEGIN SELECT RAISE(ABORT, 'test'); END");
        try collectSends(115_000, &.{ "", "", quiet("s3") }, &database, setup, error.StorageFailed, "r@110000=tea ", &ids);
        try database.exec("DROP TRIGGER once; DROP TRIGGER again");
        // Much later it is still the same occurrence.
        try collectSends(185_000, &.{ "", "", "", quiet("s4") }, &database, setup, error.Unauthorized, "r@110000=tea ", &ids);
        // The same ID and time again, which is another reminder.
        try collectSends(190_000, &.{ "", "", "", "", joined("s5", events(text("milk", .fresh))) }, &database, setup, error.Unauthorized, "milk r@110000=milk ", &ids);
        var lines = std.mem.tokenizeScalar(u8, ids.items, '\n');
        const crashed = lines.next().?;
        try std.testing.expectEqualStrings(crashed, lines.next().?);
        try std.testing.expect(!std.mem.eql(u8, crashed, lines.next().?));
        try std.testing.expectEqual(null, lines.next());
    }
}

test "every occurrence of a repeated schedule has its own transaction ID" {
    var database = Database.init();
    defer database.tmp.cleanup();
    var ids: std.ArrayList(u8) = .empty;
    defer ids.deinit(allocator);
    try collectSends(100_000, &.{ start, joined("s2", events(text("tea", .fresh))), quiet("s3"), quiet("s4") }, &database, planner(.{ .at_ms = 110_000, .every_ms = 10_000 }), error.Unauthorized, "tea r@110000=tea r@120000=tea ", &ids);
    var lines = std.mem.tokenizeScalar(u8, ids.items, '\n');
    try std.testing.expect(!std.mem.eql(u8, lines.next().?, lines.next().?));
}

test "an event can cancel a schedule, also one that came due while the bot was stopped" {
    var database = Database.init();
    defer database.tmp.cleanup();
    const setup = planner(.{ .at_ms = 110_000 });
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))) } };
    try expectAt(100_000, &first, &database, setup, error.Unauthorized, "tea ");
    var second: Homeserver = .{ .batches = &.{ "", "", joined("s3", events(commandText("c1", "cancel") ++ "," ++ commandText("c2", "cancel"))) } };
    try expectAt(500_000, &second, &database, setup, error.Unauthorized, "cancel=true cancel=false ");
    var third: Homeserver = .{ .batches = &.{ "", "", "", quiet("s4") } };
    try expectAt(500_000, &third, &database, setup, error.Unauthorized, "");
}

test "a scheduled handler can cancel or replace its own schedule" {
    const Own = struct {
        fn plan(ctx: *bot.Context, value: bot.Message) !void {
            for ([_][]const u8{ "stop", "move", "other" }) |id| try ctx.schedule(ctx.room_id, id, 0, .{ .at_ms = 110_000, .every_ms = 60_000 });
            try Transcript.message(ctx, value);
        }
        fn run(ctx: *bot.Context, due: bot.Scheduled) !void {
            const count = try due.data(u8);
            if (std.mem.eql(u8, due.id, "stop")) try std.testing.expect(try ctx.cancelSchedule(ctx.room_id, due.id));
            // Due at once, but only after the next sync.
            if (std.mem.eql(u8, due.id, "move") and count == 0) try ctx.schedule(ctx.room_id, due.id, 1, .{ .at_ms = 105_000 });
            // The old value and ID are still valid.
            try ctx.userData(Transcript).lines.print(allocator, "{s}@{d}={d} ", .{ due.id, due.due_ms, try due.data(u8) });
        }
    };
    var database = Database.init();
    defer database.tmp.cleanup();
    const setup: Setup = .{ .io = FakeClock.start(0), .handlers = .{ .message = Own.plan, .scheduled = Own.run } };
    var home: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("a", .fresh))), quiet("s3"), quiet("s4"), quiet("s5"), quiet("s6") } };
    try expectAt(100_000, &home, &database, setup, error.Unauthorized, "a stop@110000=0 move@110000=0 other@110000=0 move@105000=1 other@170000=0 ");
}

test "cancellation during a scheduled handler lets it finish and does not repeat it" {
    const Slow = struct {
        fn run(ctx: *bot.Context, due: bot.Scheduled) !void {
            ctx.userData(Transcript).entered.set(ctx.io);
            try ctx.io.sleep(.fromMilliseconds(300), .awake); // Until the test cancels the bot.
            try sendDue(ctx, due);
        }
    };
    std.testing.log_level = .err;
    var database = Database.init();
    defer database.tmp.cleanup();
    var setup = planner(.{ .at_ms = 100_000 });
    setup.handlers.scheduled = Slow.run;
    var home: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))) } };
    try home.start();
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    var future = try io.concurrent(runBot, .{ &home, &database, &seen, setup });
    const entered = seen.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    const result = future.cancel(io);
    try entered;
    try std.testing.expectError(error.Canceled, result);
    try std.testing.expectEqualStrings("tea r@100000=tea ", seen.lines.items);
    var next: Homeserver = .{ .batches = &.{ "", "", quiet("s3") } };
    try expectAt(200_000, &next, &database, setup, error.Unauthorized, "");
}

test "invalid and excess schedules are refused, and damaged ones are ignored" {
    const Limits = struct {
        fn run(ctx: *bot.Context, value: bot.Message) !void {
            const soon: bot.Timing = .{ .at_ms = 110_000 };
            const room = ctx.room_id;
            try std.testing.expectError(error.InvalidRequest, ctx.schedule("room", "r", 0, soon));
            for ([_][]const u8{ "", "\xff", &@as([bot.max_schedule_id_len + 1]u8, @splat('x')) }) |id|
                try std.testing.expectError(error.InvalidRequest, ctx.schedule(room, id, 0, soon));
            try std.testing.expectError(error.InvalidRequest, ctx.schedule(room, "r", &@as([bot.max_schedule_data_len]u8, @splat('x')), soon));
            try std.testing.expectError(error.InvalidRequest, ctx.schedule(room, "r", 0, .{ .at_ms = 0, .every_ms = bot.min_schedule_interval_ms - 1 }));
            try std.testing.expectError(error.InvalidRequest, ctx.schedule(room, "r", 0, .{ .at_ms = 0, .catch_up = .{ .within_ms = 0 } }));
            try std.testing.expect(!try ctx.cancelSchedule(room, "r"));
            // The longest times do not overflow.
            try ctx.schedule(room, "late", 0, .{ .at_ms = std.math.maxInt(i64), .every_ms = std.math.maxInt(u64) });
            try ctx.schedule(room, "early", 0, .{ .at_ms = std.math.minInt(i64), .every_ms = std.math.maxInt(u64), .catch_up = .{ .within_ms = 1 } });
            try Transcript.message(ctx, value);
        }
    };
    var database = Database.init();
    defer database.tmp.cleanup();
    const setup: Setup = .{ .io = FakeClock.start(0), .handlers = .{ .message = Limits.run, .scheduled = sendDue } };
    var home: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("a", .fresh))), quiet("s3") } };
    try expectAt(100_000, &home, &database, setup, error.Unauthorized, "a ");

    var other = Database.init();
    defer other.tmp.cleanup();
    const reminder = planner(.{ .at_ms = 110_000 });
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))) } };
    try expectAt(100_000, &first, &other, reminder, error.Unauthorized, "tea ");
    try other.exec("INSERT INTO bot_schedule VALUES (CAST('schedule' AS BLOB), X'00', 1, X'7B'), (CAST('schedule' AS BLOB), X'01', 1, CAST('{}' AS BLOB))");
    var second: Homeserver = .{ .batches = &.{ "", "", quiet("s3") } };
    try expectAt(120_000, &second, &other, reminder, error.Unauthorized, "r@110000=tea ");
}

test "schedules wait in the database for a bot that handles them" {
    var database = Database.init();
    defer database.tmp.cleanup();
    const setup = planner(.{ .at_ms = 110_000 });
    var without = setup;
    without.handlers.scheduled = null;
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))), quiet("s3") } };
    try first.start();
    defer first.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    std.testing.log_level = .err;
    try std.testing.expectError(error.Unauthorized, runBot(&first, &database, &seen, without));
    try std.testing.expectEqualStrings("0 30000 30000 30000 ", first.timeouts.items);
    var second: Homeserver = .{ .batches = &.{ "", "", "", quiet("s4") } };
    try expectAt(130_000, &second, &database, setup, error.Unauthorized, "r@110000=tea ");
}

test "saved schedules clean up after every allocation failure and lose none" {
    std.testing.log_level = .err;
    const setup = planner(.{ .at_ms = 100_000, .every_ms = 60_000 });
    var home: Homeserver = .{ .batches = &.{ "", joined("s2", events(text("tea", .fresh))), quiet("s3") } };
    try home.start();
    defer home.deinit();
    var saved = Database.init();
    defer saved.tmp.cleanup();
    try saved.save(start);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var database = Database.init();
        defer database.tmp.cleanup();
        try saved.tmp.dir.copyFile("bot.db", database.tmp.dir, "bot.db", io, .{});
        var seen: Transcript = .{};
        defer seen.deinit();
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        var limited_setup = setup;
        limited_setup.gpa = failing.allocator();
        _ = FakeClock.start(100_000);
        const result = runBot(&home, &database, &seen, limited_setup);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) {
            try std.testing.expectError(error.Unauthorized, result);
            try std.testing.expectEqualStrings("tea r@100000=tea ", seen.lines.items);
            break;
        }
        // A handler can fail without the bot. Otherwise the next run does what is left.
        if (result != error.OutOfMemory) continue;
        home.log.clearRetainingCapacity();
        try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, setup));
        try std.testing.expect(std.mem.find(u8, seen.lines.items, "r@100000=tea ") != null);
    }
    try std.testing.expect(fail_index > 0);
}

fn ballot(comptime id: []const u8, comptime user: []const u8, comptime sent: []const u8, comptime answer: []const u8) []const u8 {
    return "{\"type\":\"org.matrix.msc3381.poll.response\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"@" ++ user ++ ":example.org\",\"origin_server_ts\":" ++ sent ++
        ",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$sent\"},\"org.matrix.msc3381.poll.response\":{\"answers\":[\"" ++ answer ++ "\"]}}}";
}

fn redacting(comptime id: []const u8, comptime target: []const u8) []const u8 {
    return "{\"type\":\"m.room.redaction\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"@alice:example.org\",\"origin_server_ts\":120000,\"content\":{\"redacts\":\"" ++ target ++ "\"}}";
}

const room_created = joined("s1", events("{\"type\":\"m.room.create\",\"event_id\":\"$create\",\"sender\":\"@bob:example.org\",\"state_key\":\"\",\"content\":{\"room_version\":\"11\"}}"));
/// The start of the poll in the timeline, and two votes.
const poll_and_votes = "{\"type\":\"org.matrix.msc3381.poll.start\",\"event_id\":\"$sent\",\"sender\":\"@bot:example.org\",\"origin_server_ts\":100000,\"content\":{}}," ++
    ballot("$a", "alice", "110000", "p") ++ "," ++ ballot("$b", "bob", "110000", "s");

const PollBot = struct {
    /// Opens a poll of one minute for every message.
    fn ask(ctx: *bot.Context, value: bot.Message) !void {
        try ctx.startPoll(ctx.room_id, .{ .question = "Lunch?", .answers = &.{ .{ .id = "p", .text = "Pizza" }, .{ .id = "s", .text = "Soup" } } }, 60_000);
        try Transcript.message(ctx, value);
    }

    fn ended(ctx: *bot.Context, result: bot.PollResult) !void {
        try ctx.userData(Transcript).lines.print(allocator, "{s} p={d} s={d} ", .{ result.question, result.answers[0].votes, result.answers[1].votes });
        try ctx.reply("done");
    }

    // Every vote is over the age limit after the restart.
    fn setup() Setup {
        return .{ .io = FakeClock.start(0), .max_age_ms = 1_000, .handlers = .{ .message = ask, .poll_ended = ended } };
    }

    /// Opens the poll at 100000 and stops with two votes.
    fn open(database: *Database) !void {
        var home: Homeserver = .{ .batches = &.{ room_created, joined("s2", events(text("ask", .fresh))), joined("s3", events(poll_and_votes)) } };
        try expectAt(100_000, &home, database, setup(), error.Unauthorized, "ask ");
    }

    fn expectNoneLeft(database: *Database) !void {
        var db = try database.open();
        defer db.close();
        var timers = try db.botTimers(allocator, .poll);
        defer timers.deinit();
        try std.testing.expectEqual(0, timers.items.len);
        var votes = try db.botVotes(allocator, "$sent");
        defer votes.deinit();
        try std.testing.expectEqual(0, votes.items.len);
    }
};

test "a poll that expired offline ends once, with the votes and redactions from before and during the break" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try PollBot.open(&database);
    var home: Homeserver = .{
        .batches = &.{ "", "", "", joined("s4", limited("p1", comptime ballot("$late", "erin", "160001", "s"))), quiet("s5") },
        // Far over the age limit, but the poll needs them.
        .pages = &.{ page("p1", "p2", comptime ballot("$c", "carol", "150000", "p")), page("p2", null, comptime redacting("$r", "$b") ++ "," ++ text("old", .old)) },
    };
    try expectAt(1_000_000, &home, &database, PollBot.setup(), error.Unauthorized, "Lunch? p=2 s=0 ");
    try PollBot.expectNoneLeft(&database);
    var again: Homeserver = .{ .batches = &.{ "", "", "", "", "", quiet("s6") } };
    try expectAt(1_000_000, &again, &database, PollBot.setup(), error.Unauthorized, "");
}

test "a poll that is open at a restart keeps its votes and its deadline" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try PollBot.open(&database);
    try home: {
        var home: Homeserver = .{ .batches = &.{ "", "", "", joined("s4", events(comptime ballot("$c", "alice", "130000", "s"))), quiet("s5"), quiet("s6") } };
        try home.start();
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        const setup = PollBot.setup();
        _ = FakeClock.start(140_000);
        try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, setup));
        try std.testing.expectEqualStrings("Lunch? p=0 s=2 ", seen.lines.items);
        // It ends after one more sync at 160000.
        break :home std.testing.expectEqualStrings("0 20000 0 30000 ", home.timeouts.items);
    };
}

test "a crash at the end of a poll repeats it with the same transaction IDs" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try PollBot.open(&database);
    try database.exec("CREATE TRIGGER fail BEFORE DELETE ON bot_schedule BEGIN SELECT RAISE(ABORT, 'test'); END");
    var ids: std.ArrayList(u8) = .empty;
    defer ids.deinit(allocator);
    try collectSends(170_000, &.{ "", "", "", quiet("s4") }, &database, PollBot.setup(), error.StorageFailed, "Lunch? p=1 s=1 ", &ids);
    try database.exec("DROP TRIGGER fail");
    const crashed = try allocator.dupe(u8, ids.items);
    defer allocator.free(crashed);
    ids.clearRetainingCapacity();
    try collectSends(900_000, &.{ "", "", "", "", quiet("s5") }, &database, PollBot.setup(), error.Unauthorized, "Lunch? p=1 s=1 ", &ids);
    try std.testing.expectEqual(2, std.mem.countScalar(u8, crashed, '\n'));
    try std.testing.expectEqualStrings(crashed, ids.items);
}

test "a handler that starts a poll again after a crash keeps the first one with its deadline" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try database.save(room_created);
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE OF cursor ON bot_progress BEGIN SELECT RAISE(ABORT, 'test'); END");
    var first: Homeserver = .{ .batches = &.{ "", joined("s2", events(text("ask", .fresh))) } };
    try expectAt(100_000, &first, &database, PollBot.setup(), error.StorageFailed, "ask ");
    try database.exec("DROP TRIGGER fail");
    var second: Homeserver = .{ .batches = &.{ "", "", joined("s3", events(poll_and_votes)), quiet("s4"), quiet("s5") } };
    try expectAt(155_000, &second, &database, PollBot.setup(), error.Unauthorized, "ask Lunch? p=1 s=1 ");
    try std.testing.expectEqual(160_000, FakeClock.now_ms.load(.monotonic));
}

test "a poll that was redacted during a break ends without a result" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try PollBot.open(&database);
    var home: Homeserver = .{ .batches = &.{ "", "", "", joined("s4", events(comptime redacting("$r", "$sent"))), quiet("s5") } };
    try expectAt(1_000_000, &home, &database, PollBot.setup(), error.Unauthorized, "");
    try PollBot.expectNoneLeft(&database);
}

test "damaged polls and votes are ignored" {
    for ([_]struct { []const u8, []const u8 }{
        .{ "UPDATE bot_value SET json = X'7B' WHERE key = CAST('@bob:example.org' AS BLOB)", "Lunch? p=1 s=0 " },
        .{ "UPDATE bot_value SET key = X'FF' WHERE key = CAST('@bob:example.org' AS BLOB)", "Lunch? p=1 s=0 " },
        .{ "UPDATE bot_schedule SET json = X'7B'", "" },
        .{ "UPDATE bot_schedule SET key = X'FF'", "" },
        // Valid JSON, but nested deeper than the SDK reads events.
        .{ "UPDATE bot_schedule SET json = CAST(json_set(CAST(json AS TEXT), '$.content', '{\"a\":' || replace(hex(zeroblob(100)), '0', '[') || replace(hex(zeroblob(100)), '0', ']') || '}') AS BLOB)", "" },
        // Would add a key to the event around it.
        .{ "UPDATE bot_schedule SET json = CAST(json_set(CAST(json AS TEXT), '$.content', json_extract(CAST(json AS TEXT), '$.content') || ',\"x\":1') AS BLOB)", "" },
        .{ "UPDATE bot_schedule SET json = CAST(replace(CAST(json AS TEXT), 'Lunch', '') AS BLOB), key = X''", "" },
        .{ "UPDATE bot_schedule SET json = CAST(replace(CAST(json AS TEXT), 'answers', 'other') AS BLOB)", "" },
    }, 0..) |case, index| {
        errdefer std.debug.print("case {d}\n", .{index});
        var database = Database.init();
        defer database.tmp.cleanup();
        try PollBot.open(&database);
        try database.exec(case[0]);
        var home: Homeserver = .{ .batches = &.{ "", "", "", quiet("s4") } };
        try expectAt(200_000, &home, &database, PollBot.setup(), error.Unauthorized, case[1]);
    }
}

test "a saved poll cleans up after every allocation failure and still ends" {
    std.testing.log_level = .err;
    var saved = Database.init();
    defer saved.tmp.cleanup();
    try PollBot.open(&saved);
    var home: Homeserver = .{ .batches = &.{ "", "", "", joined("s4", events(comptime ballot("$c", "carol", "120000", "p") ++ "," ++ redacting("$r", "$a"))), quiet("s5") } };
    try home.start();
    defer home.deinit();
    const setup = PollBot.setup();
    _ = FakeClock.start(200_000);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var database = Database.init();
        defer database.tmp.cleanup();
        try saved.tmp.dir.copyFile("bot.db", database.tmp.dir, "bot.db", io, .{});
        var seen: Transcript = .{};
        defer seen.deinit();
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        var limited_setup = setup;
        limited_setup.gpa = failing.allocator();
        const result = runBot(&home, &database, &seen, limited_setup);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) {
            try std.testing.expectError(error.Unauthorized, result);
            try std.testing.expectEqualStrings("Lunch? p=1 s=1 ", seen.lines.items);
            break;
        }
        if (result != error.OutOfMemory) continue;
        seen.lines.clearRetainingCapacity();
        try std.testing.expectError(error.Unauthorized, runBot(&home, &database, &seen, setup));
        // Empty if the failure came after the end was recorded.
        if (seen.lines.items.len != 0) try std.testing.expectEqualStrings("Lunch? p=1 s=1 ", seen.lines.items);
        try PollBot.expectNoneLeft(&database);
    }
    try std.testing.expect(fail_index > 0);
}

test "a schedule whose record does not match its key or breaks a limit never runs" {
    // The key is the length of the room ID, the room ID and the ID.
    const update = "UPDATE bot_schedule SET json = CAST(";
    for ([_][]const u8{
        update ++ "replace(CAST(json AS TEXT), '!r:example.org', '!s:example.org') AS BLOB)",
        update ++ "replace(CAST(json AS TEXT), '\"id\":\"r\"', '\"id\":\"x\"') AS BLOB)",
        update ++ "json_set(CAST(json AS TEXT), '$.data', '{') AS BLOB)",
        update ++ "json_set(CAST(json AS TEXT), '$.data', '\"' || hex(zeroblob(8192)) || '\"') AS BLOB)",
        // Also changed in the key: an empty ID, a long one and one that is not UTF-8.
        update ++ "replace(CAST(json AS TEXT), '\"id\":\"r\"', '\"id\":\"\"') AS BLOB), key = CAST(X'0E' || '!r:example.org' AS BLOB)",
        update ++ "replace(CAST(json AS TEXT), '\"id\":\"r\"', '\"id\":\"' || hex(zeroblob(129)) || '\"') AS BLOB), key = CAST(X'0E' || '!r:example.org' || hex(zeroblob(129)) AS BLOB)",
        update ++ "replace(CAST(json AS TEXT), '\"id\":\"r\"', '\"id\":[255]') AS BLOB), key = CAST(X'0E' || '!r:example.org' || X'FF' AS BLOB)",
    }, 0..) |damage, index| {
        errdefer std.debug.print("case {d}\n", .{index});
        var database = Database.init();
        defer database.tmp.cleanup();
        const setup = planner(.{ .at_ms = 110_000 });
        var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))) } };
        try expectAt(100_000, &first, &database, setup, error.Unauthorized, "tea ");
        try database.exec(damage);
        var second: Homeserver = .{ .batches = &.{ "", "", quiet("s3") } };
        try expectAt(120_000, &second, &database, setup, error.Unauthorized, "");
    }
}

fn countOpen(ctx: *bot.Context, _: bot.Message) !void {
    try ctx.userData(Transcript).lines.print(allocator, "{d} {d} ", .{ ctx.bot.schedules.entries.items.len, ctx.bot.polls.items.len });
}

test "a start takes no more schedules and polls than can be open" {
    var database = Database.init();
    defer database.tmp.cleanup();
    try PollBot.open(&database);
    const rows = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ";
    try database.exec(std.fmt.comptimePrint(rows ++ "{d}) INSERT INTO bot_schedule SELECT namespace, CAST('$x' || i AS BLOB), 1 << 60, json FROM bot_schedule, n;", .{bot.max_open_polls}) ++
        std.fmt.comptimePrint(rows ++ "{d}) INSERT INTO bot_schedule SELECT CAST('schedule' AS BLOB), CAST(X'0E' || '!r:example.org' || i AS BLOB), 1 << 60, " ++
            "CAST('{{\"room_id\":\"!r:example.org\",\"id\":\"' || i || '\",\"data\":\"0\",\"every_ms\":null,\"catch_up\":{{\"once\":{{}}}},\"nonce\":1}}' AS BLOB) FROM n;", .{bot.max_schedules + 1}));
    var home: Homeserver = .{ .batches = &.{ "", "", "", joined("s4", events(text("count", .fresh))) } };
    try expectAt(120_000, &home, &database, .{ .io = FakeClock.start(0), .handlers = .{ .message = countOpen } }, error.Unauthorized, std.fmt.comptimePrint("{d} {d} ", .{ bot.max_schedules, bot.max_open_polls }));
    // The rest waits for another start.
    var db = try database.open();
    defer db.close();
    var kept = try db.botTimers(allocator, .schedule);
    defer kept.deinit();
    try std.testing.expectEqual(bot.max_schedules + 1, kept.items.len);
}

test "a scheduled handler that runs out of memory reading its value runs again after the restart" {
    const Hungry = struct {
        /// Fails the next allocation of the bot, once.
        var failing: std.testing.FailingAllocator = undefined;
        var fail: bool = undefined;

        fn plan(ctx: *bot.Context, _: bot.Message) !void {
            const values: [4096]u16 = @splat(7);
            try ctx.schedule(ctx.room_id, "r", @as([]const u16, &values), .{ .at_ms = 110_000 });
        }
        fn run(ctx: *bot.Context, due: bot.Scheduled) !void {
            if (fail) failing.fail_index = failing.alloc_index;
            defer failing.fail_index = std.math.maxInt(usize);
            const values = due.data([]const u16) catch |err| {
                try ctx.userData(Transcript).lines.print(allocator, "{t} ", .{err});
                return err;
            };
            try ctx.userData(Transcript).lines.print(allocator, "{d}@{d} ", .{ values.len, due.due_ms });
        }
    };
    var database = Database.init();
    defer database.tmp.cleanup();
    var setup: Setup = .{ .io = FakeClock.start(0), .handlers = .{ .message = Hungry.plan, .scheduled = Hungry.run } };
    var first: Homeserver = .{ .batches = &.{ start, joined("s2", events(text("tea", .fresh))) } };
    try expectAt(100_000, &first, &database, setup, error.Unauthorized, "");
    // A resize must not hide the failure.
    Hungry.failing = .init(allocator, .{ .resize_fail_index = 0 });
    Hungry.fail = true;
    setup.gpa = Hungry.failing.allocator();
    var second: Homeserver = .{ .batches = &.{ "", "", quiet("s3") } };
    try expectAt(120_000, &second, &database, setup, error.OutOfMemory, "OutOfMemory ");
    try std.testing.expect(Hungry.failing.has_induced_failure);
    Hungry.fail = false;
    setup.gpa = allocator;
    var third: Homeserver = .{ .batches = &.{ "", "", "", quiet("s4"), quiet("s5") } };
    try expectAt(130_000, &third, &database, setup, error.Unauthorized, "4096@110000 ");
}

test "recovery decodes an old event once, however many polls are open" {
    var saved = Database.init();
    defer saved.tmp.cleanup();
    try PollBot.open(&saved);
    try saved.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200) INSERT INTO bot_schedule SELECT namespace, CAST('$x' || i AS BLOB), due_at, json FROM bot_schedule, n");
    const padding: [20_000]u8 = @splat('x');
    const large = "{\"type\":\"other\",\"event_id\":\"$large\",\"sender\":\"@alice:example.org\",\"origin_server_ts\":1000,\"content\":{\"a\":\"\\n" ++ @as([]const u8, &padding) ++ "\"}}";
    var used: [2]usize = undefined;
    inline for (.{ comptime text("old", .old), large }, &used) |event, *bytes| {
        var database = Database.init();
        defer database.tmp.cleanup();
        try saved.tmp.dir.copyFile("bot.db", database.tmp.dir, "bot.db", io, .{});
        var counting = std.testing.FailingAllocator.init(allocator, .{});
        var setup = PollBot.setup();
        setup.gpa = counting.allocator();
        var home: Homeserver = .{ .batches = &.{ "", "", "", joined("s4", limited("p1", "")) }, .pages = &.{page("p1", null, event)} };
        try expectAt(120_000, &home, &database, setup, error.Unauthorized, "");
        bytes.* = counting.allocated_bytes;
    }
    // One copy for each poll takes 4 MB.
    try std.testing.expect(used[1] - used[0] < 1_000_000);
}

test "a crash can make within_ms run for a later time, which has its own transaction ID" {
    var database = Database.init();
    defer database.tmp.cleanup();
    const setup = planner(.{ .at_ms = 110_000, .every_ms = 10_000, .catch_up = .{ .within_ms = 5_000 } });
    var ids: std.ArrayList(u8) = .empty;
    defer ids.deinit(allocator);
    try collectSends(100_000, &.{ start, joined("s2", events(text("tea", .fresh))) }, &database, setup, error.Unauthorized, "tea ", &ids);
    try database.exec("CREATE TRIGGER fail BEFORE UPDATE ON bot_schedule BEGIN SELECT RAISE(ABORT, 'test'); END");
    try collectSends(110_000, &.{ "", "", quiet("s3") }, &database, setup, error.StorageFailed, "r@110000=tea ", &ids);
    try database.exec("DROP TRIGGER fail");
    try collectSends(141_000, &.{ "", "", "", quiet("s4") }, &database, setup, error.Unauthorized, "r@140000=tea ", &ids);
    var lines = std.mem.tokenizeScalar(u8, ids.items, '\n');
    try std.testing.expect(!std.mem.eql(u8, lines.next().?, lines.next().?));
}
