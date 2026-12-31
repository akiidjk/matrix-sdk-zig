const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;
const batches = @import("support/sync_batches.zig");
const oom = @import("support/oom.zig");
const relations = @import("support/relation_events.zig");
const space_rooms = @import("support/space_rooms.zig");

const io = std.testing.io;
const allocator = std.testing.allocator;
const alice: Store.Account = .{ .user_id = "@alice:example.org", .device_id = "SYNTHDEV" };

const Database = struct {
    tmp: std.testing.TmpDir,
    buf: [128]u8 = undefined,
    len: usize = 0,

    fn init() !Database {
        var self: Database = .{ .tmp = std.testing.tmpDir(.{}) };
        self.len = (try std.fmt.bufPrint(&self.buf, ".zig-cache/tmp/{s}/sync.db", .{self.tmp.sub_path})).len;
        return self;
    }

    fn deinit(self: *Database) void {
        self.tmp.cleanup();
    }

    fn path(self: *const Database) []const u8 {
        return self.buf[0..self.len];
    }

    fn open(self: *const Database) !Store {
        return Store.open(io, allocator, self.path(), alice);
    }

    /// Applies `bodies` in order and saves each one.
    fn fill(self: *const Database, bodies: []const []const u8) !void {
        var db = try self.open();
        defer db.close();
        var store = try db.load(allocator);
        defer store.deinit();
        for (bodies) |body| {
            var applied = try batches.apply(&store, store.next_batch, body);
            defer applied.deinit();
            try db.save(allocator, applied.changes);
        }
    }
};

test "reopening after every batch restores the same state" {
    var database = try Database.init();
    defer database.deinit();
    var expected = matrix.SyncStore.init(allocator);
    defer expected.deinit();
    for (batches.history) |body| {
        try database.fill(&.{body});
        try batches.step(&expected, expected.next_batch, body);
        var db = try database.open();
        defer db.close();
        var loaded = try db.load(allocator);
        defer loaded.deinit();
        try batches.expectSameStore(&expected, &loaded);
    }
}

test "redacted state stays redacted after reopening" {
    var database = try Database.init();
    defer database.deinit();
    var expected = matrix.SyncStore.init(allocator);
    defer expected.deinit();
    // `fill` reopens the database, so the first redaction meets restored state.
    for (comptime [_][]const u8{
        batches.space,
        batches.joined("s2", "{\"state_after\":{\"events\":[]},\"timeline\":{\"events\":[" ++ batches.redaction("$x", "$c1") ++ "]}}"),
        batches.joined("s3", "{\"timeline\":{\"events\":[" ++ batches.name("$n1", "secret") ++ "," ++ batches.redaction("$y", "$n1") ++ "]}}"),
    }) |body| {
        try database.fill(&.{body});
        try batches.step(&expected, expected.next_batch, body);
    }
    var db = try database.open();
    defer db.close();
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try batches.expectSameStore(&expected, &loaded);
    const room = loaded.room("!r").?;
    for ([_]?matrix.sync.RawEvent{ room.stateEvent("m.space.child", "!child:x"), room.stateEvent("m.room.name", "") }) |raw| {
        var event = try raw.?.decode(allocator);
        defer event.deinit();
        try std.testing.expectEqual(0, event.value.raw.object.get("content").?.object.count());
    }
}

test "a new database is empty and private to its owner" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    try std.testing.expect(store.next_batch == null);
    try std.testing.expectEqual(0, store.rooms.count());

    if (@hasDecl(std.Io.File.Permissions, "toMode")) {
        for ([_][]const u8{ "sync.db", "sync.db-wal", "sync.db-shm" }) |name| {
            const stat = try database.tmp.dir.statFile(io, name, .{});
            try std.testing.expectEqual(0o600, stat.permissions.toMode() & 0o777);
        }
    }
}

test "opening an existing database makes it private and refuses symlinks" {
    if (!@hasDecl(std.Io.File.Permissions, "toMode")) return error.SkipZigTest;
    var database = try Database.init();
    defer database.deinit();
    const dir = database.tmp.dir;
    try database.fill(batches.history[0..1]);
    // As after a copy or a restored backup. An open connection keeps the journals.
    var first = try database.open();
    defer first.close();
    const names = [_][]const u8{ "sync.db", "sync.db-wal", "sync.db-shm" };
    for (names) |name| try dir.setFilePermissions(io, name, .fromMode(0o644), .{});
    var second = try database.open();
    second.close();
    for (names) |name| {
        const stat = try dir.statFile(io, name, .{});
        try std.testing.expectEqual(0o600, stat.permissions.toMode() & 0o777);
    }

    var other = try Database.init();
    defer other.deinit();
    try other.tmp.dir.writeFile(io, .{ .sub_path = "target", .data = "" });
    for ([_][]const u8{ "target", "missing" }) |target| {
        try other.tmp.dir.symLink(io, target, "sync.db", .{});
        try std.testing.expectError(error.CannotOpen, other.open());
        try other.tmp.dir.deleteFile(io, "sync.db");
    }
    try std.testing.expectEqual(0, (try other.tmp.dir.statFile(io, "target", .{})).size);
    try std.testing.expectError(error.FileNotFound, other.tmp.dir.statFile(io, "missing", .{}));
    try other.tmp.dir.symLink(io, "target", "sync.db-wal", .{});
    try std.testing.expectError(error.CannotOpen, other.open());
}

test "unusual bytes and extreme counts survive" {
    var database = try Database.init();
    defer database.deinit();
    const body = batches.joined("s1", "{\"unread_notifications\":{\"highlight_count\":18446744073709551615},\"state\":{\"events\":[" ++
        "{\"type\":\"a\\u0000b\",\"state_key\":\"\\u0000\",\"content\":{}},{\"type\":\"a\",\"state_key\":\"\\u0000b\\u0000\",\"content\":{}}]}}");
    try database.fill(&.{body});
    var expected = matrix.SyncStore.init(allocator);
    defer expected.deinit();
    try batches.step(&expected, null, body);
    var db = try database.open();
    defer db.close();
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try std.testing.expectEqual(2, loaded.room("!r").?.state.count());
    try batches.expectSameStore(&expected, &loaded);
}

test "save refuses changes that do not follow the checkpoint" {
    var database = try Database.init();
    defer database.deinit();
    var first = try database.open();
    defer first.close();
    var second = try database.open();
    defer second.close();
    var store = matrix.SyncStore.init(allocator);
    defer store.deinit();
    var one = try batches.apply(&store, null, batches.history[0]);
    defer one.deinit();
    var two = try batches.apply(&store, "s1", batches.history[1]);
    defer two.deinit();

    try std.testing.expectError(error.StaleChanges, first.save(allocator, two.changes));
    try first.save(allocator, one.changes);
    try std.testing.expectError(error.StaleChanges, second.save(allocator, one.changes));
    try second.save(allocator, two.changes);
    try std.testing.expectError(error.StaleChanges, first.save(allocator, two.changes));
    var loaded = try first.load(allocator);
    defer loaded.deinit();
    try batches.expectSameStore(&store, &loaded);
}

test "a failed save keeps the old checkpoint and can be repeated" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(batches.history[0..1]);
    var db = try database.open();
    defer db.close();
    var before = try db.load(allocator);
    defer before.deinit();
    var store = try db.load(allocator);
    defer store.deinit();

    const body = try std.mem.concat(allocator, u8, &.{
        "{\"next_batch\":\"s2\",\"to_device\":{\"events\":[{\"type\":\"x\"}]},\"rooms\":{\"join\":{\"!r\":{\"state\":{\"events\":[{\"type\":\"big\",\"state_key\":\"\",\"content\":\"",
        &@as([400_000]u8, @splat('a')),
        "\"}]}}}}}",
    });
    defer allocator.free(body);
    var applied = try batches.apply(&store, "s1", body);
    defer applied.deinit();

    try db.connection.exec("PRAGMA max_page_count = 60");
    try std.testing.expectError(error.DiskFull, db.save(allocator, applied.changes));
    {
        var loaded = try db.load(allocator);
        defer loaded.deinit();
        try batches.expectSameStore(&before, &loaded);
        var pending = try db.toDevice(allocator);
        defer pending.deinit();
        try std.testing.expectEqual(0, pending.items.len);
    }
    try db.connection.exec("PRAGMA max_page_count = 100000");
    try db.save(allocator, applied.changes);
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try batches.expectSameStore(&store, &loaded);
}

test "timeline pages keep server order, gaps and unique events" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{
        batches.initial,
        comptime batches.joined("s2", "{\"timeline\":{\"limited\":true,\"prev_batch\":\"p1\",\"events\":[" ++ batches.message("$m2") ++ "," ++ batches.message("$m3") ++ "]}}"),
        comptime batches.joined("s3", "{\"timeline\":{\"limited\":true,\"events\":[]}}"),
    });
    var db = try database.open();
    defer db.close();

    var newest = try db.timeline(allocator, "!r", null, 2);
    defer newest.deinit();
    try std.testing.expectEqual(2, newest.items.len);
    try std.testing.expectEqualStrings("$m3", newest.items[0].event_id);
    try std.testing.expectEqualStrings(batches.message("$m2"), newest.items[1].event.bytes);
    var older = try db.timeline(allocator, "!r", newest.items[1].position, 10);
    defer older.deinit();
    try std.testing.expectEqual(1, older.items.len);
    try std.testing.expectEqualStrings("$m1", older.items[0].event_id);

    var gaps = try db.gaps(allocator, "!r");
    defer gaps.deinit();
    try std.testing.expectEqual(2, gaps.items.len);
    try std.testing.expectEqualStrings("s1", gaps.items[0].from);
    try std.testing.expectEqualStrings("p1", gaps.items[0].to.?);
    try std.testing.expect(older.items[0].position < gaps.items[0].position);
    try std.testing.expect(gaps.items[0].position <= newest.items[1].position);
    try std.testing.expect(gaps.items[1].position > newest.items[0].position);
    try std.testing.expect(gaps.items[1].to == null);

    var unknown = try db.timeline(allocator, "!other", null, 10);
    defer unknown.deinit();
    try std.testing.expectEqual(0, unknown.items.len);
}

test "a settled invite lasts until another sender or a saved membership change" {
    const invited = "{\"next_batch\":\"s2\",\"rooms\":{\"invite\":{\"!i\":{}}}}";
    const left = "{\"next_batch\":\"s3\",\"rooms\":{\"leave\":{\"!i\":{}}}}";
    const quoted = try matrix.UserId.parseHistorical("@\"\\\n:example.org");
    const bob = try matrix.UserId.parse("@bob:example.org");
    var database = try Database.init();
    defer database.deinit();
    {
        var db = try database.open();
        defer db.close();
        try std.testing.expect(!try db.isInviteSettled("!i", quoted));
        try db.settleInvite("!i", quoted);
        try db.settleInvite("!other", bob);
    }
    try database.fill(&.{ "{\"next_batch\":\"s1\"}", invited });
    var db = try database.open();
    defer db.close();
    try std.testing.expect(try db.isInviteSettled("!i", quoted));
    try std.testing.expect(!try db.isInviteSettled("!i", bob));
    try db.settleInvite("!i", bob);
    try std.testing.expect(!try db.isInviteSettled("!i", quoted));

    // The change is forgotten together with the batch that a failed save drops.
    try db.connection.exec("CREATE TRIGGER fail BEFORE UPDATE OF next_batch ON account BEGIN SELECT RAISE(ABORT, 'test'); END");
    try std.testing.expectError(error.ConstraintFailed, database.fill(&.{left}));
    try std.testing.expect(try db.isInviteSettled("!i", bob));
    try db.connection.exec("DROP TRIGGER fail");
    try database.fill(&.{left});
    try std.testing.expect(!try db.isInviteSettled("!i", bob));
    try std.testing.expect(try db.isInviteSettled("!other", bob));
}

test "bot values are kept apart from each other and from settled invites" {
    const bob = try matrix.UserId.parse("@bob:example.org");
    var database = try Database.init();
    defer database.deinit();
    // The second names the namespace of `settleInvite`, the third looks like how the file names the first.
    const namespaces = [_][]const u8{ "", "invite", "app:", "app:invite", "a\x00", "\xff" };
    {
        var db = try database.open();
        defer db.close();
        try db.settleInvite("!i", bob);
        for (namespaces) |namespace| {
            try std.testing.expectEqual(null, try db.getBotValue(allocator, namespace, "!i"));
            try db.putBotValue(allocator, namespace, "!i", "old");
            try db.putBotValue(allocator, namespace, "!i", namespace);
        }
        try std.testing.expect(try db.isInviteSettled("!i", bob));
        try db.deleteBotValue(allocator, "", "!i");
        try db.deleteBotValue(allocator, "missing", "!i");
    }
    // Ends the decision about the invite, but no value.
    try database.fill(&.{ "{\"next_batch\":\"s1\"}", "{\"next_batch\":\"s2\",\"rooms\":{\"leave\":{\"!i\":{}}}}" });
    var db = try database.open();
    defer db.close();
    try std.testing.expect(!try db.isInviteSettled("!i", bob));
    try std.testing.expectEqual(null, try db.getBotValue(allocator, "", "!i"));
    for (namespaces[1..]) |namespace| {
        const value = (try db.getBotValue(allocator, namespace, "!i")).?;
        defer allocator.free(value);
        try std.testing.expectEqualStrings(namespace, value);
    }
}

test "timers and votes of bots are apart by kind and poll, and from values of applications" {
    var database = try Database.init();
    defer database.deinit();
    const namespaces = [_][]const u8{ "poll", "schedule", "vote:$p" };
    {
        var db = try database.open();
        defer db.close();
        for (namespaces) |namespace| try db.putBotValue(allocator, namespace, "@b:x", "value");
        try db.putBotTimer(.schedule, .{ .key = "$p", .due_ms = 3, .json = "s" });
        try db.putBotTimer(.poll, .{ .key = "$p", .due_ms = 1, .json = "old" });
        try db.putBotTimer(.poll, .{ .key = "$p", .due_ms = 9, .json = "p" });
        try db.putBotTimer(.poll, .{ .key = "$q", .due_ms = -1, .json = "q" });
        for ([_][]const u8{ "$p", "$q" }) |poll| try db.putBotVotes(allocator, poll, .{ .user_id = "@b:x", .json = poll });
        try db.deleteBotTimer(allocator, .poll, "missing");
    }
    var db = try database.open();
    defer db.close();
    var polls = try db.botTimers(allocator, .poll);
    defer polls.deinit();
    try std.testing.expectEqualDeep(@as([]const Store.BotTimer, &.{ .{ .key = "$q", .due_ms = -1, .json = "q" }, .{ .key = "$p", .due_ms = 9, .json = "p" } }), polls.items);

    // A schedule with the same key leaves the votes of the poll alone.
    try db.deleteBotTimer(allocator, .schedule, "$p");
    var kept = try db.botVotes(allocator, "$p");
    defer kept.deinit();
    try std.testing.expectEqualDeep(@as([]const Store.BotVotes, &.{.{ .user_id = "@b:x", .json = "$p" }}), kept.items);
    try db.deleteBotTimer(allocator, .poll, "$p");
    var gone = try db.botVotes(allocator, "$p");
    defer gone.deinit();
    try std.testing.expectEqual(0, gone.items.len);
    var other = try db.botVotes(allocator, "$q");
    defer other.deinit();
    try std.testing.expectEqual(1, other.items.len);
    for (namespaces) |namespace| {
        const value = (try db.getBotValue(allocator, namespace, "@b:x")).?;
        defer allocator.free(value);
        try std.testing.expectEqualStrings("value", value);
    }
}

test "bot items come once, in server order, and only the current one can be finished" {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{batches.initial});
    var db = try database.open();
    defer db.close();
    try std.testing.expectEqual(null, try db.nextBotItem(arena));
    try std.testing.expectError(error.StaleItem, db.finishBotItem(.{ .invite = .{ .room = .{ .key = 1, .id = "!r" }, .event = .{ .bytes = "{}" } } }));
    try db.startBot();
    // Everything before the start is history.
    try std.testing.expectEqual(null, try db.nextBotItem(arena));

    try database.fill(&.{comptime batches.joined("s2", "{\"timeline\":{\"limited\":true,\"prev_batch\":\"p1\",\"events\":[" ++ batches.message("$m2") ++ "," ++ batches.message("$m3") ++ "]}}")});
    try db.startBot(); // Changes nothing.
    const gap = (try db.nextBotItem(arena)).?;
    try std.testing.expectEqualStrings("!r", gap.gap.room.id);
    var newest = try db.timeline(allocator, "!r", null, 2);
    defer newest.deinit();
    // Neither the gap nor an event can be passed over.
    const second: Store.BotItem = .{ .event = .{ .room = gap.gap.room, .position = newest.items[1].position, .event = newest.items[1].event, .partial = false } };
    try std.testing.expectError(error.StaleItem, db.finishBotItem(second));
    const filled = try db.fillGap(allocator, "!r", gap.gap.gap, .{ .start = "p1", .end = "p0", .chunk = &.{.{ .bytes = batches.message("$g") }} });
    try std.testing.expect(!filled.closed);
    // The rest of the gap is another item now.
    try std.testing.expectError(error.StaleItem, db.finishBotItem(gap));
    const rest = (try db.nextBotItem(arena)).?;
    try std.testing.expectEqualStrings("p0", rest.gap.gap.to.?);
    try db.finishBotItem(rest);
    try std.testing.expectError(error.StaleItem, db.finishBotItem(rest));

    const first = (try db.nextBotItem(arena)).?;
    try std.testing.expectEqualStrings(batches.message("$g"), first.event.event.bytes);
    try std.testing.expectError(error.StaleItem, db.markBotPartial(second));
    try std.testing.expectError(error.StaleItem, db.finishBotItem(second));
    try db.markBotPartial(first);
    try std.testing.expect((try db.nextBotItem(arena)).?.event.partial);
    try db.finishBotItem(first);
    // An older item cannot move the bot back.
    try std.testing.expectError(error.StaleItem, db.finishBotItem(first));
    for ([_][]const u8{ "$m2", "$m3" }) |id| {
        const item = (try db.nextBotItem(arena)).?;
        try std.testing.expect(!item.event.partial);
        try std.testing.expect(std.mem.find(u8, item.event.event.bytes, id) != null);
        try db.finishBotItem(item);
    }
    try std.testing.expectEqual(null, try db.nextBotItem(arena));
    // A gap that was given up is still there for others.
    var gaps = try db.gaps(allocator, "!r");
    defer gaps.deinit();
    try std.testing.expectEqual(1, gaps.items.len);
}

test "an event repeated after leaving the in-memory window stays known after reopening" {
    var database = try Database.init();
    defer database.deinit();
    var live = matrix.SyncStore.init(allocator);
    defer live.deinit();
    {
        var db = try database.open();
        defer db.close();
        // One event more than the window pushes $0 out, so the live store accepts it again.
        for (0..matrix.SyncStore.recent_event_count + 2) |i| {
            var buf: [256]u8 = undefined;
            const body = try std.fmt.bufPrint(
                &buf,
                "{{\"next_batch\":\"s{d}\",\"rooms\":{{\"join\":{{\"!r\":{{\"timeline\":{{\"events\":[{{\"type\":\"x\",\"event_id\":\"${d}\",\"content\":{{}}}}]}}}}}}}}}}",
                .{ i, i % (matrix.SyncStore.recent_event_count + 1) },
            );
            var applied = try batches.apply(&live, live.next_batch, body);
            defer applied.deinit();
            try std.testing.expectEqual(1, applied.changes.rooms[0].timeline.len);
            try db.save(allocator, applied.changes);
        }
        var events = try db.timeline(allocator, "!r", null, 1000);
        defer events.deinit();
        try std.testing.expectEqual(matrix.SyncStore.recent_event_count + 1, events.items.len);
        // History keeps the first copy in its place.
        try std.testing.expectEqualStrings("$0", events.items[events.items.len - 1].event_id);
    }
    var db = try database.open();
    defer db.close();
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try batches.expectSameStore(&live, &loaded);
}

test "stores can open a new database at the same time" {
    for (0..50) |_| {
        var database = try Database.init();
        defer database.deinit();
        var results: [4]?anyerror = @splat(null);
        var threads: [results.len]std.Thread = undefined;
        for (&threads, &results) |*thread, *result| thread.* = try std.Thread.spawn(.{}, struct {
            fn run(db_path: []const u8, failure: *?anyerror) void {
                var db = Store.open(io, std.heap.page_allocator, db_path, alice) catch |err| {
                    failure.* = err;
                    return;
                };
                db.close();
            }
        }.run, .{ database.path(), result });
        for (threads) |thread| thread.join();
        for (results) |result| try std.testing.expectEqual(null, result);
    }
}

test "a store opens and reads the last commit while another one is writing" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(batches.history[0..1]);
    var writer = try database.open();
    defer writer.close();
    var before = try writer.load(allocator);
    defer before.deinit();
    try writer.connection.exec("BEGIN IMMEDIATE; UPDATE account SET next_batch = CAST('later' AS BLOB)");

    // The writer never lets go here, so waiting for it would fail.
    {
        var reader = try database.open();
        defer reader.close();
        var seen = try reader.load(allocator);
        defer seen.deinit();
        try batches.expectSameStore(&before, &seen);
    }
    try std.testing.expectError(error.WrongAccount, Store.open(io, allocator, database.path(), .{ .user_id = alice.user_id, .device_id = "OTHER" }));

    try writer.connection.exec("COMMIT");
    var reader = try database.open();
    defer reader.close();
    var after = try reader.load(allocator);
    defer after.deinit();
    try std.testing.expectEqualStrings("later", after.next_batch.?);
}

test "open refuses a database that it cannot write" {
    // Windows has no such mode, and root ignores it.
    if (!@hasDecl(std.Io.File.Permissions, "fromMode")) return error.SkipZigTest;
    var database = try Database.init();
    defer database.deinit();
    try database.fill(batches.history[0..1]);
    try database.tmp.dir.setFilePermissions(io, "sync.db", .fromMode(0o400), .{});
    if (database.tmp.dir.openFile(io, "sync.db", .{ .mode = .read_write })) |file| {
        file.close(io);
        return error.SkipZigTest;
    } else |_| {}
    try std.testing.expectError(error.ReadOnly, database.open());
}

test "to-device messages stay until they are deleted" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{
        "{\"next_batch\":\"s1\",\"to_device\":{\"events\":[{\"n\":1},{\"n\":2}]}}",
        "{\"next_batch\":\"s2\",\"to_device\":{\"events\":[{\"n\":3}]}}",
    });
    var db = try database.open();
    defer db.close();
    var all = try db.toDevice(allocator);
    defer all.deinit();
    try std.testing.expectEqual(3, all.items.len);
    try std.testing.expectEqualStrings("{\"n\":1}", all.items[0].event.bytes);
    try db.deleteToDevice(all.items[1].id);
    var rest = try db.toDevice(allocator);
    defer rest.deinit();
    try std.testing.expectEqual(1, rest.items.len);
    try std.testing.expectEqualStrings("{\"n\":3}", rest.items[0].event.bytes);
}

test "open refuses files it must not touch" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(batches.history[0..1]);
    const path = database.path();
    try std.testing.expectError(error.WrongAccount, Store.open(io, allocator, path, .{ .user_id = alice.user_id, .device_id = "OTHER" }));
    try std.testing.expectError(error.WrongAccount, Store.open(io, allocator, path, .{ .user_id = "@bob:example.org", .device_id = alice.device_id }));

    {
        var db = try database.open();
        defer db.close();
        try db.connection.exec("PRAGMA user_version = 99");
    }
    try std.testing.expectError(error.NewerVersion, database.open());
    for ([_][]const u8{ "", ":memory:", "a\x00b", ".zig-cache/missing-directory/sync.db" }) |bad|
        try std.testing.expectError(error.CannotOpen, Store.open(io, allocator, bad, alice));

    var other = try Database.init();
    defer other.deinit();
    try other.tmp.dir.writeFile(io, .{ .sub_path = "sync.db", .data = &@as([4096]u8, @splat('x')) });
    try std.testing.expectError(error.Corrupt, other.open());

    var foreign = try Database.init();
    defer foreign.deinit();
    {
        var db = try foreign.open();
        defer db.close();
        try db.connection.exec("PRAGMA application_id = 1");
    }
    try std.testing.expectError(error.UnknownDatabase, foreign.open());
}

test "load cleans up after every allocation failure" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&batches.history);
    var db = try database.open();
    defer db.close();
    for (messages) |message| _ = try db.enqueueOutbox(message);
    try db.markOutboxSent("t1", "$event");
    const loadAll = struct {
        fn run(failing: std.mem.Allocator, target: *Store) !void {
            var store = try target.load(failing);
            store.deinit();
            var events = try target.timeline(failing, "!r", null, 10);
            events.deinit();
            var queue = try target.loadOutbox(failing);
            queue.deinit();
            var entries = try target.outbox(failing);
            entries.deinit();
        }
    }.run;
    // Manual sweep: `checkAllAllocationFailures` trips NondeterministicMemoryUsage on Zig 0.17.0
    // when JSON parsing uses arenas.
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = loadAll(failing.allocator(), &db);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        try std.testing.expectEqual(failing.allocations, failing.deallocations);
        if (result) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            break;
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
        try std.testing.expect(failing.has_induced_failure);
    }
    try std.testing.expect(fail_index > 0);
}

const messages = [_]matrix.send.TextMessage{
    .{ .room_id = "!a:example.org", .transaction_id = "t1", .msgtype = .text, .body = "héllo \u{1F600}", .formatted_body = "<b>héllo</b>", .mentions = .{ .user_ids = &.{ "@a\"b:example.org", "@c:example.org" }, .room = true } },
    .{ .room_id = "!b:example.org", .transaction_id = "\u{e9}/ ?", .msgtype = .notice, .body = "nul \x00, \r\n and \u{feff}" },
    .{ .room_id = "!a:example.org", .transaction_id = "t3", .msgtype = .emote, .body = "" },
    .{ .room_id = "!a:example.org", .transaction_id = "t4", .body = "'; DROP TABLE outbox; --", .mentions = .{} },
};

fn messageEntry(index: usize, status: matrix.Outbox.Status, event_id: ?[]const u8) matrix.Outbox.Entry {
    const message = messages[index];
    return .{
        .position = @intCast(index + 1),
        .room_id = message.room_id,
        .transaction_id = message.transaction_id,
        .msgtype = message.msgtype,
        .body = message.body,
        .formatted_body = message.formatted_body,
        .mentions = message.mentions,
        .status = status,
        .event_id = event_id,
    };
}

/// Frees `actual`.
fn expectEntries(expected: []const matrix.Outbox.Entry, actual: Store.List(matrix.Outbox.Entry)) !void {
    var list = actual;
    defer list.deinit();
    try std.testing.expectEqualDeep(expected, list.items);
}

test "outbox entries survive reopening in insertion order" {
    var database = try Database.init();
    defer database.deinit();
    {
        var db = try database.open();
        defer db.close();
        for (messages, 1..) |message, position| try std.testing.expectEqual(@as(i64, @intCast(position)), try db.enqueueOutbox(message));
        try db.markOutboxSent("t1", "$event");
        try db.markOutboxFailed("t3");
    }
    var db = try database.open();
    defer db.close();
    const expected = [_]matrix.Outbox.Entry{
        messageEntry(0, .sent, "$event"),
        messageEntry(1, .pending, null),
        messageEntry(2, .failed, null),
        messageEntry(3, .pending, null),
    };
    try expectEntries(&expected, try db.outbox(allocator));
    try expectEntries(&.{ expected[1], expected[3] }, try db.pendingOutbox(allocator));
    try expectEntries(&.{ expected[0], expected[2], expected[3] }, try db.roomOutbox(allocator, "!a:example.org"));
    try expectEntries(&.{}, try db.roomOutbox(allocator, "!other:example.org"));

    var loaded = try db.loadOutbox(allocator);
    defer loaded.deinit();
    const entries = try loaded.list(allocator);
    defer allocator.free(entries);
    try std.testing.expectEqualDeep(@as([]const matrix.Outbox.Entry, &expected), entries);
}

test "enqueueOutbox rejects duplicate transaction IDs and invalid messages" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    _ = try db.enqueueOutbox(messages[0]);
    try db.markOutboxSent("t1", "$event");

    var other = messages[1];
    other.transaction_id = "t1";
    try std.testing.expectError(error.DuplicateTransactionId, db.enqueueOutbox(messages[0]));
    try std.testing.expectError(error.DuplicateTransactionId, db.enqueueOutbox(other));
    for ([_]matrix.send.TextMessage{
        .{ .room_id = "#a:example.org", .transaction_id = "x", .body = "" },
        .{ .room_id = "!a:example.org", .transaction_id = "", .body = "" },
        .{ .room_id = "!a:example.org", .transaction_id = "..", .body = "" },
        .{ .room_id = "!a:example.org", .transaction_id = "x", .body = "\xff" },
    }) |invalid| try std.testing.expectError(error.InvalidMessage, db.enqueueOutbox(invalid));
    try expectEntries(&.{messageEntry(0, .sent, "$event")}, try db.outbox(allocator));

    // A rejected message does not use up a position.
    try std.testing.expectEqual(2, try db.enqueueOutbox(messages[1]));
}

test "outbox entries leave pending only once" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    for (messages[0..3]) |message| _ = try db.enqueueOutbox(message);
    try db.markOutboxSent("t1", "$event");
    try db.markOutboxFailed("t3");

    for ([_][]const u8{ "t1", "t3" }) |settled| {
        try std.testing.expectError(error.InvalidTransition, db.markOutboxSent(settled, "$other"));
        try std.testing.expectError(error.InvalidTransition, db.markOutboxFailed(settled));
    }
    try std.testing.expectError(error.UnknownTransactionId, db.markOutboxSent("missing", "$event"));
    try std.testing.expectError(error.UnknownTransactionId, db.markOutboxFailed("missing"));
    for ([_][]const u8{ "", "event", "$a\x00b" }) |invalid|
        try std.testing.expectError(error.InvalidEventId, db.markOutboxSent(messages[1].transaction_id, invalid));
    try expectEntries(&.{
        messageEntry(0, .sent, "$event"),
        messageEntry(1, .pending, null),
        messageEntry(2, .failed, null),
    }, try db.outbox(allocator));
}

test "deleted outbox positions are never reused" {
    var database = try Database.init();
    defer database.deinit();
    {
        var db = try database.open();
        defer db.close();
        for (messages[0..2]) |message| _ = try db.enqueueOutbox(message);
        try std.testing.expect(try db.deleteOutbox(messages[1].transaction_id));
        try std.testing.expect(!try db.deleteOutbox(messages[1].transaction_id));
        try std.testing.expect(try db.deleteOutbox(messages[0].transaction_id));
        try expectEntries(&.{}, try db.outbox(allocator));
    }
    var db = try database.open();
    defer db.close();
    // The in-memory outbox continues at the same position as the database.
    var loaded = try db.loadOutbox(allocator);
    defer loaded.deinit();
    try std.testing.expectEqual(0, loaded.count());
    try std.testing.expectEqual(3, try loaded.enqueue(messages[1]));
    try std.testing.expectEqual(3, try db.enqueueOutbox(messages[1]));
}

test "another account cannot read the outbox" {
    var database = try Database.init();
    defer database.deinit();
    {
        var db = try database.open();
        defer db.close();
        _ = try db.enqueueOutbox(messages[0]);
    }
    for ([_]Store.Account{
        .{ .user_id = alice.user_id, .device_id = "OTHER" },
        .{ .user_id = "@bob:example.org", .device_id = alice.device_id },
    }) |other| try std.testing.expectError(error.WrongAccount, Store.open(io, allocator, database.path(), other));
    var db = try database.open();
    defer db.close();
    try expectEntries(&.{messageEntry(0, .pending, null)}, try db.outbox(allocator));
}

test "corrupt outbox rows are rejected" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    _ = try db.enqueueOutbox(messages[0]);
    try db.markOutboxSent("t1", "$event");

    const bad_checks = [_][]const u8{ "status = 3", "status = 0", "msgtype = 3", "event_id = NULL" };
    inline for (bad_checks) |change|
        try std.testing.expectError(error.ConstraintFailed, db.connection.exec("UPDATE outbox SET " ++ change));

    try db.connection.exec("PRAGMA ignore_check_constraints = ON");
    inline for (bad_checks ++ .{ "event_id = x'00'", "room_id = x'ff'", "transaction_id = x''", "body = x'ff'", "formatted_body = x'ff'", "id = 0" }) |change| {
        try db.connection.exec("UPDATE outbox SET " ++ change);
        try std.testing.expectError(error.Corrupt, db.loadOutbox(allocator));
        try std.testing.expectError(error.Corrupt, db.outbox(allocator));
        try db.connection.exec(
            \\UPDATE outbox SET id = 1, room_id = CAST('!a:example.org' AS BLOB), transaction_id = CAST('t1' AS BLOB),
            \\  msgtype = 0, body = x'', formatted_body = NULL, status = 1, event_id = CAST('$event' AS BLOB)
        );
        var repaired = try db.loadOutbox(allocator);
        repaired.deinit();
    }
}

test "the checkpoint, timeline and outbox reconciliation commit together" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    for (messages) |message| _ = try db.enqueueOutbox(message);
    try db.markOutboxSent("t3", "$sent");
    try db.markOutboxFailed("t4");
    const sent_elsewhere: matrix.send.TextMessage = .{ .room_id = "!a:example.org", .transaction_id = "t5", .body = "synthetic" };
    _ = try db.enqueueOutbox(sent_elsewhere);
    try db.markOutboxSent("t5", "$keep");
    const retained: matrix.Outbox.Entry = .{
        .position = 5,
        .room_id = sent_elsewhere.room_id,
        .transaction_id = sent_elsewhere.transaction_id,
        .msgtype = sent_elsewhere.msgtype,
        .body = sent_elsewhere.body,
        .status = .sent,
        .event_id = "$keep",
    };

    var store = matrix.SyncStore.init(allocator);
    defer store.deinit();
    var applied = try batches.apply(&store, null,
        \\{"next_batch":"echoed","rooms":{"join":{
        \\  "!a:example.org":{"timeline":{"events":[
        \\    {"type":"m.room.message","event_id":"$pending","unsigned":{"transaction_id":"t1"}},
        \\    {"type":"m.room.message","event_id":"$sent","unsigned":{"transaction_id":3}},
        \\    {"type":"m.room.message","event_id":"$failed","unsigned":{"transaction_id":"t4"}}
        \\  ]}},
        \\  "!b:example.org":{"timeline":{"events":[{"type":"m.room.message","event_id":"$keep","unsigned":{"transaction_id":"t5"}}]}},
        \\  "!c:example.org":{"timeline":{"events":[{"type":"m.room.message","event_id":"$other","unsigned":{"transaction_id":"é/ ?"}}]}}
        \\}}}
    );
    defer applied.deinit();

    // Fail the last write, after the room and outbox writes have run.
    try db.connection.exec("CREATE TEMP TRIGGER fail_checkpoint BEFORE UPDATE OF next_batch ON account BEGIN SELECT RAISE(ABORT, 'test'); END");
    try std.testing.expectError(error.ConstraintFailed, db.save(allocator, applied.changes));
    {
        var reopened = try database.open();
        defer reopened.close();
        var loaded = try reopened.load(allocator);
        defer loaded.deinit();
        try std.testing.expectEqual(null, loaded.next_batch);
        var timeline = try reopened.timeline(allocator, messages[0].room_id, null, 10);
        defer timeline.deinit();
        try std.testing.expectEqual(0, timeline.items.len);
        try expectEntries(&.{ messageEntry(0, .pending, null), messageEntry(1, .pending, null), messageEntry(2, .sent, "$sent"), messageEntry(3, .failed, null), retained }, try reopened.outbox(allocator));
    }

    try db.connection.exec("DROP TRIGGER fail_checkpoint");
    try db.save(allocator, applied.changes);
    var reopened = try database.open();
    defer reopened.close();
    var loaded = try reopened.load(allocator);
    defer loaded.deinit();
    try std.testing.expectEqualStrings("echoed", loaded.next_batch.?);
    var timeline = try reopened.timeline(allocator, messages[0].room_id, null, 10);
    defer timeline.deinit();
    try std.testing.expectEqual(3, timeline.items.len);
    for (timeline.items, [_][]const u8{ "$failed", "$sent", "$pending" }) |event, id| try std.testing.expectEqualStrings(id, event.event_id);
    try expectEntries(&.{ messageEntry(1, .pending, null), retained }, try reopened.outbox(allocator));
    try std.testing.expectEqual(6, try reopened.enqueueOutbox(messages[0]));
}

test "outbox reconciliation inside save rolls back cleanly on allocation failure" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    _ = try db.enqueueOutbox(messages[0]);

    var store = matrix.SyncStore.init(allocator);
    defer store.deinit();
    var applied = try batches.apply(&store, null,
        \\{"next_batch":"oom_reconcile","rooms":{"join":{
        \\  "!a:example.org":{"timeline":{"events":[
        \\    {"type":"m.room.message","event_id":"$oom1","unsigned":{"transaction_id":"t1"}}
        \\  ]}}
        \\}}}
    );
    defer applied.deinit();

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = db.save(failing.allocator(), applied.changes);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (failing.has_induced_failure) {
            try std.testing.expectError(error.OutOfMemory, result);
            var loaded = try db.load(allocator);
            defer loaded.deinit();
            try std.testing.expectEqual(null, loaded.next_batch);
            var timeline = try db.timeline(allocator, messages[0].room_id, null, 10);
            defer timeline.deinit();
            try std.testing.expectEqual(0, timeline.items.len);
            try expectEntries(&.{messageEntry(0, .pending, null)}, try db.outbox(allocator));
        } else {
            try result;
            break;
        }
    }
    try std.testing.expect(fail_index > 0);
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try std.testing.expectEqualStrings("oom_reconcile", loaded.next_batch.?);
    try expectEntries(&.{}, try db.outbox(allocator));
}

fn limited(comptime next_batch: []const u8, comptime room_id: []const u8, comptime prev_batch: []const u8, comptime events: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next_batch ++ "\",\"rooms\":{\"join\":{\"" ++ room_id ++ "\":{\"timeline\":{\"limited\":true,\"prev_batch\":\"" ++ prev_batch ++
        "\",\"events\":[" ++ events ++ "]}}}}}";
}

/// The first batch of a room without a gap for its earlier history.
fn unlimited(comptime room_id: []const u8, comptime events: []const u8) []const u8 {
    return "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"" ++ room_id ++ "\":{\"timeline\":{\"events\":[" ++ events ++ "]}}}}}";
}

/// Fills the gap at `index` of the room with a `/messages` response body.
fn fill(db: *Store, gpa: std.mem.Allocator, room_id: []const u8, index: usize, body: []const u8) !Store.Filled {
    var gaps = try db.gaps(allocator, room_id);
    defer gaps.deinit();
    const doc = try matrix.messages.parsePage(allocator, body);
    defer doc.deinit();
    return db.fillGap(gpa, room_id, gaps.items[index], doc.value);
}

/// Compares the event IDs, oldest first. Reads one event at a time to cover paging as well.
fn expectTimeline(db: *Store, room_id: []const u8, expected: []const []const u8) !void {
    var before: ?i64 = null;
    var left = expected.len;
    while (true) : (left -= 1) {
        var page = try db.timeline(allocator, room_id, before, 1);
        defer page.deinit();
        if (page.items.len == 0) break;
        try std.testing.expect(left > 0);
        try std.testing.expectEqualStrings(expected[left - 1], page.items[0].event_id);
        before = page.items[0].position;
    }
    try std.testing.expectEqual(0, left);
}

fn expectGaps(db: *Store, room_id: []const u8, expected: []const [2][]const u8) !void {
    var gaps = try db.gaps(allocator, room_id);
    defer gaps.deinit();
    try std.testing.expectEqual(expected.len, gaps.items.len);
    for (expected, gaps.items) |tokens, gap| {
        try std.testing.expectEqualStrings(tokens[0], gap.from);
        try std.testing.expectEqualStrings(tokens[1], gap.to.?);
    }
}

const one_gap = [_][]const u8{ batches.initial, limited("s2", "!r", "p1", batches.message("$m6")) };

test "fillGap restores chronological order over several pages" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&one_gap);
    {
        var db = try database.open();
        defer db.close();
        const filled = try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[" ++ batches.message("$m5") ++ "," ++ batches.message("$m4") ++ "]}");
        try std.testing.expectEqualDeep(Store.Filled{ .saved = 2 }, filled);
        try expectTimeline(&db, "!r", &.{ "$m1", "$m4", "$m5", "$m6" });
        try expectGaps(&db, "!r", &.{.{ "s1", "p2" }});

        // The rest of the gap still lies between $m1 and $m4.
        var gaps = try db.gaps(allocator, "!r");
        defer gaps.deinit();
        var events = try db.timeline(allocator, "!r", null, 10);
        defer events.deinit();
        try std.testing.expect(events.items[3].position < gaps.items[0].position);
        try std.testing.expect(gaps.items[0].position <= events.items[2].position);
    }
    // Sync can continue, and the process can restart, between two pages.
    try database.fill(&.{comptime batches.joined("s3", "{\"timeline\":{\"events\":[" ++ batches.message("$m7") ++ "]}}")});
    var db = try database.open();
    defer db.close();
    // An empty page with another token is not the end.
    try std.testing.expect(!(try fill(&db, allocator, "!r", 0, "{\"start\":\"p2\",\"end\":\"p3\",\"chunk\":[]}")).closed);
    const last = try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p3\",\"chunk\":[" ++ batches.message("$m3") ++ "," ++ batches.message("$m2") ++ "]}");
    try std.testing.expectEqualDeep(Store.Filled{ .saved = 2, .closed = true }, last);
    try expectTimeline(&db, "!r", &.{ "$m1", "$m2", "$m3", "$m4", "$m5", "$m6", "$m7" });
    try expectGaps(&db, "!r", &.{});
    var events = try db.timeline(allocator, "!r", null, 10);
    defer events.deinit();
    try std.testing.expectEqualStrings(batches.message("$m3"), events.items[4].event.bytes);
}

test "fillGap recovers the history before the first sync of a room" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{comptime limited("s1", "!r", "p0", batches.message("$m5"))});
    {
        var db = try database.open();
        defer db.close();
        try expectGaps(&db, "!r", &.{.{ "", "p0" }});
        // Overlaps the event of the first window.
        const filled = try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p0\",\"end\":\"p1\",\"chunk\":[" ++ batches.message("$m5") ++ "," ++ batches.message("$m4") ++ "]}");
        try std.testing.expectEqualDeep(Store.Filled{ .saved = 1 }, filled);
        try expectGaps(&db, "!r", &.{.{ "", "p1" }});
    }
    var db = try database.open();
    defer db.close();
    try std.testing.expectError(error.NoProgress, fill(&db, allocator, "!r", 0, "{\"start\":\"p1\",\"end\":\"p1\",\"chunk\":[]}"));
    try std.testing.expect(!(try fill(&db, allocator, "!r", 0, "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[]}")).closed);
    // A failed last page rolls back, so the start of the history stays reachable.
    try oom.sweep(struct {
        fn run(failing: std.mem.Allocator, target: *Store) !void {
            const body = comptime "{\"start\":\"p2\",\"chunk\":[" ++ batches.message("$m3") ++ "," ++ batches.message("$m2") ++ "]}";
            if (fill(target, failing, "!r", 0, body)) |filled| {
                try std.testing.expectEqualDeep(Store.Filled{ .saved = 2, .closed = true }, filled);
            } else |err| {
                try expectGaps(target, "!r", &.{.{ "", "p2" }});
                try expectTimeline(target, "!r", &.{ "$m4", "$m5" });
                return err;
            }
        }
    }.run, .{&db});
    try expectGaps(&db, "!r", &.{});
    try expectTimeline(&db, "!r", &.{ "$m2", "$m3", "$m4", "$m5" });
}

test "fillGap closes the gap when no older page can follow" {
    for ([_]struct { body: []const u8, closed: bool }{
        .{ .body = "{\"start\":\"p1\",\"chunk\":[]}", .closed = true },
        .{ .body = "{\"start\":\"p1\",\"end\":\"s1\",\"chunk\":[]}", .closed = true },
        .{ .body = "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[]}", .closed = false },
    }) |case| {
        var database = try Database.init();
        defer database.deinit();
        try database.fill(&one_gap);
        var db = try database.open();
        defer db.close();
        try std.testing.expectEqualDeep(Store.Filled{ .closed = case.closed }, try fill(&db, allocator, "!r", 0, case.body));
        try expectGaps(&db, "!r", if (case.closed) &.{} else &.{.{ "s1", "p2" }});
        try expectTimeline(&db, "!r", &.{ "$m1", "$m6" });
    }
}

test "fillGap refuses a page that ends where it started" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&one_gap);
    var db = try database.open();
    defer db.close();
    for ([_][]const u8{
        "{\"start\":\"p1\",\"end\":\"p1\",\"chunk\":[]}",
        comptime "{\"start\":\"p1\",\"end\":\"p1\",\"chunk\":[" ++ batches.message("$m6") ++ "]}",
        comptime "{\"start\":\"p1\",\"end\":\"p1\",\"chunk\":[" ++ batches.message("$m5") ++ "]}",
    }) |body| try std.testing.expectError(error.NoProgress, fill(&db, allocator, "!r", 0, body));
    try expectGaps(&db, "!r", &.{.{ "s1", "p1" }});
    try expectTimeline(&db, "!r", &.{ "$m1", "$m6" });
    // Without `end` nothing is left, even if the page is nonempty.
    try std.testing.expect((try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p1\",\"chunk\":[" ++ batches.message("$m5") ++ "]}")).closed);
}

test "fillGap never passes an older event or gap" {
    const older = [_]struct { bodies: []const []const u8, index: usize, position: []const u8 }{
        .{ .bodies = &one_gap, .index = 0, .position = "(SELECT min(id) FROM timeline)" },
        .{
            .bodies = &.{ batches.initial, comptime limited("s2", "!r", "p0", ""), comptime limited("s3", "!r", "p1", batches.message("$m6")) },
            .index = 1,
            .position = "(SELECT min(position) FROM gap)",
        },
    };
    inline for (older) |case| {
        var database = try Database.init();
        defer database.deinit();
        try database.fill(case.bodies);
        var db = try database.open();
        defer db.close();
        // Leaves three positions, as if the gap had already recovered a billion events.
        try db.connection.exec("UPDATE gap SET position = " ++ case.position ++ " + 4 WHERE to_token = CAST('p1' AS BLOB)");

        _ = try fill(&db, allocator, "!r", case.index, comptime "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[" ++ batches.message("$m5") ++ "," ++ batches.message("$m4") ++ "]}");
        const page = comptime "{\"start\":\"p2\",\"end\":\"p3\",\"chunk\":[" ++ batches.message("$m3") ++ "," ++ batches.message("$m2") ++ "]}";
        try std.testing.expectError(error.GapExhausted, fill(&db, allocator, "!r", case.index, page));
        try expectTimeline(&db, "!r", &.{ "$m1", "$m4", "$m5", "$m6" });
        {
            var gaps = try db.gaps(allocator, "!r");
            defer gaps.deinit();
            try std.testing.expectEqualStrings("p2", gaps.items[case.index].to.?);
        }
        // The last free position works, and events already saved need none.
        _ = try fill(&db, allocator, "!r", case.index, comptime "{\"start\":\"p2\",\"end\":\"p3\",\"chunk\":[" ++ batches.message("$m3") ++ "]}");
        try std.testing.expectError(error.GapExhausted, fill(&db, allocator, "!r", case.index, comptime "{\"start\":\"p3\",\"chunk\":[" ++ batches.message("$m2") ++ "]}"));
        try std.testing.expect((try fill(&db, allocator, "!r", case.index, comptime "{\"start\":\"p3\",\"chunk\":[" ++ batches.message("$m1") ++ "]}")).closed);
        try expectTimeline(&db, "!r", &.{ "$m1", "$m3", "$m4", "$m5", "$m6" });
    }
}

test "save reports exhausted positions and changes nothing" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{batches.initial});
    var db = try database.open();
    defer db.close();
    inline for (.{ comptime limited("s2", "!r", "p1", ""), comptime batches.joined("s2", "{\"timeline\":{\"events\":[" ++ batches.message("$m2") ++ "]}}") }) |body| {
        var store = try db.load(allocator);
        defer store.deinit();
        var applied = try batches.apply(&store, "s1", body);
        defer applied.deinit();
        try db.connection.exec("UPDATE sqlite_sequence SET seq = 9223372036854775807 WHERE name = 'timeline'");
        try std.testing.expectError(error.PositionOverflow, db.save(allocator, applied.changes));
        try expectTimeline(&db, "!r", &.{"$m1"});
        try expectGaps(&db, "!r", &.{});
    }
    // The last multiple of the stride is still usable.
    try db.connection.exec("UPDATE sqlite_sequence SET seq = 9223372036854775807 - (1 << 30) WHERE name = 'timeline'");
    var store = try db.load(allocator);
    defer store.deinit();
    var applied = try batches.apply(&store, "s1", comptime batches.joined("s2", "{\"timeline\":{\"events\":[" ++ batches.message("$m2") ++ "]}}"));
    defer applied.deinit();
    try db.save(allocator, applied.changes);
    try expectTimeline(&db, "!r", &.{ "$m1", "$m2" });
}

test "fillGap skips known and malformed events" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&one_gap);
    var db = try database.open();
    defer db.close();
    const other_copy = "{\"type\":\"changed\",\"event_id\":\"$m6\",\"content\":{}}";
    const filled = try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[" ++ other_copy ++ ",7,{\"type\":\"x\"},{\"event_id\":\"$n\"}," ++
        "{\"type\":\"x\",\"event_id\":[36]}," ++ batches.message("$m5") ++ "," ++ batches.message("$m5") ++ "," ++ batches.message("$m1") ++ "]}");
    try std.testing.expectEqualDeep(Store.Filled{ .saved = 1, .malformed_events = 4 }, filled);
    try expectTimeline(&db, "!r", &.{ "$m1", "$m5", "$m6" });
    var events = try db.timeline(allocator, "!r", null, 1);
    defer events.deinit();
    try std.testing.expectEqualStrings(batches.message("$m6"), events.items[0].event.bytes);

    // A later sync that repeats a recovered event keeps it in its place.
    var store = try db.load(allocator);
    defer store.deinit();
    var applied = try batches.apply(&store, "s2", comptime batches.joined("s3", "{\"timeline\":{\"events\":[" ++ batches.message("$m5") ++ "," ++ batches.message("$m7") ++ "]}}"));
    defer applied.deinit();
    try db.save(allocator, applied.changes);
    try expectTimeline(&db, "!r", &.{ "$m1", "$m5", "$m6", "$m7" });
}

test "gaps of other rooms and adjacent gaps stay separate" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{
        comptime "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"!a\":{\"timeline\":{\"events\":[" ++ batches.message("$1") ++ "]}},\"!b\":{\"timeline\":{\"events\":[" ++ batches.message("$1") ++ "]}}}}}",
        limited("s2", "!a", "pa1", ""),
        limited("s3", "!b", "pb1", ""),
        limited("s4", "!a", "pa2", batches.message("$9")),
        limited("s5", "!b", "pb2", batches.message("$9")),
    });
    var db = try database.open();
    defer db.close();
    try expectGaps(&db, "!a", &.{ .{ "s1", "pa1" }, .{ "s3", "pa2" } });

    // The newer gap first, then the older one. Both lie between $1 and $9.
    _ = try fill(&db, allocator, "!a", 1, comptime "{\"start\":\"pa2\",\"end\":\"x\",\"chunk\":[" ++ batches.message("$7") ++ "," ++ batches.message("$6") ++ "]}");
    _ = try fill(&db, allocator, "!a", 0, comptime "{\"start\":\"pa1\",\"chunk\":[" ++ batches.message("$3") ++ "," ++ batches.message("$2") ++ "]}");
    try expectGaps(&db, "!a", &.{.{ "s3", "x" }});
    _ = try fill(&db, allocator, "!a", 0, comptime "{\"start\":\"x\",\"chunk\":[" ++ batches.message("$5") ++ "," ++ batches.message("$4") ++ "]}");
    try expectGaps(&db, "!a", &.{});
    try expectTimeline(&db, "!a", &.{ "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$9" });

    try expectTimeline(&db, "!b", &.{ "$1", "$9" });
    try expectGaps(&db, "!b", &.{ .{ "s2", "pb1" }, .{ "s4", "pb2" } });
    // The same event ID in another room is another event.
    try std.testing.expectEqual(1, (try fill(&db, allocator, "!b", 0, comptime "{\"start\":\"pb1\",\"chunk\":[" ++ batches.message("$2") ++ "]}")).saved);
    try expectTimeline(&db, "!b", &.{ "$1", "$2", "$9" });
}

test "fillGap refuses a gap that changed or belongs to another room" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&one_gap);
    var db = try database.open();
    defer db.close();
    var gaps = try db.gaps(allocator, "!r");
    defer gaps.deinit();
    const doc = try matrix.messages.parsePage(allocator, comptime "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[" ++ batches.message("$m5") ++ "]}");
    defer doc.deinit();
    try std.testing.expectError(error.StaleGap, db.fillGap(allocator, "!other", gaps.items[0], doc.value));
    _ = try db.fillGap(allocator, "!r", gaps.items[0], doc.value);
    // The page was already saved, so saving it again would skip the remaining pages.
    try std.testing.expectError(error.StaleGap, db.fillGap(allocator, "!r", gaps.items[0], doc.value));
    try expectGaps(&db, "!r", &.{.{ "s1", "p2" }});
    try expectTimeline(&db, "!r", &.{ "$m1", "$m5", "$m6" });
}

test "recovered events do not enter the duplicate window of the live store" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&one_gap);
    var live = matrix.SyncStore.init(allocator);
    defer live.deinit();
    for (one_gap) |body| try batches.step(&live, live.next_batch, body);
    var db = try database.open();
    defer db.close();
    _ = try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p1\",\"chunk\":[" ++ batches.name("$m5", "old name") ++ "],\"state\":[" ++ batches.name("$m0", "older name") ++ "]}");
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    // Old state events do not replace the current state either.
    try batches.expectSameStore(&live, &loaded);
}

const own_messages = "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[" ++ batches.message("$event") ++
    ",{\"type\":\"m.room.message\",\"event_id\":\"$mine\",\"unsigned\":{\"transaction_id\":\"t3\"}}]}";

test "fillGap removes outbox entries whose message was in the gap" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{ unlimited("!a:example.org", ""), limited("s2", "!a:example.org", "p1", "") });
    var db = try database.open();
    defer db.close();
    for (messages) |message| _ = try db.enqueueOutbox(message);
    try db.markOutboxSent("t1", "$event");
    _ = try fill(&db, allocator, "!a:example.org", 0, own_messages);
    try expectEntries(&.{ messageEntry(1, .pending, null), messageEntry(3, .pending, null) }, try db.outbox(allocator));
}

test "a discarded duplicate does not remove outbox entries" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{ unlimited("!a:example.org", batches.message("$old")), limited("s2", "!a:example.org", "p1", "") });
    var db = try database.open();
    defer db.close();
    for (messages) |message| _ = try db.enqueueOutbox(message);
    try db.markOutboxSent("t1", "$event");
    // Duplicates of a saved event and of one in the same page claim the pending entries t3 and t4.
    const filled = try fill(&db, allocator, "!a:example.org", 0, comptime "{\"start\":\"p1\",\"chunk\":[" ++ batches.message("$event") ++
        ",{\"type\":\"x\",\"event_id\":\"$event\",\"unsigned\":{\"transaction_id\":\"t4\"}}" ++
        ",{\"type\":\"x\",\"event_id\":\"$old\",\"unsigned\":{\"transaction_id\":\"t3\"}}]}");
    try std.testing.expectEqualDeep(Store.Filled{ .saved = 1, .closed = true }, filled);
    try expectEntries(&.{ messageEntry(1, .pending, null), messageEntry(2, .pending, null), messageEntry(3, .pending, null) }, try db.outbox(allocator));
}

test "a failed fillGap changes nothing and can be repeated" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{ unlimited("!a:example.org", batches.message("$old")), limited("s2", "!a:example.org", "p1", "") });
    var db = try database.open();
    defer db.close();
    for (messages) |message| _ = try db.enqueueOutbox(message);

    const room_id = "!a:example.org";
    const big = comptime "{\"start\":\"p1\",\"chunk\":[" ++ batches.message("$new") ++ ",{\"type\":\"big\",\"event_id\":\"$big\",\"content\":\"" ++ @as([400_000]u8, @splat('a')) ++ "\"}]}";
    try db.connection.exec("PRAGMA max_page_count = 60");
    try std.testing.expectError(error.DiskFull, fill(&db, allocator, room_id, 0, big));
    try db.connection.exec("PRAGMA max_page_count = 100000");
    try expectTimeline(&db, room_id, &.{"$old"});
    try expectGaps(&db, room_id, &.{.{ "s1", "p1" }});

    try oom.sweep(struct {
        fn run(failing: std.mem.Allocator, target: *Store) !void {
            if (fill(target, failing, room_id, 0, own_messages)) |_| {} else |err| {
                try expectTimeline(target, room_id, &.{"$old"});
                try expectGaps(target, room_id, &.{.{ "s1", "p1" }});
                var entries = try target.outbox(allocator);
                defer entries.deinit();
                try std.testing.expectEqual(messages.len, entries.items.len);
                return err;
            }
        }
    }.run, .{&db});
    try expectTimeline(&db, room_id, &.{ "$old", "$mine", "$event" });
    try expectGaps(&db, room_id, &.{.{ "s1", "p2" }});
}

/// Feeds a view with every saved event of the room, oldest first.
fn expectRelations(database: *const Database, check: *const fn (*const matrix.RelationView) anyerror!void) !void {
    var db = try database.open();
    defer db.close();
    var saved = try db.timeline(allocator, "!r", null, 100);
    defer saved.deinit();
    var decoded = relations.Events.init();
    defer decoded.deinit();
    var i = saved.items.len;
    while (i > 0) {
        i -= 1;
        try decoded.add(saved.items[i].event.bytes);
    }
    var view = try decoded.view();
    defer view.deinit();
    try check(&view);
}

test "spaces look the same after reopening" {
    var database = try Database.init();
    defer database.deinit();
    try database.fill(&.{space_rooms.tree});
    var db = try database.open();
    defer db.close();
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try space_rooms.expectTree(&loaded);
}

test "saved relations survive reopening" {
    var database = try Database.init();
    defer database.deinit();
    const body = try std.mem.concat(allocator, u8, &.{
        "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[",
        comptime joinEvents(&relations.history),
        "]}}}}}",
    });
    defer allocator.free(body);
    try database.fill(&.{body});
    try expectRelations(&database, relations.expectHistory);
}

test "gap replay applies earlier relations and keeps later redactions" {
    var database = try Database.init();
    defer database.deinit();
    // `history[1..8]` is missed. The live events redact `$up2`, which only the gap contains.
    try database.fill(&.{
        comptime batches.joined("s1", "{\"timeline\":{\"events\":[" ++ relations.root ++ "]}}"),
        comptime limited("s2", "!r", "p1", joinEvents(relations.history[8..])),
    });
    try expectRelations(&database, struct {
        fn check(view: *const matrix.RelationView) !void {
            try relations.expectBody(view, "$root", "original");
            try std.testing.expectEqual(0, view.reactionCount("$root", "👍"));
            try std.testing.expectEqual(2, view.threadCount("$root"));
            try std.testing.expect(view.replyTo("$reply") == null);
        }
    }.check);
    {
        var db = try database.open();
        defer db.close();
        // Pages run newest first and overlap each other and the saved events.
        _ = try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p1\",\"end\":\"p2\",\"chunk\":[" ++
            relations.bob_up_again ++ "," ++ relations.alice_up ++ "," ++ relations.bob_up ++ "]}");
    }
    {
        var db = try database.open();
        defer db.close();
        const last = try fill(&db, allocator, "!r", 0, comptime "{\"start\":\"p2\",\"chunk\":[" ++
            relations.bob_up ++ "," ++ relations.second_edit ++ "," ++ relations.forged_edit ++ "," ++
            relations.first_edit ++ "," ++ relations.reply ++ "," ++ relations.root ++ "]}");
        try std.testing.expect(last.closed);
    }
    try expectRelations(&database, relations.expectHistory);
}

fn joinEvents(comptime events: []const []const u8) []const u8 {
    var joined: []const u8 = events[0];
    for (events[1..]) |event| joined = joined ++ "," ++ event;
    return joined;
}

test "reopening reflects demotion and ban in room permissions" {
    const fixtures = space_rooms;
    const actor = "@mod:x";
    const target = "@guest:x";
    const levels = comptime fixtures.event("m.room.power_levels", "", alice.user_id, "1", "{\"users\":{\"@mod:x\":50}}");
    const initial = comptime fixtures.batch("p1", "join", &.{fixtures.room("!room:x", &.{
        fixtures.room_create,                                                            levels,
        fixtures.event("m.room.member", actor, actor, "1", "{\"membership\":\"join\"}"), fixtures.event("m.room.member", target, target, "1", "{\"membership\":\"join\"}"),
    })});
    const demotion = comptime fixtures.batch("p2", "join", &.{fixtures.room("!room:x", &.{
        fixtures.event("m.room.power_levels", "", alice.user_id, "2", "{\"users\":{}}"),
    })});
    const ban = comptime fixtures.batch("p3", "join", &.{fixtures.room("!room:x", &.{
        fixtures.event("m.room.member", target, alice.user_id, "3", "{\"membership\":\"ban\"}"),
    })});
    var database = try Database.init();
    defer database.deinit();
    const own = try matrix.UserId.parse(alice.user_id);
    const mod = try matrix.UserId.parse(actor);
    const guest = try matrix.UserId.parse(target);
    for ([_][]const u8{ initial, demotion, ban }, 0..) |body, i| {
        try database.fill(&.{body});
        var db = try database.open();
        defer db.close();
        var loaded = try db.load(allocator);
        defer loaded.deinit();
        const room = loaded.room("!room:x").?;
        const Decision = matrix.permissions.Decision;
        try std.testing.expectEqual(if (i == 0) Decision.allowed else Decision.denied, try matrix.permissions.check(allocator, room, own, mod, .{ .kick = guest }));
        try std.testing.expectEqual(if (i == 2) Decision.denied else Decision.allowed, try matrix.permissions.check(allocator, room, own, guest, .{ .send_message = "m.room.message" }));
    }
}

const sticky_events = struct {
    fn event(comptime id: []const u8, comptime remaining: []const u8) []const u8 {
        return "{\"type\":\"m.room.encrypted\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"@bob:x\",\"origin_server_ts\":1,\"sticky\":{\"duration_ms\":5000},\"unsigned\":{\"sticky_duration_remaining_ms\":" ++ remaining ++ "},\"content\":{\"ciphertext\":\"c\"}}";
    }

    const first = batches.joined("s1", "{\"sticky\":{\"events\":[" ++ event("$1", "5000") ++ "," ++ event("$2", "1000") ++ "," ++ event("$3", "5000") ++ "]}}");
};

test "sticky events survive reopening, and the time in between counts" {
    var database = try Database.init();
    defer database.deinit();
    {
        var db = try database.open();
        defer db.close();
        var store = try db.load(allocator);
        defer store.deinit();
        var applied = try batches.applyAt(&store, 100, sticky_events.first);
        defer applied.deinit();
        try db.save(allocator, applied.changes);
        var loaded = try db.load(allocator);
        defer loaded.deinit();
        try batches.expectSameStore(&store, &loaded);
        // The server's envelope, still encrypted.
        try std.testing.expectEqualStrings(sticky_events.event("$1", "5000"), loaded.room("!r").?.sticky.items[0].event.bytes);
    }
    var db = try database.open();
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    const items = store.room("!r").?.sticky.items;
    try std.testing.expect(items[0].isActive(2000) and !items[1].isActive(2000));
    // The next batch deletes the expired and the redacted event from the file.
    var applied = try batches.applyAt(&store, 2000, comptime batches.joined("s2", "{\"timeline\":{\"events\":[" ++ batches.redaction("$x", "$3") ++ "]}}"));
    defer applied.deinit();
    try db.save(allocator, applied.changes);
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try batches.expectSameStore(&store, &loaded);
    try std.testing.expectEqual(1, loaded.room("!r").?.sticky.items.len);
    try std.testing.expectEqualStrings("$1", loaded.room("!r").?.sticky.items[0].event_id);
}

test "sticky events and the checkpoint are saved together or not at all" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    {
        var applied = try batches.applyAt(&store, 100, sticky_events.first);
        defer applied.deinit();
        try db.save(allocator, applied.changes);
    }
    var before = try db.load(allocator);
    defer before.deinit();
    var applied = try batches.applyAt(&store, 2000, comptime batches.joined("s2", "{\"sticky\":{\"events\":[" ++ sticky_events.event("$4", "5000") ++ "]}}"));
    defer applied.deinit();
    // Fails after the deletion of the expired event and the insertion of the new one.
    try db.connection.exec("CREATE TRIGGER refuse BEFORE UPDATE OF next_batch ON account BEGIN SELECT RAISE(ABORT, 'refused'); END");
    try std.testing.expectError(error.ConstraintFailed, db.save(allocator, applied.changes));
    {
        var loaded = try db.load(allocator);
        defer loaded.deinit();
        try batches.expectSameStore(&before, &loaded);
    }
    try db.connection.exec("DROP TRIGGER refuse");
    try db.save(allocator, applied.changes);
    var loaded = try db.load(allocator);
    defer loaded.deinit();
    try batches.expectSameStore(&store, &loaded);
    try std.testing.expectEqual(3, loaded.room("!r").?.sticky.items.len);
}

test "loading sticky events cleans up after every allocation failure" {
    var database = try Database.init();
    defer database.deinit();
    var db = try database.open();
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    var applied = try batches.applyAt(&store, 100, sticky_events.first);
    defer applied.deinit();
    try db.save(allocator, applied.changes);
    try oom.sweep(struct {
        fn run(failing: std.mem.Allocator, target: *Store) !void {
            var loaded = try target.load(failing);
            loaded.deinit();
        }
    }.run, .{&db});
}

test "sliding sync checkpoints persist across reopen and incremental empty-from gaps close on known-event overlap" {
    var database = try Database.init();
    defer database.deinit();
    const cp1 = try matrix.sliding_sync.encodeCheckpointAlloc(allocator, "1", "td_1");
    defer allocator.free(cp1);
    const cp2 = try matrix.sliding_sync.encodeCheckpointAlloc(allocator, "2", "td_2");
    defer allocator.free(cp2);

    var db = try database.open();
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();

    // First sliding sync batch saves $e1 and checkpoint cp1.
    const raw1 = try std.fmt.allocPrint(allocator, "{{\"pos\":\"1\",\"rooms\":{{\"!r\":{{\"initial\":true,\"timeline\":[{{\"type\":\"m.room.message\",\"event_id\":\"$e1\",\"content\":{{}}}}]}}}}}}", .{});
    const doc1 = try matrix.sliding_sync.parseBatch(allocator, raw1);
    var resp1: matrix.sliding_sync.Response = .{ .body = raw1, .doc = doc1 };
    var sync1 = try matrix.sliding_sync.toSyncResponse(allocator, &resp1, "@alice:example.org", cp1, &store);
    defer sync1.deinit(allocator);
    var changes1 = try store.applyAt(store.next_batch, sync1.batch(), 100);
    defer changes1.deinit();
    try db.save(allocator, changes1);

    // Reopen database and verify binary NUL-prefixed MSC4186 checkpoint round-trips intact.
    var reopened = try db.load(allocator);
    defer reopened.deinit();
    try std.testing.expectEqualStrings(cp1, reopened.next_batch.?);
    var decoded_cp = (try matrix.sliding_sync.decodeCheckpointAlloc(allocator, reopened.next_batch.?)).?;
    defer decoded_cp.deinit(allocator);
    try std.testing.expectEqualStrings("td_1", decoded_cp.to_device_since.?);

    // Second limited sliding sync batch saves $e3 with an incremental gap (from = "", to = "t3").
    const raw2 = try std.fmt.allocPrint(allocator, "{{\"pos\":\"2\",\"rooms\":{{\"!r\":{{\"timeline\":[{{\"type\":\"m.room.message\",\"event_id\":\"$e3\",\"content\":{{}}}}],\"limited\":true,\"prev_batch\":\"t3\"}}}}}}", .{});
    const doc2 = try matrix.sliding_sync.parseBatch(allocator, raw2);
    var resp2: matrix.sliding_sync.Response = .{ .body = raw2, .doc = doc2 };
    var sync2 = try matrix.sliding_sync.toSyncResponse(allocator, &resp2, "@alice:example.org", cp2, &reopened);
    defer sync2.deinit(allocator);
    var changes2 = try reopened.applyAt(reopened.next_batch, sync2.batch(), 200);
    defer changes2.deinit();
    try db.save(allocator, changes2);

    var gaps = try db.gaps(allocator, "!r");
    defer gaps.deinit();
    try std.testing.expectEqual(@as(usize, 1), gaps.items.len);
    try std.testing.expectEqualStrings("", gaps.items[0].from);
    try std.testing.expectEqualStrings("t3", gaps.items[0].to.?);

    // Backfill page returns [$e2, $e1] with non-null `end`: hitting known `$e1` before the gap must close the gap!
    const page_doc = try matrix.messages.parsePage(allocator,
        \\{"start":"t3","end":"t0","chunk":[{"type":"m.room.message","event_id":"$e2","content":{}},{"type":"m.room.message","event_id":"$e1","content":{}}]}
    );
    defer page_doc.deinit();
    const filled = try db.fillGap(allocator, "!r", gaps.items[0], page_doc.value);
    try std.testing.expect(filled.closed);
    try std.testing.expectEqual(@as(usize, 1), filled.saved);

    // Timeline rows come back newest-first: [$e3, $e2, $e1] with no remaining gaps.
    var gaps_after = try db.gaps(allocator, "!r");
    defer gaps_after.deinit();
    try std.testing.expectEqual(@as(usize, 0), gaps_after.items.len);
    var rows = try db.timeline(allocator, "!r", null, 10);
    defer rows.deinit();
    try std.testing.expectEqual(@as(usize, 3), rows.items.len);
    try std.testing.expectEqualStrings("$e3", rows.items[0].event_id);
    try std.testing.expectEqualStrings("$e2", rows.items[1].event_id);
    try std.testing.expectEqualStrings("$e1", rows.items[2].event_id);

    // Third batch: expanded timeline `[older, $e3, $e4]` with `limited=true` and `prev_batch="t_before_older"`
    // must append ONLY `$e4` and create NO corrupt gap between `$e3` and `$e4`.
    const cp3 = try matrix.sliding_sync.encodeCheckpointAlloc(allocator, "3", "td_2");
    defer allocator.free(cp3);
    const raw3 = try std.fmt.allocPrint(allocator, "{{\"pos\":\"3\",\"rooms\":{{\"!r\":{{\"unstable_expanded_timeline\":true,\"timeline\":[{{\"type\":\"m.room.message\",\"event_id\":\"$e0_older\",\"content\":{{}}}},{{\"type\":\"m.room.message\",\"event_id\":\"$e3\",\"content\":{{}}}},{{\"type\":\"m.room.message\",\"event_id\":\"$e4\",\"content\":{{}}}}],\"limited\":true,\"prev_batch\":\"t_before_e0\"}}}}}}", .{});
    const doc3 = try matrix.sliding_sync.parseBatch(allocator, raw3);
    var resp3: matrix.sliding_sync.Response = .{ .body = raw3, .doc = doc3 };
    var sync3 = try matrix.sliding_sync.toSyncResponse(allocator, &resp3, "@alice:example.org", cp3, &reopened);
    defer sync3.deinit(allocator);
    var changes3 = try reopened.applyAt(reopened.next_batch, sync3.batch(), 300);
    defer changes3.deinit();
    try db.save(allocator, changes3);

    var gaps_expanded = try db.gaps(allocator, "!r");
    defer gaps_expanded.deinit();
    try std.testing.expectEqual(@as(usize, 0), gaps_expanded.items.len);
    var rows_expanded = try db.timeline(allocator, "!r", null, 10);
    defer rows_expanded.deinit();
    try std.testing.expectEqual(@as(usize, 4), rows_expanded.items.len);
    try std.testing.expectEqualStrings("$e4", rows_expanded.items[0].event_id);
    try std.testing.expectEqualStrings("$e3", rows_expanded.items[1].event_id);
    try std.testing.expectEqualStrings("$e2", rows_expanded.items[2].event_id);
    try std.testing.expectEqualStrings("$e1", rows_expanded.items[3].event_id);
}
