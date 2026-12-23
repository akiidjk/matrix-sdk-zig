//! Kills a process that saves batches and outbox entries without pause, then checks that the database
//! reopens at a complete checkpoint with an intact outbox. `sqlite_power_loss.zig` covers power loss.
const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;

pub const account: Store.Account = .{ .user_id = "@alice:example.org", .device_id = "SYNTHDEV" };
const events_per_batch = 50;
/// Takes about as long as saving a batch, so kills land in both.
pub const entries_per_round = 4;
const rounds = 12;

/// Without arguments beyond its own path this is the parent. The child also receives a database path.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    switch (args.len) {
        2 => try parent(init.io, init.gpa, args[1]),
        3 => try child(init.io, init.gpa, args[2]),
        else => return error.UnexpectedArguments,
    }
}

/// Settles outbox entries and saves a batch forever, and prints one byte after each round.
fn child(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !void {
    var db = try Store.open(io, allocator, path, account);
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    var entries: u64 = blk: {
        var queue = try db.loadOutbox(allocator);
        defer queue.deinit();
        break :blk queue.count();
    };
    // The previous process can have died with its last entry pending.
    if (entries > 0) settleOutbox(&db, entries) catch |err| if (err != error.InvalidTransition) return err;
    const stdout = std.Io.File.stdout();
    while (true) {
        try saveRound(allocator, &db, &store, &entries);
        try stdout.writeStreamingAll(io, ".");
    }
}

/// Settles outbox entries, starting after `entries`, and saves the next batch.
pub fn saveRound(allocator: std.mem.Allocator, db: *Store, store: *matrix.SyncStore, entries: *u64) !void {
    for (0..entries_per_round) |_| {
        entries.* += 1;
        var buf: [2][32]u8 = undefined;
        const position = try db.enqueueOutbox(outboxMessage(&buf, entries.*));
        if (position != entries.*) return error.UnexpectedPosition;
        try settleOutbox(db, entries.*);
    }
    const body = try writeBatch(allocator, try checkpoint(store.*) + 1);
    defer allocator.free(body);
    const doc = try matrix.sync.parseBatch(allocator, body);
    defer doc.deinit();
    var changes = try store.apply(store.next_batch, &doc.value);
    defer changes.deinit();
    try db.save(allocator, changes);
}

/// Entry `n` has position `n`.
fn outboxMessage(buf: *[2][32]u8, n: u64) matrix.send.TextMessage {
    return .{
        .room_id = "!r:example.org",
        .transaction_id = std.fmt.bufPrint(&buf[0], "t{d}", .{n}) catch unreachable,
        .msgtype = std.enums.fromInt(matrix.send.MessageType, n % 3).?,
        .body = std.fmt.bufPrint(&buf[1], "body {d}", .{n}) catch unreachable,
    };
}

/// Odd entries are sent and even ones fail.
fn settleOutbox(db: *Store, n: u64) !void {
    var buf: [2][32]u8 = undefined;
    const transaction_id = outboxMessage(&buf, n).transaction_id;
    if (n % 2 == 0) return db.markOutboxFailed(transaction_id);
    var event_buf: [32]u8 = undefined;
    try db.markOutboxSent(transaction_id, try std.fmt.bufPrint(&event_buf, "$sent{d}", .{n}));
}

fn checkpoint(store: matrix.SyncStore) !u64 {
    return if (store.next_batch) |token| std.fmt.parseInt(u64, token, 10) else 0;
}

/// Batch `n` touches every table, so a partial write is visible as a wrong or missing row.
fn writeBatch(allocator: std.mem.Allocator, n: u64) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const w = &out.writer;
    try w.print(
        \\{{"next_batch":"{d}","account_data":{{"events":[{{"type":"n","content":{{"n":{d}}}}}]}},"to_device":{{"events":[{{"n":{d}}}]}},
        \\"rooms":{{"join":{{"!r":{{"summary":{{"m.heroes":["{d}"]}},"account_data":{{"events":[{{"type":"n","content":{{"n":{d}}}}}]}},"unread_notifications":{{"notification_count":{d}}},"state":{{"events":[{{"type":"n","state_key":"","content":{{"n":{d}}}}}]}},
        \\"timeline":{{"limited":true,"prev_batch":"p","events":[
    , .{ n, n, n, n, n, n, n });
    for (0..events_per_batch) |i| try w.print("{s}{{\"type\":\"x\",\"event_id\":\"${d}_{d}\",\"content\":{{}}}}", .{ if (i == 0) "" else ",", n, i });
    try w.writeAll("]}}}}}");
    return out.toOwnedSlice();
}

fn parent(io: std.Io, allocator: std.mem.Allocator, self_path: []const u8) !void {
    var dir_buf: [64]u8 = undefined;
    var seed: u64 = undefined;
    io.random(std.mem.asBytes(&seed));
    const dir_path = try std.fmt.bufPrint(&dir_buf, ".zig-cache/tmp/crash-{x}", .{seed});
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, dir_path);
    defer cwd.deleteTree(io, dir_path) catch {};
    const db_path = try std.fs.path.join(allocator, &.{ dir_path, "sync.db" });
    defer allocator.free(db_path);

    errdefer std.debug.print("crash test seed: {x}\n", .{seed});
    var prng = std.Random.DefaultPrng.init(seed);
    var saved: u64 = 0;
    var settled: u64 = 0;
    for (0..rounds) |_| {
        var process = try std.process.spawn(io, .{
            .argv = &.{ self_path, self_path, db_path },
            .stdout = .pipe,
        });
        defer process.kill(io);
        var buf: [1]u8 = undefined;
        var reader = process.stdout.?.reader(io, &buf);
        const commits = prng.random().intRangeAtMost(u64, 1, 10);
        for (0..commits) |_| if (try reader.interface.takeByte() != '.') return error.UnexpectedOutput;
        // Land at a random point of one of the next rounds.
        try io.sleep(.fromMicroseconds(prng.random().uintLessThan(u16, 30_000)), .awake);
        process.kill(io);

        const found = try verify(io, allocator, db_path);
        if (found < saved + commits) return error.CommittedBatchLost;
        saved = found;
        const found_settled = try verifyOutbox(io, allocator, db_path);
        if (found_settled < settled + commits * entries_per_round) return error.CommittedOutboxEntryLost;
        settled = found_settled;
    }
}

/// Returns the checkpoint after checking that every table agrees with it. 0 means nothing was saved.
pub fn verify(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !u64 {
    var db = try Store.open(io, allocator, path, account);
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    const n = try checkpoint(store);

    const room = store.room("!r") orelse return if (store.next_batch == null) 0 else error.PartialBatch;
    if (room.notification_count != n) return error.PartialBatch;
    var buf: [64]u8 = undefined;
    const global = try std.fmt.bufPrint(&buf, "{{\"type\":\"n\",\"content\":{{\"n\":{d}}}}}", .{n});
    try expect(global, store.account_data.get(.{ .event_type = "n" }).?.bytes);
    try expect(global, room.account_data.get(.{ .event_type = "n" }).?.bytes);
    const state = try std.fmt.bufPrint(&buf, "{{\"type\":\"n\",\"state_key\":\"\",\"content\":{{\"n\":{d}}}}}", .{n});
    try expect(state, room.stateEvent("n", "").?.bytes);
    if (room.heroes.len != 1) return error.PartialBatch;
    try expect(try std.fmt.bufPrint(&buf, "{d}", .{n}), room.heroes[0]);

    var messages = try db.toDevice(allocator);
    defer messages.deinit();
    if (messages.items.len != n) return error.PartialBatch;
    for (messages.items, 1..) |message, batch| try expect(try std.fmt.bufPrint(&buf, "{{\"n\":{d}}}", .{batch}), message.event.bytes);
    var events = try db.timeline(allocator, "!r", null, std.math.maxInt(u32));
    defer events.deinit();
    if (events.items.len != n * events_per_batch) return error.PartialBatch;
    for (events.items, 1..) |event, age| {
        const index = events.items.len - age;
        try expect(try std.fmt.bufPrint(&buf, "${d}_{d}", .{ index / events_per_batch + 1, index % events_per_batch }), event.event_id);
    }
    var gaps = try db.gaps(allocator, "!r");
    defer gaps.deinit();
    // The first batch creates the room, so its gap goes back to the start of the room.
    if (gaps.items.len != n) return error.PartialBatch;
    for (gaps.items, 0..) |gap, batch| try expect(if (batch == 0) "" else try std.fmt.bufPrint(&buf, "{d}", .{batch}), gap.from);
    return n;
}

/// Returns the number of settled entries after checking every entry. Only the last one can be pending.
pub fn verifyOutbox(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !u64 {
    var db = try Store.open(io, allocator, path, account);
    defer db.close();
    var queue = try db.loadOutbox(allocator);
    defer queue.deinit();
    const entries = try queue.list(allocator);
    defer allocator.free(entries);
    for (entries, 1..) |entry, n| {
        var buf: [2][32]u8 = undefined;
        const message = outboxMessage(&buf, n);
        if (entry.position != n or entry.msgtype != message.msgtype) return error.PartialOutboxEntry;
        try expect(message.room_id, entry.room_id);
        try expect(message.transaction_id, entry.transaction_id);
        try expect(message.body, entry.body);
        if (entry.status == .pending and n == entries.len) return n - 1;
        if (entry.status != @as(matrix.Outbox.Status, if (n % 2 == 0) .failed else .sent)) return error.PartialOutboxEntry;
        var event_buf: [32]u8 = undefined;
        if (entry.event_id) |id| try expect(try std.fmt.bufPrint(&event_buf, "$sent{d}", .{n}), id);
    }
    return entries.len;
}

fn expect(expected: []const u8, actual: []const u8) error{PartialBatch}!void {
    if (!std.mem.eql(u8, expected, actual)) return error.PartialBatch;
}
