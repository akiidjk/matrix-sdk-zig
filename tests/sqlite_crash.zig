//! Kills a process that saves batches without pause, then checks that the database reopens at a
//! complete checkpoint. This covers process death, not power loss.
const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;

const account: Store.Account = .{ .user_id = "@alice:example.org", .device_id = "SYNTHDEV" };
const events_per_batch = 50;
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

/// Saves batches forever and prints one byte after each commit.
fn child(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !void {
    var db = try Store.open(io, allocator, path, account);
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    const stdout = std.Io.File.stdout();
    while (true) {
        const body = try writeBatch(allocator, try checkpoint(store) + 1);
        defer allocator.free(body);
        const doc = try matrix.sync.parseBatch(allocator, body);
        defer doc.deinit();
        var changes = try store.apply(store.next_batch, &doc.value);
        defer changes.deinit();
        try db.save(changes);
        try stdout.writeStreamingAll(io, ".");
    }
}

fn checkpoint(store: matrix.SyncStore) !u64 {
    return if (store.next_batch) |token| std.fmt.parseInt(u64, token, 10) else 0;
}

/// Batch `n` touches every table, so a partial write is visible as a wrong count or value.
fn writeBatch(allocator: std.mem.Allocator, n: u64) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    const w = &out.writer;
    try w.print(
        \\{{"next_batch":"{d}","account_data":{{"events":[{{"type":"n","content":{{"n":{d}}}}}]}},"to_device":{{"events":[{{"n":{d}}}]}},
        \\"rooms":{{"join":{{"!r":{{"unread_notifications":{{"notification_count":{d}}},"state":{{"events":[{{"type":"n","state_key":"","content":{{"n":{d}}}}}]}},
        \\"timeline":{{"limited":true,"prev_batch":"p","events":[
    , .{ n, n, n, n, n });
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
        // Land at a random point of one of the next saves.
        try io.sleep(.fromMicroseconds(prng.random().uintLessThan(u16, 5000)), .awake);
        process.kill(io);

        const found = try verify(io, allocator, db_path);
        if (found < saved + commits) return error.CommittedBatchLost;
        saved = found;
    }
}

/// Returns the checkpoint after checking that every table agrees with it.
fn verify(io: std.Io, allocator: std.mem.Allocator, path: []const u8) !u64 {
    var db = try Store.open(io, allocator, path, account);
    defer db.close();
    var store = try db.load(allocator);
    defer store.deinit();
    const n = try checkpoint(store);

    const room = store.room("!r") orelse return error.PartialBatch;
    if (room.notification_count != n) return error.PartialBatch;
    var buf: [64]u8 = undefined;
    const global = try std.fmt.bufPrint(&buf, "{{\"type\":\"n\",\"content\":{{\"n\":{d}}}}}", .{n});
    if (!std.mem.eql(u8, store.account_data.get(.{ .event_type = "n" }).?.bytes, global)) return error.PartialBatch;
    const state = try std.fmt.bufPrint(&buf, "{{\"type\":\"n\",\"state_key\":\"\",\"content\":{{\"n\":{d}}}}}", .{n});
    if (!std.mem.eql(u8, room.stateEvent("n", "").?.bytes, state)) return error.PartialBatch;

    var messages = try db.toDevice(allocator);
    defer messages.deinit();
    if (messages.items.len != n) return error.PartialBatch;
    var events = try db.timeline(allocator, "!r", null, std.math.maxInt(u32));
    defer events.deinit();
    if (events.items.len != n * events_per_batch) return error.PartialBatch;
    var gaps = try db.gaps(allocator, "!r");
    defer gaps.deinit();
    // The first batch creates the room, so it has no gap.
    if (gaps.items.len != n - 1) return error.PartialBatch;
    return n;
}
