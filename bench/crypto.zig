//! Costs of the Rust backend across the C ABI, with the encrypted SQLite store that applications use.
//! Allocations count only the Zig side.
const std = @import("std");
const crypto = @import("matrix_crypto");
const harness = @import("harness.zig");

const Harness = harness.Harness;
const Meter = harness.Meter;
const directory = ".zig-cache/bench-crypto";
const alice = "@alice:example.org";
const room = "!bench:example.org";
const content = "{\"msgtype\":\"m.text\",\"body\":\"A message of ordinary length for the benchmark\"}";

pub fn main(init: std.process.Init) !void {
    std.Io.Dir.cwd().deleteTree(init.io, directory) catch {};
    try std.Io.Dir.cwd().createDirPath(init.io, directory);
    defer std.Io.Dir.cwd().deleteTree(init.io, directory) catch {};
    try harness.main(init.io, all);
}

const Context = struct { h: Harness, machine: *crypto.Machine, event: []const u8 };

fn all(h: Harness) !void {
    const machine = try crypto.Machine.openSqlite(directory ++ "/store", "synthetic-bench-passphrase", alice, "BENCH");
    defer machine.deinit() catch @panic("crypto shutdown failed");
    h.gpa.free(try machine.shareRoomKey(h.gpa, room, "[\"" ++ alice ++ "\"]"));
    const encrypted = try machine.encryptRoomEvent(h.gpa, room, "m.room.message", content);
    defer h.gpa.free(encrypted);
    const event = try std.fmt.allocPrint(h.gpa,
        \\{{"type":"m.room.encrypted","event_id":"$bench:example.org","sender":"{s}","room_id":"{s}","origin_server_ts":1700000000000,"content":{s}}}
    , .{ alice, room, encrypted });
    defer h.gpa.free(event);
    const ctx: Context = .{ .h = h, .machine = machine, .event = event };

    try h.run("crypto: encrypt event", 1, ctx, struct {
        fn run(c: Context, m: *Meter) !void {
            // Rotates the session after 100 messages, outside the measurement.
            c.h.gpa.free(try c.machine.shareRoomKey(c.h.gpa, room, "[\"" ++ alice ++ "\"]"));
            m.start();
            const result = try c.machine.encryptRoomEvent(c.h.gpa, room, "m.room.message", content);
            m.stop();
            c.h.gpa.free(result);
        }
    }.run);
    try h.run("crypto: decrypt event", 1, ctx, struct {
        fn run(c: Context, m: *Meter) !void {
            m.start();
            const result = try c.machine.decryptRoomEvent(c.h.gpa, room, c.event);
            m.stop();
            c.h.gpa.free(result);
        }
    }.run);
    try h.run("crypto: empty sync", 1, ctx, struct {
        fn run(c: Context, m: *Meter) !void {
            m.start();
            const result = try c.machine.receiveSyncChanges(c.h.gpa, .{});
            m.stop();
            c.h.gpa.free(result);
        }
    }.run);
}
