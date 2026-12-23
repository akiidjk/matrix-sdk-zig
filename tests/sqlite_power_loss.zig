//! Cuts the power at every point where SQLite waits for the disk, then checks that the database
//! reopens at a complete checkpoint with everything that `Store` reported as saved.
//!
//! SQLite runs on a disk in memory that forgets. What was written since the last sync of a file
//! survives in part: any 512-byte piece can be missing, in any order. Only a full sync counts, because
//! a plain `fsync` on macOS leaves the data in the cache of the drive.
const std = @import("std");
const Store = @import("matrix_sqlite").Store;
const matrix = @import("matrix");
const crash = @import("sqlite_crash.zig");

const gpa = std.heap.smp_allocator;
const piece = 512;

const Op = union(enum) {
    create: usize,
    delete: usize,
    write: struct { file: usize, offset: usize, bytes: []const u8 },
    truncate: struct { file: usize, size: usize },
    sync: usize,
    /// The number of rounds that `Store` reported as saved.
    saved: u64,
};

const File = struct {
    /// What the application reads.
    live: std.ArrayList(u8) = .empty,
    /// What certainly survives.
    durable: std.ArrayList(u8) = .empty,
    /// Writes and truncations since the last sync.
    pending: std.ArrayList(Op) = .empty,
    /// SQLite syncs the directory with the first sync of a new journal.
    new_name: bool = true,

    fn write(bytes: *std.ArrayList(u8), a: std.mem.Allocator, offset: usize, data: []const u8) !void {
        if (bytes.items.len < offset + data.len) try bytes.appendNTimes(a, 0, offset + data.len - bytes.items.len);
        @memcpy(bytes.items[offset..][0..data.len], data);
    }

    fn truncate(bytes: *std.ArrayList(u8), a: std.mem.Allocator, size: usize) !void {
        if (bytes.items.len < size) try bytes.appendNTimes(a, 0, size - bytes.items.len);
        bytes.shrinkRetainingCapacity(size);
    }
};

/// The names of a database and its journals. Other files are temporary and have no name.
const suffixes = [_][]const u8{ "", "-wal", "-journal" };
const Names = [suffixes.len]?usize;

const Loss = enum { everything, nothing, some };

const Disk = struct {
    arena: std.heap.ArenaAllocator = .init(gpa),
    files: std.ArrayList(File) = .empty,
    names: Names = @splat(null),
    durable_names: Names = @splat(null),
    log: ?*std.ArrayList(Op) = null,

    fn deinit(self: *Disk) void {
        self.arena.deinit();
    }

    fn do(self: *Disk, op: Op) !void {
        const a = self.arena.allocator();
        if (self.log) |log| try log.append(gpa, op);
        switch (op) {
            .create => |name| {
                try self.files.append(a, .{});
                if (name < suffixes.len) self.names[name] = self.files.items.len - 1;
            },
            .delete => |name| self.names[name] = null,
            .write => |w| {
                const file = &self.files.items[w.file];
                try File.write(&file.live, a, w.offset, w.bytes);
                try file.pending.append(a, op);
            },
            .truncate => |t| {
                const file = &self.files.items[t.file];
                try File.truncate(&file.live, a, t.size);
                try file.pending.append(a, op);
            },
            .sync => |index| {
                const file = &self.files.items[index];
                for (file.pending.items) |pending| try survive(file, a, pending, .nothing, undefined);
                file.pending.clearRetainingCapacity();
                if (file.new_name) self.durable_names = self.names;
                file.new_name = false;
            },
            .saved => {},
        }
    }

    fn survive(file: *File, a: std.mem.Allocator, op: Op, loss: Loss, random: std.Random) !void {
        switch (op) {
            .truncate => |t| if (loss == .nothing or random.boolean()) try File.truncate(&file.durable, a, t.size),
            .write => |w| {
                if (loss == .nothing) return File.write(&file.durable, a, w.offset, w.bytes);
                var start: usize = 0;
                while (start < w.bytes.len) {
                    const end = @min(w.bytes.len, start + piece - (w.offset + start) % piece);
                    if (random.boolean()) try File.write(&file.durable, a, w.offset + start, w.bytes[start..end]);
                    start = end;
                }
            },
            else => unreachable,
        }
    }

    /// What the disk holds when the power comes back.
    fn afterPowerLoss(self: *const Disk, loss: Loss, random: std.Random) !Disk {
        var disk: Disk = .{};
        errdefer disk.deinit();
        const a = disk.arena.allocator();
        for (&disk.names, self.names, self.durable_names) |*name, live, durable| {
            const index = switch (loss) {
                .everything => durable,
                .nothing => live,
                .some => if (random.boolean()) live else durable,
            } orelse continue;
            const old = &self.files.items[index];
            var file: File = .{ .new_name = false };
            try file.durable.appendSlice(a, old.durable.items);
            if (loss != .everything) for (old.pending.items) |op| try survive(&file, a, op, loss, random);
            try file.live.appendSlice(a, file.durable.items);
            name.* = disk.files.items.len;
            try disk.files.append(a, file);
        }
        disk.durable_names = disk.names;
        return disk;
    }
};

/// The disk that SQLite uses. A VFS has no other way to reach it.
var current: *Disk = undefined;

test "a power loss keeps every saved batch and never leaves a partial one" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    vfs.register();
    // `Store` creates and checks a real file, which stays empty.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try std.fmt.allocPrint(allocator, ".zig-cache/tmp/{s}/sync.db", .{tmp.sub_path});
    defer allocator.free(path);

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    vfs.written = arena.allocator();
    var log: std.ArrayList(Op) = .empty;
    defer log.deinit(gpa);
    {
        var disk: Disk = .{ .log = &log };
        defer disk.deinit();
        current = &disk;
        var entries: u64 = 0;
        var rounds: u64 = 0;
        // The first run is long enough for a checkpoint, and closing makes another one.
        for ([_]usize{ 21, 2 }) |count| {
            var db = try Store.open(io, allocator, path, crash.account);
            defer db.close();
            var store = try db.load(allocator);
            defer store.deinit();
            for (0..count) |_| {
                try crash.saveRound(allocator, &db, &store, &entries);
                rounds += 1;
                try disk.do(.{ .saved = rounds });
            }
        }
    }

    var prng = std.Random.DefaultPrng.init(std.testing.random_seed);
    var disk: Disk = .{};
    defer disk.deinit();
    var saved: u64 = 0;
    for (log.items, 0..) |op, index| {
        // Until the next sync more and more can be lost, so the moment before it covers the others.
        if (op == .sync or index == log.items.len - 1) for ([_]Loss{ .everything, .nothing, .some }) |loss| {
            errdefer std.debug.print("power loss at operation {d} of {d}, losing {t}, after {d} rounds\n", .{ index, log.items.len, loss, saved });
            var after = try disk.afterPowerLoss(loss, prng.random());
            defer after.deinit();
            current = &after;
            if (try crash.verify(io, allocator, path) < saved) return error.SavedBatchLost;
            if (try crash.verifyOutbox(io, allocator, path) < saved * crash.entries_per_round) return error.SavedOutboxEntryLost;
        };
        if (op == .saved) saved = op.saved;
        try disk.do(op);
    }
}

/// The part of the SQLite VFS interface that replaces the disk. Locks do nothing, because only one
/// connection is open at a time.
const vfs = struct {
    const Vfs = extern struct {
        version: c_int,
        file_size: c_int,
        max_path: c_int,
        next: ?*Vfs,
        name: [*:0]const u8,
        data: ?*anyopaque,
        open: *const fn (*Vfs, ?[*:0]const u8, *Handle, c_int, ?*c_int) callconv(.c) c_int,
        delete: *const fn (*Vfs, [*:0]const u8, c_int) callconv(.c) c_int,
        access: *const fn (*Vfs, [*:0]const u8, c_int, *c_int) callconv(.c) c_int,
        // Paths, libraries, randomness and time come from the original.
        rest: [9]?*const anyopaque,
    };
    const Methods = extern struct {
        version: c_int = 2,
        close: *const fn (*Handle) callconv(.c) c_int = close,
        read: *const fn (*Handle, [*]u8, c_int, i64) callconv(.c) c_int = read,
        write: *const fn (*Handle, [*]const u8, c_int, i64) callconv(.c) c_int = write,
        truncate: *const fn (*Handle, i64) callconv(.c) c_int = truncate,
        sync: *const fn (*Handle, c_int) callconv(.c) c_int = sync,
        size: *const fn (*Handle, *i64) callconv(.c) c_int = size,
        lock: *const fn (*Handle, c_int) callconv(.c) c_int = lock,
        unlock: *const fn (*Handle, c_int) callconv(.c) c_int = lock,
        check_reserved_lock: *const fn (*Handle, *c_int) callconv(.c) c_int = checkReservedLock,
        control: *const fn (*Handle, c_int, ?*anyopaque) callconv(.c) c_int = control,
        sector_size: *const fn (*Handle) callconv(.c) c_int = sectorSize,
        characteristics: *const fn (*Handle) callconv(.c) c_int = characteristics,
        shm_map: *const fn (*Handle, c_int, c_int, c_int, *?*anyopaque) callconv(.c) c_int = shmMap,
        shm_lock: *const fn (*Handle, c_int, c_int, c_int) callconv(.c) c_int = shmLock,
        shm_barrier: *const fn (*Handle) callconv(.c) void = shmBarrier,
        shm_unmap: *const fn (*Handle, c_int) callconv(.c) c_int = shmUnmap,
    };
    const Handle = extern struct { methods: ?*const Methods, file: usize };

    const ok = 0;
    const no_memory = 7;
    const not_found = 12;
    const cannot_open = 14;
    const short_read = 10 | (2 << 8);
    const open_create = 0x4;
    const sync_full = 0x3;
    const powersafe_overwrite = 0x1000;

    extern fn sqlite3_vfs_find(name: ?[*:0]const u8) *Vfs;
    extern fn sqlite3_vfs_register(vfs: *Vfs, default: c_int) c_int;

    const methods: Methods = .{};
    var instance: Vfs = undefined;
    /// Owns the bytes of `Op.write`.
    var written: std.mem.Allocator = undefined;
    var shared: [8]?*align(8) [32 * 1024]u8 = @splat(null);

    fn register() void {
        instance = sqlite3_vfs_find(null).*;
        instance.version = 1;
        instance.name = "power-loss";
        instance.file_size = @sizeOf(Handle);
        instance.open = open;
        instance.delete = delete;
        instance.access = access;
        std.debug.assert(sqlite3_vfs_register(&instance, 1) == ok);
    }

    fn nameIndex(path: [*:0]const u8) usize {
        const text = std.mem.span(path);
        for (suffixes[1..], 1..) |suffix, i| if (std.mem.endsWith(u8, text, suffix)) return i;
        return 0;
    }

    fn do(op: Op) c_int {
        current.do(op) catch return no_memory;
        return ok;
    }

    fn open(_: *Vfs, path: ?[*:0]const u8, handle: *Handle, flags: c_int, out_flags: ?*c_int) callconv(.c) c_int {
        handle.methods = null;
        const name = if (path) |p| nameIndex(p) else suffixes.len;
        const existing = if (name < suffixes.len) current.names[name] else null;
        handle.file = existing orelse blk: {
            // `Store` created the database itself.
            if (name != 0 and flags & open_create == 0) return cannot_open;
            if (do(.{ .create = name }) != ok) return no_memory;
            break :blk current.files.items.len - 1;
        };
        handle.methods = &methods;
        if (out_flags) |out| out.* = flags;
        return ok;
    }

    fn delete(_: *Vfs, path: [*:0]const u8, _: c_int) callconv(.c) c_int {
        return do(.{ .delete = nameIndex(path) });
    }

    fn access(_: *Vfs, path: [*:0]const u8, _: c_int, result: *c_int) callconv(.c) c_int {
        result.* = @intFromBool(current.names[nameIndex(path)] != null);
        return ok;
    }

    fn live(handle: *Handle) []u8 {
        return current.files.items[handle.file].live.items;
    }

    fn close(_: *Handle) callconv(.c) c_int {
        return ok;
    }

    fn read(handle: *Handle, buffer: [*]u8, len: c_int, offset: i64) callconv(.c) c_int {
        const out = buffer[0..@intCast(len)];
        const bytes = live(handle);
        const available = bytes[@min(bytes.len, @as(usize, @intCast(offset)))..];
        const count = @min(out.len, available.len);
        @memcpy(out[0..count], available[0..count]);
        @memset(out[count..], 0);
        return if (count == out.len) ok else short_read;
    }

    fn write(handle: *Handle, bytes: [*]const u8, len: c_int, offset: i64) callconv(.c) c_int {
        const copy = written.dupe(u8, bytes[0..@intCast(len)]) catch return no_memory;
        return do(.{ .write = .{ .file = handle.file, .offset = @intCast(offset), .bytes = copy } });
    }

    fn truncate(handle: *Handle, length: i64) callconv(.c) c_int {
        return do(.{ .truncate = .{ .file = handle.file, .size = @intCast(length) } });
    }

    fn sync(handle: *Handle, flags: c_int) callconv(.c) c_int {
        return if (flags & 0xf == sync_full) do(.{ .sync = handle.file }) else ok;
    }

    fn size(handle: *Handle, out: *i64) callconv(.c) c_int {
        out.* = @intCast(live(handle).len);
        return ok;
    }

    fn lock(_: *Handle, _: c_int) callconv(.c) c_int {
        return ok;
    }

    fn checkReservedLock(_: *Handle, out: *c_int) callconv(.c) c_int {
        out.* = 0;
        return ok;
    }

    fn control(_: *Handle, _: c_int, _: ?*anyopaque) callconv(.c) c_int {
        return not_found;
    }

    fn sectorSize(_: *Handle) callconv(.c) c_int {
        return 4096;
    }

    /// As SQLite assumes of real disks: a write never damages the bytes next to it.
    fn characteristics(_: *Handle) callconv(.c) c_int {
        return powersafe_overwrite;
    }

    fn shmMap(_: *Handle, index: c_int, region: c_int, extend: c_int, out: *?*anyopaque) callconv(.c) c_int {
        const slot = &shared[@intCast(index)];
        std.debug.assert(region == 32 * 1024);
        if (slot.* == null and extend != 0) {
            const memory = gpa.alignedAlloc(u8, .@"8", 32 * 1024) catch return no_memory;
            @memset(memory, 0);
            slot.* = memory[0 .. 32 * 1024];
        }
        out.* = @ptrCast(slot.*);
        return ok;
    }

    fn shmLock(_: *Handle, _: c_int, _: c_int, _: c_int) callconv(.c) c_int {
        return ok;
    }

    fn shmBarrier(_: *Handle) callconv(.c) void {}

    fn shmUnmap(_: *Handle, _: c_int) callconv(.c) c_int {
        for (&shared) |*slot| {
            if (slot.*) |memory| gpa.free(memory);
            slot.* = null;
        }
        return ok;
    }
};
