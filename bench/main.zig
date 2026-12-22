//! Costs of the offline paths that grow with an account. Each runs at two sizes, so a "per item"
//! that rises with the size shows a cost that grows faster than the data.
const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;
const harness = @import("harness.zig");

const Allocator = std.mem.Allocator;
const Harness = harness.Harness;
const Meter = harness.Meter;
const SyncStore = matrix.SyncStore;
const account: Store.Account = .{ .user_id = "@u0:example.org", .device_id = "BENCH" };
const directory = ".zig-cache/bench";
const db_path = directory ++ "/bench.db";

pub fn main(init: std.process.Init) !void {
    std.Io.Dir.cwd().deleteTree(init.io, directory) catch {};
    try std.Io.Dir.cwd().createDirPath(init.io, directory);
    defer std.Io.Dir.cwd().deleteTree(init.io, directory) catch {};
    try harness.main(init.io, all);
}

fn all(h: Harness) !void {
    for ([_]usize{ 50, 500 }) |rooms| try syncing(h, rooms);
    for ([_]usize{ 1_000, 10_000 }) |members| try largeRoom(h, members);
    for ([_]usize{ 1_000, 10_000 }) |events| try history(h, events);
    for ([_]usize{ 100, 1_000 }) |children| try space(h, children);
    for ([_]usize{ 1 << 20, 16 << 20 }) |size| try media(h, size);
}

fn event(w: *std.Io.Writer, id: usize, sender: usize, text: []const u8) !void {
    try w.print(
        \\{{"type":"m.room.message","event_id":"$e{d}:example.org","sender":"@u{d}:example.org","origin_server_ts":{d},"content":{{"msgtype":"m.text","body":"{s} {d}"}},"unsigned":{{"age":1234}}}}
    , .{ id, sender, 1_700_000_000_000 + id, text, id });
}

fn member(w: *std.Io.Writer, room: usize, user: usize) !void {
    try w.print(
        \\{{"type":"m.room.member","state_key":"@u{d}:example.org","event_id":"$m{d}-{d}:example.org","sender":"@u{d}:example.org","origin_server_ts":1700000000000,"content":{{"membership":"join","displayname":"User {d}","avatar_url":"mxc://example.org/avatar{d}"}}}}
    , .{ user, room, user, user, user, user });
}

/// An initial sync. Every room has `members` members, the usual state events and 20 messages.
fn initialSync(gpa: Allocator, rooms: usize, members: usize) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("{\"next_batch\":\"s0\",\"rooms\":{\"join\":{");
    for (0..rooms) |room| {
        if (room != 0) try w.writeByte(',');
        try w.print("\"!r{d}:example.org\":{{\"state\":{{\"events\":[", .{room});
        try w.print(
            \\{{"type":"m.room.create","state_key":"","event_id":"$c{d}:example.org","sender":"@u0:example.org","origin_server_ts":1,"content":{{"room_version":"11"}}}},
            \\{{"type":"m.room.power_levels","state_key":"","event_id":"$p{d}:example.org","sender":"@u0:example.org","origin_server_ts":1,"content":{{"users":{{"@u0:example.org":100}},"events_default":0,"state_default":50}}}},
            \\{{"type":"m.room.name","state_key":"","event_id":"$n{d}:example.org","sender":"@u0:example.org","origin_server_ts":1,"content":{{"name":"Room {d}"}}}}
        , .{ room, room, room, room });
        for (0..members) |user| {
            try w.writeByte(',');
            try member(w, room, user);
        }
        try w.writeAll("]},\"timeline\":{\"limited\":true,\"prev_batch\":\"p\",\"events\":[");
        for (0..20) |i| {
            if (i != 0) try w.writeByte(',');
            try event(w, room * 1000 + i, i % members, "Hello from the initial sync");
        }
        try w.writeAll("]}}");
    }
    try w.writeAll("}}}");
    return out.toOwnedSlice();
}

/// Ten new messages in the first room.
fn increment(gpa: Allocator, first_id: usize) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("{\"next_batch\":\"s0\",\"rooms\":{\"join\":{\"!r0:example.org\":{\"timeline\":{\"events\":[");
    for (0..10) |i| {
        if (i != 0) try w.writeByte(',');
        try event(w, first_id + i, 1, "Hello again");
    }
    try w.writeAll("]}}}}}");
    return out.toOwnedSlice();
}

fn removeDatabase(io: std.Io) void {
    for ([_][]const u8{ db_path, db_path ++ "-wal", db_path ++ "-shm" }) |path| std.Io.Dir.cwd().deleteFile(io, path) catch {};
}

const Syncing = struct { h: Harness, body: []const u8, batch: *const matrix.sync.Batch, store: *SyncStore, db: *Store, next_id: *usize };

fn syncing(h: Harness, rooms: usize) !void {
    const gpa = h.gpa;
    const body = try initialSync(gpa, rooms, 20);
    defer gpa.free(body);
    const doc = try matrix.sync.parseBatch(gpa, body);
    defer doc.deinit();
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    removeDatabase(h.io);
    var db = try Store.open(h.io, gpa, db_path, account);
    defer db.close();
    {
        var changes = try store.apply(null, &doc.value);
        defer changes.deinit();
        try db.save(gpa, changes);
    }
    var next_id: usize = 1_000_000;
    const ctx: Syncing = .{ .h = h, .body = body, .batch = &doc.value, .store = &store, .db = &db, .next_id = &next_id };

    try h.run("sync: parse, rooms", rooms, ctx, struct {
        fn run(c: Syncing, m: *Meter) !void {
            m.start();
            const parsed = try matrix.sync.parseBatch(c.h.gpa, c.body);
            m.stop();
            parsed.deinit();
        }
    }.run);
    try h.run("sync: apply initial, rooms", rooms, ctx, struct {
        fn run(c: Syncing, m: *Meter) !void {
            var fresh: SyncStore = .init(c.h.gpa);
            defer fresh.deinit();
            m.start();
            var changes = try fresh.apply(null, c.batch);
            m.stop();
            changes.deinit();
        }
    }.run);
    // Constant work, so these should not depend on the size of the account.
    try h.run(if (rooms == 50) "sync: 10 messages, 50 rooms" else "sync: 10 messages, 500 rooms", 10, ctx, struct {
        fn run(c: Syncing, m: *Meter) !void {
            const next = try increment(c.h.gpa, c.next_id.*);
            defer c.h.gpa.free(next);
            c.next_id.* += 10;
            m.start();
            const parsed = try matrix.sync.parseBatch(c.h.gpa, next);
            var changes = try c.store.apply("s0", &parsed.value);
            m.stop();
            defer parsed.deinit();
            defer changes.deinit();
            try c.db.save(c.h.gpa, changes);
        }
    }.run);
    try h.run(if (rooms == 50) "sqlite: 10 messages, 50 rooms" else "sqlite: 10 messages, 500 rooms", 10, ctx, struct {
        fn run(c: Syncing, m: *Meter) !void {
            const next = try increment(c.h.gpa, c.next_id.*);
            defer c.h.gpa.free(next);
            c.next_id.* += 10;
            const parsed = try matrix.sync.parseBatch(c.h.gpa, next);
            defer parsed.deinit();
            var changes = try c.store.apply("s0", &parsed.value);
            defer changes.deinit();
            m.start();
            try c.db.save(c.h.gpa, changes);
            m.stop();
        }
    }.run);
    try h.run("sqlite: load account, rooms", rooms, ctx, struct {
        fn run(c: Syncing, m: *Meter) !void {
            m.start();
            var loaded = try c.db.load(c.h.gpa);
            m.stop();
            loaded.deinit();
        }
    }.run);

    // Last, because it replaces the database file.
    const initial_path = directory ++ "/initial.db";
    try h.run("sqlite: save initial, rooms", rooms, ctx, struct {
        fn run(c: Syncing, m: *Meter) !void {
            for ([_][]const u8{ initial_path, initial_path ++ "-wal", initial_path ++ "-shm" }) |path| std.Io.Dir.cwd().deleteFile(c.h.io, path) catch {};
            var fresh_db = try Store.open(c.h.io, c.h.gpa, initial_path, account);
            defer fresh_db.close();
            var fresh: SyncStore = .init(c.h.gpa);
            defer fresh.deinit();
            var changes = try fresh.apply(null, c.batch);
            defer changes.deinit();
            m.start();
            try fresh_db.save(c.h.gpa, changes);
            m.stop();
        }
    }.run);
}

const LargeRoom = struct { h: Harness, store: *SyncStore, room: *const SyncStore.Room, own_user: matrix.UserId, message: matrix.Event, ruleset: matrix.push_rules.Ruleset, context: matrix.push_rules.Context, redaction: *const matrix.sync.Batch };

fn largeRoom(h: Harness, members: usize) !void {
    const gpa = h.gpa;
    const body = try initialSync(gpa, 1, members);
    defer gpa.free(body);
    const doc = try matrix.sync.parseBatch(gpa, body);
    defer doc.deinit();
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    var changes = try store.apply(null, &doc.value);
    changes.deinit();

    var message = try doc.value.rooms.join.map.get("!r0:example.org").?.timeline.events[5].decode(gpa);
    defer message.deinit();
    const rules = try matrix.parseJson(gpa,
        \\{"global":{"override":[{"rule_id":".m.rule.master","default":true,"enabled":false,"actions":[],"conditions":[]}],"content":[{"rule_id":"word","default":false,"enabled":true,"actions":["notify"],"pattern":"urgent*thing"}],"room":[],"sender":[],"underride":[{"rule_id":".m.rule.message","default":true,"enabled":true,"actions":["notify"],"conditions":[{"kind":"event_match","key":"type","pattern":"m.room.message"}]}]}}
    );
    defer rules.deinit();
    const redaction = try matrix.sync.parseBatch(gpa,
        \\{"next_batch":"s0","rooms":{"join":{"!r0:example.org":{"timeline":{"events":[{"type":"m.room.redaction","event_id":"$x:example.org","sender":"@u0:example.org","redacts":"$unknown:example.org","content":{"redacts":"$unknown:example.org"}}]}}}}}
    );
    defer redaction.deinit();
    const own_user = try matrix.UserId.parse(account.user_id);
    const room = store.room("!r0:example.org").?;
    var context = try matrix.push_rules.roomContext(gpa, room, "!r0:example.org", own_user);
    defer context.arena.deinit();
    const ctx: LargeRoom = .{ .h = h, .store = &store, .room = room, .own_user = own_user, .message = message.value, .ruleset = try .parse(rules.value), .context = context.context, .redaction = &redaction.value };

    try h.run("push: room context, members", members, ctx, struct {
        fn run(c: LargeRoom, m: *Meter) !void {
            m.start();
            var built = try matrix.push_rules.roomContext(c.h.gpa, c.room, "!r0:example.org", c.own_user);
            m.stop();
            built.arena.deinit();
        }
    }.run);
    try h.run("push: evaluate 1000 messages", 1000, ctx, struct {
        fn run(c: LargeRoom, m: *Meter) !void {
            m.start();
            for (0..1000) |_| std.mem.doNotOptimizeAway(matrix.push_rules.evaluate(c.ruleset, c.message, c.context));
            m.stop();
        }
    }.run);
    try h.run("permissions: check 100 sends", 100, ctx, struct {
        fn run(c: LargeRoom, m: *Meter) !void {
            m.start();
            for (0..100) |_| std.mem.doNotOptimizeAway(try matrix.permissions.check(c.h.gpa, c.room, c.own_user, c.own_user, .{ .send_message = "m.room.message" }));
            m.stop();
        }
    }.run);
    try h.run("sync: one redaction, members", members, ctx, struct {
        fn run(c: LargeRoom, m: *Meter) !void {
            m.start();
            var applied = try c.store.apply("s0", c.redaction);
            m.stop();
            applied.deinit();
        }
    }.run);
}

const History = struct { h: Harness, values: []const std.json.Value, body: []const u8, db: *Store };

fn history(h: Harness, count: usize) !void {
    const gpa = h.gpa;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    // One in five events edits, reacts to or answers an earlier one.
    try w.writeAll("{\"start\":\"a\",\"chunk\":[");
    for (0..count) |i| {
        if (i != 0) try w.writeByte(',');
        if (i % 5 != 4) {
            try event(w, i, i % 7, "Some history");
            continue;
        }
        const relation = switch (i / 5 % 3) {
            0 => "\"msgtype\":\"m.text\",\"body\":\"* new\",\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"new\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",",
            1 => "\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"key\":\"+\",",
            else => "\"msgtype\":\"m.text\",\"body\":\"In a thread\",\"m.relates_to\":{\"rel_type\":\"m.thread\",",
        };
        try w.print(
            \\{{"type":"{s}","event_id":"$e{d}:example.org","sender":"@u{d}:example.org","origin_server_ts":{d},"content":{{{s}"event_id":"$e{d}:example.org"}}}}}}
        , .{ if (i / 5 % 3 == 1) "m.reaction" else "m.room.message", i, (i - 4) % 7, 1_700_000_000_000 + i, relation, i - 4 });
    }
    try w.writeAll("]}");
    const doc = try matrix.parseJson(gpa, out.written());
    defer doc.deinit();

    // The same history saved in batches of 50.
    removeDatabase(h.io);
    var db = try Store.open(h.io, gpa, db_path, account);
    defer db.close();
    {
        const page = try matrix.messages.parsePage(gpa, out.written());
        defer page.deinit();
        var store: SyncStore = .init(gpa);
        defer store.deinit();
        var events = page.value.chunk;
        while (events.len != 0) {
            const taken = events[0..@min(50, events.len)];
            events = events[taken.len..];
            var batch: matrix.sync.Batch = .{ .next_batch = "s0" };
            defer batch.rooms.join.map.deinit(gpa);
            try batch.rooms.join.map.put(gpa, "!r0:example.org", .{ .timeline = .{ .events = taken } });
            var changes = try store.apply(store.next_batch, &batch);
            defer changes.deinit();
            try db.save(gpa, changes);
        }
    }
    const ctx: History = .{ .h = h, .values = doc.value.object.get("chunk").?.array.items, .body = out.written(), .db = &db };

    try h.run("messages: parse and decode, events", count, ctx, struct {
        fn run(c: History, m: *Meter) !void {
            m.start();
            const page = try matrix.messages.parsePage(c.h.gpa, c.body);
            for (page.value.chunk) |raw| {
                var decoded = try raw.decode(c.h.gpa);
                decoded.deinit();
            }
            m.stop();
            page.deinit();
        }
    }.run);
    try h.run("relations: build view, events", count, ctx, struct {
        fn run(c: History, m: *Meter) !void {
            m.start();
            var view = try matrix.RelationView.init(c.h.gpa, c.values);
            m.stop();
            view.deinit();
        }
    }.run);
    try h.run(if (count == 1_000) "sqlite: last 50 of 1000 events" else "sqlite: last 50 of 10000 events", 50, ctx, struct {
        fn run(c: History, m: *Meter) !void {
            m.start();
            var page = try c.db.timeline(c.h.gpa, "!r0:example.org", null, 50);
            m.stop();
            std.debug.assert(page.items.len == 50);
            page.deinit();
        }
    }.run);
}

const Space = struct { h: Harness, store: *const SyncStore };

/// A space with `children` rooms, all joined.
fn space(h: Harness, children: usize) !void {
    const gpa = h.gpa;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    try w.writeAll(
        \\{"next_batch":"s0","rooms":{"join":{"!space:example.org":{"state":{"events":[{"type":"m.room.create","state_key":"","event_id":"$c:example.org","sender":"@u0:example.org","origin_server_ts":1,"content":{"type":"m.space","room_version":"11"}}
    );
    for (0..children) |i| try w.print(
        \\,{{"type":"m.space.child","state_key":"!r{d}:example.org","event_id":"$s{d}:example.org","sender":"@u0:example.org","origin_server_ts":{d},"content":{{"via":["example.org"]}}}}
    , .{ i, i, i + 1 });
    try w.writeAll("]}}");
    for (0..children) |i| try w.print(
        \\,"!r{d}:example.org":{{"state":{{"events":[{{"type":"m.room.create","state_key":"","event_id":"$c{d}:example.org","sender":"@u0:example.org","origin_server_ts":1,"content":{{"room_version":"11"}}}}]}}}}
    , .{ i, i });
    try w.writeAll("}}}");
    const doc = try matrix.sync.parseBatch(gpa, out.written());
    defer doc.deinit();
    var store: SyncStore = .init(gpa);
    defer store.deinit();
    var changes = try store.apply(null, &doc.value);
    changes.deinit();

    try h.run("spaces: walk, children", children, Space{ .h = h, .store = &store }, struct {
        fn run(c: Space, m: *Meter) !void {
            m.start();
            var tree = try matrix.spaces.walk(c.h.gpa, c.store, "!space:example.org", .{});
            m.stop();
            tree.deinit();
        }
    }.run);
}

const Media = struct { h: Harness, plain: []const u8, encrypted: *const matrix.encrypted_media.EncryptAllocResult, cache: *matrix.MediaCache, key: matrix.MediaCache.Key };

/// Items are bytes in MiB.
fn media(h: Harness, size: usize) !void {
    const gpa = h.gpa;
    const plain = try gpa.alloc(u8, size);
    defer gpa.free(plain);
    @memset(plain, 0x5a);
    var encrypted = try matrix.encrypted_media.encryptAlloc(gpa, h.io, plain);
    defer encrypted.deinit(gpa);
    var cache = try matrix.MediaCache.open(gpa, h.io, directory ++ "/media", .{ .max_bytes = 256 << 20, .max_entry_bytes = 64 << 20 });
    defer cache.deinit();
    const ctx: Media = .{ .h = h, .plain = plain, .encrypted = &encrypted, .cache = &cache, .key = .{ .original = try .parse("mxc://example.org/bench") } };
    const mib = size >> 20;

    try h.run("media: encrypt, MiB", mib, ctx, struct {
        fn run(c: Media, m: *Meter) !void {
            m.start();
            var result = try matrix.encrypted_media.encryptAlloc(c.h.gpa, c.h.io, c.plain);
            m.stop();
            result.deinit(c.h.gpa);
        }
    }.run);
    try h.run("media: verify and decrypt, MiB", mib, ctx, struct {
        fn run(c: Media, m: *Meter) !void {
            m.start();
            const result = try matrix.encrypted_media.decryptAlloc(c.h.gpa, c.encrypted.material, c.encrypted.ciphertext);
            m.stop();
            c.h.gpa.free(result);
        }
    }.run);
    try h.run("cache: write, MiB", mib, ctx, struct {
        fn run(c: Media, m: *Meter) !void {
            m.start();
            _ = try c.cache.put(c.h.io, c.key, "image/png", c.plain, null);
            m.stop();
        }
    }.run);
    try h.run("cache: read, MiB", mib, ctx, struct {
        fn run(c: Media, m: *Meter) !void {
            m.start();
            var blob = (try c.cache.getAlloc(c.h.gpa, c.h.io, c.key, 64 << 20)).?;
            m.stop();
            blob.deinit(c.h.gpa);
        }
    }.run);
}
