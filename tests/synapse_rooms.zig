//! Runs a room through its whole life on the disposable Synapse started by `infra/synapse/check.sh`:
//! creation, membership, a gap recovered into SQLite, typing, receipts and read markers.
const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;
const Account = @import("synapse_messaging.zig").Account;
const rooms = matrix.rooms;

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
const options: rooms.Options = .{ .timeout = timeout };

/// Reads the passwords of alice and bob from stdin, one per line.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.ExpectedBaseUrl;
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');

    var http = matrix.HttpClient.init(init.gpa, init.io);
    defer http.deinit();
    var alice: Account = undefined;
    try alice.init(init.gpa, &http, args[1], "alice", lines.next() orelse return error.MissingPassword);
    defer alice.deinit();
    var bob: Account = undefined;
    try bob.init(init.gpa, &http, args[1], "bob", lines.next() orelse return error.MissingPassword);
    defer bob.deinit();

    const random = matrix.send.newTransactionId(init.io);
    const dir = try std.fs.path.join(init.gpa, &.{ init.environ_map.get("TMPDIR") orelse "/tmp", &random });
    defer init.gpa.free(dir);
    try std.Io.Dir.cwd().createDir(init.io, dir, if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir);
    defer std.Io.Dir.cwd().deleteTree(init.io, dir) catch {};
    const path = try std.fs.path.join(init.gpa, &.{ dir, "rooms.db" });
    defer init.gpa.free(path);
    var db = try Store.open(init.io, init.gpa, path, .{
        .user_id = alice.session.user_id,
        .device_id = alice.session.device_id orelse return error.MissingDeviceId,
    });
    defer db.close();

    try live(init.io, &alice, &bob, &db);
    try alice.logout();
    try bob.logout();
}

fn live(io: std.Io, alice: *Account, bob: *Account, db: *Store) !void {
    const gpa = alice.gpa;
    const room_id = try expectRoom(try rooms.create(alice.http, gpa, alice.session, .{
        .name = "Synthetic room",
        .topic = "synthetic",
        .room_alias_name = "synthetic-room",
        .preset = .private_chat,
        .visibility = .private,
        .initial_state = &.{"{\"type\":\"org.example.synthetic\",\"state_key\":\"\",\"content\":{\"n\":1}}"},
    }, options));
    defer gpa.free(room_id);

    // The room is private, so bob needs the invite.
    const join: rooms.JoinRequest = .{ .room = "#synthetic-room:matrix.test", .via = &.{"matrix.test"}, .reason = "synthetic" };
    var refused = try rooms.join(bob.http, gpa, bob.session, join, options);
    defer refused.deinit(gpa);
    if (refused != .failed or refused.failed != .matrix_error or refused.failed.matrix_error.value.status != 403) return error.JoinNotRefused;
    try expectDone(gpa, try rooms.invite(alice.http, gpa, alice.session, .{ .room_id = room_id, .user_id = bob.session.user_id, .reason = "synthetic" }, options));
    try bob.syncUntil(room_id, .invite, null);
    const joined = try expectRoom(try rooms.join(bob.http, gpa, bob.session, join, options));
    defer gpa.free(joined);
    if (!std.mem.eql(u8, room_id, joined)) return error.WrongRoom;
    try bob.syncUntil(room_id, .join, "org.example.synthetic");

    var filter = try rooms.uploadFilter(alice.http, gpa, alice.session, "{\"room\":{\"timeline\":{\"limit\":2}}}", options);
    defer filter.deinit(gpa);
    if (filter != .filter_id) return error.FilterNotUploaded;
    try syncAndSave(alice, db, filter.filter_id);
    const before = blk: {
        var events = try db.timeline(gpa, room_id, null, 100);
        defer events.deinit();
        // The filter applies to the first sync of the room too.
        if (events.items.len != 2) return error.FilterIgnored;
        break :blk try gpa.dupe(u8, events.items[0].event_id);
    };
    defer gpa.free(before);

    var sent: [8][]u8 = undefined;
    var count: usize = 0;
    defer for (sent[0..count]) |id| gpa.free(id);
    while (count < sent.len) : (count += 1) {
        const id = matrix.send.newTransactionId(io);
        const sender = if (count % 2 == 0) alice else bob;
        sent[count] = try sender.send(room_id, &id, .text, "synthetic");
    }
    try syncAndSave(alice, db, filter.filter_id);
    try recoverGap(alice, db, room_id, before, &sent);

    const last = sent[sent.len - 1];
    try expectDone(gpa, try rooms.setTyping(bob.http, gpa, bob.session, .{ .room_id = room_id, .typing = true, .timeout_ms = 30_000 }, options));
    try expectSynced(alice, room_id, .ephemeral, "m.typing", bob.session.user_id);
    try expectDone(gpa, try rooms.setTyping(bob.http, gpa, bob.session, .{ .room_id = room_id, .typing = false }, options));
    try expectDone(gpa, try rooms.sendReceipt(bob.http, gpa, bob.session, .{ .room_id = room_id, .event_id = last, .thread_id = "main" }, options));
    try expectSynced(alice, room_id, .ephemeral, "m.receipt", bob.session.user_id);
    try expectDone(gpa, try rooms.sendReceipt(alice.http, gpa, alice.session, .{ .room_id = room_id, .event_id = sent[0], .kind = .read_private }, options));
    try expectSynced(alice, room_id, .ephemeral, "m.receipt", "m.read.private");
    try expectDone(gpa, try rooms.setReadMarkers(alice.http, gpa, alice.session, .{ .room_id = room_id, .fully_read = last, .read = last, .read_private = last }, options));
    try expectSynced(alice, room_id, .account_data, "m.fully_read", last);

    try expectDone(gpa, try rooms.leave(bob.http, gpa, bob.session, room_id, "synthetic", options));
    try bob.syncUntil(room_id, .leave, null);
    try expectDone(gpa, try rooms.leave(alice.http, gpa, alice.session, room_id, null, options));
}

/// Pages through the gap, then requires everything after `before` to be exactly `sent`, in order.
fn recoverGap(account: *Account, db: *Store, room_id: []const u8, before: []const u8, sent: []const []const u8) !void {
    const gpa = account.gpa;
    var pages: usize = 0;
    while (true) : (pages += 1) {
        var gaps = try db.gaps(gpa, room_id);
        defer gaps.deinit();
        if (gaps.items.len == 0) break;
        if (gaps.items.len != 1 or pages == 10) return error.UnexpectedGaps;
        const gap = gaps.items[0];
        var outcome = try matrix.messages.get(account.http, gpa, account.session, .{
            .room_id = room_id,
            .from = gap.to orelse return error.MissingToken,
            .dir = .backward,
            .to = gap.from,
            .limit = 4,
        }, .{ .timeout = timeout, .retry = .default });
        defer outcome.deinit(gpa);
        if (outcome != .received) return error.MessagesFailed;
        _ = try db.fillGap(gpa, room_id, gap, outcome.received.page().*);
    }
    if (pages < 2) return error.GapTooSmall;

    var events = try db.timeline(gpa, room_id, null, 100);
    defer events.deinit();
    if (events.items.len != sent.len + 2) return error.UnexpectedEventCount;
    for (sent, 1..) |id, age| {
        if (!std.mem.eql(u8, id, events.items[sent.len - age].event_id)) return error.WrongOrder;
    }
    if (!std.mem.eql(u8, before, events.items[sent.len].event_id)) return error.WrongOrder;
}

fn syncAndSave(account: *Account, db: *Store, filter: []const u8) !void {
    var outcome = try account.syncer.next(.{ .timeout_ms = 1000, .filter = filter, .timeout = timeout });
    defer outcome.deinit(account.gpa);
    if (outcome != .updated) return error.SyncFailed;
    try db.save(account.gpa, outcome.updated.changes);
}

/// Syncs until the room receives an event of this type that contains `text`.
fn expectSynced(account: *Account, room_id: []const u8, section: enum { ephemeral, account_data }, event_type: []const u8, text: []const u8) !void {
    for (0..10) |_| {
        var outcome = try account.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
        defer outcome.deinit(account.gpa);
        if (outcome != .updated) return error.SyncFailed;
        const room = outcome.updated.response.batch().rooms.join.map.get(room_id) orelse continue;
        const events = switch (section) {
            .ephemeral => room.ephemeral.events,
            .account_data => room.account_data.events,
        };
        for (events) |raw| {
            var event = try raw.decode(account.gpa);
            defer event.deinit();
            if (std.mem.eql(u8, event.value.event_type, event_type) and std.mem.find(u8, raw.bytes, text) != null) return;
        }
    }
    return error.EventNotSynced;
}

fn expectRoom(outcome: rooms.RoomOutcome) ![]u8 {
    switch (outcome) {
        .room_id => |id| return id,
        .failed => |reason| {
            var owned = reason;
            owned.deinit();
            return error.RoomActionFailed;
        },
    }
}

fn expectDone(gpa: std.mem.Allocator, outcome: rooms.Outcome) !void {
    var owned = outcome;
    defer owned.deinit(gpa);
    if (owned != .done) return error.RoomActionFailed;
}
