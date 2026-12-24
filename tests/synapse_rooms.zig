//! Runs a room through its whole life on the disposable Synapse started by `infra/synapse/check.sh`:
//! creation, membership, gaps recovered into SQLite, typing, receipts and read markers.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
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
    try alice.init(init.gpa, &http, args[1], accounts.alice, lines.next() orelse return error.MissingPassword);
    defer alice.deinit();
    var bob: Account = undefined;
    try bob.init(init.gpa, &http, args[1], accounts.bob, lines.next() orelse return error.MissingPassword);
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

    try profileRound(&alice, &bob);
    try live(init.io, &alice, &bob, &db);
    try alice.logout();
    try bob.logout();
}

fn profileRound(alice: *Account, bob: *Account) !void {
    const profile = matrix.profile;
    const gpa = alice.gpa;
    const avatar = try matrix.MxcUri.parse("mxc://" ++ accounts.server ++ "/synthetic");
    const fields = [_]struct { []const u8, profile.Field }{
        .{ "displayname", .{ .display_name = "Synthetic \u{1f642}" } },
        .{ "avatar_url", .{ .avatar_url = avatar } },
        .{ "m.tz", .{ .time_zone = "Europe/Rome" } },
        .{ "org.example.synthetic", .{ .custom = .{ .key = "org.example.synthetic", .value = "{\"n\":1}" } } },
    };
    for (fields) |field| try expectDone(gpa, try profile.set(alice.http, gpa, &alice.session, field[1], .{ .timeout = timeout }));
    {
        var outcome = try profile.get(bob.http, gpa, &bob.session, alice.session.user_id, .{ .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .profile) return error.ProfileNotRead;
        const found = outcome.profile;
        if (!std.mem.eql(u8, found.display_name orelse "", fields[0][1].display_name)) return error.WrongDisplayName;
        if (!std.mem.eql(u8, (found.avatar_url orelse return error.WrongAvatar).bytes, avatar.bytes)) return error.WrongAvatar;
        if (!std.mem.eql(u8, found.time_zone orelse "", "Europe/Rome")) return error.WrongTimeZone;
        const custom = found.raw.object.get("org.example.synthetic") orelse return error.WrongCustomField;
        if (custom != .object or custom.object.count() != 1 or custom.object.get("n") == null) return error.WrongCustomField;
    }
    for (fields) |field| try expectDone(gpa, try profile.delete(alice.http, gpa, &alice.session, field[0], .{ .timeout = timeout }));
    var outcome = try profile.get(bob.http, gpa, &bob.session, alice.session.user_id, .{ .timeout = timeout });
    defer outcome.deinit(gpa);
    // Synapse answers so for a profile without fields.
    if (outcome == .not_found) return;
    if (outcome != .profile) return error.ProfileNotRead;
    for (fields) |field| if (outcome.profile.raw.object.get(field[0])) |left| if (left != .null) return error.FieldNotDeleted;
}

fn live(io: std.Io, alice: *Account, bob: *Account, db: *Store) !void {
    const gpa = alice.gpa;
    // An alias outlives the room on a real server.
    var random: [8]u8 = undefined;
    io.random(&random);
    const alias = "synthetic-" ++ std.fmt.bytesToHex(random, .lower);
    const room_id = try expectRoom(try rooms.create(alice.http, gpa, &alice.session, .{
        .name = "Synthetic room",
        .topic = "synthetic",
        .room_alias_name = alias,
        .preset = .private_chat,
        .visibility = .private,
        .initial_state = &.{"{\"type\":\"org.example.synthetic\",\"state_key\":\"\",\"content\":{\"n\":1}}"},
    }, options));
    defer gpa.free(room_id);

    // The room is private, so bob needs the invite.
    const join: rooms.JoinRequest = .{ .room = "#" ++ alias ++ ":" ++ accounts.server, .via = &.{accounts.server}, .reason = "synthetic" };
    var refused = try rooms.join(bob.http, gpa, &bob.session, join, options);
    defer refused.deinit(gpa);
    if (refused != .failed or refused.failed != .matrix_error or refused.failed.matrix_error.value.status != 403) return error.JoinNotRefused;
    try expectDone(gpa, try rooms.invite(alice.http, gpa, &alice.session, .{ .room_id = room_id, .user_id = bob.session.user_id, .reason = "synthetic" }, options));
    try bob.syncUntil(room_id, .invite, null);
    const joined = try expectRoom(try rooms.join(bob.http, gpa, &bob.session, join, options));
    defer gpa.free(joined);
    if (!std.mem.eql(u8, room_id, joined)) return error.WrongRoom;
    try bob.syncUntil(room_id, .join, "org.example.synthetic");
    try directoryRound(io, alice, bob, room_id, alias);

    var filter = try rooms.uploadFilter(alice.http, gpa, &alice.session, "{\"room\":{\"timeline\":{\"limit\":2}}}", options);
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
    try expectDone(gpa, try rooms.setTyping(bob.http, gpa, &bob.session, .{ .room_id = room_id, .typing = true, .timeout_ms = 30_000 }, options));
    try expectSynced(alice, room_id, .{ .typing = bob.session.user_id });
    try expectDone(gpa, try rooms.setTyping(bob.http, gpa, &bob.session, .{ .room_id = room_id, .typing = false }, options));
    try expectDone(gpa, try rooms.sendReceipt(bob.http, gpa, &bob.session, .{ .room_id = room_id, .event_id = last, .thread_id = "main" }, options));
    try expectSynced(alice, room_id, .{ .receipt = .{ .event_id = last, .kind = "m.read", .user_id = bob.session.user_id, .thread_id = "main" } });
    // Not an event before alice's own last message: Tuwunel ignores a receipt that moves back.
    try expectDone(gpa, try rooms.sendReceipt(alice.http, gpa, &alice.session, .{ .room_id = room_id, .event_id = last, .kind = .read_private }, options));
    try expectSynced(alice, room_id, .{ .receipt = .{ .event_id = last, .kind = "m.read.private", .user_id = alice.session.user_id, .thread_id = null } });
    try expectDone(gpa, try rooms.setReadMarkers(alice.http, gpa, &alice.session, .{ .room_id = room_id, .fully_read = last, .read = last, .read_private = last }, options));
    try expectSynced(alice, room_id, .{ .fully_read = last });

    try expectDone(gpa, try rooms.leave(bob.http, gpa, &bob.session, room_id, "synthetic", options));
    try bob.syncUntil(room_id, .leave, null);
    try expectDone(gpa, try rooms.leave(alice.http, gpa, &alice.session, room_id, null, options));
}

/// Creates, resolves, lists and deletes a second alias of the room, whose canonical alias is
/// `#name`. Then publishes a public room, finds it by its random name and unpublishes it.
fn directoryRound(io: std.Io, alice: *Account, bob: *Account, room_id: []const u8, name: []const u8) !void {
    const gpa = alice.gpa;
    const directory = matrix.directory;
    const found: directory.Options = .{ .timeout = timeout };
    const extra = try std.fmt.allocPrint(gpa, "#{s}-extra:{s}", .{ name, accounts.server });
    defer gpa.free(extra);
    const canonical = try std.fmt.allocPrint(gpa, "#{s}:{s}", .{ name, accounts.server });
    defer gpa.free(canonical);

    try expectDone(gpa, try directory.createAlias(alice.http, gpa, &alice.session, extra, room_id, found));
    errdefer expectDone(gpa, directory.deleteAlias(alice.http, gpa, &alice.session, extra, found) catch .done) catch {};
    {
        var resolved = try directory.resolveAlias(bob.http, gpa, &bob.session, extra, found);
        defer resolved.deinit(gpa);
        if (resolved != .resolved or !std.mem.eql(u8, resolved.resolved.room_id, room_id)) return error.WrongAlias;
        var listed = try directory.localAliases(alice.http, gpa, &alice.session, room_id, found);
        defer listed.deinit(gpa);
        if (listed != .aliases) return error.AliasesNotListed;
        for ([_][]const u8{ canonical, extra }) |expected| {
            for (listed.aliases.items) |alias| {
                if (std.mem.eql(u8, alias, expected)) break;
            } else return error.AliasNotListed;
        }
    }
    try expectDone(gpa, try directory.deleteAlias(alice.http, gpa, &alice.session, extra, found));
    var gone = try directory.resolveAlias(bob.http, gpa, &bob.session, extra, found);
    defer gone.deinit(gpa);
    if (gone != .failed or gone.failed != .matrix_error or gone.failed.matrix_error.value.status != 404) return error.AliasNotDeleted;

    // Synapse lists only rooms that can be joined or knocked on without an invite, or are world readable.
    const open = try expectRoom(try rooms.create(alice.http, gpa, &alice.session, .{ .name = name, .preset = .public_chat }, options));
    defer gpa.free(open);
    defer expectDone(gpa, rooms.leave(alice.http, gpa, &alice.session, open, null, options) catch .done) catch {};
    var published = try directory.setVisibility(alice.http, gpa, &alice.session, open, .public, found);
    defer published.deinit(gpa);
    // A real server may reserve its room list for administrators.
    if (!accounts.is_synapse and published == .failed and published.failed == .matrix_error and published.failed.matrix_error.value.status == 403) return;
    if (published != .done) return error.NotPublished;
    errdefer expectDone(gpa, directory.setVisibility(alice.http, gpa, &alice.session, open, .private, found) catch .done) catch {};
    try expectVisibility(alice, open, .public);
    // The server indexes the room list in the background.
    for (0..20) |_| {
        if (try isListed(bob, open, name)) break;
        try io.sleep(.fromMilliseconds(500), .awake);
    } else return error.PublishedRoomNotFound;
    try expectDone(gpa, try directory.setVisibility(alice.http, gpa, &alice.session, open, .private, found));
    try expectVisibility(alice, open, .private);
    if (try isListed(bob, open, name)) return error.RoomStillListed;
}

fn expectVisibility(account: *Account, room_id: []const u8, expected: rooms.Visibility) !void {
    var outcome = try matrix.directory.getVisibility(account.http, account.gpa, &account.session, room_id, .{ .timeout = timeout });
    defer outcome.deinit(account.gpa);
    if (outcome != .visibility or outcome.visibility != expected) return error.WrongVisibility;
}

fn isListed(account: *Account, room_id: []const u8, search_term: []const u8) !bool {
    var outcome = try matrix.directory.publicRooms(account.http, account.gpa, &account.session, .{ .search_term = search_term }, .{ .timeout = timeout });
    defer outcome.deinit(account.gpa);
    if (outcome != .page or outcome.page.malformed_rooms != 0) return error.RoomListFailed;
    for (outcome.page.rooms) |room| if (std.mem.eql(u8, room.room_id.bytes, room_id)) return true;
    return false;
}

/// Pages through the gap, then requires everything after `before` to be exactly `sent`, in order.
fn recoverGap(account: *Account, db: *Store, room_id: []const u8, before: []const u8, sent: []const []const u8) !void {
    const gpa = account.gpa;
    // The room was new to this device, so the first gap holds its history before the first window.
    var earlier = blk: {
        var gaps = try db.gaps(gpa, room_id);
        defer gaps.deinit();
        if (gaps.items.len != 2 or gaps.items[0].from.len != 0) return error.UnexpectedGaps;
        var outcome = try matrix.messages.get(account.http, gpa, &account.session, .{
            .room_id = room_id,
            .from = gaps.items[0].to orelse return error.MissingToken,
            .dir = .backward,
            .limit = 100,
        }, .{ .timeout = timeout, .retry = .default });
        errdefer outcome.deinit(gpa);
        if (outcome != .received) return error.MessagesFailed;
        break :blk outcome;
    };
    defer earlier.deinit(gpa);
    const older = earlier.received.page().chunk;
    // More history than one page below, ending where the room starts.
    if (older.len <= 4) return error.HistoryTooShort;

    var pages: usize = 0;
    while (true) : (pages += 1) {
        var gaps = try db.gaps(gpa, room_id);
        defer gaps.deinit();
        if (gaps.items.len == 0) break;
        if (pages == 20) return error.UnexpectedGaps;
        // Newest first, so the messages that sync skipped come back before the earlier history.
        const gap = gaps.items[gaps.items.len - 1];
        var outcome = try matrix.messages.get(account.http, gpa, &account.session, .{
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
    if (events.items.len != older.len + 2 + sent.len) return error.UnexpectedEventCount;
    for (sent, 1..) |id, age| {
        if (!std.mem.eql(u8, id, events.items[sent.len - age].event_id)) return error.WrongOrder;
    }
    if (!std.mem.eql(u8, before, events.items[sent.len].event_id)) return error.WrongOrder;
    // Both are newest first, and `timeline` holds each event ID once.
    for (older, events.items[sent.len + 2 ..]) |raw, saved| {
        const id = try raw.eventIdAlloc(gpa) orelse return error.WrongOrder;
        defer gpa.free(id);
        if (!std.mem.eql(u8, id, saved.event_id)) return error.WrongOrder;
    }
    const Header = struct { type: []const u8 };
    const start = try std.json.parseFromSlice(Header, gpa, older[older.len - 1].bytes, .{ .ignore_unknown_fields = true });
    defer start.deinit();
    if (!std.mem.eql(u8, start.value.type, "m.room.create")) return error.HistoryIncomplete;
}

fn syncAndSave(account: *Account, db: *Store, filter: []const u8) !void {
    var outcome = try account.syncer.next(.{ .timeout_ms = 1000, .filter = filter, .timeout = timeout });
    defer outcome.deinit(account.gpa);
    if (outcome != .updated) return error.SyncFailed;
    try db.save(account.gpa, outcome.updated.changes);
}

const Expected = union(enum) {
    /// The only user typing.
    typing: []const u8,
    receipt: struct { event_id: []const u8, kind: []const u8, user_id: []const u8, thread_id: ?[]const u8 },
    /// The event ID of the marker.
    fully_read: []const u8,

    fn matches(self: Expected, event_type: []const u8, content: std.json.ObjectMap) bool {
        switch (self) {
            .typing => |user_id| {
                if (!std.mem.eql(u8, event_type, "m.typing")) return false;
                const users = content.get("user_ids") orelse return false;
                return users == .array and users.array.items.len == 1 and isString(users.array.items[0], user_id);
            },
            .receipt => |receipt| {
                if (!std.mem.eql(u8, event_type, "m.receipt")) return false;
                var value: std.json.Value = .{ .object = content };
                for ([_][]const u8{ receipt.event_id, receipt.kind, receipt.user_id }) |key| {
                    if (value != .object) return false;
                    value = value.object.get(key) orelse return false;
                }
                if (value != .object) return false;
                const thread_id = value.object.get("thread_id");
                const expected = receipt.thread_id orelse return thread_id == null;
                return thread_id != null and isString(thread_id.?, expected);
            },
            .fully_read => |event_id| {
                return std.mem.eql(u8, event_type, "m.fully_read") and isString(content.get("event_id") orelse return false, event_id);
            },
        }
    }

    fn isString(value: std.json.Value, expected: []const u8) bool {
        return value == .string and std.mem.eql(u8, value.string, expected);
    }
};

/// Syncs until the room receives the expected ephemeral event or account data.
fn expectSynced(account: *Account, room_id: []const u8, expected: Expected) !void {
    for (0..10) |_| {
        var outcome = try account.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
        defer outcome.deinit(account.gpa);
        if (outcome != .updated) return error.SyncFailed;
        const room = outcome.updated.response.batch().rooms.join.map.get(room_id) orelse continue;
        for ([_]matrix.sync.Events{ room.ephemeral, room.account_data }) |section| for (section.events) |raw| {
            var event = try raw.decode(account.gpa);
            defer event.deinit();
            const content = event.value.raw.object.get("content") orelse continue;
            if (content == .object and expected.matches(event.value.event_type, content.object)) return;
        };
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
