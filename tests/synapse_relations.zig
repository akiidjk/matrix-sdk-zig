//! Reconciles replies, edits, reactions, threads and redactions on the disposable Synapse started by
//! `infra/synapse/check.sh`. Incremental sync and history backfill must give the same `RelationView`.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const Account = @import("synapse_messaging.zig").Account;
const Value = std.json.Value;

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
const thumbs_up = "\u{1F44D}";
const party = "\u{1F389}";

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
    try reconcile(init.io, &alice, &bob);
    try alice.logout();
    try bob.logout();
}

/// Events delivered to alice, in arrival order. They are parsed into one arena that views borrow.
const Collected = struct {
    arena: std.heap.ArenaAllocator,
    events: std.ArrayList(Value) = .empty,
    seen: std.StringHashMapUnmanaged(void) = .empty,

    fn deinit(self: *Collected) void {
        self.arena.deinit();
    }

    fn add(self: *Collected, bytes: []const u8) !void {
        const arena = self.arena.allocator();
        const event = (try matrix.parseJson(arena, bytes)).value;
        try self.events.append(arena, event);
        if (event == .object) if (event.object.get("event_id")) |id| try self.seen.put(arena, id.string, {});
    }

    fn hasAll(self: *const Collected, ids: []const []const u8) bool {
        for (ids) |id| if (!self.seen.contains(id)) return false;
        return true;
    }

    /// Syncs alice until every event in `ids` has arrived, keeping each batch.
    fn syncUntil(self: *Collected, alice: *Account, room_id: []const u8, ids: []const []const u8) !void {
        for (0..10) |_| {
            var outcome = try alice.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
            defer outcome.deinit(alice.gpa);
            if (outcome != .updated) return error.SyncFailed;
            for (outcome.updated.changes.rooms) |room| {
                if (!std.mem.eql(u8, room.room_id, room_id)) continue;
                for (room.timeline) |entry| try self.add(entry.event.bytes);
            }
            if (self.hasAll(ids)) return;
        }
        return error.EventsNotReceived;
    }

    fn view(self: *const Collected, gpa: std.mem.Allocator) !matrix.RelationView {
        return .init(gpa, self.events.items);
    }
};

const Ids = struct {
    root: []const u8,
    reply: []const u8,
    edit2: []const u8,
    forged: []const u8,
    alice_up: []const u8,
    bob_up: []const u8,
    bob_party: []const u8,
    alice_party: []const u8,
    thread_root: []const u8,
    t1: []const u8,
    t2: []const u8,
    t3: []const u8,
    doomed: []const u8,
};

fn reconcile(io: std.Io, alice: *Account, bob: *Account) !void {
    const gpa = alice.gpa;
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    const room_id = room: {
        var created = try matrix.rooms.create(alice.http, gpa, &alice.session, .{ .invite = &.{accounts.bob_id} }, .{ .timeout = timeout });
        errdefer created.deinit(gpa);
        if (created != .room_id) return error.RoomActionFailed;
        break :room created.room_id;
    };
    defer gpa.free(room_id);
    var joined = try matrix.rooms.join(bob.http, gpa, &bob.session, .{ .room = room_id }, .{ .timeout = timeout });
    defer joined.deinit(gpa);
    if (joined != .room_id) return error.RoomActionFailed;
    const room: Room = .{ .io = io, .scratch = scratch.allocator(), .id = room_id };

    var sync: Collected = .{ .arena = .init(gpa) };
    defer sync.deinit();
    // Setup events arrive in this first batch. Later batches are incremental.
    try sync.syncUntil(alice, room_id, &.{});

    const root = try room.send(alice, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"root\"}");
    const reply = try room.send(bob, "m.room.message", try room.print(
        "{{\"msgtype\":\"m.text\",\"body\":\"reply\",\"m.relates_to\":{{\"m.in_reply_to\":{{\"event_id\":\"{s}\"}}}}}}",
        .{root},
    ));
    try sync.syncUntil(alice, room_id, &.{reply});

    // The newest timestamp wins, so keep the edits apart. The foreign edit sits between the others:
    // it would win once the second edit is redacted if the view accepted it.
    try io.sleep(.fromMilliseconds(5), .awake);
    _ = try room.send(alice, "m.room.message", try room.edit(root, "edit one"));
    try io.sleep(.fromMilliseconds(5), .awake);
    const forged = try room.send(bob, "m.room.message", try room.edit(root, "forged"));
    try io.sleep(.fromMilliseconds(5), .awake);
    const edit2 = try room.sendEvent(alice, "m.room.message", try room.edit(root, "edit two"));
    try sync.syncUntil(alice, room_id, &.{edit2});
    {
        var edited = try sync.view(gpa);
        defer edited.deinit();
        try std.testing.expectEqualStrings("edit two", try body(&edited, root));
    }

    const alice_up = try room.send(alice, "m.reaction", try room.reaction(root, thumbs_up));
    const bob_up = try room.send(bob, "m.reaction", try room.reaction(root, thumbs_up));
    const bob_party = try room.send(bob, "m.reaction", try room.reaction(root, party));
    const alice_party = try room.sendEvent(alice, "m.reaction", try room.reaction(root, party));
    // Synapse refuses a second annotation with the same sender and key, so none reaches the view.
    try room.expectDuplicateRefused(bob, try room.reaction(root, thumbs_up));
    try sync.syncUntil(alice, room_id, &.{alice_party});

    const thread_root = try room.send(alice, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"thread root\"}");
    const t1 = try room.send(bob, "m.room.message", try room.thread(thread_root, thread_root, true));
    const t2 = try room.send(alice, "m.room.message", try room.thread(thread_root, t1, true));
    const t3 = try room.send(bob, "m.room.message", try room.thread(thread_root, t2, false));
    const doomed = try room.send(alice, "m.room.message", "{\"msgtype\":\"m.text\",\"body\":\"doomed\"}");
    try sync.syncUntil(alice, room_id, &.{doomed});

    const redactions = [_][]const u8{
        try room.redact(alice, edit2),
        try room.redact(alice, alice_party),
        try room.redact(alice, doomed),
    };
    try sync.syncUntil(alice, room_id, &redactions);

    const ids: Ids = .{
        .root = root,
        .reply = reply,
        .edit2 = edit2,
        .forged = forged,
        .alice_up = alice_up,
        .bob_up = bob_up,
        .bob_party = bob_party,
        .alice_party = alice_party,
        .thread_root = thread_root,
        .t1 = t1,
        .t2 = t2,
        .t3 = t3,
        .doomed = doomed,
    };

    var by_sync = try sync.view(gpa);
    defer by_sync.deinit();
    try expectReconciled(&by_sync, ids);

    var history: Collected = .{ .arena = .init(gpa) };
    defer history.deinit();
    try backfill(alice, room_id, &history);
    var by_history = try history.view(gpa);
    defer by_history.deinit();
    try expectReconciled(&by_history, ids);

    // Both timelines hold the same events. Backfill differs: the server delivers redacted events
    // already stripped and bundles aggregations, which the view must ignore.
    var delivered = sync.seen.keyIterator();
    while (delivered.next()) |id| if (!history.seen.contains(id.*)) return error.HistoryIncomplete;
    const stripped = find(history.events.items, doomed) orelse return error.HistoryIncomplete;
    if (!object(stripped, "unsigned").?.contains("redacted_because")) return error.NotStripped;
    if (object(stripped, "content").?.contains("body")) return error.NotStripped;
    if (find(sync.events.items, doomed).?.object.get("content").?.object.get("body") == null) return error.NotUnredacted;
    if (accounts.is_synapse and !object(find(history.events.items, root).?, "unsigned").?.contains("m.relations")) return error.NoBundledAggregations;
    for (sync.events.items) |event| if (object(event, "unsigned")) |unsigned| {
        if (accounts.is_synapse and unsigned.contains("m.relations")) return error.UnexpectedBundle;
    };
}

/// The same facts must hold however the timeline was obtained.
fn expectReconciled(view: *const matrix.RelationView, ids: Ids) !void {
    const equal = std.testing.expectEqualStrings;
    // The second edit was redacted and the foreign edit is ignored, so the first edit is left.
    try equal("edit one", try body(view, ids.root));
    try std.testing.expect(view.content(ids.edit2) == null);
    try equal("* forged", try body(view, ids.forged));
    try equal("reply", try body(view, ids.reply));
    try equal(ids.root, view.replyTo(ids.reply).?);

    try std.testing.expectEqual(2, view.reactionCount(ids.root, thumbs_up));
    try std.testing.expectEqual(1, view.reactionCount(ids.root, party));
    try std.testing.expectEqual(0, view.reactionCount(ids.root, "\u{1F44E}"));
    try std.testing.expect(view.content(ids.alice_party) == null);
    for ([_][]const u8{ ids.alice_up, ids.bob_up, ids.bob_party }) |id| try std.testing.expect(view.content(id) != null);

    try std.testing.expectEqual(3, view.threadCount(ids.thread_root));
    try std.testing.expectEqual(0, view.threadCount(ids.root));
    // A thread fallback is no reply, but an explicit reply inside the thread is.
    try std.testing.expect(view.replyTo(ids.t1) == null);
    try std.testing.expect(view.replyTo(ids.t2) == null);
    try equal(ids.t2, view.replyTo(ids.t3).?);
    try equal("thread root", try body(view, ids.thread_root));

    try std.testing.expect(view.content(ids.doomed) == null);
}

fn body(view: *const matrix.RelationView, id: []const u8) ![]const u8 {
    const content = view.content(id) orelse return error.MissingContent;
    return (content.object.get("body") orelse return error.MissingContent).string;
}

fn object(value: Value, key: []const u8) ?std.json.ObjectMap {
    const found = value.object.get(key) orelse return null;
    return if (found == .object) found.object else null;
}

fn find(events: []const Value, id: []const u8) ?Value {
    for (events) |event| {
        const found = event.object.get("event_id") orelse continue;
        if (std.mem.eql(u8, found.string, id)) return event;
    }
    return null;
}

/// Pages backward through everything up to alice's latest sync.
fn backfill(alice: *Account, room_id: []const u8, into: *Collected) !void {
    const gpa = alice.gpa;
    var token = try gpa.dupe(u8, alice.syncer.store.next_batch orelse return error.MissingToken);
    defer gpa.free(token);
    for (0..30) |_| {
        var outcome = try matrix.messages.get(alice.http, gpa, &alice.session, .{
            .room_id = room_id,
            .from = token,
            .dir = .backward,
            .limit = 8,
        }, .{ .timeout = timeout, .retry = .default });
        defer outcome.deinit(gpa);
        if (outcome != .received) return error.MessagesFailed;
        const page = outcome.received.page();
        for (page.chunk) |raw| try into.add(raw.bytes);
        const next = page.end orelse return;
        const owned = try gpa.dupe(u8, next);
        gpa.free(token);
        token = owned;
    }
    return error.TooManyPages;
}

/// Sends events the SDK has no API for yet. Everything allocated lives in `scratch`.
const Room = struct {
    io: std.Io,
    scratch: std.mem.Allocator,
    id: []const u8,

    fn print(self: Room, comptime format: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(self.scratch, format, args);
    }

    fn edit(self: Room, target: []const u8, text: []const u8) ![]u8 {
        return self.print(
            "{{\"msgtype\":\"m.text\",\"body\":\"* {s}\",\"m.new_content\":{{\"msgtype\":\"m.text\",\"body\":\"{s}\"}}," ++
                "\"m.relates_to\":{{\"rel_type\":\"m.replace\",\"event_id\":\"{s}\"}}}}",
            .{ text, text, target },
        );
    }

    fn reaction(self: Room, target: []const u8, key: []const u8) ![]u8 {
        return self.print("{{\"m.relates_to\":{{\"rel_type\":\"m.annotation\",\"event_id\":\"{s}\",\"key\":\"{s}\"}}}}", .{ target, key });
    }

    fn thread(self: Room, root: []const u8, reply_to: []const u8, falling_back: bool) ![]u8 {
        return self.print(
            "{{\"msgtype\":\"m.text\",\"body\":\"thread\",\"m.relates_to\":{{\"rel_type\":\"m.thread\",\"event_id\":\"{s}\"," ++
                "\"is_falling_back\":{},\"m.in_reply_to\":{{\"event_id\":\"{s}\"}}}}}}",
            .{ root, falling_back, reply_to },
        );
    }

    fn send(self: Room, sender: *Account, event_type: []const u8, content: []const u8) ![]const u8 {
        return self.put(sender, "send/{s}/{s}", .{ event_type, &matrix.send.newTransactionId(self.io) }, content);
    }

    fn sendEvent(self: Room, sender: *Account, event_type: []const u8, content: []const u8) ![]const u8 {
        var outcome = try sender.syncer.sendEvent(sender.gpa, .{
            .room_id = self.id,
            .transaction_id = &matrix.send.newTransactionId(self.io),
            .event_type = event_type,
            .content_json = content,
        }, .{ .timeout = timeout });
        defer outcome.deinit(sender.gpa);
        if (outcome != .sent) return error.SendFailed;
        return self.scratch.dupe(u8, outcome.sent.event_id);
    }

    /// Redacts twice with one transaction ID, which must give one redaction.
    fn redact(self: Room, sender: *Account, target: []const u8) ![]const u8 {
        const redaction: matrix.rooms.RedactRequest = .{
            .room_id = self.id,
            .event_id = target,
            .transaction_id = &matrix.send.newTransactionId(self.io),
            .reason = "synthetic",
        };
        var first: []const u8 = "";
        for (0..2) |attempt| {
            var outcome = try matrix.rooms.redact(sender.http, sender.gpa, &sender.session, redaction, .{ .timeout = timeout });
            defer outcome.deinit(sender.gpa);
            if (outcome != .sent) return error.RedactFailed;
            if (attempt == 0) {
                first = try self.scratch.dupe(u8, outcome.sent.event_id);
            } else if (!std.mem.eql(u8, first, outcome.sent.event_id)) return error.RedactionRepeated;
        }
        return first;
    }

    fn expectDuplicateRefused(self: Room, sender: *Account, content: []const u8) !void {
        var response = try self.request(sender, "send/m.reaction/{s}", .{&matrix.send.newTransactionId(self.io)}, content);
        defer response.deinit(sender.gpa);
        if (response.status != 400 or std.mem.indexOf(u8, response.body, "M_DUPLICATE_ANNOTATION") == null) return error.DuplicateAccepted;
    }

    fn put(self: Room, sender: *Account, comptime suffix: []const u8, args: anytype, content: []const u8) ![]const u8 {
        var response = try self.request(sender, suffix, args, content);
        defer response.deinit(sender.gpa);
        if (response.status != 200) return error.SendFailed;
        const sent = try std.json.parseFromSliceLeaky(struct { event_id: []const u8 }, self.scratch, response.body, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
        return sent.event_id;
    }

    fn request(self: Room, sender: *Account, comptime suffix: []const u8, args: anytype, content: []const u8) !matrix.HttpClient.Response {
        const gpa = sender.gpa;
        const path = try std.fmt.allocPrint(self.scratch, suffix, args);
        const url = try std.fmt.allocPrint(gpa, "{s}/_matrix/client/v3/rooms/{f}/{s}", .{
            sender.session.base_url,
            std.fmt.alt(std.Uri.Component{ .raw = self.id }, .formatPath),
            path,
        });
        defer gpa.free(url);
        const bearer = try std.fmt.allocPrint(gpa, "Bearer {s}", .{sender.session.access_token});
        defer {
            std.crypto.secureZero(u8, bearer);
            gpa.free(bearer);
        }
        return sender.http.put(gpa, url, content, .{
            .content_type = matrix.HttpClient.json_content_type,
            .timeout = timeout,
            .headers = &.{.{ .name = "authorization", .value = bearer }},
            .credential_policy = .allow_loopback_http,
        });
    }
};
