//! Takes alice and bob through search, push rules, call signaling and TURN credentials on the
//! disposable Synapse started by `infra/synapse/check.sh`. Push rules are evaluated locally for every
//! event and compared with the unread counts of Synapse, in room versions 11 and 12. A mention must
//! also appear in the notification history of Synapse.
//! Every SDK call allocates from one arena, which is freed at the end of its scenario.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const Account = @import("synapse_messaging.zig").Account;
const calls = matrix.calls;
const push = matrix.push_rules;
const rooms = matrix.rooms;
const search = matrix.search;

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
const room_options: rooms.Options = .{ .timeout = timeout };
const push_options: push.Options = .{ .timeout = timeout };
const alice_id = accounts.alice_id;
const bob_id = accounts.bob_id;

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

    inline for (.{ searching, ruleManagement, signaling, turnCredentials }) |scenario| {
        var arena: std.heap.ArenaAllocator = .init(init.gpa);
        defer arena.deinit();
        try retryCounts(scenario, .{Run{ .io = init.io, .a = arena.allocator(), .alice = &alice, .bob = &bob }});
    }
    for ([_][]const u8{ "11", "12" }) |version| {
        var arena: std.heap.ArenaAllocator = .init(init.gpa);
        defer arena.deinit();
        try retryCounts(notifications, .{ Run{ .io = init.io, .a = arena.allocator(), .alice = &alice, .bob = &bob }, version });
    }
    try alice.logout();
    try bob.logout();
}

/// Every 30 seconds Synapse compacts its unread counts, and can then count a new event twice for good.
/// Different counts therefore get one more attempt, in new rooms. A wrong evaluation fails both.
fn retryCounts(comptime scenario: anytype, args: anytype) !void {
    @call(.auto, scenario, args) catch |err| {
        if (@as(anyerror, err) != error.CountsDiffer) return err;
        try @call(.auto, scenario, args);
    };
}

const Run = struct {
    io: std.Io,
    a: std.mem.Allocator,
    alice: *Account,
    bob: *Account,

    /// A private room of alice that bob has joined and both have synced.
    fn pair(self: Run, version: ?[]const u8) ![]const u8 {
        const created = try rooms.create(self.alice.http, self.a, &self.alice.session, .{ .invite = &.{bob_id}, .room_version = version }, room_options);
        if (created != .room_id) return error.RoomActionFailed;
        const joined = try rooms.join(self.bob.http, self.a, &self.bob.session, .{ .room = created.room_id }, room_options);
        if (joined != .room_id) return error.RoomActionFailed;
        try self.bob.syncUntil(created.room_id, .join, null);
        for (0..10) |_| {
            try self.sync(self.alice);
            const stored = self.alice.syncer.store.room(created.room_id) orelse continue;
            const raw = stored.stateEvent("m.room.member", bob_id) orelse continue;
            const member = try matrix.community_events.Member.parse((try raw.decode(self.a)).value);
            if (member.membership == .join) return created.room_id;
        }
        return error.RoomNotSynced;
    }

    fn sync(self: Run, who: *Account) !void {
        _ = self;
        var outcome = try who.syncer.next(.{ .timeout_ms = 500, .timeout = timeout });
        defer outcome.deinit(who.gpa);
        if (outcome != .updated) return error.SyncFailed;
    }

    /// Syncs `who` until `event_id` arrives in its timeline. The event is allocated from the arena.
    fn receive(self: Run, who: *Account, event_id: []const u8) !matrix.Event {
        for (0..20) |_| {
            var outcome = try who.syncer.next(.{ .timeout_ms = 500, .timeout = timeout });
            defer outcome.deinit(who.gpa);
            if (outcome != .updated) return error.SyncFailed;
            for (outcome.updated.changes.rooms) |room| for (room.timeline) |entry| {
                if (!std.mem.eql(u8, entry.event_id, event_id)) continue;
                return (try entry.event.decode(self.a)).value;
            };
        }
        return error.EventNotReceived;
    }

    fn sendText(self: Run, room: []const u8, body: []const u8, msgtype: matrix.send.MessageType) ![]const u8 {
        const id = matrix.send.newTransactionId(self.io);
        const outcome = try self.alice.syncer.sendText(self.a, .{ .room_id = room, .transaction_id = &id, .msgtype = msgtype, .body = body }, .{ .timeout = timeout });
        if (outcome != .sent) return error.SendFailed;
        return outcome.sent.event_id;
    }

    /// The SDK has no way to send `m.mentions`.
    fn sendContent(self: Run, room: []const u8, content: []const u8) ![]const u8 {
        const id = matrix.send.newTransactionId(self.io);
        const session = &self.alice.session;
        const url = try std.fmt.allocPrint(self.a, "{s}/_matrix/client/v3/rooms/{f}/send/m.room.message/{s}", .{
            session.base_url,
            std.fmt.alt(std.Uri.Component{ .raw = room }, .formatEscaped),
            &id,
        });
        const bearer = try std.fmt.allocPrint(self.a, "Bearer {s}", .{session.access_token});
        defer std.crypto.secureZero(u8, bearer);
        const response = try self.alice.http.put(self.a, url, content, .{
            .content_type = matrix.HttpClient.json_content_type,
            .timeout = timeout,
            .headers = &.{.{ .name = "authorization", .value = bearer }},
            .credential_policy = .allow_loopback_http,
        });
        if (response.status != 200) return error.SendFailed;
        const doc = try matrix.parseJson(self.a, response.body);
        return doc.value.object.get("event_id").?.string;
    }

    /// The rules that sync last brought to `who`.
    fn syncedRules(self: Run, who: *Account) !push.Ruleset {
        const raw = who.syncer.store.account_data.get(.{ .event_type = "m.push_rules" }) orelse return error.NoPushRules;
        const event = (try raw.decode(self.a)).value;
        return push.Ruleset.parse(event.raw.object.get("content").?);
    }

    fn put(self: Run, request: push.PutRequest) !void {
        const out = try push.put(self.bob.http, self.a, &self.bob.session, request, push_options);
        if (out != .done) return error.PushRuleNotSet;
    }

    fn remove(self: Run, ref: push.RuleRef) !void {
        const out = try push.delete(self.bob.http, self.a, &self.bob.session, ref, push_options);
        if (out != .done) return error.PushRuleNotDeleted;
    }

    fn rule(self: Run, ref: push.RuleRef) !push.Rule {
        const out = try push.get(self.bob.http, self.a, &self.bob.session, ref, push_options);
        if (out != .found) return error.PushRuleNotFound;
        return out.found.rule;
    }

    /// Evaluates `event_id` for bob as received, and requires Synapse to count it the same way.
    fn expectCounted(self: Run, room: []const u8, event_id: []const u8, expected_rule: ?[]const u8) !void {
        const before = self.bob.syncer.store.room(room).?;
        const notified = before.notification_count;
        const highlighted = before.highlight_count;
        const event = try self.receive(self.bob, event_id);
        const stored = self.bob.syncer.store.room(room).?;
        var found = try push.roomContext(self.a, stored, room, try matrix.UserId.parse(bob_id));
        defer found.deinit();
        const match = push.evaluate(try self.syncedRules(self.bob), event, found.context);
        if (expected_rule) |id| try std.testing.expectEqualStrings(id, match.?.rule_id);
        const notify = match != null and match.?.actions.notify();
        const highlight = notify and match.?.actions.highlight();
        if (stored.notification_count == notified + @intFromBool(notify) and stored.highlight_count == highlighted + @intFromBool(highlight)) return;
        std.debug.print("after rule {s}: notifications {d} to {d}, highlights {d} to {d}\n", .{
            if (match) |m| m.rule_id else "none", notified, stored.notification_count, highlighted, stored.highlight_count,
        });
        return error.CountsDiffer;
    }

    fn sendCall(self: Run, who: *Account, room: []const u8, content: calls.Content) ![]const u8 {
        const id = matrix.send.newTransactionId(self.io);
        const outcome = try who.syncer.sendCall(self.a, .{ .room_id = room, .transaction_id = &id, .content = content }, .{ .timeout = timeout });
        if (outcome != .sent) return error.SendFailed;
        return outcome.sent.event_id;
    }

    fn receiveCall(self: Run, who: *Account, event_id: []const u8) !calls.Call {
        return (try calls.Call.parse(try self.receive(who, event_id))) orelse error.NotACall;
    }

    fn page(self: Run, who: *Account, request: search.Request) !search.Page {
        const out = try search.search(who.http, self.a, &who.session, request, .{ .timeout = timeout });
        if (out != .page) return error.SearchFailed;
        try std.testing.expectEqual(0, out.page.malformed_results);
        return out.page;
    }
};

/// Alice pages through a term that only her room holds. Bob, who is not in the room, finds nothing.
fn searching(run: Run) !void {
    var term: [16]u8 = undefined;
    run.io.random(&term);
    for (&term) |*byte| byte.* = 'a' + byte.* % 26;
    const created = try rooms.create(run.alice.http, run.a, &run.alice.session, .{}, room_options);
    if (created != .room_id) return error.RoomActionFailed;
    const room = created.room_id;
    try run.alice.syncUntil(room, .join, null);
    var sent: std.array_hash_map.String(void) = .empty;
    for (0..3) |i| {
        const body = try std.fmt.allocPrint(run.a, "synthetic {s} {d}", .{ &term, i });
        try sent.put(run.a, try run.sendText(room, body, .text), {});
    }

    var request: search.Request = .{
        .search_term = &term,
        .keys = &.{.@"content.body"},
        .filter = "{\"limit\":1}",
        .order_by = .recent,
        .event_context = .{ .before_limit = 1, .after_limit = 1, .include_profile = true },
        .include_state = true,
        .group_by = &.{ .room_id, .sender },
    };
    var seen: usize = 0;
    for (0..10) |_| {
        const found = try run.page(run.alice, request);
        for (found.results) |result| {
            const event = (try result.event.?.decode(run.a)).value;
            if (!sent.swapRemove(event.event_id.?.bytes)) return error.UnexpectedResult;
            if (accounts.is_synapse) try std.testing.expect(result.rank != null);
            try std.testing.expect(result.context != null);
            try std.testing.expectEqual(3, found.count.?);
            try std.testing.expect(found.state.map.get(room).?.len != 0);
            if (accounts.is_synapse) try std.testing.expect(found.groups.map.get("room_id").?.map.contains(room));
            seen += 1;
        }
        request.next_batch = found.next_batch orelse break;
    }
    try std.testing.expectEqual(3, seen);

    const ranked = try run.page(run.alice, .{ .search_term = &term, .group_by = &.{.room_id} });
    try std.testing.expectEqual(3, ranked.results.len);
    if (accounts.is_synapse) try std.testing.expect(ranked.groups.map.get("room_id").?.map.get(room).?.order != null);
    const hidden = try run.page(run.bob, .{ .search_term = &term });
    try std.testing.expectEqual(0, hidden.results.len);
}

/// Bob adds, disables, enables, repositions and deletes rules, and sees each change through sync.
fn ruleManagement(run: Run) !void {
    const all = try push.getAll(run.bob.http, run.a, &run.bob.session, push_options);
    if (all != .rules) return error.PushRulesNotRead;
    var overrides = all.rules.ruleset.iterator(.override);
    // Evaluation relies on this to give the master rule priority.
    try std.testing.expectEqualStrings(".m.rule.master", overrides.next().?.rule_id);
    try std.testing.expect(!(try run.rule(.{ .kind = .override, .rule_id = ".m.rule.master" })).enabled);

    const first: push.RuleRef = .{ .kind = .content, .rule_id = "probe-first" };
    const second: push.RuleRef = .{ .kind = .content, .rule_id = "probe-second" };
    try run.put(.{ .kind = .content, .rule_id = second.rule_id, .actions = &.{.notify}, .pattern = "probe-b" });
    try run.put(.{ .kind = .content, .rule_id = first.rule_id, .actions = &.{.notify}, .pattern = "probe-a", .before = second.rule_id });
    try expectSyncedOrder(run, &.{ first.rule_id, second.rule_id });
    try run.put(.{ .kind = .content, .rule_id = first.rule_id, .actions = &.{.notify}, .pattern = "probe-a", .after = second.rule_id });
    try expectSyncedOrder(run, &.{ second.rule_id, first.rule_id });

    for ([_]bool{ false, true }) |enabled| {
        const out = try push.setEnabled(run.bob.http, run.a, &run.bob.session, first, enabled, push_options);
        if (out != .done) return error.PushRuleNotChanged;
        try std.testing.expectEqual(enabled, (try run.rule(first)).enabled);
    }
    const loud = try push.setActions(run.bob.http, run.a, &run.bob.session, first, &.{ .notify, .{ .sound = "synthetic" }, .{ .highlight = true } }, push_options);
    if (loud != .done) return error.PushRuleNotChanged;
    const changed = (try run.rule(first)).actions;
    try std.testing.expect(changed.notify() and changed.highlight());
    try std.testing.expectEqualStrings("synthetic", changed.sound().?);

    // Every condition that the SDK writes is accepted and reads back.
    const conditional: push.RuleRef = .{ .kind = .override, .rule_id = "probe conditions" };
    try run.put(.{ .kind = .override, .rule_id = conditional.rule_id, .actions = &.{}, .conditions = &.{
        .{ .event_match = .{ .key = "type", .pattern = "org.example.*" } },
        .{ .event_property_is = .{ .key = "content.v", .value = .{ .integer = 1 } } },
        .{ .event_property_contains = .{ .key = "content.l", .value = .{ .string = "a" } } },
        .{ .room_member_count = "<=10" },
        .{ .sender_notification_permission = "room" },
    } });
    var conditions = (try run.rule(conditional)).conditions();
    var count: usize = 0;
    while (conditions.next()) |condition| : (count += 1) try std.testing.expect(condition != .unknown);
    try std.testing.expectEqual(5, count);

    for ([_]push.RuleRef{ first, second, conditional }) |ref| try run.remove(ref);
    const gone = try push.get(run.bob.http, run.a, &run.bob.session, first, push_options);
    if (gone != .failed or gone.failed != .matrix_error) return error.PushRuleNotDeleted;
    try std.testing.expectEqualStrings("M_NOT_FOUND", gone.failed.matrix_error.value.errcode);
    try expectSyncedOrder(run, &.{});
}

/// Syncs bob until the user-defined content rules are exactly `expected`, in order.
fn expectSyncedOrder(run: Run, expected: []const []const u8) !void {
    for (0..20) |_| {
        try run.sync(run.bob);
        const ruleset = run.syncedRules(run.bob) catch |err| switch (err) {
            error.NoPushRules => continue,
            else => return err,
        };
        var rules = ruleset.iterator(.content);
        var matched: usize = 0;
        const same = while (rules.next()) |rule| {
            if (rule.default) continue;
            if (matched >= expected.len or !std.mem.eql(u8, rule.rule_id, expected[matched])) break false;
            matched += 1;
        } else matched == expected.len;
        if (same) return;
    }
    return error.PushRulesNotSynced;
}

/// Each event is evaluated locally and must change bob's unread counts as the evaluation says.
fn notifications(run: Run, version: []const u8) !void {
    const room = try run.pair(version);
    try run.expectCounted(room, try run.sendText(room, "synthetic plain", .text), ".m.rule.room_one_to_one");
    const mention = try run.sendContent(room, "{\"msgtype\":\"m.text\",\"body\":\"synthetic\",\"m.mentions\":{\"user_ids\":[\"" ++ bob_id ++ "\"]}}");
    try run.expectCounted(room, mention, ".m.rule.is_user_mention");
    if (accounts.is_synapse) for ([_]bool{ false, true }) |only_highlight| try expectNotified(run, room, mention, only_highlight);
    // In version 12 alice is a creator, whom the power levels do not list.
    try run.expectCounted(room, try run.sendContent(room, "{\"msgtype\":\"m.text\",\"body\":\"synthetic\",\"m.mentions\":{\"room\":true}}"), ".m.rule.is_room_mention");
    try run.expectCounted(room, try run.sendText(room, "synthetic notice", .notice), ".m.rule.suppress_notices");
    // Mentions in the text count only without `m.mentions`.
    try run.expectCounted(room, try run.sendText(room, "synthetic ping bob", .text), null);
    try run.expectCounted(room, try run.sendContent(room, "{\"msgtype\":\"m.text\",\"body\":\"synthetic ping bob\",\"m.mentions\":{}}"), ".m.rule.room_one_to_one");

    const keyword: push.RuleRef = .{ .kind = .content, .rule_id = "probe-keyword" };
    try run.put(.{ .kind = .content, .rule_id = keyword.rule_id, .actions = &.{ .notify, .{ .highlight = true } }, .pattern = "kett*" });
    errdefer run.remove(keyword) catch {};
    try expectSyncedOrder(run, &.{keyword.rule_id});
    try run.expectCounted(room, try run.sendText(room, "the Kettle boils", .text), keyword.rule_id);
    try run.remove(keyword);
    try expectSyncedOrder(run, &.{});

    const muted = try run.pair(version);
    try run.put(.{ .kind = .room, .rule_id = muted, .actions = &.{} });
    errdefer run.remove(.{ .kind = .room, .rule_id = muted }) catch {};
    for (0..20) |_| {
        try run.sync(run.bob);
        var rules = (try run.syncedRules(run.bob)).iterator(.room);
        if (rules.next() != null) break;
    } else return error.PushRulesNotSynced;
    try run.expectCounted(muted, try run.sendText(muted, "synthetic muted", .text), muted);
    try run.remove(.{ .kind = .room, .rule_id = muted });
}

/// Requires `event_id` as an unread highlight in the newest page of bob's notifications.
fn expectNotified(run: Run, room: []const u8, event_id: []const u8, only_highlight: bool) !void {
    const out = try matrix.notifications.list(run.bob.http, run.a, &run.bob.session, .{ .limit = 50, .only_highlight = only_highlight }, .{ .timeout = timeout });
    if (out != .page) return error.NotificationsNotListed;
    try std.testing.expectEqual(0, out.page.malformed_notifications);
    for (out.page.notifications) |entry| {
        const found = try entry.event.eventIdAlloc(run.a) orelse return error.InvalidEvent;
        if (!std.mem.eql(u8, found, event_id)) continue;
        try std.testing.expectEqualStrings(room, entry.room_id.bytes);
        try std.testing.expect(entry.actions.notify() and entry.actions.highlight() and !entry.read and entry.ts != 0);
        return;
    }
    return error.MentionNotListed;
}

/// A full call, then a rejected one, between two users through sync.
fn signaling(run: Run) !void {
    const room = try run.pair(null);
    const alice = run.alice;
    const bob = run.bob;
    const alice_party = calls.newId(run.io);
    const bob_party = calls.newId(run.io);
    const call_id = calls.newId(run.io);
    const sdp = "v=0 o=- 1 1 IN IP4 192.0.2.1";
    const stream: []const calls.Stream = &.{.{ .id = "synthetic-stream", .purpose = .@"m.usermedia" }};

    const invite = try run.sendCall(alice, room, .{ .call_id = &call_id, .party_id = &alice_party, .message = .{
        .invite = .{ .offer = .{ .type = "offer", .sdp = sdp }, .lifetime_ms = 90000, .invitee = bob_id, .streams = stream },
    } });
    // The invite also notifies through the call rule.
    try run.expectCounted(room, invite, ".m.rule.call");
    const candidates = try run.sendCall(alice, room, .{ .call_id = &call_id, .party_id = &alice_party, .message = .{
        .candidates = &.{ .{ .candidate = "candidate:1 1 UDP 1 192.0.2.1 9 typ host", .sdp_mid = "audio", .sdp_m_line_index = 0 }, .{ .candidate = "" } },
    } });
    var list = (try run.receiveCall(bob, candidates)).body.candidates.iterator();
    try std.testing.expectEqualStrings("audio", list.next().?.sdp_mid.?);
    try std.testing.expectEqualStrings("", list.next().?.candidate);

    const answer = try run.sendCall(bob, room, .{ .call_id = &call_id, .party_id = &bob_party, .message = .{
        .answer = .{ .answer = .{ .type = "answer", .sdp = sdp } },
    } });
    const answered = try run.receiveCall(alice, answer);
    try std.testing.expectEqualStrings(&bob_party, answered.party_id.?);
    try std.testing.expectEqualStrings(sdp, answered.body.answer.answer.sdp);
    const selected = try run.sendCall(alice, room, .{ .call_id = &call_id, .party_id = &alice_party, .message = .{ .select_answer = &bob_party } });
    try std.testing.expectEqualStrings(&bob_party, (try run.receiveCall(bob, selected)).body.select_answer);
    const hangup = try run.sendCall(alice, room, .{ .call_id = &call_id, .party_id = &alice_party, .message = .{ .hangup = .user_hangup } });
    try std.testing.expect((try run.receiveCall(bob, hangup)).body.hangup == .user_hangup);

    const second = calls.newId(run.io);
    const again = try run.sendCall(alice, room, .{ .call_id = &second, .party_id = &alice_party, .message = .{
        .invite = .{ .offer = .{ .type = "offer", .sdp = sdp }, .lifetime_ms = 90000 },
    } });
    const event = try run.receive(bob, again);
    const ringing = (try calls.Call.parse(event)).?;
    try std.testing.expectEqualStrings(&second, ringing.call_id);
    const age = event.raw.object.get("unsigned").?.object.get("age").?.number_string;
    try std.testing.expect(!calls.isExpired(ringing.body.invite.lifetime_ms, try std.fmt.parseInt(i64, age, 10), 0));
    const reject = try run.sendCall(bob, room, .{ .call_id = &second, .party_id = &bob_party, .message = .reject });
    const rejected = try run.receiveCall(alice, reject);
    try std.testing.expect(rejected.body == .reject);
    try std.testing.expectEqualStrings(&second, rejected.call_id);
}

fn turnCredentials(run: Run) !void {
    var out = try calls.getTurnServer(run.alice.http, run.a, &run.alice.session, .{ .timeout = timeout });
    defer out.deinit(run.a);
    if (!accounts.is_synapse) {
        // A real server may have no TURN server, and its settings are unknown here.
        if (out != .server) std.debug.print("not checked: the server offers no TURN server\n", .{});
        return;
    }
    if (out != .server) return error.NoTurnServer;
    const server = out.server;
    try std.testing.expect(std.mem.endsWith(u8, server.username, ":" ++ alice_id));
    try std.testing.expect(server.password.len != 0);
    try std.testing.expectEqual(2, server.uris.len);
    try std.testing.expectEqualStrings("turn:192.0.2.1:3478?transport=udp", server.uris[0]);
    try std.testing.expectEqual(3600, server.ttl_seconds);
}
