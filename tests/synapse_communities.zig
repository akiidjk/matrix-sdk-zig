//! Takes alice and bob through membership, moderation, creator privileges, knocking, Spaces and restricted joins on the
//! disposable Synapse started by `infra/synapse/check.sh`, in room versions 11 and 12.
//! Every SDK call allocates from one arena per scenario, which is freed at its end.
const std = @import("std");
const matrix = @import("matrix");
const accounts = @import("accounts");
const Account = @import("synapse_messaging.zig").Account;
const rooms = matrix.rooms;
const ce = matrix.community_events;
const permissions = matrix.permissions;
const spaces_api = matrix.spaces;
const Value = std.json.Value;

const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };
const options: rooms.Options = .{ .timeout = timeout };
const alice_id = accounts.alice_id;
const bob_id = accounts.bob_id;
const via: []const []const u8 = &.{accounts.server};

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

    for ([_][]const u8{ "11", "12" }) |version| {
        inline for (.{ moderation, creatorPower, knocking, spaces, restricted }) |scenario| {
            var arena: std.heap.ArenaAllocator = .init(init.gpa);
            defer arena.deinit();
            const run: Run = .{ .a = arena.allocator(), .alice = &alice, .bob = &bob, .version = version };
            try scenario(run);
        }
    }
    try alice.logout();
    try bob.logout();
}

const Run = struct {
    a: std.mem.Allocator,
    alice: *Account,
    bob: *Account,
    version: []const u8,

    fn create(self: Run, request: rooms.CreateRequest) ![]const u8 {
        return self.createBy(self.alice, request);
    }

    fn createBy(self: Run, who: *Account, request: rooms.CreateRequest) ![]const u8 {
        var full = request;
        full.room_version = self.version;
        const out = try rooms.create(who.http, self.a, &who.session, full, options);
        if (out != .room_id) return error.RoomActionFailed;
        return out.room_id;
    }

    fn print(self: Run, comptime format: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(self.a, format, args);
    }

    fn join(self: Run, who: *Account, room: []const u8) !void {
        const out = try rooms.join(who.http, self.a, &who.session, .{ .room = room, .via = via }, options);
        if (out != .room_id) return error.JoinFailed;
    }

    fn expectJoinRefused(self: Run, who: *Account, room: []const u8) !void {
        try self.expectJoinRefusedWith(who, room, "M_FORBIDDEN");
    }

    /// Synapse answers a join of a banned user with `M_BAD_STATE` rather than `M_FORBIDDEN`.
    fn expectJoinRefusedWith(self: Run, who: *Account, room: []const u8, errcode: []const u8) !void {
        try expectRefused(try rooms.join(who.http, self.a, &who.session, .{ .room = room, .via = via }, options), 403, errcode);
    }

    /// What `permissions.check` says from the state `who` has synchronized.
    fn predict(self: Run, who: *Account, room: []const u8, actor: []const u8, action: permissions.Action) !permissions.Decision {
        _ = self;
        const stored = who.syncer.store.room(room) orelse return error.RoomNotSynced;
        return permissions.check(who.gpa, stored, try matrix.UserId.parse(who.session.user_id), try matrix.UserId.parse(actor), action);
    }

    /// Syncs `who` until its store holds the member event of `user` with `expected` membership.
    fn syncMember(self: Run, who: *Account, room: []const u8, user: []const u8, expected: ce.Membership) !void {
        for (0..11) |_| {
            if (who.syncer.store.room(room)) |stored| if (stored.stateEvent("m.room.member", user)) |raw| {
                const parsed = try ce.Member.parse((try raw.decode(self.a)).value);
                if (parsed.membership == expected) return;
            };
            var outcome = try who.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
            defer outcome.deinit(who.gpa);
            if (outcome != .updated) return error.SyncFailed;
        }
        return error.StateNotSynced;
    }

    fn knock(self: Run, room: []const u8) !void {
        const out = try rooms.knock(self.bob.http, self.a, &self.bob.session, .{ .room = room, .via = via }, options);
        if (out != .room_id) return error.KnockFailed;
    }

    fn invite(self: Run, room: []const u8) !void {
        const out = try rooms.invite(self.alice.http, self.a, &self.alice.session, .{ .room_id = room, .user_id = bob_id }, options);
        if (out != .done) return error.InviteFailed;
    }

    fn moderate(self: Run, comptime action: enum { kick, ban, unban }, room: []const u8, reason: ?[]const u8) !void {
        const out = try @field(rooms, @tagName(action))(self.alice.http, self.a, &self.alice.session, .{ .room_id = room, .user_id = bob_id, .reason = reason }, options);
        if (out != .done) return error.ModerationFailed;
    }

    fn putState(self: Run, who: *Account, room: []const u8, event_type: []const u8, key: []const u8, content: []const u8) !rooms.EventOutcome {
        return rooms.putState(who.http, self.a, &who.session, .{ .room_id = room, .event_type = event_type, .state_key = key, .content = content }, options);
    }

    fn setState(self: Run, room: []const u8, event_type: []const u8, key: []const u8, content: []const u8) !void {
        if (try self.putState(self.alice, room, event_type, key, content) != .sent) return error.StateNotSet;
    }

    fn state(self: Run, room: []const u8, event_type: []const u8, key: []const u8) !Value {
        const out = try rooms.getState(self.alice.http, self.a, &self.alice.session, .{ .room_id = room, .event_type = event_type, .state_key = key }, options);
        if (out != .content) return error.StateNotFound;
        return (try matrix.parseJson(self.a, out.content)).value;
    }

    /// The member event of `user` as alice sees the room, in the order the server lists them.
    fn member(self: Run, room: []const u8, user: []const u8) !?ce.Member {
        const out = try rooms.members(self.alice.http, self.a, &self.alice.session, .{ .room_id = room }, options);
        if (out != .members) return error.MembersFailed;
        var found: ?ce.Member = null;
        for (out.members.events()) |raw| {
            const decoded = try raw.decode(self.a);
            const parsed = try ce.Member.parse(decoded.value);
            if (std.mem.eql(u8, parsed.user_id.bytes, user)) found = parsed;
        }
        return found;
    }

    fn expectMembership(self: Run, room: []const u8, user: []const u8, expected: ce.Membership) !void {
        const found = try self.member(room, user) orelse return error.NotAMember;
        try std.testing.expectEqual(expected, found.membership);
    }

    /// The server filters by membership, which must agree with the member events.
    fn expectOnly(self: Run, room: []const u8, kind: rooms.Membership, user: []const u8) !void {
        const out = try rooms.members(self.alice.http, self.a, &self.alice.session, .{ .room_id = room, .membership = kind }, options);
        if (out != .members) return error.MembersFailed;
        const events = out.members.events();
        try std.testing.expectEqual(1, events.len);
        const parsed = try ce.Member.parse((try events[0].decode(self.a)).value);
        try std.testing.expectEqualStrings(user, parsed.user_id.bytes);
        try std.testing.expectEqualStrings(@tagName(kind), @tagName(parsed.membership));
        const others = try rooms.members(self.alice.http, self.a, &self.alice.session, .{ .room_id = room, .not_membership = kind }, options);
        if (others != .members) return error.MembersFailed;
        for (others.members.events()) |raw| {
            const other = try ce.Member.parse((try raw.decode(self.a)).value);
            try std.testing.expect(!std.mem.eql(u8, other.user_id.bytes, user));
        }
    }

    /// Syncs alice until the `m.space.child` event for `child` is usable (or, when `present` is
    /// false, no longer usable). Returns the decoded child, borrowed from the arena.
    fn syncChild(self: Run, space: []const u8, child: []const u8, present: bool) !?ce.SpaceChild {
        return self.syncLink(ce.SpaceChild, space, "m.space.child", child, present);
    }

    /// The same for `m.space.parent`: `room` names `space` as a parent.
    fn syncParent(self: Run, room: []const u8, space: []const u8, present: bool) !?ce.SpaceParent {
        return self.syncLink(ce.SpaceParent, room, "m.space.parent", space, present);
    }

    fn syncLink(self: Run, comptime T: type, room: []const u8, event_type: []const u8, key: []const u8, present: bool) !?T {
        for (0..11) |_| {
            if (self.alice.syncer.store.room(room)) |stored| if (stored.stateEvent(event_type, key)) |raw| {
                const parsed = try T.parse((try raw.decode(self.a)).value);
                if ((parsed != null) == present) return parsed;
            };
            var outcome = try self.alice.syncer.next(.{ .timeout_ms = 1000, .timeout = timeout });
            defer outcome.deinit(self.alice.gpa);
            if (outcome != .updated) return error.SyncFailed;
        }
        return error.StateNotSynced;
    }

    fn link(self: Run, space: []const u8, child: []const u8, order: []const u8, suggested: bool) !void {
        const content = try self.print("{{\"via\":[\"" ++ accounts.server ++ "\"],\"order\":\"{s}\",\"suggested\":{}}}", .{ order, suggested });
        try self.setState(space, "m.space.child", child, content);
        _ = (try self.syncChild(space, child, true)).?;
    }

    /// The rooms of a hierarchy page, in server order.
    fn hierarchy(self: Run, who: *Account, request: spaces_api.HierarchyRequest) ![]const []const u8 {
        const out = try spaces_api.hierarchy(who.http, self.a, &who.session, request, .{ .timeout = timeout });
        if (out != .page) return error.HierarchyFailed;
        try std.testing.expectEqual(null, out.page.next_batch);
        try std.testing.expectEqual(0, out.page.malformed_rooms);
        const ids = try self.a.alloc([]const u8, out.page.rooms.len);
        for (out.page.rooms, ids) |room, *id| id.* = room.room_id.bytes;
        return ids;
    }

    /// The rooms of alice's local walk, which must match the server's hierarchy.
    fn walk(self: Run, root: []const u8, walk_options: spaces_api.WalkOptions) ![]const []const u8 {
        const tree = try spaces_api.walk(self.a, &self.alice.syncer.store, root, walk_options);
        const ids = try self.a.alloc([]const u8, tree.nodes.len);
        for (tree.nodes, ids) |node, *id| id.* = node.room_id;
        return ids;
    }

    /// The server and the local walk must list the same rooms in the same order.
    fn expectHierarchyMatchesWalk(self: Run, root: []const u8, expected: []const []const u8, walk_options: spaces_api.WalkOptions) !void {
        try expectRooms(expected, try self.walk(root, walk_options));
        try expectRooms(expected, try self.hierarchy(self.alice, .{
            .room_id = root,
            .max_depth = if (walk_options.max_depth) |depth| @intCast(depth) else null,
            .suggested_only = walk_options.suggested_only,
        }));
    }
};

fn expectRooms(expected: []const []const u8, actual: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    if (accounts.is_synapse) {
        for (expected, actual) |want, got| try std.testing.expectEqualStrings(want, got);
        return;
    }
    // Tuwunel 2.1.1 lists `/hierarchy` breadth first, although the specification asks for depth first.
    for (expected) |want| {
        for (actual) |got| {
            if (std.mem.eql(u8, want, got)) break;
        } else return error.MissingRoom;
    }
}

fn expectRefused(outcome: anytype, status: u16, errcode: []const u8) !void {
    if (outcome != .failed or outcome.failed != .matrix_error) return error.NotRefused;
    const err = outcome.failed.matrix_error.value;
    try std.testing.expectEqual(status, err.status);
    // The specification names no code for a banned user.
    if (!accounts.is_synapse and std.mem.eql(u8, err.errcode, "M_FORBIDDEN")) return;
    try std.testing.expectEqualStrings(errcode, err.errcode);
}

/// Each prediction is compared with what the server then does. `unknown` is the honest answer when
/// the synchronized state cannot settle it, so it never counts as agreement with `allowed`.
fn expectDecision(expected: permissions.Decision, actual: permissions.Decision) !void {
    try std.testing.expectEqual(expected, actual);
}

fn text(value: Value, key: []const u8) ![]const u8 {
    const found = (if (value == .object) value.object.get(key) else null) orelse return error.MissingField;
    return if (found == .string) found.string else error.MissingField;
}

/// Invite, join, denied join, kick, ban, refused rejoin, unban and a fresh invite in an invite-only
/// room. Before each action, `permissions.check` predicts from synchronized state what the server then does.
fn moderation(run: Run) !void {
    const alice = run.alice;
    const bob = run.bob;
    const alice_user = try matrix.UserId.parse(alice_id);
    const bob_user = try matrix.UserId.parse(bob_id);
    const room = try run.create(.{ .name = "Synthetic moderation", .preset = .private_chat });
    try std.testing.expectEqualStrings(run.version, try text(try run.state(room, "m.room.create", ""), "room_version"));

    try run.expectJoinRefused(bob, room);
    try std.testing.expect(try run.member(room, bob_id) == null);
    try run.invite(room);
    try bob.syncUntil(room, .invite, null);
    try run.expectMembership(room, bob_id, .invite);
    try run.expectOnly(room, .invite, bob_id);
    // The invite admits bob to an invite-only room, although the stripped state proves little.
    try expectDecision(.allowed, try run.predict(bob, room, bob_id, .join));
    try run.join(bob, room);
    try run.expectMembership(room, bob_id, .join);
    try run.expectMembership(room, alice_id, .join);

    try run.syncMember(alice, room, bob_id, .join);
    try run.syncMember(bob, room, bob_id, .join);
    // Bob has no power to moderate, alice has. The creator outranks everyone from version 12 on.
    try expectDecision(.denied, try run.predict(bob, room, bob_id, .{ .kick = alice_user }));
    try expectDecision(.denied, try run.predict(bob, room, bob_id, .{ .ban = alice_user }));
    try expectRefused(try rooms.kick(bob.http, run.a, &bob.session, .{ .room_id = room, .user_id = alice_id }, options), 403, "M_FORBIDDEN");
    try expectRefused(try rooms.ban(bob.http, run.a, &bob.session, .{ .room_id = room, .user_id = alice_id }, options), 403, "M_FORBIDDEN");
    try run.expectMembership(room, alice_id, .join);
    try expectDecision(.allowed, try run.predict(alice, room, alice_id, .{ .kick = bob_user }));
    try expectDecision(.allowed, try run.predict(alice, room, alice_id, .{ .ban = bob_user }));
    try expectDecision(.denied, try run.predict(alice, room, alice_id, .{ .unban = bob_user }));

    try run.moderate(.kick, room, "synthetic kick");
    const kicked = (try run.member(room, bob_id)).?;
    try std.testing.expectEqual(ce.Membership.leave, kicked.membership);
    try std.testing.expectEqualStrings("synthetic kick", kicked.reason.?);
    try std.testing.expect(!kicked.isSelf());
    try run.syncMember(alice, room, bob_id, .leave);
    try run.syncMember(bob, room, bob_id, .leave);
    try expectDecision(.denied, try run.predict(alice, room, alice_id, .{ .kick = bob_user }));
    // A left room no longer updates its join rule, so it cannot say whether bob may come back.
    try expectDecision(.unknown, try run.predict(bob, room, bob_id, .join));
    try run.expectJoinRefused(bob, room);

    try run.invite(room);
    try run.join(bob, room);
    try run.moderate(.ban, room, "synthetic ban");
    try run.expectOnly(room, .ban, bob_id);
    try run.syncMember(alice, room, bob_id, .ban);
    try run.syncMember(bob, room, bob_id, .ban);
    try expectDecision(.denied, try run.predict(bob, room, bob_id, .join));
    try run.expectJoinRefusedWith(bob, room, "M_BAD_STATE");
    // A banned user cannot be invited either. Synapse reports both refusals as `M_BAD_STATE`.
    try expectDecision(.denied, try run.predict(alice, room, alice_id, .{ .invite = bob_user }));
    try expectRefused(try rooms.invite(alice.http, run.a, &alice.session, .{ .room_id = room, .user_id = bob_id }, options), 403, "M_BAD_STATE");
    try run.expectMembership(room, bob_id, .ban);

    try expectDecision(.allowed, try run.predict(alice, room, alice_id, .{ .unban = bob_user }));
    try run.moderate(.unban, room, null);
    try run.expectMembership(room, bob_id, .leave);
    try run.syncMember(alice, room, bob_id, .leave);
    // Unbanning does not open an invite-only room, and there is nothing left to unban (`M_BAD_STATE`).
    try expectDecision(.denied, try run.predict(alice, room, alice_id, .{ .unban = bob_user }));
    try expectRefused(try rooms.unban(alice.http, run.a, &alice.session, .{ .room_id = room, .user_id = bob_id }, options), 403, "M_BAD_STATE");
    try run.expectJoinRefused(bob, room);
    try run.invite(room);
    try run.join(bob, room);
    try run.expectMembership(room, bob_id, .join);
}

/// Knocking is refused until the room allows it, then rejected by a kick or retracted, and accepted by an invite.
fn knocking(run: Run) !void {
    const alice = run.alice;
    const bob = run.bob;
    const bob_user = try matrix.UserId.parse(bob_id);
    const room = try run.create(.{ .name = "Synthetic knock", .preset = .private_chat });
    try expectRefused(try rooms.knock(bob.http, run.a, &bob.session, .{ .room = room, .via = via }, options), 403, "M_FORBIDDEN");
    try run.setState(room, "m.room.join_rules", "", "{\"join_rule\":\"knock\"}");
    try std.testing.expectEqualStrings("knock", try text(try run.state(room, "m.room.join_rules", ""), "join_rule"));

    // Knocking is no joining.
    try run.expectJoinRefused(bob, room);
    try run.knock(room);
    try bob.syncUntil(room, .knock, null);
    try run.expectMembership(room, bob_id, .knock);
    try run.expectOnly(room, .knock, bob_id);
    try run.syncMember(alice, room, bob_id, .knock);
    try expectDecision(.allowed, try run.predict(alice, room, alice_id, .{ .kick = bob_user }));
    try expectDecision(.allowed, try run.predict(alice, room, alice_id, .{ .invite = bob_user }));
    try expectDecision(.allowed, try run.predict(bob, room, bob_id, .leave));

    try run.moderate(.kick, room, "synthetic rejection");
    try run.expectMembership(room, bob_id, .leave);
    try run.expectJoinRefused(bob, room);

    // Bob can also take the knock back himself.
    try run.knock(room);
    const retracted = try rooms.leave(bob.http, run.a, &bob.session, room, null, options);
    if (retracted != .done) return error.LeaveFailed;
    try run.expectMembership(room, bob_id, .leave);

    try run.knock(room);
    try run.expectMembership(room, bob_id, .knock);
    try run.invite(room);
    try run.join(bob, room);
    try run.expectMembership(room, bob_id, .join);
}

/// A Space is created through `creation_content`, and its children are plain state events. The tree
/// that `spaces.walk` builds from sync must match the server's `/hierarchy`, and the parents that
/// `spaces.parents` accepts must be the reciprocal or authorised ones.
fn spaces(run: Run) !void {
    const alice = run.alice;
    const alice_user = try matrix.UserId.parse(alice_id);
    const space = try run.create(.{ .name = "Synthetic space", .preset = .public_chat, .creation_content = rooms.space_creation_content });
    const child = try run.create(.{ .name = "Synthetic child", .preset = .private_chat });
    try std.testing.expectEqualStrings("m.space", try text(try run.state(space, "m.room.create", ""), "type"));
    try std.testing.expectError(error.MissingField, text(try run.state(child, "m.room.create", ""), "type"));

    const content = try run.print("{{\"via\":[\"" ++ accounts.server ++ "\"],\"order\":\"a\",\"suggested\":true}}", .{});
    try run.setState(space, "m.space.child", child, content);
    const stored = try run.state(space, "m.space.child", child);
    try std.testing.expectEqualStrings("a", try text(stored, "order"));
    try std.testing.expect(stored.object.get("suggested").?.bool);
    // Bob is not in the Space and has no power in it, nor does he once he has joined.
    try expectRefused(try run.putState(run.bob, space, "m.space.child", child, content), 403, "M_FORBIDDEN");
    try run.join(run.bob, space);
    try run.syncMember(run.bob, space, bob_id, .join);
    const add_child: permissions.Action = .{ .send_state = .{ .event_type = "m.space.child", .state_key = child } };
    try expectDecision(.denied, try run.predict(run.bob, space, bob_id, add_child));
    try expectRefused(try run.putState(run.bob, space, "m.space.child", child, content), 403, "M_FORBIDDEN");
    try expectRefused(try rooms.getState(alice.http, run.a, &alice.session, .{ .room_id = space, .event_type = "m.space.child", .state_key = "!unknown:" ++ accounts.server }, options), 404, "M_NOT_FOUND");

    const seen = (try run.syncChild(space, child, true)).?;
    try std.testing.expectEqualStrings(child, seen.room_id.bytes);
    try std.testing.expectEqualStrings(alice_id, seen.sender.?.bytes);
    try std.testing.expectEqualStrings("a", seen.order.?);
    try std.testing.expect(seen.suggested);
    try std.testing.expectEqual(1, seen.via.len());

    // A tree: the space lists `child`, a subspace holding `deep`, and `last`. Depth first and
    // breadth first disagree on the order of `deep` and `last`.
    const subspace = try run.create(.{ .name = "Synthetic subspace", .preset = .public_chat, .creation_content = rooms.space_creation_content });
    const deep = try run.create(.{ .name = "Synthetic deep", .preset = .private_chat });
    const last = try run.create(.{ .name = "Synthetic last", .preset = .private_chat });
    try run.link(space, subspace, "b", false);
    try run.link(space, last, "c", false);
    try run.link(subspace, deep, "a", false);
    try run.expectHierarchyMatchesWalk(space, &.{ space, child, subspace, deep, last }, .{});
    try pagedHierarchy(run, space, &.{ space, child, subspace, deep, last });
    try run.expectHierarchyMatchesWalk(space, &.{ space, child, subspace, last }, .{ .max_depth = 1 });
    try run.expectHierarchyMatchesWalk(space, &.{ space, child }, .{ .suggested_only = true });
    // Bob sees only the rooms he could join: the public spaces, not the private rooms below them.
    try expectRooms(&.{ space, subspace }, try run.hierarchy(run.bob, .{ .room_id = space }));

    // Parents: a reciprocal claim is valid, and an unreciprocated one only when its sender may add children.
    try run.setState(child, "m.space.parent", space, "{\"via\":[\"" ++ accounts.server ++ "\"],\"canonical\":true}");
    try std.testing.expect((try run.state(child, "m.space.parent", space)).object.get("canonical").?.bool);
    _ = (try run.syncParent(child, space, true)).?;
    {
        const found = try spaces_api.parents(run.a, &alice.syncer.store, alice_user, child);
        try std.testing.expectEqual(1, found.items.len);
        try std.testing.expectEqualStrings(space, found.items[0].room_id.bytes);
        try std.testing.expectEqualStrings(space, found.canonical().?.room_id.bytes);
    }

    // Bob's Space does not list `child`, and alice has no power there, so her claim does not count.
    const foreign = try run.createBy(run.bob, .{ .name = "Synthetic foreign", .preset = .public_chat, .creation_content = rooms.space_creation_content });
    try run.join(alice, foreign);
    try run.syncMember(alice, foreign, alice_id, .join);
    try expectDecision(.denied, try run.predict(alice, foreign, alice_id, add_child));
    try expectRefused(try run.putState(alice, foreign, "m.space.child", child, content), 403, "M_FORBIDDEN");
    try run.setState(child, "m.space.parent", foreign, "{\"via\":[\"" ++ accounts.server ++ "\"],\"canonical\":true}");
    _ = (try run.syncParent(child, foreign, true)).?;
    {
        const found = try spaces_api.parents(run.a, &alice.syncer.store, alice_user, child);
        try std.testing.expectEqual(1, found.items.len);
        try std.testing.expectEqualStrings(space, found.canonical().?.room_id.bytes);
    }
    // Once bob lists the room, the claim is reciprocal. Both are canonical: the lowest room ID wins.
    if (try rooms.putState(run.bob.http, run.a, &run.bob.session, .{ .room_id = foreign, .event_type = "m.space.child", .state_key = child, .content = content }, options) != .sent)
        return error.StateNotSet;
    _ = (try run.syncChild(foreign, child, true)).?;
    {
        const found = try spaces_api.parents(run.a, &alice.syncer.store, alice_user, child);
        try std.testing.expectEqual(2, found.items.len);
        const lowest = if (std.mem.lessThan(u8, space, foreign)) space else foreign;
        try std.testing.expectEqualStrings(lowest, found.canonical().?.room_id.bytes);
    }

    // An empty content removes the child; the event stays, but it no longer names a child.
    try run.setState(space, "m.space.child", child, "{}");
    try std.testing.expectEqual(0, (try run.state(space, "m.space.child", child)).object.count());
    try std.testing.expect(try run.syncChild(space, child, false) == null);
    try run.expectHierarchyMatchesWalk(space, &.{ space, subspace, deep, last }, .{});
    // Alice may still add children to the Space, so her own parent claim stands until she withdraws it.
    {
        const found = try spaces_api.parents(run.a, &alice.syncer.store, alice_user, child);
        try std.testing.expectEqual(2, found.items.len);
    }
    try run.setState(child, "m.space.parent", space, "{}");
    try std.testing.expect(try run.syncParent(child, space, false) == null);
    {
        const found = try spaces_api.parents(run.a, &alice.syncer.store, alice_user, child);
        try std.testing.expectEqual(1, found.items.len);
        try std.testing.expectEqualStrings(foreign, found.items[0].room_id.bytes);
    }
}

/// A room restricted to a Space admits its members and nobody else, and only while they stay members.
fn restricted(run: Run) !void {
    const space = try run.create(.{ .name = "Synthetic parent", .preset = .public_chat, .creation_content = rooms.space_creation_content });
    const child = try run.create(.{ .name = "Synthetic restricted", .preset = .private_chat });
    const rule = try run.print("{{\"join_rule\":\"restricted\",\"allow\":[{{\"type\":\"m.room_membership\",\"room_id\":\"{s}\"}}]}}", .{space});
    try run.setState(child, "m.room.join_rules", "", rule);
    const stored = try run.state(child, "m.room.join_rules", "");
    try std.testing.expectEqualStrings("restricted", try text(stored, "join_rule"));
    try std.testing.expectEqual(1, stored.object.get("allow").?.array.items.len);

    try run.expectJoinRefused(run.bob, child);
    try run.join(run.bob, space);
    try run.join(run.bob, child);
    const joined = (try run.member(child, bob_id)).?;
    try std.testing.expectEqual(ce.Membership.join, joined.membership);
    // The server records which local user authorised a join that no invite covers.
    try std.testing.expectEqualStrings(alice_id, joined.join_authorised_via.?.bytes);

    for ([_][]const u8{ child, space }) |room| {
        const left = try rooms.leave(run.bob.http, run.a, &run.bob.session, room, null, options);
        if (left != .done) return error.LeaveFailed;
    }
    try run.expectJoinRefused(run.bob, child);
}

fn creatorPower(run: Run) !void {
    const v12 = std.mem.eql(u8, run.version, "12");
    const room = try run.create(.{
        .preset = .private_chat,
        .power_level_content_override = if (v12)
            "{\"users\":{\"" ++ bob_id ++ "\":100}}"
        else
            "{\"users\":{\"" ++ alice_id ++ "\":100,\"" ++ bob_id ++ "\":100}}",
    });
    try run.invite(room);
    try run.join(run.bob, room);
    try run.syncMember(run.alice, room, bob_id, .join);
    const target = try matrix.UserId.parse(bob_id);
    const stored = run.alice.syncer.store.room(room).?;
    const event = try stored.stateEvent("m.room.power_levels", "").?.decode(run.a);
    const levels = try ce.PowerLevels.parse(event.value, ce.RoomVersion.parse(run.version));
    try std.testing.expectEqual(100, levels.userLevel(bob_id));
    try expectDecision(if (v12) .allowed else .denied, try run.predict(run.alice, room, alice_id, .{ .kick = target }));
    const result = try rooms.kick(run.alice.http, run.a, &run.alice.session, .{ .room_id = room, .user_id = bob_id }, options);
    if (v12) {
        try std.testing.expect(result == .done);
    } else {
        try expectRefused(result, 403, "M_FORBIDDEN");
    }
}

fn pagedHierarchy(run: Run, space: []const u8, expected: []const []const u8) !void {
    var request: spaces_api.HierarchyRequest = .{ .room_id = space, .limit = 2 };
    var seen: std.ArrayList([]const u8) = .empty;
    for (0..expected.len + 1) |page_index| {
        const out = try spaces_api.hierarchy(run.alice.http, run.a, &run.alice.session, request, .{ .timeout = timeout });
        if (out != .page) return error.HierarchyFailed;
        try std.testing.expectEqual(0, out.page.malformed_rooms);
        try std.testing.expect(out.page.rooms.len <= 2);
        for (out.page.rooms) |room| {
            if (seen.items.len == 0) {
                try std.testing.expect(room.isSpace());
                try std.testing.expectEqual(.public, room.join_rule);
                try std.testing.expectEqual(3, room.children.len);
                try std.testing.expectEqualStrings(expected[1], room.children[0].room_id.bytes);
            }
            try seen.append(run.a, room.room_id.bytes);
        }
        request.from = out.page.next_batch orelse {
            try std.testing.expect(page_index > 0);
            try expectRooms(expected, seen.items);
            return;
        };
    }
    return error.HierarchyDidNotTerminate;
}
