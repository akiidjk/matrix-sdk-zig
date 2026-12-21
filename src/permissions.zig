//! Predicts from synchronized state whether a room would accept an action, by the authorization
//! rules of Matrix v1.19 room versions 1 to 12 and the client-server API.
//! A prediction is for display and early feedback only: the server decides, and state can be stale.
const std = @import("std");
const ce = @import("community_events.zig");
const Event = @import("Event.zig");
const SyncStore = @import("SyncStore.zig");
const UserId = @import("UserId.zig");
const Value = std.json.Value;

/// Ordered: `all` takes the minimum of requirements, `any` the maximum of alternatives.
pub const Decision = enum {
    denied,
    /// The local state cannot tell: something relevant is missing, malformed, unproven or of an
    /// unrecognized room version. Ask the server by trying.
    unknown,
    allowed,

    fn of(value: bool) Decision {
        return if (value) .allowed else .denied;
    }

    fn not(self: Decision) Decision {
        return switch (self) {
            .denied => .allowed,
            .unknown => .unknown,
            .allowed => .denied,
        };
    }
};

pub const Action = union(enum) {
    /// The type of a message event. In encrypted rooms this is `m.room.encrypted`.
    /// Prefer `redact` for `m.room.redaction`. At most unknown for `m.room.power_levels`, whose
    /// content decides.
    send_message: []const u8,
    /// Always unknown for `m.room.member`, which the membership actions cover. For
    /// `m.room.power_levels` this ignores the content, unlike `set_power_levels`.
    send_state: struct { event_type: []const u8, state_key: []const u8 = "" },
    /// The sender of the event to redact.
    redact: UserId,
    /// The complete new content of `m.room.power_levels`.
    set_power_levels: Value,
    join,
    knock,
    /// Also rejects an invite or retracts a knock.
    leave,
    invite: UserId,
    /// Also revokes an invite or rejects a knock. Denied for a user who is not in the room or banned.
    kick: UserId,
    ban: UserId,
    unban: UserId,
};

/// Whether `actor` may perform `action`. `own_user` is the account that `room` was synchronized for.
///
/// The state of joined rooms is used in full. Absent state is unknown rather than defaulted,
/// because sync filters can hide it. Rooms that are not joined only answer for `own_user`: invites
/// and knocks carry unproven stripped state, and left rooms are no longer updated.
// ponytail: decodes the needed state on every call; split out a decoded snapshot if checking long lists gets slow.
pub fn check(
    gpa: std.mem.Allocator,
    room: *const SyncStore.Room,
    own_user: UserId,
    actor: UserId,
    action: Action,
) error{OutOfMemory}!Decision {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    if (room.membership != .join and !same(own_user, actor)) return .unknown;

    const create_event = try decode(arena.allocator(), room, "m.room.create", "") orelse return .unknown;
    const create = ce.Create.parse(create_event) catch return .unknown;
    const version = switch (create.room_version) {
        .known => |number| number,
        .unknown => return .unknown,
    };
    // Before version 11, redaction removes the version, which would then read as version 1.
    if (!create.content.object.contains("room_version") and isRedacted(create_event)) return .unknown;

    var rules: Rules = .{
        .arena = arena.allocator(),
        .room = room,
        .own_user = own_user,
        .actor = actor,
        .create = create,
        .version = version,
    };
    if (room.membership == .join) if (try decode(rules.arena, room, "m.room.power_levels", "")) |event| {
        rules.levels = ce.PowerLevels.parse(event, create.room_version) catch null;
    };
    return all(&.{ rules.federated(), try rules.evaluate(action) });
}

const Rules = struct {
    arena: std.mem.Allocator,
    room: *const SyncStore.Room,
    own_user: UserId,
    actor: UserId,
    create: ce.Create,
    version: u8,
    /// Null when unknown.
    levels: ?ce.PowerLevels = null,

    const Memberships = std.EnumSet(ce.Membership);

    fn evaluate(self: Rules, action: Action) !Decision {
        const actor = self.actor;
        switch (action) {
            .send_message => |event_type| {
                // The authorization rules go by type, also without a state key.
                const Special = enum { @"m.room.create", @"m.room.member", @"m.room.aliases", @"m.room.third_party_invite", @"m.room.power_levels" };
                const special = std.meta.stringToEnum(Special, event_type);
                if (special) |kind| switch (kind) {
                    .@"m.room.create", .@"m.room.member" => return .denied,
                    .@"m.room.aliases" => if (self.version <= 5) return .denied,
                    .@"m.room.third_party_invite" => return self.mayInvite(),
                    .@"m.room.power_levels" => {},
                };
                const send = all(&.{ try self.isJoined(), self.reaches(self.eventLevel(event_type, false)) });
                if (special == .@"m.room.power_levels") return all(&.{ send, .unknown });
                if (!std.mem.eql(u8, event_type, "m.room.redaction")) return send;
                // Redacting own events needs no further level, but the target is not known here.
                return all(&.{ send, any(&.{ self.reaches(self.level("redactLevel")), .unknown }) });
            },
            .redact => |sender| return all(&.{
                try self.isJoined(),
                self.reaches(self.eventLevel("m.room.redaction", false)),
                any(&.{ .of(same(actor, sender)), self.reaches(self.level("redactLevel")) }),
            }),
            .send_state => |state| {
                const Special = enum { @"m.room.create", @"m.room.member", @"m.room.aliases", @"m.room.third_party_invite" };
                if (std.meta.stringToEnum(Special, state.event_type)) |special| switch (special) {
                    .@"m.room.create" => return .denied,
                    .@"m.room.member" => return .unknown,
                    // These versions do not require the sender to be joined.
                    .@"m.room.aliases" => if (self.version <= 5) return .of(std.mem.eql(u8, state.state_key, actor.server.bytes)),
                    .@"m.room.third_party_invite" => return self.mayInvite(),
                };
                const foreign = std.mem.startsWith(u8, state.state_key, "@") and !std.mem.eql(u8, state.state_key, actor.bytes);
                return all(&.{ .of(!foreign), try self.isJoined(), self.reaches(self.eventLevel(state.event_type, true)) });
            },
            .set_power_levels => |content| return all(&.{
                try self.isJoined(),
                self.reaches(self.eventLevel("m.room.power_levels", true)),
                try self.mayChangeLevels(content),
            }),
            .join => return all(&.{ (try self.isIn(actor, &.{.ban})).not(), try self.joinRuleAdmits() }),
            .knock => {
                if (self.version < 7) return .denied;
                const outside = (try self.isIn(actor, &.{ .ban, .invite, .join })).not();
                const rule = try self.joinRule() orelse return all(&.{ outside, .unknown });
                return all(&.{ outside, .of(switch (rule.rule) {
                    .knock => true,
                    .knock_restricted => self.version >= 10,
                    else => false,
                }) });
            },
            .leave => return self.isIn(actor, &.{ .invite, .join, .knock }),
            .invite => |target| return all(&.{
                try self.isJoined(),
                (try self.isIn(target, &.{ .join, .ban })).not(),
                self.reaches(self.level("inviteLevel")),
            }),
            .kick => |target| {
                const present = try self.isIn(target, &.{ .invite, .join, .knock });
                if (same(actor, target)) return present;
                return all(&.{ try self.isJoined(), present, self.reaches(self.level("kickLevel")), self.outranks(target) });
            },
            .ban => |target| return all(&.{ try self.isJoined(), self.reaches(self.level("banLevel")), self.outranks(target) }),
            .unban => |target| return all(&.{
                try self.isJoined(),
                try self.isIn(target, &.{.ban}),
                self.reaches(self.level("banLevel")),
                self.reaches(self.level("kickLevel")),
                self.outranks(target),
            }),
        }
    }

    fn federated(self: Rules) Decision {
        if (self.create.federate) return .allowed;
        const creator = self.create.sender orelse return .unknown;
        return .of(std.mem.eql(u8, creator.server.bytes, self.actor.server.bytes));
    }

    fn mayInvite(self: Rules) !Decision {
        return all(&.{ try self.isJoined(), self.reaches(self.level("inviteLevel")) });
    }

    fn isJoined(self: Rules) !Decision {
        return self.isIn(self.actor, &.{.join});
    }

    fn isIn(self: Rules, user: UserId, wanted: []const ce.Membership) !Decision {
        const possible = try self.memberships(user);
        const matching = possible.intersectWith(.initMany(wanted));
        if (matching.count() == 0) return .denied;
        return if (matching.eql(possible)) .allowed else .unknown;
    }

    /// Every membership the user could have, given what is known.
    fn memberships(self: Rules, user: UserId) !Memberships {
        const own = same(user, self.own_user);
        // The section of the sync response that lists the room proves the own membership.
        if (own) switch (self.room.membership) {
            .join => return .initOne(.join),
            .invite => return .initOne(.invite),
            .knock => return .initOne(.knock),
            .leave => {},
        };
        const possible: Memberships = if (own) .initMany(&.{ .leave, .ban }) else .full;
        const event = try decode(self.arena, self.room, "m.room.member", user.bytes) orelse return possible;
        const member = ce.Member.parse(event) catch return possible;
        return if (possible.contains(member.membership)) .initOne(member.membership) else possible;
    }

    fn joinRule(self: Rules) !?ce.JoinRules {
        if (self.room.membership == .leave) return null;
        const event = try decode(self.arena, self.room, "m.room.join_rules", "") orelse return null;
        return ce.JoinRules.parse(event) catch null;
    }

    fn joinRuleAdmits(self: Rules) !Decision {
        const rule = try self.joinRule() orelse return .unknown;
        const since: u8 = switch (rule.rule) {
            .public => return .allowed,
            .private, .unknown => return .denied,
            .invite => 1,
            .knock => 7,
            .restricted => 8,
            .knock_restricted => 10,
        };
        if (self.version < since) return .denied;
        // Meeting a condition also takes a server that vouches for the user.
        const conditional = (rule.rule == .restricted or rule.rule == .knock_restricted) and rule.allowedRooms().count() != 0;
        return any(&.{ try self.isIn(self.actor, &.{ .invite, .join }), if (conditional) .unknown else .denied });
    }

    /// Creators have infinite power from version 12 on, whatever the power levels say.
    fn isCreator(self: Rules, user: UserId) bool {
        return self.create.room_version.hasAdditionalCreators() and self.create.isCreator(user.bytes);
    }

    fn userLevel(self: Rules, user: UserId) ?i64 {
        return if (self.levels) |levels| levels.userLevel(user.bytes) else null;
    }

    fn eventLevel(self: Rules, event_type: []const u8, is_state: bool) ?i64 {
        return if (self.levels) |levels| levels.eventLevel(event_type, is_state) else null;
    }

    fn level(self: Rules, comptime getter: []const u8) ?i64 {
        return if (self.levels) |levels| @field(ce.PowerLevels, getter)(levels) else null;
    }

    fn reaches(self: Rules, required: ?i64) Decision {
        if (self.isCreator(self.actor)) return .allowed;
        return .of((self.userLevel(self.actor) orelse return .unknown) >= (required orelse return .unknown));
    }

    fn outranks(self: Rules, target: UserId) Decision {
        if (self.isCreator(target)) return .denied;
        if (self.isCreator(self.actor)) return .allowed;
        return .of((self.userLevel(self.actor) orelse return .unknown) > (self.userLevel(target) orelse return .unknown));
    }

    fn mayChangeLevels(self: Rules, content: Value) !Decision {
        if (content != .object) return .denied;
        var raw: std.json.ObjectMap = .empty;
        try raw.put(self.arena, "type", .{ .string = "m.room.power_levels" });
        try raw.put(self.arena, "state_key", .{ .string = "" });
        try raw.put(self.arena, "content", content);
        const event = Event.fromValue(.{ .object = raw }) catch return .denied;
        const new = ce.PowerLevels.parse(event, self.create.room_version) catch return .denied;
        if (self.create.room_version.hasAdditionalCreators() and new.listsCreator(self.create)) return .denied;
        if (self.isCreator(self.actor)) return .allowed;

        const old = self.levels orelse return .unknown;
        const limit = old.userLevel(self.actor.bytes);
        inline for (.{ "users_default", "events_default", "state_default", "ban", "redact", "kick", "invite" }) |name| {
            if (!mayChange(@field(old, name), @field(new, name), limit)) return .denied;
        }
        if (!mayChangeMap(old.events, new.events, limit)) return .denied;
        if (self.version >= 6 and !mayChangeMap(old.notifications, new.notifications, limit)) return .denied;

        var before = old.users.iterator();
        while (before.next()) |entry| {
            // Others at the level of the sender are already out of reach.
            if (entry.level >= limit and new.users.get(entry.key) != entry.level and !std.mem.eql(u8, entry.key, self.actor.bytes)) return .denied;
        }
        var after = new.users.iterator();
        while (after.next()) |entry| {
            if (entry.level > limit and old.users.get(entry.key) != entry.level) return .denied;
        }
        return .allowed;
    }
};

fn mayChange(old: ?i64, new: ?i64, limit: i64) bool {
    if (old == new) return true;
    return (old orelse limit) <= limit and (new orelse limit) <= limit;
}

fn mayChangeMap(old: ce.LevelMap, new: ce.LevelMap, limit: i64) bool {
    for ([_]ce.LevelMap{ old, new }) |map| {
        var it = map.iterator();
        while (it.next()) |entry| if (!mayChange(old.get(entry.key), new.get(entry.key), limit)) return false;
    }
    return true;
}

fn all(decisions: []const Decision) Decision {
    var result: Decision = .allowed;
    for (decisions) |decision| if (@backingInt(decision) < @backingInt(result)) {
        result = decision;
    };
    return result;
}

fn any(decisions: []const Decision) Decision {
    var result: Decision = .denied;
    for (decisions) |decision| if (@backingInt(decision) > @backingInt(result)) {
        result = decision;
    };
    return result;
}

fn same(a: UserId, b: UserId) bool {
    return std.mem.eql(u8, a.bytes, b.bytes);
}

fn isRedacted(event: Event) bool {
    const unsigned = event.raw.object.get("unsigned") orelse return false;
    if (unsigned != .object) return false;
    return (unsigned.object.get("redacted_because") orelse return false) == .object;
}

/// Null when absent or malformed. Allocations stay in the arena.
fn decode(arena: std.mem.Allocator, room: *const SyncStore.Room, event_type: []const u8, state_key: []const u8) error{OutOfMemory}!?Event {
    const raw = room.stateEvent(event_type, state_key) orelse return null;
    const decoded = raw.decode(arena) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvent => return null,
    };
    return decoded.value;
}
