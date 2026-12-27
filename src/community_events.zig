//! Matrix v1.19 state events that define Spaces, membership and moderation:
//! `m.space.child`, `m.space.parent`, `m.room.create`, `m.room.member`,
//! `m.room.join_rules` and `m.room.power_levels`.
//!
//! Every view borrows the decoded event: keep the tree alive while using it.
//! Nothing allocates, so there is nothing to free. `content` keeps the whole
//! decoded object, unknown fields included. A parse failure concerns one event
//! only. The views decode what one event claims. Authorization, such as who may
//! send it or whether the room version supports a join rule, is for the caller.
const std = @import("std");
const Event = @import("Event.zig");
const ServerName = @import("ServerName.zig");
const UserId = @import("UserId.zig");
const identifiers = @import("identifiers.zig");
const rtc = @import("rtc.zig");
const RoomId = identifiers.RoomId;
const EventId = identifiers.EventId;
const Value = std.json.Value;

pub const ParseError = error{
    /// The event is not of the type this parser handles.
    WrongEventType,
    /// The state key is absent or not what the type requires.
    InvalidStateKey,
    /// A required field is missing, of the wrong type or outside the specification.
    InvalidContent,
};

/// Room versions 1 to 12 are known. Room versions are opaque strings, so anything
/// else, such as an experimental version, keeps its text and enables no feature.
pub const RoomVersion = union(enum) {
    known: u8,
    unknown: []const u8,

    pub const newest_known = 12;

    pub fn parse(text: []const u8) RoomVersion {
        if (text.len == 0 or text.len > 2 or text[0] == '0') return .{ .unknown = text };
        for (text) |ch| if (!std.ascii.isDigit(ch)) return .{ .unknown = text };
        const n = std.fmt.parseInt(u8, text, 10) catch return .{ .unknown = text };
        return if (n <= newest_known) .{ .known = n } else .{ .unknown = text };
    }

    /// Versions 1 to 9 accept integers written as strings in `m.room.power_levels`.
    pub fn legacyPowerLevelStrings(self: RoomVersion) bool {
        return self == .known and self.known <= 9;
    }

    /// Versions 1 to 5 do not enforce Canonical JSON, so power levels may be
    /// floats and are truncated.
    pub fn floatPowerLevels(self: RoomVersion) bool {
        return self == .known and self.known <= 5;
    }

    /// Versions 1 to 10 name the creator in `content.creator`, later ones use the sender.
    pub fn hasCreatorField(self: RoomVersion) bool {
        return self == .known and self.known <= 10;
    }

    /// Version 12 adds `additional_creators` and gives all creators infinite power.
    pub fn hasAdditionalCreators(self: RoomVersion) bool {
        return self == .known and self.known >= 12;
    }
};

fn ListIterator(comptime T: type, comptime decode: fn (Value) ?T) type {
    return struct {
        items: []const Value = &.{},
        index: usize = 0,

        /// Skips entries that `decode` does not accept.
        pub fn next(self: *@This()) ?T {
            while (self.index < self.items.len) {
                const item = self.items[self.index];
                self.index += 1;
                if (decode(item)) |decoded| return decoded;
            }
            return null;
        }

        pub fn count(self: @This()) usize {
            var copy = self;
            var n: usize = 0;
            while (copy.next() != null) n += 1;
            return n;
        }
    };
}

fn decodeServer(value: Value) ?ServerName {
    return ServerName.parse(string(value) orelse return null) catch null;
}

fn decodeUser(value: Value) ?UserId {
    return UserId.parseHistorical(string(value) orelse return null) catch null;
}

fn decodeAllowedRoom(value: Value) ?RoomId {
    const kind = string(field(value, "type")) orelse return null;
    if (!std.mem.eql(u8, kind, "m.room_membership")) return null;
    return RoomId.parse(string(field(value, "room_id")) orelse return null) catch null;
}

/// A non-empty list of valid server names.
pub const ServerList = struct {
    items: []const Value,

    pub const Iterator = ListIterator(ServerName, decodeServer);

    fn decode(value: ?Value) ?ServerList {
        const list = value orelse return null;
        if (list != .array or list.array.items.len == 0) return null;
        for (list.array.items) |item| if (decodeServer(item) == null) return null;
        return .{ .items = list.array.items };
    }

    pub fn len(self: ServerList) usize {
        return self.items.len;
    }

    pub fn iterator(self: ServerList) Iterator {
        return .{ .items = self.items };
    }
};

/// `m.space.child`. Without a usable `via` (including the `{}` that removes a
/// child) the room is not a child, so `parse` returns null.
pub const SpaceChild = struct {
    room_id: RoomId,
    sender: ?UserId,
    via: ServerList,
    /// Null when absent or invalid: one to 50 bytes between U+0020 and U+007E.
    order: ?[]const u8,
    suggested: bool,
    /// Null when absent or not a nonnegative integer.
    origin_server_ts: ?i64,
    content: Value,

    pub fn parse(event: Event) ParseError!?SpaceChild {
        try expectType(event, "m.space.child");
        const room_id = try roomIdKey(event);
        const content = try contentOf(event);
        const via = ServerList.decode(field(content, "via")) orelse return null;
        return .{
            .room_id = room_id,
            .sender = event.sender,
            .via = via,
            .order = validOrder(string(field(content, "order"))),
            .suggested = flag(field(content, "suggested")) orelse false,
            .origin_server_ts = timestamp(field(event.raw, "origin_server_ts")),
            .content = content,
        };
    }

    /// The order of children within a space: valid `order` values first, by code
    /// point, then `origin_server_ts`, then room ID. A missing timestamp sorts last.
    pub fn lessThan(_: void, a: SpaceChild, b: SpaceChild) bool {
        const by_order: std.math.Order = if (a.order) |x| (if (b.order) |y| std.mem.order(u8, x, y) else .lt) else if (b.order != null) .gt else .eq;
        if (by_order != .eq) return by_order == .lt;
        const x = a.origin_server_ts orelse std.math.maxInt(i64);
        const y = b.origin_server_ts orelse std.math.maxInt(i64);
        if (x != y) return x < y;
        return std.mem.lessThan(u8, a.room_id.bytes, b.room_id.bytes);
    }
};

fn timestamp(value: ?Value) ?i64 {
    const n = switch (value orelse return null) {
        .integer => |n| n,
        .number_string => |text| if (std.json.Scanner.isNumberFormattedLikeAnInteger(text)) std.fmt.parseInt(i64, text, 10) catch return null else return null,
        else => return null,
    };
    return if (n >= 0) n else null;
}

fn validOrder(text: ?[]const u8) ?[]const u8 {
    const order = text orelse return null;
    // The m.space.child schema requires at least one printable character.
    if (order.len == 0 or order.len > 50) return null;
    for (order) |ch| if (ch < 0x20 or ch > 0x7e) return null;
    return order;
}

/// `m.space.parent`. Without a usable `via` the room is not part of the parent,
/// so `parse` returns null.
pub const SpaceParent = struct {
    room_id: RoomId,
    sender: ?UserId,
    via: ServerList,
    canonical: bool,
    content: Value,

    pub fn parse(event: Event) ParseError!?SpaceParent {
        try expectType(event, "m.space.parent");
        const room_id = try roomIdKey(event);
        const content = try contentOf(event);
        const via = ServerList.decode(field(content, "via")) orelse return null;
        return .{
            .room_id = room_id,
            .sender = event.sender,
            .via = via,
            .canonical = flag(field(content, "canonical")) orelse false,
            .content = content,
        };
    }
};

/// `m.room.create`.
pub const Create = struct {
    sender: ?UserId,
    /// Defaults to version 1 when absent.
    room_version: RoomVersion,
    /// `content.creator`, only for room versions that have it.
    creator: ?UserId,
    federate: bool,
    room_type: ?[]const u8,
    predecessor: ?Predecessor,
    additional: []const Value,
    content: Value,

    pub const Predecessor = struct {
        room_id: RoomId,
        /// Deprecated since Matrix v1.16. Null when absent or invalid.
        event_id: ?EventId,
    };

    pub const CreatorIterator = ListIterator(UserId, decodeUser);

    /// Whether the room is a persistent call room, as `rtc.creation_content` makes it.
    pub fn isCallRoom(self: Create) bool {
        return std.mem.eql(u8, self.room_type orelse return false, rtc.room_type);
    }

    /// Room versions that define a creator need it: `content.creator` before
    /// version 11, the sender from then on. From version 12 a malformed
    /// `additional_creators` rejects the event, as the room version requires.
    /// Earlier versions never look at that field.
    pub fn parse(event: Event) ParseError!Create {
        try expectType(event, "m.room.create");
        try expectEmptyStateKey(event);
        const content = try contentOf(event);
        const version: RoomVersion = if (field(content, "room_version")) |value|
            RoomVersion.parse(string(value) orelse return error.InvalidContent)
        else
            .{ .known = 1 };
        var creator: ?UserId = null;
        if (version.hasCreatorField()) {
            const text = string(field(content, "creator")) orelse return error.InvalidContent;
            creator = UserId.parseHistorical(text) catch return error.InvalidContent;
        } else if (version == .known and event.sender == null) return error.InvalidContent;
        var additional: []const Value = &.{};
        if (version.hasAdditionalCreators()) if (field(content, "additional_creators")) |list| {
            if (list != .array) return error.InvalidContent;
            for (list.array.items) |item| if (decodeUser(item) == null) return error.InvalidContent;
            additional = list.array.items;
        };
        return .{
            .sender = event.sender,
            .room_version = version,
            .creator = creator,
            .federate = flag(field(content, "m.federate")) orelse true,
            .room_type = string(field(content, "type")),
            .predecessor = decodePredecessor(field(content, "predecessor")),
            .additional = additional,
            .content = content,
        };
    }

    pub fn isSpace(self: Create) bool {
        const kind = self.room_type orelse return false;
        return std.mem.eql(u8, kind, "m.space");
    }

    /// Empty before room version 12.
    pub fn additionalCreators(self: Create) CreatorIterator {
        return .{ .items = self.additional };
    }

    /// Room creators by the rules of the room version: `content.creator` before
    /// version 11, the sender in 11 and, from 12, also the additional creators.
    /// Never true for an unknown room version.
    pub fn isCreator(self: Create, user_id: []const u8) bool {
        if (self.room_version == .unknown) return false;
        if (self.creator) |creator| return std.mem.eql(u8, creator.bytes, user_id);
        if (self.sender) |sender| if (std.mem.eql(u8, sender.bytes, user_id)) return true;
        var it = self.additionalCreators();
        while (it.next()) |creator| if (std.mem.eql(u8, creator.bytes, user_id)) return true;
        return false;
    }
};

fn decodePredecessor(value: ?Value) ?Create.Predecessor {
    const predecessor = value orelse return null;
    const room_id = RoomId.parse(string(field(predecessor, "room_id")) orelse return null) catch return null;
    const event_id = if (string(field(predecessor, "event_id"))) |text| EventId.parse(text) catch null else null;
    return .{ .room_id = room_id, .event_id = event_id };
}

pub const Membership = enum { invite, join, knock, leave, ban };

/// `m.room.member`. The state key names the user the membership applies to.
pub const Member = struct {
    user_id: UserId,
    sender: ?UserId,
    membership: Membership,
    displayname: ?[]const u8,
    avatar_url: ?[]const u8,
    reason: ?[]const u8,
    is_direct: ?bool,
    join_authorised_via: ?UserId,
    has_third_party_invite: bool,
    content: Value,

    /// Fields of the wrong type read as absent. An unknown `membership` rejects the event.
    pub fn parse(event: Event) ParseError!Member {
        try expectType(event, "m.room.member");
        const key = event.state_key orelse return error.InvalidStateKey;
        const user_id = UserId.parseHistorical(key) catch return error.InvalidStateKey;
        const content = try contentOf(event);
        const name = string(field(content, "membership")) orelse return error.InvalidContent;
        return .{
            .user_id = user_id,
            .sender = event.sender,
            .membership = std.meta.stringToEnum(Membership, name) orelse return error.InvalidContent,
            .displayname = string(field(content, "displayname")),
            .avatar_url = string(field(content, "avatar_url")),
            .reason = string(field(content, "reason")),
            .is_direct = flag(field(content, "is_direct")),
            .join_authorised_via = decodeUser(field(content, "join_authorised_via_users_server") orelse .null),
            .has_third_party_invite = if (field(content, "third_party_invite")) |invite| invite == .object else false,
            .content = content,
        };
    }

    /// The user acts on their own membership, as when joining or leaving, rather than
    /// being invited, kicked or banned by someone else.
    pub fn isSelf(self: Member) bool {
        const sender = self.sender orelse return false;
        return std.mem.eql(u8, sender.bytes, self.user_id.bytes);
    }
};

pub const JoinRule = enum { public, invite, knock, private, restricted, knock_restricted, unknown };

/// `m.room.join_rules`.
pub const JoinRules = struct {
    rule: JoinRule,
    /// The text as sent, also for `.unknown`.
    rule_name: []const u8,
    allow: []const Value,
    content: Value,

    pub const RoomIterator = ListIterator(RoomId, decodeAllowedRoom);

    pub fn parse(event: Event) ParseError!JoinRules {
        try expectType(event, "m.room.join_rules");
        try expectEmptyStateKey(event);
        const content = try contentOf(event);
        const name = string(field(content, "join_rule")) orelse return error.InvalidContent;
        const allow = field(content, "allow");
        return .{
            .rule = std.meta.stringToEnum(JoinRule, name) orelse .unknown,
            .rule_name = name,
            .allow = if (allow != null and allow.? == .array) allow.?.array.items else &.{},
            .content = content,
        };
    }

    /// Rooms whose members may join a `restricted` or `knock_restricted` room.
    /// Skips conditions that cannot be satisfied: unknown types and malformed entries.
    pub fn allowedRooms(self: JoinRules) RoomIterator {
        return .{ .items = self.allow };
    }
};

const max_level: i64 = (1 << 53) - 1;

/// A decoded `users`, `events` or `notifications` mapping with checked levels.
pub const LevelMap = struct {
    map: ?std.json.ObjectMap = null,
    version: RoomVersion = .{ .unknown = "" },

    pub const Entry = struct { key: []const u8, level: i64 };

    pub const Iterator = struct {
        levels: LevelMap,
        index: usize = 0,

        pub fn next(self: *Iterator) ?Entry {
            const map = self.levels.map orelse return null;
            if (self.index >= map.count()) return null;
            defer self.index += 1;
            // `PowerLevels.parse` checked every level.
            const level = decodeLevel(map.values()[self.index], self.levels.version) orelse unreachable;
            return .{ .key = map.keys()[self.index], .level = level };
        }
    };

    pub fn get(self: LevelMap, key: []const u8) ?i64 {
        const map = self.map orelse return null;
        return decodeLevel(map.get(key) orelse return null, self.version);
    }

    pub fn count(self: LevelMap) usize {
        return if (self.map) |map| map.count() else 0;
    }

    pub fn iterator(self: LevelMap) Iterator {
        return .{ .levels = self };
    }
};

/// Zig also decodes fractions and exponents into integers, so each format is
/// checked against the room version.
fn decodeLevel(value: Value, version: RoomVersion) ?i64 {
    const level: i64 = switch (value) {
        .integer => |n| n,
        .number_string => |text| if (std.json.Scanner.isNumberFormattedLikeAnInteger(text))
            std.fmt.parseInt(i64, text, 10) catch return null
        else
            decodeFloat(text, version) orelse return null,
        .float => |f| truncateFloat(f, version) orelse return null,
        .string => |text| if (version.legacyPowerLevelStrings()) decodeLegacyString(text) orelse return null else return null,
        else => return null,
    };
    return if (version.floatPowerLevels() or (level >= -max_level and level <= max_level)) level else null;
}

fn decodeFloat(text: []const u8, version: RoomVersion) ?i64 {
    return truncateFloat(std.fmt.parseFloat(f64, text) catch return null, version);
}

fn truncateFloat(f: f64, version: RoomVersion) ?i64 {
    if (!version.floatPowerLevels() or !std.math.isFinite(f)) return null;
    const whole = @trunc(f);
    return if (whole >= -0x1p63 and whole < 0x1p63) @intFromFloat(whole) else null;
}

fn decodeLegacyString(raw: []const u8) ?i64 {
    const text = std.mem.trim(u8, raw, &std.ascii.whitespace);
    const digits = if (text.len != 0 and (text[0] == '-' or text[0] == '+')) text[1..] else text;
    if (digits.len == 0) return null;
    for (digits) |ch| if (!std.ascii.isDigit(ch)) return null;
    return std.fmt.parseInt(i64, text, 10) catch null;
}

/// `m.room.power_levels`. Absent levels are null in the fields. The query
/// methods apply the defaults, which do not depend on the room version.
pub const PowerLevels = struct {
    ban: ?i64,
    kick: ?i64,
    redact: ?i64,
    invite: ?i64,
    users_default: ?i64,
    events_default: ?i64,
    state_default: ?i64,
    users: LevelMap,
    events: LevelMap,
    notifications: LevelMap,
    content: Value,

    /// Checks every level once, so later lookups cannot fail, and keys of `users`
    /// must be user IDs. One bad entry rejects the event, including malformed notifications
    /// in versions 1–5 where authorization did not check them. The room version, from `Create.room_version`, selects the formats
    /// accepted for a level:
    ///
    /// - versions 1 to 5: integers, floats (truncated) and strings,
    /// - versions 6 to 9: integers and strings,
    /// - version 10 and later, and unknown versions: integers.
    ///
    /// Integers stay within the Canonical JSON bounds, except in versions 1 to 5,
    /// which reach the `i64` limits. Strings follow the grammar of the specification:
    /// surrounding ASCII whitespace, one optional sign, decimal digits with any
    /// leading zeros. Unicode whitespace is not recognized.
    pub fn parse(event: Event, version: RoomVersion) ParseError!PowerLevels {
        try expectType(event, "m.room.power_levels");
        try expectEmptyStateKey(event);
        const content = try contentOf(event);
        return .{
            .ban = try levelField(content, "ban", version),
            .kick = try levelField(content, "kick", version),
            .redact = try levelField(content, "redact", version),
            .invite = try levelField(content, "invite", version),
            .users_default = try levelField(content, "users_default", version),
            .events_default = try levelField(content, "events_default", version),
            .state_default = try levelField(content, "state_default", version),
            .users = try levelMap(content, "users", version, true),
            .events = try levelMap(content, "events", version, false),
            .notifications = try levelMap(content, "notifications", version, false),
            .content = content,
        };
    }

    pub fn userLevel(self: PowerLevels, user_id: []const u8) i64 {
        return self.users.get(user_id) orelse self.users_default orelse 0;
    }

    /// Message events default to `events_default`, state events to `state_default`.
    pub fn eventLevel(self: PowerLevels, event_type: []const u8, is_state: bool) i64 {
        return self.events.get(event_type) orelse if (is_state) self.state_default orelse 50 else self.events_default orelse 0;
    }

    pub fn banLevel(self: PowerLevels) i64 {
        return self.ban orelse 50;
    }

    pub fn kickLevel(self: PowerLevels) i64 {
        return self.kick orelse 50;
    }

    pub fn redactLevel(self: PowerLevels) i64 {
        return self.redact orelse 50;
    }

    pub fn inviteLevel(self: PowerLevels) i64 {
        return self.invite orelse 0;
    }

    /// Only `room` has a default.
    pub fn notificationLevel(self: PowerLevels, key: []const u8) ?i64 {
        return self.notifications.get(key) orelse if (std.mem.eql(u8, key, "room")) 50 else null;
    }

    /// Room version 12 does not allow `users` to name a room creator.
    pub fn listsCreator(self: PowerLevels, create: Create) bool {
        var it = self.users.iterator();
        while (it.next()) |entry| if (create.isCreator(entry.key)) return true;
        return false;
    }
};

fn levelField(content: Value, name: []const u8, version: RoomVersion) ParseError!?i64 {
    const value = field(content, name) orelse return null;
    return decodeLevel(value, version) orelse error.InvalidContent;
}

fn levelMap(content: Value, name: []const u8, version: RoomVersion, user_keys: bool) ParseError!LevelMap {
    const value = field(content, name) orelse return .{};
    if (value != .object) return error.InvalidContent;
    for (value.object.keys(), value.object.values()) |key, level| {
        if (decodeLevel(level, version) == null) return error.InvalidContent;
        if (user_keys) _ = UserId.parseHistorical(key) catch return error.InvalidContent;
    }
    return .{ .map = value.object, .version = version };
}

fn expectType(event: Event, kind: []const u8) ParseError!void {
    if (!std.mem.eql(u8, event.event_type, kind)) return error.WrongEventType;
}

fn expectEmptyStateKey(event: Event) ParseError!void {
    const key = event.state_key orelse return error.InvalidStateKey;
    if (key.len != 0) return error.InvalidStateKey;
}

fn roomIdKey(event: Event) ParseError!RoomId {
    return RoomId.parse(event.state_key orelse return error.InvalidStateKey) catch error.InvalidStateKey;
}

fn contentOf(event: Event) ParseError!Value {
    return field(event.raw, "content") orelse error.InvalidContent;
}

fn field(value: Value, name: []const u8) ?Value {
    return if (value == .object) value.object.get(name) else null;
}

fn string(value: ?Value) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}

fn flag(value: ?Value) ?bool {
    const present = value orelse return null;
    return if (present == .bool) present.bool else null;
}
