//! Internal decoding of a room as directory and hierarchy responses describe it. Not part of the public module.
const std = @import("std");
const community_events = @import("community_events.zig");
const identifiers = @import("identifiers.zig");
const Value = std.json.Value;

/// Optional fields of the wrong type read as absent.
pub const Room = struct {
    room_id: identifiers.RoomId,
    num_joined_members: u64,
    world_readable: bool,
    guest_can_join: bool,
    name: ?[]const u8,
    topic: ?[]const u8,
    avatar_url: ?[]const u8,
    canonical_alias: ?identifiers.RoomAlias,
    room_type: ?[]const u8,
    /// `.public` when absent, as specified.
    join_rule: community_events.JoinRule,
    raw: Value,

    pub fn isSpace(self: Room) bool {
        return std.mem.eql(u8, self.room_type orelse return false, "m.space");
    }
};

/// Null when a required field is missing or invalid. The result borrows `raw`, which `json.parse` produced.
pub fn decode(raw: Value) ?Room {
    if (raw != .object) return null;
    return .{
        .room_id = identifiers.RoomId.parse(string(raw, "room_id") orelse return null) catch return null,
        .num_joined_members = unsigned(raw, "num_joined_members") orelse return null,
        .world_readable = flag(raw, "world_readable") orelse return null,
        .guest_can_join = flag(raw, "guest_can_join") orelse return null,
        .name = string(raw, "name"),
        .topic = string(raw, "topic"),
        .avatar_url = string(raw, "avatar_url"),
        .canonical_alias = if (string(raw, "canonical_alias")) |text| identifiers.RoomAlias.parse(text) catch null else null,
        .room_type = string(raw, "room_type"),
        // A malformed rule must not read as public.
        .join_rule = if (raw.object.contains("join_rule"))
            std.meta.stringToEnum(community_events.JoinRule, string(raw, "join_rule") orelse "") orelse .unknown
        else
            .public,
        .raw = raw,
    };
}

pub fn string(object: Value, name: []const u8) ?[]const u8 {
    const value = object.object.get(name) orelse return null;
    return if (value == .string) value.string else null;
}

fn flag(object: Value, name: []const u8) ?bool {
    const value = object.object.get(name) orelse return null;
    return if (value == .bool) value.bool else null;
}

/// `json.parse` keeps every number as text.
fn unsigned(object: Value, name: []const u8) ?u64 {
    const value = object.object.get(name) orelse return null;
    return if (value == .number_string) std.fmt.parseUnsigned(u64, value.number_string, 10) catch null else null;
}
