//! Matrix v1.19 redaction algorithm, which depends on the room version.
//! See https://spec.matrix.org/v1.19/rooms/. Works on raw JSON, so events with undecodable content
//! can still be redacted. Results may borrow the arena and the arguments.
const std = @import("std");
const json = @import("json.zig");
const RawEvent = @import("sync.zig").RawEvent;

const Allocator = std.mem.Allocator;
const Error = Allocator.Error;
const RoomVersion = @import("community_events.zig").RoomVersion;
const newest_version = RoomVersion.newest_known;

/// Reads the room version from `m.room.create`. Null when the event is missing or unreadable.
/// An unrecognized version follows the newest known rules.
pub fn roomVersion(arena: Allocator, create: ?RawEvent) Error!?u8 {
    const event = create orelse return null;
    const fields = try parse(Object, arena, event) orelse return null;
    const content = try object(arena, fields, "content") orelse return null;
    const value = content.map.get("room_version") orelse {
        // A stripped version implies pre-v11 targeting. Earlier content retention rules cannot be recovered.
        const unsigned = try object(arena, fields, "unsigned") orelse return 1;
        return if (try object(arena, unsigned, "redacted_because") != null) 10 else 1;
    };
    const text = try parse(json.String, arena, value) orelse return null;
    return switch (RoomVersion.parse(text.bytes)) {
        .known => |version| version,
        .unknown => newest_version,
    };
}

/// Returns the event ID that an `m.room.redaction` event names.
/// Servers may copy `redacts` to the other location, but only authorize the one the version defines.
pub fn target(arena: Allocator, redaction: RawEvent, version: ?u8) Error!?[]const u8 {
    const fields = try parse(Object, arena, redaction) orelse return null;
    const top = try string(arena, fields, "redacts");
    const inner = if (try object(arena, fields, "content")) |content| try string(arena, content, "redacts") else null;
    if (version) |known| return if (known >= 11) inner else top;
    if (top != null and inner != null and !std.mem.eql(u8, top.?, inner.?)) return null;
    return inner orelse top;
}

/// Returns `event` as a server would serve it after `redaction`. Null when `event` is not an object.
pub fn apply(arena: Allocator, event: RawEvent, redaction: RawEvent, version: ?u8) Error!?RawEvent {
    const fields = try parse(Object, arena, event) orelse return null;
    const kind = try string(arena, fields, "type") orelse return null;
    const content = try retainedContent(arena, kind, fields, version orelse newest_version);
    const marker = if (try isDecodableMarker(arena, redaction)) redaction.bytes else "{}";
    return try render(arena, fields, content, marker, version);
}

/// Hostile content of the redaction must not make the state event undecodable.
/// Checked at its final depth, without the retained fields, which can be undecodable on their own.
fn isDecodableMarker(arena: Allocator, redaction: RawEvent) Error!bool {
    const wrapped = try std.mem.concat(arena, u8, &.{ "{\"unsigned\":{\"redacted_because\":", redaction.bytes, "}}" });
    // An empty struct checks nesting and duplicate keys without building a tree.
    const checked = json.parse(struct {}, arena, wrapped) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    checked.deinit();
    return true;
}

fn render(arena: Allocator, fields: Object, content: []const u8, redacted_because: []const u8, version: ?u8) Error!RawEvent {
    var out: std.ArrayList(u8) = .empty;
    try out.print(arena, "{{\"content\":{s},\"unsigned\":{{\"redacted_because\":{s}}}", .{ content, redacted_because });
    try copyFields(arena, &out, fields, &.{
        "event_id", "type", "room_id", "sender", "state_key", "hashes", "signatures", "depth", "prev_events", "auth_events", "origin_server_ts",
    });
    if ((version orelse newest_version) <= 10) try copyFields(arena, &out, fields, &.{ "origin", "membership", "prev_state" });
    try out.append(arena, '}');
    return .{ .bytes = out.items };
}

fn retainedContent(arena: Allocator, kind: []const u8, fields: Object, version: u8) Error![]const u8 {
    const content = try object(arena, fields, "content") orelse return "{}";
    const Kind = enum {
        @"m.room.create",
        @"m.room.member",
        @"m.room.join_rules",
        @"m.room.power_levels",
        @"m.room.history_visibility",
        @"m.room.aliases",
    };
    var out: std.ArrayList(u8) = .empty;
    switch (std.meta.stringToEnum(Kind, kind) orelse return "{}") {
        .@"m.room.create" => {
            if (version >= 11) return fields.map.get("content").?.bytes;
            try copyFields(arena, &out, content, &.{"creator"});
        },
        .@"m.room.member" => {
            try copyFields(arena, &out, content, &.{"membership"});
            if (version >= 9) try copyFields(arena, &out, content, &.{"join_authorised_via_users_server"});
            if (version >= 11) if (try object(arena, content, "third_party_invite")) |invite| {
                if (invite.map.get("signed")) |signed| try out.print(arena, ",\"third_party_invite\":{{\"signed\":{s}}}", .{signed.bytes});
            };
        },
        .@"m.room.join_rules" => {
            if (version >= 8) try copyFields(arena, &out, content, &.{"allow"});
            try copyFields(arena, &out, content, &.{"join_rule"});
        },
        .@"m.room.power_levels" => {
            try copyFields(arena, &out, content, &.{ "ban", "events", "events_default" });
            if (version >= 11) try copyFields(arena, &out, content, &.{"invite"});
            try copyFields(arena, &out, content, &.{ "kick", "redact", "state_default", "users", "users_default" });
        },
        .@"m.room.history_visibility" => try copyFields(arena, &out, content, &.{"history_visibility"}),
        .@"m.room.aliases" => if (version <= 5) try copyFields(arena, &out, content, &.{"aliases"}),
    }
    if (out.items.len == 0) return "{}";
    out.items[0] = '{'; // Replaces the first comma.
    try out.append(arena, '}');
    return out.items;
}

/// Precedes every field with a comma.
fn copyFields(arena: Allocator, out: *std.ArrayList(u8), from: Object, keys: []const []const u8) Error!void {
    for (keys) |key| if (from.map.get(key)) |value| try out.print(arena, ",\"{s}\":{s}", .{ key, value.bytes });
}

/// An object whose values stay undecoded.
const Object = std.json.ArrayHashMap(RawEvent);

fn object(arena: Allocator, fields: Object, key: []const u8) Error!?Object {
    return parse(Object, arena, fields.map.get(key) orelse return null);
}

fn string(arena: Allocator, fields: Object, key: []const u8) Error!?[]const u8 {
    const value = try parse(json.String, arena, fields.map.get(key) orelse return null) orelse return null;
    return value.bytes;
}

fn parse(comptime T: type, arena: Allocator, raw: RawEvent) Error!?T {
    return std.json.parseFromSliceLeaky(T, arena, raw.bytes, .{ .duplicate_field_behavior = .use_last }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
}
