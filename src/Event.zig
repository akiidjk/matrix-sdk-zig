const std = @import("std");
const Event = @This();
const UserId = @import("UserId.zig");
const EventId = @import("identifiers.zig").EventId;
const Value = std.json.Value;

raw: Value,
event_type: []const u8,
event_id: ?EventId,
sender: ?UserId,
content: union(enum) {
    message: struct { msgtype: []const u8, body: []const u8 },
    unknown,
},

pub const ParseError = error{InvalidEvent};

fn string(value: Value) ParseError![]const u8 {
    if (value != .string) return error.InvalidEvent;
    return value.string;
}

/// Borrows a generic event envelope. Timeline-specific fields may be absent.
pub fn fromValue(value: Value) ParseError!Event {
    if (value != .object) return error.InvalidEvent;
    const fields = value.object;
    const kind = try string(fields.get("type") orelse return error.InvalidEvent);
    const content = fields.get("content") orelse return error.InvalidEvent;
    if (kind.len == 0 or content != .object) return error.InvalidEvent;
    const message = std.mem.eql(u8, kind, "m.room.message");
    return .{
        .raw = value,
        .event_type = kind,
        .event_id = if (fields.get("event_id")) |id| EventId.parse(try string(id)) catch return error.InvalidEvent else null,
        .sender = if (fields.get("sender")) |id| UserId.parseHistorical(try string(id)) catch return error.InvalidEvent else null,
        .content = if (message) .{ .message = .{
            .msgtype = try string(content.object.get("msgtype") orelse return error.InvalidEvent),
            .body = try string(content.object.get("body") orelse return error.InvalidEvent),
        } } else .unknown,
    };
}

pub fn jsonStringify(self: Event, writer: *std.json.Stringify) std.json.Stringify.Error!void {
    try writer.write(self.raw);
}
