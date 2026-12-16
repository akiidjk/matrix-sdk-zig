const std = @import("std");
const Event = @This();
const UserId = @import("UserId.zig");
const EventId = @import("identifiers.zig").EventId;
const Value = std.json.Value;
const json = @import("json.zig");

raw: Value,
event_type: []const u8,
event_id: ?EventId,
sender: ?UserId,
content: union(enum) {
    message: struct { msgtype: []const u8, body: []const u8 },
    unknown,
},

pub const ParseError = error{InvalidEvent};

const Envelope = struct {
    type: json.String,
    content: Value,
    event_id: OptionalString = .{},
    sender: OptionalString = .{},
};

const OptionalString = struct {
    bytes: ?[]const u8 = null,

    pub fn jsonParseFromValue(_: std.mem.Allocator, value: Value, _: std.json.ParseOptions) error{UnexpectedToken}!OptionalString {
        if (value != .string) return error.UnexpectedToken;
        return .{ .bytes = value.string };
    }
};

const Message = struct { msgtype: json.String, body: json.String };

/// Borrows a generic event envelope. Timeline-specific fields may be absent.
pub fn fromValue(value: Value) ParseError!Event {
    const fields = json.borrow(Envelope, value) catch return error.InvalidEvent;
    const kind = fields.type.bytes;
    if (kind.len == 0 or fields.content != .object) return error.InvalidEvent;
    var event: Event = .{
        .raw = value,
        .event_type = kind,
        .event_id = if (fields.event_id.bytes) |id| EventId.parse(id) catch return error.InvalidEvent else null,
        .sender = if (fields.sender.bytes) |id| UserId.parseHistorical(id) catch return error.InvalidEvent else null,
        .content = .unknown,
    };
    if (std.mem.eql(u8, kind, "m.room.message")) {
        const message = json.borrow(Message, fields.content) catch return error.InvalidEvent;
        event.content = .{ .message = .{ .msgtype = message.msgtype.bytes, .body = message.body.bytes } };
    }
    return event;
}

pub fn jsonStringify(self: Event, writer: *std.json.Stringify) std.json.Stringify.Error!void {
    try writer.write(self.raw);
}
