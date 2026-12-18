//! Matrix v1.19 `GET /_matrix/client/v3/sync`.
const std = @import("std");
const Event = @import("Event.zig");
const json = @import("json.zig");

/// One event kept as undecoded JSON. A malformed or deeply nested event sent by any room member
/// must not make the rest of the batch unreadable, since every retry would return it again.
pub const RawEvent = struct {
    /// Borrows the response body.
    bytes: []const u8,

    /// Only supports `std.json.Scanner` over complete input.
    pub fn jsonParse(_: std.mem.Allocator, source: anytype, _: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!RawEvent {
        _ = try source.peekNextTokenType(); // Skips the whitespace and comma before the value.
        const start = source.cursor;
        try source.skipValue();
        return .{ .bytes = source.input[start..source.cursor] };
    }

    /// The result is independent of the response body.
    pub fn decode(self: RawEvent, allocator: std.mem.Allocator) DecodeError!DecodedEvent {
        const doc = json.parse(std.json.Value, allocator, self.bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidEvent,
        };
        errdefer doc.deinit();
        return .{ .doc = doc, .value = try Event.fromValue(doc.value) };
    }
};

pub const DecodeError = error{ InvalidEvent, OutOfMemory };

pub const DecodedEvent = struct {
    doc: std.json.Parsed(std.json.Value),
    /// Valid until `deinit`.
    value: Event,

    pub fn deinit(self: *DecodedEvent) void {
        self.doc.deinit();
        self.* = undefined;
    }
};

pub const Events = struct { events: []const RawEvent = &.{} };

pub const Timeline = struct {
    events: []const RawEvent = &.{},
    /// The server omitted older events. `prev_batch` marks the start of `events`.
    limited: bool = false,
    prev_batch: ?json.String = null,
};

/// An omitted field is unchanged since the previous sync.
pub const Summary = struct {
    @"m.heroes": ?[]const json.String = null,
    @"m.joined_member_count": ?json.Unsigned = null,
    @"m.invited_member_count": ?json.Unsigned = null,
};

pub const UnreadCounts = struct {
    highlight_count: json.Unsigned = .{},
    notification_count: json.Unsigned = .{},
};

pub const JoinedRoom = struct {
    summary: Summary = .{},
    /// State up to the start of `timeline`. Ignore it when `state_after` is set.
    state: Events = .{},
    /// State up to the end of `timeline`. When set, even if empty, it is the only source of state.
    state_after: ?Events = null,
    timeline: Timeline = .{},
    ephemeral: Events = .{},
    account_data: Events = .{},
    unread_notifications: ?UnreadCounts = null,
    /// Keyed by thread root event ID.
    unread_thread_notifications: std.json.ArrayHashMap(UnreadCounts) = .{},
};

pub const InvitedRoom = struct { invite_state: Events = .{} };
pub const KnockedRoom = struct { knock_state: Events = .{} };

pub const LeftRoom = struct {
    /// See `JoinedRoom.state`.
    state: Events = .{},
    /// See `JoinedRoom.state_after`.
    state_after: ?Events = null,
    timeline: Timeline = .{},
    account_data: Events = .{},
};

/// Keyed by room ID exactly as the server sent it.
pub const Rooms = struct {
    join: std.json.ArrayHashMap(JoinedRoom) = .{},
    invite: std.json.ArrayHashMap(InvitedRoom) = .{},
    knock: std.json.ArrayHashMap(KnockedRoom) = .{},
    leave: std.json.ArrayHashMap(LeftRoom) = .{},
};

pub const DeviceLists = struct {
    changed: []const json.String = &.{},
    left: []const json.String = &.{},
};

pub const Batch = struct {
    /// Nonempty. The `since` token of the next request.
    next_batch: json.String,
    rooms: Rooms = .{},
    presence: Events = .{},
    account_data: Events = .{},
    /// The server deletes these once it receives `next_batch` as `since`.
    to_device: Events = .{},
    device_lists: DeviceLists = .{},
    /// A missing algorithm has no unclaimed keys.
    device_one_time_keys_count: std.json.ArrayHashMap(json.Unsigned) = .{},
    device_unused_fallback_key_types: ?[]const json.String = null,
};

pub const ParseError = error{ InvalidSyncResponse, OutOfMemory };

/// Parses a 200 response body. The result borrows `body`, which must outlive it.
/// Ignores unknown fields. Events stay undecoded until `RawEvent.decode`.
pub fn parseBatch(allocator: std.mem.Allocator, body: []const u8) ParseError!std.json.Parsed(Batch) {
    const doc = std.json.parseFromSlice(Batch, allocator, body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSyncResponse,
    };
    if (doc.value.next_batch.bytes.len == 0) {
        doc.deinit();
        return error.InvalidSyncResponse;
    }
    return doc;
}

test "fuzz batch parsing" {
    try std.testing.fuzz({}, struct {
        fn run(_: void, smith: *std.testing.Smith) !void {
            var bytes: [2048]u8 = undefined;
            const input = bytes[0..smith.slice(&bytes)];
            const doc = parseBatch(std.testing.allocator, input) catch return;
            defer doc.deinit();
            for (doc.value.to_device.events) |raw| {
                var event = raw.decode(std.testing.allocator) catch continue;
                event.deinit();
            }
        }
    }.run, .{ .corpus = &.{
        "{\"next_batch\":\"s\",\"to_device\":{\"events\":[{\"type\":\"x\",\"content\":{}} , 1]}}",
        "{\"next_batch\":\"\\u0073\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[]}}}}}",
    } });
}
