//! Matrix v1.19 reports of events, rooms and users to the administrators of the homeserver.
//!
//! Each function sends one authenticated request, without retries or redirects, and validates its
//! input before connecting. The caller owns the returned outcome and must call `deinit`.
//!
//! `done` does not prove that the reported event, room or user exists: a server can hide that.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");

pub const default_max_body_bytes: usize = 64 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

/// As `rooms.Failure`, including which failures can leave a report filed.
pub const Failure = rooms.Failure;
pub const Error = rooms.Error;
pub const Outcome = rooms.Outcome;

pub const EventReport = struct {
    room_id: []const u8,
    event_id: []const u8,
    /// From -100, the most offensive, to 0. Matrix v1.18 removed it, so only older servers read it.
    score: ?i32 = null,
    /// UTF-8.
    reason: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/rooms/{roomId}/report/{eventId}`. The user must be joined to the room.
pub fn reportEvent(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: EventReport, options: Options) Error!Outcome {
    _ = identifiers.RoomId.parse(request.room_id) catch return .{ .failed = .invalid_request };
    _ = identifiers.EventId.parse(request.event_id) catch return .{ .failed = .invalid_request };
    if (request.score) |score| if (score < -100 or score > 0) return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/rooms/{f}/report/{f}", .{ uri.escaped(request.room_id), uri.escaped(request.event_id) });
    defer allocator.free(path);
    return send(client, allocator, session, path, request.reason, .{ .score = request.score, .reason = request.reason }, options);
}

pub const RoomReport = struct {
    room_id: []const u8,
    /// UTF-8. Sent blank when null, because the specification requires it.
    reason: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/rooms/{roomId}/report`. The user does not need to be joined to the room.
pub fn reportRoom(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: RoomReport, options: Options) Error!Outcome {
    _ = identifiers.RoomId.parse(request.room_id) catch return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/rooms/{f}/report", .{uri.escaped(request.room_id)});
    defer allocator.free(path);
    return send(client, allocator, session, path, request.reason, .{ .reason = request.reason orelse "" }, options);
}

pub const UserReport = struct {
    /// Must pass `UserId.parseHistorical`.
    user_id: []const u8,
    /// UTF-8. Sent blank when null, because the specification requires it.
    reason: ?[]const u8 = null,
};

/// `POST /_matrix/client/v3/users/{userId}/report`. The user does not need to share a room.
pub fn reportUser(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: UserReport, options: Options) Error!Outcome {
    _ = UserId.parseHistorical(request.user_id) catch return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/users/{f}/report", .{uri.escaped(request.user_id)});
    defer allocator.free(path);
    return send(client, allocator, session, path, request.reason, .{ .reason = request.reason orelse "" }, options);
}

fn send(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, path: []const u8, reason: ?[]const u8, body: anytype, options: Options) Error!Outcome {
    if (reason) |text| if (!std.unicode.utf8ValidateSlice(text)) return .{ .failed = .invalid_request };
    return endpoint.perform(Outcome, client, allocator, session, .post, path, body, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
}
