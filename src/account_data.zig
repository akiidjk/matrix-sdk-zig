//! Matrix v1.19 account data of the session's user: global, such as `m.direct`, or for one room, such
//! as `m.tag`.
//!
//! Each function sends one authenticated request, without retries or redirects, and validates its
//! input before connecting. The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");

pub const default_max_body_bytes: usize = 1024 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

/// As `rooms.Failure`, including which failures can leave a write applied.
pub const Failure = rooms.Failure;
pub const Error = rooms.Error;

pub const GetOutcome = union(enum) {
    /// The content JSON object, as the server sent it.
    content: []u8,
    /// The user has no account data of this type here (HTTP 404 `M_NOT_FOUND`).
    not_found,
    failed: Failure,

    pub fn deinit(self: *GetOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .content => |bytes| allocator.free(bytes),
            .not_found => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const SetOutcome = rooms.Outcome;

/// `GET /_matrix/client/v3/user/{userId}/account_data/{type}`. `event_type` is nonempty UTF-8 without
/// NUL, and not `.` or `..`.
pub fn get(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, event_type: []const u8, options: Options) Error!GetOutcome {
    return read(client, allocator, session, null, event_type, options);
}

/// `GET /_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}`. `event_type` as for `get`.
pub fn getRoom(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: []const u8, event_type: []const u8, options: Options) Error!GetOutcome {
    return read(client, allocator, session, room_id, event_type, options);
}

/// `PUT /_matrix/client/v3/user/{userId}/account_data/{type}`. `content` is a JSON object, sent
/// unchanged. The server refuses the types it manages itself, `m.fully_read` and `m.push_rules`.
pub fn set(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, event_type: []const u8, content: []const u8, options: Options) Error!SetOutcome {
    return write(client, allocator, session, null, event_type, content, options);
}

/// `PUT /_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}`. As `set`. Use
/// `rooms.setReadMarkers` for `m.fully_read`.
pub fn setRoom(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: []const u8, event_type: []const u8, content: []const u8, options: Options) Error!SetOutcome {
    return write(client, allocator, session, room_id, event_type, content, options);
}

/// Global account data when `room_id` is null.
fn read(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: ?[]const u8, event_type: []const u8, options: Options) Error!GetOutcome {
    if (!isValid(session, room_id, event_type)) return .{ .failed = .invalid_request };
    var result = try send(client, allocator, session, .get, room_id, event_type, "", options);
    switch (result) {
        .ok => |*response| {
            defer response.deinit(allocator);
            if (!try json.isObject(allocator, response.body)) return .{ .failed = .invalid_response };
            const body = response.body;
            response.body = &.{}; // Now owned by the outcome.
            return .{ .content = body };
        },
        .failed => |*reason| {
            if (reason.* == .matrix_error and reason.matrix_error.value.status == 404 and std.mem.eql(u8, reason.matrix_error.value.errcode, "M_NOT_FOUND")) {
                reason.deinit();
                return .not_found;
            }
            return .{ .failed = reason.* };
        },
    }
}

fn write(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: ?[]const u8, event_type: []const u8, content: []const u8, options: Options) Error!SetOutcome {
    if (!isValid(session, room_id, event_type) or !try json.isObject(allocator, content)) return .{ .failed = .invalid_request };
    var result = try send(client, allocator, session, .put, room_id, event_type, content, options);
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    return if (try json.isObject(allocator, response.body)) .done else .{ .failed = .invalid_response };
}

fn isValid(session: *const Session, room_id: ?[]const u8, event_type: []const u8) bool {
    _ = UserId.parseHistorical(session.user_id) catch return false;
    if (room_id) |id| _ = identifiers.RoomId.parse(id) catch return false;
    return event_type.len != 0 and uri.isSegment(event_type);
}

fn send(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, method: endpoint.Method, room_id: ?[]const u8, event_type: []const u8, body: []const u8, options: Options) Error!endpoint.Result(Failure) {
    const user = uri.escaped(session.user_id);
    const path = if (room_id) |id|
        try std.fmt.allocPrint(allocator, "/_matrix/client/v3/user/{f}/rooms/{f}/account_data/{f}", .{ user, uri.escaped(id), uri.escaped(event_type) })
    else
        try std.fmt.allocPrint(allocator, "/_matrix/client/v3/user/{f}/account_data/{f}", .{ user, uri.escaped(event_type) });
    defer allocator.free(path);
    return endpoint.send(Failure, client, allocator, session, method, path, body, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
}
