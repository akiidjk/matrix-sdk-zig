//! Matrix v1.19 presence: read the state of any user, and set the own one. `sync` delivers changes.
//!
//! Each function sends one authenticated request without redirects, and validates its input before
//! connecting. Only `get` can retry. The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");

pub const default_max_body_bytes: usize = 64 * 1024;

pub const ReadOptions = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

/// As `rooms.Failure`, including which failures can leave a write applied.
pub const Failure = rooms.Failure;
pub const Error = rooms.Error;
pub const Outcome = rooms.Outcome;

pub const Presence = @import("sync.zig").Presence;

/// An optional field is null if the server omitted it or sent another type than expected.
pub const Status = struct {
    presence: Presence,
    /// Milliseconds since the user last did something.
    last_active_ago: ?u64 = null,
    /// Chosen by the user, so do not trust it.
    status_msg: ?[]u8 = null,
    currently_active: ?bool = null,

    pub fn deinit(self: *Status, allocator: std.mem.Allocator) void {
        if (self.status_msg) |message| allocator.free(message);
        self.* = undefined;
    }
};

pub const GetOutcome = union(enum) {
    status: Status,
    /// HTTP 403 `M_FORBIDDEN` and 404 mean that the user does not exist or does not show their presence.
    failed: Failure,

    pub fn deinit(self: *GetOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .status => |*found| found.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Slices are borrowed for the duration of the call.
pub const SetRequest = struct {
    presence: Presence,
    /// Not sent when null.
    status_msg: ?[]const u8 = null,
};

/// `GET /_matrix/client/v3/presence/{userId}/status`
pub fn get(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, user_id: []const u8, options: ReadOptions) Error!GetOutcome {
    _ = UserId.parseHistorical(user_id) catch return .{ .failed = .invalid_request };
    const path = try statusPath(allocator, user_id);
    defer allocator.free(path);
    var response = switch (try endpoint.send(Failure, client, allocator, session, .get, path, "", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout, .retry = options.retry })) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    return .{ .status = parse(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidStatus => return .{ .failed = .invalid_response },
    } };
}

/// `PUT /_matrix/client/v3/presence/{userId}/status`, for the session's user. A sync without
/// `set_presence` marks the user online again.
pub fn set(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: SetRequest, options: Options) Error!Outcome {
    _ = UserId.parseHistorical(session.user_id) catch return .{ .failed = .invalid_request };
    if (request.status_msg) |message| if (!std.unicode.utf8ValidateSlice(message)) return .{ .failed = .invalid_request };
    const path = try statusPath(allocator, session.user_id);
    defer allocator.free(path);
    return endpoint.perform(Outcome, client, allocator, session, .put, path, request, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
}

fn statusPath(allocator: std.mem.Allocator, user_id: []const u8) error{OutOfMemory}![]u8 {
    return std.fmt.allocPrint(allocator, "/_matrix/client/v3/presence/{f}/status", .{uri.escaped(user_id)});
}

const WireStatus = struct {
    // Zig also decodes numbers into enums.
    presence: json.String,
    last_active_ago: std.json.Value = .null,
    status_msg: json.LenientString = .{},
    currently_active: std.json.Value = .null,
};

fn parse(allocator: std.mem.Allocator, body: []const u8) error{ InvalidStatus, OutOfMemory }!Status {
    const doc = json.parse(WireStatus, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidStatus,
    };
    defer doc.deinit();
    const wire = doc.value;
    return .{
        .presence = std.meta.stringToEnum(Presence, wire.presence.bytes) orelse return error.InvalidStatus,
        .last_active_ago = if (wire.last_active_ago == .number_string) std.fmt.parseUnsigned(u64, wire.last_active_ago.number_string, 10) catch null else null,
        .currently_active = if (wire.currently_active == .bool) wire.currently_active.bool else null,
        .status_msg = if (wire.status_msg.bytes) |message| try allocator.dupe(u8, message) else null,
    };
}
