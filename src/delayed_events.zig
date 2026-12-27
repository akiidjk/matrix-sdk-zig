//! Matrix v1.20 delayed events: the homeserver sends an event later unless the client cancels or
//! restarts it, for example to end a call membership when the client disappears.
//!
//! The SDK runs no timer: the caller restarts its events. Functions send one request each, except where
//! stated, without retries or redirects.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const errors = @import("errors.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const RoomId = @import("identifiers.zig").RoomId;
const rooms = @import("rooms.zig");
const send = @import("send.zig");
const Session = @import("auth.zig").Session;
const uri = @import("uri.zig");

pub const Error = endpoint.Error;

const max_integer = (1 << 53) - 1;
const unstable = "/_matrix/client/unstable/org.matrix.msc4140";

/// The form of the API that the server implements.
pub const Mode = enum {
    /// Matrix v1.20.
    stable,
    /// The current unstable paths of MSC4140.
    msc4140,
    /// Older servers, which take the delay as a query parameter of an ordinary send. A server without
    /// any support ignores the parameter and sends the event at once, so use this only when
    /// `discovery.Versions` lists `org.matrix.msc4140`.
    legacy_query,
};

pub const Action = enum {
    /// Starts the delay again.
    restart,
    cancel,
    /// Sends the event now.
    send,
};

/// Slices are borrowed for the duration of the call.
pub const Schedule = struct {
    mode: Mode,
    room_id: []const u8,
    event_type: []const u8,
    /// As in `send.TextMessage`. `legacy_query` state events ignore it.
    transaction_id: []const u8,
    /// A JSON object, sent unchanged.
    content_json: []const u8,
    /// Set for a state event.
    state_key: ?[]const u8 = null,
    /// Positive. The server can refuse more than `Capabilities.max_delay_ms`.
    delay_ms: u64,
    /// Positive. Not for a state event.
    sticky_duration_ms: ?u64 = null,

    fn isValid(self: Schedule) bool {
        _ = RoomId.parse(self.room_id) catch return false;
        for ([_][]const u8{ self.event_type, self.transaction_id }) |segment| if (segment.len == 0 or !uri.isSegment(segment)) return false;
        if (self.delay_ms == 0 or self.delay_ms > max_integer) return false;
        if (self.state_key) |key| if (self.sticky_duration_ms != null or !uri.isSegment(key)) return false;
        if (self.sticky_duration_ms) |duration| if (duration == 0 or duration > max_integer) return false;
        // `rooms.redact` has its own endpoint.
        return !std.mem.eql(u8, self.event_type, "m.room.redaction");
    }
};

pub const ScheduleOutcome = union(enum) {
    /// For `manage` and `get`.
    delay_id: []u8,
    /// `encrypted_room` and `encryption_check` concern message events only.
    failed: send.Failure,

    pub fn deinit(self: *ScheduleOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .delay_id => |id| allocator.free(id),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Schedules an event. For a message event other than `m.room.encrypted` it first asks the server
/// whether the room is encrypted, and refuses such a room: there, use
/// `matrix_crypto.Client.prepareEncryptedDelayedEvent`. State events are never encrypted. A room that
/// becomes encrypted during the delay still receives the plaintext event.
pub fn schedule(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: Schedule, options: rooms.Options) Error!ScheduleOutcome {
    if (!request.isValid() or !try json.isObject(allocator, request.content_json)) return .{ .failed = .invalid_request };
    const deadline = options.timeout.toDeadline(http.client.io);
    if (request.state_key == null and !std.mem.eql(u8, request.event_type, "m.room.encrypted")) {
        if (try encryptionRefusal(http, allocator, session, request.room_id, options.max_body_bytes, deadline)) |reason| return .{ .failed = reason };
    }
    const path = try pathAlloc(allocator, request);
    defer allocator.free(path);
    const content: json.RawObject = .{ .bytes = request.content_json };
    const body = switch (request.mode) {
        .stable => try stringify(allocator, .{
            .delay_ms = request.delay_ms,
            .content = content,
            .state_key = request.state_key,
            .sticky_duration_ms = request.sticky_duration_ms,
        }),
        .msc4140 => try stringify(allocator, .{
            .delay_ms = request.delay_ms,
            .content = content,
            .state_key = request.state_key,
            .@"org.matrix.msc4354.sticky_duration_ms" = request.sticky_duration_ms,
        }),
        .legacy_query => try allocator.dupe(u8, request.content_json),
    };
    defer allocator.free(body);
    var result = try endpoint.send(send.Failure, http, allocator, session, .put, path, body, .{ .max_body_bytes = options.max_body_bytes, .timeout = deadline });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = json.parse(struct { delay_id: json.String }, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    if (!isDelayId(doc.value.delay_id.bytes)) return .{ .failed = .invalid_response };
    return .{ .delay_id = try allocator.dupe(u8, doc.value.delay_id.bytes) };
}

fn stringify(allocator: std.mem.Allocator, value: anytype) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(allocator, value, .{ .emit_null_optional_fields = false });
}

fn pathAlloc(allocator: std.mem.Allocator, request: Schedule) error{OutOfMemory}![]u8 {
    const room = uri.escaped(request.room_id);
    const kind = uri.escaped(request.event_type);
    const transaction = uri.escaped(request.transaction_id);
    switch (request.mode) {
        .stable => return std.fmt.allocPrint(allocator, "/_matrix/client/v3/rooms/{f}/delayed_event/{f}/{f}", .{ room, kind, transaction }),
        .msc4140 => return std.fmt.allocPrint(allocator, unstable ++ "/rooms/{f}/delayed_event/{f}/{f}", .{ room, kind, transaction }),
        .legacy_query => {
            const query = "?org.matrix.msc4140.delay={d}";
            if (request.state_key) |key|
                return std.fmt.allocPrint(allocator, "/_matrix/client/v3/rooms/{f}/state/{f}/{f}" ++ query, .{ room, kind, uri.escaped(key), request.delay_ms });
            const path = "/_matrix/client/v3/rooms/{f}/send/{f}/{f}" ++ query;
            if (request.sticky_duration_ms) |duration|
                return std.fmt.allocPrint(allocator, path ++ "&org.matrix.msc4354.sticky_duration_ms={d}", .{ room, kind, transaction, request.delay_ms, duration });
            return std.fmt.allocPrint(allocator, path, .{ room, kind, transaction, request.delay_ms });
        },
    }
}

/// Null only when the server answers that the room has no encryption event.
fn encryptionRefusal(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, room_id: []const u8, max_body_bytes: usize, timeout: std.Io.Timeout) Error!?send.Failure {
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/rooms/{f}/state/m.room.encryption/", .{uri.escaped(room_id)});
    defer allocator.free(path);
    var result = try endpoint.send(send.Failure, http, allocator, session, .get, path, "", .{ .max_body_bytes = max_body_bytes, .timeout = timeout });
    switch (result) {
        .ok => |*response| {
            response.deinit(allocator);
            return .encrypted_room;
        },
        .failed => |*reason| switch (reason.*) {
            .matrix_error => |*failure| {
                if (failure.value.status != 404 or !std.mem.eql(u8, failure.value.errcode, "M_NOT_FOUND")) return .{ .encryption_check = .{ .matrix_error = failure.* } };
                failure.deinit();
                return null;
            },
            .http_status => |status| return .{ .encryption_check = .{ .http_status = status } },
            .response_too_large => return .{ .encryption_check = .response_too_large },
            .transport => |failure| return .{ .encryption_check = .{ .transport = failure } },
            else => return reason.*,
        },
    }
}

fn isDelayId(id: []const u8) bool {
    return id.len != 0 and uri.isSegment(id);
}

/// Changes a scheduled event of this user. See `problem` for a failed outcome: after `not_found` or
/// `conflict` the event no longer waits, so schedule a new one.
pub fn manage(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, mode: Mode, delay_id: []const u8, action: Action, options: rooms.Options) Error!rooms.Outcome {
    if (!isDelayId(delay_id)) return .{ .failed = .invalid_request };
    const id = uri.escaped(delay_id);
    const path = switch (mode) {
        .stable => try std.fmt.allocPrint(allocator, "/_matrix/client/v1/delayed_events/{f}/{t}", .{ id, action }),
        .msc4140 => try std.fmt.allocPrint(allocator, unstable ++ "/delayed_events/{f}/{t}", .{ id, action }),
        .legacy_query => try std.fmt.allocPrint(allocator, unstable ++ "/delayed_events/{f}", .{id}),
    };
    defer allocator.free(path);
    const Body = struct { action: ?Action };
    const body: Body = .{ .action = if (mode == .legacy_query) action else null };
    return endpoint.perform(rooms.Outcome, http, allocator, session, .post, path, body, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
}

pub const Status = struct {
    doc: std.json.Parsed(Fields),

    /// Valid until `deinit`.
    pub fn fields(self: *const Status) *const Fields {
        return &self.doc.value;
    }

    pub fn deinit(self: *Status) void {
        self.doc.deinit();
        self.* = undefined;
    }

    pub const Fields = struct {
        delay_id: []const u8,
        room_id: []const u8,
        type: []const u8,
        state_key: ?[]const u8 = null,
        delay_ms: u64,
        /// When the delay last started, in milliseconds since the epoch.
        delayed_since_ts: u64,
        content: std.json.Value,
        /// Null while the event waits.
        finalised: ?Finalised = null,

        pub const jsonParse = json.Strict(@This()).parse;
    };

    /// Cancelled by the user when both `event_id` and `error` are null.
    pub const Finalised = struct {
        finalised_ts: u64,
        /// Set when the event was sent.
        event_id: ?[]const u8 = null,
        /// The Matrix error that prevented sending it.
        @"error": ?std.json.Value = null,

        pub const jsonParse = json.Strict(@This()).parse;
    };
};

pub const StatusOutcome = union(enum) {
    status: Status,
    failed: rooms.Failure,

    pub fn deinit(self: *StatusOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            .status => |*status| status.deinit(),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Reads a scheduled event of this user. Servers that need `legacy_query` may lack it.
pub fn get(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, mode: Mode, delay_id: []const u8, options: rooms.Options) Error!StatusOutcome {
    if (!isDelayId(delay_id)) return .{ .failed = .invalid_request };
    const prefix = if (mode == .stable) "/_matrix/client/v1" else unstable;
    const path = try std.fmt.allocPrint(allocator, "{s}/delayed_events/{f}", .{ prefix, uri.escaped(delay_id) });
    defer allocator.free(path);
    var result = try endpoint.send(rooms.Failure, http, allocator, session, .get, path, "", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = json.parse(Status.Fields, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    return .{ .status = .{ .doc = doc } };
}

/// What the server allows this user.
pub const Capabilities = struct {
    max_delay_ms: u64 = 0,
    /// How many events may wait at once.
    max_scheduled: u64 = 0,

    pub const jsonParse = json.Strict(@This()).parse;

    /// False when the server does not offer delayed events, or has turned them off.
    pub fn enabled(self: Capabilities) bool {
        return self.max_delay_ms != 0 and self.max_scheduled != 0;
    }
};

pub const CapabilitiesOutcome = union(enum) {
    capabilities: Capabilities,
    failed: rooms.Failure,

    pub fn deinit(self: *CapabilitiesOutcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
        self.* = undefined;
    }
};

/// Reads the `m.delayed_events` capability from `GET /_matrix/client/v3/capabilities`. Servers older
/// than v1.20 can support delayed events without it.
pub fn getCapabilities(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, options: rooms.Options) Error!CapabilitiesOutcome {
    var result = try endpoint.send(rooms.Failure, http, allocator, session, .get, "/_matrix/client/v3/capabilities", "", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const Wire = struct {
        capabilities: struct {
            @"m.delayed_events": ?Capabilities = null,
            @"org.matrix.msc4140.delayed_events": ?Capabilities = null,
        },
    };
    const doc = json.parse(Wire, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    const found = doc.value.capabilities;
    return .{ .capabilities = found.@"m.delayed_events" orelse found.@"org.matrix.msc4140.delayed_events" orelse .{} };
}

/// The meaning of a refused request.
pub const Problem = union(enum) {
    /// No such event. It may have been sent or cancelled long ago.
    not_found,
    /// The event was already sent or cancelled.
    conflict,
    /// Too many requests or scheduled events. The failure holds the time to wait, if known.
    rate_limited,
    /// The delay exceeds the limit, which only older servers name here. See `getCapabilities`.
    delay_too_large: ?u64,
    /// The server does not know this form of the API.
    unsupported,
    other,
};

/// Accepts `rooms.Failure` and `send.Failure`.
pub fn problem(failure: anytype) Problem {
    const status = switch (failure) {
        .matrix_error => |err| err.value.status,
        .http_status => |err| err.status,
        else => return .other,
    };
    if (failure == .matrix_error) {
        const err: errors.MatrixHttpError = failure.matrix_error;
        if (errors.isUnrecognized(err)) return .unsupported;
        const raw = err.value.raw.object;
        const code = if (raw.get("org.matrix.msc4140.errcode")) |value| (if (value == .string) value.string else "") else err.value.errcode;
        for ([_][]const u8{ "M_DELAY_TOO_LARGE", "ORG.MATRIX.MSC4140_DELAY_TOO_LARGE", "M_MAX_DELAY_EXCEEDED" }) |name| {
            if (std.mem.eql(u8, code, name)) return .{ .delay_too_large = maxDelay(raw) };
        }
    }
    return switch (status) {
        404 => .not_found,
        405 => .unsupported,
        409 => .conflict,
        429 => .rate_limited,
        else => .other,
    };
}

fn maxDelay(raw: std.json.ObjectMap) ?u64 {
    return switch (raw.get("org.matrix.msc4140.max_delay") orelse return null) {
        .integer => |number| std.math.cast(u64, number),
        .number_string => |digits| std.fmt.parseUnsigned(u64, digits, 10) catch null,
        else => null,
    };
}
