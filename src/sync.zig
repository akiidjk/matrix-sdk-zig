//! Matrix v1.19 `GET /_matrix/client/v3/sync`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const Event = @import("Event.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");
const Session = @import("auth.zig").Session;
const errors = @import("errors.zig");
const uri = @import("uri.zig");

/// An initial sync of a large account exceeds the 1 MiB default of `HttpClient`.
pub const default_max_body_bytes: usize = 64 * 1024 * 1024;
const sync_path = "/_matrix/client/v3/sync";
// How long past the long-poll `timeout_ms` the server may take to answer.
const response_margin_ms = 30_000;

/// One event kept as undecoded JSON. A malformed or deeply nested event sent by any room member
/// must not make the rest of the batch unreadable, since every retry would return it again.
pub const RawEvent = struct {
    /// Borrows the response body.
    bytes: []const u8,

    /// Only supports `std.json.Scanner` over complete input.
    pub fn jsonParse(_: std.mem.Allocator, source: anytype, _: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!RawEvent {
        // Also skips the whitespace and comma before the value.
        switch (try source.peekNextTokenType()) {
            // A closing bracket of the wrong kind. `skipValue` would panic.
            .object_end, .array_end, .end_of_document => return error.SyntaxError,
            else => {},
        }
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

    /// Returns an owned event ID. Null when the event has no nonempty `type` and `event_id` strings.
    /// The content can still fail to decode.
    pub fn eventIdAlloc(self: RawEvent, allocator: std.mem.Allocator) std.mem.Allocator.Error!?[]u8 {
        const Envelope = struct { type: json.String, event_id: json.String };
        const doc = std.json.parseFromSlice(Envelope, allocator, self.bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer doc.deinit();
        const event_id = doc.value.event_id.bytes;
        if (doc.value.type.bytes.len == 0 or event_id.len == 0) return null;
        return try allocator.dupe(u8, event_id);
    }

    /// Returns an owned `unsigned.transaction_id` string. Missing or malformed metadata is ignored.
    pub fn transactionIdAlloc(self: RawEvent, allocator: std.mem.Allocator) std.mem.Allocator.Error!?[]u8 {
        const Envelope = struct {
            unsigned: ?struct { transaction_id: ?json.String = null } = null,
        };
        const doc = std.json.parseFromSlice(Envelope, allocator, self.bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer doc.deinit();
        const metadata = doc.value.unsigned orelse return null;
        const transaction_id = metadata.transaction_id orelse return null;
        if (transaction_id.bytes.len == 0) return null;
        return try allocator.dupe(u8, transaction_id.bytes);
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
    prev_batch: ?[]const u8 = null,

    pub const jsonParse = json.Strict(@This()).parse;
};

/// An omitted field is unchanged since the previous sync.
pub const Summary = struct {
    @"m.heroes": ?[]const []const u8 = null,
    @"m.joined_member_count": ?u64 = null,
    @"m.invited_member_count": ?u64 = null,

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const UnreadCounts = struct {
    highlight_count: u64 = 0,
    notification_count: u64 = 0,

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const JoinedRoom = struct {
    summary: Summary = .{},
    /// State up to the start of `timeline`. Ignore it when `state_after` is set.
    state: Events = .{},
    /// State up to the end of `timeline`. When set, even if empty, it is the only source of state.
    state_after: ?Events = null,
    timeline: Timeline = .{},
    /// Unexpired sticky events that `timeline` leaves out. They are older than it. See `sticky`.
    sticky: Events = .{},
    /// The same from servers that implement the unstable MSC4354.
    msc4354_sticky: Events = .{},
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
    changed: []const []const u8 = &.{},
    left: []const []const u8 = &.{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const Batch = struct {
    /// Nonempty. The `since` token of the next request.
    next_batch: []const u8,
    rooms: Rooms = .{},
    presence: Events = .{},
    account_data: Events = .{},
    /// The server deletes these once it receives `next_batch` as `since`.
    to_device: Events = .{},
    device_lists: DeviceLists = .{},
    /// A missing algorithm has no unclaimed keys.
    device_one_time_keys_count: std.json.ArrayHashMap(u64) = .{},
    device_unused_fallback_key_types: ?[]const []const u8 = null,

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const ParseError = error{ InvalidSyncResponse, OutOfMemory };

/// Parses a 200 response body. The result borrows `body`, which must outlive it.
/// Ignores unknown fields. Events stay undecoded until `RawEvent.decode`.
pub fn parseBatch(allocator: std.mem.Allocator, body: []const u8) ParseError!std.json.Parsed(Batch) {
    return json.bounded(decodeBatch, allocator, body, error.InvalidSyncResponse);
}

fn decodeBatch(allocator: std.mem.Allocator, body: []const u8) ParseError!std.json.Parsed(Batch) {
    const doc = std.json.parseFromSlice(Batch, allocator, body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSyncResponse,
    };
    if (doc.value.next_batch.len == 0) {
        doc.deinit();
        return error.InvalidSyncResponse;
    }
    return doc;
}

pub const Presence = enum { offline, online, unavailable };

/// Slices are borrowed for the duration of the call.
pub const Options = struct {
    /// `next_batch` of the last applied batch, or null for an initial sync.
    since: ?[]const u8 = null,
    /// Long-poll duration. The server answers immediately when 0.
    timeout_ms: u32 = 0,
    /// A filter ID, or a filter JSON object sent inline.
    filter: ?[]const u8 = null,
    /// Return the complete state of every joined room. The server ignores `timeout_ms`.
    full_state: bool = false,
    /// The server marks the user online when null.
    set_presence: ?Presence = null,
    /// Ask for `state_after` (v1.16). Older servers ignore it and send `state`.
    use_state_after: bool = false,
    max_body_bytes: usize = default_max_body_bytes,
    /// Total deadline including retries. Null allows `timeout_ms` plus 30 seconds.
    /// An initial sync of a large account can need more.
    timeout: ?std.Io.Timeout = null,
    retry: HttpClient.RetryPolicy = .none,
};

/// Owns the response body and the batch that borrows it.
pub const Response = struct {
    body: []u8,
    doc: std.json.Parsed(Batch),

    /// Valid until `deinit`.
    pub fn batch(self: *const Response) *const Batch {
        return &self.doc.value;
    }

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        self.doc.deinit();
        allocator.free(self.body);
        self.* = undefined;
    }
};

pub const Failure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The access token failed local validation; nothing was sent.
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: errors.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    /// HTTP 200 response rejected by `parseBatch`.
    invalid_response,
    transport: errors.TransportFailure,

    pub fn deinit(self: *Failure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const Outcome = union(enum) {
    synced: Response,
    failed: Failure,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .synced => |*response| response.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Sends one authenticated `GET <base_url>/_matrix/client/v3/sync`. Never follows redirects.
/// Sending `since` acknowledges the to-device messages of the batch that returned it.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned `Outcome` and must call `deinit`.
pub fn sync(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    options: Options,
) Error!Outcome {
    const base = endpoint.url(allocator, session.base_url, session.scheme_policy, sync_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(base);
    if (!secret.isValidToken(session.access_token)) return .{ .failed = .invalid_access_token };

    var target: std.Io.Writer.Allocating = .init(allocator);
    defer target.deinit();
    writeTarget(&target.writer, base, options) catch return error.OutOfMemory;

    const auth_header = try endpoint.formatBearerHeader(allocator, session.access_token);
    defer secret.freeSecret(allocator, auth_header);

    var response = client.get(allocator, target.written(), .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout orelse .{ .duration = .{
            .raw = .fromMilliseconds(@as(i64, options.timeout_ms) + response_margin_ms),
            .clock = .awake,
        } },
        .retry = options.retry,
        .headers = &.{.{ .name = "authorization", .value = auth_header }},
        .credential_policy = endpoint.credentialPolicy(session.scheme_policy),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = errors.map(err) } },
    };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try errors.statusFailure(Failure, allocator, response) };

    const doc = parseBatch(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidSyncResponse => return .{ .failed = .invalid_response },
    };
    const body = response.body;
    response.body = &.{}; // Now owned by the outcome.
    return .{ .synced = .{ .body = body, .doc = doc } };
}

fn writeTarget(w: *std.Io.Writer, base: []const u8, options: Options) std.Io.Writer.Error!void {
    try w.print("{s}?timeout={d}", .{ base, options.timeout_ms });
    if (options.since) |since| {
        try w.writeAll("&since=");
        try uri.encode(w, since);
    }
    if (options.filter) |filter| {
        try w.writeAll("&filter=");
        try uri.encode(w, filter);
    }
    if (options.full_state) try w.writeAll("&full_state=true");
    if (options.set_presence) |presence| try w.print("&set_presence={t}", .{presence});
    if (options.use_state_after) try w.writeAll("&use_state_after=true");
}

test "fuzz batch parsing" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = parseBatch(std.testing.allocator, input) catch return;
            defer doc.deinit();
            for (doc.value.to_device.events) |raw| {
                var event = raw.decode(std.testing.allocator) catch continue;
                event.deinit();
            }
        }
    }.check, &.{
        "{\"next_batch\":\"s\",\"to_device\":{\"events\":[{\"type\":\"x\",\"content\":{}} , 1]}}",
        "{\"next_batch\":\"\\u0073\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[]}}}}}",
    });
}
