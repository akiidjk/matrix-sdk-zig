//! Matrix v1.19 `GET /_matrix/client/v3/rooms/{roomId}/messages`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");
const Session = @import("auth.zig").Session;
const sync = @import("sync.zig");
const errors = @import("errors.zig");
const uri = @import("uri.zig");

pub const default_max_body_bytes: usize = 16 * 1024 * 1024;

pub const Direction = enum {
    /// Newest event first.
    backward,
    /// Oldest event first.
    forward,
};

/// Slices are borrowed for the duration of the call. To fetch a `SyncStore.Gap`, go backward from
/// its `to` token to its `from` token.
pub const Request = struct {
    room_id: []const u8,
    /// Nonempty `prev_batch` or `next_batch` token of a sync, or `end` of the previous page. See `getFirst`
    /// to start without one.
    from: []const u8,
    dir: Direction,
    /// Token at which to stop. Null or empty, as `from` of a `SyncStore.Gap` can be, means none.
    to: ?[]const u8 = null,
    /// The server returns at most 10 events when null. It can also return fewer than asked.
    limit: ?u32 = null,
    /// Sent unchanged. The specification allows only an inline `RoomEventFilter` JSON object here,
    /// so servers can reject the filter ID that `/sync` accepts.
    filter: ?[]const u8 = null,
};

/// Slices are borrowed for the duration of the call. The fields are those of `Request`.
pub const FirstRequest = struct {
    room_id: []const u8,
    /// `forward` starts at the first event that the user can see, `backward` at the last one.
    dir: Direction,
    limit: ?u32 = null,
    filter: ?[]const u8 = null,
};

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    /// Total deadline including retries.
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
};

pub const Page = struct {
    start: []const u8,
    /// `from` of the next page. Null when no events remain. An empty `chunk` alone does not mean that.
    end: ?[]const u8 = null,
    /// Ordered as `Request.dir` says.
    chunk: []const sync.RawEvent,
    /// State relevant to `chunk`, for example lazy-loaded members. Not the current room state.
    state: []const sync.RawEvent = &.{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const ParseError = error{ InvalidMessagesResponse, OutOfMemory };

/// Parses a 200 response body. The result borrows `body`, which must outlive it.
/// Ignores unknown fields. Events stay undecoded until `RawEvent.decode`.
pub fn parsePage(allocator: std.mem.Allocator, body: []const u8) ParseError!std.json.Parsed(Page) {
    return json.bounded(decodePage, allocator, body, error.InvalidMessagesResponse);
}

fn decodePage(allocator: std.mem.Allocator, body: []const u8) ParseError!std.json.Parsed(Page) {
    const doc = std.json.parseFromSlice(Page, allocator, body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidMessagesResponse,
    };
    if (doc.value.end) |end| if (end.len == 0) {
        doc.deinit();
        return error.InvalidMessagesResponse;
    };
    return doc;
}

/// Owns the response body and the page that borrows it.
pub const Response = struct {
    body: []u8,
    doc: std.json.Parsed(Page),

    /// Valid until `deinit`.
    pub fn page(self: *const Response) *const Page {
        return &self.doc.value;
    }

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        self.doc.deinit();
        allocator.free(self.body);
        self.* = undefined;
    }
};

pub const Failure = union(enum) {
    /// The room ID is invalid, or `from` or the filter is empty. Nothing was sent.
    invalid_request,
    invalid_base_url,
    insecure_base_url,
    /// The access token failed local validation; nothing was sent.
    invalid_access_token,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: errors.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    /// HTTP 200 response rejected by `parsePage`.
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
    received: Response,
    failed: Failure,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .received => |*response| response.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// Requests one page of room history. Never follows redirects.
/// Zeroes the temporary `Authorization` header buffer before freeing it.
/// Caller owns the returned `Outcome` and must call `deinit`.
pub fn get(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    request: Request,
    options: Options,
) Error!Outcome {
    return getPage(client, allocator, session, request, request.from, options);
}

/// Like `get`, for the first page in a direction, which needs no token. Continue with `get` from `Page.end`.
pub fn getFirst(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: FirstRequest, options: Options) Error!Outcome {
    return getPage(client, allocator, session, request, null, options);
}

/// `request` is a `Request` or `FirstRequest`.
fn getPage(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: anytype, from: ?[]const u8, options: Options) Error!Outcome {
    if (!isValid(request.room_id, from, request.filter)) return .{ .failed = .invalid_request };
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writePath(&path.writer, request, from) catch return error.OutOfMemory;
    const target = endpoint.url(allocator, session.base_url, session.scheme_policy, path.written()) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(target);
    if (!secret.isValidToken(session.access_token)) return .{ .failed = .invalid_access_token };
    const auth_header = try endpoint.formatBearerHeader(allocator, session.access_token);
    defer secret.freeSecret(allocator, auth_header);

    var response = client.get(allocator, target, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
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

    const doc = parsePage(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidMessagesResponse => return .{ .failed = .invalid_response },
    };
    const body = response.body;
    response.body = &.{}; // Now owned by the outcome.
    return .{ .received = .{ .body = body, .doc = doc } };
}

fn isValid(room_id: []const u8, from: ?[]const u8, filter: ?[]const u8) bool {
    _ = identifiers.RoomId.parse(room_id) catch return false;
    for ([_]?[]const u8{ from, filter }) |optional| {
        if (optional) |value| if (value.len == 0) return false;
    }
    return true;
}

fn writePath(w: *std.Io.Writer, request: anytype, from: ?[]const u8) std.Io.Writer.Error!void {
    const dir = switch (request.dir) {
        .backward => "b",
        .forward => "f",
    };
    try w.print("/_matrix/client/v3/rooms/{f}/messages?dir={s}", .{ uri.escaped(request.room_id), dir });
    if (from) |token| try w.print("&from={f}", .{uri.escaped(token)});
    if (@TypeOf(request) == Request) if (request.to) |to| if (to.len != 0) try w.print("&to={f}", .{uri.escaped(to)});
    if (request.limit) |limit| try w.print("&limit={d}", .{limit});
    if (request.filter) |filter| try w.print("&filter={f}", .{uri.escaped(filter)});
}
