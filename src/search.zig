//! Matrix v1.19 `POST /_matrix/client/v3/search`, category `room_events`.
//!
//! Servers cannot search encrypted rooms, so no hit is not proof that no message matches.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const RawEvent = @import("sync.zig").RawEvent;

pub const default_max_body_bytes: usize = 16 * 1024 * 1024;

pub const Key = enum { @"content.body", @"content.name", @"content.topic" };
pub const Order = enum { rank, recent };
pub const GroupKey = enum { room_id, sender };

/// Unset fields are omitted, so the server applies its default.
pub const EventContext = struct {
    before_limit: ?u32 = null,
    after_limit: ?u32 = null,
    include_profile: ?bool = null,
};

/// Unset fields are omitted. Slices are borrowed for the duration of the call.
pub const Request = struct {
    /// Nonempty UTF-8.
    search_term: []const u8,
    /// Empty searches every key.
    keys: []const Key = &.{},
    /// A room event filter as a JSON object, sent unchanged.
    filter: ?[]const u8 = null,
    order_by: ?Order = null,
    event_context: ?EventContext = null,
    include_state: ?bool = null,
    group_by: []const GroupKey = &.{},
    /// A `next_batch` of an earlier page. Keep every other field unchanged while paging.
    next_batch: ?[]const u8 = null,
};

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const Profile = struct {
    displayname: ?[]const u8,
    avatar_url: ?[]const u8,
};

/// Events are undecoded until `RawEvent.decode`.
pub const Context = struct {
    start: ?[]const u8,
    end: ?[]const u8,
    events_before: []const RawEvent,
    events_after: []const RawEvent,
    /// Keyed by user ID.
    profile_info: std.json.ArrayHashMap(Profile),
};

pub const Result = struct {
    /// Higher is closer. Finite.
    rank: ?f64,
    /// Undecoded until `RawEvent.decode`.
    event: ?RawEvent,
    context: ?Context,
};

pub const Group = struct {
    next_batch: ?[]const u8,
    /// The specification says integer, but Synapse sends the rank when ordering by rank.
    order: ?f64,
    /// Event IDs.
    results: []const []const u8,
};

/// Independent of the response body. A page can be empty while `next_batch` is present.
pub const Page = struct {
    arena: std.heap.ArenaAllocator,
    /// An approximation.
    count: ?u64,
    highlights: []const []const u8,
    /// In server order.
    results: []const Result,
    /// Results skipped because they are not of the specified shape.
    malformed_results: usize,
    /// Current state by room ID, when requested.
    state: std.json.ArrayHashMap([]const RawEvent),
    /// By group key, then by grouped value.
    groups: std.json.ArrayHashMap(std.json.ArrayHashMap(Group)),
    next_batch: ?[]const u8,

    pub fn deinit(self: *Page) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const Failure = rooms.Failure;

pub const Outcome = union(enum) {
    page: Page,
    failed: Failure,

    pub fn deinit(self: *Outcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

pub const Error = endpoint.Error;

/// Requests one page. Never retries or follows redirects, and zeroes the temporary `Authorization`
/// header buffer before freeing it. Caller owns the returned outcome and must call `deinit`.
pub fn search(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: Request, options: Options) Error!Outcome {
    if (request.search_term.len == 0 or !std.unicode.utf8ValidateSlice(request.search_term)) return .{ .failed = .invalid_request };
    if (request.next_batch) |token| if (token.len == 0) return .{ .failed = .invalid_request };
    if (request.filter) |filter| if (!try json.isObject(allocator, filter)) return .{ .failed = .invalid_request };

    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writePath(&path.writer, request.next_batch) catch return error.OutOfMemory;
    const body = try std.json.Stringify.valueAlloc(allocator, .{ .search_categories = .{ .room_events = .{
        .search_term = request.search_term,
        .keys = if (request.keys.len != 0) request.keys else null,
        .filter = if (request.filter) |bytes| json.RawObject{ .bytes = bytes } else null,
        .order_by = request.order_by,
        .event_context = request.event_context,
        .include_state = request.include_state,
        .groupings = if (request.group_by.len != 0) Groupings{ .keys = request.group_by } else null,
    } } }, .{ .emit_null_optional_fields = false });
    defer allocator.free(body);

    var result = try endpoint.send(Failure, client, allocator, session, .post, path.written(), body, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const page = parsePage(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidSearchResponse => return .{ .failed = .invalid_response },
    };
    return .{ .page = page };
}

fn writePath(w: *std.Io.Writer, next_batch: ?[]const u8) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/client/v3/search");
    if (next_batch) |token| try w.print("?next_batch={f}", .{@import("uri.zig").escaped(token)});
}

const Groupings = struct {
    keys: []const GroupKey,

    pub fn jsonStringify(self: Groupings, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        try w.objectField("group_by");
        try w.beginArray();
        for (self.keys) |key| try w.write(.{ .key = key });
        try w.endArray();
        try w.endObject();
    }
};

pub const ParseError = error{ InvalidSearchResponse, OutOfMemory };

/// Parses a 200 response body. Never fails because of a single result.
pub fn parsePage(allocator: std.mem.Allocator, body: []const u8) ParseError!Page {
    return json.bounded(decodePage, allocator, body, error.InvalidSearchResponse);
}

fn decodePage(allocator: std.mem.Allocator, body: []const u8) ParseError!Page {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    // Events borrow this copy.
    const owned = try a.dupe(u8, body);
    const Envelope = struct { search_categories: struct { room_events: ?WireCategory = null } };
    const envelope = std.json.parseFromSliceLeaky(Envelope, a, owned, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSearchResponse,
    };
    const category: WireCategory = envelope.search_categories.room_events orelse .{};
    if (category.next_batch) |token| if (token.bytes.len == 0) return error.InvalidSearchResponse;

    var results: std.ArrayList(Result) = .empty;
    for (category.results) |raw| {
        try results.append(a, try parseResult(a, raw.bytes) orelse continue);
    }
    var groups: std.json.ArrayHashMap(std.json.ArrayHashMap(Group)) = .{};
    for (category.groups.map.keys(), category.groups.map.values()) |key, values| {
        var decoded: std.json.ArrayHashMap(Group) = .{};
        for (values.map.keys(), values.map.values()) |value, group| {
            try decoded.map.put(a, value, .{
                .next_batch = text(group.next_batch),
                .order = if (group.order) |order| order.value else null,
                .results = try texts(a, group.results),
            });
        }
        try groups.map.put(a, key, decoded);
    }
    // Allocate before the arena is copied into the page, or the copy would not own the memory.
    const highlights = try texts(a, category.highlights);
    return .{
        .arena = arena,
        .count = if (category.count) |count| count.value else null,
        .highlights = highlights,
        .results = results.items,
        .malformed_results = category.results.len - results.items.len,
        .state = category.state,
        .groups = groups,
        .next_batch = text(category.next_batch),
    };
}

fn parseResult(a: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!?Result {
    const wire = std.json.parseFromSliceLeaky(WireResult, a, bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (wire.result) |event| if (event.bytes[0] != '{') return null;
    var context: ?Context = null;
    if (wire.context) |found| {
        var profiles: std.json.ArrayHashMap(Profile) = .{};
        for (found.profile_info.map.keys(), found.profile_info.map.values()) |user, profile| {
            try profiles.map.put(a, user, .{ .displayname = profile.displayname.bytes, .avatar_url = profile.avatar_url.bytes });
        }
        context = .{
            .start = text(found.start),
            .end = text(found.end),
            .events_before = found.events_before,
            .events_after = found.events_after,
            .profile_info = profiles,
        };
    }
    return .{ .rank = if (wire.rank) |rank| rank.value else null, .event = wire.result, .context = context };
}

fn text(optional: ?json.String) ?[]const u8 {
    return if (optional) |string| string.bytes else null;
}

fn texts(a: std.mem.Allocator, strings: []const json.String) error{OutOfMemory}![]const []const u8 {
    const out = try a.alloc([]const u8, strings.len);
    for (out, strings) |*copy, string| copy.* = string.bytes;
    return out;
}

const WireCategory = struct {
    count: ?json.Unsigned = null,
    highlights: []const json.String = &.{},
    /// Raw at first, so a malformed one does not reject the page.
    results: []const RawEvent = &.{},
    state: std.json.ArrayHashMap([]const RawEvent) = .{},
    groups: std.json.ArrayHashMap(std.json.ArrayHashMap(WireGroup)) = .{},
    next_batch: ?json.String = null,
};

const WireGroup = struct {
    next_batch: ?json.String = null,
    order: ?json.Finite = null,
    results: []const json.String = &.{},
};

const WireResult = struct {
    rank: ?json.Finite = null,
    result: ?RawEvent = null,
    context: ?struct {
        start: ?json.String = null,
        end: ?json.String = null,
        events_before: []const RawEvent = &.{},
        events_after: []const RawEvent = &.{},
        /// Profile fields are whatever the member event of the user held.
        profile_info: std.json.ArrayHashMap(struct {
            displayname: json.LenientString = .{},
            avatar_url: json.LenientString = .{},
        }) = .{},
    } = null,
};

test "fuzz search response" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            var page = parsePage(std.testing.allocator, input) catch return;
            page.deinit();
        }
    }.check, &.{"{\"search_categories\":{\"room_events\":{\"results\":[{\"rank\":1}]}}}"});
}
