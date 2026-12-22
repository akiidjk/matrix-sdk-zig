//! Matrix v1.19 `GET /_matrix/client/v3/notifications`: the events that the user was notified about.
//!
//! The server cannot read encrypted content. In encrypted rooms the events are `m.room.encrypted`,
//! and a highlight that depends on the content can be missing.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const identifiers = @import("identifiers.zig");
const json = @import("json.zig");
const push_rules = @import("push_rules.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const RawEvent = @import("sync.zig").RawEvent;
const uri = @import("uri.zig");

pub const default_max_body_bytes: usize = 16 * 1024 * 1024;

/// Unset fields are omitted. Slices are borrowed for the duration of the call.
pub const ListRequest = struct {
    /// The `next_token` of an earlier page. Keep every other field unchanged while paging.
    from: ?[]const u8 = null,
    /// At least 1.
    limit: ?u32 = null,
    /// Only the notifications that highlighted.
    only_highlight: bool = false,
};

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const Notification = struct {
    room_id: identifiers.RoomId,
    /// Undecoded until `RawEvent.decode`. It can lack `room_id`.
    event: RawEvent,
    actions: push_rules.Actions,
    /// Whether a read receipt of the user covers the event.
    read: bool,
    /// When the server sent the notification, in milliseconds since the Unix epoch.
    ts: u64,
    profile_tag: ?[]const u8,
};

/// Independent of the response body. A page can be empty while `next_token` is present.
pub const Page = struct {
    arena: std.heap.ArenaAllocator,
    /// In server order.
    notifications: []const Notification,
    /// Null when no notifications remain.
    next_token: ?[]const u8,
    /// Entries skipped because they lack a valid required field.
    malformed_notifications: usize,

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
pub fn list(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: ListRequest, options: Options) Error!Outcome {
    if (request.from) |token| if (token.len == 0 or !std.unicode.utf8ValidateSlice(token)) return .{ .failed = .invalid_request };
    if (request.limit) |limit| if (limit == 0) return .{ .failed = .invalid_request };

    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writePath(&path.writer, request) catch return error.OutOfMemory;
    var result = try endpoint.send(Failure, client, allocator, session, .get, path.written(), "", .{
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
        error.InvalidNotificationsResponse => return .{ .failed = .invalid_response },
    };
    return .{ .page = page };
}

fn writePath(w: *std.Io.Writer, request: ListRequest) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/client/v3/notifications");
    var separator: u8 = '?';
    if (request.from) |token| {
        try w.print("{c}from={f}", .{ separator, uri.escaped(token) });
        separator = '&';
    }
    if (request.limit) |limit| {
        try w.print("{c}limit={d}", .{ separator, limit });
        separator = '&';
    }
    if (request.only_highlight) try w.print("{c}only=highlight", .{separator});
}

pub const ParseError = error{ InvalidNotificationsResponse, OutOfMemory };

/// Parses a 200 response body. Never fails because of a single entry.
pub fn parsePage(allocator: std.mem.Allocator, body: []const u8) ParseError!Page {
    return json.bounded(decodePage, allocator, body, error.InvalidNotificationsResponse);
}

fn decodePage(allocator: std.mem.Allocator, body: []const u8) ParseError!Page {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    // Events borrow this copy.
    const owned = try a.dupe(u8, body);
    // Entries stay raw at first, so a malformed one does not reject the page.
    const Envelope = struct { notifications: []const RawEvent, next_token: ?json.String = null };
    const envelope = std.json.parseFromSliceLeaky(Envelope, a, owned, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidNotificationsResponse,
    };
    if (envelope.next_token) |token| if (token.bytes.len == 0) return error.InvalidNotificationsResponse;
    var found: std.ArrayList(Notification) = .empty;
    for (envelope.notifications) |raw| {
        try found.append(a, try parseEntry(a, raw.bytes) orelse continue);
    }
    return .{
        .arena = arena,
        .notifications = found.items,
        .next_token = if (envelope.next_token) |token| token.bytes else null,
        .malformed_notifications = envelope.notifications.len - found.items.len,
    };
}

/// Null for a malformed entry. The result borrows `bytes` and the arena `a`.
fn parseEntry(a: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!?Notification {
    const Wire = struct {
        room_id: json.String,
        event: RawEvent,
        actions: RawEvent,
        read: bool,
        ts: json.Unsigned,
        profile_tag: json.LenientString = .{},
    };
    const wire = std.json.parseFromSliceLeaky(Wire, a, bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (wire.event.bytes[0] != '{') return null;
    // `json.parse` bounds the nesting, which the recursion of a later serialization relies on.
    const actions = json.parse(std.json.Value, a, wire.actions.bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    if (actions.value != .array) return null;
    return .{
        .room_id = identifiers.RoomId.parse(wire.room_id.bytes) catch return null,
        .event = wire.event,
        .actions = .{ .items = actions.value.array.items },
        .read = wire.read,
        .ts = wire.ts.value,
        .profile_tag = wire.profile_tag.bytes,
    };
}

test "fuzz notifications response" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            var page = parsePage(std.testing.allocator, input) catch return;
            defer page.deinit();
            for (page.notifications) |entry| {
                _ = entry.actions.highlight();
                _ = entry.actions.sound();
            }
        }
    }.check, &.{"{\"notifications\":[{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}],\"event\":{}}],\"next_token\":\"t\"}"});
}
