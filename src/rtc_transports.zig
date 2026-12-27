//! MatrixRTC transports and LiveKit tokens. Public through `rtc`.
const std = @import("std");
const discovery = @import("discovery.zig");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const RoomId = @import("identifiers.zig").RoomId;
const rooms = @import("rooms.zig");
const rtc = @import("rtc.zig");
const secret = @import("secret.zig");
const ServerName = @import("ServerName.zig");
const Session = @import("auth.zig").Session;
const Value = std.json.Value;

pub const Error = endpoint.Error;

/// Which paths to use.
pub const TransportMode = enum { stable, msc4143 };

/// A LiveKit media server. Has a `url`, a `service_url` or both.
pub const LiveKit = struct {
    /// The `wss` URL of the server, for tokens from `requestLiveKitToken`.
    url: ?[]const u8 = null,
    /// The `https` URL of a separate token service, which older deployments use. It takes an OpenID
    /// token, never the access token of the session.
    service_url: ?[]const u8 = null,
    /// The homeserver that operates `url`. Null means that of the member.
    server_name: ?[]const u8 = null,
    /// The LiveKit room, for `service_url` only.
    alias: ?[]const u8 = null,

    fn parse(value: Value) ?LiveKit {
        var self: LiveKit = .{};
        inline for (.{ "url", "livekit_service_url", "server_name", "livekit_alias" }, .{ "url", "service_url", "server_name", "alias" }) |key, name| {
            if (value.object.get(key)) |found| {
                if (found != .string) return null;
                @field(self, name) = found.string;
            }
        }
        return if (self.isValid()) self else null;
    }

    pub fn isValid(self: LiveKit) bool {
        if (self.url == null and self.service_url == null) return false;
        if (self.url) |url| if (!isUrl(url, "wss")) return false;
        if (self.service_url) |url| if (!isUrl(url, "https")) return false;
        if (self.server_name) |name| {
            if (self.url == null) return false;
            _ = ServerName.parse(name) catch return false;
        }
        if (self.alias) |alias| if (!std.unicode.utf8ValidateSlice(alias)) return false;
        return true;
    }

    /// Clients that know only `livekit` fail on a legacy membership with `m.livekit`.
    pub fn write(self: LiveKit, w: *std.json.Stringify, mode: rtc.MembershipMode) std.json.Stringify.Error!void {
        try w.write(.{
            .type = if (mode == .sticky and self.url != null) "m.livekit" else "livekit",
            .url = self.url,
            .livekit_service_url = self.service_url,
            .server_name = self.server_name,
            .livekit_alias = self.alias,
        });
    }
};

/// Whether `url` is an absolute URL of `scheme` with a host and without credentials, query or fragment.
fn isUrl(url: []const u8, comptime scheme: []const u8) bool {
    if (url.len > discovery.max_base_url_bytes or !std.ascii.startsWithIgnoreCase(url, scheme ++ "://")) return false;
    var buffer: [2 * (discovery.max_base_url_bytes + "https".len)]u8 = undefined;
    var fixed: std.heap.FixedBufferAllocator = .init(&buffer);
    const https = std.fmt.allocPrint(fixed.allocator(), "https{s}", .{url[scheme.len..]}) catch return false;
    _ = discovery.validateBaseUrl(fixed.allocator(), https, .https_only) catch return false;
    return true;
}

pub const Transport = union(enum) {
    livekit: LiveKit,
    /// The whole object, with a `type` string that this SDK does not know.
    unknown: Value,

    /// Null for an entry to skip.
    pub fn parse(value: Value) ?Transport {
        if (value != .object) return null;
        const kind = value.object.get("type") orelse return null;
        if (kind != .string or kind.string.len == 0) return null;
        if (!std.mem.eql(u8, kind.string, "m.livekit") and !std.mem.eql(u8, kind.string, "livekit")) return .{ .unknown = value };
        return .{ .livekit = LiveKit.parse(value) orelse return null };
    }

    /// Skips malformed entries. Anything but an array has none.
    pub fn parseList(allocator: std.mem.Allocator, value: ?Value) error{OutOfMemory}![]Transport {
        const list = value orelse return &.{};
        if (list != .array) return &.{};
        var items: std.ArrayList(Transport) = try .initCapacity(allocator, list.array.items.len);
        for (list.array.items) |item| if (parse(item)) |transport| items.appendAssumeCapacity(transport);
        return items.items;
    }
};

pub const TransportList = struct {
    arena: std.heap.ArenaAllocator,
    /// In order of preference.
    items: []const Transport,

    pub fn deinit(self: *TransportList) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

const Lists = struct {
    @"m.rtc_foci": Value = .null,
    @"org.matrix.msc4143.rtc_foci": Value = .null,
    transports: Value = .null,
    rtc_transports: Value = .null,
};

fn parseLists(allocator: std.mem.Allocator, body: []const u8, comptime stable: []const u8, comptime unstable: []const u8) rtc.ParseError!struct { list: TransportList, found: bool } {
    // The parser takes ownership of nothing, so the arena can move into the result.
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const doc = json.parse(Lists, arena.allocator(), body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRtc,
    };
    const list = if (@field(doc.value, stable) == .array) @field(doc.value, stable) else @field(doc.value, unstable);
    const items = try Transport.parseList(arena.allocator(), list);
    return .{ .list = .{ .arena = arena, .items = items }, .found = list == .array };
}

/// Reads the media servers that a `/.well-known/matrix/client` document lists. Skips malformed entries,
/// and returns an empty list when there are none. `discovery.discover` does this by itself.
pub fn parseWellKnownFoci(allocator: std.mem.Allocator, body: []const u8) rtc.ParseError!TransportList {
    return (try parseLists(allocator, body, "m.rtc_foci", "org.matrix.msc4143.rtc_foci")).list;
}

pub const TransportsOutcome = union(enum) {
    transports: TransportList,
    failed: rooms.Failure,

    pub fn deinit(self: *TransportsOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            .transports => |*list| list.deinit(),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `GET /_matrix/client/v1/rtc/transports`, or its unstable path.
pub fn getTransports(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, mode: TransportMode, options: rooms.Options) Error!TransportsOutcome {
    const path = switch (mode) {
        .stable => "/_matrix/client/v1/rtc/transports",
        .msc4143 => "/_matrix/client/unstable/org.matrix.msc4143/rtc/transports",
    };
    var result = try endpoint.send(rooms.Failure, http, allocator, session, .get, path, "", .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    var parsed = parseLists(allocator, response.body, "transports", "rtc_transports") catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    if (parsed.found) return .{ .transports = parsed.list };
    parsed.list.deinit();
    return .{ .failed = .invalid_response };
}

/// Slices are borrowed for the duration of the call.
pub const LiveKitTokenRequest = struct {
    mode: TransportMode = .stable,
    /// `LiveKit.url` of the member's transport.
    url: []const u8,
    room_id: []const u8,
    slot_id: []const u8,
    member_id: []const u8,
    /// The homeserver that operates `url`, or null for that of the session.
    server_name: ?[]const u8 = null,

    fn isValid(self: LiveKitTokenRequest) bool {
        const target: LiveKit = .{ .url = self.url, .server_name = self.server_name };
        _ = RoomId.parse(self.room_id) catch return false;
        for ([_][]const u8{ self.slot_id, self.member_id }) |id| if (id.len == 0 or !std.unicode.utf8ValidateSlice(id)) return false;
        return target.isValid();
    }
};

/// Owns a credential. `deinit` zeroes it.
pub const LiveKitToken = struct {
    jwt: []u8,

    pub fn deinit(self: *LiveKitToken, allocator: std.mem.Allocator) void {
        secret.freeSecret(allocator, self.jwt);
        self.* = undefined;
    }

    pub fn format(_: LiveKitToken, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("LiveKitToken{ [REDACTED] }");
    }
};

pub const LiveKitTokenOutcome = union(enum) {
    token: LiveKitToken,
    failed: rooms.Failure,

    pub fn deinit(self: *LiveKitTokenOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .token => |*token| token.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Asks the homeserver of `session` for a LiveKit token (MSC4195). Only that homeserver receives the
/// request; `request.url` is part of the body. Never retries or follows redirects, and zeroes the
/// temporary buffers that held a token.
pub fn requestLiveKitToken(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: LiveKitTokenRequest, options: rooms.Options) Error!LiveKitTokenOutcome {
    if (!request.isValid()) return .{ .failed = .invalid_request };
    const path = switch (request.mode) {
        .stable => "/_matrix/client/v1/rtc/livekit/get_token",
        .msc4143 => "/_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token",
    };
    const body = try std.json.Stringify.valueAlloc(allocator, .{
        .server_name = request.server_name,
        .url = request.url,
        .room_id = request.room_id,
        .slot_id = request.slot_id,
        .member_id = request.member_id,
    }, .{ .emit_null_optional_fields = false });
    defer allocator.free(body);
    var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
    const temporary = zeroing.allocator();
    var result = try endpoint.send(rooms.Failure, http, allocator, session, .post, path, body, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .response_allocator = temporary,
    });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(temporary);
    const doc = json.parse(struct { jwt: json.String }, temporary, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    if (!secret.isValidToken(doc.value.jwt.bytes)) return .{ .failed = .invalid_response };
    return .{ .token = .{ .jwt = try allocator.dupe(u8, doc.value.jwt.bytes) } };
}
