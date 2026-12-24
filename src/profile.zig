//! Matrix v1.19 user profiles: display name, avatar, time zone and custom fields.
//!
//! Each function sends one authenticated request, without retries or redirects, and validates its
//! input before connecting. The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const MxcUri = @import("MxcUri.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const uri = @import("uri.zig");
const UserId = @import("UserId.zig");

/// A profile has at most 64 KiB, and escapes make its JSON longer.
pub const default_max_body_bytes: usize = 1024 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

/// As `rooms.Failure`, including which failures can leave a write applied.
pub const Failure = rooms.Failure;
pub const Error = rooms.Error;
pub const Outcome = rooms.Outcome;

/// Other users choose what is in it. A known field of another type than expected is null.
pub const Profile = struct {
    arena: std.heap.ArenaAllocator,
    display_name: ?[]const u8,
    /// Null also if the server sent an empty or invalid URI.
    avatar_url: ?MxcUri,
    /// `m.tz`, which should be an IANA name such as `Europe/Rome`, but can be anything.
    time_zone: ?[]const u8,
    /// The whole profile, an object that also has the custom fields. Numbers are `.number_string`.
    raw: std.json.Value,

    pub fn deinit(self: *Profile) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub const GetOutcome = union(enum) {
    profile: Profile,
    /// The user does not exist or has no profile (HTTP 404 `M_NOT_FOUND`).
    not_found,
    failed: Failure,

    pub fn deinit(self: *GetOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            .not_found => {},
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

/// Slices are borrowed for the duration of the call.
pub const Field = union(enum) {
    display_name: []const u8,
    avatar_url: MxcUri,
    /// An IANA name such as `Europe/Rome`. Needs a server with Matrix v1.16.
    time_zone: []const u8,
    /// Needs a server with Matrix v1.16.
    custom: struct {
        /// Such as `org.example.field`. See `isKey`. The fields above are refused here.
        key: []const u8,
        /// Any JSON value, sent unchanged.
        value: []const u8,
    },

    fn key(self: Field) []const u8 {
        return switch (self) {
            .display_name => "displayname",
            .avatar_url => "avatar_url",
            .time_zone => "m.tz",
            .custom => |custom| custom.key,
        };
    }
};

/// `GET /_matrix/client/v3/profile/{userId}`, for any user.
pub fn get(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, user_id: []const u8, options: Options) Error!GetOutcome {
    _ = UserId.parseHistorical(user_id) catch return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/profile/{f}", .{uri.escaped(user_id)});
    defer allocator.free(path);
    var result = try endpoint.send(Failure, client, allocator, session, .get, path, "", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
    switch (result) {
        .ok => |*response| {
            defer response.deinit(allocator);
            return .{ .profile = parse(allocator, response.body) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidProfile => return .{ .failed = .invalid_response },
            } };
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

/// `PUT /_matrix/client/v3/profile/{userId}/{keyName}`, for the session's user. The server tells the
/// rooms of the user about a new name or avatar.
pub fn set(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, field: Field, options: Options) Error!Outcome {
    const valid = switch (field) {
        .avatar_url => true,
        .display_name, .time_zone => |text| std.unicode.utf8ValidateSlice(text),
        .custom => |custom| isKey(custom.key) and !hasOwnField(custom.key) and try isJson(allocator, custom.value),
    };
    if (!valid) return .{ .failed = .invalid_request };
    return change(client, allocator, session, .put, field.key(), Body{ .field = field }, options);
}

/// `DELETE /_matrix/client/v3/profile/{userId}/{keyName}`, for the session's user. It succeeds if there
/// is no such field. Needs a server with Matrix v1.16.
pub fn delete(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, key: []const u8, options: Options) Error!Outcome {
    if (!isKey(key)) return .{ .failed = .invalid_request };
    return change(client, allocator, session, .delete, key, null, options);
}

/// Whether a profile can have a field with this name: `displayname`, `avatar_url`, `m.tz` or a custom
/// one in the common namespaced identifier grammar, such as `org.example.my-field`.
pub fn isKey(key: []const u8) bool {
    if (std.mem.eql(u8, key, "displayname") or std.mem.eql(u8, key, "avatar_url")) return true;
    if (key.len == 0 or key.len > 255 or !std.ascii.isLower(key[0])) return false;
    for (key) |ch| if (!std.ascii.isLower(ch) and !std.ascii.isDigit(ch) and std.mem.findScalar(u8, "-_.", ch) == null) return false;
    // A name without a namespace belongs to the specification.
    return key[key.len - 1] != '.' and std.mem.findScalar(u8, key, '.') != null and std.mem.find(u8, key, "..") == null;
}

fn hasOwnField(key: []const u8) bool {
    for ([_][]const u8{ "displayname", "avatar_url", "m.tz" }) |known| if (std.mem.eql(u8, key, known)) return true;
    return false;
}

fn isJson(allocator: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}!bool {
    const doc = json.parse(std.json.Value, allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    doc.deinit();
    return true;
}

const Body = struct {
    field: Field,

    pub fn jsonStringify(self: Body, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        try w.objectField(self.field.key());
        switch (self.field) {
            .avatar_url => |mxc| try w.write(mxc.bytes),
            .display_name, .time_zone => |text| try w.write(text),
            .custom => |custom| try w.print("{s}", .{custom.value}),
        }
        try w.endObject();
    }
};

fn change(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, method: endpoint.Method, key: []const u8, body: anytype, options: Options) Error!Outcome {
    _ = UserId.parseHistorical(session.user_id) catch return .{ .failed = .invalid_request };
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/profile/{f}/{f}", .{ uri.escaped(session.user_id), uri.escaped(key) });
    defer allocator.free(path);
    return endpoint.perform(Outcome, client, allocator, session, method, path, body, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
}

/// Decodes the answer to `get`, which copies what it needs of `body`.
pub fn parse(allocator: std.mem.Allocator, body: []const u8) error{ InvalidProfile, OutOfMemory }!Profile {
    const doc = json.parse(std.json.Value, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidProfile,
    };
    // A `std.json.Parsed` keeps its arena on the heap.
    const arena = doc.arena.*;
    allocator.destroy(doc.arena);
    var profile: Profile = .{ .arena = arena, .display_name = null, .avatar_url = null, .time_zone = null, .raw = doc.value };
    if (doc.value != .object) {
        profile.arena.deinit();
        return error.InvalidProfile;
    }
    const object = doc.value.object;
    profile.display_name = string(object, "displayname");
    profile.time_zone = string(object, "m.tz");
    if (string(object, "avatar_url")) |url| profile.avatar_url = MxcUri.parse(url) catch null;
    return profile;
}

fn string(object: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const value = object.get(key) orelse return null;
    return if (value == .string) value.string else null;
}
