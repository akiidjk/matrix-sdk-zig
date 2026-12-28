//! Matrix v1.19 device management: list, read, rename and remove the devices of the session's user.
//!
//! Each function sends one authenticated request without redirects, and validates its input before
//! connecting. Only reads can retry. The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const DeviceId = @import("identifiers.zig").DeviceId;
const endpoint = @import("endpoint.zig");
const errors = @import("errors.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const uia = @import("uia.zig");
const uri = @import("uri.zig");
const ZeroingAllocator = @import("secret.zig").ZeroingAllocator;

pub const default_max_body_bytes: usize = 1024 * 1024;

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

/// An optional field is null if the server omitted it or sent another type than expected.
pub const Device = struct {
    /// Validated with `DeviceId.parse`.
    device_id: []u8,
    /// Chosen by whoever used the device, so do not trust it.
    display_name: ?[]u8 = null,
    last_seen_ip: ?[]u8 = null,
    /// Milliseconds since the Unix epoch. Can be some minutes out of date.
    last_seen_ts: ?i64 = null,

    pub fn deinit(self: *Device, allocator: std.mem.Allocator) void {
        allocator.free(self.device_id);
        if (self.display_name) |name| allocator.free(name);
        if (self.last_seen_ip) |ip| allocator.free(ip);
        self.* = undefined;
    }
};

pub const DeviceList = struct {
    /// In the order of the server.
    devices: []Device,

    pub fn deinit(self: *DeviceList, allocator: std.mem.Allocator) void {
        for (self.devices) |*device| device.deinit(allocator);
        allocator.free(self.devices);
        self.* = undefined;
    }
};

pub const ListOutcome = union(enum) {
    list: DeviceList,
    failed: Failure,

    pub fn deinit(self: *ListOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .list => |*found| found.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const GetOutcome = union(enum) {
    device: Device,
    /// HTTP 404 `M_NOT_FOUND` means that the user has no such device.
    failed: Failure,

    pub fn deinit(self: *GetOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .device => |*found| found.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const ExistsOutcome = union(enum) {
    exists: bool,
    /// Inconclusive: the device can exist or not.
    failed: Failure,

    pub fn deinit(self: *ExistsOutcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
        self.* = undefined;
    }
};

pub const RemoveOutcome = union(enum) {
    /// The devices are gone, or were gone before.
    removed,
    /// Another UIA stage is needed: repeat the request with `auth` set. After a failed stage, such as
    /// a wrong password, `errcode` and `err` say why. `auth.session` can borrow from this challenge,
    /// so keep this outcome alive until that call returns.
    uia_required: uia.UiaChallenge,
    failed: Failure,

    pub fn deinit(self: *RemoveOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .removed => {},
            .uia_required => |*challenge| challenge.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `GET /_matrix/client/v3/devices`
pub fn list(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, options: ReadOptions) Error!ListOutcome {
    var response = switch (try read(client, allocator, session, "/_matrix/client/v3/devices", options)) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    return .{ .list = parseList(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDevice => return .{ .failed = .invalid_response },
    } };
}

/// `GET /_matrix/client/v3/devices/{deviceId}`
pub fn get(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, device_id: []const u8, options: ReadOptions) Error!GetOutcome {
    if (!isPathId(device_id)) return .{ .failed = .invalid_request };
    const path = try devicePath(allocator, device_id);
    defer allocator.free(path);
    var response = switch (try read(client, allocator, session, path, options)) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    return .{ .device = parseDevice(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDevice => return .{ .failed = .invalid_response },
    } };
}

/// Whether the user has this device, for the checks of a login with `qr_login`. Only HTTP 404 with
/// `M_NOT_FOUND` means no, and only an answer about this very device means yes.
pub fn exists(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, device_id: []const u8, options: ReadOptions) Error!ExistsOutcome {
    var outcome = try get(client, allocator, session, device_id, options);
    switch (outcome) {
        .device => |*device| {
            defer device.deinit(allocator);
            return if (std.mem.eql(u8, device.device_id, device_id)) .{ .exists = true } else .{ .failed = .invalid_response };
        },
        .failed => |*reason| {
            if (reason.* != .matrix_error) return .{ .failed = reason.* };
            const err = reason.matrix_error.value;
            if (err.status != 404 or !std.mem.eql(u8, err.errcode, "M_NOT_FOUND")) return .{ .failed = reason.* };
            reason.deinit();
            return .{ .exists = false };
        },
    }
}

/// `PUT /_matrix/client/v3/devices/{deviceId}`. Other users can see the name.
pub fn rename(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, device_id: []const u8, display_name: []const u8, options: Options) Error!Outcome {
    if (!isPathId(device_id) or !std.unicode.utf8ValidateSlice(display_name)) return .{ .failed = .invalid_request };
    const path = try devicePath(allocator, device_id);
    defer allocator.free(path);
    return endpoint.perform(Outcome, client, allocator, session, .put, path, .{ .display_name = display_name }, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout });
}

/// `POST /_matrix/client/v3/delete_devices`, which also logs the devices out. Send it without `auth`
/// first, unless a challenge is already at hand. Zeroes the serialized request.
///
/// If the server supports OAuth 2.0, open `oauth.accountManagementUrlAlloc` with the action
/// `org.matrix.device_delete` instead.
pub fn remove(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, device_ids: []const []const u8, auth: ?uia.UiaAuth, options: Options) Error!RemoveOutcome {
    if (device_ids.len == 0) return .{ .failed = .invalid_request };
    for (device_ids) |id| _ = DeviceId.parse(id) catch return .{ .failed = .invalid_request };
    if (auth) |value| if (!value.isValid()) return .{ .failed = .invalid_request };

    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const body = try std.json.Stringify.valueAlloc(zeroing.allocator(), RemoveRequest{ .device_ids = device_ids, .auth = auth }, .{});
    defer zeroing.allocator().free(body);
    var response = switch (try endpoint.send(Failure, client, allocator, session, .post, "/_matrix/client/v3/delete_devices", body, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .unauthorized_is_ok = true,
    })) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    if (response.status == 401) {
        return .{
            .uia_required = uia.parseUiaChallenge(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                // An ordinary 401 error, such as an unknown token.
                error.InvalidUiaChallenge, error.ResponseTooLarge => return .{ .failed = try errors.statusFailure(Failure, allocator, response) },
            },
        };
    }
    return if (try json.isObject(allocator, response.body)) .removed else .{ .failed = .invalid_response };
}

const RemoveRequest = struct {
    device_ids: []const []const u8,
    auth: ?uia.UiaAuth,

    pub fn jsonStringify(self: RemoveRequest, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        try w.objectField("devices");
        try w.write(self.device_ids);
        if (self.auth) |value| {
            try w.objectField("auth");
            try value.writeJson(w);
        }
        try w.endObject();
    }
};

fn isPathId(device_id: []const u8) bool {
    return device_id.len != 0 and uri.isSegment(device_id);
}

fn devicePath(allocator: std.mem.Allocator, device_id: []const u8) error{OutOfMemory}![]u8 {
    return std.fmt.allocPrint(allocator, "/_matrix/client/v3/devices/{f}", .{uri.escaped(device_id)});
}

fn read(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, path: []const u8, options: ReadOptions) Error!endpoint.Result(Failure) {
    return endpoint.send(Failure, client, allocator, session, .get, path, "", .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout, .retry = options.retry });
}

const WireDevice = struct {
    device_id: json.String,
    display_name: json.LenientString = .{},
    last_seen_ip: json.LenientString = .{},
    last_seen_ts: Timestamp = .{},
};

/// A nonnegative integer token, or null for any other value.
const Timestamp = struct {
    ms: ?i64 = null,

    pub fn jsonParse(allocator: std.mem.Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!Timestamp {
        if (try source.peekNextTokenType() != .number) {
            try source.skipValue();
            return .{};
        }
        const text = switch (try source.nextAllocMax(allocator, .alloc_if_needed, options.max_value_len.?)) {
            inline .number, .allocated_number => |bytes| bytes,
            else => unreachable,
        };
        return .{ .ms = std.fmt.parseUnsigned(u63, text, 10) catch null };
    }
};

const ParseError = error{ InvalidDevice, OutOfMemory };

fn parseList(allocator: std.mem.Allocator, body: []const u8) ParseError!DeviceList {
    const doc = json.parse(struct { devices: []const WireDevice }, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDevice,
    };
    defer doc.deinit();
    const devices = try allocator.alloc(Device, doc.value.devices.len);
    var built: usize = 0;
    errdefer {
        for (devices[0..built]) |*device| device.deinit(allocator);
        allocator.free(devices);
    }
    for (doc.value.devices, devices) |wire, *device| {
        device.* = try dupeDevice(allocator, wire);
        built += 1;
    }
    return .{ .devices = devices };
}

fn parseDevice(allocator: std.mem.Allocator, body: []const u8) ParseError!Device {
    const doc = json.parse(WireDevice, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidDevice,
    };
    defer doc.deinit();
    return dupeDevice(allocator, doc.value);
}

fn dupeDevice(allocator: std.mem.Allocator, wire: WireDevice) ParseError!Device {
    const id = DeviceId.parse(wire.device_id.bytes) catch return error.InvalidDevice;
    var device: Device = .{ .device_id = try allocator.dupe(u8, id.bytes), .last_seen_ts = wire.last_seen_ts.ms };
    errdefer device.deinit(allocator);
    if (wire.display_name.bytes) |name| device.display_name = try allocator.dupe(u8, name);
    if (wire.last_seen_ip.bytes) |ip| device.last_seen_ip = try allocator.dupe(u8, ip);
    return device;
}

// Debug and ReleaseSafe overwrite freed memory, so only ReleaseFast can find a buffer that was not zeroed.
test "remove leaves no secret in allocator memory" {
    var backing: [64 * 1024]u8 = @splat(0);
    var fixed: std.heap.FixedBufferAllocator = .init(&backing);
    const allocator = fixed.allocator();
    var client: HttpClient = .init(std.testing.allocator, std.testing.io);
    defer client.deinit();
    // Nothing listens on port 1. The request is ready before the connection fails.
    var session: Session = try .init(std.testing.allocator, .{
        .base_url = "http://127.0.0.1:1",
        .scheme_policy = .allow_loopback_http,
        .user_id = "@alice:x",
        .access_token = "synthetic-token",
    });
    defer session.deinit(std.testing.allocator);
    var outcome = try remove(&client, allocator, &session, &.{"A"}, .{ .password = .{ .user = "@alice:x", .password = "synthetic-password" } }, .{});
    defer outcome.deinit(allocator);
    try std.testing.expectEqual(.connection_failed, outcome.failed.transport);
    for ([_][]const u8{ "synthetic-password", "synthetic-token" }) |bytes| try std.testing.expect(std.mem.find(u8, &backing, bytes) == null);
}
