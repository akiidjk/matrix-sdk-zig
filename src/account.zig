//! Matrix v1.19 account management: change the password or deactivate the account of the session's user.
//!
//! Each function sends one authenticated request, without retries or redirects, and validates its
//! input before connecting. The server usually asks for User-Interactive Authentication: send the
//! request without `auth` first, unless a challenge is already at hand. The serialized request is
//! zeroed. The caller owns the returned outcome and must call `deinit`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const errors = @import("errors.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const uia = @import("uia.zig");
const ZeroingAllocator = @import("secret.zig").ZeroingAllocator;

pub const default_max_body_bytes: usize = 64 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

/// As `rooms.Failure`, including which failures can leave a write applied.
pub const Failure = rooms.Failure;
pub const Error = rooms.Error;

/// Slices are borrowed for the duration of the call.
pub const PasswordRequest = struct {
    /// Nonempty UTF-8 without NUL.
    new_password: []const u8,
    /// Whether to log out the other devices of the user. The server does so when null.
    logout_devices: ?bool = null,
    auth: ?uia.UiaAuth = null,

    /// Never prints a password. `{any}` bypasses this and prints secrets.
    pub fn format(_: PasswordRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("PasswordRequest(new_password=[REDACTED])");
    }
};

pub const PasswordOutcome = union(enum) {
    changed,
    /// Another UIA stage is needed: repeat the request with `auth` set. After a failed stage, such as
    /// a wrong password, `errcode` and `err` say why. `auth.session` can borrow from this challenge,
    /// so keep this outcome alive until that call returns.
    uia_required: uia.UiaChallenge,
    /// `M_WEAK_PASSWORD` means that the server refused the new password.
    failed: Failure,

    pub fn deinit(self: *PasswordOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .changed => {},
            .uia_required => |*challenge| challenge.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Slices are borrowed for the duration of the call.
pub const DeactivateRequest = struct {
    /// The identity server to unbind the email addresses and phone numbers from. When null, the server
    /// uses the one that each was bound with.
    id_server: ?[]const u8 = null,
    /// Whether to hide the user's messages from whoever joins their rooms later. The server does not
    /// when null.
    erase: ?bool = null,
    auth: ?uia.UiaAuth = null,
};

pub const UnbindResult = enum {
    success,
    /// At least one email address or phone number is still bound to an identity server.
    @"no-support",
    /// The server sent no result, or one that Matrix v1.19 does not define.
    unknown,
};

pub const DeactivateOutcome = union(enum) {
    /// The account is gone, whatever the unbind result is.
    deactivated: struct { id_server_unbind_result: UnbindResult = .unknown },
    /// As `PasswordOutcome.uia_required`.
    uia_required: uia.UiaChallenge,
    failed: Failure,

    pub fn deinit(self: *DeactivateOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .deactivated => {},
            .uia_required => |*challenge| challenge.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `POST /_matrix/client/v3/account/password`. The session stays valid.
pub fn changePassword(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: PasswordRequest, options: Options) Error!PasswordOutcome {
    const password = request.new_password;
    if (password.len == 0 or std.mem.findScalar(u8, password, 0) != null or !std.unicode.utf8ValidateSlice(password)) return .{ .failed = .invalid_request };
    if (request.auth) |auth| if (!auth.isValid()) return .{ .failed = .invalid_request };
    var response = switch (try submit(client, allocator, session, "/_matrix/client/v3/account/password", .{
        .new_password = password,
        .logout_devices = request.logout_devices,
        .auth = AuthJson.init(request.auth),
    }, options)) {
        .ok => |response| response,
        .uia_required => |challenge| return .{ .uia_required = challenge },
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    return if (try json.isObject(allocator, response.body)) .changed else .{ .failed = .invalid_response };
}

/// `POST /_matrix/client/v3/account/deactivate`. Nobody can undo this. The session ends with it.
///
/// Matrix forbids this endpoint to an OAuth 2.0 aware client if the server supports OAuth 2.0. Open
/// `oauth.accountManagementUrlAlloc` with the action `org.matrix.account_deactivate` instead.
pub fn deactivate(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: DeactivateRequest, options: Options) Error!DeactivateOutcome {
    if (request.id_server) |server| if (!std.unicode.utf8ValidateSlice(server)) return .{ .failed = .invalid_request };
    if (request.auth) |auth| if (!auth.isValid()) return .{ .failed = .invalid_request };
    var response = switch (try submit(client, allocator, session, "/_matrix/client/v3/account/deactivate", .{
        .id_server = request.id_server,
        .erase = request.erase,
        .auth = AuthJson.init(request.auth),
    }, options)) {
        .ok => |response| response,
        .uia_required => |challenge| return .{ .uia_required = challenge },
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = json.parse(struct { id_server_unbind_result: json.LenientString = .{} }, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    // The field is required, but without it the account is gone all the same.
    return .{ .deactivated = .{
        .id_server_unbind_result = std.meta.stringToEnum(UnbindResult, doc.value.id_server_unbind_result.bytes orelse "") orelse .unknown,
    } };
}

const AuthJson = struct {
    auth: uia.UiaAuth,

    fn init(auth: ?uia.UiaAuth) ?AuthJson {
        return .{ .auth = auth orelse return null };
    }

    pub fn jsonStringify(self: AuthJson, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try self.auth.writeJson(w);
    }
};

const Reply = union(enum) {
    ok: HttpClient.Response,
    uia_required: uia.UiaChallenge,
    failed: Failure,
};

/// Omits the null fields of `request`.
fn submit(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, path: []const u8, request: anytype, options: Options) Error!Reply {
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const body = try std.json.Stringify.valueAlloc(zeroing.allocator(), request, .{ .emit_null_optional_fields = false });
    defer zeroing.allocator().free(body);
    var response = switch (try endpoint.send(Failure, client, allocator, session, .post, path, body, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .unauthorized_is_ok = true,
    })) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    if (response.status != 401) return .{ .ok = response };
    defer response.deinit(allocator);
    return .{
        .uia_required = uia.parseUiaChallenge(allocator, response.body, options.max_body_bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // An ordinary 401 error, such as an unknown token.
            error.InvalidUiaChallenge, error.ResponseTooLarge => return .{ .failed = try errors.statusFailure(Failure, allocator, response) },
        },
    };
}

// Debug and ReleaseSafe overwrite freed memory, so only ReleaseFast can find a buffer that was not zeroed.
test "account requests leave no secret in allocator memory" {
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
    const auth: uia.UiaAuth = .{ .password = .{ .user = "@alice:x", .password = "synthetic-password" } };
    inline for (.{ changePassword, deactivate }, .{ PasswordRequest{ .new_password = "synthetic-new", .auth = auth }, DeactivateRequest{ .auth = auth } }) |call, request| {
        var backing: [64 * 1024]u8 = @splat(0);
        var fixed: std.heap.FixedBufferAllocator = .init(&backing);
        var outcome = try call(&client, fixed.allocator(), &session, request, .{});
        defer outcome.deinit(fixed.allocator());
        try std.testing.expectEqual(.connection_failed, outcome.failed.transport);
        for ([_][]const u8{ "synthetic-new", "synthetic-password", "synthetic-token" }) |bytes| try std.testing.expect(std.mem.find(u8, &backing, bytes) == null);
    }
}
