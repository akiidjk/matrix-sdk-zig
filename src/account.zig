//! Matrix v1.19 account management: change the password, manage the email addresses and phone numbers
//! (3PIDs), or deactivate the account of the session's user.
//!
//! Each function sends one request, without redirects, and validates its input before connecting. All
//! but `requestEmailToken` and `requestMsisdnToken`, which need no login, send the access token.
//! Only `get3pids` can retry. If a request takes `auth`, the server usually asks for
//! User-Interactive Authentication: send it without `auth` first, unless a challenge is already at
//! hand. Serialized secrets are zeroed. The caller owns the returned outcome and must call `deinit`.
//!
//! To add a 3PID, call `requestEmailToken` or `requestMsisdnToken`, wait until the user followed the
//! link or entered the code, then call `add3pid` with the same `client_secret` and the returned `sid`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const errors = @import("errors.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const Session = @import("auth.zig").Session;
const secret = @import("secret.zig");
const uia = @import("uia.zig");
const uri = @import("uri.zig");
const ZeroingAllocator = secret.ZeroingAllocator;

pub const default_max_body_bytes: usize = 64 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const ReadOptions = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    retry: HttpClient.RetryPolicy = .none,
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

pub const ThreePid = struct {
    /// `email`, `msisdn`, or a value that this SDK does not know.
    medium: []const u8,
    /// For `msisdn`, digits in international format without `+`.
    address: []const u8,
    /// Milliseconds since the Unix epoch.
    validated_at: u64,
    added_at: u64,

    pub const jsonParse = json.Strict(ThreePid).parse;
};

pub const ThreePidList = struct {
    /// Owns `threepids`.
    arena: *std.heap.ArenaAllocator,
    /// In the order of the server.
    threepids: []const ThreePid,

    pub fn deinit(self: *ThreePidList) void {
        const allocator = self.arena.child_allocator;
        self.arena.deinit();
        allocator.destroy(self.arena);
        self.* = undefined;
    }
};

pub const ListOutcome = union(enum) {
    list: ThreePidList,
    failed: Failure,

    pub fn deinit(self: *ListOutcome, _: std.mem.Allocator) void {
        switch (self.*) {
            inline else => |*payload| payload.deinit(),
        }
        self.* = undefined;
    }
};

/// Slices are borrowed for the duration of the call.
pub const EmailTokenRequest = struct {
    /// A new random string for each address, of 1 to 255 characters out of `[0-9a-zA-Z.=_-]`.
    client_secret: []const u8,
    email: []const u8,
    /// The server sends another message only if this is higher than in the last request.
    send_attempt: u64,
    /// Where the browser goes after the user followed the link.
    next_link: ?[]const u8 = null,

    /// Never prints the secret or the address. `{any}` bypasses this.
    pub fn format(self: EmailTokenRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("EmailTokenRequest(send_attempt={d}, [REDACTED])", .{self.send_attempt});
    }
};

/// Slices are borrowed for the duration of the call.
pub const MsisdnTokenRequest = struct {
    /// As `EmailTokenRequest.client_secret`.
    client_secret: []const u8,
    /// Two uppercase letters (ISO 3166-1 alpha-2) that say how to read `phone_number`.
    country: []const u8,
    phone_number: []const u8,
    /// As `EmailTokenRequest.send_attempt`.
    send_attempt: u64,
    next_link: ?[]const u8 = null,

    /// Never prints the secret or the number. `{any}` bypasses this.
    pub fn format(self: MsisdnTokenRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("MsisdnTokenRequest(send_attempt={d}, [REDACTED])", .{self.send_attempt});
    }
};

/// Together with the `client_secret`, it proves that the user controls the address.
pub const ValidationToken = struct {
    sid: []u8,
    /// Where to `POST` the code that the user received, with `sid` and `client_secret`. An `https` or
    /// loopback `http` URL. When null, the server needs no code from the client.
    submit_url: ?[]u8,

    /// Zeroes `sid`.
    pub fn deinit(self: *ValidationToken, allocator: std.mem.Allocator) void {
        secret.freeSecret(allocator, self.sid);
        if (self.submit_url) |url| allocator.free(url);
        self.* = undefined;
    }

    pub fn format(_: ValidationToken, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("ValidationToken(sid=[REDACTED])");
    }
};

pub const TokenOutcome = union(enum) {
    /// The server sent a message to the address.
    token: ValidationToken,
    /// `M_THREEPID_IN_USE` and `M_THREEPID_DENIED` mean that the address cannot be added.
    failed: Failure,

    pub fn deinit(self: *TokenOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .token => |*issued| issued.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Slices are borrowed for the duration of the call.
pub const Add3pidRequest = struct {
    /// The secret of the token request.
    client_secret: []const u8,
    /// `ValidationToken.sid`.
    sid: []const u8,
    auth: ?uia.UiaAuth = null,

    /// Never prints the credentials. `{any}` bypasses this.
    pub fn format(_: Add3pidRequest, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("Add3pidRequest(client_secret=[REDACTED], sid=[REDACTED])");
    }
};

pub const Add3pidOutcome = union(enum) {
    added,
    /// As `PasswordOutcome.uia_required`.
    uia_required: uia.UiaChallenge,
    /// `M_THREEPID_AUTH_FAILED` means that the user has not confirmed the address yet.
    failed: Failure,

    pub fn deinit(self: *Add3pidOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .added => {},
            .uia_required => |*challenge| challenge.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// Slices are borrowed for the duration of the call.
pub const Delete3pidRequest = struct {
    /// `email` or `msisdn`. Unlike `ThreePid.medium`, nothing else is accepted.
    medium: []const u8,
    address: []const u8,
    /// As `DeactivateRequest.id_server`.
    id_server: ?[]const u8 = null,
};

pub const Delete3pidOutcome = union(enum) {
    /// The account no longer has the 3PID, whatever the unbind result is.
    deleted: struct { id_server_unbind_result: UnbindResult = .unknown },
    failed: Failure,

    pub fn deinit(self: *Delete3pidOutcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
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
    return .{ .deactivated = .{ .id_server_unbind_result = try parseUnbindResult(allocator, response.body) orelse return .{ .failed = .invalid_response } } };
}

/// `GET /_matrix/client/v3/account/3pid`
pub fn get3pids(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, options: ReadOptions) Error!ListOutcome {
    var response = switch (try endpoint.send(Failure, client, allocator, session, .get, "/_matrix/client/v3/account/3pid", "", .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
    })) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    const doc = json.parse(struct { threepids: []const ThreePid = &.{} }, allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    return .{ .list = .{ .arena = doc.arena, .threepids = doc.value.threepids } };
}

/// `POST /_matrix/client/v3/account/3pid/email/requestToken`. Does not send the access token.
pub fn requestEmailToken(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: EmailTokenRequest, options: Options) Error!TokenOutcome {
    if (!isOpaqueId(request.client_secret) or !isText(request.email)) return .{ .failed = .invalid_request };
    if (request.next_link) |link| if (!uri.isAbsolute(link)) return .{ .failed = .invalid_request };
    return requestToken(client, allocator, session, "/_matrix/client/v3/account/3pid/email/requestToken", request, options);
}

/// `POST /_matrix/client/v3/account/3pid/msisdn/requestToken`. Does not send the access token.
pub fn requestMsisdnToken(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: MsisdnTokenRequest, options: Options) Error!TokenOutcome {
    if (!isOpaqueId(request.client_secret) or !isText(request.phone_number)) return .{ .failed = .invalid_request };
    if (request.country.len != 2 or !std.ascii.isUpper(request.country[0]) or !std.ascii.isUpper(request.country[1])) return .{ .failed = .invalid_request };
    if (request.next_link) |link| if (!uri.isAbsolute(link)) return .{ .failed = .invalid_request };
    return requestToken(client, allocator, session, "/_matrix/client/v3/account/3pid/msisdn/requestToken", request, options);
}

/// `POST /_matrix/client/v3/account/3pid/add`. It does not publish the 3PID on an identity server.
pub fn add3pid(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: Add3pidRequest, options: Options) Error!Add3pidOutcome {
    if (!isOpaqueId(request.client_secret) or !isOpaqueId(request.sid)) return .{ .failed = .invalid_request };
    if (request.auth) |auth| if (!auth.isValid()) return .{ .failed = .invalid_request };
    var response = switch (try submit(client, allocator, session, "/_matrix/client/v3/account/3pid/add", .{
        .client_secret = request.client_secret,
        .sid = request.sid,
        .auth = AuthJson.init(request.auth),
    }, options)) {
        .ok => |response| response,
        .uia_required => |challenge| return .{ .uia_required = challenge },
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    return if (try json.isObject(allocator, response.body)) .added else .{ .failed = .invalid_response };
}

/// `POST /_matrix/client/v3/account/3pid/delete`
pub fn delete3pid(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, request: Delete3pidRequest, options: Options) Error!Delete3pidOutcome {
    if (!std.mem.eql(u8, request.medium, "email") and !std.mem.eql(u8, request.medium, "msisdn")) return .{ .failed = .invalid_request };
    if (!isText(request.address)) return .{ .failed = .invalid_request };
    if (request.id_server) |server| if (!isText(server)) return .{ .failed = .invalid_request };
    const body = try std.json.Stringify.valueAlloc(allocator, request, .{ .emit_null_optional_fields = false });
    defer allocator.free(body);
    var response = switch (try endpoint.send(Failure, client, allocator, session, .post, "/_matrix/client/v3/account/3pid/delete", body, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
    })) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(allocator);
    return .{ .deleted = .{ .id_server_unbind_result = try parseUnbindResult(allocator, response.body) orelse return .{ .failed = .invalid_response } } };
}

/// `[0-9a-zA-Z.=_-]{1,255}`, the grammar of client secrets and validation session IDs.
fn isOpaqueId(bytes: []const u8) bool {
    if (bytes.len == 0 or bytes.len > 255) return false;
    for (bytes) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, ".=_-", byte) == null) return false;
    return true;
}

/// Nonempty UTF-8 without NUL.
fn isText(bytes: []const u8) bool {
    return bytes.len != 0 and std.mem.findScalar(u8, bytes, 0) == null and std.unicode.utf8ValidateSlice(bytes);
}

fn requestToken(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, path: []const u8, request: anytype, options: Options) Error!TokenOutcome {
    var zeroing: ZeroingAllocator = .{ .child = allocator };
    const temporary = zeroing.allocator();
    const body = try std.json.Stringify.valueAlloc(temporary, request, .{ .emit_null_optional_fields = false });
    defer temporary.free(body);
    var response = switch (try endpoint.send(Failure, client, allocator, session, .post, path, body, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .response_allocator = temporary,
        .anonymous = true,
    })) {
        .ok => |response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(temporary);
    const doc = json.parse(struct { sid: json.String, submit_url: ?json.String = null }, temporary, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    if (!isOpaqueId(doc.value.sid.bytes)) return .{ .failed = .invalid_response };
    if (doc.value.submit_url) |url| if (!uri.isSecureHttp(url.bytes)) return .{ .failed = .invalid_response };
    const sid = try allocator.dupe(u8, doc.value.sid.bytes);
    errdefer secret.freeSecret(allocator, sid);
    return .{ .token = .{ .sid = sid, .submit_url = if (doc.value.submit_url) |url| try allocator.dupe(u8, url.bytes) else null } };
}

/// Null if `body` is not a JSON object. The field is required, but the server did what was asked
/// without it all the same.
fn parseUnbindResult(allocator: std.mem.Allocator, body: []const u8) error{OutOfMemory}!?UnbindResult {
    const doc = json.parse(struct { id_server_unbind_result: json.LenientString = .{} }, allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer doc.deinit();
    return std.meta.stringToEnum(UnbindResult, doc.value.id_server_unbind_result.bytes orelse "") orelse .unknown;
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
    inline for (.{ changePassword, deactivate, requestEmailToken, requestMsisdnToken, add3pid }, .{
        PasswordRequest{ .new_password = "synthetic-new", .auth = auth },
        DeactivateRequest{ .auth = auth },
        EmailTokenRequest{ .client_secret = "synthetic-new", .email = "alice@example.org", .send_attempt = 1 },
        MsisdnTokenRequest{ .client_secret = "synthetic-new", .country = "GB", .phone_number = "1", .send_attempt = 1 },
        Add3pidRequest{ .client_secret = "synthetic-new", .sid = "synthetic-sid", .auth = auth },
    }) |call, request| {
        var backing: [64 * 1024]u8 = @splat(0);
        var fixed: std.heap.FixedBufferAllocator = .init(&backing);
        var outcome = try call(&client, fixed.allocator(), &session, request, .{});
        defer outcome.deinit(fixed.allocator());
        try std.testing.expectEqual(.connection_failed, outcome.failed.transport);
        for ([_][]const u8{ "synthetic-new", "synthetic-password", "synthetic-sid", "synthetic-token" }) |bytes| try std.testing.expect(std.mem.find(u8, &backing, bytes) == null);
    }
}
