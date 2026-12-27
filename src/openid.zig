//! Matrix v1.20 OpenID tokens, which prove the identity of the user to a third-party service.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const secret = @import("secret.zig");
const ServerName = @import("ServerName.zig");
const Session = @import("auth.zig").Session;
const uri = @import("uri.zig");

pub const Error = endpoint.Error;

/// Owns a short-lived credential. `deinit` zeroes it. Give it only to the service that asked for it.
pub const Token = struct {
    /// Not the access token of the session. It gives no access to the account.
    access_token: []u8,
    /// `Bearer`.
    token_type: []u8,
    /// The homeserver that the service asks about the token.
    matrix_server_name: []u8,
    /// In seconds.
    expires_in: u64,

    pub fn deinit(self: *Token, allocator: std.mem.Allocator) void {
        secret.freeSecret(allocator, self.access_token);
        allocator.free(self.token_type);
        allocator.free(self.matrix_server_name);
        self.* = undefined;
    }

    pub fn format(self: Token, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("Token{{ matrix_server_name={s}, expires_in={d}, [REDACTED] }}", .{ self.matrix_server_name, self.expires_in });
    }
};

pub const Outcome = union(enum) {
    token: Token,
    failed: rooms.Failure,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .token => |*token| token.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// `POST /_matrix/client/v3/user/{userId}/openid/request_token` for the user of `session`. Never
/// retries or follows redirects. Zeroes the temporary buffers that held a token.
pub fn requestToken(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, options: rooms.Options) Error!Outcome {
    const path = try std.fmt.allocPrint(allocator, "/_matrix/client/v3/user/{f}/openid/request_token", .{uri.escaped(session.user_id)});
    defer allocator.free(path);
    var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
    const temporary = zeroing.allocator();
    var result = try endpoint.send(rooms.Failure, http, allocator, session, .post, path, "{}", .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .response_allocator = temporary,
    });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(temporary);
    const Wire = struct { access_token: json.String, token_type: json.String, matrix_server_name: json.String, expires_in: json.Unsigned };
    const doc = json.parse(Wire, temporary, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    const wire = doc.value;
    if (!secret.isValidToken(wire.access_token.bytes) or !std.ascii.eqlIgnoreCase(wire.token_type.bytes, "Bearer"))
        return .{ .failed = .invalid_response };
    _ = ServerName.parse(wire.matrix_server_name.bytes) catch return .{ .failed = .invalid_response };

    const access_token = try allocator.dupe(u8, wire.access_token.bytes);
    errdefer secret.freeSecret(allocator, access_token);
    const token_type = try allocator.dupe(u8, wire.token_type.bytes);
    errdefer allocator.free(token_type);
    return .{ .token = .{
        .access_token = access_token,
        .token_type = token_type,
        .matrix_server_name = try allocator.dupe(u8, wire.matrix_server_name.bytes),
        .expires_in = wire.expires_in.value,
    } };
}
