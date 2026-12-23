const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;

const ProbeOptions = struct {
    max_body_bytes: usize = matrix.discovery.default_max_versions_bytes,
    timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
    /// Holds a temporary sync database.
    parent_dir: []const u8 = ".zig-cache/tmp",
};

const expected_user_id = "@alice:matrix.test";
const wrong_password = "synthetic-wrong-password";

/// Reads alice's disposable password from stdin so it never appears in argv, env or logs.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const base_url = try selectBaseUrl(args);

    var password_buf: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &password_buf);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const len = try stdin.interface.readSliceShort(&password_buf);
    const password = try selectPassword(password_buf[0..len], password_buf.len);
    try probeHomeserver(init.gpa, init.io, base_url, password, .{
        .parent_dir = init.environ_map.get("TMPDIR") orelse "/tmp",
    });
}

fn selectPassword(input: []const u8, capacity: usize) error{ MissingPassword, PasswordTooLong }![]const u8 {
    if (input.len == capacity) return error.PasswordTooLong;
    const password = std.mem.trimEnd(u8, input, "\r\n");
    if (password.len == 0) return error.MissingPassword;
    return password;
}

fn selectBaseUrl(args: []const [:0]const u8) error{ MissingBaseUrl, UnexpectedArguments }![]const u8 {
    if (args.len < 2) return error.MissingBaseUrl;
    if (args.len > 2) return error.UnexpectedArguments;
    return args[1];
}

const ProbeError = error{
    InvalidHomeserverUrl,
    LoopbackHttpRequired,
    UnexpectedVersionsStatus,
    InvalidVersions,
    HomeserverValidationFailed,
    UnexpectedHttpStatus,
    UnexpectedMatrixError,
    UnexpectedLoginFlowsStatus,
    InvalidLoginFlows,
    UnexpectedAuthMetadata,
    PasswordLoginUnsupported,
    LoginFlowsFailed,
    InvalidLoginRequest,
    InvalidLoginResponse,
    LoginRejected,
    LoginFailed,
    UnexpectedUserId,
    MissingRefreshToken,
    WrongPasswordAccepted,
    UnexpectedWrongPasswordError,
    RefreshRejected,
    InvalidRefreshResponse,
    RefreshFailed,
    AccessTokenNotRotated,
    WhoamiRejected,
    InvalidWhoamiResponse,
    WhoamiFailed,
    UnexpectedDeviceId,
    UnexpectedGuestSession,
    LogoutRejected,
    InvalidLogoutResponse,
    LogoutFailed,
    RevokedTokenAccepted,
    UnexpectedRevokedTokenError,
    RegistrationNotRejected,
    UnexpectedRegisterError,
    RegisterFailed,
    SyncRejected,
    InvalidSyncResponse,
    SyncFailed,
    RoomActionFailed,
    RoomNotSynced,
    UnexpectedRoomState,
    UnexpectedGap,
    StorageFailed,
    NotRestored,
} || matrix.HttpClient.Error || matrix.JsonError || matrix.MatrixError.ParseError || matrix.auth.SessionInitError;

fn probeHomeserver(
    allocator: std.mem.Allocator,
    io: std.Io,
    raw_base_url: []const u8,
    password: []const u8,
    options: ProbeOptions,
) ProbeError!void {
    // The SDK also accepts remote HTTPS servers. This probe only targets local Compose.
    const uri = std.Uri.parse(raw_base_url) catch return error.InvalidHomeserverUrl;
    if (std.ascii.eqlIgnoreCase(uri.scheme, "https")) return error.LoopbackHttpRequired;

    const deadline = options.timeout.toDeadline(io);
    var client = matrix.HttpClient.init(allocator, io);
    defer client.deinit();

    var validation = try matrix.discovery.validateHomeserver(&client, allocator, raw_base_url, .{
        .scheme_policy = .allow_loopback_http,
        .max_versions_bytes = options.max_body_bytes,
        .timeout = deadline,
    });
    defer validation.deinit(allocator);

    const homeserver = switch (validation) {
        .valid => |hs| hs,
        .failed => |reason| return switch (reason) {
            .invalid_base_url => error.InvalidHomeserverUrl,
            .insecure_base_url => error.LoopbackHttpRequired,
            .http_status => error.UnexpectedVersionsStatus,
            .response_too_large => error.ResponseTooLarge,
            .invalid_response => error.InvalidVersions,
            .transport => |transport_err| switch (transport_err) {
                .timeout => error.Timeout,
                else => error.HomeserverValidationFailed,
            },
        },
    };

    // The pinned Synapse has no OAuth 2.0 API, which must be detected before falling back to legacy auth.
    var metadata = try matrix.oauth.getAuthMetadata(&client, allocator, homeserver.base_url, .{
        .scheme_policy = .allow_loopback_http,
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    });
    defer metadata.deinit(allocator);
    if (!metadata.oauthUnsupported()) {
        if (metadata == .failed and metadata.failed == .transport and metadata.failed.transport == .timeout) return error.Timeout;
        return error.UnexpectedAuthMetadata;
    }

    // Same client, deadline and loopback opt-in; getLoginFlows sends no credentials and follows no redirects.
    var login = try matrix.auth.getLoginFlows(&client, allocator, homeserver.base_url, .{
        .scheme_policy = .allow_loopback_http,
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    });
    defer login.deinit(allocator);

    switch (login) {
        .flows => |flows| if (!flows.supportsPassword()) return error.PasswordLoginUnsupported,
        .failed => |reason| return switch (reason) {
            .matrix_error, .http_status => error.UnexpectedLoginFlowsStatus,
            .response_too_large => error.ResponseTooLarge,
            .invalid_response => error.InvalidLoginFlows,
            .transport => |transport_err| switch (transport_err) {
                .timeout => error.Timeout,
                else => error.LoginFlowsFailed,
            },
            .invalid_base_url, .insecure_base_url => error.InvalidHomeserverUrl,
        },
    }

    const login_options: matrix.auth.LoginOptions = .{
        .scheme_policy = .allow_loopback_http,
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    };
    var session: matrix.auth.Session = blk: {
        var req = passwordLogin(password);
        req.refresh_token = true;
        var outcome = try matrix.auth.login(&client, allocator, homeserver.base_url, req, login_options);
        defer outcome.deinit(allocator);
        switch (outcome) {
            .authenticated => |login_session| {
                if (!std.mem.eql(u8, login_session.user_id, expected_user_id)) return error.UnexpectedUserId;
                if (login_session.refresh_token == null) return error.MissingRefreshToken;
                break :blk try matrix.auth.Session.fromLogin(allocator, homeserver.base_url, .allow_loopback_http, login_session);
            },
            .failed => |reason| return loginError(reason),
        }
    };
    defer session.deinit(allocator);

    {
        var outcome = try matrix.auth.login(&client, allocator, homeserver.base_url, passwordLogin(wrong_password), login_options);
        defer outcome.deinit(allocator);
        switch (outcome) {
            .authenticated => return error.WrongPasswordAccepted,
            .failed => |reason| switch (reason) {
                .matrix_error => |err| if (err.value.status != 403 or !std.mem.eql(u8, err.value.errcode, "M_FORBIDDEN"))
                    return error.UnexpectedWrongPasswordError,
                else => return loginError(reason),
            },
        }
    }

    {
        const old_access = try allocator.dupe(u8, session.access_token);
        defer {
            std.crypto.secureZero(u8, old_access);
            allocator.free(old_access);
        }
        var refreshed = try session.refresh(&client, allocator, .{
            .max_body_bytes = options.max_body_bytes,
            .timeout = deadline,
        });
        defer refreshed.deinit(allocator);
        switch (refreshed) {
            .refreshed => if (std.mem.eql(u8, session.access_token, old_access)) return error.AccessTokenNotRotated,
            .failed => |reason| return refreshError(reason),
        }
    }

    const session_req_options: matrix.auth.SessionRequestOptions = .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    };
    {
        var who = try session.whoami(&client, allocator, session_req_options);
        defer who.deinit(allocator);
        switch (who) {
            .authenticated => |info| {
                if (!std.mem.eql(u8, info.user_id, expected_user_id)) return error.UnexpectedUserId;
                const got_device = info.device_id orelse return error.UnexpectedDeviceId;
                const expected_device = session.device_id orelse return error.UnexpectedDeviceId;
                if (!std.mem.eql(u8, got_device, expected_device)) return error.UnexpectedDeviceId;
                if (info.is_guest) return error.UnexpectedGuestSession;
            },
            .failed => |reason| return whoamiError(reason),
        }
    }

    try probeSync(io, &client, allocator, &session, deadline, options.parent_dir);

    {
        var out = try session.logout(&client, allocator, .{
            .max_body_bytes = options.max_body_bytes,
            .timeout = deadline,
        });
        defer out.deinit(allocator);
        switch (out) {
            .logged_out => {},
            .failed => |reason| return logoutError(reason),
        }
    }

    {
        var who = try session.whoami(&client, allocator, session_req_options);
        defer who.deinit(allocator);
        switch (who) {
            .authenticated => return error.RevokedTokenAccepted,
            .failed => |reason| switch (reason) {
                .matrix_error => |err| if (err.value.status != 401 or !std.mem.eql(u8, err.value.errcode, "M_UNKNOWN_TOKEN"))
                    return error.UnexpectedRevokedTokenError,
                else => return whoamiError(reason),
            },
        }
    }

    const whoami_url = try std.fmt.allocPrint(allocator, "{s}/_matrix/client/v3/account/whoami", .{homeserver.base_url});
    defer allocator.free(whoami_url);

    var response = try client.get(allocator, whoami_url, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
        .redirects = .none,
    });
    defer response.deinit(allocator);

    if (response.status != 401) return error.UnexpectedHttpStatus;

    const doc = try matrix.parseJson(allocator, response.body);
    defer doc.deinit();

    const failure = try matrix.MatrixError.fromValue(response.status, doc.value);
    if (!std.mem.eql(u8, failure.errcode, "M_MISSING_TOKEN")) return error.UnexpectedMatrixError;

    // The pinned Synapse sets `enable_registration: false`, so nothing is ever created.
    var registration = try matrix.auth.register(&client, allocator, homeserver.base_url, .{
        .username = "probe-register",
        .password = wrong_password,
    }, .{
        .scheme_policy = .allow_loopback_http,
        .max_body_bytes = options.max_body_bytes,
        .timeout = deadline,
    });
    defer registration.deinit(allocator);
    switch (registration) {
        .authenticated, .registered, .uia_required => return error.RegistrationNotRejected,
        .failed => |reason| switch (reason) {
            .matrix_error => |err| if (err.value.status != 403 or !std.mem.eql(u8, err.value.errcode, "M_FORBIDDEN"))
                return error.UnexpectedRegisterError,
            .invalid_base_url, .insecure_base_url => return error.InvalidHomeserverUrl,
            .response_too_large => return error.ResponseTooLarge,
            .transport => |transport_err| return switch (transport_err) {
                .timeout => error.Timeout,
                else => error.RegisterFailed,
            },
            .invalid_request, .http_status, .invalid_response => return error.RegisterFailed,
        },
    }
}

/// Creates one private room, misses events in it while closed, then leaves it.
/// Each block opens the database again, as an application does after a restart.
fn probeSync(
    io: std.Io,
    client: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
    parent_dir: []const u8,
) ProbeError!void {
    var random: [8]u8 = undefined;
    io.random(&random);
    const dir_path = try std.fmt.allocPrint(allocator, "{s}/synapse-probe-{x}", .{ parent_dir, &random });
    defer allocator.free(dir_path);
    std.Io.Dir.cwd().createDirPath(io, dir_path) catch return error.StorageFailed;
    defer std.Io.Dir.cwd().deleteTree(io, dir_path) catch {};
    const path = try std.fs.path.join(allocator, &.{ dir_path, "sync.db" });
    defer allocator.free(path);
    const account: Store.Account = .{ .user_id = session.user_id, .device_id = session.device_id orelse return error.UnexpectedDeviceId };

    const options: matrix.SyncClient.NextOptions = .{
        .timeout_ms = 1000,
        .filter = "{\"room\":{\"timeline\":{\"limit\":1}}}",
        .timeout = deadline,
    };
    const room_id = blk: {
        var db = Store.open(io, allocator, path, account) catch |err| return storeError(err);
        defer db.close();
        var syncer = matrix.SyncClient.init(allocator, client, session);
        defer syncer.deinit();
        {
            var initial = try syncer.next(options);
            defer initial.deinit(allocator);
            switch (initial) {
                .updated => |update| db.save(allocator, update.changes) catch |err| return storeError(err),
                .failed => |reason| return syncError(reason),
            }
        }
        const room_id = try createRoom(client, allocator, session, deadline);
        errdefer allocator.free(room_id);
        var update = try nextRoomUpdate(&syncer, &db, options, room_id);
        defer update.deinit(allocator);
        const room = syncer.store.room(room_id).?;
        if (room.membership != .join or room.stateEvent("m.room.name", "") == null) return error.UnexpectedRoomState;
        const joined = update.updated.response.batch().rooms.join.map.get(room_id) orelse return error.UnexpectedRoomState;
        if (joined.state_after == null) return error.UnexpectedRoomState;
        if (update.updated.changes.rooms[0].gap != null) return error.UnexpectedGap;
        break :blk room_id;
    };
    defer allocator.free(room_id);

    const bob = "{\"user_id\":\"@bob:matrix.test\"}";
    try roomAction(client, allocator, session, deadline, room_id, "invite", bob);
    try roomAction(client, allocator, session, deadline, room_id, "kick", bob);
    {
        var db = Store.open(io, allocator, path, account) catch |err| return storeError(err);
        defer db.close();
        var syncer = matrix.SyncClient.init(allocator, client, session);
        defer syncer.deinit();
        syncer.store = db.load(allocator) catch |err| return storeError(err);
        const loaded = syncer.store.room(room_id) orelse return error.NotRestored;
        if (loaded.stateEvent("m.room.name", "") == null) return error.NotRestored;
        {
            // Two events with a timeline limit of one.
            var update = try nextRoomUpdate(&syncer, &db, options, room_id);
            defer update.deinit(allocator);
            const change = update.updated.changes.rooms[0];
            const gap = change.gap orelse return error.UnexpectedGap;
            if (gap.to == null or change.timeline.len != 1) return error.UnexpectedGap;
            const room = syncer.store.room(room_id).?;
            // An incremental batch omits the unchanged name, so it can only come from the database.
            if (room.stateEvent("m.room.name", "") == null) return error.NotRestored;
            const raw = room.stateEvent("m.room.member", "@bob:matrix.test") orelse return error.UnexpectedRoomState;
            var member = raw.decode(allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidEvent => return error.UnexpectedRoomState,
            };
            defer member.deinit();
            const membership = member.value.raw.object.get("content").?.object.get("membership") orelse return error.UnexpectedRoomState;
            if (membership != .string or !std.mem.eql(u8, membership.string, "leave")) return error.UnexpectedRoomState;
        }
        try roomAction(client, allocator, session, deadline, room_id, "leave", "{}");
        var update = try nextRoomUpdate(&syncer, &db, options, room_id);
        defer update.deinit(allocator);
        if (syncer.store.room(room_id).?.membership != .leave) return error.UnexpectedRoomState;
    }

    var db = Store.open(io, allocator, path, account) catch |err| return storeError(err);
    defer db.close();
    var store = db.load(allocator) catch |err| return storeError(err);
    defer store.deinit();
    const room = store.room(room_id) orelse return error.NotRestored;
    if (room.membership != .leave) return error.NotRestored;
    var gaps = db.gaps(allocator, room_id) catch |err| return storeError(err);
    defer gaps.deinit();
    if (gaps.items.len == 0) return error.NotRestored;
}

fn storeError(err: (Store.OpenError || Store.SaveError)) ProbeError {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.StorageFailed;
}

fn createRoom(
    client: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
) ProbeError![]u8 {
    const created = try postJson(client, allocator, session, deadline, "/_matrix/client/v3/createRoom", "{\"name\":\"probe\"}");
    defer allocator.free(created);
    const doc = try matrix.parseJson(allocator, created);
    defer doc.deinit();
    if (doc.value != .object) return error.RoomActionFailed;
    const room_id = doc.value.object.get("room_id") orelse return error.RoomActionFailed;
    if (room_id != .string) return error.RoomActionFailed;
    return allocator.dupe(u8, room_id.string);
}

/// Saves every batch and skips those without rooms, such as presence updates.
fn nextRoomUpdate(syncer: *matrix.SyncClient, db: *Store, options: matrix.SyncClient.NextOptions, room_id: []const u8) ProbeError!matrix.SyncClient.Outcome {
    for (0..5) |_| {
        var outcome = try syncer.next(options);
        errdefer outcome.deinit(syncer.store.allocator);
        switch (outcome) {
            .failed => |reason| return syncError(reason),
            .updated => |update| {
                db.save(syncer.store.allocator, update.changes) catch |err| return storeError(err);
                if (update.changes.rooms.len != 0) {
                    if (!std.mem.eql(u8, update.changes.rooms[0].room_id, room_id)) return error.RoomNotSynced;
                    return outcome;
                }
            },
        }
        outcome.deinit(syncer.store.allocator);
    }
    return error.RoomNotSynced;
}

fn roomAction(
    client: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
    room_id: []const u8,
    action: []const u8,
    body: []const u8,
) ProbeError!void {
    var path: std.Io.Writer.Allocating = .init(allocator);
    defer path.deinit();
    writeRoomPath(&path.writer, room_id, action) catch return error.OutOfMemory;
    allocator.free(try postJson(client, allocator, session, deadline, path.written(), body));
}

fn writeRoomPath(w: *std.Io.Writer, room_id: []const u8, action: []const u8) std.Io.Writer.Error!void {
    try w.writeAll("/_matrix/client/v3/rooms/");
    try std.Uri.Component.percentEncode(w, room_id, std.ascii.isAlphanumeric);
    try w.print("/{s}", .{action});
}

/// The SDK has no room endpoints yet. Returns the caller-owned 200 response body.
fn postJson(
    client: *matrix.HttpClient,
    allocator: std.mem.Allocator,
    session: *const matrix.auth.Session,
    deadline: std.Io.Timeout,
    path: []const u8,
    body: []const u8,
) ProbeError![]u8 {
    const url = try std.mem.concat(allocator, u8, &.{ session.base_url, path });
    defer allocator.free(url);
    const bearer = try std.mem.concat(allocator, u8, &.{ "Bearer ", session.access_token });
    defer {
        std.crypto.secureZero(u8, bearer);
        allocator.free(bearer);
    }
    var response = try client.post(allocator, url, body, .{
        .content_type = matrix.HttpClient.json_content_type,
        .timeout = deadline,
        .headers = &.{.{ .name = "authorization", .value = bearer }},
        .credential_policy = .allow_loopback_http,
    });
    defer response.deinit(allocator);
    if (response.status != 200) return error.RoomActionFailed;
    return allocator.dupe(u8, response.body);
}

fn syncError(reason: matrix.sync.Failure) ProbeError {
    return switch (reason) {
        .invalid_base_url, .insecure_base_url => error.InvalidHomeserverUrl,
        .invalid_access_token, .matrix_error, .http_status => error.SyncRejected,
        .response_too_large => error.ResponseTooLarge,
        .invalid_response => error.InvalidSyncResponse,
        .transport => |transport_err| switch (transport_err) {
            .timeout => error.Timeout,
            else => error.SyncFailed,
        },
    };
}

fn passwordLogin(password: []const u8) matrix.auth.LoginRequest {
    return .{ .credentials = .{ .password = .{ .identifier = .{ .user = "alice" }, .password = password } } };
}

fn loginError(reason: matrix.auth.LoginFailure) ProbeError {
    return switch (reason) {
        .invalid_base_url, .insecure_base_url => error.InvalidHomeserverUrl,
        .invalid_request => error.InvalidLoginRequest,
        .matrix_error, .http_status => error.LoginRejected,
        .response_too_large => error.ResponseTooLarge,
        .invalid_response => error.InvalidLoginResponse,
        .transport => |transport_err| switch (transport_err) {
            .timeout => error.Timeout,
            else => error.LoginFailed,
        },
    };
}

fn refreshError(reason: matrix.auth.RefreshFailure) ProbeError {
    return switch (reason) {
        .invalid_base_url, .insecure_base_url => error.InvalidHomeserverUrl,
        .invalid_refresh_token => error.MissingRefreshToken,
        .matrix_error, .http_status => error.RefreshRejected,
        .response_too_large => error.ResponseTooLarge,
        .invalid_response => error.InvalidRefreshResponse,
        .transport => |transport_err| switch (transport_err) {
            .timeout => error.Timeout,
            else => error.RefreshFailed,
        },
    };
}

fn whoamiError(reason: matrix.auth.WhoamiFailure) ProbeError {
    return switch (reason) {
        .invalid_base_url, .insecure_base_url => error.InvalidHomeserverUrl,
        .invalid_access_token => error.WhoamiRejected,
        .matrix_error, .http_status => error.WhoamiRejected,
        .response_too_large => error.ResponseTooLarge,
        .invalid_response => error.InvalidWhoamiResponse,
        .transport => |transport_err| switch (transport_err) {
            .timeout => error.Timeout,
            else => error.WhoamiFailed,
        },
    };
}

fn logoutError(reason: matrix.auth.LogoutFailure) ProbeError {
    return switch (reason) {
        .invalid_base_url, .insecure_base_url => error.InvalidHomeserverUrl,
        .invalid_access_token => error.LogoutRejected,
        .matrix_error, .http_status => error.LogoutRejected,
        .response_too_large => error.ResponseTooLarge,
        .invalid_response => error.InvalidLogoutResponse,
        .transport => |transport_err| switch (transport_err) {
            .timeout => error.Timeout,
            else => error.LogoutFailed,
        },
    };
}

test "synapse probe reads one nonempty password line from stdin" {
    try std.testing.expectEqualStrings("abc", try selectPassword("abc\n", 8));
    try std.testing.expectEqualStrings("abc", try selectPassword("abc\r\n", 8));
    try std.testing.expectEqualStrings("abc", try selectPassword("abc", 8));
    try std.testing.expectError(error.MissingPassword, selectPassword("", 8));
    try std.testing.expectError(error.MissingPassword, selectPassword("\n", 8));
    try std.testing.expectError(error.PasswordTooLong, selectPassword("12345678", 8));
}

test "synapse probe CLI requires a single explicit base URL argument" {
    try std.testing.expectError(error.MissingBaseUrl, selectBaseUrl(&.{}));
    try std.testing.expectError(error.MissingBaseUrl, selectBaseUrl(&.{"synapse-probe"}));
    try std.testing.expectEqualStrings(
        "http://127.0.0.1:8008",
        try selectBaseUrl(&.{ "synapse-probe", "http://127.0.0.1:8008" }),
    );
    try std.testing.expectError(
        error.UnexpectedArguments,
        selectBaseUrl(&.{ "synapse-probe", "http://127.0.0.1:8008", "extra" }),
    );
}

const TestServer = @import("support/TestServer.zig");
const versions_body = "{\"versions\":[\"v1.19\"]}";
const missing_token_body = "{\"errcode\":\"M_MISSING_TOKEN\",\"error\":\"Missing access token\"}";
// Mirrors the pinned local Synapse plus an unknown type the probe must tolerate.
const login_flows_body = "{\"flows\":[{\"type\":\"m.login.application_service\"},{\"type\":\"m.login.password\"},{\"type\":\"org.example.custom\"}]}";

const reply = TestServer.replyJson;
const test_password = "synthetic-alice-password";
const login_success_body = "{\"user_id\":\"@alice:matrix.test\",\"access_token\":\"tok\",\"device_id\":\"D\",\"refresh_token\":\"ref1\"}";
const refresh_success_body = "{\"access_token\":\"tok2\",\"refresh_token\":\"ref2\",\"expires_in_ms\":60000}";
const whoami_success_body = "{\"user_id\":\"@alice:matrix.test\",\"device_id\":\"D\",\"is_guest\":false}";
const unknown_token_body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid access token\"}";
const unrecognized_body = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"x\"}";
const auth_metadata_path = "/_matrix/client/v1/auth_metadata";
const forbidden_body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Forbidden\"}";
const register_path = "/_matrix/client/v3/register";
var mock_session_active = std.atomic.Value(bool).init(false);

/// GET returns login flows; POST mimics Synapse password checks for alice.
fn replyLogin(w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return reply(w, "200 OK", login_flows_body);
    const expected = "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"alice\"},\"password\":\"" ++ test_password ++ "\",\"refresh_token\":true}";
    if (std.mem.eql(u8, state.lastBody(), expected)) {
        mock_session_active.store(true, .release);
        return reply(w, "200 OK", login_success_body);
    }
    return reply(w, "403 Forbidden", forbidden_body);
}

fn replyAuthenticatedSession(w: *std.Io.Writer, path: []const u8, state: *TestServer) !bool {
    if (std.mem.eql(u8, path, "/_matrix/client/v3/refresh")) {
        if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
        if (std.mem.eql(u8, state.lastBody(), "{\"refresh_token\":\"ref1\"}")) {
            return reply(w, "200 OK", refresh_success_body);
        }
        return reply(w, "401 Unauthorized", unknown_token_body);
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/logout")) {
        if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
        if (!std.mem.eql(u8, state.lastBody(), "{}")) return error.UnexpectedBody;
        if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer tok2")) {
            return reply(w, "401 Unauthorized", unknown_token_body);
        }
        mock_session_active.store(false, .release);
        return reply(w, "200 OK", "{}");
    }
    if (std.mem.eql(u8, path, "/_matrix/client/v3/account/whoami")) {
        if (state.lastHeader("authorization")) |auth_header| {
            if (std.mem.eql(u8, auth_header, "Bearer tok2") and mock_session_active.load(.acquire)) {
                return reply(w, "200 OK", whoami_success_body);
            }
            return reply(w, "401 Unauthorized", unknown_token_body);
        }
        return reply(w, "401 Unauthorized", missing_token_body);
    }
    return replyRooms(w, path, state);
}

const mock_room = "/_matrix/client/v3/rooms/%21r%3Amatrix%2Etest/";
const mock_name = "{\"type\":\"m.room.name\",\"state_key\":\"\",\"event_id\":\"$n\",\"content\":{\"name\":\"probe\"}}";
const mock_kick = "{\"type\":\"m.room.member\",\"state_key\":\"@bob:matrix.test\",\"event_id\":\"$k\",\"content\":{\"membership\":\"leave\"}}";

/// Answers each sync from its `since` token, so it needs no state.
fn replyRooms(w: *std.Io.Writer, path: []const u8, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer tok2")) return reply(w, "401 Unauthorized", unknown_token_body);
    if (std.mem.eql(u8, path, "/_matrix/client/v3/createRoom")) return reply(w, "200 OK", "{\"room_id\":\"!r:matrix.test\"}");
    if (std.mem.startsWith(u8, path, mock_room)) return reply(w, "200 OK", "{}");
    if (!std.mem.startsWith(u8, path, "/_matrix/client/v3/sync?")) return error.UnexpectedTarget;
    const join = "\"rooms\":{\"join\":{\"!r:matrix.test\":{\"state_after\":{\"events\":[";
    const replies = [_]struct { since: []const u8, body: []const u8 }{
        .{ .since = "&since=s1&", .body = "{\"next_batch\":\"s2\"}" },
        .{ .since = "&since=s2&", .body = "{\"next_batch\":\"s3\"," ++ join ++ mock_name ++ "]},\"timeline\":{\"limited\":true,\"prev_batch\":\"p1\",\"events\":[" ++ mock_name ++ "]}}}}}" },
        .{ .since = "&since=s3&", .body = "{\"next_batch\":\"s4\"," ++ join ++ mock_kick ++ "]},\"timeline\":{\"limited\":true,\"prev_batch\":\"p2\",\"events\":[" ++ mock_kick ++ "]}}}}}" },
        .{ .since = "&since=s4&", .body = "{\"next_batch\":\"s5\",\"rooms\":{\"leave\":{\"!r:matrix.test\":{\"state_after\":{\"events\":[]}}}}}" },
    };
    for (replies) |candidate| if (std.mem.find(u8, path, candidate.since) != null) return reply(w, "200 OK", candidate.body);
    return reply(w, "200 OK", "{\"next_batch\":\"s1\"}");
}

fn healthyHomeserver(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const path = std.mem.cutPrefix(u8, target, "/Synapse/Local") orelse target;
    if (std.mem.eql(u8, path, "/_matrix/client/versions")) return reply(w, "200 OK", @embedFile("fixtures/versions.json"));
    if (std.mem.eql(u8, path, auth_metadata_path)) return reply(w, "404 Not Found", unrecognized_body);
    if (std.mem.eql(u8, path, "/_matrix/client/v3/login")) return replyLogin(w, state);
    if (std.mem.eql(u8, path, register_path)) return replyRegister(w, state);
    return replyAuthenticatedSession(w, path, state);
}

fn replyRegister(w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
    if (!std.mem.eql(u8, state.lastBody(), "{\"username\":\"probe-register\",\"password\":\"" ++ wrong_password ++ "\"}")) return error.UnexpectedBody;
    return reply(w, "403 Forbidden", forbidden_body);
}

test "synapse probe validates /versions, login flows, session lifecycle, 401 M_MISSING_TOKEN and disabled registration on one reusable HttpClient" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, healthyHomeserver);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    {
        const url = try server.url(&url_buf, "");
        try probeHomeserver(allocator, io, url, test_password, .{});
        try std.testing.expectEqual(@as(usize, 20), server.requests.load(.acquire));
        try std.testing.expectEqual(@as(usize, 1), server.accepted.load(.acquire));
        try std.testing.expectEqualStrings(register_path, server.lastTarget());
    }
    {
        const url = try server.url(&url_buf, "/");
        try probeHomeserver(allocator, io, url, test_password, .{});
        try std.testing.expectEqualStrings(register_path, server.lastTarget());
    }
    {
        const url = try server.url(&url_buf, "/Synapse/Local/");
        try probeHomeserver(allocator, io, url, test_password, .{});
        try std.testing.expectEqualStrings("/Synapse/Local" ++ register_path, server.lastTarget());
    }
}

test "synapse probe rejects non-loopback, HTTPS and malformed URLs before connecting" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, _: []const u8, _: *std.Io.Writer, _: *TestServer) !bool {
            return error.UnexpectedRequest;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var buf: [128]u8 = undefined;
    const local_https = try std.fmt.bufPrint(&buf, "https://127.0.0.1:{d}", .{server.listener.socket.address.getPort()});
    for ([_][]const u8{
        "https://example.org",
        local_https,
        "HTTPS://localhost:8008",
        "http://example.org:8008",
        "http://192.168.1.10:8008",
        "http://0.0.0.0:8008",
    }) |url| {
        try std.testing.expectError(error.LoopbackHttpRequired, probeHomeserver(allocator, io, url, test_password, .{}));
    }

    for ([_][]const u8{
        "",
        "127.0.0.1:8008",
        "http://user@127.0.0.1:8008",
        try server.url(&buf, "?query=invalid"),
        "http://127.0.0.1:8008#frag",
        "http://127.0.0.1:0",
    }) |url| {
        try std.testing.expectError(error.InvalidHomeserverUrl, probeHomeserver(allocator, io, url, test_password, .{}));
    }

    try std.testing.expectEqual(@as(usize, 0), server.accepted.load(.acquire));
}

test "synapse probe rejects invalid /versions before calling whoami" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/empty/_matrix/client/versions")) {
                try w.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"versions\":[]}");
                return true;
            }
            if (std.mem.eql(u8, target, "/down/_matrix/client/versions")) {
                try w.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy");
                return true;
            }
            if (std.mem.eql(u8, target, "/large/_matrix/client/versions")) {
                return reply(w, "200 OK", "{\"versions\":[\"v1.19\",\"v1.18\"]}");
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;

    server.requests.store(0, .release);
    try std.testing.expectError(error.InvalidVersions, probeHomeserver(allocator, io, try server.url(&url_buf, "/empty"), test_password, .{}));
    try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));

    server.requests.store(0, .release);
    try std.testing.expectError(error.UnexpectedVersionsStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/down"), test_password, .{}));
    try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));

    server.requests.store(0, .release);
    try std.testing.expectError(
        error.ResponseTooLarge,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/large"), test_password, .{ .max_body_bytes = 12 }),
    );
    try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
}

test "synapse probe verifies actual HTTP 401 and M_MISSING_TOKEN on whoami" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) {
                return reply(w, "200 OK", versions_body);
            }
            if (std.mem.endsWith(u8, target, auth_metadata_path)) return reply(w, "404 Not Found", unrecognized_body);
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/login")) {
                if (std.mem.eql(u8, state.lastMethod(), "POST")) return replyLogin(w, state);
                return reply(w, "200 OK", "{\"flows\":[{\"type\":\"m.login.password\"}]}");
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/refresh")) {
                return replyAuthenticatedSession(w, "/_matrix/client/v3/refresh", state);
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/logout")) {
                return replyAuthenticatedSession(w, "/_matrix/client/v3/logout", state);
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/account/whoami") and state.lastHeader("authorization") != null) {
                return replyAuthenticatedSession(w, "/_matrix/client/v3/account/whoami", state);
            }
            if (std.mem.eql(u8, target, "/ok-200/_matrix/client/v3/account/whoami")) {
                return reply(w, "200 OK", missing_token_body);
            }
            if (std.mem.eql(u8, target, "/forbidden-403/_matrix/client/v3/account/whoami")) {
                return reply(w, "403 Forbidden", missing_token_body);
            }
            if (std.mem.eql(u8, target, "/redirect-302/_matrix/client/v3/account/whoami")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/wrong-code/_matrix/client/v3/account/whoami")) {
                return reply(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Unknown token\"}");
            }
            if (std.mem.eql(u8, target, "/bad-json/_matrix/client/v3/account/whoami")) {
                try w.writeAll("HTTP/1.1 401 Unauthorized\r\nContent-Length: 11\r\n\r\n{\"errcode\":");
                return true;
            }
            if (std.mem.eql(u8, target, "/bad-shape/_matrix/client/v3/account/whoami")) {
                return reply(w, "401 Unauthorized", "{\"error\":\"Missing access token\"}");
            }
            if (std.mem.eql(u8, target, "/oversized/_matrix/client/v3/account/whoami")) {
                return reply(w, "401 Unauthorized", "{\"errcode\":\"M_MISSING_TOKEN\",\"error\":\"Missing access token with extra padding exceeding the login response limit\"}");
            }
            return replyRooms(w, target[std.mem.find(u8, target, "/_matrix").?..], state);
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;

    try std.testing.expectError(error.UnexpectedHttpStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/ok-200"), test_password, .{}));
    try std.testing.expectError(error.UnexpectedHttpStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/forbidden-403"), test_password, .{}));
    try std.testing.expectError(error.UnexpectedHttpStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/redirect-302"), test_password, .{}));
    try std.testing.expectError(error.UnexpectedMatrixError, probeHomeserver(allocator, io, try server.url(&url_buf, "/wrong-code"), test_password, .{}));
    try std.testing.expectError(error.UnexpectedEndOfInput, probeHomeserver(allocator, io, try server.url(&url_buf, "/bad-json"), test_password, .{}));
    try std.testing.expectError(error.InvalidErrorResponse, probeHomeserver(allocator, io, try server.url(&url_buf, "/bad-shape"), test_password, .{}));
    try std.testing.expectError(
        error.ResponseTooLarge,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/oversized"), test_password, .{ .max_body_bytes = login_success_body.len }),
    );
    try std.testing.expectEqualStrings("/oversized/_matrix/client/v3/account/whoami", server.lastTarget());
}

test "synapse probe requires 404 M_UNRECOGNIZED from auth_metadata before legacy login" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) return reply(w, "200 OK", versions_body);
            if (std.mem.eql(u8, target, "/oauth" ++ auth_metadata_path)) return reply(w, "200 OK", @embedFile("fixtures/auth_metadata.json"));
            if (std.mem.eql(u8, target, "/forbidden" ++ auth_metadata_path)) return reply(w, "403 Forbidden", forbidden_body);
            if (std.mem.eql(u8, target, "/plain-404" ++ auth_metadata_path)) return reply(w, "404 Not Found", "nope");
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    for ([_][]const u8{ "/oauth", "/forbidden", "/plain-404" }) |path| {
        server.requests.store(0, .release);
        try std.testing.expectError(error.UnexpectedAuthMetadata, probeHomeserver(allocator, io, try server.url(&url_buf, path), test_password, .{}));
        try std.testing.expectEqual(@as(usize, 2), server.requests.load(.acquire));
    }
}

test "synapse probe requires a 200 login flow list with m.login.password before calling whoami" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) return reply(w, "200 OK", versions_body);
            if (std.mem.endsWith(u8, target, auth_metadata_path)) return reply(w, "404 Not Found", unrecognized_body);
            if (std.mem.eql(u8, target, "/no-password/_matrix/client/v3/login")) {
                return reply(w, "200 OK", "{\"flows\":[{\"type\":\"m.login.application_service\"},{\"type\":\"m.login.sso\"}]}");
            }
            if (std.mem.eql(u8, target, "/empty/_matrix/client/v3/login")) return reply(w, "200 OK", "{\"flows\":[]}");
            if (std.mem.eql(u8, target, "/matrix-error/_matrix/client/v3/login")) {
                return reply(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Forbidden\"}");
            }
            if (std.mem.eql(u8, target, "/redirect/_matrix/client/v3/login")) {
                try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n");
                return true;
            }
            if (std.mem.eql(u8, target, "/bad-shape/_matrix/client/v3/login")) return reply(w, "200 OK", "{\"flows\":\"m.login.password\"}");
            if (std.mem.eql(u8, target, "/oversized/_matrix/client/v3/login")) return reply(w, "200 OK", login_flows_body);
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    const cases = [_]struct { path: []const u8, err: anyerror, options: ProbeOptions = .{} }{
        .{ .path = "/no-password", .err = error.PasswordLoginUnsupported },
        .{ .path = "/empty", .err = error.PasswordLoginUnsupported },
        .{ .path = "/matrix-error", .err = error.UnexpectedLoginFlowsStatus },
        .{ .path = "/redirect", .err = error.UnexpectedLoginFlowsStatus },
        .{ .path = "/bad-shape", .err = error.InvalidLoginFlows },
        .{ .path = "/oversized", .err = error.ResponseTooLarge, .options = .{ .max_body_bytes = unrecognized_body.len } },
    };
    for (cases) |case| {
        server.requests.store(0, .release);
        try std.testing.expectError(case.err, probeHomeserver(allocator, io, try server.url(&url_buf, case.path), test_password, case.options));
        try std.testing.expectEqual(@as(usize, 3), server.requests.load(.acquire));
        try std.testing.expect(std.mem.endsWith(u8, server.lastTarget(), "/_matrix/client/v3/login"));
    }
}

test "synapse probe requires password login for alice and 403 M_FORBIDDEN for a wrong password" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) return reply(w, "200 OK", versions_body);
            if (std.mem.endsWith(u8, target, auth_metadata_path)) return reply(w, "404 Not Found", unrecognized_body);
            const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/login") orelse return error.UnexpectedTarget;
            if (!std.mem.eql(u8, state.lastMethod(), "POST")) return reply(w, "200 OK", login_flows_body);
            if (std.mem.eql(u8, path, "/accept-all")) return reply(w, "200 OK", login_success_body);
            if (std.mem.eql(u8, path, "/wrong-user")) {
                return reply(w, "200 OK", "{\"user_id\":\"@bob:matrix.test\",\"access_token\":\"synthetic_tok_access\",\"device_id\":\"SYNTHDEV\"}");
            }
            if (std.mem.eql(u8, path, "/reject-all")) return reply(w, "403 Forbidden", forbidden_body);
            if (std.mem.eql(u8, path, "/wrong-errcode")) {
                const ok = std.mem.indexOf(u8, state.lastBody(), test_password) != null;
                if (ok) return reply(w, "200 OK", login_success_body);
                return reply(w, "403 Forbidden", "{\"errcode\":\"M_USER_DEACTIVATED\",\"error\":\"Deactivated\"}");
            }
            if (std.mem.eql(u8, path, "/malformed")) return reply(w, "200 OK", "{\"user_id\":\"@alice:matrix.test\"}");
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    const cases = [_]struct { path: []const u8, err: anyerror, requests: usize }{
        .{ .path = "/accept-all", .err = error.WrongPasswordAccepted, .requests = 5 },
        .{ .path = "/wrong-user", .err = error.UnexpectedUserId, .requests = 4 },
        .{ .path = "/reject-all", .err = error.LoginRejected, .requests = 4 },
        .{ .path = "/wrong-errcode", .err = error.UnexpectedWrongPasswordError, .requests = 5 },
        .{ .path = "/malformed", .err = error.InvalidLoginResponse, .requests = 4 },
    };
    for (cases) |case| {
        server.requests.store(0, .release);
        try std.testing.expectError(case.err, probeHomeserver(allocator, io, try server.url(&url_buf, case.path), test_password, .{}));
        try std.testing.expectEqual(case.requests, server.requests.load(.acquire));
        try std.testing.expectEqualStrings("POST", server.lastMethod());
    }
}

test "synapse probe enforces bounded timeout across versions, login flows and whoami" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.eql(u8, target, "/stall-versions/_matrix/client/versions")) {
                state.stall();
                return false;
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) {
                return reply(w, "200 OK", versions_body);
            }
            if (std.mem.eql(u8, target, "/stall-metadata" ++ auth_metadata_path)) {
                state.stall();
                return false;
            }
            if (std.mem.endsWith(u8, target, auth_metadata_path)) return reply(w, "404 Not Found", unrecognized_body);
            if (std.mem.eql(u8, target, "/stall-login/_matrix/client/v3/login")) {
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-refresh/_matrix/client/v3/login")) return replyLogin(w, state);
            if (std.mem.eql(u8, target, "/stall-refresh/_matrix/client/v3/refresh")) {
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-whoami/_matrix/client/v3/login")) return replyLogin(w, state);
            if (std.mem.eql(u8, target, "/stall-whoami/_matrix/client/v3/refresh")) {
                return replyAuthenticatedSession(w, "/_matrix/client/v3/refresh", state);
            }
            if (std.mem.eql(u8, target, "/stall-whoami/_matrix/client/v3/account/whoami")) {
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-logout/_matrix/client/v3/login")) return replyLogin(w, state);
            if (std.mem.eql(u8, target, "/stall-logout/_matrix/client/v3/refresh")) {
                return replyAuthenticatedSession(w, "/_matrix/client/v3/refresh", state);
            }
            if (std.mem.eql(u8, target, "/stall-logout/_matrix/client/v3/account/whoami")) {
                return replyAuthenticatedSession(w, "/_matrix/client/v3/account/whoami", state);
            }
            if (std.mem.eql(u8, target, "/stall-logout/_matrix/client/v3/logout")) {
                state.stall();
                return false;
            }
            return replyRooms(w, target[std.mem.find(u8, target, "/_matrix").?..], state);
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    const short_timeout: ProbeOptions = .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } },
    };

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-versions"), test_password, short_timeout),
    );
    try server.releaseStall();

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-metadata"), test_password, short_timeout),
    );
    try server.releaseStall();

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-login"), test_password, short_timeout),
    );
    try server.releaseStall();

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-refresh"), test_password, short_timeout),
    );
    try server.releaseStall();

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-whoami"), test_password, short_timeout),
    );
    try server.releaseStall();

    // The deadline covers the whole probe, and a slow machine needs a while to get as far as the logout.
    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-logout"), test_password, .{
            .timeout = .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } },
        }),
    );
    try server.releaseStall();
}

test "synapse probe verifies refresh, authenticated whoami, logout and post-logout token revocation" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) return reply(w, "200 OK", versions_body);
            if (std.mem.endsWith(u8, target, auth_metadata_path)) return reply(w, "404 Not Found", unrecognized_body);
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/login")) {
                if (std.mem.eql(u8, target, "/no-refresh-token/_matrix/client/v3/login") and std.mem.eql(u8, state.lastMethod(), "POST")) {
                    return reply(w, "200 OK", "{\"user_id\":\"@alice:matrix.test\",\"access_token\":\"tok\",\"device_id\":\"D\"}");
                }
                return replyLogin(w, state);
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/refresh")) {
                const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/refresh").?;
                if (std.mem.eql(u8, path, "/refresh-rejected")) return reply(w, "401 Unauthorized", unknown_token_body);
                if (std.mem.eql(u8, path, "/refresh-malformed")) return reply(w, "200 OK", "{}");
                if (std.mem.eql(u8, path, "/refresh-not-rotated")) return reply(w, "200 OK", "{\"access_token\":\"tok\",\"refresh_token\":\"ref2\"}");
                return replyAuthenticatedSession(w, "/_matrix/client/v3/refresh", state);
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/logout")) {
                const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/logout").?;
                if (std.mem.eql(u8, path, "/logout-rejected")) return reply(w, "401 Unauthorized", unknown_token_body);
                if (std.mem.eql(u8, path, "/logout-malformed")) return reply(w, "200 OK", "[]");
                if (std.mem.eql(u8, path, "/token-not-revoked")) return reply(w, "200 OK", "{}");
                return replyAuthenticatedSession(w, "/_matrix/client/v3/logout", state);
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/account/whoami")) {
                const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/account/whoami").?;
                if (std.mem.eql(u8, path, "/whoami-wrong-user")) {
                    return reply(w, "200 OK", "{\"user_id\":\"@bob:matrix.test\",\"device_id\":\"D\",\"is_guest\":false}");
                }
                if (std.mem.eql(u8, path, "/whoami-wrong-device")) {
                    return reply(w, "200 OK", "{\"user_id\":\"@alice:matrix.test\",\"device_id\":\"OTHER\",\"is_guest\":false}");
                }
                if (std.mem.eql(u8, path, "/whoami-guest")) {
                    return reply(w, "200 OK", "{\"user_id\":\"@alice:matrix.test\",\"device_id\":\"D\",\"is_guest\":true}");
                }
                if (std.mem.eql(u8, path, "/token-not-revoked")) {
                    return reply(w, "200 OK", whoami_success_body);
                }
                if (std.mem.eql(u8, path, "/wrong-revoked-errcode") and !mock_session_active.load(.acquire)) {
                    return reply(w, "401 Unauthorized", missing_token_body);
                }
                return replyAuthenticatedSession(w, "/_matrix/client/v3/account/whoami", state);
            }
            return replyRooms(w, target[std.mem.find(u8, target, "/_matrix").?..], state);
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    const cases = [_]struct { path: []const u8, err: anyerror }{
        .{ .path = "/no-refresh-token", .err = error.MissingRefreshToken },
        .{ .path = "/refresh-rejected", .err = error.RefreshRejected },
        .{ .path = "/refresh-malformed", .err = error.InvalidRefreshResponse },
        .{ .path = "/refresh-not-rotated", .err = error.AccessTokenNotRotated },
        .{ .path = "/whoami-wrong-user", .err = error.UnexpectedUserId },
        .{ .path = "/whoami-wrong-device", .err = error.UnexpectedDeviceId },
        .{ .path = "/whoami-guest", .err = error.UnexpectedGuestSession },
        .{ .path = "/logout-rejected", .err = error.LogoutRejected },
        .{ .path = "/logout-malformed", .err = error.InvalidLogoutResponse },
        .{ .path = "/token-not-revoked", .err = error.RevokedTokenAccepted },
        .{ .path = "/wrong-revoked-errcode", .err = error.UnexpectedRevokedTokenError },
    };
    for (cases) |case| {
        try std.testing.expectError(case.err, probeHomeserver(allocator, io, try server.url(&url_buf, case.path), test_password, .{}));
    }
}

test "synapse probe cleans up after every allocation failure" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, healthyHomeserver);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "");

    // Zig 0.17.0's checkAllAllocationFailures trips NondeterministicMemoryUsage on
    // ArenaAllocator-heavy JSON parsing under DebugAllocator; sweep every index directly.
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        if (probeHomeserver(failing.allocator(), io, url, test_password, .{})) |_| {
            try std.testing.expect(!failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
            try std.testing.expect(fail_index > 0);
            break;
        } else |err| {
            try std.testing.expectEqual(error.OutOfMemory, err);
            try std.testing.expect(failing.has_induced_failure);
            try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            try std.testing.expectEqual(failing.allocations, failing.deallocations);
        }
    }
}

test "synapse probe requires 403 M_FORBIDDEN from disabled registration" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(handler_io: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
            const path = std.mem.cutSuffix(u8, target, register_path) orelse
                return healthyHomeserver(handler_io, target[std.mem.find(u8, target, "/_matrix").?..], w, state);
            if (std.mem.eql(u8, path, "/open")) return reply(w, "401 Unauthorized", "{\"flows\":[{\"stages\":[\"m.login.dummy\"]}]}");
            if (std.mem.eql(u8, path, "/created")) return reply(w, "200 OK", login_success_body);
            if (std.mem.eql(u8, path, "/wrong-errcode")) return reply(w, "403 Forbidden", unknown_token_body);
            if (std.mem.eql(u8, path, "/unrecognized")) return reply(w, "404 Not Found", unrecognized_body);
            if (std.mem.eql(u8, path, "/plain")) return reply(w, "403 Forbidden", "no");
            if (std.mem.eql(u8, path, "/stall")) {
                state.stall();
                return false;
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    for ([_]struct { path: []const u8, err: anyerror }{
        .{ .path = "/open", .err = error.RegistrationNotRejected },
        .{ .path = "/created", .err = error.RegistrationNotRejected },
        .{ .path = "/wrong-errcode", .err = error.UnexpectedRegisterError },
        .{ .path = "/unrecognized", .err = error.UnexpectedRegisterError },
        .{ .path = "/plain", .err = error.RegisterFailed },
    }) |case| {
        try std.testing.expectError(case.err, probeHomeserver(allocator, io, try server.url(&url_buf, case.path), test_password, .{}));
    }
    // Registration is the last step, and the deadline covers the whole probe.
    try std.testing.expectError(error.Timeout, probeHomeserver(allocator, io, try server.url(&url_buf, "/stall"), test_password, .{
        .timeout = .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } },
    }));
    try server.releaseStall();
}
