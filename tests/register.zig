const std = @import("std");
const matrix = @import("matrix");
const auth = matrix.auth;
const TestServer = @import("support/TestServer.zig");

const reply = TestServer.replyJson;
const uia_challenge = @embedFile("fixtures/uia_challenge.json");
const login_fixture = @embedFile("fixtures/login_response.json");
const loopback: auth.RegisterOptions = .{ .scheme_policy = .allow_loopback_http };

const credentials = "{\"username\":\"alice\",\"password\":\"synthetic-password\"";
const first_challenge = "{\"flows\":[{\"stages\":[\"m.login.registration_token\",\"m.login.terms\",\"m.login.dummy\"]}],\"session\":\"synthetic-uia-session\"}";
const terms_challenge =
    "{\"flows\":[{\"stages\":[\"m.login.registration_token\",\"m.login.terms\",\"m.login.dummy\"]}]," ++
    "\"completed\":[\"m.login.registration_token\",\"m.login.terms\"],\"session\":\"synthetic-uia-session\"}";
const stage_end = ",\"session\":\"synthetic-uia-session\"}}";
const token_step = credentials ++ ",\"auth\":{\"type\":\"m.login.registration_token\",\"token\":\"synthetic-registration-token\"" ++ stage_end;
const terms_step = credentials ++ ",\"auth\":{\"type\":\"m.login.terms\"" ++ stage_end;
const dummy_step = credentials ++ ",\"auth\":{\"type\":\"m.login.dummy\"" ++ stage_end;

var available_attempts: std.atomic.Value(usize) = .init(0);

fn availabilityHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
    const marker = "/_matrix/client/v3/register/available?username=";
    const start = std.mem.find(u8, target, marker) orelse return error.UnexpectedTarget;
    const prefix = target[0..start];
    const username = target[start + marker.len ..];
    if (std.mem.eql(u8, prefix, "/flaky")) {
        if (available_attempts.fetchAdd(1, .acq_rel) == 0)
            return reply(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
        return reply(w, "200 OK", "{\"available\":true}");
    }
    if (std.mem.eql(u8, prefix, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /_matrix/client/v3/register/available\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, prefix, "/unrecognized")) return reply(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"x\"}");
    if (std.mem.eql(u8, username, "free%20name")) return reply(w, "200 OK", "{\"available\":true}");
    if (std.mem.eql(u8, username, "hidden")) return reply(w, "200 OK", "{\"available\":false}");
    if (std.mem.eql(u8, username, "taken")) return reply(w, "400 Bad Request", "{\"errcode\":\"M_USER_IN_USE\",\"error\":\"Taken\"}");
    if (std.mem.eql(u8, username, "Bad")) return reply(w, "400 Bad Request", "{\"errcode\":\"M_INVALID_USERNAME\",\"error\":\"Invalid\"}");
    return error.UnexpectedTarget;
}

fn registerHandler(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
    const body = state.lastBody();
    if (std.mem.eql(u8, target, "/_matrix/client/v3/register?kind=guest")) return reply(w, "200 OK", login_fixture);
    const path = std.mem.cutSuffix(u8, target, "/_matrix/client/v3/register") orelse return error.UnexpectedTarget;
    if (std.mem.eql(u8, path, "/disabled")) return reply(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Registration has been disabled\"}");
    if (std.mem.eql(u8, path, "/unrecognized")) return reply(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"x\"}");
    if (std.mem.eql(u8, path, "/limited")) return reply(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.eql(u8, path, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /_matrix/client/v3/register\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, path, "/inhibit")) return reply(w, "200 OK", "{\"user_id\":\"@alice:example.org\"}");
    if (path.len != 0 and !std.mem.eql(u8, path, "/Synapse/Local")) return error.UnexpectedTarget;
    if (std.mem.eql(u8, body, credentials ++ "}")) return reply(w, "401 Unauthorized", first_challenge);
    if (std.mem.eql(u8, body, token_step)) return reply(w, "401 Unauthorized", uia_challenge);
    if (std.mem.eql(u8, body, terms_step)) return reply(w, "401 Unauthorized", terms_challenge);
    if (std.mem.eql(u8, body, dummy_step)) return reply(w, "200 OK", login_fixture);
    return reply(w, "400 Bad Request", "{\"errcode\":\"M_BAD_JSON\",\"error\":\"Unexpected body\"}");
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,
    url_buf: [128]u8,

    fn start(self: *Fixture, handler: anytype) !void {
        try self.server.start(std.testing.io, handler);
        self.client = .init(std.testing.allocator, std.testing.io);
    }

    fn deinit(self: *Fixture) void {
        self.client.deinit();
        self.server.deinit();
    }

    fn url(self: *Fixture, path: []const u8) ![]const u8 {
        return self.server.url(&self.url_buf, path);
    }
};

test "checkUsernameAvailable reports availability and Matrix errors over loopback" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(availabilityHandler);
    defer f.deinit();
    const options: auth.AvailabilityOptions = .{ .scheme_policy = .allow_loopback_http };

    {
        var outcome = try auth.checkUsernameAvailable(&f.client, allocator, try f.url(""), "taken", .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .insecure_base_url);
        try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
    }
    for ([_]struct { username: []const u8, available: bool }{
        .{ .username = "free name", .available = true },
        .{ .username = "hidden", .available = false },
    }) |case| {
        var outcome = try auth.checkUsernameAvailable(&f.client, allocator, try f.url(""), case.username, options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.available, outcome.available);
        try std.testing.expect(f.server.lastHeader("authorization") == null);
    }
    for ([_]struct { path: []const u8, username: []const u8, errcode: []const u8 }{
        .{ .path = "", .username = "taken", .errcode = "M_USER_IN_USE" },
        .{ .path = "", .username = "Bad", .errcode = "M_INVALID_USERNAME" },
        .{ .path = "/unrecognized", .username = "alice", .errcode = "M_UNRECOGNIZED" },
    }) |case| {
        var outcome = try auth.checkUsernameAvailable(&f.client, allocator, try f.url(case.path), case.username, options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings(case.errcode, outcome.failed.matrix_error.value.errcode);
        try std.testing.expectEqual(std.mem.eql(u8, case.path, "/unrecognized"), outcome.legacyAuthUnsupported());
    }
    {
        f.server.requests.store(0, .release);
        var outcome = try auth.checkUsernameAvailable(&f.client, allocator, try f.url("/redirect"), "alice", options);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(302, outcome.failed.http_status.status);
        try std.testing.expectEqual(1, f.server.requests.load(.acquire));
    }
    // No retry unless asked for.
    for ([_]struct { retry: matrix.RetryPolicy, requests: usize }{
        .{ .retry = .none, .requests = 1 },
        .{ .retry = .{ .max_retries = 1, .initial_delay_ms = 1, .max_delay_ms = 5 }, .requests = 2 },
    }) |case| {
        available_attempts.store(0, .release);
        f.server.requests.store(0, .release);
        var outcome = try auth.checkUsernameAvailable(&f.client, allocator, try f.url("/flaky"), "alice", .{
            .scheme_policy = .allow_loopback_http,
            .retry = case.retry,
        });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case.requests, f.server.requests.load(.acquire));
        try std.testing.expectEqual(case.requests == 2, outcome == .available);
    }
}

test "register completes a multi-stage UIA flow over one connection" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(registerHandler);
    defer f.deinit();

    {
        var outcome = try auth.register(&f.client, allocator, try f.url(""), .{}, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .insecure_base_url);
        try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
    }

    var request: auth.RegisterRequest = .{ .username = "alice", .password = "synthetic-password" };
    var session_buf: [64]u8 = undefined;
    var stages: usize = 0;
    while (true) : (stages += 1) {
        var outcome = try auth.register(&f.client, allocator, try f.url("/Synapse/Local/"), request, loopback);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/v3/register", f.server.lastTarget());
        try std.testing.expectEqualStrings("application/json", f.server.lastHeader("content-type").?);
        try std.testing.expect(f.server.lastHeader("authorization") == null);
        switch (outcome) {
            .uia_required => |challenge| {
                // The request borrows the session past this challenge's lifetime.
                const session = try std.fmt.bufPrint(&session_buf, "{s}", .{challenge.session.?});
                const next = challenge.nextStageForFlow(0).?;
                request.auth = if (std.mem.eql(u8, next, "m.login.registration_token"))
                    .{ .registration_token = .{ .token = "synthetic-registration-token", .session = session } }
                else if (std.mem.eql(u8, next, "m.login.terms"))
                    .{ .terms = .{ .session = session } }
                else
                    .{ .dummy = .{ .session = session } };
            },
            .authenticated => |login_session| {
                try std.testing.expectEqualStrings("@alice:example.org", login_session.user_id);
                try std.testing.expectEqualStrings("synthetic_tok_access", login_session.access_token);
                break;
            },
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(stages < 3);
    }
    try std.testing.expectEqual(4, f.server.requests.load(.acquire));
    try std.testing.expectEqual(1, f.server.accepted.load(.acquire));
}

test "register handles inhibit_login and guests, and never retries or redirects" {
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(registerHandler);
    defer f.deinit();

    {
        var outcome = try auth.register(&f.client, allocator, try f.url("/inhibit"), .{ .inhibit_login = true }, loopback);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("@alice:example.org", outcome.registered.user_id);
        try std.testing.expectEqualStrings("{\"inhibit_login\":true}", f.server.lastBody());
    }
    {
        var outcome = try auth.register(&f.client, allocator, try f.url(""), .{ .kind = .guest, .refresh_token = true }, loopback);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .authenticated);
        try std.testing.expectEqualStrings("/_matrix/client/v3/register?kind=guest", f.server.lastTarget());
        try std.testing.expectEqualStrings("{\"refresh_token\":true}", f.server.lastBody());
    }
    for ([_]struct { path: []const u8, errcode: []const u8 }{
        .{ .path = "/disabled", .errcode = "M_FORBIDDEN" },
        .{ .path = "/limited", .errcode = "M_LIMIT_EXCEEDED" },
        .{ .path = "/unrecognized", .errcode = "M_UNRECOGNIZED" },
    }) |case| {
        f.server.requests.store(0, .release);
        var outcome = try auth.register(&f.client, allocator, try f.url(case.path), .{}, loopback);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings(case.errcode, outcome.failed.matrix_error.value.errcode);
        try std.testing.expectEqual(std.mem.eql(u8, case.path, "/unrecognized"), outcome.legacyAuthUnsupported());
        try std.testing.expectEqual(1, f.server.requests.load(.acquire));
    }
    {
        f.server.requests.store(0, .release);
        var outcome = try auth.register(&f.client, allocator, try f.url("/redirect"), .{}, loopback);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(307, outcome.failed.http_status.status);
        try std.testing.expectEqual(1, f.server.requests.load(.acquire));
    }
}

test "register and checkUsernameAvailable enforce timeouts and propagate cancellation" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var f: Fixture = undefined;
    try f.start(struct {
        fn handle(_: std.Io, _: []const u8, _: *std.Io.Writer, state: *TestServer) !bool {
            state.stall();
            return false;
        }
    }.handle);
    defer f.deinit();
    const url = try f.url("");
    const short: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } };

    {
        var outcome = try auth.register(&f.client, allocator, url, .{}, .{ .scheme_policy = .allow_loopback_http, .timeout = short });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }
    try f.server.releaseStall();
    {
        var outcome = try auth.checkUsernameAvailable(&f.client, allocator, url, "alice", .{ .scheme_policy = .allow_loopback_http, .timeout = short });
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(matrix.errors.TransportFailure.timeout, outcome.failed.transport);
    }
    try f.server.releaseStall();

    const Register = struct {
        fn run(c: *matrix.HttpClient, a: std.mem.Allocator, base: []const u8) auth.RegisterError!auth.RegisterOutcome {
            return auth.register(c, a, base, .{}, .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
        }
    };
    var future = try io.concurrent(Register.run, .{ &f.client, allocator, url });
    try f.server.expectCanceledAfterStall(&future, allocator);
    try f.server.releaseStall();

    const Available = struct {
        fn run(c: *matrix.HttpClient, a: std.mem.Allocator, base: []const u8) auth.AvailabilityError!void {
            var outcome = try auth.checkUsernameAvailable(c, a, base, "alice", .{ .scheme_policy = .allow_loopback_http, .timeout = .none });
            outcome.deinit(a);
        }
    };
    var available = try io.concurrent(Available.run, .{ &f.client, allocator, url });
    const entered = f.server.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
    // Join before the client and URL are released.
    try std.testing.expectError(error.Canceled, available.cancel(io));
    try entered;
}

test "register and checkUsernameAvailable clean up after every allocation failure over loopback" {
    const allocator = std.testing.allocator;
    var register_server: Fixture = undefined;
    try register_server.start(registerHandler);
    defer register_server.deinit();
    var available_server: Fixture = undefined;
    try available_server.start(availabilityHandler);
    defer available_server.deinit();

    const Call = struct {
        fn uia(a: std.mem.Allocator, f: *Fixture) !void {
            var outcome = try auth.register(&f.client, a, try f.url(""), .{ .username = "alice", .password = "synthetic-password" }, loopback);
            defer outcome.deinit(a);
            try std.testing.expect(outcome == .uia_required);
        }
        fn registered(a: std.mem.Allocator, f: *Fixture) !void {
            var outcome = try auth.register(&f.client, a, try f.url("/inhibit"), .{ .inhibit_login = true }, loopback);
            defer outcome.deinit(a);
            try std.testing.expect(outcome == .registered);
        }
        fn guest(a: std.mem.Allocator, f: *Fixture) !void {
            var outcome = try auth.register(&f.client, a, try f.url(""), .{ .kind = .guest }, loopback);
            defer outcome.deinit(a);
            try std.testing.expect(outcome == .authenticated);
        }
        fn available(a: std.mem.Allocator, f: *Fixture) !void {
            var outcome = try auth.checkUsernameAvailable(&f.client, a, try f.url(""), "hidden", .{ .scheme_policy = .allow_loopback_http });
            defer outcome.deinit(a);
            try std.testing.expect(outcome == .available);
        }
    };
    for ([_]struct { run: *const fn (std.mem.Allocator, *Fixture) anyerror!void, fixture: *Fixture }{
        .{ .run = Call.uia, .fixture = &register_server },
        .{ .run = Call.registered, .fixture = &register_server },
        .{ .run = Call.guest, .fixture = &register_server },
        .{ .run = Call.available, .fixture = &available_server },
    }) |case| {
        // Not checkAllAllocationFailures: see "login flow parsing and requests clean up after every allocation failure".
        var fail_index: usize = 0;
        while (true) : (fail_index += 1) {
            var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
            if (case.run(failing.allocator(), case.fixture)) |_| {
                try std.testing.expect(!failing.has_induced_failure);
                try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
                try std.testing.expect(fail_index > 0);
                break;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
            }
        }
    }
}
