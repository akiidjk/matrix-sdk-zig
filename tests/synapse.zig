const std = @import("std");
const matrix = @import("matrix");

const ProbeOptions = struct {
    max_body_bytes: usize = matrix.discovery.default_max_versions_bytes,
    timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } },
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const base_url = try selectBaseUrl(args);
    try probeHomeserver(init.gpa, init.io, base_url, .{});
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
    PasswordLoginUnsupported,
    LoginFlowsFailed,
} || matrix.HttpClient.Error || matrix.JsonError || matrix.MatrixError.ParseError;

fn probeHomeserver(
    allocator: std.mem.Allocator,
    io: std.Io,
    raw_base_url: []const u8,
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
            .invalid_versions => error.InvalidVersions,
            .transport => |transport_err| switch (transport_err) {
                .timeout => error.Timeout,
                else => error.HomeserverValidationFailed,
            },
        },
    };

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
            .invalid_login_flows => error.InvalidLoginFlows,
            .transport => |transport_err| switch (transport_err) {
                .timeout => error.Timeout,
                else => error.LoginFlowsFailed,
            },
            .invalid_base_url, .insecure_base_url => error.InvalidHomeserverUrl,
        },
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

fn healthyHomeserver(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
    const path = std.mem.cutPrefix(u8, target, "/Synapse/Local") orelse target;
    if (std.mem.eql(u8, path, "/_matrix/client/versions")) return reply(w, "200 OK", @embedFile("fixtures/versions.json"));
    if (std.mem.eql(u8, path, "/_matrix/client/v3/login")) return reply(w, "200 OK", login_flows_body);
    if (std.mem.eql(u8, path, "/_matrix/client/v3/account/whoami")) return reply(w, "401 Unauthorized", missing_token_body);
    return error.UnexpectedTarget;
}

test "synapse probe validates /versions, password login flow and 401 M_MISSING_TOKEN on one reusable HttpClient" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, healthyHomeserver);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    {
        const url = try server.url(&url_buf, "");
        try probeHomeserver(allocator, io, url, .{});
        try std.testing.expectEqual(@as(usize, 3), server.requests.load(.acquire));
        try std.testing.expectEqual(@as(usize, 1), server.accepted.load(.acquire));
        try std.testing.expectEqualStrings("/_matrix/client/v3/account/whoami", server.lastTarget());
    }
    {
        const url = try server.url(&url_buf, "/");
        try probeHomeserver(allocator, io, url, .{});
        try std.testing.expectEqualStrings("/_matrix/client/v3/account/whoami", server.lastTarget());
    }
    {
        const url = try server.url(&url_buf, "/Synapse/Local/");
        try probeHomeserver(allocator, io, url, .{});
        try std.testing.expectEqualStrings("/Synapse/Local/_matrix/client/v3/account/whoami", server.lastTarget());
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
        try std.testing.expectError(error.LoopbackHttpRequired, probeHomeserver(allocator, io, url, .{}));
    }

    for ([_][]const u8{
        "",
        "127.0.0.1:8008",
        "http://user@127.0.0.1:8008",
        try server.url(&buf, "?query=invalid"),
        "http://127.0.0.1:8008#frag",
        "http://127.0.0.1:0",
    }) |url| {
        try std.testing.expectError(error.InvalidHomeserverUrl, probeHomeserver(allocator, io, url, .{}));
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
    try std.testing.expectError(error.InvalidVersions, probeHomeserver(allocator, io, try server.url(&url_buf, "/empty"), .{}));
    try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));

    server.requests.store(0, .release);
    try std.testing.expectError(error.UnexpectedVersionsStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/down"), .{}));
    try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));

    server.requests.store(0, .release);
    try std.testing.expectError(
        error.ResponseTooLarge,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/large"), .{ .max_body_bytes = 12 }),
    );
    try std.testing.expectEqual(@as(usize, 1), server.requests.load(.acquire));
}

test "synapse probe verifies actual HTTP 401 and M_MISSING_TOKEN on whoami" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) {
                return reply(w, "200 OK", versions_body);
            }
            if (std.mem.endsWith(u8, target, "/_matrix/client/v3/login")) {
                return reply(w, "200 OK", "{\"flows\":[{\"type\":\"m.login.password\"}]}");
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
                return reply(w, "401 Unauthorized", "{\"errcode\":\"M_MISSING_TOKEN\",\"error\":\"Missing access token with extra padding\"}");
            }
            return error.UnexpectedTarget;
        }
    }.handle;

    var server: TestServer = undefined;
    try server.start(io, handler);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;

    try std.testing.expectError(error.UnexpectedHttpStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/ok-200"), .{}));
    try std.testing.expectError(error.UnexpectedHttpStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/forbidden-403"), .{}));
    try std.testing.expectError(error.UnexpectedHttpStatus, probeHomeserver(allocator, io, try server.url(&url_buf, "/redirect-302"), .{}));
    try std.testing.expectError(error.UnexpectedMatrixError, probeHomeserver(allocator, io, try server.url(&url_buf, "/wrong-code"), .{}));
    try std.testing.expectError(error.UnexpectedEndOfInput, probeHomeserver(allocator, io, try server.url(&url_buf, "/bad-json"), .{}));
    try std.testing.expectError(error.InvalidErrorResponse, probeHomeserver(allocator, io, try server.url(&url_buf, "/bad-shape"), .{}));
    try std.testing.expectError(
        error.ResponseTooLarge,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/oversized"), .{ .max_body_bytes = missing_token_body.len }),
    );
    try std.testing.expectEqualStrings("/oversized/_matrix/client/v3/account/whoami", server.lastTarget());
}

test "synapse probe requires a 200 login flow list with m.login.password before calling whoami" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const handler = struct {
        fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
            if (std.mem.endsWith(u8, target, "/_matrix/client/versions")) return reply(w, "200 OK", versions_body);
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
        .{ .path = "/oversized", .err = error.ResponseTooLarge, .options = .{ .max_body_bytes = versions_body.len } },
    };
    for (cases) |case| {
        server.requests.store(0, .release);
        try std.testing.expectError(case.err, probeHomeserver(allocator, io, try server.url(&url_buf, case.path), case.options));
        try std.testing.expectEqual(@as(usize, 2), server.requests.load(.acquire));
        try std.testing.expect(std.mem.endsWith(u8, server.lastTarget(), "/_matrix/client/v3/login"));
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
            if (std.mem.eql(u8, target, "/stall-login/_matrix/client/v3/login")) {
                state.stall();
                return false;
            }
            if (std.mem.eql(u8, target, "/stall-whoami/_matrix/client/v3/login")) {
                return reply(w, "200 OK", login_flows_body);
            }
            if (std.mem.eql(u8, target, "/stall-whoami/_matrix/client/v3/account/whoami")) {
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
    const short_timeout: ProbeOptions = .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(500), .clock = .awake } },
    };

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-versions"), short_timeout),
    );
    try server.releaseStall();

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-login"), short_timeout),
    );
    try server.releaseStall();

    try std.testing.expectError(
        error.Timeout,
        probeHomeserver(allocator, io, try server.url(&url_buf, "/stall-whoami"), short_timeout),
    );
    try server.releaseStall();
}

test "synapse probe cleans up after every allocation failure" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var server: TestServer = undefined;
    try server.start(io, healthyHomeserver);
    defer server.deinit();

    var url_buf: [128]u8 = undefined;
    const url = try server.url(&url_buf, "");

    try std.testing.checkAllAllocationFailures(allocator, struct {
        fn run(failing: std.mem.Allocator, test_io: std.Io, base_url: []const u8) !void {
            try probeHomeserver(failing, test_io, base_url, .{});
        }
    }.run, .{ io, url });
}
