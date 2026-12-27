const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const presence = matrix.presence;
const reply = TestServer.replyJson;
const gpa = std.testing.allocator;

const token = "synthetic-token";
const own_path = "/_matrix/client/v3/presence/%40alice%3Ax/status";

var flaky_attempts: std.atomic.Value(usize) = .init(0);

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    const prefix = target[0 .. std.mem.find(u8, target, "/_matrix/") orelse return error.UnexpectedTarget];
    if (std.mem.eql(u8, prefix, "/revoked")) return reply(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/forbidden")) return reply(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/missing")) return reply(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/limited") or (std.mem.eql(u8, prefix, "/flaky") and flaky_attempts.fetchAdd(1, .acq_rel) == 0))
        return reply(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.eql(u8, prefix, "/gateway")) return reply(w, "502 Bad Gateway", "oops");
    if (std.mem.eql(u8, prefix, "/malformed")) return reply(w, "200 OK", "[]");
    if (std.mem.eql(u8, prefix, "/truncated")) return reply(w, "200 OK", "{\"presence\":");
    if (std.mem.eql(u8, prefix, "/stateless")) return reply(w, "200 OK", "{}");
    if (std.mem.eql(u8, prefix, "/unknown")) return reply(w, "200 OK", "{\"presence\":\"busy\"}");
    if (std.mem.eql(u8, prefix, "/numeric")) return reply(w, "200 OK", "{\"presence\":\"0\"}");
    if (std.mem.eql(u8, prefix, "/bytes")) return reply(w, "200 OK", "{\"presence\":[111,110,108,105,110,101]}");
    if (std.mem.eql(u8, prefix, "/bare")) return reply(w, "200 OK", "{\"presence\":\"offline\",\"status_msg\":null}");
    if (std.mem.eql(u8, prefix, "/odd")) return reply(w, "200 OK", "{\"presence\":\"online\",\"last_active_ago\":-1,\"status_msg\":[49],\"currently_active\":\"true\"}");
    if (std.mem.eql(u8, prefix, "/fraction")) return reply(w, "200 OK", "{\"presence\":\"online\",\"last_active_ago\":1.5,\"currently_active\":1}");
    if (std.mem.eql(u8, prefix, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, state.lastMethod(), "GET"))
        return reply(w, "200 OK", "{\"presence\":\"unavailable\",\"last_active_ago\":420845,\"status_msg\":\"B\\u00e8a's away\",\"currently_active\":false,\"org.example\":1}");
    return reply(w, "200 OK", "{}");
}

const Fixture = struct {
    server: TestServer,
    client: matrix.HttpClient,
    session: matrix.auth.Session,

    fn init(self: *Fixture) !void {
        try self.server.start(std.testing.io, handle);
        errdefer self.server.deinit();
        self.client = .init(gpa, std.testing.io);
        errdefer self.client.deinit();
        self.session = try self.newSession("");
    }

    fn deinit(self: *Fixture) void {
        self.session.deinit(gpa);
        self.client.deinit();
        self.server.deinit();
    }

    fn newSession(self: *Fixture, prefix: []const u8) !matrix.auth.Session {
        var buf: [128]u8 = undefined;
        return .init(gpa, .{
            .base_url = try self.server.url(&buf, prefix),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:x",
            .access_token = token,
        });
    }

    fn usePath(self: *Fixture, prefix: []const u8) !void {
        const session = try self.newSession(prefix);
        self.session.deinit(gpa);
        self.session = session;
    }

    fn expectRequest(self: *Fixture, method: []const u8, target: []const u8, body: []const u8) !void {
        try std.testing.expectEqualStrings(method, self.server.lastMethod());
        try std.testing.expectEqualStrings(target, self.server.lastTarget());
        try std.testing.expectEqualStrings(body, self.server.lastBody());
    }
};

fn expectFailure(expected: std.meta.Tag(presence.Failure), outcome: anytype) !void {
    var owned = outcome;
    defer owned.deinit(gpa);
    try std.testing.expectEqual(expected, std.meta.activeTag(owned.failed));
}

test "presence get reads complete and partial states of any user" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var got = try presence.get(&f.client, gpa, &f.session, "@B/è ?:x", .{});
    defer got.deinit(gpa);
    try f.expectRequest("GET", "/_matrix/client/v3/presence/%40B%2F%C3%A8%20%3F%3Ax/status", "");
    try std.testing.expectEqual(.unavailable, got.status.presence);
    try std.testing.expectEqual(420845, got.status.last_active_ago.?);
    try std.testing.expectEqualStrings("Bèa's away", got.status.status_msg.?);
    try std.testing.expectEqual(false, got.status.currently_active.?);

    for ([_][]const u8{ "/bare", "/odd", "/fraction" }, [_]presence.Presence{ .offline, .online, .online }) |path, state| {
        try f.usePath(path);
        var partial = try presence.get(&f.client, gpa, &f.session, "@bob:x", .{});
        defer partial.deinit(gpa);
        try std.testing.expectEqual(state, partial.status.presence);
        try std.testing.expect(partial.status.last_active_ago == null and partial.status.status_msg == null and partial.status.currently_active == null);
    }
}

test "presence set sends each state and omits a missing message" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { request: presence.SetRequest, json: []const u8 };
    for ([_]Case{
        .{ .request = .{ .presence = .online }, .json = "{\"presence\":\"online\"}" },
        .{ .request = .{ .presence = .offline, .status_msg = "" }, .json = "{\"presence\":\"offline\",\"status_msg\":\"\"}" },
        .{ .request = .{ .presence = .unavailable, .status_msg = "\"Lunch\" è" }, .json = "{\"presence\":\"unavailable\",\"status_msg\":\"\\\"Lunch\\\" è\"}" },
    }) |case| {
        var done = try presence.set(&f.client, gpa, &f.session, case.request, .{});
        defer done.deinit(gpa);
        try std.testing.expect(done == .done);
        try f.expectRequest("PUT", own_path, case.json);
    }
}

test "presence refuses invalid input before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "bob:x", "@bob", "@a\x00b:x", "@\xff:x" }) |bad|
        try expectFailure(.invalid_request, try presence.get(&f.client, gpa, &f.session, bad, .{}));
    try expectFailure(.invalid_request, try presence.set(&f.client, gpa, &f.session, .{ .presence = .online, .status_msg = "\xff" }, .{}));
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "presence classifies failures after one attempt" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { path: []const u8, max_body_bytes: usize = presence.default_max_body_bytes, expected: std.meta.Tag(presence.Failure), errcode: []const u8 = "", status: u16 = 0 };
    var count: usize = 0;
    for ([_]Case{
        .{ .path = "/revoked", .expected = .matrix_error, .errcode = "M_UNKNOWN_TOKEN", .status = 401 },
        .{ .path = "/forbidden", .expected = .matrix_error, .errcode = "M_FORBIDDEN", .status = 403 },
        .{ .path = "/missing", .expected = .matrix_error, .errcode = "M_NOT_FOUND", .status = 404 },
        .{ .path = "/limited", .expected = .matrix_error, .errcode = "M_LIMIT_EXCEEDED", .status = 429 },
        .{ .path = "/gateway", .expected = .http_status, .status = 502 },
        .{ .path = "/redirect", .expected = .http_status, .status = 307 },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "/truncated", .expected = .invalid_response },
        .{ .path = "", .max_body_bytes = 1, .expected = .response_too_large },
    }) |case| {
        try f.usePath(case.path);
        var got = try presence.get(&f.client, gpa, &f.session, "@bob:x", .{ .max_body_bytes = case.max_body_bytes });
        defer got.deinit(gpa);
        var done = try presence.set(&f.client, gpa, &f.session, .{ .presence = .online }, .{ .max_body_bytes = case.max_body_bytes });
        defer done.deinit(gpa);
        for ([_]presence.Failure{ got.failed, done.failed }) |reason| {
            try std.testing.expectEqual(case.expected, std.meta.activeTag(reason));
            switch (reason) {
                .matrix_error => |err| {
                    try std.testing.expectEqualStrings(case.errcode, err.value.errcode);
                    try std.testing.expectEqual(case.status, err.value.status);
                },
                .http_status => |status| try std.testing.expectEqual(case.status, status.status),
                else => {},
            }
        }
        count += 2;
        try std.testing.expectEqual(count, f.server.requests.load(.acquire));
    }
    for ([_][]const u8{ "/stateless", "/unknown", "/numeric", "/bytes" }) |path| {
        try f.usePath(path);
        try expectFailure(.invalid_response, try presence.get(&f.client, gpa, &f.session, "@bob:x", .{}));
    }
}

test "presence get retries only when asked to" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.usePath("/flaky");
    flaky_attempts.store(0, .release);
    try expectFailure(.matrix_error, try presence.get(&f.client, gpa, &f.session, "@bob:x", .{}));
    flaky_attempts.store(0, .release);
    var got = try presence.get(&f.client, gpa, &f.session, "@bob:x", .{ .retry = .{ .max_retries = 1, .initial_delay_ms = 1, .max_delay_ms = 5 } });
    defer got.deinit(gpa);
    try std.testing.expect(got == .status);
    try std.testing.expectEqual(3, f.server.requests.load(.acquire));
}

test "presence cleans up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/revoked", "/unknown" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(a: std.mem.Allocator, x: *Fixture) !void {
                var got = try presence.get(&x.client, a, &x.session, "@bob:x", .{});
                got.deinit(a);
                var done = try presence.set(&x.client, a, &x.session, .{ .presence = .online, .status_msg = "Here" }, .{});
                done.deinit(a);
            }
        }.run, .{&f});
    }
}
