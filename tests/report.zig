const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const report = matrix.report;
const reply = TestServer.replyJson;
const gpa = std.testing.allocator;

const token = "synthetic-token";
const api = "/_matrix/client/v3/";
const room_id = "!r/a:example.org";
const room_path = api ++ "rooms/%21r%2Fa%3Aexample.org/report";

/// The first path segment selects a failure.
fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    if (!std.mem.eql(u8, state.lastHeader("content-type") orelse "", "application/json")) return error.UnexpectedContentType;
    const prefix = target[0 .. std.mem.find(u8, target, "/_matrix/") orelse return error.UnexpectedTarget];
    if (std.mem.eql(u8, prefix, "/forbidden")) return reply(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/missing")) return reply(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/limited")) return reply(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.eql(u8, prefix, "/gateway")) return reply(w, "502 Bad Gateway", "oops");
    if (std.mem.eql(u8, prefix, "/array")) return reply(w, "200 OK", "[]");
    if (std.mem.eql(u8, prefix, "/truncated")) return reply(w, "200 OK", "{");
    if (std.mem.eql(u8, prefix, "/drop")) return false;
    if (std.mem.eql(u8, prefix, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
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

    /// Sends `request` to the endpoint for its type.
    fn send(self: *Fixture, allocator: std.mem.Allocator, request: anytype, options: report.Options) report.Error!report.Outcome {
        const function = switch (@TypeOf(request)) {
            report.EventReport => report.reportEvent,
            report.RoomReport => report.reportRoom,
            report.UserReport => report.reportUser,
            else => comptime unreachable,
        };
        return function(&self.client, allocator, &self.session, request, options);
    }

    fn expectSent(self: *Fixture, request: anytype, target: []const u8, body: []const u8) !void {
        var outcome = try self.send(gpa, request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome == .done);
        try std.testing.expectEqualStrings("POST", self.server.lastMethod());
        try std.testing.expectEqualStrings(target, self.server.lastTarget());
        try std.testing.expectEqualStrings(body, self.server.lastBody());
    }

    fn expectRefused(self: *Fixture, request: anytype) !void {
        var outcome = try self.send(gpa, request, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
};

const requests = .{
    report.EventReport{ .room_id = room_id, .event_id = "$e", .score = -50, .reason = "r" },
    report.RoomReport{ .room_id = room_id, .reason = "r" },
    report.UserReport{ .user_id = "@b:x", .reason = "r" },
};

test "an event report omits what the caller leaves out" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const target = room_path ++ "/%24e%2F1%3Ax";
    var request: report.EventReport = .{ .room_id = room_id, .event_id = "$e/1:x" };
    try f.expectSent(request, target, "{}");
    request.reason = "a \"b\"\n";
    try f.expectSent(request, target, "{\"reason\":\"a \\\"b\\\"\\n\"}");
    request.reason = null;
    request.score = -100;
    try f.expectSent(request, target, "{\"score\":-100}");
    request.score = 0;
    try f.expectSent(request, target, "{\"score\":0}");
}

test "room and user reports always send a reason, which can be blank" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.expectSent(report.RoomReport{ .room_id = room_id }, room_path, "{\"reason\":\"\"}");
    try f.expectSent(report.RoomReport{ .room_id = room_id, .reason = "caf\u{e9}" }, room_path, "{\"reason\":\"caf\u{e9}\"}");
    const user_path = api ++ "users/%40Bob%2Fa%3Aexample.org/report";
    try f.expectSent(report.UserReport{ .user_id = "@Bob/a:example.org" }, user_path, "{\"reason\":\"\"}");
    try f.expectSent(report.UserReport{ .user_id = "@Bob/a:example.org", .reason = "spam" }, user_path, "{\"reason\":\"spam\"}");
}

test "invalid reports are refused before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", ".", "..", "!", "#a:x", "!a\x00", "!\xff" }) |bad| {
        try f.expectRefused(report.EventReport{ .room_id = bad, .event_id = "$e" });
        try f.expectRefused(report.RoomReport{ .room_id = bad });
    }
    for ([_][]const u8{ "", ".", "..", "$", "e", "$a\x00", "$\xff" }) |bad|
        try f.expectRefused(report.EventReport{ .room_id = room_id, .event_id = bad });
    for ([_][]const u8{ "", ".", "..", "b", "@b", "!r:x" }) |bad| try f.expectRefused(report.UserReport{ .user_id = bad });
    for ([_]i32{ -101, 1, std.math.minInt(i32), std.math.maxInt(i32) }) |bad|
        try f.expectRefused(report.EventReport{ .room_id = room_id, .event_id = "$e", .score = bad });
    inline for (requests) |valid| {
        var request = valid;
        request.reason = "\xff";
        try f.expectRefused(request);
    }
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "reports classify failures after one attempt" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { path: []const u8, max_body_bytes: usize = report.default_max_body_bytes, expected: std.meta.Tag(report.Failure), errcode: []const u8 = "", status: u16 = 0 };
    var count: usize = 0;
    for ([_]Case{
        .{ .path = "/forbidden", .expected = .matrix_error, .errcode = "M_FORBIDDEN", .status = 403 },
        .{ .path = "/missing", .expected = .matrix_error, .errcode = "M_NOT_FOUND", .status = 404 },
        .{ .path = "/limited", .expected = .matrix_error, .errcode = "M_LIMIT_EXCEEDED", .status = 429 },
        .{ .path = "/gateway", .expected = .http_status, .status = 502 },
        .{ .path = "/redirect", .expected = .http_status, .status = 307 },
        .{ .path = "/array", .expected = .invalid_response },
        .{ .path = "/truncated", .expected = .invalid_response },
        .{ .path = "/drop", .expected = .transport },
        .{ .path = "", .max_body_bytes = 1, .expected = .response_too_large },
    }) |case| {
        try f.usePath(case.path);
        inline for (requests) |request| {
            var outcome = try f.send(gpa, request, .{ .max_body_bytes = case.max_body_bytes });
            defer outcome.deinit(gpa);
            try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
            switch (outcome.failed) {
                .matrix_error => |err| {
                    try std.testing.expectEqualStrings(case.errcode, err.value.errcode);
                    try std.testing.expectEqual(case.status, err.value.status);
                },
                .http_status => |status| try std.testing.expectEqual(case.status, status.status),
                else => {},
            }
            count += 1;
            try std.testing.expectEqual(count, f.server.requests.load(.acquire));
        }
    }
}

test "reports clean up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/limited", "/array" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(allocator: std.mem.Allocator, fixture: *Fixture) !void {
                inline for (requests) |request| {
                    var outcome = try fixture.send(allocator, request, .{});
                    outcome.deinit(allocator);
                }
            }
        }.run, .{&f});
    }
}
