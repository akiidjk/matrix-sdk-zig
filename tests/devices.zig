const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const devices = matrix.devices;
const reply = TestServer.replyJson;
const gpa = std.testing.allocator;

const token = "synthetic-token";
const devices_path = "/_matrix/client/v3/devices";
const remove_path = "/_matrix/client/v3/delete_devices";
const challenge = "\"flows\":[{\"stages\":[\"m.login.password\"]}],\"session\":\"synthetic-session\"}";
const list_body =
    \\{"devices":[
    \\  {"device_id":"PHONE","display_name":"B\u00e8a's phone","last_seen_ip":"192.0.2.1","last_seen_ts":1474491775024,"org.example":1},
    \\  {"device_id":"BARE"},
    \\  {"device_id":"ODD","display_name":null,"last_seen_ip":[49],"last_seen_ts":1.5}
    \\]}
;

var flaky_attempts: std.atomic.Value(usize) = .init(0);

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    const at = std.mem.find(u8, target, "/_matrix/") orelse return error.UnexpectedTarget;
    const prefix = target[0..at];
    const path = target[at..];
    if (std.mem.eql(u8, prefix, "/revoked")) return reply(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/forbidden")) return reply(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/missing")) return reply(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/old")) return reply(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}");
    if (std.mem.eql(u8, prefix, "/lost")) return reply(w, "404 Not Found", "oops");
    if (std.mem.eql(u8, prefix, "/limited") or (std.mem.eql(u8, prefix, "/flaky") and flaky_attempts.fetchAdd(1, .acq_rel) == 0))
        return reply(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.eql(u8, prefix, "/gateway")) return reply(w, "502 Bad Gateway", "oops");
    if (std.mem.eql(u8, prefix, "/unauthorized")) return reply(w, "401 Unauthorized", "oops");
    if (std.mem.eql(u8, prefix, "/malformed")) return reply(w, "200 OK", "[]");
    if (std.mem.eql(u8, prefix, "/truncated")) return reply(w, "200 OK", "{\"devices\":[");
    if (std.mem.eql(u8, prefix, "/nameless")) return reply(w, "200 OK", "{\"devices\":[{\"device_id\":\"A\"},{\"display_name\":\"B\"}]}");
    if (std.mem.eql(u8, prefix, "/blank")) return reply(w, "200 OK", "{\"device_id\":\"\",\"devices\":[{\"device_id\":\"\"}]}");
    if (std.mem.eql(u8, prefix, "/empty")) return reply(w, "200 OK", "{\"devices\":[]}");
    if (std.mem.eql(u8, prefix, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, prefix, "/uia")) {
        const body = state.lastBody();
        if (std.mem.find(u8, body, "\"auth\"") == null) return reply(w, "401 Unauthorized", "{" ++ challenge);
        if (std.mem.find(u8, body, "wrong") != null) return reply(w, "401 Unauthorized", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Invalid password\"," ++ challenge);
        return reply(w, "200 OK", "{}");
    }
    if (std.mem.eql(u8, path, devices_path)) return reply(w, "200 OK", list_body);
    if (std.mem.eql(u8, state.lastMethod(), "GET")) return reply(w, "200 OK", "{\"device_id\":\"a/b\",\"display_name\":\"Laptop\",\"last_seen_ts\":0}");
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

fn expectFailure(expected: std.meta.Tag(devices.Failure), outcome: anytype) !void {
    var owned = outcome;
    defer owned.deinit(gpa);
    try std.testing.expectEqual(expected, std.meta.activeTag(owned.failed));
}

test "list reads complete, partial and no devices" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var got = try devices.list(&f.client, gpa, &f.session, .{});
    defer got.deinit(gpa);
    try f.expectRequest("GET", devices_path, "");
    const found = got.list.devices;
    try std.testing.expectEqual(3, found.len);
    try std.testing.expectEqualStrings("PHONE", found[0].device_id);
    try std.testing.expectEqualStrings("Bèa's phone", found[0].display_name.?);
    try std.testing.expectEqualStrings("192.0.2.1", found[0].last_seen_ip.?);
    try std.testing.expectEqual(1474491775024, found[0].last_seen_ts.?);
    for (found[1..], [_][]const u8{ "BARE", "ODD" }) |device, id| {
        try std.testing.expectEqualStrings(id, device.device_id);
        try std.testing.expect(device.display_name == null and device.last_seen_ip == null and device.last_seen_ts == null);
    }

    try f.usePath("/empty");
    var none = try devices.list(&f.client, gpa, &f.session, .{});
    defer none.deinit(gpa);
    try std.testing.expectEqual(0, none.list.devices.len);
}

test "get and rename encode the device ID" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const target = devices_path ++ "/a%2Fb%20%3F%C3%A9";
    var got = try devices.get(&f.client, gpa, &f.session, "a/b ?é", .{});
    defer got.deinit(gpa);
    try f.expectRequest("GET", target, "");
    try std.testing.expectEqualStrings("a/b", got.device.device_id);
    try std.testing.expectEqualStrings("Laptop", got.device.display_name.?);
    try std.testing.expect(got.device.last_seen_ip == null);
    try std.testing.expectEqual(0, got.device.last_seen_ts.?);

    var renamed = try devices.rename(&f.client, gpa, &f.session, "a/b ?é", "My \"phone\"", .{});
    defer renamed.deinit(gpa);
    try std.testing.expect(renamed == .done);
    try f.expectRequest("PUT", target, "{\"display_name\":\"My \\\"phone\\\"\"}");
}

test "exists tells a missing device from an inconclusive answer" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/missing" }, [_]bool{ true, false }) |prefix, expected| {
        try f.usePath(prefix);
        var outcome = try devices.exists(&f.client, gpa, &f.session, "a/b", .{});
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(expected, outcome.exists);
    }
    // The answer of the last one is about another device.
    for ([_][]const u8{ "/old", "/lost", "/revoked", "/forbidden", "/limited", "/gateway", "/redirect", "/malformed", "/blank", "" }, 0..) |prefix, i| {
        try f.usePath(prefix);
        var outcome = try devices.exists(&f.client, gpa, &f.session, if (i == 9) "NEW" else "a/b", .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome == .failed);
    }
}

test "devices refuses invalid input before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", ".", "..", "a\x00b", "\xff" }) |bad| {
        try expectFailure(.invalid_request, try devices.get(&f.client, gpa, &f.session, bad, .{}));
        try expectFailure(.invalid_request, try devices.exists(&f.client, gpa, &f.session, bad, .{}));
        try expectFailure(.invalid_request, try devices.rename(&f.client, gpa, &f.session, bad, "A", .{}));
    }
    try expectFailure(.invalid_request, try devices.rename(&f.client, gpa, &f.session, "A", "\xff", .{}));
    try expectFailure(.invalid_request, try devices.remove(&f.client, gpa, &f.session, &.{}, null, .{}));
    for ([_][]const u8{ "", "a\x00b", "\xff" }) |bad| {
        try expectFailure(.invalid_request, try devices.remove(&f.client, gpa, &f.session, &.{ "A", bad }, null, .{}));
        try expectFailure(.invalid_request, try devices.remove(&f.client, gpa, &f.session, &.{"A"}, .{ .session_only = .{ .session = bad } }, .{}));
    }
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "remove sends every device in one request" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    // `..` cannot be in a path, but the body can name such a device.
    var removed = try devices.remove(&f.client, gpa, &f.session, &.{ "A", "b\"/", ".." }, null, .{});
    defer removed.deinit(gpa);
    try std.testing.expect(removed == .removed);
    try f.expectRequest("POST", remove_path, "{\"devices\":[\"A\",\"b\\\"/\",\"..\"]}");
}

test "remove goes from a challenge over a wrong password to every kind of auth" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.usePath("/uia");
    var first = try devices.remove(&f.client, gpa, &f.session, &.{"A"}, null, .{});
    defer first.deinit(gpa);
    const uia_session = first.uia_required.session.?;
    try std.testing.expect(first.uia_required.supportsFlow(&.{"m.login.password"}));
    try std.testing.expect(first.uia_required.errcode == null);

    var wrong = try devices.remove(&f.client, gpa, &f.session, &.{"A"}, .{ .password = .{ .user = "@alice:x", .password = "wrong", .session = uia_session } }, .{});
    defer wrong.deinit(gpa);
    try std.testing.expectEqualStrings("M_FORBIDDEN", wrong.uia_required.errcode.?);
    try std.testing.expectEqualStrings("Invalid password", wrong.uia_required.err.?);
    try std.testing.expectEqualStrings(uia_session, wrong.uia_required.session.?);

    const Case = struct { auth: matrix.uia.UiaAuth, json: []const u8 };
    for ([_]Case{
        .{
            .auth = .{ .password = .{ .user = "@alice:x", .password = "synthetic", .session = uia_session } },
            .json = "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"@alice:x\"},\"password\":\"synthetic\",\"session\":\"synthetic-session\"}",
        },
        .{ .auth = .{ .dummy = .{ .session = uia_session } }, .json = "{\"type\":\"m.login.dummy\",\"session\":\"synthetic-session\"}" },
        .{ .auth = .{ .session_only = .{ .session = uia_session } }, .json = "{\"session\":\"synthetic-session\"}" },
    }) |case| {
        var done = try devices.remove(&f.client, gpa, &f.session, &.{"A"}, case.auth, .{});
        defer done.deinit(gpa);
        try std.testing.expect(done == .removed);
        var buf: [256]u8 = undefined;
        try f.expectRequest("POST", "/uia" ++ remove_path, try std.fmt.bufPrint(&buf, "{{\"devices\":[\"A\"],\"auth\":{s}}}", .{case.json}));
    }
}

test "devices classifies failures after one attempt" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { path: []const u8, max_body_bytes: usize = devices.default_max_body_bytes, expected: std.meta.Tag(devices.Failure), errcode: []const u8 = "", status: u16 = 0 };
    var count: usize = 0;
    for ([_]Case{
        .{ .path = "/revoked", .expected = .matrix_error, .errcode = "M_UNKNOWN_TOKEN", .status = 401 },
        .{ .path = "/forbidden", .expected = .matrix_error, .errcode = "M_FORBIDDEN", .status = 403 },
        .{ .path = "/missing", .expected = .matrix_error, .errcode = "M_NOT_FOUND", .status = 404 },
        .{ .path = "/limited", .expected = .matrix_error, .errcode = "M_LIMIT_EXCEEDED", .status = 429 },
        .{ .path = "/gateway", .expected = .http_status, .status = 502 },
        .{ .path = "/unauthorized", .expected = .http_status, .status = 401 },
        .{ .path = "/redirect", .expected = .http_status, .status = 307 },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "/truncated", .expected = .invalid_response },
        .{ .path = "", .max_body_bytes = 1, .expected = .response_too_large },
    }) |case| {
        try f.usePath(case.path);
        const read: devices.ReadOptions = .{ .max_body_bytes = case.max_body_bytes };
        const write: devices.Options = .{ .max_body_bytes = case.max_body_bytes };
        var list = try devices.list(&f.client, gpa, &f.session, read);
        defer list.deinit(gpa);
        var got = try devices.get(&f.client, gpa, &f.session, "A", read);
        defer got.deinit(gpa);
        var renamed = try devices.rename(&f.client, gpa, &f.session, "A", "B", write);
        defer renamed.deinit(gpa);
        var removed = try devices.remove(&f.client, gpa, &f.session, &.{"A"}, null, write);
        defer removed.deinit(gpa);
        for ([_]devices.Failure{ list.failed, got.failed, renamed.failed, removed.failed }) |reason| {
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
        count += 4;
        try std.testing.expectEqual(count, f.server.requests.load(.acquire));
    }
    // A device without an ID must not just disappear from the list.
    for ([_][]const u8{ "/nameless", "/blank" }) |path| {
        try f.usePath(path);
        try expectFailure(.invalid_response, try devices.list(&f.client, gpa, &f.session, .{}));
        try expectFailure(.invalid_response, try devices.get(&f.client, gpa, &f.session, "A", .{}));
    }
}

test "only reads retry, and only when asked to" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    try f.usePath("/flaky");
    const options: devices.ReadOptions = .{ .retry = .{ .max_retries = 1, .initial_delay_ms = 1, .max_delay_ms = 5 } };
    flaky_attempts.store(0, .release);
    var list = try devices.list(&f.client, gpa, &f.session, options);
    defer list.deinit(gpa);
    try std.testing.expect(list == .list);
    flaky_attempts.store(0, .release);
    var got = try devices.get(&f.client, gpa, &f.session, "A", options);
    defer got.deinit(gpa);
    try std.testing.expect(got == .device);
    try std.testing.expectEqual(4, f.server.requests.load(.acquire));
}

test "devices cleans up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/uia", "/revoked", "/missing", "/nameless" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(a: std.mem.Allocator, x: *Fixture) !void {
                var list = try devices.list(&x.client, a, &x.session, .{});
                list.deinit(a);
                var got = try devices.get(&x.client, a, &x.session, "A", .{});
                got.deinit(a);
                var found = try devices.exists(&x.client, a, &x.session, "a/b", .{});
                found.deinit(a);
                var renamed = try devices.rename(&x.client, a, &x.session, "A", "B", .{});
                renamed.deinit(a);
                var removed = try devices.remove(&x.client, a, &x.session, &.{"A"}, null, .{});
                removed.deinit(a);
            }
        }.run, .{&f});
    }
}
