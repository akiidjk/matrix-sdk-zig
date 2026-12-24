const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const profile = matrix.profile;
const gpa = std.testing.allocator;

const token = "synthetic-token";
const alice = "@alice:x";
const own_path = "/_matrix/client/v3/profile/%40alice%3Ax";
const avatar = "mxc://x/abc";

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/missing")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/unknown")) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "[]");
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.eql(u8, state.lastMethod(), "GET"))
        return TestServer.replyJson(w, "200 OK", "{\"displayname\":\"B\\u00e8a\",\"avatar_url\":\"" ++ avatar ++ "\",\"m.tz\":\"Europe/Rome\",\"org.example.a\":[1]}");
    return TestServer.replyJson(w, "200 OK", "{}");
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
            .user_id = alice,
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

test "get reads the known fields of any user and keeps the others" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var got = try profile.get(&f.client, gpa, &f.session, "@Bea/?:x", .{});
    defer got.deinit(gpa);
    try f.expectRequest("GET", "/_matrix/client/v3/profile/%40Bea%2F%3F%3Ax", "");
    // Checked after a later request, so a result that borrows a response would fail.
    var set = try profile.set(&f.client, gpa, &f.session, .{ .display_name = "" }, .{});
    defer set.deinit(gpa);
    const found = got.profile;
    try std.testing.expectEqualStrings("Bèa", found.display_name.?);
    try std.testing.expectEqualStrings(avatar, found.avatar_url.?.bytes);
    try std.testing.expectEqualStrings("Europe/Rome", found.time_zone.?);
    try std.testing.expectEqual(4, found.raw.object.count());
}

test "set and delete send exact requests" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { field: profile.Field, key: []const u8, body: []const u8 };
    for ([_]Case{
        .{ .field = .{ .display_name = "A \"b\"\n" }, .key = "displayname", .body = "{\"displayname\":\"A \\\"b\\\"\\n\"}" },
        .{ .field = .{ .avatar_url = try .parse(avatar) }, .key = "avatar_url", .body = "{\"avatar_url\":\"" ++ avatar ++ "\"}" },
        .{ .field = .{ .time_zone = "Europe/Rome" }, .key = "m.tz", .body = "{\"m.tz\":\"Europe/Rome\"}" },
        .{ .field = .{ .custom = .{ .key = "org.example.a_1", .value = "{\"n\": 1.50}" } }, .key = "org.example.a_1", .body = "{\"org.example.a_1\":{\"n\": 1.50}}" },
    }) |case| {
        var target_buf: [128]u8 = undefined;
        const target = try std.fmt.bufPrint(&target_buf, own_path ++ "/{s}", .{case.key});
        var set = try profile.set(&f.client, gpa, &f.session, case.field, .{});
        defer set.deinit(gpa);
        try std.testing.expect(set == .done);
        try f.expectRequest("PUT", target, case.body);
        var deleted = try profile.delete(&f.client, gpa, &f.session, case.key, .{});
        defer deleted.deinit(gpa);
        try std.testing.expect(deleted == .done);
        try f.expectRequest("DELETE", target, "");
    }
}

fn expectFailure(expected: std.meta.Tag(profile.Failure), outcome: anytype) !void {
    var owned = outcome;
    defer owned.deinit(gpa);
    try std.testing.expectEqual(expected, std.meta.activeTag(owned.failed));
}

test "isKey follows the namespaced identifier grammar" {
    for ([_][]const u8{ "displayname", "avatar_url", "m.tz", "org.a-b", "com.my-company.1st_field" }) |good| try std.testing.expect(profile.isKey(good));
}

test "profile refuses invalid input before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "alice:x", "@alice", "@\xff:x" }) |bad| try expectFailure(.invalid_request, try profile.get(&f.client, gpa, &f.session, bad, .{}));
    for ([_][]const u8{ "", "name", "Org.example", "org.", ".org", "org..a", "1.org", "org.a/b", "org.é", "a." ++ @as([254]u8, @splat('b')) }) |bad| {
        try std.testing.expect(!profile.isKey(bad));
        try expectFailure(.invalid_request, try profile.delete(&f.client, gpa, &f.session, bad, .{}));
        try expectFailure(.invalid_request, try profile.set(&f.client, gpa, &f.session, .{ .custom = .{ .key = bad, .value = "1" } }, .{}));
    }
    for ([_]profile.Field{
        .{ .display_name = "\xff" },
        .{ .time_zone = "\xff" },
        .{ .custom = .{ .key = "org.example", .value = "" } },
        .{ .custom = .{ .key = "org.example", .value = "1}" } },
        // Its own field says what it holds.
        .{ .custom = .{ .key = "displayname", .value = "1" } },
        .{ .custom = .{ .key = "m.tz", .value = "1" } },
    }) |bad| try expectFailure(.invalid_request, try profile.set(&f.client, gpa, &f.session, bad, .{}));
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "profile classifies failures after one attempt" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { path: []const u8, options: profile.Options = .{}, expected: std.meta.Tag(profile.Failure) };
    var count: usize = 0;
    for ([_]Case{
        .{ .path = "/forbidden", .expected = .matrix_error },
        // An older server that does not know the endpoint says nothing about the user.
        .{ .path = "/unknown", .expected = .matrix_error },
        .{ .path = "/gateway", .expected = .http_status },
        .{ .path = "/redirect", .expected = .http_status },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "", .options = .{ .max_body_bytes = 1 }, .expected = .response_too_large },
    }) |case| {
        try f.usePath(case.path);
        try expectFailure(case.expected, try profile.get(&f.client, gpa, &f.session, alice, case.options));
        try expectFailure(case.expected, try profile.set(&f.client, gpa, &f.session, .{ .display_name = "A" }, case.options));
        try expectFailure(case.expected, try profile.delete(&f.client, gpa, &f.session, "m.tz", case.options));
        count += 3;
        try std.testing.expectEqual(count, f.server.requests.load(.acquire));
    }
    try f.usePath("/missing");
    var missing = try profile.get(&f.client, gpa, &f.session, alice, .{});
    defer missing.deinit(gpa);
    try std.testing.expect(missing == .not_found);
}

test "parse takes no field of the wrong type and refuses what is no object" {
    var found = try profile.parse(gpa, "{\"displayname\":[65],\"avatar_url\":\"\",\"m.tz\":null}");
    defer found.deinit();
    try std.testing.expect(found.display_name == null and found.avatar_url == null and found.time_zone == null);
    for ([_][]const u8{ "", "1", "[]", "{} x" }) |body| try std.testing.expectError(error.InvalidProfile, profile.parse(gpa, body));
}

test "profile cleans up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/forbidden", "/malformed", "/missing" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(a: std.mem.Allocator, x: *Fixture) !void {
                var got = try profile.get(&x.client, a, &x.session, alice, .{});
                got.deinit(a);
                var set = try profile.set(&x.client, a, &x.session, .{ .custom = .{ .key = "org.example", .value = "{}" } }, .{});
                set.deinit(a);
                var deleted = try profile.delete(&x.client, a, &x.session, "m.tz", .{});
                deleted.deinit(a);
            }
        }.run, .{&f});
    }
}
