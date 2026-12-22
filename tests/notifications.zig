const std = @import("std");
const matrix = @import("matrix");
const notifications = matrix.notifications;
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const gpa = std.testing.allocator;

const page_body =
    \\{"next_token":"t&2","notifications":[
    \\{"room_id":"!a:x","ts":1475508881945,"read":true,"profile_tag":"p",
    \\ "actions":["notify",{"set_tweak":"highlight"},{"set_tweak":"sound","value":"default"}],
    \\ "event":{"type":"m.room.message","event_id":"$a:x","content":{"msgtype":"m.text","body":"hi"}}},
    \\{"room_id":"!b:x","ts":0,"read":false,"profile_tag":1,"actions":[],"event":{"type":1}}
    \\]}
;

test "parsePage reads entries in server order with undecoded events" {
    var page = try notifications.parsePage(gpa, page_body);
    defer page.deinit();
    try std.testing.expectEqualStrings("t&2", page.next_token.?);
    try std.testing.expectEqual(0, page.malformed_notifications);
    try std.testing.expectEqual(2, page.notifications.len);
    const first = page.notifications[0];
    try std.testing.expectEqualStrings("!a:x", first.room_id.bytes);
    try std.testing.expectEqual(1475508881945, first.ts);
    try std.testing.expect(first.read);
    try std.testing.expectEqualStrings("p", first.profile_tag.?);
    try std.testing.expect(first.actions.notify() and first.actions.highlight());
    try std.testing.expectEqualStrings("default", first.actions.sound().?);
    var event = try first.event.decode(gpa);
    defer event.deinit();
    try std.testing.expectEqualStrings("$a:x", event.value.event_id.?.bytes);
    const second = page.notifications[1];
    try std.testing.expect(!second.read and second.profile_tag == null and !second.actions.notify());
    // A malformed event stays isolated until it is decoded.
    try std.testing.expectError(error.InvalidEvent, second.event.decode(gpa));
}

test "parsePage skips entries without a valid required field" {
    const bad = [_][]const u8{
        "1",
        "null",
        "{\"ts\":1,\"read\":true,\"actions\":[],\"event\":{}}",
        "{\"room_id\":\"a\",\"ts\":1,\"read\":true,\"actions\":[],\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"read\":true,\"actions\":[],\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":-1,\"read\":true,\"actions\":[],\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":\"1\",\"read\":true,\"actions\":[],\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"actions\":[],\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"read\":1,\"actions\":[],\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"actions\":{},\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"actions\":[{\"a\":1,\"a\":2}],\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"actions\":" ++ &@as([200]u8, @splat('[')) ++ &@as([200]u8, @splat(']')) ++ ",\"event\":{}}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"actions\":[]}",
        "{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"actions\":[],\"event\":[]}",
    };
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    try body.writer.writeAll("{\"notifications\":[");
    for (bad) |item| try body.writer.print("{s},", .{item});
    try body.writer.writeAll("{\"room_id\":\"!a:x\",\"ts\":1,\"read\":true,\"actions\":[],\"event\":{}}]}");
    var page = try notifications.parsePage(gpa, body.written());
    defer page.deinit();
    try std.testing.expectEqual(bad.len, page.malformed_notifications);
    try std.testing.expectEqual(1, page.notifications.len);
    try std.testing.expect(page.next_token == null);
}

test "parsePage rejects malformed envelopes" {
    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"notifications\":{}}",
        "{\"notifications\":[],\"next_token\":\"\"}",
        "{\"notifications\":[],\"next_token\":1}",
        "{\"notifications\":[]} x",
    }) |body| try std.testing.expectError(error.InvalidNotificationsResponse, notifications.parsePage(gpa, body));
}

const token = "synthetic-token";
const path = "/_matrix/client/v3/notifications";

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    return TestServer.replyJson(w, "200 OK", page_body);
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
};

test "list sends only the set query fields" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();

    var all = try notifications.list(&f.client, gpa, &f.session, .{}, .{});
    defer all.deinit(gpa);
    try std.testing.expectEqualStrings(path, f.server.lastTarget());
    try std.testing.expectEqualStrings("", f.server.lastBody());
    try std.testing.expectEqual(2, all.page.notifications.len);

    var some = try notifications.list(&f.client, gpa, &f.session, .{ .from = all.page.next_token, .limit = 5, .only_highlight = true }, .{});
    defer some.deinit(gpa);
    try std.testing.expectEqualStrings(path ++ "?from=t%262&limit=5&only=highlight", f.server.lastTarget());

    var highlights = try notifications.list(&f.client, gpa, &f.session, .{ .only_highlight = true }, .{});
    defer highlights.deinit(gpa);
    try std.testing.expectEqualStrings(path ++ "?only=highlight", f.server.lastTarget());
}

fn expectFailure(expected: std.meta.Tag(notifications.Failure), outcome: notifications.Outcome) !void {
    var owned = outcome;
    defer owned.deinit(gpa);
    try std.testing.expectEqual(expected, std.meta.activeTag(owned.failed));
}

test "list refuses invalid requests before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_]notifications.ListRequest{ .{ .from = "" }, .{ .from = "\xff" }, .{ .limit = 0 } }) |bad| {
        try expectFailure(.invalid_request, try notifications.list(&f.client, gpa, &f.session, bad, .{}));
    }
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "list classifies failures after one attempt" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const Case = struct { path: []const u8, options: notifications.Options = .{}, expected: std.meta.Tag(notifications.Failure) };
    for ([_]Case{
        .{ .path = "/forbidden", .expected = .matrix_error },
        .{ .path = "/gateway", .expected = .http_status },
        .{ .path = "/redirect", .expected = .http_status },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "", .options = .{ .max_body_bytes = 10 }, .expected = .response_too_large },
    }, 1..) |case, count| {
        try f.usePath(case.path);
        try expectFailure(case.expected, try notifications.list(&f.client, gpa, &f.session, .{}, case.options));
        try std.testing.expectEqual(count, f.server.requests.load(.acquire));
    }
}

test "list cleans up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/forbidden" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(a: std.mem.Allocator, x: *Fixture) !void {
                var outcome = try notifications.list(&x.client, a, &x.session, .{ .from = "a", .limit = 1 }, .{});
                outcome.deinit(a);
            }
        }.run, .{&f});
    }
}
