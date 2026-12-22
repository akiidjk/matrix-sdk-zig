const std = @import("std");
const matrix = @import("matrix");
const search = matrix.search;
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const gpa = std.testing.allocator;

const page_body =
    \\{"search_categories":{"room_events":{"count":12,"highlights":["tea"],"next_batch":"n&2","results":[
    \\{"rank":4.2e-3,"result":{"type":"m.room.message","event_id":"$a:x","room_id":"!r:x","content":{"msgtype":"m.text","body":"tea"}},
    \\ "context":{"start":"s","end":"e","events_before":[{"type":"a","content":{}}],"events_after":[],
    \\ "profile_info":{"@alice:x":{"displayname":"Alice","avatar_url":null}}}},
    \\{}
    \\],"state":{"!r:x":[{"type":"m.room.name","state_key":"","content":{}}]},
    \\"groups":{"room_id":{"!r:x":{"order":0.5,"next_batch":"g","results":["$a:x"]}}},"org.example":1}}}
;

test "parsePage reads every field of a page" {
    var page = try search.parsePage(gpa, page_body);
    defer page.deinit();
    try std.testing.expectEqual(12, page.count.?);
    try std.testing.expectEqualStrings("tea", page.highlights[0]);
    try std.testing.expectEqualStrings("n&2", page.next_batch.?);
    try std.testing.expectEqual(2, page.results.len);
    try std.testing.expectEqual(0, page.malformed_results);
    const first = page.results[0];
    try std.testing.expectApproxEqAbs(0.0042, first.rank.?, 1e-12);
    var event = try first.event.?.decode(gpa);
    defer event.deinit();
    try std.testing.expectEqualStrings("$a:x", event.value.event_id.?.bytes);
    const context = first.context.?;
    try std.testing.expectEqualStrings("s", context.start.?);
    try std.testing.expectEqualStrings("e", context.end.?);
    try std.testing.expectEqual(1, context.events_before.len);
    try std.testing.expectEqual(0, context.events_after.len);
    const profile = context.profile_info.map.get("@alice:x").?;
    try std.testing.expectEqualStrings("Alice", profile.displayname.?);
    try std.testing.expect(profile.avatar_url == null);
    const second = page.results[1];
    try std.testing.expect(second.rank == null and second.event == null and second.context == null);
    try std.testing.expectEqual(1, page.state.map.get("!r:x").?.len);
    const group = page.groups.map.get("room_id").?.map.get("!r:x").?;
    try std.testing.expectEqual(0.5, group.order.?);
    try std.testing.expectEqualStrings("g", group.next_batch.?);
    try std.testing.expectEqualStrings("$a:x", group.results[0]);
}

test "parsePage accepts a page with only the required object" {
    for ([_][]const u8{ "{\"search_categories\":{}}", "{\"search_categories\":{\"room_events\":{}}}" }) |body| {
        var page = try search.parsePage(gpa, body);
        defer page.deinit();
        try std.testing.expect(page.count == null and page.next_batch == null);
        try std.testing.expectEqual(0, page.results.len);
    }
}

test "parsePage skips malformed results and keeps the others" {
    const bad = [_][]const u8{
        "1",
        "null",
        "{\"rank\":\"1\"}",
        "{\"rank\":1e999}",
        "{\"result\":[]}",
        "{\"result\":\"x\"}",
        "{\"context\":[]}",
        "{\"context\":{\"events_before\":{}}}",
        "{\"rank\":1,\"rank\":2}",
    };
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    try body.writer.writeAll("{\"search_categories\":{\"room_events\":{\"results\":[");
    for (bad) |item| try body.writer.print("{s},", .{item});
    // A malformed event stays isolated until it is decoded.
    try body.writer.writeAll("{\"rank\":1,\"result\":{\"type\":1,\"type\":2}}]}}}");
    var page = try search.parsePage(gpa, body.written());
    defer page.deinit();
    try std.testing.expectEqual(bad.len, page.malformed_results);
    try std.testing.expectEqual(1, page.results.len);
    try std.testing.expectError(error.InvalidEvent, page.results[0].event.?.decode(gpa));
}

test "parsePage rejects malformed envelopes" {
    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"search_categories\":[]}",
        "{\"search_categories\":{\"room_events\":[]}}",
        "{\"search_categories\":{\"room_events\":{\"results\":{}}}}",
        "{\"search_categories\":{\"room_events\":{\"count\":-1}}}",
        "{\"search_categories\":{\"room_events\":{\"count\":1.5}}}",
        "{\"search_categories\":{\"room_events\":{\"highlights\":[1]}}}",
        "{\"search_categories\":{\"room_events\":{\"next_batch\":\"\"}}}",
        "{\"search_categories\":{\"room_events\":{\"next_batch\":5}}}",
        "{\"search_categories\":{}} x",
    }) |body| try std.testing.expectError(error.InvalidSearchResponse, search.parsePage(gpa, body));
}

const token = "synthetic-token";
const path = "/_matrix/client/v3/search";

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "POST")) return error.UnexpectedMethod;
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    if (std.mem.startsWith(u8, target, "/stall")) {
        state.stall();
        return false;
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

test "search sends only the set fields and the page token" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var first = try search.search(&fixture.client, gpa, &fixture.session, .{ .search_term = "tea" }, .{});
    defer first.deinit(gpa);
    try std.testing.expectEqualStrings(path, fixture.server.lastTarget());
    try std.testing.expectEqualStrings("{\"search_categories\":{\"room_events\":{\"search_term\":\"tea\"}}}", fixture.server.lastBody());
    try std.testing.expectEqualStrings("application/json", fixture.server.lastHeader("content-type").?);

    var second = try search.search(&fixture.client, gpa, &fixture.session, .{
        .search_term = "tea",
        .keys = &.{ .@"content.body", .@"content.name", .@"content.topic" },
        .filter = "{\"limit\":1}",
        .order_by = .recent,
        .event_context = .{ .before_limit = 0, .after_limit = 2, .include_profile = true },
        .include_state = false,
        .group_by = &.{ .room_id, .sender },
        .next_batch = first.page.next_batch,
    }, .{});
    defer second.deinit(gpa);
    try std.testing.expectEqualStrings(path ++ "?next_batch=n%262", fixture.server.lastTarget());
    try std.testing.expectEqualStrings(
        "{\"search_categories\":{\"room_events\":{\"search_term\":\"tea\",\"keys\":[\"content.body\",\"content.name\",\"content.topic\"]," ++
            "\"filter\":{\"limit\":1},\"order_by\":\"recent\",\"event_context\":{\"before_limit\":0,\"after_limit\":2,\"include_profile\":true}," ++
            "\"include_state\":false,\"groupings\":{\"group_by\":[{\"key\":\"room_id\"},{\"key\":\"sender\"}]}}}}",
        fixture.server.lastBody(),
    );
}

test "search refuses invalid requests before connecting" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_]search.Request{
        .{ .search_term = "" },
        .{ .search_term = "\xff" },
        .{ .search_term = "a", .filter = "[]" },
        .{ .search_term = "a", .filter = "{" },
        .{ .search_term = "a", .next_batch = "" },
    }) |invalid| {
        var outcome = try search.search(&fixture.client, gpa, &fixture.session, invalid, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "search classifies failures after one attempt" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const Case = struct { path: []const u8, options: search.Options = .{}, expected: std.meta.Tag(search.Failure) };
    for ([_]Case{
        .{ .path = "/forbidden", .expected = .matrix_error },
        .{ .path = "/gateway", .expected = .http_status },
        .{ .path = "/redirect", .expected = .http_status },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "/drop", .expected = .transport },
        .{ .path = "", .options = .{ .max_body_bytes = 100 }, .expected = .response_too_large },
    }, 1..) |case, count| {
        try fixture.usePath(case.path);
        var outcome = try search.search(&fixture.client, gpa, &fixture.session, .{ .search_term = "a" }, case.options);
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
        try std.testing.expectEqual(count, fixture.server.requests.load(.acquire));
    }
}

test "search honors its deadline and cancellation" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/stall");
    var outcome = try search.search(&fixture.client, gpa, &fixture.session, .{ .search_term = "a" }, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
    });
    defer outcome.deinit(gpa);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
    try fixture.server.releaseStall();

    var future = try std.testing.io.concurrent(search.search, .{ &fixture.client, gpa, &fixture.session, search.Request{ .search_term = "a" }, search.Options{} });
    try fixture.server.expectCanceledAfterStall(&future, gpa);
    try fixture.server.releaseStall();
}

test "search cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/forbidden" }) |prefix| {
        try fixture.usePath(prefix);
        try oom.sweep(struct {
            fn run(allocator: std.mem.Allocator, target: *Fixture) !void {
                var outcome = try search.search(&target.client, allocator, &target.session, .{ .search_term = "a", .filter = "{}" }, .{});
                outcome.deinit(allocator);
            }
        }.run, .{&fixture});
    }
}

test "a page owns every highlight whatever their number" {
    for ([_]usize{ 1, 100, 1000, 10_000 }) |count| {
        var body: std.Io.Writer.Allocating = .init(gpa);
        defer body.deinit();
        try body.writer.writeAll("{\"search_categories\":{\"room_events\":{\"highlights\":[");
        for (0..count) |i| try body.writer.print("{s}\"w{d}\"", .{ if (i == 0) "" else ",", i });
        try body.writer.writeAll("]}}}");
        var page = try search.parsePage(gpa, body.written());
        defer page.deinit();
        try std.testing.expectEqual(count, page.highlights.len);
    }
}
