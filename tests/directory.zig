const std = @import("std");
const matrix = @import("matrix");
const directory = matrix.directory;
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const gpa = std.testing.allocator;

const page_body =
    \\{"chunk":[
    \\{"room_id":"!a:x","num_joined_members":3,"world_readable":true,"guest_can_join":false,"name":"A","topic":"t",
    \\ "avatar_url":"mxc://x/a","canonical_alias":"#a:x","join_rule":"knock","room_type":"m.space","org.example":1},
    \\{"room_id":"!b:x","num_joined_members":0,"world_readable":false,"guest_can_join":true,"name":7,"canonical_alias":"a","join_rule":5},
    \\{"room_id":"!c:x"},
    \\{"room_id":"!d:x","num_joined_members":1,"world_readable":false,"guest_can_join":false}
    \\],"next_batch":"n","prev_batch":"p","total_room_count_estimate":9}
;

test "parsePage reads rooms in server order and skips malformed ones" {
    var page = try directory.parsePage(gpa, page_body);
    defer page.deinit();
    try std.testing.expectEqualStrings("n", page.next_batch.?);
    try std.testing.expectEqualStrings("p", page.prev_batch.?);
    try std.testing.expectEqual(9, page.total_room_count_estimate.?);
    try std.testing.expectEqual(1, page.malformed_rooms);
    try std.testing.expectEqual(3, page.rooms.len);
    const first = page.rooms[0];
    try std.testing.expectEqualStrings("!a:x", first.room_id.bytes);
    try std.testing.expectEqual(3, first.num_joined_members);
    try std.testing.expect(first.world_readable and !first.guest_can_join and first.isSpace());
    try std.testing.expectEqualStrings("A", first.name.?);
    try std.testing.expectEqualStrings("t", first.topic.?);
    try std.testing.expectEqualStrings("mxc://x/a", first.avatar_url.?);
    try std.testing.expectEqualStrings("#a:x", first.canonical_alias.?.bytes);
    try std.testing.expectEqual(.knock, first.join_rule);
    try std.testing.expect(first.raw.object.contains("org.example"));
    const second = page.rooms[1];
    try std.testing.expect(second.name == null and second.canonical_alias == null and !second.isSpace());
    try std.testing.expectEqual(.unknown, second.join_rule);
    try std.testing.expectEqual(.public, page.rooms[2].join_rule);
}

test "parsePage reads an empty page and rejects malformed envelopes" {
    var page = try directory.parsePage(gpa, "{\"chunk\":[],\"total_room_count_estimate\":\"9\"}");
    defer page.deinit();
    try std.testing.expect(page.next_batch == null and page.prev_batch == null and page.total_room_count_estimate == null);
    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"chunk\":{}}",
        "{\"chunk\":[],\"next_batch\":\"\"}",
        "{\"chunk\":[],\"prev_batch\":1}",
        "{\"chunk\":[]} x",
    }) |body| try std.testing.expectError(error.InvalidDirectoryResponse, directory.parsePage(gpa, body));
}

const token = "synthetic-token";
const alias = "#a b/?%:x";
const alias_path = "/_matrix/client/v3/directory/room/%23a%20b%2F%3F%25%3Ax";
const room = "!r/?:x";
const room_encoded = "%21r%2F%3F%3Ax";

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token)) return error.MissingToken;
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "[]");
    if (std.mem.startsWith(u8, target, "/empty")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/invalid")) return TestServer.replyJson(w, "200 OK", "{\"room_id\":\"x\",\"aliases\":{},\"visibility\":\"other\"}");
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
        return true;
    }
    const get = std.mem.eql(u8, state.lastMethod(), "GET");
    if (std.mem.find(u8, target, "/publicRooms") != null) return TestServer.replyJson(w, "200 OK", page_body);
    if (get and std.mem.find(u8, target, "/aliases") != null)
        return TestServer.replyJson(w, "200 OK", "{\"aliases\":[\"#a:x\",\"bad\",1,\"#b:x\"]}");
    if (get and std.mem.find(u8, target, "/directory/list/") != null)
        return TestServer.replyJson(w, "200 OK", "{\"visibility\":\"public\"}");
    if (get) return TestServer.replyJson(w, "200 OK", "{\"room_id\":\"!r:x\",\"servers\":[\"x\",\"bad host\",2,\"y:8448\"]}");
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

test "alias functions send exact requests and own their results" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();

    var resolved = try directory.resolveAlias(&f.client, gpa, &f.session, alias, .{});
    defer resolved.deinit(gpa);
    try f.expectRequest("GET", alias_path, "");

    var created = try directory.createAlias(&f.client, gpa, &f.session, alias, room, .{});
    defer created.deinit(gpa);
    try f.expectRequest("PUT", alias_path, "{\"room_id\":\"!r/?:x\"}");
    try std.testing.expect(created == .done);

    var deleted = try directory.deleteAlias(&f.client, gpa, &f.session, alias, .{});
    defer deleted.deinit(gpa);
    try f.expectRequest("DELETE", alias_path, "");
    try std.testing.expect(deleted == .done);

    var listed = try directory.localAliases(&f.client, gpa, &f.session, room, .{});
    defer listed.deinit(gpa);
    try f.expectRequest("GET", "/_matrix/client/v3/rooms/" ++ room_encoded ++ "/aliases", "");

    // Checked after later requests, so a result that borrows a response would fail.
    try std.testing.expectEqualStrings("!r:x", resolved.resolved.room_id);
    try std.testing.expectEqual(2, resolved.resolved.servers.len);
    try std.testing.expectEqualStrings("x", resolved.resolved.servers[0]);
    try std.testing.expectEqualStrings("y:8448", resolved.resolved.servers[1]);
    try std.testing.expectEqual(2, listed.aliases.items.len);
    try std.testing.expectEqualStrings("#a:x", listed.aliases.items[0]);
    try std.testing.expectEqualStrings("#b:x", listed.aliases.items[1]);
}

test "visibility functions send exact requests" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const target = "/_matrix/client/v3/directory/list/room/" ++ room_encoded;

    var got = try directory.getVisibility(&f.client, gpa, &f.session, room, .{});
    defer got.deinit(gpa);
    try f.expectRequest("GET", target, "");
    try std.testing.expectEqual(.public, got.visibility);

    var set = try directory.setVisibility(&f.client, gpa, &f.session, room, .private, .{});
    defer set.deinit(gpa);
    try f.expectRequest("PUT", target, "{\"visibility\":\"private\"}");
    try std.testing.expect(set == .done);
}

test "publicRooms posts only the set fields" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const path = "/_matrix/client/v3/publicRooms";

    var all = try directory.publicRooms(&f.client, gpa, &f.session, .{}, .{});
    defer all.deinit(gpa);
    try f.expectRequest("POST", path, "{}");
    try std.testing.expectEqual(3, all.page.rooms.len);

    var filtered = try directory.publicRooms(&f.client, gpa, &f.session, .{
        .server = "[::1]:8448",
        .limit = 5,
        .since = "s&1",
        .search_term = "tea",
        .room_types = &.{ null, "m.space" },
        .include_all_networks = false,
        .third_party_instance_id = "irc",
    }, .{});
    defer filtered.deinit(gpa);
    try f.expectRequest("POST", path ++ "?server=%5B%3A%3A1%5D%3A8448", "{\"limit\":5,\"since\":\"s&1\",\"filter\":{\"generic_search_term\":\"tea\",\"room_types\":[null,\"m.space\"]}," ++
        "\"include_all_networks\":false,\"third_party_instance_id\":\"irc\"}");

    var none = try directory.publicRooms(&f.client, gpa, &f.session, .{ .room_types = &.{}, .include_all_networks = true }, .{});
    defer none.deinit(gpa);
    try f.expectRequest("POST", path, "{\"filter\":{\"room_types\":[]},\"include_all_networks\":true}");
}

fn expectFailure(expected: std.meta.Tag(directory.Failure), outcome: anytype) !void {
    var owned = outcome;
    defer owned.deinit(gpa);
    try std.testing.expectEqual(expected, std.meta.activeTag(owned.failed));
}

test "directory refuses invalid input before connecting" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const c = &f.client;
    const s = &f.session;
    for ([_][]const u8{ "", "a:x", "#a", "#a:bad host", "#\xff:x" }) |bad| {
        try expectFailure(.invalid_request, try directory.resolveAlias(c, gpa, s, bad, .{}));
        try expectFailure(.invalid_request, try directory.createAlias(c, gpa, s, bad, room, .{}));
        try expectFailure(.invalid_request, try directory.deleteAlias(c, gpa, s, bad, .{}));
    }
    for ([_][]const u8{ "", "r:x", "!", "!\xff:x" }) |bad| {
        try expectFailure(.invalid_request, try directory.createAlias(c, gpa, s, alias, bad, .{}));
        try expectFailure(.invalid_request, try directory.localAliases(c, gpa, s, bad, .{}));
        try expectFailure(.invalid_request, try directory.getVisibility(c, gpa, s, bad, .{}));
        try expectFailure(.invalid_request, try directory.setVisibility(c, gpa, s, bad, .public, .{}));
    }
    for ([_]directory.PublicRoomsRequest{
        .{ .server = "" },
        .{ .server = "a b" },
        .{ .limit = 0 },
        .{ .since = "" },
        .{ .since = "\xff" },
        .{ .search_term = "\xff" },
        .{ .room_types = &.{"\xff"} },
        .{ .third_party_instance_id = "" },
        .{ .third_party_instance_id = "\xff" },
        .{ .include_all_networks = true, .third_party_instance_id = "irc" },
    }) |bad| try expectFailure(.invalid_request, try directory.publicRooms(c, gpa, s, bad, .{}));
    try std.testing.expectEqual(0, f.server.accepted.load(.acquire));
}

test "directory classifies failures after one attempt" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const c = &f.client;
    const s = &f.session;
    const Case = struct { path: []const u8, options: directory.Options = .{}, expected: std.meta.Tag(directory.Failure) };
    var count: usize = 0;
    for ([_]Case{
        .{ .path = "/forbidden", .expected = .matrix_error },
        .{ .path = "/gateway", .expected = .http_status },
        .{ .path = "/redirect", .expected = .http_status },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "", .options = .{ .max_body_bytes = 1 }, .expected = .response_too_large },
    }) |case| {
        try f.usePath(case.path);
        try expectFailure(case.expected, try directory.resolveAlias(c, gpa, s, alias, case.options));
        try expectFailure(case.expected, try directory.createAlias(c, gpa, s, alias, room, case.options));
        try expectFailure(case.expected, try directory.deleteAlias(c, gpa, s, alias, case.options));
        try expectFailure(case.expected, try directory.localAliases(c, gpa, s, room, case.options));
        try expectFailure(case.expected, try directory.getVisibility(c, gpa, s, room, case.options));
        try expectFailure(case.expected, try directory.setVisibility(c, gpa, s, room, .public, case.options));
        try expectFailure(case.expected, try directory.publicRooms(c, gpa, s, .{}, case.options));
        count += 7;
        try std.testing.expectEqual(count, f.server.requests.load(.acquire));
    }
}

test "directory rejects a 200 answer without its required field" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "/empty", "/invalid" }) |prefix| {
        try f.usePath(prefix);
        try expectFailure(.invalid_response, try directory.resolveAlias(&f.client, gpa, &f.session, alias, .{}));
        try expectFailure(.invalid_response, try directory.localAliases(&f.client, gpa, &f.session, room, .{}));
        try expectFailure(.invalid_response, try directory.getVisibility(&f.client, gpa, &f.session, room, .{}));
        try expectFailure(.invalid_response, try directory.publicRooms(&f.client, gpa, &f.session, .{}, .{}));
    }
}

test "directory cleans up after every allocation failure" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    for ([_][]const u8{ "", "/forbidden" }) |prefix| {
        try f.usePath(prefix);
        try oom.sweep(struct {
            fn run(a: std.mem.Allocator, x: *Fixture) !void {
                var resolved = try directory.resolveAlias(&x.client, a, &x.session, alias, .{});
                resolved.deinit(a);
                var created = try directory.createAlias(&x.client, a, &x.session, alias, room, .{});
                created.deinit(a);
                var listed = try directory.localAliases(&x.client, a, &x.session, room, .{});
                listed.deinit(a);
                var got = try directory.getVisibility(&x.client, a, &x.session, room, .{});
                got.deinit(a);
                var page = try directory.publicRooms(&x.client, a, &x.session, .{ .server = "x", .room_types = &.{null} }, .{});
                page.deinit(a);
            }
        }.run, .{&f});
    }
}
