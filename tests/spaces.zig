const std = @import("std");
const matrix = @import("matrix");
const spaces = matrix.spaces;
const SyncStore = matrix.SyncStore;
const batches = @import("support/sync_batches.zig");
const fixtures = @import("support/space_rooms.zig");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const child = fixtures.child;
const event = fixtures.event;
const parent = fixtures.parent;
const room = fixtures.room;

const gpa = std.testing.allocator;
const alice = fixtures.alice;
const token = "synthetic_tok_access";
const path = "/_matrix/client/v1/rooms/%21s%2Fa%3Ax/hierarchy";
const request: spaces.HierarchyRequest = .{ .room_id = "!s/a:x" };

fn summary(comptime id: []const u8, comptime extra: []const u8) []const u8 {
    return "{\"room_id\":\"" ++ id ++ "\",\"num_joined_members\":3,\"world_readable\":true,\"guest_can_join\":false" ++ extra ++ "}";
}

const page_body = "{\"next_batch\":\"p\\u00262\",\"rooms\":[" ++ summary("!s/a:x",
    \\,"room_type":"m.space","name":"Synthetic","topic":"T","avatar_url":"mxc://x/a","canonical_alias":"#s:x",
    \\"join_rule":"knock_restricted","allowed_room_ids":["!m:x",7,"bad"],"room_version":"11",
    \\"encryption":"m.megolm.v1.aes-sha2","org.example":1,"children_state":[
++ child("!late:x", "2", "") ++ ",7," ++ event("m.space.child", "bad", alice, "1", "{\"via\":[\"x\"]}") ++ "," ++
    event("m.space.child", "!removed:x", alice, "1", "{}") ++ "," ++ event("m.room.name", "", alice, "1", "{}") ++ "," ++
    child("!early:x", "1", "") ++ "," ++ child("!first:x", "9", ",\"order\":\"a\",\"suggested\":true") ++ "]") ++ "," ++
    // Optional fields of the wrong type read as absent.
    summary("!plain:x", ",\"name\":7,\"canonical_alias\":\"bad\",\"allowed_room_ids\":{},\"children_state\":[]") ++ "]}";

test "parsePage decodes rooms and orders their usable children" {
    var page = blk: {
        const body = try gpa.dupe(u8, page_body);
        defer gpa.free(body);
        break :blk try spaces.parsePage(gpa, body);
    };
    defer page.deinit();
    try std.testing.expectEqualStrings("p&2", page.next_batch.?);
    try std.testing.expectEqual(0, page.malformed_rooms);
    try std.testing.expectEqual(2, page.rooms.len);

    const space = page.rooms[0];
    try std.testing.expect(space.isSpace() and space.world_readable and !space.guest_can_join);
    try std.testing.expectEqual(3, space.num_joined_members);
    try std.testing.expectEqualStrings("Synthetic", space.name.?);
    try std.testing.expectEqualStrings("T", space.topic.?);
    try std.testing.expectEqualStrings("mxc://x/a", space.avatar_url.?);
    try std.testing.expectEqualStrings("#s:x", space.canonical_alias.?.bytes);
    try std.testing.expectEqual(.knock_restricted, space.join_rule);
    try std.testing.expectEqual(11, space.room_version.?.known);
    try std.testing.expectEqualStrings("m.megolm.v1.aes-sha2", space.encryption.?);
    try std.testing.expectEqual(1, space.allowed_room_ids.len);
    try std.testing.expectEqualStrings("!m:x", space.allowed_room_ids[0].bytes);
    try std.testing.expect(space.raw.object.contains("org.example"));
    try std.testing.expectEqual(3, space.children.len);
    for ([_][]const u8{ "!first:x", "!early:x", "!late:x" }, space.children) |id, link| {
        try std.testing.expectEqualStrings(id, link.room_id.bytes);
    }
    try std.testing.expect(space.children[0].suggested);

    const plain = page.rooms[1];
    try std.testing.expect(!plain.isSpace() and plain.name == null and plain.canonical_alias == null and plain.room_version == null);
    try std.testing.expectEqual(.public, plain.join_rule);
    try std.testing.expectEqual(0, plain.allowed_room_ids.len + plain.children.len);
}

test "a malformed room does not hide the others" {
    const deep = &(@as([1000]u8, @splat('[')) ++ @as([1000]u8, @splat(']')));
    const head = "{\"room_id\":\"!r:x\",\"children_state\":[],";
    const bad = [_][]const u8{
        "7",
        "{}",
        deep,
        summary("bad", ",\"children_state\":[]"),
        summary("!r:x", ""),
        summary("!r:x", ",\"children_state\":{}"),
        summary("!r:x", ",\"children_state\":[],\"name\":\"a\",\"name\":\"b\""),
        head ++ "\"num_joined_members\":\"3\",\"world_readable\":true,\"guest_can_join\":false}",
        head ++ "\"num_joined_members\":-1,\"world_readable\":true,\"guest_can_join\":false}",
        head ++ "\"num_joined_members\":-0,\"world_readable\":true,\"guest_can_join\":false}",
        head ++ "\"num_joined_members\":3.0,\"world_readable\":true,\"guest_can_join\":false}",
        head ++ "\"num_joined_members\":3,\"world_readable\":1,\"guest_can_join\":false}",
        head ++ "\"num_joined_members\":3,\"world_readable\":true}",
    };
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    try body.writer.writeAll("{\"rooms\":[");
    for (bad) |item| try body.writer.print("{s},", .{item});
    try body.writer.writeAll(comptime summary("!ok:x", ",\"children_state\":[]") ++ "]}");
    var page = try spaces.parsePage(gpa, body.written());
    defer page.deinit();
    try std.testing.expectEqual(bad.len, page.malformed_rooms);
    try std.testing.expectEqual(1, page.rooms.len);
    try std.testing.expectEqualStrings("!ok:x", page.rooms[0].room_id.bytes);
    try std.testing.expect(page.next_batch == null);
}

test "parsePage rejects malformed envelopes" {
    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"rooms\":{}}",
        "{\"rooms\":[],\"next_batch\":1}",
        "{\"rooms\":[],\"next_batch\":\"\"}",
        "{\"rooms\":[]} trailing",
        "{\"rooms\":[{]}",
    }) |body| try std.testing.expectError(error.InvalidHierarchyResponse, spaces.parsePage(gpa, body));
}

fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.eql(u8, state.lastMethod(), "GET")) return error.UnexpectedMethod;
    if (!std.mem.eql(u8, state.lastHeader("authorization") orelse "", "Bearer " ++ token))
        return TestServer.replyJson(w, "401 Unauthorized", "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"Invalid token\"}");
    if (std.mem.startsWith(u8, target, "/changed")) return TestServer.replyJson(w, "400 Bad Request", "{\"errcode\":\"M_INVALID_PARAM\",\"error\":\"Changed\"}");
    if (std.mem.startsWith(u8, target, "/forbidden")) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"No\"}");
    if (std.mem.startsWith(u8, target, "/limited"))
        return TestServer.replyJson(w, "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"Slow\",\"retry_after_ms\":0}");
    if (std.mem.startsWith(u8, target, "/retry") and state.requests.load(.acquire) == 1)
        return TestServer.replyJson(w, "503 Service Unavailable", "{}");
    if (std.mem.startsWith(u8, target, "/gateway")) return TestServer.replyJson(w, "502 Bad Gateway", "oops");
    if (std.mem.startsWith(u8, target, "/malformed")) return TestServer.replyJson(w, "200 OK", "{}");
    if (std.mem.startsWith(u8, target, "/drop")) return false;
    if (std.mem.startsWith(u8, target, "/redirect")) {
        try w.writeAll("HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n");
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
            .user_id = alice,
            .access_token = token,
        });
    }

    fn usePath(self: *Fixture, prefix: []const u8) !void {
        const session = try self.newSession(prefix);
        self.session.deinit(gpa);
        self.session = session;
    }
};

test "hierarchy encodes its query and follows pagination" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();

    var first = try spaces.hierarchy(&fixture.client, gpa, &fixture.session, request, .{});
    defer first.deinit(gpa);
    try std.testing.expectEqualStrings(path, fixture.server.lastTarget());

    try fixture.usePath("/base");
    var second = try spaces.hierarchy(&fixture.client, gpa, &fixture.session, .{
        .room_id = request.room_id,
        .from = first.page.next_batch,
        .limit = 50,
        .max_depth = 0,
        .suggested_only = true,
    }, .{});
    defer second.deinit(gpa);
    try std.testing.expectEqualStrings("/base" ++ path ++ "?suggested_only=true&limit=50&max_depth=0&from=p%262", fixture.server.lastTarget());
    try std.testing.expectEqual(2, second.page.rooms.len);

    var third = try spaces.hierarchy(&fixture.client, gpa, &fixture.session, .{ .room_id = request.room_id, .max_depth = 3 }, .{});
    defer third.deinit(gpa);
    try std.testing.expectEqualStrings("/base" ++ path ++ "?max_depth=3", fixture.server.lastTarget());
}

test "hierarchy classifies failures after one attempt" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    const Case = struct { path: []const u8, options: spaces.HierarchyOptions = .{}, expected: std.meta.Tag(spaces.Failure), status: u16 = 0 };
    for ([_]Case{
        .{ .path = "/changed", .expected = .matrix_error, .status = 400 },
        .{ .path = "/forbidden", .expected = .matrix_error, .status = 403 },
        .{ .path = "/limited", .expected = .matrix_error, .status = 429 },
        .{ .path = "/gateway", .expected = .http_status, .status = 502 },
        .{ .path = "/redirect", .expected = .http_status, .status = 302 },
        .{ .path = "/malformed", .expected = .invalid_response },
        .{ .path = "/drop", .expected = .transport },
        .{ .path = "", .options = .{ .max_body_bytes = 100 }, .expected = .response_too_large },
    }, 1..) |case, count| {
        try fixture.usePath(case.path);
        var outcome = try spaces.hierarchy(&fixture.client, gpa, &fixture.session, request, case.options);
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(case.expected, std.meta.activeTag(outcome.failed));
        switch (outcome.failed) {
            .matrix_error => |err| try std.testing.expectEqual(case.status, err.value.status),
            .http_status => |status| try std.testing.expectEqual(case.status, status.status),
            else => {},
        }
        try std.testing.expectEqual(count, fixture.server.requests.load(.acquire));
    }
}

test "hierarchy refuses invalid requests and sessions before connecting" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_]spaces.HierarchyRequest{
        .{ .room_id = "#alias:x" },
        .{ .room_id = "!s:x", .from = "" },
        .{ .room_id = "!s:x", .limit = 0 },
    }) |invalid| {
        var outcome = try spaces.hierarchy(&fixture.client, gpa, &fixture.session, invalid, .{});
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_request);
    }
    var session = fixture.session;
    var insecure = "http://example.org".*;
    session.base_url = &insecure;
    var outcome = try spaces.hierarchy(&fixture.client, gpa, &session, request, .{});
    defer outcome.deinit(gpa);
    try std.testing.expect(outcome.failed == .insecure_base_url);
    session = fixture.session;
    var bad_token = "a\r\nb".*;
    session.access_token = &bad_token;
    var bad = try spaces.hierarchy(&fixture.client, gpa, &session, request, .{});
    defer bad.deinit(gpa);
    try std.testing.expect(bad.failed == .invalid_access_token);
    try std.testing.expectEqual(0, fixture.server.accepted.load(.acquire));
}

test "hierarchy retries only when asked and honors its deadline and cancellation" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    try fixture.usePath("/retry");
    var retried = try spaces.hierarchy(&fixture.client, gpa, &fixture.session, request, .{ .retry = .{ .max_retries = 1, .initial_delay_ms = 0 } });
    defer retried.deinit(gpa);
    try std.testing.expect(retried == .page);
    try std.testing.expectEqual(2, fixture.server.requests.load(.acquire));

    try fixture.usePath("/stall");
    var outcome = try spaces.hierarchy(&fixture.client, gpa, &fixture.session, request, .{
        .timeout = .{ .duration = .{ .raw = .fromMilliseconds(150), .clock = .awake } },
    });
    defer outcome.deinit(gpa);
    try std.testing.expectEqual(.timeout, outcome.failed.transport);
    try fixture.server.releaseStall();

    var future = try std.testing.io.concurrent(spaces.hierarchy, .{ &fixture.client, gpa, &fixture.session, request, spaces.HierarchyOptions{} });
    try fixture.server.expectCanceledAfterStall(&future, gpa);
    try fixture.server.releaseStall();
}

test "hierarchy cleans up after every allocation failure" {
    var fixture: Fixture = undefined;
    try fixture.init();
    defer fixture.deinit();
    for ([_][]const u8{ "", "/limited" }) |prefix| {
        try fixture.usePath(prefix);
        try oom.sweep(struct {
            fn run(allocator: std.mem.Allocator, target: *Fixture) !void {
                var outcome = try spaces.hierarchy(&target.client, allocator, &target.session, request, .{});
                outcome.deinit(allocator);
            }
        }.run, .{&fixture});
    }
}

test "walk orders children and expands shared and cyclic spaces once" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null, fixtures.tree);
    try fixtures.expectTree(&store);
    try fixtures.expectWalk(&store, "!root:x", .{ .suggested_only = true },
        \\0 !root:x expanded
        \\1 !b:x leaf
        \\1 !team:x expanded
    );
    try fixtures.expectWalk(&store, "!b:x", .{}, "0 !b:x leaf");
    try fixtures.expectWalk(&store, "!nowhere:x", .{}, "0 !nowhere:x leaf");
}

test "walk stops at the depth limit without hiding rooms that are closer elsewhere" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null, fixtures.tree);
    try fixtures.expectWalk(&store, "!root:x", .{ .max_depth = 0 }, "0 !root:x truncated");
    try fixtures.expectWalk(&store, "!root:x", .{ .max_depth = 1 },
        \\0 !root:x expanded
        \\1 !b:x leaf
        \\1 !team:x truncated
        \\1 !deep:x truncated
        \\1 !e:x leaf
        \\1 !d:x leaf
    );
    // The team reaches `!deep:x` only at the limit, but `!leaf:x` is within reach from the root.
    try fixtures.expectWalk(&store, "!root:x", .{ .max_depth = 2 },
        \\0 !root:x expanded
        \\1 !b:x leaf
        \\1 !team:x expanded
        \\2 !shared:x leaf
        \\2 !deep:x repeated
        \\2 !b:x leaf
        \\1 !deep:x expanded
        \\2 !leaf:x leaf
        \\2 !root:x repeated
        \\1 !e:x leaf
        \\1 !d:x leaf
    );
}

test "walk survives a space inside itself, later removals and long chains" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null, comptime fixtures.batch("s1", "join", &.{
        room("!self:x", &.{ fixtures.space_create, child("!self:x", "1", ""), child("!a:x", "2", "") }),
    }));
    try fixtures.expectWalk(&store, "!self:x", .{},
        \\0 !self:x expanded
        \\1 !self:x repeated
        \\1 !a:x leaf
    );
    try batches.step(&store, "s1", comptime fixtures.batch("s2", "join", &.{
        room("!self:x", &.{event("m.space.child", "!self:x", alice, "3", "{}")}),
    }));
    try fixtures.expectWalk(&store, "!self:x", .{},
        \\0 !self:x expanded
        \\1 !a:x leaf
    );

    const length = 5000;
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    try body.writer.writeAll("{\"next_batch\":\"s3\",\"rooms\":{\"join\":{");
    for (0..length) |i| {
        try body.writer.print("{s}\"!{d}:x\":{{\"state\":{{\"events\":[{s},", .{ if (i == 0) "" else ",", i, fixtures.space_create });
        try body.writer.print("{{\"type\":\"m.space.child\",\"state_key\":\"!{d}:x\",\"content\":{{\"via\":[\"x\"]}}}}]}}}}", .{i + 1});
    }
    try body.writer.writeAll("}}}");
    try batches.step(&store, "s2", body.written());
    var result = try spaces.walk(gpa, &store, "!0:x", .{});
    defer result.deinit();
    try std.testing.expectEqual(length + 1, result.nodes.len);
    try std.testing.expectEqual(length, result.nodes[length].depth);
}

test "walk and parents trust only the state of joined rooms" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null, comptime fixtures.batch("s1", "join", &.{
        room("!s:x", &.{ fixtures.space_create, child("!r:x", "1", "") }),
        room("!r:x", &.{ fixtures.room_create, parent("!s:x", alice, "") }),
    }));
    try fixtures.expectParents(&store, "!r:x", &.{"!s:x"}, null);
    try batches.step(&store, "s1", comptime fixtures.batch("s2", "leave", &.{room("!s:x", &.{})}));
    try fixtures.expectWalk(&store, "!s:x", .{}, "0 !s:x leaf");
    try fixtures.expectParents(&store, "!r:x", &.{}, null);
    try batches.step(&store, "s2", comptime "{\"next_batch\":\"s3\",\"rooms\":{\"invite\":{\"!s:x\":{\"invite_state\":{\"events\":[" ++
        fixtures.space_create ++ "," ++ child("!r:x", "1", "") ++ "]}}}}}");
    try fixtures.expectWalk(&store, "!s:x", .{}, "0 !s:x leaf");
    try fixtures.expectParents(&store, "!r:x", &.{}, null);
    try fixtures.expectParents(&store, "!nowhere:x", &.{}, null);
}

fn member(comptime user: []const u8, comptime membership: []const u8) []const u8 {
    return event("m.room.member", user, user, "1", "{\"membership\":\"" ++ membership ++ "\"}");
}

test "parents need a reciprocal link or a sender who may add children" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    const levels = comptime event("m.room.power_levels", "", alice, "1",
        \\{"users":{"@alice:x":100,"@mod:x":50,"@gone:x":100,"@absent:x":100},"events":{"m.space.child":50}}
    );
    const people = comptime [_][]const u8{ fixtures.space_create, levels, member("@mod:x", "join"), member("@low:x", "join"), member("@gone:x", "leave") };
    const claim = ",\"canonical\":true";
    try batches.step(&store, null, comptime fixtures.batch("s1", "join", &.{
        room("!linked:x", &(people ++ .{child("!r:x", "1", "")})),
        room("!mod:x", &people),
        room("!low:x", &people),
        room("!gone:x", &people),
        room("!absent:x", &people),
        room("!removed:x", &(people ++ .{event("m.space.child", "!r:x", alice, "1", "{}")})),
        room("!room:x", &.{ fixtures.room_create, levels, member("@mod:x", "join"), child("!r:x", "1", "") }),
        room("!r:x", &.{
            fixtures.room_create,
            parent("!mod:x", "@mod:x", claim),
            parent("!linked:x", "@low:x", claim),
            parent("!low:x", "@low:x", claim),
            parent("!gone:x", "@gone:x", claim),
            // The state does not say whether the sender is in the space.
            parent("!absent:x", "@absent:x", claim),
            parent("!removed:x", "@low:x", claim),
            // Not a space.
            parent("!room:x", "@mod:x", claim),
            parent("!unknown:x", "@mod:x", claim),
            event("m.space.parent", "bad", "@mod:x", "1", "{\"via\":[\"x\"]}"),
            event("m.space.parent", "!broken:x", "@mod:x", "1", "7"),
        }),
    }));
    try fixtures.expectParents(&store, "!r:x", &.{ "!linked:x", "!mod:x" }, "!linked:x");
    try batches.step(&store, "s1", comptime fixtures.batch("s2", "join", &.{
        room("!linked:x", &.{event("m.space.child", "!r:x", alice, "2", "{}")}),
    }));
    try fixtures.expectParents(&store, "!r:x", &.{"!mod:x"}, "!mod:x");
    // Demoting the sender invalidates the claim.
    try batches.step(&store, "s2", comptime fixtures.batch("s3", "join", &.{
        room("!mod:x", &.{event("m.room.power_levels", "", alice, "2", "{\"users\":{\"@alice:x\":100}}")}),
    }));
    try fixtures.expectParents(&store, "!r:x", &.{}, null);
}

test "local lookups clean up after every allocation failure" {
    var store = SyncStore.init(gpa);
    defer store.deinit();
    try batches.step(&store, null, fixtures.tree);
    try oom.sweep(struct {
        fn run(allocator: std.mem.Allocator, target: *const SyncStore) !void {
            var tree = try spaces.walk(allocator, target, "!root:x", .{});
            defer tree.deinit();
            var found = try spaces.parents(allocator, target, try matrix.UserId.parse(alice), "!b:x");
            found.deinit();
        }
    }.run, .{&store});
}

test "an explicit invalid hierarchy join rule never implies public access" {
    inline for (.{ "null", "7", "\"org.example.future\"" }) |rule| {
        const body = comptime "{\"rooms\":[" ++ summary("!r:x", ",\"children_state\":[],\"join_rule\":" ++ rule) ++ "]}";
        var page = try spaces.parsePage(gpa, body);
        defer page.deinit();
        try std.testing.expectEqual(1, page.rooms.len);
        try std.testing.expectEqual(.unknown, page.rooms[0].join_rule);
    }
}
