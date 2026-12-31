const std = @import("std");
const matrix = @import("matrix");
const TestServer = @import("support/TestServer.zig");
const ss = matrix.sliding_sync;

fn testSession(allocator: std.mem.Allocator, server: *TestServer) !matrix.auth.Session {
    var buf: [64]u8 = undefined;
    return .init(allocator, .{
        .base_url = try server.url(&buf, ""),
        .scheme_policy = .allow_loopback_http,
        .user_id = "@alice:example.org",
        .access_token = "synthetic",
    });
}

test "sliding sync request encoding, validation, and checkpoint round-trip" {
    const allocator = std.testing.allocator;
    const body = try ss.encodeBodyAlloc(allocator, .{
        .conn_id = "main",
        .txn_id = "tx1",
        .lists = &.{.{
            .name = "rooms",
            .ranges = &.{.{ 0, 19 }},
            .required_state = &.{ .{ .event_type = "m.room.name", .state_key = "" }, .{ .event_type = "m.room.member", .state_key = "$ME" } },
            .timeline_limit = 20,
            .include_heroes = true,
            .filters = .{ .is_invite = false, .not_room_types = &.{"m.space"} },
        }},
        .room_subscriptions = &.{.{
            .room_id = "!open:example.org",
            .required_state = &.{.{ .event_type = "*", .state_key = "*" }},
            .timeline_limit = 50,
        }},
        .extensions = .{
            .to_device = .{ .enabled = true, .since = "td0" },
            .e2ee = .{ .enabled = true },
            .account_data = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .typing = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .receipts = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
        },
    });
    defer allocator.free(body);
    try std.testing.expectEqualStrings(
        \\{"conn_id":"main","txn_id":"tx1","lists":{"rooms":{"ranges":[[0,19]],"required_state":[["m.room.name",""],["m.room.member","$ME"]],"timeline_limit":20,"include_heroes":true,"filters":{"is_invite":false,"not_room_types":["m.space"]}}},"room_subscriptions":{"!open:example.org":{"required_state":[["*","*"]],"timeline_limit":50}},"extensions":{"to_device":{"enabled":true,"since":"td0"},"e2ee":{"enabled":true},"account_data":{"enabled":true,"lists":["*"],"rooms":["*"]},"typing":{"enabled":true,"lists":["*"],"rooms":["*"]},"receipts":{"enabled":true,"lists":["*"],"rooms":["*"]}}}
    , body);

    // Pre-I/O request validation rejects invalid conn_id, empty list names, and inverted ranges.
    try std.testing.expect(!ss.isValidRequest(.{ .conn_id = "" }));
    try std.testing.expect(!ss.isValidRequest(.{ .conn_id = "12345678901234567" }));
    try std.testing.expect(!ss.isValidRequest(.{ .pos = "" }));
    try std.testing.expect(!ss.isValidRequest(.{ .lists = &.{.{ .name = "", .ranges = &.{.{ 0, 1 }} }} }));
    try std.testing.expect(!ss.isValidRequest(.{ .lists = &.{.{ .name = "a", .ranges = &.{.{ 5, 2 }} }} }));

    // Checkpoint round-trip preserves arbitrary characters in `pos` and `to_device_since`.
    const encoded = try ss.encodeCheckpointAlloc(allocator, "pos/1&a=b", "td:9%20+x");
    defer allocator.free(encoded);
    try std.testing.expect(ss.isCheckpoint(encoded));
    var decoded = (try ss.decodeCheckpointAlloc(allocator, encoded)).?;
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("pos/1&a=b", decoded.pos);
    try std.testing.expectEqualStrings("td:9%20+x", decoded.to_device_since.?);
    try std.testing.expect(!ss.isCheckpoint("s123_v3"));
    try std.testing.expectEqual(@as(?ss.Checkpoint, null), try ss.decodeCheckpointAlloc(allocator, "s123_v3"));
}

test "Versions.supportsSlidingSync detects org.matrix.simplified_msc3575" {
    const allocator = std.testing.allocator;
    const enabled = try matrix.discovery.parseVersions(
        allocator,
        \\{"versions":["v1.11"],"unstable_features":{"org.matrix.simplified_msc3575":true}}
    ,
        4096,
    );
    var v1 = enabled;
    defer v1.deinit(allocator);
    try std.testing.expect(v1.supportsSlidingSync());

    const disabled = try matrix.discovery.parseVersions(
        allocator,
        \\{"versions":["v1.11"],"unstable_features":{"org.matrix.simplified_msc3575":false}}
    ,
        4096,
    );
    var v2 = disabled;
    defer v2.deinit(allocator);
    try std.testing.expect(!v2.supportsSlidingSync());
}

const initial_sliding_body =
    \\{
    \\  "pos": "1",
    \\  "lists": { "rooms": { "count": 42 }, "invites": { "count": 1 } },
    \\  "rooms": {
    \\    "!joined:example.org": {
    \\      "initial": true,
    \\      "joined_count": 3,
    \\      "invited_count": 1,
    \\      "notification_count": 2,
    \\      "highlight_count": 1,
    \\      "heroes": [{ "user_id": "@bob:example.org", "name": "Bob" }],
    \\      "required_state": [
    \\        { "type": "m.room.name", "state_key": "", "sender": "@alice:example.org", "event_id": "$s1", "origin_server_ts": 1, "content": { "name": "General" } }
    \\      ],
    \\      "timeline": [
    \\        { "type": "m.room.message", "sender": "@bob:example.org", "event_id": "$m1", "origin_server_ts": 100, "content": { "msgtype": "m.text", "body": "hello" } }
    \\      ],
    \\      "limited": true,
    \\      "prev_batch": "t100"
    \\    },
    \\    "!invited:example.org": {
    \\      "initial": true,
    \\      "invite_state": [
    \\        { "type": "m.room.member", "state_key": "@alice:example.org", "sender": "@bob:example.org", "content": { "membership": "invite" } }
    \\      ]
    \\    },
    \\    "!left:example.org": {
    \\      "required_state": [
    \\        { "type": "m.room.member", "state_key": "@alice:example.org", "sender": "@alice:example.org", "event_id": "$l1", "origin_server_ts": 50, "content": { "membership": "leave" } }
    \\      ]
    \\    }
    \\  },
    \\  "extensions": {
    \\    "to_device": {
    \\      "next_batch": "td_1",
    \\      "events": [{ "type": "m.room_key", "sender": "@bob:example.org", "content": {} }]
    \\    },
    \\    "e2ee": {
    \\      "device_lists": { "changed": ["@bob:example.org"], "left": [] },
    \\      "device_one_time_keys_count": { "signed_curve25519": 49 },
    \\      "device_unused_fallback_key_types": ["signed_curve25519"]
    \\    },
    \\    "account_data": {
    \\      "global": [{ "type": "m.direct", "content": {} }],
    \\      "rooms": {
    \\        "!joined:example.org": [{ "type": "m.tag", "content": { "tags": { "m.favourite": {} } } }]
    \\      }
    \\    },
    \\    "typing": {
    \\      "rooms": {
    \\        "!ephemeral:example.org": { "type": "m.typing", "content": { "user_ids": ["@bob:example.org"] } }
    \\      }
    \\    },
    \\    "receipts": {
    \\      "rooms": {
    \\        "!joined:example.org": { "type": "m.receipt", "content": {} }
    \\      }
    \\    },
    \\    "presence": {
    \\      "events": [{ "type": "m.presence", "sender": "@bob:example.org", "content": { "presence": "online" } }]
    \\    }
    \\  }
    \\}
;

const second_sliding_body =
    \\{
    \\  "pos": "2",
    \\  "lists": { "rooms": { "count": 42 } },
    \\  "rooms": {
    \\    "!joined:example.org": {
    \\      "timeline": [
    \\        { "type": "m.room.message", "sender": "@bob:example.org", "event_id": "$m2", "origin_server_ts": 200, "content": { "msgtype": "m.text", "body": "second" } }
    \\      ],
    \\      "limited": true,
    \\      "prev_batch": "t200"
    \\    }
    \\  }
    \\}
;

fn handleLifecycle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const base = ss.endpoint_path;
    if (std.mem.eql(u8, target, base ++ "?timeout=0")) {
        const hit = state.target_hits.fetchAdd(1, .acq_rel);
        // Hit 0: initial sync; Hit 2: recovery after M_UNKNOWN_POS; Hit 3: restarted client restoring td_1.
        if (hit == 0) return TestServer.replyJson(w, "200 OK", initial_sliding_body);
        return TestServer.replyJson(w, "200 OK", "{\"pos\":\"fresh_1\",\"lists\":{\"rooms\":{\"count\":42}}}");
    }
    if (std.mem.eql(u8, target, base ++ "?timeout=30000&pos=1")) {
        return TestServer.replyJson(w, "200 OK", second_sliding_body);
    }
    if (std.mem.eql(u8, target, base ++ "?timeout=30000&pos=2")) {
        // Expire the connection to test M_UNKNOWN_POS recovery.
        return TestServer.replyJson(w, "400 Bad Request", "{\"errcode\":\"M_UNKNOWN_POS\",\"error\":\"Expired connection\"}");
    }
    if (std.mem.eql(u8, target, base ++ "?timeout=30000&pos=fresh_1")) {
        state.stall();
        return false;
    }
    if (std.mem.eql(u8, target, "/_matrix/client/v3/sync?timeout=0&use_state_after=true")) {
        return TestServer.replyJson(w, "200 OK", "{\"next_batch\":\"v3_s1\"}");
    }
    return error.UnexpectedTarget;
}

test "SyncClient.nextSliding syncs rooms, extensions, M_UNKNOWN_POS recovery, restart, fallback and cancellation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, handleLifecycle);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try testSession(allocator, &server);
    defer session.deinit(allocator);
    var client = matrix.SyncClient.init(allocator, &http, &session);
    defer client.deinit();

    const opts: matrix.SyncClient.SlidingNextOptions = .{
        .lists = &.{.{ .name = "rooms", .ranges = &.{.{ 0, 29 }} }},
        .extensions = .{
            .to_device = .{ .enabled = true },
            .e2ee = .{ .enabled = true },
            .account_data = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .typing = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .receipts = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .presence = .{ .enabled = true },
        },
    };

    // 1. Initial sync populates joined/invited/left rooms, extensions, heroes, counts, and list totals.
    var first = try client.nextSliding(opts);
    defer first.deinit(allocator);
    try std.testing.expectEqual(@as(?u64, 42), first.updated.listCount("rooms"));
    try std.testing.expectEqual(@as(?u64, 1), first.updated.listCount("invites"));
    try std.testing.expectEqual(@as(usize, 1), first.updated.update.response.batch().to_device.events.len);
    try std.testing.expectEqual(@as(usize, 1), first.updated.update.response.batch().presence.events.len);
    try std.testing.expectEqual(@as(u64, 49), first.updated.update.response.batch().device_one_time_keys_count.map.get("signed_curve25519").?);
    try std.testing.expectEqualStrings("@bob:example.org", first.updated.update.response.batch().device_lists.changed[0]);
    try std.testing.expectEqualStrings("signed_curve25519", first.updated.update.response.batch().device_unused_fallback_key_types.?[0]);
    // Extension-only typing room is delivered in `rooms.join`.
    const eph = first.updated.update.response.batch().rooms.join.map.get("!ephemeral:example.org").?;
    try std.testing.expectEqual(@as(usize, 1), eph.ephemeral.events.len);
    // SyncStore holds joined, invited, left rooms and global/room account data.
    const joined = client.store.room("!joined:example.org").?;
    try std.testing.expectEqual(matrix.SyncStore.Membership.join, joined.membership);
    try std.testing.expectEqual(@as(u64, 3), joined.joined_member_count);
    try std.testing.expectEqual(@as(u64, 2), joined.notification_count);
    try std.testing.expectEqual(@as(u64, 1), joined.highlight_count);
    try std.testing.expectEqualStrings("@bob:example.org", joined.heroes[0]);
    try std.testing.expect(joined.account_data.get(.{ .event_type = "m.tag" }) != null);
    try std.testing.expect(client.store.account_data.get(.{ .event_type = "m.direct" }) != null);
    try std.testing.expectEqual(matrix.SyncStore.Membership.invite, client.store.room("!invited:example.org").?.membership);
    try std.testing.expectEqual(matrix.SyncStore.Membership.leave, client.store.room("!left:example.org").?.membership);
    try std.testing.expectEqualStrings("1", client.sliding_pos.?);
    try std.testing.expectEqualStrings("td_1", client.sliding_to_device_since.?);

    // 2. Second sync sends pos=1 & timeout=30000; limited timeline produces empty `gap.from` (never msc4186:).
    var second = try client.nextSliding(opts);
    defer second.deinit(allocator);
    try std.testing.expectEqualStrings("2", client.sliding_pos.?);
    try std.testing.expectEqualStrings("td_1", client.sliding_to_device_since.?);
    const gap = second.updated.update.changes.rooms[0].gap.?;
    try std.testing.expectEqualStrings("", gap.from);
    try std.testing.expectEqualStrings("t200", gap.to.?);

    // 3. M_UNKNOWN_POS clears `sliding_pos` while preserving `sliding_to_device_since`.
    var expired = try client.nextSliding(opts);
    defer expired.deinit(allocator);
    try std.testing.expect(expired == .failed);
    try std.testing.expect(expired.failed.isUnknownPos());
    try std.testing.expect(client.sliding_pos == null);
    try std.testing.expectEqualStrings("td_1", client.sliding_to_device_since.?);

    // 4. Recovery opens a fresh connection (`pos=null`, `timeout=0`) while preserving `to_device.since = "td_1"`.
    var recovered = try client.nextSliding(opts);
    defer recovered.deinit(allocator);
    try std.testing.expectEqualStrings("fresh_1", client.sliding_pos.?);
    try std.testing.expectEqualStrings("td_1", client.sliding_to_device_since.?);

    // 5. Cancellation during long-poll leaves `sliding_pos` and `store` unchanged.
    var future = try io.concurrent(matrix.SyncClient.nextSliding, .{ &client, opts });
    try server.expectCanceledAfterStall(&future, allocator);
    try server.releaseStall();
    try std.testing.expectEqualStrings("fresh_1", client.sliding_pos.?);

    // 6. Restarted client with persisted MSC4186 checkpoint restores `to_device.since` automatically.
    var restarted = matrix.SyncClient.init(allocator, &http, &session);
    defer restarted.deinit();
    restarted.store.next_batch = try allocator.dupe(u8, client.store.next_batch.?);
    var after_restart = try restarted.nextSliding(opts);
    defer after_restart.deinit(allocator);
    try std.testing.expectEqualStrings("td_1", restarted.sliding_to_device_since.?);

    // 7. Falling back to standard `/v3/sync` omits `since` (never leaks `msc4186:` checkpoint) and resets sliding pos.
    var fallback = try client.next(.{});
    defer fallback.deinit(allocator);
    try std.testing.expectEqualStrings("v3_s1", client.store.next_batch.?);
    try std.testing.expect(client.sliding_pos == null);
}

fn handleUnsupported(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
    if (std.mem.startsWith(u8, target, ss.endpoint_path)) {
        return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Unrecognized request\"}");
    }
    return error.UnexpectedTarget;
}

test "sliding sync classifies 404 M_UNRECOGNIZED as unsupported for fallback" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, handleUnsupported);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try testSession(allocator, &server);
    defer session.deinit(allocator);
    var client = matrix.SyncClient.init(allocator, &http, &session);
    defer client.deinit();

    var out = try client.nextSliding(.{ .lists = &.{.{ .name = "rooms", .ranges = &.{.{ 0, 9 }} }} });
    defer out.deinit(allocator);
    try std.testing.expect(out == .failed);
    try std.testing.expect(out.failed.isUnsupported());
    try std.testing.expect(!out.failed.isUnknownPos());
}

fn handleInitialOnly(_: std.Io, target: []const u8, w: *std.Io.Writer, _: *TestServer) !bool {
    if (std.mem.startsWith(u8, target, ss.endpoint_path)) {
        return TestServer.replyJson(w, "200 OK", initial_sliding_body);
    }
    return error.UnexpectedTarget;
}

test "nextSliding cleans up after every allocation failure" {
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, handleInitialOnly);
    defer server.deinit();
    var http = matrix.HttpClient.init(std.testing.allocator, io);
    defer http.deinit();
    var session = try testSession(std.testing.allocator, &server);
    defer session.deinit(std.testing.allocator);
    const opts: matrix.SyncClient.SlidingNextOptions = .{
        .lists = &.{.{ .name = "rooms", .ranges = &.{.{ 0, 9 }} }},
        .extensions = .{ .to_device = .{ .enabled = true }, .e2ee = .{ .enabled = true }, .account_data = .{ .enabled = true }, .typing = .{ .enabled = true }, .receipts = .{ .enabled = true }, .presence = .{ .enabled = true } },
    };
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        {
            var client = matrix.SyncClient.init(failing.allocator(), &http, &session);
            defer client.deinit();
            if (client.nextSliding(opts)) |outcome| {
                var owned = outcome;
                owned.deinit(failing.allocator());
                try std.testing.expect(!failing.has_induced_failure);
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(client.store.next_batch == null);
                try std.testing.expect(client.sliding_pos == null);
            }
        }
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) break;
    }
    try std.testing.expect(fail_index > 0);
}
