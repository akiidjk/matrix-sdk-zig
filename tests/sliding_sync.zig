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
    // Default list and subscription always serialize required_state and timeline_limit (Synapse requirement).
    const minimal = try ss.encodeBodyAlloc(allocator, .{
        .lists = &.{.{ .name = "min", .ranges = &.{.{ 0, 9 }} }},
        .room_subscriptions = &.{.{ .room_id = "!sub:example.org" }},
    });
    defer allocator.free(minimal);
    try std.testing.expectEqualStrings(
        \\{"lists":{"min":{"ranges":[[0,9]],"required_state":[],"timeline_limit":0}},"room_subscriptions":{"!sub:example.org":{"required_state":[],"timeline_limit":0}}}
    , minimal);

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
            .to_device = .{ .enabled = true, .since = "td0", .limit = 100 },
            .e2ee = .{ .enabled = true },
            .account_data = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .typing = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .receipts = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
        },
    });
    defer allocator.free(body);
    try std.testing.expectEqualStrings(
        \\{"conn_id":"main","txn_id":"tx1","lists":{"rooms":{"ranges":[[0,19]],"required_state":[["m.room.name",""],["m.room.member","$ME"]],"timeline_limit":20,"include_heroes":true,"filters":{"is_invite":false,"not_room_types":["m.space"]}}},"room_subscriptions":{"!open:example.org":{"required_state":[["*","*"]],"timeline_limit":50}},"extensions":{"to_device":{"enabled":true,"since":"td0","limit":100},"e2ee":{"enabled":true},"account_data":{"enabled":true,"lists":["*"],"rooms":["*"]},"typing":{"enabled":true,"lists":["*"],"rooms":["*"]},"receipts":{"enabled":true,"lists":["*"],"rooms":["*"]}}}
    , body);

    // Pre-I/O request validation rejects invalid conn_id, empty list names, inverted ranges, and to_device limit=0.
    try std.testing.expect(!ss.isValidRequest(.{ .conn_id = "" }));
    try std.testing.expect(!ss.isValidRequest(.{ .conn_id = "12345678901234567" }));
    try std.testing.expect(!ss.isValidRequest(.{ .pos = "" }));
    try std.testing.expect(!ss.isValidRequest(.{ .lists = &.{.{ .name = "", .ranges = &.{.{ 0, 1 }} }} }));
    try std.testing.expect(!ss.isValidRequest(.{ .lists = &.{.{ .name = "a", .ranges = &.{.{ 5, 2 }} }} }));
    try std.testing.expect(!ss.isValidRequest(.{ .extensions = .{ .to_device = .{ .enabled = true, .limit = 0 } } }));

    // Checkpoint round-trip preserves arbitrary characters including embedded NUL, and never collides with `/v3/sync`.
    const encoded = try ss.encodeCheckpointAlloc(allocator, "pos/1\x00&a=b", "td:9\x00%20+x");
    defer allocator.free(encoded);
    try std.testing.expect(ss.isCheckpoint(encoded));
    try std.testing.expectEqual(@as(?[]const u8, null), ss.wireV3Since(encoded));
    var decoded = (try ss.decodeCheckpointAlloc(allocator, encoded)).?;
    defer decoded.deinit(allocator);
    try std.testing.expectEqualStrings("pos/1\x00&a=b", decoded.pos);
    try std.testing.expectEqualStrings("td:9\x00%20+x", decoded.to_device_since.?);

    // Ordinary `/v3/sync` tokens—even literal "msc4186:foo"—stay untouched; leading-NUL tokens round-trip via escape.
    try std.testing.expect(!ss.isCheckpoint("msc4186:literal"));
    try std.testing.expectEqualStrings("msc4186:literal", ss.wireV3Since("msc4186:literal").?);
    const escaped_nul = (try ss.encodeV3CheckpointAlloc(allocator, "\x00msc4186:p=1")).?;
    defer allocator.free(escaped_nul);
    try std.testing.expect(!ss.isCheckpoint(escaped_nul));
    try std.testing.expectEqualStrings("\x00msc4186:p=1", ss.wireV3Since(escaped_nul).?);

    // Malformed checkpoints (duplicate `td`, bad percent encoding, or invalid UTF-8) return null without leaking.
    try std.testing.expectEqual(@as(?ss.Checkpoint, null), try ss.decodeCheckpointAlloc(allocator, ss.checkpoint_prefix ++ "p=1&td=a&td=b"));
    try std.testing.expectEqual(@as(?ss.Checkpoint, null), try ss.decodeCheckpointAlloc(allocator, ss.checkpoint_prefix ++ "p=1&td=%ZZ"));
    try std.testing.expectEqual(@as(?ss.Checkpoint, null), try ss.decodeCheckpointAlloc(allocator, ss.checkpoint_prefix ++ "p=1&td=%FF"));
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
    \\  "lists": { "rooms": { "count": 42, "ops": [{ "op": "SYNC", "range": [0, 0], "room_ids": ["!joined:example.org"] }] }, "invites": { "count": 2 } },
    \\  "rooms": {
    \\    "!joined:example.org": {
    \\      "name": "General",
    \\      "avatar": "mxc://example.org/av",
    \\      "is_dm": false,
    \\      "initial": true,
    \\      "bump_stamp": 9001,
    \\      "num_live": 1,
    \\      "joined_count": 3,
    \\      "invited_count": 1,
    \\      "notification_count": 2,
    \\      "highlight_count": 1,
    \\      "heroes": [{ "user_id": "@bob:example.org", "displayname": "Bob", "avatar_url": "mxc://example.org/bob" }],
    \\      "required_state": [
    \\        { "type": "m.room.name", "state_key": "", "sender": "@alice:example.org", "event_id": "$s2", "origin_server_ts": 200, "content": { "name": "Current Name" } },
    \\        { "type": "m.room.member", "state_key": "@alice:example.org", "sender": "@alice:example.org", "event_id": "$m_join", "origin_server_ts": 200, "content": { "membership": "join" } }
    \\      ],
    \\      "timeline": [
    \\        { "type": "m.room.name", "state_key": "", "sender": "@alice:example.org", "event_id": "$s1_old", "origin_server_ts": 50, "content": { "name": "Historical Name" } },
    \\        { "type": "m.room.member", "state_key": "@alice:example.org", "sender": "@alice:example.org", "event_id": "$m_old_leave", "origin_server_ts": 60, "content": { "membership": "leave" } },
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
    \\    "!knocked:example.org": {
    \\      "initial": true,
    \\      "invite_state": [
    \\        { "type": "m.room.member", "state_key": "@alice:example.org", "sender": "@alice:example.org", "content": { "membership": "knock" } }
    \\      ]
    \\    },
    \\    "!left:example.org": {
    \\      "required_state": [
    \\        { "type": "m.room.encryption", "state_key": "", "sender": "@alice:example.org", "event_id": "$enc", "origin_server_ts": 10, "content": { "algorithm": "m.megolm.v1.aes-sha2" } },
    \\        { "type": "m.room.topic", "state_key": "", "sender": "@alice:example.org", "event_id": "$stale_t", "origin_server_ts": 11, "content": { "topic": "Old pre-leave topic" } },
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
    \\        "!joined:example.org": [{ "type": "m.tag", "content": { "tags": { "m.favourite": {} } } }],
    \\        "!unknown:example.org": [{ "type": "m.tag", "content": {} }]
    \\      }
    \\    },
    \\    "typing": {
    \\      "rooms": {
    \\        "!unknown:example.org": { "type": "m.typing", "content": { "user_ids": ["@bob:example.org"] } }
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
    \\      "unstable_expanded_timeline": true,
    \\      "num_live": 1,
    \\      "notification_count": 5,
    \\      "timeline": [
    \\        { "type": "m.room.name", "state_key": "", "sender": "@alice:example.org", "event_id": "$s0_old", "origin_server_ts": 40, "content": { "name": "Stale Timeline Name" } },
    \\        { "type": "m.room.member", "state_key": "@alice:example.org", "sender": "@alice:example.org", "event_id": "$old_leave_pre", "origin_server_ts": 80, "content": { "membership": "leave" } },
    \\        { "type": "m.room.message", "sender": "@bob:example.org", "event_id": "$m0_older", "origin_server_ts": 90, "content": { "msgtype": "m.text", "body": "older historical" } },
    \\        { "type": "m.room.message", "sender": "@bob:example.org", "event_id": "$m1", "origin_server_ts": 100, "content": { "msgtype": "m.text", "body": "hello" } },
    \\        { "type": "m.room.name", "state_key": "", "sender": "@alice:example.org", "event_id": "$s3_after_pivot", "origin_server_ts": 150, "content": { "name": "Stale After Pivot" } },
    \\        { "type": "m.room.message", "sender": "@bob:example.org", "event_id": "$m2", "origin_server_ts": 200, "content": { "msgtype": "m.text", "body": "second" } }
    \\      ],
    \\      "limited": true,
    \\      "prev_batch": "t_before_m0"
    \\    }
    \\  },
    \\  "extensions": {
    \\    "typing": {
    \\      "rooms": {
    \\        "!joined:example.org": { "type": "m.typing", "content": { "user_ids": ["@bob:example.org"] } },
    \\        "!left:example.org": { "type": "m.typing", "content": { "user_ids": ["@bob:example.org"] } },
    \\        "!invited:example.org": { "type": "m.typing", "content": { "user_ids": ["@bob:example.org"] } }
    \\      }
    \\    },
    \\    "account_data": {
    \\      "rooms": {
    \\        "!left:example.org": [{ "type": "m.tag", "content": { "tags": { "m.lowpriority": {} } } }]
    \\      }
    \\    }
    \\  }
    \\}
;

const third_rejoin_body =
    \\{
    \\  "pos": "fresh_1",
    \\  "lists": { "rooms": { "count": 42 } },
    \\  "rooms": {
    \\    "!joined:example.org": {
    \\      "initial": true
    \\    },
    \\    "!left:example.org": {
    \\      "initial": true,
    \\      "required_state": [
    \\        { "type": "m.room.member", "state_key": "@alice:example.org", "sender": "@alice:example.org", "event_id": "$rejoin", "origin_server_ts": 300, "content": { "membership": "join" } }
    \\      ]
    \\    }
    \\  }
    \\}
;

fn handleLifecycle(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    const base = ss.endpoint_path;
    if (std.mem.eql(u8, target, base ++ "?timeout=0")) {
        const hit = state.target_hits.fetchAdd(1, .acq_rel);
        if (hit == 0) return TestServer.replyJson(w, "200 OK", initial_sliding_body);
        if (hit == 1) return TestServer.replyJson(w, "200 OK", third_rejoin_body);
        return TestServer.replyJson(w, "200 OK", "{\"pos\":\"fresh_2\",\"lists\":{\"rooms\":{\"count\":42}}}");
    }
    if (std.mem.eql(u8, target, base ++ "?timeout=30000&pos=1")) {
        return TestServer.replyJson(w, "200 OK", second_sliding_body);
    }
    if (std.mem.eql(u8, target, base ++ "?timeout=30000&pos=2")) {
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

test "SyncClient.nextSliding handles state_after, knocks, extension-only safety, expanded timelines, resets, restoreFromStore, and fallback" {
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
        .lists = &.{.{ .name = "rooms", .ranges = &.{.{ 0, 29 }}, .timeline_limit = 20 }},
        .extensions = .{
            .to_device = .{ .enabled = true },
            .e2ee = .{ .enabled = true },
            .account_data = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .typing = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .receipts = .{ .enabled = true, .lists = &.{"*"}, .rooms = &.{"*"} },
            .presence = .{ .enabled = true },
        },
    };

    // 1. Initial sync: connection_reset=true, required_state beats older timeline state, knocks stay knocks,
    // unknown extension-only rooms never fabricate joins, RoomMeta preserves Synapse displayname & metadata.
    var first = try client.nextSliding(opts);
    defer first.deinit(allocator);
    try std.testing.expect(first.updated.connection_reset);
    try std.testing.expectEqualStrings("POST", server.lastMethod());
    try std.testing.expect(std.mem.find(u8, server.lastBody(), "\"required_state\":[]") != null);
    try std.testing.expect(std.mem.find(u8, server.lastBody(), "\"timeline_limit\":20") != null);
    try std.testing.expectEqual(@as(?u64, 42), first.updated.listCount("rooms"));
    try std.testing.expectEqual(@as(usize, 1), first.updated.lists[0].ops.len);
    try std.testing.expectEqualStrings("SYNC", first.updated.lists[0].ops[0].op);
    try std.testing.expectEqualStrings("!joined:example.org", first.updated.lists[0].ops[0].room_ids[0]);
    try std.testing.expectEqual(@as(usize, 1), first.updated.update.response.batch().to_device.events.len);
    try std.testing.expectEqual(@as(usize, 1), first.updated.update.response.batch().presence.events.len);
    try std.testing.expectEqual(@as(u64, 49), first.updated.update.response.batch().device_one_time_keys_count.map.get("signed_curve25519").?);
    try std.testing.expectEqualStrings("@bob:example.org", first.updated.update.response.batch().device_lists.changed[0]);
    try std.testing.expectEqualStrings("signed_curve25519", first.updated.update.response.batch().device_unused_fallback_key_types.?[0]);
    const meta = first.updated.roomMeta("!joined:example.org").?;
    try std.testing.expectEqualStrings("General", meta.name.?);
    try std.testing.expectEqualStrings("mxc://example.org/av", meta.avatar.?);
    try std.testing.expectEqual(@as(?u64, 9001), meta.bump_stamp);
    try std.testing.expectEqualStrings("Bob", meta.heroes.?[0].displayname.?);

    const joined = client.store.room("!joined:example.org").?;
    try std.testing.expectEqual(matrix.SyncStore.Membership.join, joined.membership);
    // `required_state` has state_after semantics: "Current Name" must NOT be overwritten by historical "$s1_old".
    try std.testing.expect(std.mem.find(u8, joined.stateEvent("m.room.name", "").?.bytes, "Current Name") != null);
    try std.testing.expect(joined.account_data.get(.{ .event_type = "m.tag" }) != null);
    try std.testing.expect(client.store.account_data.get(.{ .event_type = "m.direct" }) != null);
    try std.testing.expectEqual(@as(u64, 3), joined.joined_member_count);
    try std.testing.expectEqual(@as(u64, 2), joined.notification_count);
    try std.testing.expectEqual(@as(u64, 1), joined.highlight_count);
    try std.testing.expectEqualStrings("@bob:example.org", joined.heroes[0]);
    try std.testing.expectEqual(matrix.SyncStore.Membership.invite, client.store.room("!invited:example.org").?.membership);
    try std.testing.expectEqual(matrix.SyncStore.Membership.knock, client.store.room("!knocked:example.org").?.membership);
    try std.testing.expectEqual(matrix.SyncStore.Membership.leave, client.store.room("!left:example.org").?.membership);
    // Unknown extension-only room must NOT be fabricated into a join.
    try std.testing.expect(client.store.room("!unknown:example.org") == null);

    // 2. Incremental sync: verifies `to_device.since="td_1"` was transmitted in POST body,
    // expanded timeline drops historical prefix (`$old_leave_pre`, `$m0_older`) AND suppresses a new
    // gap because overlap with `$m1` proved continuity, empty `required_state` keeps state_after
    // semantics ("Current Name" survives), partial unread update preserves `highlight_count=1`,
    // and extension-only updates do NOT turn `!left` or `!invited` into joins.
    var second = try client.nextSliding(opts);
    defer second.deinit(allocator);
    try std.testing.expect(!second.updated.connection_reset);
    try std.testing.expect(std.mem.find(u8, server.lastBody(), "\"since\":\"td_1\"") != null);
    try std.testing.expectEqual(@as(usize, 2), second.updated.update.changes.rooms[0].timeline.len);
    try std.testing.expectEqualStrings("$s3_after_pivot", second.updated.update.changes.rooms[0].timeline[0].event_id);
    try std.testing.expectEqualStrings("$m2", second.updated.update.changes.rooms[0].timeline[1].event_id);
    try std.testing.expect(second.updated.update.changes.rooms[0].gap == null);
    try std.testing.expectEqual(matrix.SyncStore.Membership.join, client.store.room("!joined:example.org").?.membership);
    // Even with a state event after the overlap pivot and empty `required_state`, `state_after` preserves "Current Name".
    try std.testing.expect(std.mem.find(u8, client.store.room("!joined:example.org").?.stateEvent("m.room.name", "").?.bytes, "Current Name") != null);
    try std.testing.expectEqual(@as(u64, 5), client.store.room("!joined:example.org").?.notification_count);
    try std.testing.expectEqual(@as(u64, 1), client.store.room("!joined:example.org").?.highlight_count);
    try std.testing.expectEqual(matrix.SyncStore.Membership.leave, client.store.room("!left:example.org").?.membership);
    try std.testing.expect(client.store.room("!left:example.org").?.account_data.get(.{ .event_type = "m.tag" }) != null);
    try std.testing.expectEqual(matrix.SyncStore.Membership.invite, client.store.room("!invited:example.org").?.membership);

    // 3. M_UNKNOWN_POS clears `sliding_pos` while preserving `sliding_to_device_since`.
    var expired = try client.nextSliding(opts);
    defer expired.deinit(allocator);
    try std.testing.expect(expired == .failed and expired.failed.isUnknownPos());
    try std.testing.expect(client.sliding_pos == null);
    try std.testing.expectEqualStrings("td_1", client.sliding_to_device_since.?);

    // 4. Recovery after reset: `connection_reset == true`, `since="td_1"` preserved in POST body,
    // `initial: true` without heroes/counts clears stale heroes, joined/invited and unread counts on `!joined`,
    // and rejoining `!left` clears stale pre-leave topic while preserving permanent `m.room.encryption`.
    var recovered = try client.nextSliding(opts);
    defer recovered.deinit(allocator);
    try std.testing.expect(recovered.updated.connection_reset);
    try std.testing.expect(std.mem.find(u8, server.lastBody(), "\"since\":\"td_1\"") != null);
    try std.testing.expectEqual(@as(usize, 0), client.store.room("!joined:example.org").?.heroes.len);
    try std.testing.expectEqual(@as(u64, 0), client.store.room("!joined:example.org").?.joined_member_count);
    try std.testing.expectEqual(@as(u64, 0), client.store.room("!joined:example.org").?.invited_member_count);
    try std.testing.expectEqual(@as(u64, 0), client.store.room("!joined:example.org").?.notification_count);
    try std.testing.expectEqual(@as(u64, 0), client.store.room("!joined:example.org").?.highlight_count);
    const rejoined = client.store.room("!left:example.org").?;
    try std.testing.expectEqual(matrix.SyncStore.Membership.join, rejoined.membership);
    try std.testing.expect(rejoined.stateEvent("m.room.topic", "") == null);
    try std.testing.expect(rejoined.stateEvent("m.room.encryption", "") != null);

    // 5. Cancellation during long-poll leaves `sliding_pos` and `store` unchanged.
    var future = try io.concurrent(matrix.SyncClient.nextSliding, .{ &client, opts });
    try server.expectCanceledAfterStall(&future, allocator);
    try server.releaseStall();
    try std.testing.expectEqualStrings("fresh_1", client.sliding_pos.?);

    // 6. `restoreFromStore` rolls back both in-memory cursors under `store_mutex` after a downstream failure.
    const committed_cp = try ss.encodeCheckpointAlloc(allocator, "committed_pos", "td_committed");
    defer allocator.free(committed_cp);
    var committed_store = matrix.SyncStore.init(allocator);
    committed_store.next_batch = try allocator.dupe(u8, committed_cp);
    try client.restoreFromStore(io, committed_store);
    try std.testing.expect(client.sliding_pos == null and client.sliding_to_device_since == null);
    var after_restore = try client.nextSliding(opts);
    defer after_restore.deinit(allocator);
    try std.testing.expect(after_restore.updated.connection_reset);
    try std.testing.expect(std.mem.find(u8, server.lastBody(), "\"since\":\"td_committed\"") != null);
    try std.testing.expectEqualStrings("td_committed", client.sliding_to_device_since.?);

    // 7. Falling back to standard `/v3/sync` omits `since` (never leaks MSC4186 checkpoint) and resets sliding pos.
    var fallback = try client.next(.{});
    defer fallback.deinit(allocator);
    try std.testing.expectEqualStrings("v3_s1", client.store.next_batch.?);
    try std.testing.expect(client.sliding_pos == null);
}

fn handleMalformedToDevice(_: std.Io, target: []const u8, w: *std.Io.Writer, state: *TestServer) !bool {
    if (!std.mem.startsWith(u8, target, ss.endpoint_path)) return error.UnexpectedTarget;
    return switch (state.target_hits.fetchAdd(1, .acq_rel)) {
        // Events without next_batch -> invalid_response.
        0 => TestServer.replyJson(w, "200 OK", "{\"pos\":\"1\",\"extensions\":{\"to_device\":{\"events\":[{\"type\":\"m.room_key\",\"content\":{}}]}}}"),
        // Empty next_batch -> invalid_response.
        1 => TestServer.replyJson(w, "200 OK", "{\"pos\":\"1\",\"extensions\":{\"to_device\":{\"next_batch\":\"\",\"events\":[]}}}"),
        // Unsolicited to_device cursor when extension was disabled -> invalid_response.
        else => TestServer.replyJson(w, "200 OK", "{\"pos\":\"1\",\"extensions\":{\"to_device\":{\"next_batch\":\"td_bad\",\"events\":[]}}}"),
    };
}

test "nextSliding rejects malformed and unsolicited to_device responses before mutating state" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var server: TestServer = undefined;
    try server.start(io, handleMalformedToDevice);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var session = try testSession(allocator, &server);
    defer session.deinit(allocator);
    var client = matrix.SyncClient.init(allocator, &http, &session);
    defer client.deinit();

    var bad1 = try client.nextSliding(.{ .extensions = .{ .to_device = .{ .enabled = true } } });
    defer bad1.deinit(allocator);
    try std.testing.expect(bad1 == .failed and bad1.failed == .invalid_response);
    try std.testing.expect(client.store.next_batch == null and client.sliding_pos == null);

    var bad2 = try client.nextSliding(.{ .extensions = .{ .to_device = .{ .enabled = true } } });
    defer bad2.deinit(allocator);
    try std.testing.expect(bad2 == .failed and bad2.failed == .invalid_response);
    try std.testing.expect(client.store.next_batch == null and client.sliding_pos == null);

    var bad3 = try client.nextSliding(.{ .extensions = .{ .to_device = .{ .enabled = false } } });
    defer bad3.deinit(allocator);
    try std.testing.expect(bad3 == .failed and bad3.failed == .invalid_response);
    try std.testing.expect(client.sliding_to_device_since == null);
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

test "num_live prevents non-overlapping historical leave from reclassifying room and preserves prev_batch when unlimited" {
    const allocator = std.testing.allocator;
    const raw = try allocator.dupe(u8,
        \\{"pos":"1","rooms":{"!r:example.org":{
        \\"num_live":1,"limited":false,"prev_batch":"pb_keep",
        \\"timeline":[
        \\{"type":"m.room.member","state_key":"@alice:example.org","sender":"@alice:example.org","event_id":"$old_leave","content":{"membership":"leave"}},
        \\{"type":"m.room.message","sender":"@bob:example.org","event_id":"$live1","content":{"msgtype":"m.text","body":"hi"}}
        \\]}}}
    );
    const doc = try ss.parseBatch(allocator, raw);
    var resp: ss.Response = .{ .body = raw, .doc = doc };
    const cp = try ss.encodeCheckpointAlloc(allocator, "1", null);
    defer allocator.free(cp);
    var sync_resp = try ss.toSyncResponse(allocator, &resp, "@alice:example.org", cp, null);
    defer sync_resp.deinit(allocator);
    const joined = sync_resp.batch().rooms.join.map.get("!r:example.org").?;
    try std.testing.expectEqualStrings("pb_keep", joined.timeline.prev_batch.?);
    try std.testing.expect(!joined.timeline.limited);
}
