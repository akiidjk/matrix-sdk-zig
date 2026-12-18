const std = @import("std");
const matrix = @import("matrix");
const sync = matrix.sync;

const full_body = @embedFile("fixtures/sync_response.json");

test "parseBatch decodes every v1.19 section" {
    const doc = try sync.parseBatch(std.testing.allocator, full_body);
    defer doc.deinit();
    const batch = doc.value;
    try std.testing.expectEqualStrings("s72595_4483_1934", batch.next_batch.bytes);
    try std.testing.expectEqual(1, batch.presence.events.len);
    try std.testing.expectEqual(1, batch.account_data.events.len);
    try std.testing.expectEqual(1, batch.to_device.events.len);
    try std.testing.expectEqualStrings("@alice:example.com", batch.device_lists.changed[0].bytes);
    try std.testing.expectEqualStrings("@bob:example.com", batch.device_lists.left[0].bytes);
    try std.testing.expectEqual(20, batch.device_one_time_keys_count.map.get("signed_curve25519").?.value);
    try std.testing.expectEqualStrings("signed_curve25519", batch.device_unused_fallback_key_types.?[0].bytes);

    const joined = batch.rooms.join.map.get("!726s6s6q:example.com").?;
    try std.testing.expectEqual(2, joined.summary.@"m.heroes".?.len);
    try std.testing.expectEqual(2, joined.summary.@"m.joined_member_count".?.value);
    try std.testing.expectEqual(0, joined.summary.@"m.invited_member_count".?.value);
    try std.testing.expectEqual(1, joined.state.events.len);
    try std.testing.expect(joined.state_after == null);
    try std.testing.expect(joined.timeline.limited);
    try std.testing.expectEqualStrings("t34-23535_0_0", joined.timeline.prev_batch.?.bytes);
    try std.testing.expectEqual(1, joined.ephemeral.events.len);
    try std.testing.expectEqual(1, joined.account_data.events.len);
    try std.testing.expectEqual(5, joined.unread_notifications.?.notification_count.value);
    try std.testing.expectEqual(3, joined.unread_thread_notifications.map.get("$threadroot").?.highlight_count.value);

    var message = try joined.timeline.events[1].decode(std.testing.allocator);
    defer message.deinit();
    try std.testing.expectEqualStrings("This is an example text message", message.value.content.message.body);
    try std.testing.expect(message.value.state_key == null);

    var name = try batch.rooms.invite.map.get("!696r7674:example.com").?.invite_state.events[0].decode(std.testing.allocator);
    defer name.deinit();
    try std.testing.expectEqualStrings("", name.value.state_key.?);

    try std.testing.expectEqual(1, batch.rooms.knock.map.get("!223asd456:example.com").?.knock_state.events.len);
    // An empty state_after is distinct from an absent one.
    try std.testing.expectEqual(0, batch.rooms.leave.map.get("!left:example.com").?.state_after.?.events.len);
}

test "parseBatch needs only next_batch" {
    const doc = try sync.parseBatch(std.testing.allocator, "{\"next_batch\":\"s1\"}");
    defer doc.deinit();
    try std.testing.expectEqual(0, doc.value.rooms.join.map.count());
    try std.testing.expect(doc.value.device_unused_fallback_key_types == null);
}

test "hostile events cannot make a batch unreadable" {
    const deep = "{\"type\":\"x\",\"content\":{\"a\":" ++ @as([300]u8, @splat('[')) ++ @as([300]u8, @splat(']')) ++ "}}";
    const body = "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"events\":[ " ++ deep ++
        " , {\"type\":\"x\",\"type\":\"y\",\"content\":{}}, 7, null, {\"type\":\"ok\",\"content\":{}}]}}}}}";
    const doc = try sync.parseBatch(std.testing.allocator, body);
    defer doc.deinit();
    const events = doc.value.rooms.join.map.get("!r").?.timeline.events;
    try std.testing.expectEqual(5, events.len);
    try std.testing.expectEqualStrings(deep, events[0].bytes);
    for (events[0..4]) |event| try std.testing.expectError(error.InvalidEvent, event.decode(std.testing.allocator));
    var ok = try events[4].decode(std.testing.allocator);
    defer ok.deinit();
    try std.testing.expectEqualStrings("ok", ok.value.event_type);
}

test "parseBatch rejects malformed envelopes" {
    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"next_batch\":\"\"}",
        "{\"next_batch\":[65]}",
        "{\"next_batch\":\"s\",\"next_batch\":\"t\"}",
        "{\"next_batch\":\"s\"} trailing",
        "{\"next_batch\":\"s\",\"rooms\":[]}",
        "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r\":{\"timeline\":{\"limited\":\"yes\"}}}}}",
        "{\"next_batch\":\"s\",\"device_one_time_keys_count\":{\"a\":-1}}",
        "{\"next_batch\":\"s\",\"device_one_time_keys_count\":{\"a\":\"1\"}}",
        "{\"next_batch\":\"s\",\"to_device\":{\"events\":[{]}}",
    }) |body| try std.testing.expectError(error.InvalidSyncResponse, sync.parseBatch(std.testing.allocator, body));
}

test "a redacted message keeps its envelope" {
    const raw: sync.RawEvent = .{ .bytes =
        \\{"type":"m.room.message","event_id":"$r","sender":"@a:example.org","content":{},"unsigned":{"redacted_because":{}}}
    };
    var event = try raw.decode(std.testing.allocator);
    defer event.deinit();
    try std.testing.expect(event.value.content == .unknown);
    try std.testing.expectEqualStrings("$r", event.value.event_id.?.bytes);
}

test "batch and event decoding clean up after every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            const doc = try sync.parseBatch(allocator, full_body);
            defer doc.deinit();
            var event = try doc.value.account_data.events[0].decode(allocator);
            defer event.deinit();
        }
    }.run, .{});
}
