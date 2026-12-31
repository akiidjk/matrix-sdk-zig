const std = @import("std");
const matrix = @import("matrix");

test "consumer sees the package version as semantic version data" {
    const version = matrix.version;
    var buffer: [128]u8 = undefined;
    try std.testing.expectEqualStrings(@import("expected").version, try std.fmt.bufPrint(&buffer, "{f}", .{version}));
}

test "UserId borrows the exact localpart and case-sensitive server" {
    const input = "@a+b/c=D:Matrix.org:8448";
    try std.testing.expectError(error.InvalidLocalpart, matrix.UserId.parse(input));
    const id = try matrix.UserId.parse("@a+b/c=d:Matrix.org:8448");
    try std.testing.expectEqualStrings("a+b/c=d", id.localpart);
    try std.testing.expectEqualStrings("Matrix.org:8448", id.server.bytes);
    try std.testing.expect(id.bytes.ptr + 1 == id.localpart.ptr);
}

test "room and event IDs stay opaque with or without a server" {
    _ = try matrix.RoomId.parse("!old:example.org");
    _ = try matrix.RoomId.parse("!new_hash");
    _ = try matrix.EventId.parse("$new_hash");
    _ = try matrix.EventId.parse("$old:example.org");
    try std.testing.expectError(error.InvalidIdentifier, matrix.RoomId.parse("$abc"));
    try std.testing.expectError(error.InvalidIdentifier, matrix.EventId.parse("$"));
    try std.testing.expectError(error.InvalidIdentifier, matrix.EventId.parse("$bad\x00"));
    const alias = try matrix.RoomAlias.parse("#café:[::1]");
    try std.testing.expectEqualStrings("café", alias.localpart);
    try std.testing.expectError(error.InvalidIdentifier, matrix.RoomAlias.parse("#missing"));
    _ = try matrix.DeviceId.parse("DEVICE:123");
}

test "an invalid message leaves its valid neighbors readable" {
    const doc = try matrix.parseJson(std.testing.allocator, @embedFile("fixtures/events.json"));
    defer doc.deinit();
    const events = doc.value.array.items;
    const message = try matrix.Event.fromValue(events[0]);
    try std.testing.expectEqualStrings("Hello\nMatrix", message.content.message.body);
    try std.testing.expectEqualStrings("Alice", message.sender.?.localpart);
    try std.testing.expectEqualStrings("$event:example.org", message.event_id.?.bytes);
    try std.testing.expectError(error.InvalidEvent, matrix.Event.fromValue(events[1]));
    const other = try matrix.Event.fromValue(events[2]);
    try std.testing.expectEqualStrings("org.example.custom", other.event_type);
    try std.testing.expect(other.content == .unknown);
    const encoded = try std.json.Stringify.valueAlloc(std.testing.allocator, other, .{});
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualStrings(
        \\{"type":"org.example.custom","content":{"nested":[true,null,42]},"extra":"keep"}
    , encoded);
}

test "Matrix errors retain status, code, message and extension metadata" {
    const doc = try matrix.parseJson(std.testing.allocator,
        \\{"errcode":"M_LIMIT_EXCEEDED","error":"Too many requests","retry_after_ms":1200,"org.example.id":"abc"}
    );
    defer doc.deinit();
    const failure = try matrix.MatrixError.fromValue(429, doc.value);
    try std.testing.expectEqual(429, failure.status);
    try std.testing.expectEqualStrings("M_LIMIT_EXCEEDED", failure.errcode);
    try std.testing.expectEqualStrings("Too many requests", failure.message);
    try std.testing.expectEqual(1200, failure.retry_after_ms.?);
    try std.testing.expectEqualStrings("abc", failure.raw.object.get("org.example.id").?.string);
}

test "deeply nested remote data is rejected before recursive serialization" {
    const input = @as([300]u8, @splat('[')) ++ @as([300]u8, @splat(']'));
    try std.testing.expectError(error.NestingTooDeep, matrix.parseJson(std.testing.allocator, &input));
}

test "remote fields are checked before building borrowed views" {
    const doc = try matrix.parseJson(std.testing.allocator,
        \\[null,{},{"type":"","content":{}},{"type":"m.room.message","content":[]},{"error":"bad"},{"errcode":"M_BAD_JSON"},{"errcode":"M_LIMIT_EXCEEDED","error":"bad","retry_after_ms":-1}]
    );
    defer doc.deinit();
    for (doc.value.array.items) |invalid| {
        try std.testing.expectError(error.InvalidEvent, matrix.Event.fromValue(invalid));
        try std.testing.expectError(error.InvalidErrorResponse, matrix.MatrixError.fromValue(400, invalid));
    }
}

test "decoding cleans up after every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            const doc = try matrix.parseJson(allocator, @embedFile("fixtures/events.json"));
            defer doc.deinit();
            _ = try matrix.Event.fromValue(doc.value.array.items[0]);
        }
    }.run, .{});
}

test "decoded events survive reuse of the input buffer" {
    var input = "{\"type\":\"org.example.test\",\"content\":{}}".*;
    const doc = try matrix.parseJson(std.testing.allocator, &input);
    defer doc.deinit();
    @memset(&input, 0);
    const event = try matrix.Event.fromValue(doc.value);
    try std.testing.expectEqualStrings("org.example.test", event.event_type);
}

test "malformed and duplicate fields fail without a partial document" {
    try std.testing.expectError(error.UnexpectedEndOfInput, matrix.parseJson(std.testing.allocator, "{"));
    try std.testing.expectError(error.DuplicateField, matrix.parseJson(std.testing.allocator,
        \\{"type":"a","type":"b"}
    ));
}

test "custom server codes do not require a recognized namespace" {
    const doc = try matrix.parseJson(std.testing.allocator,
        \\{"errcode":"ORG.EXAMPLE.DENIED","error":"Not allowed"}
    );
    defer doc.deinit();
    const failure = try matrix.MatrixError.fromValue(403, doc.value);
    try std.testing.expectEqualStrings("ORG.EXAMPLE.DENIED", failure.errcode);
    try std.testing.expect(failure.retry_after_ms == null);
}

test "identifiers serialize as Matrix strings" {
    const ids = .{
        try matrix.UserId.parse("@a:example.org"),
        try matrix.ServerName.parse("[::1]:443"),
        try matrix.RoomId.parse("!r:example.org"),
        try matrix.RoomAlias.parse("#chat:example.org"),
        try matrix.EventId.parse("$x"),
        try matrix.DeviceId.parse("DEV"),
    };
    const encoded = try std.json.Stringify.valueAlloc(std.testing.allocator, ids, .{});
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualStrings(
        \\["@a:example.org","[::1]:443","!r:example.org","#chat:example.org","$x","DEV"]
    , encoded);
}

test {
    _ = @import("http.zig");
    _ = @import("http_stream.zig");
    _ = @import("retry.zig");
    _ = @import("discovery.zig");
    _ = @import("auth.zig");
    _ = @import("oauth.zig");
    _ = @import("qr_login.zig");
    _ = @import("register.zig");
    _ = @import("send.zig");
    _ = @import("outbox.zig");
    _ = @import("sync.zig");
    _ = @import("sync_store.zig");
    _ = @import("sync_client.zig");
    _ = @import("messages.zig");
    _ = @import("rooms.zig");
    _ = @import("encrypted_media.zig");
    _ = @import("media_cache.zig");
    _ = @import("media.zig");
    _ = @import("relations.zig");
    _ = @import("formatted_text.zig");
    _ = @import("community_events.zig");
    _ = @import("spaces.zig");
    _ = @import("directory.zig");
    _ = @import("memory.zig");
    _ = @import("notifications.zig");
    _ = @import("search.zig");
    _ = @import("push_rules.zig");
    _ = @import("calls.zig");
    _ = @import("openid.zig");
    _ = @import("delayed_events.zig");
    _ = @import("rtc.zig");
    _ = @import("rtc_membership.zig");
    _ = @import("sticky.zig");
    _ = @import("permissions.zig");
    _ = @import("profile.zig");
    _ = @import("devices.zig");
    _ = @import("presence.zig");
    _ = @import("account.zig");
    _ = @import("report.zig");
    _ = @import("sliding_sync.zig");
    _ = @import("bot.zig");
}

test "typed views distinguish omitted fields from null and reject byte arrays as strings" {
    const doc = try matrix.parseJson(std.testing.allocator,
        \\[{"type":"x","content":{},"sender":null},{"type":"x","content":{},"event_id":null},{"type":"m.room.message","content":{"body":[65],"msgtype":"m.text"}},{"errcode":"M_UNKNOWN","error":[65]},{"errcode":"M_UNKNOWN","error":"","retry_after_ms":null},{"errcode":"M_UNKNOWN","error":"","retry_after_ms":"42"}]
    );
    defer doc.deinit();
    for (doc.value.array.items[0..3]) |value| try std.testing.expectError(error.InvalidEvent, matrix.Event.fromValue(value));
    for (doc.value.array.items[3..]) |value| try std.testing.expectError(error.InvalidErrorResponse, matrix.MatrixError.fromValue(400, value));
}

test "consumer can import the bot module" {
    _ = @import("matrix_bot");
}
