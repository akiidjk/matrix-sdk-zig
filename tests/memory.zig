//! A small response must not make a parser take much more memory than it sent.
const std = @import("std");
const matrix = @import("matrix");
const gpa = std.testing.allocator;

const Peak = struct {
    used: usize = 0,
    peak: usize = 0,

    fn allocator(self: *Peak) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }

    fn add(self: *Peak, len: usize) void {
        self.used += len;
        self.peak = @max(self.peak, self.used);
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Peak = @ptrCast(@alignCast(ctx));
        const ptr = gpa.rawAlloc(len, alignment, ra) orelse return null;
        self.add(len);
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *Peak = @ptrCast(@alignCast(ctx));
        if (!gpa.rawResize(memory, alignment, new_len, ra)) return false;
        self.used -= memory.len;
        self.add(new_len);
        return true;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *Peak = @ptrCast(@alignCast(ctx));
        self.used -= memory.len;
        gpa.rawFree(memory, alignment, ra);
    }
};

const hostile_bytes = 2 * 1024 * 1024;

/// `head`, then items of `format` with a counter until 2 MiB, then `tail`.
fn repeated(comptime head: []const u8, comptime format: []const u8, comptime tail: []const u8) ![]u8 {
    var body: std.Io.Writer.Allocating = .init(gpa);
    errdefer body.deinit();
    try body.writer.writeAll(head);
    var i: u32 = 0;
    while (body.written().len < hostile_bytes) : (i += 1) {
        if (i != 0) try body.writer.writeByte(',');
        try body.writer.print(format, .{i});
    }
    try body.writer.writeAll(tail);
    return body.toOwnedSlice();
}

fn expectRefused(expected: anyerror, comptime parse: anytype, body: []u8) !void {
    defer gpa.free(body);
    var peak: Peak = .{};
    if (parse(peak.allocator(), body)) |parsed| {
        var accepted = parsed;
        accepted.deinit();
        std.debug.print("accepted with a peak of {d} MiB\n", .{peak.peak >> 20});
        return error.TestUnexpectedResult;
    } else |err| try std.testing.expectEqual(expected, @as(anyerror, err));
    try std.testing.expectEqual(0, peak.used);
    try std.testing.expect(peak.peak <= 48 * 1024 * 1024);
}

test "a response of minimal entries is refused instead of exhausting memory" {
    const list = "{{\"a\":[{d}]}}";
    try expectRefused(error.InvalidSyncResponse, matrix.sync.parseBatch, try repeated("{\"next_batch\":\"s\",\"rooms\":{\"join\":{", "\"{x}\":{{}}", "}}}"));
    try expectRefused(error.InvalidSearchResponse, matrix.search.parsePage, try repeated("{\"search_categories\":{\"room_events\":{\"results\":[", "{{\"rank\":{d}}}", "]}}}"));
    try expectRefused(error.InvalidHierarchyResponse, matrix.spaces.parsePage, try repeated("{\"rooms\":[", list, "]}"));
    try expectRefused(error.InvalidDirectoryResponse, matrix.directory.parsePage, try repeated("{\"chunk\":[", list, "]}"));
    try expectRefused(error.InvalidNotificationsResponse, matrix.notifications.parsePage, try repeated("{\"notifications\":[", "{{\"room_id\":\"!{d}\",\"event\":{{}},\"actions\":[{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}}],\"read\":true,\"ts\":1}}", "]}"));
    try expectRefused(error.ValueTooLong, matrix.parseJson, try repeated("[", "{{\"\":{d}}}", "]"));
}

test "a large ordinary sync response is accepted" {
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    const w = &body.writer;
    try w.writeAll("{\"next_batch\":\"s\",\"rooms\":{\"join\":{");
    for (0..20_000) |room| {
        if (room != 0) try w.writeByte(',');
        try w.print("\"!{d}:example.org\":{{\"summary\":{{\"m.joined_member_count\":2}},\"state\":{{\"events\":[]}},\"timeline\":{{\"limited\":true,\"prev_batch\":\"p\",\"events\":[", .{room});
        for (0..4) |event| {
            if (event != 0) try w.writeByte(',');
            try w.print("{{\"type\":\"m.room.message\",\"event_id\":\"${d}\",\"sender\":\"@a:example.org\",\"origin_server_ts\":1,\"content\":{{\"msgtype\":\"m.text\",\"body\":\"synthetic\"}}}}", .{event});
        }
        try w.writeAll("]},\"unread_notifications\":{\"notification_count\":1}}");
    }
    try w.writeAll("}}}");
    const doc = try matrix.sync.parseBatch(gpa, body.written());
    defer doc.deinit();
    try std.testing.expectEqual(20_000, doc.value.rooms.join.map.count());
}
