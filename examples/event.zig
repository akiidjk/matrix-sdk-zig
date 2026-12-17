const std = @import("std");
const matrix = @import("matrix");

const synthetic_batch =
    \\[
    \\  {
    \\    "type": "m.room.message",
    \\    "event_id": "$msg1:example.org",
    \\    "sender": "@alice:example.org",
    \\    "content": {
    \\      "msgtype": "m.notice",
    \\      "body": ""
    \\    }
    \\  },
    \\  {
    \\    "type": "org.example.status",
    \\    "event_id": "$evt2:example.org",
    \\    "sender": "@bot:example.org",
    \\    "content": {
    \\      "ready": true
    \\    },
    \\    "org.example.seq": 1
    \\  },
    \\  {
    \\    "type": "m.room.message",
    \\    "content": []
    \\  }
    \\]
;

pub fn main(init: std.process.Init) !void {
    var out_buf: [2048]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &out_buf);
    try summarizeBatch(init.gpa, &stdout.interface);
    try stdout.interface.flush();
}

fn summarizeBatch(allocator: std.mem.Allocator, w: *std.Io.Writer) !void {
    var input = synthetic_batch.*;
    // `doc` owns the decoded JSON tree; release it only after all borrowed Event views are done.
    const doc = try matrix.parseJson(allocator, &input);
    defer doc.deinit();

    // Clearing the input buffer demonstrates that `doc` owns its decoded storage.
    @memset(&input, 0);

    for (doc.value.array.items, 0..) |item, index| {
        const event = matrix.Event.fromValue(item) catch |err| {
            try w.print("event {d}: skipped ({t})\n", .{ index, err });
            continue;
        };
        try writeEventSummary(w, index, event);
    }
}

fn writeEventSummary(w: *std.Io.Writer, index: usize, event: matrix.Event) std.Io.Writer.Error!void {
    const event_id = if (event.event_id) |id| id.bytes else "none";
    const sender_server = if (event.sender) |user| user.server.bytes else "none";

    try w.print("event {d}: type={s} id={s} sender_server={s} ", .{
        index,
        event.event_type,
        event_id,
        sender_server,
    });

    switch (event.content) {
        .message => |msg| {
            // Keep message bodies out of logs; inspect only typed metadata here.
            try w.print("content=message(msgtype={s})\n", .{msg.msgtype});
        },
        .unknown => {
            const seq = if (event.raw.object.get("org.example.seq")) |value| switch (value) {
                .number_string => |digits| digits,
                else => "none",
            } else "none";
            try w.print("content=unknown seq={s}\n", .{seq});
        },
    }
}

test "summarizeBatch demonstrates ownership, typed handling and malformed item isolation" {
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try summarizeBatch(std.testing.allocator, &w);
    try std.testing.expectEqualStrings(
        \\event 0: type=m.room.message id=$msg1:example.org sender_server=example.org content=message(msgtype=m.notice)
        \\event 1: type=org.example.status id=$evt2:example.org sender_server=example.org content=unknown seq=1
        \\event 2: skipped (InvalidEvent)
        \\
    , w.buffered());
}

test "summarizeBatch cleans up after every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(failing: std.mem.Allocator) !void {
            var buf: [1024]u8 = undefined;
            var w = std.Io.Writer.fixed(&buf);
            try summarizeBatch(failing, &w);
        }
    }.run, .{});
}
