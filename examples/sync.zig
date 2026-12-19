const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;

/// Saves an account to a database and prints event counts until interrupted. A later run resumes from the last saved batch.
/// Never prints room IDs, senders or content.
pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 4) {
        std.debug.print("usage: example-sync <homeserver-url> <user-id> <database> < access-token-file\n", .{});
        return 2;
    }

    // Read the token from stdin so it stays out of argv and shell history.
    var token_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &token_buf);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const len = try stdin.interface.readSliceShort(&token_buf);

    var session = matrix.auth.Session.init(gpa, .{
        .base_url = args[1],
        .scheme_policy = .https_only,
        .user_id = args[2],
        .access_token = std.mem.trimEnd(u8, token_buf[0..len], "\r\n"),
    }) catch |err| {
        std.debug.print("error: {t}\n", .{err});
        return 2;
    };
    defer session.deinit(gpa);

    var http = matrix.HttpClient.init(gpa, init.io);
    defer http.deinit();

    var who = try session.whoami(&http, gpa, .{});
    defer who.deinit(gpa);
    if (who == .failed) {
        std.debug.print("error: whoami failed ({t})\n", .{who.failed});
        return 1;
    }
    var db = try Store.open(init.io, gpa, args[3], .{
        .user_id = who.authenticated.user_id,
        .device_id = who.authenticated.device_id orelse return error.MissingDevice,
    });
    defer db.close();

    var client = matrix.SyncClient.init(gpa, &http, &session);
    defer client.deinit();
    client.store = try db.load(gpa);

    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &out_buf);
    while (true) {
        var outcome = try client.next(.{
            .filter = "{\"room\":{\"state\":{\"lazy_load_members\":true}}}",
            .set_presence = .offline,
        });
        defer outcome.deinit(gpa);
        switch (outcome) {
            .updated => |update| {
                // Save first: the next request makes the server delete the to-device messages of this batch.
                // They stay in `db.toDevice` until something can process them.
                try db.save(gpa, update.changes);
                try writeSummary(&stdout.interface, update.changes);
                try stdout.interface.flush();
            },
            .failed => |reason| {
                // `next` already retried transient failures. A long-running client would wait and continue.
                std.debug.print("error: sync failed ({t})\n", .{reason});
                return 1;
            },
        }
    }
}

fn writeSummary(w: *std.Io.Writer, changes: matrix.SyncStore.Changes) std.Io.Writer.Error!void {
    var events: usize = 0;
    var gaps: usize = 0;
    for (changes.rooms) |room| {
        events += room.timeline.len;
        gaps += @intFromBool(room.gap != null);
    }
    try w.print("rooms={d} new_events={d} gaps={d} malformed={d}\n", .{ changes.rooms.len, events, gaps, changes.malformed_events });
}

test "the summary counts rooms, events and gaps" {
    const allocator = std.testing.allocator;
    var store = matrix.SyncStore.init(allocator);
    defer store.deinit();
    const doc = try matrix.sync.parseBatch(allocator,
        \\{"next_batch":"s1","rooms":{"join":{"!r":{"timeline":{"events":[{"type":"x","event_id":"$1","content":{}},7]}}}}}
    );
    defer doc.deinit();
    var changes = try store.apply(null, &doc.value);
    defer changes.deinit();
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try writeSummary(&w, changes);
    try std.testing.expectEqualStrings("rooms=1 new_events=1 gaps=0 malformed=1\n", w.buffered());
}
