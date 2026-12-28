const std = @import("std");
const bot = @import("matrix_bot");
const matrix = @import("matrix");
const TestServer = @import("support/TestServer.zig");

const allocator = std.testing.allocator;
const io = std.testing.io;

/// Serves `batches` in order, then rejects the token, which ends `bot.run`.
const Homeserver = struct {
    server: TestServer = undefined,
    batches: []const []const u8 = &.{},
    /// Leave the poll after the last batch open instead.
    stall_at_end: bool = false,
    /// Connections dropped before each kind of request succeeds.
    dropped_whoami: usize = 0,
    dropped_syncs: usize = 0,
    /// Answers every sync with this error.
    sync_error: ?[]const u8 = null,
    encrypted: bool = false,
    encrypt_after_upload: bool = false,
    /// Answers for the first sends. Later ones succeed.
    send_errors: []const []const u8 = &.{},
    sends: usize = 0,
    /// Answers for the first joins. Later ones succeed.
    join_errors: []const []const u8 = &.{},
    joins: usize = 0,
    /// Localparts of the rooms in the join requests, each followed by a space.
    joined_rooms: std.ArrayList(u8) = .empty,
    /// Answers to requests for state other than encryption.
    states: []const State = &.{},
    /// How often the bot asked for such state.
    state_requests: usize = 0,
    /// Method and target of each upload, its content type and its body, one line per attempt.
    uploads: std.ArrayList(u8) = .empty,
    /// Answers for the first uploads. Later ones succeed.
    upload_errors: []const []const u8 = &.{},
    /// Status of the answer to every encryption check, in place of `encrypted`.
    check_error: ?[]const u8 = null,
    /// Target and body of each `PUT`.
    sent: std.ArrayList(u8) = .empty,

    /// `path` is `<room>/<event type>/<state key>`, percent-encoded.
    const State = struct { path: []const u8, status: []const u8 = "200 OK", content: []const u8 };

    fn start(self: *Homeserver) !void {
        try self.server.start(io, handle);
    }

    fn deinit(self: *Homeserver) void {
        self.server.deinit();
        self.sent.deinit(allocator);
        self.uploads.deinit(allocator);
        self.joined_rooms.deinit(allocator);
    }

    fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
        const self: *Homeserver = @alignCast(@fieldParentPtr("server", server));
        const unknown_token = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"synthetic\"}";
        if (std.mem.endsWith(u8, target, "/account/whoami")) {
            if (self.dropped_whoami != 0) {
                self.dropped_whoami -= 1;
                return false;
            }
            return TestServer.replyJson(w, "200 OK", "{\"user_id\":\"@bot:example.org\",\"device_id\":\"BOT\"}");
        }
        if (std.mem.find(u8, target, "/sync?") != null) {
            const since = if (std.mem.find(u8, target, "&since=s")) |at| target[at + "&since=s".len] - '0' else 0;
            if (self.sync_error) |response| {
                server.stall_entered.set(io);
                try w.writeAll(response);
                return true;
            }
            if (since == 1 and self.dropped_syncs != 0) {
                self.dropped_syncs -= 1;
                return false;
            }
            if (since < self.batches.len) return TestServer.replyJson(w, "200 OK", self.batches[since]);
            if (self.stall_at_end) {
                server.stall();
                return false;
            }
            return TestServer.replyJson(w, "401 Unauthorized", unknown_token);
        }
        if (std.mem.startsWith(u8, target, "/_matrix/media/")) {
            const attempt = std.mem.countScalar(u8, self.uploads.items, '\n');
            try self.uploads.print(allocator, "{s} {s} {s} {s}\n", .{ server.lastMethod(), target, server.lastHeader("content-type").?, server.lastBody() });
            if (self.encrypt_after_upload) self.encrypted = true;
            if (attempt < self.upload_errors.len) {
                try w.writeAll(self.upload_errors[attempt]);
                return true;
            }
            return TestServer.replyJson(w, "200 OK", "{\"content_uri\":\"mxc://example.org/media\"}");
        }
        // Sends check with a trailing slash, `rooms.getState` without.
        if (std.mem.endsWith(u8, std.mem.trimEnd(u8, target, "/"), "/state/m.room.encryption")) {
            if (self.check_error) |status| return TestServer.replyJson(w, status, "{}");
            if (self.encrypted) return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}");
            return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}");
        }
        const rooms_path = "/_matrix/client/v3/rooms/";
        if (std.mem.eql(u8, server.lastMethod(), "GET") and std.mem.startsWith(u8, target, rooms_path)) {
            self.state_requests += 1;
            const room, const key = std.mem.cut(u8, target[rooms_path.len..], "/state/") orelse return error.UnexpectedTarget;
            for (self.states) |state| {
                const known_room, const known_key = std.mem.cutScalar(u8, state.path, '/').?;
                if (std.mem.eql(u8, room, known_room) and std.mem.eql(u8, key, known_key)) return TestServer.replyJson(w, state.status, state.content);
            }

            if (std.mem.eql(u8, key, "m.room.member/%40bot%3Aexample.org"))
                return TestServer.replyJson(w, "200 OK", membership(room_path, "bot", "join").content);
            return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}");
        }
        const join_path = "/_matrix/client/v3/join/%21";
        if (std.mem.startsWith(u8, target, join_path)) {
            const room = target[join_path.len..std.mem.find(u8, target, "%3A").?];
            try self.joined_rooms.print(allocator, "{s} ", .{room});
            defer self.joins += 1;
            if (self.joins < self.join_errors.len) {
                try w.writeAll(self.join_errors[self.joins]);
                return true;
            }
            var buf: [64]u8 = undefined;
            return TestServer.replyJson(w, "200 OK", try std.fmt.bufPrint(&buf, "{{\"room_id\":\"!{s}:example.org\"}}", .{room}));
        }
        if (!std.mem.eql(u8, server.lastMethod(), "PUT")) return error.UnexpectedTarget;
        try self.sent.print(allocator, "{s} {s}\n", .{ target, server.lastBody() });
        defer self.sends += 1;
        if (self.sends < self.send_errors.len) {
            try w.writeAll(self.send_errors[self.sends]);
            return true;
        }
        return TestServer.replyJson(w, "200 OK", "{\"event_id\":\"$sent\"}");
    }
};

/// What the handlers saw, one line per call.
const Transcript = struct {
    lines: std.ArrayList(u8) = .empty,
    entered: std.Io.Event = .unset,

    fn deinit(self: *Transcript) void {
        self.lines.deinit(allocator);
    }

    fn add(ctx: *bot.Context, comptime format: []const u8, args: anytype) !void {
        try ctx.userData(Transcript).lines.print(allocator, format ++ "\n", args);
    }

    fn message(ctx: *bot.Context, value: bot.Message) !void {
        try add(ctx, "message {s} {s} {s} edits={?s}", .{ ctx.sender, value.msgtype, value.body, value.edits });
    }

    fn reaction(ctx: *bot.Context, value: bot.Reaction) !void {
        try add(ctx, "reaction {s} {s} {s}", .{ value.sender, value.key, value.target });
    }

    fn reactionRemoved(ctx: *bot.Context, value: bot.Reaction) !void {
        try add(ctx, "removed by {s}: {s} {s} {s}", .{ ctx.sender, value.sender, value.key, value.target });
    }

    fn member(ctx: *bot.Context, value: matrix.community_events.Member) !void {
        try add(ctx, "member {s} {t}", .{ value.user_id.bytes, value.membership });
    }

    fn invite(ctx: *bot.Context, value: matrix.community_events.Member) !void {
        try std.testing.expectError(error.NotJoined, ctx.reply("hello"));
        try add(ctx, "invite {s} by {s} id={?s} {t}", .{ ctx.room_id, ctx.sender, ctx.event_id, value.membership });
    }

    fn event(ctx: *bot.Context, value: matrix.Event) !void {
        try add(ctx, "event {s}", .{value.event_type});
    }
};

fn echo(ctx: *bot.Context, value: bot.Message) !void {
    try ctx.reply(value.body);
}

fn runBot(home: *Homeserver, gpa: std.mem.Allocator, config: bot.Options) bot.RunError!void {
    return runTable(home, gpa, config, .{});
}

fn runTable(home: *Homeserver, gpa: std.mem.Allocator, config: bot.Options, comptime commands: anytype) bot.RunError!void {
    var buf: [64]u8 = undefined;
    var all = config;
    all.base_url = home.server.url(&buf, "") catch unreachable;
    all.access_token = "synthetic";
    all.scheme_policy = .allow_loopback_http;
    return bot.run(gpa, io, all, commands);
}

/// `base_url` and `access_token` are set by `runBot`.
fn options(handlers: bot.Handlers, user_data: ?*anyopaque) bot.Options {
    return .{ .base_url = "", .access_token = "", .handlers = handlers, .user_data = user_data };
}

/// Runs until the server rejects the token after the last batch.
fn runAll(home: *Homeserver, config: bot.Options) !void {
    std.testing.log_level = .err; // Every run ends with a warning.
    try home.start();
    try std.testing.expectError(error.Unauthorized, runBot(home, allocator, config));
}

fn batch(comptime next_batch: []const u8, comptime rooms: []const u8) []const u8 {
    return "{\"next_batch\":\"" ++ next_batch ++ "\",\"rooms\":{" ++ rooms ++ "}}";
}

fn joined(comptime next_batch: []const u8, comptime events: []const u8) []const u8 {
    return batch(next_batch, "\"join\":{\"!room:example.org\":{\"timeline\":{\"events\":[" ++ events ++ "]}}}");
}

fn text(comptime id: []const u8, comptime body: []const u8) []const u8 {
    return message(id, "@alice:example.org", "m.text", body);
}

fn message(comptime id: []const u8, comptime sender: []const u8, comptime msgtype: []const u8, comptime body: []const u8) []const u8 {
    return "{\"type\":\"m.room.message\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"" ++ sender ++
        "\",\"content\":{\"msgtype\":\"" ++ msgtype ++ "\",\"body\":\"" ++ body ++ "\"}}";
}

test "the bot skips history and echoes a new message as a notice" {
    var home: Homeserver = .{ .batches = &.{ joined("s1", text("$old", "old")), joined("s2", text("$new", "hello")) } };
    defer home.deinit();
    try runAll(&home, options(.{ .message = echo }, null));

    try std.testing.expectEqual(1, home.sends);
    const prefix = "/_matrix/client/v3/rooms/%21room%3Aexample.org/send/m.room.message/";
    try std.testing.expectStringStartsWith(home.sent.items, prefix);
    try std.testing.expectStringEndsWith(home.sent.items,
        \\ {"msgtype":"m.notice","body":"hello","m.mentions":{"user_ids":["@alice:example.org"]},"m.relates_to":{"m.in_reply_to":{"event_id":"$new"}}}
        \\
    );
}

test "own events, notices and edits reach handlers only on request" {
    const edit = "{\"type\":\"m.room.message\",\"event_id\":\"$edit\",\"sender\":\"@alice:example.org\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"* fixed\"," ++
        "\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"fixed\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$typo\"}}}";
    const batches: []const []const u8 = &.{ joined("s1", ""), joined("s2", message("$own", "@bot:example.org", "m.text", "own") ++ "," ++
        message("$notice", "@alice:example.org", "m.notice", "notice") ++ "," ++ edit ++ "," ++ text("$plain", "plain")) };
    const plain = "message @alice:example.org m.text plain edits=null\nevent m.room.message\n";
    const cases = [_]struct { own_events: bool = false, notices: bool = false, edits: bool = false, expected: []const u8 }{
        .{ .expected = plain },
        .{ .own_events = true, .expected = "message @bot:example.org m.text own edits=null\nevent m.room.message\n" ++ plain },
        .{ .notices = true, .expected = "message @alice:example.org m.notice notice edits=null\nevent m.room.message\n" ++ plain },
        .{ .edits = true, .expected = "message @alice:example.org m.text fixed edits=$typo\nevent m.room.message\n" ++ plain },
    };
    for (cases) |case| {
        var home: Homeserver = .{ .batches = batches };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        var config = options(.{ .message = Transcript.message, .event = Transcript.event }, &seen);
        config.own_events = case.own_events;
        config.notices = case.notices;
        config.edits = case.edits;
        try runAll(&home, config);
        try std.testing.expectEqualStrings(case.expected, seen.lines.items);
    }
}

test "every event type reaches its handler" {
    const reaction = "{\"type\":\"m.reaction\",\"event_id\":\"$react\",\"sender\":\"@alice:example.org\",\"content\":" ++
        "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$msg\",\"key\":\"👍\"}}}";
    const member = "{\"type\":\"m.room.member\",\"event_id\":\"$member\",\"sender\":\"@carol:example.org\",\"state_key\":\"@carol:example.org\",\"content\":{\"membership\":\"join\"}}";
    const custom = "{\"type\":\"org.example.custom\",\"event_id\":\"$custom\",\"sender\":\"@alice:example.org\",\"content\":{}}";
    const malformed = "{\"type\":\"m.room.message\",\"event_id\":\"$bad\",\"sender\":\"@alice:example.org\",\"content\":[]}";
    // The last one repeats a removal.
    const removal = "{\"type\":\"m.room.redaction\",\"event_id\":\"$gone\",\"sender\":\"@mod:example.org\",\"content\":{\"redacts\":\"$react\"}}";
    const again = "{\"type\":\"m.room.redaction\",\"event_id\":\"$gone2\",\"sender\":\"@mod:example.org\",\"content\":{\"redacts\":\"$react\"}}";
    var home: Homeserver = .{ .batches = &.{ joined("s1", create("11")), joined("s2", malformed ++ "," ++ reaction ++ "," ++ member ++ "," ++ custom), joined("s3", removal ++ "," ++ again) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{
        .reaction = Transcript.reaction,
        .reaction_removed = Transcript.reactionRemoved,
        .member = Transcript.member,
        .event = Transcript.event,
    }, &seen));
    try std.testing.expectEqualStrings(
        \\reaction @alice:example.org 👍 $msg
        \\event m.reaction
        \\member @carol:example.org join
        \\event m.room.member
        \\event org.example.custom
        \\removed by @mod:example.org: @alice:example.org 👍 $msg
        \\event m.room.redaction
        \\event m.room.redaction
        \\
    , seen.lines.items);
}

fn create(comptime version: []const u8) []const u8 {
    return "{\"type\":\"m.room.create\",\"event_id\":\"$create\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"creator\":\"@alice:example.org\",\"room_version\":\"" ++ version ++ "\"}}";
}

test "a redaction names its target where the room version puts it" {
    // A server only authorizes the target in the right place, so the other one can be forged.
    const reaction = "{\"type\":\"m.reaction\",\"event_id\":\"$react\",\"sender\":\"@alice:example.org\",\"content\":" ++
        "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$msg\",\"key\":\"👍\"}}}";
    const inside = "{\"type\":\"m.room.redaction\",\"event_id\":\"$in\",\"sender\":\"@inside:example.org\",\"redacts\":\"$x\",\"content\":{\"redacts\":\"$react\"}}";
    const outside = "{\"type\":\"m.room.redaction\",\"event_id\":\"$out\",\"sender\":\"@outside:example.org\",\"redacts\":\"$react\",\"content\":{\"redacts\":\"$x\"}}";
    inline for (.{ .{ "10", "outside" }, .{ "11", "inside" } }) |case| {
        var home: Homeserver = .{ .batches = &.{ joined("s1", create(case[0])), joined("s2", reaction ++ "," ++ inside ++ "," ++ outside) } };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        try runAll(&home, options(.{ .reaction_removed = Transcript.reactionRemoved }, &seen));
        try std.testing.expectEqualStrings("removed by @" ++ case[1] ++ ":example.org: @alice:example.org 👍 $msg\n", seen.lines.items);
    }
}

test "an unknown room version cannot authorize a reaction removal" {
    const reaction =
        \\{"type":"m.reaction","event_id":"$react","sender":"@alice:example.org","content":{"m.relates_to":{"rel_type":"m.annotation","event_id":"$msg","key":"x"}}}
    ;
    const removal =
        \\{"type":"m.room.redaction","event_id":"$gone","sender":"@mod:example.org","redacts":"$other","content":{"redacts":"$react"}}
    ;
    var home: Homeserver = .{ .batches = &.{ joined("s1", create("org.example.future")), joined("s2", reaction ++ "," ++ removal) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .reaction_removed = Transcript.reactionRemoved }, &seen));
    try std.testing.expectEqualStrings("", seen.lines.items);
}

test "a pending invite is reported on the first sync and never accepted" {
    const invite = "{\"type\":\"m.room.member\",\"sender\":\"@alice:example.org\",\"state_key\":\"@bot:example.org\",\"content\":{\"membership\":\"invite\"}}";
    var home: Homeserver = .{ .batches = &.{batch("s1", "\"invite\":{\"!room:example.org\":{\"invite_state\":{\"events\":[" ++
        "{\"type\":\"m.room.name\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"name\":\"x\"}}," ++ invite ++ "]}}}")} };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .invite = Transcript.invite }, &seen));
    try std.testing.expectEqualStrings("invite !room:example.org by @alice:example.org id=null invite\n", seen.lines.items);
    // whoami and two syncs.
    try std.testing.expectEqual(3, home.server.requests.load(.acquire));
}

test "messages from before the bot joined a room are history" {
    const join = "{\"type\":\"m.room.member\",\"event_id\":\"$join\",\"sender\":\"@bot:example.org\",\"state_key\":\"@bot:example.org\",\"content\":{\"membership\":\"join\"}";
    // A new display name is not a join.
    const rename = "{\"type\":\"m.room.member\",\"event_id\":\"$rename\",\"sender\":\"@bot:example.org\",\"state_key\":\"@bot:example.org\",\"content\":{\"membership\":\"join\",\"displayname\":\"B\"}" ++
        ",\"unsigned\":{\"prev_content\":{\"membership\":\"join\"}}}";
    var home: Homeserver = .{ .batches = &.{
        batch("s1", ""),
        joined("s2", text("$1", "before") ++ "," ++ join ++ ",\"unsigned\":{\"prev_content\":{\"membership\":\"invite\"}}}," ++ text("$2", "after")),
        joined("s3", text("$3", "later") ++ "," ++ rename),
    } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = Transcript.message }, &seen));
    try std.testing.expectEqualStrings(
        \\message @alice:example.org m.text after edits=null
        \\message @alice:example.org m.text later edits=null
        \\
    , seen.lines.items);
}

test "a join with an escaped event type still marks history" {
    const join = "{\"type\":\"m.room.\\u006dember\",\"event_id\":\"$join\",\"sender\":\"@bot:example.org\",\"state_key\":\"@bot:example.org\",\"content\":{\"membership\":\"join\"}}";
    var home: Homeserver = .{ .batches = &.{ batch("s1", ""), joined("s2", text("$1", "before") ++ "," ++ join ++ "," ++ text("$2", "after")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = Transcript.message }, &seen));
    try std.testing.expectEqualStrings("message @alice:example.org m.text after edits=null\n", seen.lines.items);
}

fn failOnBad(ctx: *bot.Context, value: bot.Message) !void {
    if (std.mem.eql(u8, value.body, "bad")) return error.Synthetic;
    try Transcript.message(ctx, value);
}

test "a failed handler does not stop the other handlers or later events" {
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "bad") ++ "," ++ text("$2", "good")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = failOnBad, .event = Transcript.event }, &seen));
    try std.testing.expectEqualStrings("event m.room.message\nmessage @alice:example.org m.text good edits=null\nevent m.room.message\n", seen.lines.items);
}

test "the bot waits out a lost network at startup and while syncing" {
    var home: Homeserver = .{ .dropped_whoami = 1, .dropped_syncs = 2, .batches = &.{ joined("s1", ""), joined("s2", text("$1", "hello")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = Transcript.message }, &seen));
    try std.testing.expectEqualStrings("message @alice:example.org m.text hello edits=null\n", seen.lines.items);
}

test "errors that waiting cannot fix end the bot" {
    std.testing.log_level = .err;
    var home: Homeserver = .{ .sync_error = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" };
    defer home.deinit();
    try home.start();
    try std.testing.expectError(error.RequestFailed, runBot(&home, allocator, options(.{}, null)));
    try std.testing.expectError(error.InvalidBaseUrl, bot.run(allocator, io, .{ .base_url = "x", .access_token = "synthetic" }, .{}));
    try std.testing.expectError(error.InsecureBaseUrl, bot.run(allocator, io, .{ .base_url = "http://example.org", .access_token = "synthetic" }, .{}));
    try std.testing.expectError(error.InvalidAccessToken, bot.run(allocator, io, .{ .base_url = "https://example.org", .access_token = "a b" }, .{}));
}

/// Cancels a running bot once `ready` is set. It must stop well before any poll or backoff ends.
fn expectPromptStop(home: *Homeserver, config: bot.Options, ready: *std.Io.Event) !void {
    var future = try io.concurrent(runBot, .{ home, allocator, config });
    const reached = ready.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    // The bot still has to read the answer of the server.
    try io.sleep(.fromMilliseconds(100), .awake);
    const started = std.Io.Clock.awake.now(io);
    const result = future.cancel(io);
    const took = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    try reached;
    try std.testing.expectError(error.Canceled, result);
    try std.testing.expect(took < 5_000);
}

test "cancellation interrupts polling and backoff" {
    std.testing.log_level = .err;
    var polling: Homeserver = .{ .stall_at_end = true, .batches = &.{joined("s1", "")} };
    defer polling.deinit();
    try polling.start();
    try expectPromptStop(&polling, options(.{}, null), &polling.server.stall_entered);

    var limited: Homeserver = .{ .sync_error = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\n\r\n" };
    defer limited.deinit();
    try limited.start();
    try expectPromptStop(&limited, options(.{}, null), &limited.server.stall_entered);
}

test "a server that asks for no delay is not flooded" {
    std.testing.log_level = .err;
    var home: Homeserver = .{ .sync_error = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n" };
    defer home.deinit();
    try home.start();
    try expectPromptStop(&home, options(.{}, null), &home.server.stall_entered);
    // whoami and one sync, because the first wait takes at least 250 ms.
    try std.testing.expectEqual(2, home.server.requests.load(.acquire));
}

fn slowEcho(ctx: *bot.Context, value: bot.Message) !void {
    ctx.userData(Transcript).entered.set(ctx.io);
    // Long enough for the test to cancel the bot.
    try ctx.io.sleep(.fromMilliseconds(300), .awake);
    try ctx.reply(value.body);
    try Transcript.message(ctx, value);
}

test "cancellation lets the active handler finish and starts no other" {
    var home: Homeserver = .{ .stall_at_end = true, .batches = &.{ joined("s1", ""), joined("s2", text("$1", "first") ++ "," ++ text("$2", "second")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try home.start();
    try expectPromptStop(&home, options(.{ .message = slowEcho, .event = Transcript.event }, &seen), &seen.entered);
    try std.testing.expectEqualStrings("message @alice:example.org m.text first edits=null\n", seen.lines.items);
    try std.testing.expectEqual(1, home.sends);
}

fn replyTwice(ctx: *bot.Context, _: bot.Message) !void {
    try ctx.reply("one");
    try ctx.reply("two");
}

test "replies stay in the thread, repeat their transaction ID and differ from each other" {
    const threaded = "{\"type\":\"m.room.message\",\"event_id\":\"$msg\",\"sender\":\"@alice:example.org\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"x\"," ++
        "\"m.relates_to\":{\"rel_type\":\"m.thread\",\"event_id\":\"$root\"}}}";
    var home: Homeserver = .{
        .batches = &.{ joined("s1", ""), joined("s2", threaded) },
        .send_errors = &.{"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"},
    };
    defer home.deinit();
    try runAll(&home, options(.{ .message = replyTwice }, null));

    var lines = std.mem.splitScalar(u8, home.sent.items, '\n');
    const first = lines.next().?;
    try std.testing.expectEqualStrings(first, lines.next().?);
    const second = lines.next().?;
    try std.testing.expect(!std.mem.eql(u8, first[0..std.mem.findScalar(u8, first, ' ').?], second[0..std.mem.findScalar(u8, second, ' ').?]));
    try std.testing.expectStringEndsWith(first,
        \\"m.relates_to":{"rel_type":"m.thread","event_id":"$root","is_falling_back":false,"m.in_reply_to":{"event_id":"$msg"}}}
    );
}

fn expectForbidden(ctx: *bot.Context, _: bot.Message) !void {
    try std.testing.expectError(error.RequestFailed, ctx.reply("x"));
    const failure = ctx.lastFailure().?;
    try std.testing.expectEqual(403, failure.status.?);
    try std.testing.expectEqualStrings("M_FORBIDDEN", failure.errcode.?);
    try std.testing.expectEqual(7_000, failure.retry_after_ms.?);
    try ctx.reply("y");
    try std.testing.expectEqual(null, ctx.lastFailure());
    ctx.userData(Transcript).entered.set(ctx.io);
}

test "a failed action exposes the Matrix error until the next one" {
    var home: Homeserver = .{
        .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")) },
        .send_errors = &.{"HTTP/1.1 403 Forbidden\r\nRetry-After: 7\r\nContent-Length: 42\r\n\r\n{\"errcode\":\"M_FORBIDDEN\",\"error\":\"denied\"}"},
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = expectForbidden }, &seen));
    try std.testing.expect(seen.entered.isSet());
}

fn expectEncrypted(ctx: *bot.Context, _: bot.Message) !void {
    try std.testing.expectError(error.EncryptedRoom, ctx.reply("x"));
    ctx.userData(Transcript).entered.set(ctx.io);
}

test "an encrypted room never receives plaintext" {
    var home: Homeserver = .{ .encrypted = true, .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = expectEncrypted }, &seen));
    try std.testing.expect(seen.entered.isSet());
    try std.testing.expectEqual(0, home.sends);
}

const too_many = "HTTP/1.1 429 Too Many Requests\r\n";

fn expectLongLimit(ctx: *bot.Context, _: bot.Message) !void {
    try std.testing.expectError(error.RequestFailed, ctx.reply("x"));
    try std.testing.expectEqual(429, ctx.lastFailure().?.status.?);
    try std.testing.expectEqual(3_600_000, ctx.lastFailure().?.retry_after_ms.?);
    ctx.userData(Transcript).entered.set(ctx.io);
}

test "a rate limited reply is repeated after the delay of the server, but not after a long one" {
    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"x\",\"retry_after_ms\":300}";
    const in_body = std.fmt.comptimePrint(too_many ++ "Content-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    // The header takes precedence.
    const in_both = std.fmt.comptimePrint(too_many ++ "Retry-After: 0\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    inline for (.{ .{ in_body, 300 }, .{ in_both, 0 } }) |case| {
        var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "hello")) }, .send_errors = &.{case[0]} };
        defer home.deinit();
        const started = std.Io.Clock.awake.now(io);
        try runAll(&home, options(.{ .message = echo }, null));
        try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() >= case[1]);
        var lines = std.mem.tokenizeScalar(u8, home.sent.items, '\n');
        try std.testing.expectEqualStrings(lines.next().?, lines.next().?);
        try std.testing.expectEqual(null, lines.next());
    }

    var home: Homeserver = .{
        .batches = &.{ joined("s1", ""), joined("s2", text("$1", "hello")) },
        .send_errors = &.{too_many ++ "Retry-After: 3600\r\nContent-Length: 0\r\n\r\n"},
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = expectLongLimit }, &seen));
    try std.testing.expect(seen.entered.isSet());
    try std.testing.expectEqual(1, home.sends);
}

/// Runs `act` for one message, which must finish it, and returns with everything recorded in `home`.
fn runAction(home: *Homeserver, comptime act: fn (*bot.Context) anyerror!void) !void {
    var seen: Transcript = .{};
    defer seen.deinit();
    home.batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")) };
    try runAll(home, options(.{ .message = struct {
        fn run(ctx: *bot.Context, _: bot.Message) !void {
            try act(ctx);
            ctx.userData(Transcript).entered.set(ctx.io);
        }
    }.run }, &seen));
    try std.testing.expect(seen.entered.isSet());
}

/// Compares the `PUT` requests without their transaction IDs, which must all differ.
fn expectSent(home: *const Homeserver, expected: []const u8) !void {
    var actual: std.ArrayList(u8) = .empty;
    defer actual.deinit(allocator);
    var ids: std.array_hash_map.String(void) = .empty;
    defer ids.deinit(allocator);
    var lines = std.mem.tokenizeScalar(u8, home.sent.items, '\n');
    while (lines.next()) |line| {
        const target, const body = std.mem.cutScalar(u8, line, ' ').?;
        const id_at = std.mem.findScalarLast(u8, target, '/').? + 1;
        try std.testing.expect(!(try ids.getOrPut(allocator, target[id_at..])).found_existing);
        try actual.print(allocator, "{s} {s}\n", .{ target["/_matrix/client/v3/rooms/".len .. id_at - 1], body });
    }
    try std.testing.expectEqualStrings(expected, actual.items);
}

fn reactToMessage(ctx: *bot.Context, _: bot.Message) !void {
    try ctx.react("✅");
}

fn reactToReaction(ctx: *bot.Context, _: bot.Reaction) !void {
    try ctx.react("👀");
}

test "react annotates the message, and the original after an edit or a reaction" {
    const edit = "{\"type\":\"m.room.message\",\"event_id\":\"$edit\",\"sender\":\"@alice:example.org\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"* fixed\"," ++
        "\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"fixed\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$typo\"}}}";
    const reaction = "{\"type\":\"m.reaction\",\"event_id\":\"$react\",\"sender\":\"@alice:example.org\",\"content\":" ++
        "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$msg\",\"key\":\"👍\"}}}";
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x") ++ "," ++ edit ++ "," ++ reaction) } };
    defer home.deinit();
    var config = options(.{ .message = reactToMessage, .reaction = reactToReaction }, null);
    config.edits = true;
    try runAll(&home, config);
    try expectSent(&home,
        \\%21room%3Aexample.org/send/m.reaction {"m.relates_to":{"rel_type":"m.annotation","event_id":"$1","key":"✅"}}
        \\%21room%3Aexample.org/send/m.reaction {"m.relates_to":{"rel_type":"m.annotation","event_id":"$typo","key":"✅"}}
        \\%21room%3Aexample.org/send/m.reaction {"m.relates_to":{"rel_type":"m.annotation","event_id":"$msg","key":"👀"}}
        \\
    );
}

fn announceAndEdit(ctx: *bot.Context) !void {
    try std.testing.expectEqual(null, ctx.lastEventId());
    try ctx.send("!room:example.org", .{ .body = "news", .formatted_body = "<b>news</b>", .mentions = .{ .room = true } });
    const id = ctx.lastEventId().?;
    try std.testing.expectEqualStrings("$sent", id);
    try ctx.edit("!room:example.org", id, .{ .body = "old news", .mentions = .{ .user_ids = &.{"@bob:example.org"} } });
    // Refused before any request.
    try std.testing.expectError(error.InvalidRequest, ctx.send("room", .{ .body = "x" }));
    try std.testing.expectEqual(null, ctx.lastEventId());
    try std.testing.expectError(error.InvalidRequest, ctx.send("!room:example.org", .{ .body = "\xff" }));
    try std.testing.expectError(error.InvalidRequest, ctx.edit("!room:example.org", "sent", .{ .body = "x" }));
    try std.testing.expectError(error.InvalidRequest, ctx.react("\xff"));
    try std.testing.expectError(error.NotJoined, ctx.send("!elsewhere:example.org", .{ .body = "x" }));
}

test "send posts ordinary text, and edit replaces it without notifying anyone" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, announceAndEdit);
    try expectSent(&home,
        \\%21room%3Aexample.org/send/m.room.message {"msgtype":"m.text","body":"news","format":"org.matrix.custom.html","formatted_body":"<b>news</b>","m.mentions":{"room":true}}
        \\%21room%3Aexample.org/send/m.room.message {"msgtype":"m.text","body":"* old news","m.mentions":{},"m.new_content":{"msgtype":"m.text","body":"old news","m.mentions":{"user_ids":["@bob:example.org"]}},"m.relates_to":{"rel_type":"m.replace","event_id":"$sent"}}
        \\
    );
}

fn announceElsewhere(ctx: *bot.Context, _: bot.Message) !void {
    try ctx.send("!space:example.org", .{ .body = "news" });
}

test "send reaches another joined room" {
    var home: Homeserver = .{ .batches = &.{ comptime withSpace("", "join", ""), joined("s2", text("$1", "x")) } };
    defer home.deinit();
    try runAll(&home, options(.{ .message = announceElsewhere }, null));
    try expectSent(&home,
        \\%21space%3Aexample.org/send/m.room.message {"msgtype":"m.text","body":"news","m.mentions":{}}
        \\
    );
}

fn redactOne(ctx: *bot.Context) !void {
    try ctx.redact(ctx.room_id, "$bad");
    try std.testing.expectEqualStrings("$sent", ctx.lastEventId().?);
    try std.testing.expectError(error.InvalidRequest, ctx.redact(ctx.room_id, "bad"));
}

test "redact repeats its transaction ID and also works in an encrypted room" {
    var home: Homeserver = .{ .encrypted = true, .send_errors = &.{
        too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 502 Bad Gateway\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n",
    } };
    defer home.deinit();
    try runAction(&home, redactOne);
    var lines = std.mem.tokenizeScalar(u8, home.sent.items, '\n');
    const first = lines.next().?;
    try std.testing.expectStringStartsWith(first, "/_matrix/client/v3/rooms/%21room%3Aexample.org/redact/%24bad/");
    try std.testing.expectStringEndsWith(first, " {}");
    try std.testing.expectEqualStrings(first, lines.next().?);
    try std.testing.expectEqualStrings(first, lines.next().?);
    try std.testing.expectEqual(null, lines.next());
}

fn sendPicture(ctx: *bot.Context) !void {
    const source = try ctx.upload(ctx.room_id, "PNG", .{ .content_type = "image/png", .filename = "a b.png" });
    try std.testing.expectEqual(null, ctx.lastFailure());
    try ctx.sendMedia(ctx.room_id, .{ .msgtype = .image, .body = "a b.png", .source = source, .info = .{ .mimetype = "image/png", .size = 3 } });
    try std.testing.expectEqualStrings("$sent", ctx.lastEventId().?);
}

test "an upload stops if encryption starts during the rate limit" {
    var home: Homeserver = .{
        .encrypt_after_upload = true,
        .upload_errors = &.{too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n"},
    };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.EncryptedRoom, ctx.upload(ctx.room_id, "x", .{}));
            try std.testing.expectEqual(null, ctx.lastFailure());
        }
    }.act);
    try std.testing.expectEqual(1, std.mem.countScalar(u8, home.uploads.items, '\n'));
}

test "media is uploaded, again after a rate limit, and then sent" {
    var home: Homeserver = .{ .upload_errors = &.{too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n"} };
    defer home.deinit();
    try runAction(&home, sendPicture);
    const upload = "POST /_matrix/media/v3/upload?filename=a%20b.png image/png PNG\n";
    try std.testing.expectEqualStrings(upload ++ upload, home.uploads.items);
    try expectSent(&home,
        \\%21room%3Aexample.org/send/m.room.message {"msgtype":"m.image","body":"a b.png","url":"mxc://example.org/media","info":{"mimetype":"image/png","size":3}}
        \\
    );
}

fn failUpload(ctx: *bot.Context) !void {
    try std.testing.expectError(error.RequestFailed, ctx.upload(ctx.room_id, "x", .{}));
    try std.testing.expect(ctx.lastFailure() != null);
}

test "an upload that may have succeeded is not repeated, nor one with a long rate limit" {
    for ([_][]const u8{
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 35\r\n\r\n{\"errcode\":\"M_UNKNOWN\",\"error\":\"x\"}",
        "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n",
        too_many ++ "Retry-After: 3600\r\nContent-Length: 0\r\n\r\n",
    }) |answer| {
        var home: Homeserver = .{ .upload_errors = &.{answer} };
        defer home.deinit();
        try runAction(&home, failUpload);
        try std.testing.expectEqual(1, std.mem.countScalar(u8, home.uploads.items, '\n'));
    }
}

fn refuseUpload(ctx: *bot.Context) !void {
    try std.testing.expectError(error.InvalidRequest, ctx.upload(ctx.room_id, "x", .{ .content_type = "a\r\nb" }));
    try std.testing.expectError(error.InvalidRequest, ctx.upload(ctx.room_id, "x", .{ .max_upload_size = 0 }));
    try std.testing.expectError(error.NotJoined, ctx.upload("!elsewhere:example.org", "x", .{}));
    var url = "mxc://example.org/x".*;
    const secret: matrix.encrypted_media.EncryptedFile = .{ .url = &url, .key = @splat(1), .iv = @splat(0), .sha256 = @splat(0) };
    const plain: matrix.media_events.Source = .{ .plain = try .parse("mxc://example.org/x") };
    try std.testing.expectError(error.InvalidRequest, ctx.sendMedia(ctx.room_id, .{ .msgtype = .file, .body = "x", .source = .{ .encrypted = secret } }));
    try std.testing.expectError(error.InvalidRequest, ctx.sendMedia(ctx.room_id, .{ .msgtype = .file, .body = "x", .source = plain, .info = .{ .thumbnail_source = .{ .encrypted = secret } } }));
}

test "invalid uploads and media with keys never leave the bot" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, refuseUpload);
    try std.testing.expectEqualStrings("", home.uploads.items);
    try std.testing.expectEqualStrings("", home.sent.items);
}

fn expectAllRefused(ctx: *bot.Context, expected: bot.ActionError) !void {
    const room = ctx.room_id;
    try std.testing.expectError(expected, ctx.reply("x"));
    try std.testing.expectError(expected, ctx.react("x"));
    try std.testing.expectError(expected, ctx.send(room, .{ .body = "x" }));
    try std.testing.expectError(expected, ctx.edit(room, "$sent", .{ .body = "x" }));
    try std.testing.expectError(expected, ctx.upload(room, "x", .{}));
    try std.testing.expectError(expected, ctx.sendMedia(room, .{ .msgtype = .file, .body = "x", .source = .{ .plain = try .parse("mxc://example.org/x") } }));
}

fn expectAllEncrypted(ctx: *bot.Context) !void {
    try expectAllRefused(ctx, error.EncryptedRoom);
}

fn expectAllUncertain(ctx: *bot.Context) !void {
    try expectAllRefused(ctx, error.RequestFailed);
    try std.testing.expectEqual(null, ctx.lastEventId());
}

test "no action sends or uploads plaintext to a room that is or may be encrypted" {
    var encrypted: Homeserver = .{ .encrypted = true };
    defer encrypted.deinit();
    try runAction(&encrypted, expectAllEncrypted);
    var uncertain: Homeserver = .{ .check_error = "403 Forbidden" };
    defer uncertain.deinit();
    try runAction(&uncertain, expectAllUncertain);
    for ([_]*Homeserver{ &encrypted, &uncertain }) |home| {
        try std.testing.expectEqualStrings("", home.uploads.items);
        try std.testing.expectEqualStrings("", home.sent.items);
    }
}

test "encryption known from sync counts even if the server denies it" {
    const encryption = "{\"type\":\"m.room.encryption\",\"event_id\":\"$enc\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";
    var home: Homeserver = .{ .batches = &.{ joined("s1", encryption), joined("s2", text("$1", "x")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = struct {
        fn run(ctx: *bot.Context, _: bot.Message) !void {
            try expectAllEncrypted(ctx);
            ctx.userData(Transcript).entered.set(ctx.io);
        }
    }.run }, &seen));
    try std.testing.expect(seen.entered.isSet());
    // whoami and three syncs.
    try std.testing.expectEqual(4, home.server.requests.load(.acquire));
}

fn announceInvite(ctx: *bot.Context, _: matrix.community_events.Member) !void {
    try std.testing.expectError(error.NotJoined, ctx.react("x"));
    try std.testing.expectError(error.MissingEventId, ctx.send("!room:example.org", .{ .body = "invited" }));
    try std.testing.expectError(error.MissingEventId, ctx.redact("!room:example.org", "$1"));
    ctx.userData(Transcript).entered.set(ctx.io);
}

test "an invite has no event ID for a transaction, so its handler sends nothing" {
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), invited("s2", invited_by_alice) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .invite = announceInvite }, &seen));
    try std.testing.expect(seen.entered.isSet());
    try std.testing.expectEqualStrings("", home.sent.items);
}

fn inviteFrom(comptime room: []const u8, comptime sender: []const u8) []const u8 {
    return "\"!" ++ room ++ ":example.org\":{\"invite_state\":{\"events\":[{\"type\":\"m.room.member\",\"sender\":" ++ sender ++
        ",\"state_key\":\"@bot:example.org\",\"content\":{\"membership\":\"invite\"}}]}}";
}

fn invited(comptime next_batch: []const u8, comptime rooms: []const u8) []const u8 {
    return batch(next_batch, "\"invite\":{" ++ rooms ++ "}");
}

const invited_by_alice = inviteFrom("r", "\"@alice:example.org\"");

fn noteInvite(ctx: *bot.Context, _: matrix.community_events.Member) !void {
    try Transcript.add(ctx, "{s}", .{ctx.sender});
}

test "the bot joins only invites that its policy allows" {
    const malformed = comptime inviteFrom("m1", "\"alice\"") ++ "," ++ inviteFrom("m2", "\"@alice\"") ++ "," ++ inviteFrom("m3", "7") ++ "," ++
        inviteFrom("m4", "null") ++ "," ++ inviteFrom("m5", "\"@alice:evil.org/:example.org\"") ++ "," ++ inviteFrom("m6", "\"@a\\u0000:example.org\"");
    const valid = comptime inviteFrom("alice", "\"@alice:example.org\"") ++ "," ++ inviteFrom("bob", "\"@bob:example.org\"") ++ "," ++
        inviteFrom("case", "\"@Alice:example.org\"") ++ "," ++ inviteFrom("sub", "\"@alice:sub.example.org\"") ++ "," ++
        inviteFrom("suffix", "\"@alice:notexample.org\"") ++ "," ++ inviteFrom("prefix", "\"@alice:example.org.evil.org\"") ++ "," ++
        inviteFrom("port", "\"@alice:example.org:8448\"") ++ "," ++ inviteFrom("upper", "\"@alice:Example.org\"");
    const reported = "@alice:example.org\n@bob:example.org\n@Alice:example.org\n@alice:sub.example.org\n" ++
        "@alice:notexample.org\n@alice:example.org.evil.org\n@alice:example.org:8448\n@alice:Example.org\n";
    const cases = [_]struct { bot.InvitePolicy, []const u8 }{
        .{ .nobody, "" },
        .{ .{ .users = &.{} }, "" },
        .{ .{ .users = &.{ "@carol:example.org", "@alice:example.org" } }, "alice " },
        .{ .{ .server = "example.org" }, "alice bob case " },
        .{ .{ .server = "example.org:8448" }, "port " },
    };
    for (cases) |case| {
        var home: Homeserver = .{ .batches = &.{ invited("s1", malformed), invited("s2", valid) } };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        var config = options(.{ .invite = noteInvite }, &seen);
        config.invites = case[0];
        try runAll(&home, config);
        try std.testing.expectEqualStrings(case[1], home.joined_rooms.items);
        // The handler sees every valid invite, whatever the policy.
        try std.testing.expectEqualStrings(reported, seen.lines.items);
    }
}

test "a repeated invite is not joined twice, but a new one after leaving is" {
    const batches: []const []const u8 = &.{
        invited("s1", invited_by_alice),
        invited("s2", invited_by_alice),
        batch("s3", "\"join\":{\"!r:example.org\":{}}"),
        batch("s4", "\"leave\":{\"!r:example.org\":{}}"),
        invited("s5", invited_by_alice),
    };
    const cases = [_]struct { bot.InvitePolicy, []const u8 }{
        .{ .{ .server = "example.org" }, "r r " },
        .{ .{ .server = "example.com" }, "" },
    };
    for (cases) |case| {
        var home: Homeserver = .{ .batches = batches };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        var config = options(.{ .invite = noteInvite }, &seen);
        config.invites = case[0];
        try runAll(&home, config);
        try std.testing.expectEqualStrings(case[1], home.joined_rooms.items);
        try std.testing.expectEqualStrings("@alice:example.org\n@alice:example.org\n@alice:example.org\n", seen.lines.items);
    }
}

fn joinByHand(ctx: *bot.Context, _: matrix.community_events.Member) !void {
    var outcome = try matrix.rooms.join(ctx.client.http, ctx.allocator, ctx.client.session, .{ .room = ctx.room_id }, .{});
    defer outcome.deinit(ctx.allocator);
    if (outcome == .failed) return error.JoinFailed;
}

test "a handler can still accept invites by itself" {
    var home: Homeserver = .{ .batches = &.{invited("s1", invited_by_alice)} };
    defer home.deinit();
    try runAll(&home, options(.{ .invite = joinByHand }, null));
    try std.testing.expectEqualStrings("r ", home.joined_rooms.items);
}

test "a join is repeated only after a rate limit, and its failure does not stop the bot" {
    const limited = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n";
    const cases = [_]struct { []const []const u8, usize }{
        .{ &.{ limited, limited }, 3 },
        .{ &.{"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3600\r\nContent-Length: 0\r\n\r\n"}, 1 },
        // The server may have joined the room, so only its next answer to a sync can tell.
        .{ &.{"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"}, 1 },
        .{ &.{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"}, 1 },
        .{ &.{"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"}, 1 },
    };
    for (cases) |case| {
        var home: Homeserver = .{ .join_errors = case[0], .batches = &.{ invited("s1", invited_by_alice), joined("s2", text("$1", "after")) } };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        var config = options(.{ .invite = noteInvite, .message = Transcript.message }, &seen);
        config.invites = .{ .server = "example.org" };
        try runAll(&home, config);
        try std.testing.expectEqual(case[1], home.joins);
        try std.testing.expectEqualStrings("@alice:example.org\nmessage @alice:example.org m.text after edits=null\n", seen.lines.items);
    }
}

test "an invite that the server repeats after a failed join is tried again" {
    var home: Homeserver = .{
        .join_errors = &.{"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"},
        .batches = &.{ invited("s1", invited_by_alice), invited("s2", invited_by_alice), invited("s3", invited_by_alice) },
    };
    defer home.deinit();
    var config = options(.{}, null);
    config.invites = .{ .server = "example.org" };
    try runAll(&home, config);
    try std.testing.expectEqual(2, home.joins);
}

test "a join that the server refuses for good is tried again only for another inviter" {
    var home: Homeserver = .{
        .join_errors = &@as([3][]const u8, @splat("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")),
        .batches = &.{ invited("s1", invited_by_alice), invited("s2", invited_by_alice), invited("s3", inviteFrom("r", "\"@bob:example.org\"")) },
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    var config = options(.{ .invite = noteInvite }, &seen);
    config.invites = .{ .server = "example.org" };
    try runAll(&home, config);
    try std.testing.expectEqual(2, home.joins);
    try std.testing.expectEqualStrings("@alice:example.org\n@alice:example.org\n@bob:example.org\n", seen.lines.items);
}

test "an invalid invite policy is refused before any request" {
    std.testing.log_level = .err;
    var home: Homeserver = .{};
    defer home.deinit();
    try home.start();
    const policies = [_]bot.InvitePolicy{
        .{ .users = &.{ "@alice:example.org", "alice" } },
        .{ .users = &.{"@alice:"} },
        .{ .server = "" },
        .{ .server = "*.example.org" },
        .{ .server = "https://example.org" },
    };
    for (policies) |policy| {
        var config = options(.{}, null);
        config.invites = policy;
        try std.testing.expectError(error.InvalidInvitePolicy, runBot(&home, allocator, config));
        try std.testing.expect(!policy.allows("@bob:example.org"));
    }
    try std.testing.expectEqual(0, home.server.requests.load(.acquire));
}

test "the bot cleans up after every allocation failure" {
    std.testing.log_level = .err;
    const reaction = "{\"type\":\"m.reaction\",\"event_id\":\"$react\",\"sender\":\"@alice:example.org\",\"content\":" ++
        "{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"$msg\",\"key\":\"👍\"}}}";
    var home: Homeserver = .{ .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x") ++ "," ++ reaction), invited("s3", comptime inviteFrom("a", "\"@alice:example.org\"") ++ "," ++ inviteFrom("b", "\"@alice:example.org\"")) } };
    defer home.deinit();
    try home.start();
    var seen: Transcript = .{};
    defer seen.deinit();
    var config = options(.{ .message = echo, .reaction_removed = Transcript.reactionRemoved }, &seen);
    config.invites = .{ .server = "example.org" };
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = runBot(&home, failing.allocator(), config);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) {
            try std.testing.expectError(error.Unauthorized, result);
            break;
        }
        try std.testing.expectError(error.OutOfMemory, result);
    }
    try std.testing.expect(fail_index > 0);
}

test "a different inviter ends the prior decision even when the policy refuses them" {
    var home: Homeserver = .{
        .join_errors = &.{"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"},
        .batches = &.{
            invited("s1", invited_by_alice),
            invited("s2", inviteFrom("r", "\"@bob:example.org\"")),
            invited("s3", invited_by_alice),
        },
    };
    defer home.deinit();
    var config = options(.{}, null);
    config.invites = .{ .users = &.{"@alice:example.org"} };
    try runAll(&home, config);
    try std.testing.expectEqual(2, home.joins);
}

const Commands = struct {
    const Color = enum { red, green };

    fn ping(ctx: *bot.Context, _: struct {}) !void {
        try Transcript.add(ctx, "ping", .{});
        try ctx.reply("pong");
    }

    fn add(ctx: *bot.Context, args: struct { count: u8, color: Color = .red, note: ?bot.Rest = null }) !void {
        try Transcript.add(ctx, "add {d} {t} {s}", .{ args.count, args.color, if (args.note) |note| note.text else "-" });
    }

    fn fail(_: *bot.Context, _: struct {}) !void {
        return error.Synthetic;
    }

    const table = .{
        .ping = .{ .run = ping, .help = "Check that the bot is alive" },
        .add = .{ .run = add },
        .fail = .{ .run = fail },
    };
};

/// Runs one batch of messages against the command table with every handler for messages.
fn expectCommands(home: *Homeserver, config: bot.Options, expected: []const u8) !void {
    std.testing.log_level = .err;
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    var all = config;
    all.user_data = &seen;
    all.handlers = .{ .message = Transcript.message };
    try home.start();
    try std.testing.expectError(error.Unauthorized, runTable(home, allocator, all, Commands.table));
    try std.testing.expectEqualStrings(expected, seen.lines.items);
}

test "commands get typed arguments, and other messages go to the message handler" {
    var home: Homeserver = .{ .batches = &.{ joined("s1", text("$0", "!ping")), joined("s2", text("$1", "!ping") ++ "," ++
        text("$2", "!add 7 green two  words \\\"x\\\"") ++ "," ++ text("$3", "!add 8") ++ "," ++ text("$4", "!fail") ++ "," ++
        text("$5", "!pings") ++ "," ++ text("$6", "hello !ping") ++ "," ++ text("$7", "!") ++ "," ++ message("$8", "@alice:example.org", "m.emote", "!ping")) } };
    try expectCommands(&home, options(.{}, null),
        \\ping
        \\add 7 green two  words "x"
        \\add 8 red -
        \\message @alice:example.org m.text !pings edits=null
        \\message @alice:example.org m.text hello !ping edits=null
        \\message @alice:example.org m.text ! edits=null
        \\message @alice:example.org m.emote !ping edits=null
        \\
    );
}

test "a mention of the bot runs a command, with a custom prefix too" {
    const pill = "{\"type\":\"m.room.message\",\"event_id\":\"$pill\",\"sender\":\"@alice:example.org\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"Mr Bot: ping\"," ++
        "\"format\":\"org.matrix.custom.html\",\"formatted_body\":\"<a href=\\\"https://matrix.to/#/@bot:example.org\\\">Mr Bot</a>: ping\"}}";
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", pill ++ "," ++ text("$1", "@bot:example.org ping") ++ "," ++
        text("$2", "bot, ping") ++ "," ++ text("$3", "!ping") ++ "," ++ text("$4", "@bot:example.org:8448 ping")) } };
    var config = options(.{}, null);
    config.prefix = "bot, ";
    try expectCommands(&home, config,
        \\ping
        \\ping
        \\ping
        \\message @alice:example.org m.text !ping edits=null
        \\message @alice:example.org m.text @bot:example.org:8448 ping edits=null
        \\
    );
}

test "a wrong argument is answered with the usage and never repeated" {
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "!add hunter2") ++ "," ++ text("$2", "!ping hunter2")) } };
    defer home.deinit();
    std.testing.log_level = .err;
    try home.start();
    try std.testing.expectError(error.Unauthorized, runTable(&home, allocator, options(.{}, null), Commands.table));
    try std.testing.expectEqual(2, home.sends);
    try std.testing.expect(std.mem.find(u8, home.sent.items, "hunter2") == null);
    try std.testing.expect(std.mem.find(u8, home.sent.items,
        \\{"msgtype":"m.notice","body":"Argument \"count\" must be a whole number from 0 to 255.\nUsage: !add <count> [color] [note...]",
    ) != null);
    try std.testing.expect(std.mem.find(u8, home.sent.items, "\\nUsage: !ping\"") != null);
}

test "commands in own events, notices and edits run only on request" {
    const edit = "{\"type\":\"m.room.message\",\"event_id\":\"$edit\",\"sender\":\"@alice:example.org\",\"content\":{\"msgtype\":\"m.text\",\"body\":\"* !add 3\"," ++
        "\"m.new_content\":{\"msgtype\":\"m.text\",\"body\":\"!add 3\"},\"m.relates_to\":{\"rel_type\":\"m.replace\",\"event_id\":\"$typo\"}}}";
    const batches: []const []const u8 = &.{ joined("s1", ""), joined("s2", message("$own", "@bot:example.org", "m.text", "!add 1") ++ "," ++
        message("$notice", "@alice:example.org", "m.notice", "!add 2") ++ "," ++ edit) };
    var skipped: Homeserver = .{ .batches = batches };
    try expectCommands(&skipped, options(.{}, null), "");
    var config = options(.{}, null);
    config.own_events = true;
    config.notices = true;
    config.edits = true;
    var requested: Homeserver = .{ .batches = batches };
    try expectCommands(&requested, config, "add 1 red -\nadd 2 red -\nadd 3 red -\n");
}

test "a plaintext command in a room known to be encrypted does not run" {
    const encryption = "{\"type\":\"m.room.encryption\",\"event_id\":\"$enc\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";
    var home: Homeserver = .{ .batches = &.{ joined("s1", encryption), joined("s2", text("$1", "!ping") ++ "," ++ text("$2", "!add x")) } };
    try expectCommands(&home, options(.{}, null),
        \\message @alice:example.org m.text !ping edits=null
        \\message @alice:example.org m.text !add x edits=null
        \\
    );
}

test "an empty or invalid command prefix is refused before any request" {
    std.testing.log_level = .err;
    var home: Homeserver = .{};
    defer home.deinit();
    try home.start();
    for ([_][]const u8{ "", "\xff" }) |prefix| {
        var config = options(.{}, null);
        config.prefix = prefix;
        try std.testing.expectError(error.InvalidPrefix, runBot(&home, allocator, config));
    }
    try std.testing.expectEqual(0, home.server.requests.load(.acquire));
}

const room_path = "%21room%3Aexample.org";
const space_path = "%21space%3Aexample.org";
const forbidden = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"synthetic\"}";
const refusal = "You are not allowed to run this command, or I could not check it.";

fn membership(comptime room: []const u8, comptime user: []const u8, comptime value: []const u8) Homeserver.State {
    return .{ .path = room ++ "/m.room.member/%40" ++ user ++ "%3Aexample.org", .content = "{\"membership\":\"" ++ value ++ "\"}" };
}

fn levels(comptime room: []const u8, comptime content: []const u8) Homeserver.State {
    return .{ .path = room ++ "/m.room.power_levels", .content = content };
}

/// A first sync that lists the room, and the Space with the section and state given.
fn withSpace(comptime room_state: []const u8, comptime section: []const u8, comptime space_state: []const u8) []const u8 {
    const space = "\"!space:example.org\":{\"state\":{\"events\":[" ++ space_state ++ "]}}";
    const room = "\"!room:example.org\":{\"timeline\":{\"events\":[" ++ room_state ++ "]}}";
    if (std.mem.eql(u8, section, "join")) return batch("s1", "\"join\":{" ++ room ++ "," ++ space ++ "}");
    return batch("s1", "\"join\":{" ++ room ++ "},\"" ++ section ++ "\":{" ++ space ++ "}");
}

fn go(ctx: *bot.Context, _: struct {}) !void {
    try Transcript.add(ctx, "ran", .{});
}

/// Runs `!go` and `!help` from alice after `first`. Both must agree on whether she may run it.
fn expectAccess(comptime command: anytype, comptime first: []const u8, states: []const Homeserver.State, allowed: bool) !void {
    std.testing.log_level = .err;
    var home: Homeserver = .{ .states = states, .batches = &.{ first, joined("s2", text("$1", "!go") ++ "," ++ text("$2", "!help")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try home.start();
    try std.testing.expectError(error.Unauthorized, runTable(&home, allocator, options(.{ .message = Transcript.message }, &seen), .{ .go = command }));
    try std.testing.expectEqualStrings(if (allowed) "ran\n" else "", seen.lines.items);
    try std.testing.expectEqual(!allowed, std.mem.find(u8, home.sent.items, refusal) != null);
    try std.testing.expectEqual(allowed, std.mem.find(u8, home.sent.items, "\\n!go") != null);
}

const alice_joined = membership(room_path, "alice", "join");

test "min_level compares the current level of the sender in the room" {
    const command = .{ .run = go, .min_level = 50 };
    const first = comptime joined("s1", create("11"));
    for ([_]struct { []const u8, bool }{
        .{ "{\"users\":{\"@alice:example.org\":49}}", false },
        .{ "{\"users\":{\"@alice:example.org\":50}}", true },
        .{ "{\"users\":{\"@alice:example.org\":51}}", true },
        .{ "{\"users\":{\"@alice:example.org\":-1},\"users_default\":100}", false },
        .{ "{\"users_default\":50}", true },
        .{ "{\"users\":{\"@bob:example.org\":100}}", false },
        .{ "{}", false },
        // Malformed for version 11.
        .{ "{\"users\":{\"@alice:example.org\":\"100\"}}", false },
        .{ "{\"users\":{\"@alice:example.org\":100},\"ban\":null}", false },
        .{ "[]", false },
    }) |case| try expectAccess(command, first, &.{ alice_joined, .{ .path = room_path ++ "/m.room.power_levels", .content = case[0] } }, case[1]);
}

test "min_level denies when state is missing, unreadable or of an unknown version" {
    const command = .{ .run = go, .min_level = 50 };
    const moderator = levels(room_path, "{\"users\":{\"@alice:example.org\":100}}");
    const redacted = "{\"type\":\"m.room.create\",\"event_id\":\"$create\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"creator\":\"@alice:example.org\"},\"unsigned\":{\"redacted_because\":{}}}";
    try expectAccess(command, comptime joined("s1", ""), &.{ alice_joined, moderator }, false);
    try expectAccess(command, comptime joined("s1", create("org.example.future")), &.{ alice_joined, moderator }, false);
    try expectAccess(command, comptime joined("s1", redacted), &.{ alice_joined, moderator }, false);
    const first = comptime joined("s1", create("11"));
    try expectAccess(command, first, &.{alice_joined}, false);
    try expectAccess(command, first, &.{ alice_joined, .{ .path = moderator.path, .status = "403 Forbidden", .content = forbidden } }, false);
    // Rooms keep the level of a user who left.
    try expectAccess(command, first, &.{moderator}, false);
    try expectAccess(command, first, &.{ membership(room_path, "alice", "ban"), moderator }, false);
}

test "creators pass every level only from room version 12 on" {
    const command = .{ .run = go, .min_level = 9007199254740991 };
    const additional = "{\"type\":\"m.room.create\",\"event_id\":\"$create\",\"sender\":\"@bob:example.org\",\"state_key\":\"\",\"content\":{\"room_version\":\"12\",\"additional_creators\":[\"@alice:example.org\"]}}";
    const malformed = "{\"type\":\"m.room.create\",\"event_id\":\"$create\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"room_version\":\"12\",\"additional_creators\":[7]}}";
    const none = levels(room_path, "{}");
    try expectAccess(command, comptime joined("s1", create("12")), &.{alice_joined}, true);
    try expectAccess(command, comptime joined("s1", additional), &.{alice_joined}, true);
    try expectAccess(command, comptime joined("s1", malformed), &.{ alice_joined, none }, false);
    try expectAccess(command, comptime joined("s1", create("11")), &.{ alice_joined, none }, false);
    // A creator who left is not a member any more.
    try expectAccess(command, comptime joined("s1", create("12")), &.{membership(room_path, "alice", "leave")}, false);
}

test "level_room takes the level from another room that the bot has joined" {
    const command = .{ .run = go, .min_level = 50, .level_room = "!space:example.org" };
    const states: []const Homeserver.State = &.{
        membership(space_path, "alice", "join"),
        levels(space_path, "{\"users\":{\"@alice:example.org\":50}}"),
        alice_joined,
        levels(room_path, "{}"),
    };
    try expectAccess(command, comptime withSpace(create("11"), "join", create("11")), states, true);
    try expectAccess(command, comptime withSpace(create("11"), "join", ""), states, false);
    // A kick after sync leaves the bot looking at historical state.
    try expectAccess(command, comptime withSpace(create("11"), "join", create("11")), &.{
        states[0], states[1], membership(space_path, "bot", "leave"),
    }, false);
    // The server still answers with the state from when the bot left.
    try expectAccess(command, comptime withSpace(create("11"), "leave", create("11")), states, false);
    try expectAccess(command, comptime joined("s1", create("11")), states, false);
    // The level in the room of the command does not count.
    try expectAccess(command, comptime withSpace(create("11"), "join", create("11")), &.{
        membership(space_path, "alice", "join"), levels(space_path, "{}"), alice_joined, levels(room_path, "{\"users_default\":100}"),
    }, false);
    try expectAccess(command, comptime withSpace(create("11"), "join", create("11")), states[1..], false);
}

test "member_of asks the server, because sync leaves out members" {
    const command = .{ .run = go, .member_of = "!space:example.org" };
    // What sync said about alice is old.
    const stale = "{\"type\":\"m.room.member\",\"event_id\":\"$m\",\"sender\":\"@alice:example.org\",\"state_key\":\"@alice:example.org\",\"content\":{\"membership\":\"join\"}}";
    const first = comptime withSpace("", "join", stale);
    try expectAccess(command, first, &.{membership(space_path, "alice", "join")}, true);
    inline for (.{ "leave", "ban", "invite", "knock", "future" }) |value| try expectAccess(command, first, &.{membership(space_path, "alice", value)}, false);
    try expectAccess(command, first, &.{}, false);
    try expectAccess(command, first, &.{.{ .path = space_path ++ "/m.room.member/%40alice%3Aexample.org", .content = "{\"membership\":7}" }}, false);
    try expectAccess(command, first, &.{.{ .path = space_path ++ "/m.room.member/%40alice%3Aexample.org", .status = "500 Internal Server Error", .content = "{}" }}, false);
    try expectAccess(command, comptime withSpace("", "invite", stale), &.{membership(space_path, "alice", "join")}, false);
}

test "users lists who may run a command, compared exactly" {
    const first = comptime joined("s1", "");
    try expectAccess(.{ .run = go, .users = &.{ "@bob:example.org", "@alice:example.org" } }, first, &.{}, true);
    try expectAccess(.{ .run = go, .users = &[_][]const u8{"@alice:example.org"} }, first, &.{}, true);
    try expectAccess(.{ .run = go, .users = @as([]const []const u8, &.{"@alice:example.org"}) }, first, &.{}, true);
    try expectAccess(.{ .run = go, .users = &.{ "@Alice:example.org", "@alice:example.org:8448" } }, first, &.{}, false);
    try expectAccess(.{ .run = go, .users = &.{} }, first, &.{}, false);
}

fn yes(ctx: *const bot.Context) !bool {
    return std.mem.eql(u8, ctx.sender, "@alice:example.org");
}

fn no(_: *const bot.Context) !bool {
    return false;
}

fn broken(_: *const bot.Context) !bool {
    return error.Synthetic;
}

fn unexpected(ctx: *const bot.Context) !bool {
    try ctx.userData(Transcript).lines.print(allocator, "asked\n", .{});
    return true;
}

test "allow decides with a function, and its error denies" {
    const first = comptime joined("s1", "");
    try expectAccess(.{ .run = go, .allow = yes }, first, &.{}, true);
    try expectAccess(.{ .run = go, .allow = no }, first, &.{}, false);
    try expectAccess(.{ .run = go, .allow = broken }, first, &.{}, false);
}

test "a command needs all of its requirements" {
    const first = comptime withSpace(create("11"), "join", create("11"));
    const space: []const Homeserver.State = &.{ membership(space_path, "alice", "join"), levels(space_path, "{\"users\":{\"@alice:example.org\":50}}") };
    const all = .{ .run = go, .users = &.{"@alice:example.org"}, .member_of = "!space:example.org", .level_room = "!space:example.org", .min_level = 50, .allow = yes };
    try expectAccess(all, first, space, true);
    try expectAccess(all, first, space[0..1], false);
    try expectAccess(all, first, space[1..], false);
    try expectAccess(.{ .run = go, .users = &.{"@alice:example.org"}, .allow = no }, first, space, false);
    // The function is asked only about a sender who meets the others.
    try expectAccess(.{ .run = go, .users = &.{"@bob:example.org"}, .allow = unexpected }, first, space, false);
}

fn runAccess(home: *Homeserver, config: bot.Options, comptime commands: anytype) !void {
    std.testing.log_level = .err;
    try home.start();
    try std.testing.expectError(error.Unauthorized, runTable(home, allocator, config, commands));
}

test "help lists the commands of the sender with their arguments, one request per fact" {
    const commands = .{
        .ping = .{ .run = go, .help = "Check that the bot is alive" },
        .create = .{ .run = Commands.add, .help = "Create a room", .min_level = 50 },
        .close = .{ .run = go, .min_level = 50 },
        .purge = .{ .run = go, .help = "Hidden", .min_level = 51 },
    };
    var home: Homeserver = .{
        .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "!help") ++ "," ++ message("$2", "@bob:example.org", "m.text", "@bot:example.org help")) },
        .states = &.{ alice_joined, levels(room_path, "{\"users\":{\"@alice:example.org\":50}}") },
    };
    defer home.deinit();
    try runAccess(&home, options(.{}, null), commands);
    var lines = std.mem.splitScalar(u8, home.sent.items, '\n');
    try std.testing.expect(std.mem.find(u8, lines.next().?,
        \\"body":"Commands you can use:\n!ping: Check that the bot is alive\n!create <count> [color] [note...]: Create a room\n!close"
    ) != null);
    try std.testing.expect(std.mem.find(u8, lines.next().?,
        \\"body":"Commands you can use:\n!ping: Check that the bot is alive"
    ) != null);
    // Three checks for alice, then only the missing membership of bob.
    try std.testing.expectEqual(4, home.state_requests);
}

test "a denied sender never sees the usage, and wrong arguments of help get one" {
    const commands = .{ .add = .{ .run = Commands.add, .help = "Add", .users = &.{"@bob:example.org"} } };
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "!add hunter2") ++ "," ++ text("$2", "!help hunter2") ++ "," ++ text("$3", "!help")) } };
    defer home.deinit();
    try runAccess(&home, options(.{}, null), commands);
    var lines = std.mem.splitScalar(u8, home.sent.items, '\n');
    try std.testing.expect(std.mem.find(u8, lines.next().?, refusal) != null);
    try std.testing.expect(std.mem.find(u8, lines.next().?, "This command takes no arguments.\\nUsage: !help\"") != null);
    try std.testing.expect(std.mem.find(u8, lines.next().?, "There are no commands that you can use.") != null);
    try std.testing.expect(std.mem.find(u8, home.sent.items, "hunter2") == null);
}

test "help is a normal message without commands, and a table can replace it" {
    const batches: []const []const u8 = &.{ joined("s1", ""), joined("s2", text("$1", "!help")) };
    inline for (.{ .{ .{}, "message @alice:example.org m.text !help edits=null\n" }, .{ .{ .help = .{ .run = go } }, "ran\n" } }) |case| {
        var home: Homeserver = .{ .batches = batches };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        try runAccess(&home, options(.{ .message = Transcript.message }, &seen), case[0]);
        try std.testing.expectEqualStrings(case[1], seen.lines.items);
        try std.testing.expectEqual(0, home.sends);
    }
}

test "plaintext help in a room known to be encrypted gets no answer and no check" {
    const encryption = "{\"type\":\"m.room.encryption\",\"event_id\":\"$enc\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";
    var home: Homeserver = .{ .batches = &.{ joined("s1", encryption), joined("s2", text("$1", "!help") ++ "," ++ text("$2", "!go")) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAccess(&home, options(.{}, &seen), .{ .go = .{ .run = go, .min_level = 0, .allow = unexpected } });
    try std.testing.expectEqualStrings("", seen.lines.items);
    try std.testing.expectEqual(0, home.sends + home.state_requests);
}

test "permission checks clean up after every allocation failure" {
    std.testing.log_level = .err;
    const commands = .{ .go = .{ .run = go, .help = "Go", .min_level = 50, .users = &.{"@alice:example.org"}, .allow = yes } };
    var home: Homeserver = .{
        .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "!go") ++ "," ++ text("$2", "!help")) },
        .states = &.{ alice_joined, levels(room_path, "{\"users\":{\"@alice:example.org\":50}}") },
    };
    defer home.deinit();
    try home.start();
    var seen: Transcript = .{};
    defer seen.deinit();
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        seen.lines.clearRetainingCapacity();
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = runTable(&home, failing.allocator(), options(.{}, &seen), commands);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) {
            try std.testing.expectError(error.Unauthorized, result);
            try std.testing.expectEqualStrings("ran\n", seen.lines.items);
            break;
        }
        try std.testing.expectError(error.OutOfMemory, result);
    }
}
