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
    /// Target and body of each `POST` that creates a room or changes a membership.
    posts: std.ArrayList(u8) = .empty,
    /// Answers for the first of them. An empty one drops the connection. Later ones succeed.
    post_errors: []const []const u8 = &.{},
    /// Answers to other `GET` requests, by exact target.
    lookups: []const State = &.{},
    /// Until the bot has sent this many events, polls after the last batch end empty at their timeout.
    quiet_until: usize = 0,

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
        self.posts.deinit(allocator);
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
            if (self.sends < self.quiet_until) {
                const wait = target[std.mem.find(u8, target, "?timeout=").? + "?timeout=".len ..];
                try io.sleep(.fromMilliseconds(try std.fmt.parseInt(i64, wait[0..std.mem.findScalar(u8, wait, '&').?], 10)), .awake);
                var buf: [32]u8 = undefined;
                return TestServer.replyJson(w, "200 OK", try std.fmt.bufPrint(&buf, "{{\"next_batch\":\"s{d}\"}}", .{since}));
            }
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
        for (self.lookups) |known| if (std.mem.eql(u8, target, known.path)) return TestServer.replyJson(w, known.status, known.content);
        if (std.mem.startsWith(u8, target, "/_matrix/client/v3/directory/room/"))
            return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}");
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
        if (std.mem.eql(u8, server.lastMethod(), "POST")) {
            const attempt = std.mem.countScalar(u8, self.posts.items, '\n');
            try self.posts.print(allocator, "{s} {s}\n", .{ target["/_matrix/client/v3/".len..], server.lastBody() });
            if (attempt < self.post_errors.len) {
                try w.writeAll(self.post_errors[attempt]);
                return self.post_errors[attempt].len != 0;
            }
            return TestServer.replyJson(w, "200 OK", if (std.mem.endsWith(u8, target, "/createRoom")) "{\"room_id\":\"!new:example.org\"}" else "{}");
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
    return runAfter(home, joined("s1", ""), act);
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

test "without crypto an encrypted event reaches only the event handler and gets no answer" {
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", "{\"type\":\"m.room.encrypted\",\"event_id\":\"$1\",\"sender\":\"@alice:example.org\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"session_id\":\"s\",\"ciphertext\":\"AwgA\"}}") }, .encrypted = true };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = Transcript.message, .event = struct {
        fn run(ctx: *bot.Context, event: matrix.Event) !void {
            try std.testing.expectEqualStrings("m.room.encrypted", event.event_type);
            try std.testing.expect(!ctx.was_encrypted);
            try std.testing.expectError(error.EncryptedRoom, ctx.reply("x"));
            ctx.userData(Transcript).entered.set(ctx.io);
        }
    }.run }, &seen));
    try std.testing.expect(seen.entered.isSet());
    try std.testing.expectEqualStrings("", seen.lines.items);
    try std.testing.expectEqualStrings("", home.sent.items);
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

fn createAndAnnounce(ctx: *bot.Context) !void {
    const room_id = try ctx.createRoom(.{ .name = "Team", .topic = "Plans" });
    try std.testing.expectEqualStrings("!new:example.org", room_id);
    try std.testing.expectEqual(null, ctx.client.store.room(room_id));
    try ctx.send(room_id, .{ .body = "welcome" });
    const source = try ctx.upload(room_id, "PNG", .{ .content_type = "image/png" });
    try ctx.sendMedia(room_id, .{ .msgtype = .image, .body = "a.png", .source = source });
    // Only the room that the server named counts as joined.
    try std.testing.expectError(error.NotJoined, ctx.send("!other:example.org", .{ .body = "x" }));
    try std.testing.expectError(error.NotJoined, ctx.upload("!other:example.org", "x", .{}));
}

test "a new room receives messages and media before the next sync" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, createAndAnnounce);
    try std.testing.expectEqualStrings("createRoom {\"name\":\"Team\",\"topic\":\"Plans\"}\n", home.posts.items);
    try std.testing.expectEqual(1, std.mem.countScalar(u8, home.uploads.items, '\n'));
    try expectSent(&home,
        \\%21new%3Aexample.org/send/m.room.message {"msgtype":"m.text","body":"welcome","m.mentions":{}}
        \\%21new%3Aexample.org/send/m.room.message {"msgtype":"m.image","body":"a.png","url":"mxc://example.org/media"}
        \\
    );
}

fn expectNewRoomRefused(ctx: *bot.Context, expected: bot.ActionError) !void {
    const room_id = try ctx.createRoom(.{});
    try std.testing.expectError(expected, ctx.send(room_id, .{ .body = "x" }));
    try std.testing.expectError(expected, ctx.upload(room_id, "x", .{}));
    try std.testing.expectError(expected, ctx.sendMedia(room_id, .{ .msgtype = .file, .body = "x", .source = .{ .plain = try .parse("mxc://example.org/x") } }));
}

test "a new room that is or may be encrypted receives nothing" {
    var encrypted: Homeserver = .{ .encrypted = true };
    defer encrypted.deinit();
    try runAction(&encrypted, struct {
        fn act(ctx: *bot.Context) !void {
            try expectNewRoomRefused(ctx, error.EncryptedRoom);
        }
    }.act);
    var uncertain: Homeserver = .{ .check_error = "403 Forbidden" };
    defer uncertain.deinit();
    try runAction(&uncertain, struct {
        fn act(ctx: *bot.Context) !void {
            try expectNewRoomRefused(ctx, error.RequestFailed);
        }
    }.act);
    for ([_]*Homeserver{ &encrypted, &uncertain }) |home| try std.testing.expectEqual(0, home.uploads.items.len + home.sent.items.len);
}

test "what sync says about a new room replaces what its creation said" {
    const Handlers = struct {
        fn message(ctx: *bot.Context, value: bot.Message) !void {
            if (std.mem.eql(u8, value.body, "create")) {
                _ = try ctx.createRoom(.{});
            } else if (std.mem.eql(u8, value.body, "early")) {
                // A later event of the same batch, so another context.
                try ctx.send("!new:example.org", .{ .body = "early" });
            } else {
                try std.testing.expectError(error.NotJoined, ctx.send("!new:example.org", .{ .body = "late" }));
                ctx.userData(Transcript).entered.set(ctx.io);
            }
        }
    };
    var home: Homeserver = .{ .batches = &.{
        joined("s1", ""),
        joined("s2", text("$1", "create") ++ "," ++ text("$2", "early")),
        batch("s3", "\"leave\":{\"!new:example.org\":{}},\"join\":{\"!room:example.org\":{\"timeline\":{\"events\":[" ++ text("$3", "late") ++ "]}}}"),
    } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = Handlers.message }, &seen));
    try std.testing.expect(seen.entered.isSet());
    try std.testing.expectEqual(1, home.sends);
}

const new_path = "%21new%3Aexample.org";
const team_lookup = "/_matrix/client/v3/directory/room/%23team%3Aexample.org";
const team: Homeserver.State = .{ .path = team_lookup, .content = "{\"room_id\":\"!new:example.org\",\"servers\":[\"example.org\"]}" };

/// The first event of the new room.
fn createdBy(comptime user: []const u8) Homeserver.State {
    return .{
        .path = "/_matrix/client/v3/rooms/" ++ new_path ++ "/messages?dir=f&limit=1",
        .content = "{\"start\":\"t1\",\"chunk\":[{\"type\":\"m.room.create\",\"event_id\":\"$create\",\"sender\":\"@" ++ user ++
            ":example.org\",\"state_key\":\"\",\"content\":{\"room_version\":\"12\"}}]}",
    };
}

const bot_joined_new = membership(new_path, "bot", "join");

fn createOrFind(ctx: *bot.Context) !void {
    const room_id = ctx.createRoom(.{ .name = "Team", .room_alias_name = "team" }) catch |err| room_id: {
        try std.testing.expectEqual(error.CreationUnknown, err);
        try std.testing.expect(ctx.lastFailure() != null);
        break :room_id try ctx.findRoom("team") orelse return err;
    };
    try std.testing.expectEqual(null, ctx.lastFailure());
    try ctx.send(room_id, .{ .body = "welcome" });
}

test "a creation with an unknown outcome is reported, never repeated, and found again by its alias" {
    for ([_][]const u8{
        "", // The connection breaks after the request.
        "HTTP/1.1 502 Bad Gateway\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 35\r\n\r\n{\"errcode\":\"M_UNKNOWN\",\"error\":\"x\"}",
        "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n",
        ok_answer,
    }) |answer| {
        var home: Homeserver = .{ .post_errors = &.{answer}, .lookups = &.{ team, comptime createdBy("bot") }, .states = &.{bot_joined_new} };
        defer home.deinit();
        try runAction(&home, createOrFind);
        try std.testing.expectEqualStrings("createRoom {\"name\":\"Team\",\"room_alias_name\":\"team\"}\n", home.posts.items);
        try expectSent(&home, new_path ++
            \\/send/m.room.message {"msgtype":"m.text","body":"welcome","m.mentions":{}}
            \\
        );
    }
}

test "a rate limited creation is repeated after the delay of the server, but not after a long one" {
    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"x\",\"retry_after_ms\":300}";
    const in_body = std.fmt.comptimePrint(too_many ++ "Content-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const in_both = std.fmt.comptimePrint(too_many ++ "Retry-After: 0\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    var home: Homeserver = .{ .post_errors = &.{ in_body, in_both } };
    defer home.deinit();
    const started = std.Io.Clock.awake.now(io);
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            _ = try ctx.createRoom(.{});
            try std.testing.expectEqual(null, ctx.lastFailure());
        }
    }.act);
    try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() >= 300);
    try std.testing.expectEqualStrings("createRoom {}\ncreateRoom {}\ncreateRoom {}\n", home.posts.items);

    var long: Homeserver = .{ .post_errors = &.{too_many ++ "Retry-After: 3600\r\nContent-Length: 0\r\n\r\n"} };
    defer long.deinit();
    try runAction(&long, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.RequestFailed, ctx.createRoom(.{}));
            try std.testing.expectEqual(3_600_000, ctx.lastFailure().?.retry_after_ms.?);
        }
    }.act);
    try std.testing.expectEqualStrings("createRoom {}\n", long.posts.items);
}

const forbidden_answer = std.fmt.comptimePrint("HTTP/1.1 403 Forbidden\r\nContent-Length: {d}\r\n\r\n{s}", .{ forbidden.len, forbidden });

test "a refused creation is certain unless the request changes the room after making it" {
    var plain: Homeserver = .{ .post_errors = &.{forbidden_answer} };
    defer plain.deinit();
    try runAction(&plain, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.RequestFailed, ctx.createRoom(.{ .name = "x" }));
            try std.testing.expectEqualStrings("M_FORBIDDEN", ctx.lastFailure().?.errcode.?);
            // Nothing to repeat or to find.
            try std.testing.expectError(error.InvalidRequest, ctx.createRoom(.{ .name = "\xff" }));
            try std.testing.expectError(error.InvalidRequest, ctx.createRoom(.{ .room_alias_name = "a:b" }));
        }
    }.act);
    try std.testing.expectEqualStrings("createRoom {\"name\":\"x\"}\n", plain.posts.items);

    // Synapse handles these after it made the room.
    const limited = too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n";
    var partial: Homeserver = .{ .post_errors = &.{ forbidden_answer, limited, forbidden_answer, limited, forbidden_answer, limited } };
    defer partial.deinit();
    try runAction(&partial, struct {
        fn act(ctx: *bot.Context) !void {
            for ([_]matrix.rooms.CreateRequest{
                .{ .initial_state = &.{matrix.rooms.encryption_state} },
                .{ .power_level_content_override = "{}" },
                .{ .invite = &.{"@bob:example.org"} },
            }) |request| for ([_]u16{ 403, 429 }) |status| {
                try std.testing.expectError(error.CreationUnknown, ctx.createRoom(request));
                try std.testing.expectEqual(status, ctx.lastFailure().?.status.?);
            };
        }
    }.act);
    try std.testing.expectEqual(6, std.mem.countScalar(u8, partial.posts.items, '\n'));
}

test "findRoom returns only a room that the bot created and is still in" {
    const own = comptime createdBy("bot");
    const Case = struct { lookups: []const Homeserver.State, states: []const Homeserver.State = &.{bot_joined_new}, expected: bot.FindError!?[]const u8 };
    for ([_]Case{
        .{ .lookups = &.{ team, own }, .expected = "!new:example.org" },
        .{ .lookups = &.{}, .expected = null },
        .{ .lookups = &.{ team, comptime createdBy("alice") }, .expected = error.NotOwnRoom },
        .{ .lookups = &.{ team, .{ .path = own.path, .content = "{\"start\":\"t1\",\"chunk\":[]}" } }, .expected = error.NotOwnRoom },
        .{ .lookups = &.{ team, own }, .states = &.{comptime membership(new_path, "bot", "leave")}, .expected = error.NotOwnRoom },
        .{ .lookups = &.{ team, own }, .states = &.{.{ .path = bot_joined_new.path, .status = "403 Forbidden", .content = forbidden }}, .expected = error.NotOwnRoom },
        .{ .lookups = &.{.{ .path = team_lookup, .status = "403 Forbidden", .content = forbidden }}, .expected = error.RequestFailed },
        .{ .lookups = &.{ team, .{ .path = own.path, .status = "403 Forbidden", .content = forbidden } }, .expected = error.RequestFailed },
    }) |case| {
        var home: Homeserver = .{
            .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")) },
            .lookups = case.lookups,
            .states = case.states,
        };
        defer home.deinit();
        var found: Found = .{ .expected = case.expected };
        try runAll(&home, options(.{ .message = Found.message }, &found));
        try std.testing.expect(found.matched);
    }
}

const Found = struct {
    expected: bot.FindError!?[]const u8,
    matched: bool = false,

    fn message(ctx: *bot.Context, _: bot.Message) !void {
        const self = ctx.userData(Found);
        try std.testing.expectError(error.InvalidRequest, ctx.findRoom("a:b"));
        try std.testing.expectEqualDeep(self.expected, ctx.findRoom("team"));
        // Finding a room does not make another one count as joined.
        const usable = if (self.expected) |room_id| room_id != null else |_| false;
        if (usable) try ctx.send("!new:example.org", .{ .body = "x" }) else try std.testing.expectError(error.NotJoined, ctx.send("!new:example.org", .{ .body = "x" }));
        self.matched = true;
    }
};

fn createTeam(ctx: *bot.Context, args: struct { name: []const u8, topic: ?[]const u8 = null }) !void {
    const room_id = try ctx.createRoom(.{ .name = args.name, .topic = args.topic });
    try ctx.invite(room_id, ctx.sender);
    try ctx.react("✅");
}

test "a command creates a room, invites its sender and confirms" {
    std.testing.log_level = .err;
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "!create \\\"Team room\\\"")) } };
    defer home.deinit();
    try home.start();
    try std.testing.expectError(error.Unauthorized, runTable(&home, allocator, options(.{}, null), .{ .create = .{ .run = createTeam } }));
    try std.testing.expectEqualStrings("createRoom {\"name\":\"Team room\"}\nrooms/" ++ new_path ++ "/invite {\"user_id\":\"@alice:example.org\"}\n", home.posts.items);
    try expectSent(&home,
        \\%21room%3Aexample.org/send/m.reaction {"m.relates_to":{"rel_type":"m.annotation","event_id":"$1","key":"✅"}}
        \\
    );
}

const ok_answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";

test "invite, kick and ban are repeated only after a rate limit" {
    const limited = too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n";
    const lost = "HTTP/1.1 502 Bad Gateway\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n";
    var home: Homeserver = .{ .post_errors = &.{ limited, ok_answer, lost, forbidden_answer } };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            try ctx.invite(ctx.room_id, "@bob:example.org");
            try std.testing.expectEqual(null, ctx.lastFailure());
            try std.testing.expectError(error.RequestFailed, ctx.kick(ctx.room_id, "@bob:example.org", "spam"));
            try std.testing.expectEqual(502, ctx.lastFailure().?.status.?);
            try std.testing.expectError(error.RequestFailed, ctx.ban(ctx.room_id, "@bob:example.org", null));
            try std.testing.expectEqualStrings("M_FORBIDDEN", ctx.lastFailure().?.errcode.?);
            try std.testing.expectError(error.InvalidRequest, ctx.invite(ctx.room_id, "bob"));
            try std.testing.expectError(error.InvalidRequest, ctx.kick("room", "@bob:example.org", null));
            try std.testing.expectError(error.InvalidRequest, ctx.ban(ctx.room_id, "@bob:example.org", "\xff"));
        }
    }.act);
    try std.testing.expectEqualStrings(
        \\rooms/%21room%3Aexample.org/invite {"user_id":"@bob:example.org"}
        \\rooms/%21room%3Aexample.org/invite {"user_id":"@bob:example.org"}
        \\rooms/%21room%3Aexample.org/kick {"user_id":"@bob:example.org","reason":"spam"}
        \\rooms/%21room%3Aexample.org/ban {"user_id":"@bob:example.org"}
        \\
    , home.posts.items);
}

test "name, topic and avatar replace the state of the room, also of an encrypted one" {
    var home: Homeserver = .{ .encrypted = true, .send_errors = &.{too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n"} };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            try ctx.setName(ctx.room_id, "Team \"A\"");
            try std.testing.expectEqualStrings("$sent", ctx.lastEventId().?);
            try ctx.setTopic(ctx.room_id, "");
            try ctx.setAvatar(ctx.room_id, .{ .plain = try .parse("mxc://example.org/a") });
            try std.testing.expectError(error.InvalidRequest, ctx.setName(ctx.room_id, "\xff"));
            try std.testing.expectError(error.InvalidRequest, ctx.setTopic(ctx.room_id, "\xff"));
            var url = "mxc://example.org/x".*;
            try std.testing.expectError(error.InvalidRequest, ctx.setAvatar(ctx.room_id, .{ .encrypted = .{ .url = &url, .key = @splat(1), .iv = @splat(0), .sha256 = @splat(0) } }));
            try std.testing.expectEqual(null, ctx.lastEventId());
        }
    }.act);
    const state = "/_matrix/client/v3/rooms/%21room%3Aexample.org/state/";
    try std.testing.expectEqualStrings(state ++ "m.room.name {\"name\":\"Team \\\"A\\\"\"}\n" ++
        state ++ "m.room.name {\"name\":\"Team \\\"A\\\"\"}\n" ++
        state ++ "m.room.topic {\"topic\":\"\"}\n" ++
        state ++ "m.room.avatar {\"url\":\"mxc://example.org/a\"}\n", home.sent.items);
}

test "a state change with an unknown outcome is not repeated" {
    var home: Homeserver = .{ .send_errors = &.{"HTTP/1.1 502 Bad Gateway\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n"} };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.RequestFailed, ctx.setName(ctx.room_id, "x"));
            try std.testing.expectEqual(502, ctx.lastFailure().?.status.?);
        }
    }.act);
    try std.testing.expectEqual(1, home.sends);
}

/// For a failure after the first `PUT`.
const sent_answer = answer: {
    const body = "{\"event_id\":\"$first\"}";
    break :answer std.fmt.comptimePrint("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
};

/// Runs `act` for one message after `first`, the first sync.
fn runAfter(home: *Homeserver, first: []const u8, comptime act: fn (*bot.Context) anyerror!void) !void {
    home.batches = &.{ first, joined("s2", text("$1", "x")) };
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(home, options(.{ .message = struct {
        fn run(ctx: *bot.Context, _: bot.Message) !void {
            try act(ctx);
            ctx.userData(Transcript).entered.set(ctx.io);
        }
    }.run }, &seen));
    try std.testing.expect(seen.entered.isSet());
}

test "setUserLevel changes one entry and reads the levels again after a rate limit" {
    const limited = too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n";
    var home: Homeserver = .{
        .send_errors = &.{ limited, sent_answer, forbidden_answer },
        .states = &.{levels(room_path, "{\"users\":{\"@bob:example.org\":50},\"org.example\":{\"a\":[1.50,null]},\"events\":{\"m.room.name\":60},\"ban\":70}")},
    };
    defer home.deinit();
    try runAfter(&home, comptime joined("s1", create("11")), struct {
        fn act(ctx: *bot.Context) !void {
            try ctx.setUserLevel(ctx.room_id, "@carol:example.org", 50);
            try std.testing.expectEqualStrings("$first", ctx.lastEventId().?);
            try std.testing.expectEqual(null, ctx.lastFailure());
            try std.testing.expectError(error.RequestFailed, ctx.setUserLevel(ctx.room_id, "@bob:example.org", 0));
            try std.testing.expectEqualStrings("M_FORBIDDEN", ctx.lastFailure().?.errcode.?);
            try std.testing.expectError(error.InvalidRequest, ctx.setUserLevel(ctx.room_id, "bob", 0));
        }
    }.act);
    const put = "/_matrix/client/v3/rooms/" ++ room_path ++ "/state/m.room.power_levels ";
    const rest = "\"org.example\":{\"a\":[1.50,null]},\"events\":{\"m.room.name\":60},\"ban\":70}\n";
    const added = put ++ "{\"users\":{\"@bob:example.org\":50,\"@carol:example.org\":50}," ++ rest;
    try std.testing.expectEqualStrings(added ++ added ++ put ++ "{\"users\":{\"@bob:example.org\":0}," ++ rest, home.sent.items);
    try std.testing.expectEqual(3, home.state_requests);
}

test "setUserLevel changes nothing for a creator or in a room it does not know" {
    const Case = struct {
        fn creator(ctx: *bot.Context) !void {
            try std.testing.expectError(error.RoomCreator, ctx.setUserLevel(ctx.room_id, "@alice:example.org", 0));
            try std.testing.expectError(error.NotJoined, ctx.setUserLevel("!other:example.org", "@bob:example.org", 0));
        }
        fn unknown(ctx: *bot.Context) !void {
            try std.testing.expectError(error.UnknownCreators, ctx.setUserLevel(ctx.room_id, "@bob:example.org", 0));
        }
        fn unreadable(ctx: *bot.Context) !void {
            try std.testing.expectError(error.RequestFailed, ctx.setUserLevel(ctx.room_id, "@bob:example.org", 0));
        }
    };
    const known: []const Homeserver.State = &.{levels(room_path, "{}")};
    inline for (.{
        .{ joined("s1", create("12")), Case.creator, known },
        .{ joined("s1", ""), Case.unknown, known },
        .{ joined("s1", create("org.example.future")), Case.unknown, known },
        .{ joined("s1", create("11")), Case.unreadable, &[_]Homeserver.State{} },
        .{ joined("s1", create("11")), Case.unreadable, &[_]Homeserver.State{levels(room_path, "{\"users\":7}")} },
    }) |case| {
        var home: Homeserver = .{ .states = case[2] };
        defer home.deinit();
        try runAfter(&home, case[0], case[1]);
        try std.testing.expectEqualStrings("", home.sent.items);
    }
}

test "setUserLevel works in a new room and knows its creators" {
    var home: Homeserver = .{ .states = &.{
        .{ .path = new_path ++ "/m.room.create", .content = "{\"room_version\":\"12\",\"additional_creators\":[\"@carol:example.org\"]}" },
        levels(new_path, "{\"users\":{}}"),
    } };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            const room_id = try ctx.createRoom(.{});
            try ctx.setUserLevel(room_id, ctx.sender, 100);
            try std.testing.expectError(error.RoomCreator, ctx.setUserLevel(room_id, "@carol:example.org", 0));
            try std.testing.expectError(error.RoomCreator, ctx.setUserLevel(room_id, "@bot:example.org", 0));
        }
    }.act);
    try std.testing.expectEqualStrings("/_matrix/client/v3/rooms/" ++ new_path ++ "/state/m.room.power_levels {\"users\":{\"@alice:example.org\":100}}\n", home.sent.items);

    var future: Homeserver = .{ .states = &.{ .{ .path = new_path ++ "/m.room.create", .content = "{\"room_version\":\"org.example.future\"}" }, levels(new_path, "{}") } };
    defer future.deinit();
    try runAction(&future, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.UnknownCreators, ctx.setUserLevel(try ctx.createRoom(.{}), ctx.sender, 100));
        }
    }.act);
    try std.testing.expectEqualStrings("", future.sent.items);
}

test "createSpace makes a Space and keeps its type" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            _ = try ctx.createSpace(.{ .name = "Teams" });
            try std.testing.expectError(error.InvalidRequest, ctx.createSpace(.{ .creation_content = "{}" }));
        }
    }.act);
    try std.testing.expectEqualStrings("createRoom {\"name\":\"Teams\",\"creation_content\":{\"type\":\"m.space\"}}\n", home.posts.items);
}

const bot_joined_space = membership(space_path, "bot", "join");
const child_key = "/m.space.child/" ++ room_path;
const old_link: Homeserver.State = .{ .path = space_path ++ child_key, .content = "{\"via\":[\"example.org\"],\"order\":\"a\",\"org.example\":1.50}" };
const new_link: Homeserver.State = .{ .path = new_path ++ child_key, .content = "{\"via\":[\"other.example\"]}" };
const new_space: Homeserver.State = .{ .path = new_path ++ "/m.room.create", .content = "{\"type\":\"m.space\",\"room_version\":\"11\"}" };
const put_link = "/_matrix/client/v3/rooms/" ++ new_path ++ "/state" ++ child_key ++ " {\"via\":[\"example.org\"],\"order\":\"a\",\"org.example\":1.50}\n";
const clear_link = "/_matrix/client/v3/rooms/" ++ space_path ++ "/state" ++ child_key ++ " {}\n";

/// Moves the room between the Spaces, which must give `expected`, and compares every write. The bot is in
/// both Spaces unless `states` says otherwise.
fn expectMove(states: []const Homeserver.State, send_errors: []const []const u8, comptime expected: ?bot.MoveError, writes: []const u8) !void {
    const all = try std.mem.concat(allocator, Homeserver.State, &.{ states, &.{ bot_joined_new, bot_joined_space } });
    defer allocator.free(all);
    var home: Homeserver = .{ .states = all, .send_errors = send_errors };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            const moved = ctx.moveRoom(ctx.room_id, .{ .from = "!space:example.org", .to = "!new:example.org" });
            if (expected) |err| {
                try std.testing.expectError(err, moved);
                try std.testing.expectEqual(null, ctx.lastEventId());
            } else {
                try moved;
                try std.testing.expectEqual(null, ctx.lastFailure());
            }
        }
    }.act);
    try std.testing.expectEqualStrings(writes, home.sent.items);
}

test "moveRoom adds the link with its content before it removes the old one" {
    const limited = too_many ++ "Retry-After: 0\r\nContent-Length: 0\r\n\r\n";
    try expectMove(&.{ old_link, new_space }, &.{}, null, put_link ++ clear_link);
    try expectMove(&.{ old_link, new_space }, &.{limited}, null, put_link ++ put_link ++ clear_link);
}

test "a move that stops halfway is reported and can be repeated" {
    const lost = "HTTP/1.1 502 Bad Gateway\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n";
    // The old link stays if the new one is not certain.
    try expectMove(&.{ old_link, new_space }, &.{forbidden_answer}, error.RequestFailed, put_link);
    try expectMove(&.{ old_link, new_space }, &.{lost}, error.RequestFailed, put_link);
    try expectMove(&.{ old_link, new_space }, &.{ sent_answer, forbidden_answer }, error.PartialMove, put_link ++ clear_link);
    try expectMove(&.{ old_link, new_space }, &.{ sent_answer, lost }, error.PartialMove, put_link ++ clear_link);
    // Repeated with the state after those: the new link stays as it is.
    try expectMove(&.{ old_link, new_link, new_space }, &.{}, null, clear_link);
    try expectMove(&.{ .{ .path = old_link.path, .content = "{}" }, new_link, new_space }, &.{}, null, "");
}

test "moveRoom trusts an existing link only in a Space that the bot is in" {
    const room: Homeserver.State = .{ .path = new_space.path, .content = "{\"room_version\":\"11\"}" };
    const no_link: Homeserver.State = .{ .path = old_link.path, .content = "{}" };
    // Any room can hold an `m.space.child`.
    try expectMove(&.{ old_link, new_link, room }, &.{}, error.NotASpace, "");
    try expectMove(&.{ no_link, new_link, room }, &.{}, error.NotASpace, "");
    // The server still shows the state from when the bot left.
    const left_new = comptime membership(new_path, "bot", "leave");
    const left_old = comptime membership(space_path, "bot", "ban");
    try expectMove(&.{ old_link, new_link, new_space, left_new }, &.{}, error.NotJoined, "");
    try expectMove(&.{ no_link, new_link, new_space, left_new }, &.{}, error.NotJoined, "");
    try expectMove(&.{ no_link, new_link, new_space, left_old }, &.{}, error.NotJoined, "");
    try expectMove(&.{ old_link, new_space, .{ .path = left_new.path, .status = "403 Forbidden", .content = forbidden } }, &.{}, error.NotJoined, "");
}

test "moveRoom changes nothing if it cannot confirm the Spaces" {
    try expectMove(&.{new_space}, &.{}, error.NotInSpace, "");
    try expectMove(&.{ .{ .path = old_link.path, .content = "{}" }, new_space }, &.{}, error.NotInSpace, "");
    try expectMove(&.{old_link}, &.{}, error.NotASpace, "");
    try expectMove(&.{ old_link, .{ .path = new_space.path, .content = "{\"room_version\":\"11\"}" } }, &.{}, error.NotASpace, "");
    try expectMove(&.{ .{ .path = old_link.path, .status = "403 Forbidden", .content = forbidden }, new_space }, &.{}, error.RequestFailed, "");
    try expectMove(&.{ old_link, .{ .path = new_link.path, .status = "403 Forbidden", .content = forbidden }, new_space }, &.{}, error.RequestFailed, "");
    var home: Homeserver = .{ .states = &.{ old_link, new_link, new_space } };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.InvalidRequest, ctx.moveRoom(ctx.room_id, .{ .from = "!space:example.org", .to = "!space:example.org" }));
            try std.testing.expectError(error.InvalidRequest, ctx.moveRoom(ctx.room_id, .{ .from = "!space:example.org", .to = ctx.room_id }));
            try std.testing.expectError(error.InvalidRequest, ctx.moveRoom("room", .{ .from = "!space:example.org", .to = "!new:example.org" }));
        }
    }.act);
    try std.testing.expectEqualStrings("", home.sent.items);
}

test "room actions clean up after every allocation failure" {
    std.testing.log_level = .err;
    var home: Homeserver = .{
        .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")) },
        .lookups = &.{ team, comptime createdBy("bot") },
        .states = &.{ old_link, new_space, bot_joined_new, bot_joined_space, levels(new_path, "{}") },
    };
    defer home.deinit();
    try home.start();
    var seen: Transcript = .{};
    defer seen.deinit();
    const config = options(.{ .message = struct {
        fn run(ctx: *bot.Context, _: bot.Message) !void {
            const room_id = try ctx.createRoom(.{ .room_alias_name = "team" });
            _ = try ctx.findRoom("team");
            try ctx.invite(room_id, ctx.sender);
            try ctx.setUserLevel(room_id, ctx.sender, 50);
            try ctx.moveRoom(ctx.room_id, .{ .from = "!space:example.org", .to = room_id });
            ctx.userData(Transcript).entered.set(ctx.io);
        }
    }.run }, &seen);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = runBot(&home, failing.allocator(), config);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (failing.has_induced_failure) continue;
        try std.testing.expectError(error.Unauthorized, result);
        break;
    }
    try std.testing.expect(seen.entered.isSet());
}

/// Opens a poll for every message. The server names it `$first`, and starts it at 1000.
fn askLunch(ctx: *bot.Context, _: bot.Message) !void {
    try ctx.startPoll(ctx.room_id, lunch, 300);
    try std.testing.expectEqualStrings("$first", ctx.lastEventId().?);
}

const lunch: matrix.polls.Start = .{ .question = "Lunch?", .answers = &.{ .{ .id = "p", .text = "Pizza" }, .{ .id = "s", .text = "Soup" } } };

const poll_started = "{\"type\":\"org.matrix.msc3381.poll.start\",\"event_id\":\"$first\",\"sender\":\"@bot:example.org\",\"origin_server_ts\":1000,\"content\":{}}";

fn vote(comptime id: []const u8, comptime user: []const u8, comptime sent: []const u8, comptime answers: []const u8) []const u8 {
    return "{\"type\":\"org.matrix.msc3381.poll.response\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"@" ++ user ++ ":example.org\",\"origin_server_ts\":" ++ sent ++
        ",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.reference\",\"event_id\":\"$first\"},\"org.matrix.msc3381.poll.response\":{\"answers\":[" ++ answers ++ "]}}}";
}

fn notePoll(ctx: *bot.Context, result: bot.PollResult) !void {
    try Transcript.add(ctx, "{s} {s} voters={d} closed={}", .{ ctx.event_id.?, result.question, result.voters, result.is_closed });
    for (result.answers) |answer| try Transcript.add(ctx, "{s}={d}", .{ answer.id, answer.votes });
    for (result.winners) |answer| try Transcript.add(ctx, "winner {s}", .{answer.text});
}

/// Runs a poll of 300 ms in a room that is quiet after `votes`.
fn expectPoll(comptime votes: []const u8, expected: []const u8, closing: []const u8) !void {
    var home: Homeserver = .{
        .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", poll_started ++ votes) },
        .send_errors = &.{sent_answer},
        .quiet_until = 2,
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    const started = std.Io.Clock.awake.now(io);
    try runAll(&home, options(.{ .message = askLunch, .poll_ended = notePoll }, &seen));
    const took = started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    try std.testing.expect(took >= 300 and took < 10_000);
    try std.testing.expectEqualStrings(expected, seen.lines.items);
    try std.testing.expectEqual(2, home.sends);
    const end = home.sent.items[std.mem.findScalar(u8, home.sent.items, '\n').? + 1 ..];
    try std.testing.expect(std.mem.find(u8, end, "/send/org.matrix.msc3381.poll.end/") != null);
    try std.testing.expect(std.mem.find(u8, end, "\"event_id\":\"$first\"") != null);
    try std.testing.expect(std.mem.find(u8, end, closing) != null);
}

test "a poll ends at its deadline in a quiet room and reports the winner" {
    try expectPoll("," ++ vote("$a", "alice", "1001", "\"s\"") ++ "," ++ vote("$b", "bob", "1002", "\"s\"") ++ "," ++ vote("$c", "carol", "1003", "\"p\""),
        \\$first Lunch? voters=3 closed=true
        \\p=1
        \\s=2
        \\winner Soup
        \\
    , "Top answer: Soup");
}

test "a poll reports every winner of a tie, and none without votes" {
    try expectPoll("," ++ vote("$a", "alice", "1001", "\"s\"") ++ "," ++ vote("$b", "bob", "1002", "\"p\""),
        \\$first Lunch? voters=2 closed=true
        \\p=1
        \\s=1
        \\winner Pizza
        \\winner Soup
        \\
    , "Top answers: Pizza, Soup");
    try expectPoll("",
        \\$first Lunch? voters=0 closed=true
        \\p=0
        \\s=0
        \\
    , "No votes.");
}

const one_pizza =
    \\$first Lunch? voters=1 closed=true
    \\p=1
    \\s=0
    \\winner Pizza
    \\
;

test "the last vote of a user counts, also in another order and if it is malformed" {
    const changed = comptime "," ++ vote("$b", "alice", "1002", "\"p\"") ++ "," ++ vote("$a", "alice", "1001", "\"s\"");
    // A vote for an unknown answer or for none replaces the one of bob.
    const spoiled = comptime "," ++ vote("$c", "bob", "1003", "\"s\"") ++ "," ++ vote("$d", "bob", "1004", "\"other\"") ++
        "," ++ vote("$e", "carol", "1005", "\"s\"") ++ "," ++ vote("$f", "carol", "1006", "");
    try expectPoll(changed ++ spoiled, one_pizza, "Top answer: Pizza");
}

test "votes sent after the deadline of the server do not count" {
    // The poll started at 1000 and lasts 300 ms.
    try expectPoll("," ++ vote("$a", "alice", "1300", "\"p\"") ++ "," ++ vote("$b", "alice", "1301", "\"s\"") ++ "," ++ vote("$c", "bob", "9000", "\"s\""), one_pizza, "Top answer: Pizza");
}

fn redaction(comptime id: []const u8, comptime outside: []const u8, comptime inside: []const u8) []const u8 {
    return "{\"type\":\"m.room.redaction\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"@alice:example.org\",\"redacts\":\"" ++ outside ++ "\",\"content\":{\"redacts\":\"" ++ inside ++ "\"}}";
}

test "a redacted vote gives way to the one before it" {
    // In room version 11 the server does not check the outer target, so it can be forged.
    try expectPoll("," ++ vote("$a", "alice", "1001", "\"p\"") ++ "," ++ vote("$b", "alice", "1002", "\"s\"") ++ "," ++ redaction("$r", "$a", "$b"), one_pizza, "Top answer: Pizza");
}

test "a redacted poll ends without a result" {
    var home: Homeserver = .{
        .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", poll_started ++ "," ++ redaction("$r", "$x", "$first")) },
        .send_errors = &.{sent_answer},
        .stall_at_end = true,
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try home.start();
    var future = try io.concurrent(runBot, .{ &home, allocator, options(.{ .message = askLunch, .poll_ended = notePoll }, &seen) });
    const quiet = home.server.stall_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
    const result = future.cancel(io);
    try quiet;
    try std.testing.expectError(error.Canceled, result);
    // Nothing is left to wait for.
    try std.testing.expect(std.mem.find(u8, home.server.lastTarget(), "timeout=30000") != null);
    try std.testing.expectEqualStrings("", seen.lines.items);
}

test "votes from another room or in plaintext after encryption do not count" {
    std.testing.log_level = .err;
    const elsewhere = "\"!other:example.org\":{\"timeline\":{\"events\":[" ++ comptime vote("$a", "alice", "1001", "\"s\"") ++ "]}}";
    const encryption = "{\"type\":\"m.room.encryption\",\"event_id\":\"$e\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";
    var home: Homeserver = .{
        .batches = &.{
            joined("s1", create("11")),
            joined("s2", text("$1", "x")),
            batch("s3", "\"join\":{\"!room:example.org\":{\"timeline\":{\"events\":[" ++ poll_started ++ "," ++ comptime vote("$b", "bob", "1001", "\"p\"") ++ "]}}," ++ elsewhere ++ "}"),
            joined("s4", encryption ++ "," ++ comptime vote("$c", "carol", "1002", "\"s\"")),
            joined("s5", text("$2", "wait")),
            joined("s6", ""),
        },
        .send_errors = &.{sent_answer},
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = askOrWait, .poll_ended = notePoll }, &seen));
    try std.testing.expectEqualStrings(
        \\$first Lunch? voters=1 closed=false
        \\p=1
        \\s=0
        \\winner Pizza
        \\
    , seen.lines.items);
    // Only the start: the result must not leak into the encrypted room.
    try std.testing.expectEqual(1, home.sends);
}

/// Opens a poll, or for the message `wait` blocks the bot until it is over.
fn askOrWait(ctx: *bot.Context, value: bot.Message) !void {
    if (!std.mem.eql(u8, value.body, "wait")) return askLunch(ctx, value);
    try ctx.io.sleep(.fromMilliseconds(400), .awake);
}

test "a slow handler does not lose votes that were sent in time" {
    var home: Homeserver = .{
        .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", poll_started ++ "," ++ text("$2", "wait")), joined("s4", comptime vote("$a", "alice", "1300", "\"p\"") ++ "," ++ vote("$b", "bob", "1301", "\"s\"")) },
        .send_errors = &.{sent_answer},
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = askOrWait, .poll_ended = notePoll }, &seen));
    try std.testing.expectEqualStrings(one_pizza, seen.lines.items);
}

test "the votes that a poll keeps are bounded per user and in number of users" {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    var events: std.Io.Writer.Allocating = .init(arena.allocator());
    try events.writer.writeAll("{\"next_batch\":\"s3\",\"rooms\":{\"join\":{\"!room:example.org\":{\"timeline\":{\"events\":[" ++ poll_started);
    const ballot =
        \\,{{"type":"org.matrix.msc3381.poll.response","event_id":"${s}{d}","sender":"@{s}{d}:example.org","origin_server_ts":{d},"content":{{"m.relates_to":{{"rel_type":"m.reference","event_id":"$first"}},"org.matrix.msc3381.poll.response":{{"answers":["p"]}}}}}}
    ;
    // Alice votes 9 times and redacts all but the first, which the bot has forgotten by then.
    for (0..9) |n| try events.writer.print(ballot, .{ "a", n, "alice", 0, 1001 + n });
    for (1..9) |n| try events.writer.print(
        \\,{{"type":"m.room.redaction","event_id":"$r{d}","sender":"@alice:example.org","content":{{"redacts":"$a{d}"}}}}
    , .{ n, n });
    for (0..bot.max_poll_voters) |n| try events.writer.print(ballot, .{ "b", n, "bob", n, 1100 });
    try events.writer.writeAll("]}}}}}");

    var home: Homeserver = .{ .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), events.written() }, .send_errors = &.{sent_answer}, .quiet_until = 2 };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = struct {
        fn run(ctx: *bot.Context, _: bot.Message) !void {
            try ctx.startPoll(ctx.room_id, lunch, 1000);
        }
    }.run, .poll_ended = notePoll }, &seen));
    // Alice still takes one of the places.
    const count = std.fmt.comptimePrint("{d}", .{bot.max_poll_voters - 1});
    try std.testing.expectEqualStrings("$first Lunch? voters=" ++ count ++ " closed=true\np=" ++ count ++ "\ns=0\nwinner Pizza\n", seen.lines.items);
}

test "an invalid or excess poll is refused before any request" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.InvalidRequest, ctx.startPoll(ctx.room_id, lunch, 0));
            try std.testing.expectError(error.InvalidRequest, ctx.startPoll(ctx.room_id, .{ .question = "", .answers = lunch.answers }, 1));
            for (0..bot.max_open_polls) |_| try ctx.startPoll(ctx.room_id, lunch, std.math.maxInt(u64));
            try std.testing.expectError(error.TooManyOpen, ctx.startPoll(ctx.room_id, lunch, 1));
        }
    }.act);
    try std.testing.expectEqual(bot.max_open_polls, home.sends);
}

test "a poll is not started in an encrypted room or one that the bot is not in" {
    var home: Homeserver = .{ .encrypted = true };
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            try std.testing.expectError(error.EncryptedRoom, ctx.startPoll(ctx.room_id, lunch, 1));
            try std.testing.expectError(error.NotJoined, ctx.startPoll("!other:example.org", lunch, 1));
        }
    }.act);
    try std.testing.expectEqual(0, home.sends);
}

fn reactionTo(comptime target: []const u8, comptime id: []const u8, comptime user: []const u8, comptime sent: []const u8, comptime key: []const u8) []const u8 {
    return "{\"type\":\"m.reaction\",\"event_id\":\"" ++ id ++ "\",\"sender\":\"@" ++ user ++ ":example.org\",\"origin_server_ts\":" ++ sent ++
        ",\"content\":{\"m.relates_to\":{\"rel_type\":\"m.annotation\",\"event_id\":\"" ++ target ++ "\",\"key\":\"" ++ key ++ "\"}}}";
}

fn noteChoice(ctx: *bot.Context, choice: bot.Choice) !void {
    try Transcript.add(ctx, "choice {s} {d} {s} by {s}", .{ choice.target, choice.index, choice.key, ctx.sender });
}

/// Offers `yes` and `no` on the message for 300 ms, to `user` or to everyone.
fn offerTo(comptime user: ?[]const u8) fn (*bot.Context, bot.Message) anyerror!void {
    return struct {
        fn run(ctx: *bot.Context, value: bot.Message) !void {
            if (std.mem.eql(u8, value.body, "wait")) return ctx.io.sleep(.fromMilliseconds(400), .awake);
            try ctx.offerChoices(ctx.room_id, ctx.event_id.?, .{ .keys = &.{ "yes", "no" }, .user = user, .duration_ms = 300 });
        }
    }.run;
}

/// `events` arrive while the menu on `$1` is open.
fn expectChoice(comptime user: ?[]const u8, comptime events: []const u8, own_events: bool, expected: []const u8) !void {
    var home: Homeserver = .{ .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", events) } };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    var config = options(.{ .message = offerTo(user), .choice = noteChoice, .reaction = Transcript.reaction }, &seen);
    config.own_events = own_events;
    try runAll(&home, config);
    try std.testing.expectEqualStrings(expected, seen.lines.items);
    try expectSent(&home, room_path ++
        \\/send/m.reaction {"m.relates_to":{"rel_type":"m.annotation","event_id":"$1","key":"yes"}}
        \\
    ++ room_path ++
        \\/send/m.reaction {"m.relates_to":{"rel_type":"m.annotation","event_id":"$1","key":"no"}}
        \\
    );
}

test "the first choice from a menu reaches its handler once" {
    try expectChoice(null, comptime reactionTo("$1", "$a", "bot", "1000", "yes") ++ "," ++ reactionTo("$1", "$b", "alice", "1001", "other") ++ "," ++
        reactionTo("$2", "$c", "alice", "1001", "no") ++ "," ++ reactionTo("$1", "$d", "alice", "1002", "no") ++ "," ++ reactionTo("$1", "$e", "bob", "1003", "yes"), true,
        \\reaction @bot:example.org yes $1
        \\reaction @alice:example.org other $1
        \\reaction @alice:example.org no $2
        \\choice $1 1 no by @alice:example.org
        \\reaction @bob:example.org yes $1
        \\
    );
}

test "only the named user can choose from a restricted menu" {
    try expectChoice("@alice:example.org", comptime reactionTo("$1", "$a", "bob", "1001", "yes") ++ "," ++ reactionTo("$1", "$b", "alice", "1002", "yes"), false,
        \\reaction @bob:example.org yes $1
        \\choice $1 0 yes by @alice:example.org
        \\
    );
}

test "a choice after the deadline is an ordinary reaction" {
    // The newest reaction of the bot is from 1000, so by the clocks of the servers the menu closes at 1300.
    try expectChoice(null, comptime reactionTo("$1", "$a", "bot", "999", "yes") ++ "," ++ reactionTo("$1", "$b", "bot", "1000", "no") ++ "," ++
        reactionTo("$1", "$c", "alice", "1301", "yes") ++ "," ++ reactionTo("$1", "$d", "bob", "1300", "no"), false,
        \\reaction @alice:example.org yes $1
        \\choice $1 1 no by @bob:example.org
        \\
    );

    // Closed by the bot, whatever time the reaction claims. The one in the first sync after the deadline still counts.
    inline for (.{ .{ "", comptime reactionTo("$1", "$c", "alice", "1", "yes"), "reaction @alice:example.org yes $1\n" }, .{ comptime reactionTo("$1", "$c", "alice", "1", "yes"), "", "choice $1 0 yes by @alice:example.org\n" } }) |case| {
        var home: Homeserver = .{ .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", text("$2", "wait")), joined("s4", case[0]), joined("s5", case[1]) } };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        try runAll(&home, options(.{ .message = offerTo(null), .choice = noteChoice, .reaction = Transcript.reaction }, &seen));
        try std.testing.expectEqualStrings(case[2], seen.lines.items);
    }
}

test "a redaction of the message closes its menu, and one of a reaction does not" {
    const choice = comptime reactionTo("$1", "$b", "alice", "1002", "yes");
    try expectChoice(null, comptime redaction("$r", "$1", "$a") ++ "," ++ choice, false, "choice $1 0 yes by @alice:example.org\n");
    try expectChoice(null, comptime redaction("$r", "$a", "$1") ++ "," ++ choice, false, "reaction @alice:example.org yes $1\n");
}

test "a choice in another room or in plaintext after encryption does not count" {
    const choice = comptime reactionTo("$1", "$b", "alice", "1002", "yes");
    const encryption = "{\"type\":\"m.room.encryption\",\"event_id\":\"$e\",\"sender\":\"@alice:example.org\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m.megolm.v1.aes-sha2\"}}";
    inline for (.{ "\"!other:example.org\":{\"timeline\":{\"events\":[" ++ choice ++ "]}}", "\"!room:example.org\":{\"timeline\":{\"events\":[" ++ encryption ++ "," ++ choice ++ "]}}" }) |room| {
        var home: Homeserver = .{ .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), batch("s3", "\"join\":{" ++ room ++ "}") } };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        try runAll(&home, options(.{ .message = offerTo(null), .choice = noteChoice, .reaction = Transcript.reaction }, &seen));
        try std.testing.expectEqualStrings("reaction @alice:example.org yes $1\n", seen.lines.items);
    }
}

test "an invalid menu is refused before any request, and one that cannot be completed is not open" {
    var home: Homeserver = .{
        .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", comptime reactionTo("$1", "$b", "alice", "1002", "yes")) },
        .send_errors = &.{ sent_answer, forbidden_answer },
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{ .message = struct {
        fn run(ctx: *bot.Context, _: bot.Message) !void {
            const keys: [bot.max_choices + 1][]const u8 = @splat("x");
            for ([_]bot.Choices{
                .{ .keys = &.{}, .duration_ms = 1 },
                .{ .keys = &keys, .duration_ms = 1 },
                .{ .keys = &.{ "yes", "yes" }, .duration_ms = 1 },
                .{ .keys = &.{""}, .duration_ms = 1 },
                .{ .keys = &.{"\xff"}, .duration_ms = 1 },
                .{ .keys = &.{&@as([bot.max_reaction_key_len + 1]u8, @splat('x'))}, .duration_ms = 1 },
                .{ .keys = &.{"yes"}, .duration_ms = 0 },
                .{ .keys = &.{"yes"}, .duration_ms = 1, .user = "alice" },
            }) |bad| try std.testing.expectError(error.InvalidRequest, ctx.offerChoices(ctx.room_id, ctx.event_id.?, bad));
            try std.testing.expectError(error.InvalidRequest, ctx.offerChoices(ctx.room_id, "x", .{ .keys = &.{"yes"}, .duration_ms = 1 }));
            try std.testing.expectEqual(0, ctx.actions);
            try std.testing.expectError(error.RequestFailed, ctx.offerChoices(ctx.room_id, ctx.event_id.?, .{ .keys = &.{ "yes", "no" }, .duration_ms = 60_000 }));
            ctx.userData(Transcript).entered.set(ctx.io);
        }
    }.run, .choice = noteChoice, .reaction = Transcript.reaction }, &seen));
    try std.testing.expect(seen.entered.isSet());
    try std.testing.expectEqualStrings("reaction @alice:example.org yes $1\n", seen.lines.items);
}

fn announceResult(ctx: *bot.Context, result: bot.PollResult) !void {
    try notePoll(ctx, result);
    try ctx.reply("done");
    try ctx.send(ctx.room_id, .{ .body = "thanks" });
}

/// The target of each `PUT`, which ends in the transaction ID.
fn targetsAlloc(home: *const Homeserver) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var lines = std.mem.tokenizeScalar(u8, home.sent.items, '\n');
    while (lines.next()) |line| try out.print(allocator, "{s}\n", .{std.mem.cutScalar(u8, line, ' ').?[0]});
    return out.toOwnedSlice(allocator);
}

test "the end of a poll is repeated like any send, and every action keeps its own transaction ID" {
    var runs: [2][]const u8 = undefined;
    for (&runs) |*targets| {
        var home: Homeserver = .{
            .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", poll_started) },
            .send_errors = &.{ sent_answer, sent_answer },
            .quiet_until = 5,
        };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        var config = options(.{
            .message = askLunch,
            .poll_ended = announceResult,
            .event = struct {
                // Also runs for the start event itself.
                fn run(ctx: *bot.Context, value: matrix.Event) !void {
                    if (value.content != .message) try ctx.send(ctx.room_id, .{ .body = "seen" });
                }
            }.run,
        }, &seen);
        config.own_events = true;
        try runAll(&home, config);
        try expectSent(&home, room_path ++
            \\/send/org.matrix.msc3381.poll.start {"org.matrix.msc1767.text":"Lunch?\n1. Pizza\n2. Soup","org.matrix.msc3381.poll.start":{"kind":"org.matrix.msc3381.poll.disclosed","max_selections":1,"question":{"org.matrix.msc1767.text":"Lunch?"},"answers":[{"id":"p","org.matrix.msc1767.text":"Pizza"},{"id":"s","org.matrix.msc1767.text":"Soup"}]}}
            \\
        ++ room_path ++
            \\/send/m.room.message {"msgtype":"m.text","body":"seen","m.mentions":{}}
            \\
        ++ room_path ++
            \\/send/org.matrix.msc3381.poll.end {"m.relates_to":{"rel_type":"m.reference","event_id":"$first"},"org.matrix.msc1767.text":"The poll has closed. No votes.","org.matrix.msc3381.poll.end":{}}
            \\
        ++ room_path ++
            \\/send/m.room.message {"msgtype":"m.notice","body":"done","m.mentions":{},"m.relates_to":{"m.in_reply_to":{"event_id":"$first"}}}
            \\
        ++ room_path ++
            \\/send/m.room.message {"msgtype":"m.text","body":"thanks","m.mentions":{}}
            \\
        );
        targets.* = try targetsAlloc(&home);
    }
    defer for (runs) |run| allocator.free(run);
    try std.testing.expectEqualStrings(runs[0], runs[1]);

    // The server refuses the first attempt to end the poll.
    inline for (.{ .{ "HTTP/1.1 502 Bad Gateway\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n", 3, "true" }, .{ forbidden_answer, 2, "false" } }) |case| {
        var home: Homeserver = .{
            .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", poll_started) },
            .send_errors = &.{ sent_answer, case[0] },
            .quiet_until = case[1],
        };
        defer home.deinit();
        var seen: Transcript = .{};
        defer seen.deinit();
        try runAll(&home, options(.{ .message = askLunch, .poll_ended = notePoll }, &seen));
        try std.testing.expectEqualStrings("$first Lunch? voters=0 closed=" ++ case[2] ++ "\np=0\ns=0\n", seen.lines.items);
        try std.testing.expectEqual(case[1], home.sends);
        var lines = std.mem.tokenizeScalar(u8, home.sent.items, '\n');
        _ = lines.next();
        const end = lines.next().?;
        while (lines.next()) |again| try std.testing.expectEqualStrings(end, again);
    }
}

test "an answer to a choice never shares its transaction ID with one to an ordinary reaction" {
    // After a restart without the menu, the event of an interrupted `choice` handler goes to `reaction`.
    const Answer = struct {
        fn choice(ctx: *bot.Context, _: bot.Choice) !void {
            try ctx.reply("chosen");
        }
        fn reaction(ctx: *bot.Context, _: bot.Reaction) !void {
            try ctx.reply("other");
        }
        fn offer(ctx: *bot.Context, _: bot.Message) !void {
            try ctx.offerChoices(ctx.room_id, ctx.event_id.?, .{ .keys = &.{"yes"}, .duration_ms = 60_000 });
        }
    };
    var ids: std.ArrayList(u8) = .empty;
    defer ids.deinit(allocator);
    for ([_]bot.Handlers{ .{ .message = Answer.offer, .choice = Answer.choice }, .{ .reaction = Answer.reaction } }) |handlers| {
        var home: Homeserver = .{ .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", comptime reactionTo("$1", "$b", "alice", "1002", "yes")) } };
        defer home.deinit();
        try runAll(&home, options(handlers, null));
        const last = home.sent.items[std.mem.find(u8, home.sent.items, "/send/m.room.message/").?..];
        try std.testing.expect(std.mem.find(u8, last, "\"m.in_reply_to\":{\"event_id\":\"$1\"}") != null);
        const id = std.mem.cutScalar(u8, last, ' ').?[0];
        try std.testing.expect(std.mem.find(u8, ids.items, id) == null);
        try ids.appendSlice(allocator, id);
    }
}

test "cancellation at the end of a poll still delivers its result" {
    var home: Homeserver = .{
        .batches = &.{ joined("s1", create("11")), joined("s2", text("$1", "x")), joined("s3", poll_started) },
        .send_errors = &.{sent_answer},
        .quiet_until = 3,
    };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try home.start();
    const stopped = expectPromptStop(&home, options(.{
        .message = askLunch,
        .poll_ended = struct {
            fn run(ctx: *bot.Context, result: bot.PollResult) !void {
                // Wait for the actual cancellation, then re-arm it under the handler's protection.
                // A fixed delay can let a slow test runner cancel only after the next sync.
                {
                    const protection = ctx.io.swapCancelProtection(.unblocked);
                    defer _ = ctx.io.swapCancelProtection(protection);
                    try std.testing.expectEqual(.blocked, protection);
                    ctx.userData(Transcript).entered.set(ctx.io);
                    // Stay out of OS sleeps so cancellation is observed at a known point.
                    const start = std.Io.Clock.awake.now(ctx.io);
                    while (start.durationTo(std.Io.Clock.awake.now(ctx.io)).toMilliseconds() < 4_000) {
                        ctx.io.checkCancel() catch break;
                        std.Thread.yield() catch {};
                    } else return error.MissedCancellation;
                    ctx.io.recancel();
                }
                try announceResult(ctx, result);
                // The protected sends must leave the stop request pending for the loop.
                const previous = ctx.io.swapCancelProtection(.unblocked);
                defer _ = ctx.io.swapCancelProtection(previous);
                try std.testing.expectEqual(.blocked, previous);
                try std.testing.expectError(error.Canceled, ctx.io.checkCancel());
                ctx.io.recancel();
                try Transcript.add(ctx, "pending", .{});
            }
        }.run,
    }, &seen), &seen.entered);
    try std.testing.expectEqualStrings("$first Lunch? voters=0 closed=true\np=0\ns=0\npending\n", seen.lines.items);
    try std.testing.expectEqual(4, home.sends);
    try stopped;
}

test "polls and menus clean up after every allocation failure" {
    std.testing.log_level = .err;
    var home: Homeserver = .{
        .batches = &.{
            joined("s1", create("11")),
            joined("s2", text("$1", "x")),
            joined("s3", poll_started ++ "," ++ comptime vote("$a", "alice", "1000", "\"s\"") ++ "," ++ vote("$b", "alice", "1000", "\"p\"") ++ "," ++ vote("$c", "bob", "1000", "\"s\"") ++ "," ++ redaction("$r", "$x", "$b") ++ "," ++ reactionTo("$1", "$d", "alice", "1000", "yes") ++ "," ++ text("$2", "wait")),
            joined("s4", ""),
        },
        .send_errors = &.{sent_answer},
    };
    defer home.deinit();
    try home.start();
    var seen: Transcript = .{};
    defer seen.deinit();
    const config = options(.{ .message = struct {
        fn run(ctx: *bot.Context, value: bot.Message) !void {
            if (std.mem.eql(u8, value.body, "wait")) return ctx.io.sleep(.fromMilliseconds(5), .awake);
            try ctx.startPoll(ctx.room_id, lunch, 1);
            try ctx.offerChoices(ctx.room_id, ctx.event_id.?, .{ .keys = &.{ "yes", "no" }, .user = ctx.sender, .duration_ms = 60_000 });
        }
    }.run, .choice = noteChoice, .poll_ended = announceResult }, &seen);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        home.sends = 0;
        seen.lines.clearRetainingCapacity();
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = runBot(&home, failing.allocator(), config);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (failing.has_induced_failure) continue;
        try std.testing.expectError(error.Unauthorized, result);
        break;
    }
    try std.testing.expect(fail_index > 0);
    try std.testing.expectEqualStrings("choice $1 0 yes by @alice:example.org\n$first Lunch? voters=2 closed=true\np=0\ns=2\nwinner Soup\n", seen.lines.items);
}

test "late votes cannot evict a timely vote from the bounded history" {
    const late = comptime blk: {
        var events: []const u8 = "";
        for (0..8) |i| events = events ++ "," ++ vote(std.fmt.comptimePrint("$late{d}", .{i}), "alice", "1301", "\"s\"");
        break :blk events;
    };
    try expectPoll("," ++ vote("$z", "alice", "1300", "\"p\"") ++ late, one_pizza, "Top answer: Pizza");
}

test "equal timestamps use the event ID even when vote history fills" {
    const earlier = comptime blk: {
        var events: []const u8 = "";
        for (0..8) |i| events = events ++ "," ++ vote(std.fmt.comptimePrint("$a{d}", .{i}), "alice", "1001", "\"s\"");
        break :blk events;
    };
    try expectPoll("," ++ vote("$z", "alice", "1001", "\"p\"") ++ earlier, one_pizza, "Top answer: Pizza");
}

test "an unrelated bot reaction cannot extend the menu deadline" {
    try expectChoice(null, comptime reactionTo("$1", "$a", "bot", "1000", "yes") ++ "," ++ reactionTo("$1", "$b", "bot", "1200", "other") ++ "," ++ reactionTo("$1", "$c", "alice", "1301", "yes"), false, "reaction @alice:example.org yes $1\n");
}

const Score = struct { points: u32 = 0, last: []const u8 = "" };

fn countPoint(ctx: *bot.Context, value: bot.Message) !void {
    const scores = ctx.data("scores");
    const before = try scores.get(Score, ctx.sender) orelse Score{};
    try scores.put(ctx.sender, Score{ .points = before.points + 1, .last = value.body });
    // The earlier value lasts until the handler returns, even though the write replaced it.
    try Transcript.add(ctx, "{d} after \"{s}\"", .{ before.points, before.last });
}

fn showScore(ctx: *bot.Context, _: struct {}) !void {
    const score = try ctx.data("scores").get(Score, ctx.sender) orelse return Transcript.add(ctx, "no score", .{});
    try Transcript.add(ctx, "score {d} {s}", .{ score.points, score.last });
}

fn resetScore(ctx: *bot.Context, _: struct {}) !void {
    try ctx.data("scores").delete(ctx.sender);
    try ctx.data("scores").delete(ctx.sender); // Nothing is left, which is fine.
}

test "bot data written by a handler lasts across events and is shared with commands" {
    std.testing.log_level = .err;
    var home: Homeserver = .{ .batches = &.{
        joined("s1", ""),
        joined("s2", text("$1", "!score") ++ "," ++ text("$2", "one") ++ "," ++ text("$3", "two")),
        joined("s3", text("$4", "!score") ++ "," ++ text("$5", "!reset") ++ "," ++ text("$6", "!score")),
    } };
    defer home.deinit();
    try home.start();
    var seen: Transcript = .{};
    defer seen.deinit();
    const commands = .{ .score = .{ .run = showScore }, .reset = .{ .run = resetScore } };
    try std.testing.expectError(error.Unauthorized, runTable(&home, allocator, options(.{ .message = countPoint }, &seen), commands));
    try std.testing.expectEqualStrings("no score\n0 after \"\"\n1 after \"one\"\nscore 2 two\nno score\n", seen.lines.items);
}

fn separateData(ctx: *bot.Context) !void {
    // Pairs that a plain concatenation would mix up, and names that the SDK or SQL could use.
    const pairs = [_][2][]const u8{ .{ "ab", "c" }, .{ "a", "bc" }, .{ "", "abc" }, .{ "abc", "" }, .{ "a\x00", "b" }, .{ "a", "\x00b" }, .{ "invite", "!room:example.org" }, .{ "app:a", "bc" }, .{ "';--", "\xff" } };
    for (pairs, 0..) |pair, index| try ctx.data(pair[0]).put(pair[1], index);
    for (pairs, 0..) |pair, index| try std.testing.expectEqual(index, try ctx.data(pair[0]).get(usize, pair[1]));
    try ctx.data("ab").delete("c");
    try std.testing.expectEqual(null, try ctx.data("ab").get(usize, "c"));
    for (pairs[1..], 1..) |pair, index| try std.testing.expectEqual(index, try ctx.data(pair[0]).get(usize, pair[1]));
}

test "bot data keeps every namespace and key apart" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, separateData);
}

fn refuseData(ctx: *bot.Context) !void {
    const data = ctx.data("values");
    try data.put("k", "text");
    // Present, but of another type, unlike a missing one.
    try std.testing.expectError(error.UnreadableValue, data.get(u32, "k"));
    try std.testing.expectEqual(null, try data.get(u32, "missing"));

    // Nothing invalid replaces a value.
    const long = try ctx.allocator.alloc(u8, bot.max_data_value_len);
    @memset(long, 'x');
    try std.testing.expectError(error.InvalidRequest, data.put("k", std.math.inf(f64)));
    try std.testing.expectError(error.InvalidRequest, data.put("k", long)); // The quotes exceed the limit.
    try std.testing.expectEqualStrings("text", (try data.get([]const u8, "k")).?);
    try data.put("k", long[2..]);
    try std.testing.expectEqual(long.len - 2, (try data.get([]const u8, "k")).?.len);

    const key = long[0 .. bot.max_data_key_len + 1];
    try std.testing.expectError(error.InvalidRequest, data.put(key, 1));
    try std.testing.expectError(error.InvalidRequest, data.get(u32, key));
    try std.testing.expectError(error.InvalidRequest, data.delete(key));
    try std.testing.expectError(error.InvalidRequest, ctx.data(key).put("k", 1));
    try data.put(key[1..], 1);

    // Bytes that are no text survive, and so does a value of a struct that has other fields now.
    try data.put("bytes", @as([]const u8, "\xff\x00"));
    try std.testing.expectEqualStrings("\xff\x00", (try data.get([]const u8, "bytes")).?);
    try data.put("struct", .{ .points = 3, .removed = true });
    try std.testing.expectEqualDeep(Score{ .points = 3 }, (try data.get(Score, "struct")).?);
}

test "bot data tells unreadable from missing and refuses what it cannot keep" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, refuseData);
}

fn fillData(ctx: *bot.Context, _: bot.Message) !void {
    const data = ctx.data("values");
    try data.put("a", Score{ .points = 1, .last = "first" });
    // A write that fails keeps the earlier value.
    data.put("a", Score{ .points = 2, .last = "second" }) catch |err| {
        const kept = try data.get(Score, "a");
        if (kept.?.points != 1) return error.LostValue;
        return err;
    };
    try data.put("b", 1);
    try data.delete("b");
    try Transcript.add(ctx, "{d} {?d}", .{ (try data.get(Score, "a")).?.points, try data.get(u8, "b") });
}

test "bot data cleans up after every allocation failure" {
    std.testing.log_level = .err;
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")) } };
    defer home.deinit();
    try home.start();
    var seen: Transcript = .{};
    defer seen.deinit();
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = runBot(&home, failing.allocator(), options(.{ .message = fillData }, &seen));
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (failing.has_induced_failure) continue;
        try std.testing.expectError(error.Unauthorized, result);
        break;
    }
    try std.testing.expect(fail_index > 0);
    try std.testing.expectStringEndsWith(seen.lines.items, "2 null\n");
}

test "a schedule without a database runs at its time, repeats and ends with the run" {
    const Reminder = struct {
        fn plan(ctx: *bot.Context, _: bot.Message) !void {
            const now_ms = std.Io.Clock.real.now(ctx.io).toMilliseconds();
            try ctx.schedule(ctx.room_id, "tea", .{ .cups = 2 }, .{ .at_ms = now_ms + 200, .every_ms = 1000 });
        }
        fn run(ctx: *bot.Context, due: bot.Scheduled) !void {
            const value = try due.data(struct { cups: u8 });
            try std.testing.expectError(error.UnreadableValue, due.data([]const u8));
            try std.testing.expectError(error.MissingEventId, ctx.reply("tea"));
            try std.testing.expect(std.Io.Clock.real.now(ctx.io).toMilliseconds() >= due.due_ms);
            try std.testing.expectEqualStrings("@bot:example.org", ctx.sender);
            try Transcript.add(ctx, "{s} {s} {d} {?s}", .{ ctx.room_id, due.id, value.cups, ctx.event_id });
            try ctx.send(ctx.room_id, .{ .body = "tea" });
        }
    };
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")) }, .quiet_until = 2 };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    const started = std.Io.Clock.awake.now(io);
    try runAll(&home, options(.{ .message = Reminder.plan, .scheduled = Reminder.run }, &seen));
    try std.testing.expect(started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() >= 1200);
    try std.testing.expectEqualStrings("!room:example.org tea 2 null\n!room:example.org tea 2 null\n", seen.lines.items);
}

test "a schedule sends nothing to an encrypted room and does not stop the bot" {
    var home: Homeserver = .{ .batches = &.{ joined("s1", ""), joined("s2", text("$1", "x")), batch("s3", "") }, .encrypted = true };
    defer home.deinit();
    var seen: Transcript = .{};
    defer seen.deinit();
    try runAll(&home, options(.{
        .message = struct {
            fn plan(ctx: *bot.Context, _: bot.Message) !void {
                // Neither replaces the other.
                for ([_][]const u8{ "!room:example.org", "!other:example.org" }) |room_id| try ctx.schedule(room_id, "x", 0, .{ .at_ms = 0 });
            }
        }.plan,
        .scheduled = struct {
            fn run(ctx: *bot.Context, _: bot.Scheduled) !void {
                const expected: bot.ActionError = if (std.mem.startsWith(u8, ctx.room_id, "!room")) error.EncryptedRoom else error.NotJoined;
                try std.testing.expectError(expected, ctx.send(ctx.room_id, .{ .body = "tea" }));
                try Transcript.add(ctx, "{s}", .{ctx.room_id});
                return error.Synthetic;
            }
        }.run,
    }, &seen));
    try std.testing.expectEqualStrings("!room:example.org\n!other:example.org\n", seen.lines.items);
    try std.testing.expectEqual(0, home.sends);
}

test "the number of schedules is bounded, and a replaced one does not count twice" {
    var home: Homeserver = .{};
    defer home.deinit();
    try runAction(&home, struct {
        fn act(ctx: *bot.Context) !void {
            var buf: [16]u8 = undefined;
            for (0..bot.max_schedules) |n| try ctx.schedule(ctx.room_id, try std.fmt.bufPrint(&buf, "{d}", .{n}), 0, .{ .at_ms = std.math.maxInt(i64) });
            try std.testing.expectError(error.TooManyOpen, ctx.schedule(ctx.room_id, "more", 0, .{ .at_ms = 0 }));
            try ctx.schedule(ctx.room_id, "0", 1, .{ .at_ms = std.math.maxInt(i64) });
            try std.testing.expect(try ctx.cancelSchedule(ctx.room_id, "0"));
            try ctx.schedule(ctx.room_id, "more", 0, .{ .at_ms = std.math.maxInt(i64) });
        }
    }.act);
}
