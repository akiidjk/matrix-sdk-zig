//! Polls of MSC3381: the content of their events, and what the events of a room add up to.
//!
//! The Matrix specification has no polls yet (checked against v1.20). The proposal is accepted, but
//! it allows its stable names only in a room version with extensible events, and there is none.
const std = @import("std");
const EventId = @import("identifiers.zig").EventId;
const UserId = @import("UserId.zig");
const RelationView = @import("RelationView.zig");
const Value = std.json.Value;

const unstable_prefix = "org.matrix.msc3381.poll.";

/// Receivers ignore every answer after these.
pub const max_answers = 20;

/// The two formats differ in more than their names.
pub const Format = enum {
    /// `org.matrix.msc3381.poll.*`. The only one for the room versions that exist, and the only one
    /// that Element Web and Element X currently send.
    unstable,
    /// `m.poll.*`, for a future room version with extensible events.
    stable,
};

pub const Role = enum { start, response, end };

/// The type of the event to send the content as.
pub fn eventType(role: Role, format: Format) []const u8 {
    return switch (role) {
        inline else => |tag| switch (format) {
            .unstable => unstable_prefix ++ @tagName(tag),
            .stable => "m.poll." ++ @tagName(tag),
        },
    };
}

pub const Kind = enum {
    /// Clients show the votes while the poll is open.
    disclosed,
    /// Clients hide the votes until the poll ends. Anyone in the room can still read them.
    undisclosed,
};

pub const Answer = struct {
    /// Opaque and unique within the poll.
    id: []const u8,
    text: []const u8,
    /// Ignored when starting a poll.
    votes: usize = 0,
};

/// Slices are borrowed for the duration of the call.
pub const Start = struct {
    question: []const u8,
    /// One to `max_answers`, in the order to show them.
    answers: []const Answer,
    kind: Kind = .disclosed,
    /// Positive. How many answers one user can choose.
    max_selections: u32 = 1,
    format: Format = .unstable,
};

/// Slices are borrowed for the duration of the call.
pub const Response = struct {
    /// The start event of the poll, never an edit of it.
    event_id: []const u8,
    /// Distinct IDs of answers, at most `max_answers`. Replaces the earlier vote of the sender. Empty
    /// takes it back.
    selections: []const []const u8,
    /// That of the poll.
    format: Format = .unstable,
};

/// Slices are borrowed for the duration of the call.
pub const End = struct {
    /// The start event of the poll, never an edit of it.
    event_id: []const u8,
    /// What clients without polls show, such as the result.
    text: []const u8,
    /// The votes that the sender counted, without need for texts. Only the stable format carries them, and receivers count
    /// for themselves.
    results: []const Answer = &.{},
    /// That of the poll.
    format: Format = .unstable,
};

/// `InvalidPoll` means an invalid event ID, an empty string, text that is not UTF-8, a number out of
/// range or a repeated answer.
pub const BuildError = error{ InvalidPoll, OutOfMemory };

/// Encodes the content of the event that starts a poll.
///
/// As for every builder here, the caller owns the returned JSON object. Pass it as `content_json`,
/// with `eventType`, to `SyncClient.sendEvent`, or to `matrix_crypto.Client.sendEncryptedEvent` in an
/// encrypted room.
pub fn startContentAlloc(allocator: std.mem.Allocator, start: Start) BuildError![]u8 {
    try checkText(start.question);
    try checkAnswers(start.answers);
    for (start.answers) |answer| try checkText(answer.text);
    if (start.answers.len == 0 or start.max_selections == 0) return error.InvalidPoll;
    var fallback: std.Io.Writer.Allocating = .init(allocator);
    defer fallback.deinit();
    fallback.writer.writeAll(start.question) catch return error.OutOfMemory;
    for (start.answers, 1..) |answer, number| {
        fallback.writer.print("\n{d}. {s}", .{ number, answer.text }) catch return error.OutOfMemory;
    }
    switch (start.format) {
        .unstable => {
            var answers: [max_answers]struct { id: []const u8, @"org.matrix.msc1767.text": []const u8 } = undefined;
            for (start.answers, answers[0..start.answers.len]) |answer, *slot| {
                slot.* = .{ .id = answer.id, .@"org.matrix.msc1767.text" = answer.text };
            }
            return stringify(allocator, .{
                .@"org.matrix.msc1767.text" = fallback.written(),
                .@"org.matrix.msc3381.poll.start" = .{
                    .kind = kindName(start.kind, .unstable),
                    .max_selections = start.max_selections,
                    .question = .{ .@"org.matrix.msc1767.text" = start.question },
                    .answers = answers[0..start.answers.len],
                },
            });
        },
        .stable => {
            var answers: [max_answers]struct { @"m.id": []const u8, @"m.text": [1]TextPart } = undefined;
            for (start.answers, answers[0..start.answers.len]) |answer, *slot| {
                slot.* = .{ .@"m.id" = answer.id, .@"m.text" = .{.{ .body = answer.text }} };
            }
            return stringify(allocator, .{
                .@"m.text" = [1]TextPart{.{ .body = fallback.written() }},
                .@"m.poll" = .{
                    .kind = kindName(start.kind, .stable),
                    .max_selections = start.max_selections,
                    .question = .{ .@"m.text" = [1]TextPart{.{ .body = start.question }} },
                    .answers = answers[0..start.answers.len],
                },
            });
        },
    }
}

/// Encodes the content of a vote.
pub fn responseContentAlloc(allocator: std.mem.Allocator, response: Response) BuildError![]u8 {
    try checkEventId(response.event_id);
    if (response.selections.len > max_answers) return error.InvalidPoll;
    for (response.selections, 0..) |id, index| {
        try checkText(id);
        // Element Web counts a repeated ID twice.
        for (response.selections[0..index]) |other| if (std.mem.eql(u8, id, other)) return error.InvalidPoll;
    }
    const relates_to: Reference = .{ .event_id = response.event_id };
    return switch (response.format) {
        .unstable => stringify(allocator, .{
            .@"m.relates_to" = relates_to,
            .@"org.matrix.msc3381.poll.response" = .{ .answers = response.selections },
        }),
        .stable => stringify(allocator, .{ .@"m.relates_to" = relates_to, .@"m.selections" = response.selections }),
    };
}

/// Encodes the content of the event that ends a poll. Only the user who started the poll, or one who
/// may redact messages of others, can end it. Clients should ignore the event from anyone else.
pub fn endContentAlloc(allocator: std.mem.Allocator, end: End) BuildError![]u8 {
    try checkEventId(end.event_id);
    try checkText(end.text);
    try checkAnswers(end.results);
    const relates_to: Reference = .{ .event_id = end.event_id };
    return switch (end.format) {
        .unstable => stringify(allocator, .{
            .@"m.relates_to" = relates_to,
            .@"org.matrix.msc1767.text" = end.text,
            .@"org.matrix.msc3381.poll.end" = struct {}{},
        }),
        .stable => stringify(allocator, .{
            .@"m.relates_to" = relates_to,
            .@"m.text" = [1]TextPart{.{ .body = end.text }},
            .@"m.poll.results" = if (end.results.len == 0) null else @as(?Results, .{ .answers = end.results }),
        }),
    };
}

/// Slices borrow the events.
pub const Poll = struct {
    question: []const u8,
    /// `disclosed` only if the poll says so.
    kind: Kind,
    /// At most the number of answers.
    max_selections: u32,
    /// Users whose vote counts.
    voters: usize = 0,
    /// When the poll ended, in milliseconds since the Unix epoch. Null while it is open.
    ended_at: ?i64 = null,
    /// Vote and end in this format.
    format: Format,
    answer_buffer: [max_answers]Answer = undefined,
    answer_count: usize = 0,

    /// At least one, each with another ID. Points into the poll.
    pub fn answers(self: *const Poll) []const Answer {
        return self.answer_buffer[0..self.answer_count];
    }

    fn add(self: *Poll, content: Value, format: Format) void {
        const selections = array(switch (format) {
            .unstable => field(field(content, eventType(.response, .unstable)) orelse return, "answers"),
            .stable => field(content, "m.selections"),
        }) orelse return;
        if (selections.len == 0) return;
        var chosen: [max_answers]bool = @splat(false);
        for (selections, 0..) |selection, place| {
            const id = string(selection) orelse return;
            const index = for (self.answers(), 0..) |answer, index| {
                if (std.mem.eql(u8, answer.id, id)) break index;
            } else return;
            if (place < self.max_selections) chosen[index] = true;
        }
        for (self.answer_buffer[0..self.answer_count], chosen[0..self.answer_count]) |*answer, is_chosen| {
            answer.votes += @intFromBool(is_chosen);
        }
        self.voters += 1;
    }
};

pub const CountOptions = struct {
    /// Users other than the one who started the poll who may end it: those who may redact messages
    /// of others, see `permissions.check`.
    moderators: []const []const u8 = &.{},
};

/// Counts the votes of the poll that the event `event_id` started. Null if there is no such event, or
/// if it is redacted or malformed. Edits by its sender apply until the poll ends.
///
/// `events` are events of one room as for `RelationView`: in any order, repeated or not, and encrypted
/// ones already decrypted. Votes that are not among them are missing from the result.
pub fn count(allocator: std.mem.Allocator, events: []const Value, event_id: []const u8, options: CountOptions) error{OutOfMemory}!?Poll {
    var view: RelationView = try .init(allocator, events);
    defer view.deinit();
    if (view.redacted.contains(event_id)) return null;
    const start = view.events.get(event_id) orelse return null;
    if (start.relation == .edit or start.event.contains("state_key")) return null;
    const format = formatOf(start.event, .start) orelse return null;
    var poll = parse(start.event.get("content") orelse return null, format) orelse return null;

    const creator = validSender(event_id, start.event) orelse return null;
    var ends = view.events.iterator();
    while (ends.next()) |slot| {
        if (view.redacted.contains(slot.key_ptr.*)) continue;
        const reply = Reply.init(slot.key_ptr.*, slot.value_ptr.event, .end, event_id) orelse continue;
        const allowed = std.mem.eql(u8, reply.sender, creator) or for (options.moderators) |user| {
            if (std.mem.eql(u8, reply.sender, user)) break true;
        } else false;
        if (allowed) poll.ended_at = @min(reply.ts, poll.ended_at orelse reply.ts);
    }

    var newest: ?Reply = null;
    var edits = view.events.iterator();
    while (edits.next()) |slot| {
        const event = slot.value_ptr.event;
        const relation = slot.value_ptr.relation;
        if (relation != .edit or !std.mem.eql(u8, relation.edit.target, event_id)) continue;
        if (view.redacted.contains(slot.key_ptr.*) or formatOf(event, .start) != format) continue;
        const edit: Reply = .{
            .id = slot.key_ptr.*,
            .sender = validSender(slot.key_ptr.*, event) orelse continue,
            .ts = integer(event.get("origin_server_ts")) orelse continue,
            .format = format,
            .content = relation.edit.new_content,
        };
        if (!std.mem.eql(u8, edit.sender, creator)) continue;
        if (poll.ended_at) |end| if (edit.ts > end) continue;
        if (newest) |known| if (edit.isBefore(known)) continue;
        var edited = parse(edit.content, format) orelse continue;
        edited.ended_at = poll.ended_at;
        poll = edited;
        newest = edit;
    }

    var votes: std.StringHashMapUnmanaged(Reply) = .empty;
    var responses = view.events.iterator();
    while (responses.next()) |slot| {
        if (view.redacted.contains(slot.key_ptr.*)) continue;
        const reply = Reply.init(slot.key_ptr.*, slot.value_ptr.event, .response, event_id) orelse continue;
        if (poll.ended_at) |end| if (reply.ts > end) continue;
        const latest = try votes.getOrPut(view.arena.allocator(), reply.sender);
        if (!latest.found_existing or latest.value_ptr.isBefore(reply)) latest.value_ptr.* = reply;
    }
    var latest = votes.valueIterator();
    while (latest.next()) |reply| poll.add(reply.content, reply.format);
    return poll;
}

/// An event that refers to the poll.
const Reply = struct {
    id: []const u8,
    sender: []const u8,
    ts: i64,
    format: Format,
    content: Value,

    fn init(id: []const u8, event: std.json.ObjectMap, role: Role, poll_id: []const u8) ?Reply {
        if (event.contains("state_key")) return null;
        const format = formatOf(event, role) orelse return null;
        const content = event.get("content") orelse return null;
        const relates_to = field(content, "m.relates_to") orelse return null;
        if (!std.mem.eql(u8, string(field(relates_to, "rel_type")) orelse return null, "m.reference")) return null;
        if (!std.mem.eql(u8, string(field(relates_to, "event_id")) orelse return null, poll_id)) return null;
        return .{
            .id = id,
            .sender = validSender(id, event) orelse return null,
            .ts = integer(event.get("origin_server_ts")) orelse return null,
            .format = format,
            .content = content,
        };
    }

    /// The event ID decides between equal times.
    fn isBefore(self: Reply, other: Reply) bool {
        return if (self.ts != other.ts) self.ts < other.ts else std.mem.lessThan(u8, self.id, other.id);
    }
};

fn validSender(id: []const u8, event: std.json.ObjectMap) ?[]const u8 {
    _ = EventId.parse(id) catch return null;
    const sender = string(event.get("sender")) orelse return null;
    _ = UserId.parseHistorical(sender) catch return null;
    return sender;
}

fn formatOf(event: std.json.ObjectMap, role: Role) ?Format {
    const event_type = string(event.get("type")) orelse return null;
    for (std.enums.values(Format)) |format| if (std.mem.eql(u8, event_type, eventType(role, format))) return format;
    return null;
}

/// The poll without votes that the content of a start event describes.
fn parse(content: Value, format: Format) ?Poll {
    const block = field(content, switch (format) {
        .unstable => eventType(.start, .unstable),
        .stable => "m.poll",
    }) orelse return null;
    const kind = string(field(block, "kind")) orelse "";
    var poll: Poll = .{
        .question = textOf(field(block, "question"), format) orelse return null,
        .kind = if (std.mem.eql(u8, kind, kindName(.disclosed, format))) .disclosed else .undisclosed,
        .max_selections = 1,
        .format = format,
    };
    const listed = array(field(block, "answers")) orelse return null;
    // Element drops the whole poll over one malformed answer.
    next: for (listed[0..@min(max_answers, listed.len)]) |entry| {
        const id = string(field(entry, switch (format) {
            .unstable => "id",
            .stable => "m.id",
        })) orelse return null;
        const text = textOf(entry, format) orelse return null;
        if (id.len == 0) return null;
        for (poll.answers()) |known| if (std.mem.eql(u8, known.id, id)) continue :next;
        poll.answer_buffer[poll.answer_count] = .{ .id = id, .text = text };
        poll.answer_count += 1;
    }
    if (poll.answer_count == 0) return null;
    const selections = integer(field(block, "max_selections")) orelse 1;
    poll.max_selections = @intCast(std.math.clamp(selections, 1, @as(i64, @intCast(poll.answer_count))));
    return poll;
}

/// Plain text of extensible content.
fn textOf(content: ?Value, format: Format) ?[]const u8 {
    const holder = content orelse return null;
    if (format == .unstable) return string(field(holder, "org.matrix.msc1767.text"));
    for (array(field(holder, "m.text")) orelse return null) |part| {
        if (field(part, "mimetype")) |mimetype| {
            if (!std.mem.eql(u8, string(mimetype) orelse continue, "text/plain")) continue;
        }
        if (string(field(part, "body"))) |body| return body;
    }
    return null;
}

fn field(value: Value, name: []const u8) ?Value {
    return if (value == .object) value.object.get(name) else null;
}

fn string(value: ?Value) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}

fn array(value: ?Value) ?[]const Value {
    const present = value orelse return null;
    return if (present == .array) present.array.items else null;
}

/// `parseJson` keeps numbers as text; other parsers yield integers.
fn integer(value: ?Value) ?i64 {
    return switch (value orelse return null) {
        .integer => |number| number,
        .number_string => |text| std.fmt.parseInt(i64, text, 10) catch null,
        else => null,
    };
}

/// An English text for `End.text`, with every answer that has the most votes.
pub fn closingTextAlloc(allocator: std.mem.Allocator, poll: *const Poll) error{OutOfMemory}![]u8 {
    var most: usize = 0;
    for (poll.answers()) |answer| most = @max(most, answer.votes);
    if (most == 0) return allocator.dupe(u8, "The poll has closed. No votes.");
    var top: [max_answers][]const u8 = undefined;
    var top_count: usize = 0;
    for (poll.answers()) |answer| if (answer.votes == most) {
        top[top_count] = answer.text;
        top_count += 1;
    };
    const names = try std.mem.join(allocator, ", ", top[0..top_count]);
    defer allocator.free(names);
    return std.fmt.allocPrint(allocator, "The poll has closed. Top answer{s}: {s}", .{ if (top_count == 1) "" else "s", names });
}

const Reference = struct { rel_type: []const u8 = "m.reference", event_id: []const u8 };
const TextPart = struct { body: []const u8 };

const Results = struct {
    answers: []const Answer,

    pub fn jsonStringify(self: Results, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        for (self.answers) |answer| {
            try w.objectField(answer.id);
            try w.write(answer.votes);
        }
        try w.endObject();
    }
};

fn kindName(kind: Kind, format: Format) []const u8 {
    return switch (kind) {
        inline else => |tag| switch (format) {
            .unstable => unstable_prefix ++ @tagName(tag),
            .stable => "m." ++ @tagName(tag),
        },
    };
}

fn checkEventId(id: []const u8) error{InvalidPoll}!void {
    _ = EventId.parse(id) catch return error.InvalidPoll;
}

fn checkText(text: []const u8) error{InvalidPoll}!void {
    if (text.len == 0 or !std.unicode.utf8ValidateSlice(text)) return error.InvalidPoll;
}

fn checkAnswers(answers: []const Answer) error{InvalidPoll}!void {
    if (answers.len > max_answers) return error.InvalidPoll;
    for (answers, 0..) |answer, index| {
        try checkText(answer.id);
        for (answers[0..index]) |other| if (std.mem.eql(u8, answer.id, other.id)) return error.InvalidPoll;
    }
}

fn stringify(allocator: std.mem.Allocator, value: anytype) error{OutOfMemory}![]u8 {
    return std.json.Stringify.valueAlloc(allocator, value, .{ .emit_null_optional_fields = false });
}

const tea_or_milk: Start = .{ .question = "What?", .answers = &.{ .{ .id = "t", .text = "Tea" }, .{ .id = "m", .text = "Milk" } } };

fn expectContent(expected: []const u8, content: BuildError![]u8) !void {
    const json = try content;
    defer std.testing.allocator.free(json);
    try std.testing.expectEqualStrings(expected, json);
}

test "event types" {
    try std.testing.expectEqualStrings("org.matrix.msc3381.poll.start", eventType(.start, .unstable));
    try std.testing.expectEqualStrings("m.poll.response", eventType(.response, .stable));
}

test "start content in both formats" {
    const a = std.testing.allocator;
    try expectContent(
        \\{"org.matrix.msc1767.text":"What?\n1. Tea\n2. Milk","org.matrix.msc3381.poll.start":{"kind":"org.matrix.msc3381.poll.disclosed","max_selections":1,"question":{"org.matrix.msc1767.text":"What?"},"answers":[{"id":"t","org.matrix.msc1767.text":"Tea"},{"id":"m","org.matrix.msc1767.text":"Milk"}]}}
    , startContentAlloc(a, tea_or_milk));
    var stable = tea_or_milk;
    stable.format = .stable;
    stable.kind = .undisclosed;
    stable.max_selections = 2;
    try expectContent(
        \\{"m.text":[{"body":"What?\n1. Tea\n2. Milk"}],"m.poll":{"kind":"m.undisclosed","max_selections":2,"question":{"m.text":[{"body":"What?"}]},"answers":[{"m.id":"t","m.text":[{"body":"Tea"}]},{"m.id":"m","m.text":[{"body":"Milk"}]}]}}
    , startContentAlloc(a, stable));
}

test "vote content in both formats, also without a selection" {
    const a = std.testing.allocator;
    try expectContent(
        \\{"m.relates_to":{"rel_type":"m.reference","event_id":"$p"},"org.matrix.msc3381.poll.response":{"answers":["t"]}}
    , responseContentAlloc(a, .{ .event_id = "$p", .selections = &.{"t"} }));
    try expectContent(
        \\{"m.relates_to":{"rel_type":"m.reference","event_id":"$p"},"m.selections":[]}
    , responseContentAlloc(a, .{ .event_id = "$p", .selections = &.{}, .format = .stable }));
}

test "end content in both formats" {
    const a = std.testing.allocator;
    const results = &.{ Answer{ .id = "t", .text = "Tea", .votes = 2 }, Answer{ .id = "m", .text = "Milk" } };
    try expectContent(
        \\{"m.relates_to":{"rel_type":"m.reference","event_id":"$p"},"org.matrix.msc1767.text":"over","org.matrix.msc3381.poll.end":{}}
    , endContentAlloc(a, .{ .event_id = "$p", .text = "over", .results = results }));
    try expectContent(
        \\{"m.relates_to":{"rel_type":"m.reference","event_id":"$p"},"m.text":[{"body":"over"}],"m.poll.results":{"t":2,"m":0}}
    , endContentAlloc(a, .{ .event_id = "$p", .text = "over", .results = results, .format = .stable }));
    try expectContent(
        \\{"m.relates_to":{"rel_type":"m.reference","event_id":"$p"},"m.text":[{"body":"over"}]}
    , endContentAlloc(a, .{ .event_id = "$p", .text = "over", .format = .stable }));
    // Other clients can send an answer without text, and results only need its ID.
    try expectContent(
        \\{"m.relates_to":{"rel_type":"m.reference","event_id":"$p"},"m.text":[{"body":"over"}],"m.poll.results":{"t":1}}
    , endContentAlloc(a, .{ .event_id = "$p", .text = "over", .results = &.{.{ .id = "t", .text = "", .votes = 1 }}, .format = .stable }));
}

test "content that receivers would not count is refused" {
    const a = std.testing.allocator;
    const answer: Answer = .{ .id = "t", .text = "Tea" };
    var many: [max_answers + 1]Answer = undefined;
    var ids: [max_answers + 1][]const u8 = undefined;
    for (&many, &ids, 0..) |*slot, *id, index| {
        slot.* = .{ .id = try a.dupe(u8, &.{'a' + @as(u8, @intCast(index))}), .text = "x" };
        id.* = slot.id;
    }
    defer for (many) |slot| a.free(slot.id);
    a.free(try startContentAlloc(a, .{ .question = "q", .answers = many[0..max_answers] }));
    a.free(try responseContentAlloc(a, .{ .event_id = "$p", .selections = ids[0..max_answers] }));
    for ([_]Start{
        .{ .question = "", .answers = &.{answer} },
        .{ .question = "\xff", .answers = &.{answer} },
        .{ .question = "q", .answers = &.{} },
        .{ .question = "q", .answers = &many },
        .{ .question = "q", .answers = &.{ answer, answer } },
        .{ .question = "q", .answers = &.{.{ .id = "", .text = "Tea" }} },
        .{ .question = "q", .answers = &.{.{ .id = "t", .text = "\xff" }} },
        .{ .question = "q", .answers = &.{answer}, .max_selections = 0 },
    }) |bad| try std.testing.expectError(error.InvalidPoll, startContentAlloc(a, bad));
    for ([_]Response{
        .{ .event_id = "p", .selections = &.{"t"} },
        .{ .event_id = "$p", .selections = &.{""} },
        .{ .event_id = "$p", .selections = &.{ "t", "t" } },
        .{ .event_id = "$p", .selections = &ids },
    }) |bad| try std.testing.expectError(error.InvalidPoll, responseContentAlloc(a, bad));
    for ([_]End{
        .{ .event_id = "p", .text = "over" },
        .{ .event_id = "$p", .text = "" },
        .{ .event_id = "$p", .text = "over", .results = &.{ answer, answer } },
        .{ .event_id = "$p", .text = "over", .results = &many },
    }) |bad| try std.testing.expectError(error.InvalidPoll, endContentAlloc(a, bad));
}

const TestRoom = struct {
    arena: std.heap.ArenaAllocator = .init(std.testing.allocator),
    events: std.ArrayList(Value) = .empty,
    format: Format,

    /// The poll is `$p`, started by `@a:x` at 1.
    fn init(start: Start) !TestRoom {
        var self: TestRoom = .{ .format = start.format };
        errdefer self.deinit();
        try self.add("$p", eventType(.start, start.format), "@a:x", 1, try startContentAlloc(self.arena.allocator(), start));
        return self;
    }

    fn deinit(self: *TestRoom) void {
        self.arena.deinit();
    }

    fn add(self: *TestRoom, id: []const u8, event_type: []const u8, sender: []const u8, ts: i64, content: []const u8) !void {
        const a = self.arena.allocator();
        const json = try std.fmt.allocPrint(a,
            \\{{"type":"{s}","event_id":"{s}","sender":"{s}","origin_server_ts":{d},"content":{s}}}
        , .{ event_type, id, sender, ts, content });
        try self.events.append(a, try std.json.parseFromSliceLeaky(Value, a, json, .{ .parse_numbers = false }));
    }

    fn poll(self: *const TestRoom) !Poll {
        return (try count(std.testing.allocator, self.events.items, "$p", .{ .moderators = &.{"@mod:x"} })) orelse error.NoPoll;
    }
};

test "a poll reads back in both formats" {
    for (std.enums.values(Format)) |format| for (std.enums.values(Kind)) |kind| {
        var start = tea_or_milk;
        start.format = format;
        start.kind = kind;
        var room: TestRoom = try .init(start);
        defer room.deinit();
        const poll = try room.poll();
        try std.testing.expectEqualStrings("What?", poll.question);
        try std.testing.expectEqual(kind, poll.kind);
        try std.testing.expectEqual(format, poll.format);
        try std.testing.expectEqual(1, poll.max_selections);
        try std.testing.expectEqual(2, poll.answers().len);
        try std.testing.expectEqualStrings("m", poll.answers()[1].id);
        try std.testing.expectEqualStrings("Milk", poll.answers()[1].text);
        try std.testing.expect(poll.voters == 0 and poll.ended_at == null);
        try std.testing.expectEqual(null, try count(std.testing.allocator, room.events.items, "$other", .{}));
    };
}

fn expectStart(expected: ?Poll, event_type: []const u8, content: []const u8) !void {
    var room: TestRoom = .{ .format = .unstable };
    defer room.deinit();
    try room.add("$p", event_type, "@a:x", 1, content);
    const poll = try count(std.testing.allocator, room.events.items, "$p", .{});
    try std.testing.expectEqual(expected == null, poll == null);
    const wanted = expected orelse return;
    try std.testing.expectEqualStrings(wanted.question, poll.?.question);
    try std.testing.expectEqual(wanted.kind, poll.?.kind);
    try std.testing.expectEqual(wanted.max_selections, poll.?.max_selections);
    try std.testing.expectEqual(wanted.answer_count, poll.?.answer_count);
}

test "optional parts of a poll have defaults, and excess is cut" {
    const stable = eventType(.start, .stable);
    var expected: Poll = .{ .question = "q", .kind = .undisclosed, .max_selections = 1, .format = .stable, .answer_count = 1 };
    try expectStart(expected, stable,
        \\{"m.poll":{"question":{"m.text":[{"mimetype":"text/html","body":"<b>q</b>"},{"body":"q"}]},"answers":[{"m.id":"a","m.text":[{"mimetype":"text/plain","body":"A"}]}]}}
    );
    for ([_][]const u8{ "0", "-1", "\"2\"", "1.5", "null", "99999999999999999999" }) |number| {
        const content = try std.fmt.allocPrint(std.testing.allocator,
            \\{{"m.poll":{{"kind":"org.example.custom","max_selections":{s},"question":{{"m.text":[{{"body":"q"}}]}},"answers":[{{"m.id":"a","m.text":[{{"body":"A"}}]}}]}}}}
        , .{number});
        defer std.testing.allocator.free(content);
        try expectStart(expected, stable, content);
    }

    var out: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    try out.writer.writeAll(
        \\{"org.matrix.msc3381.poll.start":{"kind":"org.matrix.msc3381.poll.disclosed","max_selections":99,"question":{"org.matrix.msc1767.text":"q"},"answers":[
    );
    for (0..max_answers) |index| try out.writer.print(
        \\{{"id":"{d}","org.matrix.msc1767.text":"A"}},
    , .{index / 2});
    // Past the limit, so nothing of it matters.
    try out.writer.writeAll("null]}}");
    expected.kind = .disclosed;
    expected.max_selections = max_answers / 2;
    expected.answer_count = max_answers / 2;
    try expectStart(expected, eventType(.start, .unstable), out.written());
}

test "malformed events start no poll" {
    const unstable = eventType(.start, .unstable);
    const stable = eventType(.start, .stable);
    const text =
        \\{"org.matrix.msc3381.poll.start":{"question":{"org.matrix.msc1767.text":"q"},"answers":[{"id":"a","org.matrix.msc1767.text":"A"}]}}
    ;
    try expectStart(.{ .question = "q", .kind = .undisclosed, .max_selections = 1, .format = .unstable, .answer_count = 1 }, unstable, text);
    // The content must be in the format of the type.
    try expectStart(null, stable, text);
    try expectStart(null, "m.room.message", text);
    for ([_][]const u8{
        "{}",
        "[]",
        \\{"m.poll":1}
        ,
        \\{"m.poll":{"answers":[{"m.id":"a","m.text":[{"body":"A"}]}]}}
        ,
        \\{"m.poll":{"question":{"m.text":"q"},"answers":[{"m.id":"a","m.text":[{"body":"A"}]}]}}
        ,
        \\{"m.poll":{"question":{"m.text":[1,{"mimetype":"text/html","body":"q"},{"body":1}]},"answers":[{"m.id":"a","m.text":[{"body":"A"}]}]}}
        ,
        \\{"m.poll":{"question":{"m.text":[{"body":"q"}]}}}
        ,
        \\{"m.poll":{"question":{"m.text":[{"body":"q"}]},"answers":[]}}
        ,
        \\{"m.poll":{"question":{"m.text":[{"body":"q"}]},"answers":[{"m.id":"","m.text":[{"body":"A"}]}]}}
        ,
        \\{"m.poll":{"question":{"m.text":[{"body":"q"}]},"answers":[{"m.id":"a","m.text":[{"body":"A"}]},{"m.id":1,"m.text":[{"body":"B"}]}]}}
        ,
        \\{"m.poll":{"question":{"m.text":[{"body":"q"}]},"answers":[{"m.id":"a"}]}}
        ,
    }) |content| try expectStart(null, stable, content);
}

fn expectVotes(room: *const TestRoom, voters: usize, votes: []const usize) !void {
    const poll = try room.poll();
    try std.testing.expectEqual(voters, poll.voters);
    try std.testing.expectEqual(votes.len, poll.answers().len);
    for (poll.answers(), votes) |answer, wanted| try std.testing.expectEqual(wanted, answer.votes);
}

fn vote(room: *TestRoom, id: []const u8, sender: []const u8, ts: i64, selections: []const []const u8) !void {
    try room.add(id, eventType(.response, room.format), sender, ts, try responseContentAlloc(room.arena.allocator(), .{ .event_id = "$p", .selections = selections, .format = room.format }));
}

test "the latest vote of a user counts, in any order and once" {
    for (std.enums.values(Format)) |format| {
        var start = tea_or_milk;
        start.format = format;
        var room: TestRoom = try .init(start);
        defer room.deinit();
        try vote(&room, "$2", "@b:x", 5, &.{"m"});
        try vote(&room, "$1", "@b:x", 4, &.{"t"});
        try vote(&room, "$3", "@c:x", 5, &.{"m"});
        try vote(&room, "$3", "@c:x", 5, &.{"m"});
        try expectVotes(&room, 2, &.{ 0, 2 });
        // The event ID decides between equal times.
        try vote(&room, "$4", "@b:x", 5, &.{"t"});
        try expectVotes(&room, 2, &.{ 1, 1 });
        // Empty takes the vote back.
        try vote(&room, "$5", "@b:x", 6, &.{});
        try expectVotes(&room, 1, &.{ 0, 1 });
    }
}

test "a vote with an unknown answer counts for nothing" {
    var room: TestRoom = try .init(tea_or_milk);
    defer room.deinit();
    const a = room.arena.allocator();
    try vote(&room, "$1", "@b:x", 4, &.{"t"});
    try vote(&room, "$2", "@c:x", 4, &.{"t"});
    try vote(&room, "$3", "@b:x", 5, &.{"other"});
    try expectVotes(&room, 1, &.{ 1, 0 });
    // Also past `max_selections`, as in other clients.
    try vote(&room, "$4", "@c:x", 5, &.{ "t", "other" });
    try expectVotes(&room, 0, &.{ 0, 0 });
    // A malformed vote still replaces the earlier one.
    for ([_][]const u8{
        "",
        \\,"org.matrix.msc3381.poll.response":null
        ,
        \\,"org.matrix.msc3381.poll.response":{"answers":"t"}
        ,
        \\,"org.matrix.msc3381.poll.response":{"answers":["t",1]}
        ,
        // The content must be in the format of the type.
        \\,"m.selections":["t"]
        ,
    }, 0..) |block, index| {
        const time: i64 = @intCast(10 * index);
        const id = try std.fmt.allocPrint(a, "$x{d}", .{index});
        try vote(&room, try std.fmt.allocPrint(a, "$v{d}", .{index}), "@d:x", 10 + time, &.{"t"});
        try expectVotes(&room, 1, &.{ 1, 0 });
        try room.add(id, "org.matrix.msc3381.poll.response", "@d:x", 11 + time, try std.fmt.allocPrint(a,
            \\{{"m.relates_to":{{"rel_type":"m.reference","event_id":"$p"}}{s}}}
        , .{block}));
        try expectVotes(&room, 0, &.{ 0, 0 });
    }
}

test "a vote is cut to the selections allowed, and a repeated one counts once" {
    var start = tea_or_milk;
    start.answers = &.{ .{ .id = "t", .text = "Tea" }, .{ .id = "m", .text = "Milk" }, .{ .id = "w", .text = "Water" } };
    start.max_selections = 2;
    var room: TestRoom = try .init(start);
    defer room.deinit();
    try vote(&room, "$1", "@b:x", 4, &.{ "w", "m", "t" });
    try expectVotes(&room, 1, &.{ 0, 1, 1 });
    try room.add("$2", "org.matrix.msc3381.poll.response", "@b:x", 5,
        \\{"m.relates_to":{"rel_type":"m.reference","event_id":"$p"},"org.matrix.msc3381.poll.response":{"answers":["t","t","m"]}}
    );
    try expectVotes(&room, 1, &.{ 1, 0, 0 });
}

test "events that are no votes on this poll are ignored" {
    var room: TestRoom = try .init(tea_or_milk);
    defer room.deinit();
    const a = room.arena.allocator();
    const ids = [_][]const u8{ "$1", "$2", "$3", "$4", "$5", "$6" };
    for ([_][]const u8{ "null", "{}", "[]", "1", "{\"rel_type\":\"m.reference\",\"event_id\":\"$other\"}", "{\"rel_type\":\"m.thread\",\"event_id\":\"$p\"}" }, ids) |relates_to, id| {
        try room.add(id, "org.matrix.msc3381.poll.response", "@b:x", 5, try std.fmt.allocPrint(a,
            \\{{"m.relates_to":{s},"org.matrix.msc3381.poll.response":{{"answers":["t"]}}}}
        , .{relates_to}));
    }
    const content = try responseContentAlloc(a, .{ .event_id = "$p", .selections = &.{"t"} });
    try room.add("$7", "org.example.vote", "@b:x", 5, content);
    try room.add("$8", eventType(.end, .unstable), "@b:x", 5, content);
    for ([_][]const u8{
        "1",
        \\{"type":"org.matrix.msc3381.poll.response","event_id":"$a","sender":1,"origin_server_ts":5,"content":
        ,
        \\{"type":"org.matrix.msc3381.poll.response","event_id":"$b","sender":"@b:x","content":
        ,
        \\{"type":"org.matrix.msc3381.poll.response","event_id":"$c","sender":"@b:x","origin_server_ts":"5","content":
        ,
        \\{"type":"org.matrix.msc3381.poll.response","event_id":"$d","sender":"@b:x","origin_server_ts":5,"state_key":"","content":
        ,
        \\{"type":"org.matrix.msc3381.poll.response","sender":"@b:x","origin_server_ts":5,"content":
        ,
    }, 0..) |head, index| {
        const json = if (index == 0) head else try std.mem.concat(a, u8, &.{ head, content, "}" });
        try room.events.append(a, try std.json.parseFromSliceLeaky(Value, a, json, .{ .parse_numbers = false }));
    }
    try expectVotes(&room, 0, &.{ 0, 0 });
}

fn endPoll(room: *TestRoom, id: []const u8, sender: []const u8, ts: i64) !void {
    try room.add(id, eventType(.end, room.format), sender, ts, try endContentAlloc(room.arena.allocator(), .{ .event_id = "$p", .text = "over", .format = room.format }));
}

test "the creator or a moderator ends a poll, and later votes do not count" {
    for (std.enums.values(Format)) |format| {
        var start = tea_or_milk;
        start.format = format;
        var room: TestRoom = try .init(start);
        defer room.deinit();
        try vote(&room, "$1", "@b:x", 5, &.{"t"});
        try endPoll(&room, "$2", "@b:x", 6);
        try std.testing.expectEqual(null, (try room.poll()).ended_at);
        try endPoll(&room, "$3", "@mod:x", 20);
        try std.testing.expectEqual(20, (try room.poll()).ended_at);
        try std.testing.expectEqual(null, (try count(std.testing.allocator, room.events.items, "$p", .{})).?.ended_at);
        // The first end counts, whichever arrives first.
        try endPoll(&room, "$4", "@a:x", 10);
        try std.testing.expectEqual(10, (try room.poll()).ended_at);
        try vote(&room, "$5", "@b:x", 11, &.{"m"});
        try vote(&room, "$6", "@c:x", 11, &.{"m"});
        try expectVotes(&room, 1, &.{ 1, 0 });
        // Sent in time, although it arrived late.
        try vote(&room, "$7", "@d:x", 10, &.{"m"});
        try expectVotes(&room, 2, &.{ 1, 1 });
    }
}

test "a redacted vote gives way to the one before it, and a redacted end opens the poll again" {
    var room: TestRoom = try .init(tea_or_milk);
    defer room.deinit();
    try vote(&room, "$1", "@b:x", 5, &.{"t"});
    try vote(&room, "$2", "@b:x", 6, &.{"m"});
    try endPoll(&room, "$3", "@a:x", 7);
    try expectVotes(&room, 1, &.{ 0, 1 });
    try room.add("$4", "m.room.redaction", "@b:x", 8, "{\"redacts\":\"$2\"}");
    try room.add("$5", "m.room.redaction", "@a:x", 8, "{\"redacts\":\"$3\"}");
    try expectVotes(&room, 1, &.{ 1, 0 });
    try std.testing.expectEqual(null, (try room.poll()).ended_at);
    try room.add("$6", "m.room.redaction", "@a:x", 9, "{\"redacts\":\"$p\"}");
    try std.testing.expectError(error.NoPoll, room.poll());
}

fn editPoll(room: *TestRoom, id: []const u8, sender: []const u8, ts: i64, start: Start) !void {
    const a = room.arena.allocator();
    try room.add(id, eventType(.start, start.format), sender, ts, try std.fmt.allocPrint(a,
        \\{{"m.relates_to":{{"rel_type":"m.replace","event_id":"$p"}},"m.new_content":{s}}}
    , .{try startContentAlloc(a, start)}));
}

test "the creator edits an open poll, and votes for a removed answer do not count" {
    var room: TestRoom = try .init(tea_or_milk);
    defer room.deinit();
    try vote(&room, "$1", "@b:x", 5, &.{"t"});
    try vote(&room, "$2", "@c:x", 5, &.{"m"});
    var edit: Start = .{ .question = "Changed", .answers = &.{ .{ .id = "w", .text = "Water" }, .{ .id = "m", .text = "Oat milk" } } };
    try editPoll(&room, "$3", "@b:x", 6, edit);
    edit.format = .stable;
    try editPoll(&room, "$4", "@a:x", 6, edit);
    try std.testing.expectEqualStrings("What?", (try room.poll()).question);
    edit.format = .unstable;
    try editPoll(&room, "$5", "@a:x", 7, edit);
    edit.question = "Older";
    try editPoll(&room, "$6", "@a:x", 6, edit);
    // A malformed edit changes nothing.
    try room.add("$7", eventType(.start, .unstable), "@a:x", 8,
        \\{"m.relates_to":{"rel_type":"m.replace","event_id":"$p"},"m.new_content":{}}
    );
    try std.testing.expectEqualStrings("Changed", (try room.poll()).question);
    try std.testing.expectEqualStrings("Oat milk", (try room.poll()).answers()[1].text);
    try expectVotes(&room, 1, &.{ 0, 1 });
    try endPoll(&room, "$8", "@a:x", 9);
    edit.question = "Too late";
    try editPoll(&room, "$9", "@a:x", 10, edit);
    try std.testing.expectEqualStrings("Changed", (try room.poll()).question);
    // An edit is not a poll of its own.
    try std.testing.expectEqual(null, try count(std.testing.allocator, room.events.items, "$5", .{}));
}

test "the closing text names every answer in a tie" {
    const a = std.testing.allocator;
    var room: TestRoom = try .init(tea_or_milk);
    defer room.deinit();
    for ([_][]const []const u8{ &.{}, &.{"m"}, &.{"t"}, &.{"m"} }, [_][]const u8{
        "The poll has closed. No votes.",
        "The poll has closed. Top answer: Milk",
        "The poll has closed. Top answers: Tea, Milk",
        "The poll has closed. Top answer: Milk",
    }, [_][]const u8{ "$1", "$2", "$3", "$4" }, [_][]const u8{ "@b:x", "@b:x", "@c:x", "@d:x" }, 5..) |selections, expected, id, sender, ts| {
        try vote(&room, id, sender, @intCast(ts), selections);
        const poll = try room.poll();
        const text = try closingTextAlloc(a, &poll);
        defer a.free(text);
        try std.testing.expectEqualStrings(expected, text);
    }
}

test "allocation failures release everything, and content outlives its input" {
    const Check = struct {
        fn run(a: std.mem.Allocator, events: []const Value) !void {
            const poll = (try count(a, events, "$p", .{})).?;
            try std.testing.expect(poll.voters == 2 and poll.answers()[0].votes == 1);
            const text = try closingTextAlloc(a, &poll);
            defer a.free(text);
            for (std.enums.values(Format)) |format| {
                var id = "$p".*;
                var question = "What?".*;
                const start = try startContentAlloc(a, .{ .question = &question, .answers = poll.answers(), .format = format });
                defer a.free(start);
                const response = try responseContentAlloc(a, .{ .event_id = &id, .selections = &.{"t"}, .format = format });
                defer a.free(response);
                const end = try endContentAlloc(a, .{ .event_id = &id, .text = text, .results = poll.answers(), .format = format });
                defer a.free(end);
                @memset(&id, 'x');
                @memset(&question, 'x');
                try std.testing.expect(std.mem.find(u8, start, "What?") != null);
                for ([_][]const u8{ response, end }) |content| try std.testing.expect(std.mem.find(u8, content, "\"$p\"") != null);
            }
        }
    };
    var room: TestRoom = try .init(tea_or_milk);
    defer room.deinit();
    try vote(&room, "$1", "@b:x", 5, &.{"t"});
    try vote(&room, "$2", "@c:x", 5, &.{"m"});
    // Arena slab counts depend on addresses on Zig 0.17.0. Sweep until a run needs no failure.
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = Check.run(failing.allocator(), room.events.items);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        try std.testing.expectEqual(failing.allocations, failing.deallocations);
        if (!failing.has_induced_failure) {
            try result;
            try std.testing.expect(fail_index > 0);
            break;
        }
        try std.testing.expectError(error.OutOfMemory, result);
    }
}

test "invalid sender and event IDs cannot contribute votes or close a poll" {
    var room: TestRoom = try .init(tea_or_milk);
    defer room.deinit();
    try vote(&room, "$bad", "invalid", 2, &.{"t"});
    try vote(&room, "bad", "@b:x", 3, &.{"m"});
    try endPoll(&room, "invalid", "@a:x", 4);
    try expectVotes(&room, 0, &.{ 0, 0 });
    try std.testing.expectEqual(null, (try room.poll()).ended_at);
}
