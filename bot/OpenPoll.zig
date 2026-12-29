//! A poll that the bot started and has not ended yet. Keeps the choice of each vote instead of its event.
const std = @import("std");
const matrix = @import("matrix");
const polls = matrix.polls;
const OpenPoll = @This();

/// Bounds the memory that the users of a room can take.
pub const max_voters = 4096;
/// Per user. The older ones matter only if the user redacts all newer ones.
pub const max_votes = 8;

allocator: std.mem.Allocator,
/// Holds everything except the votes.
arena: std.heap.ArenaAllocator,
room_id: []const u8,
/// The start event as the bot sent it, without a time.
start: matrix.Event,
/// That of the start event.
content: []const u8,
format: polls.Format,
duration_ms: u64,
deadline: std.Io.Timestamp,
/// The deadline in milliseconds of the wall clock, for the database.
due_ms: i64,
/// When the server of the bot received the start. Null until a sync brings it.
started_ms: ?i64 = null,
/// By user ID, which the map owns.
votes: std.array_hash_map.String(std.ArrayList(Vote)) = .empty,

/// Saved as JSON, apart from the votes. The event ID is the key and `due_ms` the time.
pub const Record = struct {
    room_id: []const u8,
    format: polls.Format,
    /// JSON.
    content: []const u8,
    duration_ms: u64,
    started_ms: ?i64,
};

/// Also saved as JSON.
pub const Vote = struct {
    /// Owned.
    event_id: []const u8,
    sent_ms: i64,
    /// One bit for each answer. Without any, the vote counts for nothing but still replaces earlier ones.
    chosen: u32,
};

/// `content` is that of the start event, and `matrix.polls` made it. Copies all arguments.
pub fn init(allocator: std.mem.Allocator, room_id: []const u8, event_id: []const u8, sender: []const u8, format: polls.Format, content: []const u8, duration_ms: u64, deadline: std.Io.Timestamp, due_ms: i64) error{ InvalidEvent, OutOfMemory }!OpenPoll {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const start = try decode(arena.allocator(), .start, format, event_id, sender, null, content);
    const room = try arena.allocator().dupe(u8, room_id);
    const copy = try arena.allocator().dupe(u8, content);
    return .{ .allocator = allocator, .arena = arena, .room_id = room, .start = start, .content = copy, .format = format, .duration_ms = duration_ms, .deadline = deadline, .due_ms = due_ms };
}

/// Takes a poll from the database. `error.InvalidPoll` means that the bot did not write it like this.
pub fn restore(allocator: std.mem.Allocator, event_id: []const u8, sender: []const u8, json: []const u8, deadline: std.Io.Timestamp, due_ms: i64) error{ InvalidPoll, OutOfMemory }!OpenPoll {
    var arena: std.heap.ArenaAllocator = .init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const record = std.json.parseFromSliceLeaky(Record, a, json, .{ .ignore_unknown_fields = true }) catch |err| return damaged(err);
    _ = matrix.RoomId.parse(record.room_id) catch return error.InvalidPoll;
    _ = matrix.EventId.parse(event_id) catch return error.InvalidPoll;
    // Else it could add keys to the event around it.
    if (!try std.json.validate(a, record.content)) return error.InvalidPoll;
    var poll = init(allocator, record.room_id, event_id, sender, record.format, record.content, record.duration_ms, deadline, due_ms) catch |err| return damaged(err);
    errdefer poll.deinit();
    poll.started_ms = record.started_ms;
    // Everything that the end of the poll relies on.
    const empty = try poll.count(a) orelse return error.InvalidPoll;
    _ = polls.endContentAlloc(a, .{ .event_id = event_id, .text = "x", .results = empty.answers(), .format = record.format }) catch |err| return damaged(err);
    return poll;
}

/// Takes the votes of one user from the database.
pub fn restoreVotes(self: *OpenPoll, user_id: []const u8, json: []const u8) error{ InvalidPoll, OutOfMemory }!void {
    _ = matrix.UserId.parseHistorical(user_id) catch return error.InvalidPoll;
    var arena: std.heap.ArenaAllocator = .init(self.allocator);
    defer arena.deinit();
    const votes = std.json.parseFromSliceLeaky([]const Vote, arena.allocator(), json, .{ .ignore_unknown_fields = true }) catch |err| return damaged(err);
    if (votes.len > max_votes or self.votes.count() == max_voters) return error.InvalidPoll;
    for (votes) |vote| _ = matrix.EventId.parse(vote.event_id) catch return error.InvalidPoll;
    var list: std.ArrayList(Vote) = .empty;
    errdefer {
        for (list.items) |vote| self.allocator.free(vote.event_id);
        list.deinit(self.allocator);
    }
    try list.ensureTotalCapacity(self.allocator, votes.len);
    for (votes) |vote| list.appendAssumeCapacity(.{ .event_id = try self.allocator.dupe(u8, vote.event_id), .sent_ms = vote.sent_ms, .chosen = vote.chosen });
    const user = try self.allocator.dupe(u8, user_id);
    errdefer self.allocator.free(user);
    try self.votes.putNoClobber(self.allocator, user, list);
}

fn damaged(err: anyerror) error{ InvalidPoll, OutOfMemory } {
    return if (err == error.OutOfMemory) error.OutOfMemory else error.InvalidPoll;
}

pub fn deinit(self: *OpenPoll) void {
    for (self.votes.keys(), self.votes.values()) |user, *list| {
        for (list.items) |vote| self.allocator.free(vote.event_id);
        list.deinit(self.allocator);
        self.allocator.free(user);
    }
    self.votes.deinit(self.allocator);
    self.arena.deinit();
    self.* = undefined;
}

pub fn id(self: *const OpenPoll) []const u8 {
    return self.start.event_id.?.bytes;
}

/// Whether `event` is a vote in this poll, valid or not, if it comes from the same room.
pub fn isVote(self: *const OpenPoll, event: matrix.Event) bool {
    const has_type = for (std.enums.values(polls.Format)) |format| {
        if (std.mem.eql(u8, event.event_type, polls.eventType(.response, format))) break true;
    } else false;
    if (!has_type or event.state_key != null) return false;
    const relates_to = field(field(event.raw, "content"), "m.relates_to");
    return isString(field(relates_to, "rel_type"), "m.reference") and isString(field(relates_to, "event_id"), self.id());
}

fn isLate(self: *const OpenPoll, sent_ms: i64) bool {
    const start = self.started_ms orelse return false;
    return @as(i128, sent_ms) - start > self.duration_ms;
}

/// Takes an event that `isVote` accepts. It needs an ID and a sender. `ignored` means that nothing changed,
/// and `full` that there are too many voters.
pub fn add(self: *OpenPoll, event: matrix.Event, sent_ms: i64) error{OutOfMemory}!enum { added, ignored, full } {
    // A late response must not displace a timely one from the bounded history.
    if (self.isLate(sent_ms)) return .ignored;
    const event_id = event.event_id.?.bytes;
    const sender = event.sender.?.bytes;
    if (self.votes.get(sender)) |known| for (known.items) |vote| if (std.mem.eql(u8, vote.event_id, event_id)) return .ignored;

    if (self.votes.count() == max_voters and !self.votes.contains(sender)) return .full;
    // Decided by `count`, so that this vote alone means the same as among all.
    const alone = try polls.count(self.allocator, &.{ self.start.raw, event.raw }, self.id(), .{}) orelse return .ignored;
    var chosen: u32 = 0;
    for (alone.answers(), 0..) |answer, index| if (answer.votes != 0) {
        chosen |= @as(u32, 1) << @intCast(index);
    };

    const copy = try self.allocator.dupe(u8, event_id);
    errdefer self.allocator.free(copy);
    if (!self.votes.contains(sender)) {
        const user = try self.allocator.dupe(u8, sender);
        errdefer self.allocator.free(user);
        try self.votes.putNoClobber(self.allocator, user, .empty);
    }
    const list = self.votes.getPtr(sender).?;
    try list.append(self.allocator, .{ .event_id = copy, .sent_ms = sent_ms, .chosen = chosen });
    if (list.items.len > max_votes) {
        var oldest: usize = 0;
        for (list.items, 0..) |vote, index| {
            const candidate = list.items[oldest];
            if (vote.sent_ms < candidate.sent_ms or
                (vote.sent_ms == candidate.sent_ms and std.mem.lessThan(u8, vote.event_id, candidate.event_id))) oldest = index;
        }
        self.allocator.free(list.orderedRemove(oldest).event_id);
    }
    return .added;
}

/// Drops the vote if it is one of this poll, and returns its user.
pub fn redact(self: *OpenPoll, event_id: []const u8) ?[]const u8 {
    for (self.votes.keys(), self.votes.values()) |user, *list| for (list.items, 0..) |vote, index| {
        if (!std.mem.eql(u8, vote.event_id, event_id)) continue;
        self.allocator.free(list.orderedRemove(index).event_id);
        return user;
    };
    return null;
}

/// Leaves out votes from after the end of `duration_ms`, going by the clocks of the servers. The result
/// borrows the poll and `arena`.
pub fn count(self: *const OpenPoll, arena: std.mem.Allocator) error{OutOfMemory}!?polls.Poll {
    const empty = try polls.count(arena, &.{self.start.raw}, self.id(), .{}) orelse return null;
    var events: std.ArrayList(std.json.Value) = .empty;
    try events.append(arena, self.start.raw);
    for (self.votes.keys(), self.votes.values()) |user, list| for (list.items) |vote| {
        // The start timestamp may have arrived after the vote.
        if (self.isLate(vote.sent_ms)) continue;
        var selections: std.ArrayList([]const u8) = .empty;
        for (empty.answers(), 0..) |answer, index| {
            if (vote.chosen >> @intCast(index) & 1 != 0) try selections.append(arena, answer.id);
        }
        const content = polls.responseContentAlloc(arena, .{ .event_id = self.id(), .selections = selections.items, .format = self.format }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidPoll => unreachable, // The IDs come from valid events.
        };
        const event = decode(arena, .response, self.format, vote.event_id, user, vote.sent_ms, content) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEvent => unreachable, // The IDs were checked, and `matrix.polls` made the content.
        };
        try events.append(arena, event.raw);
    };
    return polls.count(arena, events.items, self.id(), .{});
}

fn decode(arena: std.mem.Allocator, role: polls.Role, format: polls.Format, event_id: []const u8, sender: []const u8, sent_ms: ?i64, content: []const u8) error{ InvalidEvent, OutOfMemory }!matrix.Event {
    const time = if (sent_ms) |ms| try std.fmt.allocPrint(arena, "\"origin_server_ts\":{d},", .{ms}) else "";
    const raw: matrix.sync.RawEvent = .{ .bytes = try std.fmt.allocPrint(arena, "{{\"type\":{f},\"event_id\":{f},\"sender\":{f},{s}\"content\":{s}}}", .{
        std.json.fmt(polls.eventType(role, format), .{}),
        std.json.fmt(event_id, .{}),
        std.json.fmt(sender, .{}),
        time,
        content,
    }) };
    return (try raw.decode(arena)).value;
}

fn field(value: ?std.json.Value, name: []const u8) ?std.json.Value {
    const present = value orelse return null;
    return if (present == .object) present.object.get(name) else null;
}

fn isString(value: ?std.json.Value, expected: []const u8) bool {
    const present = value orelse return false;
    return present == .string and std.mem.eql(u8, present.string, expected);
}
