//! Experimental: bots on the client SDK. The API may change outside SemVer. See docs/adr/003-bots.md.
const std = @import("std");
const matrix = @import("matrix");
const Member = matrix.community_events.Member;
const log = std.log.scoped(.matrix_bot);

/// Slices and `user_data` are borrowed until `run` returns.
pub const Options = struct {
    base_url: []const u8,
    access_token: []const u8,
    scheme_policy: matrix.auth.SchemePolicy = .https_only,
    handlers: Handlers = .{},
    /// See `Context.userData`.
    user_data: ?*anyopaque = null,
    /// Also handle events of the bot itself. A bot that answers its own messages never stops.
    own_events: bool = false,
    /// Also handle notices. Matrix forbids automatic replies to them, because two bots would loop.
    notices: bool = false,
    /// Also handle edits. See `Message.edits`.
    edits: bool = false,
};

/// Called one at a time, in the order of the server. The next event, the next sync and cancellation
/// wait until a handler returns. A returned error is logged by name and does not stop the bot.
pub const Handlers = struct {
    message: ?*const fn (*Context, Message) anyerror!void = null,
    reaction: ?*const fn (*Context, Reaction) anyerror!void = null,
    /// `Context.sender` removed the reaction. Only for reactions that this run received: the latest
    /// `max_known_reactions`, with keys of at most `max_reaction_key_len` bytes.
    reaction_removed: ?*const fn (*Context, Reaction) anyerror!void = null,
    /// Also called for changes of a name or avatar. `unsigned.prev_content` of `Context.event` holds
    /// the previous membership.
    member: ?*const fn (*Context, Member) anyerror!void = null,
    /// The bot was invited, possibly before it started. It never joins by itself.
    invite: ?*const fn (*Context, Member) anyerror!void = null,
    /// Every timeline event, after its specific handler. Includes `m.room.encrypted` events.
    event: ?*const fn (*Context, matrix.Event) anyerror!void = null,
};

pub const max_known_reactions = 4096;
pub const max_reaction_key_len = 256;

/// An `m.room.message` event. Valid until the handler returns.
pub const Message = struct {
    msgtype: []const u8,
    body: []const u8,
    /// The event that this message replaces. The other fields then hold the new version. Whether the
    /// sender wrote the original is not checked.
    edits: ?[]const u8 = null,
};

/// Valid until the handler returns.
pub const Reaction = struct {
    /// The event reacted to.
    target: []const u8,
    /// Usually an emoji.
    key: []const u8,
    /// Who reacted.
    sender: []const u8,
};

/// Null fields are unknown. A failure without a status got no usable HTTP response.
pub const RequestFailure = struct {
    status: ?u16 = null,
    errcode: ?[]const u8 = null,
    retry_after_ms: ?u64 = null,
    transport: ?matrix.errors.TransportFailure = null,

    fn init(io: std.Io, failure: anytype) RequestFailure {
        return switch (failure) {
            .matrix_error => |err| .{
                .status = err.value.status,
                .errcode = err.value.errcode,
                .retry_after_ms = headerDelayMs(io, err.retry_after) orelse err.value.retry_after_ms,
            },
            .http_status => |response| .{ .status = response.status, .retry_after_ms = headerDelayMs(io, response.retry_after) },
            .transport => |reason| .{ .transport = reason },
            else => .{},
        };
    }

    fn headerDelayMs(io: std.Io, header: ?[]const u8) ?u64 {
        return matrix.RetryPolicy.parseRetryAfterMs(header orelse return null, std.Io.Clock.real.now(io).toMilliseconds());
    }
};

pub const RunError = error{
    InvalidBaseUrl,
    InsecureBaseUrl,
    InvalidAccessToken,
    /// The homeserver rejected the access token.
    Unauthorized,
    /// The homeserver refused a request for good. The log includes the HTTP status when available.
    RequestFailed,
    Canceled,
    ConcurrencyUnavailable,
    OutOfMemory,
};

/// The message may have been sent after `RequestFailed`, `Canceled` and `OutOfMemory`.
pub const ActionError = error{
    NotJoined,
    /// Nothing was sent, because the bot cannot encrypt yet.
    EncryptedRoom,
    InvalidRequest,
    /// See `Context.lastFailure`.
    RequestFailed,
    Canceled,
    ConcurrencyUnavailable,
    OutOfMemory,
};

/// Everything reached through it, except `client` and `user_data`, is valid until the handler returns.
pub const Context = struct {
    /// Freed when the handler returns.
    allocator: std.mem.Allocator,
    io: std.Io,
    /// For its store and for requests such as `matrix.rooms.join`. Never call `next`, and send
    /// messages with the functions of `Context` only.
    client: *matrix.SyncClient,
    room_id: []const u8,
    sender: []const u8,
    /// Null for an invite.
    event_id: ?[]const u8,
    event: matrix.Event,
    user_data: ?*anyopaque,
    // Internal from here on.
    relation: matrix.relations.Relation,
    actions: usize = 0,
    failure: ?RequestFailure = null,

    /// `Options.user_data`, which must be a `*T`.
    pub fn userData(self: *const Context, comptime T: type) *T {
        return @ptrCast(@alignCast(self.user_data.?));
    }

    /// Details of the last action if a request of it failed. Valid until the next action.
    pub fn lastFailure(self: *const Context) ?RequestFailure {
        return self.failure;
    }

    /// Answers with a plain text notice that notifies the sender, in the thread of the event. After a
    /// reaction or an edit it replies to the original message. Repeats transient failures for up to
    /// 30 seconds in total.
    pub fn reply(self: *Context, body: []const u8) ActionError!void {
        self.failure = null;
        const event_id = self.event_id orelse return error.NotJoined;
        const users = [_][]const u8{self.sender};
        const own = std.mem.eql(u8, self.sender, self.client.session.user_id);
        const message: matrix.relations.Message = .{
            .msgtype = .notice,
            .body = body,
            .mentions = .{ .user_ids = if (own) &.{} else &users },
        };
        const content = switch (self.relation) {
            .thread => |thread| matrix.relations.threadContentAlloc(self.allocator, .{ .root = thread.root, .target = .{ .reply_to = event_id } }, message),
            .edit => |edit| matrix.relations.replyContentAlloc(self.allocator, edit.target, message),
            .reaction => |reaction| matrix.relations.replyContentAlloc(self.allocator, reaction.target, message),
            else => matrix.relations.replyContentAlloc(self.allocator, event_id, message),
        } catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidRelation => return error.InvalidRequest,
        };
        return self.send(event_id, "m.room.message", content);
    }

    /// The only way out for timeline events, so that encryption has one place to go. `sendEvent` refuses
    /// rooms that are encrypted, that do not say so, or that the bot has not joined.
    fn send(self: *Context, event_id: []const u8, event_type: []const u8, content: []const u8) ActionError!void {
        // The same event and action always give the same ID, so that a repeated send cannot duplicate.
        var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
        hash.update(event_id);
        hash.update(std.mem.asBytes(&std.mem.nativeToLittle(u64, self.actions)));
        const transaction_id = std.fmt.bytesToHex(hash.finalResult(), .lower);
        self.actions += 1;

        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        var retries: u8 = 0;
        while (true) : (retries += 1) {
            // The arena frees the outcome.
            const reason = switch (try self.client.sendEvent(self.allocator, .{
                .room_id = self.room_id,
                .transaction_id = &transaction_id,
                .event_type = event_type,
                .content_json = content,
            }, .{ .timeout = timeout })) {
                .sent => {
                    self.failure = null;
                    return;
                },
                .failed => |reason| reason,
            };
            switch (reason) {
                .encrypted_room => return error.EncryptedRoom,
                .not_joined => return error.NotJoined,
                .invalid_request => return error.InvalidRequest,
                .encryption_check => |check| self.failure = .init(self.io, check),
                else => self.failure = .init(self.io, reason),
            }
            const now_ms = std.Io.Clock.real.now(self.io).toMilliseconds();
            const delay = matrix.Outbox.retryDelayMs(reason, .default, retries, now_ms, randomU64(self.io)) orelse return error.RequestFailed;
            matrix.HttpClient.sleepBeforeRetry(self.io, timeout.toTimestamp(self.io), delay, null) catch |err| switch (err) {
                error.Timeout => return error.RequestFailed,
                error.Canceled => return error.Canceled,
            };
        }
    }
};

/// Checks the token, then syncs and calls the handlers until it fails or its task is canceled.
/// Cancellation interrupts polling and waiting, but lets an active handler finish.
///
/// Waits out network failures, rate limits and server errors, at startup too. Skips the messages from
/// before the start and from before the bot joined a room. Keeps all state in memory, so events that
/// arrive while the bot is not running are lost, and so are those that the server leaves out of a
/// limited timeline.
///
/// `allocator` must be thread-safe. `commands` must be `.{}` until commands are implemented.
pub fn run(allocator: std.mem.Allocator, io: std.Io, options: Options, commands: anytype) RunError!void {
    if (comptime std.meta.fieldNames(@TypeOf(commands)).len != 0) @compileError("matrix_bot does not implement commands yet, pass .{}");

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var who = try identify(&http, allocator, options);
    defer who.deinit(allocator);
    var session = matrix.auth.Session.init(allocator, .{
        .base_url = options.base_url,
        .scheme_policy = options.scheme_policy,
        .user_id = who.user_id,
        .device_id = who.device_id,
        .access_token = options.access_token,
    }) catch |err| switch (err) {
        error.InvalidUserId, error.InvalidDeviceId, error.InvalidRefreshToken => unreachable, // `whoami` checked them.
        else => |e| return e,
    };
    defer session.deinit(allocator);
    var client = matrix.SyncClient.init(allocator, &http, &session);
    defer client.deinit();
    var bot: Bot = .{ .allocator = allocator, .io = io, .client = &client, .options = options };
    defer bot.deinit();

    var failures: u8 = 0;
    while (true) {
        const first = client.store.next_batch == null;
        var outcome = try client.next(.{
            .filter = "{\"room\":{\"state\":{\"lazy_load_members\":true}}}",
            // The first sync of a large account is slow.
            .timeout = if (first) .{ .duration = .{ .raw = .fromSeconds(10 * 60), .clock = .awake } } else null,
            // `waitAfter` does it.
            .retry = .none,
        });
        defer outcome.deinit(allocator);
        switch (outcome) {
            .failed => |reason| {
                try waitAfter(io, reason, failures);
                failures +|= 1;
            },
            .updated => |update| {
                failures = 0;
                for (update.changes.rooms) |room| try bot.handleRoom(room, first);
            },
        }
    }
}

fn identify(http: *matrix.HttpClient, allocator: std.mem.Allocator, options: Options) RunError!matrix.auth.Whoami {
    var failures: u8 = 0;
    while (true) : (failures +|= 1) {
        switch (try matrix.auth.whoami(http, allocator, options.base_url, options.access_token, .{ .scheme_policy = options.scheme_policy })) {
            .authenticated => |who| return who,
            .failed => |failed| {
                var reason = failed;
                defer reason.deinit();
                try waitAfter(http.client.io, reason, failures);
            },
        }
    }
}

const backoff: matrix.RetryPolicy = .{ .initial_delay_ms = 500, .max_delay_ms = 60_000, .max_server_delay_ms = 60 * 60 * 1000 };

/// Sleeps after a failure that can pass, and returns the error for any other. `failures` counts the
/// earlier ones in a row.
fn waitAfter(io: std.Io, failure: anytype, failures: u8) RunError!void {
    const details: RequestFailure = .init(io, failure);
    const permanent: ?RunError = switch (failure) {
        .invalid_base_url => error.InvalidBaseUrl,
        .insecure_base_url => error.InsecureBaseUrl,
        .invalid_access_token => error.InvalidAccessToken,
        .response_too_large => error.RequestFailed,
        .invalid_response => null,
        .transport => |reason| if (reason == .unsupported_host) error.RequestFailed else null,
        .matrix_error, .http_status => switch (details.status.?) {
            401 => error.Unauthorized,
            408 => null,
            else => |status| if (matrix.Outbox.classifyHttpStatus(status) == .retryable) null else error.RequestFailed,
        },
    };
    // The loop has no last attempt, so a server cannot shorten the wait.
    const delay = @max(details.retry_after_ms orelse 0, backoff.backoffDelayMs(failures, randomU64(io)));
    const result: ?RunError = permanent orelse if (delay > backoff.max_server_delay_ms) error.RequestFailed else null;
    log.warn("request failed: {t}, status {?d}, transport {?t}, {s}", .{
        failure,
        details.status,
        details.transport,
        if (result == null) "retrying" else "stopping",
    });
    if (result) |err| return err;
    matrix.HttpClient.sleepBeforeRetry(io, null, delay, null) catch |err| switch (err) {
        error.Timeout => unreachable, // There is no deadline.
        error.Canceled => return error.Canceled,
    };
}

fn randomU64(io: std.Io) u64 {
    var value: u64 = undefined;
    io.random(std.mem.asBytes(&value));
    return value;
}

const Bot = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *matrix.SyncClient,
    options: Options,
    /// Oldest first. A redaction names only the event ID of the reaction.
    reactions: std.ArrayList(KnownReaction) = .empty,
    warned_encrypted: bool = false,

    const KnownReaction = struct {
        arena: std.heap.ArenaAllocator,
        room_id: []const u8,
        event_id: []const u8,
        value: Reaction,
    };

    fn deinit(self: *Bot) void {
        for (self.reactions.items) |*known| known.arena.deinit();
        self.reactions.deinit(self.allocator);
    }

    fn handleRoom(self: *Bot, room: matrix.SyncStore.RoomChange, first: bool) RunError!void {
        if (room.membership == .invite) {
            for (room.state) |write| {
                if (std.mem.eql(u8, write.key.event_type, "m.room.member") and self.isOwn(write.key.state_key))
                    return self.handleEvent(room.room_id, write.event, .invite);
            }
            return;
        }
        if (first) return;
        for (room.timeline[try self.historyLen(room.timeline)..]) |item| try self.handleEvent(room.room_id, item.event, .timeline);
    }

    /// Counts the events before the bot joined the room, which the server sends along with the join.
    fn historyLen(self: *Bot, timeline: []const matrix.SyncStore.TimelineEvent) RunError!usize {
        var index = timeline.len;
        while (index != 0) {
            index -= 1;
            const raw = timeline[index].event;
            // Spares decoding every event twice.
            if (std.mem.find(u8, raw.bytes, "m.room.member") == null) continue;
            var decoded = raw.decode(self.allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidEvent => continue,
            };
            defer decoded.deinit();
            const member = Member.parse(decoded.value) catch continue;
            if (member.membership != .join or !self.isOwn(member.user_id.bytes)) continue;
            // Without it, the previous membership counts as leave.
            const previous = field(field(field(decoded.value.raw, "unsigned"), "prev_content"), "membership");
            if (!std.mem.eql(u8, string(previous) orelse "leave", "join")) return index;
        }
        return 0;
    }

    /// The only way in for events, so that decryption has one place to go. Skips malformed ones.
    fn handleEvent(self: *Bot, room_id: []const u8, raw: matrix.sync.RawEvent, source: enum { timeline, invite }) RunError!void {
        try self.io.checkCancel();
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        const decoded = raw.decode(arena.allocator()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEvent => return,
        };
        const event = decoded.value;
        const sender = (event.sender orelse return).bytes;
        if (!self.options.own_events and self.isOwn(sender)) return;
        var ctx: Context = .{
            .allocator = arena.allocator(),
            .io = self.io,
            .client = self.client,
            .room_id = room_id,
            .sender = sender,
            .event_id = if (event.event_id) |id| id.bytes else null,
            .event = event,
            .user_data = self.options.user_data,
            .relation = matrix.relations.decode(event.raw),
        };
        const handlers = self.options.handlers;
        if (source == .invite) {
            const member = Member.parse(event) catch return;
            if (member.membership == .invite) self.call(&ctx, "invite", handlers.invite, member);
            return;
        }

        if (event.state_key != null) {
            if (Member.parse(event)) |member| self.call(&ctx, "member", handlers.member, member) else |_| {}
        } else if (event.content == .message) {
            var message: Message = .{ .msgtype = event.content.message.msgtype, .body = event.content.message.body };
            if (!self.options.notices and isNotice(message.msgtype)) return;
            if (ctx.relation == .edit) {
                if (!self.options.edits) return;
                const content = ctx.relation.edit.new_content;
                message = .{
                    .msgtype = string(field(content, "msgtype")) orelse return,
                    .body = string(field(content, "body")) orelse return,
                    .edits = ctx.relation.edit.target,
                };
                if (!self.options.notices and isNotice(message.msgtype)) return;
            }
            self.call(&ctx, "message", handlers.message, message);
        } else if (ctx.relation == .edit) {
            if (!self.options.edits) return;
        } else if (ctx.relation == .reaction) {
            const reaction: Reaction = .{ .target = ctx.relation.reaction.target, .key = ctx.relation.reaction.key, .sender = sender };
            if (handlers.reaction_removed != null) try self.remember(room_id, ctx.event_id.?, reaction);
            self.call(&ctx, "reaction", handlers.reaction, reaction);
        } else if (std.mem.eql(u8, event.event_type, "m.room.redaction")) {
            if (try self.forget(room_id, event)) |found| {
                var known = found;
                defer known.arena.deinit();
                self.call(&ctx, "reaction_removed", handlers.reaction_removed, known.value);
            }
        } else if (std.mem.eql(u8, event.event_type, "m.room.encrypted") and !self.warned_encrypted) {
            self.warned_encrypted = true;
            log.warn("received an encrypted event, which this bot cannot read or answer", .{});
        }
        try self.io.checkCancel();
        self.call(&ctx, "event", handlers.event, event);
    }

    fn call(self: *Bot, ctx: *Context, comptime name: []const u8, handler: anytype, value: anytype) void {
        const function = handler orelse return;
        // Cancellation takes effect after the handler.
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        ctx.failure = null;
        function(ctx, value) catch |err| log.warn(name ++ " handler failed: {t}", .{err});
    }

    fn remember(self: *Bot, room_id: []const u8, event_id: []const u8, reaction: Reaction) error{OutOfMemory}!void {
        if (reaction.key.len > max_reaction_key_len) return;
        try self.reactions.ensureUnusedCapacity(self.allocator, 1);
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        errdefer arena.deinit();
        const a = arena.allocator();
        const copy: KnownReaction = .{
            .room_id = try a.dupe(u8, room_id),
            .event_id = try a.dupe(u8, event_id),
            .value = .{ .target = try a.dupe(u8, reaction.target), .key = try a.dupe(u8, reaction.key), .sender = try a.dupe(u8, reaction.sender) },
            .arena = arena,
        };
        if (self.reactions.items.len == max_known_reactions) {
            var oldest = self.reactions.orderedRemove(0);
            oldest.arena.deinit();
        }
        self.reactions.appendAssumeCapacity(copy);
    }

    /// Returns the reaction that `redaction` removes, if it is known. The caller owns it.
    fn forget(self: *Bot, room_id: []const u8, redaction: matrix.Event) error{OutOfMemory}!?KnownReaction {
        if (self.reactions.items.len == 0) return null;
        // Version 11 moved it. The homeserver authorizes only the one that the version defines, so the
        // other can name any event.
        const inside = try self.redactsInContent(room_id) orelse return null;
        const target = string(field(if (inside) field(redaction.raw, "content") else redaction.raw, "redacts")) orelse return null;
        for (self.reactions.items, 0..) |known, index| {
            if (std.mem.eql(u8, known.event_id, target) and std.mem.eql(u8, known.room_id, room_id)) return self.reactions.orderedRemove(index);
        }
        return null;
    }

    fn redactsInContent(self: *Bot, room_id: []const u8) error{OutOfMemory}!?bool {
        const room = self.client.store.room(room_id) orelse return null;
        const raw = room.stateEvent("m.room.create", "") orelse return null;
        var decoded = raw.decode(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEvent => return null,
        };
        defer decoded.deinit();
        const create = matrix.community_events.Create.parse(decoded.value) catch return null;
        return switch (create.room_version) {
            .known => |number| number >= 11,
            .unknown => null,
        };
    }

    fn isOwn(self: *const Bot, user_id: []const u8) bool {
        return std.mem.eql(u8, user_id, self.client.session.user_id);
    }
};

fn isNotice(msgtype: []const u8) bool {
    return std.mem.eql(u8, msgtype, "m.notice");
}

fn field(value: ?std.json.Value, name: []const u8) ?std.json.Value {
    const present = value orelse return null;
    return if (present == .object) present.object.get(name) else null;
}

fn string(value: ?std.json.Value) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}
