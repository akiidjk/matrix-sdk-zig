//! Experimental: bots on the client SDK. The API may change outside SemVer. See docs/adr/003-bots.md.
const std = @import("std");
const matrix = @import("matrix");
const command_line = @import("commands.zig");
const Encryption = @import("Encryption.zig");
const identity = @import("identity.zig");
const OpenPoll = @import("OpenPoll.zig");
const Schedules = @import("Schedules.zig");
const Values = @import("Values.zig");
const Member = matrix.community_events.Member;
const log = std.log.scoped(.matrix_bot);

pub const Rest = command_line.Rest;
pub const Data = Values.Data;
pub const DataError = Values.DataError;
pub const max_data_key_len = Values.max_key_len;
pub const max_data_value_len = Values.max_value_len;
pub const Timing = Schedules.Timing;
pub const CatchUp = Schedules.CatchUp;
pub const Scheduled = Schedules.Scheduled;
/// How many schedules can wait at once.
pub const max_schedules = Schedules.max_open;
pub const max_schedule_id_len = Schedules.max_id_len;
pub const max_schedule_data_len = Schedules.max_data_len;
pub const min_schedule_interval_ms = Schedules.min_interval_ms;

/// Slices and `user_data` are borrowed until `run` returns.
pub const Options = struct {
    base_url: []const u8,
    access_token: []const u8,
    scheme_policy: matrix.auth.SchemePolicy = .https_only,
    handlers: Handlers = .{},
    /// What a message must start with to be a command, as in `!ping`. A mention of the bot at the start of
    /// the message, followed by a space, always works too.
    prefix: []const u8 = "!",
    /// Whose invites the bot accepts by itself. It leaves all others open and never declines them.
    /// Decided once per invite. `runWithStore` remembers that across restarts, so a new policy does not
    /// apply to an invite that an earlier run refused, even if the server repeats it. `run` decides again
    /// on the open ones at every start.
    invites: InvitePolicy = .nobody,
    /// See `Context.userData`.
    user_data: ?*anyopaque = null,
    /// Also handle events of the bot itself. A bot that answers its own messages never stops.
    own_events: bool = false,
    /// Also handle notices. Matrix forbids automatic replies to them, because two bots would loop.
    notices: bool = false,
    /// Also handle edits. See `Message.edits`.
    edits: bool = false,
    /// Skip events that are older than this when `runWithStore` recovers them, so that the bot does not
    /// answer old commands after a break. An event without a time counts as old. The time comes from the
    /// server of the sender, so it can be wrong. Null recovers everything. `run` ignores it.
    max_recovered_age_ms: ?u64 = 5 * 60 * 1000,
};

/// For `runWithEncryption`. Slices are borrowed until it returns.
pub const EncryptionOptions = struct {
    /// A directory for the keys of this device, apart from the database. Created if missing. A lost or older copy
    /// cannot be replaced, and then the bot needs a new device, so keep it as long as the access token. The new device
    /// can take over the identity, see `recoverIdentity`.
    path: []const u8,
    /// Encrypts the directory. Not empty. Never log it or keep it beside the directory.
    passphrase: []const u8,
    /// Whether handlers may write what encrypted rooms contain into the database, which is **not encrypted**. There
    /// is no default, because only you know who can read its disk.
    decrypted_data: enum {
        /// In or for an encrypted room, `Data.put`, `Context.schedule` and `Context.startPoll` return
        /// `UnencryptedStorage`. So does `schedule` if the server does not confirm that the room is not encrypted, as for
        /// one that the bot has not joined. Values that an earlier run stored stay in the database.
        refuse,
        /// They save the values, polls and votes as readable JSON, as for any other room.
        store_unencrypted,
    },
    /// Whose encrypted events reach handlers, commands, votes and choices.
    senders: SenderPolicy = .any_device,
};

pub const SenderPolicy = Encryption.SenderPolicy;
pub const IdentitySetup = identity.Setup;
pub const RecoveredIdentity = identity.Recovered;

pub const InvitePolicy = union(enum) {
    nobody,
    /// Full user IDs, compared exactly.
    users: []const []const u8,
    /// The users of one homeserver, given by its server name as in `@user:server`. Case and port count,
    /// and subdomains are other servers.
    server: []const u8,

    pub fn allows(self: InvitePolicy, sender: []const u8) bool {
        const user = matrix.UserId.parseHistorical(sender) catch return false;
        return switch (self) {
            .nobody => false,
            .users => |users| for (users) |allowed| {
                if (std.mem.eql(u8, allowed, user.bytes)) break true;
            } else false,
            .server => |server| std.mem.eql(u8, server, user.server.bytes),
        };
    }

    fn validate(self: InvitePolicy) error{InvalidInvitePolicy}!void {
        switch (self) {
            .nobody => {},
            .users => |users| for (users) |user| {
                _ = matrix.UserId.parseHistorical(user) catch return error.InvalidInvitePolicy;
            },
            .server => |server| _ = matrix.ServerName.parse(server) catch return error.InvalidInvitePolicy,
        }
    }
};

/// Called one at a time, in the order of the server. The next event, the next sync and cancellation
/// wait until a handler returns. A returned error is logged by name and does not stop the bot.
pub const Handlers = struct {
    /// Not called for a message that runs a command, or that gets a usage error in reply.
    message: ?*const fn (*Context, Message) anyerror!void = null,
    /// Not called for a choice that goes to `choice`.
    reaction: ?*const fn (*Context, Reaction) anyerror!void = null,
    /// `Context.sender` chose from a menu of `Context.offerChoices`, which is closed now.
    choice: ?*const fn (*Context, Choice) anyerror!void = null,
    /// `Context.sender` removed the reaction. Only for reactions that this run received: the latest
    /// `max_known_reactions`, with keys of at most `max_reaction_key_len` bytes.
    reaction_removed: ?*const fn (*Context, Reaction) anyerror!void = null,
    /// Also called for changes of a name or avatar. `unsigned.prev_content` of `Context.event` holds
    /// the previous membership.
    member: ?*const fn (*Context, Member) anyerror!void = null,
    /// The bot was invited, possibly before it started. Called for every sender, after the bot tried to
    /// join if `Options.invites` allows it. Join only what `InvitePolicy.allows` refuses, or the bot
    /// joins twice.
    invite: ?*const fn (*Context, Member) anyerror!void = null,
    /// A poll of `Context.startPoll` reached its deadline. `Context.event` is the start of the poll, and the
    /// bot is the sender, so `Context.reply` answers the poll.
    poll_ended: ?*const fn (*Context, PollResult) anyerror!void = null,
    /// The time of a `Context.schedule` has come. `Context.room_id` is its room, and the bot is the sender.
    /// There is no event: `Context.event_id` is null, `Context.event` has no content, and `reply` and `react` return
    /// `MissingEventId`, so use `send`. Without this handler all schedules wait.
    scheduled: ?*const fn (*Context, Scheduled) anyerror!void = null,
    /// Every timeline event, after its specific handler. Without `runWithEncryption` this includes
    /// `m.room.encrypted` events. With it, the event is the decrypted one, and one that the bot cannot read or
    /// trust reaches no handler.
    event: ?*const fn (*Context, matrix.Event) anyerror!void = null,
};

pub const max_known_reactions = 4096;
/// How many encrypted events can wait for their keys. Another one replaces the oldest.
pub const max_waiting_events = 1024;
/// The same for one room, because anyone in it can send events that no key ever fits.
pub const max_waiting_events_per_room = 128;
pub const max_reaction_key_len = 256;
/// How many polls can be open at once.
pub const max_open_polls = 256;
/// How many choice menus can be open at once.
pub const max_open_menus = 1024;
pub const max_choices = 20;
/// Votes of further users in one poll are ignored, with a warning in the log.
pub const max_poll_voters = OpenPoll.max_voters;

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

/// Valid until the handler returns.
pub const Choice = struct {
    /// The event with the menu.
    target: []const u8,
    key: []const u8,
    /// The place of `key` in `Choices.keys`.
    index: usize,
};

/// Slices are borrowed for the duration of the call.
pub const Choices = struct {
    /// Usually emojis, all different, at most `max_choices` of up to `max_reaction_key_len` bytes.
    keys: []const []const u8,
    /// The only user who can choose. Null lets everyone in the room choose, and the first one decides.
    user: ?[]const u8 = null,
    /// Positive. The menu then closes without a call.
    duration_ms: u64,
};

/// Valid until the handler returns.
pub const PollResult = struct {
    question: []const u8,
    /// All answers with their votes, in the order given to `Context.startPoll`.
    answers: []const matrix.polls.Answer,
    /// The answers with the most votes: several in a tie, none without votes.
    winners: []const matrix.polls.Answer,
    /// Users whose vote counts.
    voters: usize,
    /// False if the bot could not send the end of the poll. Clients then show it as open.
    is_closed: bool,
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
    /// `Options.invites` holds something other than valid user IDs or a valid server name.
    InvalidInvitePolicy,
    /// `Options.prefix` is empty or not UTF-8.
    InvalidPrefix,
    /// The homeserver rejected the access token.
    Unauthorized,
    /// The homeserver refused a request for good. The log includes the HTTP status when available.
    RequestFailed,
    Canceled,
    ConcurrencyUnavailable,
    /// The database cannot be opened or written, or belongs to another account or device. The log has
    /// the reason. Not from `run`.
    StorageFailed,
    /// The crypto store cannot be opened, read or written, or belongs to another account or device, or the access
    /// token has no device. The log has the reason. Only from `runWithEncryption`.
    EncryptionFailed,
    OutOfMemory,
};

pub const IdentityError = RunError || identity.Error;

/// The action may have taken effect after `RequestFailed`, `Canceled` and `OutOfMemory`.
pub const ActionError = error{
    NotJoined,
    /// Nothing was sent or uploaded, because the bot cannot encrypt. With `runWithEncryption`: the room uses an
    /// unknown algorithm, the server denies its encryption, or the media does not come from an `upload` to a room
    /// with the same encryption.
    EncryptedRoom,
    /// An argument is invalid. Nothing was sent.
    InvalidRequest,
    /// An invite has no event ID to derive a transaction ID from, so a repeated action could take effect twice.
    /// A schedule has no event to answer.
    MissingEventId,
    /// See `Context.lastFailure`.
    RequestFailed,
    Canceled,
    ConcurrencyUnavailable,
    OutOfMemory,
};

pub const CreateError = ActionError || error{
    /// The server did not say whether it created the room. See `Context.findRoom` and `Context.lastFailure`.
    CreationUnknown,
};

pub const FindError = ActionError || error{
    /// The alias names a room that the bot did not create or is not in any more.
    NotOwnRoom,
};

pub const LevelError = ActionError || error{
    /// From room version 12 on, the level of creators is infinite and cannot be set.
    RoomCreator,
    /// The room does not say who created it, or its version is unknown. Nothing was sent.
    UnknownCreators,
};

pub const MoveError = ActionError || error{
    /// The room is in neither Space. Nothing changed.
    NotInSpace,
    /// The room to move to is not a Space. Nothing changed.
    NotASpace,
    /// The room is in the new Space, and perhaps still in the old one. See `Context.lastFailure`.
    PartialMove,
};

pub const OpenError = ActionError || error{
    /// The bot has too many open polls or choice menus. Nothing was sent.
    TooManyOpen,
    /// See `EncryptionOptions.decrypted_data`. Nothing was sent.
    UnencryptedStorage,
    /// The database could not save the poll, which was sent. The bot stops after this event, and the next start
    /// handles it again.
    StorageFailed,
};

pub const ScheduleError = DataError || error{
    /// `max_schedules` are waiting. Nothing changed.
    TooManyOpen,
};

/// Everything reached through it, except `client` and `user_data`, is valid until the handler returns.
pub const Context = struct {
    /// Freed when the handler returns.
    allocator: std.mem.Allocator,
    io: std.Io,
    /// For its store and for requests such as `matrix.rooms.join`, which make a single attempt. Never call
    /// `next`, and send messages with the functions of `Context` only.
    client: *matrix.SyncClient,
    room_id: []const u8,
    sender: []const u8,
    /// Null for an invite or a schedule.
    event_id: ?[]const u8,
    event: matrix.Event,
    /// Whether the event arrived encrypted, by a device of `sender` that `EncryptionOptions.senders` accepts. With
    /// `any_device`, that the device belongs to the account is the word of the homeserver. A plaintext event in an encrypted room proves no
    /// sender: it runs no command and counts as no vote or choice, but still reaches the other handlers.
    was_encrypted: bool = false,
    user_data: ?*anyopaque,
    // Internal from here on.
    bot: *Bot,
    prefix: []const u8,
    relation: matrix.relations.Relation,
    /// In place of the event ID in transaction IDs. No event ID starts like it.
    occurrence: ?[]const u8 = null,
    actions: u64 = 0,
    failure: ?RequestFailure = null,
    sent_event_id: ?[]const u8 = null,

    /// `Options.user_data`, which must be a `*T`.
    pub fn userData(self: *const Context, comptime T: type) *T {
        return @ptrCast(@alignCast(self.user_data.?));
    }

    /// Values of the bot that outlive the handler, as JSON: until `run` returns, or with `runWithStore` across
    /// restarts, in a database that is **not encrypted**. Never keep tokens, passwords or keys there.
    ///
    /// Every room, user and handler shares a namespace, so put the room or user ID into the key, or into the
    /// namespace, for a value of its own. Any bytes are safe as either one.
    ///
    ///     const notes = ctx.data("notes");
    ///     try notes.put(ctx.room_id, Note{ .text = "tea" });
    ///     const note: ?Note = try notes.get(Note, ctx.room_id);
    pub fn data(self: *const Context, namespace: []const u8) Data {
        return .{ .values = &self.bot.values, .arena = self.allocator, .namespace = namespace, .is_read_only = self.isSecret(self.room_id) };
    }

    /// Whether what this handler knows or `room_id` contains must stay out of the database.
    fn isSecret(self: *const Context, room_id: []const u8) bool {
        return self.bot.refuses_decrypted and (self.bot.isEncrypted(self.room_id) or self.bot.isEncrypted(room_id));
    }

    /// Asks the server, because a new room or one that has just enabled encryption is not in the store yet. False if
    /// that stays uncertain, as for a room that the bot has not joined.
    fn isKnownPlain(self: *const Context, room_id: []const u8) error{OutOfMemory}!bool {
        var probe = self.*; // Keeps `lastFailure` of the handler.
        _ = probe.mustEncrypt(room_id, matrix.HttpClient.default_timeout.toDeadline(self.io)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => {
                self.io.recancel();
                return false;
            },
            else => return false,
        };
        return !self.bot.isEncrypted(room_id);
    }

    /// Calls `Handlers.scheduled` with `value` at a time, once or repeatedly, also for a room that the bot
    /// joins later. Replaces the schedule with the same room and `id`, which is UTF-8 of up to
    /// `max_schedule_id_len` bytes, so a handler that runs again does not add a second one.
    ///
    /// `run` forgets schedules when it returns. `runWithStore` has this one in its database, which is **not
    /// encrypted**, when this returns, whatever happens to the handler afterwards. Never put tokens, passwords
    /// or keys into `value`, whose JSON can have up to `max_schedule_data_len` bytes.
    ///
    /// Due schedules run after a successful sync and the events that it brought, so an event can still cancel one,
    /// and a lost connection delays them.
    pub fn schedule(self: *const Context, room_id: []const u8, id: []const u8, value: anytype, timing: Timing) ScheduleError!void {
        try checkSchedule(room_id, id);
        if (!timing.isValid()) return error.InvalidRequest;
        if (self.isSecret(room_id) or (self.bot.refuses_decrypted and !try self.isKnownPlain(room_id))) return error.UnencryptedStorage;
        const values = &self.bot.values;
        return self.bot.schedules.add(values, self.allocator, timing.at_ms, .{
            .room_id = room_id,
            .id = id,
            .data = try values.encode(self.allocator, value, max_schedule_data_len),
            .every_ms = timing.every_ms,
            .catch_up = timing.catch_up,
            .nonce = randomU64(self.io),
        }) catch |err| switch (err) {
            error.OutOfMemory => values.fail(err),
            else => |e| e,
        };
    }

    /// Returns whether there was one. A repeated schedule can cancel itself in `Handlers.scheduled`. The one
    /// whose handler runs still exists, even if it does not repeat.
    pub fn cancelSchedule(self: *const Context, room_id: []const u8, id: []const u8) DataError!bool {
        try checkSchedule(room_id, id);
        const values = &self.bot.values;
        const key = Schedules.keyAlloc(self.allocator, room_id, id) catch |err| return values.fail(err);
        try self.bot.schedules.remove(values, self.bot.schedules.find(key) orelse return false);
        return true;
    }

    fn checkSchedule(room_id: []const u8, id: []const u8) error{InvalidRequest}!void {
        _ = matrix.RoomId.parse(room_id) catch return error.InvalidRequest;
        if (!Schedules.isValidId(id)) return error.InvalidRequest;
    }

    /// Details of the last action if a request of it failed. Valid until the next action.
    pub fn lastFailure(self: *const Context) ?RequestFailure {
        return self.failure;
    }

    /// The event that the last action sent, to `edit` or `redact` it later. Null if the action failed or
    /// returned no event, as `upload`, `createRoom` and `invite` do. Copy it to keep it after the handler.
    pub fn lastEventId(self: *const Context) ?[]const u8 {
        return self.sent_event_id;
    }

    /// Answers with a plain text notice that mentions the sender, in the thread of the event. After a
    /// reaction or an edit it replies to the original message.
    ///
    /// Like every action that sends to the timeline, and `redact`, repeats transient failures for up to 30 seconds in total, always
    /// with the same transaction ID.
    pub fn reply(self: *Context, body: []const u8) ActionError!void {
        self.begin();
        const target = try self.answered();
        const users = [_][]const u8{self.sender};
        const own = std.mem.eql(u8, self.sender, self.client.session.user_id);
        const message: matrix.relations.Message = .{
            .msgtype = .notice,
            .body = body,
            .mentions = .{ .user_ids = if (own) &.{} else &users },
        };
        const content = if (self.relation == .thread)
            matrix.relations.threadContentAlloc(self.allocator, .{ .root = self.relation.thread.root, .target = .{ .reply_to = target } }, message)
        else
            matrix.relations.replyContentAlloc(self.allocator, target, message);
        return self.deliver(self.room_id, "m.room.message", content catch |err| return invalid(err));
    }

    /// Reacts to the event, or to the original message after a reaction or an edit. `key` is usually an
    /// emoji. The server refuses a second reaction with the same key, except in an encrypted room, where it cannot see it.
    pub fn react(self: *Context, key: []const u8) ActionError!void {
        self.begin();
        const content = matrix.relations.reactionContentAlloc(self.allocator, try self.answered(), key);
        return self.deliver(self.room_id, "m.reaction", content catch |err| return invalid(err));
    }

    /// Sends a message to any joined room, outside of threads. It is an `m.text` by default, which suits
    /// announcements. See `matrix.FormattedText.message` for formatted text.
    pub fn send(self: *Context, room_id: []const u8, message: matrix.relations.Message) ActionError!void {
        self.begin();
        const text: matrix.send.TextMessage = .{
            .room_id = room_id,
            .transaction_id = "unused", // `deliver` sets it.
            .msgtype = message.msgtype,
            .body = message.body,
            .formatted_body = message.formatted_body,
            .mentions = message.mentions,
        };
        if (!matrix.send.isValid(text)) return error.InvalidRequest;
        return self.deliver(room_id, "m.room.message", try matrix.send.textContentAlloc(self.allocator, text));
    }

    /// Replaces a text message of the bot. `event_id` is the original one, never an earlier edit. Set the
    /// `msgtype` of the original, which is `.notice` for a `reply`. The edit notifies nobody.
    pub fn edit(self: *Context, room_id: []const u8, event_id: []const u8, message: matrix.relations.Message) ActionError!void {
        self.begin();
        const content = matrix.relations.editContentAlloc(self.allocator, .{ .event_id = event_id, .previous_mentions = message.mentions }, message);
        return self.deliver(room_id, "m.room.message", content catch |err| return invalid(err));
    }

    /// Starts a poll in a joined room and ends it after `duration_ms`, which must be positive. The bot then
    /// sends the result to the room and calls `Handlers.poll_ended`. `lastEventId` identifies the poll.
    ///
    /// `run` forgets the poll when it returns, and it then stays open for the users. `runWithStore` keeps it
    /// with its votes across restarts, and ends one that expired in the meantime after the first sync. A crash
    /// while the handler runs can repeat the end and the handler, with the same transaction IDs.
    ///
    /// Like any new poll, one that a repeated handler starts again returns `TooManyOpen` if `max_open_polls`
    /// are open, even if the first one is among them. That one stays and still ends at its deadline.
    pub fn startPoll(self: *Context, room_id: []const u8, start: matrix.polls.Start, duration_ms: u64) OpenError!void {
        self.begin();
        if (duration_ms == 0) return error.InvalidRequest;
        const content = matrix.polls.startContentAlloc(self.allocator, start) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidPoll => return error.InvalidRequest,
        };
        if (self.isSecret(room_id)) return error.UnencryptedStorage;
        if (self.bot.polls.items.len == max_open_polls) return error.TooManyOpen;
        try self.bot.polls.ensureUnusedCapacity(self.bot.allocator, 1);
        const event: Encryption.Payload.Raw = .{ .event_type = matrix.polls.eventType(.start, start.format), .content = content };
        // The room can be encrypted without a sync that says so, and then `savePoll` must not follow.
        if (self.bot.refuses_decrypted) {
            self.deliverAny(room_id, .{ .plain_only = event }) catch |err| return if (err == error.EncryptedRoom) error.UnencryptedStorage else err;
        } else try self.deliverAny(room_id, .{ .event = event });
        const event_id = self.sent_event_id.?;
        // After a crash the repeated request returns the same event, whose votes and deadline are known.
        if (self.bot.values.database != null) for (self.bot.polls.items) |*known| if (std.mem.eql(u8, known.id(), event_id)) return;
        const due_ms = self.bot.wallMs() +| (std.math.cast(i64, duration_ms) orelse std.math.maxInt(i64));
        const deadline = self.bot.deadlineAfter(duration_ms);
        var poll = OpenPoll.init(self.bot.allocator, room_id, event_id, self.client.session.user_id, start.format, content, duration_ms, deadline, due_ms) catch |err| switch (err) {
            error.OutOfMemory => return self.bot.values.fail(err),
            error.InvalidEvent => unreachable, // `matrix.polls` made the content.
        };
        errdefer poll.deinit();
        try self.bot.savePoll(&poll);
        self.bot.polls.appendAssumeCapacity(poll);
    }

    /// Adds a reaction for each key to an event in a joined room, and passes the first choice of a user to
    /// `Handlers.choice`. Reactions with other keys, from other users or after that are ordinary ones.
    ///
    /// In an encrypted room only encrypted reactions count, because the others prove no sender. Element and other clients
    /// send reactions unencrypted, so their users cannot choose there. Use a command or a poll.
    ///
    /// Sends one request per key. After an error no menu is open, but the reactions sent before stay. Only
    /// this run knows the menu, with a database too.
    pub fn offerChoices(self: *Context, room_id: []const u8, event_id: []const u8, choices: Choices) OpenError!void {
        self.begin();
        if (choices.keys.len == 0 or choices.keys.len > max_choices or choices.duration_ms == 0) return error.InvalidRequest;
        if (choices.user) |user| _ = matrix.UserId.parseHistorical(user) catch return error.InvalidRequest;
        var contents: [max_choices][]const u8 = undefined;
        for (choices.keys, contents[0..choices.keys.len], 0..) |key, *content, index| {
            if (key.len == 0 or key.len > max_reaction_key_len) return error.InvalidRequest;
            for (choices.keys[0..index]) |other| if (std.mem.eql(u8, key, other)) return error.InvalidRequest;
            content.* = matrix.relations.reactionContentAlloc(self.allocator, event_id, key) catch |err| return invalid(err);
        }
        if (self.bot.menus.items.len == max_open_menus) return error.TooManyOpen;
        try self.bot.menus.ensureUnusedCapacity(self.bot.allocator, 1);
        var menu: Bot.Menu = try .init(self.bot.allocator, room_id, event_id, choices);
        errdefer menu.arena.deinit();
        for (contents[0..choices.keys.len]) |content| try self.deliver(room_id, "m.reaction", content);
        menu.deadline = self.bot.deadlineAfter(choices.duration_ms);
        self.bot.menus.appendAssumeCapacity(menu);
    }

    /// Removes the content of an event. Matrix never encrypts redactions, so this works in encrypted rooms too.
    pub fn redact(self: *Context, room_id: []const u8, event_id: []const u8) ActionError!void {
        self.begin();
        const transaction_id = try self.nextTransactionId();
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        var retries: u8 = 0;
        while (true) : (retries += 1) switch (try matrix.rooms.redact(self.client.http, self.allocator, self.client.session, .{
            .room_id = room_id,
            .event_id = event_id,
            .transaction_id = &transaction_id,
        }, .{ .timeout = timeout })) {
            .sent => |sent| return self.finish(sent.event_id),
            .failed => |reason| try self.waitToRepeat(sendFailure(reason), retries, timeout),
        };
    }

    /// Uploads a file for `sendMedia` to `room_id`, encrypted if the room is. The server then sees neither the
    /// `content_type` nor the `filename` of `options`. Blocks the bot for up to `options.timeout`, 5 minutes by
    /// default. Repeats only a rate limited upload, because the server may have stored any other. A handler
    /// that runs again uploads again.
    pub fn upload(self: *Context, room_id: []const u8, bytes: []const u8, options: matrix.media.UploadOptions) ActionError!matrix.media_events.Source {
        self.begin();
        var attempt = options;
        attempt.timeout = options.timeout.toDeadline(self.io);
        var retries: u8 = 0;
        while (true) : (retries += 1) {
            // The room may have enabled encryption while we waited for a rate limit.
            const encrypts = try self.mustEncrypt(room_id, attempt.timeout);
            self.failure = null;
            var reader: std.Io.Reader = .fixed(bytes);
            const reason = if (encrypts) switch (matrix.media.uploadEncrypted(self.client.http, self.allocator, self.client.session, &reader, bytes.len, .{
                .max_upload_size = attempt.max_upload_size,
                .max_body_bytes = attempt.max_body_bytes,
                .timeout = attempt.timeout,
                .progress = attempt.progress,
            }) catch |err| switch (err) {
                error.EntropyUnavailable => return error.RequestFailed,
                else => |e| return e,
            }) {
                .uploaded => |file| {
                    self.failure = null;
                    return .{ .encrypted = file };
                },
                .failed => |reason| reason,
            } else switch (try matrix.media.upload(self.client.http, self.allocator, self.client.session, &reader, bytes.len, attempt)) {
                .uploaded => |content_uri| {
                    self.failure = null;
                    return .{ .plain = matrix.MxcUri.parse(content_uri) catch unreachable }; // `upload` checked it.
                },
                .failed => |reason| reason,
            };
            switch (reason) {
                .invalid_request, .file_too_large => return error.InvalidRequest,
                .matrix_error => |err| if (err.value.status == 429) {
                    try self.waitToRepeat(.{ .matrix_error = err }, retries, attempt.timeout);
                    continue;
                },
                .http_status => |response| if (response.status == 429) {
                    try self.waitToRepeat(.{ .http_status = response }, retries, attempt.timeout);
                    continue;
                },
                else => {},
            }
            self.failure = .init(self.io, reason);
            return error.RequestFailed;
        }
    }

    /// Sends an image, file, audio or video from `upload` to the same joined room, outside of threads.
    pub fn sendMedia(self: *Context, room_id: []const u8, content: matrix.media_events.MediaContent) ActionError!void {
        self.begin();
        if (self.bot.encryption != null and content.source == .encrypted) return self.deliverAny(room_id, .{ .encrypted_media = content });
        // The event would show the keys to the server.
        if (content.source == .encrypted) return error.InvalidRequest;
        if (content.info) |info| if (info.thumbnail_source) |thumbnail| if (thumbnail == .encrypted) return error.InvalidRequest;
        const json = matrix.media_events.toJsonAlloc(self.allocator, content) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidMediaEvent => return error.InvalidRequest,
        };
        return self.deliverAny(room_id, .{ .plain_only = .{ .event_type = "m.room.message", .content = json } });
    }

    /// Creates a room, private by default, and returns its ID. The actions of `Context` work in it at once.
    ///
    /// Repeats only a rate limited request, because each creation makes another room. After
    /// `CreationUnknown` use `findRoom`, which needs a `room_alias_name`. A handler that runs again after
    /// a crash creates again too, and then the server refuses the alias as taken.
    ///
    /// With `invite`, `initial_state` or `power_level_content_override`, every error of the server gives
    /// `CreationUnknown`, a rate limit too. Prefer the `invite` action.
    pub fn createRoom(self: *Context, request: matrix.rooms.CreateRequest) CreateError![]const u8 {
        self.begin();
        // So that nothing can fail after the creation.
        try self.bot.created.ensureUnusedCapacity(self.bot.allocator, 1);
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        var retries: u8 = 0;
        while (true) : (retries += 1) switch (try matrix.rooms.create(self.client.http, self.allocator, self.client.session, request, .{ .timeout = timeout })) {
            .room_id => |room_id| {
                self.failure = null;
                self.bot.created.appendAssumeCapacity(.init(room_id));
                return room_id;
            },
            .failed => |reason| {
                if (mayHaveCreated(request, reason)) {
                    self.failure = .init(self.io, reason);
                    return error.CreationUnknown;
                }
                try self.waitForRateLimit(reason, retries, timeout);
            },
        };
    }

    /// Like `createRoom`, for a Space. Leave `creation_content` null.
    pub fn createSpace(self: *Context, request: matrix.rooms.CreateRequest) CreateError![]const u8 {
        self.begin();
        if (request.creation_content != null) return error.InvalidRequest;
        var space = request;
        space.creation_content = matrix.rooms.space_creation_content;
        return self.createRoom(space);
    }

    /// Finds the room that an alias of the own server names now, for example after `CreationUnknown`.
    /// `alias_name` is as in `CreateRequest.room_alias_name`. The actions of `Context` then work in it at once.
    ///
    /// Null if no room has the alias. If the creation timed out, the server may still be working on it, and
    /// both null and `NotOwnRoom` can be too early.
    /// Checks that the bot created the room and is in it, but not that it created it with this alias:
    /// someone can have pointed the alias at another room of the bot. Never give a user access or power
    /// because of the alias alone.
    pub fn findRoom(self: *Context, alias_name: []const u8) FindError!?[]const u8 {
        self.begin();
        try self.bot.created.ensureUnusedCapacity(self.bot.allocator, 1);
        const own = self.client.session.user_id;
        const server = (matrix.UserId.parseHistorical(own) catch unreachable).server.bytes; // `Session` checked it.
        const alias = try std.fmt.allocPrint(self.allocator, "#{s}:{s}", .{ alias_name, server });
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        var retries: u8 = 0;
        const room_id = while (true) : (retries += 1) switch (try matrix.directory.resolveAlias(self.client.http, self.allocator, self.client.session, alias, .{ .timeout = timeout })) {
            .resolved => |resolved| break resolved.room_id,
            .failed => |reason| {
                if (isNotFound(reason)) {
                    self.failure = null;
                    return null;
                }
                try self.waitToRepeat(sendFailure(reason), retries, timeout);
            },
        };

        if (!try self.isJoined(room_id, timeout)) return error.NotOwnRoom;
        if (!try self.isOwnCreation(room_id, timeout)) return error.NotOwnRoom;

        if (self.client.store.room(room_id) == null and !self.bot.isCreated(room_id)) self.bot.created.appendAssumeCapacity(.init(room_id));
        return room_id;
    }

    /// Like every action on a room or its members, repeats only after a rate limit, because the server may
    /// have acted on any other failed request, and repeating it could undo what someone did since. The
    /// server checks the permissions of the bot.
    pub fn invite(self: *Context, room_id: []const u8, user_id: []const u8) ActionError!void {
        return self.changeMember(matrix.rooms.invite, matrix.rooms.InviteRequest{ .room_id = room_id, .user_id = user_id });
    }

    /// Removes a user, who can come back if the room lets them. Also withdraws an invite.
    pub fn kick(self: *Context, room_id: []const u8, user_id: []const u8, reason: ?[]const u8) ActionError!void {
        return self.changeMember(matrix.rooms.kick, matrix.rooms.ModerationRequest{ .room_id = room_id, .user_id = user_id, .reason = reason });
    }

    /// Removes a user, who cannot come back until someone lifts the ban.
    pub fn ban(self: *Context, room_id: []const u8, user_id: []const u8, reason: ?[]const u8) ActionError!void {
        return self.changeMember(matrix.rooms.ban, matrix.rooms.ModerationRequest{ .room_id = room_id, .user_id = user_id, .reason = reason });
    }

    fn changeMember(self: *Context, comptime function: anytype, request: anytype) ActionError!void {
        self.begin();
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        var retries: u8 = 0;
        while (true) : (retries += 1) switch (try function(self.client.http, self.allocator, self.client.session, request, .{ .timeout = timeout })) {
            .done => {
                self.failure = null;
                return;
            },
            .failed => |reason| try self.waitForRateLimit(reason, retries, timeout),
        };
    }

    /// Matrix never encrypts the state of a room, so the server can read the name, topic and avatar.
    pub fn setName(self: *Context, room_id: []const u8, name: []const u8) ActionError!void {
        return self.setText(room_id, "m.room.name", .{ .name = name }, name);
    }

    pub fn setTopic(self: *Context, room_id: []const u8, topic: []const u8) ActionError!void {
        return self.setText(room_id, "m.room.topic", .{ .topic = topic }, topic);
    }

    /// Takes an image from `upload`. An avatar cannot be encrypted.
    pub fn setAvatar(self: *Context, room_id: []const u8, image: matrix.media_events.Source) ActionError!void {
        self.begin();
        if (image == .encrypted) return error.InvalidRequest;
        return self.setText(room_id, "m.room.avatar", .{ .url = image.plain.bytes }, image.plain.bytes);
    }

    fn setText(self: *Context, room_id: []const u8, event_type: []const u8, content: anytype, text: []const u8) ActionError!void {
        self.begin();
        // JSON would encode it as an array of numbers.
        if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidRequest;
        const json = try std.json.Stringify.valueAlloc(self.allocator, content, .{});
        return self.putState(room_id, event_type, "", json, matrix.HttpClient.default_timeout.toDeadline(self.io));
    }

    /// Changes the power level of one user and keeps everything else in `m.room.power_levels`. A change
    /// that someone else makes in the same moment can be lost.
    pub fn setUserLevel(self: *Context, room_id: []const u8, user_id: []const u8, level: i64) LevelError!void {
        self.begin();
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        // For a new room, whose version and creators no sync has brought yet.
        var new_room: matrix.SyncStore = .init(self.allocator);
        const store = if (self.client.store.room(room_id)) |room| store: {
            if (room.membership != .join) return error.NotJoined;
            break :store &self.client.store;
        } else store: {
            if (!self.bot.isCreated(room_id)) return error.NotJoined;
            const content = try self.readState(room_id, "m.room.create", "", timeout) orelse return error.UnknownCreators;
            const event = try std.fmt.allocPrint(self.allocator, "{{\"type\":\"m.room.create\",\"state_key\":\"\",\"sender\":{f},\"content\":{s}}}", .{
                std.json.fmt(self.client.session.user_id, .{}),
                content,
            });
            try new_room.restoreRoom(room_id, .{ .membership = .join });
            new_room.restoreState(room_id, .{ .key = .{ .event_type = "m.room.create" }, .event = .{ .bytes = event } }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.UnknownRoom => unreachable,
            };
            break :store &new_room;
        };
        var retries: u8 = 0;
        while (true) : (retries += 1) switch (try matrix.rooms.setUserLevel(self.client.http, self.allocator, self.client.session, store, .{
            .room_id = room_id,
            .user_id = user_id,
            .level = level,
        }, .{ .timeout = timeout })) {
            .sent => |sent| return self.finish(sent.event_id),
            .creator => return error.RoomCreator,
            .unknown_creators => return error.UnknownCreators,
            .read_failed, .failed => |reason| try self.waitForRateLimit(reason, retries, timeout),
        };
    }

    /// Moves a room or Space from one Space to another. The bot must be in both and needs the power level for
    /// `m.space.child` there. Copies the link with its order, adds it to the new Space and only then
    /// removes it from the old one, so the room is never in neither.
    ///
    /// Call it again after `PartialMove` or `RequestFailed`: it does only what is missing. Changes nothing
    /// in the room itself, so its `m.space.parent` and a join rule that names the old Space stay.
    pub fn moveRoom(self: *Context, room_id: []const u8, spaces: struct { from: []const u8, to: []const u8 }) MoveError!void {
        self.begin();
        _ = matrix.RoomId.parse(room_id) catch return error.InvalidRequest;
        if (std.mem.eql(u8, spaces.from, spaces.to) or std.mem.eql(u8, room_id, spaces.to)) return error.InvalidRequest;
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        // Before trusting any link: the state of a room that the bot left is old, and any room can hold links.
        for ([_][]const u8{ spaces.from, spaces.to }) |space_id| if (!try self.isJoined(space_id, timeout)) return error.NotJoined;
        const create = try self.readState(spaces.to, "m.room.create", "", timeout) orelse return error.NotASpace;
        const room_type = string(field(try self.parse(create), "type")) orelse return error.NotASpace;
        if (!std.mem.eql(u8, room_type, "m.space")) return error.NotASpace;
        const old = try self.readLink(spaces.from, room_id, timeout);
        const is_added = try self.readLink(spaces.to, room_id, timeout) != null;
        const link = old orelse return if (is_added) {} else error.NotInSpace;
        if (!is_added) try self.putState(spaces.to, "m.space.child", room_id, link, timeout);
        self.putState(spaces.from, "m.space.child", room_id, "{}", timeout) catch {
            self.sent_event_id = null;
            return error.PartialMove;
        };
    }

    /// The content of the `m.space.child` event, or null if the room is not in the Space.
    fn readLink(self: *Context, space_id: []const u8, room_id: []const u8, timeout: std.Io.Timeout) ActionError!?[]const u8 {
        const content = try self.readState(space_id, "m.space.child", room_id, timeout) orelse return null;
        const event = try stateEvent(self.allocator, "m.space.child", room_id, content) orelse return null;
        const child = matrix.community_events.SpaceChild.parse(event) catch return null;
        return if (child == null) null else content;
    }

    fn putState(self: *Context, room_id: []const u8, event_type: []const u8, state_key: []const u8, content: []const u8, timeout: std.Io.Timeout) ActionError!void {
        var retries: u8 = 0;
        while (true) : (retries += 1) switch (try matrix.rooms.putState(self.client.http, self.allocator, self.client.session, .{
            .room_id = room_id,
            .event_type = event_type,
            .state_key = state_key,
            .content = content,
        }, .{ .timeout = timeout })) {
            .sent => |sent| return self.finish(sent.event_id),
            .failed => |reason| try self.waitForRateLimit(reason, retries, timeout),
        };
    }

    /// Asks the server whether the bot is in the room. After the bot left, the server still answers with
    /// the state from that time.
    fn isJoined(self: *Context, room_id: []const u8, timeout: std.Io.Timeout) ActionError!bool {
        self.failure = null;
        const content = self.readState(room_id, "m.room.member", self.client.session.user_id, timeout) catch |err| {
            if (self.failure) |failure| if (failure.status == 403) return false;
            return err;
        } orelse return false;
        return std.mem.eql(u8, string(field(try self.parse(content), "membership")) orelse return false, "join");
    }

    /// Whether the first event of the room comes from the bot. `getState` returns no sender.
    fn isOwnCreation(self: *Context, room_id: []const u8, timeout: std.Io.Timeout) ActionError!bool {
        var retries: u8 = 0;
        while (true) : (retries += 1) switch (try matrix.messages.getFirst(self.client.http, self.allocator, self.client.session, .{
            .room_id = room_id,
            .dir = .forward,
            .limit = 1,
        }, .{ .timeout = timeout })) {
            .received => |response| {
                self.failure = null;
                const events = response.page().chunk;
                if (events.len == 0) return false;
                const event = try decodeEvent(self.allocator, events[0]) orelse return false;
                const create = matrix.community_events.Create.parse(event) catch return false;
                return self.bot.isOwn((create.sender orelse return false).bytes);
            },
            .failed => |reason| try self.waitToRepeat(sendFailure(reason), retries, timeout),
        };
    }

    /// The content of the current state event on the server. Null if the room has none.
    fn readState(self: *Context, room_id: []const u8, event_type: []const u8, state_key: []const u8, timeout: std.Io.Timeout) ActionError!?[]const u8 {
        var retries: u8 = 0;
        while (true) : (retries += 1) switch (try matrix.rooms.getState(self.client.http, self.allocator, self.client.session, .{
            .room_id = room_id,
            .event_type = event_type,
            .state_key = state_key,
        }, .{ .timeout = timeout })) {
            .content => |content| {
                self.failure = null;
                return content;
            },
            .failed => |reason| {
                if (isNotFound(reason)) {
                    self.failure = null;
                    return null;
                }
                try self.waitToRepeat(sendFailure(reason), retries, timeout);
            },
        };
    }

    /// Null for malformed JSON.
    fn parse(self: *Context, bytes: []const u8) error{OutOfMemory}!?std.json.Value {
        const parsed = matrix.parseJson(self.allocator, bytes) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        return parsed.value;
    }

    fn isNotFound(reason: matrix.rooms.Failure) bool {
        return reason == .matrix_error and reason.matrix_error.value.status == 404 and
            std.mem.eql(u8, reason.matrix_error.value.errcode, "M_NOT_FOUND");
    }

    /// Synapse makes the room and its alias before it applies the initial state, the power levels and the
    /// invites, and then answers with the error of those.
    fn mayHaveCreated(request: matrix.rooms.CreateRequest, reason: matrix.rooms.Failure) bool {
        const status = switch (reason) {
            .invalid_request, .invalid_base_url, .insecure_base_url, .invalid_access_token => return false,
            .matrix_error => |err| err.value.status,
            .http_status => |response| response.status,
            .response_too_large, .invalid_response, .transport => return true,
        };
        return switch (status) {
            408 => true,
            // Also 429, so that a repeated request cannot make a second room.
            300...407, 409...499 => request.invite.len != 0 or request.initial_state.len != 0 or request.power_level_content_override != null,
            else => true,
        };
    }

    fn begin(self: *Context) void {
        self.failure = null;
        self.sent_event_id = null;
    }

    fn finish(self: *Context, event_id: []const u8) void {
        self.failure = null;
        self.sent_event_id = event_id;
    }

    /// The event that an answer refers to.
    fn answered(self: *const Context) error{ NotJoined, MissingEventId }![]const u8 {
        const event_id = self.event_id orelse return if (self.occurrence != null) error.MissingEventId else error.NotJoined;
        return switch (self.relation) {
            .edit => |original| original.target,
            .reaction => |reaction| reaction.target,
            else => event_id,
        };
    }

    fn invalid(err: matrix.relations.BuildError) ActionError {
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidRelation => error.InvalidRequest,
        };
    }

    /// The same event and action always give the same ID, so that a repeated request cannot act twice.
    fn nextTransactionId(self: *Context) error{MissingEventId}![64]u8 {
        var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
        hash.update(self.occurrence orelse self.event_id orelse return error.MissingEventId);
        hash.update(std.mem.asBytes(&std.mem.nativeToLittle(u64, self.actions)));
        self.actions += 1;
        return std.fmt.bytesToHex(hash.finalResult(), .lower);
    }

    fn deliver(self: *Context, room_id: []const u8, event_type: []const u8, content: []const u8) ActionError!void {
        return self.deliverAny(room_id, .{ .event = .{ .event_type = event_type, .content = content } });
    }

    /// The only way out for timeline events except redactions, so that none can miss the encryption.
    fn deliverAny(self: *Context, room_id: []const u8, payload: Encryption.Payload) ActionError!void {
        const transaction_id = try self.nextTransactionId();
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        var retries: u8 = 0;
        // The arena frees the outcomes.
        while (true) : (retries += 1) switch (try self.sendOnce(room_id, &transaction_id, payload, timeout)) {
            .sent => |sent| return self.finish(sent.event_id),
            .failed => |reason| try self.waitToRepeat(reason, retries, timeout),
        };
    }

    /// `sendEvent` refuses rooms that are encrypted, that do not say so, or that the bot has not joined. Only for the
    /// first of these does the event go out encrypted, and then nothing leads back to plaintext.
    fn sendOnce(self: *Context, room_id: []const u8, transaction_id: []const u8, payload: Encryption.Payload, timeout: std.Io.Timeout) ActionError!matrix.send.Outcome {
        const encryption = self.bot.encryption;
        plain: {
            if (encryption != null and self.bot.isEncrypted(room_id)) break :plain;
            const event = switch (payload) {
                .event, .plain_only => |event| event,
                .encrypted_media => break :plain,
            };
            const outcome = try self.client.sendEvent(self.allocator, .{
                .room_id = room_id,
                .transaction_id = transaction_id,
                .event_type = event.event_type,
                .content_json = event.content,
            }, .{ .timeout = timeout, .created_room = self.bot.isCreated(room_id) });
            if (encryption == null or outcome != .failed or outcome.failed != .encrypted_room) return outcome;
            try self.bot.rememberEncrypted(room_id);
        }
        if (!self.isKnownJoined(room_id)) return .{ .failed = .not_joined };
        // It also sends the pending key requests, even if it fails afterwards.
        self.bot.crypto_changed = true;
        return encryption.?.send(self.client, self.io, self.allocator, room_id, transaction_id, payload, timeout) catch |err| switch (err) {
            error.EncryptionFailed => {
                self.bot.encryption_failed = true;
                return error.RequestFailed;
            },
            error.CannotEncrypt => return error.RequestFailed,
            else => |e| return e,
        };
    }

    fn isKnownJoined(self: *const Context, room_id: []const u8) bool {
        const room = self.client.store.room(room_id) orelse return self.bot.isCreated(room_id);
        return room.membership == .join;
    }

    /// Whether to encrypt an upload to the room. Fails if that is uncertain, or if the bot cannot encrypt.
    fn mustEncrypt(self: *Context, room_id: []const u8, timeout: std.Io.Timeout) ActionError!bool {
        if (self.bot.encryption == null) {
            try self.checkUnencrypted(room_id, timeout);
            return false;
        }
        if (!self.isKnownJoined(room_id)) return error.NotJoined;
        if (self.bot.isEncrypted(room_id)) return true;
        self.checkUnencrypted(room_id, timeout) catch |err| {
            if (err != error.EncryptedRoom) return err;
            try self.bot.rememberEncrypted(room_id);
            return true;
        };
        return false;
    }

    /// Makes the check of `sendEvent` before an upload.
    fn checkUnencrypted(self: *Context, room_id: []const u8, timeout: std.Io.Timeout) ActionError!void {
        if (self.client.store.room(room_id)) |room| {
            if (room.stateEvent("m.room.encryption", "") != null) return error.EncryptedRoom;
            if (room.membership != .join) return error.NotJoined;
        } else if (!self.bot.isCreated(room_id)) return error.NotJoined;
        var retries: u8 = 0;
        while (true) : (retries += 1) {
            self.failure = null;
            switch (try matrix.rooms.getState(self.client.http, self.allocator, self.client.session, .{
                .room_id = room_id,
                .event_type = "m.room.encryption",
            }, .{ .timeout = timeout })) {
                .content => return error.EncryptedRoom,
                .failed => |reason| {
                    if (reason == .matrix_error and reason.matrix_error.value.status == 404 and
                        std.mem.eql(u8, reason.matrix_error.value.errcode, "M_NOT_FOUND")) return;
                    // A 200 without valid content still means that the event exists.
                    if (reason == .invalid_response) return error.EncryptedRoom;
                    try self.waitToRepeat(sendFailure(reason), retries, timeout);
                },
            }
        }
    }

    /// Returns when a request that is safe to repeat can be repeated, or else the error of the action.
    fn waitToRepeat(self: *Context, reason: matrix.send.Failure, retries: u8, timeout: std.Io.Timeout) ActionError!void {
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

    /// Like `waitToRepeat`, for a request that must not take effect twice. The server may have acted on any
    /// other failed one.
    fn waitForRateLimit(self: *Context, reason: matrix.rooms.Failure, retries: u8, timeout: std.Io.Timeout) ActionError!void {
        const failure: RequestFailure = .init(self.io, reason);
        if (failure.status == 429 or reason == .invalid_request) return self.waitToRepeat(sendFailure(reason), retries, timeout);
        self.failure = failure;
        return error.RequestFailed;
    }

    fn sendFailure(reason: anytype) matrix.send.Failure {
        return switch (reason) {
            inline else => |payload, tag| @unionInit(matrix.send.Failure, @tagName(tag), payload),
        };
    }
};

/// Checks the token, then syncs and calls the handlers until it fails or its task is canceled.
/// Cancellation interrupts polling and waiting, but lets an active handler finish.
///
/// Waits out network failures, rate limits and server errors, at startup too. Skips the messages from
/// before the start and from before the bot joined a room. Keeps all state in memory, so events that
/// arrive while the bot is not running are lost, and so are those that the server leaves out of a
/// limited timeline. `runWithStore` recovers both.
///
/// `commands` maps each name to a function `run`, with an optional `help` text and requirements:
///
///     .{ .roll = .{ .run = roll, .help = "Roll a die", .min_level = 50 } }
///     fn roll(ctx: *Context, args: struct { sides: u8 = 6 }) !void
///
/// The fields of `args` are the arguments in order: `[]const u8`, an integer, `bool`, an enum,
/// `matrix.UserId`, `matrix.RoomId` or, at the end, `Rest`. An optional type or a default value makes one
/// optional. They are valid until the function returns. Double quotes around an argument keep its spaces.
/// Wrong arguments get the usage in reply.
///
/// The sender must meet every requirement: `min_level`, a power level in the room, or in the room ID
/// `level_room`; `member_of`, a room ID; `users`, a list of user IDs; and `allow`, a
/// `fn (*const Context) !bool` without side effects. The bot asks the server and denies what it cannot
/// confirm. `help` lists the commands that the sender can use, unless `commands` has its own.
///
/// Unknown commands go to `Handlers.message`, and so do plaintext commands in a room
/// known to be encrypted. Pass `.{}` for a bot without commands.
///
/// `allocator` must be thread-safe.
pub fn run(allocator: std.mem.Allocator, io: std.Io, options: Options, comptime commands: anytype) RunError!void {
    return runAny(allocator, io, options, commands, void, "", void, null);
}

/// Like `run`, but keeps its state in the SQLite database at `path` and resumes from it. Pass
/// `matrix_sqlite.Store` as `Store`. The database is not encrypted and holds message bodies.
///
/// Recovers what arrived while the bot was not running or was left out of a limited timeline, up to
/// `Options.max_recovered_age_ms`. Each batch is saved before its first handler starts. A finished event
/// is never handled again, but a crash repeats the event it interrupted, so handlers must tolerate that.
/// Values of `Context.data` that the interrupted run wrote are already saved then.
/// The actions of `Context` that send to the timeline repeat their transaction IDs, which the server
/// recognizes. The others have none, so a repeated `Context.createRoom` makes another room unless the
/// request has an alias.
///
/// Cannot read or answer encrypted rooms. See `runWithEncryption`.
///
/// Only one bot may use the database at a time. Calls to it block the thread.
pub fn runWithStore(allocator: std.mem.Allocator, io: std.Io, options: Options, comptime commands: anytype, comptime Store: type, path: []const u8) RunError!void {
    return runAny(allocator, io, options, commands, Store, path, void, null);
}

/// Like `runWithStore`, also in encrypted rooms, with the same commands, handlers and actions. Pass the
/// `matrix_crypto` module as `Crypto`, which needs the build option `crypto`.
///
///     try bot.runWithEncryption(allocator, io, options, commands, matrix_sqlite.Store, "bot.db", matrix_crypto, .{
///         .path = "bot-keys",
///         .passphrase = passphrase,
///         .decrypted_data = .refuse,
///     });
///
/// Decrypts what arrives and encrypts what the bot sends, if the room is encrypted. The database keeps such events
/// encrypted. State and redactions are never encrypted, and reactions show their emoji and target to the server.
///
/// An event whose key comes late, also after a restart, is handled once the key is there, so after newer events.
/// `Options.max_recovered_age_ms` limits the wait. The bot skips an event if the sender does not own the device that
/// encrypted it, if `EncryptionOptions.senders` refuses the device, or if it repeats an earlier message under another ID.
///
/// `setUpIdentity` gives the bot an identity and a key backup. Without it, a lost crypto store loses all room keys.
///
/// Only one bot may use the crypto store at a time. Nothing else may use the device of the access token.
pub fn runWithEncryption(allocator: std.mem.Allocator, io: std.Io, options: Options, comptime commands: anytype, comptime Store: type, path: []const u8, comptime Crypto: type, encryption: EncryptionOptions) RunError!void {
    return runAny(allocator, io, options, commands, Store, path, Crypto, encryption);
}

/// Gives the account of the bot a cross-signing identity, signs the device of the bot with it, and backs up the room
/// keys of the bot on the homeserver. A new device can take over both with `recoverIdentity` and the recovery key.
///
/// Call it once, while the bot does not run, with the same `options` and `encryption` as `runWithEncryption`, which then
/// uses both by itself. Nothing else sets them up. Never replaces an identity, a backup or a recovery key of the account,
/// and can be repeated, but an error can leave something that only you can remove.
///
/// After login checks, retries a failing request up to seven times, respecting server delays. If the process ends during that time,
/// or the call gives up, the homeserver can have an identity whose keys nobody has: `IdentityExists` with no other
/// device. Then only a reset from another client of the account helps. See `BackupExists` for the same with the backup.
pub fn setUpIdentity(allocator: std.mem.Allocator, io: std.Io, options: Options, comptime Crypto: type, encryption: EncryptionOptions, setup: IdentitySetup) IdentityError!void {
    var opened: OpenAccount(Crypto) = undefined;
    try opened.open(allocator, io, options, encryption);
    defer opened.close(allocator);
    var account = opened.account(allocator, io);
    return account.setUp(options.user_data, setup);
}

/// Takes over the identity and the key backup of the account on a new device of the bot, and downloads the room keys. Call
/// it like `setUpIdentity`. Creates and replaces nothing on the homeserver, and can be repeated.
///
/// The room keys go into a store of their own in `EncryptionOptions.path`. The bot decrypts nothing with them, so nobody can
/// make it run again what its earlier device has answered. They let the bot know that a room is encrypted.
pub fn recoverIdentity(allocator: std.mem.Allocator, io: std.Io, options: Options, comptime Crypto: type, encryption: EncryptionOptions, recovery_key: []const u8) IdentityError!RecoveredIdentity {
    var opened: OpenAccount(Crypto) = undefined;
    try opened.open(allocator, io, options, encryption);
    defer opened.close(allocator);
    var account = opened.account(allocator, io);
    const history = try openMachine(Crypto, opened.session.user_id, opened.session.device_id, opened.history_path, encryption.passphrase);
    defer history.deinit() catch |err| log.warn("the store of restored keys did not close: {t}", .{err});
    return account.recover(history, recovery_key);
}

/// Signs the identity of a user, for `SenderPolicy.verified_users`. Call it like `setUpIdentity`, which must come first.
/// A recovered device recognizes the user if the homeserver returns the signed identity. Verify important users again after recovery.
///
/// `master_key` is the public master key of the user, in unpadded base64. Get it from the user in another way than
/// through the homeserver, which could otherwise pass its own.
pub fn verifyUser(allocator: std.mem.Allocator, io: std.Io, options: Options, comptime Crypto: type, encryption: EncryptionOptions, user_id: []const u8, master_key: []const u8) IdentityError!void {
    var opened: OpenAccount(Crypto) = undefined;
    try opened.open(allocator, io, options, encryption);
    defer opened.close(allocator);
    var account = opened.account(allocator, io);
    return account.verifyUser(user_id, master_key);
}

/// The crypto store of the bot without its database.
fn OpenAccount(comptime Crypto: type) type {
    return struct {
        http: matrix.HttpClient,
        session: matrix.auth.Session,
        machine: *Crypto.Machine,
        client: Crypto.Client,
        history_path: []const u8,

        /// The fields refer to each other, so `self` must not move.
        fn open(self: *@This(), allocator: std.mem.Allocator, io: std.Io, options: Options, encryption: EncryptionOptions) RunError!void {
            self.http = .init(allocator, io);
            errdefer self.http.deinit();
            var who = try identify(&self.http, allocator, options);
            defer who.deinit(allocator);
            self.session = try openSession(allocator, options, who);
            errdefer self.session.deinit(allocator);
            self.history_path = try historyPath(allocator, encryption);
            errdefer allocator.free(self.history_path);
            self.machine = try openMachine(Crypto, who.user_id, who.device_id, encryption.path, encryption.passphrase);
            self.client = .init(allocator, self.machine);
        }

        fn close(self: *@This(), allocator: std.mem.Allocator) void {
            self.client.deinit();
            self.machine.deinit() catch |err| log.warn("the crypto store did not close: {t}", .{err});
            allocator.free(self.history_path);
            self.session.deinit(allocator);
            self.http.deinit();
        }

        fn account(self: *@This(), allocator: std.mem.Allocator, io: std.Io) identity.Account(Crypto, waitAfter) {
            return .{ .allocator = allocator, .io = io, .http = &self.http, .session = &self.session, .client = &self.client };
        }
    };
}

/// Keeps everything in memory if `Store` is `void`. `Crypto` needs a `Store`, or is `void`.
fn runAny(allocator: std.mem.Allocator, io: std.Io, options: Options, comptime commands: anytype, comptime Store: type, path: []const u8, comptime Crypto: type, encryption: ?EncryptionOptions) RunError!void {
    const durable = Store != void;
    const encrypts = Crypto != void;
    if (comptime command_line.problem(Context, commands)) |text| @compileError("matrix_bot: " ++ text);
    try options.invites.validate();
    if (options.prefix.len == 0 or !std.unicode.utf8ValidateSlice(options.prefix)) return error.InvalidPrefix;

    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var who = try identify(&http, allocator, options);
    defer who.deinit(allocator);
    var session = try openSession(allocator, options, who);
    defer session.deinit(allocator);
    var client = matrix.SyncClient.init(allocator, &http, &session);
    defer client.deinit();
    var bot: Bot = .{ .allocator = allocator, .values = .{ .allocator = allocator }, .schedules = .{ .allocator = allocator }, .io = io, .client = &client, .options = options, .runCommand = Router(commands).runCommand };
    defer bot.deinit();

    var db: Store = if (durable) Store.open(io, allocator, path, .{ .user_id = who.user_id, .device_id = who.device_id orelse "" }) catch |err| return storageError(err);
    defer if (durable) db.close();
    const machine = if (encrypts) try openMachine(Crypto, who.user_id, who.device_id, encryption.?.path, encryption.?.passphrase) else {};
    defer if (encrypts) machine.deinit() catch |err| log.warn("the crypto store did not close: {t}", .{err});
    const history: if (encrypts) ?*Crypto.Machine else void = if (encrypts) try openHistory(Crypto, allocator, io, who, encryption.?) else {};
    defer if (encrypts) if (history) |old| old.deinit() catch |err| log.warn("the store of restored keys did not close: {t}", .{err});
    var crypto = if (encrypts) Crypto.Client.init(allocator, machine) else {};
    defer if (encrypts) crypto.deinit();
    if (encrypts) {
        bot.encryption = .init(Crypto, &crypto, history, encryption.?.senders);
        if (encryption.?.senders == .verified_users and !(machine.crossSigningStatus() catch |err| return Encryption.failed(err)).has_user_signing)
            log.warn("the bot has no identity, so it refuses the encrypted events of all users", .{});
        bot.refuses_decrypted = encryption.?.decrypted_data == .refuse;
    }
    if (durable) {
        bot.values.database = .init(Store, &db);
        try bot.restore(&db);
        client.store = db.load(allocator) catch |err| return storageError(err);
        if (client.store.next_batch != null) {
            db.startBot() catch |err| return storageError(err);
            // An earlier run can have joined without saving that. The first sync tells whether an invite
            // is still open, so invites wait for it.
            try bot.drain(&db, true, false);
            // A crash can leave keys ahead of the checkpoint. Let the first sync replay
            // any redactions and membership changes before retrying waiting events.
            bot.crypto_changed = true;
        }
    }

    // The next batch can hold events from a time without a connection.
    var resumed = true;
    var failures: u8 = 0;
    while (true) {
        // A protected handler may have finished with cancellation pending.
        try io.checkCancel();
        const first = client.store.next_batch == null;
        const asked_at = Bot.clock.now(io);
        var outcome = try client.next(.{
            // Waiting invites should not wait for the next event too.
            .timeout_ms = if (resumed or bot.wants_flush) 0 else bot.pollTimeoutMs(asked_at),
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
                resumed = true;
            },
            .updated => |update| {
                failures = 0;
                defer resumed = false;
                for (update.changes.rooms) |room| {
                    bot.forgetCreated(room.room_id);
                    if (room.membership != .invite) bot.forgetInvite(room.room_id);
                }
                if (durable) {
                    // Before any handler and before the next sync, which makes the server forget the batch.
                    if (encrypts) {
                        try saveEncrypted(Crypto, &crypto, &bot, &update, Store, &db);
                    } else db.save(allocator, update.changes) catch |err| return storageError(err);
                    if (first) db.startBot() catch |err| return storageError(err);
                    try bot.drain(&db, resumed, true);
                    // Afterwards, because a redaction or a new join can end the wait.
                    if (encrypts) try bot.retryChanged(&db);
                } else for (update.changes.rooms) |room| try bot.handleRoom(room, first);
                try bot.closeDue(asked_at);
                try bot.runSchedules();
                if (encrypts) try bot.retryChanged(&db);
            },
        }
    }
}

fn openSession(allocator: std.mem.Allocator, options: Options, who: matrix.auth.Whoami) RunError!matrix.auth.Session {
    return matrix.auth.Session.init(allocator, .{
        .base_url = options.base_url,
        .scheme_policy = options.scheme_policy,
        .user_id = who.user_id,
        .device_id = who.device_id,
        .access_token = options.access_token,
    }) catch |err| switch (err) {
        error.InvalidUserId, error.InvalidDeviceId, error.InvalidRefreshToken => unreachable, // `whoami` checked them.
        else => |e| return e,
    };
}

/// The backend refuses a store of another account or device.
fn openMachine(comptime Crypto: type, user_id: []const u8, maybe_device_id: ?[]const u8, path: []const u8, passphrase: []const u8) RunError!*Crypto.Machine {
    const device_id = maybe_device_id orelse {
        log.warn("the access token has no device, which encryption needs", .{});
        return error.EncryptionFailed;
    };
    return Crypto.Machine.openSqlite(path, passphrase, user_id, device_id) catch |err| Encryption.failed(err);
}

fn historyPath(allocator: std.mem.Allocator, options: EncryptionOptions) error{OutOfMemory}![]u8 {
    return std.fs.path.join(allocator, &.{ options.path, "restored" });
}

/// The store that `recoverIdentity` made, if any.
fn openHistory(comptime Crypto: type, allocator: std.mem.Allocator, io: std.Io, who: matrix.auth.Whoami, options: EncryptionOptions) RunError!?*Crypto.Machine {
    const path = try historyPath(allocator, options);
    defer allocator.free(path);
    std.Io.Dir.cwd().access(io, path, .{}) catch |err| return switch (err) {
        error.FileNotFound => null,
        error.Canceled => error.Canceled,
        else => Encryption.failed(err),
    };
    return try openMachine(Crypto, who.user_id, who.device_id, path, options.passphrase);
}

/// Saves the keys of a sync before its checkpoint, and then sends what the backend asks for.
fn saveEncrypted(comptime Crypto: type, crypto: *Crypto.Client, bot: *Bot, update: *const matrix.SyncClient.Update, comptime Store: type, db: *Store) RunError!void {
    bot.wants_flush = false;
    const save = struct {
        fn save(store: *Store, allocator: std.mem.Allocator, changes: matrix.SyncStore.Changes) Store.SaveError!void {
            // The crypto store has taken them, and no handler reads them.
            var kept = changes;
            kept.to_device = &.{};
            return store.save(allocator, kept);
        }
    }.save;
    var outcome = Crypto.replay.applyUpdate(crypto, bot.io, bot.allocator, update, db, save, .{ .http = bot.client.http, .session = bot.client.session }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        else => return Encryption.failed(err),
    };
    defer outcome.deinit(bot.allocator);
    if (update.response.batch().to_device.events.len != 0) bot.crypto_changed = true;
    switch (outcome) {
        // The next run gets the same sync again, and the keys are already saved.
        .commit_failed => |failure| return storageError(failure.err),
        .committed => |committed| switch (committed.flush) {
            .skipped => unreachable, // It has a target.
            // The backend repeats these requests after the next sync.
            .outcome => |flush| switch (flush) {
                .flushed => |count| if (count != 0) {
                    bot.crypto_changed = true;
                },
                .failed => |failure| {
                    if (failure.sent_count != 0) bot.crypto_changed = true;
                    log.warn("a request for encryption failed, retrying after the next sync: {?t}, {t}", .{ failure.kind, failure.reason });
                },
            },
            .err => |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Canceled => return error.Canceled,
                error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
                else => return Encryption.failed(err),
            },
        },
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
        .invalid_response => null,
        .transport => |reason| if (reason == .unsupported_host) error.RequestFailed else null,
        .matrix_error, .http_status => switch (details.status.?) {
            401 => error.Unauthorized,
            408 => null,
            else => |status| if (matrix.Outbox.classifyHttpStatus(status) == .retryable) null else error.RequestFailed,
        },
        else => error.RequestFailed, // Too large or, for history, invalid.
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

fn storageError(err: anyerror) RunError {
    switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        else => {
            log.warn("the database failed: {t}", .{err});
            return error.StorageFailed;
        },
    }
}

/// How often the server can fail to return a page of a gap before the bot gives up on the gap, so that
/// one broken room does not stop the others. Takes about two minutes.
const max_gap_failures = 8;

fn isGapLost(failure: matrix.messages.Failure, failures: u8) bool {
    const status = switch (failure) {
        .invalid_request, .response_too_large => return true,
        .invalid_response => return failures >= max_gap_failures,
        .matrix_error => |err| err.value.status,
        .http_status => |response| response.status,
        else => return false,
    };
    return switch (status) {
        401, 429 => false,
        408, 500...599 => failures >= max_gap_failures,
        else => true,
    };
}

/// The newest join of the bot in the pending events of one room.
const OwnJoin = struct {
    room: ?i64 = null,
    /// 0 until one is found.
    position: i64 = 0,
    /// The events from here on were searched.
    searched: i64 = std.math.maxInt(i64),
};

const Bot = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *matrix.SyncClient,
    options: Options,
    /// Runs the command in a message, or answers with its usage. Returns false if there is none.
    runCommand: *const fn (*Bot, *Context, Message) RunError!bool,
    /// Oldest first. A redaction names only the event ID of the reaction.
    reactions: std.ArrayList(KnownReaction) = .empty,
    /// Invites that `decideInvite` joined or could not join for good, for a run without a database. By
    /// room ID, which each value also starts with. The sender follows.
    settled: std.array_hash_map.String([]const u8) = .empty,
    /// Rooms that the server named after it created them and that no sync has listed yet.
    created: std.ArrayList(CreatedRoom) = .empty,
    /// Polls that wait for their deadline.
    polls: std.ArrayList(OpenPoll) = .empty,
    menus: std.ArrayList(Menu) = .empty,
    /// For `Context.data`.
    values: Values,
    schedules: Schedules,
    /// Null for a bot that cannot read or answer encrypted rooms.
    encryption: ?Encryption = null,
    /// See `EncryptionOptions.decrypted_data`.
    refuses_decrypted: bool = false,
    /// Like `Values.failure`, for the crypto store.
    encryption_failed: bool = false,
    /// Keys or devices may have come since `retryWaiting` began.
    crypto_changed: bool = false,
    /// An event waits for a request that goes out after the next sync. Set once per event, so that syncs without an
    /// end cannot follow each other at once.
    wants_flush: bool = false,
    /// Encrypted events without a key, oldest first. Only with a database.
    waiting: std.ArrayList(Waiting) = .empty,
    /// Rooms that the server called encrypted in this run, as an answer to a request. Only with `encryption`.
    encrypted_rooms: std.array_hash_map.String(void) = .empty,
    warned_encrypted: bool = false,
    warned_voters: bool = false,
    warned_votes: bool = false,
    warned_waiting: bool = false,
    /// `handleEvent` was canceled when only the `event` handler was left.
    canceled_partial: bool = false,

    /// For deadlines. Goes on while the system sleeps.
    const clock: std.Io.Clock = .boot;

    const CreatedRoom = struct {
        len: u8,
        bytes: [std.math.maxInt(u8)]u8,

        fn init(room_id: []const u8) CreatedRoom {
            var room: CreatedRoom = .{ .len = @intCast(room_id.len), .bytes = undefined }; // `RoomId.parse` limits it.
            @memcpy(room.bytes[0..room_id.len], room_id);
            return room;
        }

        fn id(self: *const CreatedRoom) []const u8 {
            return self.bytes[0..self.len];
        }
    };

    const KnownReaction = struct {
        arena: std.heap.ArenaAllocator,
        room_id: []const u8,
        event_id: []const u8,
        value: Reaction,
    };

    /// The database holds the event itself, still encrypted, in the timeline.
    const Waiting = struct {
        arena: std.heap.ArenaAllocator,
        key: []const u8,
        value: Record,
        /// When it was sent, or for a live event when it arrived, because the clock of its server can be wrong.
        since_ms: i64,
        /// `wants_flush` was set for it in this run.
        has_flushed: bool = false,

        const Record = struct {
            room_id: []const u8,
            event_id: []const u8,
            position: i64,
            /// Only the `event` handler is left.
            partial: bool = false,
        };
    };

    const Handled = enum { finished, needs_key, needs_device };

    const Menu = struct {
        arena: std.heap.ArenaAllocator,
        room_id: []const u8,
        target: []const u8,
        keys: []const []const u8,
        user: ?[]const u8,
        duration_ms: u64,
        /// Set once all reactions are sent.
        deadline: std.Io.Timestamp = undefined,
        /// When the server of the bot received the last of them. Null until a sync brings one.
        started_ms: ?i64 = null,

        fn init(allocator: std.mem.Allocator, room_id: []const u8, target: []const u8, choices: Choices) error{OutOfMemory}!Menu {
            var arena: std.heap.ArenaAllocator = .init(allocator);
            errdefer arena.deinit();
            const a = arena.allocator();
            const keys = try a.alloc([]const u8, choices.keys.len);
            for (choices.keys, keys) |key, *copy| copy.* = try a.dupe(u8, key);
            const room = try a.dupe(u8, room_id);
            const event = try a.dupe(u8, target);
            const user = if (choices.user) |user| try a.dupe(u8, user) else null;
            return .{ .arena = arena, .room_id = room, .target = event, .keys = keys, .user = user, .duration_ms = choices.duration_ms };
        }

        fn isOn(self: *const Menu, room_id: []const u8, event_id: []const u8) bool {
            return std.mem.eql(u8, self.room_id, room_id) and std.mem.eql(u8, self.target, event_id);
        }
    };

    fn deinit(self: *Bot) void {
        for (self.reactions.items) |*known| known.arena.deinit();
        self.reactions.deinit(self.allocator);
        for (self.settled.values()) |entry| self.allocator.free(entry);
        self.settled.deinit(self.allocator);
        self.created.deinit(self.allocator);
        for (self.polls.items) |*poll| poll.deinit();
        self.polls.deinit(self.allocator);
        for (self.menus.items) |*menu| menu.arena.deinit();
        self.menus.deinit(self.allocator);
        for (self.waiting.items) |*entry| entry.arena.deinit();
        self.waiting.deinit(self.allocator);
        for (self.encrypted_rooms.keys()) |key| self.allocator.free(key);
        self.encrypted_rooms.deinit(self.allocator);
        self.schedules.deinit();
        self.values.deinit();
    }

    /// Takes what an earlier run left waiting.
    fn restore(self: *Bot, db: anytype) RunError!void {
        var timers = db.botTimers(self.allocator, .schedule) catch |err| return storageError(err);
        defer timers.deinit();
        for (timers.items) |timer| {
            if (self.schedules.entries.items.len == max_schedules) {
                log.warn("left schedules in the database, because more than {d} are waiting", .{max_schedules});
                break;
            }
            try self.schedules.restore(timer.key, timer.due_ms, timer.json);
        }
        if (self.encryption != null) try self.restoreWaiting(db);

        var polls = db.botTimers(self.allocator, .poll) catch |err| return storageError(err);
        defer polls.deinit();
        const now = clock.now(self.io);
        const now_ms = self.wallMs();
        for (polls.items) |saved| {
            if (self.polls.items.len == max_open_polls) {
                log.warn("left polls in the database, because more than {d} are open", .{max_open_polls});
                break;
            }
            try self.polls.ensureUnusedCapacity(self.allocator, 1);
            const deadline: std.Io.Timestamp = .{ .nanoseconds = now.nanoseconds + (@as(i96, saved.due_ms) - now_ms) * std.time.ns_per_ms };
            var poll = OpenPoll.restore(self.allocator, saved.key, self.client.session.user_id, saved.json, deadline, saved.due_ms) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidPoll => {
                    log.warn("ignored a damaged poll in the database", .{});
                    continue;
                },
            };
            errdefer poll.deinit();
            var votes = db.botVotes(self.allocator, saved.key) catch |err| return storageError(err);
            defer votes.deinit();
            for (votes.items) |vote| poll.restoreVotes(vote.user_id, vote.json) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidPoll => log.warn("ignored damaged votes in the database", .{}),
            };
            self.polls.appendAssumeCapacity(poll);
        }
    }

    fn restoreWaiting(self: *Bot, db: anytype) RunError!void {
        var saved = db.botTimers(self.allocator, .encrypted) catch |err| return storageError(err);
        defer saved.deinit();
        for (saved.items) |timer| {
            if (self.waiting.items.len == max_waiting_events) break;
            try self.waiting.ensureUnusedCapacity(self.allocator, 1);
            var arena: std.heap.ArenaAllocator = .init(self.allocator);
            errdefer arena.deinit();
            const a = arena.allocator();
            const record = std.json.parseFromSliceLeaky(Waiting.Record, a, timer.json, .{ .allocate = .alloc_always, .ignore_unknown_fields = true }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    log.warn("ignored a damaged waiting event in the database", .{});
                    arena.deinit();
                    continue;
                },
            };
            const key = try std.fmt.allocPrint(a, "{d}", .{record.position});
            if (!std.mem.eql(u8, key, timer.key)) {
                log.warn("ignored a damaged waiting event in the database", .{});
                arena.deinit();
                continue;
            }
            self.waiting.appendAssumeCapacity(.{ .key = key, .value = record, .since_ms = timer.due_ms, .arena = arena });
        }
        std.mem.sortUnstable(Waiting, self.waiting.items, {}, struct {
            fn isOlder(_: void, a: Waiting, b: Waiting) bool {
                return a.value.position < b.value.position;
            }
        }.isOlder);
    }

    /// Keeps an event for `retryWaiting`. Saved before the event counts as finished.
    fn keepWaiting(self: *Bot, room_id: []const u8, raw: matrix.sync.RawEvent, position: i64, since_ms: i64, partial: bool, needs_device: bool) RunError!void {
        var oldest_in_room: usize = 0;
        var in_room: usize = 0;
        for (self.waiting.items, 0..) |entry, index| if (std.mem.eql(u8, entry.value.room_id, room_id)) {
            if (in_room == 0) oldest_in_room = index;
            in_room += 1;
        };
        const is_room_full = in_room >= max_waiting_events_per_room;
        if (is_room_full or self.waiting.items.len >= max_waiting_events) {
            if (!self.warned_waiting) log.warn("too many encrypted events wait for their keys, so the bot gives up on the oldest ones", .{});
            self.warned_waiting = true;
            try self.stopWaiting(if (is_room_full) oldest_in_room else 0);
        }
        try self.waiting.ensureUnusedCapacity(self.allocator, 1);
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        errdefer arena.deinit();
        const a = arena.allocator();
        var entry: Waiting = .{
            .key = try std.fmt.allocPrint(a, "{d}", .{position}),
            .value = .{
                .room_id = try a.dupe(u8, room_id),
                .event_id = try raw.eventIdAlloc(a) orelse return arena.deinit(), // The database has only events with an ID.
                .position = position,
                .partial = partial,
            },
            .since_ms = since_ms,
            .arena = undefined,
        };
        try self.values.saveTimer(.encrypted, entry.key, since_ms, try std.json.Stringify.valueAlloc(a, entry.value, .{}));
        entry.arena = arena;
        if (needs_device) self.wantFlush(&entry);
        self.waiting.appendAssumeCapacity(entry);
    }

    fn wantFlush(self: *Bot, entry: *Waiting) void {
        if (entry.has_flushed) return;
        entry.has_flushed = true;
        self.wants_flush = true;
    }

    fn isWaiting(self: *const Bot, position: i64) bool {
        return for (self.waiting.items) |entry| {
            if (entry.value.position == position) break true;
        } else false;
    }

    fn stopWaiting(self: *Bot, index: usize) Values.Failure!void {
        try self.values.deleteTimer(.encrypted, self.waiting.items[index].key);
        var entry = self.waiting.orderedRemove(index);
        entry.arena.deinit();
    }

    /// Ends, because only an event that stops waiting can send something and so change the keys again.
    fn retryChanged(self: *Bot, db: anytype) RunError!void {
        while (self.crypto_changed) {
            self.crypto_changed = false;
            try self.retryWaiting(db);
        }
    }

    /// Whether `found` is still the encrypted event that waits, in a joined room. A damaged row must not run another one.
    fn canRetry(self: *Bot, waiting: Waiting.Record, found: anytype) error{OutOfMemory}!bool {
        const room = self.client.store.room(waiting.room_id) orelse return false;
        if (room.membership != .join or found.len == 0) return false;
        if (found[0].position != waiting.position or !std.mem.eql(u8, found[0].event_id, waiting.event_id)) return false;
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        const event = try decodeEvent(arena.allocator(), found[0].event) orelse return false;
        return std.mem.eql(u8, event.event_type, "m.room.encrypted");
    }

    /// Handles the events whose keys have come, oldest first, and gives up on those over the age limit.
    fn retryWaiting(self: *Bot, db: anytype) RunError!void {
        var index: usize = 0;
        while (index < self.waiting.items.len) {
            try self.io.checkCancel();
            const entry = self.waiting.items[index];
            var page = db.timeline(self.allocator, entry.value.room_id, entry.value.position +| 1, 1) catch |err| return storageError(err);
            defer page.deinit();
            const is_old = self.isTooOld(entry.since_ms) orelse true;
            if (!try self.canRetry(entry.value, page.items) or (is_old and !self.isForPoll(entry.value.room_id, entry.since_ms))) {
                log.info("gave up on an encrypted event without a key", .{});
                try self.stopWaiting(index);
                continue;
            }
            const handled = self.handleEvent(entry.value.room_id, page.items[0].event, if (is_old) .old else .timeline, entry.value.partial) catch |err| {
                if (self.canceled_partial) {
                    var partial = entry.value;
                    partial.partial = true;
                    const json = try std.json.Stringify.valueAlloc(self.allocator, partial, .{});
                    defer self.allocator.free(json);
                    try self.values.saveTimer(.encrypted, entry.key, entry.since_ms, json);
                }
                return err;
            };
            try self.checkValues();
            if (handled == .finished) {
                try self.stopWaiting(index);
                continue;
            }
            if (handled == .needs_device) self.wantFlush(&self.waiting.items[index]);
            index += 1;
        }
    }

    /// Everything except the votes.
    fn savePoll(self: *Bot, poll: *const OpenPoll) Values.Failure!void {
        if (self.values.database == null) return;
        const record: OpenPoll.Record = .{
            .room_id = poll.room_id,
            .format = poll.format,
            .content = poll.content,
            .duration_ms = poll.duration_ms,
            .started_ms = poll.started_ms,
        };
        const json = std.json.Stringify.valueAlloc(self.allocator, record, .{}) catch |err| return self.values.fail(err);
        defer self.allocator.free(json);
        try self.values.saveTimer(.poll, poll.id(), poll.due_ms, json);
    }

    /// A handler can ignore the error of `Context.data`, and its event must not count as finished then.
    fn checkValues(self: *const Bot) error{ StorageFailed, EncryptionFailed, OutOfMemory }!void {
        if (self.encryption_failed) return error.EncryptionFailed;
        if (self.values.failure) |err| return err;
    }

    fn deadlineAfter(self: *const Bot, duration_ms: u64) std.Io.Timestamp {
        return .{ .nanoseconds = clock.now(self.io).nanoseconds +| @as(i96, duration_ms) * std.time.ns_per_ms };
    }

    /// How long a sync may wait for events, so that it ends by the next deadline.
    fn pollTimeoutMs(self: *const Bot, now: std.Io.Timestamp) u32 {
        var wait_ns: i96 = 30 * std.time.ns_per_s;
        for (self.polls.items) |poll| wait_ns = @min(wait_ns, poll.deadline.nanoseconds - now.nanoseconds);
        for (self.menus.items) |menu| wait_ns = @min(wait_ns, menu.deadline.nanoseconds - now.nanoseconds);
        if (self.options.handlers.scheduled != null) {
            const now_ms = self.wallMs();
            for (self.schedules.entries.items) |entry| wait_ns = @min(wait_ns, (@as(i96, entry.due_ms) - now_ms) * std.time.ns_per_ms);
        }
        return @intCast(@divFloor(@max(0, wait_ns) + std.time.ns_per_ms - 1, std.time.ns_per_ms));
    }

    /// Unlike `clock`, it means the same after a restart.
    fn wallMs(self: *const Bot) i64 {
        return std.Io.Clock.real.now(self.io).toMilliseconds();
    }

    /// Runs each schedule that is due, at most once. What is due again then waits for another sync, so that
    /// neither a backlog nor a handler that schedules without end holds up events and cancellation.
    fn runSchedules(self: *Bot) RunError!void {
        if (self.options.handlers.scheduled == null) return;
        self.schedules.begin();
        while (true) {
            try self.io.checkCancel();
            const now_ms = self.wallMs();
            try self.runSchedule(self.schedules.take(now_ms) orelse return, now_ms);
            try self.checkValues();
        }
    }

    fn runSchedule(self: *Bot, entry: Schedules.Entry, now_ms: i64) RunError!void {
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        // The handler can change the schedules, so nothing of `entry.bytes` may be used after it.
        const key = try a.dupe(u8, entry.key());
        var stopped: std.Io.Cancelable!void = {};
        if (entry.occurrence(now_ms)) |due_ms| {
            const record = try entry.record(a);
            var ctx: Context = .{
                .bot = self,
                .allocator = a,
                .io = self.io,
                .client = self.client,
                .room_id = record.room_id,
                .sender = self.client.session.user_id,
                .event_id = null,
                .event = (try decodeEvent(a, .{ .bytes = "{\"type\":\"matrix_bot.scheduled\",\"content\":{}}" })).?,
                .user_data = self.options.user_data,
                .prefix = self.options.prefix,
                .relation = .none,
                // Stays the same if a crash repeats the handler, unless `within_ms` then selects a later time.
                .occurrence = try std.fmt.allocPrint(a, "schedule {x} {d}", .{ record.nonce, due_ms }),
            };
            self.call(&ctx, "scheduled", self.options.handlers.scheduled, Scheduled{ .id = record.id, .due_ms = due_ms, .values = &self.values, .arena = a, .json = record.data });
            stopped = self.io.checkCancel();
            // A handler can ignore the error of `Context.data`, and `call` the one of `Scheduled.data`.
            try self.checkValues();
        } else log.info("skipped a schedule that was due too long ago", .{});
        try self.schedules.finish(&self.values, key, entry.nonce, entry.next(now_ms));
        try stopped;
    }

    /// Ends what was due at `asked_at`, when the bot requested the last sync. That sync has thus brought
    /// everything that reached the server in time, even if a slow handler delayed the bot.
    fn closeDue(self: *Bot, asked_at: std.Io.Timestamp) RunError!void {
        var index: usize = self.menus.items.len;
        while (index != 0) {
            index -= 1;
            if (self.menus.items[index].deadline.nanoseconds <= asked_at.nanoseconds) self.closeMenu(index);
        }
        while (index < self.polls.items.len) {
            if (self.polls.items[index].deadline.nanoseconds > asked_at.nanoseconds) {
                index += 1;
                continue;
            }
            try self.io.checkCancel();
            // The handler can start another poll, which goes to the end of the list.
            var poll = self.polls.orderedRemove(index);
            defer poll.deinit();
            try self.closePoll(&poll);
        }
    }

    fn closePoll(self: *Bot, poll: *const OpenPoll) RunError!void {
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const counted = try poll.count(a) orelse return;
        var most: usize = 1;
        for (counted.answers()) |entry| most = @max(most, entry.votes);
        var winners: std.ArrayList(matrix.polls.Answer) = .empty;
        for (counted.answers()) |entry| if (entry.votes == most) try winners.append(a, entry);
        const content = matrix.polls.endContentAlloc(a, .{
            .event_id = poll.id(),
            .text = try matrix.polls.closingTextAlloc(a, &counted),
            .results = counted.answers(),
            .format = poll.format,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidPoll => unreachable, // `startPoll` or `OpenPoll.restore` checked it.
        };

        var ctx: Context = .{
            .bot = self,
            .allocator = a,
            .io = self.io,
            .client = self.client,
            .room_id = poll.room_id,
            .sender = self.client.session.user_id,
            .event_id = poll.id(),
            .event = poll.start,
            .user_data = self.options.user_data,
            .prefix = self.options.prefix,
            .relation = .none,
            // The handlers of the start event, which `Options.own_events` allows, must not share these IDs.
            .actions = 4 << 32,
        };
        // A cancellation takes effect after both, so that no ended poll loses its result.
        self.call(&ctx, "poll end", @as(?*const fn (*Context, End) anyerror!void, End.send), End{ .event_type = matrix.polls.eventType(.end, poll.format), .content = content });
        self.call(&ctx, "poll_ended", self.options.handlers.poll_ended, PollResult{
            .question = counted.question,
            .answers = counted.answers(),
            .winners = winners.items,
            .voters = counted.voters,
            .is_closed = ctx.sent_event_id != null,
        });
        // Record completion even when the handler was asked to stop.
        const stopped = self.io.checkCancel();
        try self.checkValues();
        try self.values.deleteTimer(.poll, poll.id());
        try stopped;
    }

    const End = struct {
        event_type: []const u8,
        content: []const u8,

        fn send(ctx: *Context, end: End) !void {
            try ctx.deliver(ctx.room_id, end.event_type, end.content);
        }
    };

    /// Notes what a timeline event means for the open polls and waiting events, whether or not a handler gets it.
    fn observe(self: *Bot, room_id: []const u8, event: matrix.Event, was_encrypted: bool) Values.Failure!void {
        if (self.polls.items.len == 0 and self.menus.items.len == 0 and self.waiting.items.len == 0) return;
        const event_id = (event.event_id orelse return).bytes;
        const sender = (event.sender orelse return).bytes;
        if (std.mem.eql(u8, event.event_type, "m.room.redaction")) {
            if (self.waiting.items.len != 0) try self.stopRedacted(room_id, event);
            const target = try self.redactedEvent(room_id, event) orelse return;
            var position = self.menus.items.len;
            while (position != 0) {
                position -= 1;
                if (self.menus.items[position].isOn(room_id, target)) self.closeMenu(position);
            }
            for (self.polls.items, 0..) |*poll, index| {
                if (!std.mem.eql(u8, poll.room_id, room_id)) continue;
                if (std.mem.eql(u8, poll.id(), target)) {
                    try self.values.deleteTimer(.poll, target);
                    var redacted = self.polls.orderedRemove(index);
                    redacted.deinit();
                    return;
                }
                if (poll.redact(target)) |user| try self.values.saveVotes(poll.id(), user, poll.votes.get(user).?.items);
            }
            return;
        }
        const sent_ms = timestamp(event) orelse return;
        if (self.isOwn(sender)) {
            const relation = matrix.relations.decode(event.raw);
            if (relation == .reaction) for (self.menus.items) |*menu| {
                if (!menu.isOn(room_id, relation.reaction.target)) continue;
                for (menu.keys) |key| if (std.mem.eql(u8, key, relation.reaction.key)) {
                    menu.started_ms = @max(sent_ms, menu.started_ms orelse sent_ms);
                    break;
                };
            };
        }
        for (self.polls.items) |*poll| {
            if (!std.mem.eql(u8, poll.room_id, room_id)) continue;
            if (self.isOwn(sender) and std.mem.eql(u8, poll.id(), event_id)) {
                if (poll.started_ms == sent_ms) continue;
                poll.started_ms = sent_ms;
                try self.savePoll(poll);
            } else if (poll.isVote(event) and self.countsVote(room_id, was_encrypted)) switch (try poll.add(event, sent_ms)) {
                .added => try self.values.saveVotes(poll.id(), sender, poll.votes.get(sender).?.items),
                .ignored => {},
                .full => if (!self.warned_voters) {
                    self.warned_voters = true;
                    log.warn("ignored votes because a poll has more than {d} voters", .{OpenPoll.max_voters});
                },
            };
        }
    }

    fn countsVote(self: *Bot, room_id: []const u8, was_encrypted: bool) bool {
        if (!self.isEncrypted(room_id)) return true;
        if (!was_encrypted) return false;
        // The room was not encrypted when the poll started. Memory alone would give another result after a restart.
        if (!self.refuses_decrypted) return true;
        if (!self.warned_votes) log.warn("ignored encrypted votes, which the database would show", .{});
        self.warned_votes = true;
        return false;
    }

    fn closeMenu(self: *Bot, position: usize) void {
        var menu = self.menus.orderedRemove(position);
        menu.arena.deinit();
    }

    /// Closes the menu that offers the reaction to its sender, and returns the place of the key in it.
    fn takeChoice(self: *Bot, room_id: []const u8, reaction: Reaction, sent_ms: ?i64, was_encrypted: bool) ?usize {
        // Not the reactions that make the menu, which `Options.own_events` lets through.
        if (self.isOwn(reaction.sender) or self.options.handlers.choice == null) return null;
        if (!was_encrypted and self.isEncrypted(room_id)) return null;
        for (self.menus.items, 0..) |*menu, position| {
            if (!menu.isOn(room_id, reaction.target)) continue;
            if (menu.user) |user| if (!std.mem.eql(u8, user, reaction.sender)) continue;
            if (menu.started_ms) |started_ms| if (sent_ms) |ms| if (ms -| started_ms > menu.duration_ms) continue;
            for (menu.keys, 0..) |key, index| if (std.mem.eql(u8, key, reaction.key)) {
                self.closeMenu(position);
                return index;
            };
        }
        return null;
    }

    /// Plaintext in such a room proves no sender, because anyone between the sender and the bot can write it.
    fn isEncrypted(self: *const Bot, room_id: []const u8) bool {
        if (self.client.store.room(room_id)) |room| if (room.stateEvent("m.room.encryption", "") != null) return true;
        // The server can have hidden the state, or no sync has brought it yet.
        if (self.encrypted_rooms.contains(room_id)) return true;
        return if (self.encryption) |encryption| encryption.hasKeys(room_id) else false;
    }

    /// Encryption is permanent, so a later answer that denies it is wrong.
    fn rememberEncrypted(self: *Bot, room_id: []const u8) error{OutOfMemory}!void {
        if (self.encrypted_rooms.contains(room_id)) return;
        const key = try self.allocator.dupe(u8, room_id);
        errdefer self.allocator.free(key);
        try self.encrypted_rooms.put(self.allocator, key, {});
    }

    fn isCreated(self: *const Bot, room_id: []const u8) bool {
        return for (self.created.items) |*room| {
            if (std.mem.eql(u8, room.id(), room_id)) break true;
        } else false;
    }

    /// The store knows more about the room from now on.
    fn forgetCreated(self: *Bot, room_id: []const u8) void {
        for (self.created.items, 0..) |*room, index| if (std.mem.eql(u8, room.id(), room_id)) {
            _ = self.created.swapRemove(index);
            return;
        };
    }

    fn handleRoom(self: *Bot, room: matrix.SyncStore.RoomChange, first: bool) RunError!void {
        if (room.membership == .invite) {
            for (room.state) |write| {
                if (!std.mem.eql(u8, write.key.event_type, "m.room.member") or !self.isOwn(write.key.state_key)) continue;
                try self.decideInvite({}, room.room_id, write.event);
                _ = try self.handleEvent(room.room_id, write.event, .invite, false);
                return;
            }
            return;
        }
        if (first) return;
        for (room.timeline[try self.historyLen(room.timeline)..]) |item| _ = try self.handleEvent(room.room_id, item.event, .timeline, false);
    }

    /// Handles everything that `db` holds and that no run has finished, oldest first. `resumed` applies
    /// the age limit to all of it. Otherwise the limit applies only to rooms with a gap, because the clock
    /// of another server can be wrong and must not hide a live event. Without `invites` it stops before
    /// them, which come last.
    fn drain(self: *Bot, db: anytype, resumed: bool, invites: bool) RunError!void {
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        // A batch holds the gap and the events of a room together.
        var gap_room: ?i64 = null;
        var join: OwnJoin = .{};
        var failures: u8 = 0;
        var too_old: usize = 0;
        defer if (too_old != 0) log.info("skipped {d} events over the age limit", .{too_old});
        while (true) : (_ = arena.reset(.retain_capacity)) {
            try self.io.checkCancel();
            const item = (db.nextBotItem(arena.allocator()) catch |err| return storageError(err)) orelse return;
            switch (item) {
                .gap => |it| {
                    // Before the join there is only history, so nothing was missed.
                    if (!try self.joinedSince(db, &join, it.room, it.gap.position)) {
                        gap_room = it.room.key;
                        if (try self.recover(db, arena.allocator(), it.room.id, it.gap, &failures)) {
                            // The new events are older than the gap was, so its position tells whether they were searched.
                            if (join.searched < it.gap.position) join = .{};
                            continue;
                        }
                    }
                    failures = 0;
                },
                .event => |it| if (!try self.joinedSince(db, &join, it.room, it.position + 1)) {
                    const recovered = resumed or gap_room == it.room.key;
                    const sent_ms = if (recovered) try sentAt(arena.allocator(), it.event) else self.wallMs();
                    const is_old = recovered and self.isTooOld(sent_ms) orelse true;
                    if (is_old) too_old += 1;
                    // A vote counts at any age, as long as the poll is open, and an old event can end the wait of another.
                    if (!self.isWaiting(it.position) and (!is_old or self.polls.items.len != 0 or self.waiting.items.len != 0)) {
                        const handled = self.handleEvent(it.room.id, it.event, if (is_old) .old else .timeline, it.partial) catch |err| {
                            if (self.canceled_partial) db.markBotPartial(item) catch |failure| return storageError(failure);
                            return err;
                        };
                        if (handled != .finished) if (sent_ms) |since_ms| if (!is_old or self.isForPoll(it.room.id, since_ms)) {
                            try self.keepWaiting(it.room.id, it.event, it.position, since_ms, it.partial, handled == .needs_device);
                        };
                    }
                },
                .invite => |it| {
                    if (!invites) return;
                    // Saved before the handler, which can run again without a second decision.
                    try self.decideInvite(db, it.room.id, it.event);
                    _ = try self.handleEvent(it.room.id, it.event, .invite, false);
                },
            }
            try self.checkValues();
            db.finishBotItem(item) catch |err| return storageError(err);
        }
    }

    /// Whether the bot joined the room at or after `position`. Call it with rising positions, or with
    /// falling ones while a gap is filled.
    fn joinedSince(self: *Bot, db: anytype, join: *OwnJoin, room: anytype, position: i64) RunError!bool {
        if (join.room != room.key) join.* = .{ .room = room.key };
        while (join.position == 0 and join.searched > position) {
            var page = db.timeline(self.allocator, room.id, join.searched, 100) catch |err| return storageError(err);
            defer page.deinit();
            for (page.items) |item| {
                if (item.position < position) break;
                join.searched = item.position;
                if (!try self.isOwnJoin(item.event)) continue;
                join.position = item.position;
                break;
            } else if (page.items.len != 0) continue;
            join.searched = @min(join.searched, position);
        }
        return join.position >= position;
    }

    /// Requests and saves one page of a gap. Returns false if the rest is lost or over the age limit.
    fn recover(self: *Bot, db: anytype, arena: std.mem.Allocator, room_id: []const u8, gap: anytype, failures: *u8) RunError!bool {
        var outcome = try matrix.messages.get(self.client.http, self.allocator, self.client.session, .{
            .room_id = room_id,
            .from = gap.to orelse {
                log.warn("the server did not say how to recover missed events", .{});
                return false;
            },
            .to = gap.from,
            .dir = .backward,
            .limit = 100,
        }, .{});
        defer outcome.deinit(self.allocator);
        switch (outcome) {
            .failed => |reason| {
                if (isGapLost(reason, failures.*)) {
                    log.warn("cannot recover missed events: {t}", .{reason});
                    return false;
                }
                try waitAfter(self.io, reason, failures.*);
                failures.* +|= 1;
            },
            .received => |*response| {
                failures.* = 0;
                const page = response.page();
                // One event with a wrong time must not hide the ones before it.
                const reached_limit = for (page.chunk) |event| {
                    const sent_ms = try sentAt(arena, event);
                    if (!(self.isTooOld(sent_ms) orelse false) or self.isForPoll(room_id, sent_ms.?)) break false;
                } else page.chunk.len != 0;
                if (reached_limit) return false;
                _ = db.fillGap(self.allocator, room_id, gap, page.*) catch |err| switch (err) {
                    error.NoProgress, error.GapExhausted => {
                        log.warn("cannot recover missed events: {t}", .{err});
                        return false;
                    },
                    else => return storageError(err),
                };
            },
        }
        return true;
    }

    /// Whether an event of this time can matter to an open poll of the room, however old it is. A poll whose start no sync
    /// has brought yet is younger than the gap that hides it.
    fn isForPoll(self: *const Bot, room_id: []const u8, sent_ms: i64) bool {
        for (self.polls.items) |*poll| {
            if (std.mem.eql(u8, poll.room_id, room_id) and sent_ms >= poll.started_ms orelse return true) return true;
        }
        return false;
    }

    /// Null if the event does not say when it was sent.
    fn isTooOld(self: *const Bot, sent_ms: ?i64) ?bool {
        const limit = self.options.max_recovered_age_ms orelse return false;
        const age = self.wallMs() -| (sent_ms orelse return null);
        return age > 0 and @as(u64, @intCast(age)) > limit;
    }

    /// Counts the events before the bot joined the room, which the server sends along with the join.
    fn historyLen(self: *Bot, timeline: []const matrix.SyncStore.TimelineEvent) RunError!usize {
        var index = timeline.len;
        while (index != 0) {
            index -= 1;
            if (try self.isOwnJoin(timeline[index].event)) return index;
        }
        return 0;
    }

    fn isOwnJoin(self: *Bot, raw: matrix.sync.RawEvent) RunError!bool {
        // Spares decoding most events twice. JSON can spell the type differently only with \u escapes.
        if (std.mem.find(u8, raw.bytes, "m.room.member") == null and std.mem.find(u8, raw.bytes, "\\u") == null) return false;
        var decoded = raw.decode(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEvent => return false,
        };
        defer decoded.deinit();
        const member = Member.parse(decoded.value) catch return false;
        if (member.membership != .join or !self.isOwn(member.user_id.bytes)) return false;
        // Without it, the previous membership counts as leave.
        const previous = field(field(field(decoded.value.raw, "unsigned"), "prev_content"), "membership");
        return !std.mem.eql(u8, string(previous) orelse "leave", "join");
    }

    /// The only way in for events, so that none can miss the decryption. Skips malformed ones and those that prove no
    /// sender. `old` calls no handler, and `partial` only the `event` handler. `needs_key` and `needs_device` mean that nothing
    /// happened yet.
    fn handleEvent(self: *Bot, room_id: []const u8, raw: matrix.sync.RawEvent, source: enum { timeline, old, invite }, partial: bool) RunError!Handled {
        try self.io.checkCancel();
        var arena: std.heap.ArenaAllocator = .init(self.allocator);
        defer arena.deinit();
        const decoded = raw.decode(arena.allocator()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEvent => return .finished,
        };
        var event = decoded.value;
        const sender = (event.sender orelse return .finished).bytes;
        var was_encrypted = false;
        if (source != .invite) {
            if (std.mem.eql(u8, event.event_type, "m.room.encrypted")) if (self.encryption) |encryption| {
                const event_id = (event.event_id orelse return .finished).bytes;
                const refusal: ?[]const u8 = switch (try encryption.open(self.io, arena.allocator(), room_id, event)) {
                    .event => |opened| refusal: {
                        // Before the handler, which can run again for the same event.
                        if (!try self.values.claimMessage(opened.message_key, event_id)) break :refusal "repeated message";
                        event = opened.event;
                        was_encrypted = true;
                        break :refusal null;
                    },
                    .needs_key => return .needs_key,
                    .needs_device => return .needs_device,
                    .refused => |reason| reason,
                };
                if (refusal) |reason| {
                    log.warn("skipped an encrypted event: {s}", .{reason});
                    return .finished;
                }
            };
            // What came before the bot joined is history.
            if (self.waiting.items.len != 0 and !was_encrypted and try self.isOwnJoin(raw)) {
                var index = self.waiting.items.len;
                while (index != 0) {
                    index -= 1;
                    if (std.mem.eql(u8, self.waiting.items[index].value.room_id, room_id)) try self.stopWaiting(index);
                }
            }
            try self.observe(room_id, event, was_encrypted);
            if (source == .old) return .finished;
        }
        if (!self.options.own_events and self.isOwn(sender)) return .finished;
        var ctx: Context = .{
            .bot = self,
            .allocator = arena.allocator(),
            .io = self.io,
            .client = self.client,
            .room_id = room_id,
            .sender = sender,
            .event_id = if (event.event_id) |id| id.bytes else null,
            .event = event,
            .was_encrypted = was_encrypted,
            .user_data = self.options.user_data,
            .prefix = self.options.prefix,
            .relation = matrix.relations.decode(event.raw),
        };
        const handlers: Handlers = if (partial) .{ .event = self.options.handlers.event } else self.options.handlers;
        if (source == .invite) {
            const member = Member.parse(event) catch return .finished;
            if (member.membership == .invite) self.call(&ctx, "invite", handlers.invite, member);
            return .finished;
        }

        if (event.state_key != null) {
            if (Member.parse(event)) |member| self.call(&ctx, "member", handlers.member, member) else |_| {}
        } else if (event.content == .message) {
            var message: Message = .{ .msgtype = event.content.message.msgtype, .body = event.content.message.body };
            if (!self.options.notices and isNotice(message.msgtype)) return .finished;
            if (ctx.relation == .edit) {
                if (!self.options.edits) return .finished;
                const content = ctx.relation.edit.new_content;
                message = .{
                    .msgtype = string(field(content, "msgtype")) orelse return .finished,
                    .body = string(field(content, "body")) orelse return .finished,
                    .edits = ctx.relation.edit.target,
                };
                if (!self.options.notices and isNotice(message.msgtype)) return .finished;
            }
            // In place of the `message` handler, so that one specific handler counts the actions.
            if (partial or !try self.runCommand(self, &ctx, message)) self.call(&ctx, "message", handlers.message, message);
        } else if (ctx.relation == .edit) {
            if (!self.options.edits) return .finished;
        } else if (ctx.relation == .reaction) {
            const reaction: Reaction = .{ .target = ctx.relation.reaction.target, .key = ctx.relation.reaction.key, .sender = sender };
            if (handlers.reaction_removed != null) try self.remember(room_id, ctx.event_id.?, reaction);
            if (self.takeChoice(room_id, reaction, timestamp(event), was_encrypted)) |index| {
                // After a restart the event goes to `reaction`, which must not reuse these transaction IDs.
                ctx.actions = 3 << 32;
                self.call(&ctx, "choice", handlers.choice, Choice{ .target = reaction.target, .key = reaction.key, .index = index });
            } else self.call(&ctx, "reaction", handlers.reaction, reaction);
        } else if (std.mem.eql(u8, event.event_type, "m.room.redaction")) {
            if (try self.forget(room_id, event)) |found| {
                var known = found;
                defer known.arena.deinit();
                self.call(&ctx, "reaction_removed", handlers.reaction_removed, known.value);
            }
        } else if (std.mem.eql(u8, event.event_type, "m.room.encrypted") and !self.warned_encrypted) {
            self.warned_encrypted = true;
            log.warn("received an encrypted event, which only a bot of runWithEncryption can read and answer", .{});
        }
        // First, because a cancellation marks the specific handler as finished.
        try self.checkValues();
        self.io.checkCancel() catch |err| {
            self.canceled_partial = true;
            return err;
        };
        // Its transaction IDs must not depend on what the specific handler did, which a resumed run skips.
        ctx.actions = 1 << 32;
        self.call(&ctx, "event", handlers.event, event);
        return .finished;
    }

    /// Joins the room of an invite if the policy allows it. Decides once per invite: one that the server
    /// repeats is decided again only if the outcome of the join is unknown. `db` is a `*Store`, or void to
    /// remember decisions for this run only.
    fn decideInvite(self: *Bot, db: anytype, room_id: []const u8, raw: matrix.sync.RawEvent) RunError!void {
        const durable = @TypeOf(db) != void;
        try self.io.checkCancel();
        var decoded = raw.decode(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidEvent => return,
        };
        defer decoded.deinit();
        const member = Member.parse(decoded.value) catch return;
        const sender = member.sender orelse return;
        if (member.membership != .invite or self.isOwn(sender.bytes)) return;

        const settled = if (durable)
            db.isInviteSettled(room_id, sender) catch |err| return storageError(err)
        else if (self.settled.get(room_id)) |known| std.mem.eql(u8, known[room_id.len..], sender.bytes) else false;
        if (settled) return;
        if (!durable) self.forgetInvite(room_id);
        if (self.options.invites.allows(sender.bytes)) {
            if (!try self.joinRoom(room_id)) return;
        } else if (!durable) return; // The policy stays the same during a run.

        if (durable) {
            db.settleInvite(room_id, sender) catch |err| return storageError(err);
        } else {
            const entry = try std.mem.concat(self.allocator, u8, &.{ room_id, sender.bytes });
            errdefer self.allocator.free(entry);
            try self.settled.putNoClobber(self.allocator, entry[0..room_id.len], entry);
        }
    }

    /// Returns whether the answer is final. Repeats only a rate limited request, for up to 30 seconds in
    /// total. The server may have acted on another failed one, and joining again could undo a kick.
    fn joinRoom(self: *Bot, room_id: []const u8) RunError!bool {
        const timeout = matrix.HttpClient.default_timeout.toDeadline(self.io);
        var retries: u8 = 0;
        while (true) : (retries +|= 1) {
            var outcome = try matrix.rooms.join(self.client.http, self.allocator, self.client.session, .{ .room = room_id }, .{ .timeout = timeout });
            defer outcome.deinit(self.allocator);
            const reason = switch (outcome) {
                .room_id => return true,
                .failed => |reason| reason,
            };
            const details: RequestFailure = .init(self.io, reason);
            if (details.status == 429) {
                const delay = @max(details.retry_after_ms orelse 0, backoff.backoffDelayMs(retries, randomU64(self.io)));
                if (matrix.HttpClient.sleepBeforeRetry(self.io, timeout.toTimestamp(self.io), delay, null)) |_| continue else |err| switch (err) {
                    error.Timeout => {},
                    error.Canceled => return error.Canceled,
                }
            }
            log.warn("cannot accept an invite: {t}, status {?d}, transport {?t}", .{ reason, details.status, details.transport });
            const status = details.status orelse return reason == .invalid_request;
            if (status == 401) return error.Unauthorized;
            return status != 408 and matrix.Outbox.classifyHttpStatus(status) == .terminal;
        }
    }

    fn forgetInvite(self: *Bot, room_id: []const u8) void {
        const known = self.settled.fetchSwapRemove(room_id) orelse return;
        self.allocator.free(known.value);
    }

    fn call(self: *Bot, ctx: *Context, comptime name: []const u8, handler: anytype, value: anytype) void {
        const function = handler orelse return;
        // Cancellation takes effect after the handler.
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        ctx.begin();
        function(ctx, value) catch |err| log.warn("{s} handler failed: {t}", .{ name, err });
    }

    /// Replies in place of a handler.
    fn answer(self: *Bot, ctx: *Context, comptime name: []const u8, text: []const u8) void {
        self.call(ctx, name, @as(?*const fn (*Context, []const u8) anyerror!void, struct {
            fn reply(context: *Context, body: []const u8) !void {
                try context.reply(body);
            }
        }.reply), text);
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
        const target = try self.redactedEvent(room_id, redaction) orelse return null;
        for (self.reactions.items, 0..) |known, index| {
            if (std.mem.eql(u8, known.event_id, target) and std.mem.eql(u8, known.room_id, room_id)) return self.reactions.orderedRemove(index);
        }
        return null;
    }

    /// Ends the wait of the event that a redaction names. If the room version is unknown, both places count: it is safer
    /// to lose a command than to run a redacted one.
    fn stopRedacted(self: *Bot, room_id: []const u8, redaction: matrix.Event) Values.Failure!void {
        const inside = try self.redactsInContent(room_id);
        const targets = [_]?[]const u8{
            if (inside orelse true) string(field(field(redaction.raw, "content"), "redacts")) else null,
            if (inside orelse false) null else string(field(redaction.raw, "redacts")),
        };
        for (targets) |target| for (self.waiting.items, 0..) |entry, index| {
            if (!std.mem.eql(u8, entry.value.event_id, target orelse break) or !std.mem.eql(u8, entry.value.room_id, room_id)) continue;
            try self.stopWaiting(index);
            break;
        };
    }

    /// The event ID that an `m.room.redaction` names. Null if the room version is unknown.
    fn redactedEvent(self: *Bot, room_id: []const u8, redaction: matrix.Event) error{OutOfMemory}!?[]const u8 {
        // Version 11 moved it. The homeserver authorizes only the one that the version defines, so the
        // other can name any event.
        const inside = try self.redactsInContent(room_id) orelse return null;
        return string(field(if (inside) field(redaction.raw, "content") else redaction.raw, "redacts"));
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

/// Whether the sender of one event may run a command. Asks the server at most once about each fact. The
/// store cannot tell: sync loads members lazily, so it can lack a member or miss that one left, and after
/// a restart all of it can be old. Whatever the server does not confirm counts as denied.
const Access = struct {
    bot: *Bot,
    ctx: *const Context,
    timeout: std.Io.Timeout,
    /// By room ID.
    joined: std.array_hash_map.String(bool) = .empty,
    levels: std.array_hash_map.String(?i64) = .empty,

    fn allows(self: *Access, comptime command: anytype) RunError!bool {
        const Command = @TypeOf(command);
        if (@hasField(Command, "users")) {
            for (comptime command_line.texts(command.users).?) |user| {
                if (std.mem.eql(u8, user, self.ctx.sender)) break;
            } else return false;
        }
        if (@hasField(Command, "member_of")) if (!try self.isJoined(command.member_of)) return false;
        if (@hasField(Command, "min_level")) {
            const room_id = if (@hasField(Command, "level_room")) command.level_room else self.ctx.room_id;
            if ((try self.level(room_id) orelse return false) < command.min_level) return false;
        }
        if (@hasField(Command, "allow")) {
            const allowed = allowed: {
                // Like a handler, so that it cannot swallow the cancellation.
                const protection = self.bot.io.swapCancelProtection(.blocked);
                defer _ = self.bot.io.swapCancelProtection(protection);
                break :allowed command.allow(self.ctx) catch |err| {
                    log.warn("denied a command because its check failed: {t}", .{@as(anyerror, err)});
                    break :allowed false;
                };
            };
            try self.bot.io.checkCancel();
            return allowed;
        }
        return true;
    }

    fn isJoined(self: *Access, room_id: []const u8) RunError!bool {
        if (self.joined.get(room_id)) |known| return known;
        const joined = joined: {
            // For a room that the bot left, the server answers with the state of that time.
            const room = self.bot.client.store.room(room_id) orelse break :joined false;
            if (room.membership != .join) break :joined false;
            if (!try self.isMember(room_id, self.ctx.sender)) break :joined false;
            break :joined try self.isMember(room_id, self.bot.client.session.user_id);
        };
        try self.joined.put(self.ctx.allocator, room_id, joined);
        return joined;
    }

    fn isMember(self: *Access, room_id: []const u8, user_id: []const u8) RunError!bool {
        const event = try self.state(room_id, "m.room.member", user_id) orelse return false;
        const member = Member.parse(event) catch return false;
        return member.membership == .join;
    }

    /// Null if unknown or not a member, because a room keeps the level of a user who left.
    fn level(self: *Access, room_id: []const u8) RunError!?i64 {
        if (self.levels.get(room_id)) |known| return known;
        const found = if (try self.isJoined(room_id)) try self.memberLevel(room_id) else null;
        try self.levels.put(self.ctx.allocator, room_id, found);
        return found;
    }

    fn memberLevel(self: *Access, room_id: []const u8) RunError!?i64 {
        const create = try self.createEvent(room_id) orelse {
            log.warn("cannot check a power level: the room version or creator is unknown", .{});
            return null;
        };
        if (create.room_version.hasAdditionalCreators() and create.isCreator(self.ctx.sender)) return std.math.maxInt(i64);
        const event = try self.state(room_id, "m.room.power_levels", "") orelse return null;
        const levels = matrix.community_events.PowerLevels.parse(event, create.room_version) catch {
            log.warn("cannot check a power level: the power levels are malformed", .{});
            return null;
        };
        return levels.userLevel(self.ctx.sender);
    }

    /// From the store, because this event never changes.
    fn createEvent(self: *Access, room_id: []const u8) RunError!?matrix.community_events.Create {
        const room = self.bot.client.store.room(room_id) orelse return null;
        const event = try decodeEvent(self.ctx.allocator, room.stateEvent("m.room.create", "") orelse return null) orelse return null;
        const create = matrix.community_events.Create.parse(event) catch return null;
        if (create.room_version == .unknown) return null;
        // Before version 11, redaction removes the version, which would then read as version 1.
        if (field(create.content, "room_version") == null and field(field(event.raw, "unsigned"), "redacted_because") != null) return null;
        return create;
    }

    /// The current state event with only its type, state key and content. Null if the server has or shows none.
    fn state(self: *Access, room_id: []const u8, event_type: []const u8, state_key: []const u8) RunError!?matrix.Event {
        const arena = self.ctx.allocator;
        switch (try matrix.rooms.getState(self.bot.client.http, arena, self.bot.client.session, .{
            .room_id = room_id,
            .event_type = event_type,
            .state_key = state_key,
        }, .{ .timeout = self.timeout })) {
            .content => |content| return stateEvent(arena, event_type, state_key, content),
            .failed => |reason| {
                const details: RequestFailure = .init(self.bot.io, reason);
                // The usual answer about a user who was never in the room.
                if (details.status != 404) log.warn("cannot check a permission: {t}, status {?d}, transport {?t}", .{ reason, details.status, details.transport });
                return null;
            },
        }
    }
};

/// Builds an event from the answer of `getState`. Null if it is not one.
fn stateEvent(arena: std.mem.Allocator, event_type: []const u8, state_key: []const u8, content: []const u8) error{OutOfMemory}!?matrix.Event {
    return decodeEvent(arena, .{ .bytes = try std.fmt.allocPrint(arena, "{{\"type\":{f},\"state_key\":{f},\"content\":{s}}}", .{
        std.json.fmt(event_type, .{}),
        std.json.fmt(state_key, .{}),
        content,
    }) });
}

fn decodeEvent(arena: std.mem.Allocator, raw: matrix.sync.RawEvent) error{OutOfMemory}!?matrix.Event {
    const decoded = raw.decode(arena) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEvent => return null,
    };
    return decoded.value;
}

fn Router(comptime commands: anytype) type {
    const names = std.meta.fieldNames(@TypeOf(commands));
    const has_help = names.len != 0 and !@hasField(@TypeOf(commands), "help");
    return struct {
        fn runCommand(self: *Bot, ctx: *Context, message: Message) RunError!bool {
            if (!std.mem.eql(u8, message.msgtype, "m.text") and !isNotice(message.msgtype)) return false;
            const content = if (ctx.relation == .edit) ctx.relation.edit.new_content else field(ctx.event.raw, "content");
            const invocation = command_line.find(self.options.prefix, self.client.session.user_id, message.body, string(field(content, "formatted_body"))) orelse return false;
            const is_help = has_help and std.mem.eql(u8, invocation.name, "help");
            const known = is_help or inline for (names) |name| {
                if (std.mem.eql(u8, invocation.name, name)) break true;
            } else false;
            if (!known) return false;
            // Anyone between the sender and the bot can write plaintext, so there it proves no sender.
            if (self.client.store.room(ctx.room_id) == null) return false;
            if (!ctx.was_encrypted and self.isEncrypted(ctx.room_id)) {
                log.warn("ignored a plaintext command in an encrypted room", .{});
                return false;
            }

            var access: Access = .{ .bot = self, .ctx = ctx, .timeout = matrix.HttpClient.default_timeout.toDeadline(self.io) };
            if (is_help) {
                switch (command_line.parse(struct {}, invocation.arguments)) {
                    .arguments => self.answer(ctx, "help", try helpText(&access, ctx)),
                    .failed => |failure| self.answer(ctx, "usage", try command_line.usageAlloc(struct {}, ctx.allocator, ctx.prefix, "help", failure)),
                }
                return true;
            }
            inline for (names) |name| if (std.mem.eql(u8, invocation.name, name)) {
                const command = @field(commands, name);
                if (!try access.allows(command)) {
                    // A repeated run can decide otherwise, and its handler must not reuse this transaction ID.
                    ctx.actions = 2 << 32;
                    self.answer(ctx, "denial", "You are not allowed to run this command, or I could not check it.");
                    return true;
                }
                const Args = command_line.Arguments(command.run);
                switch (command_line.parse(Args, invocation.arguments)) {
                    .arguments => |args| self.call(ctx, name ++ " command", @as(?*const fn (*Context, Args) anyerror!void, command.run), args),
                    .failed => |failure| self.answer(ctx, "usage", try command_line.usageAlloc(Args, ctx.allocator, ctx.prefix, name, failure)),
                }
                return true;
            };
            unreachable; // `known` found it.
        }

        fn helpText(access: *Access, ctx: *const Context) RunError![]const u8 {
            var out: std.Io.Writer.Allocating = .init(ctx.allocator);
            inline for (names) |name| {
                const command = @field(commands, name);
                if (try access.allows(command)) {
                    const help = if (@hasField(@TypeOf(command), "help")) ": " ++ command.help else "";
                    out.writer.print("\n{s}{s}", .{ ctx.prefix, comptime command_line.syntax(command_line.Arguments(command.run), name) ++ help }) catch return error.OutOfMemory;
                }
            }
            if (out.written().len == 0) return "There are no commands that you can use.";
            return std.mem.concat(ctx.allocator, u8, &.{ "Commands you can use:", out.written() });
        }
    };
}

/// The `timestamp` of an event that is not decoded yet.
fn sentAt(arena: std.mem.Allocator, raw: matrix.sync.RawEvent) error{OutOfMemory}!?i64 {
    return timestamp(try decodeEvent(arena, raw) orelse return null);
}

/// When the server of the sender says that it was sent.
fn timestamp(event: matrix.Event) ?i64 {
    const sent = field(event.raw, "origin_server_ts") orelse return null;
    if (sent != .number_string) return null; // How `RawEvent.decode` returns numbers.
    return std.fmt.parseInt(i64, sent.number_string, 10) catch null;
}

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
