# Guide

How to use each part of the SDK. For installation and a first program, see the [README](../README.md).

[Bots](#bots) · [Examples](#examples) · [Sync](#sync) · [Storage](#storage) · [Rooms](#rooms) · [Send text](#send-text) · [Encryption](#encryption) · [Media](#media) · [Relations](#relations) · [Spaces](#spaces) · [Room directory](#room-directory) · [Profiles](#profiles) · [Devices](#devices) · [Search, push rules and calls](#search-push-rules-and-calls) · [HTTP retries](#http-retries) · [Protocol](#protocol)

## Bots

The Experimental `matrix_bot` module runs a bot with an access token. Its API can change in any version. If you are new to it, start with [Build a bot](bots.md), which goes from an empty project to a first command and compares Discord with Matrix. This section is the reference. This bot echoes incoming messages that pass the default filters.

```zig
const std = @import("std");
const bot = @import("matrix_bot");

pub fn run(allocator: std.mem.Allocator, io: std.Io, url: []const u8, token: []const u8) !void {
    try bot.run(allocator, io, .{
        .base_url = url,
        .access_token = token,
        .handlers = .{ .message = echo },
    }, .{});
}

fn echo(ctx: *bot.Context, message: bot.Message) !void {
    try ctx.reply(message.body);
}
```

`Handlers` also has `reaction`, `reaction_removed`, `choice`, `poll_ended`, `member`, `invite` and `event`, which receives timeline events that pass the filters. Reaction removals require a known room version and a cached reaction. The bot remembers up to 4096 reactions with keys up to 256 bytes each. Handlers run one at a time. If one returns an error, the bot logs its name and continues. Copy any event data you need after the handler returns. A slow handler delays the next sync and shutdown. Pass your own state as `user_data` and read it with `ctx.userData(T)`.

The bot ignores its own events, notices and edits unless `own_events`, `notices` or `edits` is set. It skips messages from before it started or joined a room. By default it accepts no [invite](#bot-invites).

`reply` sends a notice in the thread of the event. See [Bot actions](#bot-actions) for the others.

`run` waits and tries again when the network or the server fails. It returns when the server rejects the token or refuses a request for good. To stop it, start it with `io.concurrent` and cancel the future: `run` then returns `error.Canceled`, after an active handler has finished.

The last argument holds the [commands](#bot-commands) of the bot, or `.{}` for none. `run` keeps its state in memory only, so events sent while the bot is stopped are lost.

To recover them, keep the state in a [SQLite database](#storage). Enable the `sqlite` build option, import `matrix_bot` and `matrix_sqlite`, and replace `run`:

```zig
try bot.runWithStore(allocator, io, .{
    .base_url = url,
    .access_token = token,
    .handlers = .{ .message = echo },
    .max_recovered_age_ms = 10 * 60 * 1000,
}, .{}, matrix_sqlite.Store, "bot.db");
```

- The first run skips the history, like `run`. Later runs resume from the last saved sync, handle what is left of it and then continue.
- When the server leaves events out of a sync, the bot fetches them and handles them in order before the newer ones. It goes back at most to its own join.
- Recovered events older than `max_recovered_age_ms` are skipped, 5 minutes by default, so that the bot does not answer old commands. This applies to what a run finds in the database, to the first sync after a start or a failed request, and to rooms with missing events. Other live events have no age limit. The time comes from the server of the sender and can be wrong. Null recovers everything.
- The bot records completion after the handlers return, even if a handler returned an error. A crash before that write can repeat the event, including handlers that already returned (at-least-once delivery within the age limit). A repeated [action](#bot-actions) reuses its transaction ID when the handler takes the same actions in the same order. Make other effects safe to repeat.
- The bot logs a warning and skips a gap if the server refuses access, omits the pagination token, stops making progress or repeatedly returns invalid responses or server errors. Rate limits and network outages can delay recovery for longer.
- `reaction_removed` still knows only the reactions of the current run.

If the database fails, `runWithStore` returns `error.StorageFailed` and the log has the reason. The next start continues from the last saved state. A database belongs to one user and device, so a new login needs a new file or the same device ID. Only one bot may use it at a time.

The database is **not encrypted**. It contains the messages of all unencrypted rooms of the bot and its [data](#bot-data), and is never pruned. It never contains the access token. Keep it in a directory that only the user of the bot can access, on an encrypted disk if needed.

### Bots in encrypted rooms

`run` and `runWithStore` can neither read nor answer encrypted rooms. `runWithEncryption` can, with the same handlers, commands and actions. Enable the build options `sqlite` and `crypto`, link the library as in [Encryption](#encryption), import `matrix_crypto` and replace `runWithStore`:

```zig
try bot.runWithEncryption(allocator, io, .{
    .base_url = url,
    .access_token = token,
    .handlers = .{ .message = echo },
}, .{}, matrix_sqlite.Store, "bot.db", matrix_crypto, .{
    .path = "bot-keys",
    .passphrase = passphrase,
    .decrypted_data = .refuse,
});
```

- Give the bot its own login and use its device nowhere else. Keep the directory and its passphrase as long as the access token. If you lose them, see [Bot identity and recovery](#bot-identity-and-recovery).
- Encrypted messages stay encrypted in the database. `decrypted_data` decides whether your handlers may write there in encrypted rooms. With `.refuse`, `put`, `schedule` and `startPoll` return `error.UnencryptedStorage`. So does `schedule` for a room that the bot has not joined, because it cannot check that room. With `.store_unencrypted`, values, polls and votes are **readable in the database**. Going back to `.refuse` does not remove them.
- If the key of an event is missing, the bot handles the event when the key comes, even after a restart and after newer events. It does not ask other devices for the key. It gives up after `max_recovered_age_ms`, or if the event is redacted or the bot leaves the room. At most 1024 events wait, 128 of them per room.
- Plaintext commands, votes and choices do not count in encrypted rooms. Other handlers still receive plaintext events: check `ctx.was_encrypted` before you act on one.
- Element sends reactions unencrypted, also in encrypted rooms, so its users cannot answer `offerChoices` there. Use a command or a poll.
- **By default the bot accepts every device of a user**, so the homeserver of a user could send commands in their name. [Choose who the bot trusts](#who-the-bot-trusts) to change that.
- To detect repeated messages, the bot keeps a small row for each encrypted message it has read. They are never deleted, so the database grows with the traffic.
- If the crypto store fails, the bot returns `error.EncryptionFailed`, and the log has the reason.

### Bot identity and recovery

A new bot has keys for its device only. Give it a cross-signing identity, so that users can verify the bot and a new device can replace a lost one. Run this once, from a separate command, while the bot is stopped:

```zig
const encryption: bot.EncryptionOptions = .{ .path = "bot-keys", .passphrase = passphrase, .decrypted_data = .refuse };

try bot.setUpIdentity(allocator, io, options, matrix_crypto, encryption, .{
    .recovery_key = .{ .create = saveKey },
    .password = password, // Null if the homeserver does not ask for it.
});

fn saveKey(user_data: ?*anyopaque, recovery_key: []const u8) !void {
    // Store it in a password manager or a private file, never beside `bot-keys` and never in a log.
}
```

Pass the same `options` and `encryption` as to `runWithEncryption`, which needs no further setting. The identity stays in the key directory across restarts, and the running bot backs up new room keys.

- **Nothing is replaced.** If the account has an identity, backup or recovery key from another client, the call returns `error.IdentityExists`, `BackupExists` or `RecoveryKeyExists`. If you have the recovery key, use `recoverIdentity`. You can then call `setUpIdentity` with `.existing = recovery_key` to add a missing backup. If the key description lacks the IV or MAC needed to check the key, setup returns `error.NoRecoveryKey` before writing any secrets.
- **Keep each saved key until recovery is confirmed.** Retrying setup can call the callback again. `RecoveryKeyExists` means the account already has a default key. It does not identify which key is in use.
- **`BackupExists` after a failed setup.** If the answer to the new backup was lost, or the process ended before `saveKey` ran, the account has an empty backup that nobody can open, and no recovery key for it. If you are sure that no other client made it, delete it with `matrix_crypto.Client.deleteBackup` and repeat the setup. This deletes the room keys in the backup for every device of the account.
- **Do not stop the call.** If the process ends between sending a new identity and the answer, its keys can be lost. `setUpIdentity` then returns `IdentityExists`. Reset the identity in another client, such as Element, and use the recovery key that it gives you.
- **Authentication.** Only a password works. If the homeserver wants another step, the call returns `error.AuthenticationRequired`. If an answer is lost, the call sends the same identity again without the password, and gives the password again only if the homeserver asks. Set up the identity in another client of the account and use `recoverIdentity`.

If the key directory or its passphrase is lost:

1. Log in again to get a **new device** and access token. Never reuse the old device: other clients refuse its new keys.
2. Choose a new key directory and a new database, because both belong to one device.
3. Call `recoverIdentity` with the recovery key, then start the bot:

```zig
const recovered = try bot.recoverIdentity(allocator, io, options, matrix_crypto, encryption, recovery_key);
```

4. Log out the old device.

The new device is signed by the same identity, so users who verified the bot need to do nothing. The bot recognizes their identities only if the server returns them with the bot's signatures.

**Use `.verified_users` after recovery and call `verifyUser` again for important users.** A fresh key directory has no record of earlier verifications. If a user reset their identity before the first query or the server omits the signature, only `.verified_users` rejects the unverified identity.

The rest of the old database is lost: values, schedules, open polls and what the bot had not handled yet. `recovered.backup` tells whether there was a backup. One over 16 MiB returns `error.BackupTooLarge` after the identity is recovered. The bot can run without those keys, but it then relies on the homeserver to say which rooms are encrypted until it gets new keys for them.

**The bot does not read old messages with the recovered keys.** They are in a separate store, `restored` in the key directory, and only tell the bot which rooms are encrypted. Otherwise a homeserver could deliver an old command again, and the new database does not know that it already ran. So encrypted messages from before the new device get no answer. New ones work once the sender's client shares its room key with the new device. To read the history, use another client with the recovery key.

**If only the database is lost, replace the device too**, with the steps above. The database remembers which encrypted messages the bot has read. With a new database and the old key directory, a homeserver can make the bot run old commands again, and nothing detects that. The same applies to an older copy of the database.

Without the recovery key, nobody can recover the identity. Reset it in another client, and have users verify the bot again.

### Who the bot trusts

`EncryptionOptions.senders` decides which encrypted events the bot accepts. Others reach no handler, and count as no command, vote or choice:

| Policy | Accepts | Homeserver risk |
| --- | --- | --- |
| `.any_device`, the default | every device of the sender | The server can add a device. |
| `.signed_devices` | devices that their owner has signed, as Element does when a login is verified | The server can replace an unverified identity. |
| `.verified_users` | signed devices of users that you verified | The server can withhold messages or delay notice of a device removal or identity reset. |

For the last one, the bot needs an identity. Verify each user while the bot is stopped:

```zig
try bot.verifyUser(allocator, io, options, matrix_crypto, encryption, "@alice:example.org", master_key);
```

`master_key` is the public master key of the user in unpadded base64. Get it from the user, not from a homeserver. If the homeserver shows another one, the call returns `error.WrongMasterKey` and signs nothing. There is no function to withdraw a verification. The bot cannot compare emojis or scan codes.

- While the key directory retains the previous verification, every policy rejects a reported identity reset, even for old room keys. Verify the new identity before accepting the user again.
- The two strict policies need the sending device to exist and to be signed when the bot handles the event. They refuse a late message from a device that the user has logged out.
- While the devices of a sender can be out of date, for example because their homeserver is down, the event waits under the strict policies, and for verified users under every policy. It is lost after `max_recovered_age_ms`. If you use `matrix_crypto` directly, `Machine.isUserOutdated(user_id)` also reports pending updates during federation backoff. It returns false for untracked users, so a false result alone cannot establish trust.
- The bot does not answer a refused event later. After `verifyUser` it accepts a user from their next room key on. In Element, `/discardsession` makes a new one at once.
- The policy does not cover plaintext events. Check `ctx.was_encrypted` in handlers that act on messages.
- It does not limit who can read the bot. Its messages go to every device in the room.

### Bot actions

A handler or command answers and changes rooms with the functions of its `Context`:

```zig
fn deploy(ctx: *bot.Context, _: struct {}) !void {
    try ctx.reply("Deploying...");
    const progress = ctx.lastEventId().?;
    // ...
    try ctx.edit(ctx.room_id, progress, .{ .msgtype = .notice, .body = "Deployed." });
    try ctx.send("!news:example.org", .{ .body = "A new version is out." });
    try ctx.react("✅");
}

fn chart(ctx: *bot.Context, _: struct {}) !void {
    const source = try ctx.upload(ctx.room_id, png, .{ .content_type = "image/png" });
    try ctx.sendMedia(ctx.room_id, .{ .msgtype = .image, .body = "chart.png", .source = source });
}
```

| Action | Effect |
| --- | --- |
| `reply(body)` | Answers with a notice that mentions the sender, in the thread of the event |
| `react(key)` | Reacts to the event |
| `send(room_id, message)` | Sends an `m.text`, or another `msgtype`, to a joined room |
| `edit(room_id, event_id, message)` | Replaces a text message of the bot and notifies nobody |
| `redact(room_id, event_id)` | Removes the content of an event |
| `upload(room_id, bytes, options)` | Uploads a file for that room and returns its source |
| `sendMedia(room_id, content)` | Sends an uploaded image, file, audio or video to a joined room |

[Room actions](#bot-room-actions) create and change rooms. `startPoll` and `offerChoices` ask the users, see [Bot polls and choices](#bot-polls-and-choices).

After an edit or a reaction, `reply` and `react` refer to the original message. For HTML and mentions in `send` and `edit`, pass `text.message(.text)` of a [`matrix.FormattedText`](#send-text). `send` and `sendMedia` do not post into threads.

`lastEventId()` returns the ID of the event that the last action sent. Copy it to use it after the handler. If an action returns `error.RequestFailed`, `lastFailure()` holds the HTTP status and the Matrix error code.

- The bot repeats these actions after a rate limit or another transient failure, for up to 30 seconds in total (5 minutes by default for uploads). It gives up at once if the server asks for a longer delay. It repeats an upload only after a rate limit, because the server may have stored it after any other failure. `matrix.rooms` functions make a single attempt.
- A transaction ID depends on the event and on the number of actions before it. If a handler runs again after a crash and takes the same actions, the server recognizes them. If it takes others, the server can mistake a new message for an old one. An upload has no transaction ID, so it is stored again.
- Without [`runWithEncryption`](#bots-in-encrypted-rooms), encrypted rooms receive nothing: actions return `error.EncryptedRoom`, and `upload` checks the room before each attempt. With it, `upload` encrypts the file if the room is encrypted, so send it to that room only. If the server does not say whether the room is encrypted, they fail too. Only `redact` works there, because Matrix never encrypts redactions.
- An `invite` handler can only `upload`. An invite has no event ID, so `reply` and `react` return `error.NotJoined` and the others `error.MissingEventId`.

### Bot room actions

This command creates a room. If the outcome is unknown, or the command ran before, it tells the admins which room to check:

```zig
fn create(ctx: *bot.Context, args: struct { name: []const u8 }) !void {
    // Unique to this message, and the same if the handler runs again.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(ctx.event_id.?, &digest, .{});
    const alias = std.fmt.bytesToHex(digest, .lower);
    const room_id = ctx.createRoom(.{ .name = args.name, .room_alias_name = &alias }) catch |err| {
        const found = try ctx.findRoom(&alias) orelse return err;
        return ctx.send("!admins:example.org", .{ .body = found });
    };
    try ctx.send(room_id, .{ .body = "Welcome" });
    try ctx.setUserLevel(room_id, ctx.sender, 50);
    try ctx.invite(room_id, ctx.sender);
    try ctx.react("✅");
}
```

| Action | Effect |
| --- | --- |
| `createRoom(request)`, `createSpace(request)` | Creates a room or Space from a `matrix.rooms.CreateRequest` and returns its ID |
| `findRoom(alias_name)` | Returns the ID of the room that this alias names now, or null. The bot must have created it and be in it. |
| `invite(room_id, user_id)` | Invites a user |
| `kick(room_id, user_id, reason)`, `ban(room_id, user_id, reason)` | Removes a user. The reason can be null. |
| `setName(room_id, name)`, `setTopic(room_id, topic)` | Changes the name or topic |
| `setAvatar(room_id, source)` | Changes the avatar to an image from `upload` |
| `setUserLevel(room_id, user_id, level)` | Changes one power level and keeps the other content |
| `moveRoom(room_id, .{ .from = space_id, .to = space_id })` | Moves a room or Space from one Space to another |

The homeserver checks whether the bot may do this. If it refuses, the action returns `error.RequestFailed`. Protect such commands with [permissions](#bot-permissions), because everyone who can run them acts with the rights of the bot.

- A room works with all actions as soon as `createRoom` or `findRoom` returns its ID. If the server encrypts new rooms, messages and uploads need [`runWithEncryption`](#bots-in-encrypted-rooms).
- Only a rate limited request is repeated, except as described for `createRoom` below, for up to 30 seconds in total. After any other failure the server may have acted, and a second request could undo what someone did since.
- `error.CreationUnknown` means that the room may exist, for example after a timeout. Do not create it again. Set `room_alias_name` and call `findRoom`. Without an alias, look for the room after the next syncs. With `invite`, `initial_state` or `power_level_content_override` in the request, any error of the server is unknown too, even a rate limit, and nothing is repeated, because Synapse applies them after it stored the room. Prefer the `invite` action.
- A handler that runs again after a crash creates again. With an alias the server refuses that and `findRoom` returns the first room if the alias still names it. Without one there are two rooms.
- `findRoom` proves what the alias names now, that the bot created that room, and that the bot is in it. It does not prove that this alias belonged to the room when the bot created it. Others can take an alias or point it at another room of the bot. Never invite a user or give them power because of the alias alone, and never look up an alias that a user chose for that purpose.
- To recognize the room for certain, put your own ID of the request into `creation_content`, for example `{"org.example.request":"$event"}`. After `findRoom`, read `m.room.create` with `matrix.rooms.getState` and compare it. That content never changes, apart from a redaction, which can remove the ID.
- `findRoom` returns `error.NotOwnRoom` if someone else created the room, or the bot is not in it. After a timeout the server can still be working, so null or this error can come too early.
- `setUserLevel` returns `error.RoomCreator` for the creators of a room from version 12 on, whose level cannot change. It returns `error.UnknownCreators` if it cannot tell who they are. A change that someone else makes in the same moment can be lost.
- `moveRoom` first checks that the bot is in both Spaces and that the new one is a Space. It adds the room to the new Space before it removes it from the old one. `error.PartialMove` means that the room may still be in both. Call `moveRoom` again to finish. It keeps the `m.space.parent` and the join rule of the room, so a rule that names the old Space still admits its members.
- The server can read names, topics and avatars, also of encrypted rooms.

### Bot commands

Pass a table of commands as the last argument of `run`, or as the fourth of `runWithStore`. This bot answers `!ping` and `!echo 2 hello`:

```zig
const std = @import("std");
const bot = @import("matrix_bot");

const commands = .{
    .ping = .{ .run = ping, .help = "Check that the bot is alive" },
    .echo = .{ .run = echo, .help = "Repeat a text" },
};

pub fn run(allocator: std.mem.Allocator, io: std.Io, url: []const u8, token: []const u8) !void {
    try bot.run(allocator, io, .{ .base_url = url, .access_token = token }, commands);
}

fn ping(ctx: *bot.Context, _: struct {}) !void {
    try ctx.reply("pong");
}

fn echo(ctx: *bot.Context, args: struct { times: u4, text: bot.Rest }) !void {
    for (0..args.times) |_| try ctx.reply(args.text.text);
}
```

The fields of the struct are the arguments, in order. The compiler checks the table.

| Type | Accepts |
| --- | --- |
| `[]const u8` | One word, or text in double quotes such as `"Team room"` |
| An integer | A decimal number that fits the type |
| `bool` | `true` or `false` |
| An enum | The exact name of a value |
| `matrix.UserId`, `matrix.RoomId` | A valid ID |
| `bot.Rest`, last only | The rest of the line as written, quotes included |

An optional type or a default value makes an argument optional. Only optional arguments can follow it.

An argument that starts with a double quote runs to the next double quote, which a space or the end must follow. There are no escapes. All other characters, including quotes inside a word, stand for themselves. Spaces, tabs and line breaks separate arguments.

If the arguments are wrong, the bot replies with the reason and the usage, without repeating what the user wrote. Arguments are valid until the function returns.

A command starts with `Options.prefix`, `!` by default, or with a mention of the bot and a space, as in `@bot:example.org ping`. A colon or comma can follow the mention. A display name works when the formatted message starts with a matching `matrix.to` link to the bot. A leading mention takes precedence over an overlapping prefix.

A message that runs a command, or gets a usage error, does not reach the `message` handler, but still reaches `event`. A denied command does not reach `message` either. Unknown commands do. The filters for own events, notices and edits apply to commands too. A plaintext command in a room known to be encrypted does not run, because anyone between the sender and the bot could have written it.

`!help` lists the commands that the sender can use, with their arguments and `help` texts. A table with its own `help` command replaces it, and a bot without commands has none.

### Bot permissions

Without a requirement, everyone in the room can run a command. Add requirements to its entry in the table. The sender must meet all of them:

```zig
const commands = .{
    .create = .{ .run = create, .help = "Create a room", .min_level = 50 },
    .archive = .{ .run = archive, .min_level = 100, .level_room = "!space:example.org" },
    .submit = .{ .run = submit, .member_of = "!team:example.org" },
    .stop = .{ .run = stop, .users = &.{"@alice:example.org"} },
    .deploy = .{ .run = deploy, .allow = isOnCall },
};

fn isOnCall(ctx: *const bot.Context) !bool {
    return ctx.userData(State).isOnCall(ctx.sender);
}
```

| Field | The sender must |
| --- | --- |
| `min_level` | have joined the room and have at least this power level there. Creators pass every level from room version 12 on. |
| `level_room` | meet `min_level` in this room, such as a Space, instead of the room of the command |
| `member_of` | have joined this room |
| `users` | be one of these user IDs, compared exactly |
| `allow` | get `true` from this function, which runs last. It cannot reply. If it returns an error, the bot logs the name and denies the command. |

The values are compile-time constants, and the compiler refuses invalid IDs and unknown fields. For IDs known only at run time, use `allow`.

The bot must have joined the rooms that it checks. It asks the homeserver for the membership and the power levels each time, because sync leaves out members and a saved state can be old. If an answer or the state of a room is missing or malformed, or the room version is unknown, the bot denies the command. A command recovered after a restart needs the permission that the sender has then. A slow homeserver can delay the other events by up to 30 seconds per command.

The bot answers a denied command with a notice, before it looks at the arguments. `!help` uses the same checks, so it hides these commands. It also calls each `allow` function whose other requirements are met, so these functions must have no side effects.

### Bot polls and choices

A bot can run a poll with a deadline, or let a user choose by reaction. These two commands do both:

```zig
fn lunch(ctx: *bot.Context, _: struct {}) !void {
    try ctx.startPoll(ctx.room_id, .{
        .question = "Lunch?",
        .answers = &.{ .{ .id = "pizza", .text = "Pizza" }, .{ .id = "soup", .text = "Soup" } },
    }, 10 * 60 * 1000);
}

fn pollEnded(ctx: *bot.Context, result: bot.PollResult) !void {
    switch (result.winners.len) {
        0 => try ctx.reply("Nobody voted."),
        1 => try ctx.reply(result.winners[0].text),
        else => try ctx.reply("It is a tie."),
    }
}

fn clean(ctx: *bot.Context, _: struct {}) !void {
    try ctx.reply("Really clean up?");
    try ctx.offerChoices(ctx.room_id, ctx.lastEventId().?, .{
        .keys = &.{ "✅", "❌" },
        .user = ctx.sender,
        .duration_ms = 60 * 1000,
    });
}

fn chosen(ctx: *bot.Context, choice: bot.Choice) !void {
    try ctx.reply(if (choice.index == 0) "Cleaning up." else "Canceled.");
}
```

Set the handlers with `.handlers = .{ .poll_ended = pollEnded, .choice = chosen }`. All polls and menus share them. To tell them apart, copy `lastEventId()` of the poll, or the ID of the message with the menu, into your own state. Compare it with `ctx.event_id` in `poll_ended` and with `choice.target` in `choice`.

**Restarts.** `run` forgets polls and menus when it returns: the poll stays open for the users, and nobody gets a result. `runWithStore` keeps open polls with their votes and deadlines. If one expired while the bot was stopped, the bot first recovers the missed votes and redactions and then ends it. For that it reads the history of the room back to the start of the poll, which can take many requests in a busy room. Menus exist only in memory, with a database too, so after a restart a choice arrives as an ordinary `reaction`.

**Crashes.** A crash while the bot ends a poll repeats the end and `poll_ended` at the next start, with the same transaction IDs. Votes recovered in between can change the result that the handler gets, but not an end that was already sent. If the bot crashes after it sent a poll and before it saved it, only a repeated handler finds the poll again, so over `max_recovered_age_ms` the poll stays open for the users. If 256 polls are open when a handler runs again after a crash, `startPoll` returns `error.TooManyOpen` even for a poll that it already started. That poll stays and still ends at its deadline. The failed call uses no transaction ID, so messages that the handler sends after it get other IDs than before and can appear twice.

At the deadline of a poll the bot sends the end of the poll and then calls `poll_ended`. There, `reply` answers the poll.

- The latest response of each user counts, as in `matrix.polls.count`. An invalid selection cancels the previous vote. A redacted vote gives way to the one before it, for up to 8 votes per user. Redacting the poll cancels it without a result.
- Votes sent after the deadline do not count, going by the clocks of the servers. Votes that reach the homeserver after the bot closed the poll do not count either.
- The bot counts what sync delivers. `run` misses votes that the server leaves out of a limited timeline. `runWithStore` also counts recovered votes over `max_recovered_age_ms`, unless the server refuses to return them.
- The bot ignores an end that a moderator sends. It ends the poll again at the deadline and counts the votes until then.
- `is_closed` is false if the server refused the end of the poll. Clients then still show the poll as open.
- The end contains an English text with the result, for clients without polls.
- One poll counts up to 4096 voters. The bot ignores the votes of others and logs a warning. Up to 256 polls can be open.

A menu takes one choice and then closes. Without `user`, the first person in the room to choose decides for all, so set `user` for anything that only one person may confirm. Reactions from other users, with other keys or after the deadline go to the `reaction` handler. After the deadline the menu closes without a call. Redacting the message closes it too. `offerChoices` sends one request per key, for up to 20 keys. If one fails, no menu is open, but the reactions sent before stay. Up to 1024 menus can be open.

A deadline is also met in a quiet room, because the bot shortens its sync request. A slow handler, a failed sync or a lost connection delays it. The bot always syncs once more after the deadline, so that votes and choices sent in time are not lost.

In encrypted rooms both actions need [`runWithEncryption`](#bots-in-encrypted-rooms), and `startPoll` also `.store_unencrypted`. If a room becomes encrypted later, plaintext votes and choices no longer count, and without `runWithEncryption` the result is not sent to the room.

### Bot data

Handlers and commands can keep values with `ctx.data(namespace)`. This bot counts the messages of each user in each room, and `!count` shows the result:

```zig
const Count = struct { messages: u32 = 0, last_event: []const u8 = "" };

const commands = .{ .count = .{ .run = showCount, .help = "Show how many messages you sent" } };

fn countMessage(ctx: *bot.Context, _: bot.Message) !void {
    const counts = ctx.data(ctx.room_id);
    const old = try counts.get(Count, ctx.sender) orelse Count{};
    // After a crash the bot can handle the same event again.
    if (std.mem.eql(u8, old.last_event, ctx.event_id.?)) return;
    try counts.put(ctx.sender, Count{ .messages = old.messages + 1, .last_event = ctx.event_id.? });
}

fn showCount(ctx: *bot.Context, _: struct {}) !void {
    const count = try ctx.data(ctx.room_id).get(Count, ctx.sender) orelse Count{};
    try ctx.reply(try std.fmt.allocPrint(ctx.allocator, "{d} messages", .{count.messages}));
}
```

> [!WARNING]
> With `runWithStore` the values are saved in the database, which is **not encrypted**. Never keep tokens, passwords or keys there. A deleted value can stay readable in the file until SQLite uses its space again.

| Function | Effect |
| --- | --- |
| `get(T, key)` | Returns the value, or null if there is none. `error.UnreadableValue` means that there is one that is not a `T`. Replace it with `put` or remove it with `delete`. |
| `put(key, value)` | Adds or replaces the value. After an error the old value stays. |
| `delete(key)` | Removes the value, if there is one. |

**Scope.** A value belongs to one namespace and key, and all handlers, rooms and users share it. For a value per room or user, use the room or user ID as the key or namespace, as above. Any bytes are safe, so a name from a message cannot reach another namespace or the data of the SDK, such as its decisions about invites. It can still name any key of the same namespace, so check who may change what.

**Lifetime.** `run` keeps the values in memory until it returns. `runWithStore` keeps them until you delete them, for the user and device of the database. Nothing is deleted by itself, not even when the bot leaves a room, so limit how much users can add. What `get` returns is a copy that is valid until the handler returns. `put` copies the value.

**Crashes.** With a database, each `put` and `delete` is on disk when it returns, on its own and before the event counts as handled. An error or a crash later in the handler does not undo it, and several writes are not one transaction. After a crash the handler can run again and then sees what it wrote. Keep what belongs together in one value, and store the event ID in it to count each event once.

- Values are stored as JSON. `get` ignores fields that `T` lacks, and fields with a default can be missing, so you can add such fields to a struct later. If a field cannot be decoded as the requested type, `get` returns `error.UnreadableValue`.
- A namespace and a key can each have up to 1024 bytes, and the JSON of a value up to 1 MiB. Longer ones, and numbers without a JSON form such as infinity, return `error.InvalidRequest`.
- If the database fails, the functions return `error.StorageFailed`. If a data operation runs out of memory with `runWithStore`, it returns `error.OutOfMemory`. In either case the bot stops after the event, even if the handler ignores the error, and handles the event again at the next start, unless it is over `max_recovered_age_ms` by then. An ended poll and a due [schedule](#bot-schedules) are repeated without that limit.
- Use `ctx.data` only while the handler runs. An `allow` function can read values, but must not change them.

Polls, menus and schedules are not part of this data, and no namespace or key can reach them.

### Bot schedules

A bot can run a handler at a later time, once or repeatedly. These commands set, repeat and cancel a reminder:

```zig
const commands = .{
    .remind = .{ .run = remind, .help = "Remind the room in some minutes" },
    .daily = .{ .run = daily, .help = "Remind the room every day from now on" },
    .forget = .{ .run = forget, .help = "Cancel a reminder" },
};

fn remind(ctx: *bot.Context, args: struct { minutes: u16, text: bot.Rest }) !void {
    const now_ms = std.Io.Clock.real.now(ctx.io).toMilliseconds();
    try ctx.schedule(ctx.room_id, args.text.text, args.text.text, .{ .at_ms = now_ms + @as(i64, args.minutes) * 60_000 });
}

fn daily(ctx: *bot.Context, args: struct { text: bot.Rest }) !void {
    try ctx.schedule(ctx.room_id, args.text.text, args.text.text, .{
        .at_ms = std.Io.Clock.real.now(ctx.io).toMilliseconds(),
        .every_ms = 24 * 60 * 60 * 1000,
        .catch_up = .{ .within_ms = 60 * 60 * 1000 }, // Better never than hours late.
    });
}

fn forget(ctx: *bot.Context, args: struct { text: bot.Rest }) !void {
    const found = try ctx.cancelSchedule(ctx.room_id, args.text.text);
    try ctx.reply(if (found) "Canceled." else "There is no such reminder.");
}

fn due(ctx: *bot.Context, scheduled: bot.Scheduled) !void {
    try ctx.send(ctx.room_id, .{ .body = try scheduled.data([]const u8) });
}
```

Set the handler with `.handlers = .{ .scheduled = due }`. All schedules share it, and `scheduled.id` tells them apart. The second argument of `schedule` is the ID and the third any value with a JSON form, up to 16 KiB. A schedule belongs to a room and an ID, so another one with the same two replaces it. There is no event to answer, so use `send` instead of `reply`.

> [!WARNING]
> With `runWithStore` schedules and polls are saved in the database, which is **not encrypted**. Never put tokens, passwords or keys into them.

`run` forgets schedules when it returns. `runWithStore` continues them after a restart. `catch_up` decides about times that passed while the bot was stopped, offline or busy:

| `catch_up` | Effect |
| --- | --- |
| `.once` | Runs one time for all missed times. This is the default. |
| `.all` | Runs for each missed time, oldest first, with a sync between two of them. |
| `.{ .within_ms = n }` | Runs only for the latest time, and only up to `n` milliseconds late. Allow a few seconds, because the bot is always a little late. |

- **Accuracy.** The bot shortens its sync request to the next time, and runs what is due after that sync and its events. An event can therefore still cancel a missed schedule. A slow handler or a lost connection delays it. The bot notices a change of the system clock within 30 seconds.
- **Intervals.** `every_ms` counts from `at_ms`, not from when the handler ran, and is at least 1000. A day is always 24 hours, also when daylight saving time starts or ends.
- **Crashes.** The bot records that a time is done after the handler returns, even if it returned an error. A normal stop waits for that. After a crash in between, the handler runs again. With `.once` and `.all` that is for the same time, so its messages have the same transaction IDs, and a homeserver that still remembers those does not repeat them. With `within_ms` it runs for the latest time by then, or not at all. A later time is another occurrence with other transaction IDs, so messages that the interrupted handler already sent for the earlier one can be followed by similar ones. Homeservers forget them after a while, so a message can appear twice after a long break. Other effects, such as `createRoom`, are not protected.
- **Replacement.** `schedule` and `cancelSchedule` take effect at once, also for the schedule whose handler runs. If the bot then crashes before the handler ends, the rest of the handler is not repeated, so replace a schedule at the end of its handler.
- **Limits.** Up to 4096 schedules can wait, with IDs of up to 256 bytes. Only handlers can add them. Limit how many a user can create. A handler that runs again after a crash replaces its schedule and needs no free place. Without a `scheduled` handler they wait in the database. If `scheduled.data` runs out of memory with `runWithStore`, the bot stops, and the next start runs the schedule again. Any other error of the handler counts as done.

### Bot invites

Set `Options.invites` to let the bot join the rooms it is invited to. The default is `.nobody`. To accept invites from some users:

```zig
.invites = .{ .users = &.{ "@alice:example.org", "@bob:example.com" } },
```

Or from everyone on one homeserver:

```zig
.invites = .{ .server = "example.org" },
```

The policy compares the full user ID of the sender, or the server name in it, exactly. Upper and lower case differ, a port is part of the name, and subdomains are other servers. An entry that is not a valid user ID or server name stops the bot at startup with `error.InvalidInvitePolicy`. Invites without a valid sender are skipped.

The bot decides once about each invite:

| Result | What happens when the server repeats the invite |
| --- | --- |
| The policy refuses it. The invite stays open, because the bot never declines it. | It stays refused, even if the policy has changed since. |
| The bot joined. | It does not join again. |
| The server refused the join for good, for example with status 403. | It does not try again. |
| The outcome is unknown or can change: a network failure, an unusable answer, status 408, 429 or 5xx. | It decides again and can send another join request. |

Matrix gives invites no ID, so the bot takes an invite as new only if another user sent it, or if a sync showed the bot in the room, as having left it or as knocking in between. To have an invite reconsidered, withdraw it while the bot runs and send a new one. If the same user withdraws and repeats an invite between two syncs, for example while the bot is stopped, the bot cannot tell and keeps its decision.

- With a database, decisions last across restarts. Without one, every start decides again on the invites that are still open.
- Within one decision, the bot repeats the join request only while the server limits the rate, for up to 30 seconds in total. After any other failure it logs a warning and continues without the room. It does not try again by itself, because the server may have joined the room anyway.
- A rejected token stops the bot. With a database, the next run decides about the invite.
- If a run with a database ends before it has decided, the next one waits for its first sync and then decides only if the invite is still open.

The `invite` handler sees every valid invite and every repetition, whatever the decision, after the bot tried to join. To accept others by your own rules, keep `.nobody` and call `matrix.rooms.join` with `ctx.client.http` and `ctx.client.session` there. If you also set a policy, first check that its `allows(ctx.sender)` returns false, or the bot joins twice.

## Examples

Compile all examples or run them individually:

```sh
zig build examples
zig build example-event
zig build example-discover -- matrix.org
zig build example-sync -- https://matrix.example.org @alice:example.org sync.db < access-token-file
zig build example-bot-ping -- https://matrix.example.org @alice:example.org < access-token-file
zig build example-bot-echo -- https://matrix.example.org bot.db @alice:example.org < access-token-file
zig build example-bot-team -- https://matrix.example.org team.db @alice:example.org < access-token-file
zig build example-bot-team-encrypted -Dcrypto=true # Prints its usage
```

- [examples/event.zig](../examples/event.zig) runs completely offline on synthetic JSON to show `parseJson` ownership, typed `Event` handling and malformed item isolation without printing message bodies.
- [examples/discover.zig](../examples/discover.zig) accepts a Matrix server name (for example `matrix.org`), runs HTTPS homeserver discovery with a finite deadline, and prints the normalized homeserver URL and sanitized versions. Pass only the server name. Avoid entering a full Matrix user ID because `zig build` can repeat the command and its arguments on failure.
- [examples/sync.zig](../examples/sync.zig) follows an account, saves it to a SQLite database and prints event counts. It reads the access token from stdin. Run it again with the same database to resume.
- [examples/bot_ping.zig](../examples/bot_ping.zig) is the smallest bot with typed commands: `!ping` and `!echo`. It keeps nothing on disk. The user in the last argument can invite it.
- [examples/bot_team.zig](../examples/bot_team.zig) creates rooms, saves notes and sends reminders, with permissions and a database. [Build a bot](bots.md#a-complete-bot) explains it.
- [examples/bot_team_encrypted.zig](../examples/bot_team_encrypted.zig) runs the same commands in [encrypted rooms](bots.md#encrypted-rooms) for one verified user, and sets up the identity of the bot. It needs `-Dcrypto=true`.
- [examples/bot_echo.zig](../examples/bot_echo.zig) answers each text message with a notice that repeats it. After the database, pass the users who can invite the bot, or one server name for all of its users. Without them it joins no room by itself. It reads the access token from stdin and resumes from the database. Give the bot its own account and access token, and keep the token file readable only by you (`chmod 600`). It does not answer in encrypted rooms, which need [`runWithEncryption`](#bots-in-encrypted-rooms).

## Sync

```zig
var client = matrix.SyncClient.init(allocator, &http, &session);
defer client.deinit();
while (running) {
    var outcome = try client.next(.{});
    defer outcome.deinit(allocator);
    switch (outcome) {
        .updated => |update| for (update.changes.rooms) |room| {
            // room.timeline holds new events. client.store.room(room.room_id) holds current state.
        },
        .failed => {}, // Check the reason and wait before the next call.
    }
}
```

Handle `update.response.batch().to_device` before calling `next` again, because the next request makes the server delete those messages. State is kept in memory, so without storage a restart begins with a new initial sync.

## Storage

The optional `matrix_sqlite` module saves each batch to a SQLite database. Enable it in your `build.zig`. Without the option your build neither downloads nor compiles SQLite.

```zig
const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize, .sqlite = true });
exe.root_module.addImport("matrix", sdk.module("matrix"));
exe.root_module.addImport("matrix_sqlite", sdk.module("matrix_sqlite"));
```

```zig
var db = try Store.open(io, allocator, path, .{ .user_id = user_id, .device_id = device_id });
defer db.close();
client.store = try db.load(allocator); // Right after SyncClient.init.

// For every updated outcome, before the next call:
try db.save(allocator, update.changes);
```

`save` is one transaction, so an interrupted process resumes from the last saved batch. If it fails, retry it or stop, but do not call `next`. Saved to-device messages stay in `db.toDevice` until `db.deleteToDevice`. Read history with `db.timeline`.

`db.gaps` lists ranges that sync skipped, including the history before the first sync of a room. Fetch a gap backward and save it, until `fillGap` reports `closed`:

```zig
var outcome = try matrix.messages.get(&http, allocator, &session, .{
    .room_id = room_id,
    .from = gap.to orelse return, // The server gave no token, so this gap cannot be fetched.
    .to = gap.from,
    .dir = .backward,
}, .{});
defer outcome.deinit(allocator);
if (outcome == .received) _ = try db.fillGap(allocator, room_id, gap, outcome.received.page().*);
```

The database contains message bodies and is **not encrypted**. New files are readable only by their owner on Linux and macOS. It never contains access tokens. See [ADR 2](adr/002-storage.md).

## Rooms

`matrix.rooms` creates, joins and leaves rooms, invites users, and sends typing notifications, receipts and read markers. Each call makes one attempt.

```zig
var created = try matrix.rooms.create(&http, allocator, &session, .{ .name = "Plans", .invite = &.{"@bob:example.org"} }, .{});
defer created.deinit(allocator);
```

`setUserLevel` changes the power level of one user and keeps the rest of `m.room.power_levels`. The room must be joined and synced so the store can identify its creators. The SDK reads the latest levels from the server before writing. If the event is missing, the read fails and the SDK leaves the room unchanged. A concurrent change between the read and write can be lost.

```zig
var promoted = try matrix.rooms.setUserLevel(&http, allocator, &session, &client.store, .{
    .room_id = room_id,
    .user_id = "@bob:example.org",
    .level = 50,
}, .{});
defer promoted.deinit(allocator);
switch (promoted) {
    .sent => {}, // The store follows with the next sync.
    .creator => std.log.info("creators already have the highest level", .{}), // Room version 12.
    .unknown_creators => return error.RoomNotSynced, // Or a room version that the SDK does not know.
    .read_failed => return error.NothingChanged,
    .failed => return error.NotConfirmed, // The write can still have been applied. Do not just repeat it.
}
```

## Send text

```zig
const transaction_id = matrix.send.newTransactionId(io);
var outcome = try client.sendText(allocator, .{ // A SyncClient.
    .room_id = room_id,
    .transaction_id = &transaction_id,
    .body = "Hello",
}, .{});
defer outcome.deinit(allocator);
switch (outcome) {
    .sent => |sent| std.log.info("sent {s}", .{sent.event_id}),
    .failed => |reason| std.log.err("not confirmed: {t}", .{reason}),
}
```

Use `matrix.FormattedText` for formatting and mentions. It escapes all text, including names and command arguments from other users, and renders the plain text, the HTML and the mentions together:

```zig
var text = try matrix.FormattedText.init(allocator, &.{
    .{ .bold = "Release ready" },
    .{ .text = ", " },
    .{ .mention_user = .{ .user_id = "@bob:example.org", .name = "Bob" } },
    .{ .text = ". Next steps:" },
    .{ .list = &.{
        &.{ .{ .text = "Read the " }, .{ .link = .{ .url = "https://example.org/notes", .label = "notes" } } },
        &.{ .{ .text = "Run " }, .{ .code = "zig build test" } },
    } },
});
defer text.deinit(); // Keep it alive until the send returns.
var outcome = try client.sendText(allocator, text.textMessage(.text, .{
    .room_id = room_id,
    .transaction_id = &transaction_id,
}), .{});
defer outcome.deinit(allocator);
```

Only `mention_user` and `mention_room` add entries to `m.mentions`. An `@room`, user ID or `matrix.to` link in any other part stays literal. Links require an absolute ASCII URL with the `https`, `http`, `ftp`, `mailto` or `magnet` scheme. Percent-encode non-ASCII characters.

For a reply, pass `text.message(.notice)` to `matrix.relations.replyContentAlloc`. Use `.notice` for automatic replies to reduce the risk of bot loops. Use `.text` for announcements.

To write the HTML yourself, set `formatted_body` and escape user text. Keep `body` readable as plain text, and set `mentions`, or `.{}` if the message mentions nobody.

Rooms that `client.store` lists as encrypted or not joined are refused before any request. For other rooms each call first asks the server whether the room is encrypted, and sends nothing if the answer is yes or unclear (`encryption_check`). A room that becomes encrypted between that answer and the send still receives plaintext. `timeout` covers both requests, 30 seconds by default.

After a timeout or connection failure of the send itself (`transport`) the message may have been sent. Repeat the call with the same transaction ID and content, and the server returns the original event ID. How long it remembers transaction IDs depends on the server.

You may call `sendText` from another thread while `next` runs, with a thread-safe allocator. Do not call `Session.refresh` during either, and read `client.store` only when `next` is not running.

Use `matrix.Outbox` to keep unsent messages and retry them. `matrix_sqlite.Store` persists it.

## Encryption

The optional `matrix_crypto` module needs [rustup](https://rustup.rs) and builds natively only. The first build downloads the pinned Rust toolchain and crates.

```zig
const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize, .sqlite = true, .crypto = true });
exe.root_module.addImport("matrix_crypto", sdk.module("matrix_crypto"));
// Ship the shared library with the application. This is the Linux file name.
b.getInstallStep().dependOn(&b.addInstallLibFile(sdk.namedLazyPath("matrix_crypto_library"), "libmatrix_crypto.so").step);
```

Open one crypto store per device. It is separate from the `matrix_sqlite` database, and the caller supplies its passphrase.

```zig
const machine = try matrix_crypto.Machine.openSqlite(crypto_path, passphrase, session.user_id, session.device_id.?);
defer machine.deinit() catch {};
var crypto = matrix_crypto.Client.init(allocator, machine);
defer crypto.deinit();
```

Pass every sync update to `replay.applyUpdate` instead of calling `db.save`. It stores the received keys, saves the batch and then sends the pending key requests. This order prevents key loss after a crash.

```zig
var result = try matrix_crypto.replay.applyUpdate(&crypto, io, allocator, &update, &db, Store.save, .{ .http = &http, .session = &session });
defer result.deinit(allocator);
switch (result) {
    .committed => {}, // Check `flush`: the key requests can fail after the batch is saved.
    .commit_failed => |failure| return failure.err, // Do not call `next` before the batch is saved.
}
```

Send to an encrypted room, and decrypt an `m.room.encrypted` event from a timeline:

```zig
var sent = try crypto.sendEncryptedText(io, allocator, &http, &session, .{
    .room_id = room_id,
    .transaction_id = &transaction_id,
    .body = "Hello",
}, .{});
defer sent.deinit(allocator);

var decrypted = try crypto.decryptRoomEvent(io, allocator, room_id, raw_event);
defer decrypted.deinit(allocator);
// Warn the user unless `decrypted.sender_trust` is `.verified`: decryption does not require a verified device.
```

An encrypted send never falls back to plaintext. A verification event goes to a room as plaintext only if the server says that the room is not encrypted and the crypto store holds no keys of it. `matrix_crypto.verification` and `matrix_crypto.backup` cover device verification and key recovery. The client queues the requests of trust changes and verification steps in memory. `flushOutgoingRequests`, which `replay.applyUpdate` calls, sends them, and so does `sendQueuedRequests`.

## Media

`matrix.media` streams uploads and authenticated downloads.

```zig
var uploaded = try matrix.media.upload(&http, allocator, &session, reader, size, .{ .content_type = "image/png" });
defer uploaded.deinit(allocator);
if (uploaded != .uploaded) return error.UploadFailed;

var sent = try client.sendMedia(allocator, .{
    .room_id = room_id,
    .transaction_id = &transaction_id,
    .content = .{
        .msgtype = .image,
        .body = "photo.png",
        .source = .{ .plain = try matrix.MxcUri.parse(uploaded.uploaded) },
        .info = .{ .mimetype = "image/png", .size = size },
    },
}, .{});
defer sent.deinit(allocator);

var downloaded = try matrix.media.download(&http, allocator, &session, uploaded.uploaded, writer, .{});
defer downloaded.deinit(allocator);
```

In encrypted rooms use `media.uploadEncrypted` with `matrix_crypto.Client.sendEncryptedMedia`. If `media.downloadEncrypted` fails, discard everything it wrote, because it checks the hash at the end.

## Relations

`RelationView` resolves edits, reactions, replies, threads and redactions among the decoded events of one room. It borrows from the events, so keep them alive.

```zig
var view = try matrix.RelationView.init(allocator, events); // []const std.json.Value
defer view.deinit();
const content = view.content(event_id); // Includes the newest valid edit. Null after a redaction.
const likes = view.reactionCount(event_id, "👍");
const thread_events = view.threadCount(event_id);
```

`matrix.relations` builds the content of related events. Pass it to `sendEvent`, or to `matrix_crypto.Client.sendEncryptedEvent` in an encrypted room:

```zig
const content = try matrix.relations.replyContentAlloc(allocator, event_id, .{
    .body = "Sounds good",
    .mentions = .{ .user_ids = &.{sender} }, // Notifies the author. Leave it out for your own message.
});
defer allocator.free(content);
const transaction_id = matrix.send.newTransactionId(io);
var outcome = try client.sendEvent(allocator, .{
    .room_id = room_id,
    .transaction_id = &transaction_id,
    .event_type = "m.room.message",
    .content_json = content,
}, .{});
defer outcome.deinit(allocator);
```

The other builders work the same way. Send the content of a reaction as `m.reaction`, and the others as `m.room.message`:

```zig
const relations = matrix.relations;
const reaction = try relations.reactionContentAlloc(allocator, event_id, "👍");
defer allocator.free(reaction);
// Use `.reply_to` instead of `.latest` to answer one message of the thread.
const threaded = try relations.threadContentAlloc(allocator, .{ .root = root_id, .target = .{ .latest = latest_id } }, .{ .body = "Done" });
defer allocator.free(threaded);
const edit = try relations.editContentAlloc(allocator, .{ .event_id = event_id, .previous_mentions = .{} }, .{ .body = "Done, twice" });
defer allocator.free(edit);
```

The builders pass HTML through unchanged. Use `text.message(.notice)` of a [`FormattedText`](#send-text) as the message, or escape untrusted text before including it in `formatted_body`.

Edit only your own messages, and always pass the ID of the original event. `previous_mentions` holds the mentions of the version you replace, so that only new ones notify.

## Polls

`matrix.polls` builds the events of a poll and counts its votes. Send the content like that of any other event, with `matrix_crypto.Client.sendEncryptedEvent` in an encrypted room:

```zig
const polls = matrix.polls;
const content = try polls.startContentAlloc(allocator, .{
    .question = "Which day?",
    .answers = &.{ .{ .id = "sat", .text = "Saturday" }, .{ .id = "sun", .text = "Sunday" } },
});
defer allocator.free(content);
const transaction_id = matrix.send.newTransactionId(io);
var outcome = try client.sendEvent(allocator, .{
    .room_id = room_id,
    .transaction_id = &transaction_id,
    .event_type = polls.eventType(.start, .unstable),
    .content_json = content,
}, .{});
defer outcome.deinit(allocator);
```

Later, count the votes and end the poll with the result. `poll_id` is the ID of the start event:

```zig
const poll = try polls.count(allocator, events, poll_id, .{}) orelse return; // []const std.json.Value
const text = try polls.closingTextAlloc(allocator, &poll);
defer allocator.free(text);
const end = try polls.endContentAlloc(allocator, .{
    .event_id = poll_id,
    .text = text,
    .results = poll.answers(),
    .format = poll.format,
});
defer allocator.free(end); // Send it as `polls.eventType(.end, poll.format)`.
```

`count` sees only the events you pass, decrypted if the room is encrypted. Fill gaps in the history first, or votes are missing. The poll borrows from the events. List the users who may redact messages of others in `moderators`, because they can end the poll too.

To vote, send `responseContentAlloc` as `polls.eventType(.response, poll.format)`. A new vote replaces the earlier one of the same user, and an empty one takes it back.

Keep the default `.unstable` format. MSC3381 reserves the stable names for a room version that does not exist yet, and Element Web and Element X send the unstable format.

## Spaces

`spaces.walk` lists the rooms below a joined Space from local state. `spaces.hierarchy` asks the server, which can also describe rooms you have not joined.

```zig
var tree = try matrix.spaces.walk(allocator, &client.store, space_id, .{});
defer tree.deinit();
for (tree.nodes) |node| std.log.info("depth {d}, {t}", .{ node.depth, node.expansion });
```

`spaces.addChild` and `spaces.removeChild` change the rooms of a Space. `via` names servers through which others can join the child. Adding a child again replaces the entire child link, including any extension fields. Neither operation changes `m.space.parent` in the child room.

```zig
var added = try matrix.spaces.addChild(&http, allocator, &session, .{
    .space_id = space_id,
    .room_id = room_id,
    .via = &.{"example.org"},
}, .{});
defer added.deinit(allocator);
if (added == .failed) return error.AddChildFailed;
```

## Room directory

`matrix.directory` manages room aliases and publishes rooms. `publicRooms` pages through the published list of a server.

```zig
var found = try matrix.directory.publicRooms(&http, allocator, &session, .{ .search_term = "zig" }, .{});
defer found.deinit(allocator);
```

## Profiles

`matrix.profile` reads the profile of any user and changes your own. Upload an avatar with `matrix.media.upload` first. On servers older than Matrix v1.16, only the display name and avatar can be set, and nothing can be deleted.

```zig
var changed = try matrix.profile.set(&http, allocator, &session, .{ .display_name = "Alice" }, .{});
defer changed.deinit(allocator);
var found = try matrix.profile.get(&http, allocator, &session, "@bob:example.org", .{});
defer found.deinit(allocator);
```

## Devices

`matrix.devices` lists, renames and removes the devices of the account. The server usually asks for the password before it removes one.

```zig
var asked = try matrix.devices.remove(&http, allocator, &session, &.{"OLDPHONE"}, null, .{});
defer asked.deinit(allocator);
if (asked == .uia_required) {
    var removed = try matrix.devices.remove(&http, allocator, &session, &.{"OLDPHONE"}, .{ .password = .{
        .user = session.user_id,
        .password = password,
        .session = asked.uia_required.session,
    } }, .{});
    defer removed.deinit(allocator);
}
```

If the server supports OAuth 2.0, open the URL from `matrix.oauth.accountManagementUrlAlloc` with the action `org.matrix.device_delete` instead.

## Search, push rules and calls

`matrix.search` pages through the server's results, which exclude encrypted messages. `matrix.push_rules` edits rules and evaluates events locally. `matrix.notifications` pages through past notifications. `matrix.calls` encodes call signaling, and the application provides WebRTC.

```zig
var found = try matrix.search.search(&http, allocator, &session, .{ .search_term = "release", .order_by = .recent }, .{});
defer found.deinit(allocator);
```

## HTTP retries

GET requests make one attempt unless you enable retries. Pass `.retry = matrix.RetryPolicy.default` to allow up to three additional attempts per GET, including during discovery.

```zig
var client = matrix.HttpClient.init(allocator, io);
defer client.deinit();
var response = try client.get(allocator, url, .{ .retry = matrix.RetryPolicy.default });
defer response.deinit(allocator);
```

All attempts and waits share the request deadline. A server delay above the policy cap returns the original response. A wait that cannot fit within the remaining time returns `error.Timeout`.

## Protocol

```zig
const matrix = @import("matrix");

const user = try matrix.UserId.parse("@alice:example.org");
const server = user.server.bytes;
```

All identifiers borrow the original bytes. Use `UserId.parse` for newly issued identifiers and `UserId.parseHistorical` when reading existing users. Both preserve case. Identifiers serialize as JSON strings.

```zig
const doc = try matrix.parseJson(allocator, input);
defer doc.deinit();
const event = try matrix.Event.fromValue(doc.value);
```

The document owns the data. Keep it alive while using events and errors. For an array, decode each item independently. Unknown event types retain their JSON fields. For error responses use `matrix.MatrixError.fromValue(status, doc.value)`. Bound the input size before decoding. The decoder rejects duplicate keys and nesting above 128 containers and preserves numeric tokens in `std.json.Value.number_string`.
