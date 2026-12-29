# Build a bot

From an empty directory to a bot that answers `!ping`, and from there to a bot that manages rooms, stores data and reads encrypted messages. The [reference](guide.md#bots) describes every function and failure.

`matrix_bot` is **Experimental**: its API can change in any version. See [what is tested](#what-is-tested) before you depend on it.

[First command](#first-command) · [Coming from Discord](#coming-from-discord) · [What a bot can do](#what-a-bot-can-do) · [A complete bot](#a-complete-bot) · [Encrypted rooms](#encrypted-rooms) · [What is tested](#what-is-tested) · [Limits](#limits) · [Troubleshooting](#troubleshooting)

## First command

You need Zig 0.17, an account for the bot on any homeserver, and your own account in a client such as Element. The commands are for Linux and macOS.

### 1. Create the project

```sh
mkdir my_bot && cd my_bot
zig init --minimal
zig fetch --save "git+https://github.com/akiidjk/matrix-sdk-zig#97c685db5096917af49d633500bdd616caad09f5"
mkdir src
```

`matrix_bot` is newer than v1.4.0, so this guide pins the unreleased SDK revision used by the examples.

Replace `build.zig`:

```zig
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize });

    const exe = b.addExecutable(.{
        .name = "my-bot",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "matrix_bot", .module = sdk.module("matrix_bot") }},
        }),
    });
    b.installArtifact(exe);
}
```

### 2. Write the bot

Save this as `src/main.zig`. It is [examples/bot_ping.zig](../examples/bot_ping.zig):

```zig
const std = @import("std");
const bot = @import("matrix_bot");

const commands = .{
    .ping = .{ .run = ping, .help = "Check that the bot is alive" },
    .echo = .{ .run = echo, .help = "Repeat a text up to 3 times" },
};

/// The arguments are the homeserver URL and the user who can invite the bot.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.ExpectedHomeserverUrlAndUserId;

    // Read the access token from stdin so it stays out of argv and shell history.
    var buffer: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const len = try stdin.interface.readSliceShort(&buffer);

    try bot.run(init.gpa, init.io, .{
        .base_url = args[1],
        .access_token = std.mem.trimEnd(u8, buffer[0..len], "\r\n"),
        .invites = .{ .users = &.{args[2]} },
    }, commands);
}

fn ping(ctx: *bot.Context, _: struct {}) !void {
    try ctx.reply("pong");
}

fn echo(ctx: *bot.Context, args: struct { times: u2, text: bot.Rest }) !void {
    for (0..args.times) |_| try ctx.reply(args.text.text);
}
```

The table names the commands, and the fields of each struct are the arguments, in order. The compiler checks both. `zig build` puts the program in `zig-out/bin`.

### 3. Get an access token

The token gives full access to the account of the bot. Treat it like a password: never put it in the source, an argument or a log. This logs in as a new device and saves the token in a file that only you can read. Run it in bash or zsh with [jq](https://jqlang.org), and enter the URL of the homeserver, the user name of the bot and its password:

```sh
(
  set -eu
  set -o noclobber
  umask 077
  read -r BOT_URL
  read -r BOT_USER
  read -rs BOT_PASSWORD
  printf '%s' "$BOT_PASSWORD" |
    jq -Rs --arg user "$BOT_USER" '{type: "m.login.password", identifier: {type: "m.id.user", user: $user}, password: ., initial_device_display_name: "my-bot"}' |
    curl --proto '=https' -sS --fail -H 'Content-Type: application/json' --data-binary @- "$BOT_URL/_matrix/client/v3/login" |
    jq -er '.access_token | strings | select(length > 0)' > bot.token
)
```

Use an HTTPS URL. The command refuses to overwrite an existing file. If login fails, check for an empty `bot.token` before retrying. Keep `bot.token` out of version control. If the homeserver has no password login, get a token with [`matrix.oauth`](features.md). The bot does not refresh tokens, so use one that does not expire.

### 4. Run it

Pass the URL and your own user ID. The bot reads the token from stdin and accepts invites from you only:

```sh
zig build
./zig-out/bin/my-bot https://matrix.example.org @you:example.org < bot.token
```

In your client, create a room **with encryption turned off**, because this bot cannot read encrypted rooms and clients often encrypt direct chats by default. Invite the bot. Once it has joined, write:

```text
!ping
!echo 2 hello there
!echo many hello
!help
```

The bot answers `pong`, then `hello there` twice, then says that `times` must be a whole number from 0 to 3, and lists its commands. Stop it with Ctrl+C.

## Coming from Discord

| Discord | Matrix | With `matrix_bot` |
| --- | --- | --- |
| Application and bot token in the developer portal | An ordinary account on any homeserver and its access token | `Options.access_token` |
| Server (guild) | A Space, which groups rooms. Homeservers host accounts and synchronize room events. | [`createSpace`](guide.md#bot-room-actions), `matrix.spaces.addChild` to put a room in, `moveRoom` between two |
| Category | A Space inside a Space | The same |
| Channel | A room with its own members and permissions. Joining a Space does not join its rooms. | [`createRoom`, `invite`](guide.md#bot-room-actions) |
| OAuth2 link that adds the bot to a server | An invite to each room | [`Options.invites`](guide.md#bot-invites), nobody by default |
| Gateway and intents | Sync delivers room updates. See the [limits](#limits) on history and recovery. | [`Options.handlers`](guide.md#bots) |
| Slash command | A message such as `!ping`, or `@bot:example.org ping`. Nothing is registered, and clients show no completion. | [Command table](guide.md#bot-commands) and `!help` |
| Command option | An argument in the text | A field of the argument struct |
| Interaction response | A reply. There is no deadline of 3 seconds, but a slow handler delays everything else. | `ctx.reply`, then `ctx.edit` for progress |
| Ephemeral response | None. Everyone in the room sees each message. | `createRoom` for a private room |
| Role | A power level per user and room, 0 to 100 by convention | [`min_level`, `member_of`, `users`, `allow`](guide.md#bot-permissions), `setUserLevel` |
| Embed | HTML in the message, or media | [`send`](guide.md#bot-actions) with `matrix.FormattedText`, `sendMedia` |
| Button or select menu | None. Use reactions. | [`offerChoices`](guide.md#bot-polls-and-choices) |
| Poll | Poll | [`startPoll`](guide.md#bot-polls-and-choices) |
| Reaction, thread, mention | The same | `react`. `reply` stays in the thread and mentions the sender. |
| Kick, ban | The same, per room | `kick`, `ban` |
| Snowflake ID | `@user:server`, `!room` and `$event` strings | `ctx.sender`, `ctx.room_id`, `ctx.event_id` |
| Webhook | None in this module | `ctx.send` from a handler or schedule |
| Rate limit | Status 429, set by each homeserver | Repeated for up to 30 seconds |
| Sharding | None | One bot, one account, one event at a time |

Matrix rooms can be end-to-end encrypted. The homeserver then cannot read the messages, and the bot needs [keys](#encrypted-rooms).

## What a bot can do

| To | Use | Reference |
| --- | --- | --- |
| React to messages, reactions, members, invites and other events | `Options.handlers` | [Bots](guide.md#bots) |
| Run typed commands | the command table | [Commands](guide.md#bot-commands) |
| Decide who can run them | `min_level`, `level_room`, `member_of`, `users`, `allow` | [Permissions](guide.md#bot-permissions) |
| Decide who can add the bot to a room | `Options.invites` | [Invites](guide.md#bot-invites) |
| Answer, react, edit, remove, write to other rooms, send files | `reply`, `react`, `edit`, `redact`, `send`, `upload`, `sendMedia` | [Actions](guide.md#bot-actions) |
| Create and manage rooms and Spaces | `createRoom`, `createSpace`, `findRoom`, `invite`, `kick`, `ban`, `setName`, `setTopic`, `setAvatar`, `setUserLevel`, `moveRoom` | [Room actions](guide.md#bot-room-actions) |
| Ask the users | `startPoll`, `offerChoices` | [Polls and choices](guide.md#bot-polls-and-choices) |
| Keep values | `data` | [Data](guide.md#bot-data) |
| Run later or repeatedly | `schedule`, `cancelSchedule` | [Schedules](guide.md#bot-schedules) |
| Continue after a restart | `runWithStore` | [Bots](guide.md#bots) |
| Work in encrypted rooms | `runWithEncryption` | [Encrypted rooms](guide.md#bots-in-encrypted-rooms) |
| Replace a lost device, trust chosen users | `setUpIdentity`, `recoverIdentity`, `verifyUser` | [Identity](guide.md#bot-identity-and-recovery), [trust](guide.md#who-the-bot-trusts) |

## A complete bot

[examples/bot_team.zig](../examples/bot_team.zig) serves the rooms of a team and survives restarts:

| Command | Shows |
| --- | --- |
| `!create "Team room" "Weekly planning"` | A room with a topic, an invite for the sender and a ✅ reaction. Needs level 50. If a crash repeats the command, there is no second room. |
| `!note wifi Ask at the desk` | Data in the database, by room. Needs level 50, so not everyone can fill the disk. |
| `!show wifi` | The saved note |
| `!remind 30 Stand-up` | A schedule that a restart does not lose, one per user and room |
| `!forget` | Cancels it |

Run it from a clone of this repository, here with your account as the one that can invite it:

```sh
zig build example-bot-team -- https://matrix.example.org team.db @you:example.org < bot.token
```

To use it in your own project, save it as `src/main.zig`, enable SQLite and import the module:

```zig
const sdk = b.dependency("matrix_sdk", .{ .target = target, .optimize = optimize, .sqlite = true });
exe.root_module.addImport("matrix_sqlite", sdk.module("matrix_sqlite"));
```

- **The database is not encrypted.** It holds the messages of unencrypted rooms, the notes and the reminders. Keep it in a directory that only the bot can read, and never store tokens or passwords through `ctx.data` or `schedule`.
- **Commands act with the rights of the bot.** Give every command that changes something a requirement. The bot asks the homeserver at each call and denies what it cannot confirm.
- **A handler can run again after a crash.** Messages keep their transaction IDs. Make other effects safe to repeat, as `create` does with its alias.
- **Invites:** the policy decides once about each invite. Only exact user IDs count, or one server name.
- **Logs** of the module name errors, never message text or arguments. Keep it that way in your handlers: a returned error is logged by name only.

## Encrypted rooms

[examples/bot_team_encrypted.zig](../examples/bot_team_encrypted.zig) runs the same commands with `runWithEncryption`. It needs [rustup](https://rustup.rs) and a login that nothing else uses. The [secrets](#3-get-an-access-token) come from stdin, one per line: the access token, a new passphrase that encrypts the keys, and for `set-up` the password of the account.

This example uses the strictest settings:

- `.senders = .verified_users`: in encrypted rooms the bot obeys only users whose identity you verified. [The other policies](guide.md#who-the-bot-trusts) are `.any_device`, the default, which trusts the homeservers of the users, and `.signed_devices`.
- `.decrypted_data = .refuse`: the bot keeps encrypted events as ciphertext and refuses to persist decrypted notes and schedules, so `!note` and `!remind` answer that they cannot store it. `.store_unencrypted` allows it.

Set it up once, while the bot is stopped:

```sh
mkdir -m 700 team
zig build -Dcrypto=true example-bot-team-encrypted -- https://matrix.example.org team @you:example.org set-up recovery.key < secrets
zig build -Dcrypto=true example-bot-team-encrypted -- https://matrix.example.org team @you:example.org verify "<your public master key>" < secrets
```

Move `recovery.key` to a password manager, apart from the `team` directory. With it, [a new device](guide.md#bot-identity-and-recovery) can take over the identity if the directory is lost. Remove the password from the secrets file. Get the master key from the user, not from a homeserver: on a device that uses the SDK, `matrix_crypto.Client.userIdentity` returns it.

Then run the bot, and use the same command after a restart:

```sh
zig build -Dcrypto=true example-bot-team-encrypted -- https://matrix.example.org team @you:example.org < secrets
```

- The policy covers encrypted rooms only. In others everyone who meets the requirements of a command can run it.
- Rooms that `!create` makes are encrypted only if the homeserver encrypts new rooms. Turn it on in the client before you write anything private. The server can read names and topics in any case.
- Never keep the directory and lose only the database, or restore an older copy of it: old commands could run again. [Replace the device](guide.md#bot-identity-and-recovery) instead.
- For your own project, see how to [link and ship the library](guide.md#encryption).

## What is tested

| | Evidence |
| --- | --- |
| Automated live tests on Synapse 1.167.0 and Tuwunel 2.1.1 | `runWithEncryption` with typed commands, `min_level`, replies, reactions, choices, rooms and Spaces, polls with a deadline, `ctx.data`, a clean restart and an encrypted room. See the [probe](testing.md#bots-on-live-homeservers). |
| Automated tests offline only | Everything else, such as `run` and `runWithStore`, crashes, schedules, media, `level_room`, `member_of`, `users` and `allow`, bot identities, recovery and the strict sender policies |
| Run by hand once on both servers | The examples on this page: `run`, `runWithStore` after a killed process, a schedule, `setUpIdentity`, `verifyUser` and `.verified_users`. See [testing](testing.md#bots-on-live-homeservers). |
| Not tested | Federation, commands sent from Element or other clients, and long runs |

CI compiles all [examples](guide.md#examples), including the program above. [Feature status](features.md) has the details.

## Limits

- One thread handles one event at a time. A slow handler delays all others, the schedules and the shutdown.
- `run` keeps everything in memory. `runWithStore` recovers missed events up to `max_recovered_age_ms`, 5 minutes by default. Older commands get no answer.
- Choice menus end with the process, with a database too. In encrypted rooms Element users cannot use them, because Element sends reactions unencrypted.
- Media does not go into threads. The bot takes no part in calls and does not refresh access tokens.
- The bot cannot compare emojis or scan QR codes to verify users, and every device in an encrypted room can read its messages.
- The databases are never pruned.

## Troubleshooting

| Symptom | Reason |
| --- | --- |
| The bot does not join | `Options.invites` does not list you exactly, or it refused the invite before. Withdraw the invite and send a new one while the bot runs. |
| No answer, and a warning about an encrypted event | The room is encrypted. Use another room or [`runWithEncryption`](#encrypted-rooms). |
| No answer in an encrypted room | The policy does not accept your device, or your client has not shared its key. In Element, `/discardsession` shares a new one. |
| No answer to an old message | The bot skips what was sent before it joined or first started, and recovers only recent messages. |
| No answer to another bot | Notices are ignored, so that two bots do not answer each other forever. |
| "You are not allowed to run this command, or I could not check it." | Your level is too low, or the homeserver did not confirm it. |
| `Unauthorized` | The token is wrong, expired or logged out. |
| `StorageFailed` | The database belongs to another account or device, or cannot be written. The log has the reason. |
| A handler does nothing | It returned an error. The log has its name, and `ctx.lastFailure()` the answer of the homeserver. |
