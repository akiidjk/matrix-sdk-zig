# 3. Build bots on the client SDK

Accepted for design. The module runs event handlers and replies to events, in
memory or with a database for recovery. The API below is the target for command handling and room actions.

## Public API

```zig
const std = @import("std");
const bot = @import("matrix_bot");
const Context = bot.Context;

const commands = .{
    .ping = .{ .run = ping, .help = "Check that the bot is alive" },
    .create = .{ .run = create, .help = "Create a room", .min_level = 50 },
};

pub fn run(allocator: std.mem.Allocator, io: std.Io, url: []const u8, token: []const u8) !void {
    try bot.run(allocator, io, .{
        .base_url = url,
        .access_token = token,
        .prefix = "!",
    }, commands);
}

fn ping(ctx: *Context, _: struct {}) !void {
    try ctx.reply("pong");
}

fn create(ctx: *Context, args: struct { name: []const u8, topic: ?[]const u8 = null }) !void {
    const room_id = try ctx.createRoom(.{ .name = args.name, .topic = args.topic });
    try ctx.invite(room_id, ctx.sender);
    try ctx.react("✅");
}
```

The command table is known at compile time. Field order determines positional
arguments. For example, `!create "Team room"` leaves the topic null. Check the
sender's level in the invoking room before calling the handler. Deny access
when the required state is missing. A reply is a notice in the source thread.
Use an ordinary text message for announcements.

## Dependencies and stability

Following [ADR 1](001-boundaries.md), `matrix_bot` imports `matrix` and runs in
memory by default. Applications importing only `matrix` build no bot code.
`runWithStore` takes `matrix_sqlite.Store` as a parameter for checkpoints and
durable bot data, so `matrix_bot` never imports it. The optional encryption adapter uses `matrix_crypto`. Neither is
required to define commands.

Only `matrix_bot` is Experimental. Its name and API may change outside SemVer
until a real bot exercises them and we explicitly promote the module. Record
changes in the changelog. Existing modules retain their compatibility guarantees.

## Execution and ownership

One thread owns one account and device. The loop borrows the URL and token
until it returns, verifies identity with whoami, and alternates sync and
sequential dispatch. Never read the store during SyncClient.next or nest a
sync inside an action. A slow handler delays all events, timers and shutdown.
A stop request interrupts polling or backoff and lets the active handler finish.

Context, arguments, event views and action results expire when the handler
returns. Release the event arena on success and error. Copy data that must
survive dispatch into longer-lived storage. Actions return Zig errors.
On a failed Matrix request, ctx.lastFailure() also exposes borrowed HTTP
status, Matrix error code and retry metadata until the next action or handler
return. Isolate handler errors and never log tokens, keys, bodies or arguments.

## Delivery and encryption

Route live, recovered and retried events through one inbound operation before
dispatch. Route all timeline sends and media through the same adapter's
outbound operation. Keep room state operations separate. Check encryption
before uploading or sending, including in newly created rooms. If state is
uncertain, resolve it first or fail closed. Never fall back to plaintext.
Without crypto report encrypted rooms. With crypto retry pending ciphertext
when keys arrive and use replay.applyUpdate in place of a direct database save.

Accept invites only by an explicit policy of exact user IDs or one server name,
nobody by default. Leave refused invites open. Repeat a join request only after
a rate limit, since any other failure can hide a join. After a restart, let a
sync show whether an undecided invite is still open.

A refusal, a join and a final rejection by the server settle an invite. Save that
with its sender before calling the handler, apart from the handler's progress, so
that a repeated invite reaches the handler but not the policy. An unknown outcome
does not settle it, so an invite that a later sync repeats is decided again.
Stripped state has no event ID. Only another sender, or another membership in a
sync, therefore marks a new invite. Prefer missing one that the same user
withdrew and repeated between two syncs to joining a room that was refused.

Skip initial history on a fresh start. On resume recover gaps within the
configured age limit and persist pending work before advancing past it.
Mark completed events by position: the store keeps one row per event ID, so a
repeated event keeps its finished position. A crash during dispatch can repeat a handler
(at-least-once delivery). Derive send transaction IDs from the triggering event
and action position. The `event` handler counts its actions apart from the
specific one, so that a run that resumes between the two uses the same IDs. A room creation with an unknown outcome must be reported
to the caller because repeating it can create a second room.
