const std = @import("std");
const bot = @import("matrix_bot");
const Store = @import("matrix_sqlite").Store;

/// A bot for the rooms of a team. It creates rooms, keeps notes and sends reminders. `bot_team_encrypted.zig` runs the
/// same commands in encrypted rooms.
pub const commands = .{
    .create = .{ .run = create, .help = "Create a room and invite you", .min_level = 50 },
    .note = .{ .run = note, .help = "Save a note for this room", .min_level = 50 },
    .show = .{ .run = show, .help = "Show a note" },
    .remind = .{ .run = remind, .help = "Remind you here in some minutes, in place of your last reminder" },
    .forget = .{ .run = forget, .help = "Cancel your reminder" },
};

/// `inviters` can add the bot to a room. The slices must outlive the bot.
pub fn options(base_url: []const u8, access_token: []const u8, inviters: []const []const u8) bot.Options {
    return .{
        .base_url = base_url,
        .access_token = access_token,
        .invites = .{ .users = inviters },
        .handlers = .{ .scheduled = due },
    };
}

/// Runs until interrupted. A later run resumes from the database.
pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 4) {
        std.debug.print("usage: example-bot-team <homeserver-url> <database> <admin-user-id> < access-token-file\n", .{});
        return 2;
    }

    // Read the token from stdin so it stays out of argv and shell history.
    var token_buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &token_buf);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const len = try stdin.interface.readSliceShort(&token_buf);

    const token = std.mem.trimEnd(u8, token_buf[0..len], "\r\n");
    bot.runWithStore(init.gpa, init.io, options(args[1], token, &.{args[3]}), commands, Store, args[2]) catch |err| {
        std.debug.print("error: {t}\n", .{err});
        return 1;
    };
    return 0;
}

fn create(ctx: *bot.Context, args: struct { name: []const u8, topic: ?[]const u8 = null }) !void {
    // Unique to this message, so a handler that runs again after a crash creates no second room.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(ctx.event_id.?, &digest, .{});
    const alias = std.fmt.bytesToHex(digest, .lower);
    const room_id = ctx.createRoom(.{ .name = args.name, .topic = args.topic, .room_alias_name = &alias }) catch |err| {
        // The alias alone does not prove which room it is, so a person has to check it.
        const found = try ctx.findRoom(&alias) orelse return err;
        return ctx.reply(try std.fmt.allocPrint(ctx.allocator, "The room may exist already. Ask an admin to check {s}.", .{found}));
    };
    try ctx.setUserLevel(room_id, ctx.sender, 50);
    try ctx.invite(room_id, ctx.sender);
    try ctx.react("✅");
}

const Note = struct { author: []const u8, text: []const u8 };

fn note(ctx: *bot.Context, args: struct { name: []const u8, text: bot.Rest }) !void {
    ctx.data(ctx.room_id).put(args.name, Note{ .author = ctx.sender, .text = args.text.text }) catch |err| return refuse(ctx, err);
    try ctx.react("✅");
}

fn show(ctx: *bot.Context, args: struct { name: []const u8 }) !void {
    const found = try ctx.data(ctx.room_id).get(Note, args.name) orelse return ctx.reply("There is no such note.");
    try ctx.reply(try std.fmt.allocPrint(ctx.allocator, "{s} ({s})", .{ found.text, found.author }));
}

fn remind(ctx: *bot.Context, args: struct { minutes: u16, text: bot.Rest }) !void {
    const now_ms = std.Io.Clock.real.now(ctx.io).toMilliseconds();
    // The user ID as the schedule ID limits everyone to one reminder per room.
    ctx.schedule(ctx.room_id, ctx.sender, args.text.text, .{
        .at_ms = now_ms + @as(i64, args.minutes) * std.time.ms_per_min,
    }) catch |err| return refuse(ctx, err);
    try ctx.react("✅");
}

fn forget(ctx: *bot.Context, _: struct {}) !void {
    const found = try ctx.cancelSchedule(ctx.room_id, ctx.sender);
    try ctx.reply(if (found) "Canceled." else "You have no reminder here.");
}

fn due(ctx: *bot.Context, scheduled: bot.Scheduled) !void {
    const text = try scheduled.data([]const u8);
    try ctx.send(ctx.room_id, .{
        .body = try std.fmt.allocPrint(ctx.allocator, "{s}: {s}", .{ scheduled.id, text }),
        .mentions = .{ .user_ids = &.{scheduled.id} },
    });
}

/// The database is not encrypted, so an encrypted bot can refuse to write there.
fn refuse(ctx: *bot.Context, err: bot.ScheduleError) !void {
    if (err != error.UnencryptedStorage) return err;
    try ctx.reply("I do not store anything from encrypted rooms.");
}
