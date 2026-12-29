const std = @import("std");
const bot = @import("matrix_bot");
const crypto = @import("matrix_crypto");
const Store = @import("matrix_sqlite").Store;
const team = @import("bot_team.zig");

const usage =
    \\usage: example-bot-team-encrypted <homeserver-url> <directory> <admin-user-id> [<command>] < secrets-file
    \\  set-up <recovery-key-file>  create the identity of the bot and save its recovery key in a new file
    \\  verify <master-key>         trust the admin, whose public master key this is
    \\  without a command           run the bot
    \\The lines of the secrets file are the access token, the passphrase of the keys and, for set-up only, the password.
    \\
;

/// The bot of `bot_team.zig` in encrypted rooms. It obeys only encrypted messages of the verified admin there.
pub fn main(init: std.process.Init) !u8 {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4 and args.len != 6) return fail(usage);

    // Read the secrets from stdin so they stay out of argv and shell history.
    var buffer: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = std.Io.File.stdin().reader(init.io, &.{});
    const len = try stdin.interface.readSliceShort(&buffer);
    if (len == buffer.len) return fail(usage);
    var lines = std.mem.splitScalar(u8, buffer[0..len], '\n');
    const token = std.mem.trimEnd(u8, lines.next().?, "\r");
    const passphrase = std.mem.trimEnd(u8, lines.next() orelse return fail(usage), "\r");
    if (token.len == 0 or passphrase.len == 0) return fail(usage);
    const password = std.mem.trimEnd(u8, lines.next() orelse "", "\r");

    var options = team.options(args[1], token, &.{args[3]});
    const encryption: bot.EncryptionOptions = .{
        .path = try std.fs.path.join(arena, &.{ args[2], "keys" }),
        .passphrase = passphrase,
        .decrypted_data = .refuse,
        .senders = .verified_users,
    };
    if (args.len == 4) {
        const database = try std.fs.path.join(arena, &.{ args[2], "bot.db" });
        bot.runWithEncryption(init.gpa, init.io, options, team.commands, Store, database, crypto, encryption) catch |err| return failed(err);
    } else if (std.mem.eql(u8, args[4], "set-up")) {
        // Before the account changes, and never over an older key.
        const owner_only: std.Io.File.Permissions = if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;
        var file: KeyFile = .{ .io = init.io, .file = std.Io.Dir.cwd().createFile(init.io, args[5], .{ .exclusive = true, .permissions = owner_only }) catch |err| return failed(err) };
        defer file.file.close(init.io);
        options.user_data = &file;
        bot.setUpIdentity(init.gpa, init.io, options, crypto, encryption, .{
            .recovery_key = .{ .create = KeyFile.save },
            .password = if (password.len == 0) null else password,
        }) catch |err| return failed(err);
    } else if (std.mem.eql(u8, args[4], "verify")) {
        bot.verifyUser(init.gpa, init.io, options, crypto, encryption, args[3], args[5]) catch |err| return failed(err);
    } else return fail(usage);
    return 0;
}

const KeyFile = struct {
    io: std.Io,
    file: std.Io.File,

    fn save(user_data: ?*anyopaque, recovery_key: []const u8) !void {
        const self: *KeyFile = @ptrCast(@alignCast(user_data.?));
        try self.file.writeStreamingAll(self.io, recovery_key);
        try self.file.sync(self.io);
    }
};

fn fail(text: []const u8) u8 {
    std.debug.print("{s}", .{text});
    return 2;
}

fn failed(err: anyerror) u8 {
    std.debug.print("error: {t}\n", .{err});
    return 1;
}
