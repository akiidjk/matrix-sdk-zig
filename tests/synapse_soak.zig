//! Soak test: two accounts exchange encrypted messages for hours while `infra/synapse/soak.sh`
//! pauses and restarts the homeserver. Every message must arrive once and in order, and memory,
//! file descriptors and commit times must settle.
//!
//! The run is a sequence of short epochs, because `Session.refresh` needs the session to itself and
//! Synapse expires access tokens after five minutes. Bob also closes and reopens his databases
//! between epochs, while Alice keeps hers open to show growth within one process.
const std = @import("std");
const matrix = @import("matrix");
const Store = @import("matrix_sqlite").Store;
const crypto = @import("matrix_crypto");

const Io = std.Io;
const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(15), .clock = .awake } };
const passphrase = "synthetic-soak-passphrase";
/// Holds more than what arrives during an outage, so a gap is a failure.
const filter = "{\"room\":{\"timeline\":{\"limit\":100}}}";
const epoch_seconds = 120;
/// How long an operation may keep failing. Longer than any outage of the script.
const patience_seconds = 150;
const send_pause: Io.Duration = .fromSeconds(1);

const Gpa = std.heap.DebugAllocator(.{ .enable_memory_limit = true });

/// Reads the passwords of alice and bob from stdin, one per line.
pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 4) return error.ExpectedBaseUrlDirectoryAndMinutes;
    const minutes = try std.fmt.parseInt(u32, args[3], 10);
    var buffer: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var stdin = Io.File.stdin().reader(init.io, &.{});
    const input = buffer[0..try stdin.interface.readSliceShort(&buffer)];
    var lines = std.mem.tokenizeScalar(u8, input, '\n');

    var debug: Gpa = .init;
    {
        var http = matrix.HttpClient.init(debug.allocator(), init.io);
        defer http.deinit();
        var alice: Account = undefined;
        try alice.init(init.io, debug.allocator(), &http, args[1], "alice", lines.next() orelse return error.MissingPassword, args[2]);
        defer alice.deinit();
        var bob: Account = undefined;
        try bob.init(init.io, debug.allocator(), &http, args[1], "bob", lines.next() orelse return error.MissingPassword, args[2]);
        defer bob.deinit();
        try soak(init.io, &debug, &alice, &bob, minutes);
    }
    if (debug.deinit() == .leak) return error.MemoryLeak;
}

fn soak(io: Io, debug: *Gpa, alice: *Account, bob: *Account, minutes: u32) !void {
    const room_id = try openRoom(io, alice, bob);
    defer alice.gpa.free(room_id);
    alice.room_id = room_id;
    bob.room_id = room_id;

    const start = seconds(io);
    const total: i64 = @as(i64, minutes) * 60;
    var early: Usage = .{};
    var late: Usage = .{};
    std.debug.print("minute messages failures heap_KiB rss_KiB files db_KiB commit_us send_ms\n", .{});
    while (seconds(io) - start < total) {
        try runEpoch(io, alice, bob);
        try exchangeMedia(io, alice, bob);
        try alice.refresh(io);
        try bob.refresh(io);

        const elapsed = seconds(io) - start;
        const usage: Usage = try .read(io, debug);
        // The first quarter includes the warm-up, so its peak is the level that must hold.
        if (elapsed * 4 <= total) early = early.max(usage);
        if (elapsed * 4 >= total * 3) late = late.max(usage);
        const size = (try Io.Dir.cwd().statFile(io, alice.sync_path, .{})).size;
        std.debug.print("{d} {d} {d} {d} {d} {d} {d} {d} {d}\n", .{
            @divTrunc(elapsed, 60),
            alice.sent.load(.acquire) + bob.sent.load(.acquire),
            alice.failures.load(.monotonic) + bob.failures.load(.monotonic),
            usage.heap / 1024,
            usage.rss / 1024,
            usage.files,
            size / 1024,
            alice.commits.takeMean() / std.time.ns_per_us,
            alice.sends.takeMean() / std.time.ns_per_ms,
        });
        try bob.reopen(io);
    }
    if (early.heap == 0 or total < 3600) {
        std.debug.print("Too short to judge growth: run an hour or more.\n", .{});
        return;
    }
    if (late.heap > early.heap + 256 * 1024) return error.HeapGrew;
    if (late.rss > early.rss + 64 * 1024 * 1024) return error.ResidentMemoryGrew;
    if (late.files > early.files + 16) return error.FileDescriptorsGrew;
}

fn openRoom(io: Io, alice: *Account, bob: *Account) ![]const u8 {
    var created = try matrix.rooms.create(alice.http, alice.gpa, &alice.session, .{
        .preset = .private_chat,
        .invite = &.{"@bob:matrix.test"},
        .initial_state = &.{matrix.rooms.encryption_state},
    }, .{ .timeout = timeout });
    errdefer created.deinit(alice.gpa);
    if (created != .room_id) return error.CreateRoomFailed;
    const room_id = created.room_id;
    try bob.syncUntilMembership(io, room_id, .invite);
    var joined = try matrix.rooms.join(bob.http, bob.gpa, &bob.session, .{ .room = room_id }, .{ .timeout = timeout });
    defer joined.deinit(bob.gpa);
    if (joined != .room_id) return error.JoinRoomFailed;
    try bob.syncUntilMembership(io, room_id, .join);
    try alice.syncUntilMembership(io, room_id, .join);
    return room_id;
}

/// Both accounts send and sync at the same time. Returns once everything sent has arrived.
fn runEpoch(io: Io, alice: *Account, bob: *Account) !void {
    const end = seconds(io) + epoch_seconds;
    alice.sending.store(true, .release);
    bob.sending.store(true, .release);
    var alice_send = try io.concurrent(Account.sendUntil, .{ alice, io, end });
    var bob_send = io.concurrent(Account.sendUntil, .{ bob, io, end });
    var alice_sync = io.concurrent(Account.receive, .{ alice, io, bob, end });
    var bob_sync = io.concurrent(Account.receive, .{ bob, io, alice, end });
    // Await all of them before failing, because they borrow the accounts.
    const results = [_]anyerror!void{
        alice_send.await(io),
        if (bob_send) |*task| task.await(io) else |err| err,
        if (alice_sync) |*task| task.await(io) else |err| err,
        if (bob_sync) |*task| task.await(io) else |err| err,
    };
    for (results, [_][]const u8{ "alice send", "bob send", "alice sync", "bob sync" }) |result, name| {
        result catch |err| std.debug.print("{s}: {t}\n", .{ name, err });
    }
    for (results) |result| try result;
}

fn exchangeMedia(io: Io, alice: *Account, bob: *Account) !void {
    var plaintext: [64 * 1024]u8 = undefined;
    io.random(&plaintext);
    var patience: Patience = .init(io);
    var file = while (true) {
        var reader: Io.Reader = .fixed(&plaintext);
        var outcome = try matrix.media.uploadEncrypted(alice.http, alice.gpa, &alice.session, &reader, plaintext.len, .{ .timeout = timeout });
        switch (outcome) {
            .uploaded => |file| break file,
            .failed => |reason| try patience.wait(alice, "upload", @tagName(reason)),
        }
        outcome.deinit(alice.gpa);
    };
    defer file.deinit(alice.gpa);
    patience = .init(io);
    while (true) {
        var outcome = try matrix.media.downloadEncryptedAlloc(bob.http, bob.gpa, &bob.session, file, .{ .timeout = timeout });
        defer outcome.deinit(bob.gpa);
        switch (outcome) {
            .decrypted => |bytes| return if (std.mem.eql(u8, bytes, &plaintext)) {} else error.MediaCorrupted,
            .failed => |reason| if (reason == .hash_mismatch) return error.MediaCorrupted else try patience.wait(bob, "download", @tagName(reason)),
        }
    }
}

const Usage = struct {
    heap: usize = 0,
    rss: usize = 0,
    files: usize = 0,

    fn read(io: Io, debug: *Gpa) !Usage {
        var usage: Usage = .{ .heap = debug.total_requested_bytes };
        var buffer: [128]u8 = undefined;
        var fields = std.mem.tokenizeScalar(u8, try Io.Dir.cwd().readFile(io, "/proc/self/statm", &buffer), ' ');
        _ = fields.next();
        usage.rss = try std.fmt.parseInt(usize, fields.next() orelse return error.InvalidStatm, 10) * std.heap.pageSize();
        var dir = try Io.Dir.cwd().openDir(io, "/proc/self/fd", .{ .iterate = true });
        defer dir.close(io);
        var entries = dir.iterate();
        while (try entries.next(io)) |_| usage.files += 1;
        return usage;
    }

    fn max(a: Usage, b: Usage) Usage {
        return .{ .heap = @max(a.heap, b.heap), .rss = @max(a.rss, b.rss), .files = @max(a.files, b.files) };
    }
};

/// Not thread safe.
const Mean = struct {
    total_ns: u64 = 0,
    count: u64 = 0,

    fn add(self: *Mean, io: Io, since: Io.Clock.Timestamp) void {
        self.total_ns += @intCast(Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds - since.raw.nanoseconds);
        self.count += 1;
    }

    fn takeMean(self: *Mean) u64 {
        defer self.* = .{};
        return self.total_ns / @max(self.count, 1);
    }
};

/// Tolerates failures for as long as an outage can last.
const Patience = struct {
    io: Io,
    give_up: i64,

    fn init(io: Io) Patience {
        return .{ .io = io, .give_up = seconds(io) + patience_seconds };
    }

    fn wait(self: Patience, account: *Account, operation: []const u8, reason: []const u8) !void {
        _ = account.failures.fetchAdd(1, .monotonic);
        if (seconds(self.io) >= self.give_up) {
            std.debug.print("{s} {s}: {s}\n", .{ account.user, operation, reason });
            return error.OutageTooLong;
        }
        try self.io.sleep(.fromSeconds(1), .awake);
    }
};

fn seconds(io: Io) i64 {
    return @intCast(@divTrunc(Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds, std.time.ns_per_s));
}

const Account = struct {
    gpa: std.mem.Allocator,
    http: *matrix.HttpClient,
    user: []const u8,
    room_id: []const u8 = "",
    session: matrix.auth.Session,
    syncer: matrix.SyncClient,
    sync_path: []u8,
    db: Store,
    crypto_path: []u8,
    machine: *crypto.Machine,
    client: crypto.Client,

    /// Number of the last message that the server accepted. The first one is 1.
    sent: std.atomic.Value(u64) = .init(0),
    sending: std.atomic.Value(bool) = .init(false),
    failures: std.atomic.Value(u64) = .init(0),
    /// Numbers of the last messages seen in the timeline.
    seen_own: u64 = 0,
    seen_peer: u64 = 0,
    commits: Mean = .{},
    sends: Mean = .{},

    fn init(self: *Account, io: Io, gpa: std.mem.Allocator, http: *matrix.HttpClient, base_url: []const u8, user: []const u8, password: []const u8, directory: []const u8) !void {
        var outcome = try matrix.auth.login(http, gpa, base_url, .{
            .credentials = .{ .password = .{ .identifier = .{ .user = user }, .password = password } },
            .refresh_token = true,
        }, .{ .scheme_policy = .allow_loopback_http, .timeout = timeout });
        defer outcome.deinit(gpa);
        if (outcome != .authenticated) return error.LoginFailed;
        var session = try matrix.auth.Session.fromLogin(gpa, base_url, .allow_loopback_http, outcome.authenticated);
        errdefer session.deinit(gpa);
        const sync_path = try std.fmt.allocPrint(gpa, "{s}/{s}-sync.db", .{ directory, user });
        errdefer gpa.free(sync_path);
        const crypto_path = try std.fmt.allocPrint(gpa, "{s}/{s}-crypto", .{ directory, user });
        errdefer gpa.free(crypto_path);
        const device_id = session.device_id orelse return error.MissingDeviceId;
        const machine = try crypto.Machine.openSqlite(crypto_path, passphrase, session.user_id, device_id);
        errdefer machine.deinit() catch {};
        const db = try Store.open(io, gpa, sync_path, .{ .user_id = session.user_id, .device_id = device_id });
        self.* = .{
            .gpa = gpa,
            .http = http,
            .user = user,
            .session = session,
            .syncer = .init(gpa, http, &self.session),
            .sync_path = sync_path,
            .db = db,
            .crypto_path = crypto_path,
            .machine = machine,
            .client = .init(gpa, machine),
        };
    }

    fn deinit(self: *Account) void {
        self.client.deinit();
        self.syncer.deinit();
        self.db.close();
        self.machine.deinit() catch @panic("crypto shutdown failed");
        self.gpa.free(self.sync_path);
        self.gpa.free(self.crypto_path);
        self.session.deinit(self.gpa);
    }

    /// What restarting an application does. An error ends the process, so nothing is restored.
    fn reopen(self: *Account, io: Io) !void {
        const device_id = self.session.device_id.?;
        self.db.close();
        self.db = try Store.open(io, self.gpa, self.sync_path, .{ .user_id = self.session.user_id, .device_id = device_id });
        const loaded = try self.db.load(self.gpa);
        self.syncer.store.deinit();
        self.syncer.store = loaded;
        self.client.deinit();
        try self.machine.deinit();
        self.machine = try crypto.Machine.openSqlite(self.crypto_path, passphrase, self.session.user_id, device_id);
        self.client = .init(self.gpa, self.machine);
    }

    fn refresh(self: *Account, io: Io) !void {
        const patience: Patience = .init(io);
        while (true) {
            var outcome = try self.session.refresh(self.http, self.gpa, .{ .timeout = timeout });
            defer outcome.deinit(self.gpa);
            switch (outcome) {
                .refreshed => return,
                else => try patience.wait(self, "refresh", @tagName(outcome)),
            }
        }
    }

    fn sendUntil(self: *Account, io: Io, end: i64) anyerror!void {
        defer self.sending.store(false, .release);
        while (seconds(io) < end) {
            const number = self.sent.load(.monotonic) + 1;
            var body: [32]u8 = undefined;
            // The same transaction ID on every attempt, because a lost response may hide a delivery.
            const transaction_id = matrix.send.newTransactionId(io);
            const patience: Patience = .init(io);
            const started: Io.Clock.Timestamp = .now(io, .awake);
            while (true) {
                var outcome = try self.client.sendEncryptedText(io, self.gpa, self.http, &self.session, .{
                    .room_id = self.room_id,
                    .transaction_id = &transaction_id,
                    .msgtype = .text,
                    .body = try std.fmt.bufPrint(&body, "{d}", .{number}),
                }, .{ .timeout = timeout });
                defer outcome.deinit(self.gpa);
                switch (outcome) {
                    .sent => break,
                    .failed => |reason| try patience.wait(self, "send", @tagName(reason)),
                }
            }
            self.sends.add(io, started);
            self.sent.store(number, .release);
            try io.sleep(send_pause, .awake);
        }
    }

    fn receive(self: *Account, io: Io, peer: *Account, end: i64) anyerror!void {
        while (true) {
            const quiet = !self.sending.load(.acquire) and !peer.sending.load(.acquire);
            if (quiet and self.seen_own >= self.sent.load(.acquire) and self.seen_peer >= peer.sent.load(.acquire)) return;
            if (seconds(io) > end + patience_seconds) {
                std.debug.print("{s}: own {d}/{d}, peer {d}/{d}\n", .{ self.user, self.seen_own, self.sent.load(.acquire), self.seen_peer, peer.sent.load(.acquire) });
                return error.MessageLost;
            }
            var update = try self.sync(io);
            defer update.deinit(self.gpa);
            for (update.changes.rooms) |room| {
                if (!std.mem.eql(u8, room.room_id, self.room_id)) continue;
                if (room.gap != null) return error.UnexpectedGap;
                for (room.timeline) |entry| try self.check(io, peer, entry.event);
            }
        }
    }

    /// Both senders wait for each message, so a skipped or repeated number is a lost or duplicate message.
    fn check(self: *Account, io: Io, peer: *Account, raw: matrix.sync.RawEvent) !void {
        const Header = struct { type: []const u8, sender: []const u8 };
        const header = try std.json.parseFromSlice(Header, self.gpa, raw.bytes, .{ .ignore_unknown_fields = true });
        defer header.deinit();
        if (!std.mem.eql(u8, header.value.type, "m.room.encrypted")) return;
        const own = std.mem.eql(u8, header.value.sender, self.session.user_id);
        if (!own and !std.mem.eql(u8, header.value.sender, peer.session.user_id)) return error.UnexpectedSender;
        const seen = if (own) &self.seen_own else &self.seen_peer;

        var decrypted = self.client.decryptRoomEvent(io, self.gpa, self.room_id, raw) catch |err| {
            std.debug.print("{s}: cannot decrypt message {d} of {s}: {t}\n", .{ self.user, seen.* + 1, header.value.sender, err });
            return error.Undecryptable;
        };
        defer decrypted.deinit(self.gpa);
        const content = decrypted.event.object.get("content") orelse return error.MissingContent;
        const number = try std.fmt.parseInt(u64, content.object.get("body").?.string, 10);
        if (number != seen.* + 1) {
            std.debug.print("{s}: message {d} of {s} after {d}\n", .{ self.user, number, header.value.sender, seen.* });
            return if (number <= seen.*) error.DuplicateMessage else error.MessageLost;
        }
        seen.* = number;
    }

    /// Syncs and commits one batch.
    fn sync(self: *Account, io: Io) !matrix.SyncClient.Update {
        const patience: Patience = .init(io);
        while (true) {
            var outcome = try self.syncer.next(.{ .timeout_ms = 5000, .timeout = timeout, .filter = filter });
            switch (outcome) {
                .failed => |*reason| {
                    defer reason.deinit();
                    try patience.wait(self, "sync", @tagName(reason.*));
                },
                .updated => |*update| {
                    errdefer update.deinit(self.gpa);
                    const target: crypto.replay.FlushTarget = .{ .http = self.http, .session = &self.session, .options = .{ .timeout = timeout } };
                    var result = try crypto.replay.applyUpdate(&self.client, io, self.gpa, update, self, commit, target);
                    defer result.deinit(self.gpa);
                    if (result != .committed) return error.CommitFailed;
                    // A failed flush stays queued, and the next sync repeats it.
                    if (result.committed.flush == .outcome and result.committed.flush.outcome == .failed) _ = self.failures.fetchAdd(1, .monotonic);
                    return update.*;
                },
            }
        }
    }

    fn commit(self: *Account, allocator: std.mem.Allocator, changes: matrix.SyncStore.Changes) !void {
        const started: Io.Clock.Timestamp = .now(self.http.client.io, .awake);
        try self.db.save(allocator, changes);
        self.commits.add(self.http.client.io, started);
    }

    fn syncUntilMembership(self: *Account, io: Io, room_id: []const u8, membership: matrix.SyncStore.Membership) !void {
        for (0..20) |_| {
            var update = try self.sync(io);
            update.deinit(self.gpa);
            if (self.syncer.store.room(room_id)) |room| if (room.membership == membership) return;
        }
        return error.RoomNotSynced;
    }
};
