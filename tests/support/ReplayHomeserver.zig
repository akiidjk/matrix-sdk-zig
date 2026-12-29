//! Synthetic loopback Matrix homeserver for offline E2EE outbox, replay, and rotation tests.
//! Supports full key upload/query/claim, to-device routing, transaction_id deduplication with
//! `unsigned.transaction_id` echoes, `/sync`, and deterministic fault/latency injection.
const std = @import("std");
const matrix = @import("matrix");

pub const alice = "@alice:example.org";
pub const alice_device = "ALICE";
pub const bob = "@bob:example.org";
pub const bob_device = "BOB";
pub const room_id = "!room:example.org";
pub const encoded_room = "%21room%3Aexample.org";
pub const new_room_id = "!new:example.org";
const encoded_new_room = "%21new%3Aexample.org";
pub const passphrase = "synthetic-outbox-passphrase";

pub fn makeSession(
    allocator: std.mem.Allocator,
    base_url: []const u8,
    user_id: []const u8,
    device_id: ?[]const u8,
    token: []const u8,
) !matrix.auth.Session {
    return .init(allocator, .{
        .base_url = base_url,
        .scheme_policy = .allow_loopback_http,
        .user_id = user_id,
        .access_token = token,
        .device_id = device_id,
    });
}

pub const ReplayHomeserver = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    listener: std.Io.net.Server,
    task: std.Io.Future(void) = undefined,
    stopping: std.atomic.Value(bool) = .init(false),
    mutex: std.Io.Mutex = .init,
    device_keys: std.StringHashMapUnmanaged(std.StringHashMapUnmanaged([]u8)) = .empty,
    otks: std.StringHashMapUnmanaged(std.StringHashMapUnmanaged(std.StringHashMapUnmanaged([]u8))) = .empty,
    to_device_queues: std.StringHashMapUnmanaged(std.ArrayList([]u8)) = .empty,
    room_events: std.ArrayList([]u8) = .empty,
    txn_event_ids: std.StringHashMapUnmanaged([]u8) = .empty,
    event_counter: usize = 0,
    send_attempts: std.atomic.Value(usize) = .init(0),
    upload_attempts: usize = 0,
    to_device_attempts: usize = 0,
    to_device_to_bob_count: usize = 0,
    encryption_status: []const u8 = "200 OK",
    encryption_json: []const u8 = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"rotation_period_msgs\":100}",
    joined_json: []const u8 = "{\"joined\":{\"@alice:example.org\":{},\"@bob:example.org\":{}}}",
    fail_send_status: ?[]const u8 = null,
    fail_send_body: []const u8 = "",
    fail_send_retry_after: ?[]const u8 = null,
    fail_send_remaining: usize = 0,
    delay_send_ms: u64 = 0,
    delay_send_on_attempt: usize = 0,
    cancel_delay: std.atomic.Value(bool) = .init(false),
    in_delay: std.atomic.Value(bool) = .init(false),
    fail_to_device_status: ?[]const u8 = null,
    fail_to_device_body: []const u8 = "",
    fail_to_device_remaining: usize = 0,
    fail_upload_status: ?[]const u8 = null,
    fail_upload_body: []const u8 = "",
    fail_upload_remaining: usize = 0,
    sync_response_json: ?[]const u8 = null,
    drop_next_put_response: bool = false,
    expected_alice_token: []const u8 = "tok-alice",
    /// In place of `sync_response_json`: batch `n` after token `s<n>`, and then the token is rejected.
    sync_batches: ?[]const []const u8 = null,
    /// Target and body of each timeline event that arrives in plaintext, one per line.
    plaintext: std.ArrayList(u8) = .empty,
    /// How many `sync` requests asked for an answer at once.
    quick_syncs: usize = 0,
    /// How many of the next `keys/query` requests fail.
    fail_queries: usize = 0,
    /// Once bob's devices were queried, fail the queries for other users.
    query_only_bob: bool = false,
    has_queried_bob: bool = false,
    /// The body of the last upload.
    upload: std.ArrayList(u8) = .empty,
    /// The device of `expected_alice_token`.
    alice_device_id: []const u8 = alice_device,
    /// The user of the token "tok-bob".
    bob_id: []const u8 = bob,
    /// The server name of users whose keys `keys/query` reports as unavailable, with status 200.
    unreachable_server: ?[]const u8 = null,
    /// Holds the fields below.
    arena: std.heap.ArenaAllocator,
    /// Public cross-signing keys by user, as uploaded.
    identities: std.json.ObjectMap = .empty,
    account_data: std.json.ObjectMap = .empty,
    /// The only backup version, "1".
    backup: ?std.json.ObjectMap = null,
    backup_keys: std.json.ObjectMap = .empty,
    /// Uploads of a new identity need it.
    password: ?[]const u8 = null,
    identity_uploads: usize = 0,
    /// Stores the next identity but answers with an error.
    lose_identity_reply: bool = false,
    /// After a lost answer, how the server refuses the authentication session, which it has ended.
    ended_session: enum { none, challenge, unknown } = .none,
    /// Stores the next backup version but answers with an error.
    lose_backup_reply: bool = false,
    /// Answers requests whose "METHOD target" contains `match`.
    fault: ?struct { match: []const u8, status: []const u8, body: []const u8 = "{}" } = null,
    /// Bodies of all requests about identities, backups and account data.
    account_bodies: std.ArrayList(u8) = .empty,

    pub fn start(self: *ReplayHomeserver, io: std.Io, allocator: std.mem.Allocator) !void {
        const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
        self.* = .{
            .io = io,
            .allocator = allocator,
            .listener = try addr.listen(io, .{ .reuse_address = true }),
            .arena = .init(allocator),
        };
        errdefer self.listener.deinit(io);
        self.task = try io.concurrent(serve, .{self});
    }

    pub fn deinit(self: *ReplayHomeserver) void {
        self.stopping.store(true, .release);
        self.task.cancel(self.io);
        self.listener.deinit(self.io);

        var dk_it = self.device_keys.iterator();
        while (dk_it.next()) |user_entry| {
            var dev_it = user_entry.value_ptr.iterator();
            while (dev_it.next()) |dev_entry| {
                self.allocator.free(dev_entry.key_ptr.*);
                self.allocator.free(dev_entry.value_ptr.*);
            }
            user_entry.value_ptr.deinit(self.allocator);
            self.allocator.free(user_entry.key_ptr.*);
        }
        self.device_keys.deinit(self.allocator);

        var otk_it = self.otks.iterator();
        while (otk_it.next()) |user_entry| {
            var dev_it = user_entry.value_ptr.iterator();
            while (dev_it.next()) |dev_entry| {
                var key_it = dev_entry.value_ptr.iterator();
                while (key_it.next()) |k| {
                    self.allocator.free(k.key_ptr.*);
                    self.allocator.free(k.value_ptr.*);
                }
                dev_entry.value_ptr.deinit(self.allocator);
                self.allocator.free(dev_entry.key_ptr.*);
            }
            user_entry.value_ptr.deinit(self.allocator);
            self.allocator.free(user_entry.key_ptr.*);
        }
        self.otks.deinit(self.allocator);

        var td_it = self.to_device_queues.iterator();
        while (td_it.next()) |entry| {
            for (entry.value_ptr.items) |ev| self.allocator.free(ev);
            entry.value_ptr.deinit(self.allocator);
            self.allocator.free(entry.key_ptr.*);
        }
        self.to_device_queues.deinit(self.allocator);

        var txn_it = self.txn_event_ids.iterator();
        while (txn_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*);
        }
        self.txn_event_ids.deinit(self.allocator);

        self.arena.deinit();
        self.account_bodies.deinit(self.allocator);
        self.plaintext.deinit(self.allocator);
        self.upload.deinit(self.allocator);
        for (self.room_events.items) |ev| self.allocator.free(ev);
        self.room_events.deinit(self.allocator);
    }

    pub fn url(self: *const ReplayHomeserver, buf: []u8) ![]const u8 {
        return std.fmt.bufPrint(buf, "http://127.0.0.1:{d}", .{self.listener.socket.address.getPort()});
    }

    pub fn sendAttempts(self: *const ReplayHomeserver) usize {
        return self.send_attempts.load(.acquire);
    }

    fn serve(self: *ReplayHomeserver) void {
        while (!self.stopping.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch return;
            defer stream.close(self.io);
            self.handleConn(stream) catch {};
        }
    }

    fn handleConn(self: *ReplayHomeserver, stream: std.Io.net.Stream) !void {
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var reader = stream.reader(self.io, &rbuf);
        var writer = stream.writer(self.io, &wbuf);

        while (true) {
            var head: std.ArrayList(u8) = .empty;
            defer head.deinit(self.allocator);
            while (true) {
                var b: [1]u8 = undefined;
                reader.interface.readSliceAll(&b) catch |err| switch (err) {
                    error.EndOfStream => return,
                    else => return err,
                };
                try head.append(self.allocator, b[0]);
                if (head.items.len >= 4 and std.mem.eql(u8, head.items[head.items.len - 4 ..], "\r\n\r\n")) break;
            }
            const line_end = std.mem.find(u8, head.items, "\r\n") orelse return;
            var parts = std.mem.splitScalar(u8, head.items[0..line_end], ' ');
            const method = parts.next() orelse return;
            const target = parts.next() orelse return;
            const headers = head.items[line_end + 2 .. head.items.len - 2];

            var body_len: usize = 0;
            var auth_token: []const u8 = "";
            var lines = std.mem.splitSequence(u8, headers, "\r\n");
            while (lines.next()) |line| {
                const colon = std.mem.findScalar(u8, line, ':') orelse continue;
                const name = line[0..colon];
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                    body_len = try std.fmt.parseInt(usize, val, 10);
                } else if (std.ascii.eqlIgnoreCase(name, "authorization")) {
                    if (std.mem.startsWith(u8, val, "Bearer ")) auth_token = val["Bearer ".len..];
                }
            }
            const body = try self.allocator.alloc(u8, body_len);
            defer self.allocator.free(body);
            if (body_len > 0) try reader.interface.readSliceAll(body);

            const resp = try self.dispatch(method, target, auth_token, body);
            defer self.allocator.free(resp.body);
            if (resp.delay_ms > 0) {
                self.in_delay.store(true, .release);
                defer self.in_delay.store(false, .release);
                var slept: u64 = 0;
                while (slept < resp.delay_ms and !self.stopping.load(.acquire) and !self.cancel_delay.load(.acquire)) : (slept += 10) {
                    self.io.sleep(.fromMilliseconds(10), .awake) catch return;
                }
            }
            if (resp.drop) return;
            if (resp.retry_after) |ra| {
                try writer.interface.print(
                    "HTTP/1.1 {s}\r\nContent-Type: application/json\r\nRetry-After: {s}\r\nContent-Length: {d}\r\n\r\n{s}",
                    .{ resp.status, ra, resp.body.len, resp.body },
                );
            } else {
                try writer.interface.print(
                    "HTTP/1.1 {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
                    .{ resp.status, resp.body.len, resp.body },
                );
            }
            try writer.interface.flush();
        }
    }

    const Reply = struct {
        status: []const u8 = "200 OK",
        body: []u8,
        retry_after: ?[]const u8 = null,
        drop: bool = false,
        delay_ms: u64 = 0,
    };

    fn dispatch(self: *ReplayHomeserver, method: []const u8, full_target: []const u8, auth_token: []const u8, body: []const u8) !Reply {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        // A room that a test creates behaves like the first one.
        const target = try std.mem.replaceOwned(u8, a, full_target, encoded_new_room, encoded_room);

        const sender: []const u8 = if (std.mem.eql(u8, auth_token, self.expected_alice_token))
            alice
        else if (std.mem.eql(u8, auth_token, "tok-bob"))
            self.bob_id
        else {
            return .{
                .status = "401 Unauthorized",
                .body = try self.allocator.dupe(u8, "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"expired\"}"),
            };
        };

        if (self.fault) |fault| if (std.mem.find(u8, try std.mem.concat(a, u8, &.{ method, " ", target }), fault.match) != null)
            return .{ .status = fault.status, .body = try self.allocator.dupe(u8, fault.body) };
        if (try self.accountReply(a, method, target, sender, body)) |reply| return reply;

        if (std.mem.endsWith(u8, target, "/account/whoami")) return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{
            .user_id = sender,
            .device_id = if (std.mem.eql(u8, sender, alice)) self.alice_device_id else bob_device,
        }, .{}) };
        if (std.mem.eql(u8, target, "/_matrix/client/v3/createRoom"))
            return .{ .body = try self.allocator.dupe(u8, "{\"room_id\":\"" ++ new_room_id ++ "\"}") };
        if (std.mem.startsWith(u8, target, "/_matrix/media/v3/upload")) {
            self.upload.clearRetainingCapacity();
            try self.upload.appendSlice(self.allocator, body);
            return .{ .body = try self.allocator.dupe(u8, "{\"content_uri\":\"mxc://example.org/media\"}") };
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.startsWith(u8, target, "/_matrix/client/v3/sync")) {
            if (std.mem.find(u8, target, "timeout=0&") != null or std.mem.endsWith(u8, target, "timeout=0")) self.quick_syncs += 1;
            if (self.sync_batches) |batches| {
                const since = if (std.mem.find(u8, target, "&since=s")) |at| target[at + "&since=s".len] - '0' else 0;
                if (since < batches.len) return .{ .body = try self.allocator.dupe(u8, batches[since]) };
                return .{ .status = "401 Unauthorized", .body = try self.allocator.dupe(u8, "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"synthetic\"}") };
            }
            const sync_body = self.sync_response_json orelse "{\"next_batch\":\"s-empty\"}";
            return .{ .body = try self.allocator.dupe(u8, sync_body) };
        }

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/_matrix/client/v3/keys/upload")) {
            self.upload_attempts += 1;
            if (self.fail_upload_remaining > 0) {
                self.fail_upload_remaining -= 1;
                return .{
                    .status = self.fail_upload_status.?,
                    .body = try self.allocator.dupe(u8, self.fail_upload_body),
                };
            }
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            if (parsed.object.get("device_keys")) |dk| {
                const dev = dk.object.get("device_id").?.string;
                const uid = dk.object.get("user_id").?.string;
                const gop = try self.device_keys.getOrPut(self.allocator, uid);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try self.allocator.dupe(u8, uid);
                    gop.value_ptr.* = .empty;
                }
                const dgop = try gop.value_ptr.getOrPut(self.allocator, dev);
                if (dgop.found_existing) {
                    self.allocator.free(dgop.value_ptr.*);
                } else {
                    dgop.key_ptr.* = try self.allocator.dupe(u8, dev);
                }
                dgop.value_ptr.* = try std.json.Stringify.valueAlloc(self.allocator, dk, .{});
            }
            var signed_count: usize = 0;
            if (parsed.object.get("one_time_keys")) |ok| {
                const dev = if (std.mem.eql(u8, sender, alice)) self.alice_device_id else bob_device;
                const u_gop = try self.otks.getOrPut(self.allocator, sender);
                if (!u_gop.found_existing) {
                    u_gop.key_ptr.* = try self.allocator.dupe(u8, sender);
                    u_gop.value_ptr.* = .empty;
                }
                const d_gop = try u_gop.value_ptr.getOrPut(self.allocator, dev);
                if (!d_gop.found_existing) {
                    d_gop.key_ptr.* = try self.allocator.dupe(u8, dev);
                    d_gop.value_ptr.* = .empty;
                }
                var it = ok.object.iterator();
                while (it.next()) |entry| {
                    const k_gop = try d_gop.value_ptr.getOrPut(self.allocator, entry.key_ptr.*);
                    if (k_gop.found_existing) {
                        self.allocator.free(k_gop.value_ptr.*);
                    } else {
                        k_gop.key_ptr.* = try self.allocator.dupe(u8, entry.key_ptr.*);
                    }
                    k_gop.value_ptr.* = try std.json.Stringify.valueAlloc(self.allocator, entry.value_ptr.*, .{});
                }
                signed_count = d_gop.value_ptr.count();
            }
            return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{
                .one_time_key_counts = .{ .signed_curve25519 = signed_count },
            }, .{}) };
        }

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/_matrix/client/v3/keys/query")) {
            const has_bob = std.mem.find(u8, body, try std.fmt.allocPrint(a, "\"{s}\"", .{self.bob_id})) != null;
            if (self.fail_queries > 0 or (self.query_only_bob and self.has_queried_bob and !has_bob)) {
                self.fail_queries -|= 1;
                return .{ .status = "400 Bad Request", .body = try self.allocator.dupe(u8, "{}") };
            }
            if (has_bob) self.has_queried_bob = true;
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            var dk_out: std.json.ObjectMap = .empty;
            var failures: std.json.ObjectMap = .empty;
            var it = parsed.object.get("device_keys").?.object.iterator();
            while (it.next()) |entry| {
                if (self.unreachable_server) |name| if (std.mem.endsWith(u8, entry.key_ptr.*, name)) {
                    try failures.put(a, name, .{ .object = .empty });
                    continue;
                };
                var dev_out: std.json.ObjectMap = .empty;
                if (self.device_keys.get(entry.key_ptr.*)) |devs| {
                    var dit = devs.iterator();
                    while (dit.next()) |dentry| {
                        const val = try std.json.parseFromSliceLeaky(std.json.Value, a, dentry.value_ptr.*, .{});
                        try dev_out.put(a, dentry.key_ptr.*, val);
                    }
                }
                try dk_out.put(a, entry.key_ptr.*, .{ .object = dev_out });
            }
            var out: std.json.ObjectMap = .empty;
            try out.put(a, "device_keys", .{ .object = dk_out });
            try out.put(a, "failures", .{ .object = failures });
            for ([_][]const u8{ "master_key", "self_signing_key", "user_signing_key" }) |name| {
                var users: std.json.ObjectMap = .empty;
                for (dk_out.keys()) |user| {
                    if (std.mem.eql(u8, name, "user_signing_key") and !std.mem.eql(u8, user, sender)) continue;
                    if (self.identities.get(user)) |identity| try users.put(a, user, identity.object.get(name).?);
                }
                try out.put(a, try std.mem.concat(a, u8, &.{ name, "s" }), .{ .object = users });
            }
            return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, std.json.Value{ .object = out }, .{}) };
        }

        if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/_matrix/client/v3/keys/claim")) {
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            var out_users: std.json.ObjectMap = .empty;
            var uit = parsed.object.get("one_time_keys").?.object.iterator();
            while (uit.next()) |uentry| {
                var out_devs: std.json.ObjectMap = .empty;
                var dit = uentry.value_ptr.object.iterator();
                while (dit.next()) |dentry| {
                    if (self.otks.getPtr(uentry.key_ptr.*)) |devs| {
                        if (devs.getPtr(dentry.key_ptr.*)) |keys| {
                            var kit = keys.iterator();
                            if (kit.next()) |kentry| {
                                const kname = kentry.key_ptr.*;
                                const kval_json = kentry.value_ptr.*;
                                const kval = try std.json.parseFromSliceLeaky(std.json.Value, a, kval_json, .{});
                                var claimed: std.json.ObjectMap = .empty;
                                try claimed.put(a, try a.dupe(u8, kname), kval);
                                try out_devs.put(a, dentry.key_ptr.*, .{ .object = claimed });
                                _ = keys.remove(kname);
                                self.allocator.free(kname);
                                self.allocator.free(kval_json);
                            }
                        }
                    }
                }
                try out_users.put(a, uentry.key_ptr.*, .{ .object = out_devs });
            }
            return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, .{
                .one_time_keys = std.json.Value{ .object = out_users },
                .failures = std.json.Value{ .object = .empty },
            }, .{}) };
        }

        if (std.mem.eql(u8, method, "PUT") and std.mem.startsWith(u8, target, "/_matrix/client/v3/sendToDevice/")) {
            self.to_device_attempts += 1;
            if (self.fail_to_device_remaining > 0) {
                self.fail_to_device_remaining -= 1;
                return .{
                    .status = self.fail_to_device_status.?,
                    .body = try self.allocator.dupe(u8, self.fail_to_device_body),
                };
            }
            const rest = target["/_matrix/client/v3/sendToDevice/".len..];
            const slash = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidTarget;
            const event_type = rest[0..slash];
            const parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            var uit = parsed.object.get("messages").?.object.iterator();
            while (uit.next()) |uentry| {
                if (std.mem.eql(u8, uentry.key_ptr.*, bob)) self.to_device_to_bob_count += 1;
                var dit = uentry.value_ptr.object.iterator();
                while (dit.next()) |dentry| {
                    const key = try std.fmt.allocPrint(a, "{s}|{s}", .{ uentry.key_ptr.*, dentry.key_ptr.* });
                    const gop = try self.to_device_queues.getOrPut(self.allocator, key);
                    if (!gop.found_existing) {
                        gop.key_ptr.* = try self.allocator.dupe(u8, key);
                        gop.value_ptr.* = .empty;
                    }
                    const ev_json = try std.json.Stringify.valueAlloc(self.allocator, .{
                        .sender = sender,
                        .type = event_type,
                        .content = dentry.value_ptr.*,
                    }, .{});
                    try gop.value_ptr.append(self.allocator, ev_json);
                }
            }
            return .{ .body = try self.allocator.dupe(u8, "{}") };
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, std.mem.trimEnd(u8, target, "/"), "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/state/m.room.encryption")) {
            return .{
                .status = self.encryption_status,
                .body = try self.allocator.dupe(u8, self.encryption_json),
            };
        }

        if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/joined_members")) {
            return .{ .body = try self.allocator.dupe(u8, self.joined_json) };
        }

        if (std.mem.eql(u8, method, "PUT") and std.mem.startsWith(u8, target, "/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/")) {
            const attempt_num = self.send_attempts.fetchAdd(1, .acq_rel) + 1;
            const delay = if (self.delay_send_ms > 0 and (self.delay_send_on_attempt == 0 or attempt_num == self.delay_send_on_attempt))
                self.delay_send_ms
            else
                0;
            if (self.fail_send_remaining > 0) {
                self.fail_send_remaining -= 1;
                return .{
                    .status = self.fail_send_status.?,
                    .body = try self.allocator.dupe(u8, self.fail_send_body),
                    .retry_after = self.fail_send_retry_after,
                    .delay_ms = delay,
                };
            }
            const txn = target[("/_matrix/client/v3/rooms/" ++ encoded_room ++ "/send/m.room.encrypted/").len..];
            if (self.txn_event_ids.get(txn)) |existing_id| {
                return .{
                    .body = try std.json.Stringify.valueAlloc(self.allocator, .{ .event_id = existing_id }, .{}),
                    .delay_ms = delay,
                };
            }
            self.event_counter += 1;
            const event_id = try std.fmt.allocPrint(self.allocator, "$enc-{d}:example.org", .{self.event_counter});
            var txn_owned = false;
            errdefer if (!txn_owned) self.allocator.free(event_id);
            const txn_copy = try self.allocator.dupe(u8, txn);
            errdefer if (!txn_owned) self.allocator.free(txn_copy);
            try self.txn_event_ids.put(self.allocator, txn_copy, event_id);
            txn_owned = true;

            const content_val = try std.json.parseFromSliceLeaky(std.json.Value, a, body, .{});
            const ev_json = try std.json.Stringify.valueAlloc(self.allocator, .{
                .type = "m.room.encrypted",
                .sender = sender,
                .event_id = event_id,
                .origin_server_ts = self.event_counter,
                .content = content_val,
                .unsigned = .{
                    .age = 42,
                    .transaction_id = txn,
                },
            }, .{});
            try self.room_events.append(self.allocator, ev_json);
            if (self.drop_next_put_response) {
                self.drop_next_put_response = false;
                return .{ .body = try self.allocator.dupe(u8, ""), .drop = true, .delay_ms = delay };
            }
            return .{
                .body = try std.json.Stringify.valueAlloc(self.allocator, .{ .event_id = event_id }, .{}),
                .delay_ms = delay,
            };
        }

        if (std.mem.eql(u8, method, "PUT") and std.mem.find(u8, target, "/send/") != null) {
            try self.plaintext.print(self.allocator, "{s} {s}\n", .{ target, body });
            return .{ .body = try self.allocator.dupe(u8, "{\"event_id\":\"$plain\"}") };
        }

        return error.UnexpectedTarget;
    }

    /// Cross-signing, account data and one room key backup. Null for other requests.
    fn accountReply(self: *ReplayHomeserver, a: std.mem.Allocator, method: []const u8, target: []const u8, sender: []const u8, body: []const u8) !?Reply {
        const prefix = "/_matrix/client/v3/";
        if (!std.mem.startsWith(u8, target, prefix)) return null;
        const path = target[prefix.len..];
        const is_get = std.mem.eql(u8, method, "GET");
        const keep = self.arena.allocator();
        const parsed: std.json.Value = if (body.len == 0) .null else try std.json.parseFromSliceLeaky(std.json.Value, keep, body, .{ .allocate = .alloc_always });
        var answer: std.json.Value = .{ .object = .empty };

        if (std.mem.eql(u8, path, "keys/device_signing/upload")) {
            const auth = parsed.object.get("auth");
            const master = try std.json.Stringify.valueAlloc(a, parsed.object.get("master_key").?.object.get("keys").?, .{});
            const is_known = if (self.identities.get(sender)) |known| std.mem.eql(u8, master, try std.json.Stringify.valueAlloc(a, known.object.get("master_key").?.object.get("keys").?, .{})) else false;
            // Matrix lets a client repeat the same keys without authentication.
            if (auth != null and is_known) switch (self.ended_session) {
                .none => {},
                .challenge => return .{ .status = "401 Unauthorized", .body = try self.allocator.dupe(u8, "{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"session\":\"uia-2\",\"errcode\":\"M_UNKNOWN\",\"error\":\"synthetic\"}") },
                .unknown => return .{ .status = "400 Bad Request", .body = try self.allocator.dupe(u8, "{\"errcode\":\"M_UNKNOWN\",\"error\":\"synthetic\"}") },
            };
            if (self.password) |password| if (auth != null or !is_known) {
                const is_right = if (auth) |value| std.mem.eql(u8, value.object.get("password").?.string, password) else false;
                if (!is_right) return .{ .status = "401 Unauthorized", .body = try self.allocator.dupe(u8, if (auth == null)
                    "{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"session\":\"uia\"}"
                else
                    "{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"session\":\"uia\",\"errcode\":\"M_FORBIDDEN\",\"error\":\"synthetic\"}") };
            };
            self.identity_uploads += 1;
            try self.identities.put(keep, sender, parsed);
            if (self.lose_identity_reply) {
                self.lose_identity_reply = false;
                return .{ .status = "502 Bad Gateway", .body = try self.allocator.dupe(u8, "{}") };
            }
        } else if (std.mem.eql(u8, path, "keys/signatures/upload")) {
            for (parsed.object.keys(), parsed.object.values()) |user, objects| for (objects.object.keys(), objects.object.values()) |name, signed| {
                if (self.device_keys.getPtr(user)) |devices| if (devices.getPtr(name)) |stored| {
                    var value = try std.json.parseFromSliceLeaky(std.json.Value, a, stored.*, .{});
                    try addSignatures(a, &value, signed);
                    const updated = try std.json.Stringify.valueAlloc(self.allocator, value, .{});
                    self.allocator.free(stored.*);
                    stored.* = updated;
                    continue;
                };
                try addSignatures(keep, self.identities.getPtr(user).?.object.getPtr("master_key").?, signed);
            };
        } else if (std.mem.startsWith(u8, path, "user/") and std.mem.find(u8, path, "/account_data/") != null) {
            const name = path[std.mem.findLast(u8, path, "/").? + 1 ..];
            if (is_get) answer = self.account_data.get(name) orelse return try self.notFound() else {
                try self.account_data.put(keep, try keep.dupe(u8, name), parsed);
            }
        } else if (std.mem.startsWith(u8, path, "room_keys/version")) {
            if (is_get) {
                answer = .{ .object = try (self.backup orelse return try self.notFound()).clone(a) };
                try answer.object.put(a, "count", .{ .integer = 0 });
                try answer.object.put(a, "etag", .{ .string = "0" });
            } else self.backup = parsed.object;
            if (!is_get and self.lose_backup_reply) {
                self.lose_backup_reply = false;
                return .{ .status = "502 Bad Gateway", .body = try self.allocator.dupe(u8, "{}") };
            }
            try answer.object.put(a, "version", .{ .string = "1" });
        } else if (std.mem.startsWith(u8, path, "room_keys/keys?version=1")) {
            if (is_get) try answer.object.put(a, "rooms", .{ .object = self.backup_keys }) else {
                const rooms = parsed.object.get("rooms").?.object;
                for (rooms.keys(), rooms.values()) |room, sessions| {
                    const stored = try self.backup_keys.getOrPutValue(keep, room, sessions);
                    const from = sessions.object.get("sessions").?.object;
                    for (from.keys(), from.values()) |id, session| try stored.value_ptr.object.getPtr("sessions").?.object.put(keep, id, session);
                }
                try answer.object.put(a, "count", .{ .integer = 1 });
                try answer.object.put(a, "etag", .{ .string = "1" });
            }
        } else return null;
        try self.account_bodies.appendSlice(self.allocator, body);
        return .{ .body = try std.json.Stringify.valueAlloc(self.allocator, answer, .{}) };
    }

    fn notFound(self: *ReplayHomeserver) !Reply {
        return .{ .status = "404 Not Found", .body = try self.allocator.dupe(u8, "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}") };
    }

    fn addSignatures(a: std.mem.Allocator, target: *std.json.Value, source: std.json.Value) !void {
        const all = try target.object.getOrPutValue(a, "signatures", .{ .object = .empty });
        const added = source.object.get("signatures").?.object;
        for (added.keys(), added.values()) |user, signatures| {
            const ours = try all.value_ptr.object.getOrPutValue(a, user, .{ .object = .empty });
            for (signatures.object.keys(), signatures.object.values()) |name, signature| try ours.value_ptr.object.put(a, name, signature);
        }
    }

    pub fn buildSyncBatch(
        self: *ReplayHomeserver,
        allocator: std.mem.Allocator,
        next_batch: []const u8,
        user: []const u8,
        device: []const u8,
        event_start: usize,
        event_end: usize,
        consume_to_device: bool,
    ) ![]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        const key = try std.fmt.allocPrint(allocator, "{s}|{s}", .{ user, device });
        defer allocator.free(key);

        var out: std.Io.Writer.Allocating = .init(allocator);
        defer out.deinit();
        const w = &out.writer;
        try w.print("{{\"next_batch\":\"{s}\",\"to_device\":{{\"events\":[", .{next_batch});
        if (self.to_device_queues.getPtr(key)) |queue| {
            for (queue.items, 0..) |ev, i| {
                if (i > 0) try w.writeByte(',');
                try w.writeAll(ev);
                if (consume_to_device) self.allocator.free(ev);
            }
            if (consume_to_device) queue.clearRetainingCapacity();
        }
        try w.print("]}},\"rooms\":{{\"join\":{{\"{s}\":{{\"timeline\":{{\"events\":[", .{room_id});
        for (self.room_events.items[event_start..event_end], 0..) |ev, i| {
            if (i > 0) try w.writeByte(',');
            try w.writeAll(ev);
        }
        try w.writeAll("]}}}}}");
        return out.toOwnedSlice();
    }

    pub fn sessionIdAt(self: *ReplayHomeserver, allocator: std.mem.Allocator, index: usize) ![]u8 {
        try self.mutex.lock(self.io);
        defer self.mutex.unlock(self.io);
        const doc = try matrix.parseJson(allocator, self.room_events.items[index]);
        defer doc.deinit();
        return allocator.dupe(u8, doc.value.object.get("content").?.object.get("session_id").?.string);
    }
};
