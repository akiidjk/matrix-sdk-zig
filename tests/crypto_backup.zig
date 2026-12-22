const std = @import("std");
const matrix = @import("matrix");
const crypto = @import("matrix_crypto");
const TestServer = @import("support/TestServer.zig");
const oom = @import("support/oom.zig");
const Value = std.json.Value;
const RecoveryKey = crypto.backup.RecoveryKey;
const Secret = crypto.backup.Secret;
const allocator = std.testing.allocator;
const io = std.testing.io;

const alice = "@alice:example.org";
const room_a = "!a:example.org";
const room_b = "!b:example.org";
const store_passphrase = "synthetic-store-passphrase";
const text = "synthetic history";
const client_path = "/_matrix/client/v3/";
const user_path = client_path ++ "user/%40alice%3Aexample.org/account_data/";

/// A loopback homeserver for one user: keys, encrypted rooms, room key backups and account data.
const Hub = struct {
    server: TestServer = undefined,
    arena: std.heap.ArenaAllocator,
    devices: std.array_hash_map.String(Value) = .empty,
    identity: ?std.json.ObjectMap = null,
    events: std.ArrayList(struct { room: []const u8, event: Value }) = .empty,
    backups: std.ArrayList(Backup) = .empty,
    account_data: std.json.ObjectMap = .empty,
    /// "METHOD path" of every request, in order.
    log: std.ArrayList([]const u8) = .empty,
    /// Every request body, to check that no secret leaves the device.
    bodies: std.ArrayList([]const u8) = .empty,
    /// Answers requests that contain `match`.
    fault: ?struct { match: []const u8, status: []const u8 = "200 OK", body: []const u8 = "{}" } = null,

    const Backup = struct { info: std.json.ObjectMap, rooms: std.json.ObjectMap = .empty, changes: usize = 0, deleted: bool = false };

    fn start(self: *Hub) !void {
        self.* = .{ .arena = .init(allocator) };
        try self.server.start(io, handle);
    }

    fn deinit(self: *Hub) void {
        self.server.deinit();
        self.arena.deinit();
    }

    fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
        const self: *Hub = @fieldParentPtr("server", server);
        const a = self.arena.allocator();
        const method = server.lastMethod();
        const line = try std.fmt.allocPrint(a, "{s} {s}", .{ method, target });
        try self.log.append(a, line);
        const raw = try a.dupe(u8, server.lastBody());
        try self.bodies.append(a, raw);
        const token = server.lastHeader("authorization") orelse return error.MissingToken;
        const device = try a.dupe(u8, token["Bearer tok-".len..]);
        if (self.fault) |fault| if (std.mem.find(u8, line, fault.match) != null) {
            if (std.mem.eql(u8, fault.status, "stall")) {
                server.stall();
                return false;
            }
            return TestServer.replyJson(w, fault.status, fault.body);
        };
        const body: Value = if (raw.len == 0) .null else try parse(a, raw);
        const is_get = std.mem.eql(u8, method, "GET");
        if (!std.mem.startsWith(u8, target, client_path)) return error.UnexpectedTarget;
        const path = target[client_path.len..];

        if (std.mem.eql(u8, path, "keys/upload")) {
            if (body.object.get("device_keys")) |keys| try self.devices.put(a, device, keys);
            return TestServer.replyJson(w, "200 OK", "{\"one_time_key_counts\":{\"signed_curve25519\":50}}");
        }
        if (std.mem.eql(u8, path, "keys/query")) return self.query(w);
        if (std.mem.eql(u8, path, "keys/claim")) return TestServer.replyJson(w, "200 OK", "{\"one_time_keys\":{}}");
        if (std.mem.startsWith(u8, path, "sendToDevice/")) return TestServer.replyJson(w, "200 OK", "{}");
        if (std.mem.eql(u8, path, "keys/device_signing/upload")) {
            self.identity = body.object;
            return TestServer.replyJson(w, "200 OK", "{}");
        }
        if (std.mem.eql(u8, path, "keys/signatures/upload")) {
            var objects = body.object.get(alice).?.object.iterator();
            while (objects.next()) |object| {
                const signed = self.devices.getPtr(object.key_ptr.*) orelse self.identity.?.getPtr("master_key").?;
                try self.merge(signed, object.value_ptr.*);
            }
            return TestServer.replyJson(w, "200 OK", "{\"failures\":{}}");
        }
        if (std.mem.startsWith(u8, target, user_path)) {
            const name = try a.dupe(u8, target[user_path.len..]);
            if (is_get) return if (self.account_data.get(name)) |content| reply(a, w, content) else notFound(w);
            try self.account_data.put(a, name, body);
            return TestServer.replyJson(w, "200 OK", "{}");
        }
        if (std.mem.startsWith(u8, path, "room_keys/")) return self.roomKeys(w, method, path["room_keys/".len..], body);
        for ([_]struct { []const u8, []const u8 }{ .{ room_a, "rooms/%21a%3Aexample.org" }, .{ room_b, "rooms/%21b%3Aexample.org" } }) |room| {
            if (!std.mem.startsWith(u8, path, room[1])) continue;
            const action = path[room[1].len..];
            if (std.mem.eql(u8, action, "/state/m.room.encryption/")) return TestServer.replyJson(w, "200 OK", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}");
            if (std.mem.eql(u8, action, "/joined_members")) return TestServer.replyJson(w, "200 OK", "{\"joined\":{\"" ++ alice ++ "\":{}}}");
            if (!std.mem.startsWith(u8, action, "/send/m.room.encrypted/")) break;
            const event_id = try std.fmt.allocPrint(a, "$event-{d}:example.org", .{self.events.items.len});
            try self.events.append(a, .{ .room = room[0], .event = try toValue(a, .{
                .type = "m.room.encrypted",
                .sender = alice,
                .event_id = event_id,
                .origin_server_ts = 1_700_000_000_000,
                .content = body,
            }) });
            return reply(a, w, .{ .event_id = event_id });
        }
        return error.UnexpectedTarget;
    }

    fn query(self: *Hub, w: *std.Io.Writer) !bool {
        const a = self.arena.allocator();
        var devices: std.json.ObjectMap = .empty;
        var it = self.devices.iterator();
        while (it.next()) |entry| try devices.put(a, entry.key_ptr.*, entry.value_ptr.*);
        var out: std.json.ObjectMap = .empty;
        try out.put(a, "device_keys", try keyed(a, alice, .{ .object = devices }));
        if (self.identity) |identity| {
            for ([_][]const u8{ "master_key", "self_signing_key", "user_signing_key" }) |name| {
                try out.put(a, try std.mem.concat(a, u8, &.{ name, "s" }), try keyed(a, alice, identity.get(name).?));
            }
        }
        return reply(a, w, Value{ .object = out });
    }

    fn merge(self: *Hub, target: *Value, source: Value) !void {
        const a = self.arena.allocator();
        const all = try target.object.getOrPutValue(a, "signatures", .{ .object = .empty });
        const ours = try all.value_ptr.object.getOrPutValue(a, alice, .{ .object = .empty });
        var it = source.object.get("signatures").?.object.get(alice).?.object.iterator();
        while (it.next()) |entry| try ours.value_ptr.object.put(a, entry.key_ptr.*, entry.value_ptr.*);
    }

    fn roomKeys(self: *Hub, w: *std.Io.Writer, method: []const u8, path: []const u8, body: Value) !bool {
        const a = self.arena.allocator();
        if (std.mem.eql(u8, path, "version")) {
            if (std.mem.eql(u8, method, "GET")) return self.describe(w, self.current() orelse return notFound(w));
            try self.backups.append(a, .{ .info = body.object });
            return reply(a, w, .{ .version = try std.fmt.allocPrint(a, "{d}", .{self.backups.items.len}) });
        }
        if (std.mem.startsWith(u8, path, "version/")) {
            const index = self.find(path["version/".len..]) orelse return notFound(w);
            if (std.mem.eql(u8, method, "GET")) return self.describe(w, index);
            try std.testing.expectEqualStrings("DELETE", method);
            self.backups.items[index].deleted = true;
            return TestServer.replyJson(w, "200 OK", "{}");
        }
        const marker = "?version=";
        const split = std.mem.find(u8, path, marker) orelse return error.UnexpectedTarget;
        const index = self.find(path[split + marker.len ..]) orelse return notFound(w);
        const stored = &self.backups.items[index];
        if (std.mem.eql(u8, method, "GET")) {
            if (std.mem.eql(u8, path[0..split], "keys")) return reply(a, w, .{ .rooms = Value{ .object = stored.rooms } });
            const room = if (std.mem.eql(u8, path[0..split], "keys/%21a%3Aexample.org")) room_a else room_b;
            return reply(a, w, stored.rooms.get(room) orelse try parse(a, "{\"sessions\":{}}"));
        }
        if (index != self.current().?) return TestServer.replyJson(w, "403 Forbidden", "{\"errcode\":\"M_WRONG_ROOM_KEYS_VERSION\",\"error\":\"synthetic\",\"current_version\":\"2\"}");
        var rooms = body.object.get("rooms").?.object.iterator();
        while (rooms.next()) |room| {
            const target = try stored.rooms.getOrPutValue(a, room.key_ptr.*, try parse(a, "{\"sessions\":{}}"));
            var sessions = room.value_ptr.object.get("sessions").?.object.iterator();
            while (sessions.next()) |session| try target.value_ptr.object.getPtr("sessions").?.object.put(a, session.key_ptr.*, session.value_ptr.*);
        }
        stored.changes += 1;
        return reply(a, w, .{ .count = countKeys(stored), .etag = try std.fmt.allocPrint(a, "{d}", .{stored.changes}) });
    }

    fn describe(self: *Hub, w: *std.Io.Writer, index: usize) !bool {
        const a = self.arena.allocator();
        const stored = &self.backups.items[index];
        return reply(a, w, .{
            .version = try std.fmt.allocPrint(a, "{d}", .{index + 1}),
            .algorithm = stored.info.get("algorithm").?,
            .auth_data = stored.info.get("auth_data").?,
            .count = countKeys(stored),
            .etag = try std.fmt.allocPrint(a, "{d}", .{stored.changes}),
        });
    }

    fn countKeys(stored: *const Backup) usize {
        var total: usize = 0;
        for (stored.rooms.values()) |room| total += room.object.get("sessions").?.object.count();
        return total;
    }

    fn current(self: *const Hub) ?usize {
        var index = self.backups.items.len;
        while (index > 0) {
            index -= 1;
            if (!self.backups.items[index].deleted) return index;
        }
        return null;
    }

    fn find(self: *const Hub, version: []const u8) ?usize {
        const number = std.fmt.parseInt(usize, version, 10) catch return null;
        if (number == 0 or number > self.backups.items.len or self.backups.items[number - 1].deleted) return null;
        return number - 1;
    }

    fn requests(self: *const Hub) usize {
        return self.server.requests.load(.acquire);
    }

    fn count(self: *const Hub, part: []const u8) usize {
        var total: usize = 0;
        for (self.log.items) |line| total += @intFromBool(std.mem.find(u8, line, part) != null);
        return total;
    }

    /// The encrypted entry of a stored secret.
    fn secretEntry(self: *Hub, secret: Secret) *std.json.ObjectMap {
        return &self.account_data.getPtr(secret.name()).?.object.getPtr("encrypted").?.object.values()[0].object;
    }

    fn expectNeverSent(self: *const Hub, secret: []const u8) !void {
        try std.testing.expect(secret.len != 0);
        for (self.bodies.items) |body| try std.testing.expect(std.mem.find(u8, body, secret) == null);
        for (self.log.items) |line| try std.testing.expect(std.mem.find(u8, line, secret) == null);
    }
};

const Party = struct {
    hub: *Hub,
    http: *matrix.HttpClient,
    machine: *crypto.Machine,
    client: crypto.Client,
    session: matrix.auth.Session,

    fn init(hub: *Hub, http: *matrix.HttpClient, device: []const u8) !Party {
        return initWith(hub, http, device, try crypto.Machine.openMemory(alice, device));
    }

    /// Owns `machine`.
    fn initWith(hub: *Hub, http: *matrix.HttpClient, device: []const u8, machine: *crypto.Machine) !Party {
        errdefer machine.deinit() catch @panic("crypto shutdown failed");
        var url: [64]u8 = undefined;
        var token: [32]u8 = undefined;
        const session = try matrix.auth.Session.init(allocator, .{
            .base_url = try hub.server.url(&url, ""),
            .scheme_policy = .allow_loopback_http,
            .user_id = alice,
            .access_token = try std.fmt.bufPrint(&token, "tok-{s}", .{device}),
            .device_id = device,
        });
        return .{ .hub = hub, .http = http, .machine = machine, .client = .init(allocator, machine), .session = session };
    }

    fn deinit(self: *Party) void {
        self.client.deinit();
        self.machine.deinit() catch @panic("crypto shutdown failed");
        self.session.deinit(allocator);
    }

    fn bootstrap(self: *Party, reset: bool) !void {
        var outcome = try self.client.bootstrapCrossSigning(io, allocator, self.http, &self.session, .{ .reset = reset });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .uploaded);
    }

    fn send(self: *Party, room: []const u8, txn_id: []const u8) !void {
        var outcome = try self.client.sendEncryptedText(io, allocator, self.http, &self.session, .{ .room_id = room, .transaction_id = txn_id, .body = text }, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .sent);
    }

    fn flush(self: *Party) !crypto.Client.FlushOutcome {
        return self.client.flushOutgoingRequests(io, allocator, self.http, &self.session, .{});
    }

    fn createBackup(self: *Party, replace: bool) !crypto.backup.CreateOutcome {
        return self.client.createBackup(io, allocator, self.http, &self.session, .{ .replace = replace });
    }

    fn expectCreated(self: *Party, replace: bool, version: []const u8) !void {
        var outcome = try self.createBackup(replace);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .created);
        try std.testing.expectEqualStrings(version, outcome.created);
    }

    fn expectUploaded(self: *Party, requests: usize) !void {
        var outcome = try self.client.backUpRoomKeys(io, allocator, self.http, &self.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(requests, outcome.complete);
    }

    fn setUp(self: *Party, key: *const RecoveryKey, replace: bool) !crypto.backup.SetUpOutcome {
        return self.client.setUpSecretStorage(io, allocator, self.http, &self.session, key, .{ .replace = replace });
    }

    fn expectStored(self: *Party, key: *const RecoveryKey, replace: bool) !void {
        var outcome = try self.setUp(key, replace);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .stored);
        try std.testing.expectEqual(4, outcome.stored.count());
    }

    fn recover(self: *Party, recovery_key: []const u8) !crypto.backup.RecoverOutcome {
        return self.client.recover(io, allocator, self.http, &self.session, recovery_key, .{});
    }

    fn expectRecovered(self: *Party, recovery_key: []const u8, expected: crypto.backup.Recovered) !void {
        var outcome = try self.recover(recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .recovered);
        try std.testing.expectEqual(expected, outcome.recovered);
    }

    fn expectRestored(self: *Party, room: ?[]const u8, expected: crypto.backup.ImportResult) !void {
        var outcome = try self.client.restoreRoomKeys(io, allocator, self.http, &self.session, .{ .room_id = room });
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .restored);
        try std.testing.expectEqual(expected, outcome.restored);
    }

    fn expectStatus(self: *Party, version: ?[]const u8, total: usize, backed_up: usize) !void {
        const status = try self.client.backupStatus(io, allocator);
        defer status.deinit();
        if (version) |expected| {
            try std.testing.expectEqualStrings(expected, status.value.version orelse return error.BackupDisabled);
        } else try std.testing.expect(status.value.version == null);
        try std.testing.expectEqual(total, status.value.total);
        try std.testing.expectEqual(backed_up, status.value.backed_up);
    }

    /// Checks which rooms' events this device can decrypt.
    fn expectReadable(self: *Party, rooms: []const []const u8) !void {
        try std.testing.expect(self.hub.events.items.len != 0);
        for (self.hub.events.items) |entry| {
            const json = try stringify(allocator, entry.event);
            defer allocator.free(json);
            const readable = for (rooms) |room| {
                if (std.mem.eql(u8, room, entry.room)) break true;
            } else false;
            if (!readable) {
                try std.testing.expectError(error.CryptoError, self.client.decryptRoomEvent(io, allocator, entry.room, .{ .bytes = json }));
                continue;
            }
            var decrypted = try self.client.decryptRoomEvent(io, allocator, entry.room, .{ .bytes = json });
            defer decrypted.deinit(allocator);
            try std.testing.expectEqualStrings(text, decrypted.event.object.get("content").?.object.get("body").?.string);
        }
    }
};

fn parse(a: std.mem.Allocator, bytes: []const u8) !Value {
    return std.json.parseFromSliceLeaky(Value, a, bytes, .{ .allocate = .alloc_always });
}

fn stringify(a: std.mem.Allocator, value: anytype) ![]u8 {
    return std.json.Stringify.valueAlloc(a, value, .{});
}

fn toValue(a: std.mem.Allocator, value: anytype) !Value {
    return parse(a, try stringify(a, value));
}

fn keyed(a: std.mem.Allocator, key: []const u8, value: Value) !Value {
    var map: std.json.ObjectMap = .empty;
    try map.put(a, key, value);
    return .{ .object = map };
}

fn reply(a: std.mem.Allocator, w: *std.Io.Writer, value: anytype) !bool {
    return TestServer.replyJson(w, "200 OK", try stringify(a, value));
}

fn notFound(w: *std.Io.Writer) !bool {
    return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}");
}

fn expired() std.Io.Timeout {
    return .{ .deadline = std.Io.Clock.Timestamp.now(io, .awake) };
}

test "a fresh device recovers the account and reads the history, also after its store is reopened" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(root);

    var first = try Party.init(&hub, &http, "FIRST");
    defer first.deinit();
    try first.bootstrap(false);
    try first.send(room_a, "t1");
    try first.send(room_a, "t2");
    try first.send(room_b, "t3");
    try first.expectStatus(null, 2, 0);
    try std.testing.expectEqual(0, hub.count("room_keys"));
    try std.testing.expectError(error.InvalidState, first.client.backUpRoomKeys(io, allocator, &http, &first.session, .{}));

    try first.expectCreated(false, "1");
    try first.expectStatus("1", 2, 0);
    {
        var again = try first.createBackup(false);
        defer again.deinit(allocator);
        try std.testing.expectEqualStrings("1", again.exists.fields().version);
        try std.testing.expectEqual(1, hub.backups.items.len);
    }
    try first.expectUploaded(1);
    try first.expectStatus("1", 2, 2);
    try first.expectUploaded(0);

    // A flush uploads new room keys, and sending a message does not.
    try first.machine.invalidateGroupSession(room_b);
    try first.send(room_b, "t4");
    try first.expectStatus("1", 3, 2);
    {
        var flushed = try first.flush();
        defer flushed.deinit(allocator);
        try std.testing.expect(flushed == .flushed);
    }
    try first.expectStatus("1", 3, 3);
    {
        var found = try first.client.serverBackup(io, allocator, &http, &first.session, .{});
        defer found.deinit(allocator);
        try std.testing.expectEqual(3, found.found.version.fields().count);
        const trust = found.found.verification.?;
        try std.testing.expect(trust.is_trusted);
        try std.testing.expectEqual(.valid_and_trusted, trust.device_signature);
        try std.testing.expectEqual(.valid_and_trusted, trust.identity_signature);
    }

    var key = try RecoveryKey.create(allocator);
    defer key.deinit(allocator);
    try std.testing.expect(std.mem.startsWith(u8, key.recovery_key, "Es"));
    try first.expectStored(&key, false);
    // The default key is the commit point.
    const last = hub.log.items[hub.log.items.len - 1];
    try std.testing.expect(std.mem.endsWith(u8, last, "/account_data/m.secret_storage.default_key"));

    const path = try std.fs.path.join(allocator, &.{ root, "second" });
    defer allocator.free(path);
    {
        var second = try Party.initWith(&hub, &http, "SECOND", try crypto.Machine.openSqlite(path, store_passphrase, alice, "SECOND"));
        defer second.deinit();
        try second.expectReadable(&.{});
        try std.testing.expectError(error.InvalidState, second.client.restoreRoomKeys(io, allocator, &http, &second.session, .{}));
        try second.expectRecovered(key.recovery_key, .{ .backup = .recovered, .cross_signing = .recovered });
        try second.expectStatus("1", 0, 0);
        try std.testing.expect((try second.client.crossSigningStatus(io)).is_complete);
        try second.expectReadable(&.{});

        try second.expectRestored(room_a, .{ .imported = 1, .total = 1, .failed = 0 });
        try second.expectReadable(&.{room_a});
        try second.expectRestored(null, .{ .imported = 2, .total = 3, .failed = 0 });
        try second.expectReadable(&.{ room_a, room_b });
        try second.expectStatus("1", 3, 3);
        // Repeating both changes nothing.
        try second.expectRecovered(key.recovery_key, .{ .backup = .recovered, .cross_signing = .recovered });
        try second.expectRestored(null, .{ .imported = 0, .total = 3, .failed = 0 });
        try second.expectUploaded(0);
    }
    {
        var second = try Party.initWith(&hub, &http, "SECOND", try crypto.Machine.openSqlite(path, store_passphrase, alice, "SECOND"));
        defer second.deinit();
        try second.expectReadable(&.{ room_a, room_b });
        try second.expectStatus("1", 3, 3);
        try std.testing.expect((try second.client.crossSigningStatus(io)).is_complete);
        // The recovered device writes to the same backup.
        try second.send(room_a, "t5");
        try second.expectUploaded(1);
        try std.testing.expectEqual(4, Hub.countKeys(&hub.backups.items[0]));
    }

    // The first device sees the recovered one as signed by the account's identity.
    try first.machine.updateTrackedUsers("[\"" ++ alice ++ "\"]");
    const requests = try first.machine.queryKeys(allocator, "[\"" ++ alice ++ "\"]");
    defer allocator.free(requests);
    try first.client.queueRequests(io, requests);
    var queried = try first.client.sendQueuedRequests(io, allocator, &http, &first.session, .{});
    defer queried.deinit(allocator);
    try std.testing.expectEqual(1, queried.flushed);
    const devices = try first.client.userDevices(io, allocator, alice);
    defer devices.deinit();
    for (devices.value) |device| {
        if (std.mem.eql(u8, device.device_id, "SECOND")) break try std.testing.expect(device.is_cross_signing_trusted);
    } else return error.UnknownDevice;

    try hub.expectNeverSent(text);
    try hub.expectNeverSent(key.recovery_key);
    for (std.enums.values(Secret)) |name| {
        const secret = (try first.machine.exportSecret(allocator, name)).?;
        defer crypto.backup.freeSecret(allocator, secret);
        try hub.expectNeverSent(secret);
    }
}

test "a failing backup is not acknowledged and holds back no other request" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var first = try Party.init(&hub, &http, "FIRST");
    defer first.deinit();
    try first.expectCreated(false, "1");
    try first.send(room_a, "t1");

    for ([_]struct { []const u8, []const u8, std.meta.Tag(crypto.HttpFailure) }{
        .{ "403 Forbidden", "{\"errcode\":\"M_WRONG_ROOM_KEYS_VERSION\",\"error\":\"synthetic\"}", .matrix_error },
        .{ "429 Too Many Requests", "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"synthetic\",\"retry_after_ms\":1}", .matrix_error },
        .{ "307 Temporary Redirect", "", .http_status },
        .{ "200 OK", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"synthetic\"}", .invalid_response },
        .{ "200 OK", "[]", .invalid_response },
        .{ "200 OK", "{", .invalid_response },
        .{ "200 OK", "{}", .invalid_response },
        .{ "200 OK", "{\"count\":1}", .invalid_response },
    }, 0..) |case, index| {
        hub.fault = .{ .match = "PUT " ++ client_path ++ "room_keys/keys", .status = case[0], .body = case[1] };
        var txn: [8]u8 = undefined;
        const sent_before = hub.count("room_keys/keys");
        try first.send(room_a, try std.fmt.bufPrint(&txn, "f{d}", .{index}));
        try std.testing.expectEqual(sent_before, hub.count("room_keys/keys"));

        // Marks our own user as changed, so a key query is pending too.
        const batch = try matrix.sync.parseBatch(allocator, "{\"next_batch\":\"s\",\"device_one_time_keys_count\":{\"signed_curve25519\":50},\"device_lists\":{\"changed\":[\"" ++ alice ++ "\"]}}");
        defer batch.deinit();
        allocator.free(try first.client.processSyncChanges(io, allocator, &batch.value));
        const queries = hub.count("keys/query");
        var outcome = try first.flush();
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(crypto.RequestKind.keys_backup, outcome.failed.kind.?);
        try std.testing.expectEqual(1, outcome.failed.sent_count);
        try std.testing.expectEqual(case[2], std.meta.activeTag(outcome.failed.reason.http));
        try std.testing.expectEqual(queries + 1, hub.count("keys/query"));
        try std.testing.expectEqual(sent_before + 1, hub.count("room_keys/keys"));
        try first.expectStatus("1", 1, 0);
    }
    {
        var outcome = try first.client.backUpRoomKeys(io, allocator, &http, &first.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed.flush.reason.http == .invalid_response);
    }
    hub.fault = null;
    try first.expectUploaded(1);
    try first.expectStatus("1", 1, 1);
}

test "more room keys than fit in one request are uploaded in batches and restored" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var first = try Party.init(&hub, &http, "FIRST");
    defer first.deinit();
    const total = 101;
    for (0..total) |_| {
        try first.machine.invalidateGroupSession(room_a);
        allocator.free(try first.machine.shareRoomKey(allocator, room_a, "[]"));
    }
    try first.expectCreated(false, "1");
    try first.expectStatus("1", total, 0);
    var flushed = try first.flush();
    defer flushed.deinit(allocator);
    try std.testing.expect(flushed == .flushed);
    try first.expectStatus("1", total, 100);
    try first.expectUploaded(1);
    try first.expectStatus("1", total, total);

    // Both batches in one call.
    try first.expectCreated(true, "2");
    try first.expectUploaded(2);
    try std.testing.expectEqual(total, Hub.countKeys(&hub.backups.items[1]));
    var key = try RecoveryKey.create(allocator);
    defer key.deinit(allocator);
    try first.bootstrap(false);
    try first.expectStored(&key, false);
    var second = try Party.init(&hub, &http, "SECOND");
    defer second.deinit();
    try second.expectRecovered(key.recovery_key, .{ .backup = .recovered, .cross_signing = .recovered });
    try second.expectRestored(null, .{ .imported = total, .total = total, .failed = 0 });
}

test "a backup version can be replaced, deleted and disabled" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var first = try Party.init(&hub, &http, "FIRST");
    defer first.deinit();
    var second = try Party.init(&hub, &http, "SECOND");
    defer second.deinit();
    const none = try first.client.serverBackup(io, allocator, &http, &first.session, .{});
    try std.testing.expect(none == .no_backup);

    try first.expectCreated(false, "1");
    try first.send(room_a, "t1");
    try first.expectUploaded(1);
    {
        // Signed by a device that we have not verified.
        var found = try second.client.serverBackup(io, allocator, &http, &second.session, .{});
        defer found.deinit(allocator);
        try std.testing.expect(!found.found.verification.?.is_trusted);
    }
    // A replaced version refuses uploads, and the new one needs every key again.
    try second.expectCreated(true, "2");
    try first.send(room_b, "t2");
    {
        var outcome = try first.client.backUpRoomKeys(io, allocator, &http, &first.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("M_WRONG_ROOM_KEYS_VERSION", outcome.failed.flush.reason.http.matrix_error.value.errcode);
    }
    try first.expectCreated(true, "3");
    try first.expectStatus("3", 2, 0);
    try first.expectUploaded(1);
    try std.testing.expectEqual(2, Hub.countKeys(&hub.backups.items[2]));

    // Deleting another version keeps ours enabled.
    for ([_]struct { []const u8, std.meta.Tag(crypto.backup.DeleteOutcome), ?[]const u8 }{
        .{ "1", .deleted, "3" },
        .{ "1", .no_backup, "3" },
        .{ "3", .deleted, null },
    }) |case| {
        var outcome = try first.client.deleteBackup(io, allocator, &http, &first.session, case[0], .{});
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(case[1], std.meta.activeTag(outcome));
        try first.expectStatus(case[2], 2, if (case[2] == null) 0 else 2);
    }

    try second.expectStatus("2", 0, 0);
    try std.testing.expect(hub.current().? == 1);
    hub.backups.items[1].deleted = true;
    var gone = try second.client.restoreRoomKeys(io, allocator, &http, &second.session, .{});
    defer gone.deinit(allocator);
    try std.testing.expect(gone == .no_backup);
    try second.client.disableBackup(io);
    try second.expectStatus(null, 0, 0);
    const secret = try second.machine.exportSecret(allocator, .backup_key);
    try std.testing.expect(secret == null);
}

test "recovery refuses wrong keys and changed secrets and reports what is missing" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    const a = hub.arena.allocator();
    var first = try Party.init(&hub, &http, "FIRST");
    defer first.deinit();
    var second = try Party.init(&hub, &http, "SECOND");
    defer second.deinit();
    var key = try RecoveryKey.create(allocator);
    defer key.deinit(allocator);
    var other = try RecoveryKey.create(allocator);
    defer other.deinit(allocator);

    // Prints neither form of the key.
    const printed = try std.fmt.allocPrint(allocator, "{f}", .{key});
    defer allocator.free(printed);
    try std.testing.expect(std.mem.find(u8, printed, key.recovery_key) == null);

    const empty = try second.recover(key.recovery_key);
    try std.testing.expect(empty == .no_secret_storage);

    try first.bootstrap(false);
    try first.expectCreated(false, "1");
    try first.expectStored(&key, false);
    // Repeatable with the same key. Another one needs an explicit replacement.
    try first.expectStored(&key, false);
    {
        const puts = hub.count("PUT " ++ user_path);
        var outcome = try first.setUp(&other, false);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings(key.key_id, outcome.exists);
        try std.testing.expectEqual(puts, hub.count("PUT " ++ user_path));
    }
    {
        var outcome = try second.recover(other.recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .wrong_recovery_key);
        var open = try second.client.openSecretStorage(io, allocator, &http, &second.session, other.recovery_key, .{});
        defer open.deinit(allocator);
        try std.testing.expect(open.failed == .wrong_recovery_key);
        var opened = try second.client.openSecretStorage(io, allocator, &http, &second.session, key.recovery_key, .{});
        defer opened.deinit(allocator);
        try std.testing.expectEqualStrings(key.key_id, opened.opened.key_id);
    }

    // Any change of a stored secret is caught before this device changes its state.
    for (std.enums.values(Secret)) |name| {
        for ([_][]const u8{ "mac", "ciphertext" }) |field| {
            const entry = hub.secretEntry(name).getPtr(field).?;
            const original = entry.*;
            defer entry.* = original;
            const changed = try a.dupe(u8, original.string);
            changed[0] = if (changed[0] == 'A') 'B' else 'A';
            entry.* = .{ .string = changed };
            var outcome = try second.recover(key.recovery_key);
            defer outcome.deinit(allocator);
            try std.testing.expectEqual(name, outcome.failed.invalid_secret);
        }
    }
    // The MAC does not cover the IV, but a changed one yields bytes that are not text.
    for (std.enums.values(Secret)) |name| {
        const entry = hub.secretEntry(name).getPtr("iv").?;
        const original = entry.*;
        defer entry.* = original;
        entry.* = .{ .string = "AAAAAAAAAAAAAAAAAAAAAA" };
        var outcome = try second.recover(key.recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_secret);
        try std.testing.expectEqual(name, outcome.failed.invalid_secret);
    }
    try second.expectStatus(null, 0, 0);
    try std.testing.expect(!(try second.client.crossSigningStatus(io)).has_master);

    // Missing pieces. Every case ends with the original account data.
    const saved = try hub.account_data.clone(a);
    defer hub.account_data = saved;
    const description = try std.mem.concat(a, u8, &.{ "m.secret_storage.key.", key.key_id });
    _ = hub.account_data.orderedRemove(description);
    {
        var outcome = try second.recover(key.recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .unsupported_secret_storage);
    }
    for ([_][]const u8{
        "{}",
        "{\"algorithm\":\"org.example.unknown\"}",
        "{\"algorithm\":\"m.secret_storage.v1.aes-hmac-sha2\",\"iv\":\"AA\",\"mac\":\"AA\"}",
    }) |content| {
        try hub.account_data.put(a, description, try parse(a, content));
        var outcome = try second.recover(key.recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .unsupported_secret_storage);
    }
    hub.account_data = try saved.clone(a);
    for ([_][]const u8{ "{}", "{\"key\":\"\"}", "{\"key\":1}" }) |content| {
        try hub.account_data.put(a, "m.secret_storage.default_key", try parse(a, content));
        const outcome = try second.recover(key.recovery_key);
        try std.testing.expect(outcome == .no_secret_storage);
    }
    hub.account_data = try saved.clone(a);
    // Other clients clear a secret by storing an empty object.
    try hub.account_data.put(a, Secret.backup_key.name(), try parse(a, "{}"));
    _ = hub.account_data.orderedRemove(Secret.user_signing.name());
    try second.expectRecovered(key.recovery_key, .{ .backup = .missing, .cross_signing = .missing });
    const partial = try second.client.crossSigningStatus(io);
    try std.testing.expect(!partial.has_master and !partial.has_self_signing and !partial.has_user_signing);
    hub.account_data = try saved.clone(a);

    // The backup and the identity were replaced, but the stored secrets were not.
    var third = try Party.init(&hub, &http, "THIRD");
    defer third.deinit();
    try third.expectCreated(true, "2");
    try third.bootstrap(true);
    try second.expectRecovered(key.recovery_key, .{ .backup = .mismatched, .cross_signing = .mismatched });
    try second.expectStatus(null, 0, 0);
    try std.testing.expect(!(try second.client.crossSigningStatus(io)).has_master);
    hub.backups.items[1].deleted = true;
    hub.backups.items[0].deleted = true;
    try second.expectRecovered(key.recovery_key, .{ .backup = .missing, .cross_signing = .mismatched });

    // Replacing the default key leaves the old one useless.
    try third.expectCreated(true, "3");
    try third.expectStored(&other, true);
    {
        var outcome = try second.recover(key.recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed == .wrong_recovery_key);
    }
    try second.expectRecovered(other.recovery_key, .{ .backup = .recovered, .cross_signing = .recovered });
}

test "HTTP failures reach the caller and leave the setup repeatable" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var first = try Party.init(&hub, &http, "FIRST");
    defer first.deinit();
    var second = try Party.init(&hub, &http, "SECOND");
    defer second.deinit();
    var key = try RecoveryKey.create(allocator);
    defer key.deinit(allocator);
    try first.bootstrap(false);

    // An unreadable current version must not count as none.
    for ([_][]const u8{ "GET " ++ client_path ++ "room_keys/version", "POST " ++ client_path ++ "room_keys/version" }) |match| {
        for ([_][]const u8{ "{}", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"synthetic\"}", "{\"version\":1}", "{\"version\":\"\"}", "{\"version\":\"..\"}" }) |body| {
            hub.fault = .{ .match = match, .body = body };
            var outcome = try first.createBackup(false);
            defer outcome.deinit(allocator);
            try std.testing.expect(outcome.failed.http == .invalid_response);
            try first.expectStatus(null, 0, 0);
        }
    }
    hub.fault = null;
    try first.expectCreated(false, "1");
    try first.send(room_a, "t1");
    try first.expectUploaded(1);

    for (std.enums.values(Secret)) |name| {
        hub.fault = .{ .match = name.name(), .status = "500 Internal Server Error", .body = "synthetic" };
        var outcome = try first.setUp(&key, false);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(500, outcome.failed.http.http_status.status);
        try std.testing.expect(!hub.account_data.contains("m.secret_storage.default_key"));
    }
    hub.fault = null;
    try first.expectStored(&key, false);

    for ([_][]const u8{ "default_key", "m.secret_storage.key", "m.megolm_backup", "user_signing", "room_keys/version" }) |match| {
        hub.fault = .{ .match = match, .status = "403 Forbidden", .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"synthetic\"}" };
        var outcome = try second.recover(key.recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expectEqualStrings("M_FORBIDDEN", outcome.failed.http.matrix_error.value.errcode);
    }
    // The backup is usable although the signature of the new device failed.
    hub.fault = .{ .match = "signatures/upload", .status = "500 Internal Server Error" };
    {
        var outcome = try second.recover(key.recovery_key);
        defer outcome.deinit(allocator);
        try std.testing.expectEqual(crypto.RequestKind.signature_upload, outcome.failed.flush.kind.?);
        try second.expectStatus("1", 0, 0);
    }
    hub.fault = null;
    try second.expectRecovered(key.recovery_key, .{ .backup = .recovered, .cross_signing = .recovered });

    for ([_][]const u8{ "{}", "{\"rooms\":[]}" }) |body| {
        hub.fault = .{ .match = "room_keys/keys", .body = body };
        var outcome = try second.client.restoreRoomKeys(io, allocator, &http, &second.session, .{});
        defer outcome.deinit(allocator);
        try std.testing.expect(outcome.failed.http == .invalid_response);
    }
    hub.fault = null;
    var large = try second.client.restoreRoomKeys(io, allocator, &http, &second.session, .{ .max_body_bytes = 64 });
    defer large.deinit(allocator);
    try std.testing.expect(large.failed.http == .response_too_large);
    // The backend refuses larger inputs, so a higher limit does not help.
    const padded = try hub.arena.allocator().alloc(u8, crypto.backup.default_max_download_bytes + 1);
    @memset(padded, ' ');
    const empty = "{\"rooms\":{}}";
    @memcpy(padded[0..empty.len], empty);
    hub.fault = .{ .match = "room_keys/keys", .body = padded };
    var huge = try second.client.restoreRoomKeys(io, allocator, &http, &second.session, .{ .max_body_bytes = std.math.maxInt(usize) });
    defer huge.deinit(allocator);
    try std.testing.expect(huge.failed.http == .response_too_large);

    // A stalled answer ends at the deadline of the whole call.
    hub.fault = .{ .match = "user_signing", .status = "stall" };
    var late = try second.client.recover(io, allocator, &http, &second.session, key.recovery_key, .{ .timeout = .{ .duration = .{ .raw = .fromMilliseconds(300), .clock = .awake } } });
    defer late.deinit(allocator);
    try std.testing.expectEqual(.timeout, late.failed.http.transport);
    try hub.server.releaseStall();
}

test "invalid input, another session and an expired deadline fail before any request" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var party = try Party.init(&hub, &http, "FIRST");
    defer party.deinit();
    var other = try Party.init(&hub, &http, "OTHER");
    defer other.deinit();
    var key = try RecoveryKey.create(allocator);
    defer key.deinit(allocator);
    const client = &party.client;

    for ([_][]const u8{ "", "Es", "not a recovery key", "\xff", key.recovery_key[0 .. key.recovery_key.len - 1] }) |bad| {
        try std.testing.expect(!RecoveryKey.isWellFormed(bad));
        const recovered = try party.recover(bad);
        try std.testing.expect(recovered.failed == .wrong_recovery_key);
        const opened = try client.openSecretStorage(io, allocator, &http, &party.session, bad, .{});
        try std.testing.expect(opened.failed == .wrong_recovery_key);
    }
    for ([_][]const u8{ "", ".", "..", "a\x00b", "\xff" }) |version| {
        const deleted = try client.deleteBackup(io, allocator, &http, &party.session, version, .{});
        try std.testing.expect(deleted.failed == .invalid_request);
    }
    for ([_][]const u8{ "", "room", "!a\x00:example.org" }) |room| {
        const restored = try client.restoreRoomKeys(io, allocator, &http, &party.session, .{ .room_id = room });
        try std.testing.expect(restored.failed == .invalid_request);
        try std.testing.expectError(error.InvalidArgument, client.exportRoomKeys(io, allocator, room, "passphrase", 10_000));
    }
    var bad_id: [0]u8 = .{};
    const unnamed: RecoveryKey = .{ .recovery_key = key.recovery_key, .key_id = &bad_id, .content_json = key.content_json };
    const refused = try party.setUp(&unnamed, false);
    try std.testing.expect(refused.failed == .invalid_request);
    var stranger = try RecoveryKey.create(allocator);
    defer stranger.deinit(allocator);
    var malformed = "{}".*;
    for ([_]RecoveryKey{
        .{ .recovery_key = stranger.recovery_key, .key_id = key.key_id, .content_json = key.content_json },
        .{ .recovery_key = key.recovery_key[0..4], .key_id = key.key_id, .content_json = key.content_json },
        .{ .recovery_key = key.recovery_key, .key_id = key.key_id, .content_json = &malformed },
    }) |bad| {
        const outcome = try party.setUp(&bad, false);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_request);
    }

    for ([_]struct { *const matrix.auth.Session, std.Io.Timeout }{
        .{ &other.session, .none },
        .{ &party.session, expired() },
    }) |case| {
        const session = case[0];
        const timeout = case[1];
        const is_mismatch = session == &other.session;
        const check = struct {
            fn run(outcome: anytype, mismatch: bool) !void {
                var owned = outcome;
                defer owned.deinit(allocator);
                try std.testing.expect(owned == .failed);
                if (mismatch) {
                    try std.testing.expect(owned.failed == .session_mismatch);
                } else try std.testing.expectEqual(.timeout, owned.failed.http.transport);
            }
        }.run;
        try check(try client.createBackup(io, allocator, &http, session, .{ .timeout = timeout }), is_mismatch);
        try check(try client.serverBackup(io, allocator, &http, session, .{ .timeout = timeout }), is_mismatch);
        try check(try client.deleteBackup(io, allocator, &http, session, "1", .{ .timeout = timeout }), is_mismatch);
        try check(try client.backUpRoomKeys(io, allocator, &http, session, .{ .timeout = timeout }), is_mismatch);
        try check(try client.restoreRoomKeys(io, allocator, &http, session, .{ .timeout = timeout }), is_mismatch);
        try check(try client.setUpSecretStorage(io, allocator, &http, session, &key, .{ .timeout = timeout }), is_mismatch);
        try check(try client.openSecretStorage(io, allocator, &http, session, key.recovery_key, .{ .timeout = timeout }), is_mismatch);
        try check(try client.recover(io, allocator, &http, session, key.recovery_key, .{ .timeout = timeout }), is_mismatch);
    }
    try std.testing.expectEqual(0, hub.requests());
    try party.expectStatus(null, 0, 0);
}

test "room key files move the history to another device without a server" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var first = try Party.init(&hub, &http, "FIRST");
    defer first.deinit();
    try first.send(room_a, "t1");
    try first.send(room_b, "t2");
    const requests = hub.requests();

    var second = try Party.init(&hub, &http, "SECOND");
    defer second.deinit();
    for ([_]?[]const u8{ room_a, null }, [_]usize{ 1, 2 }) |room, total| {
        const file = try first.client.exportRoomKeys(io, allocator, room, "synthetic", 10_000);
        defer allocator.free(file);
        try std.testing.expect(std.mem.startsWith(u8, file, "-----BEGIN MEGOLM SESSION DATA-----\n"));
        try std.testing.expectError(error.CryptoError, second.client.importRoomKeys(io, file, "wrong"));
        const changed = try allocator.dupe(u8, file);
        defer allocator.free(changed);
        const byte = &changed[changed.len / 2];
        byte.* = if (byte.* == 'A') 'B' else 'A';
        try std.testing.expectError(error.CryptoError, second.client.importRoomKeys(io, changed, "synthetic"));
        try std.testing.expectEqual(crypto.backup.ImportResult{ .imported = 1, .total = total, .failed = 0 }, try second.client.importRoomKeys(io, file, "synthetic"));
        try second.expectReadable(if (room == null) &.{ room_a, room_b } else &.{room_a});
    }
    for ([_][]const u8{ "", "not a file" }) |file| try std.testing.expectError(error.InvalidArgument, second.client.importRoomKeys(io, file, "synthetic"));
    for ([_]struct { []const u8, u32 }{ .{ "", 10_000 }, .{ "synthetic", 0 }, .{ "synthetic", 10_000_001 } }) |case| {
        try std.testing.expectError(error.InvalidArgument, first.client.exportRoomKeys(io, allocator, null, case[0], case[1]));
    }
    try std.testing.expectEqual(requests, hub.requests());
}

test "endpoints send exact requests and classify every answer" {
    const endpoints = crypto.endpoints;
    const Wire = struct {
        var status: []const u8 = "200 OK";
        var body: []const u8 = "{}";

        fn handle(_: std.Io, _: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
            if (std.mem.eql(u8, status, "stall")) {
                server.stall();
                return false;
            }
            try w.print("HTTP/1.1 {s}\r\nLocation: /elsewhere\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ status, body.len, body });
            return true;
        }

        const Call = enum { create, version, current, delete, upload, download, download_room, get, put };

        /// The tag of the outcome, or of its failure.
        fn run(call: Call, http: *matrix.HttpClient, session: *const matrix.auth.Session, timeout: std.Io.Timeout, retry: matrix.HttpClient.RetryPolicy) ![]const u8 {
            const get: endpoints.GetOptions = .{ .timeout = timeout, .retry = retry };
            const post: endpoints.Options = .{ .timeout = timeout };
            return switch (call) {
                .create => name(try endpoints.createBackupVersion(http, allocator, session, "{\"algorithm\":\"a\"}", post)),
                .version => name(try endpoints.backupVersion(http, allocator, session, "1&/?#", get)),
                .current => name(try endpoints.backupVersion(http, allocator, session, null, get)),
                .delete => blk: {
                    var outcome = try endpoints.deleteBackupVersion(http, allocator, session, "1/2", post);
                    defer outcome.deinit();
                    break :blk if (outcome == .failed) @tagName(outcome.failed) else @tagName(outcome);
                },
                .upload => name(try endpoints.uploadRoomKeys(http, allocator, session, "1&x", "{\"rooms\":{}}", post)),
                .download => name(try endpoints.downloadRoomKeys(http, allocator, session, "1&x", null, get)),
                .download_room => name(try endpoints.downloadRoomKeys(http, allocator, session, "1", room_a, get)),
                .get => name(try endpoints.accountData(http, allocator, session, "m.a/b", get)),
                .put => name(try endpoints.setAccountData(http, allocator, session, "m.a/b", "{\"a\":1}", post)),
            };
        }

        fn name(outcome: anytype) []const u8 {
            var owned = outcome;
            defer owned.deinit(allocator);
            return if (owned == .failed) @tagName(owned.failed) else @tagName(owned);
        }
    };
    var server: TestServer = undefined;
    try server.start(io, Wire.handle);
    defer server.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var url: [64]u8 = undefined;
    var session = try matrix.auth.Session.init(allocator, .{
        .base_url = try server.url(&url, ""),
        .scheme_policy = .allow_loopback_http,
        .user_id = alice,
        .access_token = "tok",
        .device_id = "FIRST",
    });
    defer session.deinit(allocator);

    const version_body = "{\"version\":\"1\",\"algorithm\":\"a\",\"auth_data\":{},\"count\":1,\"etag\":\"e\"}";
    for ([_]struct { call: Wire.Call, method: []const u8, target: []const u8, sent: []const u8 = "", ok: []const u8, missing: []const u8 }{
        .{ .call = .create, .method = "POST", .target = "room_keys/version", .sent = "{\"algorithm\":\"a\"}", .ok = "created", .missing = "matrix_error" },
        .{ .call = .version, .method = "GET", .target = "room_keys/version/1%26%2F%3F%23", .ok = "found", .missing = "no_backup" },
        .{ .call = .current, .method = "GET", .target = "room_keys/version", .ok = "found", .missing = "no_backup" },
        .{ .call = .delete, .method = "DELETE", .target = "room_keys/version/1%2F2", .ok = "deleted", .missing = "not_found" },
        .{ .call = .upload, .method = "PUT", .target = "room_keys/keys?version=1%26x", .sent = "{\"rooms\":{}}", .ok = "ok", .missing = "matrix_error" },
        .{ .call = .download, .method = "GET", .target = "room_keys/keys?version=1%26x", .ok = "found", .missing = "not_found" },
        .{ .call = .download_room, .method = "GET", .target = "room_keys/keys/%21a%3Aexample.org?version=1", .ok = "found", .missing = "not_found" },
        .{ .call = .get, .method = "GET", .target = "user/%40alice%3Aexample.org/account_data/m.a%2Fb", .ok = "found", .missing = "not_found" },
        .{ .call = .put, .method = "PUT", .target = "user/%40alice%3Aexample.org/account_data/m.a%2Fb", .sent = "{\"a\":1}", .ok = "ok", .missing = "matrix_error" },
    }) |case| {
        for ([_]struct { []const u8, []const u8, []const u8 }{
            .{ "200 OK", version_body, case.ok },
            .{ "200 OK", "{\"version\":\"1\",\"algorithm\":\"a\",\"auth_data\":[],\"count\":1,\"etag\":\"e\"}", if (case.call == .version or case.call == .current) "invalid_response" else case.ok },
            .{ "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}", case.missing },
            .{ "403 Forbidden", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"synthetic\"}", "matrix_error" },
            .{ "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"synthetic\"}", "matrix_error" },
            .{ "404 Not Found", "not found", "http_status" },
            .{ "302 Found", "", "http_status" },
            .{ "503 Service Unavailable", "", "http_status" },
            .{ "200 OK", "[]", "invalid_response" },
            .{ "200 OK", "{\"errcode\":\"M_UNKNOWN\",\"error\":\"synthetic\"}", "invalid_response" },
            .{ "stall", "", "transport" },
        }) |answer| {
            Wire.status = answer[0];
            Wire.body = answer[1];
            const before = server.requests.load(.acquire);
            const stalls = std.mem.eql(u8, answer[0], "stall");
            const timeout: std.Io.Timeout = .{ .duration = .{ .raw = if (stalls) .fromMilliseconds(50) else .fromSeconds(10), .clock = .awake } };
            try std.testing.expectEqualStrings(answer[2], try Wire.run(case.call, &http, &session, timeout, .none));
            if (stalls) try server.releaseStall();
            try std.testing.expectEqual(before + 1, server.requests.load(.acquire));
            try std.testing.expectEqualStrings(case.method, server.lastMethod());
            try std.testing.expectEqualStrings(client_path, server.lastTarget()[0..client_path.len]);
            try std.testing.expectEqualStrings(case.target, server.lastTarget()[client_path.len..]);
            try std.testing.expectEqualStrings(case.sent, server.lastBody());
            try std.testing.expectEqualStrings("Bearer tok", server.lastHeader("authorization").?);
            try std.testing.expectEqual(case.sent.len != 0, server.lastHeader("content-type") != null);
        }
        // Only GET requests retry, and only if asked to.
        Wire.status = "503 Service Unavailable";
        Wire.body = "";
        const before = server.requests.load(.acquire);
        try std.testing.expectEqualStrings("http_status", try Wire.run(case.call, &http, &session, matrix.HttpClient.default_timeout, .{ .max_retries = 1, .initial_delay_ms = 1 }));
        const expected: usize = if (std.mem.eql(u8, case.method, "GET")) 2 else 1;
        try std.testing.expectEqual(before + expected, server.requests.load(.acquire));
    }

    const before = server.requests.load(.acquire);
    for ([_][]const u8{ "alice", "@alice" }) |user| {
        var stranger = session;
        stranger.user_id = @constCast(user);
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.accountData(&http, allocator, &stranger, "m.a", .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.setAccountData(&http, allocator, &stranger, "m.a", "{}", .{})));
    }
    for ([_][]const u8{ "", ".", "..", "a\x00", "\xff" }) |bad| {
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.backupVersion(&http, allocator, &session, bad, .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.uploadRoomKeys(&http, allocator, &session, bad, "{}", .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.downloadRoomKeys(&http, allocator, &session, bad, null, .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.downloadRoomKeys(&http, allocator, &session, "1", bad, .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.accountData(&http, allocator, &session, bad, .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.setAccountData(&http, allocator, &session, bad, "{}", .{})));
    }
    for ([_][]const u8{ "", "[]", "{", "{\"a\":\"\xff\"}" }) |bad| {
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.createBackupVersion(&http, allocator, &session, bad, .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.uploadRoomKeys(&http, allocator, &session, "1", bad, .{})));
        try std.testing.expectEqualStrings("invalid_request", Wire.name(try endpoints.setAccountData(&http, allocator, &session, "m.a", bad, .{})));
    }
    try std.testing.expectEqual(before, server.requests.load(.acquire));
}

test "backup and recovery survive allocation failures without leaking" {
    var hub: Hub = undefined;
    try hub.start();
    defer hub.deinit();
    var http = matrix.HttpClient.init(allocator, io);
    defer http.deinit();
    var result: anyerror!void = undefined;
    // Join the caller thread so leak checkers observe Rust's TLS destructors.
    const worker = try std.Thread.spawn(.{}, struct {
        fn run(out: *anyerror!void, h: *Hub, client: *matrix.HttpClient) void {
            out.* = sweep(h, client);
        }

        fn sweep(h: *Hub, client: *matrix.HttpClient) !void {
            var first = try Party.init(h, client, "FIRST");
            defer first.deinit();
            var second = try Party.init(h, client, "SECOND");
            defer second.deinit();
            try first.bootstrap(false);
            try first.send(room_a, "t1");
            var key = try RecoveryKey.create(allocator);
            defer key.deinit(allocator);
            try oom.sweep(create, .{&first});
            try oom.sweep(store, .{ &first, &key });
            try oom.sweep(recover, .{ &second, &key });
            try oom.sweep(files, .{&first});
            try second.expectReadable(&.{room_a});
        }

        fn create(alloc: std.mem.Allocator, party: *Party) !void {
            var created = try party.client.createBackup(io, alloc, party.http, &party.session, .{ .replace = true });
            defer created.deinit(alloc);
            try std.testing.expect(created == .created);
            var exists = try party.client.createBackup(io, alloc, party.http, &party.session, .{});
            defer exists.deinit(alloc);
            try std.testing.expect(exists == .exists);
            var uploaded = try party.client.backUpRoomKeys(io, alloc, party.http, &party.session, .{});
            defer uploaded.deinit(alloc);
            try std.testing.expectEqual(1, uploaded.complete);
            var found = try party.client.serverBackup(io, alloc, party.http, &party.session, .{});
            defer found.deinit(alloc);
            var missing = try party.client.deleteBackup(io, alloc, party.http, &party.session, "999999", .{});
            defer missing.deinit(alloc);
            try std.testing.expect(missing == .no_backup);
        }

        fn store(alloc: std.mem.Allocator, party: *Party, key: *const RecoveryKey) !void {
            var new = try RecoveryKey.create(alloc);
            new.deinit(alloc);
            var outcome = try party.client.setUpSecretStorage(io, alloc, party.http, &party.session, key, .{});
            defer outcome.deinit(alloc);
            try std.testing.expectEqual(4, outcome.stored.count());
        }

        fn recover(alloc: std.mem.Allocator, party: *Party, key: *const RecoveryKey) !void {
            var opened = try party.client.openSecretStorage(io, alloc, party.http, &party.session, key.recovery_key, .{});
            opened.deinit(alloc);
            var outcome = try party.client.recover(io, alloc, party.http, &party.session, key.recovery_key, .{});
            defer outcome.deinit(alloc);
            try std.testing.expectEqual(crypto.backup.Recovered{ .backup = .recovered, .cross_signing = .recovered }, outcome.recovered);
            var restored = try party.client.restoreRoomKeys(io, alloc, party.http, &party.session, .{});
            defer restored.deinit(alloc);
            try std.testing.expectEqual(1, restored.restored.total);
        }

        fn files(alloc: std.mem.Allocator, party: *Party) !void {
            alloc.free(try party.client.exportRoomKeys(io, alloc, null, "synthetic", 10_000));
        }
    }.run, .{ &result, &hub, &http });
    worker.join();
    try result;
}
