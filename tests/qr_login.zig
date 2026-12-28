const std = @import("std");
const matrix = @import("matrix");
const oom = @import("support/oom.zig");
const TestServer = @import("support/TestServer.zig");
const qr = matrix.qr_login;
const gpa = std.testing.allocator;
const io = std.testing.io;

const create_path = "/_matrix/client/unstable/org.matrix.msc4108/rendezvous";
const loopback: qr.Options = .{ .scheme_policy = .allow_loopback_http };

/// A rendezvous server with one session, which it forgets when it is closed.
const Relay = struct {
    server: TestServer,
    http: matrix.HttpClient,
    payload: [4096]u8 = undefined,
    len: usize = 0,
    etag: usize = 0,
    open: bool = false,
    /// What the homeserver says about the device `NEW`.
    device: Device = .missing,
    lookups: usize = 0,

    const Device = enum { missing, present, other, unrecognized, broken };

    fn start(self: *Relay) !void {
        self.* = .{ .server = undefined, .http = .init(gpa, io) };
        try self.server.start(io, handle);
    }

    fn deinit(self: *Relay) void {
        self.http.deinit();
        self.server.deinit();
    }

    fn base(self: *const Relay, buffer: []u8, prefix: []const u8) ![]const u8 {
        return self.server.url(buffer, prefix);
    }

    fn handle(_: std.Io, target: []const u8, w: *std.Io.Writer, server: *TestServer) !bool {
        const self: *Relay = @alignCast(@fieldParentPtr("server", server));
        var url_buffer: [128]u8 = undefined;
        if (std.mem.eql(u8, target, "/_matrix/client/v3/devices/NEW")) {
            if (!std.mem.eql(u8, server.lastHeader("authorization") orelse "", "Bearer synthetic-token")) return error.MissingToken;
            self.lookups += 1;
            return switch (self.device) {
                .missing => TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"No\"}"),
                .present => TestServer.replyJson(w, "200 OK", "{\"device_id\":\"NEW\"}"),
                .other => TestServer.replyJson(w, "200 OK", "{\"device_id\":\"OLD\"}"),
                .unrecognized => TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}"),
                .broken => TestServer.replyJson(w, "502 Bad Gateway", "oops"),
            };
        }
        if (server.lastHeader("authorization") != null) return error.UnexpectedCredentials;
        if (std.mem.endsWith(u8, target, create_path)) {
            const prefix = target[0 .. target.len - create_path.len];
            if (!std.mem.eql(u8, prefix, "") and !std.mem.eql(u8, prefix, "/moved")) return createBadly(w, prefix, try server.url(&url_buffer, ""));
            self.open = true;
            self.len = 0;
            self.etag += 1;
            const url = try server.url(&url_buffer, "/session");
            try w.print("HTTP/1.1 201 Created\r\nETag: \"{d}\"\r\nContent-Length: {d}\r\n\r\n{{\"url\":\"{s}\"}}", .{ self.etag, url.len + 10, url });
            return true;
        }
        if (std.mem.eql(u8, target, "/no-etag")) return TestServer.replyJson(w, "200 OK", "");
        if (std.mem.eql(u8, target, "/bad-etag")) {
            try w.writeAll("HTTP/1.1 200 OK\r\nETag: a b\r\nContent-Length: 0\r\n\r\n");
            return true;
        }
        if (!std.mem.eql(u8, target, "/session")) return error.UnexpectedTarget;
        if (!self.open) return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_NOT_FOUND\",\"error\":\"Expired\"}");
        var etag_buffer: [32]u8 = undefined;
        const etag = try std.fmt.bufPrint(&etag_buffer, "\"{d}\"", .{self.etag});
        const method = server.lastMethod();
        if (std.mem.eql(u8, method, "GET")) {
            if (std.mem.eql(u8, server.lastHeader("if-none-match") orelse "", etag)) {
                try w.print("HTTP/1.1 304 Not Modified\r\nETag: {s}\r\n\r\n", .{etag});
            } else try w.print("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: {s}\r\nContent-Length: {d}\r\n\r\n{s}", .{ etag, self.len, self.payload[0..self.len] });
        } else if (std.mem.eql(u8, method, "PUT")) {
            if (!std.mem.eql(u8, server.lastHeader("content-type").?, "text/plain")) return error.UnexpectedContentType;
            if (!std.mem.eql(u8, server.lastHeader("if-match") orelse "", etag)) {
                try w.print("HTTP/1.1 412 Precondition Failed\r\nETag: {s}\r\nContent-Length: 0\r\n\r\n", .{etag});
                return true;
            }
            const body = server.lastBody();
            if (body.len > self.payload.len) return TestServer.replyJson(w, "413 Payload Too Large", "{\"errcode\":\"M_TOO_LARGE\",\"error\":\"No\"}");
            @memcpy(self.payload[0..body.len], body);
            self.len = body.len;
            self.etag += 1;
            try w.print("HTTP/1.1 202 Accepted\r\nETag: \"{d}\"\r\nContent-Length: 0\r\n\r\n", .{self.etag});
        } else {
            self.open = false;
            try w.writeAll("HTTP/1.1 204 No Content\r\n\r\n");
        }
        return true;
    }

    fn createBadly(w: *std.Io.Writer, prefix: []const u8, root: []const u8) !bool {
        const good = "{\"url\":\"https://example.org/\"}";
        const insecure = "{\"url\":\"http://example.org/a\"}";
        if (std.mem.eql(u8, prefix, "/redirect")) {
            try w.print("HTTP/1.1 307 Temporary Redirect\r\nLocation: {s}/moved{s}\r\nContent-Length: 0\r\n\r\n", .{ root, create_path });
        } else if (std.mem.eql(u8, prefix, "/loop")) {
            try w.print("HTTP/1.1 307 Temporary Redirect\r\nLocation: {s}/loop{s}\r\nContent-Length: 0\r\n\r\n", .{ root, create_path });
        } else if (std.mem.eql(u8, prefix, "/plaintext")) {
            try w.writeAll("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://example.org/\r\nContent-Length: 0\r\n\r\n");
        } else if (std.mem.eql(u8, prefix, "/no-tag")) {
            try w.print("HTTP/1.1 201 Created\r\nContent-Length: {d}\r\n\r\n{s}", .{ good.len, good });
        } else if (std.mem.eql(u8, prefix, "/insecure")) {
            try w.print("HTTP/1.1 201 Created\r\nETag: 1\r\nContent-Length: {d}\r\n\r\n{s}", .{ insecure.len, insecure });
        } else if (std.mem.eql(u8, prefix, "/not-json")) {
            try w.writeAll("HTTP/1.1 201 Created\r\nETag: 1\r\nContent-Length: 2\r\n\r\n[]");
        } else return TestServer.replyJson(w, "404 Not Found", "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"No\"}");
        return true;
    }

    fn create(self: *Relay, allocator: std.mem.Allocator, prefix: []const u8) !qr.CreateOutcome {
        var buffer: [128]u8 = undefined;
        return qr.Rendezvous.create(&self.http, allocator, try self.base(&buffer, prefix), loopback);
    }
};

/// One device: its side of the rendezvous and, after the handshake, the channel.
const Side = struct {
    relay: *Relay,
    rendezvous: qr.Rendezvous,
    channel: qr.Channel = undefined,

    fn deinit(self: *Side) void {
        self.rendezvous.deinit(gpa);
    }

    fn put(self: *Side, payload: []const u8) !void {
        var outcome = try self.rendezvous.send(&self.relay.http, gpa, payload, loopback);
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome == .done);
    }

    fn take(self: *Side) ![]u8 {
        var outcome = try self.rendezvous.receive(&self.relay.http, gpa, loopback);
        errdefer outcome.deinit(gpa);
        return if (outcome == .payload) outcome.payload else error.NothingReceived;
    }

    fn say(self: *Side, message: qr.Message) !void {
        const payload = try self.channel.seal(gpa, message);
        defer gpa.free(payload);
        try self.put(payload);
    }

    /// Asks the homeserver as the logged-in user. Null if the answer is inconclusive.
    fn deviceExists(self: *Side, device_id: []const u8) !?bool {
        var buffer: [128]u8 = undefined;
        var session: matrix.auth.Session = try .init(gpa, .{
            .base_url = try self.relay.base(&buffer, ""),
            .scheme_policy = .allow_loopback_http,
            .user_id = "@alice:example.org",
            .access_token = "synthetic-token",
        });
        defer session.deinit(gpa);
        var outcome = try matrix.devices.exists(&self.relay.http, gpa, &session, device_id, .{});
        defer outcome.deinit(gpa);
        return if (outcome == .exists) outcome.exists else null;
    }

    fn hear(self: *Side) !qr.Received {
        const payload = try self.take();
        defer gpa.free(payload);
        return self.channel.open(gpa, payload);
    }
};

const keys: qr.Secrets = .{
    .master_key = "synthetic-master-key",
    .self_signing_key = "synthetic-self-signing-key",
    .user_signing_key = "synthetic-user-signing-key",
    .backup = .{ .algorithm = "m.megolm_backup.v1.curve25519-aes-sha2", .key = "synthetic-backup-key", .version = "7" },
};

/// A handshake up to the check code, which the user has not typed yet.
const Handshake = struct {
    shower: Side,
    scanner: Side,
    check: [2]u8,

    fn init(relay: *Relay, new_shows: bool) !Handshake {
        // The device that shows the code.
        const created = try relay.create(gpa, "");
        try std.testing.expect(created == .rendezvous);
        try std.testing.expectEqualStrings("0", relay.server.lastHeader("content-length").?);
        var shower: Side = .{ .relay = relay, .rendezvous = created.rendezvous };
        errdefer shower.deinit();
        var offer: qr.Offer = try .init(io);
        defer offer.deinit();
        const code = try (qr.QrData{
            .public_key = offer.public_key,
            .rendezvous_url = shower.rendezvous.url,
            .intent = if (new_shows) .login else .{ .reciprocate = "example.org" },
        }).encode(gpa);
        defer gpa.free(code);

        // The device that scans it.
        const scanned = try qr.QrData.parse(code);
        try std.testing.expectEqual(new_shows, scanned.intent == .login);
        if (!new_shows) try std.testing.expectEqualStrings("example.org", scanned.intent.reciprocate);
        var scanner: Side = .{ .relay = relay, .rendezvous = try .open(gpa, scanned.rendezvous_url, .allow_loopback_http) };
        errdefer scanner.deinit();
        {
            const empty = try scanner.take();
            defer gpa.free(empty);
            try std.testing.expectEqualStrings("", empty);
        }
        var connecting = try qr.Channel.connect(gpa, io, scanned.public_key);
        defer connecting.deinit(gpa);
        scanner.channel = connecting.channel;
        try std.testing.expect(scanner.channel.checkCode() == null);
        try scanner.put(connecting.payload);

        const initiate = try shower.take();
        defer gpa.free(initiate);
        var accepted = try offer.accept(gpa, initiate);
        defer accepted.deinit(gpa);
        shower.channel = accepted.channel;
        try shower.put(accepted.payload);
        // Only the scanner shows the code, and only after it heard from the right device.
        try std.testing.expect(shower.channel.checkCode() == null);
        try std.testing.expectError(error.NotSecure, shower.channel.seal(gpa, .success));
        const ok = try scanner.take();
        defer gpa.free(ok);
        try std.testing.expectError(error.NotSecure, scanner.channel.open(gpa, ok));
        try scanner.channel.finish(gpa, ok);
        const check = scanner.channel.checkCode().?;
        for (check) |digit| try std.testing.expect(std.ascii.isDigit(digit));
        return .{ .shower = shower, .scanner = scanner, .check = check };
    }

    fn deinit(self: *Handshake) void {
        self.shower.deinit();
        self.scanner.deinit();
    }

    /// The first message, which the scanner sends without waiting. The other device can read it only
    /// after its user typed the check code.
    fn first(self: *Handshake, message: qr.Message) !qr.Received {
        try self.scanner.say(message);
        const payload = try self.shower.take();
        defer gpa.free(payload);
        try std.testing.expectError(error.NotSecure, self.shower.channel.open(gpa, payload));
        try self.shower.channel.confirm(&self.check);
        return self.shower.channel.open(gpa, payload);
    }
};

const proposal: qr.Message = .{ .protocol = .{ .device_id = "NEW", .verification_uri = "https://id.example.org/device", .verification_uri_complete = "https://id.example.org/device/abc" } };

/// What the existing device does with a `protocol` message. Returns whether it opens the page.
fn considerProposal(existing: *Side, message: qr.Message) !bool {
    if (try existing.deviceExists(message.protocol.device_id)) |exists| {
        try existing.say(if (exists) .{ .failure = .{ .reason = .device_already_exists } } else .protocol_accepted);
        return !exists;
    }
    var closed = try existing.rendezvous.close(&existing.relay.http, gpa, loopback);
    closed.deinit(gpa);
    return false;
}

/// What the existing device does with a `success` message. Returns whether it sent the secrets.
fn releaseSecrets(existing: *Side) !bool {
    const ready = try existing.deviceExists("NEW") orelse false;
    try existing.say(if (ready) .{ .secrets = keys } else .{ .failure = .{ .reason = .device_not_found } });
    return ready;
}

/// The part of the login that is the same whichever device scanned.
fn finishLogin(relay: *Relay, new: *Side, existing: *Side, proposed: qr.Message) !void {
    try std.testing.expectEqualDeep(proposal, proposed);
    relay.device = .missing;
    try std.testing.expect(try considerProposal(existing, proposed));
    var consent = try new.hear();
    defer consent.deinit(gpa);
    try std.testing.expect(consent.message == .protocol_accepted);

    relay.device = .present;
    try new.say(.success);
    var success = try existing.hear();
    defer success.deinit(gpa);
    try std.testing.expect(success.message == .success);
    try std.testing.expect(try releaseSecrets(existing));
    try std.testing.expect(std.mem.find(u8, relay.payload[0..relay.len], "synthetic") == null);
    var secrets = try new.hear();
    defer secrets.deinit(gpa);
    try std.testing.expectEqualDeep(keys, secrets.message.secrets);
    try std.testing.expectEqual(2, relay.lookups);

    var closed = try new.rendezvous.close(&relay.http, gpa, loopback);
    defer closed.deinit(gpa);
    try std.testing.expect(closed == .done);
    var gone = try existing.rendezvous.receive(&relay.http, gpa, loopback);
    defer gone.deinit(gpa);
    try std.testing.expect(gone == .failed and gone.failed.matrix_error.value.status == 404);
}

test "an existing device that scans names the homeserver first" {
    var relay: Relay = undefined;
    try relay.start();
    defer relay.deinit();
    var devices = try Handshake.init(&relay, true);
    defer devices.deinit();
    const new = &devices.shower;
    const existing = &devices.scanner;

    var protocols = try devices.first(.{ .protocols = .{ .homeserver = "example.org", .device_authorization_grant = true } });
    defer protocols.deinit(gpa);
    try std.testing.expectEqualStrings("example.org", protocols.message.protocols.homeserver);
    try std.testing.expect(protocols.message.protocols.device_authorization_grant);
    try new.say(proposal);
    var protocol = try existing.hear();
    defer protocol.deinit(gpa);
    try finishLogin(&relay, new, existing, protocol.message);
}

test "a new device that scans proposes the protocol first" {
    var relay: Relay = undefined;
    try relay.start();
    defer relay.deinit();
    var devices = try Handshake.init(&relay, false);
    defer devices.deinit();

    // It knows the homeserver from the code, so there is no `protocols` message.
    var protocol = try devices.first(proposal);
    defer protocol.deinit(gpa);
    try finishLogin(&relay, &devices.scanner, &devices.shower, protocol.message);
}

test "a taken or unknown device ID never reaches the page" {
    for ([_]Relay.Device{ .present, .other, .unrecognized, .broken }) |device| {
        var relay: Relay = undefined;
        try relay.start();
        defer relay.deinit();
        var devices = try Handshake.init(&relay, false);
        defer devices.deinit();
        var protocol = try devices.first(proposal);
        defer protocol.deinit(gpa);
        relay.device = device;
        try std.testing.expect(!try considerProposal(&devices.shower, protocol.message));
        if (device == .present) {
            var refused = try devices.scanner.hear();
            defer refused.deinit(gpa);
            try std.testing.expectEqual(.device_already_exists, refused.message.failure.reason);
        } else {
            var gone = try devices.scanner.rendezvous.receive(&relay.http, gpa, loopback);
            defer gone.deinit(gpa);
            try std.testing.expect(gone == .failed and gone.failed.matrix_error.value.status == 404);
        }
    }
}

test "secrets stay here until the new device exists" {
    for ([_]Relay.Device{ .missing, .other, .unrecognized, .broken }) |device| {
        var relay: Relay = undefined;
        try relay.start();
        defer relay.deinit();
        var devices = try Handshake.init(&relay, false);
        defer devices.deinit();
        var protocol = try devices.first(proposal);
        defer protocol.deinit(gpa);
        try std.testing.expect(try considerProposal(&devices.shower, protocol.message));
        var consent = try devices.scanner.hear();
        defer consent.deinit(gpa);
        // It claims a login that the homeserver does not confirm.
        try devices.scanner.say(.success);
        var success = try devices.shower.hear();
        defer success.deinit(gpa);
        relay.device = device;
        try std.testing.expect(!try releaseSecrets(&devices.shower));
        var refused = try devices.scanner.hear();
        defer refused.deinit(gpa);
        try std.testing.expectEqual(.device_not_found, refused.message.failure.reason);
    }
}

test "the rendezvous reports conflicts, redirects once and refuses unusable answers" {
    var relay: Relay = undefined;
    try relay.start();
    defer relay.deinit();

    var created = try relay.create(gpa, "/redirect");
    defer created.deinit(gpa);
    try std.testing.expect(created == .rendezvous);
    const first = &created.rendezvous;
    var second: qr.Rendezvous = try .open(gpa, first.url, .allow_loopback_http);
    defer second.deinit(gpa);
    // Without an ETag there is nothing to compare the write with.
    const requests = relay.server.requests.load(.acquire);
    var blind = try second.send(&relay.http, gpa, "x", loopback);
    defer blind.deinit(gpa);
    try std.testing.expect(blind == .failed and blind.failed == .invalid_request);
    try std.testing.expectEqual(requests, relay.server.requests.load(.acquire));

    var seen = try second.receive(&relay.http, gpa, loopback);
    defer seen.deinit(gpa);
    var won = try second.send(&relay.http, gpa, "second", loopback);
    defer won.deinit(gpa);
    try std.testing.expect(won == .done);
    var lost = try first.send(&relay.http, gpa, "first", loopback);
    defer lost.deinit(gpa);
    try std.testing.expect(lost == .conflict);
    // The loser still sees what it missed.
    var missed = try first.receive(&relay.http, gpa, loopback);
    defer missed.deinit(gpa);
    try std.testing.expectEqualStrings("second", missed.payload);
    var own = try second.receive(&relay.http, gpa, loopback);
    defer own.deinit(gpa);
    try std.testing.expect(own == .unchanged);

    const large: [4097]u8 = @splat('x');
    var refused = try first.send(&relay.http, gpa, &large, loopback);
    defer refused.deinit(gpa);
    try std.testing.expectEqualStrings("M_TOO_LARGE", refused.failed.matrix_error.value.errcode);

    for ([_][]const u8{ "/loop", "/plaintext" }) |prefix| {
        var outcome = try relay.create(gpa, prefix);
        defer outcome.deinit(gpa);
        try std.testing.expectEqual(.invalid_redirect, outcome.failed.transport);
    }
    for ([_][]const u8{ "/no-tag", "/insecure", "/not-json" }) |prefix| {
        var outcome = try relay.create(gpa, prefix);
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome.failed == .invalid_response);
    }
    var unsupported = try relay.create(gpa, "/old-server");
    defer unsupported.deinit(gpa);
    try std.testing.expect(matrix.errors.isUnrecognized(unsupported.failed.matrix_error));
    for ([_][]const u8{ "/no-etag", "/bad-etag" }) |path| {
        var buffer: [128]u8 = undefined;
        var broken: qr.Rendezvous = try .open(gpa, try relay.base(&buffer, path), .allow_loopback_http);
        defer broken.deinit(gpa);
        var outcome = try broken.receive(&relay.http, gpa, loopback);
        defer outcome.deinit(gpa);
        try std.testing.expect(outcome == .failed and outcome.failed == .invalid_response);
    }

    for ([_][]const u8{ "", "example.org", "http://example.org/a", "ftp://example.org/a", "https://u:p@example.org/a", "https://example.org/a b" }) |bad| {
        try std.testing.expectError(error.InvalidUrl, qr.Rendezvous.open(gpa, bad, .allow_loopback_http));
    }
    try std.testing.expectError(error.InvalidUrl, qr.Rendezvous.open(gpa, "http://127.0.0.1/a", .https_only));
}

// From MSC4108.
const vector_key = "\xd8\x86\x68\x6a\xb2\x19\x7b\x78\x0e\x30\x0a\x9d\x4a\x21\x47\x48\x07\x00\xd7\x92\x9f\x39\xab\x31\xb9\xe5\x14\x37\x02\x48\xed\x6b";
const vector_url = "https://rendezvous.lab.element.dev/e8da6355-550b-4a32-a193-1619d9830668";
const vector_login = "MATRIX\x02\x03" ++ vector_key ++ "\x00\x47" ++ vector_url;
const vector_reciprocate = "MATRIX\x02\x04" ++ vector_key ++ "\x00\x47" ++ vector_url ++ "\x00\x0amatrix.org";

test "QR data matches the vectors of MSC4108 and refuses everything else" {
    const login = try qr.QrData.parse(vector_login);
    try std.testing.expectEqualSlices(u8, vector_key, &login.public_key);
    try std.testing.expectEqualStrings(vector_url, login.rendezvous_url);
    try std.testing.expect(login.intent == .login);
    const reciprocate = try qr.QrData.parse(vector_reciprocate);
    try std.testing.expectEqualStrings("matrix.org", reciprocate.intent.reciprocate);
    for ([_]qr.QrData{ login, reciprocate }, [_][]const u8{ vector_login, vector_reciprocate }) |data, expected| {
        const encoded = try data.encode(gpa);
        defer gpa.free(encoded);
        try std.testing.expectEqualSlices(u8, expected, encoded);
        for (0..expected.len) |len| try std.testing.expectError(error.InvalidQrData, qr.QrData.parse(expected[0..len]));
    }
    // Element sends the base URL instead of the server name.
    const deployed = "MATRIX\x02\x04" ++ vector_key ++ "\x00\x47" ++ vector_url ++ "\x00\x14https://example.org/";
    try std.testing.expectEqualStrings("https://example.org/", (try qr.QrData.parse(deployed)).intent.reciprocate);
    for ([_][]const u8{
        "matrix\x02\x03" ++ vector_key ++ "\x00\x47" ++ vector_url,
        "MATRIX\x03\x03" ++ vector_key ++ "\x00\x47" ++ vector_url,
        "MATRIX\x02\x01" ++ vector_key ++ "\x00\x47" ++ vector_url,
        "MATRIX\x02\x03" ++ vector_key ++ "\x00\x14http://example.org/a",
        "MATRIX\x02\x03" ++ vector_key ++ "\x00\x15httpx://example.org/a",
        "MATRIX\x02\x04" ++ vector_key ++ "\x00\x47" ++ vector_url ++ "\x00\x14httpsx://example.org",
        "MATRIX\x02\x04" ++ vector_key ++ "\x00\x47" ++ vector_url ++ "\x00\x03a\nb",
    }) |bad| try std.testing.expectError(error.InvalidQrData, qr.QrData.parse(bad));
    try std.testing.expectError(error.InvalidQrData, (qr.QrData{ .public_key = login.public_key, .rendezvous_url = "http://example.org/", .intent = .login }).encode(gpa));
    try std.testing.expectError(error.InvalidQrData, (qr.QrData{ .public_key = login.public_key, .rendezvous_url = vector_url, .intent = .{ .reciprocate = "" } }).encode(gpa));
    var buffer: [128]u8 = undefined;
    try std.testing.expectEqualStrings("QrData{ .intent = login, [REDACTED] }", try std.fmt.bufPrint(&buffer, "{f}", .{login}));
}

test "the channel interoperates with vodozemac" {
    // `vodozemac::ecies` 0.11.2 scanned the code of this key, and accepted the reply.
    const pair = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(7));
    var offer: qr.Offer = .{ .public_key = pair.public_key, .secret_key = pair.secret_key };
    defer offer.deinit();
    var accepted = try offer.accept(gpa, "OCh8y2wtkMyHxnvi5gke6ugEbQuj2H7D5n5ANEiJRN0okXRx5JdUBYQrmlED|9jgoIv/pHyLtug0ox+GEyo/rZtc8ULnMCpHWSx0yRWs");
    defer accepted.deinit(gpa);
    try std.testing.expectEqualStrings("wJqFRN6MybX309/Caea6hgWhUKsDz14qj8TKDMvNPPdkInFfu1cj", accepted.payload);
    try accepted.channel.confirm("56");
    var received = try accepted.channel.open(gpa, "GcdJVkGeGiR8ITgVajUR5yzRgM2iFjbtexEhFOH0WBuiUjl0MShzfx/q");
    defer received.deinit(gpa);
    try std.testing.expect(received.message == .success);
}

const Pair = struct {
    shower: qr.Channel,
    scanner: qr.Channel,

    fn init() !Pair {
        var offer: qr.Offer = try .init(io);
        defer offer.deinit();
        var connecting = try qr.Channel.connect(gpa, io, offer.public_key);
        defer connecting.deinit(gpa);
        var accepted = try offer.accept(gpa, connecting.payload);
        defer accepted.deinit(gpa);
        try connecting.channel.finish(gpa, accepted.payload);
        return .{ .shower = accepted.channel, .scanner = connecting.channel };
    }

    fn secure() !Pair {
        var pair = try init();
        try pair.shower.confirm(&pair.scanner.checkCode().?);
        return pair;
    }
};

test "a wrong code, a changed message or a replay closes the channel" {
    {
        var pair = try Pair.init();
        var wrong = pair.scanner.checkCode().?;
        wrong[1] = if (wrong[1] == '9') '0' else wrong[1] + 1;
        try std.testing.expectError(error.CodeMismatch, pair.shower.confirm(&wrong));
        // One attempt only: a hundred codes are few.
        try std.testing.expectError(error.NotSecure, pair.shower.confirm(&pair.scanner.checkCode().?));
        try std.testing.expectError(error.NotSecure, pair.shower.seal(gpa, .success));
        var another = try Pair.init();
        try std.testing.expectError(error.CodeMismatch, another.shower.confirm(""));
    }
    const Attack = enum { flip, truncate, garbage, replay, reflect };
    for (std.enums.values(Attack)) |attack| {
        var pair = try Pair.secure();
        const payload = try pair.scanner.seal(gpa, .success);
        defer gpa.free(payload);
        const own = try pair.shower.seal(gpa, .success);
        defer gpa.free(own);
        const input = switch (attack) {
            .flip => blk: {
                payload[0] = if (payload[0] == 'A') 'B' else 'A';
                break :blk payload;
            },
            .truncate => payload[0..8],
            .garbage => "not base64!",
            .replay => blk: {
                var first = try pair.shower.open(gpa, payload);
                first.deinit(gpa);
                break :blk payload;
            },
            .reflect => own,
        };
        try std.testing.expectError(error.DecryptionFailed, pair.shower.open(gpa, input));
        try std.testing.expectError(error.NotSecure, pair.shower.open(gpa, payload));
        try std.testing.expectError(error.NotSecure, pair.shower.seal(gpa, .success));
        try std.testing.expect(pair.shower.checkCode() == null);
    }
}

test "the handshake refuses other devices, weak keys and a second scanner" {
    var offer: qr.Offer = try .init(io);
    defer offer.deinit();
    var other: qr.Offer = try .init(io);
    defer other.deinit();
    var connecting = try qr.Channel.connect(gpa, io, offer.public_key);
    defer connecting.deinit(gpa);
    // It was meant for another code. The offer is spent either way.
    try std.testing.expectError(error.DecryptionFailed, other.accept(gpa, connecting.payload));
    try std.testing.expectError(error.NotSecure, other.accept(gpa, connecting.payload));

    const zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    for ([_][]const u8{ "", "|", "abc", "AAAA|AAAA", "AAAA|" ++ zero, connecting.payload[0..20] }) |bad| {
        var spent: qr.Offer = try .init(io);
        defer spent.deinit();
        try std.testing.expectError(error.DecryptionFailed, spent.accept(gpa, bad));
    }
    try std.testing.expectError(error.InvalidPublicKey, qr.Channel.connect(gpa, io, @splat(0)));

    var accepted = try offer.accept(gpa, connecting.payload);
    defer accepted.deinit(gpa);
    try std.testing.expectError(error.NotSecure, offer.accept(gpa, connecting.payload));
    try std.testing.expectError(error.NotSecure, accepted.channel.finish(gpa, accepted.payload));
    // The scanner must hear from the device whose code it scanned.
    try std.testing.expectError(error.DecryptionFailed, connecting.channel.finish(gpa, connecting.payload));
    try std.testing.expectError(error.NotSecure, connecting.channel.finish(gpa, accepted.payload));
}

test "messages keep the shape of MSC4108 and tolerate unknown ones" {
    const Case = struct { json: []const u8, message: qr.Message };
    for ([_]Case{
        .{ .json = "{\"type\":\"m.login.protocols\",\"protocols\":[\"device_authorization_grant\"],\"homeserver\":\"matrix.org\"}", .message = .{ .protocols = .{ .homeserver = "matrix.org", .device_authorization_grant = true } } },
        .{ .json = "{\"type\":\"m.login.protocol\",\"protocol\":\"device_authorization_grant\",\"device_authorization_grant\":{\"verification_uri\":\"https://a/\"},\"device_id\":\"D\"}", .message = .{ .protocol = .{ .device_id = "D", .verification_uri = "https://a/" } } },
        .{ .json = "{\"type\":\"m.login.protocol_accepted\"}", .message = .protocol_accepted },
        .{ .json = "{\"type\":\"m.login.failure\",\"reason\":\"unsupported_protocol\",\"homeserver\":\"matrix.org\"}", .message = .{ .failure = .{ .reason = .unsupported_protocol, .homeserver = "matrix.org" } } },
        .{ .json = "{\"type\":\"m.login.failure\",\"reason\":\"user_cancelled\"}", .message = .{ .failure = .{ .reason = .user_cancelled } } },
        .{ .json = "{\"type\":\"m.login.declined\"}", .message = .declined },
        .{ .json = "{\"type\":\"m.login.success\"}", .message = .success },
        .{ .json = "{\"type\":\"m.login.secrets\",\"cross_signing\":{\"master_key\":\"m\",\"self_signing_key\":\"s\",\"user_signing_key\":\"u\"},\"backup\":{\"algorithm\":\"a\",\"key\":\"k\",\"backup_version\":\"1\"}}", .message = .{ .secrets = .{ .master_key = "m", .self_signing_key = "s", .user_signing_key = "u", .backup = .{ .algorithm = "a", .key = "k", .version = "1" } } } },
    }) |case| {
        const json = try case.message.toJson(gpa);
        defer gpa.free(json);
        try std.testing.expectEqualStrings(case.json, json);
        var parsed = try qr.Received.parse(gpa, json);
        defer parsed.deinit(gpa);
        try std.testing.expectEqualDeep(case.message, parsed.message);
    }

    const Lenient = struct { json: []const u8, tag: std.meta.Tag(qr.Message) };
    for ([_]Lenient{
        .{ .json = "{\"type\":\"org.example.new\",\"protocols\":1}", .tag = .unknown },
        .{ .json = "{\"type\":\"m.login.protocol\",\"protocol\":\"org.example\",\"device_id\":\"D\"}", .tag = .unknown },
        .{ .json = "{\"type\":\"m.login.success\",\"extra\":[1]}", .tag = .success },
        .{ .json = "{\"type\":\"m.login.protocols\",\"protocols\":[\"org.example\"],\"homeserver\":\"https://matrix.org/\"}", .tag = .protocols },
    }) |case| {
        var parsed = try qr.Received.parse(gpa, case.json);
        defer parsed.deinit(gpa);
        try std.testing.expectEqual(case.tag, std.meta.activeTag(parsed.message));
        if (case.tag == .protocols) try std.testing.expect(!parsed.message.protocols.device_authorization_grant);
    }
    var failure = try qr.Received.parse(gpa, "{\"type\":\"m.login.failure\",\"reason\":\"org.example\"}");
    defer failure.deinit(gpa);
    try std.testing.expectEqual(.unknown, failure.message.failure.reason);

    for ([_][]const u8{
        "",
        "[]",
        "{}",
        "{\"type\":1}",
        "{\"type\":\"m.login.protocols\",\"protocols\":[1],\"homeserver\":\"x\"}",
        "{\"type\":\"m.login.protocols\",\"protocols\":[],\"homeserver\":\"a b\"}",
        "{\"type\":\"m.login.protocol\",\"protocol\":\"device_authorization_grant\",\"device_id\":\"D\"}",
        "{\"type\":\"m.login.protocol\",\"protocol\":\"device_authorization_grant\",\"device_authorization_grant\":{\"verification_uri\":\"javascript:1\"},\"device_id\":\"D\"}",
        "{\"type\":\"m.login.protocol\",\"protocol\":\"device_authorization_grant\",\"device_authorization_grant\":{\"verification_uri\":\"https://a/\",\"verification_uri_complete\":\"http://a/\"},\"device_id\":\"D\"}",
        "{\"type\":\"m.login.protocol\",\"protocol\":\"device_authorization_grant\",\"device_authorization_grant\":{\"verification_uri\":\"https://a/\"},\"device_id\":\"\"}",
        "{\"type\":\"m.login.failure\"}",
        "{\"type\":\"m.login.secrets\",\"cross_signing\":{\"master_key\":\"m\",\"self_signing_key\":\"s\"}}",
        "{\"type\":\"m.login.secrets\",\"cross_signing\":{\"master_key\":\"\",\"self_signing_key\":\"s\",\"user_signing_key\":\"u\"}}",
    }) |bad| try std.testing.expectError(error.InvalidMessage, qr.Received.parse(gpa, bad));

    // What the other device would refuse is not sent, and does not use up the channel.
    var pair = try Pair.secure();
    for ([_]qr.Message{
        .unknown,
        .{ .failure = .{ .reason = .unknown } },
        .{ .protocols = .{ .homeserver = "", .device_authorization_grant = true } },
        .{ .protocol = .{ .device_id = "D", .verification_uri = "http://a/" } },
    }) |bad| try std.testing.expectError(error.InvalidMessage, pair.scanner.seal(gpa, bad));
    const payload = try pair.scanner.seal(gpa, .declined);
    defer gpa.free(payload);
    var received = try pair.shower.open(gpa, payload);
    defer received.deinit(gpa);
    try std.testing.expect(received.message == .declined);
}

test "QR login prints no secrets" {
    var offer: qr.Offer = try .init(io);
    defer offer.deinit();
    const pair = try Pair.secure();
    const message: qr.Message = .{ .secrets = keys };
    var rendezvous: qr.Rendezvous = try .open(gpa, "https://example.org/synthetic-session", .https_only);
    defer rendezvous.deinit(gpa);
    var buffer: [256]u8 = undefined;
    const printed = try std.fmt.bufPrint(&buffer, "{f} {f} {f} {f} {f}", .{ offer, pair.shower, message, keys, rendezvous });
    try std.testing.expectEqualStrings("Offer{ [REDACTED] } Channel{ .state = secure, [REDACTED] } Message{ .secrets, [REDACTED] } Secrets{ [REDACTED] } Rendezvous{ [REDACTED] }", printed);
}

test "QR login survives allocation failures" {
    var relay: Relay = undefined;
    try relay.start();
    defer relay.deinit();
    try oom.sweep(struct {
        fn run(a: std.mem.Allocator, r: *Relay) !void {
            var created = try r.create(a, "");
            defer created.deinit(a);
            try std.testing.expect(created == .rendezvous);
            const rendezvous = &created.rendezvous;
            var sent = try rendezvous.send(&r.http, a, "x", loopback);
            defer sent.deinit(a);
            var other: qr.Rendezvous = try .open(a, rendezvous.url, .allow_loopback_http);
            defer other.deinit(a);
            var received = try other.receive(&r.http, a, loopback);
            defer received.deinit(a);
        }
    }.run, .{&relay});

    // A failed step can be repeated, so memory pressure does not end the login.
    var offer: qr.Offer = try .init(io);
    defer offer.deinit();
    var connecting = try qr.Channel.connect(gpa, io, offer.public_key);
    defer connecting.deinit(gpa);
    try std.testing.expectError(error.OutOfMemory, offer.accept(.failing, connecting.payload));
    var accepted = try offer.accept(gpa, connecting.payload);
    defer accepted.deinit(gpa);
    try std.testing.expectError(error.OutOfMemory, connecting.channel.finish(.failing, accepted.payload));
    try connecting.channel.finish(gpa, accepted.payload);
    try accepted.channel.confirm(&connecting.channel.checkCode().?);
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = exchange(failing.allocator(), &connecting.channel, &accepted.channel);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) break try result;
        try std.testing.expectError(error.OutOfMemory, result);
    }
    try std.testing.expect(fail_index > 4);
}

/// Repeats a step that ran out of memory with a working allocator, so that both sides stay in step.
fn exchange(a: std.mem.Allocator, from: *qr.Channel, to: *qr.Channel) !void {
    var failed = false;
    const payload = from.seal(a, .{ .secrets = keys }) catch |err| blk: {
        try std.testing.expectEqual(error.OutOfMemory, err);
        failed = true;
        break :blk try from.seal(gpa, .{ .secrets = keys });
    };
    defer (if (failed) gpa else a).free(payload);
    var received = to.open(a, payload) catch |err| {
        try std.testing.expectEqual(error.OutOfMemory, err);
        var again = try to.open(gpa, payload);
        again.deinit(gpa);
        return err;
    };
    defer received.deinit(a);
    try std.testing.expectEqualDeep(keys, received.message.secrets);
    if (failed) return error.OutOfMemory;
}
