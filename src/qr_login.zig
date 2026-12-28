//! Login on a new device with a QR code, from the 2024 text of MSC4108 that Synapse and Element
//! implement. Later versions of the proposal use the rendezvous of MSC4388 and other keys, and do
//! not interoperate with this one.
//!
//! One device shows the code: it creates a `Rendezvous` and an `Offer`, displays them as `QrData`
//! and passes the first payload that arrives to `Offer.accept`. The other device parses the code,
//! opens the rendezvous, receives its empty payload, and sends what `Channel.connect` returns.
//! After `Channel.finish` it displays `Channel.checkCode`, which the user types into the first
//! device for `Channel.confirm`. Either device can be the new one, as `QrData.Intent` tells.
//!
//! The device that scanned then sends the first message, sealed with `Channel.seal`:
//!
//! - If the existing device scanned (`Intent.login`), it sends `Message.protocols`, which names the
//!   homeserver. The new device answers with `Message.protocol`.
//! - If the new device scanned (`Intent.reciprocate`), it knows the homeserver from the code and
//!   sends `Message.protocol` at once. Nobody sends `Message.protocols`.
//!
//! To make a `Message.protocol`, the new device calls `oauth.requestDeviceAuthorization` with the
//! device ID in the scope. The rest is the same in both cases:
//!
//! 1. The existing device calls `devices.exists` with the proposed device ID. If the device exists, it
//!    sends a `Message.failure` with `Reason.device_already_exists`. If the answer is inconclusive, it
//!    closes the rendezvous. Only if the device does not exist, it sends `Message.protocol_accepted`
//!    and opens the verification page. Otherwise the user could authorize an attacker to take over a
//!    device that exists.
//! 2. The new device displays its user code and polls `oauth.pollDeviceToken`. It sends
//!    `Message.success`, `Message.declined` or a `Message.failure`.
//! 3. After `Message.success`, the existing device calls `devices.exists` again, for up to ten seconds.
//!    Only if the new device exists, it sends `Message.secrets`. Otherwise it sends a
//!    `Message.failure` with `Reason.device_not_found`.
//!
//! The application polls `Rendezvous.receive`, enforces its own deadline, and does these steps itself.
const std = @import("std");
const discovery = @import("discovery.zig");
const endpoint = @import("endpoint.zig");
const errors = @import("errors.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const secret = @import("secret.zig");
const ServerName = @import("ServerName.zig");
const uri = @import("uri.zig");

const X25519 = std.crypto.dh.X25519;
const Aead = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const base64 = std.base64.standard_no_pad;

const encoded_key_len = base64.Encoder.calcSize(X25519.public_length);

const path = "/_matrix/client/unstable/org.matrix.msc4108/rendezvous";

pub const Error = endpoint.Error;

pub const Options = struct {
    scheme_policy: discovery.SchemePolicy = .https_only,
    /// Servers limit a payload to 4 KiB.
    max_body_bytes: usize = 64 * 1024,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const CreateOutcome = union(enum) {
    rendezvous: Rendezvous,
    /// `errors.isUnrecognized` means that the homeserver does not support QR login.
    failed: rooms.Failure,

    pub fn deinit(self: *CreateOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .rendezvous => |*rendezvous| rendezvous.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const SendOutcome = union(enum) {
    done,
    /// The other device wrote first. `Rendezvous.receive` returns its payload.
    conflict,
    /// After a transport failure the server may still have the payload. Start the login again.
    failed: rooms.Failure,

    pub fn deinit(self: *SendOutcome, _: std.mem.Allocator) void {
        if (self.* == .failed) self.failed.deinit();
        self.* = undefined;
    }
};

pub const ReceiveOutcome = union(enum) {
    payload: []u8,
    /// Nothing new since the last payload that was sent or received here.
    unchanged,
    /// Status 404 means that the session expired or was closed.
    failed: rooms.Failure,

    pub fn deinit(self: *ReceiveOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .payload => |payload| allocator.free(payload),
            .unchanged => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

/// A session on a server that keeps the last payload of two devices. It protects nothing: encrypt
/// with a `Channel`. Pass the same allocator to every call.
pub const Rendezvous = struct {
    /// For `QrData.rendezvous_url`. Anyone who knows it can disturb the login.
    url: []u8,
    /// Identifies the payload that this device saw last. Null until the first `receive` after `open`.
    etag: ?[]u8,

    /// Creates an empty session on the homeserver at `base_url`. Sends no credentials, and follows
    /// one redirect.
    pub fn create(http: *HttpClient, allocator: std.mem.Allocator, base_url: []const u8, options: Options) Error!CreateOutcome {
        const first = endpoint.url(allocator, base_url, options.scheme_policy, path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
            error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
        };
        defer allocator.free(first);
        var result = try request(http, allocator, .post, first, null, "", options);
        if (result == .ok and result.ok.status == 307) {
            var redirect = result.ok;
            defer redirect.deinit(allocator);
            const location = redirect.location orelse "";
            if (!isAllowed(location, options.scheme_policy)) return .{ .failed = .{ .transport = .invalid_redirect } };
            result = try request(http, allocator, .post, location, null, "", options);
        }
        var response = switch (result) {
            .ok => |response| response,
            .failed => |reason| return .{ .failed = reason },
        };
        defer response.deinit(allocator);
        if (response.status == 307) return .{ .failed = .{ .transport = .invalid_redirect } };
        if (response.status != 201) return .{ .failed = try errors.statusFailure(rooms.Failure, allocator, response) };

        const doc = json.parse(struct { url: json.String }, allocator, response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .failed = .invalid_response },
        };
        defer doc.deinit();
        const etag = takeEtag(&response) orelse return .{ .failed = .invalid_response };
        errdefer allocator.free(etag);
        var rendezvous = open(allocator, doc.value.url.bytes, options.scheme_policy) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidUrl => {
                allocator.free(etag);
                return .{ .failed = .invalid_response };
            },
        };
        rendezvous.etag = etag;
        return .{ .rendezvous = rendezvous };
    }

    /// Joins the session of a scanned code. Call `receive` before the first `send`. It returns an
    /// empty payload, unless another device scanned the code before.
    pub fn open(allocator: std.mem.Allocator, url: []const u8, policy: discovery.SchemePolicy) error{ InvalidUrl, OutOfMemory }!Rendezvous {
        if (!isAllowed(url, policy)) return error.InvalidUrl;
        return .{ .url = try allocator.dupe(u8, url), .etag = null };
    }

    pub fn deinit(self: *Rendezvous, allocator: std.mem.Allocator) void {
        allocator.free(self.url);
        if (self.etag) |etag| allocator.free(etag);
        self.* = undefined;
    }

    /// Replaces the payload that this device saw last. Never retries.
    pub fn send(self: *Rendezvous, http: *HttpClient, allocator: std.mem.Allocator, payload: []const u8, options: Options) Error!SendOutcome {
        const etag = self.etag orelse return .{ .failed = .invalid_request };
        var result = try request(http, allocator, .put, self.url, .{ .name = "if-match", .value = etag }, payload, options);
        const response = switch (result) {
            .ok => |*response| response,
            .failed => |reason| return .{ .failed = reason },
        };
        defer response.deinit(allocator);
        if (response.status == 412) return .conflict;
        if (response.status != 202) return .{ .failed = try errors.statusFailure(rooms.Failure, allocator, response.*) };
        self.setEtag(allocator, takeEtag(response) orelse return .{ .failed = .invalid_response });
        return .done;
    }

    /// Asks once for the payload of the other device.
    pub fn receive(self: *Rendezvous, http: *HttpClient, allocator: std.mem.Allocator, options: Options) Error!ReceiveOutcome {
        const header: ?HttpClient.Header = if (self.etag) |etag| .{ .name = "if-none-match", .value = etag } else null;
        var result = try request(http, allocator, .get, self.url, header, "", options);
        const response = switch (result) {
            .ok => |*response| response,
            .failed => |reason| return .{ .failed = reason },
        };
        defer response.deinit(allocator);
        if (response.status == 304) return .unchanged;
        if (response.status != 200) return .{ .failed = try errors.statusFailure(rooms.Failure, allocator, response.*) };
        self.setEtag(allocator, takeEtag(response) orelse return .{ .failed = .invalid_response });
        const payload = response.body;
        response.body = &.{};
        return .{ .payload = payload };
    }

    /// Deletes the session. Do this after the last message, and after a failure.
    pub fn close(self: *const Rendezvous, http: *HttpClient, allocator: std.mem.Allocator, options: Options) Error!rooms.Outcome {
        var result = try request(http, allocator, .delete, self.url, null, "", options);
        const response = switch (result) {
            .ok => |*response| response,
            .failed => |reason| return .{ .failed = reason },
        };
        defer response.deinit(allocator);
        if (response.status == 204 or response.status == 200) return .done;
        return .{ .failed = try errors.statusFailure(rooms.Failure, allocator, response.*) };
    }

    pub fn format(_: Rendezvous, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("Rendezvous{ [REDACTED] }");
    }

    fn setEtag(self: *Rendezvous, allocator: std.mem.Allocator, etag: []u8) void {
        if (self.etag) |old| allocator.free(old);
        self.etag = etag;
    }
};

fn isAllowed(url: []const u8, policy: discovery.SchemePolicy) bool {
    return uri.isSecureHttp(url) and (policy == .allow_loopback_http or std.ascii.startsWithIgnoreCase(url, "https:"));
}

/// Takes the ETag out of `response` if it can be sent back as a header.
fn takeEtag(response: *HttpClient.Response) ?[]u8 {
    const etag = response.etag orelse return null;
    if (!secret.isValidToken(etag)) return null;
    response.etag = null;
    return etag;
}

/// Returns every status as `ok`.
fn request(http: *HttpClient, allocator: std.mem.Allocator, method: endpoint.Method, url: []const u8, header: ?HttpClient.Header, body: []const u8, options: Options) Error!endpoint.Result(rooms.Failure) {
    const headers: []const HttpClient.Header = if (header) |*one| one[0..1] else &.{};
    const send_options: HttpClient.PostOptions = .{
        .content_type = if (method == .delete) null else "text/plain",
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = headers,
    };
    const response = (switch (method) {
        .get => http.get(allocator, url, .{ .max_body_bytes = options.max_body_bytes, .timeout = options.timeout, .headers = headers }),
        .post => http.post(allocator, url, body, send_options),
        .put => http.put(allocator, url, body, send_options),
        .delete => http.delete(allocator, url, send_options),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = errors.map(err) } },
    };
    return .{ .ok = response };
}

/// The raw bytes of a code. `matrix_crypto.verification.QrCode.init` renders them. Scanners must
/// return bytes, because the content is not text.
pub const QrData = struct {
    public_key: [X25519.public_length]u8,
    rendezvous_url: []const u8,
    intent: Intent,

    /// Check it before connecting: two new or two existing devices cannot help each other.
    pub const Intent = union(enum) {
        /// The device that shows the code wants to log in.
        login,
        /// The device that shows the code is logged in to this homeserver. Holds a server name, or
        /// the base URL that some clients send instead.
        reciprocate: []const u8,
    };

    const prefix = "MATRIX\x02";

    /// The result borrows from `bytes`.
    pub fn parse(bytes: []const u8) error{InvalidQrData}!QrData {
        var reader: std.Io.Reader = .fixed(bytes);
        return read(&reader) catch error.InvalidQrData;
    }

    fn read(reader: *std.Io.Reader) (std.Io.Reader.Error || error{InvalidQrData})!QrData {
        if (!std.mem.eql(u8, try reader.take(prefix.len), prefix)) return error.InvalidQrData;
        const mode = try reader.takeByte();
        const public_key = (try reader.takeArray(X25519.public_length)).*;
        const url = try reader.take(try reader.takeInt(u16, .big));
        const data: QrData = .{ .public_key = public_key, .rendezvous_url = url, .intent = switch (mode) {
            3 => .login,
            4 => .{ .reciprocate = try reader.take(try reader.takeInt(u16, .big)) },
            else => return error.InvalidQrData,
        } };
        return if (data.isValid()) data else error.InvalidQrData;
    }

    pub fn encode(self: QrData, allocator: std.mem.Allocator) error{ InvalidQrData, OutOfMemory }![]u8 {
        if (!self.isValid()) return error.InvalidQrData;
        const mode: u8, const homeserver: []const u8 = switch (self.intent) {
            .login => .{ 3, "" },
            .reciprocate => |homeserver| .{ 4, homeserver },
        };
        const url_len = std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(self.rendezvous_url.len)));
        const homeserver_len = std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(homeserver.len)));
        return std.mem.concat(allocator, u8, &.{
            prefix,              &.{mode},                                           &self.public_key, &url_len,
            self.rendezvous_url, if (self.intent == .login) "" else &homeserver_len, homeserver,
        });
    }

    fn isValid(self: QrData) bool {
        const max = std.math.maxInt(u16);
        if (self.rendezvous_url.len > max or !uri.isSecureHttp(self.rendezvous_url)) return false;
        return self.intent == .login or (self.intent.reciprocate.len <= max and isHomeserver(self.intent.reciprocate));
    }

    pub fn format(self: QrData, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("QrData{{ .intent = {t}, [REDACTED] }}", .{self.intent});
    }
};

fn isHomeserver(text: []const u8) bool {
    return if (ServerName.parse(text)) |_| true else |_| uri.isSecureHttp(text);
}

/// A side of the handshake: send `payload`, which is not secret, and continue with `channel`.
pub const Handshake = struct {
    channel: Channel,
    payload: []u8,

    /// Wipes this copy of the channel, not one that was taken out of it.
    pub fn deinit(self: *Handshake, allocator: std.mem.Allocator) void {
        self.channel.close();
        allocator.free(self.payload);
        self.* = undefined;
    }
};

/// The key pair of the device that shows the code. Use a new one for every code.
pub const Offer = struct {
    /// For `QrData.public_key`.
    public_key: [X25519.public_length]u8,
    secret_key: ?[X25519.secret_length]u8,

    pub fn init(io: std.Io) std.Io.RandomSecureError!Offer {
        var pair = try generateKeyPair(io);
        defer std.crypto.secureZero(u8, &pair.secret_key);
        return .{ .public_key = pair.public_key, .secret_key = pair.secret_key };
    }

    pub fn deinit(self: *Offer) void {
        self.spend();
        self.* = undefined;
    }

    fn spend(self: *Offer) void {
        if (self.secret_key) |*key| std.crypto.secureZero(u8, key);
        self.secret_key = null;
    }

    /// Answers the device that scanned the code. Succeeds once, and any other result than
    /// `error.OutOfMemory` spends the offer.
    pub fn accept(self: *Offer, allocator: std.mem.Allocator, payload: []const u8) Channel.OpenError!Handshake {
        if (self.secret_key == null) return error.NotSecure;
        const reply = try allocator.alloc(u8, base64.Encoder.calcSize(ok_text.len + Aead.tag_length));
        errdefer allocator.free(reply);
        defer self.spend();

        const separator = std.mem.findScalar(u8, payload, '|') orelse return error.DecryptionFailed;
        var peer: [X25519.public_length]u8 = undefined;
        const key_text = payload[separator + 1 ..];
        if (key_text.len != encoded_key_len) return error.DecryptionFailed;
        base64.Decoder.decode(&peer, key_text) catch return error.DecryptionFailed;
        var channel = Channel.derive(&self.secret_key.?, peer, .{ .shower = self.public_key, .scanner = peer }, .awaiting_code) catch return error.DecryptionFailed;
        defer channel.close();
        if (!channel.matches(payload[0..separator], initiate_text)) return error.DecryptionFailed;
        var buffer: [ok_text.len + Aead.tag_length]u8 = undefined;
        channel.encrypt(&buffer, ok_text);
        _ = base64.Encoder.encode(reply, &buffer);
        return .{ .channel = channel, .payload = reply };
    }

    pub fn format(_: Offer, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("Offer{ [REDACTED] }");
    }
};

fn generateKeyPair(io: std.Io) std.Io.RandomSecureError!X25519.KeyPair {
    var seed: [X25519.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try io.randomSecure(&seed);
    return .generateDeterministic(seed);
}

const initiate_text = "MATRIX_QR_CODE_LOGIN_INITIATE";
const ok_text = "MATRIX_QR_CODE_LOGIN_OK";

/// Encrypts the messages between the two devices. Use one copy only, because messages are counted.
pub const Channel = struct {
    seal_key: [Aead.key_length]u8,
    open_key: [Aead.key_length]u8,
    sealed: u64 = 0,
    opened: u64 = 0,
    code: [2]u8,
    state: State,

    const State = enum { awaiting_reply, awaiting_code, secure, closed };

    /// `DecryptionFailed` closes the channel. `NotSecure` means that it is closed, or that a step
    /// of the handshake is missing.
    pub const OpenError = error{ DecryptionFailed, NotSecure, OutOfMemory };

    /// Starts from a scanned `QrData.public_key`.
    pub fn connect(allocator: std.mem.Allocator, io: std.Io, public_key: [X25519.public_length]u8) (std.Io.RandomSecureError || error{ InvalidPublicKey, OutOfMemory })!Handshake {
        var pair = try generateKeyPair(io);
        defer std.crypto.secureZero(u8, &pair.secret_key);
        return connectWith(allocator, &pair, public_key);
    }

    fn connectWith(allocator: std.mem.Allocator, pair: *const X25519.KeyPair, public_key: [X25519.public_length]u8) error{ InvalidPublicKey, OutOfMemory }!Handshake {
        var channel = derive(&pair.secret_key, public_key, .{ .shower = public_key, .scanner = pair.public_key }, .awaiting_reply) catch return error.InvalidPublicKey;
        defer channel.close();
        var buffer: [initiate_text.len + Aead.tag_length]u8 = undefined;
        channel.encrypt(&buffer, initiate_text);
        const encoded_len = comptime base64.Encoder.calcSize(buffer.len);
        const payload = try allocator.alloc(u8, encoded_len + 1 + encoded_key_len);
        _ = base64.Encoder.encode(payload[0..encoded_len], &buffer);
        payload[encoded_len] = '|';
        _ = base64.Encoder.encode(payload[encoded_len + 1 ..], &pair.public_key);
        return .{ .payload = payload, .channel = channel };
    }

    const PublicKeys = struct { shower: [X25519.public_length]u8, scanner: [X25519.public_length]u8 };

    fn derive(secret_key: *const [X25519.secret_length]u8, peer: [X25519.public_length]u8, keys: PublicKeys, state: State) std.crypto.errors.IdentityElementError!Channel {
        // The text of MSC4108 names SHA-256. Every implementation uses SHA-512.
        const Hkdf = std.crypto.kdf.hkdf.HkdfSha512;
        var shared = try X25519.scalarmult(secret_key.*, peer);
        defer std.crypto.secureZero(u8, &shared);
        var prk = Hkdf.extract("", &shared);
        defer std.crypto.secureZero(u8, &prk);
        var by_scanner: [Aead.key_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &by_scanner);
        var by_shower: [Aead.key_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &by_shower);
        var code: [2]u8 = undefined;
        var shower: [encoded_key_len]u8 = undefined;
        var scanner: [encoded_key_len]u8 = undefined;
        _ = base64.Encoder.encode(&shower, &keys.shower);
        _ = base64.Encoder.encode(&scanner, &keys.scanner);
        inline for (.{ "ENCKEY_S", "ENCKEY_G", "CHECKCODE" }, .{ &by_scanner, &by_shower, &code }) |name, out| {
            const info = "MATRIX_QR_CODE_LOGIN_" ++ name ++ "|" ++ shower ++ "|" ++ scanner;
            Hkdf.expand(out, info, prk);
        }
        for (&code) |*digit| digit.* = '0' + digit.* % 10;
        const scans = state == .awaiting_reply;
        return .{
            .seal_key = if (scans) by_scanner else by_shower,
            .open_key = if (scans) by_shower else by_scanner,
            .code = code,
            .state = state,
        };
    }

    /// Wipes the keys. Safe to repeat.
    pub fn close(self: *Channel) void {
        std.crypto.secureZero(u8, &self.seal_key);
        std.crypto.secureZero(u8, &self.open_key);
        std.crypto.secureZero(u8, &self.code);
        self.state = .closed;
    }

    /// Takes the answer to `connect`. After that, only the device that showed the code can read or
    /// send messages.
    pub fn finish(self: *Channel, allocator: std.mem.Allocator, payload: []const u8) OpenError!void {
        if (self.state != .awaiting_reply) return error.NotSecure;
        const text = try self.decrypt(allocator, payload);
        defer secret.freeSecret(allocator, text);
        if (!std.mem.eql(u8, text, ok_text)) return self.fail();
        self.state = .secure;
    }

    /// Two digits for the user to type into the device that showed the code. Null until `finish`.
    pub fn checkCode(self: *const Channel) ?[2]u8 {
        return if (self.state == .secure) self.code else null;
    }

    /// On the device that showed the code, compares what the user read on the other device. Without
    /// this step, someone else could have scanned the code. A wrong code closes the channel.
    pub fn confirm(self: *Channel, code: []const u8) error{ CodeMismatch, NotSecure }!void {
        if (self.state != .awaiting_code) return error.NotSecure;
        if (!std.mem.eql(u8, code, &self.code)) {
            self.close();
            return error.CodeMismatch;
        }
        self.state = .secure;
    }

    /// Returns the payload to send, which is not secret. Send every payload, in order.
    pub fn seal(self: *Channel, allocator: std.mem.Allocator, message: Message) error{ InvalidMessage, NotSecure, OutOfMemory }![]u8 {
        if (self.state != .secure) return error.NotSecure;
        const text = try message.toJson(allocator);
        defer secret.freeSecret(allocator, text);
        const raw = try allocator.alloc(u8, text.len + Aead.tag_length);
        defer allocator.free(raw);
        const payload = try allocator.alloc(u8, base64.Encoder.calcSize(raw.len));
        self.encrypt(raw, text);
        _ = base64.Encoder.encode(payload, raw);
        return payload;
    }

    /// Opens the next payload of the other device. After `error.InvalidMessage` the channel still
    /// works, so the application can send a `Message.failure`.
    pub fn open(self: *Channel, allocator: std.mem.Allocator, payload: []const u8) (OpenError || error{InvalidMessage})!Received {
        if (self.state != .secure) return error.NotSecure;
        const opened = self.opened;
        const text = try self.decrypt(allocator, payload);
        defer secret.freeSecret(allocator, text);
        return Received.parse(allocator, text) catch |err| {
            if (err == error.OutOfMemory) self.opened = opened;
            return err;
        };
    }

    fn fail(self: *Channel) error{DecryptionFailed} {
        self.close();
        return error.DecryptionFailed;
    }

    fn matches(self: *Channel, payload: []const u8, comptime expected: []const u8) bool {
        var buffer: [expected.len]u8 = undefined;
        var raw: [expected.len + Aead.tag_length]u8 = undefined;
        if (payload.len != base64.Encoder.calcSize(raw.len)) return false;
        base64.Decoder.decode(&raw, payload) catch return false;
        Aead.decrypt(&buffer, raw[0..expected.len], raw[expected.len..].*, "", nonce(self.opened), self.open_key) catch return false;
        self.opened += 1;
        return std.mem.eql(u8, &buffer, expected);
    }

    fn encrypt(self: *Channel, out: []u8, text: []const u8) void {
        Aead.encrypt(out[0..text.len], out[text.len..][0..Aead.tag_length], text, "", nonce(self.sealed), self.seal_key);
        self.sealed += 1;
    }

    fn decrypt(self: *Channel, allocator: std.mem.Allocator, payload: []const u8) OpenError![]u8 {
        const raw_len = base64.Decoder.calcSizeForSlice(payload) catch return self.fail();
        if (raw_len < Aead.tag_length) return self.fail();
        const raw = try allocator.alloc(u8, raw_len);
        defer allocator.free(raw);
        const text = try allocator.alloc(u8, raw_len - Aead.tag_length);
        errdefer secret.freeSecret(allocator, text);
        base64.Decoder.decode(raw, payload) catch return self.fail();
        Aead.decrypt(text, raw[0..text.len], raw[text.len..][0..Aead.tag_length].*, "", nonce(self.opened), self.open_key) catch return self.fail();
        self.opened += 1;
        return text;
    }

    /// Both directions start at 0, although the text of MSC4108 starts that of the shower at 1.
    fn nonce(count: u64) [Aead.nonce_length]u8 {
        var bytes: [Aead.nonce_length]u8 = @splat(0);
        std.mem.writeInt(u64, bytes[0..8], count, .little);
        return bytes;
    }

    pub fn format(self: Channel, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("Channel{{ .state = {t}, [REDACTED] }}", .{self.state});
    }
};

/// Why a device gave up.
pub const Reason = enum {
    authorization_expired,
    device_already_exists,
    device_not_found,
    unexpected_message_received,
    unsupported_protocol,
    user_cancelled,
    /// Only received.
    unknown,
};

/// Private keys as unpadded base64, such as `matrix_crypto.Client` exports and imports.
pub const Secrets = struct {
    master_key: []const u8,
    self_signing_key: []const u8,
    user_signing_key: []const u8,
    backup: ?Backup = null,

    pub const Backup = struct {
        algorithm: []const u8,
        key: []const u8,
        version: []const u8,
    };

    pub fn format(_: Secrets, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("Secrets{ [REDACTED] }");
    }
};

pub const Message = union(enum) {
    /// First message if the existing device scanned the code. Not sent if the new device did.
    protocols: struct {
        /// A server name, or a base URL.
        homeserver: []const u8,
        /// Whether the device authorization grant (RFC 8628) is offered, the only known protocol.
        device_authorization_grant: bool,
    },
    /// From the new device: where the user approves the login on the existing device. First message if
    /// the new device scanned the code. Check `device_id` before you accept it, as described above.
    protocol: struct {
        device_id: []const u8,
        /// `https`, but chosen by the other device.
        verification_uri: []const u8,
        verification_uri_complete: ?[]const u8 = null,
    },
    /// The device ID is free and the existing device opens the page.
    protocol_accepted,
    /// The new device is logged in. Check that before you send the secrets.
    success,
    /// Last message, from the existing device.
    secrets: Secrets,
    /// The user refused the login on the page.
    declined,
    failure: struct { reason: Reason, homeserver: ?[]const u8 = null },
    /// Another type or protocol. Answer with a `failure`.
    unknown,

    const grant = "device_authorization_grant";

    /// Contains secrets. `Channel.seal` calls this. Fails with `InvalidMessage` for what `Received`
    /// would refuse.
    pub fn toJson(self: Message, allocator: std.mem.Allocator) error{ InvalidMessage, OutOfMemory }![]u8 {
        var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
        const text = switch (self) {
            .protocols => |value| stringify(&zeroing, .{
                .type = "m.login.protocols",
                .protocols = @as([]const []const u8, if (value.device_authorization_grant) &.{grant} else &.{}),
                .homeserver = value.homeserver,
            }),
            .protocol => |value| stringify(&zeroing, .{
                .type = "m.login.protocol",
                .protocol = grant,
                .device_authorization_grant = .{ .verification_uri = value.verification_uri, .verification_uri_complete = value.verification_uri_complete },
                .device_id = value.device_id,
            }),
            .secrets => |value| stringify(&zeroing, .{
                .type = "m.login.secrets",
                .cross_signing = .{ .master_key = value.master_key, .self_signing_key = value.self_signing_key, .user_signing_key = value.user_signing_key },
                .backup = if (value.backup) |backup| .{ .algorithm = backup.algorithm, .key = backup.key, .backup_version = backup.version } else null,
            }),
            .failure => |value| if (value.reason == .unknown) return error.InvalidMessage else stringify(&zeroing, .{
                .type = "m.login.failure",
                .reason = @tagName(value.reason),
                .homeserver = value.homeserver,
            }),
            .unknown => return error.InvalidMessage,
            inline else => |_, tag| stringify(&zeroing, .{ .type = "m.login." ++ @tagName(tag) }),
        } catch return error.OutOfMemory;
        errdefer secret.freeSecret(allocator, text);
        var check = try Received.parse(allocator, text);
        check.deinit(allocator);
        return text;
    }

    fn stringify(zeroing: *secret.ZeroingAllocator, value: anytype) std.mem.Allocator.Error![]u8 {
        return std.json.Stringify.valueAlloc(zeroing.allocator(), value, .{ .emit_null_optional_fields = false });
    }

    pub fn format(self: Message, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("Message{{ .{t}, [REDACTED] }}", .{self});
    }
};

/// Owns the strings of `message`. `deinit` zeroes them.
pub const Received = struct {
    message: Message,
    strings: []u8,

    pub fn deinit(self: *Received, allocator: std.mem.Allocator) void {
        secret.freeSecret(allocator, self.strings);
        self.* = undefined;
    }

    pub fn format(self: Received, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try self.message.format(writer);
    }

    /// Parses the text of a message. `Channel.open` calls this.
    pub fn parse(allocator: std.mem.Allocator, text: []const u8) error{ InvalidMessage, OutOfMemory }!Received {
        // Every string comes from a string of `text`, which is at least as long.
        const strings = try allocator.alloc(u8, text.len);
        errdefer secret.freeSecret(allocator, strings);
        var fixed: std.heap.FixedBufferAllocator = .init(strings);
        var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
        const message = decode(zeroing.allocator(), fixed.allocator(), text) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.InvalidMessage,
        };
        return .{ .message = message, .strings = strings };
    }

    fn decode(temporary: std.mem.Allocator, strings: std.mem.Allocator, text: []const u8) (json.Error || error{InvalidMessage})!Message {
        const Tag = std.meta.Tag(Message);
        const head = try json.parse(struct { type: json.String }, temporary, text);
        defer head.deinit();
        const name = head.value.type.bytes;
        const prefix = "m.login.";
        if (!std.mem.startsWith(u8, name, prefix)) return .unknown;
        switch (std.meta.stringToEnum(Tag, name[prefix.len..]) orelse .unknown) {
            .protocols => {
                const doc = try json.parse(struct { protocols: []const json.String, homeserver: json.String }, temporary, text);
                defer doc.deinit();
                if (!isHomeserver(doc.value.homeserver.bytes)) return error.InvalidMessage;
                return .{ .protocols = .{
                    .homeserver = try strings.dupe(u8, doc.value.homeserver.bytes),
                    .device_authorization_grant = for (doc.value.protocols) |protocol| {
                        if (std.mem.eql(u8, protocol.bytes, Message.grant)) break true;
                    } else false,
                } };
            },
            .protocol => {
                const kind = try json.parse(struct { protocol: json.String }, temporary, text);
                defer kind.deinit();
                if (!std.mem.eql(u8, kind.value.protocol.bytes, Message.grant)) return .unknown;
                const Grant = struct { verification_uri: json.String, verification_uri_complete: ?json.String = null };
                const doc = try json.parse(struct { device_authorization_grant: Grant, device_id: json.String }, temporary, text);
                defer doc.deinit();
                const complete = doc.value.device_authorization_grant.verification_uri_complete;
                return .{ .protocol = .{
                    .device_id = try dupeText(strings, doc.value.device_id),
                    .verification_uri = try dupeUri(strings, doc.value.device_authorization_grant.verification_uri),
                    .verification_uri_complete = if (complete) |value| try dupeUri(strings, value) else null,
                } };
            },
            .secrets => {
                const CrossSigning = struct { master_key: json.String, self_signing_key: json.String, user_signing_key: json.String };
                const Backup = struct { algorithm: json.String, key: json.String, backup_version: json.String };
                const doc = try json.parse(struct { cross_signing: CrossSigning, backup: ?Backup = null }, temporary, text);
                defer doc.deinit();
                const keys = doc.value.cross_signing;
                return .{ .secrets = .{
                    .master_key = try dupeText(strings, keys.master_key),
                    .self_signing_key = try dupeText(strings, keys.self_signing_key),
                    .user_signing_key = try dupeText(strings, keys.user_signing_key),
                    .backup = if (doc.value.backup) |backup| .{
                        .algorithm = try dupeText(strings, backup.algorithm),
                        .key = try dupeText(strings, backup.key),
                        .version = try dupeText(strings, backup.backup_version),
                    } else null,
                } };
            },
            .failure => {
                const doc = try json.parse(struct { reason: json.String, homeserver: ?json.String = null }, temporary, text);
                defer doc.deinit();
                return .{ .failure = .{
                    .reason = std.meta.stringToEnum(Reason, doc.value.reason.bytes) orelse .unknown,
                    .homeserver = if (doc.value.homeserver) |value| if (isHomeserver(value.bytes)) try strings.dupe(u8, value.bytes) else return error.InvalidMessage else null,
                } };
            },
            inline .protocol_accepted, .success, .declined, .unknown => |tag| return tag,
        }
    }

    fn dupeText(strings: std.mem.Allocator, value: json.String) error{ InvalidMessage, OutOfMemory }![]u8 {
        if (value.bytes.len == 0) return error.InvalidMessage;
        return strings.dupe(u8, value.bytes);
    }

    fn dupeUri(strings: std.mem.Allocator, value: json.String) error{ InvalidMessage, OutOfMemory }![]u8 {
        if (!isAllowed(value.bytes, .https_only)) return error.InvalidMessage;
        return strings.dupe(u8, value.bytes);
    }
};

test "the channel and its messages leave no secret in allocator memory" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var offer: Offer = try .init(io);
    var connecting = try Channel.connect(gpa, io, offer.public_key);
    defer connecting.deinit(gpa);
    var accepted = try offer.accept(gpa, connecting.payload);
    defer accepted.deinit(gpa);
    try std.testing.expect(offer.secret_key == null);
    try connecting.channel.finish(gpa, accepted.payload);
    try accepted.channel.confirm(&connecting.channel.code);

    var backing: [64 * 1024]u8 = @splat(0);
    var fixed: std.heap.FixedBufferAllocator = .init(&backing);
    const a = fixed.allocator();
    // Escaped, so that the parser has to copy it.
    const text = "{\"type\":\"m.login.secrets\",\"cross_signing\":{\"master_key\":\"\\u0073ynthetic-key\",\"self_signing_key\":\"synthetic-key\",\"user_signing_key\":\"synthetic-key\"}}";
    var parsed = try Received.parse(a, text);
    try std.testing.expectEqualStrings("synthetic-key", parsed.message.secrets.master_key);
    const payload = try accepted.channel.seal(a, parsed.message);
    parsed.deinit(a);
    var received = try connecting.channel.open(a, payload);
    received.deinit(a);
    try std.testing.expect(std.mem.find(u8, &backing, "ynthetic-key") == null);

    const seal_key = accepted.channel.seal_key;
    accepted.channel.close();
    try std.testing.expect(std.mem.find(u8, std.mem.asBytes(&accepted.channel), seal_key[0..8]) == null);
}

test "fuzz QR login data and messages" {
    const gpa = std.testing.allocator;
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            if (QrData.parse(input)) |data| {
                const encoded = try data.encode(gpa);
                defer gpa.free(encoded);
                // Readers ignore what follows the data.
                try std.testing.expectEqualSlices(u8, encoded, input[0..encoded.len]);
            } else |_| {}
            var received = Received.parse(gpa, input) catch return;
            defer received.deinit(gpa);
            if (received.message == .unknown) return;
            if (received.message == .failure and received.message.failure.reason == .unknown) return;
            const text = try received.message.toJson(gpa);
            defer gpa.free(text);
            var again = try Received.parse(gpa, text);
            defer again.deinit(gpa);
            try std.testing.expectEqualDeep(received.message, again.message);
        }
    }.check, &.{
        "MATRIX\x02\x0401234567890123456789012345678901\x00\x0ahttps://a/\x00\x01x",
        "{\"type\":\"m.login.protocol\",\"protocol\":\"device_authorization_grant\",\"device_authorization_grant\":{\"verification_uri\":\"https://a/\",\"verification_uri_complete\":\"https://a/b\"},\"device_id\":\"D\"}",
        "{\"type\":\"m.login.protocols\",\"protocols\":[\"device_authorization_grant\"],\"homeserver\":\"x\"}",
        "{\"type\":\"m.login.secrets\",\"cross_signing\":{\"master_key\":\"m\",\"self_signing_key\":\"s\",\"user_signing_key\":\"u\"},\"backup\":{\"algorithm\":\"a\",\"key\":\"k\",\"backup_version\":\"1\"}}",
        "{\"type\":\"m.login.failure\",\"reason\":\"user_cancelled\",\"homeserver\":\"x\"}",
    });
}
