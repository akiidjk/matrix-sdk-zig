//! The way of all timeline events of a bot through `matrix_crypto`, which this module does not import. Hides the type
//! of its client from `Context`.
const std = @import("std");
const matrix = @import("matrix");
const Encryption = @This();
const log = std.log.scoped(.matrix_bot);

/// A `matrix_crypto.Client`, borrowed.
client: *anyopaque,
/// A `matrix_crypto.Machine` with the room keys that `recoverIdentity` restored, borrowed. It decrypts nothing: the
/// backend would join a restored key with the same one from its sender, and then trust messages that an earlier device
/// has already answered.
history: ?*anyopaque,
senders: SenderPolicy,
open_fn: *const fn (*anyopaque, SenderPolicy, std.Io, std.mem.Allocator, []const u8, matrix.Event) OpenError!Opened,
send_fn: *const fn (*anyopaque, *const matrix.SyncClient, std.Io, std.mem.Allocator, []const u8, []const u8, Payload, std.Io.Timeout) SendError!matrix.send.Outcome,
has_keys_fn: *const fn (*anyopaque, []const u8) anyerror!bool,
has_old_keys_fn: *const fn (*anyopaque, []const u8) anyerror!bool,

/// The bot refuses an event for good, even if its sender becomes trusted later. A room key keeps the trust it came with, so
/// after `verifyUser` the bot accepts a user from their next room key on, which their client makes after some time, 100
/// messages or a change of members or devices. The strict policies also need the device to be there and signed now, so they
/// refuse a late message from a device that was logged out.
///
/// Every policy refuses a sender who does not own the device. While the crypto store retains a user's verification,
/// all policies refuse a reported identity change. A new store can miss an intervening reset. Use `.verified_users`
/// and call `verifyUser` again for important users after recovery. No policy applies
/// to plaintext events, see `Context.was_encrypted`, or to who can read what the bot sends: every device of the members of
/// a room can.
pub const SenderPolicy = enum {
    /// Every device of the sender, by the word of the homeserver.
    any_device,
    /// Only devices that their owner has signed. A homeserver cannot add one to an identity, but it can replace the whole
    /// identity of a user that the bot has not verified.
    signed_devices,
    /// Only signed devices of users that `verifyUser` verified, and of the bot itself. The homeserver cannot act for them.
    verified_users,
};

pub const OpenError = error{
    OutOfMemory,
    Canceled,
    /// The crypto store failed, so the same event can be readable later. The log has the reason.
    EncryptionFailed,
};

pub const SendError = OpenError || error{
    ConcurrencyUnavailable,
    /// The backend cannot encrypt this event. Nothing was sent.
    CannotEncrypt,
};

pub const Payload = union(enum) {
    event: Raw,
    /// Names media that the server can read, or is saved in the open database. Only for a room that is not encrypted.
    plain_only: Raw,
    /// Holds the keys of the media, so only for an encrypted room.
    encrypted_media: matrix.media_events.MediaContent,

    pub const Raw = struct { event_type: []const u8, content: []const u8 };
};

pub const Opened = union(enum) {
    /// `message_key` names the message in its session. The same message under another event ID is a replay, which the
    /// backend does not detect.
    event: struct { event: matrix.Event, message_key: []const u8 },
    /// The key of the message can still come, with a later sync. The backend does not tell a missing key from a damaged
    /// message, and it does not ask other devices for the key.
    needs_key,
    /// The next flush asks for the devices of its sender, and the answer can change the decision.
    needs_device,
    /// A fixed text without any content of the event.
    refused: []const u8,
};

pub fn init(comptime Crypto: type, client: *Crypto.Client, history: ?*Crypto.Machine, senders: SenderPolicy) Encryption {
    const typed = struct {
        fn cast(erased: *anyopaque) *Crypto.Client {
            return @ptrCast(@alignCast(erased));
        }

        fn open(erased: *anyopaque, policy: SenderPolicy, io: std.Io, arena: std.mem.Allocator, room_id: []const u8, envelope: matrix.Event) OpenError!Opened {
            const self = cast(erased);
            const message_key = try messageKeyAlloc(arena, envelope) orelse return .{ .refused = "malformed" };
            // Encoded again, so that the backend cannot read a repeated field differently than we do.
            const bytes = try std.json.Stringify.valueAlloc(arena, envelope.raw, .{});
            const decrypted = self.decryptRoomEvent(io, arena, room_id, .{ .bytes = bytes }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Canceled => return error.Canceled,
                error.CryptoError, error.RoomKeyRequired => return .needs_key,
                error.StoreError, error.RuntimeError => return failed(err),
                else => return .{ .refused = "malformed" },
            };
            const sender = envelope.sender.?.bytes;
            switch (decrypted.sender_trust) {
                .verified, .unverified_identity, .unsigned_device => |trust| switch (try checkSender(self, arena, policy, sender, trust, decrypted.encryption_info)) {
                    .accepted => {},
                    .needs_device => return .needs_device,
                    .refused => |reason| return .{ .refused = reason },
                },
                .unknown_device => {
                    if (!try track(self, arena, sender)) return .{ .refused = "malformed sender" };
                    return .needs_device;
                },
                else => |trust| return .{ .refused = @tagName(trust) },
            }
            // The server can change the relation, which is outside of the ciphertext. Clients repeat it inside.
            const inside = matrix.parseJson(arena, decrypted.json) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .refused = "malformed" },
            };
            if (!isSameRelation(field(inside.value, "event"), envelope.raw)) return .{ .refused = "changed relation" };
            const event = matrix.Event.fromValue(decrypted.event) catch return .{ .refused = "malformed" };
            // Matrix encrypts none of them, and the homeserver has not checked whether the sender may send this one.
            if (event.state_key != null or std.mem.eql(u8, event.event_type, "m.room.redaction") or
                std.mem.eql(u8, event.event_type, "m.room.encrypted")) return .{ .refused = "unexpected type" };
            return .{ .event = .{ .event = event, .message_key = message_key } };
        }

        /// Makes the next flush ask for the devices of a user, unless it has before. False for an invalid ID.
        fn track(self: *Crypto.Client, arena: std.mem.Allocator, user_id: []const u8) OpenError!bool {
            const users = try std.json.Stringify.valueAlloc(arena, &[_][]const u8{user_id}, .{});
            self.machine.updateTrackedUsers(users) catch |err| return switch (err) {
                error.StoreError, error.RuntimeError => failed(err),
                else => false,
            };
            return true;
        }

        /// The backend stops judging a room key once it was trusted, and never notices a later change of the identity or the
        /// devices of its sender. So the current state must allow the event too. It never raises the trust of the key.
        fn checkSender(self: *Crypto.Client, arena: std.mem.Allocator, policy: SenderPolicy, sender: []const u8, trust: anytype, info: std.json.Value) OpenError!union(enum) { accepted, needs_device, refused: []const u8 } {
            const identity = (self.machine.userIdentity(arena, sender) catch |err| return unreadable(err)).value;
            const was_verified = if (identity) |known| known.is_verified or known.was_previously_verified else false;
            if (policy == .any_device and !was_verified) return .accepted;

            if (!try track(self, arena, sender)) return .{ .refused = "malformed sender" };
            if (self.machine.isUserOutdated(sender) catch |err| return unreadable(err)) return .needs_device;
            if (identity) |known| if (known.has_verification_violation) return .{ .refused = "identity_changed" };
            if (policy == .any_device) return .accepted;

            if (trust == .unsigned_device or (policy == .verified_users and trust != .verified)) return .{ .refused = @tagName(trust) };
            const key = string(field(field(field(field(info, "algorithm_info"), "MegolmV1AesSha2"), "sender_claimed_keys"), "ed25519")) orelse return .{ .refused = "unknown" };
            const devices = (self.machine.userDevices(arena, sender) catch |err| return unreadable(err)).value;
            const device = for (devices) |device| {
                if (std.mem.eql(u8, device.ed25519 orelse continue, key)) break device;
            } else return .{ .refused = "removed device" };
            const is_allowed = switch (policy) {
                .any_device => unreachable,
                .signed_devices => device.is_cross_signed_by_owner,
                .verified_users => identity != null and identity.?.is_verified and device.is_cross_signing_trusted,
            };
            return if (is_allowed and !device.is_deleted) .accepted else .{ .refused = "changed device" };
        }

        fn unreadable(err: anyerror) OpenError {
            return if (err == error.OutOfMemory) error.OutOfMemory else failed(err);
        }

        fn send(erased: *anyopaque, sync_client: *const matrix.SyncClient, io: std.Io, arena: std.mem.Allocator, room_id: []const u8, transaction_id: []const u8, payload: Payload, timeout: std.Io.Timeout) SendError!matrix.send.Outcome {
            const self = cast(erased);
            const outcome = (switch (payload) {
                .plain_only => return .{ .failed = .encrypted_room },
                .event => |event| self.sendEncryptedEvent(io, arena, sync_client.http, sync_client.session, .{
                    .room_id = room_id,
                    .transaction_id = transaction_id,
                    .event_type = event.event_type,
                    .content_json = event.content,
                }, .{ .timeout = timeout }),
                .encrypted_media => |content| self.sendEncryptedMedia(io, arena, sync_client.http, sync_client.session, .{
                    .room_id = room_id,
                    .transaction_id = transaction_id,
                    .content = content,
                }, .{ .timeout = timeout }),
            }) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled, error.ConcurrencyUnavailable => |e| return e,
                error.StoreError, error.RuntimeError => return failed(err),
                else => {
                    log.warn("cannot encrypt an event: {t}", .{err});
                    return error.CannotEncrypt;
                },
            };
            switch (outcome) {
                .sent => |sent| return .{ .sent = sent },
                .failed => |reason| return .{
                    .failed = switch (reason) {
                        .invalid_request => .invalid_request,
                        .invalid_membership => .not_joined,
                        .http => |failure| httpFailure(failure),
                        .flush => |flush| switch (flush.reason) {
                            .http => |failure| httpFailure(failure),
                            // Never sent again, so another attempt can succeed.
                            .signatures_rejected => .invalid_response,
                            else => return error.CannotEncrypt,
                        },
                        .session_mismatch => return error.CannotEncrypt,
                    },
                },
            }
        }

        fn httpFailure(reason: anytype) matrix.send.Failure {
            return switch (reason) {
                .not_encrypted, .unsupported_encryption => .encrypted_room,
                inline else => |payload, tag| @unionInit(matrix.send.Failure, @tagName(tag), payload),
            };
        }

        fn hasKeys(erased: *anyopaque, room_id: []const u8) anyerror!bool {
            return cast(erased).machine.hasRoomKeys(room_id);
        }

        fn hasOldKeys(erased: *anyopaque, room_id: []const u8) anyerror!bool {
            const machine: *Crypto.Machine = @ptrCast(@alignCast(erased));
            return machine.hasRoomKeys(room_id);
        }
    };
    return .{ .client = client, .history = history, .has_old_keys_fn = typed.hasOldKeys, .senders = senders, .open_fn = typed.open, .send_fn = typed.send, .has_keys_fn = typed.hasKeys };
}

/// Decrypts an `m.room.encrypted` event with an ID and a sender. The result lives in `arena`.
pub fn open(self: Encryption, io: std.Io, arena: std.mem.Allocator, room_id: []const u8, envelope: matrix.Event) OpenError!Opened {
    return self.open_fn(self.client, self.senders, io, arena, room_id, envelope);
}

/// Makes one attempt and never sends plaintext. `encrypted_room` means that the server denies the encryption of the
/// room, or that the payload is not for encrypted rooms. `arena` frees the result.
pub fn send(self: Encryption, client: *const matrix.SyncClient, io: std.Io, arena: std.mem.Allocator, room_id: []const u8, transaction_id: []const u8, payload: Payload, timeout: std.Io.Timeout) SendError!matrix.send.Outcome {
    return self.send_fn(self.client, client, io, arena, room_id, transaction_id, payload, timeout);
}

/// Whether this device has, or restored, a key of the room. Encryption is permanent, so the room is then encrypted, whatever
/// the server says. Also true if the store fails.
pub fn hasKeys(self: Encryption, room_id: []const u8) bool {
    return self.hasAnyKeys(room_id) catch |err| {
        log.warn("the crypto store failed: {t}", .{err});
        return true;
    };
}

fn hasAnyKeys(self: Encryption, room_id: []const u8) anyerror!bool {
    if (try self.has_keys_fn(self.client, room_id)) return true;
    return if (self.history) |history| self.has_old_keys_fn(history, room_id) else false;
}

pub fn failed(err: anyerror) error{EncryptionFailed} {
    log.warn("the encryption failed: {t}", .{err});
    return error.EncryptionFailed;
}

/// The session and the index of the message in it, which no two messages share. Null for anything but the exact form
/// of the specification: the signature of the sender does not cover how the fields are encoded, so the server could
/// otherwise spell one index in many ways.
fn messageKeyAlloc(arena: std.mem.Allocator, envelope: matrix.Event) error{OutOfMemory}!?[]const u8 {
    if (envelope.state_key != null) return null;
    const content = field(envelope.raw, "content");
    const session_id = string(field(content, "session_id")) orelse return null;
    const ciphertext = std.mem.trimEnd(u8, string(field(content, "ciphertext")) orelse return null, "=");
    const decoder = std.base64.standard_no_pad.Decoder;
    const message = try arena.alloc(u8, decoder.calcSizeForSlice(ciphertext) catch return null);
    decoder.decode(message, ciphertext) catch return null;

    if (message.len == 0) return null;
    // The authentication code and the signature.
    const suffix_len: usize = switch (message[0]) {
        3 => 8 + 64,
        4 => 32 + 64,
        else => return null,
    };
    var rest = message[1..];
    if (rest.len == 0 or rest[0] != 0x08) return null;
    rest = rest[1..];
    const index = takeNumber(&rest) orelse return null;
    if (rest.len == 0 or rest[0] != 0x12) return null;
    rest = rest[1..];
    const len = takeNumber(&rest) orelse return null;
    if (rest.len < suffix_len or rest.len - suffix_len != len) return null;
    return try std.fmt.allocPrint(arena, "{d} {s}", .{ index, session_id });
}

/// Seven bits per byte, the lowest first. Null for more bytes than needed.
fn takeNumber(bytes: *[]u8) ?u32 {
    var value: u64 = 0;
    for (bytes.*, 0..) |byte, position| {
        if (position == 5) return null;
        value |= @as(u64, byte & 0x7f) << @intCast(7 * position);
        if (byte & 0x80 != 0) continue;
        if (byte == 0 and position != 0) return null;
        bytes.* = bytes.*[position + 1 ..];
        return std.math.cast(u32, value);
    }
    return null;
}

fn isSameRelation(a: ?std.json.Value, b: ?std.json.Value) bool {
    const first = field(field(a, "content"), "m.relates_to");
    const second = field(field(b, "content"), "m.relates_to");
    if (!isSameText(field(first, "m.in_reply_to"), field(second, "m.in_reply_to"), "event_id")) return false;
    // Whether the reply is only for clients without threads.
    if (isTrue(field(first, "is_falling_back")) != isTrue(field(second, "is_falling_back"))) return false;
    return for ([_][]const u8{ "rel_type", "event_id", "key" }) |name| {
        if (!isSameText(first, second, name)) break false;
    } else true;
}

fn isSameText(a: ?std.json.Value, b: ?std.json.Value, name: []const u8) bool {
    const first = string(field(a, name)) orelse return string(field(b, name)) == null;
    return std.mem.eql(u8, first, string(field(b, name)) orelse return false);
}

fn isTrue(value: ?std.json.Value) bool {
    const present = value orelse return false;
    return present == .bool and present.bool;
}

fn field(value: ?std.json.Value, name: []const u8) ?std.json.Value {
    const present = value orelse return null;
    return if (present == .object) present.object.get(name) else null;
}

fn string(value: ?std.json.Value) ?[]const u8 {
    const present = value orelse return null;
    return if (present == .string) present.string else null;
}

test "a message has one key, whatever the server does to its encoding" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const suffix: [72]u8 = @splat(7);
    const cases = [_]struct { []const u8, ?[]const u8 }{
        .{ "\x03\x08\x01\x12\x02ab", "1 s" },
        .{ "\x03\x08\xac\x02\x12\x02ab", "300 s" },
        .{ "\x03\x08\x81\x00\x12\x02ab", null }, // A longer spelling of 1.
        .{ "\x03\x08\x01\x08\x02\x12\x02ab", null }, // A second index.
        .{ "\x03\x12\x02ab\x08\x01", null }, // Another order.
        .{ "\x03\x08\x01\x12\x02ab\x18\x01", null }, // An unknown field.
        .{ "\x03\x08\xff\xff\xff\xff\x7f\x12\x02ab", null }, // Over 32 bits.
        .{ "\x05\x08\x01\x12\x02ab", null },
        .{ "", null },
    };
    for (cases) |case| {
        const message = try std.mem.concat(a, u8, &.{ case[0], &suffix });
        const text = try a.alloc(u8, std.base64.standard.Encoder.calcSize(message.len));
        const json = try std.fmt.allocPrint(a, "{{\"type\":\"m.room.encrypted\",\"content\":{{\"session_id\":\"s\",\"ciphertext\":\"{s}\"}}}}", .{std.base64.standard.Encoder.encode(text, message)});
        const raw: matrix.sync.RawEvent = .{ .bytes = json };
        const key = try messageKeyAlloc(a, (try raw.decode(a)).value);
        if (case[1]) |expected| try std.testing.expectEqualStrings(expected, key.?) else try std.testing.expect(key == null);
    }
}
