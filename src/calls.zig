//! Matrix v1.19 call signaling: the `m.call.*` events and TURN server credentials. The SDK has no WebRTC stack, call state
//! machine or timer, and does not parse SDP or ICE candidates.
//!
//! Session descriptions and candidates reveal network addresses. Do not log them. The `format` methods
//! of the types that hold them redact them, which `{any}` does not.
//!
//! `Call` and its views borrow the decoded event and allocate nothing. Timestamps and IDs in an event
//! come from the sender and are not to be trusted.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const Event = @import("Event.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const rooms = @import("rooms.zig");
const secret = @import("secret.zig");
const send = @import("send.zig");
const Session = @import("auth.zig").Session;
const UserId = @import("UserId.zig");
const Value = std.json.Value;

const max_integer = (1 << 53) - 1;

pub const Version = enum { v0, v1 };

/// An `RTCSessionDescriptionInit`.
pub const Description = struct {
    /// `offer` or `answer`. Incoming values are not checked.
    type: []const u8,
    sdp: []const u8,

    pub fn format(_: Description, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("Description{ [REDACTED] }");
    }
};

pub const Purpose = enum { @"m.usermedia", @"m.screenshare" };

pub const Stream = struct {
    id: []const u8,
    purpose: Purpose,
    audio_muted: bool = false,
    video_muted: bool = false,
};

/// `sdp_stream_metadata`. A stream that it does not list is to be ignored.
pub const StreamMetadata = struct {
    map: std.json.ObjectMap,

    pub const Iterator = struct {
        map: std.json.ObjectMap,
        index: usize = 0,

        /// Skips streams without a known purpose.
        pub fn next(self: *Iterator) ?Stream {
            while (self.index < self.map.count()) {
                defer self.index += 1;
                const metadata = self.map.values()[self.index];
                const purpose = std.meta.stringToEnum(Purpose, stringField(metadata, "purpose") orelse continue) orelse continue;
                return .{
                    .id = self.map.keys()[self.index],
                    .purpose = purpose,
                    .audio_muted = isTrue(metadata, "audio_muted"),
                    .video_muted = isTrue(metadata, "video_muted"),
                };
            }
            return null;
        }
    };

    pub fn iterator(self: StreamMetadata) Iterator {
        return .{ .map = self.map };
    }
};

/// Optional features of a party, from MSC2746. The stable specification has no such field. Null means not stated.
pub const Capabilities = struct {
    /// Can be transferred to another party.
    transferee: ?bool = null,
    dtmf: ?bool = null,

    pub fn jsonStringify(self: Capabilities, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        if (self.transferee) |value| try field(w, "m.call.transferee", value);
        if (self.dtmf) |value| try field(w, "m.call.dtmf", value);
        try w.endObject();
    }

    /// Malformed hints count as not stated.
    fn parse(content: Value) ?Capabilities {
        const value = content.object.get("capabilities") orelse return null;
        if (value != .object) return null;
        return .{ .transferee = boolField(value, "m.call.transferee"), .dtmf = boolField(value, "m.call.dtmf") };
    }
};

pub const Candidate = struct {
    /// Empty marks the end of the candidates.
    candidate: []const u8,
    sdp_mid: ?[]const u8 = null,
    sdp_m_line_index: ?u32 = null,

    pub fn format(_: Candidate, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.writeAll("Candidate{ [REDACTED] }");
    }

    pub fn jsonStringify(self: Candidate, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        try w.objectField("candidate");
        try w.write(self.candidate);
        if (self.sdp_mid) |mid| {
            try w.objectField("sdpMid");
            try w.write(mid);
        }
        if (self.sdp_m_line_index) |index| {
            try w.objectField("sdpMLineIndex");
            try w.write(index);
        }
        try w.endObject();
    }
};

pub const Candidates = struct {
    items: []const Value,

    pub const Iterator = struct {
        items: []const Value,
        index: usize = 0,

        /// Skips entries without a candidate string.
        pub fn next(self: *Iterator) ?Candidate {
            while (self.index < self.items.len) {
                defer self.index += 1;
                const item = self.items[self.index];
                const line = stringField(item, "candidate") orelse continue;
                const index = unsignedField(item, "sdpMLineIndex");
                return .{
                    .candidate = line,
                    .sdp_mid = stringField(item, "sdpMid"),
                    .sdp_m_line_index = if (index) |number| std.math.cast(u32, number) else null,
                };
            }
            return null;
        }
    };

    pub fn iterator(self: Candidates) Iterator {
        return .{ .items = self.items };
    }
};

pub const HangupReason = union(enum) {
    ice_timeout,
    ice_failed,
    invite_timeout,
    user_hangup,
    user_media_failed,
    user_busy,
    unknown_error,
    /// A reason this SDK does not know.
    other: []const u8,

    fn parse(value: ?Value) HangupReason {
        // Version 0 leaves the reason out when the user hangs up.
        const found = value orelse return .user_hangup;
        if (found != .string) return .unknown_error;
        inline for (@typeInfo(HangupReason).@"union".field_names) |name| {
            if (comptime !std.mem.eql(u8, name, "other")) {
                if (std.mem.eql(u8, found.string, name)) return @unionInit(HangupReason, name, {});
            }
        }
        return .{ .other = found.string };
    }

    fn text(self: HangupReason) []const u8 {
        return switch (self) {
            .other => |reason| reason,
            else => @tagName(self),
        };
    }
};

/// A decoded call event.
pub const Call = struct {
    call_id: []const u8,
    /// Identifies the sending device, together with the sender. Always present in version 1.
    party_id: ?[]const u8,
    version: Version,
    body: Body,
    /// The whole content, unknown fields included.
    content: Value,

    pub const Body = union(enum) {
        invite: struct {
            offer: Description,
            lifetime_ms: u64,
            /// Null when any user in the room may answer.
            invitee: ?UserId,
            /// Null when the sender does not support stream metadata.
            streams: ?StreamMetadata,
            capabilities: ?Capabilities = null,
        },
        candidates: Candidates,
        answer: struct { answer: Description, streams: ?StreamMetadata, capabilities: ?Capabilities = null },
        /// The `party_id` of the chosen answer.
        select_answer: []const u8,
        reject,
        hangup: HangupReason,
        negotiate: struct { description: Description, lifetime_ms: u64, streams: ?StreamMetadata },
        sdp_stream_metadata_changed: StreamMetadata,
    };

    pub fn format(self: Call, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("Call{{ {s}, call_id={s}, [REDACTED] }}", .{ @tagName(self.body), self.call_id });
    }

    /// Null when the event is not one of the call events.
    pub fn parse(event: Event) error{InvalidCall}!?Call {
        const prefix = "m.call.";
        if (!std.mem.startsWith(u8, event.event_type, prefix)) return null;
        const Tag = std.meta.Tag(Body);
        const kind = std.meta.stringToEnum(Tag, event.event_type[prefix.len..]) orelse return null;
        const content = event.raw.object.get("content") orelse return error.InvalidCall;
        if (content != .object) return error.InvalidCall;

        const call_id = stringField(content, "call_id") orelse return error.InvalidCall;
        if (call_id.len == 0) return error.InvalidCall;
        // Only the integer 0 is the old version. Anything else follows version 1.
        const version: Version = switch (content.object.get("version") orelse return error.InvalidCall) {
            .integer => |number| if (number == 0) .v0 else .v1,
            .number_string => |number| if (std.mem.eql(u8, number, "0")) .v0 else .v1,
            else => .v1,
        };
        var party_id: ?[]const u8 = null;
        if (content.object.get("party_id")) |value| {
            if (value != .string) return error.InvalidCall;
            party_id = value.string;
        } else if (version == .v1) return error.InvalidCall;

        const body: Body = switch (kind) {
            .invite => .{
                .invite = .{
                    .offer = try description(content, "offer"),
                    .lifetime_ms = unsignedField(content, "lifetime") orelse return error.InvalidCall,
                    // A malformed invitee must not read as a call for anyone.
                    .invitee = if (content.object.get("invitee")) |value| invitee: {
                        if (value != .string) return error.InvalidCall;
                        break :invitee UserId.parseHistorical(value.string) catch return error.InvalidCall;
                    } else null,
                    .streams = try streamMetadata(content),
                    .capabilities = .parse(content),
                },
            },
            .candidates => candidates: {
                const list = content.object.get("candidates") orelse return error.InvalidCall;
                if (list != .array) return error.InvalidCall;
                break :candidates .{ .candidates = .{ .items = list.array.items } };
            },
            .answer => .{ .answer = .{ .answer = try description(content, "answer"), .streams = try streamMetadata(content), .capabilities = .parse(content) } },
            .select_answer => .{ .select_answer = stringField(content, "selected_party_id") orelse return error.InvalidCall },
            .reject => .reject,
            .hangup => .{ .hangup = .parse(content.object.get("reason")) },
            .negotiate => .{ .negotiate = .{
                .description = try description(content, "description"),
                .lifetime_ms = unsignedField(content, "lifetime") orelse return error.InvalidCall,
                .streams = try streamMetadata(content),
            } },
            .sdp_stream_metadata_changed => .{ .sdp_stream_metadata_changed = try streamMetadata(content) orelse return error.InvalidCall },
        };
        return .{ .call_id = call_id, .party_id = party_id, .version = version, .body = body, .content = content };
    }
};

fn description(content: Value, name: []const u8) error{InvalidCall}!Description {
    const value = content.object.get(name) orelse return error.InvalidCall;
    return .{
        .type = stringField(value, "type") orelse return error.InvalidCall,
        .sdp = stringField(value, "sdp") orelse return error.InvalidCall,
    };
}

fn streamMetadata(content: Value) error{InvalidCall}!?StreamMetadata {
    const value = content.object.get("sdp_stream_metadata") orelse return null;
    if (value != .object) return error.InvalidCall;
    return .{ .map = value.object };
}

fn stringField(value: Value, name: []const u8) ?[]const u8 {
    if (value != .object) return null;
    const found = value.object.get(name) orelse return null;
    return if (found == .string) found.string else null;
}

fn boolField(value: Value, name: []const u8) ?bool {
    if (value != .object) return null;
    const found = value.object.get(name) orelse return null;
    return if (found == .bool) found.bool else null;
}

fn isTrue(value: Value, name: []const u8) bool {
    return boolField(value, name) orelse false;
}

/// A nonnegative integer in the Canonical JSON range.
fn unsignedField(value: Value, name: []const u8) ?u64 {
    if (value != .object) return null;
    const number: u64 = switch (value.object.get(name) orelse return null) {
        .integer => |n| std.math.cast(u64, n) orelse return null,
        .number_string => |digits| std.fmt.parseUnsigned(u64, digits, 10) catch return null,
        else => return null,
    };
    return if (number <= max_integer) number else null;
}

/// An outgoing call event, always of version 1. Slices are borrowed.
pub const Content = struct {
    /// As `party_id`. See `newId`.
    call_id: []const u8,
    /// 1 to 255 of the characters `0-9 A-Z a-z - . _ ~`. Keep one per call.
    party_id: []const u8,
    message: Message,

    pub const Message = union(enum) {
        invite: struct {
            /// Of type `offer`.
            offer: Description,
            /// Positive. The specification recommends at least 90 seconds.
            lifetime_ms: u64,
            /// A user ID, or null for any user in the room.
            invitee: ?[]const u8 = null,
            streams: ?[]const Stream = null,
            capabilities: ?Capabilities = null,
        },
        /// Not empty. Each one needs `sdp_mid` or `sdp_m_line_index`, except the end marker.
        candidates: []const Candidate,
        answer: struct {
            /// Of type `answer`.
            answer: Description,
            streams: ?[]const Stream = null,
            capabilities: ?Capabilities = null,
        },
        select_answer: []const u8,
        reject,
        hangup: HangupReason,
        negotiate: struct {
            /// Of type `offer` or `answer`.
            description: Description,
            lifetime_ms: u64,
            streams: ?[]const Stream = null,
        },
        sdp_stream_metadata_changed: []const Stream,
    };

    pub fn eventType(self: Content) []const u8 {
        return switch (self.message) {
            inline else => |_, tag| "m.call." ++ @tagName(tag),
        };
    }

    pub fn format(self: Content, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("Content{{ {s}, call_id={s}, [REDACTED] }}", .{ @tagName(self.message), self.call_id });
    }

    fn isValid(self: Content) bool {
        if (!isOpaqueId(self.call_id) or !isOpaqueId(self.party_id)) return false;
        switch (self.message) {
            .invite => |invite| {
                if (invite.invitee) |user| _ = UserId.parseHistorical(user) catch return false;
                return isDescription(invite.offer, "offer") and isLifetime(invite.lifetime_ms) and areStreams(invite.streams);
            },
            .candidates => |list| {
                for (list) |item| {
                    if (!std.unicode.utf8ValidateSlice(item.candidate)) return false;
                    if (item.sdp_mid) |mid| if (!std.unicode.utf8ValidateSlice(mid)) return false;
                    if (item.candidate.len != 0 and item.sdp_mid == null and item.sdp_m_line_index == null) return false;
                }
                return list.len != 0;
            },
            .answer => |reply| return isDescription(reply.answer, "answer") and areStreams(reply.streams),
            .select_answer => |party| return isOpaqueId(party),
            .reject => return true,
            .hangup => |reason| return reason.text().len != 0 and std.unicode.utf8ValidateSlice(reason.text()),
            .negotiate => |negotiate| return (isDescription(negotiate.description, "offer") or isDescription(negotiate.description, "answer")) and
                isLifetime(negotiate.lifetime_ms) and areStreams(negotiate.streams),
            .sdp_stream_metadata_changed => |streams| return areStreams(streams),
        }
    }

    pub fn jsonStringify(self: Content, w: *std.json.Stringify) std.json.Stringify.Error!void {
        try w.beginObject();
        try field(w, "call_id", self.call_id);
        try field(w, "party_id", self.party_id);
        try field(w, "version", "1");
        switch (self.message) {
            .invite => |invite| {
                try field(w, "offer", invite.offer);
                try field(w, "lifetime", invite.lifetime_ms);
                if (invite.invitee) |user| try field(w, "invitee", user);
                try writeStreams(w, invite.streams);
                if (invite.capabilities) |value| try field(w, "capabilities", value);
            },
            .candidates => |list| try field(w, "candidates", list),
            .answer => |reply| {
                try field(w, "answer", reply.answer);
                try writeStreams(w, reply.streams);
                if (reply.capabilities) |value| try field(w, "capabilities", value);
            },
            .select_answer => |party| try field(w, "selected_party_id", party),
            .reject => {},
            .hangup => |reason| try field(w, "reason", reason.text()),
            .negotiate => |negotiate| {
                try field(w, "description", negotiate.description);
                try field(w, "lifetime", negotiate.lifetime_ms);
                try writeStreams(w, negotiate.streams);
            },
            .sdp_stream_metadata_changed => |streams| try writeStreams(w, streams),
        }
        try w.endObject();
    }
};

fn field(w: *std.json.Stringify, name: []const u8, value: anytype) std.json.Stringify.Error!void {
    try w.objectField(name);
    try w.write(value);
}

fn writeStreams(w: *std.json.Stringify, optional: ?[]const Stream) std.json.Stringify.Error!void {
    const streams = optional orelse return;
    try w.objectField("sdp_stream_metadata");
    try w.beginObject();
    for (streams) |stream| {
        try field(w, stream.id, .{ .purpose = stream.purpose, .audio_muted = stream.audio_muted, .video_muted = stream.video_muted });
    }
    try w.endObject();
}

/// The content of the event as JSON, for `SyncClient.sendCall` or, in an encrypted room, for
/// `matrix_crypto.Client.sendEncryptedEvent` with `Content.eventType`. The caller frees it.
pub fn toJsonAlloc(allocator: std.mem.Allocator, content: Content) error{ InvalidCall, OutOfMemory }![]u8 {
    if (!content.isValid()) return error.InvalidCall;
    return std.json.Stringify.valueAlloc(allocator, content, .{});
}

/// The opaque identifier grammar of the specification.
fn isOpaqueId(id: []const u8) bool {
    if (id.len == 0 or id.len > 255) return false;
    for (id) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.findScalar(u8, "-._~", byte) == null) return false;
    return true;
}

fn isDescription(value: Description, kind: []const u8) bool {
    return std.mem.eql(u8, value.type, kind) and value.sdp.len != 0 and std.unicode.utf8ValidateSlice(value.sdp);
}

fn isLifetime(lifetime_ms: u64) bool {
    return lifetime_ms != 0 and lifetime_ms <= max_integer;
}

fn areStreams(optional: ?[]const Stream) bool {
    const streams = optional orelse return true;
    for (streams, 0..) |stream, i| {
        if (!std.unicode.utf8ValidateSlice(stream.id)) return false;
        for (streams[0..i]) |earlier| if (std.mem.eql(u8, earlier.id, stream.id)) return false;
    }
    return true;
}

/// Whether an invite or negotiation is too old. `age_ms` is the `unsigned.age` of the event, and
/// `elapsed_ms` the local time since it arrived, so no clock of another device takes part.
pub fn isExpired(lifetime_ms: u64, age_ms: i64, elapsed_ms: u64) bool {
    const age: u64 = @intCast(@max(age_ms, 0));
    return age +| elapsed_ms > lifetime_ms;
}

/// Glare: when both sides of a room have invited each other, the call with the lesser ID goes on.
/// False means: hang up your own call and answer the incoming one.
pub fn keepsOwnCall(own_call_id: []const u8, incoming_call_id: []const u8) bool {
    return std.mem.order(u8, own_call_id, incoming_call_id) != .gt;
}

pub const GlareDecision = enum { keep_outgoing, accept_incoming };

/// What to do with an invite to a room that is also being called. `own_call_id` is null while the own
/// invite is not sent yet. `accept_incoming` means: drop the own call and answer without asking again.
pub fn resolveGlare(own_call_id: ?[]const u8, incoming_call_id: []const u8) GlareDecision {
    const own = own_call_id orelse return .accept_incoming;
    return if (keepsOwnCall(own, incoming_call_id)) .keep_outgoing else .accept_incoming;
}

/// False for an invite to someone else. An invite without an invitee is for everyone but its sender,
/// which the caller checks. Other events name no user.
pub fn isForUser(call: Call, user_id: []const u8) bool {
    if (call.body != .invite) return true;
    const invitee = call.body.invite.invitee orelse return true;
    return std.mem.eql(u8, invitee.bytes, user_id);
}

/// Whether an event comes from the expected peer. Pass a null `expected_party` until an answer is
/// accepted, then the `party_id` of that answer, so that later answers and rejects no longer match.
pub fn matchesParty(call: Call, sender: []const u8, expected_user: []const u8, expected_party: ?[]const u8) bool {
    if (!std.mem.eql(u8, sender, expected_user)) return false;
    const expected = expected_party orelse return true;
    return std.mem.eql(u8, call.party_id orelse return false, expected);
}

/// A random call or party ID.
pub fn newId(io: std.Io) [32]u8 {
    return send.newTransactionId(io);
}

pub const default_max_body_bytes: usize = 64 * 1024;

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const Failure = rooms.Failure;
pub const Error = endpoint.Error;

/// Owns short-lived credentials. `deinit` zeroes them.
pub const TurnServer = struct {
    username: []u8,
    password: []u8,
    /// `turn:` and `turns:` URIs.
    uris: []const []u8,
    ttl_seconds: u64,

    pub fn deinit(self: *TurnServer, allocator: std.mem.Allocator) void {
        secret.freeSecret(allocator, self.username);
        secret.freeSecret(allocator, self.password);
        for (self.uris) |turn_uri| secret.freeSecret(allocator, turn_uri);
        allocator.free(self.uris);
        self.* = undefined;
    }

    pub fn format(self: TurnServer, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("TurnServer{{ ttl_seconds={d}, [REDACTED] }}", .{self.ttl_seconds});
    }
};

pub const TurnOutcome = union(enum) {
    server: TurnServer,
    /// The homeserver offers no TURN server.
    unconfigured,
    failed: Failure,

    pub fn deinit(self: *TurnOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .server => |*server| server.deinit(allocator),
            .failed => |*reason| reason.deinit(),
            .unconfigured => {},
        }
        self.* = undefined;
    }
};

/// `GET /_matrix/client/v3/voip/turnServer`. Never retries or follows redirects. Zeroes the temporary
/// buffers that held the credentials or the access token. Caller owns the returned outcome and must
/// call `deinit`.
pub fn getTurnServer(client: *HttpClient, allocator: std.mem.Allocator, session: *const Session, options: Options) Error!TurnOutcome {
    var zeroing: secret.ZeroingAllocator = .{ .child = allocator };
    const temporary = zeroing.allocator();
    var result = try endpoint.send(Failure, client, allocator, session, .get, "/_matrix/client/v3/voip/turnServer", "", .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .response_allocator = temporary,
    });
    const response = switch (result) {
        .ok => |*response| response,
        .failed => |reason| return .{ .failed = reason },
    };
    defer response.deinit(temporary);
    const doc = json.parse(Value, temporary, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    if (doc.value != .object) return .{ .failed = .invalid_response };
    // Synapse answers an empty object when it has no TURN server.
    if (doc.value.object.count() == 0) return .unconfigured;
    const username = stringField(doc.value, "username") orelse return .{ .failed = .invalid_response };
    const password = stringField(doc.value, "password") orelse return .{ .failed = .invalid_response };
    const ttl = unsignedField(doc.value, "ttl") orelse return .{ .failed = .invalid_response };
    const list = doc.value.object.get("uris") orelse return .{ .failed = .invalid_response };
    if (list != .array) return .{ .failed = .invalid_response };
    for (list.array.items) |item| if (item != .string) return .{ .failed = .invalid_response };

    const owned_username = try allocator.dupe(u8, username);
    errdefer secret.freeSecret(allocator, owned_username);
    const owned_password = try allocator.dupe(u8, password);
    errdefer secret.freeSecret(allocator, owned_password);
    const uris = try allocator.alloc([]u8, list.array.items.len);
    var copied: usize = 0;
    errdefer {
        for (uris[0..copied]) |turn_uri| secret.freeSecret(allocator, turn_uri);
        allocator.free(uris);
    }
    for (uris, list.array.items) |*copy, item| {
        copy.* = try allocator.dupe(u8, item.string);
        copied += 1;
    }
    return .{ .server = .{ .username = owned_username, .password = owned_password, .uris = uris, .ttl_seconds = ttl } };
}

test "fuzz call events" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = json.parse(Value, std.testing.allocator, input) catch return;
            defer doc.deinit();
            const event = Event.fromValue(doc.value) catch return;
            const call = (Call.parse(event) catch return) orelse return;
            switch (call.body) {
                .candidates => |list| {
                    var it = list.iterator();
                    while (it.next()) |_| {}
                },
                .sdp_stream_metadata_changed => |metadata| {
                    var it = metadata.iterator();
                    while (it.next()) |_| {}
                },
                else => {},
            }
        }
    }.check, &.{"{\"type\":\"m.call.candidates\",\"content\":{\"call_id\":\"c\",\"version\":0,\"candidates\":[{\"candidate\":\"\"}]}}"});
}
