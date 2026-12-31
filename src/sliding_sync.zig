//! Simplified Sliding Sync (MSC4186): `POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync`.
const std = @import("std");
const endpoint = @import("endpoint.zig");
const errors = @import("errors.zig");
const HttpClient = @import("HttpClient.zig");
const json = @import("json.zig");
const secret = @import("secret.zig");
const Session = @import("auth.zig").Session;
const sync = @import("sync.zig");
const SyncStore = @import("SyncStore.zig");
const uri = @import("uri.zig");

/// Advertised in `/_matrix/client/versions` under `unstable_features`.
pub const unstable_feature = "org.matrix.simplified_msc3575";
pub const endpoint_path = "/_matrix/client/unstable/org.matrix.simplified_msc3575/sync";
pub const default_max_body_bytes: usize = sync.default_max_body_bytes;
/// MSC4186 caps `conn_id` at 16 characters.
pub const max_conn_id_len: usize = 16;
/// Prefix used when persisting a Sliding Sync checkpoint in `SyncStore.next_batch`.
/// The leading NUL separates it cleanly from ordinary Matrix `/v3/sync` tokens, while any `/v3/sync`
/// token that itself starts with NUL is reversibly wrapped with `v3_escape_prefix`.
pub const checkpoint_prefix = "\x00msc4186:";
pub const v3_escape_prefix = "\x00v3:";
const response_margin_ms = 30_000;

/// One `[event_type, state_key]` entry in `required_state`.
pub const StateEntry = struct {
    event_type: []const u8,
    state_key: []const u8,
};

/// Inclusive `[start, end]` index range in a sliding window.
pub const Range = [2]u64;

pub const Filters = struct {
    is_dm: ?bool = null,
    is_encrypted: ?bool = null,
    is_invite: ?bool = null,
    is_tombstoned: ?bool = null,
    /// `null` element matches rooms without an `m.room.create` `type`.
    room_types: ?[]const ?[]const u8 = null,
    not_room_types: ?[]const ?[]const u8 = null,
    tags: ?[]const []const u8 = null,
    not_tags: ?[]const []const u8 = null,
    spaces: ?[]const []const u8 = null,
};

pub const List = struct {
    /// Key under `lists` in the request JSON. Must be nonempty.
    name: []const u8,
    ranges: []const Range,
    /// Always serialized (Synapse requires `required_state` on every list).
    required_state: []const StateEntry = &.{},
    /// Always serialized (Synapse requires `timeline_limit` on every list).
    timeline_limit: u64 = 0,
    bump_event_types: ?[]const []const u8 = null,
    include_heroes: ?bool = null,
    filters: ?Filters = null,
};

pub const RoomSubscription = struct {
    room_id: []const u8,
    /// Always serialized (Synapse requires `required_state` on every subscription).
    required_state: []const StateEntry = &.{},
    /// Always serialized (Synapse requires `timeline_limit` on every subscription).
    timeline_limit: u64 = 0,
    include_heroes: ?bool = null,
};

pub const ToDeviceRequest = struct {
    enabled: bool = true,
    since: ?[]const u8 = null,
    /// Must be >= 1 when set (MSC4538: `limit = 0` can advance the cursor while dropping events).
    limit: ?u64 = null,
};

pub const ToggleExtension = struct {
    enabled: bool = true,
};

pub const ScopedExtension = struct {
    enabled: bool = true,
    lists: ?[]const []const u8 = null,
    rooms: ?[]const []const u8 = null,
};

pub const ExtensionsRequest = struct {
    to_device: ?ToDeviceRequest = null,
    e2ee: ?ToggleExtension = null,
    account_data: ?ScopedExtension = null,
    typing: ?ScopedExtension = null,
    receipts: ?ScopedExtension = null,
    presence: ?ToggleExtension = null,
};

/// Slices are borrowed for the duration of the call.
pub const Request = struct {
    /// `pos` from the previous response, or null to start a fresh connection.
    pos: ?[]const u8 = null,
    /// Long-poll duration in milliseconds. The server answers immediately when 0.
    timeout_ms: u32 = 0,
    set_presence: ?sync.Presence = null,
    /// Connection identifier (1..=16 bytes when set).
    conn_id: ?[]const u8 = null,
    txn_id: ?[]const u8 = null,
    lists: []const List = &.{},
    room_subscriptions: []const RoomSubscription = &.{},
    extensions: ExtensionsRequest = .{},
};

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    /// Total deadline. Null allows `timeout_ms` plus 30 seconds.
    timeout: ?std.Io.Timeout = null,
};

pub const ListOp = struct {
    op: []const u8,
    range: ?Range = null,
    room_ids: []const []const u8 = &.{},
    room_id: ?[]const u8 = null,
    index: ?u64 = null,

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const ListResponse = struct {
    count: u64 = 0,
    ops: []const ListOp = &.{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const Hero = struct {
    user_id: []const u8,
    /// Synapse sends `displayname`; earlier MSC drafts sent `name`.
    displayname: ?[]const u8 = null,
    name: ?[]const u8 = null,
    avatar_url: ?[]const u8 = null,

    pub fn displayName(self: Hero) ?[]const u8 {
        return self.displayname orelse self.name;
    }

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const Room = struct {
    name: ?[]const u8 = null,
    avatar: ?[]const u8 = null,
    initial: bool = false,
    is_dm: ?bool = null,
    /// Present for invited and knocked rooms; stripped state events.
    invite_state: ?[]const sync.RawEvent = null,
    notification_count: ?u64 = null,
    highlight_count: ?u64 = null,
    /// State at the end of `timeline` (equivalent to `state_after`).
    required_state: []const sync.RawEvent = &.{},
    timeline: []const sync.RawEvent = &.{},
    prev_batch: ?[]const u8 = null,
    limited: bool = false,
    num_live: ?u64 = null,
    bump_stamp: ?u64 = null,
    /// Set by Synapse when increasing `timeline_limit` returns historical events ahead of seen ones.
    unstable_expanded_timeline: bool = false,
    joined_count: ?u64 = null,
    invited_count: ?u64 = null,
    heroes: ?[]const Hero = null,
    sticky: []const sync.RawEvent = &.{},
    msc4354_sticky: []const sync.RawEvent = &.{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const ToDeviceResponse = struct {
    next_batch: ?[]const u8 = null,
    events: []const sync.RawEvent = &.{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const E2eeResponse = struct {
    device_lists: sync.DeviceLists = .{},
    device_one_time_keys_count: std.json.ArrayHashMap(u64) = .{},
    device_unused_fallback_key_types: ?[]const []const u8 = null,

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const AccountDataResponse = struct {
    global: []const sync.RawEvent = &.{},
    rooms: std.json.ArrayHashMap([]const sync.RawEvent) = .{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const EphemeralRoomsResponse = struct {
    rooms: std.json.ArrayHashMap(sync.RawEvent) = .{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const PresenceResponse = struct {
    events: []const sync.RawEvent = &.{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const ExtensionsResponse = struct {
    to_device: ?ToDeviceResponse = null,
    e2ee: ?E2eeResponse = null,
    account_data: ?AccountDataResponse = null,
    typing: ?EphemeralRoomsResponse = null,
    receipts: ?EphemeralRoomsResponse = null,
    presence: ?PresenceResponse = null,

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const Batch = struct {
    txn_id: ?[]const u8 = null,
    /// Nonempty position token for the next sliding sync request.
    pos: []const u8,
    lists: std.json.ArrayHashMap(ListResponse) = .{},
    rooms: std.json.ArrayHashMap(Room) = .{},
    extensions: ExtensionsResponse = .{},

    pub const jsonParse = json.Strict(@This()).parse;
};

pub const ParseError = error{ InvalidSyncResponse, OutOfMemory };

/// Parses a 200 MSC4186 response body. The result borrows `body`, which must outlive it.
/// Ignores unknown fields. Events stay undecoded until `RawEvent.decode`.
pub fn parseBatch(allocator: std.mem.Allocator, body: []const u8) ParseError!std.json.Parsed(Batch) {
    return json.bounded(decodeBatch, allocator, body, error.InvalidSyncResponse);
}

fn decodeBatch(allocator: std.mem.Allocator, body: []const u8) ParseError!std.json.Parsed(Batch) {
    const doc = std.json.parseFromSlice(Batch, allocator, body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSyncResponse,
    };
    if (doc.value.pos.len == 0) {
        doc.deinit();
        return error.InvalidSyncResponse;
    }
    return doc;
}

/// Owns the response body and the parsed batch that borrows it.
pub const Response = struct {
    body: []u8,
    doc: std.json.Parsed(Batch),

    /// Valid until `deinit`.
    pub fn batch(self: *const Response) *const Batch {
        return &self.doc.value;
    }

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        self.doc.deinit();
        allocator.free(self.body);
        self.* = undefined;
    }
};

pub const Failure = union(enum) {
    invalid_base_url,
    insecure_base_url,
    /// The access token failed local validation; nothing was sent.
    invalid_access_token,
    /// Local request validation failed (e.g. `conn_id` > 16 bytes, empty list name, inverted range, `to_device.limit == 0`).
    invalid_request,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: errors.MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: errors.HttpStatus,
    response_too_large,
    /// HTTP 200 response rejected by `parseBatch` or failed protocol invariants (e.g. malformed `to_device`).
    invalid_response,
    transport: errors.TransportFailure,

    /// True when the server expired or rejected `pos` (`400 M_UNKNOWN_POS`).
    /// The caller should drop `pos` and restart with `pos = null` while keeping `to_device.since`.
    pub fn isUnknownPos(self: Failure) bool {
        return switch (self) {
            .matrix_error => |err| err.value.status == 400 and std.mem.eql(u8, err.value.errcode, "M_UNKNOWN_POS"),
            else => false,
        };
    }

    /// True when the endpoint is absent or unimplemented (404 / 405), signaling fallback to `/v3/sync`.
    pub fn isUnsupported(self: Failure) bool {
        return switch (self) {
            .matrix_error => |err| err.value.status == 404 or err.value.status == 405 or std.mem.eql(u8, err.value.errcode, "M_UNRECOGNIZED"),
            .http_status => |status| status.status == 404 or status.status == 405,
            else => false,
        };
    }

    /// Converts to a `sync.Failure` by transferring owned error buffers (invalidates `self`).
    pub fn intoSyncFailure(self: *Failure) sync.Failure {
        const out: sync.Failure = switch (self.*) {
            .invalid_base_url => .invalid_base_url,
            .insecure_base_url => .insecure_base_url,
            .invalid_access_token => .invalid_access_token,
            .invalid_request => .invalid_response,
            .matrix_error => |err| .{ .matrix_error = err },
            .http_status => |status| .{ .http_status = status },
            .response_too_large => .response_too_large,
            .invalid_response => .invalid_response,
            .transport => |transport| .{ .transport = transport },
        };
        self.* = .invalid_response;
        return out;
    }

    pub fn deinit(self: *Failure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const Outcome = union(enum) {
    synced: Response,
    failed: Failure,

    pub fn deinit(self: *Outcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .synced => |*response| response.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

pub const Checkpoint = struct {
    pos: []u8,
    to_device_since: ?[]u8 = null,

    pub fn deinit(self: *Checkpoint, allocator: std.mem.Allocator) void {
        allocator.free(self.pos);
        if (self.to_device_since) |td| allocator.free(td);
        self.* = undefined;
    }
};

pub fn isCheckpoint(token: []const u8) bool {
    return std.mem.startsWith(u8, token, checkpoint_prefix);
}

/// Wraps a `/v3/sync` token if and only if it starts with a NUL byte, so arbitrary opaque `/v3/sync`
/// tokens can never collide with `checkpoint_prefix` while ordinary tokens stay untouched.
pub fn encodeV3CheckpointAlloc(allocator: std.mem.Allocator, token: []const u8) std.mem.Allocator.Error!?[]u8 {
    if (token.len == 0 or token[0] != 0) return null;
    const out = try allocator.alloc(u8, v3_escape_prefix.len + token.len);
    @memcpy(out[0..v3_escape_prefix.len], v3_escape_prefix);
    @memcpy(out[v3_escape_prefix.len..], token);
    return out;
}

/// Extracts the wire `/v3/sync` `since` token from a stored `SyncStore.next_batch`, returning null
/// if the stored token is a Sliding Sync checkpoint.
pub fn wireV3Since(stored: []const u8) ?[]const u8 {
    if (isCheckpoint(stored)) return null;
    if (std.mem.cutPrefix(u8, stored, v3_escape_prefix)) |raw| return raw;
    return stored;
}

/// Encodes `pos` and optional `to_device_since` into a single opaque checkpoint token stored in
/// `SyncStore.next_batch` so `to_device_since` survives restarts without a SQLite schema change.
pub fn encodeCheckpointAlloc(allocator: std.mem.Allocator, pos: []const u8, to_device_since: ?[]const u8) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    out.writer.writeAll(checkpoint_prefix ++ "p=") catch return error.OutOfMemory;
    uri.encode(&out.writer, pos) catch return error.OutOfMemory;
    if (to_device_since) |td| if (td.len > 0) {
        out.writer.writeAll("&td=") catch return error.OutOfMemory;
        uri.encode(&out.writer, td) catch return error.OutOfMemory;
    };
    return out.toOwnedSlice();
}

/// Decodes a checkpoint token produced by `encodeCheckpointAlloc`. Returns null for non-MSC4186
/// or malformed tokens. Symmetric with `encodeCheckpointAlloc`, including embedded NUL bytes.
pub fn decodeCheckpointAlloc(allocator: std.mem.Allocator, token: []const u8) std.mem.Allocator.Error!?Checkpoint {
    const rest = std.mem.cutPrefix(u8, token, checkpoint_prefix) orelse return null;
    const raw_pos = (uri.queryParam(rest, "p") catch return null) orelse return null;
    const pos = decodeComponentAlloc(allocator, raw_pos) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidEncoding => return null,
    };
    const raw_td = uri.queryParam(rest, "td") catch {
        allocator.free(pos);
        return null;
    };
    const td = if (raw_td) |encoded| decodeComponentAlloc(allocator, encoded) catch |err| switch (err) {
        error.OutOfMemory => {
            allocator.free(pos);
            return error.OutOfMemory;
        },
        error.InvalidEncoding => {
            allocator.free(pos);
            return null;
        },
    } else null;
    return .{ .pos = pos, .to_device_since = td };
}

fn decodeComponentAlloc(allocator: std.mem.Allocator, encoded: []const u8) error{ InvalidEncoding, OutOfMemory }![]u8 {
    var len: usize = 0;
    var i: usize = 0;
    while (i < encoded.len) : (len += 1) {
        if (encoded[i] != '%') {
            i += 1;
            continue;
        }
        if (i + 2 >= encoded.len or !std.ascii.isHex(encoded[i + 1]) or !std.ascii.isHex(encoded[i + 2]))
            return error.InvalidEncoding;
        i += 3;
    }
    if (len == 0) return error.InvalidEncoding;
    const out = try allocator.alloc(u8, len);
    var dst: usize = 0;
    i = 0;
    while (i < encoded.len) : (dst += 1) {
        if (encoded[i] != '%') {
            out[dst] = encoded[i];
            i += 1;
            continue;
        }
        out[dst] = (hexNibble(encoded[i + 1]) << 4) | hexNibble(encoded[i + 2]);
        i += 3;
    }
    if (!std.unicode.utf8ValidateSlice(out)) {
        allocator.free(out);
        return error.InvalidEncoding;
    }
    return out;
}

fn hexNibble(ch: u8) u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => unreachable,
    };
}

/// Validates local request invariants before sending anything over the network.
pub fn isValidRequest(request: Request) bool {
    if (request.conn_id) |cid| {
        if (cid.len == 0 or cid.len > max_conn_id_len) return false;
    }
    if (request.pos) |pos| {
        if (pos.len == 0) return false;
    }
    if (request.extensions.to_device) |td| {
        // MSC4538: limit == 0 can advance next_batch while returning no events, losing room keys.
        if (td.limit) |limit| if (limit == 0) return false;
    }
    for (request.lists) |list| {
        if (list.name.len == 0) return false;
        for (list.ranges) |range| {
            if (range[0] > range[1]) return false;
        }
    }
    for (request.room_subscriptions) |sub| {
        if (sub.room_id.len == 0) return false;
    }
    return true;
}

/// Encodes the JSON request body for `POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync`.
/// Caller owns the returned slice.
pub fn encodeBodyAlloc(allocator: std.mem.Allocator, request: Request) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    writeBody(&jw, request) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeBody(jw: *std.json.Stringify, request: Request) std.Io.Writer.Error!void {
    try jw.beginObject();
    if (request.conn_id) |cid| {
        try jw.objectField("conn_id");
        try jw.write(cid);
    }
    if (request.txn_id) |tid| {
        try jw.objectField("txn_id");
        try jw.write(tid);
    }
    if (request.lists.len > 0) {
        try jw.objectField("lists");
        try jw.beginObject();
        for (request.lists) |list| {
            try jw.objectField(list.name);
            try writeList(jw, list);
        }
        try jw.endObject();
    }
    if (request.room_subscriptions.len > 0) {
        try jw.objectField("room_subscriptions");
        try jw.beginObject();
        for (request.room_subscriptions) |sub| {
            try jw.objectField(sub.room_id);
            try writeSubscription(jw, sub);
        }
        try jw.endObject();
    }
    if (hasExtensions(request.extensions)) {
        try jw.objectField("extensions");
        try writeExtensions(jw, request.extensions);
    }
    try jw.endObject();
}

fn writeStateEntries(jw: *std.json.Stringify, entries: []const StateEntry) std.Io.Writer.Error!void {
    try jw.objectField("required_state");
    try jw.beginArray();
    for (entries) |entry| {
        try jw.beginArray();
        try jw.write(entry.event_type);
        try jw.write(entry.state_key);
        try jw.endArray();
    }
    try jw.endArray();
}

fn writeList(jw: *std.json.Stringify, list: List) std.Io.Writer.Error!void {
    try jw.beginObject();
    try jw.objectField("ranges");
    try jw.beginArray();
    for (list.ranges) |range| {
        try jw.beginArray();
        try jw.write(range[0]);
        try jw.write(range[1]);
        try jw.endArray();
    }
    try jw.endArray();
    // Synapse requires both `required_state` and `timeline_limit` on every list.
    try writeStateEntries(jw, list.required_state);
    try jw.objectField("timeline_limit");
    try jw.write(list.timeline_limit);
    if (list.bump_event_types) |types| {
        try jw.objectField("bump_event_types");
        try jw.write(types);
    }
    if (list.include_heroes) |heroes| {
        try jw.objectField("include_heroes");
        try jw.write(heroes);
    }
    if (list.filters) |filters| {
        try jw.objectField("filters");
        try writeFilters(jw, filters);
    }
    try jw.endObject();
}

fn writeFilters(jw: *std.json.Stringify, filters: Filters) std.Io.Writer.Error!void {
    try jw.beginObject();
    if (filters.is_dm) |v| {
        try jw.objectField("is_dm");
        try jw.write(v);
    }
    if (filters.is_encrypted) |v| {
        try jw.objectField("is_encrypted");
        try jw.write(v);
    }
    if (filters.is_invite) |v| {
        try jw.objectField("is_invite");
        try jw.write(v);
    }
    if (filters.is_tombstoned) |v| {
        try jw.objectField("is_tombstoned");
        try jw.write(v);
    }
    if (filters.room_types) |v| {
        try jw.objectField("room_types");
        try jw.write(v);
    }
    if (filters.not_room_types) |v| {
        try jw.objectField("not_room_types");
        try jw.write(v);
    }
    if (filters.tags) |v| {
        try jw.objectField("tags");
        try jw.write(v);
    }
    if (filters.not_tags) |v| {
        try jw.objectField("not_tags");
        try jw.write(v);
    }
    if (filters.spaces) |v| {
        try jw.objectField("spaces");
        try jw.write(v);
    }
    try jw.endObject();
}

fn writeSubscription(jw: *std.json.Stringify, sub: RoomSubscription) std.Io.Writer.Error!void {
    try jw.beginObject();
    // Synapse requires both `required_state` and `timeline_limit` on every subscription.
    try writeStateEntries(jw, sub.required_state);
    try jw.objectField("timeline_limit");
    try jw.write(sub.timeline_limit);
    if (sub.include_heroes) |heroes| {
        try jw.objectField("include_heroes");
        try jw.write(heroes);
    }
    try jw.endObject();
}

fn hasExtensions(ext: ExtensionsRequest) bool {
    return ext.to_device != null or ext.e2ee != null or ext.account_data != null or
        ext.typing != null or ext.receipts != null or ext.presence != null;
}

fn writeScopedExtension(jw: *std.json.Stringify, ext: ScopedExtension) std.Io.Writer.Error!void {
    try jw.beginObject();
    try jw.objectField("enabled");
    try jw.write(ext.enabled);
    if (ext.lists) |lists| {
        try jw.objectField("lists");
        try jw.write(lists);
    }
    if (ext.rooms) |rooms| {
        try jw.objectField("rooms");
        try jw.write(rooms);
    }
    try jw.endObject();
}

fn writeExtensions(jw: *std.json.Stringify, ext: ExtensionsRequest) std.Io.Writer.Error!void {
    try jw.beginObject();
    if (ext.to_device) |td| {
        try jw.objectField("to_device");
        try jw.beginObject();
        try jw.objectField("enabled");
        try jw.write(td.enabled);
        if (td.since) |since| {
            try jw.objectField("since");
            try jw.write(since);
        }
        if (td.limit) |limit| {
            try jw.objectField("limit");
            try jw.write(limit);
        }
        try jw.endObject();
    }
    if (ext.e2ee) |e2ee| {
        try jw.objectField("e2ee");
        try jw.beginObject();
        try jw.objectField("enabled");
        try jw.write(e2ee.enabled);
        try jw.endObject();
    }
    if (ext.account_data) |ad| {
        try jw.objectField("account_data");
        try writeScopedExtension(jw, ad);
    }
    if (ext.typing) |typing| {
        try jw.objectField("typing");
        try writeScopedExtension(jw, typing);
    }
    if (ext.receipts) |receipts| {
        try jw.objectField("receipts");
        try writeScopedExtension(jw, receipts);
    }
    if (ext.presence) |presence| {
        try jw.objectField("presence");
        try jw.beginObject();
        try jw.objectField("enabled");
        try jw.write(presence.enabled);
        try jw.endObject();
    }
    try jw.endObject();
}

/// Sends one authenticated `POST <base_url>/_matrix/client/unstable/org.matrix.simplified_msc3575/sync`.
/// Never follows redirects and never retries POST automatically. Zeroes the temporary `Authorization`
/// header before freeing it. Caller owns the returned `Outcome` and must call `deinit`.
pub fn syncOnce(
    client: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    request: Request,
    options: Options,
) Error!Outcome {
    if (!isValidRequest(request)) return .{ .failed = .invalid_request };
    const base = endpoint.url(allocator, session.base_url, session.scheme_policy, endpoint_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
    };
    defer allocator.free(base);
    if (!secret.isValidToken(session.access_token)) return .{ .failed = .invalid_access_token };

    var target: std.Io.Writer.Allocating = .init(allocator);
    defer target.deinit();
    writeTarget(&target.writer, base, request) catch return error.OutOfMemory;

    const body = try encodeBodyAlloc(allocator, request);
    defer allocator.free(body);

    const auth_header = try endpoint.formatBearerHeader(allocator, session.access_token);
    defer secret.freeSecret(allocator, auth_header);

    var response = client.post(allocator, target.written(), body, .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout orelse .{ .duration = .{
            .raw = .fromMilliseconds(@as(i64, request.timeout_ms) + response_margin_ms),
            .clock = .awake,
        } },
        .headers = &.{.{ .name = "authorization", .value = auth_header }},
        .credential_policy = endpoint.credentialPolicy(session.scheme_policy),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = errors.map(err) } },
    };
    defer response.deinit(allocator);
    if (response.status != 200) return .{ .failed = try errors.statusFailure(Failure, allocator, response) };

    const doc = parseBatch(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidSyncResponse => return .{ .failed = .invalid_response },
    };
    const owned_body = response.body;
    response.body = &.{};
    return .{ .synced = .{ .body = owned_body, .doc = doc } };
}

fn writeTarget(w: *std.Io.Writer, base: []const u8, request: Request) std.Io.Writer.Error!void {
    try w.print("{s}?timeout={d}", .{ base, request.timeout_ms });
    if (request.pos) |pos| {
        try w.writeAll("&pos=");
        try uri.encode(w, pos);
    }
    if (request.set_presence) |presence| try w.print("&set_presence={t}", .{presence});
}

const MembershipKind = enum { join, invite, knock, leave };

/// Determines a room's membership bucket from MSC4186 `invite_state`, `required_state` (state-after),
/// and the live (trimmed) timeline. Synapse uses `invite_state` for both invites and knocks, so its
/// stripped own `m.room.member` event distinguishes them. Authoritative `required_state` takes
/// precedence over timeline events, and callers should request `["m.room.member", "$ME"]` in
/// `required_state` for reliable classification.
fn classifyRoom(
    allocator: std.mem.Allocator,
    room: Room,
    live_timeline: []const sync.RawEvent,
    self_user_id: []const u8,
    existing: ?SyncStore.Membership,
) std.mem.Allocator.Error!MembershipKind {
    if (room.invite_state) |stripped| {
        var stripped_kind: ?MembershipKind = null;
        for (stripped) |raw| {
            if (try ownMembershipOf(allocator, raw, self_user_id)) |kind| stripped_kind = kind;
        }
        return if (stripped_kind == .knock) .knock else .invite;
    }
    // `required_state` represents state at the end of `timeline` (state_after), so it wins over timeline history.
    var from_state: ?MembershipKind = null;
    for (room.required_state) |raw| {
        if (try ownMembershipOf(allocator, raw, self_user_id)) |kind| from_state = kind;
    }
    if (from_state) |kind| return kind;
    var from_timeline: ?MembershipKind = null;
    for (live_timeline) |raw| {
        if (try ownMembershipOf(allocator, raw, self_user_id)) |kind| from_timeline = kind;
    }
    if (from_timeline) |kind| return kind;
    if (existing) |known| return switch (known) {
        .join => .join,
        .invite => .invite,
        .knock => .knock,
        .leave => .leave,
    };
    return .join;
}

fn ownMembershipOf(allocator: std.mem.Allocator, raw: sync.RawEvent, self_user_id: []const u8) std.mem.Allocator.Error!?MembershipKind {
    const Header = struct {
        type: ?json.String = null,
        state_key: ?json.String = null,
        content: ?struct { membership: ?json.String = null } = null,
    };
    const doc = std.json.parseFromSlice(Header, allocator, raw.bytes, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer doc.deinit();
    const ev_type = (doc.value.type orelse return null).bytes;
    if (!std.mem.eql(u8, ev_type, "m.room.member")) return null;
    const state_key = (doc.value.state_key orelse return null).bytes;
    if (!std.mem.eql(u8, state_key, self_user_id)) return null;
    const content = doc.value.content orelse return null;
    const state = (content.membership orelse return null).bytes;
    if (std.mem.eql(u8, state, "leave") or std.mem.eql(u8, state, "ban")) return .leave;
    if (std.mem.eql(u8, state, "knock")) return .knock;
    if (std.mem.eql(u8, state, "invite")) return .invite;
    if (std.mem.eql(u8, state, "join")) return .join;
    return null;
}

const TrimmedTimeline = struct {
    events: []const sync.RawEvent,
    /// True when the timeline overlapped already-stored events, establishing continuity with local history.
    overlapped: bool,
};

/// Drops historical events up through the last already-known timeline event so an expanded MSC4186
/// timeline (`unstable_expanded_timeline` or increased `timeline_limit`) never appends older
/// events after newer ones in `SyncStore` / SQLite.
fn trimExpandedTimeline(
    a: std.mem.Allocator,
    timeline: []const sync.RawEvent,
    known_room: ?*const SyncStore.Room,
) std.mem.Allocator.Error!TrimmedTimeline {
    const room = known_room orelse return .{ .events = timeline, .overlapped = false };
    if (timeline.len == 0 or room.recent_event_ids.items.len == 0) return .{ .events = timeline, .overlapped = false };
    var last_known_index: ?usize = null;
    for (timeline, 0..) |raw, idx| {
        const event_id = try raw.eventIdAlloc(a) orelse continue;
        for (room.recent_event_ids.items) |known_id| {
            if (std.mem.eql(u8, known_id, event_id)) {
                last_known_index = idx;
                break;
            }
        }
    }
    const pivot = last_known_index orelse return .{ .events = timeline, .overlapped = false };
    return .{ .events = timeline[pivot + 1 ..], .overlapped = true };
}

/// Converts an owned MSC4186 `Response` into a standard `sync.Response` so `SyncStore`,
/// `matrix_sqlite.Store`, and `matrix_crypto` consume it identically to `/v3/sync`.
/// Pass `existing_store` so extension-only updates preserve existing room memberships (never
/// manufacturing joins) and expanded timelines never append historical events out of order.
/// Consumes `sliding` on success (leaving it empty/deinited). On `OutOfMemory`, `sliding` remains
/// intact for the caller to `deinit`.
pub fn toSyncResponse(
    allocator: std.mem.Allocator,
    sliding: *Response,
    self_user_id: []const u8,
    checkpoint_token: []const u8,
    existing_store: ?*const SyncStore,
) std.mem.Allocator.Error!sync.Response {
    const arena_ptr = try allocator.create(std.heap.ArenaAllocator);
    errdefer allocator.destroy(arena_ptr);
    arena_ptr.* = .init(allocator);
    errdefer arena_ptr.deinit();
    const a = arena_ptr.allocator();

    const src = sliding.batch();
    var out: sync.Batch = .{
        .next_batch = try a.dupe(u8, checkpoint_token),
    };

    if (src.extensions.to_device) |td| {
        out.to_device = .{ .events = try a.dupe(sync.RawEvent, td.events) };
    }
    if (src.extensions.presence) |presence| {
        out.presence = .{ .events = try a.dupe(sync.RawEvent, presence.events) };
    }
    if (src.extensions.account_data) |ad| {
        out.account_data = .{ .events = try a.dupe(sync.RawEvent, ad.global) };
    }
    if (src.extensions.e2ee) |e2ee| {
        const changed = try a.alloc([]const u8, e2ee.device_lists.changed.len);
        for (changed, e2ee.device_lists.changed) |*dst, item| dst.* = try a.dupe(u8, item);
        const left = try a.alloc([]const u8, e2ee.device_lists.left.len);
        for (left, e2ee.device_lists.left) |*dst, item| dst.* = try a.dupe(u8, item);
        out.device_lists = .{ .changed = changed, .left = left };

        for (e2ee.device_one_time_keys_count.map.keys(), e2ee.device_one_time_keys_count.map.values()) |k, v| {
            try out.device_one_time_keys_count.map.put(a, try a.dupe(u8, k), v);
        }
        if (e2ee.device_unused_fallback_key_types) |types| {
            const copies = try a.alloc([]const u8, types.len);
            for (copies, types) |*dst, item| dst.* = try a.dupe(u8, item);
            out.device_unused_fallback_key_types = copies;
        }
    }

    // Build rooms from sliding.rooms.
    for (src.rooms.map.keys(), src.rooms.map.values()) |room_id, room| {
        const owned_id = try a.dupe(u8, room_id);
        const room_ad = roomAccountData(src.extensions, room_id);
        const known_room = if (existing_store) |store| store.room(room_id) else null;
        const trimmed = try trimExpandedTimeline(a, room.timeline, known_room);
        // When overlap with already-known events establishes continuity, suppress creating a new
        // incremental gap between the known event and new events (the server's `prev_batch` points
        // before the discarded older prefix, not between known and new). Otherwise preserve `prev_batch`
        // independently of `limited`.
        const effective_limited = room.limited and !trimmed.overlapped;
        const effective_prev_batch: ?[]const u8 = if (!trimmed.overlapped)
            (if (room.prev_batch) |pb| try a.dupe(u8, pb) else null)
        else
            null;
        // Always supply `state_after` (even when empty) so historical/rejected timeline state events
        // never overwrite authoritative `required_state` in `SyncStore`.
        const state_after: sync.Events = .{ .events = try a.dupe(sync.RawEvent, room.required_state) };
        const known_membership: ?SyncStore.Membership = if (known_room) |kr| kr.membership else null;
        // Respect `num_live` so historical events ahead of live events cannot reclassify membership.
        const live_for_membership: []const sync.RawEvent = if (room.num_live) |n| blk: {
            const count: usize = @intCast(@min(n, trimmed.events.len));
            break :blk trimmed.events[trimmed.events.len - count ..];
        } else trimmed.events;
        switch (try classifyRoom(a, room, live_for_membership, self_user_id, known_membership)) {
            .invite => {
                try out.rooms.invite.map.put(a, owned_id, .{
                    .invite_state = .{ .events = try a.dupe(sync.RawEvent, room.invite_state orelse room.required_state) },
                });
            },
            .knock => {
                try out.rooms.knock.map.put(a, owned_id, .{
                    .knock_state = .{ .events = try a.dupe(sync.RawEvent, room.invite_state orelse room.required_state) },
                });
            },
            .leave => {
                try out.rooms.leave.map.put(a, owned_id, .{
                    .state_after = state_after,
                    .timeline = .{
                        .events = try a.dupe(sync.RawEvent, trimmed.events),
                        .limited = effective_limited,
                        .prev_batch = effective_prev_batch,
                    },
                    .account_data = .{ .events = try a.dupe(sync.RawEvent, room_ad) },
                });
            },
            .join => {
                var summary: sync.Summary = .{
                    .@"m.joined_member_count" = room.joined_count orelse if (room.initial) @as(u64, 0) else null,
                    .@"m.invited_member_count" = room.invited_count orelse if (room.initial) @as(u64, 0) else null,
                };
                if (room.heroes) |heroes| {
                    const hero_ids = try a.alloc([]const u8, heroes.len);
                    for (hero_ids, heroes) |*dst, hero| dst.* = try a.dupe(u8, hero.user_id);
                    summary.@"m.heroes" = hero_ids;
                } else if (room.initial) {
                    // Initial snapshot without heroes clears stale heroes from an earlier session.
                    summary.@"m.heroes" = &.{};
                }
                const prev_notif: u64 = if (!room.initial) (if (known_room) |kr| kr.notification_count else 0) else 0;
                const prev_high: u64 = if (!room.initial) (if (known_room) |kr| kr.highlight_count else 0) else 0;
                const unread: ?sync.UnreadCounts = if (room.notification_count != null or room.highlight_count != null) .{
                    .notification_count = room.notification_count orelse prev_notif,
                    .highlight_count = room.highlight_count orelse prev_high,
                } else if (room.initial) .{
                    .notification_count = 0,
                    .highlight_count = 0,
                } else null;
                try out.rooms.join.map.put(a, owned_id, .{
                    .summary = summary,
                    .state_after = state_after,
                    .timeline = .{
                        .events = try a.dupe(sync.RawEvent, trimmed.events),
                        .limited = effective_limited,
                        .prev_batch = effective_prev_batch,
                    },
                    .sticky = .{ .events = try a.dupe(sync.RawEvent, room.sticky) },
                    .msc4354_sticky = .{ .events = try a.dupe(sync.RawEvent, room.msc4354_sticky) },
                    .ephemeral = .{ .events = try roomEphemeral(a, src.extensions, room_id) },
                    .account_data = .{ .events = try a.dupe(sync.RawEvent, room_ad) },
                    .unread_notifications = unread,
                });
            },
        }
    }

    // Extension-only room updates: preserve existing room membership and never fabricate joins
    // for left, invited, knocked, or unknown rooms.
    if (src.extensions.account_data) |ad| {
        for (ad.rooms.map.keys(), ad.rooms.map.values()) |room_id, events| {
            if (hasRoom(&out.rooms, room_id)) continue;
            const membership = existingMembership(existing_store, room_id) orelse continue;
            switch (membership) {
                .join => try out.rooms.join.map.put(a, try a.dupe(u8, room_id), .{
                    .account_data = .{ .events = try a.dupe(sync.RawEvent, events) },
                    .ephemeral = .{ .events = try roomEphemeral(a, src.extensions, room_id) },
                }),
                .leave => try out.rooms.leave.map.put(a, try a.dupe(u8, room_id), .{
                    .account_data = .{ .events = try a.dupe(sync.RawEvent, events) },
                }),
                .invite, .knock => {},
            }
        }
    }
    if (src.extensions.typing) |typing| {
        for (typing.rooms.map.keys()) |room_id| {
            if (hasRoom(&out.rooms, room_id)) continue;
            if (existingMembership(existing_store, room_id) != .join) continue;
            try out.rooms.join.map.put(a, try a.dupe(u8, room_id), .{
                .ephemeral = .{ .events = try roomEphemeral(a, src.extensions, room_id) },
            });
        }
    }
    if (src.extensions.receipts) |receipts| {
        for (receipts.rooms.map.keys()) |room_id| {
            if (hasRoom(&out.rooms, room_id)) continue;
            if (existingMembership(existing_store, room_id) != .join) continue;
            try out.rooms.join.map.put(a, try a.dupe(u8, room_id), .{
                .ephemeral = .{ .events = try roomEphemeral(a, src.extensions, room_id) },
            });
        }
    }

    // Transfer raw HTTP body ownership; free only the sliding parse tree.
    const body = sliding.body;
    sliding.body = &.{};
    sliding.doc.deinit();
    sliding.* = undefined;
    return .{
        .body = body,
        .doc = .{ .arena = arena_ptr, .value = out },
    };
}

fn existingMembership(store: ?*const SyncStore, room_id: []const u8) ?SyncStore.Membership {
    const s = store orelse return null;
    const room = s.room(room_id) orelse return null;
    return room.membership;
}

fn hasRoom(rooms: *const sync.Rooms, room_id: []const u8) bool {
    return rooms.join.map.contains(room_id) or rooms.invite.map.contains(room_id) or
        rooms.knock.map.contains(room_id) or rooms.leave.map.contains(room_id);
}

fn roomAccountData(ext: ExtensionsResponse, room_id: []const u8) []const sync.RawEvent {
    const ad = ext.account_data orelse return &.{};
    return ad.rooms.map.get(room_id) orelse &.{};
}

fn roomEphemeral(a: std.mem.Allocator, ext: ExtensionsResponse, room_id: []const u8) std.mem.Allocator.Error![]const sync.RawEvent {
    var list: std.ArrayList(sync.RawEvent) = .empty;
    if (ext.typing) |typing| if (typing.rooms.map.get(room_id)) |ev| try list.append(a, ev);
    if (ext.receipts) |receipts| if (receipts.rooms.map.get(room_id)) |ev| try list.append(a, ev);
    return list.items;
}

test "fuzz sliding sync batch parsing" {
    try @import("fuzz.zig").fuzz(struct {
        fn check(input: []const u8) !void {
            const doc = parseBatch(std.testing.allocator, input) catch return;
            defer doc.deinit();
            for (doc.value.rooms.map.values()) |room| {
                for (room.timeline) |raw| {
                    var event = raw.decode(std.testing.allocator) catch continue;
                    event.deinit();
                }
            }
        }
    }.check, &.{
        "{\"pos\":\"1\",\"lists\":{\"all\":{\"count\":2}},\"rooms\":{\"!r\":{\"initial\":true,\"timeline\":[{\"type\":\"x\",\"content\":{}}]}}}",
        "{\"pos\":\"2\",\"extensions\":{\"to_device\":{\"next_batch\":\"t1\",\"events\":[{\"type\":\"m.room_key\",\"content\":{}}]}}}",
    });
}
