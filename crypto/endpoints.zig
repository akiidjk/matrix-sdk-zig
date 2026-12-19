//! Matrix v1.19 HTTP endpoints for E2EE key management, to-device delivery,
//! room membership lookup, and sending encrypted room events.
const std = @import("std");
const matrix = @import("matrix");
const HttpClient = matrix.HttpClient;
const Session = matrix.auth.Session;
const discovery = matrix.discovery;

pub const default_max_body_bytes: usize = 1024 * 1024;
const bearer_prefix = "Bearer ";

pub const Options = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
};

pub const GetOptions = struct {
    max_body_bytes: usize = default_max_body_bytes,
    timeout: std.Io.Timeout = HttpClient.default_timeout,
    /// Opt-in bounded retries for GET requests. Mutations never retry automatically.
    retry: HttpClient.RetryPolicy = .none,
};

pub const MatrixHttpError = struct {
    /// Owns the parsed JSON tree referenced by `value`.
    parsed: std.json.Parsed(std.json.Value),
    /// Decoded Matrix standard error response; valid until `deinit`.
    value: matrix.MatrixError,
    /// HTTP Retry-After header, owned by `parsed` when present.
    retry_after: ?[]const u8 = null,

    pub fn deinit(self: *MatrixHttpError) void {
        self.parsed.deinit();
        self.* = undefined;
    }
};

pub const HttpStatus = struct {
    status: u16,
    /// HTTP Retry-After header, valid until `deinit`.
    retry_after: ?[]const u8 = null,
    allocator: std.mem.Allocator = .failing,

    pub fn deinit(self: *HttpStatus) void {
        if (self.retry_after) |header| self.allocator.free(header);
        self.* = undefined;
    }
};

pub const TransportFailure = enum {
    connection_failed,
    tls_failed,
    invalid_response,
    truncated_response,
    unsupported_content_encoding,
    too_many_redirects,
    invalid_redirect,
    insecure_redirect,
    timeout,
    unsupported_host,
};

pub const Failure = union(enum) {
    invalid_request,
    invalid_base_url,
    insecure_base_url,
    invalid_access_token,
    /// The room has no `m.room.encryption` state event (HTTP 404 `M_NOT_FOUND`).
    not_encrypted,
    /// The room's `m.room.encryption` algorithm is not supported (`m.megolm.v1.aes-sha2`).
    unsupported_encryption,
    /// Non-200 HTTP error carrying a valid Matrix standard error JSON payload.
    matrix_error: MatrixHttpError,
    /// Non-200 HTTP response without a valid Matrix error payload (including unfollowed 3xx).
    http_status: HttpStatus,
    response_too_large,
    /// HTTP 200 response whose body failed expected JSON or protocol validation.
    invalid_response,
    transport: TransportFailure,

    pub fn deinit(self: *Failure) void {
        switch (self.*) {
            .matrix_error => |*err| err.deinit(),
            .http_status => |*status| status.deinit(),
            else => {},
        }
        self.* = undefined;
    }
};

pub const RoomEncryption = struct {
    /// Always `"m.megolm.v1.aes-sha2"` for validated responses.
    rotation_period_ms: ?u64 = null,
    rotation_period_msgs: ?u64 = null,
};

pub const RoomEncryptionOutcome = union(enum) {
    encrypted: RoomEncryption,
    failed: Failure,

    pub fn deinit(self: *RoomEncryptionOutcome) void {
        switch (self.*) {
            .encrypted => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const JsonOutcome = union(enum) {
    /// Owned raw HTTP 200 JSON response body.
    ok: []u8,
    failed: Failure,

    pub fn deinit(self: *JsonOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .ok => |body| allocator.free(body),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const JoinedMembers = struct {
    user_ids: [][]u8,

    pub fn deinit(self: *JoinedMembers, allocator: std.mem.Allocator) void {
        for (self.user_ids) |uid| allocator.free(uid);
        allocator.free(self.user_ids);
        self.* = undefined;
    }
};

pub const JoinedMembersOutcome = union(enum) {
    joined: JoinedMembers,
    failed: Failure,

    pub fn deinit(self: *JoinedMembersOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .joined => |*members| members.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const SendOutcome = union(enum) {
    /// Owned event ID validated with `matrix.EventId.parse`.
    sent: []u8,
    failed: Failure,

    pub fn deinit(self: *SendOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .sent => |event_id| allocator.free(event_id),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const Error = error{ Canceled, ConcurrencyUnavailable, OutOfMemory };

/// `POST /_matrix/client/v3/keys/upload`. Single-attempt; never follows redirects.
pub fn uploadKeys(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    body_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    return postJson(http, allocator, session, "/_matrix/client/v3/keys/upload", body_json, options);
}

/// `POST /_matrix/client/v3/keys/query`. Single-attempt; never follows redirects.
pub fn queryKeys(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    body_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    return postJson(http, allocator, session, "/_matrix/client/v3/keys/query", body_json, options);
}

/// `POST /_matrix/client/v3/keys/claim`. Single-attempt; never follows redirects.
pub fn claimKeys(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    body_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    return postJson(http, allocator, session, "/_matrix/client/v3/keys/claim", body_json, options);
}

/// `PUT /_matrix/client/v3/sendToDevice/{eventType}/{txnId}`. Percent-encodes path segments.
/// Single-attempt; never follows redirects.
pub fn sendToDevice(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    event_type: []const u8,
    txn_id: []const u8,
    body_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    if (!isValidPathSegment(event_type) or !isValidPathSegment(txn_id)) {
        return .{ .failed = .invalid_request };
    }
    if (!try isValidJsonObject(allocator, body_json)) return .{ .failed = .invalid_request };

    const auth = prepareAuth(allocator, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
        error.InvalidAccessToken => return .{ .failed = .invalid_access_token },
    };
    defer auth.deinit(allocator);

    const target = try buildTwoSegmentUrl(
        allocator,
        auth.base_url,
        "/_matrix/client/v3/sendToDevice/",
        event_type,
        "/",
        txn_id,
    );
    defer allocator.free(target);

    return sendJsonBody(.PUT, http, allocator, target, body_json, auth, options, true);
}

/// `GET /_matrix/client/v3/rooms/{roomId}/state/m.room.encryption/`.
/// Requires HTTP 200 JSON object with `algorithm == "m.megolm.v1.aes-sha2"`.
/// Returns `.failed = .not_encrypted` on 404 `M_NOT_FOUND` and `.unsupported_encryption`
/// on other algorithms. Supports opt-in GET retries via `options.retry`.
pub fn roomEncryption(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    room_id: []const u8,
    options: GetOptions,
) Error!RoomEncryptionOutcome {
    _ = matrix.RoomId.parse(room_id) catch return .{ .failed = .invalid_request };

    const auth = prepareAuth(allocator, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
        error.InvalidAccessToken => return .{ .failed = .invalid_access_token },
    };
    defer auth.deinit(allocator);

    const target = try buildRoomUrl(allocator, auth.base_url, room_id, "/state/m.room.encryption/", null);
    defer allocator.free(target);

    var response = http.get(allocator, target, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
        .headers = &.{.{ .name = "authorization", .value = auth.header }},
        .credential_policy = auth.credential_policy,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = mapTransport(err) } },
    };
    defer response.deinit(allocator);

    if (response.status != 200) {
        var failure = try statusFailure(allocator, response);
        if (failure == .matrix_error and response.status == 404 and std.mem.eql(u8, failure.matrix_error.value.errcode, "M_NOT_FOUND")) {
            failure.deinit();
            return .{ .failed = .not_encrypted };
        }
        return .{ .failed = failure };
    }

    const doc = matrix.parseJson(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();

    if (doc.value != .object) return .{ .failed = .invalid_response };
    if (hasErrcodeKey(doc.value.object)) return .{ .failed = .invalid_response };
    const algorithm = doc.value.object.get("algorithm") orelse return .{ .failed = .unsupported_encryption };
    if (algorithm != .string) return .{ .failed = .invalid_response };
    if (!std.mem.eql(u8, algorithm.string, "m.megolm.v1.aes-sha2")) {
        return .{ .failed = .unsupported_encryption };
    }

    return .{ .encrypted = .{
        .rotation_period_ms = parseOptionalUnsigned(doc.value.object.get("rotation_period_ms")) catch return .{ .failed = .invalid_response },
        .rotation_period_msgs = parseOptionalUnsigned(doc.value.object.get("rotation_period_msgs")) catch return .{ .failed = .invalid_response },
    } };
}

/// `GET /_matrix/client/v3/rooms/{roomId}/joined_members`. Never follows redirects.
/// Supports opt-in GET retries via `options.retry`.
pub fn joinedMembers(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    room_id: []const u8,
    options: GetOptions,
) Error!JoinedMembersOutcome {
    _ = matrix.RoomId.parse(room_id) catch return .{ .failed = .invalid_request };

    const auth = prepareAuth(allocator, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
        error.InvalidAccessToken => return .{ .failed = .invalid_access_token },
    };
    defer auth.deinit(allocator);

    const target = try buildRoomUrl(allocator, auth.base_url, room_id, "/joined_members", null);
    defer allocator.free(target);

    var response = http.get(allocator, target, .{
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .retry = options.retry,
        .headers = &.{.{ .name = "authorization", .value = auth.header }},
        .credential_policy = auth.credential_policy,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = mapTransport(err) } },
    };
    defer response.deinit(allocator);

    if (response.status != 200) {
        return .{ .failed = try statusFailure(allocator, response) };
    }

    const doc = matrix.parseJson(allocator, response.body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();

    if (doc.value != .object) return .{ .failed = .invalid_response };
    if (hasErrcodeKey(doc.value.object)) return .{ .failed = .invalid_response };
    const joined_val = doc.value.object.get("joined") orelse return .{ .failed = .invalid_response };
    if (joined_val != .object) return .{ .failed = .invalid_response };

    const user_ids = try allocator.alloc([]u8, joined_val.object.count());
    var filled: usize = 0;
    var committed = false;
    defer if (!committed) {
        for (user_ids[0..filled]) |uid| allocator.free(uid);
        allocator.free(user_ids);
    };
    var it = joined_val.object.iterator();
    while (it.next()) |entry| {
        const uid = entry.key_ptr.*;
        _ = matrix.UserId.parseHistorical(uid) catch return .{ .failed = .invalid_response };
        user_ids[filled] = try allocator.dupe(u8, uid);
        filled += 1;
    }
    committed = true;
    return .{ .joined = .{ .user_ids = user_ids } };
}

/// `PUT /_matrix/client/v3/rooms/{roomId}/send/m.room.encrypted/{txnId}`.
/// Validates `room_id`, `txn_id`, and that `content_json` is a JSON object before connecting.
/// Single-attempt; never follows redirects.
pub fn sendEncryptedEvent(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    room_id: []const u8,
    txn_id: []const u8,
    content_json: []const u8,
    options: Options,
) Error!SendOutcome {
    if (!matrix.send.isValid(.{ .room_id = room_id, .transaction_id = txn_id, .body = "" })) {
        return .{ .failed = .invalid_request };
    }
    if (!try isValidJsonObject(allocator, content_json)) return .{ .failed = .invalid_request };

    const auth = prepareAuth(allocator, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
        error.InvalidAccessToken => return .{ .failed = .invalid_access_token },
    };
    defer auth.deinit(allocator);

    const target = try buildRoomUrl(allocator, auth.base_url, room_id, "/send/m.room.encrypted/", txn_id);
    defer allocator.free(target);

    var outcome = try sendJsonBody(.PUT, http, allocator, target, content_json, auth, options, true);
    defer outcome.deinit(allocator);
    switch (outcome) {
        .failed => |reason| {
            outcome = .{ .ok = &.{} }; // Ownership moves to return value.
            return .{ .failed = reason };
        },
        .ok => |body| {
            const doc = matrix.parseJson(allocator, body) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .failed = .invalid_response },
            };
            defer doc.deinit();
            if (doc.value != .object) return .{ .failed = .invalid_response };
            const event_id_val = doc.value.object.get("event_id") orelse return .{ .failed = .invalid_response };
            if (event_id_val != .string) return .{ .failed = .invalid_response };
            const event_id = matrix.EventId.parse(event_id_val.string) catch return .{ .failed = .invalid_response };
            return .{ .sent = try allocator.dupe(u8, event_id.bytes) };
        },
    }
}

pub fn isValidPathSegment(segment: []const u8) bool {
    if (segment.len == 0 or std.mem.findScalar(u8, segment, 0) != null) return false;
    if (!std.unicode.utf8ValidateSlice(segment)) return false;
    if (std.mem.eql(u8, segment, ".") or std.mem.eql(u8, segment, "..")) return false;
    return true;
}

pub fn isValidJsonObject(allocator: std.mem.Allocator, bytes: []const u8) std.mem.Allocator.Error!bool {
    if (!std.unicode.utf8ValidateSlice(bytes)) return false;
    const doc = matrix.parseJson(allocator, bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer doc.deinit();
    return doc.value == .object;
}

fn hasErrcodeKey(obj: std.json.ObjectMap) bool {
    return obj.contains("errcode");
}

fn parseOptionalUnsigned(maybe_val: ?std.json.Value) error{InvalidNumber}!?u64 {
    const val = maybe_val orelse return null;
    return switch (val) {
        .integer => |n| std.math.cast(u64, n) orelse error.InvalidNumber,
        .number_string => |text| std.fmt.parseInt(u64, text, 10) catch error.InvalidNumber,
        else => error.InvalidNumber,
    };
}

fn postJson(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    path: []const u8,
    body_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    if (!try isValidJsonObject(allocator, body_json)) return .{ .failed = .invalid_request };

    const auth = prepareAuth(allocator, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
        error.InvalidAccessToken => return .{ .failed = .invalid_access_token },
    };
    defer auth.deinit(allocator);

    const target = try std.mem.concat(allocator, u8, &.{ auth.base_url, path });
    defer allocator.free(target);

    return sendJsonBody(.POST, http, allocator, target, body_json, auth, options, true);
}

const AuthContext = struct {
    base_url: []u8,
    header: []u8,
    credential_policy: HttpClient.CredentialPolicy,

    fn deinit(self: AuthContext, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.header);
        allocator.free(self.header);
        allocator.free(self.base_url);
    }
};

fn prepareAuth(allocator: std.mem.Allocator, session: *const Session) (discovery.BaseUrlError || error{InvalidAccessToken})!AuthContext {
    const base_url = try discovery.validateBaseUrl(allocator, session.base_url, session.scheme_policy);
    errdefer allocator.free(base_url);
    if (!isValidToken(session.access_token)) return error.InvalidAccessToken;

    const header = try allocator.alloc(u8, bearer_prefix.len + session.access_token.len);
    @memcpy(header[0..bearer_prefix.len], bearer_prefix);
    @memcpy(header[bearer_prefix.len..], session.access_token);

    return .{
        .base_url = base_url,
        .header = header,
        .credential_policy = switch (session.scheme_policy) {
            .https_only => .https_only,
            .allow_loopback_http => .allow_loopback_http,
        },
    };
}

fn isValidToken(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    for (bytes) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

const BodyMethod = enum { POST, PUT };

fn sendJsonBody(
    method: BodyMethod,
    http: *HttpClient,
    allocator: std.mem.Allocator,
    target: []const u8,
    body_json: []const u8,
    auth: AuthContext,
    options: Options,
    reject_errcode: bool,
) Error!JsonOutcome {
    const post_options: HttpClient.PostOptions = .{
        .content_type = HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = &.{.{ .name = "authorization", .value = auth.header }},
        .credential_policy = auth.credential_policy,
    };
    var response = (switch (method) {
        .POST => http.post(allocator, target, body_json, post_options),
        .PUT => http.put(allocator, target, body_json, post_options),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = mapTransport(err) } },
    };
    defer response.deinit(allocator);

    if (response.status != 200) {
        return .{ .failed = try statusFailure(allocator, response) };
    }
    if (reject_errcode) {
        const doc = matrix.parseJson(allocator, response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .failed = .invalid_response },
        };
        defer doc.deinit();
        if (doc.value != .object or hasErrcodeKey(doc.value.object)) {
            return .{ .failed = .invalid_response };
        }
    }
    const body = response.body;
    response.body = &.{};
    return .{ .ok = body };
}

fn statusFailure(allocator: std.mem.Allocator, response: HttpClient.Response) std.mem.Allocator.Error!Failure {
    if (response.status >= 400 and response.body.len != 0) {
        const parsed = matrix.parseJson(allocator, response.body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        if (parsed) |doc| {
            if (matrix.MatrixError.fromValue(response.status, doc.value)) |value| {
                var matrix_err: MatrixHttpError = .{
                    .parsed = doc,
                    .value = value,
                };
                errdefer matrix_err.deinit();
                if (response.retry_after) |header| {
                    matrix_err.retry_after = try matrix_err.parsed.arena.allocator().dupe(u8, header);
                }
                return .{ .matrix_error = matrix_err };
            } else |_| {
                doc.deinit();
            }
        }
    }
    return .{ .http_status = .{
        .status = response.status,
        .retry_after = if (response.retry_after) |header| try allocator.dupe(u8, header) else null,
        .allocator = allocator,
    } };
}

fn mapTransport(err: HttpClient.Error) TransportFailure {
    return switch (err) {
        error.ConnectionFailed => .connection_failed,
        error.TlsFailed => .tls_failed,
        error.InvalidResponse => .invalid_response,
        error.TruncatedResponse => .truncated_response,
        error.UnsupportedContentEncoding => .unsupported_content_encoding,
        error.TooManyRedirects => .too_many_redirects,
        error.InvalidRedirect => .invalid_redirect,
        error.InsecureRedirect => .insecure_redirect,
        error.Timeout => .timeout,
        error.InvalidUrl, error.UnsupportedScheme => .unsupported_host,
        error.InvalidHeader,
        error.UnsupportedOptions,
        error.InsecureCredentials,
        error.ResponseTooLarge,
        error.Canceled,
        error.ConcurrencyUnavailable,
        error.OutOfMemory,
        => unreachable,
    };
}

fn isUnreserved(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or std.mem.findScalar(u8, "-._~", byte) != null;
}

fn buildTwoSegmentUrl(
    allocator: std.mem.Allocator,
    base_url: []const u8,
    prefix: []const u8,
    first: []const u8,
    mid: []const u8,
    second: []const u8,
) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeTwoSegmentUrl(&out.writer, base_url, prefix, first, mid, second) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeTwoSegmentUrl(
    w: *std.Io.Writer,
    base_url: []const u8,
    prefix: []const u8,
    first: []const u8,
    mid: []const u8,
    second: []const u8,
) std.Io.Writer.Error!void {
    try w.writeAll(base_url);
    try w.writeAll(prefix);
    try std.Uri.Component.percentEncode(w, first, isUnreserved);
    try w.writeAll(mid);
    try std.Uri.Component.percentEncode(w, second, isUnreserved);
}

fn buildRoomUrl(
    allocator: std.mem.Allocator,
    base_url: []const u8,
    room_id: []const u8,
    action: []const u8,
    last_segment: ?[]const u8,
) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeRoomUrl(&out.writer, base_url, room_id, action, last_segment) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeRoomUrl(
    w: *std.Io.Writer,
    base_url: []const u8,
    room_id: []const u8,
    action: []const u8,
    last_segment: ?[]const u8,
) std.Io.Writer.Error!void {
    try w.writeAll(base_url);
    try w.writeAll("/_matrix/client/v3/rooms/");
    try std.Uri.Component.percentEncode(w, room_id, isUnreserved);
    try w.writeAll(action);
    if (last_segment) |seg| {
        try std.Uri.Component.percentEncode(w, seg, isUnreserved);
    }
}
