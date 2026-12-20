//! Matrix v1.19 HTTP endpoints for E2EE key management, to-device delivery,
//! room membership lookup, sending encrypted room events, room key backup, and account data.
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

pub const SigningKeysOutcome = union(enum) {
    uploaded,
    /// Repeat the request with `auth` set. `auth.session` can borrow from this challenge, so keep
    /// this outcome alive until that call returns.
    uia_required: matrix.uia.UiaChallenge,
    failed: Failure,

    pub fn deinit(self: *SigningKeysOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .uploaded => {},
            .uia_required => |*challenge| challenge.deinit(allocator),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const LookupOutcome = union(enum) {
    /// Owned raw HTTP 200 JSON response body.
    found: []u8,
    /// HTTP 404 `M_NOT_FOUND`.
    not_found,
    failed: Failure,

    pub fn deinit(self: *LookupOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .found => |body| allocator.free(body),
            .not_found => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const BackupVersion = struct {
    /// Response body, usable as `info_json` with `Machine.verifyBackup` and `Machine.enableBackup`.
    info_json: []u8,
    doc: std.json.Parsed(Fields),

    pub const Fields = struct {
        version: []const u8,
        algorithm: []const u8,
        auth_data: std.json.Value,
        /// Number of room keys on the server.
        count: u64,
        /// Changes whenever the room keys on the server do.
        etag: []const u8,
    };

    pub fn fields(self: *const BackupVersion) *const Fields {
        return &self.doc.value;
    }

    pub fn deinit(self: *BackupVersion, allocator: std.mem.Allocator) void {
        self.doc.deinit();
        allocator.free(self.info_json);
        self.* = undefined;
    }
};

pub const BackupVersionOutcome = union(enum) {
    found: BackupVersion,
    no_backup,
    failed: Failure,

    pub fn deinit(self: *BackupVersionOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .found => |*version| version.deinit(allocator),
            .no_backup => {},
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const CreateBackupOutcome = union(enum) {
    /// Owned version, unchanged from the server.
    created: []u8,
    failed: Failure,

    pub fn deinit(self: *CreateBackupOutcome, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .created => |version| allocator.free(version),
            .failed => |*reason| reason.deinit(),
        }
        self.* = undefined;
    }
};

pub const DeleteOutcome = union(enum) {
    deleted,
    /// HTTP 404 `M_NOT_FOUND`.
    not_found,
    failed: Failure,

    pub fn deinit(self: *DeleteOutcome) void {
        if (self.* == .failed) self.failed.deinit();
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

/// `POST /_matrix/client/v3/keys/signatures/upload`. Single-attempt; never follows redirects.
/// A 200 response can still list rejected signatures in `failures`: see `hasSignatureFailures`.
pub fn uploadSignatures(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    body_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    return postJson(http, allocator, session, "/_matrix/client/v3/keys/signatures/upload", body_json, options);
}

/// `POST /_matrix/client/v3/keys/device_signing/upload`. `keys_json` is the object with the public
/// keys and must not contain `auth`. HTTP 401 with a UIA challenge is `.uia_required`.
/// Single-attempt; never follows redirects. Zeroes the serialized request and the Bearer header.
pub fn uploadSigningKeys(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    keys_json: []const u8,
    auth_data: ?matrix.uia.UiaAuth,
    options: Options,
) Error!SigningKeysOutcome {
    if (auth_data) |value| if (!value.isValid()) return .{ .failed = .invalid_request };
    const keys = matrix.parseJson(allocator, keys_json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_request },
    };
    defer keys.deinit();
    if (keys.value != .object or keys.value.object.contains("auth")) return .{ .failed = .invalid_request };

    const auth = prepareAuth(allocator, session) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidBaseUrl => return .{ .failed = .invalid_base_url },
        error.InsecureBaseUrl => return .{ .failed = .insecure_base_url },
        error.InvalidAccessToken => return .{ .failed = .invalid_access_token },
    };
    defer auth.deinit(allocator);

    const target = try std.mem.concat(allocator, u8, &.{ auth.base_url, "/_matrix/client/v3/keys/device_signing/upload" });
    defer allocator.free(target);

    // Sized first so no reallocation leaves a copy of the password behind.
    var counter: std.Io.Writer.Discarding = .init(&.{});
    writeSigningKeys(&counter.writer, keys.value.object, auth_data) catch unreachable;
    const body = try allocator.alloc(u8, @intCast(counter.fullCount()));
    defer {
        std.crypto.secureZero(u8, body);
        allocator.free(body);
    }
    var fixed: std.Io.Writer = .fixed(body);
    writeSigningKeys(&fixed, keys.value.object, auth_data) catch unreachable;

    var response = switch (try exchange(.POST, http, allocator, target, body, auth, options)) {
        .failed => |reason| return .{ .failed = reason },
        .response => |response| response,
    };
    defer response.deinit(allocator);

    if (response.status == 401) {
        if (matrix.uia.parseUiaChallenge(allocator, response.body, options.max_body_bytes)) |challenge| {
            return .{ .uia_required = challenge };
        } else |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // An ordinary 401 error: classified below.
            error.InvalidUiaChallenge, error.ResponseTooLarge => {},
        }
    }
    if (response.status != 200) return .{ .failed = try statusFailure(allocator, response) };
    if (!try isSuccessObject(allocator, response.body)) return .{ .failed = .invalid_response };
    return .uploaded;
}

fn writeSigningKeys(writer: *std.Io.Writer, keys: std.json.ObjectMap, auth_data: ?matrix.uia.UiaAuth) std.json.Stringify.Error!void {
    var w: std.json.Stringify = .{ .writer = writer };
    try w.beginObject();
    var it = keys.iterator();
    while (it.next()) |entry| {
        try w.objectField(entry.key_ptr.*);
        try w.write(entry.value_ptr.*);
    }
    if (auth_data) |value| {
        try w.objectField("auth");
        try value.writeJson(&w);
    }
    try w.endObject();
}

/// True when a `keys/signatures/upload` response reports at least one rejected signature.
pub fn hasSignatureFailures(allocator: std.mem.Allocator, response_json: []const u8) std.mem.Allocator.Error!bool {
    const doc = matrix.parseJson(allocator, response_json) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return true,
    };
    defer doc.deinit();
    if (doc.value != .object) return true;
    const failures = doc.value.object.get("failures") orelse return false;
    if (failures != .object) return true;
    for (failures.object.values()) |user| {
        if (user != .object or user.object.count() != 0) return true;
    }
    return false;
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

    return sendJsonBody(.PUT, http, allocator, target, body_json, auth, options);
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
    return sendRoomEvent(http, allocator, session, room_id, "m.room.encrypted", txn_id, content_json, options);
}

/// `PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}`, sending `content_json` as is.
/// Check the room's encryption first: `Client` does so for every request it sends.
/// Validates its input before connecting. Single-attempt; never follows redirects.
pub fn sendRoomEvent(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    room_id: []const u8,
    event_type: []const u8,
    txn_id: []const u8,
    content_json: []const u8,
    options: Options,
) Error!SendOutcome {
    if (!isValidPathSegment(event_type)) return .{ .failed = .invalid_request };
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

    const send_url = try buildTwoSegmentUrl(allocator, auth.base_url, "/_matrix/client/v3/rooms/", room_id, "/send/", event_type);
    defer allocator.free(send_url);
    const target = try buildTwoSegmentUrl(allocator, send_url, "/", txn_id, "", "");
    defer allocator.free(target);

    var outcome = try sendJsonBody(.PUT, http, allocator, target, content_json, auth, options);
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

/// `POST /_matrix/client/v3/room_keys/version`. `info_json` comes from `Machine.backupInfo`. The new
/// version replaces the current one. Single-attempt; never follows redirects.
pub fn createBackupVersion(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    info_json: []const u8,
    options: Options,
) Error!CreateBackupOutcome {
    var outcome = try postJson(http, allocator, session, "/_matrix/client/v3/room_keys/version", info_json, options);
    switch (outcome) {
        .failed => |reason| return .{ .failed = reason },
        .ok => {},
    }
    defer outcome.deinit(allocator);
    const doc = matrix.parseJson(allocator, outcome.ok) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    defer doc.deinit();
    const version = doc.value.object.get("version") orelse return .{ .failed = .invalid_response };
    if (version != .string or !isValidPathSegment(version.string)) return .{ .failed = .invalid_response };
    return .{ .created = try allocator.dupe(u8, version.string) };
}

/// `GET /_matrix/client/v3/room_keys/version{,/version}`: the current version, or the given one.
/// HTTP 404 `M_NOT_FOUND` is `.no_backup`. Never follows redirects. Opt-in retries.
pub fn backupVersion(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    version: ?[]const u8,
    options: GetOptions,
) Error!BackupVersionOutcome {
    if (version) |id| if (!isValidPathSegment(id)) return .{ .failed = .invalid_request };
    const prefix: []const u8 = if (version == null) "/_matrix/client/v3/room_keys/version" else "/_matrix/client/v3/room_keys/version/";
    const body = switch (try lookup(http, allocator, session, .{ prefix, version orelse "", "", "" }, options)) {
        .found => |body| body,
        .not_found => return .no_backup,
        .failed => |reason| return .{ .failed = reason },
    };
    var keep = false;
    defer if (!keep) allocator.free(body);
    const doc = std.json.parseFromSlice(BackupVersion.Fields, allocator, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .{ .failed = .invalid_response },
    };
    if (!isValidPathSegment(doc.value.version) or doc.value.auth_data != .object) {
        doc.deinit();
        return .{ .failed = .invalid_response };
    }
    keep = true;
    return .{ .found = .{ .info_json = body, .doc = doc } };
}

/// `DELETE /_matrix/client/v3/room_keys/version/{version}`. The server drops every room key in it.
/// Single-attempt; never follows redirects.
pub fn deleteBackupVersion(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    version: []const u8,
    options: Options,
) Error!DeleteOutcome {
    if (!isValidPathSegment(version)) return .{ .failed = .invalid_request };
    const auth = prepareAuth(allocator, session) catch |err| return .{ .failed = try authFailure(err) };
    defer auth.deinit(allocator);
    const target = try buildTwoSegmentUrl(allocator, auth.base_url, "/_matrix/client/v3/room_keys/version/", version, "", "");
    defer allocator.free(target);

    var response = switch (try exchange(.DELETE, http, allocator, target, "", auth, options)) {
        .failed => |reason| return .{ .failed = reason },
        .response => |response| response,
    };
    defer response.deinit(allocator);
    if (response.status != 200) {
        return if (try notFound(allocator, response)) |reason| .{ .failed = reason } else .not_found;
    }
    if (!try isSuccessObject(allocator, response.body)) return .{ .failed = .invalid_response };
    return .deleted;
}

/// `PUT /_matrix/client/v3/room_keys/keys?version={version}`. `version` must be the current one.
/// Single-attempt; never follows redirects.
pub fn uploadRoomKeys(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    version: []const u8,
    body_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    if (!isValidPathSegment(version)) return .{ .failed = .invalid_request };
    return putJson(http, allocator, session, .{ "/_matrix/client/v3/room_keys/keys?version=", version, "", "" }, body_json, options);
}

/// `GET /_matrix/client/v3/room_keys/keys{,/roomId}?version={version}`. `.not_found` means that the
/// version does not exist. Never follows redirects. Opt-in retries.
pub fn downloadRoomKeys(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    version: []const u8,
    room_id: ?[]const u8,
    options: GetOptions,
) Error!LookupOutcome {
    if (!isValidPathSegment(version)) return .{ .failed = .invalid_request };
    const id = room_id orelse
        return lookup(http, allocator, session, .{ "/_matrix/client/v3/room_keys/keys?version=", version, "", "" }, options);
    _ = matrix.RoomId.parse(id) catch return .{ .failed = .invalid_request };
    return lookup(http, allocator, session, .{ "/_matrix/client/v3/room_keys/keys/", id, "?version=", version }, options);
}

/// `GET /_matrix/client/v3/user/{userId}/account_data/{type}` for the user of `session`.
/// Never follows redirects. Opt-in retries.
pub fn accountData(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    event_type: []const u8,
    options: GetOptions,
) Error!LookupOutcome {
    if (!isValidAccountData(session, event_type)) return .{ .failed = .invalid_request };
    return lookup(http, allocator, session, .{ "/_matrix/client/v3/user/", session.user_id, "/account_data/", event_type }, options);
}

/// `PUT /_matrix/client/v3/user/{userId}/account_data/{type}` for the user of `session`.
/// Single-attempt; never follows redirects.
pub fn setAccountData(
    http: *HttpClient,
    allocator: std.mem.Allocator,
    session: *const Session,
    event_type: []const u8,
    content_json: []const u8,
    options: Options,
) Error!JsonOutcome {
    if (!isValidAccountData(session, event_type)) return .{ .failed = .invalid_request };
    return putJson(http, allocator, session, .{ "/_matrix/client/v3/user/", session.user_id, "/account_data/", event_type }, content_json, options);
}

fn isValidAccountData(session: *const Session, event_type: []const u8) bool {
    _ = matrix.UserId.parseHistorical(session.user_id) catch return false;
    return isValidPathSegment(event_type);
}

/// Path and query: literal, encoded, literal, encoded.
const Target = [4][]const u8;

fn lookup(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, parts: Target, options: GetOptions) Error!LookupOutcome {
    const auth = prepareAuth(allocator, session) catch |err| return .{ .failed = try authFailure(err) };
    defer auth.deinit(allocator);
    const target = try buildTwoSegmentUrl(allocator, auth.base_url, parts[0], parts[1], parts[2], parts[3]);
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
        return if (try notFound(allocator, response)) |reason| .{ .failed = reason } else .not_found;
    }
    if (!try isSuccessObject(allocator, response.body)) return .{ .failed = .invalid_response };
    const body = response.body;
    response.body = &.{};
    return .{ .found = body };
}

fn putJson(http: *HttpClient, allocator: std.mem.Allocator, session: *const Session, parts: Target, body_json: []const u8, options: Options) Error!JsonOutcome {
    if (!try isValidJsonObject(allocator, body_json)) return .{ .failed = .invalid_request };
    const auth = prepareAuth(allocator, session) catch |err| return .{ .failed = try authFailure(err) };
    defer auth.deinit(allocator);
    const target = try buildTwoSegmentUrl(allocator, auth.base_url, parts[0], parts[1], parts[2], parts[3]);
    defer allocator.free(target);
    return sendJsonBody(.PUT, http, allocator, target, body_json, auth, options);
}

/// Null for HTTP 404 `M_NOT_FOUND`, and otherwise the failure.
fn notFound(allocator: std.mem.Allocator, response: HttpClient.Response) std.mem.Allocator.Error!?Failure {
    var failure = try statusFailure(allocator, response);
    if (response.status != 404 or failure != .matrix_error or !std.mem.eql(u8, failure.matrix_error.value.errcode, "M_NOT_FOUND")) return failure;
    failure.deinit();
    return null;
}

fn authFailure(err: (discovery.BaseUrlError || error{InvalidAccessToken})) error{OutOfMemory}!Failure {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidBaseUrl => .invalid_base_url,
        error.InsecureBaseUrl => .insecure_base_url,
        error.InvalidAccessToken => .invalid_access_token,
    };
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

    return sendJsonBody(.POST, http, allocator, target, body_json, auth, options);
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

const BodyMethod = enum { POST, PUT, DELETE };

const Exchange = union(enum) { response: HttpClient.Response, failed: Failure };

/// Sends one request and returns any HTTP status. Never retries or follows redirects.
fn exchange(
    method: BodyMethod,
    http: *HttpClient,
    allocator: std.mem.Allocator,
    target: []const u8,
    body_json: []const u8,
    auth: AuthContext,
    options: Options,
) Error!Exchange {
    const post_options: HttpClient.PostOptions = .{
        .content_type = if (method == .DELETE) null else HttpClient.json_content_type,
        .max_body_bytes = options.max_body_bytes,
        .timeout = options.timeout,
        .headers = &.{.{ .name = "authorization", .value = auth.header }},
        .credential_policy = auth.credential_policy,
    };
    const response = (switch (method) {
        .POST => http.post(allocator, target, body_json, post_options),
        .PUT => http.put(allocator, target, body_json, post_options),
        .DELETE => http.delete(allocator, target, post_options),
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        error.ResponseTooLarge => return .{ .failed = .response_too_large },
        else => return .{ .failed = .{ .transport = mapTransport(err) } },
    };
    return .{ .response = response };
}

fn isSuccessObject(allocator: std.mem.Allocator, body: []const u8) std.mem.Allocator.Error!bool {
    const doc = matrix.parseJson(allocator, body) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    defer doc.deinit();
    return doc.value == .object and !hasErrcodeKey(doc.value.object);
}

fn sendJsonBody(
    method: BodyMethod,
    http: *HttpClient,
    allocator: std.mem.Allocator,
    target: []const u8,
    body_json: []const u8,
    auth: AuthContext,
    options: Options,
) Error!JsonOutcome {
    var response = switch (try exchange(method, http, allocator, target, body_json, auth, options)) {
        .failed => |reason| return .{ .failed = reason },
        .response => |response| response,
    };
    defer response.deinit(allocator);

    if (response.status != 200) return .{ .failed = try statusFailure(allocator, response) };
    if (!try isSuccessObject(allocator, response.body)) return .{ .failed = .invalid_response };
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
