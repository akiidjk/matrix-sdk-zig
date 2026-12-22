//! Caller-driven E2EE outbox coordinator working with `matrix.Outbox` (in-memory or persisted
//! via `matrix_sqlite.Store`) and `matrix_crypto.Client`.
//!
//! Encodes `m.room.message` (`m.text`, `m.notice`, `m.emote`) and sends exclusively through
//! `Client.sendEncryptedEvent`, never falling back to plaintext. Retries are opt-in and bounded,
//! reusing the same `transaction_id` so the homeserver deduplicates replayed PUTs.
//! No SDK threads, callbacks, or hidden queues.
const std = @import("std");
const matrix = @import("matrix");
const Client = @import("Client.zig");
const endpoints = @import("endpoints.zig");

pub const RetryOptions = struct {
    /// Applies to the entire send lifecycle; `timeout` spans every attempt and all backoff waits.
    /// `send_options.retry` governs inner GET retries (`m.room.encryption`, `joined_members`),
    /// while `policy` governs outer encrypted send retries.
    send_options: Client.SendOptions = .{},
    policy: matrix.RetryPolicy = .default,
};

/// Encodes `message.msgtype` (`m.text`, `m.notice`, `m.emote`) and `message.body` as the
/// JSON object content for an encrypted `m.room.message` event. Caller owns the returned bytes.
pub fn encodeMessageContent(allocator: std.mem.Allocator, message: matrix.send.TextMessage) std.mem.Allocator.Error![]u8 {
    const msgtype = switch (message.msgtype) {
        inline else => |kind| "m." ++ @tagName(kind),
    };
    return std.json.Stringify.valueAlloc(allocator, .{
        .msgtype = msgtype,
        .body = message.body,
    }, .{});
}

/// Classifies an `endpoints.Failure` consistently with `matrix.Outbox.classifyFailure`.
/// `.not_encrypted` and `.unsupported_encryption` are always terminal (never fall back or retry).
pub fn classifyEndpointFailure(failure: endpoints.Failure) matrix.Outbox.FailureDisposition {
    return switch (failure) {
        .invalid_request,
        .invalid_base_url,
        .insecure_base_url,
        .invalid_access_token,
        .not_encrypted,
        .unsupported_encryption,
        => .terminal,
        .transport,
        .response_too_large,
        .invalid_response,
        => .retryable,
        .http_status => |status| matrix.Outbox.classifyHttpStatus(status.status),
        .matrix_error => |err| matrix.Outbox.classifyMatrixError(err.value.status, err.value.errcode),
    };
}

/// Classifies whether a `Client.FlushFailure` is retryable in place or should stop automatic
/// retries immediately.
///
/// `.signatures_rejected` is retryable because `Client` has already acknowledged that upload
/// request, so a subsequent attempt can proceed with sending the message. Note that
/// `classifyFailure` still keeps the queued user message `.pending` on any flush failure so
/// unrelated crypto key-queue errors never permanently mark a message `.failed`.
pub fn classifyFlushFailure(failure: Client.FlushFailure) matrix.Outbox.FailureDisposition {
    return switch (failure.reason) {
        .invalid_request,
        .session_mismatch,
        .invalid_membership,
        .unsupported_request,
        => .terminal,
        .signatures_rejected => .retryable,
        .http => |http_failure| classifyEndpointFailure(http_failure),
    };
}

/// Classifies a `Client.SendFailure` into retryable (keep the outbox entry `pending` and reuse
/// `transaction_id`) or terminal (mark the entry `failed`).
///
/// Only failures that permanently reject the message or room state (`.invalid_request`,
/// `.invalid_membership`, `.not_encrypted`, `.unsupported_encryption`, permanent 4xx on the
/// message/room endpoints) are `.terminal`. Session binding mismatches (`.session_mismatch`)
/// and unrelated key-queue `.flush` failures remain `.retryable` here so they never permanently
/// fail a user's queued message, while `retryDelayMs` stops automatic retries on non-transient
/// flush/session failures so the caller can intervene.
pub fn classifyFailure(failure: Client.SendFailure) matrix.Outbox.FailureDisposition {
    return switch (failure) {
        .invalid_request,
        .invalid_membership,
        => .terminal,
        .session_mismatch,
        .flush,
        => .retryable,
        .http => |http_failure| classifyEndpointFailure(http_failure),
    };
}

/// Returns the delay in milliseconds before another attempt, or `null` to stop retrying and return
/// the failure to the caller.
///
/// Honors HTTP `Retry-After` over Matrix `retry_after_ms` on 429 `M_LIMIT_EXCEEDED`, falling back
/// to equal-jitter backoff when neither is valid. A server-supplied delay above
/// `policy.max_server_delay_ms` returns `null` rather than retrying early.
/// HTTP 401 `M_UNKNOWN_TOKEN` (including during key flush phases), `.session_mismatch`, and
/// non-transient flush failures (such as HTTP 400 on `/keys/upload` or `.unsupported_request`)
/// always return `null` immediately so the caller can intervene while keeping the entry `pending`.
/// `.flush` with `.signatures_rejected` returns a backoff delay because `Client` has already
/// acknowledged that signature upload; `sendWithRetry` discards the rejected-signatures payload
/// when it retries, so inspect single-attempt failures if you need to surface rejected signatures.
pub fn retryDelayMs(
    failure: Client.SendFailure,
    policy: matrix.RetryPolicy,
    retries_used: u8,
    now_epoch_ms: i64,
    random_u64: u64,
) ?u64 {
    if (retries_used >= policy.max_retries) return null;
    const http_failure: endpoints.Failure = switch (failure) {
        .http => |f| blk: {
            if (classifyEndpointFailure(f) != .retryable) return null;
            break :blk f;
        },
        .flush => |fl| switch (fl.reason) {
            .http => |f| blk: {
                if (classifyEndpointFailure(f) != .retryable) return null;
                break :blk f;
            },
            .signatures_rejected => return policy.backoffDelayMs(retries_used, random_u64),
            .invalid_request,
            .session_mismatch,
            .invalid_membership,
            .unsupported_request,
            => return null,
        },
        .invalid_request,
        .session_mismatch,
        .invalid_membership,
        => return null,
    };
    const matrix_error: ?matrix.errors.MatrixHttpError = switch (http_failure) {
        .matrix_error => |err| err,
        else => null,
    };
    if (matrix_error) |err| {
        if (err.value.status == 401 and std.mem.eql(u8, err.value.errcode, "M_UNKNOWN_TOKEN")) return null;
    }
    const header: ?[]const u8 = if (matrix_error) |err|
        err.retry_after
    else switch (http_failure) {
        .http_status => |status| status.retry_after,
        else => null,
    };
    const http_delay = if (header) |value| matrix.RetryPolicy.parseRetryAfterMs(value, now_epoch_ms) else null;
    const matrix_delay = if (matrix_error) |err|
        if (err.value.status == 429 and std.mem.eql(u8, err.value.errcode, "M_LIMIT_EXCEEDED")) err.value.retry_after_ms else null
    else
        null;
    if (http_delay orelse matrix_delay) |delay| {
        return if (delay <= policy.max_server_delay_ms) delay else null;
    }
    return policy.backoffDelayMs(retries_used, random_u64);
}

/// Applies a `Client.SendOutcome` to a `pending` outbox entry and returns its resulting status.
/// Retryable failures (including HTTP 401 `M_UNKNOWN_TOKEN`, `.session_mismatch`, and key-queue
/// `.flush` failures) leave the entry `pending` so the caller can intervene or replay with the
/// same `transaction_id`.
pub fn recordOutcome(
    outbox: *matrix.Outbox,
    transaction_id: []const u8,
    outcome: Client.SendOutcome,
) matrix.Outbox.TransitionError!matrix.Outbox.Status {
    switch (outcome) {
        .sent => |event_id| {
            try outbox.markSent(transaction_id, event_id);
            return .sent;
        },
        .failed => |reason| {
            const entry = outbox.get(transaction_id) orelse return error.UnknownTransactionId;
            if (entry.status != .pending) return error.InvalidTransition;
            if (classifyFailure(reason) == .terminal) {
                try outbox.markFailed(transaction_id);
                return .failed;
            }
            return .pending;
        },
    }
}

/// Single-attempt encrypted send of `message` (`m.text`, `m.notice`, or `m.emote`).
/// Validates `message` before any network or crypto I/O and never falls back to plaintext.
/// Caller owns the returned `Client.SendOutcome` and must call `deinit`.
pub fn sendMessage(
    client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    message: matrix.send.TextMessage,
    options: Client.SendOptions,
) Client.SendError!Client.SendOutcome {
    if (!matrix.send.isValid(message)) return .{ .failed = .invalid_request };
    const content_json = try encodeMessageContent(allocator, message);
    defer allocator.free(content_json);
    return client.sendEncryptedEvent(
        io,
        allocator,
        http,
        session,
        message.room_id,
        "m.room.message",
        message.transaction_id,
        content_json,
        options,
    );
}

/// Single-attempt encrypted send of a `pending` `matrix.Outbox.Entry`.
/// Refuses non-pending entries with `.invalid_request` before any network or crypto I/O.
pub fn sendEntry(
    client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    entry: matrix.Outbox.Entry,
    options: Client.SendOptions,
) Client.SendError!Client.SendOutcome {
    if (entry.status != .pending) return .{ .failed = .invalid_request };
    return sendMessage(client, io, allocator, http, session, entry.textMessage(), options);
}

/// Opt-in bounded encrypted replay of one immutable message from the calling task.
/// Each attempt re-runs `Client.sendEncryptedEvent` with the same `room_id`, content, and
/// `transaction_id` without ever falling back to plaintext.
///
/// Snapshots `room_id`, `transaction_id`, and encoded content before waiting so mutating or
/// reconciling an external `matrix.Outbox` during backoff cannot invalidate borrowed slices.
/// The caller owns the final outcome and any outbox mutations. Returns immediately on HTTP 401
/// `M_UNKNOWN_TOKEN` (including during key flush phases) and on non-transient flush/session
/// failures so the caller can intervene and replay with the same `transaction_id`. Retrying after
/// `.flush` `.signatures_rejected` discards that failure's rejected-signatures payload because
/// `Client` has already acknowledged the signature upload. If the computed backoff delay cannot
/// fit inside the remaining deadline, returns the last outcome. Cancellation interrupts backoff
/// waits and frees intermediate outcomes cleanly.
pub fn sendWithRetry(
    client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    message: matrix.send.TextMessage,
    options: RetryOptions,
) Client.SendError!Client.SendOutcome {
    if (!matrix.send.isValid(message)) return .{ .failed = .invalid_request };
    const room_id = try allocator.dupe(u8, message.room_id);
    defer allocator.free(room_id);
    const transaction_id = try allocator.dupe(u8, message.transaction_id);
    defer allocator.free(transaction_id);
    const content_json = try encodeMessageContent(allocator, message);
    defer allocator.free(content_json);

    var attempt = options.send_options;
    attempt.timeout = attempt.timeout.toDeadline(io);
    const deadline = attempt.timeout.toTimestamp(io);
    var retries_used: u8 = 0;
    while (true) : (retries_used += 1) {
        try io.checkCancel();
        var outcome = try client.sendEncryptedEvent(
            io,
            allocator,
            http,
            session,
            room_id,
            "m.room.message",
            transaction_id,
            content_json,
            attempt,
        );
        errdefer outcome.deinit(allocator);
        if (outcome == .sent) return outcome;
        var random: u64 = undefined;
        io.random(std.mem.asBytes(&random));
        const delay = retryDelayMs(
            outcome.failed,
            options.policy,
            retries_used,
            std.Io.Clock.real.now(io).toMilliseconds(),
            random,
        ) orelse return outcome;
        matrix.HttpClient.sleepBeforeRetry(io, deadline, delay, null) catch |err| switch (err) {
            error.Timeout => return outcome,
            error.Canceled => return error.Canceled,
        };
        outcome.deinit(allocator);
    }
}

/// Opt-in bounded encrypted replay of a `pending` `matrix.Outbox.Entry`.
/// Refuses non-pending entries with `.invalid_request` before any network or crypto I/O.
/// Snapshots the entry's slices before waiting, so reconciling the source `matrix.Outbox`
/// concurrently (under external synchronization) will not dangle borrowed entry fields.
pub fn sendEntryWithRetry(
    client: *Client,
    io: std.Io,
    allocator: std.mem.Allocator,
    http: *matrix.HttpClient,
    session: *const matrix.auth.Session,
    entry: matrix.Outbox.Entry,
    options: RetryOptions,
) Client.SendError!Client.SendOutcome {
    if (entry.status != .pending) return .{ .failed = .invalid_request };
    return sendWithRetry(client, io, allocator, http, session, entry.textMessage(), options);
}
