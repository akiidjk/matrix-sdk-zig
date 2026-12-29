//! Sets up, recovers and uses the cross-signing identity of a bot through `matrix_crypto`, which this module does not
//! import.
const std = @import("std");
const matrix = @import("matrix");
const Encryption = @import("Encryption.zig");
const log = std.log.scoped(.matrix_bot);

/// Slices are borrowed for the duration of the call.
pub const Setup = struct {
    recovery_key: union(enum) {
        /// The account has no recovery key yet. Gets `Options.user_data` and the new key, which is a secret, just before
        /// the homeserver uses it. Save it apart from the machine of the bot, and copy it, because it is wiped
        /// afterwards. A retry can supply a different key. Keep each saved key until recovery is confirmed.
        create: *const fn (?*anyopaque, []const u8) anyerror!void,
        /// The recovery key of the account, made by an earlier call or another client.
        existing: []const u8,
    },
    /// Of the account, in case the homeserver asks for it before it accepts the identity.
    password: ?[]const u8 = null,
};

pub const Recovered = struct {
    backup: enum {
        recovered,
        /// The account has no backup, or its key is not in the secret storage.
        missing,
        /// The stored key belongs to a backup that was replaced since.
        mismatched,
    },
    /// Room keys that this device had not recovered before.
    room_keys: usize = 0,
};

pub const Error = error{
    /// Another device made the identity of the account, and this one does not hold its keys. Nothing was replaced. See
    /// `recoverIdentity`.
    IdentityExists,
    /// The account has a key backup that this device does not use. Nothing was replaced. If `setUpIdentity` ended before
    /// it saved the recovery key, or the answer to its new backup was lost, this is its own empty backup, which nobody can
    /// open. Only then delete it with `matrix_crypto.Client.deleteBackup`, which deletes the room keys in it for all devices.
    BackupExists,
    /// The account has a recovery key already. Pass it as `existing`.
    RecoveryKeyExists,
    /// The callback failed, and the log has the reason. Repeat the call.
    RecoveryKeyNotSaved,
    WrongRecoveryKey,
    /// The account has no recovery key, or a kind that the backend cannot use.
    NoRecoveryKey,
    /// The secret storage holds no identity, a damaged one, or one that was replaced since.
    IdentityNotRecovered,
    /// The identity and the backup are recovered, but the old room keys exceed 16 MiB and stay on the homeserver. The bot
    /// can run without them.
    BackupTooLarge,
    /// The homeserver wants the password of the account, or refused it, or wants something else that a bot cannot do.
    AuthenticationRequired,
    /// This device has no identity to sign with. See `setUpIdentity` and `recoverIdentity`.
    NoIdentity,
    /// The user has no identity, does not exist, or their homeserver does not answer.
    UnknownUser,
    /// The user has another master key. Nothing was signed.
    WrongMasterKey,
};

/// How often a request can fail in a row before the call gives up. Takes about two minutes.
const max_failures = 8;

/// `waitAfter` sleeps after a failure that can pass, and returns the error for any other.
pub fn Account(comptime Crypto: type, comptime waitAfter: anytype) type {
    return struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        http: *matrix.HttpClient,
        session: *const matrix.auth.Session,
        client: *Crypto.Client,
        /// Requests that failed since the last one that did not.
        failures: u8 = 0,

        const Self = @This();
        const RecoveryKey = Crypto.backup.RecoveryKey;

        /// Every step can be repeated, and none replaces anything.
        pub fn setUp(self: *Self, user_data: ?*anyopaque, setup: Setup) !void {
            // First, so that a wrong key changes nothing.
            var key = try self.openKey(setup);
            defer key.deinit(self.allocator);
            try self.uploadIdentity(setup.password);
            try self.enableBackup();
            switch (setup.recovery_key) {
                .create => |save| save(user_data, key.recovery_key) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.Canceled => return error.Canceled,
                    else => {
                        log.warn("the recovery key was not saved: {t}", .{err});
                        return error.RecoveryKeyNotSaved;
                    },
                },
                .existing => {},
            }
            while (true) {
                var outcome = self.client.setUpSecretStorage(self.io, self.allocator, self.http, self.session, &key, .{}) catch |err| return failed(err);
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    .stored => break,
                    .exists => return error.RecoveryKeyExists,
                    .failed => |failure| try self.wait(failure),
                }
            }
            self.failures = 0;
            while (true) {
                var outcome = self.client.backUpRoomKeys(self.io, self.allocator, self.http, self.session, .{}) catch |err| return failed(err);
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    .complete => return,
                    .failed => |failure| try self.wait(failure),
                }
            }
        }

        /// The key to use, after a check that it fits the account.
        fn openKey(self: *Self, setup: Setup) !RecoveryKey {
            var new: ?RecoveryKey = if (setup.recovery_key == .create) RecoveryKey.create(self.allocator) catch |err| return failed(err) else null;
            errdefer if (new) |*key| key.deinit(self.allocator);
            const text = switch (setup.recovery_key) {
                .create => new.?.recovery_key,
                .existing => |text| text,
            };
            while (true) {
                var outcome = self.client.openSecretStorage(self.io, self.allocator, self.http, self.session, text, .{}) catch |err| return failed(err);
                if (outcome == .opened and new == null) {
                    errdefer outcome.deinit(self.allocator);
                    // The backend can open storage without a key check for reading. Writing
                    // with an unchecked key could make the account's secrets unrecoverable.
                    const check = std.json.parseFromSlice(struct { iv: []const u8, mac: []const u8 }, self.allocator, outcome.opened.content_json, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.NoRecoveryKey,
                    };
                    defer check.deinit();
                    self.failures = 0;
                    return outcome.opened;
                }
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    // Without a MAC, a description accepts every key.
                    .opened => return error.RecoveryKeyExists,
                    .no_secret_storage => {
                        self.failures = 0;
                        return new orelse error.NoRecoveryKey;
                    },
                    .failed => |failure| self.wait(failure) catch |err| switch (err) {
                        error.WrongRecoveryKey, error.NoRecoveryKey => return if (new != null) error.RecoveryKeyExists else err,
                        else => return err,
                    },
                }
            }
        }

        /// Only the crypto client in memory holds the keys of a new identity until the server accepts them, so this
        /// repeats a request whose answer was lost.
        fn uploadIdentity(self: *Self, password: ?[]const u8) !void {
            // The answer borrows its session from the question.
            var asked: ?Crypto.verification.BootstrapOutcome = null;
            defer if (asked) |*outcome| outcome.deinit(self.allocator);
            var auth: ?matrix.uia.UiaAuth = null;
            while (true) {
                var outcome = self.client.bootstrapCrossSigning(self.io, self.allocator, self.http, self.session, .{ .auth = auth }) catch |err|
                    return if (err == error.InvalidState) error.IdentityExists else failed(err);
                switch (outcome) {
                    .uploaded => {
                        self.failures = 0;
                        return;
                    },
                    .uia_required => |challenge| {
                        if (asked) |*previous| previous.deinit(self.allocator);
                        asked = outcome;
                        const known = password orelse return error.AuthenticationRequired;
                        // A question in return for an answer, without an error, means that the session has expired.
                        if (auth != null) self.failures += 1;
                        if (challenge.errcode != null or self.failures == max_failures or !challenge.supportsFlow(&.{"m.login.password"})) return error.AuthenticationRequired;
                        auth = .{ .password = .{ .user = self.session.user_id, .password = known, .session = challenge.session } };
                        if (!auth.?.isValid()) return error.AuthenticationRequired;
                    },
                    .failed => |failure| {
                        defer outcome.deinit(self.allocator);
                        try self.waitForFlush(failure);
                        // The homeserver can have accepted the identity and ended the session. It takes the same keys
                        // again without a password, or asks for it in a new session.
                        auth = null;
                    },
                }
            }
        }

        fn enableBackup(self: *Self) !void {
            while (true) {
                var outcome = self.client.createBackup(self.io, self.allocator, self.http, self.session, .{}) catch |err| return failed(err);
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    .created => break,
                    .exists => |version| {
                        const status = self.client.backupStatus(self.io, self.allocator) catch |err| return failed(err);
                        defer status.deinit();
                        const ours = status.value.version orelse return error.BackupExists;
                        if (!std.mem.eql(u8, ours, version.fields().version)) return error.BackupExists;
                        break;
                    },
                    .failed => |failure| try self.wait(failure),
                }
            }
            self.failures = 0;
        }

        /// The room keys go into `history`, a store of the same account and device, see `Encryption.history`.
        pub fn recover(self: *Self, history: *Crypto.Machine, recovery_key: []const u8) !Recovered {
            const found = while (true) {
                var outcome = self.client.recover(self.io, self.allocator, self.http, self.session, recovery_key, .{}) catch |err| return failed(err);
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    .recovered => |found| break found,
                    .no_secret_storage => return error.NoRecoveryKey,
                    .failed => |failure| try self.wait(failure),
                }
            };
            self.failures = 0;
            if (found.cross_signing != .recovered) {
                log.warn("the identity was not recovered: {t}", .{found.cross_signing});
                return error.IdentityNotRecovered;
            }
            var result: Recovered = .{ .backup = switch (found.backup) {
                inline else => |state| @field(@FieldType(Recovered, "backup"), @tagName(state)),
            } };
            if (result.backup != .recovered) return result;

            var old: Crypto.Client = .init(self.allocator, history);
            defer old.deinit();
            if (!try self.openBackup(history)) {
                result.backup = .missing;
                return result;
            }
            defer history.disableBackup() catch |err| log.warn("the store of restored keys failed: {t}", .{err});
            while (true) {
                var outcome = old.restoreRoomKeys(self.io, self.allocator, self.http, self.session, .{
                    .timeout = .{ .duration = .{ .raw = .fromSeconds(5 * 60), .clock = .awake } },
                }) catch |err| return failed(err);
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    .restored => |restored| {
                        if (restored.failed != 0) log.warn("{d} room keys of the backup are damaged", .{restored.failed});
                        result.room_keys = restored.imported;
                        break;
                    },
                    .no_backup => {
                        result.backup = .missing;
                        break;
                    },
                    .failed => |failure| {
                        if (failure == .http and failure.http == .response_too_large) return error.BackupTooLarge;
                        try self.wait(failure);
                    },
                }
            }
            return result;
        }

        /// Lets `history` read the backup that this device uses. False if the account has none any more.
        fn openBackup(self: *Self, history: *Crypto.Machine) !bool {
            const key = (self.client.machine.exportSecret(self.allocator, .backup_key) catch |err| return failed(err)) orelse
                return Encryption.failed(error.InvalidState);
            defer Crypto.backup.freeSecret(self.allocator, key);
            while (true) {
                var outcome = self.client.serverBackup(self.io, self.allocator, self.http, self.session, .{}) catch |err| return failed(err);
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    .found => |found| {
                        history.enableBackup(found.version.info_json, found.version.fields().version, key) catch |err| return failed(err);
                        self.failures = 0;
                        return true;
                    },
                    .no_backup => return false,
                    .failed => |failure| try self.wait(failure),
                }
            }
        }

        pub fn verifyUser(self: *Self, user_id: []const u8, master_key: []const u8) !void {
            const status = self.client.crossSigningStatus(self.io) catch |err| return failed(err);
            if (!status.has_user_signing) return error.NoIdentity;
            try self.queryUser(user_id);
            if (try self.isVerified(user_id, master_key)) return;
            self.client.setUserTrust(self.io, user_id, .verify) catch |err| return failed(err);
            try self.sendQueued();
            // The signature counts once the server returns it.
            try self.queryUser(user_id);
            if (!try self.isVerified(user_id, master_key)) {
                log.warn("the homeserver did not keep the signature of a user", .{});
                return error.RequestFailed;
            }
        }

        fn isVerified(self: *Self, user_id: []const u8, master_key: []const u8) !bool {
            const identity = self.client.userIdentity(self.io, self.allocator, user_id) catch |err| return failed(err);
            defer identity.deinit();
            const known = identity.value orelse return error.UnknownUser;
            if (!std.mem.eql(u8, known.master_key orelse return error.UnknownUser, master_key)) return error.WrongMasterKey;
            return known.is_verified;
        }

        fn queryUser(self: *Self, user_id: []const u8) !void {
            _ = matrix.UserId.parseHistorical(user_id) catch return error.UnknownUser;
            const users = try std.json.Stringify.valueAlloc(self.allocator, &[_][]const u8{user_id}, .{});
            defer self.allocator.free(users);
            const requests = self.client.machine.queryKeys(self.allocator, users) catch |err| return failed(err);
            defer self.allocator.free(requests);
            self.client.queueRequests(self.io, requests) catch |err| return failed(err);
            try self.sendQueued();
        }

        fn sendQueued(self: *Self) !void {
            while (true) {
                var outcome = self.client.sendQueuedRequests(self.io, self.allocator, self.http, self.session, .{}) catch |err| return failed(err);
                defer outcome.deinit(self.allocator);
                switch (outcome) {
                    .flushed => break,
                    .failed => |failure| try self.waitForFlush(failure),
                }
            }
            self.failures = 0;
        }

        /// Returns if the same call can succeed now.
        fn wait(self: *Self, failure: Crypto.backup.Failure) !void {
            switch (failure) {
                .http => |reason| try self.waitForHttp(reason),
                .flush => |flush| try self.waitForFlush(flush),
                .wrong_recovery_key => return error.WrongRecoveryKey,
                .unsupported_secret_storage => return error.NoRecoveryKey,
                .invalid_secret => |secret| {
                    log.warn("a stored secret is damaged: {t}", .{secret});
                    return error.IdentityNotRecovered;
                },
                .session_mismatch => return Encryption.failed(error.SessionMismatch),
                .invalid_request => return error.RequestFailed,
            }
        }

        fn waitForFlush(self: *Self, failure: anytype) !void {
            switch (failure.reason) {
                .http => |reason| try self.waitForHttp(reason),
                .session_mismatch => return Encryption.failed(error.SessionMismatch),
                else => {
                    log.warn("a request for encryption failed: {?t}, {t}", .{ failure.kind, failure.reason });
                    return error.RequestFailed;
                },
            }
        }

        fn waitForHttp(self: *Self, failure: anytype) !void {
            self.failures += 1;
            if (self.failures == max_failures) return error.RequestFailed;
            try waitAfter(self.io, failure, self.failures - 1);
        }

        fn failed(err: anyerror) error{ OutOfMemory, Canceled, ConcurrencyUnavailable, EncryptionFailed } {
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.Canceled => error.Canceled,
                error.ConcurrencyUnavailable => error.ConcurrencyUnavailable,
                else => Encryption.failed(err),
            };
        }
    };
}
