//! Saves the sync state and outbox of one device. Calls block on disk, so keep them off a UI thread.
//! Use a store from one thread at a time.
const std = @import("std");
const matrix = @import("matrix");
const Connection = @import("Connection.zig");
const SyncStore = matrix.SyncStore;
const Store = @This();

connection: Connection,

pub const Account = struct { user_id: []const u8, device_id: []const u8 };

pub const OpenError = Connection.Error || error{
    /// The file belongs to another user or device.
    WrongAccount,
    /// The file is a SQLite database of another application.
    UnknownDatabase,
    /// A newer SDK wrote the file. It was not changed.
    NewerVersion,
    Canceled,
};

pub const SaveError = Connection.Error || error{
    /// The changes do not start at the saved checkpoint. They are already saved, or another store
    /// wrote to the file. Discard the in-memory store and `load` again.
    StaleChanges,
    /// The database has no timeline positions left. It can hold about eight billion events.
    PositionOverflow,
};

const application_id = 0x4d545258; // "MTRX"
const busy_timeout_ms = 5000;

// Each event or gap from a sync takes the next multiple of this as its position, so a gap has room
// for one event less than that before the previous position.
const position_stride = 1 << 30;

/// Each entry upgrades the database by one version. Never edit a released entry.
const migrations = [_][]const u8{
    // Rows of `timeline` are in server order. A gap lies before the first event whose id is at least
    // its position, so ids must never be reused. `seen` orders events by their last arrival, which
    // differs from `id` when the server repeats an old event.
    \\CREATE TABLE account (
    \\  id INTEGER PRIMARY KEY CHECK (id = 1),
    \\  user_id BLOB NOT NULL,
    \\  device_id BLOB NOT NULL,
    \\  next_batch BLOB
    \\) STRICT;
    \\CREATE TABLE account_data (event_type BLOB PRIMARY KEY, json BLOB NOT NULL) STRICT, WITHOUT ROWID;
    \\CREATE TABLE to_device (id INTEGER PRIMARY KEY AUTOINCREMENT, json BLOB NOT NULL) STRICT;
    \\CREATE TABLE room (
    \\  id INTEGER PRIMARY KEY,
    \\  room_id BLOB NOT NULL UNIQUE,
    \\  membership INTEGER NOT NULL,
    \\  joined_member_count INTEGER NOT NULL DEFAULT 0,
    \\  invited_member_count INTEGER NOT NULL DEFAULT 0,
    \\  highlight_count INTEGER NOT NULL DEFAULT 0,
    \\  notification_count INTEGER NOT NULL DEFAULT 0
    \\) STRICT;
    \\CREATE TABLE hero (
    \\  room INTEGER NOT NULL REFERENCES room (id),
    \\  position INTEGER NOT NULL,
    \\  user_id BLOB NOT NULL,
    \\  PRIMARY KEY (room, position)
    \\) STRICT, WITHOUT ROWID;
    \\CREATE TABLE state (
    \\  room INTEGER NOT NULL REFERENCES room (id),
    \\  event_type BLOB NOT NULL,
    \\  state_key BLOB NOT NULL,
    \\  json BLOB NOT NULL,
    \\  PRIMARY KEY (room, event_type, state_key)
    \\) STRICT, WITHOUT ROWID;
    \\CREATE TABLE room_account_data (
    \\  room INTEGER NOT NULL REFERENCES room (id),
    \\  event_type BLOB NOT NULL,
    \\  json BLOB NOT NULL,
    \\  PRIMARY KEY (room, event_type)
    \\) STRICT, WITHOUT ROWID;
    \\CREATE TABLE timeline (
    \\  id INTEGER PRIMARY KEY AUTOINCREMENT,
    \\  room INTEGER NOT NULL REFERENCES room (id),
    \\  event_id BLOB NOT NULL,
    \\  json BLOB NOT NULL,
    \\  seen INTEGER NOT NULL,
    \\  UNIQUE (room, event_id)
    \\) STRICT;
    \\CREATE INDEX timeline_order ON timeline (room, id);
    \\CREATE INDEX timeline_seen ON timeline (room, seen);
    \\CREATE TABLE gap (
    \\  id INTEGER PRIMARY KEY,
    \\  room INTEGER NOT NULL REFERENCES room (id),
    \\  position INTEGER NOT NULL,
    \\  from_token BLOB NOT NULL,
    \\  to_token BLOB
    \\) STRICT;
    \\CREATE INDEX gap_order ON gap (room, position);
    ,
    // `room_id` does not reference `room`, because an entry can outlive or precede the synced room.
    \\CREATE TABLE outbox (
    \\  id INTEGER PRIMARY KEY AUTOINCREMENT,
    \\  transaction_id BLOB NOT NULL UNIQUE,
    \\  room_id BLOB NOT NULL,
    \\  msgtype INTEGER NOT NULL CHECK (msgtype IN (0, 1, 2)),
    \\  body BLOB NOT NULL,
    \\  status INTEGER NOT NULL CHECK (status IN (0, 1, 2)),
    \\  event_id BLOB,
    \\  CHECK ((status = 1 AND event_id IS NOT NULL) OR (status != 1 AND event_id IS NULL))
    \\) STRICT;
    \\CREATE INDEX outbox_room ON outbox (room_id, id);
    \\CREATE INDEX outbox_status ON outbox (status, id);
    ,
    // Spaces out `timeline.id` and `gap.position`, so `fillGap` can insert events before a gap. The
    // positions of a gap and the events recovered from it lie between two multiples of 2^30. Rows
    // with `seen` 0 come from `fillGap`. Copies the table, because a new id can equal the old id of
    // another row. The check keeps the shift within 63 bits.
    \\CREATE TABLE ranked (
    \\  slot INTEGER PRIMARY KEY CHECK (slot BETWEEN 1 AND 8589934591),
    \\  timeline INTEGER UNIQUE,
    \\  gap INTEGER UNIQUE
    \\) STRICT;
    \\INSERT INTO ranked
    \\  SELECT row_number() OVER (ORDER BY position, timeline IS NOT NULL, gap), timeline, gap FROM (
    \\    SELECT id AS timeline, NULL AS gap, id AS position FROM timeline
    \\    UNION ALL SELECT NULL, id, position FROM gap
    \\  );
    \\CREATE TABLE spaced_timeline (
    \\  id INTEGER PRIMARY KEY AUTOINCREMENT,
    \\  room INTEGER NOT NULL REFERENCES room (id),
    \\  event_id BLOB NOT NULL,
    \\  json BLOB NOT NULL,
    \\  seen INTEGER NOT NULL,
    \\  UNIQUE (room, event_id)
    \\) STRICT;
    \\INSERT INTO spaced_timeline
    \\  SELECT slot << 30, room, event_id, json, seen FROM ranked JOIN timeline ON timeline.id = ranked.timeline ORDER BY slot;
    \\UPDATE gap SET position = (SELECT slot << 30 FROM ranked WHERE ranked.gap = gap.id);
    \\DROP TABLE timeline;
    \\ALTER TABLE spaced_timeline RENAME TO timeline;
    \\CREATE INDEX timeline_order ON timeline (room, id);
    \\CREATE INDEX timeline_seen ON timeline (room, seen);
    \\DROP TABLE ranked;
    \\CREATE INDEX gap_position ON gap (position);
    ,
    // `mentions` is the JSON object of `m.mentions`.
    \\ALTER TABLE outbox ADD COLUMN formatted_body BLOB;
    \\ALTER TABLE outbox ADD COLUMN mentions BLOB;
    ,
    // Sticky events as the server sent them, so encrypted ones stay encrypted. The times are
    // milliseconds of the wall clock, so time that passes while the file is closed counts.
    \\CREATE TABLE sticky (
    \\  id INTEGER PRIMARY KEY,
    \\  room INTEGER NOT NULL REFERENCES room (id),
    \\  event_id BLOB NOT NULL,
    \\  sender BLOB NOT NULL,
    \\  json BLOB NOT NULL,
    \\  received_at INTEGER NOT NULL,
    \\  expires_at INTEGER NOT NULL,
    \\  UNIQUE (room, event_id)
    \\) STRICT;
    ,
    // For the `BotItem` functions. Every event up to `cursor`, a position of `timeline`, is finished. The
    // one at `partial` was marked by `markBotPartial`. `bot_value` holds the invites of `settleInvite`
    // and, in namespaces that start with `app:`, the values of `putBotValue`. Otherwise it and `bot_schedule`
    // are reserved for the data of bots: `bot_schedule` holds each `BotTimer` by the name of its kind, with
    // `due_at` in milliseconds of the wall clock, and `bot_value` the votes of `putBotVotes` and the messages of
    // `claimBotMessage`.
    \\CREATE TABLE bot_progress (
    \\  id INTEGER PRIMARY KEY CHECK (id = 1),
    \\  cursor INTEGER NOT NULL,
    \\  partial INTEGER
    \\) STRICT;
    \\ALTER TABLE gap ADD COLUMN bot_skipped INTEGER NOT NULL DEFAULT 0;
    \\CREATE INDEX gap_bot ON gap (position) WHERE bot_skipped = 0;
    \\ALTER TABLE room ADD COLUMN bot_invited INTEGER NOT NULL DEFAULT 0;
    \\CREATE TABLE bot_value (
    \\  namespace BLOB NOT NULL,
    \\  key BLOB NOT NULL,
    \\  json BLOB NOT NULL,
    \\  PRIMARY KEY (namespace, key)
    \\) STRICT, WITHOUT ROWID;
    \\CREATE TABLE bot_schedule (
    \\  namespace BLOB NOT NULL,
    \\  key BLOB NOT NULL,
    \\  due_at INTEGER NOT NULL,
    \\  json BLOB NOT NULL,
    \\  PRIMARY KEY (namespace, key)
    \\) STRICT, WITHOUT ROWID;
    \\CREATE INDEX bot_schedule_due ON bot_schedule (due_at);
    ,
};

/// Opens or creates the database at `path` for `account`. The content is not encrypted and never
/// includes access tokens. On POSIX only the owner can read the files, also when they existed with
/// wider permissions, and a symlink is refused. Keep them in a directory that only the owner can
/// write to, because someone else could replace them after these checks.
pub fn open(io: std.Io, allocator: std.mem.Allocator, path: []const u8, account: Account) OpenError!Store {
    // SQLite gives these names a special meaning and would silently keep nothing.
    if (path.len == 0 or std.mem.eql(u8, path, ":memory:") or std.mem.findScalar(u8, path, 0) != null) return error.CannotOpen;
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    // SQLite would create the file with the process umask. Its journals copy the mode of this file.
    if (std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = private_file })) |file| {
        file.close(io);
    } else |err| switch (err) {
        error.PathAlreadyExists => for ([_][]const u8{ "", "-wal", "-shm", "-journal" }) |suffix| {
            const name = try std.mem.concat(allocator, u8, &.{ path, suffix });
            defer allocator.free(name);
            try makePrivate(io, name);
        },
        error.Canceled => return error.Canceled,
        else => return error.CannotOpen,
    }

    var connection = try Connection.open(path_z, .{ .create = false });
    errdefer connection.close();
    connection.setBusyTimeout(busy_timeout_ms);
    const version = blk: {
        // One read transaction, so another process that creates the tables cannot change the answer halfway.
        try connection.exec("BEGIN");
        defer connection.rollback();
        break :blk try checkVersion(connection, migrations.len);
    };
    // These keep a commit across power loss. The next sync request deletes messages on the server,
    // so losing a commit would lose them. Without `fullfsync`, macOS leaves it in the cache of the drive.
    try connection.exec("PRAGMA synchronous = FULL; PRAGMA fullfsync = ON");
    try enableWal(io, connection);
    try connection.exec("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF");
    // Another connection can hold the write lock for seconds during `save`, so take it only to write.
    // Without it, nothing else here reports a file that cannot be written.
    if (connection.isReadOnly()) return error.ReadOnly;
    if (version < migrations.len) try migrate(connection, &migrations);
    try bindAccount(connection, account);
    return .{ .connection = connection };
}

pub fn close(self: *Store) void {
    self.connection.close();
    self.* = undefined;
}

// Windows files inherit the access list of their directory.
const private_file: std.Io.File.Permissions = if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;

/// Works on the path, because closing a second handle would drop the locks that SQLite holds in
/// this process.
fn makePrivate(io: std.Io, path: []const u8) OpenError!void {
    if (!@hasDecl(std.Io.File.Permissions, "toMode")) return;
    const cwd = std.Io.Dir.cwd();
    const stat = cwd.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        // Another connection can remove its journals at any time.
        error.FileNotFound => return,
        error.Canceled => return error.Canceled,
        else => return error.CannotOpen,
    };
    if (stat.kind != .file) return error.CannotOpen;
    if (stat.permissions.toMode() & 0o077 == 0) return;
    cwd.setFilePermissions(io, path, private_file, .{}) catch |err| switch (err) {
        error.FileNotFound => {},
        error.Canceled => return error.Canceled,
        else => return error.CannotOpen,
    };
}

/// SQLite can report a busy file here at once, without its own busy timeout.
fn enableWal(io: std.Io, connection: Connection) OpenError!void {
    connection.setBusyTimeout(0);
    defer connection.setBusyTimeout(busy_timeout_ms);
    const wait_ms = 10;
    for (0..busy_timeout_ms / wait_ms) |_| {
        connection.exec("PRAGMA journal_mode = WAL") catch |err| switch (err) {
            error.Busy => {
                try io.sleep(.fromMilliseconds(wait_ms), .awake);
                continue;
            },
            else => return err,
        };
        return;
    }
    return error.Busy;
}

/// Returns the version. Rejects foreign and newer files before anything is written.
fn checkVersion(connection: Connection, supported: usize) OpenError!usize {
    const id = try queryInt(connection, "PRAGMA application_id");
    const version = try queryInt(connection, "PRAGMA user_version");
    if (id != application_id) {
        const empty = id == 0 and version == 0 and try queryInt(connection, "SELECT count(*) FROM sqlite_schema") == 0;
        if (!empty) return error.UnknownDatabase;
    }
    if (version < 0 or version > supported) return error.NewerVersion;
    return @intCast(version);
}

/// Commits each migration on its own, so an interrupted upgrade continues from the last one.
fn migrate(connection: Connection, steps: []const []const u8) OpenError!void {
    while (true) {
        try connection.exec("BEGIN IMMEDIATE");
        errdefer connection.rollback();
        // Read again under the lock, because another process can be migrating.
        const version = try checkVersion(connection, steps.len);
        if (version == steps.len) return connection.exec("COMMIT");
        try connection.exec(steps[version]);
        var buf: [96]u8 = undefined;
        try connection.exec(std.fmt.bufPrint(&buf, "PRAGMA application_id = {d}; PRAGMA user_version = {d}; COMMIT", .{ application_id, version + 1 }) catch unreachable);
    }
}

fn bindAccount(connection: Connection, account: Account) OpenError!void {
    if (try isBound(connection, account)) return;
    {
        // Another process can bind the file first.
        var insert = try connection.prepare("INSERT INTO account (id, user_id, device_id) VALUES (1, ?, ?) ON CONFLICT DO NOTHING");
        defer insert.deinit();
        try insert.run(&.{ .{ .blob = account.user_id }, .{ .blob = account.device_id } });
    }
    if (!try isBound(connection, account)) return error.Corrupt;
}

/// Returns false when the file has no account yet.
fn isBound(connection: Connection, account: Account) OpenError!bool {
    var select = try connection.prepare("SELECT user_id, device_id FROM account");
    defer select.deinit();
    if (!try select.step()) return false;
    if (!std.mem.eql(u8, try select.blob(0), account.user_id) or !std.mem.eql(u8, try select.blob(1), account.device_id))
        return error.WrongAccount;
    return true;
}

fn queryInt(connection: Connection, sql: []const u8) Connection.Error!i64 {
    var statement = try connection.prepare(sql);
    defer statement.deinit();
    if (!try statement.step()) return error.Corrupt;
    return statement.int(0);
}

/// Saves one batch in one transaction. Call it after `SyncClient.next` and before the next call,
/// which makes the server delete the to-device messages of this batch. Timeline echoes also
/// remove their corresponding outbox entries in this transaction.
/// On error nothing is saved and the same changes can be saved again.
pub fn save(self: *Store, allocator: std.mem.Allocator, changes: SyncStore.Changes) SaveError!void {
    const connection = self.connection;
    try connection.exec("BEGIN IMMEDIATE");
    errdefer connection.rollback();
    try checkCheckpoint(connection, changes.since);

    try putAll(connection, "INSERT INTO account_data VALUES (?, ?) ON CONFLICT DO UPDATE SET json = excluded.json", null, changes.account_data);
    {
        var insert = try connection.prepare("INSERT INTO to_device (json) VALUES (?)");
        defer insert.deinit();
        for (changes.to_device) |event| try insert.run(&.{.{ .blob = event.bytes }});
    }
    for (changes.rooms) |change| try saveRoom(connection, allocator, change);

    var checkpoint = try connection.prepare("UPDATE account SET next_batch = ?");
    defer checkpoint.deinit();
    try checkpoint.run(&.{.{ .blob = changes.next_batch }});
    try connection.exec("COMMIT");
}

fn checkCheckpoint(connection: Connection, since: ?[]const u8) SaveError!void {
    var select = try connection.prepare("SELECT next_batch FROM account");
    defer select.deinit();
    if (!try select.step()) return error.Corrupt;
    const saved = try select.optionalBlob(0);
    const matches = if (saved) |token| since != null and std.mem.eql(u8, token, since.?) else since == null;
    if (!matches) return error.StaleChanges;
}

/// The highest position used so far, which is never negative.
fn lastPosition(connection: Connection) Connection.Error!i64 {
    return queryInt(connection,
        \\SELECT max(
        \\  coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'timeline'), 0),
        \\  coalesce((SELECT max(position) FROM gap), 0)
        \\)
    );
}

/// The first multiple of the stride after `last`.
fn nextPosition(last: i64) error{PositionOverflow}!i64 {
    return std.math.mul(i64, @divFloor(last, position_stride) + 1, position_stride) catch error.PositionOverflow;
}

fn saveRoom(connection: Connection, allocator: std.mem.Allocator, change: SyncStore.RoomChange) SaveError!void {
    const room = blk: {
        var upsert = try connection.prepare(
            \\INSERT INTO room (room_id, membership) VALUES (?, ?)
            \\ON CONFLICT DO UPDATE SET membership = excluded.membership, bot_invited = 0 RETURNING id
        );
        defer upsert.deinit();
        try upsert.bind(&.{ .{ .blob = change.room_id }, .{ .int = @backingInt(membershipCode(change.membership)) } });
        if (!try upsert.step()) return error.Unexpected;
        const id = try upsert.int(0);
        while (try upsert.step()) {}
        break :blk id;
    };
    const key: Connection.Value = .{ .int = room };

    // Whatever invites the account after this is a new invite.
    if (change.membership != .invite) try runOnce(connection, "DELETE FROM bot_value WHERE namespace = ? AND key = ?", &.{ settled_invites, .{ .blob = change.room_id } });
    if (change.resets_state) try runOnce(connection, "DELETE FROM state WHERE room = ?", &.{key});
    try putAll(connection, "INSERT INTO state VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO UPDATE SET json = excluded.json", room, change.state);
    try putAll(connection, "INSERT INTO room_account_data VALUES (?1, ?2, ?4) ON CONFLICT DO UPDATE SET json = excluded.json", room, change.account_data);

    const summary = change.summary;
    try runOnce(connection,
        \\UPDATE room SET
        \\  joined_member_count = coalesce(?2, joined_member_count),
        \\  invited_member_count = coalesce(?3, invited_member_count),
        \\  highlight_count = coalesce(?4, highlight_count),
        \\  notification_count = coalesce(?5, notification_count)
        \\WHERE id = ?1
    , &.{
        key,
        if (summary.@"m.joined_member_count") |count| unsigned(count) else .null,
        if (summary.@"m.invited_member_count") |count| unsigned(count) else .null,
        if (change.unread) |unread| unsigned(unread.highlight_count) else .null,
        if (change.unread) |unread| unsigned(unread.notification_count) else .null,
    });
    if (summary.@"m.heroes") |heroes| {
        try runOnce(connection, "DELETE FROM hero WHERE room = ?", &.{key});
        var insert = try connection.prepare("INSERT INTO hero VALUES (?, ?, ?)");
        defer insert.deinit();
        for (heroes, 0..) |hero, position| try insert.run(&.{ key, .{ .int = @intCast(position) }, .{ .blob = hero } });
    }

    var position = try lastPosition(connection);
    if (change.gap) |gap| {
        position = try nextPosition(position);
        try runOnce(
            connection,
            "INSERT INTO gap (room, position, from_token, to_token) VALUES (?, ?, ?, ?)",
            &.{ key, .{ .int = position }, .{ .blob = gap.from }, .optional(gap.to) },
        );
    }
    var insert = try connection.prepare(
        \\INSERT INTO timeline (id, room, event_id, json, seen)
        \\VALUES (?4, ?1, ?2, ?3, (SELECT coalesce(max(seen), 0) + 1 FROM timeline WHERE room = ?1))
        \\ON CONFLICT (room, event_id) DO UPDATE SET seen = excluded.seen
    );
    defer insert.deinit();
    for (change.timeline) |event| {
        position = try nextPosition(position);
        try insert.run(&.{ key, .{ .blob = event.event_id }, .{ .blob = event.event.bytes }, .{ .int = position } });
    }
    if (change.sticky_removed.len != 0) {
        var delete = try connection.prepare("DELETE FROM sticky WHERE room = ? AND event_id = ?");
        defer delete.deinit();
        for (change.sticky_removed) |event_id| try delete.run(&.{ key, .{ .blob = event_id } });
    }
    if (change.sticky.len != 0) {
        var add = try connection.prepare("INSERT INTO sticky (room, event_id, sender, json, received_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)");
        defer add.deinit();
        for (change.sticky) |event| try add.run(&.{
            key,
            .{ .blob = event.event_id },
            .{ .blob = event.sender },
            .{ .blob = event.event.bytes },
            unsigned(event.received_at_ms),
            unsigned(event.expires_at_ms),
        });
    }
    if (change.timeline.len != 0) try reconcileRoom(connection, allocator, change.room_id, change.timeline);
}

fn reconcileRoom(connection: Connection, allocator: std.mem.Allocator, room_id: []const u8, events: []const SyncStore.TimelineEvent) Connection.Error!void {
    const room: Connection.Value = .{ .blob = room_id };
    {
        var select = try connection.prepare("SELECT 1 FROM outbox WHERE room_id = ? LIMIT 1");
        defer select.deinit();
        try select.bind(&.{room});
        if (!try select.step()) return;
    }
    var delete = try connection.prepare(
        \\DELETE FROM outbox
        \\WHERE (room_id = ?1 AND event_id = ?2) OR (transaction_id = ?3 AND room_id = ?1)
    );
    defer delete.deinit();
    for (events) |event| {
        const transaction_id = try event.event.transactionIdAlloc(allocator);
        defer if (transaction_id) |id| allocator.free(id);
        try delete.run(&.{ room, .{ .blob = event.event_id }, .optional(transaction_id) });
    }
}

/// Parameters are the room, event type, state key and JSON. Without a room, only type and JSON.
fn putAll(connection: Connection, sql: []const u8, room: ?i64, writes: []const SyncStore.Write) Connection.Error!void {
    var insert = try connection.prepare(sql);
    defer insert.deinit();
    for (writes) |write| {
        const event_type: Connection.Value = .{ .blob = write.key.event_type };
        const json: Connection.Value = .{ .blob = write.event.bytes };
        if (room) |id| {
            try insert.run(&.{ .{ .int = id }, event_type, .{ .blob = write.key.state_key }, json });
        } else try insert.run(&.{ event_type, json });
    }
}

fn runOnce(connection: Connection, sql: []const u8, values: []const Connection.Value) Connection.Error!void {
    var statement = try connection.prepare(sql);
    defer statement.deinit();
    try statement.run(values);
}

/// SQLite integers are signed. The bits survive the round trip.
fn unsigned(value: u64) Connection.Value {
    return .{ .int = @bitCast(value) };
}

/// Saved in the database, so never renumber.
const MembershipCode = enum(i64) { join = 0, invite = 1, knock = 2, leave = 3 };

fn membershipCode(membership: SyncStore.Membership) MembershipCode {
    return switch (membership) {
        inline else => |tag| @field(MembershipCode, @tagName(tag)),
    };
}

/// Rebuilds the in-memory store at the last saved checkpoint. A new database gives an empty store.
/// The caller owns the result. Assign it to `SyncClient.store` before the first `next`.
pub fn load(self: *Store, allocator: std.mem.Allocator) Connection.Error!SyncStore {
    const connection = self.connection;
    // One read transaction, so every query sees the same checkpoint.
    try connection.exec("BEGIN");
    defer connection.rollback();

    var store = SyncStore.init(allocator);
    errdefer store.deinit();
    try loadRooms(connection, allocator, &store);
    try loadEvents(connection, &store, "SELECT room_id, event_type, state_key, json FROM state JOIN room ON room.id = state.room", .state);
    try loadEvents(connection, &store, "SELECT room_id, event_type, x'', json FROM room_account_data JOIN room ON room.id = room_account_data.room", .account_data);
    try loadEvents(connection, &store, "SELECT NULL, event_type, x'', json FROM account_data", .account_data);
    try loadSticky(connection, &store);

    var account = try connection.prepare("SELECT next_batch FROM account");
    defer account.deinit();
    if (!try account.step()) return error.Corrupt;
    if (try account.optionalBlob(0)) |token| try store.restoreCheckpoint(token);
    return store;
}

fn loadRooms(connection: Connection, allocator: std.mem.Allocator, store: *SyncStore) Connection.Error!void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var rooms = try connection.prepare(
        \\SELECT id, room_id, membership, joined_member_count, invited_member_count, highlight_count, notification_count
        \\FROM room ORDER BY id
    );
    defer rooms.deinit();
    var heroes = try connection.prepare("SELECT user_id FROM hero WHERE room = ? ORDER BY position");
    defer heroes.deinit();
    var events = try connection.prepare(std.fmt.comptimePrint(
        "SELECT event_id FROM (SELECT seen, event_id FROM timeline WHERE room = ? AND seen > 0 ORDER BY seen DESC LIMIT {d}) ORDER BY seen",
        .{SyncStore.recent_event_count},
    ));
    defer events.deinit();
    while (try rooms.step()) {
        _ = arena.reset(.retain_capacity);
        const key: Connection.Value = .{ .int = try rooms.int(0) };
        const room_id = try rooms.blob(1);
        const code = std.enums.fromInt(MembershipCode, try rooms.int(2)) orelse return error.Corrupt;

        var names: std.ArrayList([]const u8) = .empty;
        try heroes.bind(&.{key});
        while (try heroes.step()) try names.append(arena.allocator(), try arena.allocator().dupe(u8, try heroes.blob(0)));

        try store.restoreRoom(room_id, .{
            .membership = switch (code) {
                inline else => |tag| @field(SyncStore.Membership, @tagName(tag)),
            },
            .heroes = names.items,
            .joined_member_count = @bitCast(try rooms.int(3)),
            .invited_member_count = @bitCast(try rooms.int(4)),
            .highlight_count = @bitCast(try rooms.int(5)),
            .notification_count = @bitCast(try rooms.int(6)),
        });

        try events.bind(&.{key});
        while (try events.step()) store.restoreEventId(room_id, try events.blob(0)) catch |err| return restoreFailure(err);
    }
}

fn loadEvents(connection: Connection, store: *SyncStore, sql: []const u8, kind: enum { state, account_data }) Connection.Error!void {
    var select = try connection.prepare(sql);
    defer select.deinit();
    while (try select.step()) {
        const write: SyncStore.Write = .{
            .key = .{ .event_type = try select.blob(1), .state_key = try select.blob(2) },
            .event = .{ .bytes = try select.blob(3) },
        };
        (switch (kind) {
            .state => store.restoreState(try select.blob(0), write),
            .account_data => store.restoreAccountData(try select.optionalBlob(0), write),
        }) catch |err| return restoreFailure(err);
    }
}

fn loadSticky(connection: Connection, store: *SyncStore) Connection.Error!void {
    var select = try connection.prepare(
        \\SELECT room_id, event_id, sender, json, received_at, expires_at
        \\FROM sticky JOIN room ON room.id = sticky.room ORDER BY sticky.id
    );
    defer select.deinit();
    while (try select.step()) store.restoreSticky(try select.blob(0), .{
        .event_id = try select.blob(1),
        .sender = try select.blob(2),
        .event = .{ .bytes = try select.blob(3) },
        .received_at_ms = @bitCast(try select.int(4)),
        .expires_at_ms = @bitCast(try select.int(5)),
    }) catch |err| return restoreFailure(err);
}

fn restoreFailure(err: SyncStore.RestoreError) Connection.Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.UnknownRoom => error.Corrupt,
    };
}

/// Owns its items.
pub fn List(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        items: []const T,

        pub fn deinit(self: *@This()) void {
            self.arena.deinit();
            self.* = undefined;
        }
    };
}

pub const ToDevice = struct { id: i64, event: matrix.sync.RawEvent };

/// Saved to-device messages in arrival order. They stay until `deleteToDevice`.
pub fn toDevice(self: *Store, allocator: std.mem.Allocator) Connection.Error!List(ToDevice) {
    var select = try self.connection.prepare("SELECT id, json FROM to_device ORDER BY id");
    defer select.deinit();
    return collect(ToDevice, allocator, select, struct {
        fn read(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!ToDevice {
            return .{ .id = try row.int(0), .event = .{ .bytes = try arena.dupe(u8, try row.blob(1)) } };
        }
    }.read);
}

/// Deletes the processed message `id` and every older one.
pub fn deleteToDevice(self: *Store, id: i64) Connection.Error!void {
    try runOnce(self.connection, "DELETE FROM to_device WHERE id <= ?", &.{.{ .int = id }});
}

pub const TimelineEvent = struct { position: i64, event_id: []const u8, event: matrix.sync.RawEvent };

/// Up to `limit` saved events of a room, newest first, older than the position `before` when set.
pub fn timeline(self: *Store, allocator: std.mem.Allocator, room_id: []const u8, before: ?i64, limit: u32) Connection.Error!List(TimelineEvent) {
    var select = try self.connection.prepare(
        \\SELECT id, event_id, json FROM timeline
        \\WHERE room = (SELECT id FROM room WHERE room_id = ?) AND id < ? ORDER BY id DESC LIMIT ?
    );
    defer select.deinit();
    try select.bind(&.{ .{ .blob = room_id }, .{ .int = before orelse std.math.maxInt(i64) }, .{ .int = limit } });
    return collect(TimelineEvent, allocator, select, struct {
        fn read(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!TimelineEvent {
            return .{
                .position = try row.int(0),
                .event_id = try arena.dupe(u8, try row.blob(1)),
                .event = .{ .bytes = try arena.dupe(u8, try row.blob(2)) },
            };
        }
    }.read);
}

/// Missing events before the first timeline event whose position is at least `position`.
/// Fetch them with `matrix.messages.get`, backward from `to` to `from`, and save them with `fillGap`.
/// Without `to`, the server did not say where the gap ends, so it cannot be fetched.
/// `from` is empty when the history goes back to the start of the room.
pub const Gap = struct { position: i64, from: []const u8, to: ?[]const u8 };

/// Gaps of a room, oldest first.
pub fn gaps(self: *Store, allocator: std.mem.Allocator, room_id: []const u8) Connection.Error!List(Gap) {
    var select = try self.connection.prepare(
        \\SELECT position, from_token, to_token FROM gap
        \\WHERE room = (SELECT id FROM room WHERE room_id = ?) ORDER BY position, id
    );
    defer select.deinit();
    try select.bind(&.{.{ .blob = room_id }});
    return collect(Gap, allocator, select, struct {
        fn read(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!Gap {
            return .{
                .position = try row.int(0),
                .from = try arena.dupe(u8, try row.blob(1)),
                .to = if (try row.optionalBlob(2)) |token| try arena.dupe(u8, token) else null,
            };
        }
    }.read);
}

pub const FillError = Connection.Error || error{
    /// The room has no such gap, or a page was saved since `gaps` returned it. Call `gaps` again.
    StaleGap,
    /// The page ends where it started, so the next request would repeat it. The gap is unchanged.
    NoProgress,
    /// The gap has no positions left for the new events of this page. A gap can hold about one billion.
    GapExhausted,
};

pub const Filled = struct {
    /// New events. The others were already saved.
    saved: usize = 0,
    /// Events skipped because they lack a readable type or event ID.
    malformed_events: usize = 0,
    /// The gap has no more events and was deleted. Otherwise it now ends at the oldest saved event.
    closed: bool = false,
};

/// Saves one page of a gap in one transaction, as older than everything after the gap.
/// `page` is the response to a backward request from `gap.to`, stopping at `gap.from`. The caller
/// must ensure this: a page of another range would be saved in the wrong place.
/// Repeat with a new `gaps` call until `closed`. Events already saved keep their place and content.
/// Ignores `page.state`, because it is not the current state.
/// Removes the outbox entries of newly saved events, like `save`. Afterwards discard an in-memory
/// `Outbox` and `loadOutbox` again.
/// On error nothing is saved and the same page can be saved again.
pub fn fillGap(self: *Store, allocator: std.mem.Allocator, room_id: []const u8, gap: Gap, page: matrix.messages.Page) FillError!Filled {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var filled: Filled = .{};
    var events: std.ArrayList(SyncStore.TimelineEvent) = .empty;
    for (page.chunk) |event| {
        const event_id = try event.eventIdAlloc(arena) orelse {
            filled.malformed_events += 1;
            continue;
        };
        try events.append(arena, .{ .event_id = event_id, .event = event });
    }

    const connection = self.connection;
    try connection.exec("BEGIN IMMEDIATE");
    errdefer connection.rollback();
    const id: Connection.Value, const room: Connection.Value = blk: {
        var select = try connection.prepare(
            \\SELECT gap.id, room.id FROM gap JOIN room ON room.id = gap.room
            \\WHERE room.room_id = ? AND position = ? AND from_token = ? AND to_token IS ?
        );
        defer select.deinit();
        try select.bind(&.{ .{ .blob = room_id }, .{ .int = gap.position }, .{ .blob = gap.from }, .optional(gap.to) });
        if (!try select.step()) return error.StaleGap;
        break :blk .{ .{ .int = try select.int(0) }, .{ .int = try select.int(1) } };
    };

    const end = page.end;
    filled.closed = end == null or std.mem.eql(u8, end.?, gap.from);
    if (!filled.closed and gap.to != null and std.mem.eql(u8, end.?, gap.to.?)) return error.NoProgress;

    const floor = try positionBefore(connection, gap.position);
    const room_floor = try roomPositionBefore(connection, room, gap.position);
    var position = gap.position;
    // Only these count for the outbox. A discarded duplicate could claim an unrelated entry.
    var saved: std.ArrayList(SyncStore.TimelineEvent) = .empty;
    {
        var known = try connection.prepare("SELECT id FROM timeline WHERE room = ? AND event_id = ?");
        defer known.deinit();
        var insert = try connection.prepare("INSERT INTO timeline (id, room, event_id, json, seen) VALUES (?, ?, ?, ?, 0)");
        defer insert.deinit();
        for (events.items) |event| {
            const event_id: Connection.Value = .{ .blob = event.event_id };
            try known.bind(&.{ room, event_id });
            if (try known.step()) {
                // An incremental gap without a `from` token (e.g. Sliding Sync) closes once backward
                // pagination reaches an event already stored before the gap in this room.
                if (gap.from.len == 0 and room_floor > 0 and try known.int(0) <= room_floor) {
                    filled.closed = true;
                    break;
                }
                continue;
            }
            if (position - 1 <= floor) return error.GapExhausted;
            position -= 1;
            try insert.run(&.{ .{ .int = position }, room, event_id, .{ .blob = event.event.bytes } });
            try saved.append(arena, event);
        }
    }
    filled.saved = saved.items.len;
    if (saved.items.len != 0) try reconcileRoom(connection, allocator, room_id, saved.items);

    if (filled.closed) {
        try runOnce(connection, "DELETE FROM gap WHERE id = ?", &.{id});
    } else {
        try runOnce(connection, "UPDATE gap SET position = ?, to_token = ? WHERE id = ?", &.{ .{ .int = position }, .optional(end), id });
    }
    try connection.exec("COMMIT");
    return filled;
}

/// The highest timeline position below `position` in one room, or 0 when the gap is at the start of the room.
fn roomPositionBefore(connection: Connection, room: Connection.Value, position: i64) Connection.Error!i64 {
    var select = try connection.prepare("SELECT coalesce(max(id), 0) FROM timeline WHERE room = ?1 AND id < ?2");
    defer select.deinit();
    try select.bind(&.{ room, .{ .int = position } });
    if (!try select.step()) return error.Corrupt;
    return select.int(0);
}

/// The highest position below `position` in any room, because rooms share one sequence. 0 if there is none.
fn positionBefore(connection: Connection, position: i64) Connection.Error!i64 {
    var select = try connection.prepare(
        \\SELECT max(
        \\  coalesce((SELECT max(id) FROM timeline WHERE id < ?1), 0),
        \\  coalesce((SELECT max(position) FROM gap WHERE position < ?1), 0)
        \\)
    );
    defer select.deinit();
    try select.bind(&.{.{ .int = position }});
    if (!try select.step()) return error.Corrupt;
    return select.int(0);
}

/// Work for an application that must handle each saved event once, across restarts. A store has one such
/// application. Call `startBot` once the first batch is saved. Then, after each `save` and after `load`:
/// take `nextBotItem`, handle it, and pass it to `finishBotItem`, until there is none. A crash before
/// `finishBotItem` returns the same item again.
pub const BotItem = union(enum) {
    /// Comes before the events after it. `fillGap` replaces it with the new events and the rest of the gap.
    gap: struct { room: Room, gap: Gap },
    event: struct {
        room: Room,
        /// See `TimelineEvent.position`.
        position: i64,
        event: matrix.sync.RawEvent,
        /// `markBotPartial` was called for it.
        partial: bool,
    },
    /// The stripped member event that invites the account. The room has no other events yet.
    invite: struct { room: Room, event: matrix.sync.RawEvent },

    /// `key` stands for the room in this file only.
    pub const Room = struct { key: i64, id: []const u8 };
};

pub const BotItemError = Connection.Error || error{
    /// `nextBotItem` does not return this item now, so nothing changed. Call it again.
    StaleItem,
};

/// The first call makes everything saved so far history, which `nextBotItem` skips, except for pending
/// invites. Later calls do nothing. On error nothing changes.
pub fn startBot(self: *Store) Connection.Error!void {
    const connection = self.connection;
    try connection.exec("BEGIN IMMEDIATE");
    errdefer connection.rollback();
    // Only positions of events, because the one of a deleted gap can be used again.
    try connection.exec(
        \\UPDATE gap SET bot_skipped = 1 WHERE NOT EXISTS (SELECT 1 FROM bot_progress);
        \\INSERT INTO bot_progress (id, cursor)
        \\VALUES (1, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'timeline'), 0)) ON CONFLICT DO NOTHING;
        \\COMMIT;
    );
}

/// The first unfinished item, or null. Gaps and events come in the order of the server, then invites.
/// Returns nothing before `startBot`. The result is copied into `arena`, which must free all of it at once.
pub fn nextBotItem(self: *Store, arena: std.mem.Allocator) Connection.Error!?BotItem {
    const connection = self.connection;
    var progress = try connection.prepare("SELECT cursor, coalesce(partial, 0) FROM bot_progress");
    defer progress.deinit();
    if (!try progress.step()) return null;
    const cursor = try progress.int(0);
    const partial = try progress.int(1);

    var gap = try connection.prepare(
        \\SELECT room, (SELECT room_id FROM room WHERE id = gap.room), position, from_token, to_token
        \\FROM gap WHERE bot_skipped = 0 ORDER BY position, id LIMIT 1
    );
    defer gap.deinit();
    var event = try connection.prepare(
        \\SELECT room, (SELECT room_id FROM room WHERE id = timeline.room), id, json
        \\FROM timeline WHERE id > ? ORDER BY id LIMIT 1
    );
    defer event.deinit();
    try event.bind(&.{.{ .int = cursor }});
    const has_event = try event.step();
    if (try gap.step()) {
        const position = try gap.int(2);
        if (!has_event or position <= try event.int(2)) return .{ .gap = .{
            .room = try readBotRoom(arena, gap),
            .gap = .{
                .position = position,
                .from = try arena.dupe(u8, try gap.blob(3)),
                .to = if (try gap.optionalBlob(4)) |token| try arena.dupe(u8, token) else null,
            },
        } };
    }
    if (has_event) {
        const position = try event.int(2);
        return .{ .event = .{
            .room = try readBotRoom(arena, event),
            .position = position,
            .event = .{ .bytes = try arena.dupe(u8, try event.blob(3)) },
            .partial = position == partial,
        } };
    }

    var invite = try connection.prepare(
        \\SELECT room.id, room_id, json FROM room JOIN state ON state.room = room.id
        \\WHERE membership = ? AND bot_invited = 0 AND event_type = ? AND state_key = (SELECT user_id FROM account)
        \\ORDER BY room.id LIMIT 1
    );
    defer invite.deinit();
    try invite.bind(&.{ .{ .int = @backingInt(MembershipCode.invite) }, .{ .blob = "m.room.member" } });
    if (!try invite.step()) return null;
    return .{ .invite = .{ .room = try readBotRoom(arena, invite), .event = .{ .bytes = try arena.dupe(u8, try invite.blob(2)) } } };
}

fn readBotRoom(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!BotItem.Room {
    return .{ .key = try row.int(0), .id = try arena.dupe(u8, try row.blob(1)) };
}

/// Finishes the item that `nextBotItem` returned last. It never returns, but another invite to the same
/// room does. A finished gap stays in `gaps`. On error nothing changes.
pub fn finishBotItem(self: *Store, item: BotItem) BotItemError!void {
    const connection = self.connection;
    try connection.exec("BEGIN IMMEDIATE");
    errdefer connection.rollback();
    try self.checkBotItem(item);
    switch (item) {
        .gap => |it| try runOnce(connection, "UPDATE gap SET bot_skipped = 1 WHERE room = ? AND position = ?", &.{ .{ .int = it.room.key }, .{ .int = it.gap.position } }),
        .event => |it| try runOnce(connection, "UPDATE bot_progress SET cursor = ?, partial = NULL", &.{.{ .int = it.position }}),
        .invite => |it| try runOnce(connection, "UPDATE room SET bot_invited = 1 WHERE id = ?", &.{.{ .int = it.room.key }}),
    }
    try connection.exec("COMMIT");
}

/// The namespace in `bot_value` of `settleInvite`. The key is the room ID and the value the sender. No
/// namespace of the SDK may start with `application_prefix`.
const settled_invites: Connection.Value = .{ .blob = "invite" };

/// Records that the application has decided about the invite of `sender` to the room, apart from
/// `finishBotItem`, because `nextBotItem` returns an invite that the server repeats once more. It lasts
/// until `save` gets another membership of the room or this is called for another sender.
pub fn settleInvite(self: *Store, room_id: []const u8, sender: matrix.UserId) Connection.Error!void {
    var buf: [invite_sender_len]u8 = undefined;
    try runOnce(
        self.connection,
        "INSERT INTO bot_value (namespace, key, json) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET json = excluded.json",
        &.{ settled_invites, .{ .blob = room_id }, .{ .blob = inviteSender(&buf, sender) } },
    );
}

/// Whether `settleInvite` still holds for this room and sender.
pub fn isInviteSettled(self: *Store, room_id: []const u8, sender: matrix.UserId) Connection.Error!bool {
    var buf: [invite_sender_len]u8 = undefined;
    var select = try self.connection.prepare("SELECT 1 FROM bot_value WHERE namespace = ? AND key = ? AND json = ?");
    defer select.deinit();
    try select.bind(&.{ settled_invites, .{ .blob = room_id }, .{ .blob = inviteSender(&buf, sender) } });
    return select.step();
}

/// JSON escapes a byte with at most 6, and a user ID has at most 255.
const invite_sender_len = 255 * 6 + 2;

fn inviteSender(buf: *[invite_sender_len]u8, sender: matrix.UserId) []const u8 {
    return std.fmt.bufPrint(buf, "{f}", .{std.json.fmt(sender.bytes, .{})}) catch unreachable;
}

/// Keeps the values of applications apart from those of the SDK, whatever namespace an application passes.
const application_prefix = "app:";

fn applicationNamespaceAlloc(allocator: std.mem.Allocator, namespace: []const u8) error{OutOfMemory}![]const u8 {
    return std.mem.concat(allocator, u8, &.{ application_prefix, namespace });
}

/// The value of `putBotValue`, or null. The caller owns it.
pub fn getBotValue(self: *Store, allocator: std.mem.Allocator, namespace: []const u8, key: []const u8) Connection.Error!?[]const u8 {
    const full = try applicationNamespaceAlloc(allocator, namespace);
    defer allocator.free(full);
    var select = try self.connection.prepare("SELECT json FROM bot_value WHERE namespace = ? AND key = ?");
    defer select.deinit();
    try select.bind(&.{ .{ .blob = full }, .{ .blob = key } });
    if (!try select.step()) return null;
    return try allocator.dupe(u8, try select.blob(0));
}

/// Adds or replaces a value of the application, for example of a bot. Saved when it returns. `json` is not
/// checked, and like everything in the database it is not encrypted. No namespace or key can reach what the
/// other functions of `Store` keep. On error nothing changes.
pub fn putBotValue(self: *Store, allocator: std.mem.Allocator, namespace: []const u8, key: []const u8, json: []const u8) Connection.Error!void {
    const full = try applicationNamespaceAlloc(allocator, namespace);
    defer allocator.free(full);
    try runOnce(
        self.connection,
        "INSERT INTO bot_value (namespace, key, json) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET json = excluded.json",
        &.{ .{ .blob = full }, .{ .blob = key }, .{ .blob = json } },
    );
}

/// Does nothing if there is no such value. On error nothing changes.
pub fn deleteBotValue(self: *Store, allocator: std.mem.Allocator, namespace: []const u8, key: []const u8) Connection.Error!void {
    const full = try applicationNamespaceAlloc(allocator, namespace);
    defer allocator.free(full);
    try runOnce(self.connection, "DELETE FROM bot_value WHERE namespace = ? AND key = ?", &.{ .{ .blob = full }, .{ .blob = key } });
}

/// Something that `matrix_bot.runWithStore` does later. No value of `putBotValue` can reach it.
pub const BotTimer = struct {
    /// Unique among those of the same kind.
    key: []const u8,
    /// In milliseconds of the wall clock.
    due_ms: i64,
    /// Not encrypted, like everything in the database.
    json: []const u8,

    /// `encrypted` is an event that waits for its key since `due_ms`.
    pub const Kind = enum { schedule, poll, encrypted };
};

/// The saved timers of one kind, by time.
pub fn botTimers(self: *Store, allocator: std.mem.Allocator, kind: BotTimer.Kind) Connection.Error!List(BotTimer) {
    var select = try self.connection.prepare("SELECT key, due_at, json FROM bot_schedule WHERE namespace = ? ORDER BY due_at, key");
    defer select.deinit();
    try select.bind(&.{.{ .blob = @tagName(kind) }});
    return collect(BotTimer, allocator, select, struct {
        fn read(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!BotTimer {
            return .{ .key = try arena.dupe(u8, try row.blob(0)), .due_ms = try row.int(1), .json = try arena.dupe(u8, try row.blob(2)) };
        }
    }.read);
}

/// Adds a timer or replaces the one with its key. Saved when it returns. On error nothing changes.
pub fn putBotTimer(self: *Store, kind: BotTimer.Kind, timer: BotTimer) Connection.Error!void {
    try runOnce(
        self.connection,
        "INSERT INTO bot_schedule (namespace, key, due_at, json) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET due_at = excluded.due_at, json = excluded.json",
        &.{ .{ .blob = @tagName(kind) }, .{ .blob = timer.key }, .{ .int = timer.due_ms }, .{ .blob = timer.json } },
    );
}

/// Also deletes the votes of a poll. Does nothing if there is no such timer. On error nothing changes.
pub fn deleteBotTimer(self: *Store, allocator: std.mem.Allocator, kind: BotTimer.Kind, key: []const u8) Connection.Error!void {
    const votes = try votesNamespaceAlloc(allocator, key);
    defer allocator.free(votes);
    const connection = self.connection;
    try connection.exec("BEGIN IMMEDIATE");
    errdefer connection.rollback();
    try runOnce(connection, "DELETE FROM bot_schedule WHERE namespace = ? AND key = ?", &.{ .{ .blob = @tagName(kind) }, .{ .blob = key } });
    if (kind == .poll) try runOnce(connection, "DELETE FROM bot_value WHERE namespace = ?", &.{.{ .blob = votes }});
    try connection.exec("COMMIT");
}

/// The votes of one user in a poll of `matrix_bot.runWithStore`.
pub const BotVotes = struct { user_id: []const u8, json: []const u8 };

/// `poll` is the key of its `BotTimer`.
pub fn botVotes(self: *Store, allocator: std.mem.Allocator, poll: []const u8) Connection.Error!List(BotVotes) {
    const namespace = try votesNamespaceAlloc(allocator, poll);
    defer allocator.free(namespace);
    var select = try self.connection.prepare("SELECT key, json FROM bot_value WHERE namespace = ? ORDER BY key");
    defer select.deinit();
    try select.bind(&.{.{ .blob = namespace }});
    return collect(BotVotes, allocator, select, struct {
        fn read(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!BotVotes {
            return .{ .user_id = try arena.dupe(u8, try row.blob(0)), .json = try arena.dupe(u8, try row.blob(1)) };
        }
    }.read);
}

/// Replaces the votes of the user. They last until `deleteBotTimer` deletes the poll. On error nothing changes.
pub fn putBotVotes(self: *Store, allocator: std.mem.Allocator, poll: []const u8, votes: BotVotes) Connection.Error!void {
    const namespace = try votesNamespaceAlloc(allocator, poll);
    defer allocator.free(namespace);
    try runOnce(
        self.connection,
        "INSERT INTO bot_value (namespace, key, json) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET json = excluded.json",
        &.{ .{ .blob = namespace }, .{ .blob = votes.user_id }, .{ .blob = votes.json } },
    );
}

fn votesNamespaceAlloc(allocator: std.mem.Allocator, poll: []const u8) error{OutOfMemory}![]const u8 {
    return std.mem.concat(allocator, u8, &.{ "vote:", poll });
}

/// Records under which event ID an encrypted message arrived first. False if that was another one, so that the server
/// replays the message. `message_key` names the message in its session. Kept forever. On error nothing changes.
pub fn claimBotMessage(self: *Store, message_key: []const u8, event_id: []const u8) Connection.Error!bool {
    // Not valid JSON on its own, but no other function reads it.
    var insert = try self.connection.prepare(
        \\INSERT INTO bot_value (namespace, key, json) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET json = json RETURNING json
    );
    defer insert.deinit();
    try insert.bind(&.{ .{ .blob = "message" }, .{ .blob = message_key }, .{ .blob = event_id } });
    if (!try insert.step()) return error.Unexpected;
    const is_first = std.mem.eql(u8, try insert.blob(0), event_id);
    while (try insert.step()) {} // Commits.
    return is_first;
}

/// Sets `partial` of an event that `nextBotItem` returned last, for an application that stops halfway
/// through it. It stays unfinished. Does nothing to a gap or invite. On error nothing changes.
pub fn markBotPartial(self: *Store, item: BotItem) BotItemError!void {
    const connection = self.connection;
    try connection.exec("BEGIN IMMEDIATE");
    errdefer connection.rollback();
    try self.checkBotItem(item);
    if (item == .event) try runOnce(connection, "UPDATE bot_progress SET partial = ?", &.{.{ .int = item.event.position }});
    try connection.exec("COMMIT");
}

/// Compared inside the transaction, so a late call can neither skip work nor bring back finished work.
fn checkBotItem(self: *Store, item: BotItem) BotItemError!void {
    // The C allocator, which SQLite uses too, because the callers take none.
    var arena: std.heap.ArenaAllocator = .init(std.heap.c_allocator);
    defer arena.deinit();
    const current = try self.nextBotItem(arena.allocator()) orelse return error.StaleItem;
    if (std.meta.activeTag(current) != item) return error.StaleItem;
    const same = switch (item) {
        .gap => |it| it.room.key == current.gap.room.key and it.gap.position == current.gap.gap.position and
            std.mem.eql(u8, it.gap.from, current.gap.gap.from) and
            (if (it.gap.to) |to| current.gap.gap.to != null and std.mem.eql(u8, to, current.gap.gap.to.?) else current.gap.gap.to == null),
        .event => |it| it.position == current.event.position,
        .invite => |it| it.room.key == current.invite.room.key and std.mem.eql(u8, it.event.bytes, current.invite.event.bytes),
    };
    if (!same) return error.StaleItem;
}

pub const OutboxEnqueueError = Connection.Error || error{ InvalidMessage, DuplicateTransactionId };

pub const OutboxTransitionError = Connection.Error || error{
    UnknownTransactionId,
    /// The entry is already sent or failed.
    InvalidTransition,
    InvalidEventId,
};

/// Saved in the database, so never renumber.
const MessageTypeCode = enum(i64) { text = 0, notice = 1, emote = 2 };

/// Saved in the database, so never renumber.
const OutboxStatusCode = enum(i64) { pending = 0, sent = 1, failed = 2 };

/// Saves a pending message and returns its position, which is never reused, even after `deleteOutbox`.
/// Call it before sending, so a restart repeats the message with the same transaction ID.
/// On error nothing is saved.
pub fn enqueueOutbox(self: *Store, message: matrix.send.TextMessage) OutboxEnqueueError!i64 {
    if (!matrix.send.isValid(message)) return error.InvalidMessage;
    const msgtype: MessageTypeCode = switch (message.msgtype) {
        inline else => |tag| @field(MessageTypeCode, @tagName(tag)),
    };
    // The C allocator, which SQLite uses too, because this function takes none.
    const allocator = std.heap.c_allocator;
    const mentions: ?[]u8 = if (message.mentions) |value| try std.json.Stringify.valueAlloc(allocator, value, .{}) else null;
    defer if (mentions) |json| allocator.free(json);
    const connection = self.connection;
    try connection.exec("BEGIN IMMEDIATE");
    // Also after a duplicate, which would otherwise use up a position.
    errdefer connection.rollback();
    const position = blk: {
        var insert = try connection.prepare(
            \\INSERT INTO outbox (transaction_id, room_id, msgtype, body, status, formatted_body, mentions)
            \\VALUES (?, ?, ?, ?, ?, ?, ?)
            \\ON CONFLICT (transaction_id) DO NOTHING RETURNING id
        );
        defer insert.deinit();
        try insert.bind(&.{
            .{ .blob = message.transaction_id },
            .{ .blob = message.room_id },
            .{ .int = @backingInt(msgtype) },
            .{ .blob = message.body },
            .{ .int = @backingInt(OutboxStatusCode.pending) },
            .optional(message.formatted_body),
            .optional(mentions),
        });
        if (!try insert.step()) return error.DuplicateTransactionId;
        const id = try insert.int(0);
        while (try insert.step()) {}
        break :blk id;
    };
    try connection.exec("COMMIT");
    return position;
}

/// Records that the server accepted a pending message. On error nothing changes.
pub fn markOutboxSent(self: *Store, transaction_id: []const u8, event_id: []const u8) OutboxTransitionError!void {
    _ = matrix.EventId.parse(event_id) catch return error.InvalidEventId;
    return settleOutbox(self.connection, transaction_id, .sent, event_id);
}

/// Records that a pending message must not be sent again. On error nothing changes.
pub fn markOutboxFailed(self: *Store, transaction_id: []const u8) OutboxTransitionError!void {
    return settleOutbox(self.connection, transaction_id, .failed, null);
}

fn settleOutbox(connection: Connection, transaction_id: []const u8, status: OutboxStatusCode, event_id: ?[]const u8) OutboxTransitionError!void {
    const key: Connection.Value = .{ .blob = transaction_id };
    try connection.exec("BEGIN IMMEDIATE");
    errdefer connection.rollback();
    {
        var select = try connection.prepare("SELECT status FROM outbox WHERE transaction_id = ?");
        defer select.deinit();
        try select.bind(&.{key});
        if (!try select.step()) return error.UnknownTransactionId;
        const current = std.enums.fromInt(OutboxStatusCode, try select.int(0)) orelse return error.Corrupt;
        if (current != .pending) return error.InvalidTransition;
    }
    try runOnce(connection, "UPDATE outbox SET status = ?2, event_id = ?3 WHERE transaction_id = ?1", &.{ key, .{ .int = @backingInt(status) }, .optional(event_id) });
    try connection.exec("COMMIT");
}

/// Deletes an entry in any status. Returns whether it existed.
pub fn deleteOutbox(self: *Store, transaction_id: []const u8) Connection.Error!bool {
    var delete = try self.connection.prepare("DELETE FROM outbox WHERE transaction_id = ? RETURNING id");
    defer delete.deinit();
    try delete.bind(&.{.{ .blob = transaction_id }});
    const deleted = try delete.step();
    if (deleted) {
        // The deletion commits when the statement completes.
        while (try delete.step()) {}
    }
    return deleted;
}

const select_outbox = "SELECT id, room_id, transaction_id, msgtype, body, status, event_id, formatted_body, mentions FROM outbox ";

/// All saved entries, oldest first.
pub fn outbox(self: *Store, allocator: std.mem.Allocator) Connection.Error!List(matrix.Outbox.Entry) {
    return listOutbox(self.connection, allocator, select_outbox ++ "ORDER BY id", &.{});
}

/// Entries that still have to be sent, oldest first.
pub fn pendingOutbox(self: *Store, allocator: std.mem.Allocator) Connection.Error!List(matrix.Outbox.Entry) {
    return listOutbox(self.connection, allocator, select_outbox ++ "WHERE status = ? ORDER BY id", &.{.{ .int = @backingInt(OutboxStatusCode.pending) }});
}

/// Entries of a room, oldest first.
pub fn roomOutbox(self: *Store, allocator: std.mem.Allocator, room_id: []const u8) Connection.Error!List(matrix.Outbox.Entry) {
    return listOutbox(self.connection, allocator, select_outbox ++ "WHERE room_id = ? ORDER BY id", &.{.{ .blob = room_id }});
}

fn listOutbox(connection: Connection, allocator: std.mem.Allocator, sql: []const u8, values: []const Connection.Value) Connection.Error!List(matrix.Outbox.Entry) {
    var select = try connection.prepare(sql);
    defer select.deinit();
    try select.bind(values);
    return collect(matrix.Outbox.Entry, allocator, select, struct {
        fn read(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!matrix.Outbox.Entry {
            var entry = try readOutboxEntry(arena, row);
            if (!matrix.Outbox.isValidEntry(entry)) return error.Corrupt;
            entry.room_id = try arena.dupe(u8, entry.room_id);
            entry.transaction_id = try arena.dupe(u8, entry.transaction_id);
            entry.body = try arena.dupe(u8, entry.body);
            if (entry.formatted_body) |html| entry.formatted_body = try arena.dupe(u8, html);
            if (entry.event_id) |id| entry.event_id = try arena.dupe(u8, id);
            return entry;
        }
    }.read);
}

/// Borrows from the row of a `select_outbox` query, except for the mentions, which `arena` owns.
/// The entry is not validated.
fn readOutboxEntry(arena: std.mem.Allocator, row: Connection.Statement) Connection.Error!matrix.Outbox.Entry {
    const msgtype = std.enums.fromInt(MessageTypeCode, try row.int(3)) orelse return error.Corrupt;
    const status = std.enums.fromInt(OutboxStatusCode, try row.int(5)) orelse return error.Corrupt;
    return .{
        .position = try row.int(0),
        .room_id = try row.blob(1),
        .transaction_id = try row.blob(2),
        .msgtype = switch (msgtype) {
            inline else => |tag| @field(matrix.send.MessageType, @tagName(tag)),
        },
        .body = try row.blob(4),
        .status = switch (status) {
            inline else => |tag| @field(matrix.Outbox.Status, @tagName(tag)),
        },
        .event_id = try row.optionalBlob(6),
        .formatted_body = try row.optionalBlob(7),
        .mentions = if (try row.optionalBlob(8)) |json|
            std.json.parseFromSliceLeaky(matrix.send.Mentions, arena, json, .{ .allocate = .alloc_always }) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.Corrupt,
            }
        else
            null,
    };
}

/// Rebuilds the in-memory outbox, which continues at the next position of the database.
/// The caller owns the result.
pub fn loadOutbox(self: *Store, allocator: std.mem.Allocator) Connection.Error!matrix.Outbox {
    const connection = self.connection;
    // One read transaction, so both queries see the same entries.
    try connection.exec("BEGIN");
    defer connection.rollback();

    var loaded = matrix.Outbox.init(allocator);
    errdefer loaded.deinit();
    var select = try connection.prepare(select_outbox ++ "ORDER BY id");
    defer select.deinit();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    while (try select.step()) : (_ = arena.reset(.retain_capacity)) loaded.restore(try readOutboxEntry(arena.allocator(), select)) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidEntry, error.DuplicateTransactionId, error.DuplicatePosition => error.Corrupt,
    };
    // Deleted entries can have had higher positions than the remaining ones.
    const last_position = try queryInt(connection, "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'outbox'), 0)");
    if (last_position == std.math.maxInt(i64)) {
        loaded.next_position = null;
    } else if (loaded.next_position) |next| {
        loaded.next_position = @max(next, last_position + 1);
    }
    return loaded;
}

fn collect(
    comptime T: type,
    allocator: std.mem.Allocator,
    select: Connection.Statement,
    comptime read: fn (std.mem.Allocator, Connection.Statement) Connection.Error!T,
) Connection.Error!List(T) {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var items: std.ArrayList(T) = .empty;
    while (try select.step()) try items.append(arena.allocator(), try read(arena.allocator(), select));
    return .{ .arena = arena, .items = items.items };
}

test "each migration is atomic and continues after a failure" {
    var connection = try Connection.open(":memory:", .{});
    defer connection.close();
    try migrate(connection, &migrations);
    try bindAccount(connection, .{ .user_id = "@a:x", .device_id = "D" });

    const good = migrations ++ .{"ALTER TABLE account ADD COLUMN extra INTEGER"};
    const bad = good ++ .{"CREATE TABLE leftover (a) STRICT; CREATE TABLE fine (a INTEGER) STRICT"};
    const partial = good ++ .{"CREATE TABLE leftover (a INTEGER) STRICT; INSERT INTO missing VALUES (1)"};
    inline for (.{ bad, partial }) |steps| {
        try std.testing.expectError(error.Unexpected, migrate(connection, &steps));
        try std.testing.expectEqual(@as(i64, good.len), try queryInt(connection, "PRAGMA user_version"));
        try std.testing.expectEqual(0, try queryInt(connection, "SELECT count(*) FROM sqlite_schema WHERE name = 'leftover'"));
    }
    try migrate(connection, &good);
    // Existing data survives, and an older SDK refuses the file.
    try std.testing.expectEqual(1, try queryInt(connection, "SELECT count(*) FROM account WHERE extra IS NULL"));
    try std.testing.expectError(error.NewerVersion, migrate(connection, &migrations));
}

test "stores can finish an interrupted upgrade at the same time" {
    const io = std.testing.io;
    // Every state that a crash can leave, up to a complete schema without an account.
    for (0..migrations.len + 1) |version| for (0..3) |_| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var buf: [128]u8 = undefined;
        const path = try std.fmt.bufPrintSentinel(&buf, ".zig-cache/tmp/{s}/sync.db", .{tmp.sub_path}, 0);
        {
            var connection = try Connection.open(path, .{});
            defer connection.close();
            try migrate(connection, migrations[0..version]);
        }
        var results: [4]?anyerror = @splat(null);
        var threads: [results.len]std.Thread = undefined;
        for (&threads, &results, 0..) |*thread, *result, i| thread.* = try std.Thread.spawn(.{}, struct {
            fn run(db_path: []const u8, device_id: []const u8, failure: *?anyerror) void {
                var db = Store.open(io, std.heap.page_allocator, db_path, .{ .user_id = "@a:x", .device_id = device_id }) catch |err| {
                    failure.* = err;
                    return;
                };
                db.close();
            }
        }.run, .{ path, if (i == 0) "OTHER" else "D", result });
        for (threads) |thread| thread.join();
        // Only one account gets the file.
        const other_won = results[0] == null;
        if (!other_won) try std.testing.expectEqual(error.WrongAccount, results[0].?);
        for (results[1..]) |result| try std.testing.expectEqual(@as(?anyerror, if (other_won) error.WrongAccount else null), result);

        var connection = try Connection.open(path, .{});
        defer connection.close();
        try std.testing.expectEqual(@as(i64, migrations.len), try queryInt(connection, "PRAGMA user_version"));
        try std.testing.expectEqual(1, try queryInt(connection, "SELECT count(*) FROM account"));
    };
}

test "version 2 adds the outbox and keeps the sync state" {
    const allocator = std.testing.allocator;
    var store: Store = .{ .connection = try Connection.open(":memory:", .{}) };
    defer store.close();
    const version_1 = migrations[0..1];
    try migrate(store.connection, version_1);
    try bindAccount(store.connection, .{ .user_id = "@a:x", .device_id = "D" });
    try store.connection.exec(
        \\UPDATE account SET next_batch = CAST('s1' AS BLOB);
        \\INSERT INTO room (id, room_id, membership) VALUES (1, CAST('!r' AS BLOB), 0);
        \\INSERT INTO state VALUES (1, CAST('n' AS BLOB), X'', CAST('{"type":"n","state_key":"","content":{}}' AS BLOB));
        \\INSERT INTO to_device (json) VALUES (CAST('{"n":1}' AS BLOB));
        \\INSERT INTO timeline (room, event_id, json, seen)
        \\VALUES (1, CAST('$1' AS BLOB), CAST('{"type":"x","event_id":"$1","content":{}}' AS BLOB), 1);
    );

    try migrate(store.connection, migrations[0..2]);
    try std.testing.expectEqual(2, try queryInt(store.connection, "PRAGMA user_version"));
    // The functions need the tables of the newest version.
    try migrate(store.connection, &migrations);
    try bindAccount(store.connection, .{ .user_id = "@a:x", .device_id = "D" });
    var loaded = try store.load(allocator);
    defer loaded.deinit();
    try std.testing.expectEqualStrings("s1", loaded.next_batch.?);
    try std.testing.expect(loaded.room("!r").?.stateEvent("n", "") != null);
    var messages = try store.toDevice(allocator);
    defer messages.deinit();
    try std.testing.expectEqual(1, messages.items.len);
    var events = try store.timeline(allocator, "!r", null, 10);
    defer events.deinit();
    try std.testing.expectEqual(1, events.items.len);

    try std.testing.expectEqual(1, try store.enqueueOutbox(.{ .room_id = "!r", .transaction_id = "t", .body = "b" }));
    try store.markOutboxSent("t", "$2");
    var outbox_entries = try store.outbox(allocator);
    defer outbox_entries.deinit();
    try std.testing.expectEqualStrings("$2", outbox_entries.items[0].event_id.?);

    // An SDK that knows only version 1 refuses the file.
    try std.testing.expectError(error.NewerVersion, migrate(store.connection, version_1));
}

test "version 4 keeps queued messages and saves formatted ones" {
    const allocator = std.testing.allocator;
    var store: Store = .{ .connection = try Connection.open(":memory:", .{}) };
    defer store.close();
    try migrate(store.connection, migrations[0..3]);
    try store.connection.exec("INSERT INTO outbox (transaction_id, room_id, msgtype, body, status) VALUES (CAST('t' AS BLOB), CAST('!r' AS BLOB), 0, CAST('b' AS BLOB), 0)");
    try migrate(store.connection, migrations[0..4]);
    try std.testing.expectEqual(4, try queryInt(store.connection, "PRAGMA user_version"));
    _ = try store.enqueueOutbox(.{ .room_id = "!r", .transaction_id = "u", .body = "b", .formatted_body = "<i>b</i>", .mentions = .{ .room = true } });
    var entries = try store.outbox(allocator);
    defer entries.deinit();
    try std.testing.expect(entries.items[0].formatted_body == null and entries.items[0].mentions == null);
    try std.testing.expectEqualStrings("<i>b</i>", entries.items[1].formatted_body.?);
    try std.testing.expect(entries.items[1].mentions.?.room);

    // A mention that is no list of user IDs was not written by the SDK.
    for ([_][]const u8{ "X''", "CAST('[]' AS BLOB)", "CAST('{\"user_ids\":[\"x\"]}' AS BLOB)" }) |damaged| {
        var buf: [128]u8 = undefined;
        try store.connection.exec(try std.fmt.bufPrintSentinel(&buf, "UPDATE outbox SET mentions = {s} WHERE id = 1", .{damaged}, 0));
        try std.testing.expectError(error.Corrupt, store.outbox(allocator));
        try std.testing.expectError(error.Corrupt, store.loadOutbox(allocator));
    }
}

test "version 5 adds sticky events, keeps the sync state and refuses a downgrade" {
    const allocator = std.testing.allocator;
    var store: Store = .{ .connection = try Connection.open(":memory:", .{}) };
    defer store.close();
    try migrate(store.connection, migrations[0..4]);
    try bindAccount(store.connection, .{ .user_id = "@a:x", .device_id = "D" });
    try store.connection.exec(
        \\UPDATE account SET next_batch = CAST('s1' AS BLOB);
        \\INSERT INTO room (id, room_id, membership) VALUES (1, CAST('!r' AS BLOB), 0);
    );
    try migrate(store.connection, migrations[0..5]);
    try std.testing.expectEqual(5, try queryInt(store.connection, "PRAGMA user_version"));
    var loaded = try store.load(allocator);
    defer loaded.deinit();
    try std.testing.expectEqualStrings("s1", loaded.next_batch.?);
    try std.testing.expectEqual(0, loaded.room("!r").?.sticky.items.len);
    try std.testing.expectError(error.NewerVersion, migrate(store.connection, migrations[0..4]));
}

test "version 6 adds bot tables, keeps every row and refuses a downgrade" {
    const allocator = std.testing.allocator;
    var store: Store = .{ .connection = try Connection.open(":memory:", .{}) };
    defer store.close();
    try migrate(store.connection, migrations[0..5]);
    try bindAccount(store.connection, .{ .user_id = "@a:x", .device_id = "D" });
    try store.connection.exec("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF"); // As in `open`.
    try store.connection.exec(
        \\UPDATE account SET next_batch = CAST('s1' AS BLOB);
        \\INSERT INTO account_data VALUES (CAST('n' AS BLOB), CAST('{}' AS BLOB));
        \\INSERT INTO to_device (json) VALUES (CAST('{"n":1}' AS BLOB));
        \\INSERT INTO room (id, room_id, membership, joined_member_count) VALUES (1, CAST('!r' AS BLOB), 0, 7), (2, CAST('!i' AS BLOB), 1, 0);
        \\INSERT INTO state VALUES (1, CAST('n' AS BLOB), X'', CAST('{"type":"n","state_key":"","content":{}}' AS BLOB));
        \\INSERT INTO timeline (id, room, event_id, json, seen) VALUES (1 << 30, 1, CAST('$1' AS BLOB), X'31', 1), (3 << 30, 1, CAST('$2' AS BLOB), X'32', 2);
        \\INSERT INTO gap (room, position, from_token, to_token) VALUES (1, 2 << 30, CAST('a' AS BLOB), CAST('b' AS BLOB));
        \\INSERT INTO outbox (transaction_id, room_id, msgtype, body, status) VALUES (CAST('t' AS BLOB), CAST('!r' AS BLOB), 0, CAST('b' AS BLOB), 0);
        \\INSERT INTO sticky (room, event_id, sender, json, received_at, expires_at) VALUES (1, CAST('$s' AS BLOB), CAST('@b:x' AS BLOB), X'33', 1, 2);
    );
    try migrate(store.connection, migrations[0..migrations.len]);
    try std.testing.expectEqual(6, try queryInt(store.connection, "PRAGMA user_version"));

    var loaded = try store.load(allocator);
    defer loaded.deinit();
    try std.testing.expectEqualStrings("s1", loaded.next_batch.?);
    const room = loaded.room("!r").?;
    try std.testing.expectEqual(7, room.joined_member_count);
    try std.testing.expect(room.stateEvent("n", "") != null);
    try std.testing.expectEqualStrings("3", room.sticky.items[0].event.bytes);
    try std.testing.expectEqual(1, loaded.account_data.count());
    try std.testing.expectEqual(.invite, loaded.room("!i").?.membership);
    var messages = try store.toDevice(allocator);
    defer messages.deinit();
    try std.testing.expectEqual(1, messages.items.len);
    var events = try store.timeline(allocator, "!r", null, 10);
    defer events.deinit();
    try std.testing.expectEqualDeep(@as([]const TimelineEvent, &.{
        .{ .position = 3 << 30, .event_id = "$2", .event = .{ .bytes = "2" } },
        .{ .position = 1 << 30, .event_id = "$1", .event = .{ .bytes = "1" } },
    }), events.items);
    var gap_list = try store.gaps(allocator, "!r");
    defer gap_list.deinit();
    try std.testing.expectEqualDeep(@as([]const Gap, &.{.{ .position = 2 << 30, .from = "a", .to = "b" }}), gap_list.items);
    var entries = try store.outbox(allocator);
    defer entries.deinit();
    try std.testing.expectEqualStrings("t", entries.items[0].transaction_id);
    try std.testing.expectError(error.NewerVersion, migrate(store.connection, migrations[0..5]));
}

test "version 3 makes room in every gap and keeps the order" {
    const allocator = std.testing.allocator;
    var store: Store = .{ .connection = try Connection.open(":memory:", .{}) };
    defer store.close();
    try migrate(store.connection, migrations[0..2]);
    try bindAccount(store.connection, .{ .user_id = "@a:x", .device_id = "D" });
    // Room 1 has two gaps at the position of its event $3, and one after its last event.
    try store.connection.exec(
        \\INSERT INTO room (id, room_id, membership) VALUES (1, CAST('!r' AS BLOB), 0), (2, CAST('!s' AS BLOB), 0);
        \\INSERT INTO timeline (id, room, event_id, json, seen) VALUES
        \\  (1, 1, CAST('$1' AS BLOB), X'31', 1), (2, 2, CAST('$2' AS BLOB), X'32', 1), (3, 1, CAST('$3' AS BLOB), X'33', 2);
        \\INSERT INTO gap (room, position, from_token, to_token) VALUES
        \\  (1, 3, CAST('a' AS BLOB), CAST('b' AS BLOB)), (1, 3, CAST('c' AS BLOB), NULL), (1, 4, CAST('d' AS BLOB), CAST('e' AS BLOB));
    );
    try migrate(store.connection, migrations[0..3]);
    try std.testing.expectEqual(3, try queryInt(store.connection, "PRAGMA user_version"));

    var gap_list = try store.gaps(allocator, "!r");
    defer gap_list.deinit();
    try std.testing.expectEqual(3, gap_list.items.len);
    for (gap_list.items, [_][]const u8{ "a", "c", "d" }) |gap, from| try std.testing.expectEqualStrings(from, gap.from);
    try std.testing.expect(gap_list.items[1].to == null);

    var fill_ids = [_][]const u8{ "$A", "$C", "$D" };
    for (gap_list.items, &fill_ids) |gap, id| {
        var buf: [64]u8 = undefined;
        const body = try std.fmt.bufPrint(&buf, "{{\"type\":\"x\",\"event_id\":\"{s}\"}}", .{id});
        const filled = try store.fillGap(allocator, "!r", gap, .{ .start = "", .chunk = &.{.{ .bytes = body }} });
        try std.testing.expect(filled.closed);
    }
    // A new event continues after the migrated ones. `load` needs the tables of the newest version.
    try migrate(store.connection, &migrations);
    var sync_store = try store.load(allocator);
    defer sync_store.deinit();
    const doc = try matrix.sync.parseBatch(allocator,
        \\{"next_batch":"s1","rooms":{"join":{"!r":{"timeline":{"events":[{"type":"x","event_id":"$9"}]}}}}}
    );
    defer doc.deinit();
    var changes = try sync_store.apply(null, &doc.value);
    defer changes.deinit();
    try store.save(allocator, changes);

    var events = try store.timeline(allocator, "!r", null, 10);
    defer events.deinit();
    const expected = [_][]const u8{ "$9", "$D", "$3", "$C", "$A", "$1" };
    try std.testing.expectEqual(expected.len, events.items.len);
    for (events.items, expected) |event, id| try std.testing.expectEqualStrings(id, event.event_id);
    try std.testing.expectError(error.NewerVersion, migrate(store.connection, migrations[0..2]));
}

test "version 3 accepts sparse positions and keeps every row" {
    const allocator = std.testing.allocator;
    var store: Store = .{ .connection = try Connection.open(":memory:", .{}) };
    defer store.close();
    try migrate(store.connection, migrations[0..2]);
    try bindAccount(store.connection, .{ .user_id = "@a:x", .device_id = "D" });
    try store.connection.exec("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF"); // As in `open`.
    // New positions are multiples of 2^30, so an old one can equal the new one of another row.
    try store.connection.exec(
        \\INSERT INTO room (id, room_id, membership) VALUES (1, CAST('!r' AS BLOB), 0);
        \\INSERT INTO timeline (id, room, event_id, json, seen) VALUES
        \\  (1, 1, CAST('$1' AS BLOB), X'31', 5), (1 << 31, 1, CAST('$2' AS BLOB), X'32', 7), (9223372036854775807, 1, CAST('$3' AS BLOB), X'33', 6);
        \\INSERT INTO gap (room, position, from_token, to_token) VALUES (1, 1, CAST('a' AS BLOB), CAST('b' AS BLOB));
    );
    try store.connection.exec("INSERT INTO outbox (transaction_id, room_id, msgtype, body, status) VALUES (CAST('t' AS BLOB), CAST('!r' AS BLOB), 0, CAST('b' AS BLOB), 0)");
    try migrate(store.connection, &migrations);

    var events = try store.timeline(allocator, "!r", null, 10);
    defer events.deinit();
    const expected = [_]TimelineEvent{
        .{ .position = 4 << 30, .event_id = "$3", .event = .{ .bytes = "3" } },
        .{ .position = 3 << 30, .event_id = "$2", .event = .{ .bytes = "2" } },
        .{ .position = 2 << 30, .event_id = "$1", .event = .{ .bytes = "1" } },
    };
    try std.testing.expectEqualDeep(@as([]const TimelineEvent, &expected), events.items);
    var gap_list = try store.gaps(allocator, "!r");
    defer gap_list.deinit();
    try std.testing.expectEqualDeep(@as([]const Gap, &.{.{ .position = 1 << 30, .from = "a", .to = "b" }}), gap_list.items);
    var loaded = try store.load(allocator);
    defer loaded.deinit();
    try std.testing.expectEqualDeep(@as([]const []const u8, &.{ "$1", "$3", "$2" }), loaded.room("!r").?.recent_event_ids.items);
    var entries = try store.outbox(allocator);
    defer entries.deinit();
    try std.testing.expectEqual(1, entries.items.len);
    // The rewritten table keeps its constraints, indexes and position counter.
    try std.testing.expectError(error.ConstraintFailed, store.connection.exec("INSERT INTO timeline (room, event_id, json, seen) VALUES (1, CAST('$1' AS BLOB), X'', 1)"));
    try std.testing.expectEqual(2, try queryInt(store.connection, "SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND sql IS NOT NULL AND tbl_name = 'timeline'"));
    try std.testing.expectEqual(4 << 30, try queryInt(store.connection, "SELECT seq FROM sqlite_sequence WHERE name = 'timeline'"));
    try std.testing.expectEqual(0, try queryInt(store.connection, "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'ranked%' OR name LIKE '%spaced%'"));
}
