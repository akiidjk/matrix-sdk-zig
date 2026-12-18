//! Saves the sync state of one device. Calls block on disk, so keep them off a UI thread.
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
};

const application_id = 0x4d545258; // "MTRX"
const busy_timeout_ms = 5000;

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
};

/// Opens or creates the database at `path` for `account`. A new file is readable only by its owner.
/// The content is not encrypted and never includes access tokens.
pub fn open(io: std.Io, allocator: std.mem.Allocator, path: []const u8, account: Account) OpenError!Store {
    // SQLite gives these names a special meaning and would silently keep nothing.
    if (path.len == 0 or std.mem.eql(u8, path, ":memory:") or std.mem.findScalar(u8, path, 0) != null) return error.CannotOpen;
    const path_z = try allocator.dupeSentinel(u8, path, 0);
    defer allocator.free(path_z);

    // SQLite would create the file with the process umask. Its journals copy the mode of this file.
    if (std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true, .permissions = private_file })) |file| {
        file.close(io);
    } else |err| switch (err) {
        error.PathAlreadyExists => {},
        error.Canceled => return error.Canceled,
        else => return error.CannotOpen,
    }

    var connection = try Connection.open(path_z, .{ .create = false });
    errdefer connection.close();
    connection.setBusyTimeout(busy_timeout_ms);
    {
        // One read transaction, so another process that creates the tables cannot change the answer halfway.
        try connection.exec("BEGIN");
        defer connection.rollback();
        try checkVersion(connection, migrations.len);
    }
    try enableWal(io, connection);
    // FULL keeps a commit across power loss. The next sync request deletes messages on the server,
    // so losing a commit would lose them.
    try connection.exec("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF");
    try migrate(connection, &migrations);
    try bindAccount(connection, account);
    return .{ .connection = connection };
}

pub fn close(self: *Store) void {
    self.connection.close();
    self.* = undefined;
}

// Windows files inherit the access list of their directory.
const private_file: std.Io.File.Permissions = if (@hasDecl(std.Io.File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;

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

/// Rejects foreign and newer files before anything is written.
fn checkVersion(connection: Connection, supported: usize) OpenError!void {
    const id = try queryInt(connection, "PRAGMA application_id");
    const version = try queryInt(connection, "PRAGMA user_version");
    if (id != application_id) {
        const empty = id == 0 and version == 0 and try queryInt(connection, "SELECT count(*) FROM sqlite_schema") == 0;
        if (!empty) return error.UnknownDatabase;
    }
    if (version < 0 or version > supported) return error.NewerVersion;
}

/// Commits each migration on its own, so an interrupted upgrade continues from the last one.
fn migrate(connection: Connection, steps: []const []const u8) OpenError!void {
    while (true) {
        try connection.exec("BEGIN IMMEDIATE");
        errdefer connection.rollback();
        // Read again under the lock, because another process can be migrating.
        try checkVersion(connection, steps.len);
        const version: usize = @intCast(try queryInt(connection, "PRAGMA user_version"));
        if (version == steps.len) return connection.exec("COMMIT");
        try connection.exec(steps[version]);
        var buf: [96]u8 = undefined;
        try connection.exec(std.fmt.bufPrint(&buf, "PRAGMA application_id = {d}; PRAGMA user_version = {d}; COMMIT", .{ application_id, version + 1 }) catch unreachable);
    }
}

fn bindAccount(connection: Connection, account: Account) OpenError!void {
    {
        var insert = try connection.prepare("INSERT INTO account (id, user_id, device_id) VALUES (1, ?, ?) ON CONFLICT DO NOTHING");
        defer insert.deinit();
        try insert.run(&.{ .{ .blob = account.user_id }, .{ .blob = account.device_id } });
    }
    var select = try connection.prepare("SELECT user_id, device_id FROM account");
    defer select.deinit();
    if (!try select.step()) return error.Corrupt;
    if (!std.mem.eql(u8, try select.blob(0), account.user_id) or !std.mem.eql(u8, try select.blob(1), account.device_id))
        return error.WrongAccount;
}

fn queryInt(connection: Connection, sql: []const u8) Connection.Error!i64 {
    var statement = try connection.prepare(sql);
    defer statement.deinit();
    if (!try statement.step()) return error.Corrupt;
    return statement.int(0);
}

/// Saves one batch in one transaction. Call it after `SyncClient.next` and before the next call,
/// which makes the server delete the to-device messages of this batch.
/// On error nothing is saved and the same changes can be saved again.
pub fn save(self: *Store, changes: SyncStore.Changes) SaveError!void {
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
    for (changes.rooms) |change| try saveRoom(connection, change);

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

fn saveRoom(connection: Connection, change: SyncStore.RoomChange) Connection.Error!void {
    const room = blk: {
        var upsert = try connection.prepare(
            \\INSERT INTO room (room_id, membership) VALUES (?, ?)
            \\ON CONFLICT DO UPDATE SET membership = excluded.membership RETURNING id
        );
        defer upsert.deinit();
        try upsert.bind(&.{ .{ .blob = change.room_id }, .{ .int = @backingInt(membershipCode(change.membership)) } });
        if (!try upsert.step()) return error.Unexpected;
        const id = try upsert.int(0);
        while (try upsert.step()) {}
        break :blk id;
    };
    const key: Connection.Value = .{ .int = room };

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
        if (summary.@"m.joined_member_count") |count| unsigned(count.value) else .null,
        if (summary.@"m.invited_member_count") |count| unsigned(count.value) else .null,
        if (change.unread) |unread| unsigned(unread.highlight_count.value) else .null,
        if (change.unread) |unread| unsigned(unread.notification_count.value) else .null,
    });
    if (summary.@"m.heroes") |heroes| {
        try runOnce(connection, "DELETE FROM hero WHERE room = ?", &.{key});
        var insert = try connection.prepare("INSERT INTO hero VALUES (?, ?, ?)");
        defer insert.deinit();
        for (heroes, 0..) |hero, position| try insert.run(&.{ key, .{ .int = @intCast(position) }, .{ .blob = hero.bytes } });
    }

    if (change.gap) |gap| try runOnce(connection,
        \\INSERT INTO gap (room, position, from_token, to_token)
        \\VALUES (?, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'timeline'), 0) + 1, ?, ?)
    , &.{ key, .{ .blob = gap.from }, .optional(gap.to) });
    var insert = try connection.prepare(
        \\INSERT INTO timeline (room, event_id, json, seen)
        \\VALUES (?1, ?2, ?3, (SELECT coalesce(max(seen), 0) + 1 FROM timeline WHERE room = ?1))
        \\ON CONFLICT DO UPDATE SET seen = excluded.seen
    );
    defer insert.deinit();
    for (change.timeline) |event| try insert.run(&.{ key, .{ .blob = event.event_id }, .{ .blob = event.event.bytes } });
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
        "SELECT event_id FROM (SELECT seen, event_id FROM timeline WHERE room = ? ORDER BY seen DESC LIMIT {d}) ORDER BY seen",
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
