//! A thin wrapper over one SQLite connection. Text from the server is stored as blobs, because
//! SQLite does not define comparisons of text that contains NUL.
const std = @import("std");
const Connection = @This();
const c = @import("c.zig");

db: *c.Db,

pub const Error = error{
    /// Another connection holds the lock.
    Busy,
    /// The file is damaged or is not a SQLite database.
    Corrupt,
    CannotOpen,
    ReadOnly,
    DiskFull,
    ReadWriteFailed,
    ConstraintFailed,
    Unexpected,
    OutOfMemory,
};

pub fn open(path: [:0]const u8, options: struct { create: bool = true }) Error!Connection {
    var db: ?*c.Db = null;
    const flags: c_int = c.OPEN_READWRITE | c.OPEN_EXRESCODE | (if (options.create) @as(c_int, c.OPEN_CREATE) else 0);
    const code = c.sqlite3_open_v2(path.ptr, &db, flags, null);
    const handle = db orelse return error.OutOfMemory;
    check(code) catch |err| {
        _ = c.sqlite3_close(handle);
        return err;
    };
    return .{ .db = handle };
}

/// Finalize every statement first.
pub fn close(self: *Connection) void {
    const code = c.sqlite3_close(self.db);
    std.debug.assert(code == c.OK);
    self.* = undefined;
}

pub fn setBusyTimeout(self: Connection, ms: u31) void {
    _ = c.sqlite3_busy_timeout(self.db, ms);
}

/// SQLite opens a file read-only when it has no permission to write it.
pub fn isReadOnly(self: Connection) bool {
    return c.sqlite3_db_readonly(self.db, "main") == 1;
}

/// Runs all statements in `sql` and discards their rows.
pub fn exec(self: Connection, sql: []const u8) Error!void {
    var rest = sql;
    while (try self.prepareNext(&rest)) |prepared| {
        var statement = prepared;
        defer statement.deinit();
        while (try statement.step()) {}
    }
}

/// Compiles exactly one statement.
pub fn prepare(self: Connection, sql: []const u8) Error!Statement {
    var rest = sql;
    return try self.prepareNext(&rest) orelse error.Unexpected;
}

fn prepareNext(self: Connection, sql: *[]const u8) Error!?Statement {
    while (true) {
        sql.* = std.mem.trimStart(u8, sql.*, " \r\n\t;");
        if (sql.len == 0) return null;
        var stmt: ?*c.Stmt = null;
        var tail: [*]const u8 = sql.ptr;
        try check(c.sqlite3_prepare_v2(self.db, sql.ptr, @intCast(sql.len), &stmt, &tail));
        sql.* = sql.*[@intFromPtr(tail) - @intFromPtr(sql.ptr) ..];
        // A comment compiles to nothing.
        return .{ .stmt = stmt orelse continue };
    }
}

/// Some errors already end the transaction, so this is safe to call after any failure.
pub fn rollback(self: Connection) void {
    if (c.sqlite3_get_autocommit(self.db) == 0) self.exec("ROLLBACK") catch {};
}

pub const Value = union(enum) {
    null,
    int: i64,
    blob: []const u8,

    pub fn optional(bytes: ?[]const u8) Value {
        return if (bytes) |value| .{ .blob = value } else .null;
    }
};

pub const Statement = struct {
    stmt: *c.Stmt,

    pub fn deinit(self: *Statement) void {
        _ = c.sqlite3_finalize(self.stmt); // Repeats the error of the last step.
        self.* = undefined;
    }

    /// Starts over with new parameters. Borrows blobs until the next `reset` or `deinit`.
    pub fn bind(self: Statement, values: []const Value) Error!void {
        self.reset();
        for (values, 1..) |value, i| {
            const index: c_int = @intCast(i);
            try check(switch (value) {
                .null => c.sqlite3_bind_null(self.stmt, index),
                .int => |number| c.sqlite3_bind_int64(self.stmt, index, number),
                .blob => |bytes| c.sqlite3_bind_blob64(self.stmt, index, bytes.ptr, bytes.len, null),
            });
        }
    }

    /// Returns true when a row is available.
    pub fn step(self: Statement) Error!bool {
        return switch (c.sqlite3_step(self.stmt)) {
            c.ROW => true,
            c.DONE => false,
            else => |code| {
                try check(code);
                return error.Unexpected;
            },
        };
    }

    /// Binds and runs a statement that returns no rows.
    pub fn run(self: Statement, values: []const Value) Error!void {
        defer self.reset();
        try self.bind(values);
        while (try self.step()) {}
    }

    /// Releases borrowed parameters and the read lock held by unfinished rows.
    pub fn reset(self: Statement) void {
        _ = c.sqlite3_reset(self.stmt); // Repeats the error of the last step.
        _ = c.sqlite3_clear_bindings(self.stmt);
    }

    /// Returns `error.Corrupt` when the column has another type.
    pub fn int(self: Statement, column: c_int) Error!i64 {
        if (c.sqlite3_column_type(self.stmt, column) != c.TYPE_INTEGER) return error.Corrupt;
        return c.sqlite3_column_int64(self.stmt, column);
    }

    /// Valid until the next `step`, `reset` or `deinit`. Returns `error.Corrupt` when the column has another type.
    pub fn blob(self: Statement, column: c_int) Error![]const u8 {
        return try self.optionalBlob(column) orelse error.Corrupt;
    }

    pub fn optionalBlob(self: Statement, column: c_int) Error!?[]const u8 {
        return switch (c.sqlite3_column_type(self.stmt, column)) {
            c.TYPE_NULL => null,
            c.TYPE_BLOB => blk: {
                const len: usize = @intCast(c.sqlite3_column_bytes(self.stmt, column));
                if (len == 0) break :blk "";
                // SQLite returns null for a nonempty blob only when it runs out of memory.
                const bytes = c.sqlite3_column_blob(self.stmt, column) orelse return error.OutOfMemory;
                break :blk bytes[0..len];
            },
            else => error.Corrupt,
        };
    }
};

fn check(code: c_int) Error!void {
    return switch (code & 0xff) { // The low byte is the primary result code.
        c.OK => {},
        c.BUSY, c.LOCKED => error.Busy,
        c.NOMEM => error.OutOfMemory,
        c.READONLY => error.ReadOnly,
        c.IOERR => error.ReadWriteFailed,
        c.CORRUPT, c.NOTADB => error.Corrupt,
        c.FULL => error.DiskFull,
        c.CANTOPEN => error.CannotOpen,
        c.CONSTRAINT => error.ConstraintFailed,
        else => error.Unexpected,
    };
}

test "values round trip, including NUL bytes and empty blobs" {
    var connection = try open(":memory:", .{});
    defer connection.close();
    try connection.exec("CREATE TABLE t (id INTEGER, a BLOB, b BLOB) STRICT; -- trailing comment\n");
    var insert = try connection.prepare("INSERT INTO t VALUES (?, ?, ?)");
    defer insert.deinit();
    try insert.run(&.{ .{ .int = -1 }, .{ .blob = "a\x00b" }, .null });
    try insert.run(&.{ .{ .int = 2 }, .{ .blob = "" }, .optional("x") });

    var select = try connection.prepare("SELECT id, a, b FROM t ORDER BY id");
    defer select.deinit();
    try std.testing.expect(try select.step());
    try std.testing.expectEqual(-1, try select.int(0));
    try std.testing.expectEqualStrings("a\x00b", try select.blob(1));
    try std.testing.expect(try select.optionalBlob(2) == null);
    try std.testing.expectError(error.Corrupt, select.blob(2));
    try std.testing.expectError(error.Corrupt, select.int(1));
    try std.testing.expect(try select.step());
    try std.testing.expectEqualStrings("", try select.blob(1));
    try std.testing.expect(!try select.step());
}

test "reset releases borrowed blobs" {
    var connection = try open(":memory:", .{});
    defer connection.close();
    var select = try connection.prepare("SELECT ?");
    defer select.deinit();
    try select.bind(&.{.{ .blob = "borrowed" }});
    select.reset();
    try std.testing.expect(try select.step());
    try std.testing.expect(try select.optionalBlob(0) == null);
}

test "errors are classified and rollback is always safe" {
    try std.testing.expectError(error.CannotOpen, open("/nonexistent-directory/db", .{}));
    var connection = try open(":memory:", .{});
    defer connection.close();
    connection.rollback();
    try connection.exec("CREATE TABLE t (id INTEGER PRIMARY KEY) STRICT; BEGIN; INSERT INTO t VALUES (1)");
    try std.testing.expectError(error.ConstraintFailed, connection.exec("INSERT INTO t VALUES (1)"));
    connection.rollback();
    var count = try connection.prepare("SELECT count(*) FROM t");
    defer count.deinit();
    try std.testing.expect(try count.step());
    try std.testing.expectEqual(0, try count.int(0));
    try std.testing.expectError(error.Unexpected, connection.exec("not sql"));
}
