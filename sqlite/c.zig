//! The part of the SQLite C API used here. Zig 0.17 has no `@cImport`.
pub const Db = opaque {};
pub const Stmt = opaque {};

pub const OK = 0;
pub const BUSY = 5;
pub const LOCKED = 6;
pub const NOMEM = 7;
pub const READONLY = 8;
pub const IOERR = 10;
pub const CORRUPT = 11;
pub const FULL = 13;
pub const CANTOPEN = 14;
pub const CONSTRAINT = 19;
pub const NOTADB = 26;
pub const ROW = 100;
pub const DONE = 101;

pub const OPEN_READWRITE = 0x2;
pub const OPEN_CREATE = 0x4;
pub const OPEN_EXRESCODE = 0x02000000;

pub const TYPE_INTEGER = 1;
pub const TYPE_BLOB = 4;
pub const TYPE_NULL = 5;

pub extern fn sqlite3_libversion() [*:0]const u8;
pub extern fn sqlite3_open_v2(path: [*:0]const u8, db: *?*Db, flags: c_int, vfs: ?[*:0]const u8) c_int;
pub extern fn sqlite3_close(db: *Db) c_int;
pub extern fn sqlite3_busy_timeout(db: *Db, ms: c_int) c_int;
pub extern fn sqlite3_get_autocommit(db: *Db) c_int;
pub extern fn sqlite3_db_readonly(db: *Db, name: [*:0]const u8) c_int;
pub extern fn sqlite3_prepare_v2(db: *Db, sql: [*]const u8, len: c_int, stmt: *?*Stmt, tail: *[*]const u8) c_int;
pub extern fn sqlite3_finalize(stmt: *Stmt) c_int;
pub extern fn sqlite3_step(stmt: *Stmt) c_int;
pub extern fn sqlite3_reset(stmt: *Stmt) c_int;
pub extern fn sqlite3_clear_bindings(stmt: *Stmt) c_int;
pub extern fn sqlite3_bind_null(stmt: *Stmt, index: c_int) c_int;
pub extern fn sqlite3_bind_int64(stmt: *Stmt, index: c_int, value: i64) c_int;
/// A null destructor means SQLite borrows the bytes.
pub extern fn sqlite3_bind_blob64(stmt: *Stmt, index: c_int, bytes: [*]const u8, len: u64, destructor: ?*const anyopaque) c_int;
pub extern fn sqlite3_column_type(stmt: *Stmt, column: c_int) c_int;
pub extern fn sqlite3_column_int64(stmt: *Stmt, column: c_int) i64;
pub extern fn sqlite3_column_blob(stmt: *Stmt, column: c_int) ?[*]const u8;
pub extern fn sqlite3_column_bytes(stmt: *Stmt, column: c_int) c_int;
