//! Optional SQLite storage for `matrix`. Enable it with the `sqlite` build option.
const std = @import("std");
const c = @import("c.zig");

pub const Store = @import("Store.zig");
pub const Error = @import("Connection.zig").Error;

/// The version of the bundled SQLite library.
pub fn libraryVersion() []const u8 {
    return std.mem.span(c.sqlite3_libversion());
}

test {
    _ = @import("Connection.zig");
    _ = Store;
}

test "the bundled library is the pinned version" {
    try std.testing.expectEqualStrings("3.55.0", libraryVersion());
}
