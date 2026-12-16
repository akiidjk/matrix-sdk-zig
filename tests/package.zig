const std = @import("std");
const matrix = @import("matrix");

test "consumer sees the package version as semantic version data" {
    const version = matrix.version;
    var buffer: [128]u8 = undefined;
    try std.testing.expectEqualStrings(@import("expected").version, try std.fmt.bufPrint(&buffer, "{f}", .{version}));
}
