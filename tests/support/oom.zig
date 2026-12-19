const std = @import("std");

/// Runs `func(allocator, args...)` with a failure at every allocation in turn, and requires
/// `OutOfMemory` and no leaks. Unlike `std.testing.checkAllAllocationFailures`, it tolerates arenas
/// whose allocation count varies with addresses on Zig 0.17.0.
pub fn sweep(comptime func: anytype, args: anytype) !void {
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        const result = @call(.auto, func, .{failing.allocator()} ++ args);
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
        if (!failing.has_induced_failure) {
            try result;
            return std.testing.expect(fail_index > 0);
        }
        try std.testing.expectError(error.OutOfMemory, result);
    }
}
