//! Helpers for credential buffers. The public module exposes only `ZeroingAllocator`.
const std = @import("std");

/// Nonempty visible ASCII (0x21..0x7e), safe to place in an `Authorization: Bearer` header.
pub fn isValidToken(bytes: []const u8) bool {
    if (bytes.len == 0) return false;
    for (bytes) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

/// Zeroes `bytes` before freeing it.
pub fn freeSecret(allocator: std.mem.Allocator, bytes: []u8) void {
    std.crypto.secureZero(u8, bytes);
    allocator.free(bytes);
}

/// Zeroes every buffer it frees so JSON parser copies of tokens do not outlive parsing. Its address must
/// not change while memory from `allocator` is in use.
pub const ZeroingAllocator = struct {
    child: std.mem.Allocator,

    pub fn allocator(self: *ZeroingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = std.mem.Allocator.noRemap,
            .free = free,
        } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    // Refuse shrinking so callers copy and free, which zeroes the whole old buffer.
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        return new_len >= memory.len and self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *ZeroingAllocator = @ptrCast(@alignCast(ctx));
        std.crypto.secureZero(u8, memory);
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

test "ZeroingAllocator zeroes freed memory and refuses shrinking" {
    var backing: [64]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&backing);
    var zeroing: ZeroingAllocator = .{ .child = fba.allocator() };
    const a = zeroing.allocator();
    const buf = try a.alloc(u8, 16);
    @memset(buf, 'S');
    try std.testing.expect(!a.resize(buf, 8));
    a.free(buf);
    try std.testing.expect(std.mem.allEqual(u8, backing[0..16], 0));
}
