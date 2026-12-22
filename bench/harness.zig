const std = @import("std");

const Io = std.Io;
const min_samples = 5;
const max_samples = 500;
const time_budget_ns = 400 * std.time.ns_per_ms;

/// Collects the samples of one benchmark. The body calls `start` and `stop` around the measured part.
pub const Meter = struct {
    io: Io,
    counter: *Counter,
    samples: [max_samples]u64 = undefined,
    len: usize = 0,
    total_ns: u64 = 0,
    started: Io.Clock.Timestamp = undefined,
    allocations: usize = 0,
    peak: usize = 0,

    pub fn start(self: *Meter) void {
        self.counter.allocations = 0;
        self.counter.base = self.counter.live;
        self.counter.peak = self.counter.live;
        self.started = .now(self.io, .awake);
    }

    pub fn stop(self: *Meter) void {
        const ns: u64 = @intCast(Io.Clock.Timestamp.now(self.io, .awake).raw.nanoseconds - self.started.raw.nanoseconds);
        self.samples[self.len] = ns;
        self.len += 1;
        self.total_ns += ns;
        self.allocations = self.counter.allocations;
        self.peak = self.counter.peak - self.counter.base;
    }
};

pub const Harness = struct {
    io: Io,
    /// Counts what the measured code allocates.
    gpa: std.mem.Allocator,
    counter: *Counter,
    out: *Io.Writer,

    pub fn header(self: Harness) !void {
        try self.out.print("{s:<34} {s:>8} {s:>12} {s:>12} {s:>12} {s:>10} {s:>12}\n", .{ "operation", "items", "median", "p95", "per item", "allocs", "peak bytes" });
        try self.out.flush();
    }

    /// Runs `body(context, meter)` until the samples are plentiful. `items` divides the median.
    pub fn run(self: Harness, name: []const u8, items: usize, context: anytype, comptime body: fn (@TypeOf(context), *Meter) anyerror!void) !void {
        var meter: Meter = .{ .io = self.io, .counter = self.counter };
        while (meter.len < max_samples and (meter.len < min_samples or meter.total_ns < time_budget_ns)) {
            const before = meter.len;
            try body(context, &meter);
            std.debug.assert(meter.len == before + 1);
        }
        const sorted = meter.samples[0..meter.len];
        std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
        const median = sorted[sorted.len / 2];
        const p95 = sorted[(sorted.len * 95 - 1) / 100];
        try self.out.print("{s:<34} {d:>8} {d:>9.2} us {d:>9.2} us {d:>9.3} us {d:>10} {d:>12}\n", .{ name, items, us(median), us(p95), us(median) / @as(f64, @floatFromInt(items)), meter.allocations, meter.peak });
        try self.out.flush();
    }
};

fn us(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_us;
}

/// Not thread safe.
pub const Counter = struct {
    child: std.mem.Allocator,
    allocations: usize = 0,
    live: usize = 0,
    base: usize = 0,
    peak: usize = 0,

    pub fn allocator(self: *Counter) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn grow(self: *Counter, old: usize, new: usize) void {
        self.live = self.live - old + new;
        self.peak = @max(self.peak, self.live);
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawAlloc(len, alignment, ra) orelse return null;
        self.allocations += 1;
        self.grow(0, len);
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, len, ra)) return false;
        self.grow(memory.len, len);
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawRemap(memory, alignment, len, ra) orelse return null;
        self.grow(memory.len, len);
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *Counter = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ra);
        self.live -= memory.len;
    }
};

/// Sets up the harness, runs `body` and reports leaks.
pub fn main(io: Io, body: fn (Harness) anyerror!void) !void {
    if (@import("builtin").mode == .debug) std.debug.print("warning: Debug numbers mean nothing. Pass -Doptimize=ReleaseSafe.\n", .{});
    var counter: Counter = .{ .child = std.heap.smp_allocator };
    var buffer: [512]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &buffer);
    const harness: Harness = .{ .io = io, .gpa = counter.allocator(), .counter = &counter, .out = &stdout.interface };
    try harness.header();
    try body(harness);
    if (counter.live != 0) return error.MemoryLeak;
}
