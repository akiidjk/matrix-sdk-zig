//! Portable host helper that builds the optional `matrix_crypto` Rust cdylib
//! via Cargo and copies the shared library (plus Windows import library) into
//! Zig's build cache without relying on a POSIX shell.
const builtin = @import("builtin");
const std = @import("std");

pub const Platform = enum {
    linux_gnu,
    macos,
    windows,
};

pub const TargetInfo = struct {
    arch: std.Target.Cpu.Arch,
    os: std.Target.Os.Tag,
    abi: std.Target.Abi,

    pub fn fromTarget(target: std.Target) TargetInfo {
        return .{
            .arch = target.cpu.arch,
            .os = target.os.tag,
            .abi = target.abi,
        };
    }
};

pub const TargetSpec = struct {
    platform: Platform,
    rust_target: []const u8,
    library_name: []const u8,
    import_library_name: ?[]const u8,
    rpaths: []const []const u8,
    rustc_link_args: []const []const u8,
    install_in_bin: bool,
};

pub const unsupported_target_message =
    "matrix_crypto requires a native x86_64 or aarch64 host targeting GNU/Linux, macOS, or Windows (GNU or MSVC ABI)";

pub fn resolveTarget(host: std.Target, target: std.Target) ?TargetSpec {
    return resolve(.fromTarget(host), .fromTarget(target));
}

pub fn resolve(host: TargetInfo, target: TargetInfo) ?TargetSpec {
    if (!isSupportedArch(target.arch)) return null;
    if (host.os != target.os or host.arch != target.arch) return null;

    const platform: Platform = switch (target.os) {
        .linux => if (host.abi == .gnu and target.abi == .gnu) .linux_gnu else return null,
        .macos => .macos,
        // Zig defaults to GNU ABI on Windows while standard Rustup uses MSVC ABI;
        // both share the Windows C calling convention and link COFF import libraries cleanly.
        .windows => if (target.abi == .gnu or target.abi == .msvc) .windows else return null,
        else => return null,
    };
    return specFor(platform, rustTargetTriple(target.arch, platform));
}

pub fn rustTargetTriple(arch: std.Target.Cpu.Arch, platform: Platform) []const u8 {
    return switch (platform) {
        .linux_gnu => switch (arch) {
            .x86_64 => "x86_64-unknown-linux-gnu",
            .aarch64 => "aarch64-unknown-linux-gnu",
            else => unreachable,
        },
        .macos => switch (arch) {
            .x86_64 => "x86_64-apple-darwin",
            .aarch64 => "aarch64-apple-darwin",
            else => unreachable,
        },
        .windows => switch (arch) {
            .x86_64 => "x86_64-pc-windows-msvc",
            .aarch64 => "aarch64-pc-windows-msvc",
            else => unreachable,
        },
    };
}

pub fn specFor(platform: Platform, rust_target: []const u8) TargetSpec {
    return switch (platform) {
        .linux_gnu => .{
            .platform = .linux_gnu,
            .rust_target = rust_target,
            .library_name = "libmatrix_crypto.so",
            .import_library_name = null,
            .rpaths = &.{ "$ORIGIN", "$ORIGIN/../lib" },
            .rustc_link_args = &.{ "-C", "link-arg=-Wl,-soname,libmatrix_crypto.so" },
            .install_in_bin = false,
        },
        .macos => .{
            .platform = .macos,
            .rust_target = rust_target,
            .library_name = "libmatrix_crypto.dylib",
            .import_library_name = null,
            .rpaths = &.{ "@loader_path", "@loader_path/../lib" },
            .rustc_link_args = &.{ "-C", "link-arg=-Wl,-install_name,@rpath/libmatrix_crypto.dylib" },
            .install_in_bin = false,
        },
        .windows => .{
            .platform = .windows,
            .rust_target = rust_target,
            .library_name = "matrix_crypto.dll",
            .import_library_name = "matrix_crypto.dll.lib",
            .rpaths = &.{},
            .rustc_link_args = &.{},
            .install_in_bin = true,
        },
    };
}

fn isSupportedArch(arch: std.Target.Cpu.Arch) bool {
    return arch == .x86_64 or arch == .aarch64;
}

pub fn profileDirName(profile: []const u8) []const u8 {
    return if (std.mem.eql(u8, profile, "dev")) "debug" else profile;
}

pub fn buildCargoArgv(
    buf: *[18][]const u8,
    platform: Platform,
    rust_target: []const u8,
    profile: []const u8,
    target_dir: []const u8,
) []const []const u8 {
    const spec = specFor(platform, rust_target);
    var len: usize = 0;
    const base = [_][]const u8{
        "cargo",
        "rustc",
        "--quiet",
        "--locked",
        "--lib",
        "--profile",
        profile,
        "--target",
        rust_target,
        "--target-dir",
        target_dir,
    };
    @memcpy(buf[0..base.len], &base);
    len = base.len;
    if (spec.rustc_link_args.len > 0) {
        buf[len] = "--";
        len += 1;
        for (spec.rustc_link_args) |arg| {
            buf[len] = arg;
            len += 1;
        }
    }
    return buf[0..len];
}

pub fn artifactDirPath(
    allocator: std.mem.Allocator,
    target_dir: []const u8,
    rust_target: []const u8,
    profile: []const u8,
) ![]u8 {
    return std.fs.path.join(allocator, &.{ target_dir, rust_target, profileDirName(profile) });
}

pub fn resolveTargetDir(
    allocator: std.mem.Allocator,
    cache_root: []const u8,
    cargo_target_dir: ?[]const u8,
) ![]u8 {
    if (cargo_target_dir) |override| {
        // Only honor absolute overrides because build_ffi executes with cwd = crypto/ffi.
        if (override.len > 0 and std.fs.path.isAbsolute(override)) {
            return allocator.dupe(u8, override);
        }
    }
    return std.fs.path.join(allocator, &.{ cache_root, "matrix-crypto-cargo" });
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 6 or args.len > 7) {
        std.debug.print("usage: build_ffi <platform> <rust-target> <dev|release> <cache-root> <out-lib> [out-import-lib]\n", .{});
        return error.InvalidArguments;
    }

    const platform = std.meta.stringToEnum(Platform, args[1]) orelse {
        std.debug.print("error: unknown matrix_crypto platform '{s}'\n", .{args[1]});
        return error.InvalidArguments;
    };
    const rust_target = args[2];
    if (rust_target.len == 0) {
        std.debug.print("error: empty Rust target triple\n", .{});
        return error.InvalidArguments;
    }
    const spec = specFor(platform, rust_target);
    const profile = args[3];
    if (!std.mem.eql(u8, profile, "dev") and !std.mem.eql(u8, profile, "release")) {
        std.debug.print("error: unsupported Cargo profile '{s}' (expected dev or release)\n", .{profile});
        return error.InvalidArguments;
    }

    const expected_args: usize = if (spec.import_library_name != null) 7 else 6;
    if (args.len != expected_args) {
        std.debug.print("error: expected {d} arguments for platform '{s}', got {d}\n", .{ expected_args - 1, args[1], args.len - 1 });
        return error.InvalidArguments;
    }

    const cache_root = args[4];
    const out_lib = args[5];
    const out_import = if (args.len == 7) args[6] else null;

    const target_dir = try resolveTargetDir(arena, cache_root, init.environ_map.get("CARGO_TARGET_DIR"));
    var argv_buf: [18][]const u8 = undefined;
    const argv = buildCargoArgv(&argv_buf, platform, rust_target, profile, target_dir);

    // Keep the bundled SQLite and the Rust runtime private to the shared crypto library.
    var child = std.process.spawn(init.io, .{
        .argv = argv,
        .cwd = .inherit,
        .stdin = .ignore,
        .stdout = .inherit,
        .stderr = .inherit,
    }) catch |err| switch (err) {
        error.FileNotFound => {
            std.debug.print("error: cargo not found; install Rust 1.97.1 via rustup (see crypto/ffi/rust-toolchain.toml)\n", .{});
            return error.CargoNotFound;
        },
        else => return err,
    };
    const term = try child.wait(init.io);
    if (!term.success()) {
        std.debug.print("error: cargo rustc failed ({f})\n", .{term});
        return error.CargoFailed;
    }

    const artifact_dir = try artifactDirPath(arena, target_dir, rust_target, profile);
    const src_lib = try std.fs.path.join(arena, &.{ artifact_dir, spec.library_name });
    const cwd = std.Io.Dir.cwd();
    try cwd.copyFile(src_lib, cwd, out_lib, init.io, .{ .replace = true });

    if (out_import) |dest_import| {
        const src_import = try std.fs.path.join(arena, &.{ artifact_dir, spec.import_library_name.? });
        cwd.copyFile(src_import, cwd, dest_import, init.io, .{ .replace = true }) catch |err| {
            std.debug.print("error: could not copy Windows import library '{s}'\n", .{src_import});
            return err;
        };
    }
}

test "resolve maps supported native Linux GNU, macOS, and Windows targets with explicit Rust triples" {
    const cases = [_]struct {
        arch: std.Target.Cpu.Arch,
        linux_triple: []const u8,
        macos_triple: []const u8,
        win_triple: []const u8,
    }{
        .{
            .arch = .x86_64,
            .linux_triple = "x86_64-unknown-linux-gnu",
            .macos_triple = "x86_64-apple-darwin",
            .win_triple = "x86_64-pc-windows-msvc",
        },
        .{
            .arch = .aarch64,
            .linux_triple = "aarch64-unknown-linux-gnu",
            .macos_triple = "aarch64-apple-darwin",
            .win_triple = "aarch64-pc-windows-msvc",
        },
    };
    for (cases) |case| {
        const linux_host: TargetInfo = .{ .arch = case.arch, .os = .linux, .abi = .gnu };
        const linux_spec = resolve(linux_host, linux_host) orelse return error.ExpectedSpec;
        try std.testing.expectEqual(Platform.linux_gnu, linux_spec.platform);
        try std.testing.expectEqualStrings(case.linux_triple, linux_spec.rust_target);
        try std.testing.expectEqualStrings("libmatrix_crypto.so", linux_spec.library_name);
        try std.testing.expect(linux_spec.import_library_name == null);
        try std.testing.expect(!linux_spec.install_in_bin);
        try std.testing.expectEqual(@as(usize, 2), linux_spec.rpaths.len);
        try std.testing.expectEqualStrings("$ORIGIN", linux_spec.rpaths[0]);
        try std.testing.expectEqualStrings("$ORIGIN/../lib", linux_spec.rpaths[1]);

        const macos_host: TargetInfo = .{ .arch = case.arch, .os = .macos, .abi = .none };
        const macos_spec = resolve(macos_host, macos_host) orelse return error.ExpectedSpec;
        try std.testing.expectEqual(Platform.macos, macos_spec.platform);
        try std.testing.expectEqualStrings(case.macos_triple, macos_spec.rust_target);
        try std.testing.expectEqualStrings("libmatrix_crypto.dylib", macos_spec.library_name);
        try std.testing.expect(macos_spec.import_library_name == null);
        try std.testing.expect(!macos_spec.install_in_bin);
        try std.testing.expectEqual(@as(usize, 2), macos_spec.rpaths.len);
        try std.testing.expectEqualStrings("@loader_path", macos_spec.rpaths[0]);
        try std.testing.expectEqualStrings("@loader_path/../lib", macos_spec.rpaths[1]);

        for ([_]std.Target.Abi{ .gnu, .msvc }) |host_abi| {
            for ([_]std.Target.Abi{ .gnu, .msvc }) |target_abi| {
                const win_host: TargetInfo = .{ .arch = case.arch, .os = .windows, .abi = host_abi };
                const win_target: TargetInfo = .{ .arch = case.arch, .os = .windows, .abi = target_abi };
                const win_spec = resolve(win_host, win_target) orelse return error.ExpectedSpec;
                try std.testing.expectEqual(Platform.windows, win_spec.platform);
                try std.testing.expectEqualStrings(case.win_triple, win_spec.rust_target);
                try std.testing.expectEqualStrings("matrix_crypto.dll", win_spec.library_name);
                try std.testing.expectEqualStrings("matrix_crypto.dll.lib", win_spec.import_library_name.?);
                try std.testing.expect(win_spec.install_in_bin);
                try std.testing.expectEqual(@as(usize, 0), win_spec.rpaths.len);
                try std.testing.expectEqual(@as(usize, 0), win_spec.rustc_link_args.len);
            }
        }
    }
}

test "resolve rejects cross-compilation, musl, and unsupported platforms" {
    const linux_x64: TargetInfo = .{ .arch = .x86_64, .os = .linux, .abi = .gnu };
    const linux_arm64: TargetInfo = .{ .arch = .aarch64, .os = .linux, .abi = .gnu };
    const linux_musl: TargetInfo = .{ .arch = .x86_64, .os = .linux, .abi = .musl };
    const macos_arm64: TargetInfo = .{ .arch = .aarch64, .os = .macos, .abi = .none };
    const macos_x64: TargetInfo = .{ .arch = .x86_64, .os = .macos, .abi = .none };
    const win_x64_gnu: TargetInfo = .{ .arch = .x86_64, .os = .windows, .abi = .gnu };
    const win_x64_none: TargetInfo = .{ .arch = .x86_64, .os = .windows, .abi = .none };
    const linux_x86: TargetInfo = .{ .arch = .x86, .os = .linux, .abi = .gnu };
    const linux_riscv64: TargetInfo = .{ .arch = .riscv64, .os = .linux, .abi = .gnu };
    const freebsd_x64: TargetInfo = .{ .arch = .x86_64, .os = .freebsd, .abi = .none };

    try std.testing.expect(resolve(linux_x64, linux_arm64) == null);
    try std.testing.expect(resolve(linux_x64, macos_x64) == null);
    try std.testing.expect(resolve(linux_x64, win_x64_gnu) == null);
    try std.testing.expect(resolve(macos_arm64, macos_x64) == null);
    try std.testing.expect(resolve(linux_musl, linux_musl) == null);
    try std.testing.expect(resolve(linux_x64, linux_musl) == null);
    try std.testing.expect(resolve(win_x64_gnu, win_x64_none) == null);
    try std.testing.expect(resolve(linux_x86, linux_x86) == null);
    try std.testing.expect(resolve(linux_riscv64, linux_riscv64) == null);
    try std.testing.expect(resolve(freebsd_x64, freebsd_x64) == null);
}

fn expectArgvEqual(expected: []const []const u8, actual: []const []const u8) !void {
    try std.testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |exp, act| {
        try std.testing.expectEqualStrings(exp, act);
    }
}

test "buildCargoArgv passes explicit --target and platform linker flags and computes target-scoped artifact dir" {
    const allocator = std.testing.allocator;
    try std.testing.expectEqualStrings("debug", profileDirName("dev"));
    try std.testing.expectEqualStrings("release", profileDirName("release"));

    var buf: [18][]const u8 = undefined;
    const linux_argv = buildCargoArgv(&buf, .linux_gnu, "x86_64-unknown-linux-gnu", "dev", "/cache/cargo");
    try expectArgvEqual(&.{
        "cargo",
        "rustc",
        "--quiet",
        "--locked",
        "--lib",
        "--profile",
        "dev",
        "--target",
        "x86_64-unknown-linux-gnu",
        "--target-dir",
        "/cache/cargo",
        "--",
        "-C",
        "link-arg=-Wl,-soname,libmatrix_crypto.so",
    }, linux_argv);

    const macos_argv = buildCargoArgv(&buf, .macos, "aarch64-apple-darwin", "release", "/cache/cargo");
    try expectArgvEqual(&.{
        "cargo",
        "rustc",
        "--quiet",
        "--locked",
        "--lib",
        "--profile",
        "release",
        "--target",
        "aarch64-apple-darwin",
        "--target-dir",
        "/cache/cargo",
        "--",
        "-C",
        "link-arg=-Wl,-install_name,@rpath/libmatrix_crypto.dylib",
    }, macos_argv);

    const win_argv = buildCargoArgv(&buf, .windows, "x86_64-pc-windows-msvc", "release", "C:\\cache\\cargo");
    try expectArgvEqual(&.{
        "cargo",
        "rustc",
        "--quiet",
        "--locked",
        "--lib",
        "--profile",
        "release",
        "--target",
        "x86_64-pc-windows-msvc",
        "--target-dir",
        "C:\\cache\\cargo",
    }, win_argv);

    const dir = try artifactDirPath(allocator, "/cache/cargo", "x86_64-unknown-linux-gnu", "dev");
    defer allocator.free(dir);
    const expected_dir = "/cache/cargo" ++ std.fs.path.sep_str ++ "x86_64-unknown-linux-gnu" ++ std.fs.path.sep_str ++ "debug";
    try std.testing.expectEqualStrings(expected_dir, dir);
}

test "resolveTargetDir honors absolute CARGO_TARGET_DIR overrides and falls back to cache_root" {
    const allocator = std.testing.allocator;
    const default_expected = "/cache" ++ std.fs.path.sep_str ++ "matrix-crypto-cargo";

    for ([_]?[]const u8{ null, "", "relative/target" }) |override| {
        const resolved = try resolveTargetDir(allocator, "/cache", override);
        defer allocator.free(resolved);
        try std.testing.expectEqualStrings(default_expected, resolved);
    }

    const abs_override = if (builtin.os.tag == .windows) "C:\\shared\\cargo-target" else "/shared/cargo-target";
    const resolved = try resolveTargetDir(allocator, "/cache", abs_override);
    defer allocator.free(resolved);
    try std.testing.expectEqualStrings(abs_override, resolved);
}
