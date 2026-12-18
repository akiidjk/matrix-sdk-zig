const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const matrix = b.addModule("matrix", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const options = b.addOptions();
    options.addOption([]const u8, "version", @import("build.zig.zon").version);
    const metadata = options.createModule();
    matrix.addImport("package", metadata);
    const consumer = b.createModule(.{
        .root_source_file = b.path("tests/package.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "matrix", .module = matrix }},
    });
    consumer.addImport("expected", metadata);
    const check = b.step("check", "Check formatting and compile tests and examples");
    const fmt = b.addFmt(.{
        .paths = &.{ b.path("src"), b.path("sqlite"), b.path("tests"), b.path("examples"), b.path("build.zig"), b.path("build.zig.zon") },
        .check = true,
    });
    check.dependOn(&fmt.step);
    const test_step = b.step("test", "Run offline tests");
    const unit = b.addTest(.{ .root_module = matrix });
    const run_unit = b.addRunArtifact(unit);
    check.dependOn(&unit.step);
    test_step.dependOn(&run_unit.step);
    b.step("test-unit", "Run SDK unit tests").dependOn(&run_unit.step);
    const fuzz_filter = b.option([]const u8, "fuzz-filter", "Mutate only the fuzz test matching this name");
    const fuzz = b.addTest(.{
        .root_module = matrix,
        .use_llvm = true,
        .filters = if (fuzz_filter) |name| b.dupeStrings(&.{name}) else &.{},
    });
    b.step("fuzz", "Exercise parser corpus (use --fuzz=10000 to mutate)").dependOn(&b.addRunArtifact(fuzz).step);
    const tests = b.addTest(.{ .root_module = consumer });
    check.dependOn(&tests.step);
    test_step.dependOn(&b.addRunArtifact(tests).step);
    b.getInstallStep().dependOn(&tests.step);

    // Consumers opt in, so others neither download nor compile SQLite.
    const sqlite_enabled = b.option(bool, "sqlite", "Provide the matrix_sqlite module (default: only in this repository)") orelse
        b.isRoot();
    var sqlite_module: ?*std.Build.Module = null;
    // A null dependency makes the build runner fetch it and start over.
    if (sqlite_enabled) if (b.lazyDependency("sqlite", .{})) |sqlite| {
        const matrix_sqlite = b.addModule("matrix_sqlite", .{
            .root_source_file = b.path("sqlite/root.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "matrix", .module = matrix }},
        });
        sqlite_module = matrix_sqlite;
        matrix_sqlite.addCSourceFile(.{
            .file = sqlite.path("sqlite3.c"),
            .flags = &.{
                "-DSQLITE_THREADSAFE=2", // A connection must not be used by two threads at once.
                "-DSQLITE_DQS=0",
                "-DSQLITE_OMIT_LOAD_EXTENSION",
                "-DSQLITE_OMIT_DEPRECATED",
            },
        });
        const sqlite_tests = b.addTest(.{ .root_module = matrix_sqlite });
        check.dependOn(&sqlite_tests.step);
        const run_sqlite_tests = b.addRunArtifact(sqlite_tests);
        test_step.dependOn(&run_sqlite_tests.step);
        const test_sqlite = b.step("test-sqlite", "Run SQLite storage tests");
        test_sqlite.dependOn(&run_sqlite_tests.step);
        const both: []const std.Build.Module.Import = &.{ .{ .name = "matrix", .module = matrix }, .{ .name = "matrix_sqlite", .module = matrix_sqlite } };
        const store_tests = b.addTest(.{ .root_module = b.createModule(.{
            .root_source_file = b.path("tests/sqlite.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        }) });
        check.dependOn(&store_tests.step);
        const run_store_tests = b.addRunArtifact(store_tests);
        test_step.dependOn(&run_store_tests.step);
        test_sqlite.dependOn(&run_store_tests.step);

        const crash = b.addExecutable(.{ .name = "sqlite-crash", .root_module = b.createModule(.{
            .root_source_file = b.path("tests/sqlite_crash.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        }) });
        check.dependOn(&crash.step);
        const run_crash = b.addRunArtifact(crash);
        run_crash.addArtifactArg(crash);
        run_crash.expectExitCode(0);
        test_step.dependOn(&run_crash.step);
        test_sqlite.dependOn(&run_crash.step);

        const probe_module = b.createModule(.{
            .root_source_file = b.path("tests/synapse.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        });
        const probe_tests = b.addTest(.{ .root_module = probe_module });
        check.dependOn(&probe_tests.step);
        test_step.dependOn(&b.addRunArtifact(probe_tests).step);
        const probe = b.addExecutable(.{ .name = "synapse-probe", .root_module = probe_module });
        check.dependOn(&probe.step);
        const integration = b.addSystemCommand(&.{"sh"});
        integration.addFileArg(b.path("infra/synapse/check.sh"));
        integration.addArtifactArg(probe);
        const messaging = b.addExecutable(.{ .name = "synapse-messaging", .root_module = b.createModule(.{
            .root_source_file = b.path("tests/synapse_messaging.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "matrix", .module = matrix }},
        }) });
        check.dependOn(&messaging.step);
        integration.addArtifactArg(messaging);
        b.step("test-integration", "Check disposable Synapse and PostgreSQL").dependOn(&integration.step);
    };

    const examples = b.step("examples", "Compile SDK examples");
    check.dependOn(examples);
    const example_wiring: ExampleWiring = .{
        .b = b,
        .target = target,
        .optimize = optimize,
        .matrix = matrix,
        .examples = examples,
        .check = check,
        .test_step = test_step,
    };
    const discover_exe = example_wiring.add(.{
        .name = "example-discover",
        .source = "examples/discover.zig",
        .description = "Discover a Matrix homeserver (pass -- <server-name>)",
        .passthru_args = true,
    });
    if (sqlite_module) |module| _ = example_wiring.add(.{
        .name = "example-sync",
        .source = "examples/sync.zig",
        .description = "Save an account and print event counts (pass -- <homeserver-url> <user-id> <database>, token on stdin)",
        .sqlite = module,
        .passthru_args = true,
    });
    const event_exe = example_wiring.add(.{
        .name = "example-event",
        .source = "examples/event.zig",
        .description = "Run the offline synthetic event example",
    });

    const smoke_event = b.addRunArtifact(event_exe);
    smoke_event.expectStdOutEqual(
        \\event 0: type=m.room.message id=$msg1:example.org sender_server=example.org content=message(msgtype=m.notice)
        \\event 1: type=org.example.status id=$evt2:example.org sender_server=example.org content=unknown seq=1
        \\event 2: skipped (InvalidEvent)
        \\
    );
    smoke_event.expectStdErrEqual("");
    test_step.dependOn(&smoke_event.step);

    for ([_][]const u8{ "bad host", "@alice:example.org" }) |arg| {
        const smoke_discover_invalid = b.addRunArtifact(discover_exe);
        smoke_discover_invalid.addArg(arg);
        smoke_discover_invalid.expectExitCode(2);
        smoke_discover_invalid.expectStdOutEqual("");
        smoke_discover_invalid.expectStdErrEqual("error: invalid server name\n");
        test_step.dependOn(&smoke_discover_invalid.step);
    }
    const ci = b.step("ci", "Run all offline checks");
    ci.dependOn(check);
    ci.dependOn(test_step);
}

const ExampleWiring = struct {
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    matrix: *std.Build.Module,
    examples: *std.Build.Step,
    check: *std.Build.Step,
    test_step: *std.Build.Step,

    fn add(self: ExampleWiring, spec: struct {
        name: []const u8,
        source: []const u8,
        description: []const u8,
        passthru_args: bool = false,
        sqlite: ?*std.Build.Module = null,
    }) *std.Build.Step.Compile {
        const mod = self.b.createModule(.{
            .root_source_file = self.b.path(spec.source),
            .target = self.target,
            .optimize = self.optimize,
            .imports = &.{.{ .name = "matrix", .module = self.matrix }},
        });
        if (spec.sqlite) |module| mod.addImport("matrix_sqlite", module);
        const exe = self.b.addExecutable(.{
            .name = spec.name,
            .root_module = mod,
        });
        self.examples.dependOn(&exe.step);

        const run = self.b.addRunArtifact(exe);
        if (spec.passthru_args) run.addPassthruArgs();
        self.b.step(spec.name, spec.description).dependOn(&run.step);

        const example_tests = self.b.addTest(.{ .root_module = mod });
        self.check.dependOn(&example_tests.step);
        self.test_step.dependOn(&self.b.addRunArtifact(example_tests).step);
        return exe;
    }
};
