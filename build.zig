const std = @import("std");
const crypto_ffi = @import("crypto/build_ffi.zig");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const use_llvm = b.option(bool, "llvm", "Compile the tests with LLVM, whose debug information kcov can read");
    const matrix = b.addModule("matrix", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const options = b.addOptions();
    options.addOption([]const u8, "version", @import("build.zig.zon").version);
    const metadata = options.createModule();
    matrix.addImport("package", metadata);
    const matrix_bot = b.addModule("matrix_bot", .{
        .root_source_file = b.path("bot/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "matrix", .module = matrix }},
    });
    const consumer = b.createModule(.{
        .root_source_file = b.path("tests/package.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "matrix", .module = matrix }},
    });
    consumer.addImport("matrix_bot", matrix_bot);
    consumer.addImport("expected", metadata);
    const check = b.step("check", "Check formatting and compile tests and examples");
    const fmt = b.addFmt(.{
        .paths = &.{ b.path("src"), b.path("bot"), b.path("sqlite"), b.path("crypto"), b.path("tests"), b.path("examples"), b.path("bench"), b.path("build.zig"), b.path("build.zig.zon") },
        .check = true,
    });
    check.dependOn(&fmt.step);
    const test_step = b.step("test", "Run offline tests");
    const unit = b.addTest(.{ .use_llvm = use_llvm, .root_module = matrix });
    const run_unit = b.addRunArtifact(unit);
    check.dependOn(&unit.step);
    test_step.dependOn(&run_unit.step);
    b.step("test-unit", "Run SDK unit tests").dependOn(&run_unit.step);
    const fuzz_filter = b.option([]const u8, "fuzz-filter", "Mutate only the fuzz test matching this name");
    const fuzz_step = b.step("fuzz", "Exercise parser corpus (use --fuzz=10000 to mutate)");
    // Zig requires distinct files for the matrix and command test modules.
    const fuzz_helper = b.createModule(.{ .root_source_file = b.addWriteFiles().addCopyFile(b.path("src/fuzz_input.zig"), "fuzz_input.zig") });
    const command_tests = b.createModule(.{
        .root_source_file = b.path("bot/commands.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{ .{ .name = "matrix", .module = matrix }, .{ .name = "fuzz", .module = fuzz_helper } },
    });
    for ([_]*std.Build.Module{ matrix, command_tests }) |module| {
        const fuzz = b.addTest(.{
            .root_module = module,
            .use_llvm = true,
            .filters = if (fuzz_filter) |name| b.dupeStrings(&.{name}) else &.{},
        });
        fuzz_step.dependOn(&b.addRunArtifact(fuzz).step);
    }
    const command_unit = b.addTest(.{ .use_llvm = use_llvm, .root_module = command_tests });
    check.dependOn(&command_unit.step);
    const run_command_unit = b.addRunArtifact(command_unit);
    test_step.dependOn(&run_command_unit.step);
    b.step("test-bot-commands", "Run tests of the bot command parser").dependOn(&run_command_unit.step);
    const tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = consumer });
    check.dependOn(&tests.step);
    test_step.dependOn(&b.addRunArtifact(tests).step);
    b.getInstallStep().dependOn(&tests.step);

    const build_ffi_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
        .root_source_file = b.path("crypto/build_ffi.zig"),
        .target = b.graph.host,
        .optimize = optimize,
    }) });
    check.dependOn(&build_ffi_tests.step);
    test_step.dependOn(&b.addRunArtifact(build_ffi_tests).step);

    // Consumers opt in, so others neither download nor compile SQLite.
    const sqlite_enabled = b.option(bool, "sqlite", "Provide the matrix_sqlite module (default: only in this repository)") orelse
        b.isRoot();
    var sqlite_module: ?*std.Build.Module = null;
    const bench = b.step("bench", "Measure offline costs (use -Doptimize=ReleaseSafe, and -Dcrypto=true for crypto)");
    var run_core_bench: ?*std.Build.Step = null;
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
        const sqlite_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = matrix_sqlite });
        check.dependOn(&sqlite_tests.step);
        const run_sqlite_tests = b.addRunArtifact(sqlite_tests);
        test_step.dependOn(&run_sqlite_tests.step);
        const test_sqlite = b.step("test-sqlite", "Run SQLite storage tests");
        test_sqlite.dependOn(&run_sqlite_tests.step);
        const both: []const std.Build.Module.Import = &.{ .{ .name = "matrix", .module = matrix }, .{ .name = "matrix_sqlite", .module = matrix_sqlite } };
        const store_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
            .root_source_file = b.path("tests/sqlite.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        }) });
        check.dependOn(&store_tests.step);
        const run_store_tests = b.addRunArtifact(store_tests);
        test_step.dependOn(&run_store_tests.step);
        test_sqlite.dependOn(&run_store_tests.step);

        const recovery_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
            .root_source_file = b.path("tests/bot_recovery.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{ both[0], both[1], .{ .name = "matrix_bot", .module = matrix_bot } },
        }) });
        check.dependOn(&recovery_tests.step);
        const run_recovery_tests = b.addRunArtifact(recovery_tests);
        test_step.dependOn(&run_recovery_tests.step);
        b.step("test-bot-recovery", "Run bot tests with a SQLite database").dependOn(&run_recovery_tests.step);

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

        const power_loss = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
            .root_source_file = b.path("tests/sqlite_power_loss.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        }) });
        check.dependOn(&power_loss.step);
        const run_power_loss = b.addRunArtifact(power_loss);
        test_step.dependOn(&run_power_loss.step);
        test_sqlite.dependOn(&run_power_loss.step);

        const core_bench = b.addExecutable(.{ .name = "bench", .root_module = b.createModule(.{
            .root_source_file = b.path("bench/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        }) });
        check.dependOn(&core_bench.step);
        const run_bench = b.addRunArtifact(core_bench);
        run_bench.has_side_effects = true;
        bench.dependOn(&run_bench.step);
        run_core_bench = &run_bench.step;

        const probe_module = b.createModule(.{
            .root_source_file = b.path("tests/synapse.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        });
        const probe_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = probe_module });
        check.dependOn(&probe_tests.step);
        test_step.dependOn(&b.addRunArtifact(probe_tests).step);
        const synapse_accounts = accountsModule(b, "matrix.test", "alice", "bob");
        const probe = b.addExecutable(.{ .name = "synapse-probe", .root_module = probe_module });
        check.dependOn(&probe.step);
        const integration = b.addSystemCommand(&.{"sh"});
        integration.addFileArg(b.path("infra/synapse/check.sh"));
        integration.addArtifactArg(probe);
        for (synapse_probes) |scenario| {
            const exe = b.addExecutable(.{ .name = scenario[0], .root_module = b.createModule(.{
                .root_source_file = b.path(scenario[1]),
                .target = target,
                .optimize = optimize,
                .imports = &.{ both[0], both[1], .{ .name = "accounts", .module = synapse_accounts } },
            }) });
            check.dependOn(&exe.step);
            integration.addArtifactArg(exe);
        }
        b.step("test-integration", "Check disposable Synapse and PostgreSQL").dependOn(&integration.step);

        const oauth_exe = b.addExecutable(.{ .name = "synapse-oauth", .root_module = b.createModule(.{
            .root_source_file = b.path("tests/synapse_oauth.zig"),
            .target = target,
            .optimize = optimize,
            .imports = both,
        }) });
        check.dependOn(&oauth_exe.step);
        const oauth = b.addSystemCommand(&.{"sh"});
        oauth.addFileArg(b.path("infra/oauth/check.sh"));
        oauth.addArtifactArg(oauth_exe);
        b.step("test-oauth", "Sign in at a disposable Matrix Authentication Service").dependOn(&oauth.step);
    };

    const live_step = b.step("test-live", "Run the Synapse probes against a real server with two disposable accounts");
    const live_server = b.option([]const u8, "live-server", "Server name for test-live");
    const crypto_enabled = b.option(bool, "crypto", "Provide the optional matrix_crypto module") orelse false;
    if (live_server == null or !crypto_enabled or !sqlite_enabled) {
        live_step.dependOn(&b.addFail("test-live needs SQLite, -Dcrypto=true, -Dlive-server=<name> and -Dlive-users=<name>,<name>").step);
    }
    const examples = b.step("examples", "Compile SDK examples");
    check.dependOn(examples);
    if (crypto_enabled) {
        addCrypto(b, target, optimize, use_llvm, matrix, matrix_bot, sqlite_module, check, test_step, examples, bench, run_core_bench, live_step, live_server);
    }

    const example_wiring: ExampleWiring = .{
        .b = b,
        .target = target,
        .optimize = optimize,
        .use_llvm = use_llvm,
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
    _ = example_wiring.add(.{
        .name = "example-bot-ping",
        .source = "examples/bot_ping.zig",
        .description = "Run a small command bot in memory (pass -- <homeserver-url> <user-id>, token on stdin)",
        .bot = matrix_bot,
        .passthru_args = true,
    });
    if (sqlite_module) |module| {
        _ = example_wiring.add(.{
            .name = "example-sync",
            .source = "examples/sync.zig",
            .description = "Save an account and print event counts (pass -- <homeserver-url> <user-id> <database>, token on stdin)",
            .sqlite = module,
            .passthru_args = true,
        });
        _ = example_wiring.add(.{
            .name = "example-bot-echo",
            .source = "examples/bot_echo.zig",
            .description = "Run a bot that repeats messages (pass -- <homeserver-url> <database> [<user-id>... | <server-name>], token on stdin)",
            .sqlite = module,
            .bot = matrix_bot,
            .passthru_args = true,
        });
        _ = example_wiring.add(.{
            .name = "example-bot-team",
            .source = "examples/bot_team.zig",
            .description = "Run a bot with rooms, notes and reminders (pass -- <homeserver-url> <database> <admin-user-id>, token on stdin)",
            .sqlite = module,
            .bot = matrix_bot,
            .passthru_args = true,
        });
    }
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

fn addCrypto(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    use_llvm: ?bool,
    matrix: *std.Build.Module,
    matrix_bot: *std.Build.Module,
    sqlite_module: ?*std.Build.Module,
    check: *std.Build.Step,
    test_step: *std.Build.Step,
    examples: *std.Build.Step,
    bench: *std.Build.Step,
    run_core_bench: ?*std.Build.Step,
    live_step: *std.Build.Step,
    live_server: ?[]const u8,
) void {
    const test_crypto = b.step("test-crypto", "Run the offline crypto ABI and client tests");
    const spec = crypto_ffi.resolveTarget(b.graph.host.result, target.result) orelse {
        const fail = b.addFail(crypto_ffi.unsupported_target_message);
        check.dependOn(&fail.step);
        test_step.dependOn(&fail.step);
        examples.dependOn(&fail.step);
        test_crypto.dependOn(&fail.step);
        b.getInstallStep().dependOn(&fail.step);
        return;
    };

    const build_ffi = b.addExecutable(.{
        .name = "build-matrix-crypto-ffi",
        .root_module = b.createModule(.{
            .root_source_file = b.path("crypto/build_ffi.zig"),
            .target = b.graph.host,
            .optimize = .debug,
        }),
    });
    const cargo = b.addRunArtifact(build_ffi);
    cargo.setName("build matrix_crypto with Cargo");
    cargo.setCwd(b.path("crypto/ffi"));
    cargo.addArg(@tagName(spec.platform));
    cargo.addArg(spec.rust_target);
    cargo.addArg(if (optimize == .debug) "dev" else "release");
    cargo.addDirectoryArg2(.cache_root, .{ .make_absolute = true });
    const library = cargo.addOutputFileArg2(spec.library_name, .{ .make_absolute = true });
    const import_library = if (spec.import_library_name) |name|
        cargo.addOutputFileArg2(name, .{ .make_absolute = true })
    else
        null;
    for ([_][]const u8{
        "crypto/ffi/Cargo.toml",
        "crypto/ffi/Cargo.lock",
        "crypto/ffi/rust-toolchain.toml",
        "crypto/ffi/src/backup.rs",
        "crypto/ffi/src/lib.rs",
        "crypto/ffi/src/requests.rs",
        "crypto/ffi/src/verification.rs",
        "crypto/ffi/vendor/matrix-sdk-sqlite/Cargo.toml",
        "crypto/ffi/vendor/matrix-sdk-sqlite/src/crypto_store.rs",
    }) |path| cargo.addFileInput(b.path(path));

    const matrix_crypto = b.addModule("matrix_crypto", .{
        .root_source_file = b.path("crypto/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "matrix", .module = matrix }},
    });
    matrix_crypto.addObjectFile(import_library orelse library);
    for (spec.rpaths) |rpath| matrix_crypto.addRPathSpecial(rpath);
    b.addNamedLazyPath("matrix_crypto_library", library);
    if (import_library) |import_lib| {
        b.addNamedLazyPath("matrix_crypto_import_library", import_lib);
        b.getInstallStep().dependOn(&b.addInstallLibFile(import_lib, spec.import_library_name.?).step);
    }
    if (spec.install_in_bin) {
        b.getInstallStep().dependOn(&b.addInstallBinFile(library, spec.library_name).step);
    } else {
        b.getInstallStep().dependOn(&b.addInstallLibFile(library, spec.library_name).step);
    }
    b.getInstallStep().dependOn(&b.addInstallHeaderFile(b.path("crypto/include/matrix_crypto.h"), "matrix_crypto.h").step);

    const exe_ext = target.result.exeFileExt();
    const tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
        .root_source_file = b.path("tests/crypto.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "matrix_crypto", .module = matrix_crypto }},
    }) });
    check.dependOn(&tests.step);
    const test_files = b.addWriteFiles();
    _ = test_files.addCopyFile(library, spec.library_name);
    const run = b.addRunFile(test_files.addCopyFile(tests.getEmittedBin(), b.fmt("test-crypto{s}", .{exe_ext})));
    run.enableTestRunnerMode();
    test_crypto.dependOn(&run.step);
    test_step.dependOn(&run.step);

    for ([_][2][]const u8{
        .{ "test-crypto-client", "tests/crypto_client.zig" },
        .{ "test-crypto-verification", "tests/crypto_verification.zig" },
        .{ "test-crypto-outbox", "tests/crypto_outbox.zig" },
        .{ "test-crypto-backup", "tests/crypto_backup.zig" },
    }) |suite| {
        const client_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
            .root_source_file = b.path(suite[1]),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "matrix", .module = matrix },
                .{ .name = "matrix_crypto", .module = matrix_crypto },
            },
        }) });
        check.dependOn(&client_tests.step);
        const run_client = b.addRunFile(test_files.addCopyFile(client_tests.getEmittedBin(), b.fmt("{s}{s}", .{ suite[0], exe_ext })));
        run_client.enableTestRunnerMode();
        test_crypto.dependOn(&run_client.step);
        test_step.dependOn(&run_client.step);
    }

    const crypto_bench = b.addExecutable(.{ .name = "bench-crypto", .root_module = b.createModule(.{
        .root_source_file = b.path("bench/crypto.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "matrix_crypto", .module = matrix_crypto }},
    }) });
    check.dependOn(&crypto_bench.step);
    const run_bench = b.addRunFile(test_files.addCopyFile(crypto_bench.getEmittedBin(), b.fmt("bench-crypto{s}", .{exe_ext})));
    run_bench.has_side_effects = true;
    // Never at the same time, which would disturb both.
    if (run_core_bench) |step| run_bench.step.dependOn(step);
    bench.dependOn(&run_bench.step);

    if (sqlite_module) |sqlite| {
        const replay_sqlite_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
            .root_source_file = b.path("tests/crypto_replay_sqlite.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "matrix", .module = matrix },
                .{ .name = "matrix_sqlite", .module = sqlite },
                .{ .name = "matrix_crypto", .module = matrix_crypto },
            },
        }) });
        check.dependOn(&replay_sqlite_tests.step);
        const run_replay_sqlite = b.addRunFile(test_files.addCopyFile(replay_sqlite_tests.getEmittedBin(), b.fmt("test-crypto-replay-sqlite{s}", .{exe_ext})));
        run_replay_sqlite.enableTestRunnerMode();
        test_crypto.dependOn(&run_replay_sqlite.step);
        test_step.dependOn(&run_replay_sqlite.step);

        const bot_tests = b.addTest(.{ .use_llvm = use_llvm, .root_module = b.createModule(.{
            .root_source_file = b.path("tests/bot_encryption.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "matrix", .module = matrix },
                .{ .name = "matrix_bot", .module = matrix_bot },
                .{ .name = "matrix_sqlite", .module = sqlite },
                .{ .name = "matrix_crypto", .module = matrix_crypto },
            },
        }) });
        check.dependOn(&bot_tests.step);
        const run_bot_tests = b.addRunFile(test_files.addCopyFile(bot_tests.getEmittedBin(), b.fmt("test-bot-encryption{s}", .{exe_ext})));
        run_bot_tests.enableTestRunnerMode();
        test_crypto.dependOn(&run_bot_tests.step);
        test_step.dependOn(&run_bot_tests.step);
        b.step("test-bot-encryption", "Run bot tests in encrypted rooms").dependOn(&run_bot_tests.step);

        const team_bot = b.addExecutable(.{ .name = "example-bot-team-encrypted", .root_module = b.createModule(.{
            .root_source_file = b.path("examples/bot_team_encrypted.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "matrix_bot", .module = matrix_bot },
                .{ .name = "matrix_sqlite", .module = sqlite },
                .{ .name = "matrix_crypto", .module = matrix_crypto },
            },
        }) });
        examples.dependOn(&team_bot.step);
        const run_team_bot = b.addRunFile(test_files.addCopyFile(team_bot.getEmittedBin(), b.fmt("example-bot-team-encrypted{s}", .{exe_ext})));
        run_team_bot.addPassthruArgs();
        b.step("example-bot-team-encrypted", "Run the team bot in encrypted rooms (needs -Dcrypto=true, without arguments it prints its usage)").dependOn(&run_team_bot.step);

        const integration = b.addSystemCommand(&.{"sh"});
        integration.addFileArg(b.path("infra/synapse/check_crypto.sh"));
        const synapse_accounts = accountsModule(b, "matrix.test", "alice", "bob");
        for (synapse_crypto_probes) |probe| {
            const exe = b.addExecutable(.{ .name = probe[0], .root_module = b.createModule(.{
                .root_source_file = b.path(probe[1]),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "matrix", .module = matrix },
                    .{ .name = "matrix_bot", .module = matrix_bot },
                    .{ .name = "matrix_sqlite", .module = sqlite },
                    .{ .name = "matrix_crypto", .module = matrix_crypto },
                    .{ .name = "accounts", .module = synapse_accounts },
                },
            }) });
            check.dependOn(&exe.step);
            const file = test_files.addCopyFile(exe.getEmittedBin(), b.fmt("{s}{s}", .{ probe[0], exe_ext }));
            integration.addFileArg(file);
            if (std.mem.eql(u8, probe[0], "synapse-crypto-bot")) {
                const local = b.addSystemCommand(&.{"sh"});
                local.addFileArg(b.path("tests/support/bot_live.sh"));
                local.addFileArg(file);
                // Shows progress while it runs.
                local.stdio = .inherit;
                b.step("test-bot-live", "Run a bot on disposable Synapse and Tuwunel servers without Docker").dependOn(&local.step);
            }
        }
        const soak_exe = b.addExecutable(.{ .name = "synapse-soak", .root_module = b.createModule(.{
            .root_source_file = b.path("tests/synapse_soak.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "matrix", .module = matrix },
                .{ .name = "matrix_sqlite", .module = sqlite },
                .{ .name = "matrix_crypto", .module = matrix_crypto },
            },
        }) });
        check.dependOn(&soak_exe.step);
        const soak = b.addSystemCommand(&.{"sh"});
        soak.addFileArg(b.path("infra/synapse/soak.sh"));
        soak.addFileArg(test_files.addCopyFile(soak_exe.getEmittedBin(), b.fmt("synapse-soak{s}", .{exe_ext})));
        // Shows progress while it runs.
        soak.stdio = .inherit;
        b.step("soak", "Exchange encrypted messages for hours while Synapse fails now and then").dependOn(&soak.step);
        b.step("test-integration-crypto", "Check E2EE exchange against disposable Synapse and PostgreSQL").dependOn(&integration.step);

        const server = live_server orelse return;
        const users = b.option([]const u8, "live-users", "Names of the two accounts for test-live, separated by a comma") orelse {
            live_step.dependOn(&b.addFail("test-live needs -Dlive-users=<name>,<name>").step);
            return;
        };
        const comma = std.mem.findScalar(u8, users, ',') orelse users.len;
        const live_accounts = accountsModule(b, server, users[0..comma], users[@min(comma + 1, users.len)..]);
        const live = b.addSystemCommand(&.{"sh"});
        live.addFileArg(b.path("infra/live.sh"));
        live.stdio = .inherit;
        for ([_][2][]const u8{.{ "live", "tests/live.zig" }} ++ synapse_probes ++ synapse_crypto_probes) |probe| {
            const exe = b.addExecutable(.{ .name = probe[0], .root_module = b.createModule(.{
                .root_source_file = b.path(probe[1]),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "matrix", .module = matrix },
                    .{ .name = "matrix_bot", .module = matrix_bot },
                    .{ .name = "matrix_sqlite", .module = sqlite },
                    .{ .name = "matrix_crypto", .module = matrix_crypto },
                    .{ .name = "accounts", .module = live_accounts },
                },
            }) });
            live.addFileArg(test_files.addCopyFile(exe.getEmittedBin(), b.fmt("live-{s}{s}", .{ probe[0], exe_ext })));
        }
        live_step.dependOn(&live.step);
    }
}

const ExampleWiring = struct {
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    use_llvm: ?bool,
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
        bot: ?*std.Build.Module = null,
    }) *std.Build.Step.Compile {
        const mod = self.b.createModule(.{
            .root_source_file = self.b.path(spec.source),
            .target = self.target,
            .optimize = self.optimize,
            .imports = &.{.{ .name = "matrix", .module = self.matrix }},
        });
        if (spec.sqlite) |module| mod.addImport("matrix_sqlite", module);
        if (spec.bot) |module| mod.addImport("matrix_bot", module);
        const exe = self.b.addExecutable(.{
            .name = spec.name,
            .root_module = mod,
        });
        self.examples.dependOn(&exe.step);

        const run = self.b.addRunArtifact(exe);
        if (spec.passthru_args) run.addPassthruArgs();
        self.b.step(spec.name, spec.description).dependOn(&run.step);

        const example_tests = self.b.addTest(.{ .use_llvm = self.use_llvm, .root_module = mod });
        self.check.dependOn(&example_tests.step);
        self.test_step.dependOn(&self.b.addRunArtifact(example_tests).step);
        return exe;
    }
};

const synapse_probes = [_][2][]const u8{
    .{ "synapse-messaging", "tests/synapse_messaging.zig" },
    .{ "synapse-rooms", "tests/synapse_rooms.zig" },
    .{ "synapse-media", "tests/synapse_media.zig" },
    .{ "synapse-relations", "tests/synapse_relations.zig" },
    .{ "synapse-communities", "tests/synapse_communities.zig" },
    .{ "synapse-advanced", "tests/synapse_advanced.zig" },
};
const synapse_crypto_probes = [_][2][]const u8{
    .{ "synapse-crypto", "tests/synapse_crypto.zig" },
    .{ "synapse-crypto-verification", "tests/synapse_crypto_verification.zig" },
    .{ "synapse-crypto-replay", "tests/synapse_crypto_replay.zig" },
    .{ "synapse-crypto-backup", "tests/synapse_crypto_backup.zig" },
    .{ "synapse-crypto-media", "tests/synapse_crypto_media.zig" },
    .{ "synapse-crypto-relations", "tests/synapse_crypto_relations.zig" },
    .{ "synapse-crypto-bot", "tests/synapse_crypto_bot.zig" },
};

/// Tells the probes which accounts to use.
fn accountsModule(b: *std.Build, server: []const u8, alice: []const u8, bob: []const u8) *std.Build.Module {
    const options = b.addOptions();
    options.addOption([]const u8, "server", server);
    // Behavior that the specification leaves open is checked only against the pinned Synapse.
    options.addOption(bool, "is_synapse", std.mem.eql(u8, server, "matrix.test"));
    options.addOption([]const u8, "alice", alice);
    options.addOption([]const u8, "bob", bob);
    options.addOption([]const u8, "alice_id", b.fmt("@{s}:{s}", .{ alice, server }));
    options.addOption([]const u8, "bob_id", b.fmt("@{s}:{s}", .{ bob, server }));
    return options.createModule();
}
