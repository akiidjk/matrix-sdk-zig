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
    const check = b.step("check", "Check formatting and compile the package tests");
    const fmt = b.addFmt(.{ .paths = &.{ b.path("src"), b.path("tests"), b.path("build.zig"), b.path("build.zig.zon") }, .check = true });
    check.dependOn(&fmt.step);
    const test_step = b.step("test", "Run offline tests");
    const unit = b.addTest(.{ .root_module = matrix });
    const run_unit = b.addRunArtifact(unit);
    check.dependOn(&unit.step);
    test_step.dependOn(&run_unit.step);
    b.step("test-unit", "Run SDK unit tests").dependOn(&run_unit.step);
    const fuzz = b.addTest(.{ .root_module = matrix, .use_llvm = true });
    b.step("fuzz", "Exercise parser corpus (use --fuzz=10000 to mutate)").dependOn(&b.addRunArtifact(fuzz).step);
    const tests = b.addTest(.{ .root_module = consumer });
    check.dependOn(&tests.step);
    test_step.dependOn(&b.addRunArtifact(tests).step);
    b.getInstallStep().dependOn(&tests.step);
    const integration = b.addSystemCommand(&.{"sh"});
    integration.addFileArg(b.path("infra/synapse/check.sh"));
    const probe = b.addExecutable(.{
        .name = "synapse-probe",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/synapse.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "matrix", .module = matrix }},
        }),
    });
    check.dependOn(&probe.step);
    integration.addArtifactArg(probe);
    b.step("test-integration", "Check disposable Synapse and PostgreSQL").dependOn(&integration.step);
    const ci = b.step("ci", "Run all offline checks");
    ci.dependOn(check);
    ci.dependOn(test_step);
}
