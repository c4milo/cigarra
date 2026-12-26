//! The build of cigarra.
//!
//! - `zig build test` runs the tests, the lint and the format check.
//! - `zig build pebble-check` gets certificates from Pebble, Let's Encrypt's test server. It needs Go.
//! - `zig build lint` scores cognitive complexity and runs the rules of tools/lint.zig.
//! - `zig build lint-commits` checks the commit messages that this branch adds.
//! - `zig build hooks` makes git run .githooks/pre-push, which runs `zig build pre-push`.
const std = @import("std");
const commits = @import("build/commits.zig");
const lint = @import("build/lint.zig");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // The tests run thousands of whole issuances, which take minutes in Debug. Every assertion stays on.
    const optimize = b.option(std.builtin.OptimizeMode, "optimize", "How to optimize (default: ReleaseSafe)") orelse .ReleaseSafe;
    const release = optimize != .Debug;
    const stdx = b.dependency("stdx", .{ .target = target, .release = release, .crypto = true });
    const colibri = b.dependency("colibri", .{ .target = target, .release = release });
    const cigarra = b.addModule("cigarra", .{ .root_source_file = b.path("src/cigarra.zig"), .target = target, .optimize = optimize });
    cigarra.addImport("stdx", stdx.module("stdx"));
    cigarra.addImport("colibri", colibri.module("colibri"));

    // The rest is for cigarra alone: a program that depends on it fetches no tool.
    if (b.pkg_hash.len != 0) return;
    const test_step = b.step("test", "Run the tests, the lint and the format check");
    add_tests(b, test_step, cigarra, stdx.module("stdx"));
    if (b.lazyDependency("rotor", .{ .target = target, .release = release })) |rotor| add_pebble_check(b, cigarra, rotor.module("rotor"));
    const pepegrillo = b.lazyDependency("pepegrillo", .{}) orelse return;
    const tools = lint.add(b, pepegrillo.module("pepegrillo"));
    commits.add_lint(b, tools.commit_lint);
    commits.add_hooks(b);
    test_step.dependOn(commits.add_hook_check(b, pepegrillo));
    test_step.dependOn(tools.step);
    b.step("pre-push", "Run the quick checks that .githooks/pre-push runs").dependOn(tools.step);
}

/// The tests of `src/`, and those of `test/`, which run whole issuances against a simulated authority.
fn add_tests(b: *std.Build, step: *std.Build.Step, cigarra: *std.Build.Module, stdx: *std.Build.Module) void {
    const filters = b.option([]const []const u8, "test-filter", "Run only the tests whose name has this text") orelse &.{};
    const units = b.addTest(.{ .name = "cigarra", .root_module = cigarra, .filters = filters });
    step.dependOn(&b.addRunArtifact(units).step);

    // Each file is a program of its own, so they run at the same time.
    for ([_][]const u8{ "issuances", "renewals", "copies", "troubles" }) |name| {
        const system = b.createModule(.{ .root_source_file = b.path(b.fmt("test/{s}.zig", .{name})), .target = cigarra.resolved_target, .optimize = cigarra.optimize });
        system.addImport("cigarra", cigarra);
        system.addImport("stdx", stdx);
        const program = b.addTest(.{ .name = name, .root_module = system, .filters = filters });
        step.dependOn(&b.addRunArtifact(program).step);
    }
}

/// The check against Pebble. `test` leaves it out, because it needs Go and the network.
fn add_pebble_check(b: *std.Build, cigarra: *std.Build.Module, rotor: *std.Build.Module) void {
    const module = b.createModule(.{ .root_source_file = b.path("test/pebble/pebble.zig"), .target = cigarra.resolved_target, .optimize = cigarra.optimize, .link_libc = true });
    const storage = b.createModule(.{ .root_source_file = b.path("test/storage.zig"), .target = cigarra.resolved_target, .optimize = cigarra.optimize });
    storage.addImport("cigarra", cigarra);
    module.addImport("cigarra", cigarra);
    module.addImport("storage", storage);
    module.addImport("rotor", rotor);
    for ([_][]const u8{ "stdx", "colibri" }) |name| module.addImport(name, cigarra.import_table.get(name).?);
    const run = b.addSystemCommand(&.{"test/pebble/pebble_check.sh"});
    run.addArtifactArg(b.addExecutable(.{ .name = "pebble", .root_module = module }));
    run.setCwd(b.path("."));
    run.has_side_effects = true;
    b.step("pebble-check", "Get certificates from Pebble, Let's Encrypt's test server").dependOn(&run.step);
}
