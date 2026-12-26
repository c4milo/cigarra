//! The build of cigarra.
//!
//! - `zig build test` runs the tests, the lint and the format check.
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
    const stdx = b.dependency("stdx", .{ .target = target, .release = optimize != .Debug, .crypto = true });
    const cigarra = b.addModule("cigarra", .{ .root_source_file = b.path("src/cigarra.zig"), .target = target, .optimize = optimize });
    cigarra.addImport("stdx", stdx.module("stdx"));

    // The rest is for cigarra alone: a program that depends on it fetches no tool.
    if (b.pkg_hash.len != 0) return;
    const test_step = b.step("test", "Run the tests, the lint and the format check");
    add_tests(b, test_step, cigarra, stdx.module("stdx"));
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
