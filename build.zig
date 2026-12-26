//! The build of cigarra.
//!
//! - `zig build test` runs the tests, the lint and the format check.
//! - `zig build pebble-check` gets certificates from Pebble, Let's Encrypt's test server. It needs Go.
//! - `zig build step-ca-check` gets certificates from step-ca, a private certificate authority. It needs Go too.
//! - `zig build minio-check` keeps the certificates of Pebble in MinIO, a server with Amazon S3's API. It needs Go too.
//! - `zig build cloudflare-check` proves names to Pebble through a stand-in for Cloudflare. It needs Python 3 too.
//! - `zig build http-challenge-check` proves names to Pebble with files in MinIO. It needs Go and Python 3 too.
//! - `zig build dns-responder-check` asks the DNS responder with BIND's `dig`.
//! - `zig build boulder-check` gets certificates from Boulder, Let's Encrypt's own server, which must run already.
//! - `zig build lets-encrypt-check` gets a certificate from Let's Encrypt's staging environment, with a proof in a real
//!   zone of Cloudflare. It needs the settings that `test/lets_encrypt/lets_encrypt_check.sh` names.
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
    // With `rotor`, colibri's clients can join the reactor of a program. A program that uses colibri or rotor itself
    // asks for them with the same options, or Zig builds two of each.
    const colibri = b.dependency("colibri", .{ .target = target, .release = release, .rotor = true });
    const rotor = b.dependency("rotor", .{ .target = target, .release = release });
    const cocuyo = b.dependency("cocuyo", .{ .target = target, .release = release });
    const cigarra = b.addModule("cigarra", .{ .root_source_file = b.path("src/cigarra.zig"), .target = target, .optimize = optimize });
    cigarra.addImport("stdx", stdx.module("stdx"));
    cigarra.addImport("colibri", colibri.module("colibri"));
    cigarra.addImport("cocuyo", cocuyo.module("cocuyo"));
    cigarra.addImport("rotor", rotor.module("rotor"));

    // The rest is for cigarra alone: a program that depends on it fetches no tool.
    if (b.pkg_hash.len != 0) return;
    const test_step = b.step("test", "Run the tests, the lint and the format check");
    add_tests(b, test_step, cigarra, stdx.module("stdx"));
    cocuyo.module("cocuyo_rotor").addImport("rotor", rotor.module("rotor"));
    add_server_checks(b, cigarra, cocuyo.module("cocuyo_rotor"));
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

/// The checks against the ACME servers of other people. `test` leaves them out, because they need Go and the network.
fn add_server_checks(b: *std.Build, cigarra: *std.Build.Module, cocuyo_rotor: *std.Build.Module) void {
    const storage = b.createModule(.{ .root_source_file = b.path("test/storage.zig"), .target = cigarra.resolved_target, .optimize = cigarra.optimize });
    storage.addImport("cigarra", cigarra);
    const server = b.createModule(.{ .root_source_file = b.path("test/server/server.zig"), .target = cigarra.resolved_target, .optimize = cigarra.optimize });
    server.addImport("storage", storage);
    server.addImport("cigarra", cigarra);
    server.addImport("cocuyo_rotor", cocuyo_rotor);
    for ([_][]const u8{ "stdx", "colibri", "rotor" }) |name| server.addImport(name, cigarra.import_table.get(name).?);

    for ([_][3][]const u8{
        .{ "pebble", "pebble-check", "Get certificates from Pebble, Let's Encrypt's test server" },
        .{ "step_ca", "step-ca-check", "Get certificates from step-ca, a private certificate authority" },
        .{ "minio", "minio-check", "Keep the certificates of Pebble in MinIO, a server with Amazon S3's API" },
        .{ "cloudflare", "cloudflare-check", "Prove names to Pebble through a stand-in for Cloudflare's API and its name servers" },
        .{ "http_challenge", "http-challenge-check", "Prove names to Pebble with files in a public bucket of MinIO" },
        .{ "dns_responder", "dns-responder-check", "Ask the DNS responder with BIND's dig" },
        .{ "boulder", "boulder-check", "Get certificates from a Boulder that runs, Let's Encrypt's own server" },
        .{ "lets_encrypt", "lets-encrypt-check", "Get a certificate from Let's Encrypt's staging environment, through a real zone of Cloudflare" },
    }) |check| {
        const name, const step, const description = check;
        const module = b.createModule(.{ .root_source_file = b.path(b.fmt("test/{s}/{s}.zig", .{ name, name })), .target = cigarra.resolved_target, .optimize = cigarra.optimize, .link_libc = true });
        module.addImport("cigarra", cigarra);
        module.addImport("server", server);
        for ([_][]const u8{ "cocuyo", "colibri", "rotor" }) |library| module.addImport(library, cigarra.import_table.get(library).?);
        const run = b.addSystemCommand(&.{b.fmt("test/{s}/{s}_check.sh", .{ name, name })});
        run.addArtifactArg(b.addExecutable(.{ .name = name, .root_module = module }));
        run.setCwd(b.path("."));
        run.has_side_effects = true;
        b.step(step, description).dependOn(&run.step);
    }
}
