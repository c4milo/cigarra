//! A program that keeps certificates valid, with a real ACME server that a script started. The storage is the
//! simulated one. `pebble-challtestsrv` gives the proofs to the server.
const std = @import("std");
const cigarra = @import("cigarra");
const colibri = @import("colibri");
const stdx = @import("stdx");
const storage_module = @import("storage");
const client_host = @import("client_host.zig");
const ChallengeServer = @import("challenge_server.zig").ChallengeServer;

const AuthorityClient = cigarra.authority.Client;
const Renewer = cigarra.Renewer;
const Time = cigarra.time.Time;

const storage_key: cigarra.StorageKey = @splat(1);
const account_storage_key: cigarra.StorageKey = @splat(2);
pub const loopback: colibri.client.Address = .init(&.{ 127, 0, 0, 1 }, 0);
/// A pass waits this long at most, and one scenario has at most so many.
const pass_wait_ns_max = 100 * std.time.ns_per_ms;
const passes_max = 20_000;

const Random = struct {
    io: std.Io,

    fn fill(random: *Random, bytes: []u8) void {
        random.io.randomSecure(bytes) catch |err| std.debug.panic("no random bytes: {t}", .{err});
    }
};

/// The ACME server.
pub const Server = struct {
    /// What the lines that a test writes begin with.
    name: []const u8,
    directory_url: []const u8,
    /// Where the server is, and `pebble-challtestsrv` beside it.
    address: colibri.client.Address = loopback,
};

pub const Wanted = struct {
    name: []const u8,
    challenge: cigarra.challenge.Kind = .dns_01,
    profile: ?[]const u8 = null,
};

pub const World = struct {
    io: std.Io,
    random: Random,
    server: Server,
    crypto: stdx.crypto.Context,
    trusted: []const colibri.tls.Anchor,
    storage: storage_module.Storage,
    loop: client_host.Loop,
    authority: AuthorityClient,
    authority_host: client_host.Host,
    challenges: ChallengeServer,
    challenges_host: client_host.Host,
    renewer: Renewer,
    /// What the test adds to the wall clock, to come to a renewal.
    skipped_ms: Time,
    requests: usize,

    /// The first argument of the program is the file with the certificate authority of the server's own certificate.
    pub fn init(world: *World, process: std.process.Init, server: *const Server) !void {
        const arena = process.arena.allocator();
        const arguments = try process.minimal.args.toSlice(arena);
        const file = try std.Io.Dir.cwd().readFileAlloc(process.io, arguments[1], arena, .limited(64 * 1024));
        world.random = .{ .io = process.io };
        world.io = process.io;
        world.server = server.*;
        world.crypto = stdx.crypto.init(.detect(), .init(&world.random, Random.fill));
        world.trusted = try colibri.tls.pem.anchors(file, try arena.alloc(u8, file.len), try arena.alloc(colibri.tls.Anchor, 4));
        world.storage = .{ .arena = arena };
        world.skipped_ms = 0;
        world.requests = 0;
        try world.loop.init();
        try world.challenges.init(&world.server.address, 8055, world.crypto.features, world.loop.now_ns());
        world.challenges_host = .{ .client = &world.challenges.http, .sockets = .{ .loop = &world.loop, .client_number = 1 } };
    }

    fn unix_ms(world: *const World) Time {
        return std.Io.Clock.real.now(world.io).toMilliseconds();
    }

    pub fn now(world: *const World) Time {
        return world.unix_ms() + world.skipped_ms;
    }

    pub fn connect(world: *World, url: []const u8) !void {
        try world.authority.init(&.{
            .crypto = world.crypto,
            .directory_url = url,
            .addresses = (&world.server.address)[0..1],
            .trusted = world.trusted,
            .user_agent = "cigarra-test/1",
            .unix_seconds = @intCast(@divFloor(world.unix_ms(), 1_000)),
            .now_ns = world.loop.now_ns(),
        });
        world.authority_host = .{ .client = &world.authority.http, .sockets = .{ .loop = &world.loop, .client_number = 0 } };
    }

    pub fn disconnect(world: *World) !void {
        world.authority.http.shutdown();
        for (0..passes_max) |_| {
            if (world.authority.http.stopped()) return world.authority.deinit();
            try world.pass();
        }
        return error.TooManyPasses;
    }

    pub fn pass(world: *World) !void {
        const loop = &world.loop;
        const wait_ns = world.challenges_host.turn(world.authority_host.turn(pass_wait_ns_max));
        const count = try loop.rotor.tick(&loop.events, wait_ns);
        for (loop.events[0..count]) |event| switch (client_host.Tag.of(event).client) {
            0 => world.authority_host.complete(event),
            1 => world.challenges_host.complete(event),
            else => unreachable,
        };
    }

    pub fn wait_for_answer(world: *World) !cigarra.authority.Answer {
        for (0..passes_max) |_| {
            if (world.authority.take_answer(world.loop.now_ns())) |answer| return answer;
            try world.pass();
        }
        return error.TooManyPasses;
    }

    fn wait_for_challenge_server(world: *World) !bool {
        for (0..passes_max) |_| {
            if (world.challenges.answer()) |is_done| return is_done;
            try world.pass();
        }
        return error.TooManyPasses;
    }

    /// Gets a certificate, and its renewal `renews_after` it.
    pub fn get_and_renew(world: *World, wanted: *const Wanted, renews_after: Time) !void {
        try world.connect(world.server.directory_url);
        try world.start_renewer(wanted);
        defer world.renewer.deinit();
        world.requests = 0;
        const first_end = try world.get_certificate(wanted.name, 1);
        const first_requests = world.requests;
        world.skipped_ms = renews_after;
        if (try world.get_certificate(wanted.name, 2) < first_end) return error.NotRenewed;
        if (world.authority_host.sockets.opened != 1) return error.ConnectionNotKept;
        try world.disconnect();
        std.debug.print("{s}: {s} with {t} and the profile {s}: {d} requests, and its renewal with {d}\n", .{
            world.server.name, wanted.name, wanted.challenge, wanted.profile orelse "-", first_requests, world.requests - first_requests,
        });
    }

    fn get_certificate(world: *World, name: []const u8, number: u64) !Time {
        const rest = try world.run_renewer(false);
        const report = world.renewer.report(world.now());
        if (rest.trouble != null or report.reason != null or rest.until < world.now()) return error.RestUnexpected;
        return world.read_certificate(name, number);
    }

    /// Publishes a wrong proof, and expects that the server refuses it and that the renewer counts it.
    pub fn expect_wrong_proof_refused(world: *World, wanted: *const Wanted) !void {
        try world.connect(world.server.directory_url);
        try world.start_renewer(wanted);
        defer world.renewer.deinit();
        const rest = try world.run_renewer(true);
        const report = world.renewer.report(world.now());
        if (report.reason != .challenge_failed or report.failures != 1 or report.not_after != null) return error.FailureNotCounted;
        if (rest.until < world.now() + 50 * cigarra.time.second_ms) return error.RestTooShort;
        try world.disconnect();
        std.debug.print("{s}: a wrong proof is refused\n", .{world.server.name});
    }

    pub fn start_renewer(world: *World, wanted: *const Wanted) !void {
        try world.renewer.init(&.{
            .crypto = &world.crypto,
            .directory_url = world.server.directory_url,
            .name = wanted.name,
            .owner = "test",
            .challenge = wanted.challenge,
            .profile = wanted.profile,
            .agrees_to_terms = true,
            .storage_key = &storage_key,
            .account_storage_key = &account_storage_key,
        });
    }

    /// Does what the renewer asks, until it rests.
    pub fn run_renewer(world: *World, is_careless: bool) !cigarra.renewer.Rest {
        for (0..passes_max) |_| switch (world.renewer.next(world.now())) {
            .rest => |rest| return rest,
            .wait => |until| while (world.now() < until) try world.pass(),
            .send => |request| try world.do_send(&request),
            .publish => |proof| try world.do_publish(proof, if (is_careless) "wrong" else proof.content.slice()),
            .remove => |proof| try world.do_remove(proof),
            .read => |path| try world.do_read(path),
            .write => |write| try world.do_write(&write),
        };
        return error.TooManySteps;
    }

    fn do_publish(world: *World, proof: *const cigarra.challenge.Proof, content: []const u8) !void {
        try world.challenges.publish(proof, content);
        if (try world.wait_for_challenge_server()) world.renewer.published() else world.renewer.unpublished();
    }

    fn do_remove(world: *World, proof: *const cigarra.challenge.Proof) !void {
        try world.challenges.remove(proof);
        if (!try world.wait_for_challenge_server()) return error.ProofStays;
        world.renewer.removed();
    }

    fn do_read(world: *World, path: []const u8) !void {
        switch (try world.storage.read(path)) {
            .found => |found| world.renewer.found(found.body, found.version, world.now()),
            .absent => world.renewer.absent(world.now()),
            .unread => unreachable, // The storage has no fault here.
        }
    }

    fn do_write(world: *World, write: *const cigarra.storage.Write) !void {
        // Pebble's clock does not move with the test's, so by the moved clock the new certificate is old already.
        if (std.mem.endsWith(u8, write.path, "/current")) world.skipped_ms = 0;
        switch (try world.storage.write(write)) {
            .written => |version| world.renewer.written(version, world.now()),
            .refused, .unwritten => unreachable, // No other copy writes, and the storage has no fault.
        }
    }

    fn do_send(world: *World, request: *const cigarra.message.Request) !void {
        world.requests += 1;
        world.authority.send(request, world.loop.now_ns());
        switch (try world.wait_for_answer()) {
            .received => |response| world.renewer.received(response, world.now()),
            .lost => world.renewer.lost(world.now()),
        }
    }

    fn object(world: *World, name: []const u8, kind: cigarra.storage.Object) ![]const u8 {
        return world.storage.objects.get(cigarra.storage.path_of(world.server.directory_url, name, kind).slice()) orelse error.ObjectMissing;
    }

    /// Reads the certificate as a program that uses it does, and expects the one of this number.
    pub fn read_certificate(world: *World, name: []const u8, expected_number: u64) !Time {
        const number = try cigarra.stored_certificate.read_number(try world.object(name, .current), world.crypto.features);
        if (number != expected_number) return error.WrongNumber;
        var opened: cigarra.stored_certificate.Opened = .{};
        try opened.open(&.{ .crypto = &world.crypto, .storage_key = &storage_key, .directory_url = world.server.directory_url, .name = name, .number = number }, try world.object(name, .{ .certificate = number }), world.now());
        return opened.certificate.not_after;
    }
};
