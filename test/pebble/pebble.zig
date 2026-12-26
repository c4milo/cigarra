//! Gets and renews certificates from Pebble, Let's Encrypt's test server, over real connections. The storage is
//! the simulated one. `pebble_check.sh` starts Pebble, and then this program with the file of Pebble's CA.
const std = @import("std");
const cigarra = @import("cigarra");
const colibri = @import("colibri");
const rotor = @import("rotor");
const stdx = @import("stdx");
const storage_module = @import("storage");
const client_host = @import("client_host.zig");
const ChallengeServer = @import("challenge_server.zig").ChallengeServer;

const AuthorityClient = cigarra.authority.Client;
const Renewer = cigarra.Renewer;
const Time = cigarra.time.Time;
const day = cigarra.time.day_ms;

const directory_url = "https://localhost:14000/dir";
const storage_key: cigarra.StorageKey = @splat(1);
const account_storage_key: cigarra.StorageKey = @splat(2);
const loopback: colibri.client.Address = .init(&.{ 127, 0, 0, 1 }, 0);
/// A pass waits this long at most, and one scenario has at most so many.
const pass_wait_ns_max = 100 * std.time.ns_per_ms;
const passes_max = 20_000;

const Random = struct {
    io: std.Io,

    fn fill(random: *Random, bytes: []u8) void {
        random.io.randomSecure(bytes) catch |err| std.debug.panic("no random bytes: {t}", .{err});
    }
};

const World = struct {
    io: std.Io,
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

    fn unix_ms(world: *const World) Time {
        return std.Io.Clock.real.now(world.io).toMilliseconds();
    }

    fn now(world: *const World) Time {
        return world.unix_ms() + world.skipped_ms;
    }

    fn connect(world: *World, url: []const u8) !void {
        try world.authority.init(&.{
            .crypto = world.crypto,
            .directory_url = url,
            .addresses = (&loopback)[0..1],
            .trusted = world.trusted,
            .user_agent = "cigarra-test/1",
            .unix_seconds = @intCast(@divFloor(world.unix_ms(), 1_000)),
            .now_ns = world.loop.now_ns(),
        });
        world.authority_host = .{ .client = &world.authority.http, .sockets = .{ .loop = &world.loop, .client_number = 0 } };
    }

    fn disconnect(world: *World) !void {
        world.authority.http.shutdown();
        for (0..passes_max) |_| {
            if (world.authority.http.stopped()) return world.authority.deinit();
            try world.pass();
        }
        return error.TooManyPasses;
    }

    fn pass(world: *World) !void {
        const loop = &world.loop;
        const wait_ns = world.challenges_host.turn(world.authority_host.turn(pass_wait_ns_max));
        const count = try loop.rotor.tick(&loop.events, wait_ns);
        for (loop.events[0..count]) |event| switch (client_host.Tag.of(event).client) {
            0 => world.authority_host.complete(event),
            1 => world.challenges_host.complete(event),
            else => unreachable,
        };
    }

    fn wait_for_answer(world: *World) !cigarra.authority.Answer {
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

    fn start_renewer(world: *World, name: []const u8, challenge: cigarra.challenge.Kind) !void {
        try world.renewer.init(&.{
            .crypto = &world.crypto,
            .directory_url = directory_url,
            .name = name,
            .owner = "test",
            .challenge = challenge,
            .profile = "default",
            .agrees_to_terms = true,
            .storage_key = &storage_key,
            .account_storage_key = &account_storage_key,
        });
    }

    /// Does what the renewer asks, until it rests.
    fn run_renewer(world: *World, is_careless: bool) !cigarra.renewer.Rest {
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
        return world.storage.objects.get(cigarra.storage.path_of(directory_url, name, kind).slice()) orelse error.ObjectMissing;
    }

    /// Reads the certificate as a program that uses it does, and expects the one of this number.
    fn read_certificate(world: *World, name: []const u8, expected_number: u64) !Time {
        const number = try cigarra.stored_certificate.read_number(try world.object(name, .current), world.crypto.features);
        if (number != expected_number) return error.WrongNumber;
        var opened: cigarra.stored_certificate.Opened = .{};
        try opened.open(&.{ .crypto = &world.crypto, .storage_key = &storage_key, .directory_url = directory_url, .name = name, .number = number }, try world.object(name, .{ .certificate = number }), world.now());
        return opened.certificate.not_after;
    }
};

/// Too large for a stack.
var shared_world: World = undefined;

pub fn main(init: std.process.Init) !void {
    const world = &shared_world;
    const arena = init.arena.allocator();
    const arguments = try init.minimal.args.toSlice(arena);
    const file = try std.Io.Dir.cwd().readFileAlloc(init.io, arguments[1], arena, .limited(64 * 1024));
    var random: Random = .{ .io = init.io };
    world.io = init.io;
    world.crypto = stdx.crypto.init(.detect(), .init(&random, Random.fill));
    world.trusted = try colibri.tls.pem.anchors(file, try arena.alloc(u8, file.len), try arena.alloc(colibri.tls.Anchor, 4));
    world.storage = .{ .arena = arena };
    world.skipped_ms = 0;
    world.requests = 0;
    try world.loop.init();
    try world.challenges.init(&loopback, 8055, world.crypto.features, world.loop.now_ns());
    world.challenges_host = .{ .client = &world.challenges.http, .sockets = .{ .loop = &world.loop, .client_number = 1 } };

    try certificate_and_renewal(world);
    try http_challenge(world);
    try refused_proof(world);
    try wrong_server(world);
    try silent_server(world);
}

fn certificate_and_renewal(world: *World) !void {
    const name = "*.us.example.test";
    try world.connect(directory_url);
    try world.start_renewer(name, .dns_01);
    defer world.renewer.deinit();
    const rest = try world.run_renewer(false);
    if (rest.trouble != null or rest.until < world.now()) return error.RestUnexpected;
    const first_end = try world.read_certificate(name, 1);
    const first_requests = world.requests;

    // Pebble's certificates last 90 days, and it says to renew after 60.
    world.skipped_ms = 70 * day;
    _ = try world.run_renewer(false);
    const second_end = try world.read_certificate(name, 2);
    if (second_end < first_end) return error.NotRenewed;
    if (world.authority_host.sockets.opened != 1) return error.ConnectionNotKept;
    try world.disconnect();
    std.debug.print("pebble: a wildcard certificate with {d} requests, and its renewal with {d}\n", .{ first_requests, world.requests - first_requests });
}

fn http_challenge(world: *World) !void {
    const name = "id.example.test";
    try world.connect(directory_url);
    // As a program does after a new lookup of the name.
    world.authority.set_addresses((&loopback)[0..1]);
    try world.start_renewer(name, .http_01);
    defer world.renewer.deinit();
    _ = try world.run_renewer(false);
    _ = try world.read_certificate(name, 1);
    try world.disconnect();
    std.debug.print("pebble: a certificate with the HTTP challenge, for the account that the storage has\n", .{});
}

fn refused_proof(world: *World) !void {
    const name = "wrong.example.test";
    try world.connect(directory_url);
    try world.start_renewer(name, .dns_01);
    defer world.renewer.deinit();
    const rest = try world.run_renewer(true);
    const report = world.renewer.report(world.now());
    if (report.failures != 1 or report.not_after != null) return error.FailureNotCounted;
    if (rest.until < world.now() + 50 * cigarra.time.second_ms) return error.RestTooShort;
    try world.disconnect();
    std.debug.print("pebble: a wrong proof is refused, for the reason {t}\n", .{report.reason.?});
}

/// Neither a server whose certificate has another name nor a port with no server gives an answer.
fn wrong_server(world: *World) !void {
    for ([_][]const u8{ "https://other.example.test:14000/dir", "https://localhost:14999/dir" }) |url| {
        try world.connect(url);
        world.authority.send(&.{ .method = .GET, .url = url }, world.loop.now_ns());
        if (try world.wait_for_answer() != .lost) return error.WrongServerTrusted;
        try world.disconnect();
    }
    std.debug.print("pebble: a server with another name, and a closed port, give no answer\n", .{});
}

/// A server that takes the connection and says nothing. The client gives up in time, and ends the connection.
fn silent_server(world: *World) !void {
    const listener = try rotor.sync.listen(&.ipv4(.{ 127, 0, 0, 1 }, 0), .{ .backlog = 4, .reuse_port = false });
    defer rotor.sync.close_now(listener);
    var buffer: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&buffer, "https://localhost:{d}/dir", .{(try rotor.sync.local_address(listener)).port});
    try world.connect(url);
    for (1..3) |tries| {
        world.authority.send(&.{ .method = .GET, .url = url }, world.loop.now_ns());
        for (0..5) |_| try world.pass();
        if (world.authority.take_answer(world.loop.now_ns()) != null) return error.AnswerTooEarly;
        world.loop.skipped_ns += world.authority.wake_time().? - world.loop.now_ns();
        if (try world.wait_for_answer() != .lost) return error.SilenceIsAnAnswer;
        for (0..5) |_| try world.pass();
        if (world.authority_host.sockets.has_open()) return error.ConnectionStays;
        if (world.authority_host.sockets.opened != tries) return error.ConnectionNotNew;
    }
    try world.disconnect();
    std.debug.print("pebble: a silent server is given up after {d} seconds\n", .{cigarra.limits.answer_wait_ns_max / std.time.ns_per_s});
}
