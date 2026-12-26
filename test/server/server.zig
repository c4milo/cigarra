//! A program that keeps certificates valid, with a real ACME server that a script started. The storage is the
//! simulated one, or a bucket. `pebble-challtestsrv` gives the proofs to the server, or a zone of Cloudflare does.
const std = @import("std");
const cigarra = @import("cigarra");
const colibri = @import("colibri");
const stdx = @import("stdx");
const storage_module = @import("storage");
const client_host = @import("client_host.zig");
const Dns = @import("dns.zig").Dns;
const ChallengeServer = @import("challenge_server.zig").ChallengeServer;
const ProofFiles = @import("proof_files.zig").ProofFiles;

const AuthorityClient = cigarra.authority.Client;
const Bucket = client_host.Hosted(cigarra.storage.Client, cigarra.storage.ClientOptions, 2);
const CloudflareZone = client_host.Hosted(cigarra.cloudflare.Client, cigarra.cloudflare.ClientOptions, 3);
const Renewer = cigarra.Renewer;
const Time = cigarra.time.Time;

const storage_key: cigarra.StorageKey = @splat(1);
const account_storage_key: cigarra.StorageKey = @splat(2);
pub const loopback: colibri.client.Address = .init(&.{ 127, 0, 0, 1 }, 0);
/// The file of certificate authorities can be the one of the operating system.
const trusted_bytes_max = 1024 * 1024;
const trusted_max = 512;
/// A pass waits this long at most, and one scenario has at most so many.
const pass_wait_ns_max = 100 * std.time.ns_per_ms;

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
    pub const passes_max = 20_000;

    io: std.Io,
    random: Random,
    server: Server,
    crypto: stdx.crypto.Context,
    trusted: []const colibri.tls.Anchor,
    storage: storage_module.Storage,
    /// Takes the place of `storage` when `has_bucket`.
    bucket: Bucket,
    has_bucket: bool,
    /// Takes the place of `challenges` when `has_zone`.
    zone: CloudflareZone,
    has_zone: bool,
    /// Takes the place of `challenges` when `has_files`.
    files: ProofFiles,
    has_files: bool,
    /// Only a check that calls `open_dns` has it.
    dns: Dns,
    loop: client_host.Loop,
    authority: AuthorityClient,
    authority_host: client_host.Host,
    is_connected: bool,
    challenges: ChallengeServer,
    challenges_host: client_host.Host,
    renewer: Renewer,
    /// The name of the renewer's certificate.
    name: []const u8,
    reader: cigarra.Reader,
    /// What the test adds to the wall clock, to come to a renewal.
    skipped_ms: Time,
    requests: usize,

    /// The first argument of the program is the file with the certificate authority of the server's own certificate.
    pub fn init(world: *World, process: std.process.Init, server: *const Server) !void {
        const arena = process.arena.allocator();
        const arguments = try process.minimal.args.toSlice(arena);
        const file = try std.Io.Dir.cwd().readFileAlloc(process.io, arguments[1], arena, .limited(trusted_bytes_max));
        world.random = .{ .io = process.io };
        world.io = process.io;
        world.server = server.*;
        world.crypto = stdx.crypto.init(.detect(), .init(&world.random, Random.fill));
        world.trusted = try colibri.tls.pem.anchors(file, try arena.alloc(u8, file.len), try arena.alloc(colibri.tls.Anchor, trusted_max));
        world.storage = .{ .arena = arena };
        world.is_connected = false;
        world.has_bucket = false;
        world.has_zone = false;
        world.has_files = false;
        world.skipped_ms = 0;
        world.requests = 0;
        try world.loop.init();
        try world.challenges.init(&world.server.address, 8055, world.crypto.features, world.loop.now_ns());
        world.challenges_host = .{ .client = &world.challenges.http, .sockets = .{ .loop = &world.loop, .client_number = 1 } };
    }

    /// The right time, which a signature must have.
    pub fn unix_ms(world: *const World) Time {
        return std.Io.Clock.real.now(world.io).toMilliseconds();
    }

    pub fn unix_seconds(world: *const World) u64 {
        return @intCast(@divFloor(world.unix_ms(), cigarra.time.second_ms));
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
            .unix_seconds = world.unix_seconds(),
            .now_ns = world.loop.now_ns(),
        });
        world.authority_host = .{ .client = &world.authority.http, .sockets = .{ .loop = &world.loop, .client_number = 0 } };
        world.is_connected = true;
    }

    pub fn disconnect(world: *World) !void {
        try world.stop(&world.authority.http);
        world.authority.deinit();
        world.is_connected = false;
    }

    pub fn stop(world: *World, http: *AuthorityClient.HttpClient) !void {
        http.shutdown();
        for (0..passes_max) |_| {
            if (http.stopped()) return;
            try world.pass();
        }
        return error.TooManyPasses;
    }

    /// The bucket that takes the place of the simulated storage.
    pub const BucketOptions = struct {
        url: []const u8,
        /// Those of `start_minio` in `servers.sh`.
        region: []const u8 = "us-east-1",
        access_key_id: []const u8 = "cigarra-test",
        secret_access_key: []const u8 = "cigarra-test-secret",
        address: colibri.client.Address = loopback,
    };

    pub fn open_bucket(world: *World, options: *const BucketOptions) !void {
        try world.bucket.init(&world.loop, &world.client_options(options));
        world.has_bucket = true;
    }

    pub fn client_options(world: *const World, options: *const BucketOptions) cigarra.storage.ClientOptions {
        return .{
            .crypto = world.crypto,
            .bucket_url = options.url,
            .region = options.region,
            .access_key_id = options.access_key_id,
            .secret_access_key = options.secret_access_key,
            .addresses = (&options.address)[0..1],
            .trusted = world.trusted,
            .unix_seconds = world.unix_seconds(),
            .now_ns = world.loop.now_ns(),
        };
    }

    pub fn close_bucket(world: *World) !void {
        try world.stop(&world.bucket.client.http);
        world.bucket.client.deinit();
        world.has_bucket = false;
    }

    fn seed(world: *World) u64 {
        var bytes: [8]u8 = undefined;
        world.random.fill(&bytes);
        return @bitCast(bytes);
    }

    /// The resolvers of the program, once for all its zones.
    pub fn open_dns(world: *World, options: *const cigarra.dns_challenge.Options) !void {
        try world.dns.init(&world.loop, options, world.seed());
    }

    /// The zone that takes the place of `pebble-challtestsrv`. It needs `open_dns` before.
    pub fn open_zone(world: *World, options: *const cigarra.cloudflare.ClientOptions) !void {
        try world.zone.init(&world.loop, options);
        world.has_zone = true;
    }

    /// The public bucket that takes the place of `pebble-challtestsrv`. It needs `open_dns` before.
    pub fn open_files(world: *World, options: *const cigarra.http_challenge.Options, bucket: *const BucketOptions) !void {
        try world.files.init(world, options, bucket);
        world.has_files = true;
    }

    pub fn close_files(world: *World) !void {
        try world.files.deinit(world);
        world.has_files = false;
    }

    /// Asks the DNS. The answer stays until the next question.
    pub fn ask(world: *World, wanted: *const cigarra.dns_challenge.Ask) !Dns.Outcome {
        try world.dns.ask(wanted, world.seed());
        return (try world.wait_for(&world.dns)).outcome;
    }

    pub fn close_zone(world: *World) !void {
        try world.stop(&world.zone.client.http);
        world.zone.client.deinit();
        world.has_zone = false;
    }

    /// Does what the publisher asks. Returns why it failed, or null when the change is done.
    pub fn run_publisher(world: *World) !?cigarra.dns_challenge.Failure {
        const publisher = &world.dns.publisher;
        const client = &world.zone.client;
        for (0..passes_max) |_| switch (publisher.next(world.now())) {
            .done => return null,
            .failed => |failure| return failure,
            .wait => |until| while (world.now() < until) try world.pass(),
            .ask => |wanted| switch (try world.ask(&wanted)) {
                .answer => |*answer| publisher.answered(answer, world.now()),
                .failure => |*failure| publisher.unanswered(failure, world.now()),
            },
            .write => |change| {
                client.write(&change, world.loop.now_ns());
                switch (try world.wait_for(client)) {
                    .written => publisher.written(),
                    .refused => |refusal| {
                        std.debug.print("{s}: Cloudflare refused: {any}\n", .{ world.server.name, refusal });
                        publisher.refused();
                    },
                    .unwritten => publisher.unwritten(world.now()),
                }
            },
        };
        return error.TooManySteps;
    }

    pub fn pass(world: *World) !void {
        const loop = &world.loop;
        var wait_ns = world.challenges_host.turn(pass_wait_ns_max);
        if (world.is_connected) wait_ns = world.authority_host.turn(wait_ns);
        if (world.has_bucket) wait_ns = world.bucket.host.turn(wait_ns);
        if (world.has_zone) wait_ns = world.zone.host.turn(wait_ns);
        if (world.has_files) wait_ns = world.files.turn(wait_ns);
        const count = try loop.rotor.tick(&loop.events, wait_ns);
        for (loop.events[0..count]) |event| switch (client_host.Tag.of(event).client) {
            0 => world.authority_host.complete(event),
            1 => world.challenges_host.complete(event),
            2 => world.bucket.host.complete(event),
            3 => world.zone.host.complete(event),
            ProofFiles.bucket_number => world.files.bucket.host.complete(event),
            ProofFiles.web_number => world.files.web_host.complete(event),
            client_host.Loop.dns_number => world.dns.complete(event),
            else => unreachable,
        };
    }

    /// What came of the request of a client of the library.
    pub fn wait_for(world: *World, client: anytype) !@typeInfo(@TypeOf(client.take_answer(0))).optional.child {
        for (0..passes_max) |_| {
            if (client.take_answer(world.loop.now_ns())) |answer| return answer;
            try world.pass();
        }
        return error.TooManyPasses;
    }

    pub fn wait_for_answer(world: *World) !cigarra.authority.Answer {
        return world.wait_for(&world.authority);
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
        const next_check = try world.run_renewer(false);
        const report = world.renewer.report(world.now());
        if (next_check.failure != null or report.reason != null or next_check.until < world.now()) {
            std.debug.print("{s}: {s} has no certificate: {any} {any}\n", .{ world.server.name, name, next_check.failure, report.reason });
            return error.CheckUnexpected;
        }
        return world.read_certificate(name, number);
    }

    /// Publishes a wrong proof, and expects that the server refuses it and that the renewer counts it.
    pub fn expect_wrong_proof_refused(world: *World, wanted: *const Wanted) !void {
        try world.connect(world.server.directory_url);
        try world.start_renewer(wanted);
        defer world.renewer.deinit();
        const next_check = try world.run_renewer(true);
        const report = world.renewer.report(world.now());
        if (report.reason != .challenge_failed or report.failures != 1 or report.not_after != null) return error.FailureNotCounted;
        if (next_check.until < world.now() + 50 * cigarra.time.second_ms) return error.CheckTooEarly;
        try world.disconnect();
        std.debug.print("{s}: a wrong proof is refused\n", .{world.server.name});
    }

    /// Stops the program when its proof is published, and starts it again with nothing but the storage.
    pub fn crash_with_proof(world: *World, wanted: *const Wanted) !void {
        try world.connect(world.server.directory_url);
        try world.start_renewer(wanted);
        for (0..passes_max) |_| {
            const step = world.renewer.next(world.now());
            if (step == .next_check) return error.NothingPublished;
            try world.do_step(&step, false);
            if (step == .publish) break;
        } else return error.TooManySteps;
        world.renewer.deinit();
        try world.start_renewer(wanted);
        defer world.renewer.deinit();
        // The claim of the run that crashed.
        world.skipped_ms = cigarra.limits.claim_ms + cigarra.time.minute_ms;
        _ = try world.get_certificate(wanted.name, 1);
        try world.disconnect();
        std.debug.print("{s}: {s} after a crash with a proof published\n", .{ world.server.name, wanted.name });
    }

    pub fn start_renewer(world: *World, wanted: *const Wanted) !void {
        world.name = wanted.name;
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

    /// Does what the renewer asks, until it waits.
    pub fn run_renewer(world: *World, is_careless: bool) !cigarra.renewer.NextCheck {
        for (0..passes_max) |_| {
            const step = world.renewer.next(world.now());
            if (step == .next_check) return step.next_check;
            try world.do_step(&step, is_careless);
        }
        return error.TooManySteps;
    }

    fn do_step(world: *World, step: *const cigarra.renewer.Step, is_careless: bool) !void {
        switch (step.*) {
            .next_check => unreachable, // The caller ends there.
            .wait => |until| while (world.now() < until) try world.pass(),
            .send => |*request| try world.do_send(request),
            .publish => |proof| try world.do_publish(proof, if (is_careless) "wrong" else proof.content.slice()),
            .remove => |proof| try world.do_remove(proof),
            .read => |path| try world.do_read(path),
            .write => |*object| try world.do_write(object),
        }
    }

    fn do_publish(world: *World, proof: *const cigarra.challenge.Proof, content: []const u8) !void {
        if (world.has_zone) {
            world.dns.publisher.publish(proof);
            return if (try world.run_publisher() == null) world.renewer.published() else world.renewer.unpublished();
        }
        if (world.has_files) {
            world.files.publisher.publish(world.name, proof);
            return if (try world.files.run(world) == null) world.renewer.published() else world.renewer.unpublished();
        }
        try world.challenges.publish(proof, content);
        if (try world.wait_for_challenge_server()) world.renewer.published() else world.renewer.unpublished();
    }

    fn do_remove(world: *World, proof: *const cigarra.challenge.Proof) !void {
        if (world.has_zone) {
            world.dns.publisher.remove(proof);
            if (try world.run_publisher() != null) return error.ProofStays;
            return world.renewer.removed();
        }
        if (world.has_files) {
            world.files.publisher.remove(proof);
            if (try world.files.run(world) != null) return error.ProofStays;
            return world.renewer.removed();
        }
        try world.challenges.remove(proof);
        if (!try world.wait_for_challenge_server()) return error.ProofStays;
        world.renewer.removed();
    }

    fn do_read(world: *World, path: []const u8) !void {
        switch (try world.read(path, world.unix_ms())) {
            .found => |found| world.renewer.found(found.body, found.version, world.now()),
            .absent => world.renewer.absent(world.now()),
            else => |answer| return storage_failed(path, &answer),
        }
    }

    fn do_write(world: *World, wanted: *const cigarra.storage.Write) !void {
        // Pebble's clock does not move with the test's, so by the moved clock the new certificate is old already.
        if (std.mem.endsWith(u8, wanted.path, "/current")) world.skipped_ms = 0;
        switch (try world.write(wanted)) {
            .written => |version| world.renewer.written(version, world.now()),
            else => |answer| return storage_failed(wanted.path, &answer), // No other copy writes.
        }
    }

    fn storage_failed(path: []const u8, answer: *const cigarra.storage.Answer) error{StorageFailed} {
        switch (answer.*) {
            .unread, .unwritten => |failure| std.debug.print("{t} {s}: {?d} {s}\n", .{ answer.*, path, failure.status, failure.code }),
            else => std.debug.print("{t} {s}\n", .{ answer.*, path }),
        }
        return error.StorageFailed;
    }

    pub fn read(world: *World, path: []const u8, signed_at: Time) !cigarra.storage.Answer {
        if (!world.has_bucket) return world.storage.read(path);
        world.bucket.client.read(path, signed_at, world.loop.now_ns());
        return world.wait_for(&world.bucket.client);
    }

    pub fn write(world: *World, wanted: *const cigarra.storage.Write) !cigarra.storage.Answer {
        if (!world.has_bucket) return world.storage.write(wanted);
        world.bucket.client.write(wanted, world.unix_ms(), world.loop.now_ns());
        return world.wait_for(&world.bucket.client);
    }

    fn do_send(world: *World, request: *const cigarra.message.Request) !void {
        world.requests += 1;
        world.authority.send(request, world.loop.now_ns());
        switch (try world.wait_for_answer()) {
            .received => |response| world.renewer.received(response, world.now()),
            .lost => world.renewer.lost(world.now()),
        }
    }

    /// Reads the certificate as a program that uses it does, and expects the one of this number.
    pub fn read_certificate(world: *World, name: []const u8, expected_number: u64) !Time {
        const reader = &world.reader;
        try reader.init(&.{ .crypto = &world.crypto, .directory_url = world.server.directory_url, .name = name, .storage_key = &storage_key });
        defer reader.deinit();
        for (0..passes_max) |_| switch (reader.next(world.now())) {
            .read => |path| switch (try world.read(path, world.unix_ms())) {
                .found => |found| reader.found(found.body, world.now()),
                else => return error.ObjectMissing,
            },
            .use => |use| return if (reader.report(world.now()).number == expected_number) use.certificate.certificate.not_after else error.WrongNumber,
            .next_check => return error.CertificateRefused,
        };
        return error.TooManySteps;
    }
};
