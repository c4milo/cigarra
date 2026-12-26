//! Proves a name with a file in a public bucket, for a check that publishes its proofs with the library.
const cigarra = @import("cigarra");
const client_host = @import("client_host.zig");
const World = @import("server.zig").World;

const http_challenge = cigarra.http_challenge;

pub const ProofFiles = struct {
    pub const bucket_number = 4;
    pub const web_number = 5;

    publisher: http_challenge.Publisher,
    bucket: client_host.Hosted(cigarra.storage.ProofClient, cigarra.storage.ClientOptions, bucket_number),
    /// The client of one look. Each look opens a new one.
    web: http_challenge.Client,
    web_host: client_host.Host,
    is_looking: bool,

    pub fn init(files: *ProofFiles, world: *World, options: *const http_challenge.Options, bucket: *const World.BucketOptions) !void {
        files.publisher = .init(options);
        files.is_looking = false;
        try files.bucket.init(&world.loop, &world.client_options(bucket));
    }

    pub fn deinit(files: *ProofFiles, world: *World) !void {
        try world.stop(&files.bucket.client.http);
        files.bucket.client.deinit();
    }

    pub fn turn(files: *ProofFiles, wait_ns_max: u64) u64 {
        const wait_ns = files.bucket.host.turn(wait_ns_max);
        return if (files.is_looking) files.web_host.turn(wait_ns) else wait_ns;
    }

    /// Does what the publisher asks. Returns why it failed, or null when the change is done.
    pub fn run(files: *ProofFiles, world: *World) !?http_challenge.Failure {
        const publisher = &files.publisher;
        for (0..World.passes_max) |_| switch (publisher.next(world.now())) {
            .done => return null,
            .failed => |failure| return failure,
            // The bucket shows a file at once, so nothing changes in this time.
            .wait => |until| world.skipped_ms += until - world.now(),
            .ask => |wanted| switch (try world.ask(&wanted)) {
                .answer => |*answer| publisher.answered(answer),
                .failure => |*failure| publisher.unanswered(failure, world.now()),
            },
            .write => |change| {
                files.bucket.client.write(&change, world.unix_ms(), world.loop.now_ns());
                switch (try world.wait_for(&files.bucket.client)) {
                    .written => publisher.written(),
                    .refused => publisher.refused(),
                    .unwritten => publisher.unwritten(world.now()),
                }
            },
            .look => |wanted| try files.look(world, &wanted),
        };
        return error.TooManySteps;
    }

    fn look(files: *ProofFiles, world: *World, wanted: *const http_challenge.Look) !void {
        try files.web.start(&.{
            .crypto = world.crypto,
            .trusted = world.trusted,
            .user_agent = "cigarra-test/1",
            .unix_seconds = world.unix_seconds(),
            .now_ns = world.loop.now_ns(),
        }, wanted);
        files.web_host = .{ .client = &files.web.http, .sockets = .{ .loop = &world.loop, .client_number = web_number } };
        files.is_looking = true;
        switch (try world.wait_for(&files.web)) {
            .reply => |*reply| files.publisher.replied(reply, world.now()),
            .unconnected => files.publisher.unconnected(world.now()),
            .unreached => files.publisher.unreached(world.now()),
        }
        try world.stop(&files.web.http);
        files.is_looking = false;
        files.web.deinit();
    }
};
