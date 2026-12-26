//! Proves a name with a file in a public bucket, for a check that publishes its proofs with the library.
const cigarra = @import("cigarra");
const World = @import("server.zig").World;

const http_challenge = cigarra.http_challenge;

pub const ProofFiles = struct {
    publisher: http_challenge.Publisher,
    bucket: cigarra.storage.ProofClient,
    /// The client of one look. Each look opens a new one.
    web: http_challenge.Client,

    pub fn init(files: *ProofFiles, world: *World, options: *const http_challenge.Options, bucket: *const World.BucketOptions) !void {
        files.publisher = .init(options);
        try files.bucket.init(&world.client_options(bucket));
    }

    pub fn deinit(files: *ProofFiles, world: *World) !void {
        try world.stop(&files.bucket.http);
        files.bucket.deinit();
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
                files.bucket.write(&change, world.unix_ms());
                switch (try world.wait_for(&files.bucket)) {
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
            .attached = world.reactor.attached(),
        }, wanted);
        switch (try world.wait_for(&files.web)) {
            .reply => |*reply| files.publisher.replied(reply, world.now()),
            .unconnected => files.publisher.unconnected(world.now()),
            .unreached => files.publisher.unreached(world.now()),
        }
        try world.stop(&files.web.http);
        files.web.deinit();
    }
};
