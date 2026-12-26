//! Proves names to Pebble with files in a public bucket, to which the web server of the names redirects.
//! `http_challenge_check.sh` starts Pebble, MinIO and `web_server.py`, and then this program with the file of their
//! certificate authorities.
const std = @import("std");
const cigarra = @import("cigarra");
const cocuyo = @import("cocuyo");
const server = @import("server");

const World = server.World;

const bucket: World.BucketOptions = .{
    .url = "https://proofs.storage.test:9000",
};

const resolver = [_]cocuyo.Server{.{ .endpoint = .{ .address = .from_v4(.{ 127, 0, 0, 1 }), .port = 8053 } }};
const resolvers: cocuyo.Config = .{ .servers = &resolver };
const right: cigarra.http_challenge.Options = .{
    .resolvers = &resolvers,
    .ports = .{ .http = 5002, .https = 9000 },
    .allows_private_addresses = true,
};

/// Too large for a stack.
var shared_world: World = undefined;

pub fn main(process: std.process.Init) !void {
    const world = &shared_world;
    try world.init(process, &.{ .name = "http-challenge", .directory_url = "https://localhost:14000/dir" });
    try world.open_dns(&.{ .resolvers = &resolvers });
    try world.open_files(&right, &bucket);
    try world.get_and_renew(&.{ .name = "www.example.test", .challenge = .http_01, .profile = "default" }, 70 * cigarra.time.day_ms);
    try world.crash_with_proof(&.{ .name = "crash.example.test", .challenge = .http_01, .profile = "default" });
    try world.close_files();
    try failures(world);
}

/// Each wrong setting ends before a proof is offered to the authority, and with a name for a person.
fn failures(world: *World) !void {
    var wrong_secret = bucket;
    wrong_secret.secret_access_key = "another-secret";
    var wrong_bucket = bucket;
    wrong_bucket.url = "https://another.storage.test:9000";
    var closed_port = bucket;
    closed_port.url = "https://proofs.storage.test:9999";
    var public_only = right;
    public_only.allows_private_addresses = false;
    var closed_web_server = right;
    closed_web_server.ports.http = 5999;
    // The redirect goes to a port that is not one of the authority's.
    var other_ports = right;
    other_ports.ports.https = 443;
    for ([_]struct { []const u8, cigarra.http_challenge.Options, World.BucketOptions, cigarra.http_challenge.Failure }{
        .{ "a.test", right, wrong_secret, .change_refused },
        .{ "a.test", right, wrong_bucket, .change_refused },
        .{ "a.test", right, closed_port, .storage_unavailable },
        .{ "a.test", public_only, bucket, .address_private },
        .{ "a.test", closed_web_server, bucket, .unreached },
        .{ "a.test", other_ports, bucket, .redirect_unusable },
        .{ "broken.test", right, bucket, .not_visible },
    }) |case| {
        const name, const options, const bucket_options, const expected = case;
        try world.open_files(&options, &bucket_options);
        const proof: cigarra.challenge.Proof = .of_content(name, &try .from("failure.proof"));
        world.files.publisher.publish(name, &proof);
        const failure = try world.files.run(world);
        if (failure != expected) {
            std.debug.print("http-challenge: {s} ended with {?t} in place of {t}\n", .{ name, failure, expected });
            return error.OtherFailure;
        }
        if (expected != .change_refused and expected != .storage_unavailable) {
            world.files.publisher.remove(&proof);
            if (try world.files.run(world) != null) return error.ProofStays;
        }
        try world.close_files();
    }
    std.debug.print("http-challenge: a wrong key, bucket, address or redirect is a failure with a name\n", .{});
}
