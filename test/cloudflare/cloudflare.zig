//! Proves names to Pebble through a zone that Cloudflare serves. `cloudflare_check.sh` starts Pebble and
//! `cloudflare_stand_in.py`, and then this program with the file of their certificate authorities.
//!
//! The stand-in shows that the program does what Cloudflare's documentation says, and not that Cloudflare does.
const std = @import("std");
const cigarra = @import("cigarra");
const cocuyo = @import("cocuyo");
const server = @import("server");

const World = server.World;

/// The names of `cloudflare_stand_in.py`.
const url = "https://api.cloudflare.test:9443";
const token = "test-token";
const direct_zone: Zone = .{ .name = "direct.test", .id = "0123456789abcdef0123456789abcdef" };
/// It holds the proofs of `example.test`, whose own DNS is elsewhere.
const challenge_zone: Zone = .{ .name = "proofs.test", .id = "fedcba9876543210fedcba9876543210" };

const Zone = struct { name: []const u8, id: []const u8, token: []const u8 = token, url: []const u8 = url };

const resolver = [_]cocuyo.Server{.{ .endpoint = .{ .address = .from_v4(.{ 127, 0, 0, 1 }), .port = 8053 } }};
const resolvers: cocuyo.Config = .{ .servers = &resolver };

/// Too large for a stack.
var shared_world: World = undefined;

pub fn main(process: std.process.Init) !void {
    const world = &shared_world;
    try world.init(process, &.{ .name = "cloudflare", .directory_url = "https://localhost:14000/dir" });
    try world.open_dns(&.{ .resolvers = &resolvers, .name_server_port = 8054 });
    try open(world, &direct_zone);
    try world.get_and_renew(&.{ .name = "id.direct.test", .profile = "default" }, 70 * cigarra.time.day_ms);
    try world.crash_with_proof(&.{ .name = "id.crash.direct.test", .profile = "default" });
    // A wildcard there is an alias of a website, and not of the proof.
    try world.get_and_renew(&.{ .name = "id.wild.direct.test", .profile = "default" }, 70 * cigarra.time.day_ms);
    try world.close_zone();
    // The name of the proof is an alias of a name in the challenge zone.
    try open(world, &challenge_zone);
    try world.get_and_renew(&.{ .name = "*.us.example.test", .profile = "default" }, 70 * cigarra.time.day_ms);
    try world.close_zone();
    try failures(world);
}

fn open(world: *World, zone: *const Zone) !void {
    try world.open_zone(&.{
        .crypto = world.crypto,
        .url = zone.url,
        .zone_name = zone.name,
        .zone_id = zone.id,
        .token = zone.token,
        .addresses = (&server.loopback)[0..1],
        .trusted = world.trusted,
        .user_agent = "cigarra-test/1",
        .unix_seconds = world.unix_seconds(),
        .attached = world.reactor.attached(),
    });
}

/// Each wrong setting ends before a proof is offered to the authority, and with a name for a person.
fn failures(world: *World) !void {
    var wrong_token = direct_zone;
    wrong_token.token = "another-token";
    var wrong_id = direct_zone;
    wrong_id.id = "00000000000000000000000000000000";
    var closed_port = direct_zone;
    closed_port.url = "https://api.cloudflare.test:9999";
    for ([_]struct { Zone, []const u8, cigarra.dns_challenge.Failure }{
        .{ wrong_token, "_acme-challenge.a.direct.test", .change_refused },
        .{ wrong_id, "_acme-challenge.a.direct.test", .change_refused },
        .{ direct_zone, "_acme-challenge.us.example.test", .change_refused },
        .{ closed_port, "_acme-challenge.a.direct.test", .provider_unavailable },
        .{ direct_zone, "_acme-challenge.unknown.invalid", .zone_unknown },
        .{ direct_zone, "_acme-challenge.circle.example.test", .alias_unusable },
    }) |case| {
        const zone, const place, const expected = case;
        try open(world, &zone);
        var proof: cigarra.challenge.Proof = .{ .kind = .dns_01, .place = .{}, .content = .{} };
        try proof.place.set(place);
        try proof.content.set("proof");
        world.dns.publisher.publish(&proof);
        const failure = try world.run_publisher();
        if (failure != expected) {
            std.debug.print("cloudflare: {s} ended with {?t} in place of {t}\n", .{ place, failure, expected });
            return error.OtherFailure;
        }
        try world.close_zone();
    }
    std.debug.print("cloudflare: a wrong token, zone, alias or address is a failure with a name\n", .{});
}
