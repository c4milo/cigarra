//! Gets and renews certificates from Boulder, the server that Let's Encrypt runs, over real connections. Boulder
//! enforces its limits, checks each certificate request as Let's Encrypt does, and gives renewal windows.
//! `boulder_check.sh` starts this program with the file of the authority that signed Boulder's own certificate.
const std = @import("std");
const cigarra = @import("cigarra");
const World = @import("server").World;

const day = cigarra.time.day_ms;
const directory_url = "https://boulder:4431/directory";

/// Too large for a stack.
var shared_world: World = undefined;

pub fn main(process: std.process.Init) !void {
    const world = &shared_world;
    try world.init(process, &.{ .name = "boulder", .directory_url = directory_url, .address = .init(&.{ 10, 77, 77, 77 }, 0) });
    var buffer: [64]u8 = undefined;
    // `modern` lasts 45 days, and `shortlived` fewer than 7.
    for ([_]struct { profile: []const u8, name: []const u8, challenge: cigarra.challenge.Kind, renews_after: cigarra.time.Time }{
        .{ .profile = "modern", .name = "*.us", .challenge = .dns_01, .renews_after = 32 * day },
        .{ .profile = "shortlived", .name = "id", .challenge = .http_01, .renews_after = 5 * day },
    }) |case| {
        const name = try std.fmt.bufPrint(&buffer, "{s}.{t}-{d}.com", .{ case.name, case.challenge, world.now() });
        std.mem.replaceScalar(u8, name, '_', '-');
        try world.get_and_renew(&.{ .name = name, .challenge = case.challenge, .profile = case.profile }, case.renews_after);
    }
    try world.expect_wrong_proof_refused(&.{ .name = try std.fmt.bufPrint(&buffer, "wrong-{d}.com", .{world.now()}), .profile = "shortlived" });
}
