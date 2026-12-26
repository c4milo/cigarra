//! Gets a certificate from Let's Encrypt's staging environment, and renews it. Cloudflare itself serves the proof.
//! `lets_encrypt_check.sh` starts this program, and looks up what it needs to know.
const std = @import("std");
const cigarra = @import("cigarra");
const cocuyo = @import("cocuyo");
const colibri = @import("colibri");
const World = @import("server").World;

/// The public resolver of Cloudflare. A computer's own can know a zone that nobody else sees.
const resolver = [_]cocuyo.Server{.{ .endpoint = .{ .address = .from_v4(.{ 1, 1, 1, 1 }), .port = 53 } }};
const resolvers: cocuyo.Config = .{ .servers = &resolver };

/// Longer than a real token.
const token_bytes_max = 256;

/// Too large for a stack.
var shared_world: World = undefined;

/// The arguments of the program after its trusted certificates, in this order.
const Settings = struct {
    name: []const u8,
    zone_name: []const u8,
    zone_id: []const u8,
    token_file: []const u8,
    authority_address: []const u8,
    cloudflare_address: []const u8,

    fn read(arguments: []const [:0]const u8) !Settings {
        const names = comptime std.meta.fieldNames(Settings);
        if (arguments.len != names.len) return error.WrongArguments;
        var settings: Settings = undefined;
        inline for (names, 0..) |name, place| @field(settings, name) = arguments[place];
        return settings;
    }
};

pub fn main(process: std.process.Init) !void {
    const arena = process.arena.allocator();
    const settings: Settings = try .read((try process.minimal.args.toSlice(arena))[2..]);
    const token = try std.Io.Dir.cwd().readFileAlloc(process.io, settings.token_file, arena, .limited(token_bytes_max));
    const cloudflare_addresses = [_]colibri.client.Address{try address_of(settings.cloudflare_address)};
    const world = &shared_world;
    try world.init(process, &.{
        .name = "lets-encrypt",
        .directory_url = cigarra.authority.staging_url,
        .address = try address_of(settings.authority_address),
    });
    try world.open_dns(&.{ .resolvers = &resolvers });
    try world.open_zone(&.{
        .crypto = world.crypto,
        .zone_name = settings.zone_name,
        .zone_id = settings.zone_id,
        .token = std.mem.trim(u8, token, &std.ascii.whitespace),
        .addresses = &cloudflare_addresses,
        .trusted = world.trusted,
        .user_agent = "cigarra-test/1",
        .unix_seconds = world.unix_seconds(),
        .attached = world.reactor.attached(),
    });
    // The profile gives 45 days.
    try world.get_and_renew(&.{ .name = settings.name, .profile = "tlsserver" }, 32 * cigarra.time.day_ms);
    try world.close_zone();
}

fn address_of(text: []const u8) !colibri.client.Address {
    const address: std.Io.net.Ip4Address = try .parse(text, 0);
    return .init(&address.bytes, 0);
}
