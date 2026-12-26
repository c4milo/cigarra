//! A publisher with a small web that a test writes: names, their addresses, and what each server answers.
const std = @import("std");
const cocuyo = @import("cocuyo");
const limits = @import("../limits.zig");
const Time = @import("../time.zig").Time;
const Proof = @import("../challenge/challenge_proof.zig").Proof;
const http_publisher = @import("http_publisher.zig");

const testing = std.testing;
const Publisher = http_publisher.Publisher;

const token_path = "/.well-known/acme-challenge/token";
const content = "token.thumbprint";

const Host = struct { name: []const u8, ipv4: ?[]const u8 = "192.0.1.1", ipv6: ?[]const u8 = null };

/// What the server of a host gives for each path. The path of the request follows `location`.
const Site = struct {
    host: []const u8,
    is_secure: bool = false,
    location: ?[]const u8 = null,
    status: u16 = 301,
    body: []const u8 = "",
};

const World = struct {
    hosts: []const Host = &.{ .{ .name = "a.test" }, .{ .name = "proofs.test", .ipv6 = "2600::1" } },
    sites: []const Site = &.{.{ .host = "a.test", .location = "https://proofs.test" }},
    /// The host whose files are those of the storage, and what follows each proof there.
    storage_host: []const u8 = "proofs.test",
    ending: []const u8 = "",
    /// How long the storage's own address does not give a new file.
    delay_ms: Time = 0,
    timeouts: u32 = 0,
    write_failures: u32 = 0,
    is_refused: bool = false,
    /// Nobody listens at these addresses, and the resolvers never answer about these.
    dead_address: []const u8 = "",
    broken_kind: ?cocuyo.Kind = null,
    /// The server at this address answers 404 to all.
    wrong_address: []const u8 = "",
    allows_private_addresses: bool = false,

    now: Time = 1_000_000,
    written_at: ?Time = null,
    asked: u32 = 0,
    writes: u32 = 0,
    looks: u32 = 0,
    body: [256]u8 = undefined,
    location: [1024]u8 = undefined,

    const resolvers: cocuyo.Config = .{ .servers = &.{.{ .endpoint = .{ .address = .from_v4(.{ 9, 9, 9, 9 }), .port = 53 } }} };
    const proof: Proof = .of_content("a.test", &(@FieldType(Proof, "content").from(content) catch unreachable));

    fn run(world: *World, purpose: enum { publish, remove }) !http_publisher.Step {
        var publisher: Publisher = .init(&.{ .resolvers = &resolvers, .allows_private_addresses = world.allows_private_addresses });
        switch (purpose) {
            .publish => publisher.publish("a.test", &proof),
            .remove => publisher.remove(&proof),
        }
        const steps_max = 1000;
        for (0..steps_max) |_| switch (publisher.next(world.now)) {
            .ask => |ask| world.answer(&publisher, &ask),
            .write => |change| try world.write(&publisher, &change),
            .look => |wanted| try world.look(&publisher, &wanted),
            .wait => |until| {
                try testing.expect(until > world.now);
                world.now = until;
            },
            .done, .failed => return publisher.next(world.now),
        };
        return error.TooManySteps;
    }

    fn expect_failure(world: *World, failure: http_publisher.Failure) !void {
        try testing.expectEqualDeep(http_publisher.Step{ .failed = failure }, try world.run(.publish));
    }

    fn write(world: *World, publisher: *Publisher, change: *const http_publisher.Change) !void {
        world.writes += 1;
        try testing.expectEqualStrings(token_path[1..], change.path);
        try testing.expectEqualStrings(content, change.content);
        if (world.is_refused) return publisher.refused();
        if (world.writes <= world.write_failures) return publisher.unwritten(world.now);
        world.written_at = if (change.kind == .add) world.now else null;
        publisher.written();
    }

    fn answer(world: *World, publisher: *Publisher, ask: *const http_publisher.Ask) void {
        world.now += 20;
        world.asked += 1;
        if (world.asked <= world.timeouts) return publisher.unanswered(&failure_of(error.Timeout), world.now);
        if (ask.question.kind == world.broken_kind) return publisher.unanswered(&failure_of(error.ServerFailure), world.now);
        const text = for (world.hosts) |*host| {
            const name = cocuyo.Name.parse(host.name) catch unreachable;
            if (name.equal(&ask.question.name)) break if (ask.question.kind == .a) host.ipv4 else host.ipv6;
        } else return publisher.unanswered(&failure_of(error.NameNotFound), world.now);
        const address = cocuyo.Address.parse(text orelse return publisher.unanswered(&failure_of(error.NoData), world.now)).?;
        publisher.answered(&.{ .kind = ask.question.kind, .addresses = &.{address}, .names = &.{}, .records = null, .record_count = 0, .canonical_name = null, .ttl_seconds = 60, .truncated = false, .security = .unchecked });
    }

    fn look(world: *World, publisher: *Publisher, wanted: *const http_publisher.Look) !void {
        world.now += 50;
        world.looks += 1;
        const written_at = world.written_at orelse return error.LookBeforeWrite;
        if (is_address(world.dead_address, wanted)) return publisher.unconnected(world.now);
        if (is_address(world.wrong_address, wanted)) return publisher.replied(&.{ .status = 404 }, world.now);
        for (world.sites) |*site| {
            if (site.is_secure != wanted.is_secure or !std.mem.eql(u8, site.host, wanted.host)) continue;
            const location = if (site.location) |start| try std.fmt.bufPrint(&world.location, "{s}{s}", .{ start, wanted.path }) else null;
            return publisher.replied(&.{ .status = site.status, .location = location, .body = site.body }, world.now);
        }
        if (!std.mem.eql(u8, wanted.host, world.storage_host)) return publisher.unreached(world.now);
        const is_there = std.mem.eql(u8, wanted.path, token_path) and world.now >= written_at + world.delay_ms;
        if (!is_there) return publisher.replied(&.{ .status = 404 }, world.now);
        publisher.replied(&.{ .status = 200, .body = try std.fmt.bufPrint(&world.body, "{s}{s}", .{ content, world.ending }) }, world.now);
    }

    fn is_address(text: []const u8, wanted: *const http_publisher.Look) bool {
        const address = cocuyo.Address.parse(text) orelse return false;
        return std.mem.eql(u8, address.slice(), wanted.address.octets[0..wanted.address.len]);
    }

    fn failure_of(err: cocuyo.Error) cocuyo.Failure {
        return .{ .err = err, .server_index = 0, .attempts_made = 1, .negative_ttl_seconds = 0, .cause = null, .security = .unchecked, .extended_error = null };
    }
};

test "a proof is published once the web server leads to its file" {
    var world: World = .{};
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(1, world.writes);
    try testing.expectEqual(2, world.looks);
    // Both families of the storage's address.
    try testing.expectEqual(4, world.asked);
    // The web server gives the file itself, and an editor put a line end behind it (RFC 8555 §8.3).
    world = .{ .sites = &.{}, .storage_host = "a.test", .ending = " \r\n" };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(1, world.looks);
    // Let's Encrypt reads no more than this.
    world = .{ .ending = " " ** (limits.file_bytes_max - content.len) };
    try testing.expectEqual(.done, try world.run(.publish));
    world = .{ .ending = " " ** (limits.file_bytes_max - content.len + 1) };
    try world.expect_failure(.not_visible);
}

test "a file that comes late is looked for again from the first address on" {
    var world: World = .{ .delay_ms = 5000 };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expect(world.now >= world.written_at.? + 5000);
    try testing.expectEqual(1, world.writes);
    // After 0, 1, 3 and 7 seconds, each at both servers.
    try testing.expectEqual(8, world.looks);
}

test "a removal looks at nothing" {
    var world: World = .{ .hosts = &.{}, .written_at = 1 };
    try testing.expectEqual(.done, try world.run(.remove));
    try testing.expectEqual(null, world.written_at);
    try testing.expectEqual(0, world.asked + world.looks);
}

test "a web server that does not give the proof is a failure with a name" {
    for ([_]struct { Site, http_publisher.Failure }{
        .{ .{ .host = "a.test", .status = 200, .body = "<html>" }, .not_visible },
        .{ .{ .host = "a.test", .status = 200, .body = content ++ "x" }, .not_visible },
        .{ .{ .host = "a.test", .status = 200, .body = "\n" ++ content }, .not_visible },
        .{ .{ .host = "a.test", .status = 404 }, .not_visible },
        // The right answer with a wrong status is none.
        .{ .{ .host = "a.test", .status = 403, .body = content }, .not_visible },
        .{ .{ .host = "a.test", .location = "https://proofs.test/other" }, .not_visible },
        .{ .{ .host = "a.test", .location = "https://proofs.test:8443" }, .redirect_unusable },
        .{ .{ .host = "a.test", .location = null }, .redirect_unusable },
        .{ .{ .host = "a.test", .status = 303, .location = "https://proofs.test" }, .redirect_unusable },
        // It goes in a circle.
        .{ .{ .host = "a.test", .location = "" }, .redirect_unusable },
        .{ .{ .host = "another.test" }, .unreached },
    }) |case| {
        const site, const failure = case;
        var world: World = .{ .sites = &.{site} };
        try world.expect_failure(failure);
        try testing.expect(world.now < 1_000_000 + limits.publish_ms_max);
    }
}

test "as many redirects are followed as Let's Encrypt follows, and no more" {
    const redirects_max = limits.file_requests_max - 1;
    var chain: [redirects_max + 1]Site = undefined;
    var names: [chain.len + 1][8]u8 = undefined;
    var locations: [chain.len][16]u8 = undefined;
    var hosts: [names.len]Host = undefined;
    for (&names, &hosts, 0..) |*name, *host, index| {
        host.* = .{ .name = if (index == 0) "a.test" else try std.fmt.bufPrint(name, "b{d}.test", .{index}) };
    }
    for (&chain, &locations, 0..) |*site, *location, index| {
        site.* = .{ .host = hosts[index].name, .location = try std.fmt.bufPrint(location, "http://{s}", .{hosts[index + 1].name}) };
    }
    var world: World = .{ .hosts = &hosts, .sites = chain[0..redirects_max], .storage_host = hosts[redirects_max].name };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(limits.file_requests_max, world.looks);
    // A second try at IPv4 is one of the requests.
    hosts[redirects_max].ipv6 = "2600::1";
    world = .{ .hosts = &hosts, .sites = chain[0..redirects_max], .storage_host = hosts[redirects_max].name, .dead_address = "2600::1" };
    try world.expect_failure(.unreached);
    world = .{ .hosts = &hosts, .sites = &chain, .storage_host = hosts[chain.len].name };
    try world.expect_failure(.redirect_unusable);
}

test "an IPv4 address is tried when nobody listens at the IPv6 one, and in no other case" {
    var world: World = .{ .dead_address = "2600::1" };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(3, world.looks);
    // Let's Encrypt stays at the first server that answers.
    world = .{ .wrong_address = "2600::1" };
    try world.expect_failure(.not_visible);
    world = .{ .dead_address = "192.0.1.1" };
    try world.expect_failure(.unreached);
}

test "one family of addresses is enough when the resolvers fail for the other one" {
    for ([_]cocuyo.Kind{ .a, .aaaa }) |kind| {
        const hosts = [_]Host{ .{ .name = "a.test", .ipv6 = "2600::2" }, .{ .name = "proofs.test", .ipv6 = "2600::1" } };
        var world: World = .{ .hosts = &hosts, .broken_kind = kind };
        try testing.expectEqual(.done, try world.run(.publish));
        try testing.expectEqual(2, world.looks);
    }
    var world: World = .{ .broken_kind = .a };
    try world.expect_failure(.resolver_unavailable);
}

test "a name that leads into a network of its own is not looked at" {
    const hosts = [_]Host{ .{ .name = "a.test" }, .{ .name = "proofs.test", .ipv4 = "169.254.169.254", .ipv6 = "fd00::1" } };
    var world: World = .{ .hosts = &hosts };
    try world.expect_failure(.address_private);
    try testing.expectEqual(1, world.looks);
    world = .{ .hosts = &hosts, .allows_private_addresses = true };
    try testing.expectEqual(.done, try world.run(.publish));
    // Only the address on the Internet is used.
    world = .{ .hosts = &.{ hosts[0], .{ .name = "proofs.test", .ipv6 = "fd00::1" } } };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(2, world.looks);
}

test "a name with no address is a failure with a name" {
    var world: World = .{ .hosts = &.{.{ .name = "a.test", .ipv4 = null }} };
    try world.expect_failure(.address_unknown);
    world = .{ .hosts = &.{} };
    try world.expect_failure(.address_unknown);
}

test "a resolver or a storage that fails for a moment is asked again" {
    var world: World = .{ .timeouts = limits.publish_tries_max - 1, .write_failures = limits.publish_tries_max - 1 };
    try testing.expectEqual(.done, try world.run(.publish));
    world = .{ .timeouts = 2 * limits.publish_tries_max };
    try world.expect_failure(.resolver_unavailable);
    world = .{ .write_failures = limits.publish_tries_max };
    try world.expect_failure(.storage_unavailable);
    world = .{ .is_refused = true };
    try world.expect_failure(.change_refused);
    try testing.expectEqual(1, world.writes);
}

test "a web server that is slow does not hold the renewer longer than the limit" {
    var publisher: Publisher = .init(&.{ .resolvers = &World.resolvers, .allows_private_addresses = true });
    publisher.publish("a.test", &World.proof);
    try testing.expect(publisher.next(0) == .write);
    publisher.written();
    var world: World = .{};
    for (0..2) |_| world.answer(&publisher, &publisher.next(0).ask);
    try testing.expect(publisher.next(0) == .look);
    publisher.unreached(limits.publish_ms_max);
    var now: Time = limits.publish_ms_max;
    switch (publisher.next(now)) {
        .wait => |until| now = until,
        else => return error.NoWait,
    }
    try testing.expectEqualDeep(http_publisher.Step{ .failed = .unreached }, publisher.next(now));
}

test "a proof that is a record is not looked for in the storage" {
    var publisher: Publisher = .init(&.{ .resolvers = &World.resolvers });
    publisher.remove(&.of_content("a.test", &try .from("digest")));
    try testing.expectEqualDeep(http_publisher.Step{ .failed = .not_a_file }, publisher.next(0));
}
