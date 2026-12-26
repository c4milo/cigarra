//! A publisher with a small DNS that a test writes: names, their records, and the proof on each name server.
const std = @import("std");
const cocuyo = @import("cocuyo");
const limits = @import("../limits.zig");
const time = @import("../time.zig");
const Time = time.Time;
const Proof = @import("../challenge/challenge_proof.zig").Proof;
const dns_publisher = @import("dns_publisher.zig");

const testing = std.testing;
const Publisher = dns_publisher.Publisher;
const Records = std.meta.Child(@typeInfo(@FieldType(cocuyo.Answer, "records")).optional.child);

const Entry = struct {
    name: []const u8,
    kind: cocuyo.Kind,
    /// Names for NS and CNAME, and addresses for A and AAAA.
    values: []const []const u8,
    /// The name is an alias, and the values are those of its target.
    is_behind_alias: bool = false,
};

const never = std.math.maxInt(Time) / 2;

const Server = struct {
    address: []const u8,
    /// When it shows the record, in milliseconds after it was written. Null for a server that never answers.
    delay_ms: ?Time = 0,
    /// When it stops to answer.
    stops_after_ms: Time = never,
};

const World = struct {
    entries: []const Entry,
    servers: []const Server,
    /// How often the resolvers, and the provider, give no answer first.
    timeouts: u32 = 0,
    /// The resolvers never have an answer about this name.
    broken_name: []const u8 = "broken.test",
    write_failures: u32 = 0,
    is_refused: bool = false,

    now: Time = 1_000_000,
    written_at: ?Time = null,
    record_name: [limits.name_bytes_max]u8 = undefined,
    record_name_len: usize = 0,
    asked: u32 = 0,
    looks: u32 = 0,
    addresses_asked: usize = 0,
    writes: u32 = 0,

    records: Records = .empty,
    record_count: u8 = 0,
    addresses: [1]cocuyo.Address = undefined,
    canonical_name: cocuyo.Name = .root,

    const resolvers: cocuyo.Config = .{ .servers = &.{.{ .endpoint = .{ .address = .from_v4(.{ 9, 9, 9, 9 }), .port = 53 } }} };

    fn run(world: *World, purpose: enum { publish, remove }) !dns_publisher.Step {
        var publisher: Publisher = .init(&.{ .resolvers = &resolvers });
        const proof = proof_of("_acme-challenge.a.example.test");
        switch (purpose) {
            .publish => publisher.publish(&proof),
            .remove => publisher.remove(&proof),
        }
        const steps_max = 1000;
        for (0..steps_max) |_| switch (publisher.next(world.now)) {
            .ask => |ask| world.answer(&publisher, &ask),
            .write => |change| world.write(&publisher, &change),
            .wait => |until| {
                try testing.expect(until > world.now);
                world.now = until;
            },
            .done, .failed => return publisher.next(world.now),
        };
        return error.TooManySteps;
    }

    fn expect_failure(world: *World, failure: dns_publisher.Failure) !void {
        try testing.expectEqualDeep(dns_publisher.Step{ .failed = failure }, try world.run(.publish));
    }

    fn write(world: *World, publisher: *Publisher, change: *const dns_publisher.Change) void {
        world.writes += 1;
        if (world.is_refused) return publisher.refused();
        if (world.writes <= world.write_failures) return publisher.unwritten(world.now);
        world.written_at = if (change.kind == .add) world.now else null;
        @memcpy(world.record_name[0..change.name.len], change.name);
        world.record_name_len = change.name.len;
        publisher.written();
    }

    fn answer(world: *World, publisher: *Publisher, ask: *const dns_publisher.Ask) void {
        // Each question takes a while.
        world.now += 20;
        world.asked += 1;
        if (ask.question.kind == .txt) return world.answer_look(publisher, ask);
        std.debug.assert(ask.config == &resolvers);
        if (world.asked <= world.timeouts) return publisher.unanswered(&failure_of(error.Timeout), world.now);
        if (ask.question.name.equal(&(cocuyo.Name.parse(world.broken_name) catch unreachable))) return publisher.unanswered(&failure_of(error.Timeout), world.now);
        for (world.entries) |*entry| {
            const name = cocuyo.Name.parse(entry.name) catch unreachable;
            if (entry.kind != ask.question.kind or !name.equal(&ask.question.name)) continue;
            return publisher.answered(&world.answer_of(entry), world.now);
        }
        publisher.unanswered(&failure_of(error.NoData), world.now);
    }

    fn answer_look(world: *World, publisher: *Publisher, ask: *const dns_publisher.Ask) void {
        world.looks += 1;
        world.addresses_asked += ask.config.servers.len;
        std.debug.assert(!ask.config.recursion_desired and ask.config.servers.len <= 2);
        const address = ask.config.servers[0].endpoint.address;
        const server = for (world.servers) |*server| {
            if (address.equal(&cocuyo.Address.parse(server.address).?)) break server;
        } else unreachable;
        const delay_ms = server.delay_ms orelse return publisher.unanswered(&failure_of(error.Timeout), world.now);
        if (world.now >= world.written_at.? + server.stops_after_ms) return publisher.unanswered(&failure_of(error.Timeout), world.now);
        world.begin_records();
        world.add_record(.txt, "\x05other");
        if (world.now >= world.written_at.? + delay_ms) world.add_record(.txt, "\x05proof");
        publisher.answered(&world.answer_with_records(.txt), world.now);
    }

    fn answer_of(world: *World, entry: *const Entry) cocuyo.Answer {
        world.begin_records();
        for (entry.values) |value| switch (entry.kind) {
            .a, .aaaa => world.addresses[0] = cocuyo.Address.parse(value).?,
            else => world.add_record(entry.kind, (cocuyo.Name.parse(value) catch unreachable).wire()),
        };
        var found = world.answer_with_records(entry.kind);
        if (entry.is_behind_alias) found.canonical_name = &world.canonical_name;
        if (entry.kind == .a or entry.kind == .aaaa) {
            found.records = null;
            found.record_count = 0;
            found.addresses = &world.addresses;
        }
        return found;
    }

    fn begin_records(world: *World) void {
        world.records = .empty;
        world.record_count = 0;
    }

    fn add_record(world: *World, kind: cocuyo.Kind, rdata: []const u8) void {
        const records = &world.records;
        @memcpy(records.bytes[records.used..][0..rdata.len], rdata);
        records.refs[world.record_count] = .{ .kind_code = kind.code(), .ttl_seconds = 60, .offset = records.used, .len = @intCast(rdata.len) };
        records.used += @intCast(rdata.len);
        world.record_count += 1;
    }

    fn answer_with_records(world: *const World, kind: cocuyo.Kind) cocuyo.Answer {
        return .{ .kind = kind, .addresses = &.{}, .names = &.{}, .records = &world.records, .record_count = world.record_count, .canonical_name = null, .ttl_seconds = 60, .truncated = false, .security = .unchecked };
    }

    fn failure_of(err: cocuyo.Error) cocuyo.Failure {
        return .{ .err = err, .server_index = 0, .attempts_made = 1, .negative_ttl_seconds = 0, .cause = null, .security = .unchecked, .extended_error = null };
    }
};

fn proof_of(name: []const u8) Proof {
    var proof: Proof = .{ .kind = .dns_01, .place = .{}, .content = .{} };
    proof.place.set(name) catch unreachable;
    proof.content.set("proof") catch unreachable;
    return proof;
}

const zone: []const Entry = &.{
    .{ .name = "example.test", .kind = .ns, .values = &.{ "n1.dns.test", "n2.dns.test" } },
    .{ .name = "n1.dns.test", .kind = .a, .values = &.{"192.0.2.1"} },
    .{ .name = "n2.dns.test", .kind = .aaaa, .values = &.{"2001:db8::2"} },
};
const servers: []const Server = &.{ .{ .address = "192.0.2.1" }, .{ .address = "2001:db8::2" } };

test "a proof is published once each name server of its zone shows it" {
    var world: World = .{ .entries = zone, .servers = &.{ .{ .address = "192.0.2.1" }, .{ .address = "2001:db8::2", .delay_ms = 5000 } } };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expect(world.now >= world.written_at.? + 5000);
    try testing.expectEqualStrings("_acme-challenge.a.example.test", world.record_name[0..world.record_name_len]);
    // The first server is asked once, and the second one after 1, 2 and 4 seconds too.
    try testing.expectEqual(5, world.looks);
}

test "a proof that a name server does not show is not published" {
    const late = 10 * limits.publish_ms_max;
    // The second one stops to answer near the end. It is there all the same, and the authority can ask it.
    for ([_]Time{ never, limits.publish_ms_max / 2, limits.publish_ms_max - 20 * time.second_ms }) |stops_after_ms| {
        var world: World = .{ .entries = zone, .servers = &.{ .{ .address = "192.0.2.1" }, .{ .address = "2001:db8::2", .delay_ms = late, .stops_after_ms = stops_after_ms } } };
        const started_at = world.now;
        try world.expect_failure(.not_visible);
        try testing.expect(world.now >= started_at + limits.publish_ms_max);
        try testing.expect(world.now < started_at + limits.publish_ms_max + 2 * limits.proof_look_wait_ms_max);
    }
}

test "a name server is asked at both of its addresses" {
    const entries = zone ++ [_]Entry{.{ .name = "n1.dns.test", .kind = .aaaa, .values = &.{"2001:db8::1"} }};
    var world: World = .{ .entries = entries, .servers = servers };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(3, world.addresses_asked);
}

test "a name server with a name that cannot be looked up is left out after some tries" {
    var world: World = .{ .entries = zone, .servers = servers, .broken_name = "n1.dns.test" };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(1, world.looks);
    // The alias, the names up to the zone, each family of the first server, and those of the second.
    try testing.expectEqual(1 + 3 + 2 * limits.publish_tries_max + 2 + 1, world.asked);
    world = .{ .entries = zone[0..2], .servers = servers, .broken_name = "n1.dns.test" };
    try world.expect_failure(.resolver_unavailable);
    try testing.expectEqual(0, world.writes);
}

test "a name server that never answers is left out when another one shows the proof" {
    var world: World = .{ .entries = zone, .servers = &.{ .{ .address = "192.0.2.1", .delay_ms = null }, .{ .address = "2001:db8::2" } } };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(1 + limits.name_server_timeouts_max, world.looks);
    world = .{ .entries = zone, .servers = &.{ .{ .address = "192.0.2.1", .delay_ms = null }, .{ .address = "2001:db8::2", .delay_ms = null } } };
    try world.expect_failure(.not_visible);
}

test "a record goes where the alias of the proof leads" {
    const entries = zone ++ [_]Entry{
        .{ .name = "_acme-challenge.a.example.test", .kind = .cname, .values = &.{"One.proofs.test"} },
        .{ .name = "one.proofs.test", .kind = .cname, .values = &.{"a.proofs.test"} },
        .{ .name = "proofs.test", .kind = .ns, .values = &.{"n1.dns.test"} },
    };
    var world: World = .{ .entries = entries, .servers = servers };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqualStrings("a.proofs.test", world.record_name[0..world.record_name_len]);
    try testing.expectEqual(1, world.looks);
    // A removal looks at no name server, so it needs none.
    world.entries = entries[zone.len..][0..2];
    world.record_name_len = 0;
    try testing.expectEqual(.done, try world.run(.remove));
    try testing.expectEqualStrings("a.proofs.test", world.record_name[0..world.record_name_len]);
    try testing.expectEqual(null, world.written_at);
}

test "the alias of a wildcard is not one of the proof" {
    const wildcard = [_]Entry{
        .{ .name = "_acme-challenge.a.example.test", .kind = .cname, .values = &.{"website.other.test"} },
        .{ .name = "_no-such-record.a.example.test", .kind = .cname, .values = &.{"Website.other.test"} },
    };
    var world: World = .{ .entries = zone ++ wildcard, .servers = servers };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqualStrings("_acme-challenge.a.example.test", world.record_name[0..world.record_name_len]);
    // Beside a wildcard, the proof can have an alias of its own.
    const both = [_]Entry{
        .{ .name = "_acme-challenge.a.example.test", .kind = .cname, .values = &.{"a.example.test"} },
        wildcard[1],
    };
    world = .{ .entries = zone ++ both, .servers = servers };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqualStrings("a.example.test", world.record_name[0..world.record_name_len]);
}

test "an alias that goes in a circle, or to a name that is no host, is refused" {
    for ([_][]const u8{ "_acme-challenge.a.example.test", "a/b.test", "a&b.test", "." }) |target| {
        const entries = [_]Entry{.{ .name = "_acme-challenge.a.example.test", .kind = .cname, .values = &.{target} }};
        var world: World = .{ .entries = &entries, .servers = servers };
        try world.expect_failure(.alias_unusable);
        try testing.expectEqual(0, world.writes);
    }
}

test "the name servers of an alias's target are not those of the zone" {
    const entries = zone ++ [_]Entry{
        .{ .name = "a.example.test", .kind = .ns, .values = &.{"n9.other.test"}, .is_behind_alias = true },
        .{ .name = "n9.other.test", .kind = .a, .values = &.{"192.0.2.9"} },
    };
    var world: World = .{ .entries = entries, .servers = servers };
    try testing.expectEqual(.done, try world.run(.publish));
    try testing.expectEqual(2, world.looks);
}

test "nothing is written for a name with no zone or no name server that has an address" {
    var world: World = .{ .entries = &.{}, .servers = servers };
    try world.expect_failure(.zone_unknown);
    world = .{ .entries = zone[0..1], .servers = servers };
    try world.expect_failure(.zone_unknown);
    try testing.expectEqual(0, world.writes);
}

test "a resolver or a provider that fails for a moment is asked again" {
    var world: World = .{ .entries = zone, .servers = servers, .timeouts = limits.publish_tries_max - 1, .write_failures = limits.publish_tries_max - 1 };
    try testing.expectEqual(.done, try world.run(.publish));
    world = .{ .entries = zone, .servers = servers, .timeouts = limits.publish_tries_max };
    try world.expect_failure(.resolver_unavailable);
    world = .{ .entries = zone, .servers = servers, .write_failures = limits.publish_tries_max };
    try world.expect_failure(.provider_unavailable);
    world = .{ .entries = zone, .servers = servers, .is_refused = true };
    try world.expect_failure(.change_refused);
    try testing.expectEqual(1, world.writes);
}

test "a proof that is a file is not looked for in the DNS" {
    var publisher: Publisher = .init(&.{ .resolvers = &World.resolvers });
    publisher.remove(&.of_content("a.test", &try .from("token.thumbprint")));
    try testing.expectEqualDeep(dns_publisher.Step{ .failed = .not_a_record }, publisher.next(0));
}
