//! A program that uses a certificate, beside the one that renews it, with the same simulated storage.
const std = @import("std");
const cigarra = @import("cigarra");
const world_module = @import("world.zig");

const testing = std.testing;
const Reader = cigarra.Reader;
const Time = cigarra.time.Time;
const World = world_module.World;
const start = world_module.start;
const minute = cigarra.time.minute_ms;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;

const other_key: cigarra.StorageKey = @splat(9);

/// A web server that uses the certificate.
const Server = struct {
    world: *World,
    reader: *Reader,
    uses: usize = 0,
    reads: usize = 0,
    /// What it has on its disk.
    copy: []const u8 = "",

    fn init(world: *World) !Server {
        const server: Server = .{ .world = world, .reader = try world.arena().create(Reader) };
        try server.reader.init(&options(world));
        return server;
    }

    /// Starts again with nothing but the disk.
    fn restart(server: *Server) !void {
        server.reader.deinit();
        try server.reader.init(&options(server.world));
        try server.reader.start_from(server.copy, server.world.authority.now);
    }

    /// Does what the reader asks, until it waits.
    fn look(server: *Server) !cigarra.reader.NextCheck {
        const now = server.world.authority.now;
        for (0..10) |_| switch (server.reader.next(now)) {
            .next_check => |next_check| return next_check,
            .use => |use| {
                server.uses += 1;
                server.copy = try server.world.arena().dupe(u8, use.copy);
                try testing.expectEqual(server.reader.certificate().?, use.certificate);
            },
            .read => |path| {
                server.reads += 1;
                switch (try server.world.storage.read(path)) {
                    .found => |found| server.reader.found(found.body, now),
                    .absent => server.reader.absent(now),
                    .unread => server.reader.unread(now),
                    else => unreachable,
                }
            },
        };
        return error.TooManySteps;
    }

    fn expect_failure(server: *Server, expected: cigarra.reader.Failure) !void {
        const world = server.world;
        const number = server.reader.number;
        world.authority.now = @max(world.authority.now, server.reader.next_check.until);
        const next_check = try server.look();
        try testing.expectEqual(expected, next_check.failure);
        const report = server.reader.report(world.authority.now);
        try testing.expectEqual(expected, report.failure);
        try testing.expectEqual(number, report.number);
        try testing.expectEqual(expected.needs_person(), report.needs_person);
    }
};

fn options(world: *World) cigarra.reader.Options {
    return .{ .crypto = &world.crypto, .directory_url = world_module.directory_url, .name = world_module.name, .storage_key = &world_module.storage_key };
}

test "a server uses each renewal within 5 minutes, for a year" {
    var world: World = undefined;
    try world.init(1);
    defer world.deinit();
    _ = try world.add_copy();
    try world.run_until(start + hour);
    var server: Server = try .init(&world);
    var at: Time = start + hour;
    while (at < start + 366 * day) {
        try world.run_until(at);
        const next_check = try server.look();
        try testing.expectEqual(null, next_check.failure);
        try testing.expectEqual(at + 5 * minute, next_check.until);
        const newest = try world.read_certificate();
        try testing.expectEqualStrings(newest.chain.slice(), server.reader.certificate().?.chain.slice());
        try testing.expectEqualSlices(u8, &newest.key.private_key, &server.reader.certificate().?.key.private_key);
        try testing.expect(!server.reader.report(at).needs_person);
        at = next_check.until;
        // The looks between two renewals are all alike.
        if (server.reads % 40 == 0) at += 5 * day;
    }
    try testing.expectEqual(world.authority.certificates_made, server.uses);
}

test "a server that starts before the first certificate waits for it" {
    var world: World = undefined;
    try world.init(2);
    defer world.deinit();
    var server: Server = try .init(&world);
    try testing.expectEqual(null, server.reader.certificate());
    for (0..3) |failures| {
        try testing.expect(!server.reader.report(world.authority.now).needs_person or failures == 3);
        const next_check = try server.look();
        try testing.expectEqual(.certificate_missing, next_check.failure);
        try testing.expectEqual(world.authority.now + minute, next_check.until);
        world.authority.now = next_check.until;
    }
    try testing.expect(server.reader.report(world.authority.now).needs_person);
    const copy = try world.add_copy();
    try testing.expectEqual(world.authority.now, copy.at);
    try world.run_until(world.authority.now + hour);
    try testing.expectEqual(null, (try server.look()).failure);
    try testing.expectEqual(1, server.uses);
    try testing.expect(!server.reader.report(world.authority.now).needs_person);
}

/// A world with one certificate, and a server that uses it.
fn begin(world: *World, seed: u64) !Server {
    try world.init(seed);
    errdefer world.deinit();
    _ = try world.add_copy();
    try world.run_until(start + hour);
    var server: Server = try .init(world);
    _ = try server.look();
    try testing.expectEqual(1, server.uses);
    return server;
}

test "a server starts from its disk when the storage is down, and looks for a newer one at once" {
    var world: World = undefined;
    var server = try begin(&world, 3);
    defer world.deinit();
    world.storage.is_down = true;
    try server.restart();
    try server.expect_failure(.storage_unavailable);
    try testing.expectEqual(2, server.uses);
    try testing.expectEqual(1, server.reader.number);

    world.storage.is_down = false;
    try world.run_until(start + 40 * day);
    try server.restart();
    try testing.expectEqual(null, (try server.look()).failure);
    // The one of the disk, and then the renewal.
    try testing.expectEqual(4, server.uses);
    try testing.expectEqual(2, server.reader.number);
}

test "a copy that is cut, changed, old or of another key is not used" {
    var world: World = undefined;
    var server = try begin(&world, 4);
    defer world.deinit();
    const now = world.authority.now;
    var reader: Reader = undefined;
    for (0..server.copy.len) |len| {
        try reader.init(&options(&world));
        defer reader.deinit();
        try testing.expect(std.meta.isError(reader.start_from(server.copy[0..len], now)));
        try testing.expectEqual(null, reader.certificate());
    }
    const changed = try world.arena().dupe(u8, server.copy);
    changed[std.mem.indexOf(u8, changed, "\"number\":1").? + 9] = '2';
    var wrong = options(&world);
    wrong.storage_key = &other_key;
    for ([_]struct { cigarra.reader.Options, []const u8, Time, anyerror }{
        .{ options(&world), changed, now, error.KeyUnreadable },
        .{ options(&world), server.copy, now + 50 * day, error.DatesWrong },
        .{ wrong, server.copy, now, error.KeyUnreadable },
    }) |case| {
        try reader.init(&case[0]);
        defer reader.deinit();
        try testing.expectError(case[3], reader.start_from(case[1], case[2]));
        // It goes on with the storage.
        try testing.expect(reader.next(now) == .read);
        reader.unread(now);
    }
}

test "a server keeps its certificate when the storage holds a wrong one" {
    var world: World = undefined;
    var server = try begin(&world, 5);
    defer world.deinit();
    const first = world.object(.{ .certificate = 1 }).?;
    try world.put(.current, "no record");
    try server.expect_failure(.storage_unreadable);
    try world.put(.current, "{\"format\":1,\"number\":7}");
    try server.expect_failure(.certificate_missing);
    // The key is encrypted for the first number.
    try world.put(.{ .certificate = 7 }, first);
    try server.expect_failure(.key_unreadable);
    try world.put(.{ .certificate = 7 }, try world.arena().alloc(u8, cigarra.limits.object_bytes_max + 1));
    try server.expect_failure(.storage_unreadable);
    world.storage.is_down = true;
    try server.expect_failure(.storage_unavailable);
    world.storage.is_down = false;

    try world.put(.current, "{\"format\":1,\"number\":1}");
    world.authority.now = server.reader.next_check.until;
    try testing.expectEqual(null, (try server.look()).failure);
    try testing.expectEqual(1, server.uses);
}

test "a server does not go back to an older certificate, and says when its own ends soon" {
    var world: World = undefined;
    var server = try begin(&world, 6);
    defer world.deinit();
    try world.run_until(start + 40 * day);
    _ = try server.look();
    try testing.expectEqual(2, server.reader.number);
    try world.put(.current, "{\"format\":1,\"number\":1}");
    try server.expect_failure(.certificate_older);

    const not_after = server.reader.report(0).not_after.?;
    world.storage.is_down = true;
    world.authority.now = not_after - 13 * day;
    _ = try server.look();
    try testing.expect(!server.reader.report(world.authority.now).needs_person);
    try testing.expect(server.reader.report(not_after - 11 * day).needs_person);
}

test "a reader keeps no private key that it does not use" {
    var world: World = undefined;
    var server = try begin(&world, 7);
    defer world.deinit();
    const used = server.reader.certificate().?;
    try world.run_until(start + 40 * day);
    _ = try server.look();
    try testing.expect(used != server.reader.certificate().?);
    try testing.expect(std.mem.allEqual(u8, &used.key.private_key, 0));
    try testing.expect(!std.mem.allEqual(u8, &server.reader.certificate().?.key.private_key, 0));
}

test "a clock that went back does not stop the looks" {
    var world: World = undefined;
    var server = try begin(&world, 8);
    defer world.deinit();
    try testing.expect(server.reader.next(world.authority.now + minute) == .next_check);
    try testing.expect(server.reader.next(world.authority.now - day) == .read);
}

test "a reader needs a name, a directory and a storage key" {
    var reader: Reader = undefined;
    var world: World = undefined;
    try world.init(9);
    defer world.deinit();
    var wrong = options(&world);
    wrong.name = "A.test";
    try testing.expectError(error.NameInvalid, reader.init(&wrong));
    wrong = options(&world);
    wrong.directory_url = "http://ca.test/directory";
    try testing.expectError(error.DirectoryUrlInvalid, reader.init(&wrong));
    wrong = options(&world);
    wrong.storage_key = &@splat(0);
    try testing.expectError(error.StorageKeyMissing, reader.init(&wrong));
}
