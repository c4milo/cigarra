//! What a renewer and a reader do when somebody changed or deleted an object of the storage.
const std = @import("std");
const cigarra = @import("cigarra");
const world_module = @import("world.zig");

const testing = std.testing;
const World = world_module.World;
const start = world_module.start;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;

/// Runs a new copy over the storage as it is, and gives the failure that it has.
fn failure_after(world: *World, wait: cigarra.time.Time) !?cigarra.renewer.Failure {
    const copy = &world.copies.items[0];
    try world.start_copy(copy);
    copy.at = world.authority.now;
    try world.run_until(world.authority.now + wait);
    return copy.renewer.report(world.authority.now).failure;
}

/// The ledger with one text in it changed.
fn put_ledger_with(world: *World, ledger: []const u8, old: []const u8, new: []const u8) !void {
    try testing.expect(std.mem.indexOf(u8, ledger, old) != null);
    try world.put(.ledger, try std.mem.replaceOwned(u8, world.arena(), ledger, old, new));
}

test "a ledger whose parts do not fit together is refused, and orders nothing" {
    var world: World = undefined;
    try world.init(1);
    defer world.deinit();
    _ = try world.add_copy();
    try world.run_until(start + day);
    const ledger = world.object(.ledger).?;
    const requests = world.authority.handled;
    try world.put(.ledger, "{\"format\":2}");
    try testing.expectEqual(.storage_unreadable, (try failure_after(&world, hour / 2)).?);
    for ([_][2][]const u8{
        .{ "\"number\":1", "\"number\":1,\"unknown\":1" },
        .{ "\"number\":1", "\"number\":0" },
        .{ "\"number\":1", "\"number\":18446744073709551615" },
        .{ "\"number\":1", "\"number\":1,\"key\":\"AAAA\"" },
        .{ "\"orders\":[", "\"order\":\"https://ca.test/orders/0\",\"certificates\":[" },
        .{ "\"orders\":[", "\"orders\":[9223372036854775807," },
        .{ "\"not_after\":", "\"not_before\":9000000000000000,\"not_after\":" },
        .{ "\"not_after\":", "\"not_after\":9223372036854775807,\"renew_at\":" },
        .{ "\"certificate_id\":\"", "\"certificate_id\":\"../../x?" },
        .{ "\"number\":1", "\"number\":1,\"order\":\"https://b.test/orders/0\"" },
        .{ "\"number\":1", "\"number\":1,\"order\":\"https://ca.test/orders/0\\r\\nX: 1\"" },
    }) |change| {
        errdefer std.debug.print("the change: {s}\n", .{change[1]});
        try put_ledger_with(&world, ledger, change[0], change[1]);
        try testing.expectEqual(.storage_unreadable, (try failure_after(&world, hour / 2)).?);
    }
    try testing.expectEqual(1, world.authority.orders.items.len);
    // Only the directory was asked for, for the two orders at a wrong URL.
    try testing.expectEqual(requests + 2, world.authority.handled);
}

test "a reader takes no other chain with our key" {
    var world: World = undefined;
    try world.init(2);
    defer world.deinit();
    _ = try world.add_copy();
    try world.run_until(start + 40 * day);
    const first = world.object(.{ .certificate = 1 }).?;
    const second = world.object(.{ .certificate = 2 }).?;
    const opened = try world.read_certificate();
    // The same chain with one more line end is the same certificate, and still not what the renewer wrote.
    try world.put(.{ .certificate = 2 }, try std.mem.replaceOwned(u8, world.arena(), second, "-----END CERTIFICATE-----\\n\"", "-----END CERTIFICATE-----\\n\\n\""));
    try testing.expectError(error.KeyUnreadable, world.read_certificate());
    try world.put(.{ .certificate = 2 }, first);
    try testing.expectError(error.KeyUnreadable, world.read_certificate());
    try world.put(.{ .certificate = 2 }, second);
    try testing.expectEqualStrings(opened.chain.slice(), (try world.read_certificate()).chain.slice());
}

test "current comes back within a day after somebody deleted it" {
    var world: World = undefined;
    try world.init(3);
    defer world.deinit();
    const copy = try world.add_copy();
    try world.run_until(start + 2 * day);
    try world.remove(.current);
    try testing.expectError(error.NoCertificate, world.read_certificate());
    try world.run_until(start + 3 * day);
    _ = try world.read_certificate();
    try testing.expectEqual(1, world.authority.certificates_made);
    try world.put(.current, "{}");
    try world.run_until(start + 4 * day);
    try testing.expectEqual(.storage_unreadable, copy.renewer.report(world.authority.now).failure.?);
}

test "a certificate of another order is not written over" {
    var other: World = undefined;
    try other.init(4);
    defer other.deinit();
    _ = try other.add_copy();
    try other.run_until(start + hour);
    var world: World = undefined;
    try world.init(5);
    defer world.deinit();
    const copy = try world.add_copy();
    const body = other.object(.{ .certificate = 1 }).?;
    try world.put(.{ .certificate = 1 }, body);
    try world.run_until(start + hour / 2);
    try testing.expectEqual(.number_taken, copy.renewer.report(world.authority.now).failure.?);
    try testing.expectEqualStrings(body, world.object(.{ .certificate = 1 }).?);
    try testing.expectEqual(null, world.object(.current));
}

test "an account that is gone from the storage makes a new one, which renews" {
    var world: World = undefined;
    try world.init(6);
    defer world.deinit();
    const copy = try world.add_copy();
    try world.run_until(start + 10 * day);
    try world.remove(.account);
    try world.start_copy(copy);
    copy.at = world.authority.now;
    try world.run_until(start + 33 * day);
    _ = try world.read_certificate();
    try testing.expectEqual(2, world.authority.accounts.items.len);
    try testing.expectEqual(2, world.authority.certificates_made);
    // The certificate of the first account is not one that the second one can replace.
    try testing.expectEqual(null, world.authority.orders.items[1].replaces);
}

test "a slow copy does not put current back to its own older certificate" {
    var world: World = undefined;
    try world.init(7);
    defer world.deinit();
    const copy = try world.add_copy();
    const turns_max = 1_000;
    for (0..turns_max) |_| {
        if (copy.renewer.state == .certificate_write) break;
        try world.turn(copy, 40);
    } else return error.NoCertificate;
    const newer = "{\"format\":1,\"number\":7}";
    try world.put(.current, newer);
    try world.run_until(start + hour);
    try testing.expectEqual(1, copy.renewer.ledger.current.?);
    try testing.expectEqualStrings(newer, world.object(.current).?);
}
