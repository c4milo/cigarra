//! An authority whose directory takes less than before, and then takes it again.
const std = @import("std");
const cigarra = @import("cigarra");
const world_module = @import("world.zig");

const testing = std.testing;
const World = world_module.World;
const start = world_module.start;
const minute = cigarra.time.minute_ms;
const day = cigarra.time.day_ms;

test "a profile that comes back is asked for at the next attempt" {
    var world: World = undefined;
    try world.init(1);
    defer world.deinit();
    world.authority.has_profile = false;
    const copy = try world.add_copy();
    try world.run_until(start + minute / 2);
    try testing.expectEqual(.request_refused, copy.renewer.report(world.authority.now).reason);
    try testing.expectEqual(0, world.authority.orders.items.len);
    world.authority.has_profile = true;
    try world.run_until(start + 5 * minute);
    try testing.expectEqual(1, world.authority.certificates_made);
}

test "an account stays in use when a new one needs an external account" {
    var world: World = undefined;
    try world.init(2);
    defer world.deinit();
    _ = try world.add_copy();
    try world.run_until(start + day);
    world.authority.needs_external_account = true;
    world.authority.wants_renewals_now = true;
    // The first signed request of the renewal is refused, as if the account were blocked for a moment.
    const turns_max = 10_000;
    for (0..turns_max) |_| {
        const copy = world.next_copy();
        if (copy.renewer.is_issuing) break;
        try world.turn(copy, 40);
    } else return error.NoRenewal;
    world.authority.fault = .{ .at = world.authority.handled + 1, .kind = .account_unknown };
    try world.run_until(world.authority.now + minute / 2);
    try testing.expectEqual(.account_refused, world.copies.items[0].renewer.report(world.authority.now).reason);
    // The next certificate has a window that has not come.
    world.authority.wants_renewals_now = false;
    try world.run_until(world.authority.now + 5 * minute);
    try testing.expectEqual(2, world.authority.certificates_made);
    try testing.expectEqual(1, world.authority.accounts.items.len);
}
