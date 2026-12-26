//! No proof stays in the DNS: also when its provider fails for a while, when a copy comes back after a long stop,
//! and when many copies crash and wait. `copies.zig` has the crash at each step of one copy.
const std = @import("std");
const cigarra = @import("cigarra");
const world_module = @import("world.zig");

const testing = std.testing;
const World = world_module.World;
const start = world_module.start;
const minute = cigarra.time.minute_ms;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;

test "a proof that could not be taken away is taken away later" {
    var world: World = undefined;
    try world.init(1);
    defer world.deinit();
    const copy = try world.add_copy();
    world.proofs_stay = true;
    try world.run_until(start + 3 * hour);
    try testing.expectEqual(1, world.proofs.count());
    try testing.expectEqual(null, copy.renewer.report(world.authority.now).failure);
    // Another run knows about it from the ledger alone.
    try world.start_copy(copy);
    world.proofs_stay = false;
    try world.run_until(start + 4 * hour + minute);
    try testing.expectEqual(0, world.proofs.count());
    try testing.expectEqual(1, world.authority.certificates_made);
}

test "a provider that takes no proof away stops no renewal" {
    var world: World = undefined;
    try world.init(2);
    defer world.deinit();
    const copy = try world.add_copy();
    world.proofs_stay = true;
    // One more than the ledger can hold.
    const renewals = cigarra.limits.proofs_max;
    try world.run_until(start + (renewals * 31 + 1) * day);
    try testing.expectEqual(1 + renewals, world.authority.certificates_made);
    try testing.expectEqual(1 + renewals, world.proofs.count());
    try testing.expectEqual(0, copy.renewer.report(world.authority.now).failures);
    world.proofs_stay = false;
    try world.run_until(world.authority.now + 2 * hour);
    try testing.expectEqual(1, world.proofs.count());
}

test "the proof of an attempt that failed is taken away" {
    var world: World = undefined;
    try world.init(3);
    defer world.deinit();
    const copy = try world.add_copy();
    world.is_careless = true;
    try world.run_until(start + minute);
    try testing.expectEqual(.challenge_failed, copy.renewer.report(world.authority.now).reason.?);
    try testing.expectEqual(0, world.proofs.count());
}

test "a copy that publishes a proof after another one took it away takes it away again" {
    var world: World = undefined;
    try world.init(4);
    defer world.deinit();
    _ = try world.add_copy();
    const turns_max = 100;
    for (0..turns_max) |_| {
        const slow = &world.copies.items[0];
        if (slow.todo == .do and slow.todo.do == .publish) break;
        try world.turn(slow, 40);
    } else return error.NothingPublished;
    world.copies.items[0].at = start + 30 * minute;
    _ = try world.add_copy();
    try world.run_until(start + 29 * minute);
    try testing.expectEqual(1, world.authority.certificates_made);
    try testing.expectEqual(0, world.proofs.count());
    try world.turn(&world.copies.items[0], 40);
    try testing.expectEqual(1, world.proofs.count());
    // The ledger does not hold this one, so a removal that fails adds it.
    world.proofs_stay = true;
    try world.run_until(start + hour);
    try testing.expectEqual(1, world.proofs.count());
    world.proofs_stay = false;
    try world.start_copy(&world.copies.items[0]);
    try world.run_until(start + 3 * hour);
    try testing.expectEqual(0, world.proofs.count());
    try testing.expectEqual(1, world.authority.certificates_made);
}
