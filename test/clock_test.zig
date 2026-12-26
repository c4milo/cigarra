//! Clocks that are wrong, and an authority that asks for a wait of years. Nothing stops for good, and no limit is
//! passed.
const std = @import("std");
const cigarra = @import("cigarra");
const world_module = @import("world.zig");

const testing = std.testing;
const World = world_module.World;
const start = world_module.start;
const minute = cigarra.time.minute_ms;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;
const year = 365 * day;

test "a clock that is behind waits for its certificate, and orders no other" {
    for ([_]cigarra.time.Time{ -3 * hour, -30 * hour }) |clock_ms| {
        var world: World = undefined;
        try world.init(1);
        defer world.deinit();
        const copy = try world.add_copy();
        copy.clock_ms = clock_ms;
        try world.run_until(start + hour);
        try testing.expectEqual(.clock_wrong, copy.renewer.report(world.authority.now + clock_ms).reason.?);
        try world.run_until(start + 4 * day);
        _ = try world.read_certificate();
        try testing.expectEqual(1, world.authority.certificates_made);
        try testing.expectEqual(1, world.authority.orders.items.len);
    }
}

test "a clock that was a year ahead for a day costs one certificate at most" {
    var world: World = undefined;
    try world.init(2);
    defer world.deinit();
    const copy = try world.add_copy();
    copy.clock_ms = year;
    try world.run_until(start + day);
    copy.clock_ms = 0;
    copy.at = world.authority.now;
    try world.run_until(start + 3 * day);
    _ = try world.read_certificate();
    try testing.expectEqual(1, world.authority.certificates_made);
    try testing.expect(!copy.renewer.report(world.authority.now).needs_person);

    // Nobody can count what the wrong clock wrote, so a person looks before the next order.
    try world.run_until(start + 32 * day);
    const report = copy.renewer.report(world.authority.now);
    try testing.expectEqual(.clock_wrong, report.failure.?);
    try testing.expect(report.needs_person);
    try testing.expectEqual(1, world.authority.certificates_made);
    try world.remove(.ledger);
    try world.run_until(start + 33 * day);
    try testing.expect((try world.read_certificate()).certificate.not_after > start + 70 * day);
    try testing.expectEqual(2, world.authority.certificates_made);
}

test "a clock that goes back a year while the program waits stops nothing" {
    var world: World = undefined;
    try world.init(3);
    defer world.deinit();
    const copy = try world.add_copy();
    copy.clock_ms = year;
    // The wait begins with this clock, and the next look at it is an ordinary one.
    try world.run_until(start + minute);
    try testing.expect(copy.renewer.state == .idle);
    try testing.expect(copy.renewer.next(world.authority.now) != .next_check);
}

test "a wait of a hundred years is one of a week" {
    var world: World = undefined;
    try world.init(4);
    defer world.deinit();
    const copy = try world.add_copy();
    // The directory, a nonce, the account and the order.
    world.authority.fault = .{ .at = 3, .kind = .rate_limited };
    world.authority.rate_limit_ms = 100 * year;
    try world.run_until(start + 6 * day);
    try testing.expectEqual(.rate_limited, copy.renewer.report(world.authority.now).reason.?);
    try testing.expectError(error.NoCertificate, world.read_certificate());
    try world.run_until(start + 8 * day);
    _ = try world.read_certificate();
}

test "an authority that always wants renewals gets three in a week" {
    var world: World = undefined;
    try world.init(5);
    defer world.deinit();
    _ = try world.add_copy();
    world.authority.wants_renewals_now = true;
    // Each step checks the limits.
    try world.run_until(start + 21 * day);
    try testing.expectEqual(9, world.authority.certificates_made);
}

test "an order that nobody went on with for two months is left for a new one" {
    var world: World = undefined;
    try world.init(6);
    defer world.deinit();
    const copy = try world.add_copy();
    const turns_max = 1_000;
    for (0..turns_max) |_| {
        if (copy.renewer.is_issuing and copy.renewer.issuance.state == .finalize) break;
        try world.turn(copy, 40);
    } else return error.NoFinalize;
    try world.start_copy(copy);
    copy.at = start + 60 * day;
    try world.run_until(start + 61 * day);
    _ = try world.read_certificate();
    try testing.expect(world.authority.certificates_made <= 2);
}
