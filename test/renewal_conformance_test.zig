//! What RFC 9773 asks of a client that keeps a certificate valid.
const std = @import("std");
const cigarra = @import("cigarra");
const world_module = @import("world.zig");

const testing = std.testing;
const World = world_module.World;
const start = world_module.start;
const minute = cigarra.time.minute_ms;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;
const incident = "https://ca.test/incident";

test "RFC 9773 §4.3: the authority says how often it is asked" {
    var world: World = undefined;
    try world.init(1);
    defer world.deinit();
    _ = try world.add_copy();
    try world.run_until(start + 10 * day);
    // The authority asks for 6 hours, so 4 questions a day.
    const asked = world.authority.renewals_asked;
    try testing.expect(asked >= 38 and asked <= 41);
}

test "RFC 9773 §4.3: nobody asks about a certificate that ended" {
    var world: World = undefined;
    try world.init(1);
    defer world.deinit();
    const copy = try world.add_copy();
    // The program ends between its first certificate and the first question about it, and comes back too late.
    const turns_max = 1_000;
    for (0..turns_max) |_| {
        if (copy.renewer.ledger.current != null) break;
        try world.turn(copy, 40);
    } else return error.NoCertificate;
    try testing.expectEqual(null, copy.renewer.ledger.plan());
    try world.start_copy(copy);
    copy.at = start + 50 * day;
    try world.run_until(start + 50 * day + minute);
    try testing.expectEqual(2, world.authority.certificates_made);
    try testing.expect(world.authority.renewals_asked > 0);
    try testing.expectEqual(0, world.authority.ended_asked);
}

test "RFC 9773 §4.2: a person can read why the authority chose its window" {
    var world: World = undefined;
    try world.init(2);
    defer world.deinit();
    const copy = try world.add_copy();
    try world.run_until(start + hour);
    try testing.expectEqual(null, copy.renewer.report(world.authority.now).explanation_url);
    world.authority.explanation_url = incident;
    try world.run_until(start + day);
    try testing.expectEqualStrings(incident, copy.renewer.report(world.authority.now).explanation_url.?);
    // A question that fails moves no time, and takes no page away.
    world.authority.fault = .{ .at = world.authority.handled, .kind = .unavailable };
    try world.run_until(start + day + 7 * hour);
    try testing.expect(world.authority.handled > world.authority.fault.?.at);
    try testing.expectEqualStrings(incident, copy.renewer.report(world.authority.now).explanation_url.?);

    // The page is not about the new certificate, whose window nobody asked for yet.
    const turns_max = 10_000;
    for (0..turns_max) |_| {
        if (copy.renewer.ledger.current == 2) break;
        try world.turn(copy, 40);
    } else return error.NotRenewed;
    try testing.expectEqual(null, copy.renewer.report(world.authority.now).explanation_url);
}

test "RFC 9773 §4.2: the page is known to the copy that asked last" {
    var world: World = undefined;
    try world.init(4);
    defer world.deinit();
    for (0..2) |_| _ = try world.add_copy();
    world.authority.explanation_url = incident;
    try world.run_until(start + 3 * day);
    var known: usize = 0;
    for (world.copies.items) |*copy| known += @intFromBool(copy.renewer.report(world.authority.now).explanation_url != null);
    try testing.expectEqual(1, known);
}

test "RFC 9773 §5: an authority with no windows hears of no certificate that an order replaces" {
    var world: World = undefined;
    try world.init(3);
    defer world.deinit();
    world.authority.has_windows = false;
    _ = try world.add_copy();
    try world.run_until(start + 40 * day);
    try testing.expectEqual(2, world.authority.certificates_made);
    try testing.expectEqual(0, world.authority.renewals_asked);
    for (world.authority.orders.items) |order| try testing.expectEqual(null, order.replaces);
}
