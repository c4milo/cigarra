//! One copy of a program that keeps a certificate valid: for a year, after a fault or a crash at each step, and
//! with each failure that a person must end.
const std = @import("std");
const cigarra = @import("cigarra");
const authority_module = @import("authority.zig");
const storage_module = @import("storage.zig");
const world_module = @import("world.zig");

const testing = std.testing;
const World = world_module.World;
const start = world_module.start;
const minute = cigarra.time.minute_ms;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;

test {
    _ = storage_module;
    _ = @import("renewal_conformance_test.zig");
    _ = @import("reader_test.zig");
    _ = @import("proof_removal_test.zig");
}

test "a certificate is renewed for a year with nobody's help" {
    var world: World = undefined;
    try world.init(1);
    defer world.deinit();
    const copy = try world.add_copy();
    try world.run_until(start + hour);
    var least_left: cigarra.time.Time = std.math.maxInt(cigarra.time.Time);
    for (0..366) |number| {
        try world.run_until(start + hour + @as(cigarra.time.Time, @intCast(number)) * day);
        const opened = try world.read_certificate();
        least_left = @min(least_left, opened.certificate.not_after - world.authority.now);
        try testing.expect(!copy.renewer.report(world.authority.now).needs_person);
    }
    // One at the start, and one each 29 to 31 days.
    try testing.expect(world.authority.certificates_made >= 12 and world.authority.certificates_made <= 13);
    try testing.expect(least_left > 13 * day);
    try testing.expectEqual(world.authority.certificates_made, world.authority.orders.items.len);
    try testing.expectEqual(1, world.authority.accounts.items.len);
    // Each order but the first one names the certificate that it replaces, so it counts against no limit.
    for (world.authority.orders.items[1..]) |order| try testing.expect(order.replaces != null);
    try testing.expectEqual(0, world.proofs.count());
}

test "a certificate that the authority must revoke is renewed within a day" {
    var world: World = undefined;
    try world.init(2);
    defer world.deinit();
    _ = try world.add_copy();
    try world.run_until(start + 5 * day);
    try testing.expectEqual(1, world.authority.certificates_made);
    world.authority.wants_renewals_now = true;
    try world.run_until(start + 6 * day);
    try testing.expect(world.authority.certificates_made >= 2);
}

/// Runs the first order and one renewal, and expects two certificates of two orders.
fn expect_two_certificates(world: *World) !void {
    try world.run_until(start + 40 * day);
    _ = try world.read_certificate();
    try testing.expectEqual(2, world.authority.certificates_made);
    try testing.expectEqual(2, world.authority.orders.items.len);
    try testing.expectEqual(1, world.authority.accounts.items.len);
}

const places_max = 600;

test "one fault of the authority at any request ends in the same certificates" {
    for (std.enums.values(authority_module.Fault)) |kind| {
        var was_reached = true;
        var at: usize = 0;
        while (was_reached and at < places_max) : (at += 1) {
            // The questions between two renewals are all alike.
            if (at > 20 and at < 150) continue;
            var world: World = undefined;
            try world.init(at);
            defer world.deinit();
            _ = try world.add_copy();
            world.authority.fault = .{ .at = at, .kind = kind };
            errdefer std.debug.print("the fault: {t} at request {d}\n", .{ kind, at });
            try expect_two_certificates(&world);
            was_reached = world.authority.handled > at;
        }
        try testing.expect(at > 150 and at < places_max);
    }
}

test "one fault of the storage at any request ends in the same certificates" {
    for (std.enums.values(storage_module.Fault)) |kind| {
        var was_reached = true;
        var at: usize = 0;
        while (was_reached and at < places_max) : (at += 1) {
            if (at > 30 and at < 360) continue;
            var world: World = undefined;
            try world.init(at);
            defer world.deinit();
            const copy = try world.add_copy();
            world.storage.fault = .{ .at = at, .kind = kind };
            errdefer std.debug.print("the fault: {t} at request {d}\n", .{ kind, at });
            try expect_two_certificates(&world);
            // A write that happened with no answer is not counted as two attempts.
            try testing.expectEqual(2, copy.renewer.ledger.number);
            was_reached = world.storage.handled > at;
        }
        try testing.expect(at > 360 and at < places_max);
    }
}

test "a storage that is down for three days costs no certificate" {
    var world: World = undefined;
    try world.init(3);
    defer world.deinit();
    const copy = try world.add_copy();
    try world.run_until(start + 28 * day);
    world.storage.is_down = true;
    try world.run_until(start + 31 * day);
    try testing.expectEqual(cigarra.renewer.Failure.storage_unavailable, copy.last_check.?.failure.?);
    world.storage.is_down = false;
    try expect_two_certificates(&world);
}

test "a copy that knows of no certificate says so when the storage stays down" {
    var world: World = undefined;
    try world.init(15);
    defer world.deinit();
    const copy = try world.add_copy();
    world.storage.is_down = true;
    try world.run_until(start + 90 * cigarra.time.second_ms);
    try testing.expect(!copy.renewer.report(world.authority.now).needs_person);
    try world.run_until(start + 5 * minute);
    try testing.expect(copy.renewer.report(world.authority.now).needs_person);
    world.storage.is_down = false;
    try world.run_until(start + hour);
    try testing.expect(!copy.renewer.report(world.authority.now).needs_person);

    // With a certificate that lasts, nobody has to look yet.
    world.storage.is_down = true;
    try world.run_until(start + day);
    try testing.expect(!copy.renewer.report(world.authority.now).needs_person);
    try world.start_copy(copy);
    try world.run_until(start + day + 5 * minute);
    try testing.expect(copy.renewer.report(world.authority.now).needs_person);
}

test "a wrong proof is tried a few times a day, and then the certificate comes" {
    for ([_]bool{ true, false }) |is_careless| {
        var world: World = undefined;
        try world.init(4);
        defer world.deinit();
        const copy = try world.add_copy();
        world.is_careless = is_careless;
        world.proof_appears = is_careless;
        try world.run_until(start + 10 * day);
        const report = copy.renewer.report(world.authority.now);
        try testing.expect(report.needs_person);
        try testing.expect(report.failures > 10 and report.failures < 16);
        try testing.expectEqual(if (is_careless) cigarra.issuance.Reason.challenge_failed else .proof_unpublished, report.reason.?);
        world.is_careless = false;
        world.proof_appears = true;
        try world.run_until(start + 11 * day + hour);
        _ = try world.read_certificate();
        try testing.expect(!copy.renewer.report(world.authority.now).needs_person);
        try testing.expectEqual(1, world.authority.certificates_made);
    }
}

/// Runs a copy again after a first one, and gives the failure that it has.
fn failure_of(world: *World, copy: *world_module.Copy) !?cigarra.renewer.Failure {
    try world.start_copy(copy);
    copy.at = world.authority.now;
    copy.last_check = null;
    try world.run_until(world.authority.now + 20 * minute);
    const report = copy.renewer.report(world.authority.now);
    try testing.expectEqual(copy.last_check.?.failure, report.failure);
    try testing.expectEqual(report.failure != null, report.needs_person);
    return report.failure;
}

test "a renewer takes no storage key of zeros" {
    var world: World = undefined;
    try world.init(6);
    defer world.deinit();
    const copy = try world.add_copy();
    inline for (.{ "storage_key", "account_storage_key" }) |field| {
        var options = copy.renewer.options;
        @field(options, field) = &@splat(0);
        try testing.expectError(error.StorageKeyMissing, copy.renewer.init(&options));
    }
}

test "what a person must end stops the program before an order" {
    var world: World = undefined;
    try world.init(5);
    defer world.deinit();
    const copy = try world.add_copy();
    try world.run_until(start + day);
    const good = world.object(.ledger).?;

    copy.owner = "sign-in";
    try testing.expectEqual(.owned_by_another, (try failure_of(&world, copy)).?);
    copy.owner = "us proxies";
    try testing.expectEqual(null, try failure_of(&world, copy));
    copy.storage_key = &@splat(9);
    try testing.expectEqual(.key_unreadable, (try failure_of(&world, copy)).?);
    copy.storage_key = &world_module.storage_key;
    try testing.expectEqual(null, try failure_of(&world, copy));

    // Somebody deletes the ledger: the numbers go on after the certificate that is there.
    try world.remove(.ledger);
    try testing.expectEqual(null, try failure_of(&world, copy));
    try testing.expect(world.object(.{ .certificate = 1 }) != null and world.object(.{ .certificate = 2 }) != null);
    try testing.expectEqual(2, world.authority.certificates_made);

    try world.put(.ledger, good);
    try world.remove(.ledger);
    try world.put(.account, "{\"format\":1,\"key\":\"AAAA\"}");
    try testing.expectEqual(.key_unreadable, (try failure_of(&world, copy)).?);
    try testing.expectEqual(2, world.authority.certificates_made);
}
