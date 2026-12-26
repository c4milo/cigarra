//! Copies that crash at each step, and copies that work at the same time. However they meet, there is one account,
//! no limit is reached, and the certificate in the storage is always whole.
const std = @import("std");
const cigarra = @import("cigarra");
const world_module = @import("world.zig");
const authority_module = @import("authority.zig");
const storage_module = @import("storage.zig");

const testing = std.testing;
const World = world_module.World;
const start = world_module.start;
const minute = cigarra.time.minute_ms;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;
const places_max = 400;

test "a copy that crashes at any turn leaves enough for the next one" {
    for ([_]cigarra.time.Time{ start, start + 28 * day }) |from| {
        var at: usize = 0;
        while (at < places_max) : (at += 1) {
            var world: World = undefined;
            try world.init(at);
            defer world.deinit();
            const copy = try world.add_copy();
            try world.run_until(from);
            errdefer std.debug.print("the crash: at turn {d} after {d} days\n", .{ at, @divFloor(from - start, day) });
            const before = world.authority.certificates_made;
            for (0..at) |_| try world.turn(copy, 40);
            const is_past_the_end = world.authority.certificates_made > before and copy.last_check != null and copy.at > world.authority.now + hour;
            // A step that the copy began happens, and nobody hears its answer.
            try world.start_copy(copy);
            copy.at = world.authority.now + minute;
            try world.run_until(from + 5 * day);
            _ = try world.read_certificate();
            try testing.expectEqual(before + 1, world.authority.certificates_made);
            try testing.expectEqual(before + 1, world.authority.orders.items.len);
            try testing.expectEqual(1, world.authority.accounts.items.len);
            try testing.expectEqual(0, world.proofs.count());
            if (is_past_the_end) break;
        }
        try testing.expect(at > 60 and at < places_max);
    }
}

/// A delay that is mostly short. Now and then a copy stops for longer than its claim lasts.
fn delay_of(random: std.Random) cigarra.time.Time {
    return switch (random.uintLessThan(u32, 100)) {
        0 => random.intRangeAtMost(cigarra.time.Time, minute, 30 * minute),
        1...5 => random.intRangeAtMost(cigarra.time.Time, 1_000, 30_000),
        else => random.intRangeAtMost(cigarra.time.Time, 20, 200),
    };
}

/// Makes the next request to the authority or to the storage fail, or a copy crash, now and then.
fn disturb(world: *World, copy: *world_module.Copy, random: std.Random) !void {
    switch (random.uintLessThan(u32, 150)) {
        0 => world.authority.fault = .{ .at = world.authority.handled, .kind = random.enumValue(authority_module.Fault) },
        1 => world.storage.fault = .{ .at = world.storage.handled, .kind = random.enumValue(storage_module.Fault) },
        2 => try world.start_copy(copy),
        else => {},
    }
}

fn run_copies(seed: u64) !void {
    var world: World = undefined;
    try world.init(seed);
    defer world.deinit();
    var generator: std.Random.DefaultPrng = .init(seed ^ 0x5eed);
    const random = generator.random();
    for (0..3) |_| _ = try world.add_copy();
    var has_certificate = false;
    const turns_max = 100_000;
    for (0..turns_max) |_| {
        const copy = world.next_copy();
        if (copy.at > start + 70 * day) break;
        try disturb(&world, copy, random);
        try world.turn(copy, delay_of(random));
        // Once there is a certificate, a reader always gets a whole one.
        if (world.object(.current) == null) continue;
        has_certificate = true;
        if (copy.todo != .do) continue;
        const opened = try world.read_certificate();
        try testing.expect(opened.certificate.not_after - world.authority.now > 10 * day);
    }
    try testing.expect(has_certificate);
    try testing.expectEqual(1, world.authority.accounts.items.len);
    try testing.expect(world.authority.certificates_made >= 3 and world.authority.certificates_made <= 5);
    // Once each copy has done its work, no proof is left.
    try world.run_until(start + 73 * day);
    try testing.expectEqual(0, world.proofs.count());
}

test "three copies at once share the work" {
    for (0..40) |seed| {
        errdefer std.debug.print("the seed: {d}\n", .{seed});
        try run_copies(seed);
    }
}
