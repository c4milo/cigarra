//! The limits of the simulated authority, seen from a program that keeps no count of its own.
const std = @import("std");
const cigarra = @import("cigarra");
const Authority = @import("authority.zig").Authority;
const program_module = @import("program.zig");
const allowance = @import("allowance.zig");

const testing = std.testing;

test {
    _ = allowance;
}

test "the sixth certificate of a name in a week is refused, with the time of the next one" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var random: program_module.Random = .{};
    const crypto = random.context();
    var authority: Authority = .{ .arena = arena.allocator(), .now = 1_800_000_000_000 };
    var program: program_module.Program = undefined;
    try program.init(&authority, &crypto);
    for (0..allowance.certificates_per_name_set.uses) |_| {
        try testing.expect(try program.run() == .done);
        program.saved.order_url = null;
        program.saved.certificate_key = null;
    }
    const refusal = (try program.run()).stopped;
    try testing.expectEqual(cigarra.issuance.Reason.rate_limited, refusal.reason);
    try testing.expectEqual(1, authority.limits_hit);
    const wait = refusal.until.? - authority.now;
    try testing.expect(wait > 33 * cigarra.time.hour_ms and wait <= 34 * cigarra.time.hour_ms);
    authority.now = refusal.until.?;
    try testing.expect(try program.run() == .done);
}

test "the sixth failed validation in an hour is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var random: program_module.Random = .{};
    const crypto = random.context();
    var authority: Authority = .{ .arena = arena.allocator(), .now = 1_800_000_000_000 };
    var program: program_module.Program = undefined;
    try program.init(&authority, &crypto);
    program.is_careless = true;
    for (0..allowance.failed_validations.uses) |_| {
        try testing.expectEqual(cigarra.issuance.Reason.challenge_failed, (try program.run()).stopped.reason);
        program.saved.order_url = null;
    }
    try testing.expectEqual(cigarra.issuance.Reason.rate_limited, (try program.run()).stopped.reason);
}
