//! An authority that takes its time: how often the library asks, and when it stops.
const std = @import("std");
const cigarra = @import("cigarra");
const Authority = @import("authority.zig").Authority;
const program_module = @import("program.zig");

const testing = std.testing;
const second = cigarra.time.second_ms;
/// The most requests of an issuance that never waits, as issuance_test.zig counts them.
const requests_max = 13;

const Case = struct { look_ms: cigarra.time.Time = 0, sign_ms: cigarra.time.Time = 0, retry_after: ?[]const u8 = null, polls_max: usize };

fn run(case: *const Case, authority: *Authority) !program_module.Program.End {
    var random: program_module.Random = .{};
    const crypto = random.context();
    var program: program_module.Program = undefined;
    try program.init(authority, &crypto);
    authority.look_ms = case.look_ms;
    authority.sign_ms = case.sign_ms;
    authority.retry_after = case.retry_after;
    return switch (try program.run()) {
        // What it points to is gone with the program, and the tests read only which end it was.
        .stopped => |refusal| if (refusal.reason == .slow) .{ .stopped = &slow } else error.UnexpectedRefusal,
        else => |end| end,
    };
}

const slow: cigarra.issuance.Refusal = .{ .reason = .slow };

test "the library asks less and less often, and tells of its proof once" {
    for ([_]Case{
        // 1, 2, 4, 8, 16, 16 and 16 seconds.
        .{ .look_ms = 60 * second, .polls_max = 7 },
        .{ .sign_ms = 60 * second, .polls_max = 7 },
        // The authority asks for 45 seconds.
        .{ .look_ms = 80 * second, .retry_after = "45", .polls_max = 3 },
        .{ .sign_ms = 80 * second, .retry_after = "45", .polls_max = 3 },
    }) |case| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var authority: Authority = .{ .arena = arena.allocator(), .now = 1_800_000_000_000 };
        try testing.expect(try run(&case, &authority) == .done);
        try testing.expect(authority.handled <= requests_max + case.polls_max - 2);
        try testing.expectEqual(1, authority.proofs_told);
    }
}

test "the library stops after 30 questions, or when it must wait for more than 5 minutes" {
    for ([_]Case{
        .{ .look_ms = cigarra.time.day_ms, .polls_max = cigarra.limits.polls_max },
        .{ .sign_ms = cigarra.time.day_ms, .polls_max = cigarra.limits.polls_max },
        .{ .look_ms = cigarra.time.day_ms, .retry_after = "301", .polls_max = 1 },
    }) |case| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var authority: Authority = .{ .arena = arena.allocator(), .now = 1_800_000_000_000 };
        try testing.expect(try run(&case, &authority) == .stopped);
        try testing.expect(authority.handled <= requests_max + case.polls_max);
    }
}
