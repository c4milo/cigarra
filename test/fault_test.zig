//! Each request of an issuance fails once in each way, and a copy of the program stops at each step. Each time,
//! the next copy finishes the work, with one certificate and no limit reached.
const std = @import("std");
const cigarra = @import("cigarra");
const authority_module = @import("authority.zig");
const program_module = @import("program.zig");

const testing = std.testing;
const Authority = authority_module.Authority;
const Program = program_module.Program;
const start = 1_800_000_000_000;
/// More than the requests, and more than the steps, of an issuance with one fault.
const places_max = 60;

const World = struct {
    arena: std.heap.ArenaAllocator,
    random: program_module.Random = .{},
    crypto: @import("stdx").crypto.Context = undefined,
    authority: Authority = undefined,
    program: Program = undefined,

    fn init(world: *World) !void {
        world.* = .{ .arena = .init(testing.allocator) };
        world.crypto = world.random.context();
        world.authority = .{ .arena = world.arena.allocator(), .now = start };
        try world.program.init(&world.authority, &world.crypto);
    }

    /// Runs copies, each after the last one ended, as a program that keeps to the authority's word does.
    fn run_to_the_end(world: *World) !usize {
        const copies_max = 4;
        for (1..copies_max + 1) |copies| {
            const end = try world.program.run();
            world.program.crash_at = null;
            switch (end) {
                .done => return copies,
                .crashed => {},
                .stopped => |refusal| try world.wait_after(refusal),
            }
        }
        return error.NoCertificate;
    }

    fn wait_after(world: *World, refusal: *const cigarra.issuance.Refusal) !void {
        switch (refusal.reason) {
            .authority_unavailable, .rate_limited, .slow => {},
            else => {
                std.debug.print("stopped: {t} {s}\n", .{ refusal.reason, refusal.problem.type_name.slice() });
                return error.UnexpectedRefusal;
            },
        }
        world.authority.now = @max(world.authority.now + cigarra.time.minute_ms, refusal.until orelse 0);
    }

    fn deinit(world: *World) void {
        world.arena.deinit();
    }
};

test "one fault at any request ends in one certificate" {
    for (std.enums.values(authority_module.Fault)) |kind| {
        // A person must look, and the renewer does it by itself.
        if (kind == .account_unknown) continue;
        var was_reached = true;
        var at: usize = 0;
        while (was_reached and at < places_max) : (at += 1) {
            var world: World = undefined;
            try world.init();
            defer world.deinit();
            world.authority.fault = .{ .at = at, .kind = kind };
            errdefer std.debug.print("the fault: {t} at request {d}\n", .{ kind, at });
            const copies = try world.run_to_the_end();
            was_reached = world.authority.handled > at;
            try testing.expect(copies <= 2);
            try testing.expectEqual(1, world.authority.certificates_made);
            try testing.expectEqual(1, world.authority.accounts.items.len);
            try testing.expectEqual(1, world.authority.orders.items.len);
            try testing.expectEqual(0, world.authority.limits_hit);
        }
        try testing.expect(at > 8 and at < places_max);
    }
}

test "a copy that stops at any step leaves enough for the next one" {
    for ([_]bool{ false, true }) |crash_after_step| {
        var was_reached = true;
        var at: usize = 0;
        while (was_reached and at < places_max) : (at += 1) {
            var world: World = undefined;
            try world.init();
            defer world.deinit();
            world.program.crash_at = at;
            world.program.crash_after_step = crash_after_step;
            errdefer std.debug.print("the crash: at step {d}, after it: {}\n", .{ at, crash_after_step });
            was_reached = try world.run_to_the_end() > 1;
            try testing.expectEqual(1, world.authority.certificates_made);
            try testing.expectEqual(1, world.authority.accounts.items.len);
            try testing.expectEqual(1, world.authority.orders.items.len);
            try testing.expectEqual(0, world.authority.limits_hit);
        }
        try testing.expect(at > 12 and at < places_max);
    }
}

test "an authority that never answers stops the issuance" {
    var world: World = undefined;
    try world.init();
    defer world.deinit();
    const directory = try world.authority.directory();
    var issuance: cigarra.Issuance = undefined;
    try issuance.init(&.{ .crypto = &world.crypto, .directory = &directory, .account_key = &world.program.account_key, .agrees_to_terms = true, .name = "a.test", .challenge = .dns_01 });
    var now: cigarra.time.Time = start;
    var sent: usize = 0;
    for (0..20) |_| {
        switch (issuance.next(now)) {
            .send => {
                sent += 1;
                issuance.lost(now);
            },
            .wait => |until| now = until,
            .stopped => |refusal| {
                try testing.expectEqual(cigarra.issuance.Reason.authority_unavailable, refusal.reason);
                return testing.expectEqual(1 + cigarra.limits.lost_answers_max, sent);
            },
            else => return error.UnexpectedStep,
        }
    }
    return error.NeverStopped;
}
