//! A program that uses the library: it sends each request to the simulated authority, and saves what the library
//! asks it to. It can stop after any step, and a new copy of it goes on from what is saved.
const std = @import("std");
const cigarra = @import("cigarra");
const stdx = @import("stdx");
const Authority = @import("authority.zig").Authority;

const Key = cigarra.message.Key;

/// Random bytes that are the same in each run. Chapulin refuses noise of zeros alone, which it never gives.
pub const Random = struct {
    generator: std.Random.DefaultPrng = .init(7),

    pub fn context(random: *Random) stdx.crypto.Context {
        return stdx.crypto.init(.target(), random.generator.random());
    }
};

/// What outlives a copy of the program.
pub const Saved = struct {
    account_url: ?[]const u8 = null,
    order_url: ?[]const u8 = null,
    certificate_key: ?Key = null,
};

pub const Program = struct {
    authority: *Authority,
    crypto: *const stdx.crypto.Context,
    account_key: Key = .{},
    saved: Saved = .{},
    name: []const u8 = "a.example.test",
    challenge: cigarra.challenge.Kind = .dns_01,
    replaces: ?[]const u8 = null,
    /// Publishes a wrong proof.
    is_careless: bool = false,
    /// The copy stops before it does the step of this number, from 0.
    crash_at: ?usize = null,
    /// Whether a step that the copy stops at was done, and only what came of it is lost.
    crash_after_step: bool = false,
    issuance: cigarra.Issuance = undefined,

    pub const End = union(enum) { done: cigarra.issuance.Done, stopped: *const cigarra.issuance.Refusal, crashed };

    pub fn init(program: *Program, authority: *Authority, crypto: *const stdx.crypto.Context) !void {
        program.* = .{ .authority = authority, .crypto = crypto };
        try crypto.certificate_request.generate_key(&program.account_key);
    }

    /// Runs one copy until its end.
    pub fn run(program: *Program) !End {
        const directory = try program.authority.directory();
        try program.issuance.init(&.{
            .crypto = program.crypto,
            .directory = &directory,
            .account_key = &program.account_key,
            .account_url = program.saved.account_url,
            .agrees_to_terms = true,
            .name = program.name,
            .challenge = program.challenge,
            .profile = "tlsserver",
            .replaces = program.replaces,
            .order_url = program.saved.order_url,
            .certificate_key = if (program.saved.certificate_key) |*key| key else null,
        });
        const steps_max = 200;
        for (0..steps_max) |number| {
            const crashes = program.crash_at == number;
            if (crashes and !program.crash_after_step) return .crashed;
            const end = try program.do(program.issuance.next(program.authority.now));
            if (crashes) return .crashed;
            if (end) |found| return found;
        }
        return error.TooManySteps;
    }

    fn do(program: *Program, step: cigarra.issuance.Step) !?End {
        const arena = program.authority.arena;
        switch (step) {
            .done => |done| return .{ .done = done },
            .stopped => |refusal| return .{ .stopped = refusal },
            .send => |request| {
                // One request takes a while.
                program.authority.now += 40;
                const response = try program.authority.handle(&request) orelse {
                    program.issuance.lost(program.authority.now);
                    return null;
                };
                program.issuance.received(&response, program.authority.now);
            },
            .wait => |until| {
                std.debug.assert(until > program.authority.now);
                program.authority.now = until;
            },
            .publish => |proof| {
                const content = if (program.is_careless) "wrong" else proof.content.slice();
                try program.authority.published.put(arena, try arena.dupe(u8, proof.place.slice()), try arena.dupe(u8, content));
                program.issuance.published();
            },
            .save_account => |url| {
                program.saved.account_url = try arena.dupe(u8, url);
                program.issuance.saved();
            },
            .save_order => |url| {
                program.saved.order_url = try arena.dupe(u8, url);
                program.issuance.saved();
            },
            .save_key => |key| {
                program.saved.certificate_key = key.*;
                program.issuance.saved();
            },
        }
        return null;
    }
};
