//! Copies of a program that keep one certificate valid, with one simulated authority and one simulated storage.
//! Each copy does its steps at times of its own, so a slow copy can do a step long after another one took over.
const std = @import("std");
const cigarra = @import("cigarra");
const stdx = @import("stdx");
const authority_module = @import("authority.zig");
const storage_module = @import("storage.zig");
const program_module = @import("program.zig");

const Renewer = cigarra.Renewer;
const Time = cigarra.time.Time;
const testing = std.testing;

pub const start = 1_800_000_000_000;
pub const name = "*.us.example.test";
pub const storage_key: cigarra.StorageKey = @splat(1);
const account_storage_key: cigarra.StorageKey = @splat(2);
pub const directory_url = authority_module.base ++ "/directory";

/// The answer to a step, on its way back to the copy.
const Answer = union(enum) {
    storage: cigarra.storage.Answer,
    response: ?cigarra.message.Response,
    published: bool,
    removed: bool,
};

pub const Copy = struct {
    renewer: *Renewer,
    owner: []const u8 = "us proxies",
    storage_key: *const cigarra.StorageKey = &storage_key,
    /// What it does next, and when.
    at: Time = start,
    todo: union(enum) { look, do: cigarra.renewer.Step, take_answer: Answer } = .look,
    last_check: ?cigarra.renewer.NextCheck = null,
    /// How far its clock is before the right one.
    clock_ms: Time = 0,
};

pub const World = struct {
    arena_state: std.heap.ArenaAllocator,
    random: program_module.Random = .{},
    crypto: stdx.crypto.Context = undefined,
    authority: authority_module.Authority = undefined,
    storage: storage_module.Storage = undefined,
    copies: std.ArrayList(Copy) = .empty,
    /// The program publishes a wrong proof, or finds none when it looks its own up.
    is_careless: bool = false,
    proof_appears: bool = true,
    /// The provider of the DNS takes no proof away.
    proofs_stay: bool = false,
    /// The proofs that are published, by their content. One place can hold several, as in the DNS.
    proofs: std.StringHashMapUnmanaged(void) = .empty,

    pub fn init(world: *World, seed: u64) !void {
        world.* = .{ .arena_state = .init(testing.allocator) };
        world.random.generator = .init(seed);
        world.crypto = world.random.context();
        world.authority = .{ .arena = world.arena(), .now = start };
        world.storage = .{ .arena = world.arena() };
    }

    pub fn deinit(world: *World) void {
        world.arena_state.deinit();
    }

    pub fn arena(world: *World) std.mem.Allocator {
        return world.arena_state.allocator();
    }

    pub fn add_copy(world: *World) !*Copy {
        const copy = try world.copies.addOne(world.arena());
        copy.* = .{ .renewer = try world.arena().create(Renewer), .at = world.authority.now };
        try world.start_copy(copy);
        return copy;
    }

    /// Starts a copy again with nothing but the storage, as after a crash.
    pub fn start_copy(world: *World, copy: *Copy) !void {
        copy.todo = .look;
        try copy.renewer.init(&.{
            .crypto = &world.crypto,
            .directory_url = directory_url,
            .name = name,
            .owner = copy.owner,
            .challenge = .dns_01,
            .profile = "tlsserver",
            .agrees_to_terms = true,
            .storage_key = copy.storage_key,
            .account_storage_key = &account_storage_key,
        });
    }

    /// The copy whose turn comes first.
    pub fn next_copy(world: *World) *Copy {
        var first = &world.copies.items[0];
        for (world.copies.items[1..]) |*copy| if (copy.at < first.at) {
            first = copy;
        };
        return first;
    }

    /// Lets a copy do one thing. `delay_ms` is how long the thing after it takes to come.
    pub fn turn(world: *World, copy: *Copy, delay_ms: Time) !void {
        world.authority.now = @max(world.authority.now, copy.at);
        const now = world.authority.now;
        copy.at = now + delay_ms;
        switch (copy.todo) {
            .look => {
                const step = copy.renewer.next(now + copy.clock_ms);
                switch (step) {
                    .wait => |until| copy.at = until - copy.clock_ms,
                    .next_check => |next_check| {
                        copy.last_check = next_check;
                        copy.at = next_check.until - copy.clock_ms;
                    },
                    else => copy.todo = .{ .do = step },
                }
            },
            .do => |step| copy.todo = .{ .take_answer = try world.do(step) },
            .take_answer => |answer| {
                take_answer(copy.renewer, &answer, now + copy.clock_ms);
                copy.todo = .look;
            },
        }
        try world.check();
    }

    fn do(world: *World, step: cigarra.renewer.Step) !Answer {
        switch (step) {
            .read => |path| return .{ .storage = try world.storage.read(path) },
            .write => |write| return .{ .storage = try world.storage.write(&write) },
            .send => |request| return .{ .response = try world.authority.handle(&request) },
            .publish => |proof| {
                if (!world.proof_appears) return .{ .published = false };
                try world.proofs.put(world.arena(), try world.arena().dupe(u8, proof.content.slice()), {});
                const content = if (world.is_careless) "wrong" else proof.content.slice();
                try world.authority.published.put(world.arena(), try world.arena().dupe(u8, proof.place.slice()), try world.arena().dupe(u8, content));
                return .{ .published = true };
            },
            .remove => |proof| {
                if (world.proofs_stay) return .{ .removed = false };
                const is_there = world.authority.published.get(proof.place.slice());
                if (is_there) |content| if (world.is_careless or std.mem.eql(u8, content, proof.content.slice())) {
                    _ = world.authority.published.remove(proof.place.slice());
                };
                _ = world.proofs.remove(proof.content.slice());
                return .{ .removed = true };
            },
            .wait, .next_check => unreachable, // They have no answer.
        }
    }

    fn take_answer(renewer: *Renewer, answer: *const Answer, now: Time) void {
        switch (answer.*) {
            .storage => |came| switch (came) {
                .found => |found| renewer.found(found.body, found.version, now),
                .absent => renewer.absent(now),
                .unread => renewer.unread(now),
                .written => |version| renewer.written(version, now),
                .refused => renewer.refused(now),
                .unwritten => renewer.unwritten(now),
            },
            .response => |response| if (response) |*got| renewer.received(got, now) else renewer.lost(now),
            .published => |is_there| if (is_there) renewer.published() else renewer.unpublished(),
            .removed => |is_gone| if (is_gone) renewer.removed() else renewer.not_removed(now),
        }
    }

    /// Lets every copy work until a time.
    pub fn run_until(world: *World, end: Time) !void {
        const turns_max = 1_000_000;
        for (0..turns_max) |_| {
            const copy = world.next_copy();
            if (copy.at >= end) {
                world.authority.now = end;
                return;
            }
            try world.turn(copy, 40);
        }
        return error.TooManySteps;
    }

    /// What must hold after each step of each copy.
    fn check(world: *World) !void {
        if (world.authority.limits_hit > 0) return error.LimitHit;
        // Our own limit, below the one of the authority.
        const signed_at = world.authority.signed_at.items;
        if (signed_at.len > cigarra.limits.certificates_max) {
            const oldest = signed_at[signed_at.len - 1 - cigarra.limits.certificates_max];
            if (signed_at[signed_at.len - 1] - oldest < cigarra.limits.certificates_period_ms) return error.TooManyCertificates;
        }
    }

    /// Changes an object as somebody who can write to the storage does.
    pub fn put(world: *World, kind: cigarra.storage.Object, body: []const u8) !void {
        const path = cigarra.storage.path_of(directory_url, name, kind);
        try world.storage.objects.put(world.arena(), try world.arena().dupe(u8, path.slice()), body);
    }

    pub fn remove(world: *World, kind: cigarra.storage.Object) !void {
        const path = cigarra.storage.path_of(directory_url, name, kind);
        try testing.expect(world.storage.objects.remove(path.slice()));
    }

    pub fn object(world: *World, kind: cigarra.storage.Object) ?[]const u8 {
        return world.storage.objects.get(cigarra.storage.path_of(directory_url, name, kind).slice());
    }

    /// Reads the certificate as a program that uses it does.
    pub fn read_certificate(world: *World) !cigarra.stored_certificate.Opened {
        const number = try cigarra.stored_certificate.read_number(world.object(.current) orelse return error.NoCertificate, world.crypto.features);
        const body = world.object(.{ .certificate = number }) orelse return error.CertificateMissing;
        var opened: cigarra.stored_certificate.Opened = .{};
        try opened.open(&.{ .crypto = &world.crypto, .storage_key = &storage_key, .directory_url = directory_url, .name = name, .number = number }, body, world.authority.now);
        return opened;
    }
};
