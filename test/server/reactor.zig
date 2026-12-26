//! The reactor of a check, as a server has one. The clients of the library, the DNS resolver and the other clients of
//! the check work on it.
const std = @import("std");
const cigarra = @import("cigarra");
const rotor = @import("rotor");
const Dns = @import("dns.zig").Dns;

pub const Reactor = struct {
    /// The authority, the server of the proofs, the bucket, Cloudflare, the public bucket, and a web server.
    const clients_max = 6;
    const RotorReactor = rotor.Reactor(rotor.Loop);
    const options: RotorReactor.Options = .{ .loop = .{ .operations = clients_max * cigarra.HttpClient.operations_max + Dns.operations_max } };
    /// One group has the whole time, so its shares say nothing.
    const group_shares = 100;

    memory: [RotorReactor.memory_bytes(&options)]u8 align(rotor.memory_alignment),
    rotor_reactor: RotorReactor,
    group: rotor.SchedulingGroup,
    answers: rotor.Task,
    /// How often `answers` ran.
    answers_count: usize,

    pub fn init(reactor: *Reactor) !void {
        reactor.answers_count = 0;
        reactor.answers = .init(Reactor, "answers", on_answers);
        try reactor.rotor_reactor.init(&reactor.memory, &options);
        reactor.group = try reactor.rotor_reactor.reserve_scheduling_group(group_shares);
        try reactor.tick(0);
    }

    /// `World.wait_for` takes the answer when it sees the count.
    fn on_answers(reactor: *Reactor) void {
        reactor.answers_count += 1;
    }

    pub fn now_ns(reactor: *const Reactor) u64 {
        return reactor.rotor_reactor.now_ns();
    }

    pub fn attached(reactor: *Reactor) cigarra.AttachedOptions {
        return .{ .loop = reactor.rotor_reactor.shared(), .group = reactor.group, .answers = &reactor.answers };
    }

    /// Each client takes its own events, so none comes back here.
    pub fn tick(reactor: *Reactor, wait_ns: u64) !void {
        var events: [1]rotor.Event = undefined;
        if (try reactor.rotor_reactor.tick(&events, wait_ns) != 0) return error.EventNotTaken;
    }
};

/// The port that the open connection of `client` has on this side. Null when none is open.
pub fn connection_port(client: *const cigarra.HttpClient) !?u16 {
    for (0..cigarra.HttpClient.sockets_max) |socket| {
        if (!client.host.open(@enumFromInt(socket))) continue;
        return (try rotor.sync.local_address(client.host.descriptor_of(@enumFromInt(socket)))).port;
    }
    return null;
}
