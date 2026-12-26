//! What asks the DNS, for a check that publishes its proofs with the library: cocuyo's engine for rotor, as a server
//! can have, and the publisher that says what to ask.
const cigarra = @import("cigarra");
const cocuyo_rotor = @import("cocuyo_rotor");
const reactor_module = @import("reactor.zig");

const Reactor = reactor_module.Reactor;

pub const Dns = struct {
    const Engine = cocuyo_rotor.Resolver(.{ .lookups = 1, .tcp_connections = 1, .reactor = .attached });
    pub const operations_max = Engine.loop_operations;
    pub const Outcome = @FieldType(Engine.Result, "outcome");

    reactor: *Reactor,
    engine: Engine,
    publisher: cigarra.dns_challenge.Publisher,

    pub fn init(dns: *Dns, reactor: *Reactor, options: *const cigarra.dns_challenge.Options, seed: u64) !void {
        dns.reactor = reactor;
        dns.publisher = .init(options);
        try dns.engine.init(dns.attached(), options.resolvers, null, seed, reactor.now_ns());
    }

    /// Asks a question. Each one can be for other servers, so the engine starts again for it. The program calls
    /// `take_answer` when its task `answers` runs.
    pub fn ask(dns: *Dns, wanted: *const cigarra.dns_challenge.Ask, seed: u64) !void {
        if (dns.engine.take(dns.reactor.now_ns()) != null) unreachable; // This gives the last answer back.
        try dns.engine.reinit(wanted.config, null, seed, dns.reactor.now_ns());
        _ = try dns.engine.start(wanted.question, dns.reactor.now_ns());
    }

    fn attached(dns: *Dns) cocuyo_rotor.AttachedOptions {
        const options = dns.reactor.attached();
        return .{ .loop = options.loop, .group = options.group, .results = options.answers };
    }

    /// What came of the question. It stays until the next one.
    pub fn take_answer(dns: *Dns) ?Engine.Result {
        return dns.engine.take(dns.reactor.now_ns());
    }
};
