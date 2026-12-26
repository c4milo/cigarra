//! What asks the DNS, for a check that publishes its proofs with the library: cocuyo's engine for rotor, as a server
//! can have, and the publisher that says what to ask.
const cigarra = @import("cigarra");
const cocuyo_rotor = @import("cocuyo_rotor");
const rotor = @import("rotor");
const client_host = @import("client_host.zig");

const Loop = client_host.Loop;

pub const Dns = struct {
    /// The engine has a tag where the user data of each client has its number.
    const Engine = cocuyo_rotor.Resolver(.{ .lookups = 1, .tag = @as(u16, Loop.dns_number) << 8, .tcp_connections = 1 });
    pub const operations_max = Engine.loop_operations;
    pub const Outcome = @FieldType(Engine.Result, "outcome");

    loop: *Loop,
    engine: Engine,
    publisher: cigarra.dns_challenge.Publisher,

    pub fn init(dns: *Dns, loop: *Loop, options: *const cigarra.dns_challenge.Options, seed: u64) !void {
        dns.loop = loop;
        dns.publisher = .init(options);
        try dns.engine.init(&loop.rotor, options.resolvers, null, seed, loop.now_ns());
    }

    /// Asks a question. Each one can be for other servers, so the engine starts again for it. The program calls
    /// `take_answer` after each turn of the loop until there is one.
    pub fn ask(dns: *Dns, wanted: *const cigarra.dns_challenge.Ask, seed: u64) !void {
        if (dns.engine.take(dns.loop.now_ns()) != null) unreachable; // This gives the last answer back.
        try dns.engine.reinit(wanted.config, null, seed, dns.loop.now_ns());
        _ = try dns.engine.start(wanted.question, dns.loop.now_ns());
    }

    pub fn complete(dns: *Dns, event: rotor.Event) void {
        const is_ours = dns.engine.apply(event, dns.loop.now_ns());
        if (!is_ours) unreachable; // The tag said that it is.
    }

    /// What came of the question. It stays until the next one.
    pub fn take_answer(dns: *Dns, now_ns: u64) ?Engine.Result {
        return dns.engine.take(now_ns);
    }
};
