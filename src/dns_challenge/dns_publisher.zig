//! Puts the proof of a DNS challenge in the DNS, and sees that the name servers of its zone show it. Only then is
//! it time to tell the authority: a failed validation counts against a limit, and a look does not. A name server that
//! never answers is left out, because the authority can use the others too.
//!
//! It does no I/O. `next` says what the program must do, and the program tells it what came of that. The program
//! asks the DNS with cocuyo, and changes a record with a client of its DNS provider, such as `cloudflare.Client`.
const std = @import("std");
const cocuyo = @import("cocuyo");
const limits = @import("../limits.zig");
const challenge_proof = @import("../challenge/challenge_proof.zig");
const Text = @import("../text.zig").Text;
const Time = @import("../time.zig").Time;
const dns_answer = @import("dns_answer.zig");
const name_servers = @import("dns_name_servers.zig");

pub const Options = struct {
    /// The resolvers of the program, such as those of `/etc/resolv.conf`. They find the zone of the proof. It
    /// stays as long as the publisher.
    resolvers: *const cocuyo.Config,
    /// Where each name server of a zone listens. Another port is for a test.
    name_server_port: u16 = cocuyo.constants.port_dns_default,
};

/// What the program must do next. Each step but `wait`, `done` and `failed` has an answer, and the program gives it
/// before it calls `next` again.
pub const Step = union(enum) {
    /// Ask this question of the servers of this configuration, with no cache. Answer with `answered`, or with
    /// `unanswered` for each failure of cocuyo.
    ask: Ask,
    /// Add or remove this record. Answer with `written`, `refused` when the provider does not take the change, or
    /// `unwritten` when nobody knows whether it did.
    write: Change,
    /// Call `next` again at this time.
    wait: Time,
    /// Each name server that answers shows the proof, or it is taken away.
    done,
    /// The proof did not appear, or it may still be there. Tell the renewer, and it asks again later.
    failed: Failure,
};

/// Both stay in place until the next step.
pub const Ask = struct {
    config: *const cocuyo.Config,
    question: *const cocuyo.Question,
};

/// A TXT record. Another one of the same name can be there, and it stays.
pub const Change = struct {
    kind: Kind,
    name: []const u8,
    content: []const u8,

    pub const Kind = enum { add, remove };
};

pub const Failure = enum {
    /// The resolvers of the program gave no answer.
    resolver_unwell,
    /// The alias of the proof goes in a circle, or to a name that no provider takes.
    alias_unusable,
    /// No zone holds the name of the proof, or none of its name servers has an address.
    zone_unknown,
    /// The DNS provider does not take the change. A person must look at the token and at the zone.
    change_refused,
    /// The DNS provider gave no clear answer.
    provider_unwell,
    /// The provider took the record, and a name server of the zone does not show it. The record is at another
    /// provider than the zone, or the name has more than about 30 old proofs.
    not_visible,
    /// The proof is a file: the program proved the name on its web server before. Take the file away there.
    not_a_record,
};

pub const Publisher = struct {
    options: Options,
    purpose: Change.Kind = .add,
    state: enum { idle, alias, wildcard, zone, address, change, look, done, failed } = .idle,
    is_awaiting: bool = false,
    tries: u32 = 0,
    failure: Failure = undefined,
    /// When the first step was given. The whole work has a time limit.
    started_at: ?Time = null,
    waits_since: Time = 0,
    waits_until: Time = 0,

    /// Where the record goes: the name of the proof, or the one that its alias leads to.
    name: cocuyo.Name = .empty,
    name_text: Text(limits.name_bytes_max) = .{},
    content: @FieldType(challenge_proof.Proof, "content") = .{},
    aliases: u32 = 0,
    /// Where an alias leads that can be one of a wildcard.
    target: cocuyo.Name = .empty,
    /// The name that is asked for its name servers. It loses its first label until it is a zone.
    zone: cocuyo.Name = .empty,
    servers: name_servers.List = .{},

    question: cocuyo.Question = undefined,
    /// The one name server that is asked for the proof, once for each of its addresses. So a program with no IPv4,
    /// or no IPv6, asks it too.
    server: [2]cocuyo.Server = undefined,
    server_config: cocuyo.Config = undefined,

    /// The publisher stays in place while it works, because its steps point into it.
    pub fn init(options: *const Options) Publisher {
        return .{ .options = options.* };
    }

    /// Starts to publish the proof of a DNS challenge.
    pub fn publish(publisher: *Publisher, proof: *const challenge_proof.Proof) void {
        publisher.start(proof, .add);
    }

    /// Starts to take a proof away. What the publisher did before ends.
    pub fn remove(publisher: *Publisher, proof: *const challenge_proof.Proof) void {
        publisher.start(proof, .remove);
    }

    fn start(publisher: *Publisher, proof: *const challenge_proof.Proof, purpose: Change.Kind) void {
        publisher.* = .{ .options = publisher.options, .purpose = purpose, .state = .alias, .content = proof.content };
        if (proof.kind != .dns_01) return publisher.fail(.not_a_record);
        const name = cocuyo.Name.parse(proof.place.slice()) catch return publisher.fail(.alias_unusable);
        publisher.take_name(&name);
    }

    pub fn next(publisher: *Publisher, now: Time) Step {
        std.debug.assert(!publisher.is_awaiting and publisher.state != .idle);
        // A clock that went back ends the wait.
        if (now >= publisher.waits_since and now < publisher.waits_until) return .{ .wait = publisher.waits_until };
        publisher.waits_until = 0;
        const started_at = publisher.started_at orelse now;
        publisher.started_at = started_at;
        if (now - started_at >= limits.publish_ms_max) publisher.fail_late();
        switch (publisher.state) {
            .idle => unreachable,
            .done => return .done,
            .failed => return .{ .failed = publisher.failure },
            .alias => return publisher.ask(&publisher.name, .cname),
            .wildcard => return publisher.ask(&dns_answer.unused_sibling_of(&publisher.name).?, .cname),
            .zone => return publisher.ask(&publisher.zone, .ns),
            .address => return publisher.ask(&publisher.servers.current().name, if (publisher.servers.asks_ipv6) .aaaa else .a),
            .look => return publisher.ask_server(),
            .change => {
                publisher.is_awaiting = true;
                return .{ .write = .{ .kind = publisher.purpose, .name = publisher.name_text.slice(), .content = publisher.content.slice() } };
            },
        }
    }

    fn fail_late(publisher: *Publisher) void {
        switch (publisher.state) {
            .idle, .done, .failed => {},
            .alias, .wildcard, .zone, .address => publisher.fail(.resolver_unwell),
            .change => publisher.fail(.provider_unwell),
            .look => publisher.fail(.not_visible),
        }
    }

    fn ask(publisher: *Publisher, name: *const cocuyo.Name, kind: cocuyo.Kind) Step {
        publisher.is_awaiting = true;
        publisher.question = .{ .name = name.*, .kind = kind, .absolute = true };
        return .{ .ask = .{ .config = publisher.options.resolvers, .question = &publisher.question } };
    }

    /// Asks the name server itself, which has the record before each resolver, and keeps no old answer.
    fn ask_server(publisher: *Publisher) Step {
        const current = publisher.servers.current();
        var count: usize = 0;
        for ([_]?cocuyo.Address{ current.ipv4, current.ipv6 }) |address| {
            publisher.server[count] = .{ .endpoint = .{ .address = address orelse continue, .port = publisher.options.name_server_port } };
            count += 1;
        }
        publisher.server_config = .{ .servers = publisher.server[0..count], .recursion_desired = false };
        const step = publisher.ask(&publisher.name, .txt);
        return .{ .ask = .{ .config = &publisher.server_config, .question = step.ask.question } };
    }

    pub fn answered(publisher: *Publisher, answer: *const cocuyo.Answer, now: Time) void {
        publisher.end_step();
        switch (publisher.state) {
            .alias => publisher.read_alias(answer),
            .wildcard => publisher.compare_with_wildcard(answer),
            // A parent of the name can be an alias of a name in another zone, whose name servers do not know ours.
            .zone => if (answer.canonical_name == null and publisher.servers.take_names(answer)) {
                publisher.state = .address;
                publisher.failure = .zone_unknown;
            } else publisher.ask_parent(),
            .address => publisher.take_address(if (answer.addresses.len == 0) null else answer.addresses[0]),
            .look => publisher.see(if (dns_answer.has_text(answer, publisher.content.slice())) .shown else .missing, now),
            .idle, .change, .done, .failed => unreachable, // They ask nothing.
        }
    }

    pub fn unanswered(publisher: *Publisher, failure: *const cocuyo.Failure, now: Time) void {
        const has_none = failure.err == error.NoData or failure.err == error.NameNotFound;
        if (!has_none and publisher.state != .look) {
            const is_last_try = publisher.tries + 1 == limits.publish_tries_max;
            if (publisher.state != .address or !is_last_try) return publisher.try_again(.resolver_unwell, now);
            // The name of this server cannot be looked up, so the authority cannot either. With no other server,
            // this is why.
            publisher.failure = .resolver_unwell;
        }
        publisher.end_step();
        switch (publisher.state) {
            .alias => publisher.end_aliases(),
            .wildcard => publisher.follow_alias(),
            .zone => publisher.ask_parent(),
            .address => publisher.take_address(null),
            .look => publisher.see(if (has_none) .missing else .silent, now),
            .idle, .change, .done, .failed => unreachable, // They ask nothing.
        }
    }

    pub fn written(publisher: *Publisher) void {
        std.debug.assert(publisher.state == .change);
        publisher.end_step();
        publisher.state = if (publisher.purpose == .add) .look else .done;
    }

    pub fn refused(publisher: *Publisher) void {
        std.debug.assert(publisher.state == .change);
        publisher.end_step();
        publisher.fail(.change_refused);
    }

    pub fn unwritten(publisher: *Publisher, now: Time) void {
        std.debug.assert(publisher.state == .change);
        publisher.try_again(.provider_unwell, now);
    }

    fn end_step(publisher: *Publisher) void {
        std.debug.assert(publisher.is_awaiting);
        publisher.is_awaiting = false;
        publisher.tries = 0;
    }

    fn try_again(publisher: *Publisher, failure: Failure, now: Time) void {
        std.debug.assert(publisher.is_awaiting);
        publisher.is_awaiting = false;
        publisher.tries += 1;
        if (publisher.tries == limits.publish_tries_max) return publisher.fail(failure);
        publisher.wait(limits.publish_wait_ms, now);
    }

    fn wait(publisher: *Publisher, wait_ms: Time, now: Time) void {
        publisher.waits_since = now;
        publisher.waits_until = now + wait_ms;
    }

    fn fail(publisher: *Publisher, failure: Failure) void {
        publisher.failure = failure;
        publisher.state = .failed;
    }

    /// The proof is a TXT record (RFC 8555 §8.4), and a resolver follows each CNAME to find it (RFC 1034 §3.6.2). So
    /// the record goes where the alias leads.
    fn read_alias(publisher: *Publisher, answer: *const cocuyo.Answer) void {
        publisher.target = dns_answer.alias_target(answer) orelse return publisher.fail(.alias_unusable);
        publisher.state = .wildcard;
        if (dns_answer.unused_sibling_of(&publisher.name) == null) publisher.follow_alias();
    }

    /// The alias of a wildcard, such as `*.example.com`, answers for each name that has no record (RFC 4592 §2.2.1).
    /// The proof then gets a record of its own name, which comes before the wildcard.
    fn compare_with_wildcard(publisher: *Publisher, answer: *const cocuyo.Answer) void {
        const target = dns_answer.alias_target(answer) orelse return publisher.follow_alias();
        if (target.equal(&publisher.target)) publisher.end_aliases() else publisher.follow_alias();
    }

    fn follow_alias(publisher: *Publisher) void {
        publisher.state = .alias;
        publisher.aliases += 1;
        if (publisher.aliases > limits.aliases_max) return publisher.fail(.alias_unusable);
        const target = publisher.target;
        publisher.take_name(&target);
    }

    /// The name goes to the API of a provider, so it holds the letters of a host name and the underscore alone.
    fn take_name(publisher: *Publisher, name: *const cocuyo.Name) void {
        publisher.name = name.*;
        publisher.name.fold_case();
        var text: [cocuyo.limits.name_text_bytes_max]u8 = undefined;
        const written_text = std.mem.trimEnd(u8, text[0..publisher.name.write_text(&text)], ".");
        for (written_text) |byte| {
            if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, "-_.", byte) == null) return publisher.fail(.alias_unusable);
        }
        publisher.name_text.set(written_text) catch return publisher.fail(.alias_unusable);
        if (written_text.len == 0) publisher.fail(.alias_unusable);
    }

    fn end_aliases(publisher: *Publisher) void {
        publisher.zone = publisher.name;
        publisher.state = if (publisher.purpose == .add) .zone else .change;
    }

    fn ask_parent(publisher: *Publisher) void {
        publisher.zone = dns_answer.parent_of(&publisher.zone);
        if (publisher.zone.is_root()) publisher.fail(.zone_unknown);
    }

    fn take_address(publisher: *Publisher, address: ?cocuyo.Address) void {
        switch (publisher.servers.take_address(address)) {
            .more => {},
            .none => publisher.fail(publisher.failure),
            .ready => publisher.state = .change,
        }
    }

    fn see(publisher: *Publisher, sight: name_servers.Sight, now: Time) void {
        switch (publisher.servers.see(sight)) {
            .more => {},
            .wait => |wait_ms| publisher.wait(wait_ms, now),
            .shown => publisher.state = .done,
            .hidden => publisher.fail(.not_visible),
        }
    }
};

test {
    _ = dns_answer;
    _ = name_servers;
    _ = @import("dns_publisher_test.zig");
}
