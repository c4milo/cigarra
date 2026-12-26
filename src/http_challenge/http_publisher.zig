//! Puts the proof of an HTTP challenge in a public storage, and sees that the web server of the name leads to it.
//! Only then is it time to tell the authority: a failed validation counts against a limit, and a look does not.
//!
//! The web server needs no part in it but one rule, made once: it redirects each path below
//! `/.well-known/acme-challenge/` to the same path of the storage's public address. So a certificate for a name
//! that many servers share needs no file on any of them.
//!
//! It does no I/O. `next` says what the program must do, and the program tells it what came of that. The program
//! asks the DNS with cocuyo, writes the file with `storage.ProofClient`, and looks at the web server with `Client`.
const std = @import("std");
const cocuyo = @import("cocuyo");
const colibri = @import("colibri");
const limits = @import("../limits.zig");
const challenge_proof = @import("../challenge/challenge_proof.zig");
const dns_question = @import("../challenge/dns_question.zig");
const publish_pace = @import("../challenge/publish_pace.zig");
const Time = @import("../time.zig").Time;
const file_address = @import("file_address.zig");
const file_client = @import("file_client.zig");
const public_address = @import("public_address.zig");

pub const Client = file_client.Client;
pub const ClientOptions = file_client.Options;
pub const Reply = file_client.Reply;
pub const Ports = file_address.Ports;
const Address = colibri.client.Address;

pub const Options = struct {
    /// The resolvers of the program, such as those of `/etc/resolv.conf`. It stays as long as the publisher.
    resolvers: *const cocuyo.Config,
    /// Other ports are for a test.
    ports: Ports = .{},
    /// Whether a web server may have an address that is not on the Internet. Let's Encrypt connects to none, and a
    /// name of a customer could lead the program into its own network. True is for a test, or for an authority of
    /// your own.
    allows_private_addresses: bool = false,
};

/// What the program must do next. Each step but `wait`, `done` and `failed` has an answer, and the program gives it
/// before it calls `next` again.
pub const Step = union(enum) {
    /// Add or remove this file. Answer with `written`, `refused` when the storage does not take the change, or
    /// `unwritten` when nobody knows whether it did.
    write: Change,
    /// Ask this question. Answer with `answered`, or with `unanswered` for each failure of cocuyo.
    ask: Ask,
    /// Get this file, and follow no redirect. Answer with `replied`, `unconnected` when nobody listens at the
    /// address, or `unreached` when no answer came.
    look: Look,
    /// Call `next` again at this time.
    wait: Time,
    /// The web server gives the proof, or the file is taken away.
    done,
    /// The proof did not appear, or it may still be there. Tell the renewer, and it asks again later.
    failed: Failure,
};

pub const Ask = dns_question.Ask;

/// A file in the public storage. It stays in place until the next step.
pub const Change = struct {
    kind: Kind,
    /// The path of the object, with no slash at its start.
    path: []const u8,
    content: []const u8,

    pub const Kind = enum { add, remove };
};

/// It stays in place until the next step.
pub const Look = struct {
    is_secure: bool,
    host: []const u8,
    port: u16,
    path: []const u8,
    /// One of the host, with port 0. The program tries no other one.
    address: Address,
};

pub const Failure = enum {
    /// The storage does not take the change. A person must look at the access key and at the bucket.
    change_refused,
    /// The storage gave no clear answer.
    storage_unavailable,
    /// The resolvers of the program gave no answer.
    resolver_unavailable,
    /// The name of a web server has no address.
    address_unknown,
    /// The name of a web server has no address on the Internet.
    address_private,
    /// A web server gave no answer. After a redirect to HTTPS, it can also have no valid certificate or no TLS 1.3.
    /// The program needs both, and Let's Encrypt needs neither.
    unreached,
    /// A web server redirects to a place that Let's Encrypt does not go to, or too often.
    redirect_unusable,
    /// The file is in the storage, and the web server gives another answer. Its redirect is missing or wrong.
    not_visible,
    /// The proof is a record: the program proved the name in the DNS before. Take the record away there.
    not_a_file,
};

pub const Publisher = struct {
    options: Options,
    purpose: Change.Kind = .add,
    state: enum { idle, change, ipv6, ipv4, look, done, failed } = .idle,
    pace: publish_pace.Pace = .{},
    /// Why the publisher failed. Before that, why it fails when its time ends now.
    failure: Failure = .storage_unavailable,

    name: []const u8 = "",
    proof: challenge_proof.Proof = undefined,
    /// Where the next look goes.
    place: file_address.FileAddress = undefined,
    /// The first address of the web server in each family. IPv6 comes first, as Let's Encrypt prefers it.
    ipv6: ?Address = null,
    ipv4: ?Address = null,
    /// Why the web server has no address, when it has none.
    no_address: Failure = .address_unknown,
    question: cocuyo.Question = undefined,
    /// The requests of this look.
    requests: u32 = 0,
    looks: u32 = 0,

    /// The publisher stays in place while it works, because its steps point into it.
    pub fn init(options: *const Options) Publisher {
        return .{ .options = options.* };
    }

    /// Starts to publish the proof of an HTTP challenge. `name` is the one of the certificate, and stays in place
    /// until the publisher is done.
    pub fn publish(publisher: *Publisher, name: []const u8, proof: *const challenge_proof.Proof) void {
        publisher.start(name, proof, .add);
    }

    /// Starts to take a proof away. What the publisher did before ends.
    pub fn remove(publisher: *Publisher, proof: *const challenge_proof.Proof) void {
        publisher.start("", proof, .remove);
    }

    fn start(publisher: *Publisher, name: []const u8, proof: *const challenge_proof.Proof, purpose: Change.Kind) void {
        publisher.* = .{ .options = publisher.options, .purpose = purpose, .state = .change, .name = name, .proof = proof.* };
        if (proof.kind != .http_01) publisher.fail(.not_a_file);
    }

    pub fn next(publisher: *Publisher, now: Time) Step {
        std.debug.assert(publisher.state != .idle);
        switch (publisher.pace.next(now)) {
            .wait => |until| return .{ .wait = until },
            .late => if (publisher.state != .done) publisher.fail(publisher.failure),
            .go => {},
        }
        switch (publisher.state) {
            .idle => unreachable,
            .done => return .done,
            .failed => return .{ .failed = publisher.failure },
            .ipv6 => return publisher.ask(.aaaa),
            .ipv4 => return publisher.ask(.a),
            .change => {
                publisher.pace.begin_step();
                return .{ .write = .{ .kind = publisher.purpose, .path = publisher.proof.place.slice()[1..], .content = publisher.proof.content.slice() } };
            },
            .look => {
                publisher.pace.begin_step();
                publisher.requests += 1;
                const place = &publisher.place;
                const address = publisher.ipv6 orelse publisher.ipv4.?; // With none, there is no look.
                return .{ .look = .{ .is_secure = place.is_secure, .host = place.host.slice(), .port = place.port, .path = place.path.slice(), .address = address } };
            },
        }
    }

    fn ask(publisher: *Publisher, kind: cocuyo.Kind) Step {
        publisher.pace.begin_step();
        const name = cocuyo.Name.parse(publisher.place.host.slice()) catch unreachable; // A host name is one of the DNS.
        publisher.question = .{ .name = name, .kind = kind, .absolute = true };
        return .{ .ask = .{ .config = publisher.options.resolvers, .question = &publisher.question } };
    }

    pub fn written(publisher: *Publisher) void {
        std.debug.assert(publisher.state == .change);
        publisher.pace.end_step();
        if (publisher.purpose == .remove) {
            publisher.state = .done;
            return;
        }
        // The first look comes after the write, so no cache on the way keeps the answer that there is no file.
        publisher.failure = .resolver_unavailable;
        publisher.look_from_start();
    }

    pub fn refused(publisher: *Publisher) void {
        std.debug.assert(publisher.state == .change);
        publisher.pace.end_step();
        publisher.fail(.change_refused);
    }

    pub fn unwritten(publisher: *Publisher, now: Time) void {
        std.debug.assert(publisher.state == .change);
        if (!publisher.pace.try_again(now)) publisher.fail(.storage_unavailable);
    }

    /// Takes an address of the web server.
    pub fn answered(publisher: *Publisher, answer: *const cocuyo.Answer) void {
        publisher.pace.end_step();
        for (answer.addresses) |*address| {
            if (publisher.options.allows_private_addresses or public_address.is_public(address.slice())) {
                return publisher.end_question(.init(address.slice(), 0));
            }
            publisher.no_address = .address_private;
        }
        publisher.end_question(null);
    }

    /// One family is enough: a name server that fails for the other one stops no authority.
    pub fn unanswered(publisher: *Publisher, failure: *const cocuyo.Failure, now: Time) void {
        if (dns_question.has_none(failure)) {
            publisher.pace.end_step();
        } else {
            if (publisher.pace.try_again(now)) return;
            publisher.no_address = .resolver_unavailable;
        }
        publisher.end_question(null);
    }

    fn end_question(publisher: *Publisher, address: ?Address) void {
        switch (publisher.state) {
            .ipv6 => {
                publisher.ipv6 = address;
                publisher.state = .ipv4;
            },
            .ipv4 => {
                publisher.ipv4 = address;
                publisher.state = .look;
                if (publisher.ipv6 == null and address == null) publisher.fail(publisher.no_address);
            },
            .idle, .change, .look, .done, .failed => unreachable, // They ask nothing.
        }
    }

    /// Takes the answer of the web server. `reply` can go when this returns.
    pub fn replied(publisher: *Publisher, reply: *const Reply, now: Time) void {
        std.debug.assert(publisher.state == .look);
        publisher.pace.end_step();
        switch (reply.status) {
            // RFC 8555 §8.3: the body is the proof, and white space at its end does not count.
            200 => if (reply.body.len <= limits.file_bytes_max and std.mem.eql(u8, std.mem.trimEnd(u8, reply.body, " \t\r\n"), publisher.proof.content.slice())) {
                publisher.state = .done;
            } else publisher.miss(.not_visible, now),
            // An authority must follow no other one, such as 303 (CA/Browser Forum's Baseline Requirements §3.2.2.4.19).
            301, 302, 307, 308 => publisher.follow(reply.location, now),
            300, 303...306, 309...399 => publisher.miss(.redirect_unusable, now),
            else => publisher.miss(.not_visible, now),
        }
    }

    /// Nobody listens at the address. After an IPv6 address, Let's Encrypt tries an IPv4 one, and after no other
    /// failure. So a wrong server at the first address is found here.
    pub fn unconnected(publisher: *Publisher, now: Time) void {
        std.debug.assert(publisher.state == .look);
        publisher.pace.end_step();
        const has_other = publisher.ipv6 != null and publisher.ipv4 != null;
        if (!has_other or publisher.requests == limits.file_requests_max) return publisher.miss(.unreached, now);
        publisher.ipv6 = null;
    }

    pub fn unreached(publisher: *Publisher, now: Time) void {
        std.debug.assert(publisher.state == .look);
        publisher.pace.end_step();
        publisher.miss(.unreached, now);
    }

    fn follow(publisher: *Publisher, location: ?[]const u8, now: Time) void {
        if (publisher.requests == limits.file_requests_max) return publisher.miss(.redirect_unusable, now);
        const place = publisher.place.redirected(location orelse "", &publisher.options.ports) catch return publisher.miss(.redirect_unusable, now);
        publisher.look_at(&place);
    }

    /// The next look starts at the first address again, as each look of the authority does.
    fn miss(publisher: *Publisher, failure: Failure, now: Time) void {
        publisher.failure = failure;
        publisher.looks += 1;
        if (publisher.looks == limits.file_looks_max) return publisher.fail(failure);
        publisher.pace.wait(publish_pace.look_wait_ms(publisher.looks), now);
        publisher.look_from_start();
    }

    fn look_from_start(publisher: *Publisher) void {
        publisher.requests = 0;
        publisher.look_at(&.first(publisher.name, publisher.proof.place.slice(), &publisher.options.ports));
    }

    fn look_at(publisher: *Publisher, place: *const file_address.FileAddress) void {
        publisher.place = place.*;
        publisher.no_address = .address_unknown;
        publisher.state = .ipv6;
    }

    fn fail(publisher: *Publisher, failure: Failure) void {
        publisher.failure = failure;
        publisher.state = .failed;
    }
};

test {
    _ = file_address;
    _ = file_client;
    _ = public_address;
    _ = @import("http_publisher_test.zig");
}
