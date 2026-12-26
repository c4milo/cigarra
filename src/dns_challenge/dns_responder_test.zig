//! Asks a responder with cocuyo, a resolver that others wrote no part of here, and with messages written by hand.
const std = @import("std");
const cocuyo = @import("cocuyo");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const dns_answer = @import("dns_answer.zig");
const dns_responder = @import("dns_responder.zig");

const testing = std.testing;
const Query = dns_responder.Query;
const Responder = dns_responder.Responder;

const our_name = "_acme-challenge.eu.example.com";
const options: dns_responder.Options = .{ .name = our_name, .name_servers = &.{ "ns1.example.com", "ns2.example.com" } };
const proof = "gfj9Xq8Rg85nM1fWnC3AyHqRk5mPKkIh7lCBtKoVcSM";
const other_proof = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";

/// One question of a resolver, with the steps between it and the responder.
const Resolver = struct {
    servers: cocuyo.Servers = undefined,
    lookup: cocuyo.Lookup = undefined,
    used_tcp: bool = false,

    const endpoint: cocuyo.Endpoint = .{ .address = .from_v4(.{ 192, 0, 2, 1 }), .port = 53 };
    const config: cocuyo.Config = .{ .servers = &.{.{ .endpoint = endpoint }}, .recursion_desired = false };

    fn ask(resolver: *Resolver, name: []const u8, kind: cocuyo.Kind, proofs: []const []const u8) !cocuyo.Action {
        const responder: Responder = try .init(&options);
        var question: cocuyo.Question = try .parse(name, kind);
        question.absolute = true;
        resolver.servers = .init(&config, 1);
        resolver.lookup.init(&config, &resolver.servers, &question, 1);
        var message: [cocuyo.limits.query_bytes_max]u8 = undefined;
        var out: [limits.dns_response_bytes_max]u8 = undefined;
        for (0..8) |_| switch (resolver.lookup.poll(0, &message)) {
            .send_udp => |send| {
                resolver.lookup.on_sent(0);
                const query = responder.read(send.message_bytes).?;
                try testing.expectEqual(.accepted, resolver.lookup.on_response(responder.write(&query, proofs, .udp, &out), endpoint, 0));
            },
            .connect_tcp => resolver.lookup.on_tcp_connected(0),
            .send_tcp => |send| {
                resolver.used_tcp = true;
                resolver.lookup.on_sent(0);
                const query = responder.read(send.message_bytes[2..]).?;
                const response = responder.write(&query, proofs, .tcp, &out);
                try testing.expectEqual(response.len - 2, cocuyo.message_len(response[0..2]));
                try testing.expectEqual(.accepted, resolver.lookup.on_response(response[2..], endpoint, 0));
            },
            else => |action| return action,
        };
        return error.NoEnd;
    }
};

test "a resolver finds each proof, and one that has come since" {
    var resolver: Resolver = .{};
    for ([_][]const []const u8{ &.{proof}, &.{ other_proof, proof } }) |proofs| {
        const action = try resolver.ask(our_name, .txt, proofs);
        try testing.expectEqual(proofs.len, action.done.record_count);
        for (proofs) |content| try testing.expect(dns_answer.has_text(&action.done, content));
        try testing.expect(!resolver.used_tcp);
    }
}

test "a resolver finds the name servers and the SOA record" {
    var resolver: Resolver = .{};
    const name_servers = (try resolver.ask(our_name, .ns, &.{})).done;
    try testing.expectEqual(2, name_servers.record_count);
    for (options.name_servers, 0..) |expected, index| {
        const name = dns_answer.name_in(name_servers.records.?.at(index), .ns).?;
        try testing.expect(name.equal(&try .parse(expected)));
    }
    const authority = (try resolver.ask(our_name, .soa, &.{})).done;
    const soa = try cocuyo.rdata.Soa.parse(authority.records.?.at(0).rdata);
    try testing.expectEqual(0, soa.minimum);
}

test "a resolver keeps no answer that there is nothing" {
    var resolver: Resolver = .{};
    for ([_]struct { []const u8, cocuyo.Kind, cocuyo.Error }{
        .{ our_name, .txt, error.NoData },
        .{ our_name, .a, error.NoData },
        .{ our_name, .cname, error.NoData },
        .{ "a.b." ++ our_name, .txt, error.NameNotFound },
    }) |case| {
        const name, const kind, const expected = case;
        const failure = (try resolver.ask(name, kind, &.{})).failed;
        try testing.expectEqual(expected, failure.err);
        try testing.expectEqual(0, failure.negative_ttl_seconds);
    }
}

test "too many proofs for one datagram come over TCP" {
    var resolver: Resolver = .{};
    const action = try resolver.ask(our_name, .txt, &@as([40][]const u8, @splat(proof)));
    try testing.expect(resolver.used_tcp);
    try testing.expect(dns_answer.has_text(&action.done, proof));
}

/// A query by hand: the id, the flags, the four counts, and what comes after.
fn message_of(comptime flags: []const u8, comptime counts: [4]u8, comptime rest: []const u8) *const [12 + rest.len:0]u8 {
    return "\xab\xcd" ++ flags ++ .{ 0, counts[0], 0, counts[1], 0, counts[2], 0, counts[3] } ++ rest;
}

const wire_name = "\x0f_acme-challenge\x02EU\x07example\x03com\x00";
const txt = "\x00\x10\x00\x01";
const signature = "\x01a\xc0\x0c\x00\xfa\x00\xff\x00\x00\x00\x00\x00\x01a";
const opt = "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00";

test "each query has its answer" {
    const responder: Responder = try .init(&options);
    var out: [limits.dns_response_bytes_max]u8 = undefined;
    for ([_]struct { []const u8, []const u8 }{
        // The flags are the response bit, the authoritative bit, the recursion bit of the query, and the code.
        .{ message_of("\x01\x00", .{ 1, 0, 0, 0 }, wire_name ++ txt), "\x85\x00\x00\x01\x00\x01\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ opt), "\x84\x00\x00\x01\x00\x01\x00\x00\x00\x01" },
        // ANY.
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, wire_name ++ "\x00\xff\x00\x01"), "\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, "\x01a" ++ wire_name ++ txt), "\x84\x03\x00\x01\x00\x00\x00\x01\x00\x00" },
        // Another name: the zone above, the root, one that only ends with our letters, and one of the same length.
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, "\x02eu\x07example\x03com\x00" ++ txt), "\x80\x05\x00\x01\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, "\x00" ++ txt), "\x80\x05\x00\x01\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, "\x10x_acme-challenge\x02eu\x07example\x03com\x00" ++ txt), "\x80\x05\x00\x01\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, "\x0f_acme-challenge\x02us\x07example\x03com\x00" ++ txt), "\x80\x05\x00\x01\x00\x00\x00\x00\x00\x00" },
        // The class CHAOS, and a transfer of the zone, which has no record.
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, wire_name ++ "\x00\x10\x00\x03"), "\x80\x05\x00\x01\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, wire_name ++ "\x00\xfc\x00\x01"), "\x84\x00\x00\x01\x00\x00\x00\x01\x00\x00" },
        // An update.
        .{ message_of("\x28\x00", .{ 1, 0, 0, 0 }, wire_name ++ txt), "\xa8\x04\x00\x00\x00\x00\x00\x00\x00\x00" },
        // No question, two, a pointer in place of the name, one that stops, and two OPT records.
        .{ message_of("\x00\x00", .{ 0, 0, 0, 0 }, ""), "\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 2, 0, 0, 0 }, wire_name ++ txt ++ wire_name ++ txt), "\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, "\xc0\x0c" ++ txt), "\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, wire_name ++ "\x00\x10\x00"), "\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 2 }, wire_name ++ txt ++ opt ++ opt), "\x80\x01\x00\x01\x00\x00\x00\x00\x00\x01" },
        // An OPT record with another name than the root, and one whose data stops.
        .{ message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ "\x01a" ++ opt), "\x80\x01\x00\x01\x00\x00\x00\x00\x00\x01" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ opt[0..10] ++ "\x01"), "\x80\x01\x00\x01\x00\x00\x00\x00\x00\x01" },
        // A record whose name ends with a pointer, before the OPT record. Then more records than a query has.
        .{ message_of("\x00\x00", .{ 1, 0, 0, 2 }, wire_name ++ txt ++ signature ++ opt), "\x84\x00\x00\x01\x00\x01\x00\x00\x00\x01" },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 5 }, wire_name ++ txt ++ signature ** 5), "\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00" },
        // The code BADVERS is 16, so its high bits are in the OPT record.
        .{ message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ "\x00\x00\x29\x04\xd0\x00\x01\x00\x00\x00\x00"), "\x80\x00\x00\x01\x00\x00\x00\x00\x00\x01" },
    }) |case| {
        const message, const expected = case;
        const query = responder.read(message).?;
        const response = responder.write(&query, if (query.needs_proofs()) &.{proof} else &.{}, .udp, &out);
        try testing.expectEqualSlices(u8, "\xab\xcd", response[0..2]);
        try testing.expectEqualSlices(u8, expected, response[2..12]);
        // The question comes back with its letters.
        if (expected[3] == 1) try testing.expectEqualSlices(u8, query.question(), message[12..][0..query.question_len]);
        if (std.mem.eql(u8, expected[0..2], "\x80\x00")) try testing.expectEqualSlices(u8, "\x00\x00\x29\x04\xd0\x01\x00\x00\x00\x00\x00", response[response.len - 11 ..]);
    }
}

test "an answer, and a message with no header, get no answer" {
    const responder: Responder = try .init(&options);
    try testing.expectEqual(null, responder.read(message_of("\x80\x00", .{ 1, 0, 0, 0 }, wire_name ++ txt)));
    for (0..12) |length| try testing.expectEqual(null, responder.read(message_of("\x00\x00", .{ 1, 0, 0, 0 }, "")[0..length]));
}

test "an answer over UDP is never longer than the resolver takes" {
    const responder: Responder = try .init(&options);
    var out: [limits.dns_response_bytes_max]u8 = undefined;
    const proofs: [30][]const u8 = @splat(proof);
    for ([_]struct { []const u8, usize }{
        .{ message_of("\x00\x00", .{ 1, 0, 0, 0 }, wire_name ++ txt), 512 },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ "\x00\x00\x29\x00\x01\x00\x00\x00\x00\x00\x00"), 512 },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ "\x00\x00\x29\x03\x00\x00\x00\x00\x00\x00\x00"), 768 },
        .{ message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ "\x00\x00\x29\xff\xff\x00\x00\x00\x00\x00\x00"), 1232 },
    }) |case| {
        const message, const bytes_max = case;
        const query = responder.read(message).?;
        for (0..proofs.len + 1) |count| {
            const response = responder.write(&query, proofs[0..count], .udp, &out);
            try testing.expect(response.len <= bytes_max);
            const is_truncated = response[2] & 0x02 != 0;
            // One proof takes 56 bytes: the name and the numbers 12, a length 1, and the content 43.
            const whole = 12 + wire_name.len + txt.len + count * 56 + (response[11] * @as(usize, 11));
            try testing.expectEqual(whole > bytes_max, is_truncated);
            if (count > 0 and !is_truncated) try testing.expectEqual(whole, response.len);
        }
    }
}

test "a responder has a name, and name servers elsewhere" {
    for ([_][]const u8{ "", ".", "a..b" }) |name| {
        try testing.expectError(error.NameInvalid, Responder.init(&.{ .name = name, .name_servers = options.name_servers }));
    }
    for ([_][]const []const u8{
        &.{},
        &.{"."},
        &.{ "ns1.example.com", "a..b" },
        &.{our_name},
        &.{"ns1." ++ our_name},
        &@as([limits.name_servers_max + 1][]const u8, @splat("ns1.example.com")),
    }) |name_servers| {
        try testing.expectError(error.NameServersInvalid, Responder.init(&.{ .name = our_name, .name_servers = name_servers }));
    }
}

test "each record is one of our name, and no resolver keeps a proof" {
    const responder: Responder = try .init(&options);
    var out: [limits.dns_response_bytes_max]u8 = undefined;
    const soa = "\x03ns1\x07example\x03com\x00\x00\x00\x00\x00\x01\x00\x00\x0e\x10\x00\x00\x02\x58\x00\x01\x51\x80\x00\x00\x00\x00";
    for ([_]struct { []const u8, []const u8, []const u8 }{
        .{ wire_name, txt, "\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x00\x00\x02\x01p" },
        .{ wire_name, "\x00\x06\x00\x01", "\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x00\x00\x26" ++ soa },
        .{ "\x01a\x02bc" ++ wire_name, txt, "\xc0\x11\x00\x06\x00\x01\x00\x00\x00\x00\x00\x26" ++ soa },
    }) |case| {
        const name, const kind_and_class, const expected = case;
        var message: [128]u8 = undefined;
        const header = message_of("\x00\x00", .{ 1, 0, 0, 0 }, "");
        const query = responder.read(try std.fmt.bufPrint(&message, "{s}{s}{s}", .{ header, name, kind_and_class })).?;
        const response = responder.write(&query, &.{"p"}, .udp, &out);
        try testing.expectEqualSlices(u8, expected, response[header.len + name.len + kind_and_class.len ..]);
    }
}

test "no message stops the responder, and each answer fits" {
    try testing.fuzz({}, answer_any, .{ .corpus = stdx.testing.fuzz_input.slices(&.{
        message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ opt),
        message_of("\x00\x00", .{ 1, 0, 0, 2 }, wire_name ++ txt ++ signature ++ opt),
    }) });
    // Each byte of a query is changed, and the query is cut at each length.
    const query = message_of("\x00\x00", .{ 1, 0, 0, 1 }, wire_name ++ txt ++ opt);
    var changed: [query.len]u8 = undefined;
    for (0..query.len) |index| {
        try answer(query[0..index]);
        for (0..256) |value| {
            @memcpy(&changed, query);
            changed[index] = @intCast(value);
            try answer(&changed);
        }
    }
}

fn answer_any(_: void, smith: *testing.Smith) !void {
    var buffer: [limits.dns_query_bytes_max]u8 = undefined;
    try answer(buffer[0..smith.slice(&buffer)]);
}

fn answer(message: []const u8) !void {
    const responder: Responder = try .init(&options);
    const query = responder.read(message) orelse return;
    var out: [limits.dns_response_bytes_max]u8 = undefined;
    const response = responder.write(&query, &.{ proof, other_proof }, .udp, &out);
    try testing.expect(response.len >= 12 and response.len <= query.udp_payload_bytes_max);
    try testing.expectEqualSlices(u8, message[0..2], response[0..2]);
    try testing.expect(response[2] & 0x80 != 0);
}
