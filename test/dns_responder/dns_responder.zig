//! Serves the proofs of one name on port 8056 of UDP and TCP, for `dns_responder_check.sh`, which asks with `dig`. It
//! answers one connection at a time, with no time limit, so it is for this check alone.
const std = @import("std");
const cigarra = @import("cigarra");

const limits = cigarra.limits;
const net = std.Io.net;
const Responder = cigarra.dns_challenge.Responder;

const address: net.IpAddress = .{ .ip4 = .loopback(8056) };

/// The proofs are the arguments.
pub fn main(process: std.process.Init) !void {
    const arguments = try process.minimal.args.toSlice(process.arena.allocator());
    const proofs = try process.arena.allocator().alloc([]const u8, arguments.len - 1);
    for (arguments[1..], proofs) |argument, *proof| proof.* = argument;
    const responder: Responder = try .init(&.{ .name = "_acme-challenge.example.test", .name_servers = &.{ "ns1.example.test", "ns2.example.test" } });
    const socket = try address.bind(process.io, .{ .mode = .dgram });
    var udp = try process.io.concurrent(serve_udp, .{ process.io, &socket, &responder, proofs });
    try serve_tcp(process.io, &responder, proofs);
    try udp.await(process.io);
}

fn serve_udp(io: std.Io, socket: *const net.Socket, responder: *const Responder, proofs: []const []const u8) !void {
    var message: [limits.dns_query_bytes_max]u8 = undefined;
    var out: [limits.dns_response_bytes_max]u8 = undefined;
    while (true) {
        const incoming = try socket.receive(io, &message);
        const query = responder.read(incoming.data) orelse continue;
        // Anyone can write a source address that takes no answer.
        socket.send(io, &incoming.from, responder.write(&query, proofs, .udp, &out)) catch continue;
    }
}

fn serve_tcp(io: std.Io, responder: *const Responder, proofs: []const []const u8) !void {
    var server = try address.listen(io, .{ .reuse_address = true });
    while (true) {
        const stream = try server.accept(io);
        defer stream.close(io);
        answer_stream(io, &stream, responder, proofs) catch {}; // The script connects once and says nothing.
    }
}

fn answer_stream(io: std.Io, stream: *const net.Stream, responder: *const Responder, proofs: []const []const u8) !void {
    var message: [limits.dns_query_bytes_max]u8 = undefined;
    var out: [limits.dns_response_bytes_max]u8 = undefined;
    var reader = stream.reader(io, &message);
    var writer = stream.writer(io, &.{});
    const length = try reader.interface.takeInt(u16, .big);
    if (length > message.len) return; // Anyone can write a length.
    const query = responder.read(try reader.interface.take(length)) orelse return;
    try writer.interface.writeAll(responder.write(&query, proofs, .tcp, &out));
}
