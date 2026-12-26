//! Answers the DNS questions about one name: the one where an authority looks for the proof of a DNS challenge. With
//! it, a program proves its name with no DNS provider. One NS record in the zone above, which never changes, sends the
//! questions about the name to the program. This is no DNS server: it has no zone file, asks nobody else, and refuses
//! each other name.
//!
//! It does no I/O. The program reads a message from its UDP or TCP socket, gives it to `read`, and sends what `write`
//! makes. Between the two, it can ask another program for the proofs.
const std = @import("std");
const cocuyo = @import("cocuyo");
const limits = @import("../limits.zig");
const dns_query = @import("dns_query.zig");
const dns_response = @import("dns_response.zig");

pub const Query = dns_query.Query;

pub const Options = struct {
    /// The name of the records, such as `_acme-challenge.example.com`.
    name: []const u8,
    /// The host names of the program, as the NS records in the zone above have them. None is below `name`, because the
    /// responder knows no address.
    name_servers: []const []const u8,
};

pub const Transport = enum { udp, tcp };

pub const Responder = struct {
    name: cocuyo.Name,
    name_servers: [limits.name_servers_max]cocuyo.Name,
    name_servers_count: usize,

    pub const InitError = error{ NameInvalid, NameServersInvalid };

    pub fn init(options: *const Options) InitError!Responder {
        const count = options.name_servers.len;
        if (count == 0 or count > limits.name_servers_max) return error.NameServersInvalid;
        var responder: Responder = .{ .name = parse(options.name) orelse return error.NameInvalid, .name_servers = undefined, .name_servers_count = count };
        for (options.name_servers, responder.name_servers[0..count]) |text, *name_server| {
            name_server.* = parse(text) orelse return error.NameServersInvalid;
            if (dns_query.is_at_or_below(name_server, &responder.name)) return error.NameServersInvalid;
        }
        return responder;
    }

    /// Reads one message, with no length before it. Null for one that gets no response. When the query `needs_proofs`,
    /// the program gives them to `write`.
    pub fn read(responder: *const Responder, message: []const u8) ?Query {
        return dns_query.read(message, &responder.name);
    }

    /// Writes the response, and returns the bytes to send. Over TCP they start with the length of the message (RFC 7766
    /// §8). `proofs` are the contents of the TXT records, and are not read when
    /// the query does not need them.
    pub fn write(
        responder: *const Responder,
        query: *const Query,
        proofs: []const []const u8,
        transport: Transport,
        out: *[limits.dns_response_bytes_max]u8,
    ) []const u8 {
        const name_servers = responder.name_servers[0..responder.name_servers_count];
        if (transport == .udp) return dns_response.write(query, name_servers, proofs, out[0..query.udp_payload_bytes_max]);
        const length_bytes = @sizeOf(u16);
        const message = dns_response.write(query, name_servers, proofs, out[length_bytes..]);
        std.mem.writeInt(u16, out[0..length_bytes], @intCast(message.len), .big);
        return out[0 .. length_bytes + message.len];
    }
};

fn parse(text: []const u8) ?cocuyo.Name {
    const name = cocuyo.Name.parse(text) catch return null;
    return if (name.is_root()) null else name;
}

test {
    _ = @import("dns_responder_test.zig");
}
