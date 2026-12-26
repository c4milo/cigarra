//! Writes one DNS response: the header, the question, the records of our name, and an OPT record when the query had one.
const std = @import("std");
const cocuyo = @import("cocuyo");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const dns_query = @import("dns_query.zig");

const Writer = stdx.codec.Writer;
const header_bytes = cocuyo.constants.header_bytes;
/// The bits of the flags (RFC 1035 §4.1.1).
const flag_authoritative = 0x0400;
const flag_truncated = 0x0200;
/// The header holds 4 bits of the code, and the OPT record the others (RFC 6891 §6.1.3).
const rcode_low_bits = 4;
const rcode_low_mask = (1 << rcode_low_bits) - 1;
/// An OPT record with no options (RFC 6891 §6.1.2): a name of one byte, the type, the class, the TTL and the length.
const opt_bytes = 1 + 2 + 2 + 4 + 2;
/// The longest string of a TXT record (RFC 1035 §3.3).
const string_bytes_max = 255;

/// How often a copy of the zone looks for changes, tries again and gives up, in seconds (RFC 1035 §3.3.13). Nobody
/// makes a copy.
const soa_refresh_seconds = 3600;
const soa_retry_seconds = 600;
const soa_expire_seconds = 86400;

/// The buffer has the length that the resolver takes. It is 512 bytes or more, so the question and the OPT record
/// always have space.
pub fn write(query: *const dns_query.Query, name_servers: []const cocuyo.Name, proofs: []const []const u8, buffer: []u8) []const u8 {
    std.debug.assert(buffer.len >= limits.dns_udp_payload_bytes_min);
    const records_start = header_bytes + query.question_len;
    @memcpy(buffer[header_bytes..records_start], query.question());
    var writer: Writer = .init(buffer[0 .. buffer.len - if (query.has_edns) @as(usize, opt_bytes) else 0]);
    writer.position = records_start;

    var counts: Counts = .{};
    // A record with no space leaves the others out too. The resolver then asks again over TCP (RFC 2181 §9).
    const is_truncated = if (write_records(&writer, query, name_servers, proofs)) |written| complete: {
        counts = written;
        break :complete false;
    } else |_| true;
    var message_len = if (is_truncated) records_start else writer.position;
    if (query.has_edns) {
        write_opt(query.rcode, buffer[message_len..][0..opt_bytes]);
        message_len += opt_bytes;
    }

    var flags: u16 = dns_query.flag_response | query.repeated_flags | (@intFromEnum(query.rcode) & rcode_low_mask);
    if (is_authoritative(query)) flags |= flag_authoritative;
    if (is_truncated) flags |= flag_truncated;
    var header: Writer = .init(buffer[0..header_bytes]);
    for ([_]u16{ query.id, flags, @intFromBool(query.question_len > 0), counts.answers, counts.authorities, @intFromBool(query.has_edns) }) |value| {
        header.write_int(u16, value, .big) catch unreachable; // There are six.
    }
    return buffer[0..message_len];
}

const Counts = struct { answers: u16 = 0, authorities: u16 = 0 };

fn is_authoritative(query: *const dns_query.Query) bool {
    return query.rcode == .no_error or query.rcode == .name_error;
}

fn write_records(writer: *Writer, query: *const dns_query.Query, name_servers: []const cocuyo.Name, proofs: []const []const u8) error{NoSpaceLeft}!Counts {
    if (!is_authoritative(query)) return .{};
    var counts: Counts = .{};
    switch (query.records) {
        .txt => for (proofs) |proof| {
            try write_record(writer, query, .{ .txt = proof });
            counts.answers += 1;
        },
        .ns => for (name_servers) |*name_server| {
            try write_record(writer, query, .{ .ns = name_server });
            counts.answers += 1;
        },
        .soa => {
            try write_record(writer, query, .{ .soa = &name_servers[0] });
            counts.answers = 1;
        },
        .none => {},
    }
    // A negative response has the SOA record, whose TTL says how long a resolver keeps it (RFC 2308 §3).
    if (counts.answers == 0) {
        try write_record(writer, query, .{ .soa = &name_servers[0] });
        counts.authorities = 1;
    }
    return counts;
}

const Record = union(enum) {
    txt: []const u8,
    ns: *const cocuyo.Name,
    /// The first name server.
    soa: *const cocuyo.Name,
};

/// Writes a record of our name (RFC 1035 §4.1.3).
fn write_record(writer: *Writer, query: *const dns_query.Query, record: Record) error{NoSpaceLeft}!void {
    try writer.write_int(u16, @as(u16, dns_query.pointer_bits) << 8 | @as(u16, @intCast(header_bytes + query.name_offset)), .big);
    const kind: cocuyo.Kind, const data_len = switch (record) {
        .txt => |text| .{ .txt, 1 + text.len },
        .ns => |name| .{ .ns, name.wire().len },
        .soa => |name| .{ .soa, name.wire().len + 1 + 5 * @sizeOf(u32) },
    };
    try writer.write_int(u16, kind.code(), .big);
    try writer.write_int(u16, dns_query.class_internet, .big);
    // A resolver keeps no proof, and no answer that there is none: the next one can come at once.
    try writer.write_int(u32, if (record == .ns) limits.dns_name_server_ttl_seconds else 0, .big);
    try writer.write_int(u16, std.math.cast(u16, data_len) orelse return error.NoSpaceLeft, .big);
    switch (record) {
        .txt => |text| {
            if (text.len > string_bytes_max) return error.NoSpaceLeft; // A proof has 43 bytes.
            try writer.write_octet(@intCast(text.len));
            try writer.write_all(text);
        },
        .ns => |name| try writer.write_all(name.wire()),
        .soa => |name| {
            try writer.write_all(name.wire());
            try writer.write_octet(0); // The root in place of a mailbox: there is nobody to write to.
            const serial = 1; // Nothing reads it, because nobody makes a copy.
            const negative_ttl_seconds = 0; // RFC 2308 §4.
            for ([_]u32{ serial, soa_refresh_seconds, soa_retry_seconds, soa_expire_seconds, negative_ttl_seconds }) |number| {
                try writer.write_int(u32, number, .big);
            }
        },
    }
}

fn write_opt(rcode: cocuyo.Rcode, record: *[opt_bytes]u8) void {
    @memset(record, 0); // The version is 0, and there is no option.
    std.mem.writeInt(u16, record[1..3], cocuyo.Kind.opt.code(), .big);
    std.mem.writeInt(u16, record[3..5], limits.dns_udp_payload_bytes_max, .big);
    record[5] = @intFromEnum(rcode) >> rcode_low_bits;
}
