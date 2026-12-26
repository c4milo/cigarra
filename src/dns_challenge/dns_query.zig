//! Reads one DNS query, and says which response it gets. Anyone can send one, so each length is checked.
const std = @import("std");
const cocuyo = @import("cocuyo");
const stdx = @import("stdx");
const limits = @import("../limits.zig");

const Rcode = cocuyo.Rcode;
const Reader = stdx.codec.Reader;

/// The class of the Internet (RFC 1035 §3.2.4).
pub const class_internet = 1;
/// The bits of the flags (RFC 1035 §4.1.1).
pub const flag_response = 0x8000;
const opcode_mask = 0x7800;
const flag_recursion_desired = 0x0100;
/// A name that starts with these two bits is a pointer to another one (RFC 1035 §4.1.4).
pub const pointer_bits = 0xc0;

/// A query that gets a response. It holds a copy of what the response needs, so the message can go.
pub const Query = struct {
    id: u16,
    /// The bits of the flags that the response repeats: the opcode, and whether the resolver wants recursion.
    repeated_flags: u16,
    rcode: Rcode,
    /// The records that the resolver asks for, of the ones that our name can have.
    records: enum { txt, ns, soa, none } = .none,
    /// The question as it came, because a resolver compares the case of its letters. Empty when it could not be read.
    question_buffer: [question_bytes_max]u8 = undefined,
    question_len: u16 = 0,
    /// Where our name starts in the question. A name below ours has more labels in front.
    name_offset: u16 = 0,
    /// Whether the query has an OPT record. The response then has one too (RFC 6891 §6.1.1).
    has_edns: bool = false,
    /// The longest message that the resolver takes over UDP.
    udp_payload_bytes_max: u16 = limits.dns_udp_payload_bytes_min,

    const question_bytes_max = cocuyo.Name.root.bytes.len + cocuyo.constants.question_fixed_bytes;

    pub fn needs_proofs(query: *const Query) bool {
        return query.records == .txt;
    }

    pub fn question(query: *const Query) []const u8 {
        return query.question_buffer[0..query.question_len];
    }

    fn fail(query: *Query, rcode: Rcode) void {
        query.rcode = rcode;
        query.records = .none;
    }
};

pub fn read(message: []const u8, name: *const cocuyo.Name) ?Query {
    if (message.len < cocuyo.constants.header_bytes) return null;
    var reader: Reader = .init(message);
    const id = reader.take_int(u16, .big) catch unreachable; // The header is there.
    const flags = reader.take_int(u16, .big) catch unreachable;
    // Two servers could answer each other without end.
    if (flags & flag_response != 0) return null;
    var query: Query = .{ .id = id, .repeated_flags = flags & (opcode_mask | flag_recursion_desired), .rcode = .no_error };
    // Nobody knows what is in the message of another opcode, so nothing more of it is read.
    if (flags & opcode_mask != 0) query.fail(.not_implemented) else read_sections(&reader, &query, name) catch query.fail(.format_error);
    return query;
}

fn read_sections(reader: *Reader, query: *Query, name: *const cocuyo.Name) error{ Truncated, Malformed }!void {
    var counts: [4]u16 = undefined;
    for (&counts) |*count| count.* = try reader.take_int(u16, .big);
    const questions, const answers, const authorities, const additionals = counts;
    // A query has one question (RFC 9619 §4). This one has nothing else but additional records.
    if (questions != 1 or answers != 0 or authorities != 0 or additionals > limits.dns_additional_records_max) return error.Malformed;
    const question_start = reader.position;
    var qname: cocuyo.Name = undefined;
    // It is the first name of the message, so a pointer has nothing to point to.
    reader.position = cocuyo.rdata.name.read(reader.octets, question_start, &qname) catch return error.Malformed;
    const qtype: cocuyo.Kind = .of(try reader.take_int(u16, .big));
    const class = try reader.take_int(u16, .big);
    query.question_len = @intCast(reader.position - question_start);
    @memcpy(query.question_buffer[0..query.question_len], reader.octets[question_start..reader.position]);

    if (class != class_internet or !is_at_or_below(&qname, name)) {
        query.rcode = .refused;
    } else {
        query.name_offset = qname.len - name.len;
        if (query.name_offset > 0) query.rcode = .name_error else query.records = switch (qtype) {
            .txt => .txt,
            .ns => .ns,
            // One record set is enough for ANY (RFC 8482 §4.1). This one is short, so it is of no use for an attack.
            .soa, .any => .soa,
            else => .none,
        };
    }
    for (0..additionals) |_| try read_additional(reader, query);
}

/// Whether the labels of `name` end with those of `parent`.
pub fn is_at_or_below(name: *const cocuyo.Name, parent: *const cocuyo.Name) bool {
    var labels = name.wire();
    for (0..name.wire().len) |_| {
        if (labels.len <= parent.wire().len) break;
        labels = labels[1 + @as(usize, labels[0]) ..];
    }
    // The length of a label is 63 or less, so none is taken for a letter.
    return std.ascii.eqlIgnoreCase(labels, parent.wire());
}

/// Reads one record after the question. Only OPT says something that the response needs.
fn read_additional(reader: *Reader, query: *Query) error{ Truncated, Malformed }!void {
    const has_root_name = try skip_name(reader);
    const kind: cocuyo.Kind = .of(try reader.take_int(u16, .big));
    const class = try reader.take_int(u16, .big);
    const ttl = try reader.take_int(u32, .big);
    if (kind == .opt) {
        // There is one OPT record at most, and its name is the root (RFC 6891 §6.1.1 and §6.1.2).
        const is_second = query.has_edns;
        query.has_edns = true;
        if (is_second or !has_root_name) return error.Malformed;
        // The class is the UDP payload size. Less than 512 means 512 (RFC 6891 §6.2.3).
        query.udp_payload_bytes_max = std.math.clamp(class, limits.dns_udp_payload_bytes_min, limits.dns_udp_payload_bytes_max);
        // The TTL holds the high bits of the code, the version and the flags (RFC 6891 §6.1.3).
        const version: u8 = @truncate(ttl >> 16);
        if (version != 0) query.fail(.bad_vers);
    }
    _ = try reader.take(try reader.take_int(u16, .big));
}

/// Whether the name was the root.
fn skip_name(reader: *Reader) error{Truncated}!bool {
    const start = reader.position;
    for (start..reader.octets.len) |_| {
        const label_len = try reader.take_octet();
        if (label_len == 0) break;
        if (label_len & pointer_bits == pointer_bits) {
            _ = try reader.take_octet(); // The rest of the pointer, which ends the name.
            break;
        }
        _ = try reader.take(label_len);
    }
    return reader.position == start + 1;
}
