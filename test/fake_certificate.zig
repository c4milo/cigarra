//! Certificates for the tests, and a look at a certificate request. Both use Zig's own cryptography, so that the
//! tests do not check the library with itself.
const std = @import("std");
const cigarra = @import("cigarra");

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const der = std.crypto.Certificate.der;
const Time = cigarra.time.Time;

/// The start of the public key of a P-256 key (RFC 5480 §2), up to its point.
const public_key_start = [_]u8{ 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04 };
const ecdsa_with_sha256 = [_]u8{ 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };

pub const key_identifier = [_]u8{ 0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0, 0xae, 0x2c, 0xde, 0x01, 0xc8, 0xd4 };

/// Checks the signature of the request and that it asks for `name` alone, and gives its public key.
pub fn read_request(request: []const u8, name: []const u8) !*const [64]u8 {
    const outer = try der.Element.parse(request, 0);
    const info = try der.Element.parse(request, outer.slice.start);
    const algorithm = try der.Element.parse(request, info.slice.end);
    const signature = try der.Element.parse(request, algorithm.slice.end);
    const start = std.mem.indexOf(u8, request, &public_key_start) orelse return error.NoPublicKey;
    const point = request[start + public_key_start.len ..][0..64];

    const public_key = try Ecdsa.PublicKey.fromSec1(&(.{0x04} ++ point.*));
    const parsed = try Ecdsa.Signature.fromDer(request[signature.slice.start + 1 .. signature.slice.end]);
    try parsed.verify(request[outer.slice.start..info.slice.end], public_key);

    var wanted: [256]u8 = undefined;
    // The whole value of subjectAltName (RFC 5280 §4.2.1.6), so another name beside it is found too.
    const len: u8 = @intCast(name.len);
    const names = try std.fmt.bufPrint(&wanted, "\x06\x03\x55\x1d\x11\x04{c}\x30{c}\x82{c}{s}", .{ len + 4, len + 2, len, name });
    if (std.mem.indexOf(u8, request, names) == null) return error.NameNotAloneInRequest;
    return point;
}

pub const Options = struct {
    name: []const u8,
    public_key: *const [64]u8,
    serial: u32,
    not_before: Time,
    not_after: Time,
};

/// The PEM file of a certificate and of an intermediate, which is the certificate again: nothing here reads it.
pub fn write_chain(arena: std.mem.Allocator, options: *const Options) ![]const u8 {
    const certificate = try write(arena, options);
    const encoder = std.base64.standard.Encoder;
    const text = try arena.alloc(u8, encoder.calcSize(certificate.len));
    _ = encoder.encode(text, certificate);
    var lines: std.ArrayList(u8) = .empty;
    for (0..2) |_| {
        try lines.appendSlice(arena, "-----BEGIN CERTIFICATE-----\n");
        var rest: []const u8 = text;
        while (rest.len > 0) {
            const len = @min(rest.len, 64);
            try lines.print(arena, "{s}\n", .{rest[0..len]});
            rest = rest[len..];
        }
        try lines.appendSlice(arena, "-----END CERTIFICATE-----\n");
    }
    return lines.items;
}

fn write(arena: std.mem.Allocator, options: *const Options) ![]const u8 {
    const issuer = "\x31\x0b\x30\x09\x06\x03\x55\x04\x03\x0c\x02CA";
    var serial: [5]u8 = undefined;
    // The first byte is there so that the number is not negative.
    serial[0] = 0;
    std.mem.writeInt(u32, serial[1..], options.serial | 0x8000_0000, .big);
    const names = try element(arena, 0x30, &.{try element(arena, 0x82, &.{options.name})});
    const authority = try element(arena, 0x30, &.{try element(arena, 0x80, &.{&key_identifier})});
    const extensions = try element(arena, 0x30, &.{
        try extension(arena, 0x11, names),
        try extension(arena, 0x23, authority),
    });
    const body = try element(arena, 0x30, &.{
        "\xa0\x03\x02\x01\x02",
        try element(arena, 0x02, &.{&serial}),
        &ecdsa_with_sha256,
        try element(arena, 0x30, &.{issuer}),
        try element(arena, 0x30, &.{ try element(arena, 0x17, &.{try utc_time(arena, options.not_before)}), try element(arena, 0x17, &.{try utc_time(arena, options.not_after)}) }),
        "\x30\x00",
        &public_key_start,
        options.public_key,
        try element(arena, 0xa3, &.{extensions}),
    });
    // No reader of the library checks the signature: that is for the clients of the server.
    const signature = "\x30\x06\x02\x01\x01\x02\x01\x01";
    return element(arena, 0x30, &.{ body, &ecdsa_with_sha256, try element(arena, 0x03, &.{ "\x00", signature }) });
}

fn extension(arena: std.mem.Allocator, id: u8, value: []const u8) ![]const u8 {
    // An extension with an empty subject is critical (RFC 5280 §4.2.1.6), and only the names are.
    const critical = if (id == 0x11) "\x01\x01\xff" else "";
    return element(arena, 0x30, &.{ &.{ 0x06, 0x03, 0x55, 0x1d, id }, critical, try element(arena, 0x04, &.{value}) });
}

fn element(arena: std.mem.Allocator, tag: u8, parts: []const []const u8) ![]const u8 {
    const content = try std.mem.concat(arena, u8, parts);
    var header: [4]u8 = undefined;
    header[0] = tag;
    const header_len: usize = if (content.len < 0x80) short: {
        header[1] = @intCast(content.len);
        break :short 2;
    } else if (content.len < 0x100) medium: {
        header[1..3].* = .{ 0x81, @intCast(content.len) };
        break :medium 3;
    } else long: {
        header[1] = 0x82;
        std.mem.writeInt(u16, header[2..4], @intCast(content.len), .big);
        break :long 4;
    };
    return std.mem.concat(arena, u8, &.{ header[0..header_len], content });
}

fn utc_time(arena: std.mem.Allocator, time: Time) ![]const u8 {
    const seconds: std.time.epoch.EpochSeconds = .{ .secs = @intCast(@divFloor(time, 1_000)) };
    const date = seconds.getEpochDay().calculateYearDay();
    const month = date.calculateMonthDay();
    const clock = seconds.getDaySeconds();
    return std.fmt.allocPrint(arena, "{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
        date.year % 100, month.month.numeric(), month.day_index + 1, clock.getHoursIntoDay(), clock.getMinutesIntoHour(), clock.getSecondsIntoMinute(),
    });
}

pub fn rfc3339(arena: std.mem.Allocator, time: Time) ![]const u8 {
    const text = try utc_time(arena, time);
    return std.fmt.allocPrint(arena, "20{s}-{s}-{s}T{s}:{s}:{s}Z", .{ text[0..2], text[2..4], text[4..6], text[6..8], text[8..10], text[10..12] });
}
