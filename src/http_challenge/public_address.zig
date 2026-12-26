//! Which IP addresses are on the Internet. An authority connects to no other one, because a name could then lead it
//! into its own network, and so could a redirect. The same holds for a program that looks at a name of a customer.
const std = @import("std");

const Prefix = struct { bits: u8, start: []const u8 };

/// The blocks that IANA lists as not globally reachable, multicast, and 6to4, which holds an IPv4 address.
/// https://www.iana.org/assignments/iana-ipv4-special-registry/
/// https://www.iana.org/assignments/iana-ipv6-special-registry/
const reserved_ipv4 = [_]Prefix{
    .{ .bits = 8, .start = &.{0} },
    .{ .bits = 8, .start = &.{10} },
    .{ .bits = 10, .start = &.{ 100, 64 } },
    .{ .bits = 8, .start = &.{127} },
    .{ .bits = 16, .start = &.{ 169, 254 } },
    .{ .bits = 12, .start = &.{ 172, 16 } },
    .{ .bits = 24, .start = &.{ 192, 0, 0 } },
    .{ .bits = 24, .start = &.{ 192, 0, 2 } },
    .{ .bits = 24, .start = &.{ 192, 88, 99 } },
    .{ .bits = 16, .start = &.{ 192, 168 } },
    .{ .bits = 15, .start = &.{ 198, 18 } },
    .{ .bits = 24, .start = &.{ 198, 51, 100 } },
    .{ .bits = 24, .start = &.{ 203, 0, 113 } },
    .{ .bits = 3, .start = &.{224} },
};
const reserved_ipv6 = [_]Prefix{
    .{ .bits = 23, .start = &.{ 0x20, 0x01, 0x00 } },
    .{ .bits = 32, .start = &.{ 0x20, 0x01, 0x0d, 0xb8 } },
    .{ .bits = 16, .start = &.{ 0x20, 0x02 } },
    .{ .bits = 20, .start = &.{ 0x3f, 0xff, 0x00 } },
};
/// An IPv4 address behind a translator, which a network with IPv6 alone has (RFC 6052 §2.1).
const translated_ipv4: Prefix = .{ .bits = 96, .start = &.{ 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 } };
/// The one block of IPv6 that is given out (RFC 4291 §2.4).
const global_ipv6: Prefix = .{ .bits = 3, .start = &.{0x20} };

/// `address` has the 4 bytes of IPv4 or the 16 of IPv6.
pub fn is_public(address: []const u8) bool {
    std.debug.assert(address.len == 4 or address.len == 16);
    if (address.len == 16 and has_prefix(address, &translated_ipv4)) return is_public(address[12..]);
    if (address.len == 16 and !has_prefix(address, &global_ipv6)) return false;
    const reserved: []const Prefix = if (address.len == 4) &reserved_ipv4 else &reserved_ipv6;
    for (reserved) |*prefix| if (has_prefix(address, prefix)) return false;
    return true;
}

fn has_prefix(address: []const u8, prefix: *const Prefix) bool {
    const bytes = prefix.bits / 8;
    if (!std.mem.eql(u8, address[0..bytes], prefix.start[0..bytes])) return false;
    const rest: u3 = @intCast(prefix.bits % 8);
    if (rest == 0) return true;
    const mask = ~(@as(u8, 0xff) >> rest);
    return address[bytes] & mask == prefix.start[bytes];
}

test "an address of a network of its own is not public" {
    const cocuyo = @import("cocuyo");
    for ([_][]const u8{
        "0.0.0.0",        "10.1.2.3",       "100.64.0.1",        "100.127.255.255",    "127.0.0.1",   "169.254.169.254", "172.16.0.1",
        "172.31.255.255", "192.168.1.1",    "198.19.0.1",        "203.0.113.9",        "224.0.0.1",   "255.255.255.255", "::",
        "::1",            "::ffff:8.8.8.8", "64:ff9b::10.0.0.1", "64:ff9b:1::8.8.8.8", "fc00::1",     "fd12::1",         "fe80::1",
        "ff02::1",        "2001:db8::1",    "2001:1ff::1",       "2002:a00::1",        "3fff:fff::1", "4000::1",         "1fff::1",
    }) |text| {
        const address = cocuyo.Address.parse(text).?;
        std.testing.expect(!is_public(address.slice())) catch |err| {
            std.debug.print("{s} is not public\n", .{text});
            return err;
        };
    }
    for ([_][]const u8{
        "1.1.1.1",         "9.255.255.255",   "11.0.0.0",         "100.63.255.255", "100.128.0.0", "172.15.0.1",   "172.32.0.1", "198.17.0.1", "198.20.0.1",
        "223.255.255.255", "2606:4700::1111", "64:ff9b::8.8.8.8", "2001:200::1",    "2003::1",     "3fff:1000::1",
    }) |text| {
        const address = cocuyo.Address.parse(text).?;
        std.testing.expect(is_public(address.slice())) catch |err| {
            std.debug.print("{s} is public\n", .{text});
            return err;
        };
    }
}
