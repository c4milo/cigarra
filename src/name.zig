//! The name of a certificate: a host name, or a wildcard such as `*.example.com`.
const std = @import("std");
const limits = @import("limits.zig");

/// The name with no `*.`.
pub fn base_name(name: []const u8) []const u8 {
    return if (is_wildcard(name)) name[2..] else name;
}

pub fn is_wildcard(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "*.");
}

/// Whether an authority may give a certificate for the name. It has two labels or more, in lowercase, as an
/// authority writes it back (RFC 8555 §7.1.4). A name in another script comes in its `xn--` form.
pub fn is_valid(name: []const u8) bool {
    const base = base_name(name);
    if (name.len > limits.name_bytes_max) return false;
    var labels = std.mem.splitScalar(u8, base, '.');
    var count: usize = 0;
    var last: []const u8 = "";
    while (labels.next()) |label| : (count += 1) {
        if (!is_label(label)) return false;
        last = label;
    }
    // A last label of digits makes an address, and not a name.
    return count >= 2 and std.mem.indexOfNone(u8, last, "0123456789") != null;
}

fn is_label(label: []const u8) bool {
    if (label.len == 0 or label.len > limits.label_bytes_max) return false;
    if (label[0] == '-' or label[label.len - 1] == '-') return false;
    for (label) |byte| if (!std.ascii.isLower(byte) and !std.ascii.isDigit(byte) and byte != '-') return false;
    return true;
}

test "a name that no authority can certify is refused" {
    for ([_][]const u8{ "a.test", "*.a.test", "xn--d1acufc.xn--p1ai", "a-b.c1.test", "a" ** 63 ++ ".test" }) |name| {
        try std.testing.expect(is_valid(name));
    }
    for ([_][]const u8{ "", "*.", "test", "*.test", "A.test", "a..test", ".a.test", "a.test.", "-a.test", "a-.test", "a_b.test", "*.*.a.test", "a.*.test", "192.0.2.1", "a.test/x", "a" ** 64 ++ ".test", "a." ** 126 ++ "test" }) |name| {
        try std.testing.expect(!is_valid(name));
    }
}
