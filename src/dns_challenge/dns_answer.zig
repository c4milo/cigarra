//! What the publisher reads in the answers of the DNS, and the names that it makes of others.
const std = @import("std");
const cocuyo = @import("cocuyo");

/// The name of a record that holds nothing else, of the kind that the program asked for.
pub fn name_in(record: cocuyo.Kept, kind: cocuyo.Kind) ?cocuyo.Name {
    if (record.kind_code != kind.code()) return null;
    return cocuyo.rdata.name.whole(record.rdata) catch null;
}

/// The target of the alias in an answer about CNAME records.
pub fn alias_target(answer: *const cocuyo.Answer) ?cocuyo.Name {
    const records = answer.records orelse return null;
    if (answer.record_count == 0) return null;
    return name_in(records.at(0), .cname);
}

/// Whether one TXT record of the answer holds this text. A record can have it in several strings, which a reader
/// joins (RFC 8555 §8.4 asks for one record that matches).
pub fn has_text(answer: *const cocuyo.Answer, wanted: []const u8) bool {
    const records = answer.records orelse return false;
    for (0..answer.record_count) |index| {
        const record = records.at(index);
        if (record.kind_code == cocuyo.Kind.txt.code() and is_text(record.rdata, wanted)) return true;
    }
    return false;
}

fn is_text(rdata: []const u8, wanted: []const u8) bool {
    var strings = cocuyo.rdata.Txt.strings(rdata) catch return false;
    var rest = wanted;
    // A string takes one byte or more of the record.
    for (0..rdata.len + 1) |_| {
        const string = (strings.next() catch return false) orelse return rest.len == 0;
        if (!std.mem.startsWith(u8, rest, string)) return false;
        rest = rest[string.len..];
    }
    return false;
}

/// The name with no first label. The root is its own parent.
pub fn parent_of(name: *const cocuyo.Name) cocuyo.Name {
    if (name.is_root()) return .root;
    const rest = name.wire()[1 + @as(usize, name.wire()[0]) ..];
    var parent: cocuyo.Name = .empty;
    @memcpy(parent.bytes[0..rest.len], rest);
    parent.len = @intCast(rest.len);
    return parent;
}

/// A name beside this one that nobody has: a wildcard alone answers for it. Null when it would be too long.
pub fn unused_sibling_of(name: *const cocuyo.Name) ?cocuyo.Name {
    const label = "\x0f_no-such-record";
    const parent = parent_of(name);
    var sibling: cocuyo.Name = .empty;
    if (label.len + parent.wire().len > sibling.bytes.len) return null;
    @memcpy(sibling.bytes[0..label.len], label);
    @memcpy(sibling.bytes[label.len..][0..parent.wire().len], parent.wire());
    sibling.len = @intCast(label.len + parent.wire().len);
    return sibling;
}

const testing = std.testing;

test "a sibling has the parent of the name" {
    const name = try cocuyo.Name.parse("_acme-challenge.a.test");
    try testing.expect(unused_sibling_of(&name).?.equal(&try cocuyo.Name.parse("_no-such-record.a.test")));
    const label = "a" ** 60 ++ ".";
    const long = try cocuyo.Name.parse("b." ++ label ** 4);
    try testing.expectEqual(null, unused_sibling_of(&long));
}

test "a name loses its first label until it is the root" {
    var name = try cocuyo.Name.parse("a.bc.test");
    for ([_][]const u8{ "bc.test", "test", ".", "." }) |expected| {
        name = parent_of(&name);
        try testing.expect(name.equal(&try cocuyo.Name.parse(expected)));
    }
}

test "the text of a record can be in several strings, and is whole" {
    try testing.expect(is_text("\x03abc", "abc"));
    try testing.expect(is_text("\x01a\x02bc", "abc"));
    for ([_][]const u8{ "", "\x02ab", "\x04abcd", "\x03abc\x01d", "\x03ab", "\x03ABC" }) |rdata| {
        try testing.expect(!is_text(rdata, "abc"));
    }
}
