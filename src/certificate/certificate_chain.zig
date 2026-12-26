//! A certificate that an authority gave: what the program must check before it uses one, and what it needs to
//! know to renew it.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const time_module = @import("../time.zig");
const Text = @import("../text.zig").Text;

const Time = time_module.Time;
const x509 = stdx.crypto.tls.x509;
const jws = stdx.crypto.jws;

/// The OBJECT IDENTIFIER of the extensions that the library reads (RFC 5280 §4.2.1), as DER content.
const subject_alt_name = [_]u8{ 0x55, 0x1d, 0x11 };
const authority_key_identifier = [_]u8{ 0x55, 0x1d, 0x23 };

pub const Certificate = struct {
    not_before: Time,
    not_after: Time,
    /// The name of the certificate in a question about its renewal, and in the order that replaces it
    /// (RFC 9773 §4.1). Empty when its authority put no key identifier in it.
    id: Text(limits.certificate_id_bytes_max),
};

pub const CheckError = error{
    /// The file is not a chain of certificates in PEM.
    ChainUnreadable,
    /// The certificate is one of another key.
    KeyMismatch,
    /// The certificate does not hold the name.
    NameMissing,
    /// The certificate is no longer valid, or is not valid yet. When it comes from the authority itself, the
    /// clock of the program is wrong.
    DatesWrong,
};

/// How far the clock of the program may be behind the one of the authority.
const clock_skew_ms = 5 * time_module.minute_ms;

/// Checks the file that the authority gave: the certificate is of our key and our name, and is valid now. The
/// signature needs no check here. The file came over HTTPS from the authority itself, or from the storage with a
/// key that opens with this file alone. Each client checks the signature.
pub fn check(pem: []const u8, key: *const message.Key, name: []const u8, now: Time) CheckError!Certificate {
    var der: [limits.chain_bytes_max]u8 = undefined;
    const fields = try read_leaf(pem, &der);
    if (!try holds_key(&fields, key)) return error.KeyMismatch;
    if (!try holds_name(&fields, name)) return error.NameMissing;
    const certificate = try describe(&fields);
    if (certificate.not_before > now + clock_skew_ms or certificate.not_after <= now) return error.DatesWrong;
    return certificate;
}

/// Reads the dates and the identifier of a chain that is in use.
pub fn read(pem: []const u8) error{ChainUnreadable}!Certificate {
    var der: [limits.chain_bytes_max]u8 = undefined;
    const fields = try read_leaf(pem, &der);
    return describe(&fields);
}

/// The fields point into `der`.
fn read_leaf(pem: []const u8, der: *[limits.chain_bytes_max]u8) error{ChainUnreadable}!x509.Fields {
    // PEM allows any text around a certificate, and this one goes into JSON and to each server.
    for (pem) |byte| if (!std.ascii.isPrint(byte) and byte != '\n' and byte != '\r') return error.ChainUnreadable;
    var slices: [limits.chain_certificates_max][]const u8 = undefined;
    const chain = stdx.crypto.tls.Chain.from_pem(pem, der, &slices) catch return error.ChainUnreadable;
    return x509.Fields.read(chain.leaf()) catch error.ChainUnreadable;
}

/// The key of a P-256 certificate is an uncompressed point (RFC 5480 §2.2).
fn holds_key(fields: *const x509.Fields, key: *const message.Key) error{ChainUnreadable}!bool {
    const uncompressed = [_]u8{0x04};
    const found = x509.PublicKey.read(fields.public_key_info) catch return error.ChainUnreadable;
    return std.mem.eql(u8, found.key, &(uncompressed ++ key.public_key));
}

fn holds_name(fields: *const x509.Fields, name: []const u8) error{ChainUnreadable}!bool {
    const value = try find_extension(fields, &subject_alt_name) orelse return false;
    var names = x509.GeneralNames.open(value) catch return error.ChainUnreadable;
    for (0..limits.certificate_names_max) |_| {
        const found = (names.next() catch return error.ChainUnreadable) orelse return false;
        if (found.tag == .dns and std.ascii.eqlIgnoreCase(found.value, name)) return true;
    }
    return false;
}

fn find_extension(fields: *const x509.Fields, id: []const u8) error{ChainUnreadable}!?[]const u8 {
    var extensions = fields.extensions;
    for (0..limits.certificate_extensions_max) |_| {
        const extension = (extensions.next() catch return error.ChainUnreadable) orelse return null;
        if (std.mem.eql(u8, extension.id, id)) return extension.value;
    }
    return error.ChainUnreadable;
}

fn describe(fields: *const x509.Fields) error{ChainUnreadable}!Certificate {
    return .{
        .not_before = try read_time(fields.not_before),
        .not_after = try read_time(fields.not_after),
        .id = try write_id(fields),
    };
}

fn read_time(content: []const u8) error{ChainUnreadable}!Time {
    const date = x509.Time.read(content) catch return error.ChainUnreadable;
    return time_module.from_fields(.{
        .year = date.year,
        .month = date.month,
        .day = date.day,
        .hour = date.hour,
        .minute = date.minute,
        .second = date.second,
    }) orelse error.ChainUnreadable;
}

fn write_id(fields: *const x509.Fields) error{ChainUnreadable}!Text(limits.certificate_id_bytes_max) {
    const value = try find_extension(fields, &authority_key_identifier) orelse return .{};
    const identifier = x509.AuthorityKeyIdentifier.read(value) catch return error.ChainUnreadable;
    const key_identifier = identifier.key_identifier orelse return .{};
    return join_id(key_identifier, fields.serial) catch error.ChainUnreadable;
}

/// `<key identifier>.<serial number>`, each in base64url.
fn join_id(key_identifier: []const u8, serial: []const u8) !Text(limits.certificate_id_bytes_max) {
    var id: Text(limits.certificate_id_bytes_max) = .{};
    const first = try jws.base64url_encode(&id.bytes, key_identifier);
    if (first.len == id.bytes.len) return error.TooLong;
    id.bytes[first.len] = '.';
    const second = try jws.base64url_encode(id.bytes[first.len + 1 ..], serial);
    id.len = first.len + 1 + second.len;
    return id;
}

test "a certificate's identifier is the one of RFC 9773's example" {
    const key_identifier = [_]u8{ 0x69, 0x88, 0x5b, 0x6b, 0x87, 0x46, 0x40, 0x41, 0xe1, 0xb3, 0x7b, 0x84, 0x7b, 0xa0, 0xae, 0x2c, 0xde, 0x01, 0xc8, 0xd4 };
    const serial = [_]u8{ 0x00, 0x87, 0x65, 0x43, 0x21 };
    try std.testing.expectEqualStrings("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", (try join_id(&key_identifier, &serial)).slice());
    try std.testing.expectError(error.TooLong, join_id(&@as([96]u8, @splat(1)), &serial));
}
