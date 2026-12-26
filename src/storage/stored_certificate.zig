//! A certificate as a program that uses it reads it: first `current`, and then the certificate that it names. The
//! program goes on with the certificate that it has when this one does not pass each check.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const envelope = @import("../envelope.zig");
const message = @import("../message.zig");
const Text = @import("../text.zig").Text;
const Time = @import("../time.zig").Time;
const certificate_chain = @import("../certificate/certificate_chain.zig");
const sealed_key = @import("sealed_key.zig");
const storage_object = @import("storage_object.zig");
const stored_record = @import("stored_record.zig");

const CertificateRecord = storage_object.CertificateRecord;

const digest_bytes = @typeInfo(envelope.Thumbprint).array.len;

/// The path, a space and the digest of the chain.
const Place = Text(limits.object_path_bytes_max + 1 + digest_bytes);

comptime {
    std.debug.assert(@typeInfo(@FieldType(Place, "bytes")).array.len <= stdx.crypto.cose.aad_len_max);
}

/// What the key is encrypted for: the path of the object, and the chain. The chain has no signature that this
/// library checks, so without this somebody who can write to the storage could put another chain with the key.
fn place_of(crypto: *const stdx.crypto.Context, path: *const storage_object.Path, chain: []const u8) Place {
    var place: Place = .{};
    // No path holds a space, so this is never the place of another key.
    for ([_][]const u8{ path.slice(), " ", &envelope.digest_text(crypto, chain) }) |part| place.append(part) catch unreachable;
    return place;
}

/// Makes the object of a certificate. The storage key is set.
pub fn make_record(crypto: *const stdx.crypto.Context, storage_key: *const sealed_key.StorageKey, path: *const storage_object.Path, key: *const message.Key, chain: []const u8) error{TooLong}!CertificateRecord {
    const place = place_of(crypto, path, chain);
    return .{ .key = sealed_key.seal(crypto, storage_key, place.slice(), key), .chain = try .from(chain) };
}

pub fn open_key(crypto: *const stdx.crypto.Context, storage_key: *const sealed_key.StorageKey, path: *const storage_object.Path, record: *const CertificateRecord, key: *message.Key) error{KeyUnreadable}!void {
    const place = place_of(crypto, path, record.chain.slice());
    return sealed_key.open(crypto, storage_key, place.slice(), &record.key, key);
}

pub const Options = struct {
    crypto: *const stdx.crypto.Context,
    storage_key: *const sealed_key.StorageKey,
    directory_url: []const u8,
    name: []const u8,
    /// The number that `current` has.
    number: u64,
};

pub const OpenError = error{ RecordUnreadable, KeyUnreadable } || certificate_chain.CheckError;

pub const Opened = struct {
    /// The certificate and its intermediates, in PEM.
    chain: Text(limits.chain_bytes_max) = .{},
    key: message.Key = .{},
    certificate: certificate_chain.Certificate = undefined,

    /// Reads the object of a certificate, and checks that the key opens and is the one of the certificate, that
    /// the name is ours, and that the dates are right. After an error, nothing of it may be used.
    pub fn open(opened: *Opened, options: *const Options, body: []const u8, now: Time) OpenError!void {
        const stored = try stored_record.read(CertificateRecord, body, options.crypto.features);
        const path = storage_object.path_of(options.directory_url, options.name, .{ .certificate = options.number });
        errdefer opened.wipe();
        try open_key(options.crypto, options.storage_key, &path, &stored, &opened.key);
        opened.certificate = try certificate_chain.check(stored.chain.slice(), &opened.key, options.name, now);
        opened.chain = stored.chain;
    }

    /// Writes zeros over the key.
    pub fn wipe(opened: *Opened) void {
        opened.key.wipe();
    }
};

/// The number of the certificate to use, from the object `current`.
pub fn read_number(body: []const u8, features: stdx.platform.CpuFeatures) error{RecordUnreadable}!u64 {
    return (try stored_record.read(storage_object.Current, body, features)).number;
}

test "the number is read, and nothing else is one" {
    try std.testing.expectEqual(12, try read_number("{\"format\":1,\"number\":12}", .target()));
    try std.testing.expectError(error.RecordUnreadable, read_number("12", .target()));
}
