//! A private key as the storage holds it: encrypted in the format of COSE (RFC 9052), under a key that the storage
//! never sees. The encryption covers the place of the key too, so a key that somebody moves to another object does
//! not open.
const std = @import("std");
const stdx = @import("stdx");
const message = @import("../message.zig");
const Text = @import("../text.zig").Text;

const cose = stdx.crypto.cose;
const jws = stdx.crypto.jws;
const Key = message.Key;

/// 32 random bytes that a program uses for nothing else.
pub const StorageKey = [cose.program_key_len]u8;

const private_len = @typeInfo(@FieldType(Key, "private_key")).array.len;
const public_len = @typeInfo(@FieldType(Key, "public_key")).array.len;
const pair_len = private_len + public_len;
const sealed_len = cose.sealed_len(pair_len);

/// COSE's bytes in base64url.
pub const SealedKey = Text(jws.base64url_len(sealed_len));

/// Whether the program set the key. Anybody can open what a key of zeros encrypts, so stdx takes none.
pub fn is_set(storage_key: *const StorageKey) bool {
    return !std.mem.allEqual(u8, storage_key, 0);
}

/// `place` is where the key will be: the path of its object, and what else in the object it belongs to. It has
/// `cose.aad_len_max` bytes or fewer. The storage key is set.
pub fn seal(crypto: *const stdx.crypto.Context, storage_key: *const StorageKey, place: []const u8, key: *const Key) SealedKey {
    var cose_key = crypto.cose.key_from(storage_key);
    defer cose_key.wipe();
    var pair: [pair_len]u8 = key.private_key ++ key.public_key;
    defer std.crypto.secureZero(u8, &pair);
    var bytes: [sealed_len]u8 = undefined;
    // The buffer has the exact length, and the longest place fits.
    const message_bytes = crypto.cose.seal(&bytes, &.{ .key = &cose_key, .aad = place, .secret = &pair }) catch unreachable;
    var sealed: SealedKey = .{};
    sealed.len = (jws.base64url_encode(&sealed.bytes, message_bytes) catch unreachable).len; // The text has its exact length.
    return sealed;
}

/// error.KeyUnreadable for another storage key, another place, or a text that somebody changed.
pub fn open(crypto: *const stdx.crypto.Context, storage_key: *const StorageKey, place: []const u8, sealed: *const SealedKey, key: *Key) error{KeyUnreadable}!void {
    var bytes: [jws.base64url_decoded_len_max(sealed.bytes.len)]u8 = undefined;
    const decoded = jws.base64url_decode(&bytes, sealed.slice()) catch return error.KeyUnreadable;
    if (!is_set(storage_key)) return error.KeyUnreadable;
    var cose_key = crypto.cose.key_from(storage_key);
    defer cose_key.wipe();
    var pair: [pair_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &pair);
    const opened = crypto.cose.open(&pair, &.{ .keys = &.{&cose_key}, .aad = place, .sealed = decoded }) catch return error.KeyUnreadable;
    if (opened.len != pair_len) return error.KeyUnreadable;
    key.private_key = pair[0..private_len].*;
    key.public_key = pair[private_len..].*;
}

/// The random source of the test, which is none.
fn fill_with_count(pointer: *anyopaque, bytes: []u8) void {
    const count: *u8 = @ptrCast(pointer);
    for (bytes) |*byte| {
        count.* +%= 1;
        byte.* = count.*;
    }
}

test "a sealed key opens under its own storage key and place alone" {
    var count: u8 = 0;
    const crypto = stdx.crypto.init(.target(), .{ .ptr = &count, .fillFn = fill_with_count });
    var key: Key = .{};
    try crypto.certificate_request.generate_key(&key);
    const storage_key: StorageKey = @splat(7);
    const other_key: StorageKey = @splat(8);
    var sealed = seal(&crypto, &storage_key, "ca/a.test/certificates/1", &key);
    try std.testing.expectEqual(null, std.mem.indexOf(u8, &sealed.bytes, key.private_key[0..4]));

    var opened: Key = .{};
    try open(&crypto, &storage_key, "ca/a.test/certificates/1", &sealed, &opened);
    try std.testing.expectEqualSlices(u8, &key.private_key, &opened.private_key);
    try std.testing.expectEqualSlices(u8, &key.public_key, &opened.public_key);
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &other_key, "ca/a.test/certificates/1", &sealed, &opened));
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &storage_key, "ca/a.test/certificates/2", &sealed, &opened));
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &@splat(0), "ca/a.test/certificates/1", &sealed, &opened));
    sealed.bytes[60] = if (sealed.bytes[60] == 'A') 'B' else 'A';
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &storage_key, "ca/a.test/certificates/1", &sealed, &opened));
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &storage_key, "ca/a.test/certificates/1", &.{}, &opened));

    // A shorter secret under the right key and place is no key pair.
    var cose_key = crypto.cose.key_from(&storage_key);
    var short: [cose.sealed_len(5)]u8 = undefined;
    _ = try crypto.cose.seal(&short, &.{ .key = &cose_key, .aad = "ca/a.test/certificates/1", .secret = "short" });
    sealed.len = (try jws.base64url_encode(&sealed.bytes, &short)).len;
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &storage_key, "ca/a.test/certificates/1", &sealed, &opened));
}
