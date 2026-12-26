//! A private key as the storage holds it: encrypted with XChaCha20-Poly1305, under a key that the storage never
//! sees. The encryption covers the place of the key too, so a key that somebody moves to another object does not
//! open.
const std = @import("std");
const stdx = @import("stdx");
const message = @import("../message.zig");
const Text = @import("../text.zig").Text;

const xchacha20 = stdx.crypto.xchacha20;
const jws = stdx.crypto.jws;
const Key = message.Key;

pub const StorageKey = [xchacha20.key_len]u8;

const private_len = @typeInfo(@FieldType(Key, "private_key")).array.len;
const public_len = @typeInfo(@FieldType(Key, "public_key")).array.len;
const pair_len = private_len + public_len;
const sealed_len = xchacha20.nonce_len + xchacha20.tag_len + pair_len;

/// The nonce, the tag and the ciphertext, in base64url.
pub const SealedKey = Text(jws.base64url_len(sealed_len));

/// `place` is where the key will be: the path of its object, and what else in the object it belongs to.
pub fn seal(crypto: *const stdx.crypto.Context, storage_key: *const StorageKey, place: []const u8, key: *const Key) SealedKey {
    var pair: [pair_len]u8 = key.private_key ++ key.public_key;
    defer std.crypto.secureZero(u8, &pair);
    var bytes: [sealed_len]u8 = undefined;
    const nonce = bytes[0..xchacha20.nonce_len];
    const tag = bytes[xchacha20.nonce_len..][0..xchacha20.tag_len];
    crypto.xchacha20.seal(nonce, bytes[xchacha20.nonce_len + xchacha20.tag_len ..], tag, &.{
        .key = storage_key,
        .aad = place,
        .plaintext = &pair,
    }) catch unreachable; // The two lengths are equal.
    var sealed: SealedKey = .{};
    sealed.len = (jws.base64url_encode(&sealed.bytes, &bytes) catch unreachable).len; // The text has its exact length.
    return sealed;
}

/// error.KeyUnreadable for another storage key, another place, or a text that somebody changed.
pub fn open(crypto: *const stdx.crypto.Context, storage_key: *const StorageKey, place: []const u8, sealed: *const SealedKey, key: *Key) error{KeyUnreadable}!void {
    var bytes: [jws.base64url_decoded_len_max(sealed.bytes.len)]u8 = undefined;
    const decoded = jws.base64url_decode(&bytes, sealed.slice()) catch return error.KeyUnreadable;
    if (decoded.len != sealed_len) return error.KeyUnreadable;
    var pair: [pair_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &pair);
    crypto.xchacha20.open(&pair, &.{
        .key = storage_key,
        .nonce = decoded[0..xchacha20.nonce_len],
        .aad = place,
        .ciphertext = decoded[xchacha20.nonce_len + xchacha20.tag_len ..],
        .tag = decoded[xchacha20.nonce_len..][0..xchacha20.tag_len],
    }) catch return error.KeyUnreadable;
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
    sealed.bytes[60] = if (sealed.bytes[60] == 'A') 'B' else 'A';
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &storage_key, "ca/a.test/certificates/1", &sealed, &opened));
    try std.testing.expectError(error.KeyUnreadable, open(&crypto, &storage_key, "ca/a.test/certificates/1", &.{}, &opened));
}
