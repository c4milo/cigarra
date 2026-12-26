//! The signature on each request: a JSON Web Signature in its flattened form, under ES256 (RFC 8555 §6.2).
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("limits.zig");
const message = @import("message.zig");
const request_body = @import("request_body.zig");

const base64url_encode = stdx.crypto.jws.base64url_encode;
const base64url_len = stdx.crypto.jws.base64url_len;
const TextWriter = stdx.encoding.json.TextWriter;

pub const Error = error{
    /// The request does not fit `limits.request_bytes_max`.
    TooLong,
    /// The key is not a P-256 key.
    KeyInvalid,
};

/// Who signs: an account by its URL, or a key that has no account yet, which the request then holds.
pub const Signer = union(enum) { account: []const u8, key };

pub const Options = struct {
    crypto: *const stdx.crypto.Context,
    key: *const message.Key,
    signer: Signer,
    nonce: []const u8,
    url: []const u8,
    /// The JSON to send. Empty to read a resource (RFC 8555 §6.3).
    payload: []const u8,
};

const signature_bytes = 64;

/// Writes the body of the request into `out`.
pub fn seal(out: []u8, options: *const Options) Error![]const u8 {
    var protected_bytes: [limits.protected_bytes_max]u8 = undefined;
    const protected = write_protected(&protected_bytes, options) catch return error.TooLong;

    // The signature covers `<header>.<payload>`, each in base64url (RFC 7515 §5.1).
    var input: [limits.request_bytes_max]u8 = undefined;
    const header_len = (base64url_encode(&input, protected) catch return error.TooLong).len;
    if (header_len == input.len) return error.TooLong;
    input[header_len] = '.';
    const payload_len = (base64url_encode(input[header_len + 1 ..], options.payload) catch return error.TooLong).len;
    const signed = input[0 .. header_len + 1 + payload_len];

    var signature: [signature_bytes]u8 = undefined;
    const written = options.crypto.jws.sign(&signature, .{ .es256 = &options.key.private_key }, signed) catch return error.KeyInvalid;
    var signature_text: [base64url_len(signature_bytes)]u8 = undefined;
    return request_body.write(out, @as(Parts, .{
        .protected = signed[0..header_len],
        .payload = signed[header_len + 1 ..],
        .signature = base64url_encode(&signature_text, written) catch unreachable,
    }), options.crypto.features);
}

const Parts = struct { protected: []const u8, payload: []const u8, signature: []const u8 };

fn write_protected(out: []u8, options: *const Options) ![]const u8 {
    var writer: TextWriter = .init(out, .text, options.crypto.features);
    try writer.begin_object();
    try writer.member_string("alg", "ES256");
    switch (options.signer) {
        .account => |url| try writer.member_string("kid", url),
        .key => {
            try writer.name("jwk");
            try write_public_key(&writer, options.key);
        },
    }
    try writer.member_string("nonce", options.nonce);
    try writer.member_string("url", options.url);
    try writer.end_object();
    return writer.written();
}

/// Writes the public key as a JSON Web Key. The members are in the order that a thumbprint needs, and there
/// are no others (RFC 7638 §3.2).
fn write_public_key(writer: *TextWriter, key: *const message.Key) !void {
    const coordinate_bytes = 32;
    var text: [base64url_len(coordinate_bytes)]u8 = undefined;
    try writer.begin_object();
    try writer.member_string("crv", "P-256");
    try writer.member_string("kty", "EC");
    try writer.member_string("x", base64url_encode(&text, key.public_key[0..coordinate_bytes]) catch unreachable);
    try writer.member_string("y", base64url_encode(&text, key.public_key[coordinate_bytes..]) catch unreachable);
    try writer.end_object();
}

pub const digest_bytes = stdx.crypto.hash.sha256_len;
pub const Thumbprint = [base64url_len(digest_bytes)]u8;

/// The name of a public key: the SHA-256 of its JSON Web Key, in base64url (RFC 7638).
pub fn thumbprint(crypto: *const stdx.crypto.Context, key: *const message.Key) Thumbprint {
    var bytes: [256]u8 = undefined;
    var writer: TextWriter = .init(&bytes, .text, crypto.features);
    write_public_key(&writer, key) catch unreachable;
    return digest_text(crypto, writer.written());
}

/// The SHA-256 of a text, in base64url.
pub fn digest_text(crypto: *const stdx.crypto.Context, text: []const u8) Thumbprint {
    var digest: [digest_bytes]u8 = undefined;
    // `error.Invalid` is only for a context that `stdx.crypto.init` did not make.
    crypto.hash.sha256(&digest, text) catch unreachable;
    var out: Thumbprint = undefined;
    _ = base64url_encode(&out, &digest) catch unreachable;
    return out;
}
