//! What an authority checks of each POST (RFC 8555 §6.2 to §6.5), with Zig's own cryptography and JSON.
const std = @import("std");
const cigarra = @import("cigarra");

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const decoder = std.base64.url_safe_no_pad.Decoder;
const encoder = std.base64.url_safe_no_pad.Encoder;

pub const PublicKey = struct { crv: []const u8, kty: []const u8, x: []const u8, y: []const u8 };
pub const Header = struct { alg: []const u8, kid: ?[]const u8 = null, jwk: ?PublicKey = null, nonce: []const u8, url: []const u8 };
const Envelope = struct { protected: []const u8, payload: []const u8, signature: []const u8 };

pub const Signed = struct {
    kid: ?[]const u8,
    /// The key of the request, or the one of its account.
    thumbprint: []const u8,
    nonce: []const u8,
    payload: []const u8,
};

pub const Account = struct { url: []const u8, thumbprint: []const u8, point: [65]u8 };

/// The protected header of a request, unchecked.
pub fn read_header(arena: std.mem.Allocator, request: *const cigarra.message.Request) !Header {
    const envelope = try std.json.parseFromSliceLeaky(Envelope, arena, request.body, .{});
    return std.json.parseFromSliceLeaky(Header, arena, try decode(arena, envelope.protected), .{});
}

/// Checks the signature and the URL. `accounts` are those that the authority knows.
pub fn open(arena: std.mem.Allocator, request: *const cigarra.message.Request, accounts: []const Account) !Signed {
    const envelope = try std.json.parseFromSliceLeaky(Envelope, arena, request.body, .{});
    const header = try std.json.parseFromSliceLeaky(Header, arena, try decode(arena, envelope.protected), .{});
    if (!std.mem.eql(u8, header.alg, "ES256")) return error.WrongAlgorithm;
    if (!std.mem.eql(u8, header.url, request.url)) return error.WrongUrl;
    if ((header.kid == null) == (header.jwk == null)) return error.OneKeyWanted;
    const key = if (header.jwk) |jwk| try read_key(arena, &jwk) else try find_key(accounts, header.kid.?);

    const signature = try decode(arena, envelope.signature);
    if (signature.len != 64) return error.WrongSignature;
    const signed = try std.mem.concat(arena, u8, &.{ envelope.protected, ".", envelope.payload });
    try Ecdsa.Signature.fromBytes(signature[0..64].*).verify(signed, try Ecdsa.PublicKey.fromSec1(&key.point));
    return .{ .kid = header.kid, .thumbprint = key.thumbprint, .nonce = header.nonce, .payload = try decode(arena, envelope.payload) };
}

pub fn read_account(arena: std.mem.Allocator, request: *const cigarra.message.Request, url: []const u8) !Account {
    const header = try read_header(arena, request);
    var account = try read_key(arena, &(header.jwk orelse return error.NoKey));
    account.url = url;
    return account;
}

fn find_key(accounts: []const Account, url: []const u8) !Account {
    for (accounts) |account| if (std.mem.eql(u8, account.url, url)) return account;
    return error.UnknownAccount;
}

fn read_key(arena: std.mem.Allocator, jwk: *const PublicKey) !Account {
    if (!std.mem.eql(u8, jwk.crv, "P-256") or !std.mem.eql(u8, jwk.kty, "EC")) return error.WrongKey;
    const text = try std.fmt.allocPrint(arena, "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ jwk.x, jwk.y });
    var account: Account = .{ .url = "", .thumbprint = try digest(arena, text), .point = undefined };
    account.point[0] = 0x04;
    @memcpy(account.point[1..33], try decode(arena, jwk.x));
    @memcpy(account.point[33..], try decode(arena, jwk.y));
    return account;
}

/// The SHA-256 of a text, in base64url.
pub fn digest(arena: std.mem.Allocator, text: []const u8) ![]const u8 {
    var bytes: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(text, &bytes, .{});
    const out = try arena.alloc(u8, encoder.calcSize(bytes.len));
    return encoder.encode(out, &bytes);
}

pub fn decode(arena: std.mem.Allocator, text: []const u8) ![]u8 {
    const out = try arena.alloc(u8, try decoder.calcSizeForSlice(text));
    try decoder.decode(out, text);
    return out;
}
