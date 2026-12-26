//! How a program proves that it controls a name: a TXT record, or a file on its web server (RFC 8555 §8).
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const envelope = @import("../envelope.zig");
const message = @import("../message.zig");
const name_module = @import("../name.zig");
const Text = @import("../text.zig").Text;

pub const Kind = enum {
    /// A TXT record. It is the only way for a wildcard.
    dns_01,
    /// A file that the web server of the name gives over HTTP.
    http_01,

    pub fn type_name(kind: Kind) []const u8 {
        return switch (kind) {
            .dns_01 => "dns-01",
            .http_01 => "http-01",
        };
    }

    /// Whether a challenge of this kind can prove the name.
    pub fn check_name(kind: Kind, name: []const u8) NameError!void {
        if (!name_module.is_valid(name)) return error.NameInvalid;
        if (kind != .dns_01 and name_module.is_wildcard(name)) return error.WildcardNeedsDns;
    }
};

pub const NameError = error{
    /// No authority can certify the name.
    NameInvalid,
    /// Only a DNS challenge proves a wildcard (RFC 8555 §7.1.3).
    WildcardNeedsDns,
};

pub const Token = Text(limits.token_bytes_max);

const record_prefix = "_acme-challenge.";
const path_prefix = "/.well-known/acme-challenge/";
const thumbprint_bytes = @typeInfo(envelope.Thumbprint).array.len;

pub const Content = Text(limits.token_bytes_max + 1 + thumbprint_bytes);

/// What the program must publish before the authority looks.
pub const Proof = struct {
    kind: Kind,
    /// `_acme-challenge.<name>` for a TXT record, and `/.well-known/acme-challenge/<token>` for a file.
    place: Text(record_prefix.len + limits.name_bytes_max + path_prefix.len),
    /// The text of the record, or the content of the file.
    content: Content,

    /// `name` is the name of the certificate. The record of a wildcard is the one of the name below it
    /// (RFC 8555 §8.4), so `*.example.com` and `example.com` share one.
    pub fn init(crypto: *const stdx.crypto.Context, key: *const message.Key, kind: Kind, name: []const u8, token: *const Token) Proof {
        const thumbprint = envelope.thumbprint(crypto, key);
        var content: Content = .{};
        join(&content, &.{ token.slice(), ".", &thumbprint });
        if (kind == .dns_01) join(&content, &.{&envelope.digest_text(crypto, content.slice())});
        return .of_content(name, &content);
    }

    /// The proof of a name that has this content, which `is_content` took. Only the content of a file has a dot.
    pub fn of_content(name: []const u8, content: *const Content) Proof {
        std.debug.assert(is_content(content.slice()));
        const dot = std.mem.indexOfScalar(u8, content.slice(), '.');
        var proof: Proof = .{ .kind = if (dot == null) .dns_01 else .http_01, .place = .{}, .content = content.* };
        switch (proof.kind) {
            .http_01 => join(&proof.place, &.{ path_prefix, content.slice()[0..dot.?] }),
            .dns_01 => join(&proof.place, &.{ record_prefix, name_module.base_name(name) }),
        }
        return proof;
    }
};

/// Whether a proof can have the content: a digest, or a token and a thumbprint. The token of a file becomes a part
/// of its path (RFC 8555 §8.3, §8.4).
pub fn is_content(text: []const u8) bool {
    const dot = std.mem.indexOfScalar(u8, text, '.') orelse return message.is_base64url(text);
    return dot <= limits.token_bytes_max and message.is_base64url_pair(text);
}

/// Each part has a bound, and their sum fits.
fn join(text: anytype, parts: []const []const u8) void {
    text.len = 0;
    for (parts) |part| text.append(part) catch unreachable;
}

/// Takes a token. It becomes a part of a path, so it holds base64url alone (RFC 8555 §8.3).
pub fn read_token(text: []const u8) error{NotAToken}!Token {
    if (!message.is_base64url(text)) return error.NotAToken;
    return Token.from(text) catch error.NotAToken;
}

test "a token that could leave its folder is refused" {
    for ([_][]const u8{ "", "../account", "a/b", "a.b", "a b", "a" ** (limits.token_bytes_max + 1) }) |text| {
        try std.testing.expectError(error.NotAToken, read_token(text));
    }
    try std.testing.expectEqualStrings("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0", (try read_token("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0")).slice());
}

test "a proof comes back from its content" {
    const token = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";
    const file: Proof = .of_content("a.test", &try .from(token ++ ".thumbprint"));
    try std.testing.expectEqual(.http_01, file.kind);
    try std.testing.expectEqualStrings(path_prefix ++ token, file.place.slice());
    const record: Proof = .of_content("*.a.test", &try .from("digest"));
    try std.testing.expectEqual(.dns_01, record.kind);
    try std.testing.expectEqualStrings("_acme-challenge.a.test", record.place.slice());
}

test "a content that could name another file is refused" {
    for ([_][]const u8{ "", ".", "a.", ".a", "../a.b", "a/b.c", "a.b.c", "a b", "a" ** (limits.token_bytes_max + 1) ++ ".b" }) |text| {
        try std.testing.expect(!is_content(text));
    }
}
