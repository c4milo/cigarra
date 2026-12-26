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

/// What the program must publish before the authority looks.
pub const Proof = struct {
    kind: Kind,
    /// `_acme-challenge.<name>` for a TXT record, and `/.well-known/acme-challenge/<token>` for a file.
    place: Text(record_prefix.len + limits.name_bytes_max + path_prefix.len),
    /// The text of the record, or the content of the file.
    content: Text(limits.token_bytes_max + 1 + thumbprint_bytes),

    /// `name` is the name of the certificate. The record of a wildcard is the one of the name below it
    /// (RFC 8555 §8.4), so `*.example.com` and `example.com` share one.
    pub fn init(crypto: *const stdx.crypto.Context, key: *const message.Key, kind: Kind, name: []const u8, token: *const Token) Proof {
        var proof: Proof = .{ .kind = kind, .place = .{}, .content = .{} };
        const thumbprint = envelope.thumbprint(crypto, key);
        join(&proof.content, &.{ token.slice(), ".", &thumbprint });
        switch (kind) {
            .http_01 => join(&proof.place, &.{ path_prefix, token.slice() }),
            .dns_01 => {
                const digest = envelope.digest_text(crypto, proof.content.slice());
                join(&proof.content, &.{&digest});
                join(&proof.place, &.{ record_prefix, name_module.base_name(name) });
            },
        }
        return proof;
    }
};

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
