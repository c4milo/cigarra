//! What goes to an authority and what comes back. The program sends each request over HTTPS.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("limits.zig");
const Text = @import("text.zig").Text;

pub const Url = Text(limits.url_bytes_max);
pub const Nonce = Text(limits.nonce_bytes_max);

/// A P-256 key pair: the one of the account, or the one of a certificate.
pub const Key = stdx.crypto.certificate_request.Key;

pub const Method = enum { GET, HEAD, POST };

/// The content type of each POST (RFC 8555 §6.2).
pub const content_type = "application/jose+json";

pub const Request = struct {
    method: Method,
    url: []const u8,
    /// JSON with a signature, and empty when the method is not POST.
    body: []const u8 = "",
};

pub const Response = struct {
    status: u16,
    /// The headers `Replay-Nonce`, `Location` and `Retry-After`, when the answer has them.
    nonce: ?[]const u8 = null,
    location: ?[]const u8 = null,
    retry_after: ?[]const u8 = null,
    /// At most `limits.response_bytes_max` bytes.
    body: []const u8 = "",

    pub fn is_success(response: *const Response) bool {
        return response.status >= 200 and response.status < 300;
    }
};

pub const scheme = "https://";

/// The host of a URL that is HTTPS, with its port.
pub fn host_of(url: []const u8) []const u8 {
    const rest = url[scheme.len..];
    return rest[0 .. std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len];
}

/// Takes a URL that an authority gave. It must be HTTPS, and hold no byte that could end a line of HTTP.
pub fn read_url(text: []const u8) error{NotAUrl}!Url {
    if (!std.mem.startsWith(u8, text, scheme) or text.len == scheme.len) return error.NotAUrl;
    for (text) |byte| if (!std.ascii.isPrint(byte) or byte == ' ') return error.NotAUrl;
    return Url.from(text) catch error.NotAUrl;
}

/// Takes the URL of a `Location` header. It may be only the path, and is then of the server that answered
/// (RFC 9110 §10.2.2). `base` is a URL of that server.
pub fn read_location(text: []const u8, base: []const u8) error{NotAUrl}!Url {
    // Two slashes begin another host (RFC 3986 §4.2).
    const is_path = std.mem.startsWith(u8, text, "/") and !std.mem.startsWith(u8, text, "//");
    if (!is_path) return read_url(text);
    var url: Url = .{};
    const whole = std.fmt.bufPrint(&url.bytes, "{s}{s}{s}", .{ scheme, host_of(base), text }) catch return error.NotAUrl;
    return read_url(whole);
}

/// Takes a nonce of the header `Replay-Nonce`. Null for one that is not base64url (RFC 8555 §6.5.1).
pub fn read_nonce(text: []const u8) ?Nonce {
    if (!is_base64url(text)) return null;
    return Nonce.from(text) catch null;
}

pub fn is_base64url(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return false;
    return true;
}

/// Two parts in base64url with a dot between them.
pub fn is_base64url_pair(text: []const u8) bool {
    const dot = std.mem.indexOfScalar(u8, text, '.') orelse return false;
    return is_base64url(text[0..dot]) and is_base64url(text[dot + 1 ..]);
}

test "a URL that is not HTTPS, or that could end a line, is refused" {
    try std.testing.expectEqualStrings("https://a.test/1", (try read_url("https://a.test/1")).slice());
    for ([_][]const u8{ "", "https://", "http://a.test/", "https://a.test/\r\nX: 1", "https://a.test/a b", "https://a.test/" ++ "a" ** limits.url_bytes_max }) |text| {
        try std.testing.expectError(error.NotAUrl, read_url(text));
    }
}

test "a location may be a path of the server that answered" {
    const base = "https://a.test:14000/order?x";
    try std.testing.expectEqualStrings("https://a.test:14000/orders/1?a=%2F", (try read_location("/orders/1?a=%2F", base)).slice());
    try std.testing.expectEqualStrings("https://b.test/1", (try read_location("https://b.test/1", base)).slice());
    for ([_][]const u8{ "", "//b.test/1", "orders/1", "?1", "http://a.test/1", "/a b", "/\r\nx", "/" ++ "a" ** limits.url_bytes_max }) |text| {
        try std.testing.expectError(error.NotAUrl, read_location(text, base));
    }
}

test "the host of a URL ends where its path begins" {
    for ([_][]const u8{ "https://a.test:1", "https://a.test:1/x/y", "https://a.test:1?x=/", "https://a.test:1#/" }) |url| {
        try std.testing.expectEqualStrings("a.test:1", host_of(url));
    }
}

test "a nonce is base64url" {
    try std.testing.expectEqualStrings("a-_9", read_nonce("a-_9").?.slice());
    for ([_][]const u8{ "", "a=", "a b", "a\n", "a" ** (limits.nonce_bytes_max + 1) }) |text| {
        try std.testing.expectEqual(null, read_nonce(text));
    }
}
