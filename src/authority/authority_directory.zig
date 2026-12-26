//! The directory of an authority: where its other URLs are (RFC 8555 §7.1.1). A program reads it once a day.
const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const json_walk = @import("../json_walk.zig");
const Time = @import("../time.zig").Time;

pub const Directory = struct {
    new_nonce: message.Url = .{},
    new_account: message.Url = .{},
    new_order: message.Url = .{},
    /// Where the authority says when to renew (RFC 9773). Empty when it does not say.
    renewal_info: message.Url = .{},
    read_at: Time = 0,

    /// Whether a URL that the program saved can be one of this authority. The storage could give any other, and
    /// the program would send a request there.
    pub fn has_host_of(directory: *const Directory, url: []const u8) bool {
        _ = message.read_url(url) catch return false;
        return std.mem.eql(u8, message.host_of(url), message.host_of(directory.new_order.slice()));
    }

    /// Whether the program must read the directory again before a new issuance.
    pub fn is_old(directory: *const Directory, now: Time) bool {
        // A clock that went back gives a time in the future.
        return now < directory.read_at or now - directory.read_at >= limits.directory_age_ms_max;
    }
};

/// Let's Encrypt's directory for tests. Its certificates are not trusted, and its limits are far higher.
pub const staging_url = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Let's Encrypt's directory. A test that names it does not build, so no test can use up its limits.
pub fn production_url() []const u8 {
    if (builtin.is_test) @compileError("a test must not use Let's Encrypt's production authority");
    return "https://acme-v02.api.letsencrypt.org/directory";
}

pub const ReadError = error{
    /// The answer is no directory.
    DirectoryUnreadable,
};

/// Reads the answer to a GET of the directory.
pub fn read(response: *const message.Response, now: Time, features: stdx.platform.CpuFeatures) ReadError!Directory {
    if (!response.is_success()) return error.DirectoryUnreadable;
    var directory: Directory = .{ .read_at = now };
    var strings: [limits.response_bytes_max]u8 = undefined;
    var walk: json_walk.Walk = .init(response.body, &strings, features);
    while (walk.next() catch return error.DirectoryUnreadable) |item| {
        const place = place_of(&directory, item.path) orelse continue;
        if (item.value != .string) return error.DirectoryUnreadable;
        place.* = message.read_url(item.value.string) catch return error.DirectoryUnreadable;
    }
    const is_whole = !directory.new_nonce.is_empty() and !directory.new_account.is_empty() and !directory.new_order.is_empty();
    return if (is_whole) directory else error.DirectoryUnreadable;
}

fn place_of(directory: *Directory, path: []const u8) ?*message.Url {
    if (std.mem.eql(u8, path, "newNonce")) return &directory.new_nonce;
    if (std.mem.eql(u8, path, "newAccount")) return &directory.new_account;
    if (std.mem.eql(u8, path, "newOrder")) return &directory.new_order;
    if (std.mem.eql(u8, path, "renewalInfo")) return &directory.renewal_info;
    return null;
}

const testing = std.testing;

/// Let's Encrypt's staging directory, as it was on 2026-12-25. The first member is there so that a client
/// that fails on an unknown one fails early.
const example =
    \\{"kSbH2lXqLhI":"https://community.letsencrypt.org/t/adding-random-entries-to-the-directory/33417",
    \\"keyChange":"https://a.test/key-change","meta":{"caaIdentities":["letsencrypt.org"],"profiles":{"tlsserver":"https://a.test/p"},
    \\"termsOfService":"https://a.test/terms"},"newAccount":"https://a.test/new-acct","newNonce":"https://a.test/new-nonce",
    \\"newOrder":"https://a.test/new-order","renewalInfo":"https://a.test/renewal-info","revokeCert":"https://a.test/revoke"}
;

test "the directory of Let's Encrypt is read, and is old after a day" {
    const directory = try read(&.{ .status = 200, .body = example }, 1_000, .target());
    try testing.expectEqualStrings("https://a.test/new-nonce", directory.new_nonce.slice());
    try testing.expectEqualStrings("https://a.test/new-acct", directory.new_account.slice());
    try testing.expectEqualStrings("https://a.test/new-order", directory.new_order.slice());
    try testing.expectEqualStrings("https://a.test/renewal-info", directory.renewal_info.slice());
    try testing.expect(directory.has_host_of("https://a.test/orders/1"));
    for ([_][]const u8{ "", "https://b.test/orders/1", "http://a.test/orders/1", "https://a.test@b.test/", "https://a.test/\r\nx" }) |url| {
        try testing.expect(!directory.has_host_of(url));
    }
    try testing.expect(!directory.is_old(1_000 + limits.directory_age_ms_max - 1));
    try testing.expect(directory.is_old(1_000 + limits.directory_age_ms_max));
    try testing.expect(directory.is_old(999));
}

test "what is no directory is refused" {
    const bodies = [_][]const u8{
        "",                                                                                       "{}",
        "{\"newNonce\":\"https://a.test/n\",\"newAccount\":\"https://a.test/a\"}",                "{\"newNonce\":\"http://a.test/n\",\"newAccount\":\"https://a.test/a\",\"newOrder\":\"https://a.test/o\"}",
        "{\"newNonce\":1,\"newAccount\":\"https://a.test/a\",\"newOrder\":\"https://a.test/o\"}",
    };
    for (bodies) |body| try testing.expectError(error.DirectoryUnreadable, read(&.{ .status = 200, .body = body }, 0, .target()));
    try testing.expectError(error.DirectoryUnreadable, read(&.{ .status = 503, .body = example }, 0, .target()));
}
