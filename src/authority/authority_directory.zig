//! The directory of an authority: where its other URLs are (RFC 8555 §7.1.1). A program reads it once a day.
const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const json_walk = @import("../json_walk.zig");
const Text = @import("../text.zig").Text;
const Time = @import("../time.zig").Time;

const Profile = Text(limits.profile_bytes_max);
comptime {
    std.debug.assert(limits.json_path_bytes_max <= limits.profile_bytes_max);
}

pub const Directory = struct {
    new_nonce: message.Url = .{},
    new_account: message.Url = .{},
    new_order: message.Url = .{},
    /// Where the authority says when to renew (RFC 9773). Empty when it does not say.
    renewal_info: message.Url = .{},
    /// Whether a new account needs one that the person made with the authority before (RFC 8555 §7.3.4). The
    /// library cannot name that one.
    needs_external_account: bool = false,
    profiles: [limits.profiles_max]Profile = undefined,
    profiles_len: usize = 0,
    /// The directory has a profile whose name the library cannot keep.
    has_other_profiles: bool = false,
    read_at: Time = 0,

    /// Whether a URL that the program saved can be one of this authority. The storage could give any other, and
    /// the program would send a request there.
    pub fn has_host_of(directory: *const Directory, url: []const u8) bool {
        _ = message.read_url(url) catch return false;
        return std.mem.eql(u8, message.host_of(url), message.host_of(directory.new_order.slice()));
    }

    /// Whether an order may ask for a profile. The authority must list it (draft-ietf-acme-profiles-03 §4).
    pub fn offers_profile(directory: *const Directory, name: []const u8) bool {
        for (directory.profiles[0..directory.profiles_len]) |*profile| if (std.mem.eql(u8, profile.slice(), name)) return true;
        return directory.has_other_profiles;
    }

    fn add_profile(directory: *Directory, name: []const u8) void {
        if (directory.profiles_len == directory.profiles.len) {
            directory.has_other_profiles = true;
            return;
        }
        directory.profiles[directory.profiles_len] = Profile.from(name) catch unreachable; // It is a part of a path.
        directory.profiles_len += 1;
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
        const place = place_of(&directory, item.path) orelse {
            take_meta(&directory, &item);
            continue;
        };
        if (item.value != .string) return error.DirectoryUnreadable;
        place.* = message.read_url(item.value.string) catch return error.DirectoryUnreadable;
    }
    const is_whole = !directory.new_nonce.is_empty() and !directory.new_account.is_empty() and !directory.new_order.is_empty();
    return if (is_whole) directory else error.DirectoryUnreadable;
}

/// Takes what the authority says of itself. A member that is not of its type counts as absent.
fn take_meta(directory: *Directory, item: *const json_walk.Item) void {
    const profiles = "meta.profiles.";
    // The walk has no path for a name with a dot, or for one that is too long. It can be a profile's.
    if (item.path.len == 0) directory.has_other_profiles = true;
    if (std.mem.startsWith(u8, item.path, profiles)) return directory.add_profile(item.path[profiles.len..]);
    if (!std.mem.eql(u8, item.path, "meta.externalAccountRequired")) return;
    directory.needs_external_account = item.value == .boolean and item.value.boolean;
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
    try testing.expect(directory.offers_profile("tlsserver"));
    try testing.expect(!directory.offers_profile("shortlived"));
    try testing.expect(!directory.needs_external_account);
    try testing.expect(!directory.is_old(1_000 + limits.directory_age_ms_max - 1));
    try testing.expect(directory.is_old(1_000 + limits.directory_age_ms_max));
    try testing.expect(directory.is_old(999));
}

test "a directory says which profiles it has, and whether an account needs another one" {
    const urls = "\"newNonce\":\"https://a.test/n\",\"newAccount\":\"https://a.test/a\",\"newOrder\":\"https://a.test/o\"";
    const many = comptime many: {
        var text: []const u8 = "\"p\":\"\"";
        for (0..limits.profiles_max) |number| text = text ++ std.fmt.comptimePrint(",\"p{d}\":\"\"", .{number});
        break :many text;
    };
    for ([_]struct { meta: []const u8, offers: bool, needs_account: bool = false }{
        .{ .meta = "{}", .offers = false },
        .{ .meta = "{\"profiles\":{\"b\":\"\"}}", .offers = false },
        .{ .meta = "{\"profiles\":{\"b\":\"\",\"classic\":\"x\"}}", .offers = true },
        // The library can't keep each of these, so it asks for the profile, and the authority decides.
        .{ .meta = "{\"profiles\":{\"b.c\":\"\"}}", .offers = true },
        .{ .meta = "{\"profiles\":{" ++ many ++ "}}", .offers = true },
        .{ .meta = "{\"externalAccountRequired\":true}", .offers = false, .needs_account = true },
        .{ .meta = "{\"externalAccountRequired\":\"true\"}", .offers = false },
    }) |case| {
        var body: [2048]u8 = undefined;
        const directory = try read(&.{ .status = 200, .body = try std.fmt.bufPrint(&body, "{{{s},\"meta\":{s}}}", .{ urls, case.meta }) }, 0, .target());
        try testing.expectEqual(case.offers, directory.offers_profile("classic"));
        try testing.expectEqual(case.needs_account, directory.needs_external_account);
    }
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
