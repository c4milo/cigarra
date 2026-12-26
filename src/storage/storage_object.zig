//! The objects that hold the certificates in an object storage. `Client` reads and writes them, or the program does.
//!
//! Each authority has a folder, and each name has one in it, so a certificate for tests is never where a program
//! looks for a real one:
//!
//!     acme-v02.api.letsencrypt.org/account
//!     acme-v02.api.letsencrypt.org/_wildcard.example.com/ledger
//!     acme-v02.api.letsencrypt.org/_wildcard.example.com/current
//!     acme-v02.api.letsencrypt.org/_wildcard.example.com/certificates/1
const std = @import("std");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const name_module = @import("../name.zig");
const Text = @import("../text.zig").Text;
const sealed_key = @import("sealed_key.zig");
const proof_client = @import("proof_client.zig");
const storage_client = @import("storage_client.zig");

/// Reads and writes the objects over HTTPS.
pub const Client = storage_client.Client;
pub const ClientOptions = storage_client.Options;
pub const Answer = storage_client.Answer;
pub const Failure = storage_client.Failure;
/// Adds and removes the files of an HTTP challenge, in a public bucket of their own.
pub const ProofClient = proof_client.Client;
pub const ProofAnswer = proof_client.Answer;

pub const Path = Text(limits.object_path_bytes_max);
/// What the storage calls the state of an object, such as S3's `ETag`.
pub const Version = Text(limits.object_version_bytes_max);

pub const Object = union(enum) {
    /// The account at the authority, which each certificate of the storage shares.
    account,
    ledger,
    /// The number of the certificate to use.
    current,
    certificate: u64,
};

/// A write that must happen only while the object is as the library last saw it. S3 and Cloudflare R2 check it
/// with `If-None-Match: *` and `If-Match`.
pub const Write = struct {
    path: []const u8,
    body: []const u8,
    condition: Condition,
};

pub const Condition = union(enum) {
    /// There is no such object.
    is_new,
    /// The object still has this version.
    has_version: []const u8,
};

pub const Account = struct {
    format: u32 = 1,
    /// Saved before the authority makes the account, so a lost answer makes no second account.
    key: sealed_key.SealedKey = .{},
    url: Text(limits.url_bytes_max) = .{},
};

pub const Current = struct {
    format: u32 = 1,
    number: u64 = 0,
};

/// Written once, and never changed.
pub const CertificateRecord = struct {
    format: u32 = 1,
    /// Encrypted for the path of the object and for its chain, so it opens with no other chain.
    key: sealed_key.SealedKey = .{},
    /// The certificate and its intermediates, in PEM.
    chain: Text(limits.chain_bytes_max) = .{},
};

/// The path of an object. `directory_url` is the one of the authority, and `name` the one of the certificate.
pub fn path_of(directory_url: []const u8, name: []const u8, object: Object) Path {
    var path: Path = .{};
    add(&path, message.host_of(directory_url));
    // Some storages take no colon in a path, and only a test server has a port.
    std.mem.replaceScalar(u8, path.bytes[0..path.len], ':', '_');
    if (object == .account) {
        add(&path, "/account");
        return path;
    }
    add(&path, "/");
    // A `*` has a meaning of its own in the permissions of a storage.
    if (name_module.is_wildcard(name)) add(&path, "_wildcard.");
    add(&path, name_module.base_name(name));
    switch (object) {
        .account => unreachable, // It returned above.
        .ledger => add(&path, "/ledger"),
        .current => add(&path, "/current"),
        .certificate => |number| {
            var digits: [20]u8 = undefined;
            add(&path, "/certificates/");
            add(&path, std.fmt.bufPrint(&digits, "{d}", .{number}) catch unreachable); // A u64 has 20 digits at most.
        },
    }
    return path;
}

/// Each part of a path has a bound, and their sum fits.
fn add(path: *Path, text: []const u8) void {
    path.append(text) catch unreachable;
}

/// Whether the URL names a host that can be a folder.
pub fn is_directory_url(url: []const u8) bool {
    _ = message.read_url(url) catch return false;
    const host = message.host_of(url);
    if (host.len == 0 or host.len > limits.name_bytes_max or host[0] == '.') return false;
    for (host) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, ".-:", byte) == null) return false;
    return true;
}

test "each object has a path of its own" {
    const url = "https://ca.test/directory";
    for ([_]struct { []const u8, Object, []const u8 }{
        .{ "a.test", .account, "ca.test/account" },
        .{ "a.test", .ledger, "ca.test/a.test/ledger" },
        .{ "*.a.test", .current, "ca.test/_wildcard.a.test/current" },
        .{ "a.test", .{ .certificate = std.math.maxInt(u64) }, "ca.test/a.test/certificates/18446744073709551615" },
    }) |case| {
        try std.testing.expectEqualStrings(case[2], path_of(url, case[0], case[1]).slice());
    }
    try std.testing.expectEqualStrings("localhost_14000/account", path_of("https://localhost:14000/dir", "a.test", .account).slice());
    const long = "a" ** limits.name_bytes_max;
    try std.testing.expect(path_of("https://" ++ long, "*." ++ long, .{ .certificate = std.math.maxInt(u64) }).len < limits.object_path_bytes_max);
}

test "a directory whose host is no folder is refused" {
    try std.testing.expect(is_directory_url("https://ca.test/directory"));
    for ([_][]const u8{ "", "http://ca.test/", "https:///x", "https://../x", "https://a b/", "https://a@b/", "https://" ++ "a" ** 254 }) |url| {
        try std.testing.expect(!is_directory_url(url));
    }
}

test {
    _ = storage_client;
}
