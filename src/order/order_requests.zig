//! The requests for a certificate: the order, and the certificate request that ends it (RFC 8555 §7.4).
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const request_body = @import("../request_body.zig");

const certificate_request = stdx.crypto.certificate_request;
const jws = stdx.crypto.jws;

pub const New = struct {
    name: []const u8,
    /// The profile of the certificate, or null for the authority's default one.
    profile: ?[]const u8,
    /// The certificate that this one replaces, as RFC 9773 §4.1 names it. In the renewal window of that
    /// one, the order then counts against no limit of Let's Encrypt.
    replaces: ?[]const u8,
};

const Order = struct {
    identifiers: [1]struct { type: []const u8, value: []const u8 },
    profile: ?[]const u8,
    replaces: ?[]const u8,
};

pub fn write_new(out: []u8, new: *const New, features: stdx.platform.CpuFeatures) error{TooLong}![]const u8 {
    const order: Order = .{
        .identifiers = .{.{ .type = "dns", .value = new.name }},
        .profile = new.profile,
        .replaces = new.replaces,
    };
    return request_body.write(out, order, features);
}

pub const FinalizeError = error{
    TooLong,
    /// The key is not a P-256 key, or the name is not one that a certificate can hold.
    RequestInvalid,
};

/// Writes the certificate request for `name`, signed with the certificate's own key.
pub fn write_finalize(out: []u8, crypto: *const stdx.crypto.Context, key: *const message.Key, name: []const u8) FinalizeError![]const u8 {
    var der: [certificate_request.request_len_max(limits.name_bytes_max, 1)]u8 = undefined;
    const request = crypto.certificate_request.write(&der, &.{ .private_key = &key.private_key, .names = &.{name} }) catch |err| return switch (err) {
        error.Cap => error.TooLong,
        error.Invalid => error.RequestInvalid,
    };
    var text: [jws.base64url_len(der.len)]u8 = undefined;
    const csr = jws.base64url_encode(&text, request) catch unreachable; // The text has the length of the longest one.
    return request_body.write(out, @as(struct { csr: []const u8 }, .{ .csr = csr }), crypto.features);
}

test "an order names its profile and what it replaces only when there is one" {
    var out: [256]u8 = undefined;
    try std.testing.expectEqualStrings(
        \\{"identifiers":[{"type":"dns","value":"a.test"}]}
    , try write_new(&out, &.{ .name = "a.test", .profile = null, .replaces = null }, .target()));
    try std.testing.expectEqualStrings(
        \\{"identifiers":[{"type":"dns","value":"*.a.test"}],"profile":"tlsserver","replaces":"aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"}
    , try write_new(&out, &.{ .name = "*.a.test", .profile = "tlsserver", .replaces = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" }, .target()));
    try std.testing.expectError(error.TooLong, write_new(out[0..20], &.{ .name = "a.test", .profile = null, .replaces = null }, .target()));
}
