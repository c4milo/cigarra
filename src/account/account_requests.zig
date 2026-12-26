//! The request for an account (RFC 8555 §7.3).
const stdx = @import("stdx");
const request_body = @import("../request_body.zig");

/// Asks for the account of the key. The authority makes one when there is none, and gives the same one when
/// there is, so a program may repeat it. Let's Encrypt keeps no address for mail, so the request holds none.
pub fn write_new(out: []u8, features: stdx.platform.CpuFeatures) error{TooLong}![]const u8 {
    return request_body.write(out, @as(struct { termsOfServiceAgreed: bool }, .{ .termsOfServiceAgreed = true }), features);
}
