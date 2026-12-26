//! Where a web server says that the file of a proof is: an `http:` or `https:` URL, and the redirects between them.
const std = @import("std");
const colibri = @import("colibri");
const limits = @import("../limits.zig");
const name_module = @import("../name.zig");
const Text = @import("../text.zig").Text;

const uri = colibri.http.uri;

/// The ports that an authority uses. Others are for a test.
pub const Ports = struct { http: u16 = 80, https: u16 = 443 };

pub const FileAddress = struct {
    is_secure: bool,
    host: Text(limits.name_bytes_max),
    port: u16,
    /// The path and the query.
    path: Text(limits.url_bytes_max),

    /// Where an authority looks first: over HTTP, and never over HTTPS (RFC 8555 §8.3).
    pub fn first(name: []const u8, path: []const u8, ports: *const Ports) FileAddress {
        std.debug.assert(name_module.is_valid(name) and !name_module.is_wildcard(name));
        return .{
            .is_secure = false,
            .host = Text(limits.name_bytes_max).from(name) catch unreachable, // A name that is valid fits.
            .port = ports.http,
            .path = Text(limits.url_bytes_max).from(path) catch unreachable, // A proof has a short one.
        };
    }

    /// Where the `Location` of a redirect leads (RFC 9110 §10.2.2). Let's Encrypt does not follow one to another scheme
    /// or port. The library refuses more, which no server needs here: an IP address in place of a name, a path that
    /// begins with no slash, and a path longer than a URL may be.
    pub fn redirected(from: *const FileAddress, location: []const u8, ports: *const Ports) error{NotFollowed}!FileAddress {
        const target = location[0 .. std.mem.indexOfScalar(u8, location, '#') orelse location.len];
        var to = from.*;
        var path = target;
        if (std.mem.startsWith(u8, target, "//")) {
            path = try to.take_authority(target[2..], ports);
        } else if (!std.mem.startsWith(u8, target, "/")) {
            const scheme, const rest = std.mem.cut(u8, target, "://") orelse return error.NotFollowed;
            to.is_secure = std.ascii.eqlIgnoreCase(scheme, "https");
            if (!to.is_secure and !std.ascii.eqlIgnoreCase(scheme, "http")) return error.NotFollowed;
            path = try to.take_authority(rest, ports);
        }
        // A URL with no path means the path "/" (RFC 9110 §4.2.3).
        to.path.set(if (std.mem.startsWith(u8, path, "/")) "" else "/") catch unreachable;
        to.path.append(path) catch return error.NotFollowed;
        if (!uri.is_origin_form(to.path.slice())) return error.NotFollowed;
        return to;
    }

    /// Takes the host and the port at the start of the text. Returns what follows them.
    fn take_authority(to: *FileAddress, text: []const u8, ports: *const Ports) error{NotFollowed}![]const u8 {
        const end = std.mem.indexOfAny(u8, text, "/?") orelse text.len;
        const host, const port = uri.split_host_port(text[0..end]) orelse return error.NotFollowed;
        to.host.set(std.mem.trimEnd(u8, host, ".")) catch return error.NotFollowed;
        _ = std.ascii.lowerString(to.host.bytes[0..to.host.len], to.host.slice());
        if (!name_module.is_valid(to.host.slice()) or name_module.is_wildcard(to.host.slice())) return error.NotFollowed;
        const digits = port orelse "";
        to.port = if (digits.len > 0) try port_of(digits) else if (to.is_secure) ports.https else ports.http;
        if (to.port != ports.http and to.port != ports.https) return error.NotFollowed;
        return text[end..];
    }
};

fn port_of(digits: []const u8) error{NotFollowed}!u16 {
    if (!uri.is_port(digits)) return error.NotFollowed;
    return std.fmt.parseInt(u16, digits, 10) catch error.NotFollowed;
}

const testing = std.testing;
const start: FileAddress = .first("a.test", "/.well-known/acme-challenge/token", &.{});

test "a redirect leads to another host, or to another path of the same one" {
    for ([_]struct { []const u8, bool, []const u8, u16, []const u8 }{
        .{ "https://proofs.b.test/x/token", true, "proofs.b.test", 443, "/x/token" },
        .{ "HTTP://B.test./x?y=/z#part", false, "b.test", 80, "/x?y=/z" },
        .{ "https://b.test:443", true, "b.test", 443, "/" },
        .{ "https://b.test?x", true, "b.test", 443, "/?x" },
        .{ "https://b.test:/x", true, "b.test", 443, "/x" },
        .{ "http://b.test:443/x", false, "b.test", 443, "/x" },
        .{ "//b.test/x", false, "b.test", 80, "/x" },
        .{ "/x", false, "a.test", 80, "/x" },
    }) |case| {
        const location, const is_secure, const host, const port, const path = case;
        const to = try start.redirected(location, &.{});
        try testing.expectEqual(is_secure, to.is_secure);
        try testing.expectEqualStrings(host, to.host.slice());
        try testing.expectEqual(port, to.port);
        try testing.expectEqualStrings(path, to.path.slice());
    }
}

test "a redirect to another scheme or port, or to no name, is refused" {
    for ([_][]const u8{
        "",                     "token",                 "?x",                   "ftp://b.test/x",     "https:/b.test/x",
        "https://b.test:8443/", "https://b.test:99999/", "https://b.test:+443/", "https://192.0.2.1/", "https://[2001:db8::1]/",
        "https://localhost/x",  "https://me@b.test/x",   "https://*.b.test/x",   "https:///x",         "/a b",
        "/a\r\nhost: c.test",   "/" ++ "a" ** 512,
    }) |location| try testing.expectError(error.NotFollowed, start.redirected(location, &.{}));
}
