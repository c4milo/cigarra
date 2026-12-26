//! Gets one file from a web server, over HTTP or HTTPS, for one `look` of a `Publisher`.
//!
//! It opens no socket. Its `http` is a hosted client of colibri, which the program runs on its own loop beside its
//! other ones. Each look can go to another server, so each one has a client of its own: `start`, then `take_answer`
//! after each turn of the loop until there is one, then `http.shutdown()`, and `deinit` after `http.stopped()`.
const std = @import("std");
const colibri = @import("colibri");
const stdx = @import("stdx");
const https_exchange = @import("../https_exchange.zig");
const limits = @import("../limits.zig");
const Text = @import("../text.zig").Text;
const Look = @import("http_publisher.zig").Look;

const Http = https_exchange.Http;

/// Each slice must stay as long as the client.
pub const Options = struct {
    /// Judges the certificate of a web server, and secures the connection.
    crypto: stdx.crypto.Context,
    /// The certificate authorities that the program trusts for HTTPS, such as those of its system.
    trusted: []const colibri.tls.Anchor,
    /// The name and the version of the program, such as `example/1.0`.
    user_agent: []const u8,
    /// The wall clock, for the dates of the certificate.
    unix_seconds: u64,
    /// The clock of the program's loop.
    now_ns: u64,
};

/// What the web server answered. It stays good until `deinit`.
pub const Reply = struct {
    status: u16,
    location: ?[]const u8 = null,
    /// Empty when it is longer than `response_bytes_max`.
    body: []const u8 = "",
};

/// What came of a look. A publisher has a function for each.
pub const Answer = union(enum) {
    reply: Reply,
    /// Nobody listens at the address, or the connection ended before the request left.
    unconnected,
    /// The web server gave no answer, or none that can be read.
    unreached,
};

/// It has about 400 KiB, too large for a stack, and stays in place while it lives.
pub const Client = struct {
    /// The program's loop runs it: `turn`, `complete`, `shutdown` and `stopped`.
    http: Http,
    exchange: https_exchange.Exchange,
    headers: [2]colibri.http.Field,
    /// Copies of what the look has, because the publisher goes on before the client stopped.
    authority: Text(limits.name_bytes_max + ":65535".len),
    address: colibri.client.Address,

    pub const HttpClient = Http;

    /// Opens a client and sends its request. `look` stays in place until `take_answer` gives an answer. The program
    /// turns `http` next.
    pub fn start(client: *Client, options: *const Options, look: *const Look) Http.InitError!void {
        client.authority = Text(client.authority.bytes.len).from(look.host) catch unreachable; // A host has a bound.
        const default_port: u16 = if (look.is_secure) 443 else 80;
        if (look.port != default_port) {
            var buffer: [":65535".len]u8 = undefined;
            client.authority.append(std.fmt.bufPrint(&buffer, ":{d}", .{look.port}) catch unreachable) catch unreachable;
        }
        client.address = look.address;
        client.headers = .{
            .{ .name = "user-agent", .value = options.user_agent },
            .{ .name = "accept-encoding", .value = "identity" },
        };
        try client.exchange.init(&client.http, &.{
            .crypto = options.crypto,
            .origin = .{ .authority = client.authority.slice(), .host = client.authority.slice()[0..look.host.len], .port = look.port },
            .addresses = (&client.address)[0..1],
            .trusted = if (look.is_secure) options.trusted else null,
            .unix_seconds = options.unix_seconds,
            .now_ns = options.now_ns,
        });
        client.exchange.send(.{ .method = "GET", .path = look.path, .headers = &client.headers }, options.now_ns);
    }

    /// Ends the client. The program calls it after `http.stopped()`.
    pub fn deinit(client: *Client) void {
        client.http.deinit();
        client.* = undefined;
    }

    /// What came of the look, once it ended. The program calls it after each turn of its loop, and at `wake_time`
    /// too.
    pub fn take_answer(client: *Client, now_ns: u64) ?Answer {
        const ended = client.exchange.take(now_ns) orelse return null;
        return switch (ended) {
            .lost => if (client.exchange.response.result == .refused) .unconnected else .unreached,
            .response => |response| .{ .reply = reply_of(response, response.body_received()) },
            .too_large => |response| .{ .reply = reply_of(response, "") },
        };
    }

    /// When the program calls `take_answer` at the latest: at once for an answer that is there. Null when no
    /// request runs.
    pub fn wake_time(client: *const Client) ?u64 {
        return client.exchange.wake_time();
    }

    /// Forgets the look, for a program that ends its renewer.
    pub fn cancel(client: *Client, now_ns: u64) void {
        client.exchange.cancel(now_ns);
    }
};

fn reply_of(response: *const colibri.client.Response, body: []const u8) Reply {
    return .{ .status = @intFromEnum(response.status), .location = response.headers.get("location"), .body = body };
}
