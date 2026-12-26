//! Sends the requests of a renewer or of an issuance to the authority, one at a time, over HTTPS.
//!
//! It opens no socket. Its `http` is a hosted client of colibri, which the program runs on its own loop beside
//! its other ones. For each `send` of the library, the program calls `send` here, and then `take_answer` after
//! each turn of the loop until there is one.
const std = @import("std");
const colibri = @import("colibri");
const stdx = @import("stdx");
const https_exchange = @import("../https_exchange.zig");
const message = @import("../message.zig");

const Address = colibri.client.Address;
const Http = https_exchange.Http;

/// Each slice must stay as long as the client.
pub const Options = struct {
    /// Judges the authority's certificate, and secures the connection.
    crypto: stdx.crypto.Context,
    /// The URL that the renewer has. Each request goes to its host.
    directory_url: []const u8,
    /// The addresses of that host, each with port 0. The client looks up no name.
    addresses: []const Address,
    /// The certificate authorities that the program trusts for HTTPS, such as those of its system.
    trusted: []const colibri.tls.Anchor,
    /// The name and the version of the program, and those of cigarra and of colibri if it can tell them, such as
    /// `example/1.0 cigarra/0.1.0 colibri/0.30.0` (RFC 8555 §6.1).
    user_agent: []const u8,
    /// The wall clock, for the dates of the authority's certificate.
    unix_seconds: u64,
    /// The clock of the program's loop.
    now_ns: u64,
};

/// What came of a request. It stays good until the next `send`.
pub const Answer = union(enum) {
    /// Give it to `received`.
    received: *const message.Response,
    /// No answer came, or none that can be read. The authority may have done what the request asked. Call `lost`.
    lost,
};

pub const InitError = Http.InitError || error{
    /// The URL of the directory is not HTTPS, or names an IP address in place of a host.
    DirectoryUrlInvalid,
};

/// It has about 400 KiB, too large for a stack, and stays in place while it lives. One is enough for all the
/// renewers of an authority that take turns.
pub const Client = struct {
    /// The program's loop runs it: `turn`, `complete`, `shutdown` and `stopped`.
    http: Http,
    /// The start of each URL that a request may have.
    origin: []const u8,
    /// `user-agent`, `accept-language`, and `content-type` for a body.
    headers: [3]colibri.http.Field,
    exchange: https_exchange.Exchange,
    answer: message.Response,

    pub const HttpClient = Http;

    pub fn init(client: *Client, options: *const Options) InitError!void {
        const url = options.directory_url;
        _ = message.read_url(url) catch return error.DirectoryUrlInvalid;
        client.origin = origin_of(url);
        client.headers = .{
            .{ .name = "user-agent", .value = options.user_agent },
            // The library shows what the authority writes as ASCII, so it asks for English (RFC 8555 §6.1).
            .{ .name = "accept-language", .value = "en" },
            .{ .name = "content-type", .value = message.content_type },
        };
        try client.exchange.init(&client.http, &.{
            .crypto = options.crypto,
            .origin = colibri.http.uri.https_origin(client.origin) orelse return error.DirectoryUrlInvalid,
            .addresses = options.addresses,
            .trusted = options.trusted,
            .unix_seconds = options.unix_seconds,
            .now_ns = options.now_ns,
        });
    }

    /// Ends the client. The program calls it after `http.stopped()`.
    pub fn deinit(client: *Client) void {
        client.http.deinit();
        client.* = undefined;
    }

    /// Gives the client new addresses, each with port 0, for its next connection. They stay the program's.
    pub fn set_addresses(client: *Client, addresses: []const Address) void {
        client.exchange.set_addresses(addresses);
    }

    /// Sends a request. Its URL and its body stay in place until `take_answer` gives an answer, as those of a
    /// renewer do. The program turns `http` next.
    pub fn send(client: *Client, request: *const message.Request, now_ns: u64) void {
        const path = path_in(client.origin, request.url);
        client.exchange.send(if (path) |known| .{
            .method = @tagName(request.method),
            .path = known,
            .headers = client.headers[0..if (request.method == .POST) 3 else 2],
            .body = request.body,
        } else null, now_ns);
    }

    /// What came of the request, once it ended. The program calls it after each turn of its loop, and at
    /// `wake_time` too.
    pub fn take_answer(client: *Client, now_ns: u64) ?Answer {
        switch (client.exchange.take(now_ns) orelse return null) {
            .lost, .too_large => return .lost,
            .response => |response| {
                client.answer = answer_of(response);
                return .{ .received = &client.answer };
            },
        }
    }

    /// When the program calls `take_answer` at the latest: at once for an answer that is there. Null when no
    /// request runs.
    pub fn wake_time(client: *const Client) ?u64 {
        return client.exchange.wake_time();
    }

    /// Forgets the request, for a program that ends its renewer.
    pub fn cancel(client: *Client, now_ns: u64) void {
        client.exchange.cancel(now_ns);
    }
};

fn answer_of(response: *const colibri.client.Response) message.Response {
    return .{
        .status = @intFromEnum(response.status),
        .nonce = response.headers.get("replay-nonce"),
        .location = response.headers.get("location"),
        .retry_after = response.headers.get("retry-after"),
        .body = response.body_received(),
    };
}

/// The scheme and the host of a URL that `message.read_url` takes.
fn origin_of(url: []const u8) []const u8 {
    return url[0 .. message.scheme.len + message.host_of(url).len];
}

/// The path and the query of `url`, as a request has them (RFC 9112 §3.2.1). Null for a URL of another host:
/// the client has a connection to one, and what the authority wrote must not choose another.
fn path_in(origin: []const u8, url: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, url, origin)) return null;
    const path = url[origin.len..];
    return if (colibri.http.uri.is_origin_form(path)) path else null;
}

const testing = std.testing;

test "a request has the path of its URL, and goes to no other host" {
    const origin = origin_of("https://a.test:14000/dir");
    try testing.expectEqualStrings("https://a.test:14000", origin);
    try testing.expectEqualStrings("/order/1?x=2", path_in(origin, "https://a.test:14000/order/1?x=2").?);
    for ([_][]const u8{ "https://b.test/", "https://a.test:14000", "https://a.test:140001/", "https://a.test:14000@b.test/", "https://a.test:14000/#x", "https://a.test:14000?x" }) |url| {
        try testing.expectEqual(null, path_in(origin, url));
    }
}
