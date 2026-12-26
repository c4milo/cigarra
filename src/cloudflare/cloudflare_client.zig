//! Adds and removes the records of proofs in a zone that Cloudflare serves, one at a time, over HTTPS.
//!
//! It opens no socket. Its `http` is a hosted client of colibri, which the program runs on its own loop beside
//! its other ones. For each `write` of a `dns_challenge.Publisher`, the program calls `write` here, and then
//! `take_answer` after each turn of the loop until there is one.
//!
//! The API: https://developers.cloudflare.com/api/resources/dns/subresources/records/
const std = @import("std");
const colibri = @import("colibri");
const stdx = @import("stdx");
const https_exchange = @import("../https_exchange.zig");
const limits = @import("../limits.zig");
const request_body = @import("../request_body.zig");
const Text = @import("../text.zig").Text;
const Change = @import("../dns_challenge/dns_publisher.zig").Change;
const cloudflare_answer = @import("cloudflare_answer.zig");

const Address = colibri.client.Address;
const Http = https_exchange.Http;

pub const api_url = "https://api.cloudflare.com";
pub const Answer = cloudflare_answer.Answer;
pub const Failure = cloudflare_answer.Failure;

/// Each slice must stay as long as the client.
pub const Options = struct {
    /// Judges Cloudflare's certificate, and secures the connection.
    crypto: stdx.crypto.Context,
    /// Another URL is for a test.
    url: []const u8 = api_url,
    /// The zone that holds the proofs, such as `example.com`, and its identifier on the zone's page.
    zone_name: []const u8,
    zone_id: []const u8,
    /// An API token with the permission "DNS Write" for this zone, and no other.
    token: []const u8,
    /// The addresses of `api.cloudflare.com`, each with port 0. The client looks up no name.
    addresses: []const Address,
    /// The certificate authorities that the program trusts for HTTPS, such as those of its system.
    trusted: []const colibri.tls.Anchor,
    /// The name and the version of the program, such as `example/1.0`.
    user_agent: []const u8,
    /// The wall clock, for the dates of Cloudflare's certificate.
    unix_seconds: u64,
    /// The clock of the program's loop.
    now_ns: u64,
};

pub const InitError = Http.InitError || error{
    /// The URL is not HTTPS, has a path, or names an IP address in place of a host.
    UrlInvalid,
    /// The name is empty, or the identifier is not 32 letters and digits.
    ZoneInvalid,
    /// The token is empty, too long, or holds a byte that no header may.
    TokenInvalid,
};

/// It has about 400 KiB, too large for a stack, and stays in place while it lives. One is enough for all the
/// certificates of a zone that take turns.
pub const Client = struct {
    /// The program's loop runs it: `turn`, `complete`, `shutdown` and `stopped`.
    http: Http,
    exchange: https_exchange.Exchange,
    features: stdx.platform.CpuFeatures,
    zone_name: []const u8,
    zone_id: []const u8,
    authorization: Authorization,
    /// `authorization`, `user-agent`, and `content-type` for a body.
    headers: [3]colibri.http.Field,
    /// What the request that runs is for. A removal finds the record first. Nothing is sent for a name outside the
    /// zone.
    state: enum { add, find, remove, outside },
    change: Change,
    path: [limits.cloudflare_path_bytes_max]u8,
    body: [limits.cloudflare_body_bytes_max]u8,

    pub const HttpClient = Http;
    const scheme = "Bearer ";
    const Authorization = Text(scheme.len + limits.cloudflare_token_bytes_max);

    pub fn init(client: *Client, options: *const Options) InitError!void {
        const origin = colibri.http.uri.https_origin(options.url) orelse return error.UrlInvalid;
        client.zone_name = std.mem.trimEnd(u8, options.zone_name, ".");
        if (client.zone_name.len == 0 or !is_zone_id(options.zone_id)) return error.ZoneInvalid;
        if (!is_token(options.token)) return error.TokenInvalid;
        client.zone_id = options.zone_id;
        client.features = options.crypto.features;
        client.authorization = Authorization.from(scheme) catch unreachable;
        client.authorization.append(options.token) catch unreachable; // `is_token` checked its length.
        client.headers = .{
            .{ .name = "authorization", .value = client.authorization.slice() },
            .{ .name = "user-agent", .value = options.user_agent },
            .{ .name = "content-type", .value = "application/json" },
        };
        try client.exchange.init(&client.http, &.{
            .crypto = options.crypto,
            .origin = origin,
            .addresses = options.addresses,
            .trusted = options.trusted,
            .unix_seconds = options.unix_seconds,
            .now_ns = options.now_ns,
        });
    }

    /// Ends the client, and writes zeros over the token. The program calls it after `http.stopped()`.
    pub fn deinit(client: *Client) void {
        client.http.deinit();
        std.crypto.secureZero(u8, &client.authorization.bytes);
        client.* = undefined;
    }

    /// Gives the client new addresses, each with port 0, for its next connection. They stay the program's.
    pub fn set_addresses(client: *Client, addresses: []const Address) void {
        client.exchange.set_addresses(addresses);
    }

    /// Adds or removes a record. Its name and its content stay in place until `take_answer` gives an answer, as
    /// those of a publisher do. The program turns `http` next.
    pub fn write(client: *Client, change: *const Change, now_ns: u64) void {
        client.change = change.*;
        // Cloudflare puts the zone's name behind a name of another zone. The record would then be at a third place.
        if (!is_in_zone(change.name, client.zone_name)) {
            client.state = .outside;
            return client.exchange.send(null, now_ns);
        }
        client.state = if (change.kind == .add) .add else .find;
        const request = if (change.kind == .add) client.request_to_add() else client.request_to_find();
        client.exchange.send(request catch null, now_ns);
    }

    fn request_to_add(client: *Client) error{TooLong}!colibri.client.Request {
        // The content of a TXT record is a quoted string, as in the file of a zone (RFC 1035 §5.1).
        var quoted: [limits.cloudflare_content_bytes_max + "\"\"".len]u8 = undefined;
        const content = std.fmt.bufPrint(&quoted, "\"{s}\"", .{client.change.content}) catch return error.TooLong;
        const body = try request_body.write(&client.body, @as(NewRecord, .{ .name = client.change.name, .content = content }), client.features);
        return .{ .method = "POST", .path = try client.write_path("", .{}), .headers = &client.headers, .body = body };
    }

    fn request_to_find(client: *Client) error{TooLong}!colibri.client.Request {
        const path = try client.write_path("?type=TXT&name.exact={s}&per_page={d}", .{ client.change.name, limits.cloudflare_records_max });
        return .{ .method = "GET", .path = path, .headers = client.headers[0..2] };
    }

    fn request_to_remove(client: *Client, id: []const u8) error{TooLong}!colibri.client.Request {
        return .{ .method = "DELETE", .path = try client.write_path("/{s}", .{id}), .headers = client.headers[0..2] };
    }

    fn write_path(client: *Client, comptime rest: []const u8, values: anytype) error{TooLong}![]const u8 {
        return std.fmt.bufPrint(&client.path, "/client/v4/zones/{s}/dns_records" ++ rest, .{client.zone_id} ++ values) catch error.TooLong;
    }

    /// What came of the change, once it ended. The program calls it after each turn of its loop, and at `wake_time`
    /// too. A removal takes two requests, and this starts the second one: after null, the program turns `http`
    /// before it waits.
    pub fn take_answer(client: *Client, now_ns: u64) ?Answer {
        const response = switch (client.exchange.take(now_ns) orelse return null) {
            .lost, .too_large => return if (client.state == .outside) .{ .refused = .{} } else .{ .unwritten = .{} },
            .response => |response| response,
        };
        const status = @intFromEnum(response.status);
        const body = response.body_received();
        switch (client.state) {
            .outside => unreachable, // It sent nothing.
            .add => return cloudflare_answer.read_added(status, body, client.features),
            .remove => return cloudflare_answer.read_removed(status, body, client.features),
            .find => switch (cloudflare_answer.read_found(status, body, client.change.content, client.features)) {
                .answer => |answer| return answer,
                .id => |id| {
                    client.state = .remove;
                    client.exchange.send(client.request_to_remove(id.slice()) catch null, now_ns);
                    return null;
                },
            },
        }
    }

    /// When the program calls `take_answer` at the latest: at once for an answer that is there. Null when no
    /// request runs.
    pub fn wake_time(client: *const Client) ?u64 {
        return client.exchange.wake_time();
    }

    /// Forgets the change, for a program that ends its renewer.
    pub fn cancel(client: *Client, now_ns: u64) void {
        client.exchange.cancel(now_ns);
    }
};

const NewRecord = struct {
    type: []const u8 = "TXT",
    name: []const u8,
    content: []const u8,
    ttl: u32 = limits.proof_ttl_seconds,
    /// For a person who finds the record.
    comment: []const u8 = "Proof for a certificate, by cigarra",
};

fn is_zone_id(id: []const u8) bool {
    if (id.len != limits.cloudflare_zone_id_bytes) return false;
    for (id) |byte| if (!std.ascii.isAlphanumeric(byte)) return false;
    return true;
}

fn is_token(token: []const u8) bool {
    if (token.len == 0 or token.len > limits.cloudflare_token_bytes_max) return false;
    for (token) |byte| if (!std.ascii.isPrint(byte) or byte == ' ') return false;
    return true;
}

fn is_in_zone(name: []const u8, zone: []const u8) bool {
    if (!std.ascii.endsWithIgnoreCase(name, zone)) return false;
    return name.len == zone.len or name[name.len - zone.len - 1] == '.';
}

const testing = std.testing;

test "a record goes to its own zone alone" {
    for ([_][]const u8{ "a.test", "_acme-challenge.a.test", "b.A.test" }) |name| try testing.expect(is_in_zone(name, "a.test"));
    for ([_][]const u8{ "", "test", "ba.test", "_acme-challenge.a.test.b.test", "a.tests" }) |name| {
        try testing.expect(!is_in_zone(name, "a.test"));
    }
}

test "a token and an identifier hold no byte that could end a line or a path" {
    try testing.expect(is_token("v1.0-Abc_9"));
    for ([_][]const u8{ "", "a b", "a\r\nx: 1", "a" ** (limits.cloudflare_token_bytes_max + 1) }) |token| try testing.expect(!is_token(token));
    try testing.expect(is_zone_id("023e105f4ecef8ad9ca31a8372d0c353"));
    for ([_][]const u8{ "", "023e105f4ecef8ad9ca31a8372d0c35", "023e105f4ecef8ad9ca31a8372d0c35/" }) |id| try testing.expect(!is_zone_id(id));
}
