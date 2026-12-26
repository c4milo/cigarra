//! One request at a time to one host over HTTPS, and what came of it. Each client of the library is made
//! of it. It opens no socket: the program's loop runs `Http`.
const std = @import("std");
const colibri = @import("colibri");
const stdx = @import("stdx");
const limits = @import("limits.zig");

const Address = colibri.client.Address;

/// One connection is enough, because the library sends one request at a time.
pub const Http = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1, .connection_requests = 1, .reactor = .hosted });

/// Each slice must stay as long as the client.
pub const Server = struct {
    crypto: stdx.crypto.Context,
    origin: colibri.http.uri.HttpsOrigin,
    addresses: []const Address,
    /// Null for a server with no HTTPS. Only the file of a proof comes from one.
    trusted: ?[]const colibri.tls.Anchor,
    unix_seconds: u64,
    now_ns: u64,
};

/// It handles what `http` reports, so it stays in place while it lives.
pub const Exchange = struct {
    http: *Http,
    state: enum { idle, sent, answered, lost },
    port: u16,
    // `send` sets the rest.
    id: colibri.client.RequestId,
    deadline_ns: u64,
    request: colibri.client.Request,
    response: colibri.client.Response,
    response_headers: [limits.response_header_bytes_max]u8,
    response_body: [limits.response_bytes_max]u8,

    /// `http` stays in place as long as the exchange.
    pub fn init(exchange: *Exchange, http: *Http, server: *const Server) Http.InitError!void {
        const parts = &server.origin;
        exchange.http = http;
        exchange.state = .idle;
        exchange.port = parts.port;
        try http.init(&.{
            .destination = .{ .addresses = server.addresses, .port = parts.port },
            .pool = .{
                .tls = if (server.trusted) |anchors| .{ .trust = .{ .web_pki = .{ .anchors = anchors, .server_name = parts.host } }, .crypto = server.crypto } else null,
                .authority = parts.authority,
                // With HTTP/1.1, a connection that gives no answer in time ends with its request. The next
                // request then opens a new one. With HTTP/2 a dead connection would stay.
                .protocols = .{ .h2 = false, .h3 = false },
                .timeouts = .{ .drop_ns = 0 },
                .cpu_features = server.crypto.features,
            },
            .now = .{ .unix_seconds = server.unix_seconds, .monotonic_ns = server.now_ns },
        }, exchange);
    }

    pub fn set_addresses(exchange: *Exchange, addresses: []const Address) void {
        exchange.http.set_destination(&.{ .addresses = addresses, .port = exchange.port });
    }

    /// Sends a request, which stays in place until `take` ends it. Null stands for one that cannot leave.
    pub fn send(exchange: *Exchange, request: ?colibri.client.Request, now_ns: u64) void {
        std.debug.assert(exchange.state == .idle);
        exchange.deadline_ns = now_ns +| limits.answer_wait_ns_max;
        exchange.state = .lost;
        exchange.request = request orelse return;
        exchange.response = .{ .headers = .{ .buffer = &exchange.response_headers }, .body = &exchange.response_body };
        exchange.id = exchange.http.request(&exchange.request, &exchange.response) catch return;
        exchange.state = .sent;
    }

    pub const Ended = union(enum) {
        /// It stays good until the next `send`.
        response: *const colibri.client.Response,
        /// The answer is longer than its limit. Its status and its headers are there.
        too_large: *const colibri.client.Response,
        /// No answer came, or none that can be read.
        lost,
    };

    /// How the request ended. Null while it runs, and when there is none.
    pub fn take(exchange: *Exchange, now_ns: u64) ?Ended {
        switch (exchange.state) {
            .idle => return null,
            .sent => {
                if (now_ns < exchange.deadline_ns) return null;
                exchange.cancel(now_ns);
                return .lost;
            },
            .lost => {
                exchange.state = .idle;
                return .lost;
            },
            .answered => {
                exchange.state = .idle;
                return switch (exchange.response.result) {
                    .response => .{ .response = &exchange.response },
                    .too_large => .{ .too_large = &exchange.response },
                    else => .lost,
                };
            },
        }
    }

    pub fn wake_time(exchange: *const Exchange) ?u64 {
        return switch (exchange.state) {
            .idle => null,
            .sent => exchange.deadline_ns,
            .answered, .lost => 0,
        };
    }

    pub fn cancel(exchange: *Exchange, now_ns: u64) void {
        // The clock of `http` can be later than the one of the program's last turn.
        if (exchange.state == .sent) exchange.http.cancel(exchange.id, @max(now_ns, exchange.http.latest_ns));
        exchange.state = .idle;
    }

    /// colibri calls it when the request ended.
    pub fn on_finished(exchange: *Exchange, _: *Http, finished: colibri.client.Finished) void {
        std.debug.assert(exchange.state == .sent and exchange.id == finished.id);
        exchange.state = .answered;
    }
};
