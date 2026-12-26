//! One request at a time to one host over HTTPS, and what came of it. Each client of the library is made
//! of it. `Http` works on the program's own reactor, beside its other work.
const std = @import("std");
const colibri = @import("colibri");
const rotor = @import("rotor");
const stdx = @import("stdx");
const limits = @import("limits.zig");

const Address = colibri.client.Address;

/// One connection is enough, because the library sends one request at a time.
pub const Http = colibri.Client(.{ .quic = false, .tcp_connections = 1, .requests = 1, .connection_requests = 1, .reactor = .attached });

/// What a client takes to join the program's reactor.
pub const AttachedOptions = struct {
    /// What `Reactor.shared()` gives. Its clock is 0 until the first tick, so `init` comes after one. Each client
    /// takes `HttpClient.operations_max` of the reactor's operations and two of its pollers. The program counts them
    /// in the options of the reactor, because a full reactor ends the program.
    loop: *rotor.SharedLoop,
    /// The scheduling group that the client's work, and `answers`, run in.
    group: rotor.SchedulingGroup,
    /// The program's task, which calls `take_answer`. The client schedules it when an answer is ready. Several
    /// clients can have the same one. It stays in place while a client has it, and until the reactor no longer has it
    /// in a queue.
    answers: *rotor.Task,
};

/// Each slice must stay as long as the client.
pub const Server = struct {
    crypto: stdx.crypto.Context,
    origin: colibri.http.uri.HttpsOrigin,
    addresses: []const Address,
    /// Null for a server with no HTTPS. Only the file of a proof comes from one.
    trusted: ?[]const colibri.tls.Anchor,
    unix_seconds: u64,
    attached: AttachedOptions,
};

/// It handles what `http` reports, so it stays in place while it lives.
pub const Exchange = struct {
    http: *Http,
    attached: AttachedOptions,
    /// It keeps the time limit of a request.
    poller: rotor.Poller,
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
        exchange.attached = server.attached;
        exchange.state = .idle;
        exchange.port = parts.port;
        exchange.poller = .init(Exchange, "poller", on_poll);
        try exchange.attached.loop.add_poller(&exchange.poller);
        errdefer exchange.attached.loop.remove_poller(&exchange.poller);
        try http.init(&.{
            .loop = server.attached.loop,
            .group = server.attached.group,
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
            .unix_seconds = server.unix_seconds,
        }, exchange);
    }

    pub fn set_addresses(exchange: *Exchange, addresses: []const Address) void {
        exchange.http.set_destination(&.{ .addresses = addresses, .port = exchange.port });
    }

    /// Takes it off the reactor. The program calls it once `http` stopped.
    pub fn deinit(exchange: *Exchange) void {
        exchange.attached.loop.remove_poller(&exchange.poller);
        exchange.http.deinit();
    }

    /// Sends a request, which stays in place until `take` ends it. Null stands for one that cannot leave.
    pub fn send(exchange: *Exchange, request: ?colibri.client.Request) void {
        std.debug.assert(exchange.state == .idle);
        exchange.deadline_ns = exchange.attached.loop.now_ns() +| limits.answer_wait_ns_max;
        exchange.request = request orelse return exchange.end(.lost);
        exchange.response = .{ .headers = .{ .buffer = &exchange.response_headers }, .body = &exchange.response_body };
        exchange.id = exchange.http.request(&exchange.request, &exchange.response) catch return exchange.end(.lost);
        exchange.state = .sent;
    }

    pub const Ended = union(enum) {
        /// The response with its headers. It stays until the next request.
        response: *colibri.client.Response,
        /// The body did not fit in its buffer. Only its status and headers are whole.
        too_large: *colibri.client.Response,
        /// No answer came. The server may have done what the request asked.
        lost,
    };

    /// How the request ended. Null while it runs, and when there is none.
    pub fn take(exchange: *Exchange) ?Ended {
        switch (exchange.state) {
            .idle, .sent => return null,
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

    pub fn cancel(exchange: *Exchange) void {
        if (exchange.state == .sent) exchange.http.cancel(exchange.id);
        exchange.state = .idle;
    }

    /// Before each wait of the reactor: gives up a request whose time limit passed, or says when it does.
    fn on_poll(exchange: *Exchange) rotor.WaitLimit {
        if (exchange.state != .sent) return .none;
        if (exchange.attached.loop.now_ns() < exchange.deadline_ns) return .at(exchange.deadline_ns);
        exchange.http.cancel(exchange.id);
        exchange.end(.lost);
        return .none;
    }

    /// colibri calls it when the request ended.
    pub fn on_finished(exchange: *Exchange, _: *Http, finished: colibri.client.Finished) void {
        std.debug.assert(exchange.state == .sent and exchange.id == finished.id);
        exchange.end(.answered);
    }

    fn end(exchange: *Exchange, state: @FieldType(Exchange, "state")) void {
        exchange.state = state;
        const attached = &exchange.attached;
        if (attached.loop.is_scheduled(attached.answers)) return;
        attached.loop.schedule_in(attached.group, attached.answers) catch @panic("cigarra: the scheduling group of a client holds no more tasks");
    }
};
