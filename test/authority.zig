//! A simulated Let's Encrypt. It speaks ACME as RFC 8555 writes it, checks each request, and enforces the limits
//! of allowance.zig. A test can make one of its answers fail.
const std = @import("std");
const cigarra = @import("cigarra");
const allowance = @import("allowance.zig");
const fake_certificate = @import("fake_certificate.zig");
const signed_request = @import("signed_request.zig");

const Time = cigarra.time.Time;
const Request = cigarra.message.Request;
const Response = cigarra.message.Response;

pub const base = "https://ca.test";
pub const lifetime_ms = 45 * cigarra.time.day_ms;

/// What goes wrong with one request.
pub const Fault = enum { request_lost, answer_lost, unavailable, internal, bad_nonce, html, no_nonce, rate_limited, forbidden, account_unknown };

const Order = struct {
    account: []const u8,
    name: []const u8,
    replaces: ?[]const u8,
    /// A renewal in the window that the authority gave counts against no limit.
    is_exempt: bool,
    status: enum { pending, ready, processing, valid, invalid } = .pending,
    token: []const u8,
    authorization_status: enum { pending, valid, invalid } = .pending,
    /// When the authority looks for the proof, and when it signs. 0 before the program asked.
    looks_at: Time = 0,
    signs_at: Time = 0,
    public_key: ?[64]u8 = null,
    chain: []const u8 = "",
};

pub const Authority = struct {
    arena: std.mem.Allocator,
    now: Time = 0,
    nonces: std.StringHashMapUnmanaged(void) = .empty,
    nonces_made: u64 = 0,
    accounts: std.ArrayList(signed_request.Account) = .empty,
    orders: std.ArrayList(Order) = .empty,
    /// What the program published, by its place.
    published: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// When each certificate began and who has it, by its identifier.
    certificates: std.StringHashMapUnmanaged(struct { began_at: Time, account: []const u8 }) = .empty,
    /// The authority must revoke its certificates, and asks each program to renew now.
    wants_renewals_now: bool = false,
    /// The wait that a refusal for a limit asks for.
    rate_limit_ms: Time = cigarra.time.hour_ms,
    /// How long the authority takes to look for a proof, and to sign.
    look_ms: Time = 1_500,
    sign_ms: Time = 2_500,
    /// The `Retry-After` of each answer about an order.
    retry_after: ?[]const u8 = null,
    certificates_made: u32 = 0,
    /// Whether the directory says where the renewal windows are, and the page that explains one.
    has_windows: bool = true,
    explanation_url: ?[]const u8 = null,
    /// Whether the directory lists the profile of the program, and asks for an account that a person made.
    has_profile: bool = true,
    needs_external_account: bool = false,
    /// How often the program asked for a window, and for the one of a certificate that had ended.
    renewals_asked: usize = 0,
    ended_asked: usize = 0,
    signed_at: std.ArrayList(Time) = .empty,

    requests: allowance.Bucket = .{ .rule = allowance.requests },
    new_accounts: allowance.Bucket = .{ .rule = allowance.new_accounts },
    new_orders: allowance.Bucket = .{ .rule = allowance.new_orders },
    per_domain: allowance.Ledger = .{ .rule = allowance.certificates_per_domain },
    per_name_set: allowance.Ledger = .{ .rule = allowance.certificates_per_name_set },
    failures: allowance.Ledger = .{ .rule = allowance.failed_validations },
    consecutive_failures: allowance.Ledger = .{ .rule = allowance.consecutive_failures },
    /// How often the program ran into a limit.
    limits_hit: u32 = 0,

    /// The number of the request that fails, from 0, and how.
    fault: ?struct { at: usize, kind: Fault } = null,
    handled: usize = 0,
    /// How often the program said that a proof is there.
    proofs_told: usize = 0,

    /// The answer to a request. Null when none comes back.
    pub fn handle(authority: *Authority, request: *const Request) !?Response {
        const kind = authority.next_fault() orelse return try authority.answer(request);
        return switch (kind) {
            .request_lost => null,
            .answer_lost => {
                _ = try authority.answer(request);
                return null;
            },
            .unavailable => .{ .status = 503, .retry_after = "120" },
            .internal => try authority.problem(500, "serverInternal", null),
            .bad_nonce => if (request.method == .POST) try authority.problem(400, "badNonce", null) else try authority.answer(request),
            .html => .{ .status = 200, .body = "<html>hello</html>", .nonce = try authority.make_nonce() },
            .no_nonce => {
                var response = try authority.answer(request);
                response.nonce = null;
                return response;
            },
            .rate_limited => try authority.problem(429, "rateLimited", authority.now + authority.rate_limit_ms),
            .forbidden => .{ .status = 403, .body = "<html>Forbidden</html>" },
            .account_unknown => if (request.method == .POST) try authority.problem(400, "accountDoesNotExist", null) else try authority.answer(request),
        };
    }

    fn next_fault(authority: *Authority) ?Fault {
        defer authority.handled += 1;
        const fault = authority.fault orelse return null;
        return if (fault.at == authority.handled) fault.kind else null;
    }

    pub fn directory(authority: *const Authority) !cigarra.authority.Directory {
        return cigarra.authority.read(&try authority.directory_answer(), authority.now, .target());
    }

    fn directory_answer(authority: *const Authority) !Response {
        return .{ .status = 200, .body = try std.fmt.allocPrint(authority.arena,
            \\{{"x":"https://a.test","newNonce":"{s}/nonce","newAccount":"{s}/account","newOrder":"{s}/order"{s},
            \\"meta":{{"externalAccountRequired":{},"profiles":{{{s}}}}}}}
        , .{
            base,                             base,
            base,                             if (authority.has_windows) ",\"renewalInfo\":\"" ++ base ++ "/renewal\"" else "",
            authority.needs_external_account, if (authority.has_profile) "\"tlsserver\":\"\"" else "",
        }) };
    }

    fn answer_get(authority: *Authority, path: []const u8) !Response {
        if (std.mem.eql(u8, path, "/directory")) return authority.directory_answer();
        const prefix = "/renewal/";
        if (!std.mem.startsWith(u8, path, prefix)) return error.UnknownUrl;
        const certificate = authority.certificates.get(path[prefix.len..]) orelse return authority.problem(404, "malformed", null);
        authority.renewals_asked += 1;
        if (authority.now >= certificate.began_at + lifetime_ms) authority.ended_asked += 1;
        const window_start = authority.window_start_of(certificate.began_at);
        const explanation = if (authority.explanation_url) |url| try std.fmt.allocPrint(authority.arena, ",\"explanationURL\":\"{s}\"", .{url}) else "";
        return .{ .status = 200, .retry_after = "21600", .body = try std.fmt.allocPrint(authority.arena,
            \\{{"suggestedWindow":{{"start":"{s}","end":"{s}"}}{s}}}
        , .{ try fake_certificate.rfc3339(authority.arena, window_start), try fake_certificate.rfc3339(authority.arena, window_start + 2 * cigarra.time.day_ms), explanation }) };
    }

    fn window_start_of(authority: *const Authority, began_at: Time) Time {
        return if (authority.wants_renewals_now) authority.now - 3 * cigarra.time.day_ms else began_at + 29 * cigarra.time.day_ms;
    }

    fn answer(authority: *Authority, request: *const Request) !Response {
        try authority.advance();
        if (authority.requests.take(authority.now)) |until| return authority.refuse_for(until);
        if (request.method == .HEAD) {
            if (!std.mem.eql(u8, request.url, base ++ "/nonce")) return error.UnexpectedHead;
            return .{ .status = 200, .nonce = try authority.make_nonce() };
        }
        if (request.method == .GET) return authority.answer_get(request.url[base.len..]);
        const signed = try signed_request.open(authority.arena, request, authority.accounts.items);
        if (!authority.nonces.remove(signed.nonce)) return error.NonceUsedOrUnknown;
        const path = request.url[base.len..];
        if (std.mem.eql(u8, path, "/account")) return authority.new_account(request, &signed);
        const account = signed.kid orelse return error.AccountWanted;
        if (std.mem.eql(u8, path, "/order")) return authority.new_order(account, signed.payload);
        return authority.answer_about_order(path, account, signed.payload);
    }

    fn answer_about_order(authority: *Authority, path: []const u8, account: []const u8, payload: []const u8) !Response {
        var parts = std.mem.splitScalar(u8, path[1..], '/');
        const what = parts.next().?;
        const number = try std.fmt.parseInt(usize, parts.next() orelse return error.UnknownUrl, 10);
        const order = &authority.orders.items[number];
        if (!std.mem.eql(u8, order.account, account)) return error.OrderOfAnotherAccount;
        if (std.mem.eql(u8, what, "answer")) return authority.answer_challenge(number, payload);
        if (std.mem.eql(u8, what, "finalize")) return authority.finalize(number, payload);
        if (payload.len != 0) return error.EmptyPayloadWanted;
        if (std.mem.eql(u8, what, "orders")) return authority.show_order(200, number);
        if (std.mem.eql(u8, what, "authorization")) return authority.show_authorization(number);
        if (std.mem.eql(u8, what, "certificate")) return .{ .status = 200, .body = order.chain, .nonce = try authority.make_nonce() };
        return error.UnknownUrl;
    }

    fn new_account(authority: *Authority, request: *const Request, signed: *const signed_request.Signed) !Response {
        for (authority.accounts.items) |account| {
            if (std.mem.eql(u8, account.thumbprint, signed.thumbprint)) return authority.show_account(200, account.url);
        }
        if (std.mem.indexOf(u8, signed.payload, "\"termsOfServiceAgreed\":true") == null) return error.TermsNotAgreed;
        if (authority.new_accounts.take(authority.now)) |until| return authority.refuse_for(until);
        const url = try std.fmt.allocPrint(authority.arena, base ++ "/accounts/{d}", .{authority.accounts.items.len});
        try authority.accounts.append(authority.arena, try signed_request.read_account(authority.arena, request, url));
        return authority.show_account(201, url);
    }

    fn show_account(authority: *Authority, status: u16, url: []const u8) !Response {
        return .{ .status = status, .location = url, .nonce = try authority.make_nonce(), .body = "{\"status\":\"valid\"}" };
    }

    const OrderRequest = struct {
        identifiers: []const struct { type: []const u8, value: []const u8 },
        profile: ?[]const u8 = null,
        replaces: ?[]const u8 = null,
    };

    fn new_order(authority: *Authority, account: []const u8, payload: []const u8) !Response {
        const wanted = try std.json.parseFromSliceLeaky(OrderRequest, authority.arena, payload, .{});
        const name = wanted.identifiers[0].value;
        // Let's Encrypt looks at `replaces` before anything else.
        if (wanted.replaces) |id| if (try authority.refuse_replaces(account, id)) |refusal| return refusal;
        // Let's Encrypt gives a pending order back when the same account asks for the same names.
        for (authority.orders.items, 0..) |order, number| {
            const is_open = order.status == .pending or order.status == .ready;
            if (is_open and std.mem.eql(u8, order.account, account) and std.mem.eql(u8, order.name, name)) return authority.show_order(201, number);
        }
        const is_exempt = if (wanted.replaces) |id| authority.now >= authority.window_start_of(authority.certificates.get(id).?.began_at) else false;
        if (!is_exempt) if (try authority.limit_order(name)) |until| return authority.refuse_for(until);
        try authority.orders.append(authority.arena, .{
            .account = try authority.arena.dupe(u8, account),
            .name = name,
            .replaces = wanted.replaces,
            .is_exempt = is_exempt,
            .token = try std.fmt.allocPrint(authority.arena, "token-{d}", .{authority.orders.items.len}),
        });
        return authority.show_order(201, authority.orders.items.len - 1);
    }

    /// An order that is open replaces its certificate too, also for the program that made it.
    fn refuse_replaces(authority: *Authority, account: []const u8, id: []const u8) !?Response {
        const certificate = authority.certificates.get(id) orelse return try authority.problem(404, "malformed", null);
        if (!std.mem.eql(u8, certificate.account, account)) return try authority.problem(403, "unauthorized", null);
        for (authority.orders.items) |*order| {
            const replaced = order.replaces orelse continue;
            if (order.status != .invalid and std.mem.eql(u8, replaced, id)) return try authority.problem(409, "alreadyReplaced", null);
        }
        return null;
    }

    fn limit_order(authority: *Authority, name: []const u8) !?Time {
        if ((try authority.failures.of(authority.arena, name)).next_use(authority.now)) |until| return until;
        if ((try authority.consecutive_failures.of(authority.arena, name)).next_use(authority.now)) |until| return until;
        if ((try authority.per_domain.of(authority.arena, registered_domain(name))).next_use(authority.now)) |until| return until;
        if ((try authority.per_name_set.of(authority.arena, name)).next_use(authority.now)) |until| return until;
        return authority.new_orders.take(authority.now);
    }

    fn show_order(authority: *Authority, status: u16, number: usize) !Response {
        const order = &authority.orders.items[number];
        const waits = order.status == .processing or order.looks_at > authority.now;
        const certificate = if (order.status == .valid) try std.fmt.allocPrint(authority.arena, ",\"certificate\":\"" ++ base ++ "/certificate/{d}\"", .{number}) else "";
        return .{
            .status = status,
            .nonce = try authority.make_nonce(),
            .location = try std.fmt.allocPrint(authority.arena, base ++ "/orders/{d}", .{number}),
            .retry_after = if (waits) authority.retry_after else null,
            .body = try std.fmt.allocPrint(authority.arena,
                \\{{"status":"{t}","identifiers":[{{"type":"dns","value":"{s}"}}],"authorizations":["{s}/authorization/{d}"],"finalize":"{s}/finalize/{d}"{s}}}
            , .{ order.status, order.name, base, number, base, number, certificate }),
        };
    }

    fn show_authorization(authority: *Authority, number: usize) !Response {
        const order = &authority.orders.items[number];
        const is_wildcard = std.mem.startsWith(u8, order.name, "*.");
        const failure = if (order.authorization_status == .invalid) ",\"error\":{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"the proof is wrong\"}" else "";
        var challenges: std.ArrayList(u8) = .empty;
        for ([_][]const u8{ "http-01", "dns-01", "tls-alpn-01" }) |kind| {
            if (is_wildcard and !std.mem.eql(u8, kind, "dns-01")) continue;
            if (challenges.items.len > 0) try challenges.append(authority.arena, ',');
            try challenges.print(authority.arena,
                \\{{"type":"{s}","url":"{s}/answer/{d}/{s}","status":"{t}","token":"{s}"{s}}}
            , .{ kind, base, number, kind, order.authorization_status, order.token, failure });
        }
        const wildcard = if (is_wildcard) ",\"wildcard\":true" else "";
        const name = if (is_wildcard) order.name[2..] else order.name;
        const retry_after = if (order.looks_at > authority.now) authority.retry_after else null;
        return .{ .status = 200, .retry_after = retry_after, .nonce = try authority.make_nonce(), .body = try std.fmt.allocPrint(authority.arena,
            \\{{"identifier":{{"type":"dns","value":"{s}"}},"status":"{t}","challenges":[{s}]{s}}}
        , .{ name, order.authorization_status, challenges.items, wildcard }) };
    }

    fn answer_challenge(authority: *Authority, number: usize, payload: []const u8) !Response {
        if (!std.mem.eql(u8, payload, "{}")) return error.EmptyObjectWanted;
        authority.proofs_told += 1;
        const order = &authority.orders.items[number];
        if (order.authorization_status != .pending) return authority.problem(400, "malformed", null);
        if (order.looks_at == 0) order.looks_at = authority.now + authority.look_ms;
        return .{ .status = 200, .nonce = try authority.make_nonce(), .body = "{\"status\":\"pending\"}" };
    }

    fn finalize(authority: *Authority, number: usize, payload: []const u8) !Response {
        const order = &authority.orders.items[number];
        if (order.status != .ready) return authority.problem(403, "orderNotReady", null);
        const wanted = try std.json.parseFromSliceLeaky(struct { csr: []const u8 }, authority.arena, payload, .{});
        const public_key = try fake_certificate.read_request(try signed_request.decode(authority.arena, wanted.csr), order.name);
        try authority.expect_new_key(order, public_key);
        order.public_key = public_key.*;
        order.status = .processing;
        order.signs_at = authority.now + authority.sign_ms;
        return authority.show_order(200, number);
    }

    /// A certificate has a key of its own: not the one of an account (RFC 8555 §11.1), and not the one of another order.
    fn expect_new_key(authority: *const Authority, order: *const Order, public_key: *const [64]u8) !void {
        for (authority.accounts.items) |account| if (std.mem.eql(u8, account.point[1..], public_key)) return error.KeyOfAccount;
        for (authority.orders.items) |*other| {
            const other_key = other.public_key orelse continue;
            if (other != order and std.mem.eql(u8, &other_key, public_key)) return error.KeyUsedBefore;
        }
    }

    /// Does what the authority does by itself: looks for proofs, and signs.
    fn advance(authority: *Authority) !void {
        for (authority.orders.items) |*order| {
            if (order.status == .pending and order.looks_at != 0 and order.looks_at <= authority.now) try authority.look(order);
            if (order.status == .processing and order.signs_at <= authority.now) try authority.sign(order);
        }
    }

    fn look(authority: *Authority, order: *Order) !void {
        const is_proved = try authority.finds_proof(order);
        order.authorization_status = if (is_proved) .valid else .invalid;
        order.status = if (is_proved) .ready else .invalid;
        const consecutive = try authority.consecutive_failures.of(authority.arena, order.name);
        if (is_proved) return consecutive.clear();
        _ = consecutive.take(authority.now);
        _ = (try authority.failures.of(authority.arena, order.name)).take(authority.now);
    }

    fn finds_proof(authority: *Authority, order: *const Order) !bool {
        const arena = authority.arena;
        const thumbprint = for (authority.accounts.items) |account| {
            if (std.mem.eql(u8, account.url, order.account)) break account.thumbprint;
        } else unreachable;
        const text = try std.fmt.allocPrint(arena, "{s}.{s}", .{ order.token, thumbprint });
        const file = try std.fmt.allocPrint(arena, "/.well-known/acme-challenge/{s}", .{order.token});
        if (authority.published.get(file)) |content| return std.mem.eql(u8, content, text);
        const name = if (std.mem.startsWith(u8, order.name, "*.")) order.name[2..] else order.name;
        const record = try std.fmt.allocPrint(arena, "_acme-challenge.{s}", .{name});
        const content = authority.published.get(record) orelse return false;
        return std.mem.eql(u8, content, try signed_request.digest(arena, text));
    }

    fn sign(authority: *Authority, order: *Order) !void {
        authority.certificates_made += 1;
        order.chain = try fake_certificate.write_chain(authority.arena, &.{
            .name = order.name,
            .public_key = &order.public_key.?,
            .serial = authority.certificates_made,
            .not_before = authority.now - cigarra.time.hour_ms,
            .not_after = authority.now - cigarra.time.hour_ms + lifetime_ms,
        });
        order.status = .valid;
        try authority.signed_at.append(authority.arena, authority.now);
        const new_id = (try cigarra.certificate.read(order.chain)).id;
        try authority.certificates.put(authority.arena, try authority.arena.dupe(u8, new_id.slice()), .{ .began_at = authority.now, .account = order.account });
        if (order.is_exempt) return;
        _ = (try authority.per_domain.of(authority.arena, registered_domain(order.name))).take(authority.now);
        _ = (try authority.per_name_set.of(authority.arena, order.name)).take(authority.now);
    }

    /// The last two labels. The names of the tests have no longer public suffix.
    fn registered_domain(name: []const u8) []const u8 {
        const last = std.mem.lastIndexOfScalar(u8, name, '.').?;
        const start = std.mem.lastIndexOfScalar(u8, name[0..last], '.') orelse return name;
        return name[start + 1 ..];
    }

    fn make_nonce(authority: *Authority) ![]const u8 {
        authority.nonces_made += 1;
        const nonce = try std.fmt.allocPrint(authority.arena, "nonce-{d}", .{authority.nonces_made});
        try authority.nonces.put(authority.arena, nonce, {});
        return nonce;
    }

    fn refuse_for(authority: *Authority, until: Time) !Response {
        authority.limits_hit += 1;
        return authority.problem(429, "rateLimited", until);
    }

    fn problem(authority: *Authority, status: u16, kind: []const u8, until: ?Time) !Response {
        return .{
            .status = status,
            .nonce = try authority.make_nonce(),
            .retry_after = if (until) |time| try std.fmt.allocPrint(authority.arena, "{d}", .{@divFloor(time - authority.now + 999, 1_000)}) else null,
            .body = try std.fmt.allocPrint(authority.arena, "{{\"type\":\"urn:ietf:params:acme:error:{s}\",\"detail\":\"no\"}}", .{kind}),
        };
    }
};
