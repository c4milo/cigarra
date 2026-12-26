//! What an issuance does with one answer of each kind.
const std = @import("std");
const cigarra = @import("cigarra");
const stdx = @import("stdx");
const fake_certificate = @import("fake_certificate.zig");
const program_module = @import("program.zig");

const testing = std.testing;
const Response = cigarra.message.Response;
const start: cigarra.time.Time = 1_800_000_000_000;
const minute = cigarra.time.minute_ms;

/// An issuance that goes on from a saved order, and a clock.
const Desk = struct {
    random: program_module.Random = .{},
    crypto: stdx.crypto.Context = undefined,
    account_key: cigarra.message.Key = .{},
    certificate_key: cigarra.message.Key = .{},
    directory: cigarra.authority.Directory = .{},
    issuance: cigarra.Issuance = undefined,
    now: cigarra.time.Time = start,

    fn init(desk: *Desk, saved_order: ?[]const u8) !void {
        desk.* = .{};
        desk.crypto = desk.random.context();
        try desk.crypto.certificate_request.generate_key(&desk.account_key);
        try desk.crypto.certificate_request.generate_key(&desk.certificate_key);
        try desk.directory.new_nonce.set("https://ca.test/nonce");
        try desk.directory.new_order.set("https://ca.test/order");
        try desk.issuance.init(&.{
            .crypto = &desk.crypto,
            .directory = &desk.directory,
            .account_key = &desk.account_key,
            .account_url = "https://ca.test/accounts/0",
            .agrees_to_terms = false,
            .name = "a.test",
            .challenge = .dns_01,
            .order_url = saved_order,
            .certificate_key = if (saved_order == null) null else &desk.certificate_key,
        });
        try desk.answer("https://ca.test/nonce", .{ .status = 200, .nonce = "n0" });
    }

    /// Waits as the issuance asks, takes its request, and answers it.
    fn answer(desk: *Desk, url: []const u8, response: Response) !void {
        try desk.expect_request(url);
        desk.issuance.received(&response, desk.now);
    }

    fn expect_request(desk: *Desk, url: []const u8) !void {
        const step = desk.issuance.next(desk.now);
        if (step == .wait) {
            desk.now = step.wait;
            return testing.expectEqualStrings(url, desk.issuance.next(desk.now).send.url);
        }
        try testing.expectEqualStrings(url, step.send.url);
    }

    /// Refuses as many nonces of one request as an authority may.
    fn refuse_nonces(desk: *Desk, url: []const u8) !void {
        for (0..cigarra.limits.nonce_tries_max) |_| try desk.answer(url, problem_with(400, "badNonce"));
    }

    fn expect_stop(desk: *Desk, reason: cigarra.issuance.Reason, until: ?cigarra.time.Time) !void {
        const refusal = desk.issuance.next(desk.now).stopped;
        try testing.expectEqual(reason, refusal.reason);
        try testing.expectEqual(until, refusal.until);
    }
};

const order_url = "https://ca.test/orders/0";

fn order_with(comptime status: []const u8) Response {
    return .{ .status = 200, .nonce = "n1", .body = "{\"status\":\"" ++ status ++ "\",\"authorizations\":[\"https://ca.test/z\"],\"finalize\":\"https://ca.test/f\",\"certificate\":\"https://ca.test/c\"}" };
}

fn problem_with(status: u16, comptime kind: []const u8) Response {
    return .{ .status = status, .nonce = "n1", .retry_after = "600", .body = "{\"type\":\"urn:ietf:params:acme:error:" ++ kind ++ "\"}" };
}

test "each refusal has its reason and its time" {
    const cases = [_]struct { response: Response, reason: cigarra.issuance.Reason }{
        .{ .response = problem_with(429, "rateLimited"), .reason = .rate_limited },
        .{ .response = problem_with(429, ""), .reason = .rate_limited },
        .{ .response = problem_with(500, "serverInternal"), .reason = .authority_unwell },
        .{ .response = problem_with(503, ""), .reason = .authority_unwell },
        .{ .response = problem_with(409, "alreadyReplaced"), .reason = .replaces_refused },
        .{ .response = problem_with(400, "accountDoesNotExist"), .reason = .account_refused },
        .{ .response = problem_with(403, "userActionRequired"), .reason = .account_refused },
        .{ .response = problem_with(400, "rejectedIdentifier"), .reason = .request_refused },
        .{ .response = problem_with(400, "invalidProfile"), .reason = .request_refused },
        .{ .response = problem_with(403, "caa"), .reason = .request_refused },
        .{ .response = problem_with(404, "malformed"), .reason = .request_refused },
    };
    for (cases) |case| {
        var desk: Desk = undefined;
        try desk.init(null);
        try desk.answer("https://ca.test/order", case.response);
        try desk.expect_stop(case.reason, desk.now + 10 * minute);
    }
}

test "an order that is gone has ended" {
    for ([_]u16{ 404, 410 }) |status| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        desk.issuance.has_key = false;
        try desk.answer(order_url, problem_with(status, "malformed"));
        try desk.expect_stop(.order_ended, desk.now + 10 * minute);
    }
}

test "an order with a key may have a certificate, so only the order itself ends it" {
    const html: Response = .{ .status = 403, .nonce = "n1", .body = "<html>Forbidden</html>" };
    for ([_]Response{ html, .{ .status = 302 }, .{ .status = 404 }, problem_with(404, "malformed"), problem_with(403, "unauthorized") }) |response| {
        for ([_][]const u8{ order_url, "https://ca.test/c" }) |url| {
            var desk: Desk = undefined;
            try desk.init(order_url);
            if (!std.mem.eql(u8, url, order_url)) try desk.answer(order_url, order_with("valid"));
            try desk.answer(url, response);
            try testing.expectEqual(.authority_unwell, desk.issuance.next(desk.now).stopped.reason);
        }
    }
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.answer(order_url, order_with("invalid"));
    try desk.expect_stop(.order_ended, null);
}

test "a refused nonce says nothing about the order" {
    for ([_]u16{ 403, 404, 429 }, [_]cigarra.issuance.Reason{ .authority_unwell, .authority_unwell, .rate_limited }) |status, reason| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        try desk.answer(order_url, .{ .status = 200, .body = order_with("valid").body });
        try desk.answer("https://ca.test/nonce", .{ .status = status });
        try desk.expect_stop(reason, null);
    }
}

test "only the authority itself refuses the certificate to replace" {
    const cases = [_]struct { response: Response, reason: cigarra.issuance.Reason }{
        .{ .response = problem_with(404, "malformed"), .reason = .replaces_refused },
        .{ .response = problem_with(403, "unauthorized"), .reason = .replaces_refused },
        .{ .response = problem_with(400, "rejectedIdentifier"), .reason = .request_refused },
        .{ .response = .{ .status = 403, .retry_after = "600", .body = "<html>" }, .reason = .authority_unwell },
    };
    for (cases) |case| {
        var desk: Desk = undefined;
        try desk.init(null);
        desk.issuance.options.replaces = "a.b";
        try desk.answer("https://ca.test/order", case.response);
        try desk.expect_stop(case.reason, desk.now + 10 * minute);
    }
}

test "an order at another host is not saved" {
    var desk: Desk = undefined;
    try desk.init(null);
    var response = order_with("pending");
    response.location = "https://b.test/orders/0";
    try desk.answer("https://ca.test/order", response);
    try desk.expect_stop(.authority_unwell, null);
}

test "a finalize that leaves the order ready is not repeated at once" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    var finalized: usize = 0;
    while (desk.issuance.state != .stopped) : (finalized += 1) {
        try testing.expect(finalized <= cigarra.limits.polls_max);
        try desk.answer(order_url, order_with("ready"));
        const asked_at = desk.now;
        try desk.answer("https://ca.test/f", order_with("ready"));
        if (desk.issuance.state == .order_read) try testing.expect(desk.issuance.quiet_until - asked_at >= cigarra.limits.poll_wait_ms_min);
    }
    try desk.expect_stop(.slow, null);
}

test "a clock that goes back does not make a wait longer" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.answer(order_url, order_with("processing"));
    try testing.expect(desk.issuance.next(desk.now - 5 * minute + 2_000) == .wait);
    try testing.expectEqualStrings(order_url, desk.issuance.next(desk.now - cigarra.time.day_ms).send.url);
}

test "a file that is no chain of at most 8 certificates is not the certificate" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for ([_]struct { before: []const u8 = "", pairs: usize = 1, is_right: bool = false }{
        .{ .pairs = 4, .is_right = true },
        .{ .before = "Issuer: \"CA\"\r\n", .is_right = true },
        .{ .pairs = 5 },
        .{ .before = "x" ** cigarra.limits.chain_bytes_max },
        .{ .before = "Issuer: \xff\n" },
        .{ .before = "Issuer: \x01\n" },
        .{ .pairs = 0 },
    }) |case| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        const chain = try fake_certificate.write_chain(arena.allocator(), &.{ .name = "a.test", .public_key = &desk.certificate_key.public_key, .serial = 1, .not_before = start, .not_after = start + cigarra.time.day_ms });
        var file: std.ArrayList(u8) = .empty;
        try file.appendSlice(arena.allocator(), case.before);
        for (0..case.pairs) |_| try file.appendSlice(arena.allocator(), chain);
        try desk.answer(order_url, order_with("valid"));
        try desk.answer("https://ca.test/c", .{ .status = 200, .body = file.items });
        if (case.is_right) try testing.expectEqualStrings(file.items, desk.issuance.next(desk.now).done.chain) else try desk.expect_stop(.authority_unwell, null);
    }
}

test "a new order whose answer is lost is not sent again" {
    var desk: Desk = undefined;
    try desk.init(null);
    try desk.expect_request("https://ca.test/order");
    desk.issuance.lost(desk.now);
    try desk.expect_stop(.authority_unwell, null);
}

test "after a lost finalize, the issuance looks at the order" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.answer(order_url, order_with("ready"));
    try desk.expect_request("https://ca.test/f");
    desk.issuance.lost(desk.now);
    try desk.answer("https://ca.test/nonce", .{ .status = 200, .nonce = "n2" });
    try desk.answer(order_url, order_with("processing"));
    try desk.answer(order_url, order_with("valid"));
    try desk.expect_request("https://ca.test/c");
}

test "an order that is not ready is read again, and not finalized again" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.answer(order_url, order_with("ready"));
    var not_ready = problem_with(403, "orderNotReady");
    not_ready.retry_after = "7";
    try desk.answer("https://ca.test/f", not_ready);
    const asked_at = desk.now;
    try desk.expect_request(order_url);
    try testing.expectEqual(asked_at + 7_000, desk.now);
}

test "a wait for the authority grows, and it ends" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.answer(order_url, order_with("processing"));
    var last = desk.now;
    for (1..cigarra.limits.polls_max + 1) |number| {
        try desk.answer(order_url, order_with("processing"));
        const doublings: u6 = @intCast(@min(number - 1, 10));
        try testing.expectEqual(@min(@as(i64, cigarra.limits.poll_wait_ms_min) << doublings, cigarra.limits.poll_wait_ms_max), desk.now - last);
        last = desk.now;
    }
    try desk.expect_stop(.slow, null);
}

test "a wait that is too long stops the issuance, with its time" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    var processing = order_with("processing");
    processing.retry_after = "301";
    try desk.answer(order_url, processing);
    try desk.expect_stop(.slow, desk.now + 301_000);
}

test "a nonce is sent once, and the authority may refuse three" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.refuse_nonces(order_url);
    try desk.answer(order_url, problem_with(400, "badNonce"));
    try desk.expect_stop(.authority_unwell, desk.now + 10 * minute);
}

test "the refused nonces of one request do not count for the next one" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.refuse_nonces(order_url);
    try desk.answer(order_url, order_with("ready"));
    // The order has moved on, so the issuance reads it again.
    try desk.refuse_nonces("https://ca.test/f");
    var not_ready = problem_with(403, "orderNotReady");
    not_ready.retry_after = null;
    try desk.answer("https://ca.test/f", not_ready);
    try desk.refuse_nonces(order_url);
    try desk.expect_request(order_url);
    desk.issuance.lost(desk.now);
    try desk.answer("https://ca.test/nonce", .{ .status = 200, .nonce = "n2" });
    try desk.refuse_nonces(order_url);
    try desk.expect_request(order_url);
}

test "requests keep their distance" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    const last = desk.now;
    try testing.expectEqual(last + cigarra.limits.request_gap_ms, desk.issuance.next(desk.now).wait);
}

test "only the certificate that the program asked for is taken" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const Case = struct { name: []const u8 = "a.test", from: i64 = 0, days: i64 = 45, is_other_key: bool = false, reason: ?cigarra.issuance.Reason = .certificate_wrong };
    const day = cigarra.time.day_ms;
    for ([_]Case{
        .{ .reason = null },
        .{ .from = 4 * minute, .reason = null },
        .{ .name = "b.test" },
        .{ .name = "*.a.test" },
        .{ .is_other_key = true },
        .{ .from = day, .reason = .clock_wrong },
        .{ .from = -46 * day, .reason = .clock_wrong },
    }) |case| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        try desk.answer(order_url, order_with("valid"));
        const key = if (case.is_other_key) &desk.account_key else &desk.certificate_key;
        const chain = try fake_certificate.write_chain(arena.allocator(), &.{ .name = case.name, .public_key = &key.public_key, .serial = 1, .not_before = start + case.from, .not_after = start + case.from + case.days * day });
        try desk.answer("https://ca.test/c", .{ .status = 200, .body = chain });
        if (case.reason) |reason| try desk.expect_stop(reason, null) else try testing.expectEqualStrings(chain, desk.issuance.next(desk.now).done.chain);
    }
}
