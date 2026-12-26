//! What the RFCs ask of an ACME client, for the rules that no other test names. docs/conformance.md lists each rule
//! with its test.
const std = @import("std");
const cigarra = @import("cigarra");
const desk_module = @import("desk.zig");
const fake_certificate = @import("fake_certificate.zig");
const signed_request = @import("signed_request.zig");

const testing = std.testing;
const Desk = desk_module.Desk;
const Response = cigarra.message.Response;
const Url = []const u8;
const order_url = desk_module.order_url;
const order_with = desk_module.order_with;
const nonce_url = "https://ca.test/nonce";
const start = desk_module.start;

/// The forms of a URL that a client could change before it sends the URL.
const url_shapes = [_]Url{
    "https://ca.test/x/1?a=b&c=%20",
    "https://ca.test/x%2F1",
    "https://ca.test/x%201",
    "https://ca.test/%7Ex",
    "https://ca.test/x%2f1",
    "https://ca.test/x/../1",
};

test "RFC 8555 §6.2 and §6.4: the kid and the url are the exact strings that the authority gave" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for (url_shapes) |url| {
        var desk: Desk = undefined;
        try desk.begin_with_nonce(&.{ .account_url = null });
        try desk.answer("https://ca.test/account", .{ .status = 201, .nonce = "n1", .location = url });
        try testing.expectEqualStrings(url, desk.issuance.next(desk.now).save_account);
        desk.issuance.saved();
        var response = order_with("pending");
        response.location = url;
        const sent_order = try signed_request.read_header(arena.allocator(), &try desk.take_request());
        try testing.expectEqualStrings(url, sent_order.kid.?);
        desk.issuance.received(&response, desk.now);
        try testing.expectEqualStrings(url, desk.issuance.next(desk.now).save_order);

        try desk.init(url);
        const request = try desk.take_request();
        try testing.expectEqualStrings(url, request.url);
        try testing.expectEqualStrings(url, (try signed_request.read_header(arena.allocator(), &request)).url);
    }
}

test "RFC 9110 §10.2.2: a relative location is one of the authority" {
    var desk: Desk = undefined;
    try desk.begin_with_nonce(&.{ .account_url = null });
    try desk.answer("https://ca.test/account", .{ .status = 201, .nonce = "n1", .location = "/accounts/7" });
    try testing.expectEqualStrings("https://ca.test/accounts/7", desk.issuance.next(desk.now).save_account);
    desk.issuance.saved();
    var response = order_with("pending");
    response.location = "/orders/7?a=%2F";
    try desk.answer("https://ca.test/order", response);
    try testing.expectEqualStrings("https://ca.test/orders/7?a=%2F", desk.issuance.next(desk.now).save_order);

    // It is on the host that answered, and an account on another host than the orders is not taken.
    try desk.begin_with_nonce(&.{ .account_url = null });
    try desk.directory.new_account.set("https://accounts.test/new");
    try desk.answer("https://accounts.test/new", .{ .status = 201, .nonce = "n1", .location = "/accounts/7" });
    try desk.expect_stop(.authority_unavailable, null);
}

test "RFC 8555 §7.3 and §7.4: an account or an order with no location is no answer" {
    for ([_]?Url{ null, "https://ca.test/accounts/0" }, [_]Url{ "https://ca.test/account", "https://ca.test/order" }) |account_url, url| {
        var desk: Desk = undefined;
        try desk.begin_with_nonce(&.{ .account_url = account_url });
        try desk.answer(url, order_with("pending"));
        try desk.expect_stop(.authority_unavailable, null);
    }
}

test "RFC 8555 §6.5.1: a nonce that is not base64url is ignored" {
    for ([_]Url{ "", "a b", "a=", "a+/", "n\x7f" }) |nonce| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        var response = order_with("ready");
        response.nonce = nonce;
        try desk.answer(order_url, response);
        // The next request needs a new one.
        try desk.expect_request(nonce_url);
    }
}

test "RFC 8555 §6.5: a request that is sent again has the nonce of the refusal" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var desk: Desk = undefined;
    try desk.init(order_url);
    var refusal = desk_module.problem_with(400, "badNonce");
    refusal.nonce = "from-the-refusal";
    try desk.answer(order_url, refusal);
    const request = try desk.take_request();
    try testing.expectEqualStrings("from-the-refusal", (try signed_request.read_header(arena.allocator(), &request)).nonce);
}

test "RFC 8555 §7.3.4: an account that the person must make first is said before a request" {
    var desk: Desk = undefined;
    try desk.begin(&.{ .account_url = null, .needs_external_account = true });
    try desk.expect_stop(.account_refused, null);
    // An account that is there needs no other one.
    try desk.begin(&.{ .needs_external_account = true });
    try desk.expect_request(nonce_url);
}

test "draft-ietf-acme-profiles-03 §4: a profile that the directory does not list is not asked for" {
    var desk: Desk = undefined;
    try desk.begin(&.{ .profile = "tlsserver" });
    try desk.expect_stop(.request_refused, null);
    // An order that is open has its profile already.
    try desk.begin(&.{ .profile = "tlsserver", .saved_order = order_url });
    try desk.expect_request(nonce_url);
}

test "RFC 8555 §7.4: an order that is ready from the start needs no proof" {
    var desk: Desk = undefined;
    try desk.init(null);
    var response = order_with("ready");
    response.location = order_url;
    try desk.answer("https://ca.test/order", response);
    try testing.expectEqualStrings(order_url, desk.issuance.next(desk.now).save_order);
    desk.issuance.saved();
    try testing.expect(desk.issuance.next(desk.now) == .save_key);
    desk.issuance.saved();
    try desk.expect_request("https://ca.test/f");
}

test "RFC 8555 §7.1.4 and §7.5: of two challenges of one kind, one is answered, with its own token" {
    const authorization =
        \\{"identifier":{"type":"dns","value":"a.test"},"status":"pending","challenges":[
        \\{"type":"unknown-99","url":"https://ca.test/c/0","status":"pending"},
        \\{"type":"dns-01","url":"https://ca.test/c/1","status":"pending","token":"token-1"},
        \\{"type":"dns-01","url":"https://ca.test/c/2","status":"pending","token":"token-2"}]}
    ;
    var desk: Desk = undefined;
    try desk.init(order_url);
    try desk.answer(order_url, order_with("pending"));
    try desk.answer("https://ca.test/z", .{ .status = 200, .nonce = "n1", .body = authorization });
    const token = try cigarra.challenge.read_token("token-1");
    const expected: cigarra.challenge.Proof = .init(&desk.crypto, &desk.account_key, .dns_01, "a.test", &token);
    try testing.expectEqualStrings(expected.content.slice(), desk.issuance.next(desk.now).publish.content.slice());
    desk.issuance.published();
    try desk.expect_request("https://ca.test/c/1");
}

test "RFC 8555 §7.1.6: a status of no RFC is no answer" {
    for ([_]Response{ order_with("paused"), order_with("PENDING") }) |response| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        try desk.answer(order_url, response);
        try desk.expect_stop(.authority_unavailable, null);
    }
}

test "RFC 8555 §7.1.6: an authorization that ended, ends the order" {
    inline for (.{ "deactivated", "expired", "revoked" }) |status| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        try desk.answer(order_url, order_with("pending"));
        const body = "{\"identifier\":{\"type\":\"dns\",\"value\":\"a.test\"},\"status\":\"" ++ status ++ "\",\"challenges\":[]}";
        try desk.answer("https://ca.test/z", .{ .status = 200, .nonce = "n1", .body = body });
        try desk.expect_stop(.order_ended, null);
    }
}

test "RFC 9110 §10.2.3: a date to try again is waited for" {
    var desk: Desk = undefined;
    try desk.init(order_url);
    var response = order_with("processing");
    // `start` is Fri, 15 Jan 2027 08:00:00 GMT.
    response.retry_after = "Fri, 15 Jan 2027 08:01:30 GMT";
    try desk.answer(order_url, response);
    try desk.expect_request(order_url);
    try testing.expectEqual(start + 90 * cigarra.time.second_ms, desk.now);
}

/// The answer to a download, and what it holds.
fn expect_download(file: Url, desk: *Desk, is_right: bool) !void {
    try desk.answer(order_url, order_with("valid"));
    try desk.answer("https://ca.test/c", .{ .status = 200, .body = file });
    if (!is_right) return desk.expect_stop(.authority_unavailable, null);
    const step = desk.issuance.next(desk.now);
    if (step != .done) return error.ChainRefused;
    try testing.expectEqualStrings(file, step.done.chain);
}

test "RFC 7468 §2 and RFC 8555 §9.1: the chain is taken as servers write it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const end = "-----END CERTIFICATE-----\n";
    for ([_][2]Url{ .{ "\n", "\r\n" }, .{ end, end ++ "\n\n" } }) |change| {
        var desk: Desk = undefined;
        try desk.init(order_url);
        const chain = try write_chain(arena.allocator(), &desk);
        try expect_download(try std.mem.replaceOwned(u8, arena.allocator(), chain, change[0], change[1]), &desk, true);
    }
}

test "RFC 8555 §11.4: a chain that holds anything but certificates is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    for ([_]Url{ "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY", "PUBLIC KEY", "X509 CRL" }) |label| {
        for ([_]bool{ true, false }) |is_first| {
            var desk: Desk = undefined;
            try desk.init(order_url);
            const chain = try write_chain(arena.allocator(), &desk);
            const other = try std.fmt.allocPrint(arena.allocator(), "-----BEGIN {s}-----\nMAA=\n-----END {s}-----\n", .{ label, label });
            const parts: [2]Url = if (is_first) .{ other, chain } else .{ chain, other };
            try expect_download(try std.mem.concat(arena.allocator(), u8, &parts), &desk, false);
        }
    }
}

fn write_chain(arena: std.mem.Allocator, desk: *const Desk) !Url {
    return fake_certificate.write_chain(arena, &.{ .name = "a.test", .public_key = &desk.certificate_key.public_key, .serial = 1, .not_before = start, .not_after = start + cigarra.time.day_ms });
}
