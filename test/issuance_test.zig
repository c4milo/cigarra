//! An issuance when all goes well, and when the authority says no.
const std = @import("std");
const cigarra = @import("cigarra");
const Authority = @import("authority.zig").Authority;
const authority_module = @import("authority.zig");
const program_module = @import("program.zig");

const testing = std.testing;
const start = 1_800_000_000_000;

fn expect_certificate(end: program_module.Program.End, name: []const u8, now: cigarra.time.Time) !void {
    if (end != .done) {
        if (end == .stopped) std.debug.print("stopped: {t} {s}\n", .{ end.stopped.reason, end.stopped.problem.type_name.slice() });
        return error.NoCertificate;
    }
    const certificate = try cigarra.certificate.check(end.done.chain, end.done.key, name, now);
    try testing.expectEqualStrings(certificate.id.slice(), end.done.certificate.id.slice());
    try testing.expectEqual(authority_module.lifetime_ms, certificate.not_after - certificate.not_before);
}

test "a program gets a certificate with each kind of challenge" {
    const cases = [_]struct { name: []const u8, challenge: cigarra.challenge.Kind }{
        .{ .name = "a.example.test", .challenge = .dns_01 },
        .{ .name = "*.example.test", .challenge = .dns_01 },
        .{ .name = "a.example.test", .challenge = .http_01 },
    };
    for (cases) |case| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        var random: program_module.Random = .{};
        const crypto = random.context();
        var authority: Authority = .{ .arena = arena.allocator(), .now = start };
        var program: program_module.Program = undefined;
        try program.init(&authority, &crypto);
        program.name = case.name;
        program.challenge = case.challenge;
        try expect_certificate(try program.run(), case.name, authority.now);
        try testing.expectEqual(1, authority.certificates_made);
        try testing.expectEqual(0, authority.limits_hit);
        // A nonce, the account, the order, the authorization three times or fewer, the challenge, the order twice
        // or fewer, the finalize, the order and the certificate.
        try testing.expect(authority.handled <= 13);
        // The place of the other kind stays empty.
        try testing.expectEqual(1, authority.published.count());
    }
}

test "an issuance for a name or an account that cannot be is refused before a request" {
    var random: program_module.Random = .{};
    const crypto = random.context();
    var key: cigarra.message.Key = .{};
    try crypto.certificate_request.generate_key(&key);
    var directory: cigarra.authority.Directory = .{};
    try directory.new_order.set("https://ca.test/order");
    var options: cigarra.issuance.Options = .{ .crypto = &crypto, .directory = &directory, .account_key = &key, .agrees_to_terms = true, .name = "A.test", .challenge = .http_01 };
    var issuance: cigarra.Issuance = undefined;
    try testing.expectError(error.NameInvalid, issuance.init(&options));
    options.name = "*.a.test";
    try testing.expectError(error.WildcardNeedsDns, issuance.init(&options));
    options.name = "a.test";
    options.agrees_to_terms = false;
    try testing.expectError(error.TermsNotAgreed, issuance.init(&options));
    options.account_url = "https://ca.test/accounts/0";
    try issuance.init(&options);
    // A request to another host would come from whoever can write to the storage.
    options.order_url = "https://b.test/orders/0";
    try testing.expectError(error.UrlInvalid, issuance.init(&options));
}

test "a wrong proof stops the issuance, and its order is never used again" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var random: program_module.Random = .{};
    const crypto = random.context();
    var authority: Authority = .{ .arena = arena.allocator(), .now = start };
    var program: program_module.Program = undefined;
    try program.init(&authority, &crypto);
    program.is_careless = true;
    const first = try program.run();
    try testing.expectEqual(cigarra.issuance.Reason.challenge_failed, first.stopped.reason);
    try testing.expectEqualStrings("the proof is wrong", first.stopped.problem.detail.slice());
    // The next copy reads the order that is saved, and learns that it has ended.
    program.is_careless = false;
    try testing.expectEqual(cigarra.issuance.Reason.order_ended, (try program.run()).stopped.reason);
    program.saved.order_url = null;
    program.saved.certificate_key = null;
    try expect_certificate(try program.run(), program.name, authority.now);
}

test "an order whose key is lost is not finalized twice" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var random: program_module.Random = .{};
    const crypto = random.context();
    var authority: Authority = .{ .arena = arena.allocator(), .now = start };
    var program: program_module.Program = undefined;
    try program.init(&authority, &crypto);
    try expect_certificate(try program.run(), program.name, authority.now);
    program.saved.certificate_key = null;
    try testing.expectEqual(cigarra.issuance.Reason.key_missing, (try program.run()).stopped.reason);
    // Another key is not the key of the certificate.
    program.saved.certificate_key = program.account_key;
    try testing.expectEqual(cigarra.issuance.Reason.certificate_wrong, (try program.run()).stopped.reason);
}

test "a certificate is renewed at the authority's word, and only once" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var random: program_module.Random = .{};
    const crypto = random.context();
    var authority: Authority = .{ .arena = arena.allocator(), .now = start };
    var program: program_module.Program = undefined;
    try program.init(&authority, &crypto);
    const first = try program.run();
    try expect_certificate(first, program.name, authority.now);
    // Only a renewal in the window that the authority gave counts against no limit.
    authority.wants_renewals_now = true;
    program.replaces = try arena.allocator().dupe(u8, first.done.certificate.id.slice());
    for ([_]bool{ true, false }) |is_first_renewal| {
        program.saved.order_url = null;
        program.saved.certificate_key = null;
        const end = try program.run();
        if (is_first_renewal) try expect_certificate(end, program.name, authority.now);
        if (!is_first_renewal) try testing.expectEqual(cigarra.issuance.Reason.replaces_refused, end.stopped.reason);
    }
    // The renewal counted against no limit.
    try testing.expectEqual(start + 7 * cigarra.time.day_ms / 5, @divFloor((try authority.per_name_set.of(arena.allocator(), program.name)).full_at, 60_000) * 60_000 + @mod(start, 60_000));
}
