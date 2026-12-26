//! The rules of a ledger: who may work, how long a failure waits, and what counts against our own limits.
const std = @import("std");
const limits = @import("../limits.zig");
const time_module = @import("../time.zig");
const stored_record = @import("../storage/stored_record.zig");
const ledger_module = @import("ledger.zig");

const testing = std.testing;
const Ledger = ledger_module.Ledger;
const Holder = ledger_module.Holder;
const decide = ledger_module.decide;
const minute = time_module.minute_ms;
const hour = time_module.hour_ms;
const day = time_module.day_ms;
const start = 1_800_000_000_000;

const mine: Holder = Holder.from("mine") catch unreachable;
const other: Holder = Holder.from("other") catch unreachable;

/// A ledger whose copy has an open order.
fn with_order(now: time_module.Time) !Ledger {
    var ledger: Ledger = .{};
    ledger = ledger.next(&mine);
    ledger.begin_attempt(now);
    try ledger.order.set("https://ca.test/orders/1");
    return ledger;
}

test "a claim stops another copy until it runs out, and not its own" {
    const ledger = try with_order(start);
    try testing.expectEqual(start + 10 * minute, decide(&ledger, &other, start).next_check);
    try testing.expectEqual(.go_on, decide(&ledger, &mine, start));
    try testing.expectEqual(.go_on, decide(&ledger, &other, start + 10 * minute));
    // The copy that wrote the claim had a clock an hour ahead.
    try testing.expectEqual(.go_on, decide(&ledger, &other, start - hour));
}

test "each failure in a row waits longer, up to a day" {
    var ledger: Ledger = .{};
    var now: time_module.Time = start;
    for ([_]time_module.Time{ minute, 10 * minute, 100 * minute, day, day, day }) |wait| {
        ledger.begin_attempt(now);
        try ledger.order.set("https://ca.test/orders/1");
        ledger.fail(&.{ .reason = .challenge_failed }, now);
        try testing.expectEqual(now + wait, decide(&ledger, &mine, now).next_check);
        now += wait;
        try testing.expectEqual(.order, decide(&ledger, &mine, now));
    }
    ledger.finish(&.{ .not_before = now, .not_after = now + 45 * day, .id = .{} });
    try testing.expectEqual(0, ledger.failures);
}

test "a time that the authority gives is kept when it is later than our own" {
    var ledger = try with_order(start);
    ledger.fail(&.{ .reason = .rate_limited, .until = start + 5 * day }, start);
    try testing.expectEqual(start + 5 * day, decide(&ledger, &other, start).next_check);
    ledger = try with_order(start);
    ledger.fail(&.{ .reason = .rate_limited, .until = start + 1 }, start);
    try testing.expectEqual(start + minute, decide(&ledger, &other, start).next_check);
}

test "an order goes on after a failure that did not end it, and for two days at most" {
    for ([_]ledger_module.Work{ .go_on, .order }, [_]time_module.Time{ hour, limits.order_age_ms_max }) |work, age| {
        var ledger = try with_order(start);
        ledger.fail(&.{ .reason = .authority_unavailable }, start + age);
        try testing.expectEqual(work, decide(&ledger, &other, start + age + minute));
    }
    var ledger = try with_order(start);
    ledger.fail(&.{ .reason = .certificate_wrong }, start);
    try testing.expectEqual(.order, decide(&ledger, &other, start + minute));
}

test "no more than 4 orders in 3 hours, and 3 certificates in 7 days" {
    var ledger: Ledger = .{};
    for (0..4) |number| {
        try testing.expectEqual(.order, decide(&ledger, &mine, start + @as(i64, @intCast(number))));
        ledger.begin_attempt(start + @as(i64, @intCast(number)));
        ledger.claimed_until = null;
    }
    try testing.expectEqual(start + 3 * hour, decide(&ledger, &mine, start + 4).next_check);
    try testing.expectEqual(.order, decide(&ledger, &mine, start + 3 * hour));

    ledger = .{};
    for (0..3) |number| {
        const now = start + @as(i64, @intCast(number)) * day;
        ledger.begin_attempt(now);
        try ledger.order.set("https://ca.test/orders/1");
        ledger.save_key(&.{ .len = 1 }, now);
        ledger.fail(&.{ .reason = .certificate_wrong }, now);
    }
    try testing.expectEqual(start + 7 * day, decide(&ledger, &mine, start + 4 * day).next_check);
    try testing.expectEqual(.order, decide(&ledger, &mine, start + 7 * day));
}

test "a certificate is asked about, and then renewed when it is due" {
    var ledger = try with_order(start);
    ledger.finish(&.{ .not_before = start, .not_after = start + 45 * day, .id = try .from("a.b") });
    try testing.expectEqual(1, ledger.current.?);
    try testing.expectEqual(.ask, decide(&ledger, &mine, start));
    ledger.renew_at = start + 30 * day;
    ledger.ask_at = start + day;
    try testing.expectEqual(start + day, decide(&ledger, &mine, start).next_check);
    try testing.expectEqual(.ask, decide(&ledger, &mine, start + day));
    ledger.ask_at = start + 30 * day + hour;
    try testing.expectEqual(start + 30 * day, decide(&ledger, &mine, start + 30 * day - hour).next_check);
    try testing.expectEqual(.order, decide(&ledger, &mine, start + 30 * day));

    try testing.expectEqualStrings("a.b", ledger.replaces().?);
    ledger.begin_attempt(start + 30 * day);
    ledger.fail(&.{ .reason = .replaces_refused }, start + 30 * day);
    try testing.expectEqual(null, ledger.replaces());
}

test "times that a right clock cannot have written stop an order, and nothing else" {
    var ledger = try with_order(start + day);
    ledger.fail(&.{ .reason = .rate_limited, .until = start + 900 * day }, start + day);
    try testing.expectEqual(start + 8 * day, ledger.retry_at.?);
    try testing.expectEqual(.go_on, decide(&ledger, &mine, start - hour));
    ledger.order = .{};
    try testing.expectEqual(.clock_wrong, decide(&ledger, &mine, start - hour));
    // An hour is a difference that two right clocks may have.
    try testing.expectEqual(.order, decide(&ledger, &mine, start + 8 * day));
    ledger.retry_at = null;
    try testing.expectEqual(.order, decide(&ledger, &mine, start + day - hour));
    try testing.expectEqual(.clock_wrong, decide(&ledger, &mine, start + day - hour - 1));

    ledger.finish(&.{ .not_before = start, .not_after = start + 45 * day, .id = .{} });
    ledger.renew_at = start + 30 * day;
    ledger.ask_at = start + 400 * day;
    try testing.expectEqual(.ask, decide(&ledger, &mine, start));
}

test "a person must look with 12 days left, or after 3 failures with no certificate" {
    var ledger = try with_order(start);
    ledger.failures = 2;
    try testing.expect(!ledger_module.needs_person(&ledger, start));
    ledger.failures = 3;
    try testing.expect(ledger_module.needs_person(&ledger, start));
    ledger.finish(&.{ .not_before = start, .not_after = start + 45 * day, .id = .{} });
    try testing.expect(!ledger_module.needs_person(&ledger, start + 33 * day));
    try testing.expect(ledger_module.needs_person(&ledger, start + 33 * day + 1));
}

test "the largest ledger fits in its object, and comes back" {
    var ledger = try with_order(start);
    ledger.save_key(&.{ .len = ledger.key.bytes.len, .bytes = @splat('k') }, start);
    ledger.finish(&.{ .not_before = start, .not_after = start + day, .id = .{ .len = limits.certificate_id_bytes_max, .bytes = @splat('i') } });
    ledger.order = .{ .len = limits.url_bytes_max, .bytes = @splat('u') };
    for (0..limits.proofs_max) |_| ledger.proofs.add(.{ .len = ledger.proofs.texts[0].bytes.len, .bytes = @splat('p') });
    ledger.remove_proofs_at = start;
    ledger.owner = .{ .len = limits.owner_bytes_max, .bytes = @splat('o') };
    ledger.reason = .challenge_not_offered;
    var out: [limits.object_bytes_max]u8 = undefined;
    const body = try stored_record.write(&out, &ledger, .target());
    try testing.expectEqualDeep(ledger, try stored_record.read(Ledger, body, .target()));
}

test "the proof of an order that ended goes before other work, and one that stays does not stop a renewal" {
    var ledger = try with_order(start);
    ledger.save_proof(&try .from("digest"), start);
    try testing.expectEqual(.go_on, decide(&ledger, &mine, start));
    ledger.fail(&.{ .reason = .challenge_failed }, start);
    try testing.expectEqual(.remove_proof, decide(&ledger, &other, start));
    ledger.keep_proof(&try .from("digest"), start);
    try testing.expectEqual(start + minute, decide(&ledger, &mine, start).next_check);
    try testing.expectEqual(.order, decide(&ledger, &mine, start + minute));
    try testing.expectEqual(.remove_proof, decide(&ledger, &mine, start + hour));
    ledger.finish(&.{ .not_before = start, .not_after = start + 45 * day, .id = .{} });
    ledger.renew_at = start + 30 * day;
    ledger.ask_at = start + day;
    try testing.expectEqual(start + hour, decide(&ledger, &mine, start).next_check);
    // No right clock wrote this time.
    ledger.remove_proofs_at = start + 3 * hour;
    try testing.expectEqual(.remove_proof, decide(&ledger, &mine, start));
    ledger.forget_proof(&try .from("digest"));
    try testing.expectEqual(start + day, decide(&ledger, &mine, start).next_check);
}

test "a proof that stays goes behind the others, and the oldest of too many is forgotten" {
    var ledger = try with_order(start);
    for ([_][]const u8{ "a", "b", "c", "d" }) |content| ledger.save_proof(&try .from(content), start);
    ledger.keep_proof(&try .from("a"), start);
    try testing.expectEqualStrings("b", ledger.proofs.slice()[0].slice());
    ledger.save_proof(&try .from("e"), start);
    try testing.expect(!ledger.has_proof(&try .from("b")));
    for ([_][]const u8{ "c", "d", "a", "e" }) |content| try testing.expect(ledger.has_proof(&try .from(content)));
}

test "a proof that could not be one is refused" {
    var ledger = try with_order(start);
    ledger.save_proof(&try .from("token.thumbprint"), start);
    try testing.expect(ledger.is_whole());
    ledger.proofs.add(try .from("../account.a"));
    try testing.expect(!ledger.is_whole());
}
