//! When to renew. The authority gives a window (RFC 9773), and the library picks one time in it and keeps it.
//! When the authority gives none, a certificate is renewed once a third of its lifetime is left.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const json_walk = @import("../json_walk.zig");
const message = @import("../message.zig");
const time_module = @import("../time.zig");
const Certificate = @import("../certificate/certificate_chain.zig").Certificate;
const Directory = @import("../authority/authority_directory.zig").Directory;

const Time = time_module.Time;

pub const Window = struct { start: Time, end: Time };

/// What a program saves about the renewal of a certificate.
pub const Plan = struct {
    /// When to renew.
    renew_at: Time,
    /// When to ask the authority again.
    ask_at: Time,

    pub fn is_due(plan: *const Plan, now: Time) bool {
        return now >= plan.renew_at;
    }
};

/// The URL to ask, in `out`. Null when the authority has no such service, or the certificate has no
/// identifier.
pub fn write_url(out: *message.Url, directory: *const Directory, certificate: *const Certificate) ?[]const u8 {
    if (directory.renewal_info.is_empty() or certificate.id.is_empty()) return null;
    const url = std.fmt.bufPrint(&out.bytes, "{s}/{s}", .{ directory.renewal_info.slice(), certificate.id.slice() }) catch return null;
    out.len = url.len;
    return url;
}

/// Makes the plan from the answer of the authority. `answer` is null when none came. `last` is the plan that is
/// saved: its time stays while the window still holds it, so that each copy of a program keeps to one time.
pub fn make(certificate: *const Certificate, answer: ?*const message.Response, last: ?Plan, random: u64, now: Time, features: stdx.platform.CpuFeatures) Plan {
    const ask_at = now + wait_before_next(answer, now);
    const window = if (answer) |response| read_window(response, features) else null;
    if (window) |found| return .{ .renew_at = @min(pick(found, last, random), latest(certificate)), .ask_at = ask_at };
    // One lost answer does not move a time that the authority gave before.
    if (last) |plan| return .{ .renew_at = @min(plan.renew_at, fallback(certificate)), .ask_at = ask_at };
    return .{ .renew_at = fallback(certificate), .ask_at = ask_at };
}

fn pick(window: Window, last: ?Plan, random: u64) Time {
    if (last) |plan| if (plan.renew_at >= window.start and plan.renew_at <= window.end) return plan.renew_at;
    const length: u64 = @intCast(window.end - window.start);
    // The product of a random number and a length, over 2^64, is even enough and needs no loop.
    return window.start + @as(Time, @intCast((@as(u128, random) * length) >> 64));
}

/// The page where the authority explains its window, for a person (RFC 9773 §4.2). Empty when it names none.
pub fn read_explanation(response: *const message.Response, features: stdx.platform.CpuFeatures) message.Url {
    std.debug.assert(response.is_success());
    var strings: [limits.response_bytes_max]u8 = undefined;
    const member = stdx.encoding.json.find_member(response.body, "explanationURL", &strings, features) catch return .{};
    const page = member orelse return .{};
    return if (page == .string) message.read_url(page.string) catch .{} else .{};
}

/// When too little of the lifetime is left, so that a person must look.
pub fn alarm_time(certificate: *const Certificate) Time {
    const lifetime = certificate.not_after - certificate.not_before;
    return certificate.not_after - @divFloor(lifetime * limits.alarm_lifetime_numerator, limits.alarm_lifetime_divisor);
}

/// A window that ends with the certificate, or after it, would leave no time for a failure. So the renewal starts
/// before the alarm, halfway from the time that the library picks by itself.
fn latest(certificate: *const Certificate) Time {
    const alarm = alarm_time(certificate);
    return alarm - @divFloor(alarm - fallback(certificate), 2);
}

fn fallback(certificate: *const Certificate) Time {
    return certificate.not_after - @divFloor(certificate.not_after - certificate.not_before, limits.renewal_lifetime_divisor);
}

fn wait_before_next(answer: ?*const message.Response, now: Time) Time {
    const text = (answer orelse return limits.renewal_check_ms_default).retry_after orelse return limits.renewal_check_ms_default;
    const at = time_module.from_retry_after(text, now) orelse return limits.renewal_check_ms_default;
    return std.math.clamp(at - now, limits.renewal_check_ms_min, limits.renewal_check_ms_max);
}

/// Null when the answer has no window with a start before its end (RFC 9773 §4.2).
fn read_window(response: *const message.Response, features: stdx.platform.CpuFeatures) ?Window {
    if (!response.is_success()) return null;
    var ends: Ends = .{};
    var strings: [limits.response_bytes_max]u8 = undefined;
    var walk: json_walk.Walk = .init(response.body, &strings, features);
    while (walk.next() catch return null) |item| {
        ends.take(item) catch return null;
    }
    const window: Window = .{ .start = ends.start orelse return null, .end = ends.end orelse return null };
    return if (window.start < window.end) window else null;
}

const Ends = struct {
    start: ?Time = null,
    end: ?Time = null,

    fn take(ends: *Ends, item: json_walk.Item) error{NotATime}!void {
        if (item.value != .string) return;
        if (std.mem.eql(u8, item.path, "suggestedWindow.start")) ends.start = try time_module.from_rfc3339(item.value.string);
        if (std.mem.eql(u8, item.path, "suggestedWindow.end")) ends.end = try time_module.from_rfc3339(item.value.string);
    }
};

const testing = std.testing;
const day = time_module.day_ms;
/// A certificate of 45 days.
const certificate_45: Certificate = .{ .not_before = 0, .not_after = 45 * day, .id = .{} };

fn answer_with(comptime start: []const u8, comptime end: []const u8) message.Response {
    return .{ .status = 200, .retry_after = "21600", .body = "{\"suggestedWindow\":{\"start\":\"" ++ start ++ "\",\"end\":\"" ++ end ++ "\"}}" };
}

test "the time is in the window, and stays until the window moves" {
    const answer = answer_with("1970-01-30T00:00:00Z", "1970-02-01T00:00:00Z");
    const first = make(&certificate_45, &answer, null, 0, 0, .target());
    try testing.expectEqual(29 * day, first.renew_at);
    const last = make(&certificate_45, &answer, null, std.math.maxInt(u64), 0, .target());
    try testing.expectEqual(31 * day - 1, last.renew_at);
    try testing.expectEqual(first.renew_at, make(&certificate_45, &answer, first, std.math.maxInt(u64), 0, .target()).renew_at);
    // The authority revokes the certificate, and asks for a renewal now.
    const past = answer_with("1970-01-02T00:00:00Z", "1970-01-03T00:00:00Z");
    const moved = make(&certificate_45, &past, first, 0, 5 * day, .target());
    try testing.expectEqual(day, moved.renew_at);
    try testing.expect(moved.is_due(5 * day));
}

test "a window that comes too late does not" {
    const late = answer_with("1970-02-20T00:00:00Z", "1970-02-22T00:00:00Z");
    const plan = make(&certificate_45, &late, null, 0, 0, .target());
    try testing.expectEqual(31 * day + day / 2, plan.renew_at);
    try testing.expectEqual(31 * day + day / 2, make(&certificate_45, &late, plan, 9, 0, .target()).renew_at);
}

test "with no window, a third of the lifetime is left" {
    const bad = answer_with("1970-02-01T00:00:00Z", "1970-01-30T00:00:00Z");
    try testing.expectEqual(30 * day, make(&certificate_45, null, null, 7, 0, .target()).renew_at);
    try testing.expectEqual(30 * day, make(&certificate_45, &bad, null, 7, 0, .target()).renew_at);
    try testing.expectEqual(30 * day, make(&certificate_45, &.{ .status = 404 }, null, 7, 0, .target()).renew_at);
    // A lost answer keeps an earlier time of the authority, and never a later one.
    try testing.expectEqual(3 * day, make(&certificate_45, null, .{ .renew_at = 3 * day, .ask_at = 0 }, 7, 0, .target()).renew_at);
    try testing.expectEqual(30 * day, make(&certificate_45, null, .{ .renew_at = 44 * day, .ask_at = 0 }, 7, 0, .target()).renew_at);
}

test "the authority says when to ask again, from a minute to a day" {
    var answer = answer_with("1970-01-30T00:00:00Z", "1970-02-01T00:00:00Z");
    for ([_]struct { retry_after: ?[]const u8, wait: Time }{
        .{ .retry_after = "21600", .wait = 6 * time_module.hour_ms },
        .{ .retry_after = "3600", .wait = time_module.hour_ms },
        .{ .retry_after = "Thu, 01 Jan 1970 02:00:00 GMT", .wait = 2 * time_module.hour_ms },
        .{ .retry_after = "0", .wait = time_module.minute_ms },
        .{ .retry_after = "9999999", .wait = day },
        .{ .retry_after = "soon", .wait = 6 * time_module.hour_ms },
        .{ .retry_after = null, .wait = 6 * time_module.hour_ms },
    }) |case| {
        answer.retry_after = case.retry_after;
        try testing.expectEqual(case.wait, make(&certificate_45, &answer, null, 0, 0, .target()).ask_at);
    }
    try testing.expectEqual(6 * time_module.hour_ms, make(&certificate_45, null, null, 0, 0, .target()).ask_at);
}

test "the page that explains a window is a URL, or there is none" {
    for ([_]struct { body: []const u8, page: []const u8 = "" }{
        .{ .body = "{\"explanationURL\":\"https://a.test/why\"}", .page = "https://a.test/why" },
        .{ .body = "{\"explanationURL\":\"javascript:alert(1)\"}" },
        .{ .body = "{\"explanationURL\":1}" },
        .{ .body = "{}" },
        .{ .body = "<html>" },
    }) |case| {
        const page = read_explanation(&.{ .status = 200, .body = case.body }, .target());
        try testing.expectEqualStrings(case.page, page.slice());
    }
}

test "the URL of a question needs a service and an identifier" {
    var url: message.Url = .{};
    var certificate = certificate_45;
    var directory: Directory = .{};
    try testing.expectEqual(null, write_url(&url, &directory, &certificate));
    try directory.renewal_info.set("https://ca.test/renewal");
    try testing.expectEqual(null, write_url(&url, &directory, &certificate));
    try certificate.id.set("a.b");
    try testing.expectEqualStrings("https://ca.test/renewal/a.b", write_url(&url, &directory, &certificate).?);
}
