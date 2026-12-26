//! Times, as milliseconds since 1970 in UTC. The library reads no clock: the program gives each time.
const std = @import("std");

pub const Time = i64;

pub const second_ms = 1_000;
/// The nanoseconds of a millisecond, for the clock that measures how long a wait took.
pub const ms_ns = 1_000_000;
pub const minute_ms = 60 * second_ms;
pub const hour_ms = 60 * minute_ms;
pub const day_ms = 24 * hour_ms;

pub const Fields = struct { year: u16, month: u8, day: u8, hour: u8 = 0, minute: u8 = 0, second: u8 = 0 };

/// The time of a date and an hour in UTC. Null when there is no such date.
pub fn from_fields(fields: Fields) ?Time {
    if (fields.year < 1970 or fields.month < 1 or fields.month > 12) return null;
    if (fields.day < 1 or fields.day > days_in(fields.year, fields.month)) return null;
    // A leap second counts as the second before it.
    if (fields.hour > 23 or fields.minute > 59 or fields.second > 60) return null;
    const second: Time = @min(fields.second, 59);
    return days_before(fields.year, fields.month, fields.day) * day_ms + @as(Time, fields.hour) * hour_ms +
        @as(Time, fields.minute) * minute_ms + second * second_ms;
}

fn days_in(year: u16, month: u8) u8 {
    const is_leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0);
    if (month == 2) return if (is_leap) 29 else 28;
    return ([_]u8{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 })[month - 1];
}

/// The days from 1970-01-01 to a date. March is the first month of a year here, so that the leap day is the last.
fn days_before(year: u16, month: u8, day: u8) i64 {
    const from_march: i64 = @mod(@as(i64, month) - 3, 12);
    const march_year: i64 = @as(i64, year) - @intFromBool(month < 3);
    const leap_days = @divFloor(march_year, 4) - @divFloor(march_year, 100) + @divFloor(march_year, 400);
    const day_of_year = @divFloor(153 * from_march + 2, 5) + day - 1;
    const days_from_year_0_to_1970 = 719_468;
    return march_year * 365 + leap_days + day_of_year - days_from_year_0_to_1970;
}

/// Reads the date and time of RFC 3339 §5.6, such as `2026-01-02T03:04:05.678Z`.
pub fn from_rfc3339(text: []const u8) error{NotATime}!Time {
    if (text.len < "2026-01-02T03:04:05Z".len) return error.NotATime;
    if (text[4] != '-' or text[7] != '-' or text[13] != ':' or text[16] != ':') return error.NotATime;
    if (std.ascii.toUpper(text[10]) != 'T') return error.NotATime;
    const time = from_fields(.{
        .year = try number(u16, text[0..4]),
        .month = try number(u8, text[5..7]),
        .day = try number(u8, text[8..10]),
        .hour = try number(u8, text[11..13]),
        .minute = try number(u8, text[14..16]),
        .second = try number(u8, text[17..19]),
    }) orelse return error.NotATime;
    const fraction_len = try fraction_length(text[19..]);
    return time - try offset_ms(text[19 + fraction_len ..]);
}

/// The length of `.123`, which the library reads past: no rule here needs a part of a second.
fn fraction_length(text: []const u8) error{NotATime}!usize {
    if (text.len == 0 or text[0] != '.') return 0;
    const digits = std.mem.indexOfNone(u8, text[1..], "0123456789") orelse return error.NotATime;
    if (digits == 0) return error.NotATime;
    return 1 + digits;
}

fn offset_ms(text: []const u8) error{NotATime}!Time {
    if (std.ascii.eqlIgnoreCase(text, "Z")) return 0;
    if (text.len != "+00:00".len or text[3] != ':') return error.NotATime;
    const hours = try number(u8, text[1..3]);
    const minutes = try number(u8, text[4..6]);
    if (hours > 23 or minutes > 59) return error.NotATime;
    const offset = @as(Time, hours) * hour_ms + @as(Time, minutes) * minute_ms;
    return switch (text[0]) {
        '+' => offset,
        '-' => -offset,
        else => error.NotATime,
    };
}

/// Reads `Retry-After` (RFC 9110 §10.2.3): a number of seconds, or a date such as
/// `Fri, 02 Jan 2026 03:04:05 GMT`. Null for a text that is neither.
pub fn from_retry_after(text: []const u8, now: Time) ?Time {
    if (number(u32, text)) |seconds| return now + @as(Time, seconds) * second_ms else |_| {}
    return from_http_date(text) catch null;
}

fn from_http_date(text: []const u8) error{NotATime}!Time {
    if (text.len != "Fri, 02 Jan 2026 03:04:05 GMT".len) return error.NotATime;
    if (!std.mem.eql(u8, text[3..5], ", ") or !std.mem.endsWith(u8, text, " GMT")) return error.NotATime;
    if (text[19] != ':' or text[22] != ':') return error.NotATime;
    const months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const month = std.mem.indexOf(u8, months, text[8..11]) orelse return error.NotATime;
    if (month % 3 != 0) return error.NotATime;
    return from_fields(.{
        .year = try number(u16, text[12..16]),
        .month = @intCast(month / 3 + 1),
        .day = try number(u8, text[5..7]),
        .hour = try number(u8, text[17..19]),
        .minute = try number(u8, text[20..22]),
        .second = try number(u8, text[23..25]),
    }) orelse error.NotATime;
}

/// Digits alone. `std.fmt.parseInt` also takes a sign and `_`.
fn number(comptime T: type, text: []const u8) error{NotATime}!T {
    if (text.len == 0) return error.NotATime;
    for (text) |byte| if (!std.ascii.isDigit(byte)) return error.NotATime;
    return std.fmt.parseInt(T, text, 10) catch error.NotATime;
}

const testing = std.testing;

test "a date becomes its time" {
    try testing.expectEqual(0, from_fields(.{ .year = 1970, .month = 1, .day = 1 }).?);
    try testing.expectEqual(951_782_400_000, from_fields(.{ .year = 2000, .month = 2, .day = 29 }).?);
    try testing.expectEqual(951_868_800_000, from_fields(.{ .year = 2000, .month = 3, .day = 1 }).?);
    try testing.expectEqual(null, from_fields(.{ .year = 2026, .month = 2, .day = 29 }));
    try testing.expectEqual(null, from_fields(.{ .year = 2026, .month = 13, .day = 1 }));
}

test "every day from 1970 to 2100 is one day after the last" {
    var expected: Time = 0;
    for (1970..2101) |year| {
        for (1..13) |month| {
            for (1..@as(usize, days_in(@intCast(year), @intCast(month))) + 1) |day| {
                try testing.expectEqual(expected, from_fields(.{ .year = @intCast(year), .month = @intCast(month), .day = @intCast(day) }).?);
                expected += day_ms;
            }
        }
    }
}

test "the times of a renewal window are read" {
    const expected = from_fields(.{ .year = 2026, .month = 1, .day = 2, .hour = 3, .minute = 4, .second = 5 }).?;
    for ([_][]const u8{ "2026-01-02T03:04:05Z", "2026-01-02t03:04:05.678901z", "2026-01-02T05:04:05+02:00", "2026-01-01T21:34:05-05:30" }) |text| {
        try testing.expectEqual(expected, try from_rfc3339(text));
    }
    for ([_][]const u8{ "", "2026-01-02", "2026-01-02T03:04:05", "2026-02-30T03:04:05Z", "2026-01-02T03:04:05.Z", "2026-01-02T03:04:05+0200", "2026-01-02T03:04:05+25:00", "2026-01-02T+3:04:05Z" }) |text| {
        try testing.expectError(error.NotATime, from_rfc3339(text));
    }
}

test "Retry-After is a number of seconds or a date" {
    const now: Time = 5_000;
    try testing.expectEqual(65_000, from_retry_after("60", now).?);
    const date = from_fields(.{ .year = 2026, .month = 1, .day = 2, .hour = 3, .minute = 4, .second = 5 }).?;
    try testing.expectEqual(date, from_retry_after("Fri, 02 Jan 2026 03:04:05 GMT", now).?);
    for ([_][]const u8{ "", "-1", "1.5", "soon", "99999999999", "Fri, 02 anF 2026 03:04:05 GMT" }) |text| {
        try testing.expectEqual(null, from_retry_after(text, now));
    }
}
