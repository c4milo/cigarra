//! Let's Encrypt's limits, as https://letsencrypt.org/docs/rate-limits/ gave them on 2026-12-25. Each is a
//! bucket: it holds a number of uses, and one use comes back after a fixed time.
const std = @import("std");
const cigarra = @import("cigarra");

const Time = cigarra.time.Time;
const hour = cigarra.time.hour_ms;
const day = cigarra.time.day_ms;

pub const Rule = struct { uses: u32, period_ms: Time };

/// For each account.
pub const new_orders: Rule = .{ .uses = 300, .period_ms = 3 * hour };
/// For each registered domain, over all accounts.
pub const certificates_per_domain: Rule = .{ .uses = 50, .period_ms = 7 * day };
/// For each set of names, over all accounts.
pub const certificates_per_name_set: Rule = .{ .uses = 5, .period_ms = 7 * day };
/// For each name and account.
pub const failed_validations: Rule = .{ .uses = 5, .period_ms = hour };
/// For each name and account. One comes back each day, and a success clears it.
pub const consecutive_failures: Rule = .{ .uses = 1152, .period_ms = 1152 * day };
/// For each IPv4 address.
pub const new_accounts: Rule = .{ .uses = 10, .period_ms = 3 * hour };
/// The endpoint that takes the fewest requests of those that each issuance uses.
pub const requests: Rule = .{ .uses = 20, .period_ms = cigarra.time.second_ms };

pub const Bucket = struct {
    rule: Rule,
    /// When the bucket is full again.
    full_at: Time = 0,

    /// Takes one use, or gives the time of the next one.
    pub fn take(bucket: *Bucket, now: Time) ?Time {
        if (bucket.next_use(now)) |at| return at;
        bucket.full_at = @max(bucket.full_at, now) + bucket.refill_ms();
        return null;
    }

    /// When a use comes back. Null when there is one now.
    pub fn next_use(bucket: *const Bucket, now: Time) ?Time {
        const free_at = @max(bucket.full_at, now) + bucket.refill_ms() - bucket.rule.period_ms;
        return if (free_at <= now) null else free_at;
    }

    pub fn clear(bucket: *Bucket) void {
        bucket.full_at = 0;
    }

    fn refill_ms(bucket: *const Bucket) Time {
        return @divFloor(bucket.rule.period_ms, bucket.rule.uses);
    }
};

/// The buckets of one rule, by the thing that each one counts.
pub const Ledger = struct {
    rule: Rule,
    buckets: std.StringHashMapUnmanaged(Bucket) = .empty,

    pub fn of(ledger: *Ledger, arena: std.mem.Allocator, key: []const u8) !*Bucket {
        const entry = try ledger.buckets.getOrPut(arena, key);
        if (!entry.found_existing) {
            entry.key_ptr.* = try arena.dupe(u8, key);
            entry.value_ptr.* = .{ .rule = ledger.rule };
        }
        return entry.value_ptr;
    }
};

test "a bucket gives its uses, and one more after each refill" {
    var bucket: Bucket = .{ .rule = .{ .uses = 5, .period_ms = 5 * hour } };
    for (0..5) |_| try std.testing.expectEqual(null, bucket.take(0));
    try std.testing.expectEqual(hour, bucket.take(0).?);
    try std.testing.expectEqual(null, bucket.take(hour));
    try std.testing.expectEqual(2 * hour, bucket.take(hour).?);
    for (0..5) |_| try std.testing.expectEqual(null, bucket.take(20 * hour));
    try std.testing.expect(bucket.take(20 * hour) != null);
}
