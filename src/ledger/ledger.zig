//! What every copy of a program knows about one certificate, in one object of the storage. Each attempt is
//! written here before the authority hears of it, so no crash and no second copy can use a limit twice.
//!
//! A write happens only while the ledger is as the writer last read it. So of two copies that write at once, one
//! goes on, and the other reads again.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const Text = @import("../text.zig").Text;
const Time = @import("../time.zig").Time;
const Certificate = @import("../certificate/certificate_chain.zig").Certificate;
const Reason = @import("../issuance/issuance.zig").Reason;
const Refusal = @import("../issuance/issuance.zig").Refusal;
const challenge_proof = @import("../challenge/challenge_proof.zig");
const renewal_plan = @import("../renewal/renewal_plan.zig");
const SealedKey = @import("../storage/sealed_key.zig").SealedKey;
const stored_record = @import("../storage/stored_record.zig");

/// The name of one run of one copy of the program: random bytes, in hexadecimal.
pub const Holder = Text(32);

pub const Ledger = struct {
    format: u32 = 1,
    /// The service that the certificate is for. A program with another owner's name stops.
    owner: Text(limits.owner_bytes_max) = .{},
    /// A key that nobody uses, encrypted with the storage key. A program whose storage key is another one stops
    /// here, before it orders a certificate that nobody could read.
    storage_key_check: SealedKey = .{},
    /// One more at each write, so no two states of a ledger have the same bytes.
    sequence: u64 = 0,
    /// Who wrote last, and until when it works on the certificate. Null when it is done.
    holder: Holder = .{},
    claimed_until: ?Time = null,

    /// The number of the last attempt, and of the certificate that it gives. A number has one key.
    number: u64 = 0,
    /// When the last orders began, and when the last keys were saved: from then on, the authority may give a
    /// certificate.
    orders: stored_record.Times(limits.orders_max) = .{},
    certificates: stored_record.Times(limits.certificates_max) = .{},
    /// The order that is open, and the key of its certificate.
    order: Text(limits.url_bytes_max) = .{},
    key: SealedKey = .{},
    /// The authority did not take the current certificate as the one to replace, so the next order names none.
    is_replaces_refused: bool = false,
    /// The proofs that a copy published, or was about to, and that no copy has taken away yet. Each one is here before
    /// it is published, so the next run of a program that crashed finds it. It is the content alone: the place comes
    /// from the name of the certificate.
    proofs: stored_record.Texts(limits.proofs_max, challenge_proof.Content) = .{},
    /// When to try again to take them away, after a try that failed.
    remove_proofs_at: ?Time = null,

    /// The failures since the last certificate, and when the next attempt may start.
    failures: u32 = 0,
    retry_at: ?Time = null,
    reason: ?Reason = null,

    /// The certificate in use: its number, its dates, and its name in the questions about its renewal.
    current: ?u64 = null,
    not_before: Time = 0,
    not_after: Time = 0,
    certificate_id: Text(limits.certificate_id_bytes_max) = .{},
    /// When to renew it, and when to ask the authority about that again.
    renew_at: ?Time = null,
    ask_at: ?Time = null,

    /// Whether the parts of a ledger that was read fit together. The storage could hold anything.
    pub fn is_whole(ledger: *const Ledger) bool {
        if (ledger.has_order() and ledger.orders.len == 0) return false;
        if (!ledger.key.is_empty() and !ledger.has_order()) return false;
        if (ledger.not_before > ledger.not_after or (ledger.current orelse 0) > ledger.number) return false;
        for (ledger.proofs.slice()) |*content| if (!challenge_proof.is_content(content.slice())) return false;
        // It becomes a part of a URL.
        return ledger.certificate_id.is_empty() or is_certificate_id(ledger.certificate_id.slice());
    }

    pub fn has_order(ledger: *const Ledger) bool {
        return !ledger.order.is_empty();
    }

    pub fn plan(ledger: *const Ledger) ?renewal_plan.Plan {
        return .{ .renew_at = ledger.renew_at orelse return null, .ask_at = ledger.ask_at orelse return null };
    }

    pub fn certificate(ledger: *const Ledger) ?Certificate {
        if (ledger.current == null) return null;
        return .{ .not_before = ledger.not_before, .not_after = ledger.not_after, .id = ledger.certificate_id };
    }

    /// The certificate that the next order names, if it may name one.
    pub fn replaces(ledger: *const Ledger) ?[]const u8 {
        if (ledger.current == null or ledger.is_replaces_refused or ledger.certificate_id.is_empty()) return null;
        return ledger.certificate_id.slice();
    }

    /// Each change starts here.
    pub fn next(ledger: *const Ledger, holder: *const Holder) Ledger {
        var changed = ledger.*;
        changed.sequence += 1;
        changed.holder = holder.*;
        return changed;
    }

    pub fn claim(ledger: *Ledger, now: Time) void {
        ledger.claimed_until = now + limits.claim_ms;
    }

    /// Counts a new attempt, before its order.
    pub fn begin_attempt(ledger: *Ledger, now: Time) void {
        std.debug.assert(!ledger.has_order());
        ledger.number += 1;
        ledger.orders.add(now);
        ledger.key = .{};
        ledger.claim(now);
    }

    /// Counts a certificate, before the authority can give it.
    pub fn save_key(ledger: *Ledger, key: *const SealedKey, now: Time) void {
        std.debug.assert(ledger.has_order() and ledger.key.is_empty());
        ledger.key = key.*;
        ledger.certificates.add(now);
        ledger.claim(now);
    }

    /// Notes a proof before it is published.
    pub fn save_proof(ledger: *Ledger, content: *const challenge_proof.Content, now: Time) void {
        std.debug.assert(ledger.has_order() and !ledger.has_proof(content));
        ledger.proofs.add(content.*);
        ledger.claim(now);
    }

    pub fn has_proof(ledger: *const Ledger, content: *const challenge_proof.Content) bool {
        return ledger.proofs.index_of(content.slice()) != null;
    }

    pub fn forget_proof(ledger: *Ledger, content: *const challenge_proof.Content) void {
        if (ledger.proofs.index_of(content.slice())) |index| ledger.proofs.remove(index);
        ledger.remove_proofs_at = null;
    }

    /// Notes a proof that could not be taken away. It goes behind the others, so it does not keep them there.
    pub fn keep_proof(ledger: *Ledger, content: *const challenge_proof.Content, now: Time) void {
        ledger.forget_proof(content);
        ledger.proofs.add(content.*);
        ledger.remove_proofs_at = now + limits.removal_wait_ms;
    }

    pub fn finish(ledger: *Ledger, new: *const Certificate) void {
        ledger.end_order();
        ledger.is_replaces_refused = false;
        ledger.failures = 0;
        ledger.retry_at = null;
        ledger.reason = null;
        ledger.current = ledger.number;
        ledger.not_before = new.not_before;
        ledger.not_after = new.not_after;
        ledger.certificate_id = new.id;
        ledger.renew_at = null;
        ledger.ask_at = null;
        ledger.claimed_until = null;
    }

    pub fn fail(ledger: *Ledger, refusal: *const Refusal, now: Time) void {
        const wait = limits.failure_waits_ms[@min(ledger.failures, limits.failure_waits_ms.len - 1)];
        ledger.failures +|= 1;
        ledger.reason = refusal.reason;
        ledger.retry_at = @max(now + wait, @min(refusal.until orelse 0, now + limits.retry_wait_ms_max));
        ledger.claimed_until = null;
        if (refusal.reason == .replaces_refused) ledger.is_replaces_refused = true;
        if (!ledger.can_continue(refusal.reason, now)) ledger.end_order();
    }

    fn can_continue(ledger: *const Ledger, reason: Reason, now: Time) bool {
        const is_open = switch (reason) {
            .rate_limited, .authority_unavailable, .slow, .proof_unpublished, .clock_wrong => true,
            // The same key gets the same account again, and the order is still there.
            .account_refused => true,
            .challenge_failed, .order_ended, .key_missing, .replaces_refused, .request_refused, .challenge_not_offered, .certificate_wrong => false,
        };
        const began_at = ledger.orders.slice()[ledger.orders.len - 1];
        return is_open and now - began_at < limits.order_age_ms_max;
    }

    fn end_order(ledger: *Ledger) void {
        ledger.order = .{};
        ledger.key = .{};
    }
};

/// `<key identifier>.<serial number>`, each in base64url (RFC 9773 §4.1).
fn is_certificate_id(text: []const u8) bool {
    return message.is_base64url_pair(text);
}

/// What a copy of the program does next about the certificate.
pub const Work = union(enum) {
    /// Nothing before this time.
    next_check: Time,
    /// Ask the authority when to renew.
    ask,
    /// Count a new attempt, and order.
    order,
    /// Go on with the order that is open.
    go_on,
    /// Take away the first of the proofs. Their orders ended.
    remove_proof,
    /// The ledger holds times that have not come, so the clock of this copy or of another one is wrong. Nobody
    /// can then count what is in a period, and an order could pass a limit.
    clock_wrong,
};

pub fn decide(ledger: *const Ledger, holder: *const Holder, now: Time) Work {
    if (claim_of_another(ledger, holder, now)) |until| return .{ .next_check = until };
    // The authority may still look for the proof of an order that is open.
    if (ledger.proofs.len == 0 or ledger.has_order()) return decide_order(ledger, now);
    const at = ledger.remove_proofs_at orelse return .remove_proof;
    if (now >= at or is_too_late(at, now, limits.removal_wait_ms)) return .remove_proof;
    // A proof that stays must not stop a renewal.
    const work = decide_order(ledger, now);
    return if (work == .next_check) .{ .next_check = @min(work.next_check, at) } else work;
}

fn decide_order(ledger: *const Ledger, now: Time) Work {
    if (ledger.retry_at) |at| if (now < at and !is_too_late(at, now, limits.retry_wait_ms_max)) return .{ .next_check = at };
    if (ledger.has_order()) return .go_on;
    if (ledger.current == null) return order_when_allowed(ledger, now);
    const plan = ledger.plan() orelse return .ask;
    if (plan.is_due(now)) return order_when_allowed(ledger, now);
    if (now >= plan.ask_at or is_too_late(plan.ask_at, now, limits.renewal_check_ms_max)) return .ask;
    return .{ .next_check = @min(plan.ask_at, plan.renew_at) };
}

/// Whether a time is later than a right clock can have written it, for a wait of at most `wait_ms_max`.
fn is_too_late(at: Time, now: Time, wait_ms_max: Time) bool {
    return at - now > wait_ms_max + limits.clock_difference_ms_max;
}

fn claim_of_another(ledger: *const Ledger, holder: *const Holder, now: Time) ?Time {
    const until = ledger.claimed_until orelse return null;
    if (now >= until or std.mem.eql(u8, ledger.holder.slice(), holder.slice())) return null;
    // A copy whose clock was far ahead must not stop the others for long.
    return if (until - now > 2 * limits.claim_ms) null else until;
}

/// Our own limits, which are lower than the ones of the authority.
fn order_when_allowed(ledger: *const Ledger, now: Time) Work {
    for ([_][]const Time{ ledger.orders.slice(), ledger.certificates.slice() }) |times| {
        for (times) |time| if (is_too_late(time, now, 0)) return .clock_wrong;
    }
    const at = @max(ledger.orders.next_free(limits.orders_period_ms), ledger.certificates.next_free(limits.certificates_period_ms));
    return if (now < at) .{ .next_check = at } else .order;
}

/// Whether a person must look: the certificate ends soon, or none ever came.
pub fn needs_person(ledger: *const Ledger, now: Time) bool {
    const certificate = ledger.certificate() orelse return ledger.failures >= limits.alarm_failures;
    return now > renewal_plan.alarm_time(&certificate);
}

test {
    _ = @import("ledger_test.zig");
}
