//! What a renewer does about its certificate: it looks at the ledger, asks when to renew, and runs each issuance.
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const Time = @import("../time.zig").Time;
const authority_directory = @import("../authority/authority_directory.zig");
const challenge_proof = @import("../challenge/challenge_proof.zig");
const issuance_module = @import("../issuance/issuance.zig");
const ledger_module = @import("../ledger/ledger.zig");
const renewal_plan = @import("../renewal/renewal_plan.zig");
const sealed_key = @import("../storage/sealed_key.zig");
const renewer_module = @import("renewer.zig");
const renewer_storage = @import("renewer_storage.zig");

const Renewer = renewer_module.Renewer;
const Step = renewer_module.Step;

/// Chooses what to do from the ledger that was read last. Another copy may have changed it since, and then the
/// first write is refused.
pub fn choose(renewer: *Renewer, now: Time) void {
    // This copy was slow: another one ended the order and took its proof away, and then this one published it.
    if (renewer.proof) |*proof| if (!renewer.ledger.has_proof(&proof.content)) {
        renewer.state = .removing;
        return;
    };
    const work = ledger_module.decide(&renewer.ledger, &renewer.holder, now);
    if (work == .next_check) return renewer.check_at(.{ .until = work.next_check }, now);
    if (work == .remove_proof) {
        renewer.proof = .of_content(renewer.options.name, &renewer.ledger.proofs.slice()[0]);
        renewer.state = .removing;
        return;
    }
    if (work == .clock_wrong) return renewer.stop_with(.clock_wrong, now);
    if (renewer.directory == null or renewer.directory.?.is_old(now)) {
        renewer.state = .directory_read;
        return;
    }
    if (work == .ask) {
        // The question comes after a look at `current`, which each program that uses the certificate needs.
        renewer.state = .current_read;
        return;
    }
    // The account comes before the attempt, so a storage that fails uses up no attempt.
    if (renewer.account == null) {
        renewer.state = .account_read;
        return;
    }
    var changed = renewer.ledger.next(&renewer.holder);
    if (work == .order) changed.begin_attempt(now) else changed.claim(now);
    renewer_storage.write_ledger(renewer, &changed, .attempt);
}

pub fn take_directory(renewer: *Renewer, response: *const message.Response, now: Time) void {
    renewer.directory = authority_directory.read(response, now, renewer.options.crypto.features) catch
        return renewer.stop_with(.authority_unavailable, now);
    choose(renewer, now);
}

/// Asks the authority when to renew.
pub fn ask(renewer: *Renewer, now: Time) void {
    const certificate = renewer.ledger.certificate().?;
    // The window of a certificate that ended says nothing, so nobody asks for it (RFC 9773 §4.3).
    if (now >= certificate.not_after) return make_plan(renewer, null, now);
    if (renewal_plan.write_url(&renewer.url, &renewer.directory.?, &certificate) == null) return make_plan(renewer, null, now);
    renewer.state = .renewal_ask;
}

/// Saves when to renew, so that every copy keeps to one time.
pub fn make_plan(renewer: *Renewer, answer: ?*const message.Response, now: Time) void {
    const crypto = renewer.options.crypto;
    const certificate = renewer.ledger.certificate().?;
    const plan = renewal_plan.make(&certificate, answer, renewer.ledger.plan(), crypto.random.int(u64), now, crypto.features);
    // An answer that failed moves no time, so the page about that time stays too.
    if (answer) |response| if (response.is_success()) {
        renewer.explanation = renewal_plan.read_explanation(response, crypto.features);
    };
    var changed = renewer.ledger.next(&renewer.holder);
    changed.renew_at = plan.renew_at;
    changed.ask_at = plan.ask_at;
    renewer_storage.write_ledger(renewer, &changed, .plan);
}

/// The storage took the last change of the ledger.
pub fn go_on(renewer: *Renewer, now: Time) void {
    switch (renewer.purpose) {
        .plan => choose(renewer, now),
        .attempt => begin_issuance(renewer) catch |err| renewer.stop_with(switch (err) {
            error.KeyUnreadable => .key_unreadable,
            error.UrlInvalid => .storage_unreadable,
        }, now),
        .save_order, .save_key => {
            renewer.issuance.saved();
            renewer.state = .issuing;
        },
        .save_proof => renewer.state = .issuing,
        .remove_proof => {
            renewer.proof = null;
            choose(renewer, now);
        },
        .finish, .fail => renewer.read_ledger(),
    }
}

/// Publishes a proof once the ledger holds it.
fn publish(renewer: *Renewer, proof: *const challenge_proof.Proof, now: Time) Step {
    if (renewer.ledger.has_proof(&proof.content)) {
        renewer.proof = proof.*;
        return .{ .publish = &renewer.proof.? };
    }
    var changed = renewer.ledger.next(&renewer.holder);
    changed.save_proof(&proof.content, now);
    renewer_storage.write_ledger(renewer, &changed, .save_proof);
    return renewer_storage.write(renewer);
}

pub fn removed(renewer: *Renewer) void {
    const content = &renewer.proof.?.content;
    if (!renewer.ledger.has_proof(content)) {
        renewer.proof = null;
        return renewer.read_ledger();
    }
    var changed = renewer.ledger.next(&renewer.holder);
    changed.forget_proof(content);
    renewer_storage.write_ledger(renewer, &changed, .remove_proof);
}

/// The ledger keeps the proof for a later try, also one that it did not hold.
pub fn not_removed(renewer: *Renewer, now: Time) void {
    var changed = renewer.ledger.next(&renewer.holder);
    changed.keep_proof(&renewer.proof.?.content, now);
    renewer_storage.write_ledger(renewer, &changed, .remove_proof);
}

fn begin_issuance(renewer: *Renewer) error{ KeyUnreadable, UrlInvalid }!void {
    const options = &renewer.options;
    const ledger = &renewer.ledger;
    var key: message.Key = .{};
    defer key.wipe();
    if (!ledger.key.is_empty()) {
        const path = renewer_storage.certificate_path(renewer);
        try sealed_key.open(options.crypto, options.storage_key, path.slice(), &ledger.key, &key);
    }
    const account = &renewer.account.?;
    renewer.issuance.init(&.{
        .crypto = options.crypto,
        .directory = &renewer.directory.?,
        .account_key = &renewer.account_key,
        .account_url = if (account.url.is_empty()) null else account.url.slice(),
        .agrees_to_terms = options.agrees_to_terms,
        .name = options.name,
        .challenge = options.challenge,
        .profile = options.profile,
        .replaces = ledger.replaces(),
        .order_url = if (ledger.has_order()) ledger.order.slice() else null,
        .certificate_key = if (ledger.key.is_empty()) null else &key,
    }) catch |err| switch (err) {
        error.UrlInvalid => return error.UrlInvalid,
        else => unreachable, // `Renewer.init` checked the same rules, and the records have the same bounds.
    };
    renewer.is_issuing = true;
    renewer.state = .issuing;
}

pub fn step(renewer: *Renewer, now: Time) Step {
    switch (renewer.issuance.next(now)) {
        .send => |request| return .{ .send = request },
        .wait => |until| return .{ .wait = until },
        .publish => |proof| return publish(renewer, proof, now),
        .save_account => |url| renewer_storage.write_account_url(renewer, url),
        .save_order => |url| save_order(renewer, url, now),
        .save_key => |key| save_key(renewer, key, now),
        .done => |done| renewer_storage.write_certificate(renewer, done.chain),
        .stopped => |refusal| fail(renewer, refusal, now),
    }
    return renewer_storage.write(renewer);
}

fn save_order(renewer: *Renewer, url: []const u8, now: Time) void {
    var changed = renewer.ledger.next(&renewer.holder);
    changed.order.set(url) catch unreachable; // Both have the same bound.
    changed.claim(now);
    renewer_storage.write_ledger(renewer, &changed, .save_order);
}

fn save_key(renewer: *Renewer, key: *const message.Key, now: Time) void {
    const options = &renewer.options;
    const path = renewer_storage.certificate_path(renewer);
    const sealed = sealed_key.seal(options.crypto, options.storage_key, path.slice(), key);
    var changed = renewer.ledger.next(&renewer.holder);
    changed.save_key(&sealed, now);
    renewer_storage.write_ledger(renewer, &changed, .save_key);
}

/// The certificate is in the storage, and `current` names it.
pub fn finish(renewer: *Renewer) void {
    renewer.explanation = .{};
    var changed = renewer.ledger.next(&renewer.holder);
    changed.finish(&renewer.issuance.certificate);
    renewer_storage.write_ledger(renewer, &changed, .finish);
}

fn fail(renewer: *Renewer, refusal: *const issuance_module.Refusal, now: Time) void {
    // The authority may have lost the account. The same key makes it again, unless that needs an external one.
    if (refusal.reason == .account_refused and !renewer.directory.?.needs_external_account) renewer.account.?.url = .{};
    // The directory says what the authority takes, so the next attempt begins with a new copy.
    if (refusal.reason == .account_refused or refusal.reason == .request_refused) renewer.directory = null;
    var changed = renewer.ledger.next(&renewer.holder);
    changed.fail(refusal, now);
    renewer_storage.write_ledger(renewer, &changed, .fail);
}
