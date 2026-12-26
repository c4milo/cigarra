//! One certificate, kept valid for good: it orders the first one, renews each one, and puts them in an object
//! storage. Many copies of a program may run it for the same certificate, and one of them works at a time.
//!
//! It does no I/O. `next` says what the program must do, and the program tells it what came of that. After a
//! crash, a new renewer goes on from what the storage holds.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const Text = @import("../text.zig").Text;
const Time = @import("../time.zig").Time;
const authority_directory = @import("../authority/authority_directory.zig");
const challenge_proof = @import("../challenge/challenge_proof.zig");
const issuance_module = @import("../issuance/issuance.zig");
const ledger_module = @import("../ledger/ledger.zig");
const sealed_key = @import("../storage/sealed_key.zig");
const storage_object = @import("../storage/storage_object.zig");
const renewer_storage = @import("renewer_storage.zig");
const renewer_work = @import("renewer_work.zig");

const Issuance = issuance_module.Issuance;
const Ledger = ledger_module.Ledger;

/// Each slice and pointer must stay as long as the renewer.
pub const Options = struct {
    crypto: *const stdx.crypto.Context,
    /// The directory of the authority, such as `authority.staging_url`.
    directory_url: []const u8,
    /// The name of the certificate: a host name, or a wildcard.
    name: []const u8,
    /// The service that the certificate is for. Two services that name one certificate would replace each
    /// other's, so the second one stops.
    owner: []const u8,
    challenge: challenge_proof.Kind,
    /// The profile of the certificate, such as `tlsserver`. Null for the authority's default one.
    profile: ?[]const u8 = null,
    /// Whether the person who owns the account agrees to the terms of the authority.
    agrees_to_terms: bool,
    /// Encrypts the keys of this certificate. Each program that uses the certificate has it.
    storage_key: *const sealed_key.StorageKey,
    /// Encrypts the key of the account. Only the renewers have it.
    account_storage_key: *const sealed_key.StorageKey,
};

pub const InitError = challenge_proof.NameError || error{
    /// A new account needs a person who agrees to the terms.
    TermsNotAgreed,
    /// The URL is not HTTPS, or its host cannot be a folder.
    DirectoryUrlInvalid,
    /// The owner is empty.
    OwnerMissing,
    /// The owner, the profile or the URL is longer than its limit.
    TooLong,
    /// A key of the storage is all zeros, so the program never set it.
    StorageKeyMissing,
};

/// What the program must do next. Each step but `wait` and `next_check` has an answer, and the program gives it before
/// it calls `next` again.
pub const Step = union(enum) {
    /// Read this object. Answer with `found`, `absent` or `unread`.
    read: []const u8,
    /// Write this object, if its condition holds. Answer with `written`, `refused` when it does not hold, or
    /// `unwritten` when nobody knows whether the storage did it.
    write: storage_object.Write,
    /// Send this to the authority. Answer with `received`, or `lost` when no answer came.
    send: message.Request,
    /// Publish the proof, and look it up as the authority will. Answer with `published` only when it is there,
    /// and with `unpublished` when it does not appear: a failed validation counts against a limit, and a lookup
    /// does not. After a crash, the same proof may be there already.
    publish: *const challenge_proof.Proof,
    /// Take the proof away. Answer with `removed`, also when it was not there, and with `not_removed` when it may
    /// still be there: the renewer then asks again later. It can be a proof of an earlier run that crashed, and of the
    /// other kind when the program had another challenge then.
    remove: *const challenge_proof.Proof,
    /// Call `next` again at this time.
    wait: Time,
    /// There is nothing to do before this time.
    next_check: NextCheck,
};

pub const NextCheck = struct {
    until: Time,
    failure: ?Failure = null,
};

pub const Failure = enum {
    /// The storage failed. The renewer tries again.
    storage_unavailable,
    /// The authority gave no directory. The renewer tries again.
    authority_unavailable,
    /// The ledger names another service. A person must look.
    owned_by_another,
    /// An object of the storage is no record that this version can read. A person must look.
    storage_unreadable,
    /// A key in the storage does not open with the storage key. A person must look.
    key_unreadable,
    /// Another certificate has the number of this one. A person must look: somebody changed the storage.
    number_taken,
    /// The ledger holds times that have not come. A person must look at the clock of each copy. When a clock was
    /// wrong and is right now, delete the ledger: the certificates and their numbers stay.
    clock_wrong,

    pub fn needs_person(failure: Failure) bool {
        return switch (failure) {
            .storage_unavailable, .authority_unavailable => false,
            .owned_by_another, .storage_unreadable, .key_unreadable, .number_taken, .clock_wrong => true,
        };
    }

    fn wait_ms(failure: Failure) Time {
        return if (failure.needs_person()) limits.person_wait_ms else limits.failure_wait_ms;
    }
};

/// What the program can show about the certificate.
pub const Report = struct {
    /// When the certificate in use ends. Null when there is none, or the ledger was not read yet.
    not_after: ?Time,
    failures: u32,
    /// Why the last attempt failed.
    reason: ?issuance_module.Reason,
    /// What the renewer could not do when it last tried. The other fields are then as old as its last success.
    failure: ?Failure,
    /// The page where the authority explains when it wants the renewal, such as one about an incident. Null when it
    /// named none, or when another copy asked it last.
    explanation_url: ?[]const u8,
    /// A person must look: the certificate ends soon, no first one came, or the failure is one that stays. Also
    /// when the renewer knows of no certificate, and a failure stopped it several times in a row.
    needs_person: bool,
};

pub const State = enum {
    ledger_read,
    /// With no ledger, `current` says which number was the last.
    first_number_read,
    directory_read,
    account_read,
    account_write,
    renewal_ask,
    ledger_write,
    /// The answer to a write did not say whether it happened, so the ledger does.
    ledger_check,
    issuing,
    certificate_write,
    certificate_check,
    /// After a new certificate, and before each question about the renewal of the last one: a program with no
    /// `current` finds no certificate.
    current_read,
    current_write,
    removing,
    idle,
};

/// What a write of the ledger was for.
pub const Purpose = enum { plan, attempt, save_order, save_proof, remove_proof, save_key, finish, fail };

pub const Renewer = struct {
    options: Options,
    holder: ledger_module.Holder,
    state: State = .ledger_read,
    /// Whether the last step waits for its answer.
    is_awaiting: bool = false,
    /// How often the storage failed, or refused a write, since the last write that it took.
    storage_tries: u32 = 0,

    ledger: Ledger = .{},
    /// The version of the ledger that was read. Null when there is none.
    ledger_version: ?storage_object.Version = null,
    /// The ledger that is being written.
    changed: Ledger = undefined,
    purpose: Purpose = undefined,

    directory: ?authority_directory.Directory = null,
    account: ?storage_object.Account = null,
    account_version: storage_object.Version = .{},
    account_key: message.Key = .{},
    current_version: ?storage_object.Version = null,
    explanation: message.Url = .{},

    issuance: Issuance = undefined,
    is_issuing: bool = false,
    /// The proof that this renewer published, or takes away now.
    proof: ?challenge_proof.Proof = null,

    next_check: NextCheck = .{ .until = 0 },
    /// When the wait began. A clock that went back ends it.
    wait_began: Time = 0,
    failure: ?Failure = null,
    /// The failures in a row.
    failures_in_a_row: u32 = 0,
    path: storage_object.Path = .{},
    body: Text(limits.object_bytes_max) = .{},
    url: message.Url = .{},

    pub fn init(renewer: *Renewer, options: *const Options) InitError!void {
        try options.challenge.check_name(options.name);
        if (!options.agrees_to_terms) return error.TermsNotAgreed;
        if (!storage_object.is_directory_url(options.directory_url)) return error.DirectoryUrlInvalid;
        if (options.owner.len == 0) return error.OwnerMissing;
        if (options.owner.len > limits.owner_bytes_max or options.directory_url.len > limits.url_bytes_max) return error.TooLong;
        if (options.profile) |profile| if (profile.len > limits.profile_bytes_max) return error.TooLong;
        if (!sealed_key.is_set(options.storage_key) or !sealed_key.is_set(options.account_storage_key)) return error.StorageKeyMissing;
        renewer.* = .{ .options = options.*, .holder = make_holder(options.crypto) };
    }

    /// Writes zeros over the keys.
    pub fn deinit(renewer: *Renewer) void {
        renewer.end_issuance();
        renewer.account_key.wipe();
        renewer.* = undefined;
    }

    fn make_holder(crypto: *const stdx.crypto.Context) ledger_module.Holder {
        var bytes: [@divExact(@typeInfo(@FieldType(ledger_module.Holder, "bytes")).array.len, 2)]u8 = undefined;
        crypto.random.bytes(&bytes);
        return .{ .bytes = std.fmt.bytesToHex(bytes, .lower), .len = 2 * bytes.len };
    }

    pub fn next(renewer: *Renewer, now: Time) Step {
        std.debug.assert(!renewer.is_awaiting);
        const is_due = now >= renewer.next_check.until or now < renewer.wait_began;
        if (renewer.state == .idle and is_due) renewer.read_ledger();
        const step = renewer.step_of_state(now);
        renewer.is_awaiting = step != .wait and step != .next_check;
        return step;
    }

    fn step_of_state(renewer: *Renewer, now: Time) Step {
        return switch (renewer.state) {
            .idle => .{ .next_check = renewer.next_check },
            .removing => .{ .remove = &renewer.proof.? },
            .directory_read => .{ .send = .{ .method = .GET, .url = renewer.options.directory_url } },
            .renewal_ask => .{ .send = .{ .method = .GET, .url = renewer.url.slice() } },
            .issuing => renewer_work.step(renewer, now),
            .ledger_read, .first_number_read, .account_read, .ledger_check, .certificate_check, .current_read => renewer_storage.read(renewer),
            .account_write, .ledger_write, .certificate_write, .current_write => renewer_storage.write(renewer),
        };
    }

    pub fn found(renewer: *Renewer, body: []const u8, version: []const u8, now: Time) void {
        renewer.answered();
        renewer_storage.found(renewer, body, version, now);
    }

    pub fn absent(renewer: *Renewer, now: Time) void {
        renewer.answered();
        renewer_storage.absent(renewer, now);
    }

    pub fn unread(renewer: *Renewer, now: Time) void {
        renewer.answered();
        _ = renewer.count_storage_try(now);
    }

    pub fn written(renewer: *Renewer, version: []const u8, now: Time) void {
        renewer.answered();
        renewer.storage_tries = 0;
        renewer_storage.written(renewer, version, now);
    }

    /// Another copy wrote first, or an earlier write of this one happened after all.
    pub fn refused(renewer: *Renewer, now: Time) void {
        renewer.unwritten(now);
    }

    pub fn unwritten(renewer: *Renewer, now: Time) void {
        renewer.answered();
        if (renewer.count_storage_try(now)) renewer_storage.look_again(renewer);
    }

    pub fn received(renewer: *Renewer, response: *const message.Response, now: Time) void {
        renewer.answered();
        switch (renewer.state) {
            .directory_read => renewer_work.take_directory(renewer, response, now),
            .renewal_ask => renewer_work.make_plan(renewer, response, now),
            .issuing => renewer.issuance.received(response, now),
            else => unreachable, // No other state sends.
        }
    }

    pub fn lost(renewer: *Renewer, now: Time) void {
        renewer.answered();
        switch (renewer.state) {
            .directory_read => renewer.stop_with(.authority_unavailable, now),
            .renewal_ask => renewer_work.make_plan(renewer, null, now),
            .issuing => renewer.issuance.lost(now),
            else => unreachable, // No other state sends.
        }
    }

    pub fn published(renewer: *Renewer) void {
        renewer.answered();
        renewer.issuance.published();
    }

    pub fn unpublished(renewer: *Renewer) void {
        renewer.answered();
        renewer.issuance.unpublished();
    }

    pub fn removed(renewer: *Renewer) void {
        renewer.answered();
        renewer_work.removed(renewer);
    }

    pub fn not_removed(renewer: *Renewer, now: Time) void {
        renewer.answered();
        renewer_work.not_removed(renewer, now);
    }

    pub fn report(renewer: *const Renewer, now: Time) Report {
        const ledger = &renewer.ledger;
        // The ledger counts no failure of the storage or of the directory, so wrong settings show only here.
        const is_stuck = ledger.current == null and renewer.failures_in_a_row >= limits.alarm_failures;
        const has_explanation = !renewer.explanation.is_empty() and std.mem.eql(u8, ledger.holder.slice(), renewer.holder.slice());
        return .{
            .not_after = if (ledger.current == null) null else ledger.not_after,
            .failures = ledger.failures,
            .reason = ledger.reason,
            .failure = renewer.failure,
            .explanation_url = if (has_explanation) renewer.explanation.slice() else null,
            .needs_person = is_stuck or ledger_module.needs_person(ledger, now) or (renewer.failure != null and renewer.failure.?.needs_person()),
        };
    }

    fn answered(renewer: *Renewer) void {
        std.debug.assert(renewer.is_awaiting);
        renewer.is_awaiting = false;
    }

    /// Whether the storage may be tried again now.
    fn count_storage_try(renewer: *Renewer, now: Time) bool {
        renewer.storage_tries += 1;
        if (renewer.storage_tries < limits.storage_tries_max) return true;
        renewer.stop_with(.storage_unavailable, now);
        return false;
    }

    /// Starts again from what the storage holds.
    pub fn read_ledger(renewer: *Renewer) void {
        renewer.end_issuance();
        renewer.storage_tries = 0;
        renewer.state = .ledger_read;
    }

    pub fn stop_with(renewer: *Renewer, failure: Failure, now: Time) void {
        renewer.check_at(.{ .until = now + failure.wait_ms(), .failure = failure }, now);
    }

    pub fn check_at(renewer: *Renewer, next_check: NextCheck, now: Time) void {
        renewer.end_issuance();
        renewer.next_check = .{ .until = @min(next_check.until, now + limits.check_wait_ms_max), .failure = next_check.failure };
        renewer.wait_began = now;
        renewer.failure = next_check.failure;
        renewer.failures_in_a_row = if (next_check.failure == null) 0 else renewer.failures_in_a_row +| 1;
        renewer.state = .idle;
    }

    pub fn end_issuance(renewer: *Renewer) void {
        if (renewer.is_issuing) renewer.issuance.deinit();
        renewer.is_issuing = false;
    }
};
