//! What a renewer reads from the storage and writes to it, and what each answer means.
//!
//! An answer that is lost does not say whether the write happened. So the renewer reads the object, and looks for
//! its own bytes there before it writes again.
const std = @import("std");
const message = @import("../message.zig");
const Time = @import("../time.zig").Time;
const ledger_module = @import("../ledger/ledger.zig");
const sealed_key = @import("../storage/sealed_key.zig");
const storage_object = @import("../storage/storage_object.zig");
const stored_certificate = @import("../storage/stored_certificate.zig");
const stored_record = @import("../storage/stored_record.zig");
const renewer_module = @import("renewer.zig");
const renewer_work = @import("renewer_work.zig");

const Renewer = renewer_module.Renewer;
const Step = renewer_module.Step;
const Ledger = ledger_module.Ledger;
const Object = storage_object.Object;

/// Every record of the library fits, because each of its fields has a bound.
fn write_record(renewer: *Renewer, record: anytype) void {
    renewer.body.len = (stored_record.write(&renewer.body.bytes, record, renewer.options.crypto.features) catch unreachable).len;
}

fn path_of(renewer: *const Renewer, object: Object) storage_object.Path {
    return storage_object.path_of(renewer.options.directory_url, renewer.options.name, object);
}

/// The path of the certificate that the ledger's last attempt gives. Its key is encrypted for this path.
pub fn certificate_path(renewer: *const Renewer) storage_object.Path {
    return path_of(renewer, .{ .certificate = renewer.ledger.number });
}

fn object_of(renewer: *const Renewer) Object {
    return switch (renewer.state) {
        .ledger_read, .ledger_check, .ledger_write => .ledger,
        .account_read, .account_write => .account,
        .first_number_read, .current_read, .current_write => .current,
        .certificate_write, .certificate_check => .{ .certificate = renewer.ledger.number },
        .directory_read, .renewal_ask, .issuing, .removing, .resting => unreachable, // They touch no storage.
    };
}

pub fn read(renewer: *Renewer) Step {
    renewer.path = path_of(renewer, object_of(renewer));
    return .{ .read = renewer.path.slice() };
}

pub fn write(renewer: *Renewer) Step {
    renewer.path = path_of(renewer, object_of(renewer));
    const version: ?*const storage_object.Version = switch (renewer.state) {
        .ledger_write => if (renewer.ledger_version) |*version| version else null,
        .account_write => if (renewer.account_version.is_empty()) null else &renewer.account_version,
        .current_write => if (renewer.current_version) |*version| version else null,
        .certificate_write => null,
        else => unreachable, // No other state writes.
    };
    return .{ .write = .{
        .path = renewer.path.slice(),
        .body = renewer.body.slice(),
        .condition = if (version) |last| .{ .has_version = last.slice() } else .is_new,
    } };
}

/// Writes the next state of the ledger.
pub fn write_ledger(renewer: *Renewer, changed: *const Ledger, purpose: renewer_module.Purpose) void {
    std.debug.assert(changed.sequence == renewer.ledger.sequence + 1);
    renewer.changed = changed.*;
    renewer.purpose = purpose;
    write_record(renewer, changed);
    renewer.state = .ledger_write;
}

pub fn write_account_url(renewer: *Renewer, url: []const u8) void {
    const account = &renewer.account.?;
    account.url.set(url) catch unreachable; // Both have the same bound.
    write_record(renewer, account);
    renewer.state = .account_write;
}

pub fn write_certificate(renewer: *Renewer, chain: []const u8) void {
    const options = &renewer.options;
    const path = certificate_path(renewer);
    const record = stored_certificate.make_record(options.crypto, options.storage_key, &path, &renewer.issuance.key, chain) catch unreachable; // Both have the same bound.
    write_record(renewer, &record);
    renewer.state = .certificate_write;
}

pub fn found(renewer: *Renewer, body: []const u8, version_text: []const u8, now: Time) void {
    const version = storage_object.Version.from(version_text) catch return renewer.stop_with(.storage_unreadable, now);
    const result = switch (renewer.state) {
        .ledger_read => found_ledger(renewer, body, version, now),
        .first_number_read => found_first_number(renewer, body, now),
        .account_read => found_account(renewer, body, version, now),
        .ledger_check => return check_ledger(renewer, body, version, now),
        .certificate_check => check_certificate(renewer, body, now),
        .current_read => found_current(renewer, body, version, now),
        else => unreachable, // No other state reads.
    };
    result catch |err| renewer.stop_with(switch (err) {
        error.RecordUnreadable => .storage_unreadable,
        error.KeyUnreadable => .key_unreadable,
    }, now);
}

const FoundError = error{ RecordUnreadable, KeyUnreadable };

fn found_ledger(renewer: *Renewer, body: []const u8, version: storage_object.Version, now: Time) FoundError!void {
    const options = &renewer.options;
    const ledger = try stored_record.read(Ledger, body, options.crypto.features);
    if (!ledger.is_whole()) return error.RecordUnreadable;
    if (!std.mem.eql(u8, ledger.owner.slice(), options.owner)) return renewer.stop_with(.owned_by_another, now);
    var unused: message.Key = .{};
    const path = path_of(renewer, .ledger);
    try sealed_key.open(options.crypto, options.storage_key, path.slice(), &ledger.storage_key_check, &unused);
    renewer.ledger = ledger;
    renewer.ledger_version = version;
    renewer_work.choose(renewer, now);
}

fn found_first_number(renewer: *Renewer, body: []const u8, now: Time) FoundError!void {
    const current = try stored_record.read(storage_object.Current, body, renewer.options.crypto.features);
    begin_ledger(renewer, current.number, now);
}

/// A certificate that is there already keeps its number, also when somebody deleted its ledger.
fn begin_ledger(renewer: *Renewer, last_number: u64, now: Time) void {
    const options = &renewer.options;
    const path = path_of(renewer, .ledger);
    renewer.ledger = .{
        .number = last_number,
        .storage_key_check = sealed_key.seal(options.crypto, options.storage_key, path.slice(), &.{}),
    };
    renewer.ledger.owner.set(options.owner) catch unreachable; // `init` checked it.
    renewer.ledger_version = null;
    renewer_work.choose(renewer, now);
}

fn found_account(renewer: *Renewer, body: []const u8, version: storage_object.Version, now: Time) FoundError!void {
    const options = &renewer.options;
    const account = try stored_record.read(storage_object.Account, body, options.crypto.features);
    const path = path_of(renewer, .account);
    try sealed_key.open(options.crypto, options.account_storage_key, path.slice(), &account.key, &renewer.account_key);
    renewer.account = account;
    renewer.account_version = version;
    renewer_work.choose(renewer, now);
}

fn check_ledger(renewer: *Renewer, body: []const u8, version: storage_object.Version, now: Time) void {
    // No other copy can write these bytes: they hold the random name of this one.
    if (std.mem.eql(u8, body, renewer.body.slice())) return ledger_written(renewer, version, now);
    const is_as_before = if (renewer.ledger_version) |*last| std.mem.eql(u8, last.slice(), version.slice()) else false;
    if (is_as_before) {
        renewer.state = .ledger_write;
        return;
    }
    leave_to_another(renewer);
}

/// Another copy works on the certificate now. It may use the proof too, so the proof stays.
fn leave_to_another(renewer: *Renewer) void {
    renewer.proof = null;
    renewer.read_ledger();
}

/// A copy that had this order before may have written the certificate. Its key is then the one of the order.
fn check_certificate(renewer: *Renewer, body: []const u8, now: Time) FoundError!void {
    const options = &renewer.options;
    const record = try stored_record.read(storage_object.CertificateRecord, body, options.crypto.features);
    const path = certificate_path(renewer);
    var key: message.Key = .{};
    defer key.wipe();
    try stored_certificate.open_key(options.crypto, options.storage_key, &path, &record, &key);
    if (!std.mem.eql(u8, &key.public_key, &renewer.issuance.key.public_key)) return renewer.stop_with(.number_taken, now);
    renewer.state = .current_read;
}

fn found_current(renewer: *Renewer, body: []const u8, version: storage_object.Version, now: Time) FoundError!void {
    const current = try stored_record.read(storage_object.Current, body, renewer.options.crypto.features);
    // The number never goes back, whatever a copy that was slow does.
    if (current.number >= number_to_use(renewer)) return current_is_right(renewer, now);
    write_current(renewer, version);
}

/// The number that `current` must have: of the new certificate, or of the one in use.
fn number_to_use(renewer: *const Renewer) u64 {
    return if (renewer.is_issuing) renewer.ledger.number else renewer.ledger.current.?;
}

fn current_is_right(renewer: *Renewer, now: Time) void {
    if (renewer.is_issuing) renewer_work.finish(renewer) else renewer_work.ask(renewer, now);
}

fn write_current(renewer: *Renewer, last: ?storage_object.Version) void {
    renewer.current_version = last;
    write_record(renewer, &storage_object.Current{ .number = number_to_use(renewer) });
    renewer.state = .current_write;
}

pub fn absent(renewer: *Renewer, now: Time) void {
    switch (renewer.state) {
        .ledger_read => renewer.state = .first_number_read,
        .first_number_read => begin_ledger(renewer, 0, now),
        .account_read => make_account(renewer),
        .ledger_check => if (renewer.ledger_version == null) {
            renewer.state = .ledger_write;
        } else leave_to_another(renewer),
        .certificate_check => renewer.state = .certificate_write,
        .current_read => write_current(renewer, null),
        else => unreachable, // No other state reads.
    }
}

fn make_account(renewer: *Renewer) void {
    const options = &renewer.options;
    options.crypto.certificate_request.generate_key(&renewer.account_key) catch
        @panic("the source of random bytes gives zeros");
    const path = path_of(renewer, .account);
    const account: storage_object.Account = .{ .key = sealed_key.seal(options.crypto, options.account_storage_key, path.slice(), &renewer.account_key) };
    renewer.account_version = .{};
    write_record(renewer, &account);
    renewer.state = .account_write;
}

pub fn written(renewer: *Renewer, version_text: []const u8, now: Time) void {
    const version = storage_object.Version.from(version_text) catch return renewer.stop_with(.storage_unreadable, now);
    switch (renewer.state) {
        .ledger_write => ledger_written(renewer, version, now),
        .account_write => if (renewer.is_issuing) {
            renewer.account_version = version;
            account_saved(renewer);
        } else {
            // The key that the storage took is the one to use, so read it.
            renewer.state = .account_read;
        },
        .certificate_write => renewer.state = .current_read,
        .current_write => current_is_right(renewer, now),
        else => unreachable, // No other state writes.
    }
}

fn ledger_written(renewer: *Renewer, version: storage_object.Version, now: Time) void {
    renewer.ledger = renewer.changed;
    renewer.ledger_version = version;
    renewer.storage_tries = 0;
    renewer_work.go_on(renewer, now);
}

fn account_saved(renewer: *Renewer) void {
    renewer.issuance.saved();
    renewer.state = .issuing;
}

/// Reads the object of a write that did not happen, or that nobody knows about.
pub fn look_again(renewer: *Renewer) void {
    renewer.state = switch (renewer.state) {
        .ledger_write => .ledger_check,
        .certificate_write => .certificate_check,
        .current_write => .current_read,
        // The key is there, and the authority gives the URL of its account again.
        .account_write => if (renewer.is_issuing) return account_saved(renewer) else .account_read,
        else => unreachable, // No other state writes.
    };
}
