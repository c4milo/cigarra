//! The newest certificate of a name, for a program that uses it and does not renew it. The reader looks in the
//! storage every few minutes, checks what is new, and goes on with what it has when that is not right.
//!
//! It does no I/O. `next` says what the program must do, and the program tells it what came of that.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const Text = @import("../text.zig").Text;
const Time = @import("../time.zig").Time;
const name_module = @import("../name.zig");
const renewal_plan = @import("../renewal/renewal_plan.zig");
const sealed_key = @import("../storage/sealed_key.zig");
const storage_object = @import("../storage/storage_object.zig");
const stored_certificate = @import("../storage/stored_certificate.zig");
const stored_record = @import("../storage/stored_record.zig");

const Opened = stored_certificate.Opened;

/// Each slice and pointer must stay as long as the reader. They are the ones of the renewer.
pub const Options = struct {
    crypto: *const stdx.crypto.Context,
    /// The directory of the authority. Its host is a folder of the storage.
    directory_url: []const u8,
    /// The name of the certificate: a host name, or a wildcard.
    name: []const u8,
    /// Opens the private key.
    storage_key: *const sealed_key.StorageKey,
};

pub const InitError = error{
    /// The URL is not HTTPS, or its host cannot be a folder.
    DirectoryUrlInvalid,
    /// The name is no host name in small letters, and no wildcard of one.
    NameInvalid,
    /// The storage key is all zeros, so the program never set it.
    StorageKeyMissing,
};

/// What the program must do next.
pub const Step = union(enum) {
    /// Read this object. Answer with `found`, `absent` or `unread`.
    read: []const u8,
    /// Use this certificate for each new connection. It has no answer: call `next` again.
    use: Use,
    /// There is nothing to do before this time.
    next_check: NextCheck,
};

pub const Use = struct {
    /// It stays good until the call of `next` that follows the next `use`.
    certificate: *const Opened,
    /// Save it on the disk of this computer in place of the last one, and give it to `start_from` when the
    /// program starts again. The program then has a certificate also when the storage is down. The private key in
    /// it is encrypted. It stays good until the next call of the reader.
    copy: []const u8,
};

pub const NextCheck = struct {
    until: Time,
    failure: ?Failure = null,
};

/// Why the last look gave no certificate. The one in use stays in use.
pub const Failure = enum {
    /// The storage failed. The reader tries again.
    storage_unavailable,
    /// The storage has no certificate for the name. The renewer has not put the first one there, or the name or
    /// the directory is another one than the renewer's.
    certificate_missing,
    /// An object of the storage is no record that this version can read. A person must look.
    storage_unreadable,
    /// The private key does not open with the storage key, or somebody changed the certificate. A person must look.
    key_unreadable,
    /// The certificate is one of another key or another name. A person must look.
    certificate_wrong,
    /// The certificate has ended, or is not valid yet. A person must look at the renewer, and at the clock.
    dates_wrong,
    /// The certificate was issued before the one in use. A person must look: somebody put an old one back.
    certificate_older,

    pub fn needs_person(failure: Failure) bool {
        return switch (failure) {
            .storage_unavailable, .certificate_missing => false,
            .storage_unreadable, .key_unreadable, .certificate_wrong, .dates_wrong, .certificate_older => true,
        };
    }

    fn of(err: stored_certificate.OpenError) Failure {
        return switch (err) {
            error.RecordUnreadable, error.ChainUnreadable => .storage_unreadable,
            error.KeyUnreadable => .key_unreadable,
            error.KeyMismatch, error.NameMissing => .certificate_wrong,
            error.DatesWrong => .dates_wrong,
        };
    }

    fn wait_ms(failure: Failure) Time {
        return if (failure.needs_person()) limits.reader_check_ms else limits.failure_wait_ms;
    }
};

/// What the program can show about the certificate.
pub const Report = struct {
    /// The number of the certificate in use. Null when there is none.
    number: ?u64,
    /// When the certificate in use ends.
    not_after: ?Time,
    /// What was wrong at the last look.
    failure: ?Failure,
    /// A person must look: the certificate in use ends soon, or no first one came, or the failure is one that stays.
    needs_person: bool,
};

/// It has about 70 KiB.
pub const Reader = struct {
    options: Options,
    state: enum { current_read, certificate_read, using, idle } = .current_read,
    /// Whether the last step waits for its answer.
    is_awaiting: bool = false,

    /// The certificate in use, and the place where the next one is checked.
    places: [2]Opened = .{ .{}, .{} },
    used_place: u1 = 0,
    /// The number of the certificate in use.
    number: ?u64 = null,
    /// The number that `current` had at the last look.
    new_number: u64 = 0,
    /// The checks in a row that failed.
    failures: u32 = 0,

    next_check: NextCheck = .{ .until = 0 },
    /// When the wait began. A clock that went back ends it.
    wait_began: Time = 0,
    path: storage_object.Path = .{},
    copy: Text(limits.reader_copy_bytes_max) = .{},

    pub fn init(reader: *Reader, options: *const Options) InitError!void {
        if (!storage_object.is_directory_url(options.directory_url)) return error.DirectoryUrlInvalid;
        if (!name_module.is_valid(options.name)) return error.NameInvalid;
        if (!sealed_key.is_set(options.storage_key)) return error.StorageKeyMissing;
        reader.* = .{ .options = options.* };
    }

    /// Writes zeros over the private keys.
    pub fn deinit(reader: *Reader) void {
        for (&reader.places) |*place| place.wipe();
        reader.* = undefined;
    }

    /// Starts from the copy that the program saved at the last `use`, before the first call of `next`. After an
    /// error the reader starts from the storage alone.
    pub fn start_from(reader: *Reader, copy: []const u8, now: Time) stored_certificate.OpenError!void {
        std.debug.assert(reader.state == .current_read and !reader.is_awaiting and reader.number == null);
        const line, const body = std.mem.cutScalar(u8, copy, '\n') orelse return error.RecordUnreadable;
        reader.new_number = try stored_certificate.read_number(line, reader.options.crypto.features);
        try reader.open_new(body, now);
        reader.use_new(body);
        // The storage may have a newer one.
        reader.next_check = .{ .until = now };
        reader.wait_began = now;
    }

    pub fn next(reader: *Reader, now: Time) Step {
        std.debug.assert(!reader.is_awaiting);
        const is_due = now >= reader.next_check.until or now < reader.wait_began;
        if (reader.state == .idle and is_due) reader.state = .current_read;
        // The program has the new certificate now, so nobody needs the key of the last one.
        if (reader.state != .using) reader.free_place().wipe();
        switch (reader.state) {
            .using => {
                reader.state = .idle;
                return .{ .use = .{ .certificate = reader.certificate().?, .copy = reader.copy.slice() } };
            },
            .idle => return .{ .next_check = reader.next_check },
            .current_read, .certificate_read => {
                reader.path = reader.path_of(if (reader.state == .current_read) .current else .{ .certificate = reader.new_number });
                reader.is_awaiting = true;
                return .{ .read = reader.path.slice() };
            },
        }
    }

    pub fn found(reader: *Reader, body: []const u8, now: Time) void {
        reader.answered();
        switch (reader.state) {
            .current_read => reader.found_current(body, now),
            .certificate_read => {
                reader.open_new(body, now) catch |err| return reader.check_later(.of(err), now);
                if (reader.is_new_older()) return reader.check_later(.certificate_older, now);
                reader.check_later(null, now);
                reader.use_new(body);
            },
            .using, .idle => unreachable, // Neither reads.
        }
    }

    pub fn absent(reader: *Reader, now: Time) void {
        reader.answered();
        reader.check_later(.certificate_missing, now);
    }

    pub fn unread(reader: *Reader, now: Time) void {
        reader.answered();
        reader.check_later(.storage_unavailable, now);
    }

    /// The certificate in use. Null until the first `use`.
    pub fn certificate(reader: *const Reader) ?*const Opened {
        return if (reader.number == null) null else &reader.places[reader.used_place];
    }

    pub fn report(reader: *const Reader, now: Time) Report {
        const used = if (reader.certificate()) |opened| &opened.certificate else null;
        const is_late = if (used) |known| now > renewal_plan.alarm_time(known) else reader.failures >= limits.alarm_failures;
        const failure = reader.next_check.failure;
        return .{
            .number = reader.number,
            .not_after = if (used) |known| known.not_after else null,
            .failure = failure,
            .needs_person = is_late or (failure != null and failure.?.needs_person()),
        };
    }

    fn found_current(reader: *Reader, body: []const u8, now: Time) void {
        const number = stored_certificate.read_number(body, reader.options.crypto.features) catch |err| return reader.check_later(.of(err), now);
        // An object of a certificate never changes, so the same number is the same certificate.
        if (number == reader.number) return reader.check_later(null, now);
        reader.new_number = number;
        reader.state = .certificate_read;
    }

    /// Checks the certificate `new_number` in the free place.
    fn open_new(reader: *Reader, body: []const u8, now: Time) stored_certificate.OpenError!void {
        const options = &reader.options;
        if (body.len > limits.object_bytes_max) return error.RecordUnreadable;
        try reader.free_place().open(&.{
            .crypto = options.crypto,
            .storage_key = options.storage_key,
            .directory_url = options.directory_url,
            .name = options.name,
            .number = reader.new_number,
        }, body, now);
    }

    fn is_new_older(reader: *Reader) bool {
        const used = reader.certificate() orelse return false;
        return reader.free_place().certificate.not_before < used.certificate.not_before;
    }

    /// Puts the certificate that `open_new` checked in the place of the one in use.
    fn use_new(reader: *Reader, body: []const u8) void {
        reader.used_place = 1 - reader.used_place;
        reader.number = reader.new_number;
        reader.write_copy(body);
        reader.state = .using;
    }

    fn write_copy(reader: *Reader, body: []const u8) void {
        const line = stored_record.write(&reader.copy.bytes, &storage_object.Current{ .number = reader.new_number }, reader.options.crypto.features) catch unreachable;
        reader.copy.len = line.len;
        for ([_][]const u8{ "\n", body }) |part| reader.copy.append(part) catch unreachable; // `open_new` checked the length.
    }

    fn free_place(reader: *Reader) *Opened {
        return &reader.places[1 - reader.used_place];
    }

    fn path_of(reader: *const Reader, object: storage_object.Object) storage_object.Path {
        return storage_object.path_of(reader.options.directory_url, reader.options.name, object);
    }

    fn check_later(reader: *Reader, failure: ?Failure, now: Time) void {
        reader.failures = if (failure == null) 0 else reader.failures +| 1;
        const wait_ms = if (failure) |known| known.wait_ms() else limits.reader_check_ms;
        reader.next_check = .{ .until = now + wait_ms, .failure = failure };
        reader.wait_began = now;
        reader.state = .idle;
    }

    fn answered(reader: *Reader) void {
        std.debug.assert(reader.is_awaiting);
        reader.is_awaiting = false;
    }
};
