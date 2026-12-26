//! Reads and writes the objects of a renewer or of a reader in a storage that speaks Amazon S3's API, one at a
//! time, over HTTPS. Cloudflare R2 and MinIO speak it too.
//!
//! It opens no socket. Its `http` is a hosted client of colibri, which the program runs on its own loop beside
//! its other ones. For each `read` and `write` of the library, the program calls the one of the same name here,
//! and then `take_answer` after each turn of the loop until there is one.
const std = @import("std");
const colibri = @import("colibri");
const https_exchange = @import("../https_exchange.zig");
const limits = @import("../limits.zig");
const Time = @import("../time.zig").Time;
const bucket_module = @import("bucket.zig");
const storage_object = @import("storage_object.zig");

const Address = colibri.client.Address;
const Http = https_exchange.Http;
const s3 = colibri.s3;

pub const Options = bucket_module.Options;
pub const InitError = bucket_module.InitError;
pub const Failure = bucket_module.Failure;
const Reply = bucket_module.Reply;

/// What came of a read or of a write. The renewer and the reader have a function of the same name for each. It
/// stays good until the next request.
pub const Answer = union(enum) {
    found: Found,
    absent,
    unread: Failure,
    /// The new version of the object.
    written: []const u8,
    refused,
    unwritten: Failure,
};

pub const Found = struct { body: []const u8, version: []const u8 };

/// It has about 400 KiB, too large for a stack, and stays in place while it lives. One is enough for all the
/// renewers and readers of a bucket that take turns.
pub const Client = struct {
    /// The program's loop runs it: `turn`, `complete`, `shutdown` and `stopped`.
    http: Http,
    bucket: bucket_module.Bucket,
    kind: enum { read, write },

    pub const HttpClient = Http;

    pub fn init(client: *Client, options: *const Options) InitError!void {
        // A storage that compresses an object gives it a weak version, which no condition can name
        // (RFC 9110 §8.8.1).
        try client.bucket.init(&client.http, options, .{ .name = "accept-encoding", .value = "identity" });
    }

    /// Ends the client. The program calls it after `http.stopped()`.
    pub fn deinit(client: *Client) void {
        client.http.deinit();
        client.* = undefined;
    }

    /// Gives the client new addresses, each with port 0, for its next connection. They stay the program's.
    pub fn set_addresses(client: *Client, addresses: []const Address) void {
        client.bucket.exchange.set_addresses(addresses);
    }

    /// Reads an object. `now` is the wall clock, which the signature holds. S3 refuses one that is wrong by more
    /// than 15 minutes. The program turns `http` next.
    pub fn read(client: *Client, path: []const u8, now: Time, now_ns: u64) void {
        client.kind = .read;
        client.bucket.get(path, now, now_ns);
    }

    /// Writes an object, if its condition holds. The body and the version stay in place until `take_answer`
    /// gives an answer, as those of a renewer do.
    pub fn write(client: *Client, wanted: *const storage_object.Write, now: Time, now_ns: u64) void {
        client.kind = .write;
        const condition: s3.Condition = switch (wanted.condition) {
            .is_new => .absent,
            .has_version => |version| .{ .matches = version },
        };
        client.bucket.put(wanted.path, wanted.body, condition, now, now_ns);
    }

    /// What came of the request, once it ended. The program calls it after each turn of its loop, and at
    /// `wake_time` too.
    pub fn take_answer(client: *Client, now_ns: u64) ?Answer {
        const ended = client.bucket.take(now_ns) orelse return null;
        return switch (client.kind) {
            .read => answer_to_read(ended.reply),
            .write => answer_to_write(ended.reply),
        };
    }

    /// When the program calls `take_answer` at the latest: at once for an answer that is there. Null when no
    /// request runs.
    pub fn wake_time(client: *const Client) ?u64 {
        return client.bucket.exchange.wake_time();
    }

    /// Forgets the request, for a program that ends its renewer or its reader.
    pub fn cancel(client: *Client, now_ns: u64) void {
        client.bucket.exchange.cancel(now_ns);
    }
};

fn answer_to_read(received: ?Reply) Answer {
    const reply = received orelse return .{ .unread = .{} };
    if (reply.status == 200) {
        if (version_of(&reply)) |version| return .{ .found = .{ .body = reply.body, .version = version } };
    }
    if (reply.is_missing_object()) return .absent;
    return .{ .unread = reply.failure() };
}

fn answer_to_write(received: ?Reply) Answer {
    const reply = received orelse return .{ .unwritten = .{} };
    if (reply.status == 200) {
        if (version_of(&reply)) |version| return .{ .written = version };
    }
    // S3 gives 404 when `If-Match` names a version of an object that is gone.
    if (reply.status == 412 or reply.is_missing_object()) return .refused;
    return .{ .unwritten = reply.failure() };
}

/// The version that a later write can name in its condition.
fn version_of(reply: *const Reply) ?[]const u8 {
    const version = reply.version orelse return null;
    comptime std.debug.assert(s3.constants.limits.entity_tag_len_max <= limits.object_version_bytes_max);
    return if (s3.response.is_entity_tag(version)) version else null;
}

const testing = std.testing;

const error_body = bucket_module.error_body;

test "a read finds an object, or knows that there is none, or knows nothing" {
    const found = answer_to_read(.{ .status = 200, .version = "\"1\"", .body = "x" }).found;
    try testing.expectEqualStrings("x", found.body);
    try testing.expectEqualStrings("\"1\"", found.version);
    try testing.expectEqual(.absent, answer_to_read(.{ .status = 404, .body = error_body("NoSuchKey") }));
    for ([_]?Reply{
        null,
        .{ .status = 404 },
        .{ .status = 404, .body = error_body("NoSuchBucket") },
        .{ .status = 403, .body = error_body("NoSuchKey") },
        .{ .status = 200, .body = "x" },
        .{ .status = 200, .version = "W/\"1\"", .body = "x" },
        .{ .status = 206, .version = "\"1\"", .body = "x" },
        .{ .status = 503, .version = "\"1\"" },
    }) |reply| try testing.expect(answer_to_read(reply) == .unread);
}

test "a write is refused only when the storage says that its condition does not hold" {
    try testing.expectEqualStrings("\"2\"", answer_to_write(.{ .status = 200, .version = "\"2\"" }).written);
    try testing.expectEqual(.refused, answer_to_write(.{ .status = 412, .body = error_body("PreconditionFailed") }));
    try testing.expectEqual(.refused, answer_to_write(.{ .status = 404, .body = error_body("NoSuchKey") }));
    for ([_]?Reply{
        null,
        .{ .status = 200 },
        .{ .status = 404, .body = error_body("NoSuchBucket") },
        // Another write runs at the same time.
        .{ .status = 409, .body = error_body("ConditionalRequestConflict") },
        .{ .status = 500 },
    }) |reply| try testing.expect(answer_to_write(reply) == .unwritten);
}
