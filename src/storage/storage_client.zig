//! Reads and writes the objects of a renewer or of a reader in a storage that speaks Amazon S3's API, one at a
//! time, over HTTPS. Cloudflare R2 and MinIO speak it too.
//!
//! It opens no socket. Its `http` is a hosted client of colibri, which the program runs on its own loop beside
//! its other ones. For each `read` and `write` of the library, the program calls the one of the same name here,
//! and then `take_answer` after each turn of the loop until there is one.
const std = @import("std");
const colibri = @import("colibri");
const stdx = @import("stdx");
const https_exchange = @import("../https_exchange.zig");
const limits = @import("../limits.zig");
const time_module = @import("../time.zig");
const storage_object = @import("storage_object.zig");

const Address = colibri.client.Address;
const Http = https_exchange.Http;
const Time = time_module.Time;
const s3 = colibri.s3;

/// Each slice must stay as long as the client.
pub const Options = struct {
    /// Judges the storage's certificate, secures the connection, and signs the requests.
    crypto: stdx.crypto.Context,
    /// The bucket, as the start of the host: `https://<bucket>.<storage>`, with no path. Amazon's is
    /// `https://<bucket>.s3.<region>.amazonaws.com`.
    bucket_url: []const u8,
    /// The region of the bucket, such as `us-east-1`. Cloudflare R2's is `auto`.
    region: []const u8,
    /// A renewer's key must allow reads, writes and lists. A reader's needs no writes. Without lists, S3 says
    /// "forbidden" for an object that is not there. A key that needs a session token, such as one of a role in
    /// AWS, does not work yet.
    access_key_id: []const u8,
    secret_access_key: []const u8,
    /// The addresses of the host, each with port 0. The client looks up no name.
    addresses: []const Address,
    /// The certificate authorities that the program trusts for HTTPS, such as those of its system.
    trusted: []const colibri.tls.Anchor,
    /// The wall clock, for the dates of the storage's certificate.
    unix_seconds: u64,
    /// The clock of the program's loop.
    now_ns: u64,
};

pub const InitError = Http.InitError || error{
    /// The URL of the bucket is not HTTPS, has a path, or names an IP address in place of a host.
    BucketUrlInvalid,
    /// The region or a part of the access key is empty, too long, or holds a byte that no header may.
    AccessKeyInvalid,
};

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

/// Why nobody knows what is in the storage, for the log of the program.
pub const Failure = struct {
    /// The status of the answer. Null when none came. With 200, the storage gave the object no version (`ETag`)
    /// that a condition can name, so the library cannot use it.
    status: ?u16 = null,
    /// S3's name of the error, such as `SignatureDoesNotMatch`. Empty when the answer has none.
    code: []const u8 = "",
};

/// It has about 400 KiB, too large for a stack, and stays in place while it lives. One is enough for all the
/// renewers and readers of a bucket that take turns.
pub const Client = struct {
    /// The program's loop runs it: `turn`, `complete`, `shutdown` and `stopped`.
    http: Http,
    endpoint: s3.Endpoint,
    exchange: https_exchange.Exchange,
    kind: enum { read, write },
    signed: s3.Request,
    headers: [1 + s3.constants.limits.fields_max]colibri.http.Field,

    pub const HttpClient = Http;

    pub fn init(client: *Client, options: *const Options) InitError!void {
        const origin = colibri.http.uri.https_origin(options.bucket_url) orelse return error.BucketUrlInvalid;
        client.endpoint = .{
            .host = origin.authority,
            .region = options.region,
            .access_key_id = options.access_key_id,
            .secret_access_key = options.secret_access_key,
            .crypto = options.crypto,
        };
        // Signs a request that never leaves, so that a wrong key is an error now and not at each request.
        client.signed.get(&client.endpoint, 0, "a", null) catch |err| return switch (err) {
            error.InvalidHost => error.BucketUrlInvalid,
            else => error.AccessKeyInvalid,
        };
        // A storage that compresses an object gives it a weak version, which no condition can name
        // (RFC 9110 §8.8.1).
        client.headers[0] = .{ .name = "accept-encoding", .value = "identity" };
        try client.exchange.init(&client.http, &.{
            .crypto = options.crypto,
            .origin = origin,
            .addresses = options.addresses,
            .trusted = options.trusted,
            .unix_seconds = options.unix_seconds,
            .now_ns = options.now_ns,
        });
    }

    /// Ends the client. The program calls it after `http.stopped()`.
    pub fn deinit(client: *Client) void {
        client.http.deinit();
        client.* = undefined;
    }

    /// Gives the client new addresses, each with port 0, for its next connection. They stay the program's.
    pub fn set_addresses(client: *Client, addresses: []const Address) void {
        client.exchange.set_addresses(addresses);
    }

    /// Reads an object. `now` is the wall clock, which the signature holds. S3 refuses one that is wrong by more
    /// than 15 minutes. The program turns `http` next.
    pub fn read(client: *Client, path: []const u8, now: Time, now_ns: u64) void {
        client.kind = .read;
        client.send(client.signed.get(&client.endpoint, seconds_of(now), path, null), "", now_ns);
    }

    /// Writes an object, if its condition holds. The body and the version stay in place until `take_answer`
    /// gives an answer, as those of a renewer do.
    pub fn write(client: *Client, wanted: *const storage_object.Write, now: Time, now_ns: u64) void {
        client.kind = .write;
        const condition: s3.Condition = switch (wanted.condition) {
            .is_new => .absent,
            .has_version => |version| .{ .matches = version },
        };
        const signing = client.signed.put(&client.endpoint, seconds_of(now), wanted.path, wanted.body.len, condition);
        client.send(signing, wanted.body, now_ns);
    }

    fn send(client: *Client, signing: s3.Request.Error!void, body: []const u8, now_ns: u64) void {
        signing catch return client.exchange.send(null, now_ns);
        const signed = client.signed.client_headers();
        @memcpy(client.headers[1..][0..signed.len], signed);
        client.exchange.send(.{
            .method = client.signed.method,
            .path = client.signed.target(),
            .headers = client.headers[0 .. 1 + signed.len],
            .body = body,
        }, now_ns);
    }

    /// What came of the request, once it ended. The program calls it after each turn of its loop, and at
    /// `wake_time` too.
    pub fn take_answer(client: *Client, now_ns: u64) ?Answer {
        const ended = client.exchange.take(now_ns) orelse return null;
        const reply: ?Reply = switch (ended) {
            .lost => null,
            .response => |response| reply_of(response, response.body_received()),
            // The library writes no object of this size. With no body, it is one that nobody can read.
            .too_large => |response| reply_of(response, ""),
        };
        return switch (client.kind) {
            .read => answer_to_read(reply),
            .write => answer_to_write(reply),
        };
    }

    /// When the program calls `take_answer` at the latest: at once for an answer that is there. Null when no
    /// request runs.
    pub fn wake_time(client: *const Client) ?u64 {
        return client.exchange.wake_time();
    }

    /// Forgets the request, for a program that ends its renewer or its reader.
    pub fn cancel(client: *Client, now_ns: u64) void {
        client.exchange.cancel(now_ns);
    }
};

/// What the storage answered.
const Reply = struct { status: u16, version: ?[]const u8 = null, body: []const u8 = "" };

fn reply_of(response: *const colibri.client.Response, body: []const u8) Reply {
    return .{ .status = @intFromEnum(response.status), .version = response.headers.get("etag"), .body = body };
}

fn answer_to_read(received: ?Reply) Answer {
    const reply = received orelse return .{ .unread = .{} };
    if (reply.status == 200) {
        if (version_of(&reply)) |version| return .{ .found = .{ .body = reply.body, .version = version } };
    }
    // A bucket that is not there gives 404 too, and says nothing about the object.
    if (is_missing_object(&reply)) return .absent;
    return .{ .unread = failure_of(&reply) };
}

fn answer_to_write(received: ?Reply) Answer {
    const reply = received orelse return .{ .unwritten = .{} };
    if (reply.status == 200) {
        if (version_of(&reply)) |version| return .{ .written = version };
    }
    // S3 gives 404 when `If-Match` names a version of an object that is gone.
    if (reply.status == 412 or is_missing_object(&reply)) return .refused;
    return .{ .unwritten = failure_of(&reply) };
}

/// The version that a later write can name in its condition.
fn version_of(reply: *const Reply) ?[]const u8 {
    const version = reply.version orelse return null;
    comptime std.debug.assert(s3.constants.limits.entity_tag_len_max <= limits.object_version_bytes_max);
    return if (s3.response.is_entity_tag(version)) version else null;
}

fn is_missing_object(reply: *const Reply) bool {
    return reply.status == 404 and std.mem.eql(u8, s3.response.error_code(reply.body) orelse "", "NoSuchKey");
}

fn failure_of(reply: *const Reply) Failure {
    return .{ .status = reply.status, .code = readable_code(s3.response.error_code(reply.body) orelse "") };
}

/// The code goes to a log, so it is a name or nothing.
fn readable_code(code: []const u8) []const u8 {
    if (code.len > limits.storage_error_bytes_max) return "";
    for (code) |byte| if (!std.ascii.isAlphanumeric(byte)) return "";
    return code;
}

fn seconds_of(now: Time) u64 {
    return @intCast(@max(0, @divFloor(now, time_module.second_ms)));
}

const testing = std.testing;

fn error_body(comptime code: []const u8) []const u8 {
    return "<?xml version=\"1.0\"?>\n<Error><Code>" ++ code ++ "</Code><Message>No.</Message></Error>";
}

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

test "a failure has the name of the error, and nothing else that a storage wrote" {
    const failure = answer_to_read(.{ .status = 403, .body = error_body("SignatureDoesNotMatch") }).unread;
    try testing.expectEqual(403, failure.status);
    try testing.expectEqualStrings("SignatureDoesNotMatch", failure.code);
    for ([_][]const u8{ "", "<html>", error_body("a\nb"), error_body("a" ** 65) }) |body| {
        try testing.expectEqualStrings("", answer_to_read(.{ .status = 403, .body = body }).unread.code);
    }
}
