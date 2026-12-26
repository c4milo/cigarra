//! Signs one request at a time to a bucket of a storage that speaks Amazon S3's API, and reads its answer. Each
//! client of the storage is made of it.
const std = @import("std");
const colibri = @import("colibri");
const stdx = @import("stdx");
const https_exchange = @import("../https_exchange.zig");
const limits = @import("../limits.zig");
const time_module = @import("../time.zig");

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
    /// "forbidden" for an object that is not there. The key of a `ProofClient` must allow writes and deletes. A key
    /// that needs a session token, such as one of a role in AWS, does not work yet.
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

/// Why nobody knows what is in the storage, for the log of the program.
pub const Failure = struct {
    /// The status of the answer. Null when none came. With 200, the storage gave the object no version (`ETag`)
    /// that a condition can name, so the library cannot use it.
    status: ?u16 = null,
    /// S3's name of the error, such as `SignatureDoesNotMatch`. Empty when the answer has none.
    code: []const u8 = "",
};

/// What the storage answered. It stays good until the next request.
pub const Reply = struct {
    status: u16,
    version: ?[]const u8 = null,
    body: []const u8 = "",

    /// A bucket that is not there gives 404 too, and says nothing about the object.
    pub fn is_missing_object(reply: *const Reply) bool {
        return reply.status == 404 and std.mem.eql(u8, reply.error_code(), "NoSuchKey");
    }

    pub fn failure(reply: *const Reply) Failure {
        return .{ .status = reply.status, .code = reply.error_code() };
    }

    /// The code goes to a log, so it is a name or nothing.
    fn error_code(reply: *const Reply) []const u8 {
        const code = s3.response.error_code(reply.body) orelse return "";
        if (code.len > limits.storage_error_bytes_max) return "";
        for (code) |byte| if (!std.ascii.isAlphanumeric(byte)) return "";
        return code;
    }
};

/// It stays in place while it lives.
pub const Bucket = struct {
    endpoint: s3.Endpoint,
    exchange: https_exchange.Exchange,
    signed: s3.Request,
    /// The one that this client adds to those of the signature.
    header: colibri.http.Field,
    headers: [1 + s3.constants.limits.fields_max]colibri.http.Field,

    /// `http` stays in place as long as the bucket. Each request has `header`.
    pub fn init(bucket: *Bucket, http: *Http, options: *const Options, header: colibri.http.Field) InitError!void {
        const origin = colibri.http.uri.https_origin(options.bucket_url) orelse return error.BucketUrlInvalid;
        bucket.endpoint = .{
            .host = origin.authority,
            .region = options.region,
            .access_key_id = options.access_key_id,
            .secret_access_key = options.secret_access_key,
            .crypto = options.crypto,
        };
        // Signs a request that never leaves, so that a wrong key is an error now and not at each request.
        bucket.signed.get(&bucket.endpoint, 0, "a", null) catch |err| return switch (err) {
            error.InvalidHost => error.BucketUrlInvalid,
            else => error.AccessKeyInvalid,
        };
        bucket.header = header;
        try bucket.exchange.init(http, &.{
            .crypto = options.crypto,
            .origin = origin,
            .addresses = options.addresses,
            .trusted = options.trusted,
            .unix_seconds = options.unix_seconds,
            .now_ns = options.now_ns,
        });
    }

    pub fn get(bucket: *Bucket, path: []const u8, now: Time, now_ns: u64) void {
        bucket.send(bucket.signed.get(&bucket.endpoint, seconds_of(now), path, null), "", now_ns);
    }

    /// The body stays in place until `take` gives an answer.
    pub fn put(bucket: *Bucket, path: []const u8, body: []const u8, condition: s3.Condition, now: Time, now_ns: u64) void {
        bucket.send(bucket.signed.put(&bucket.endpoint, seconds_of(now), path, body.len, condition), body, now_ns);
    }

    pub fn delete(bucket: *Bucket, path: []const u8, now: Time, now_ns: u64) void {
        bucket.send(bucket.signed.delete(&bucket.endpoint, seconds_of(now), path), "", now_ns);
    }

    fn send(bucket: *Bucket, signing: s3.Request.Error!void, body: []const u8, now_ns: u64) void {
        signing catch return bucket.exchange.send(null, now_ns);
        const signed = bucket.signed.client_headers();
        bucket.headers[0] = bucket.header;
        @memcpy(bucket.headers[1..][0..signed.len], signed);
        bucket.exchange.send(.{
            .method = bucket.signed.method,
            .path = bucket.signed.target(),
            .headers = bucket.headers[0 .. 1 + signed.len],
            .body = body,
        }, now_ns);
    }

    pub const Ended = struct { reply: ?Reply };

    /// How the request ended, with no reply when no answer came. Null while it runs.
    pub fn take(bucket: *Bucket, now_ns: u64) ?Ended {
        const ended = bucket.exchange.take(now_ns) orelse return null;
        return .{
            .reply = switch (ended) {
                .lost => null,
                .response => |response| reply_of(response, response.body_received()),
                // The library writes no object of this size. With no body, it is one that nobody can read.
                .too_large => |response| reply_of(response, ""),
            },
        };
    }
};

fn reply_of(response: *const colibri.client.Response, body: []const u8) Reply {
    return .{ .status = @intFromEnum(response.status), .version = response.headers.get("etag"), .body = body };
}

fn seconds_of(now: Time) u64 {
    return @intCast(@max(0, @divFloor(now, time_module.second_ms)));
}

/// For the tests of the clients.
pub fn error_body(comptime code: []const u8) []const u8 {
    return "<?xml version=\"1.0\"?>\n<Error><Code>" ++ code ++ "</Code><Message>No.</Message></Error>";
}

test "a failure has the name of the error, and nothing else that a storage wrote" {
    const failure = (Reply{ .status = 403, .body = error_body("SignatureDoesNotMatch") }).failure();
    try std.testing.expectEqual(403, failure.status);
    try std.testing.expectEqualStrings("SignatureDoesNotMatch", failure.code);
    for ([_][]const u8{ "", "<html>", error_body("a\nb"), error_body("a" ** 65) }) |body| {
        try std.testing.expectEqualStrings("", (Reply{ .status = 403, .body = body }).failure().code);
    }
}
