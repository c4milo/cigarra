//! Adds and removes the files of proofs in a public bucket, one at a time, over HTTPS. The bucket holds proofs alone,
//! and never the certificates.
//!
//! It opens no socket. Its `http` is a hosted client of colibri, which the program runs on its own loop beside its
//! other ones. For each `write` of an `http_challenge.Publisher`, the program calls `write` here, and then
//! `take_answer` after each turn of the loop until there is one.
const std = @import("std");
const colibri = @import("colibri");
const https_exchange = @import("../https_exchange.zig");
const Time = @import("../time.zig").Time;
const Change = @import("../http_challenge/http_publisher.zig").Change;
const bucket_module = @import("bucket.zig");

const Http = https_exchange.Http;
const Reply = bucket_module.Reply;
const Failure = bucket_module.Failure;

/// What came of a change. A publisher has a function of the same name for each.
pub const Answer = union(enum) {
    written,
    /// The key or the bucket is wrong.
    refused: Failure,
    unwritten: Failure,
};

/// It has about 400 KiB, too large for a stack, and stays in place while it lives. One is enough for all the
/// certificates that take turns.
pub const Client = struct {
    /// The program's loop runs it: `turn`, `complete`, `shutdown` and `stopped`.
    http: Http,
    bucket: bucket_module.Bucket,
    kind: Change.Kind,

    pub const HttpClient = Http;

    pub fn init(client: *Client, options: *const bucket_module.Options) bucket_module.InitError!void {
        // The storage gives this header back with the file, so no cache on the way to the authority keeps it.
        try client.bucket.init(&client.http, options, .{ .name = "cache-control", .value = "no-store" });
    }

    /// Ends the client. The program calls it after `http.stopped()`.
    pub fn deinit(client: *Client) void {
        client.http.deinit();
        client.* = undefined;
    }

    /// Gives the client new addresses, each with port 0, for its next connection. They stay the program's.
    pub fn set_addresses(client: *Client, addresses: []const colibri.client.Address) void {
        client.bucket.exchange.set_addresses(addresses);
    }

    /// Adds or removes a file. Its path and its content stay in place until `take_answer` gives an answer, as those
    /// of a publisher do. Each file has a name of its own, so the write needs no condition. `now` is the wall clock,
    /// which the signature holds. The program turns `http` next.
    pub fn write(client: *Client, change: *const Change, now: Time, now_ns: u64) void {
        client.kind = change.kind;
        switch (change.kind) {
            .add => client.bucket.put(change.path, change.content, .none, now, now_ns),
            .remove => client.bucket.delete(change.path, now, now_ns),
        }
    }

    /// What came of the change, once it ended. The program calls it after each turn of its loop, and at `wake_time`
    /// too.
    pub fn take_answer(client: *Client, now_ns: u64) ?Answer {
        const ended = client.bucket.take(now_ns) orelse return null;
        return answer_to(client.kind, ended.reply);
    }

    /// When the program calls `take_answer` at the latest: at once for an answer that is there. Null when no
    /// request runs.
    pub fn wake_time(client: *const Client) ?u64 {
        return client.bucket.exchange.wake_time();
    }

    /// Forgets the change, for a program that ends its renewer.
    pub fn cancel(client: *Client, now_ns: u64) void {
        client.bucket.exchange.cancel(now_ns);
    }
};

/// A storage answers 204 to a removal whether or not the file was there, and some say 404 (S3 API Reference,
/// "DeleteObject").
fn answer_to(kind: Change.Kind, received: ?Reply) Answer {
    const reply = received orelse return .{ .unwritten = .{} };
    if (reply.status == 200 or reply.status == 204) return .written;
    if (kind == .remove and reply.is_missing_object()) return .written;
    const failure = reply.failure();
    return if (is_refusal(&failure)) .{ .refused = failure } else .{ .unwritten = failure };
}

/// An answer with no name of an error can be one of a proxy, and says nothing. A slow request, a write at the same
/// time and too many requests pass by themselves. S3 says the first one with 400 (S3 API Reference, "Error
/// Responses").
fn is_refusal(failure: *const Failure) bool {
    const status = failure.status.?;
    if (failure.code.len == 0 or std.mem.eql(u8, failure.code, "RequestTimeout")) return false;
    return status >= 400 and status < 500 and status != 408 and status != 409 and status != 429;
}

const testing = std.testing;
const error_body = bucket_module.error_body;

test "a proof's file is written, refused, or in doubt" {
    for ([_]u16{ 200, 204 }) |status| try testing.expectEqual(.written, answer_to(.add, .{ .status = status }));
    for ([_]Reply{ .{ .status = 403, .body = error_body("AccessDenied") }, .{ .status = 404, .body = error_body("NoSuchBucket") } }) |reply| {
        try testing.expectEqual(reply.status, answer_to(.add, reply).refused.status);
        try testing.expectEqual(reply.status, answer_to(.remove, reply).refused.status);
    }
    for ([_]?Reply{
        null,
        .{ .status = 403, .body = "<html>" },
        .{ .status = 404 },
        .{ .status = 400, .body = error_body("RequestTimeout") },
        .{ .status = 409, .body = error_body("OperationAborted") },
        .{ .status = 429, .body = error_body("SlowDown") },
        .{ .status = 503, .body = error_body("SlowDown") },
        .{ .status = 307, .body = error_body("TemporaryRedirect") },
    }) |reply| try testing.expect(answer_to(.add, reply) == .unwritten);
}

test "a file that is not there is taken away, and is not added" {
    const missing: Reply = .{ .status = 404, .body = error_body("NoSuchKey") };
    try testing.expectEqual(.written, answer_to(.remove, missing));
    try testing.expect(answer_to(.add, missing) != .written);
}
