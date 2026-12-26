//! Keeps the certificates of Pebble in MinIO, an object storage with Amazon S3's API, over real connections.
//! `minio_check.sh` starts both, and then this program with the file of their certificate authorities.
const std = @import("std");
const cigarra = @import("cigarra");
const server = @import("server");

const World = server.World;
const Answer = cigarra.storage.Answer;

/// The names of `minio_check.sh`.
const right: World.BucketOptions = .{
    .url = "https://certificates.storage.test:9000",
};

/// Too large for a stack.
var shared_world: World = undefined;

pub fn main(process: std.process.Init) !void {
    const world = &shared_world;
    try world.init(process, &.{ .name = "minio", .directory_url = "https://localhost:14000/dir" });
    try world.open_bucket(&right);
    // Any read opens the connection.
    _ = try world.read("first", world.unix_ms());
    const port = try world.bucket_port();
    try world.get_and_renew(&.{ .name = "*.us.example.test", .profile = "default" }, 70 * cigarra.time.day_ms);
    if (port == null or try world.bucket_port() != port) return error.ConnectionNotKept;
    try conditions(world);
    try largest_object(world);
    try wrong_clock(world);
    try world.close_bucket();
    try failures(world);
}

fn write(world: *World, path: []const u8, body: []const u8, condition: cigarra.storage.Condition) !Answer {
    return world.write(&.{ .path = path, .body = body, .condition = condition });
}

fn version_of(answer: Answer) !cigarra.storage.Version {
    return switch (answer) {
        .written => |version| .from(version),
        else => error.NotWritten,
    };
}

fn expect_refused(answer: Answer) !void {
    if (answer != .refused) return error.NotRefused;
}

fn expect_body(world: *World, path: []const u8, body: []const u8, version: *const cigarra.storage.Version) !void {
    const found = switch (try world.read(path, world.unix_ms())) {
        .found => |found| found,
        else => return error.NotFound,
    };
    if (!std.mem.eql(u8, found.body, body) or !std.mem.eql(u8, found.version, version.slice())) return error.OtherObject;
}

/// The storage does a write only while its condition holds. Two copies of a renewer are safe because of this.
fn conditions(world: *World) !void {
    const path = "ca.test/_wildcard.a.test/ledger";
    if (try world.read(path, world.unix_ms()) != .absent) return error.NotAbsent;
    try expect_refused(try write(world, path, "0", .{ .has_version = "\"1\"" }));
    const first = try version_of(try write(world, path, "1", .is_new));
    try expect_refused(try write(world, path, "2", .is_new));
    const second = try version_of(try write(world, path, "2", .{ .has_version = first.slice() }));
    try expect_refused(try write(world, path, "3", .{ .has_version = first.slice() }));
    try expect_body(world, path, "2", &second);
    std.debug.print("minio: a write happens only while its condition holds\n", .{});
}

fn largest_object(world: *World) !void {
    const body: [cigarra.limits.object_bytes_max]u8 = @splat('x');
    const version = try version_of(try write(world, "ca.test/largest", &body, .is_new));
    try expect_body(world, "ca.test/largest", &body, &version);

    // Somebody else wrote it. It is there, and no record that can be read.
    const too_large: [2 * cigarra.limits.response_bytes_max]u8 = @splat('x');
    const other = try version_of(try write(world, "ca.test/too-large", &too_large, .is_new));
    try expect_body(world, "ca.test/too-large", "", &other);
}

fn wrong_clock(world: *World) !void {
    const answer = try world.read("ca.test/largest", world.unix_ms() - cigarra.time.hour_ms);
    try expect_failure(answer, 403, "RequestTimeTooSkewed");
}

fn expect_failure(answer: Answer, status: ?u16, code: []const u8) !void {
    const failure = switch (answer) {
        .unread, .unwritten => |failure| failure,
        else => return error.NotAFailure,
    };
    if (failure.status != status or !std.mem.eql(u8, failure.code, code)) {
        std.debug.print("minio: {?d} {s} in place of {?d} {s}\n", .{ failure.status, failure.code, status, code });
        return error.OtherFailure;
    }
}

/// With wrong settings, nobody learns that an object is absent or that a write was refused.
fn failures(world: *World) !void {
    var wrong_secret = right;
    wrong_secret.secret_access_key = "another-secret";
    var wrong_bucket = right;
    wrong_bucket.url = "https://another.storage.test:9000";
    var wrong_host = right;
    wrong_host.url = "https://certificates.storage.example:9000";
    var closed_port = right;
    closed_port.url = "https://certificates.storage.test:9999";
    for ([_]struct { World.BucketOptions, ?u16, []const u8 }{
        .{ wrong_secret, 403, "SignatureDoesNotMatch" },
        .{ wrong_bucket, 404, "NoSuchBucket" },
        .{ wrong_host, null, "" },
        .{ closed_port, null, "" },
    }) |case| {
        const options, const status, const code = case;
        try world.open_bucket(&options);
        try expect_failure(try world.read("ca.test/largest", world.unix_ms()), status, code);
        try expect_failure(try write(world, "ca.test/new", "1", .is_new), status, code);
        try world.close_bucket();
    }
    std.debug.print("minio: a wrong secret, bucket or host is a failure with a name\n", .{});
}
