//! An authorization: the authority's record of whether an account controls one name (RFC 8555 §7.1.4).
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const json_walk = @import("../json_walk.zig");
const message = @import("../message.zig");
const name_module = @import("../name.zig");
const problem_module = @import("../problem.zig");
const challenge_proof = @import("challenge_proof.zig");

pub const Status = enum { pending, processing, valid, invalid, deactivated, expired, revoked };

pub const Authorization = struct {
    status: Status,
    /// The state of the challenge of the kind that the program asked for.
    challenge_status: Status,
    challenge_url: message.Url,
    /// Empty when the challenge has none.
    token: challenge_proof.Token,
    /// Why the authority did not accept the challenge.
    problem: problem_module.Problem,
};

pub const ReadError = error{
    /// The answer is no authorization, or is one of another name.
    AuthorizationUnreadable,
    /// The authority offers no challenge of the kind that the program can answer.
    ChallengeNotOffered,
};

/// Everything that one challenge of the list holds.
const Found = struct {
    status: ?Status = null,
    url: message.Url = .{},
    token: challenge_proof.Token = .{},
    problem: problem_module.Problem = .{},
    is_ours: bool = false,
};

const Reader = struct {
    kind: challenge_proof.Kind,
    name: []const u8,
    status: ?Status = null,
    names_ours: bool = false,
    is_wildcard: bool = false,
    /// The challenge that is read now, and the one of our kind.
    current: Found = .{},
    current_index: usize = 0,
    ours: ?Found = null,

    const challenge_prefix = "challenges.";

    fn take(reader: *Reader, item: json_walk.Item) error{AuthorizationUnreadable}!void {
        if (std.mem.startsWith(u8, item.path, challenge_prefix)) {
            if (item.index != reader.current_index) reader.end_challenge();
            reader.current_index = item.index;
            return reader.take_challenge(item.path[challenge_prefix.len..], item.value);
        }
        if (std.mem.eql(u8, item.path, "wildcard")) reader.is_wildcard = item.value == .boolean and item.value.boolean;
        const text = if (item.value == .string) item.value.string else return;
        if (std.mem.eql(u8, item.path, "status")) reader.status = try read_status(text);
        if (std.mem.eql(u8, item.path, "identifier.value")) reader.names_ours = std.mem.eql(u8, text, name_module.base_name(reader.name));
    }

    fn take_challenge(reader: *Reader, path: []const u8, value: json_walk.Value) error{AuthorizationUnreadable}!void {
        const error_prefix = "error.";
        if (std.mem.startsWith(u8, path, error_prefix)) return reader.current.problem.take(path[error_prefix.len..], value);
        const text = if (value == .string) value.string else return;
        if (std.mem.eql(u8, path, "type")) reader.current.is_ours = std.mem.eql(u8, text, reader.kind.type_name());
        if (std.mem.eql(u8, path, "status")) reader.current.status = try read_status(text);
        if (std.mem.eql(u8, path, "url")) reader.current.url = message.read_url(text) catch return error.AuthorizationUnreadable;
        // Another kind of challenge may have a token of another form, so only ours is checked, at the end.
        if (std.mem.eql(u8, path, "token")) reader.current.token = challenge_proof.read_token(text) catch .{};
    }

    fn end_challenge(reader: *Reader) void {
        if (reader.current.is_ours and reader.ours == null) reader.ours = reader.current;
        reader.current = .{};
    }

    fn finish(reader: *Reader) ReadError!Authorization {
        reader.end_challenge();
        const status = reader.status orelse return error.AuthorizationUnreadable;
        if (!reader.names_ours or reader.is_wildcard != name_module.is_wildcard(reader.name)) return error.AuthorizationUnreadable;
        // An authorization that has ended may list only the challenge that was used, and it needs no other.
        const is_open = status == .pending or status == .processing;
        const ours = reader.ours orelse if (is_open) return error.ChallengeNotOffered else Found{ .status = status };
        if (is_open and (ours.url.is_empty() or ours.token.is_empty())) return error.AuthorizationUnreadable;
        return .{
            .status = status,
            .challenge_status = ours.status orelse return error.AuthorizationUnreadable,
            .challenge_url = ours.url,
            .token = ours.token,
            .problem = ours.problem,
        };
    }
};

fn read_status(text: []const u8) error{AuthorizationUnreadable}!Status {
    return std.meta.stringToEnum(Status, text) orelse error.AuthorizationUnreadable;
}

/// Reads the authorization of `name`, with its challenge of the kind `kind`.
pub fn read(body: []const u8, kind: challenge_proof.Kind, name: []const u8, features: stdx.platform.CpuFeatures) ReadError!Authorization {
    var reader: Reader = .{ .kind = kind, .name = name };
    var strings: [limits.response_bytes_max]u8 = undefined;
    var walk: json_walk.Walk = .init(body, &strings, features);
    while (walk.next() catch return error.AuthorizationUnreadable) |item| {
        try reader.take(item);
    }
    return reader.finish();
}

const testing = std.testing;

const example =
    \\{"identifier":{"type":"dns","value":"a.test"},"status":"pending","expires":"2026-01-02T03:04:05Z","challenges":[
    \\{"type":"dns-persist-01","url":"https://ca.test/c/0","status":"pending","issuer-domain-names":["ca.test"]},
    \\{"type":"http-01","url":"https://ca.test/c/1","status":"pending","token":"tok-1"},
    \\{"type":"dns-01","url":"https://ca.test/c/2","status":"invalid","token":"tok-2","error":{"type":"urn:ietf:params:acme:error:dns","detail":"no record"}}]}
;

test "the challenge of our kind is found among the others" {
    const http = try read(example, .http_01, "a.test", .target());
    try testing.expectEqualStrings("tok-1", http.token.slice());
    try testing.expectEqual(Status.pending, http.challenge_status);
    try testing.expectEqualStrings("https://ca.test/c/1", http.challenge_url.slice());
    const dns = try read(example, .dns_01, "a.test", .target());
    try testing.expectEqual(Status.invalid, dns.challenge_status);
    try testing.expectEqual(Status.pending, dns.status);
    try testing.expectEqualStrings("no record", dns.problem.detail.slice());
}

test "an authorization of another name, or of the wildcard, is refused" {
    try testing.expectError(error.AuthorizationUnreadable, read(example, .dns_01, "b.test", .target()));
    try testing.expectError(error.AuthorizationUnreadable, read(example, .dns_01, "*.a.test", .target()));
    try testing.expectError(error.AuthorizationUnreadable, read("{}", .dns_01, "a.test", .target()));
    const none = "{\"identifier\":{\"value\":\"a.test\"},\"status\":\"pending\",\"challenges\":[]}";
    try testing.expectError(error.ChallengeNotOffered, read(none, .dns_01, "a.test", .target()));
    const valid = "{\"identifier\":{\"value\":\"a.test\"},\"status\":\"valid\",\"challenges\":[]}";
    try testing.expectEqual(Status.valid, (try read(valid, .dns_01, "a.test", .target())).status);
    const unsafe = "{\"identifier\":{\"value\":\"a.test\"},\"status\":\"pending\",\"challenges\":[{\"type\":\"http-01\",\"url\":\"https://ca.test/1\",\"status\":\"pending\",\"token\":\"../x\"}]}";
    try testing.expectError(error.AuthorizationUnreadable, read(unsafe, .http_01, "a.test", .target()));
}
