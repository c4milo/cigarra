//! What an authority says when it refuses a request (RFC 8555 §6.7, and RFC 9457, which replaced RFC 7807).
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("limits.zig");
const json_walk = @import("json_walk.zig");
const Text = @import("text.zig").Text;

/// The types that change what the library does next. Each other one is `other`.
pub const Kind = enum {
    already_replaced,
    bad_nonce,
    order_not_ready,
    rate_limited,
    server_internal,
    account_does_not_exist,
    user_action_required,
    invalid_profile,
    rejected_identifier,
    unsupported_identifier,
    /// The authority has no such type, or sent no error that the library can read.
    other,
};

const type_prefix = "urn:ietf:params:acme:error:";

const names = std.StaticStringMap(Kind).initComptime(.{
    .{ "alreadyReplaced", .already_replaced },
    .{ "badNonce", .bad_nonce },
    .{ "orderNotReady", .order_not_ready },
    .{ "rateLimited", .rate_limited },
    .{ "serverInternal", .server_internal },
    .{ "accountDoesNotExist", .account_does_not_exist },
    .{ "userActionRequired", .user_action_required },
    .{ "invalidProfile", .invalid_profile },
    .{ "rejectedIdentifier", .rejected_identifier },
    .{ "unsupportedIdentifier", .unsupported_identifier },
});

pub const Problem = struct {
    kind: Kind = .other,
    /// The type is one of ACME, so the authority itself wrote the answer, and not a proxy before it.
    is_acme: bool = false,
    /// The type with no prefix, such as `rateLimited`, for a person.
    type_name: Text(limits.problem_type_bytes_max) = .{},
    /// What the authority wrote, for a person. An attacker can choose a part of it, for example with an answer
    /// to a challenge, so each byte that is not printable ASCII is a `?`.
    detail: Text(limits.problem_detail_bytes_max) = .{},

    pub fn set_type(problem: *Problem, uri: []const u8) void {
        problem.is_acme = std.mem.startsWith(u8, uri, type_prefix);
        const name = if (problem.is_acme) uri[type_prefix.len..] else uri;
        problem.kind = names.get(name) orelse .other;
        problem.type_name.set_start(name);
        make_printable(problem.type_name.bytes[0..problem.type_name.len]);
    }

    pub fn set_detail(problem: *Problem, text: []const u8) void {
        problem.detail.set_start(text);
        make_printable(problem.detail.bytes[0..problem.detail.len]);
    }

    /// Takes a member of an object that is a problem. `path` is the path inside that object.
    pub fn take(problem: *Problem, path: []const u8, value: json_walk.Value) void {
        const text = if (value == .string) value.string else return;
        if (std.mem.eql(u8, path, "type")) problem.set_type(text);
        if (std.mem.eql(u8, path, "detail")) problem.set_detail(text);
    }
};

/// Reads the body of a refusal. A body that is no problem gives an empty one: a proxy may answer with HTML.
pub fn read(body: []const u8, features: stdx.platform.CpuFeatures) Problem {
    var problem: Problem = .{};
    var strings: [limits.response_bytes_max]u8 = undefined;
    var walk: json_walk.Walk = .init(body, &strings, features);
    while (walk.next() catch return .{}) |item| {
        problem.take(item.path, item.value);
    }
    return problem;
}

fn make_printable(text: []u8) void {
    for (text) |*byte| if (!std.ascii.isPrint(byte.*)) {
        byte.* = '?';
    };
}

test "a problem is read, and what is not one is empty" {
    const body =
        \\{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many\u001b[31m","subproblems":[{"type":"x"}],"status":429}
    ;
    const problem = read(body, .target());
    try std.testing.expectEqual(Kind.rate_limited, problem.kind);
    try std.testing.expectEqualStrings("rateLimited", problem.type_name.slice());
    try std.testing.expectEqualStrings("too many?[31m", problem.detail.slice());
    try std.testing.expect(problem.is_acme and !read("{\"type\":\"about:blank\"}", .target()).is_acme);
    try std.testing.expectEqual(Kind.other, read("<html>502</html>", .target()).kind);
    try std.testing.expectEqual(Kind.other, read("{\"type\":\"rateLimited", .target()).kind);
}
