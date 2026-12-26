//! What Cloudflare's API answers about a DNS record. Each answer is JSON with `success`, `errors` and `result`.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const json_walk = @import("../json_walk.zig");
const Text = @import("../text.zig").Text;

/// What came of a change. A publisher has a function of the same name for each.
pub const Answer = union(enum) {
    written,
    refused: Failure,
    unwritten: Failure,
};

/// Why the record is not as the program wants it, for its log.
pub const Failure = struct {
    /// The status of the answer. Null when none came, or when the name is of another zone than the client's.
    status: ?u16 = null,
    /// Cloudflare's number of the error, such as 10000 for a token that it does not take.
    code: ?u32 = null,
};

/// The same record is there already. A crash or a lost answer came between. Cloudflare gave the first number
/// before, and gives the second one now.
const codes_of_identical = [_]u32{ 81057, 81058 };

pub fn read_added(status: u16, body: []const u8, features: stdx.platform.CpuFeatures) Answer {
    const reply = read(status, body, null, features);
    if (reply.is_success) return .written;
    if (std.mem.indexOfScalar(u32, &codes_of_identical, reply.code orelse 0) != null) return .written;
    return failed(&reply);
}

pub fn read_removed(status: u16, body: []const u8, features: stdx.platform.CpuFeatures) Answer {
    const reply = read(status, body, null, features);
    // With 404, another copy of the program removed it.
    const is_gone = reply.is_success or (reply.is_cloudflare and status == 404);
    return if (is_gone) .written else failed(&reply);
}

pub const RecordId = Text(limits.cloudflare_record_id_bytes_max);
pub const Found = union(enum) { id: RecordId, answer: Answer };

/// Reads the records of the proof's name, and finds the one with this content. With none, there is nothing to
/// remove.
pub fn read_found(status: u16, body: []const u8, content: []const u8, features: stdx.platform.CpuFeatures) Found {
    const reply = read(status, body, content, features);
    if (!reply.is_success) return .{ .answer = failed(&reply) };
    const id = reply.id orelse return .{ .answer = .written };
    return .{ .id = id };
}

const Reply = struct {
    status: u16,
    /// False for a body that a proxy can have written. It says nothing.
    is_cloudflare: bool = false,
    is_success: bool = false,
    code: ?u32 = null,
    /// The record with the content that is looked for.
    id: ?RecordId = null,
};

fn read(status: u16, body: []const u8, content: ?[]const u8, features: stdx.platform.CpuFeatures) Reply {
    var reply: Reply = .{ .status = status };
    var record: Record = .{ .wanted = content };
    var says_success: ?bool = null;
    var strings: [limits.response_bytes_max]u8 = undefined;
    var walk: json_walk.Walk = .init(body, &strings, features);
    while (walk.next() catch return .{ .status = status }) |item| {
        if (std.mem.eql(u8, item.path, "success") and item.value == .boolean) says_success = item.value.boolean;
        if (std.mem.eql(u8, item.path, "errors.code") and item.value == .number and reply.code == null) {
            reply.code = std.fmt.parseInt(u32, item.value.number, 10) catch null;
        }
        record.take(&item);
    }
    record.end();
    reply.is_success = (says_success orelse return .{ .status = status }) and status >= 200 and status < 300;
    reply.is_cloudflare = true;
    reply.id = record.found;
    return reply;
}

/// The record of the list that is read now.
const Record = struct {
    wanted: ?[]const u8,
    index: usize = 0,
    id: ?RecordId = null,
    is_txt: bool = false,
    is_wanted: bool = false,
    found: ?RecordId = null,

    fn take(record: *Record, item: *const json_walk.Item) void {
        const prefix = "result.";
        const wanted = record.wanted orelse return;
        if (!std.mem.startsWith(u8, item.path, prefix) or item.value != .string) return;
        if (item.index != record.index) record.end();
        record.index = item.index;
        const member = item.path[prefix.len..];
        const text = item.value.string;
        if (std.mem.eql(u8, member, "id")) record.id = read_id(text);
        if (std.mem.eql(u8, member, "type")) record.is_txt = std.mem.eql(u8, text, "TXT");
        if (std.mem.eql(u8, member, "content")) record.is_wanted = std.mem.eql(u8, without_quotes(text), wanted);
    }

    fn end(record: *Record) void {
        if (record.is_txt and record.is_wanted and record.found == null) record.found = record.id;
        record.id = null;
        record.is_txt = false;
        record.is_wanted = false;
    }
};

/// The identifier becomes a part of a path, so it holds letters and digits alone.
fn read_id(text: []const u8) ?RecordId {
    if (text.len == 0) return null;
    for (text) |byte| if (!std.ascii.isAlphanumeric(byte)) return null;
    return RecordId.from(text) catch null;
}

/// Cloudflare gives the content as it was written: with quotes, or without them for a record of its website.
fn without_quotes(text: []const u8) []const u8 {
    const has_quotes = text.len >= 2 and text[0] == '"' and text[text.len - 1] == '"';
    return if (has_quotes) text[1 .. text.len - 1] else text;
}

/// Another try helps when the answer says that Cloudflare is busy or broken, and not when it refuses the request.
fn failed(reply: *const Reply) Answer {
    const failure: Failure = .{ .status = reply.status, .code = reply.code };
    const is_refusal = reply.is_cloudflare and reply.status >= 400 and reply.status < 500 and reply.status != 408 and reply.status != 429;
    return if (is_refusal) .{ .refused = failure } else .{ .unwritten = failure };
}

const testing = std.testing;

const is_done = "{\"success\":true,\"errors\":[],\"messages\":[],\"result\":{\"id\":\"1\"}}";

fn error_body(comptime code: []const u8) []const u8 {
    return "{\"success\":false,\"errors\":[{\"code\":" ++ code ++ ",\"message\":\"No.\"},{\"code\":1}],\"result\":null}";
}

test "an added record is there, also when it was there before" {
    try testing.expectEqual(.written, read_added(200, is_done, .target()));
    for ([_][]const u8{ error_body("81057"), error_body("81058") }) |body| {
        try testing.expectEqual(.written, read_added(400, body, .target()));
    }
    try testing.expectEqualDeep(Answer{ .refused = .{ .status = 403, .code = 10000 } }, read_added(403, error_body("10000"), .target()));
    try testing.expectEqualDeep(Answer{ .unwritten = .{ .status = 429, .code = 971 } }, read_added(429, error_body("971"), .target()));
    try testing.expectEqualDeep(Answer{ .unwritten = .{ .status = 500, .code = 1 } }, read_added(500, error_body("1"), .target()));
}

test "an answer that is not Cloudflare's says nothing" {
    for ([_][]const u8{ "", "<html>", "{}", "{\"success\":\"true\"}" }) |body| for ([_]u16{ 200, 403, 502 }) |status| {
        try testing.expectEqualDeep(Answer{ .unwritten = .{ .status = status } }, read_added(status, body, .target()));
        try testing.expect(read_removed(404, body, .target()) == .unwritten);
        try testing.expectEqualDeep(Answer{ .unwritten = .{ .status = status } }, read_found(status, body, "x", .target()).answer);
    };
    // A redirect is no success.
    try testing.expect(read_added(302, is_done, .target()) == .unwritten);
}

test "a removal takes the record of this proof, and no other" {
    const list =
        \\{"result":[{"id":"a1","type":"TXT","content":"\"other\""},{"id":"a2","type":"CNAME","content":"mine"},
        \\{"id":"a3","name":"_acme-challenge.a.test","type":"TXT","content":"\"mine\""},{"id":"a4","type":"TXT","content":"plain"},
        \\{"id":"../a5","type":"TXT","content":"unsafe"}],"success":true,"errors":[]}
    ;
    try testing.expectEqualStrings("a3", read_found(200, list, "mine", .target()).id.slice());
    try testing.expectEqualStrings("a4", read_found(200, list, "plain", .target()).id.slice());
    try testing.expectEqualStrings("a1", read_found(200, list, "other", .target()).id.slice());
    for ([_][]const u8{ "none", "unsafe" }) |content| {
        try testing.expectEqual(.written, read_found(200, list, content, .target()).answer);
    }
    try testing.expectEqualDeep(Answer{ .refused = .{ .status = 403, .code = 10000 } }, read_found(403, error_body("10000"), "x", .target()).answer);
    try testing.expectEqual(.written, read_removed(200, is_done, .target()));
    try testing.expectEqual(.written, read_removed(404, error_body("81044"), .target()));
    try testing.expect(read_removed(403, error_body("10000"), .target()) == .refused);
}
