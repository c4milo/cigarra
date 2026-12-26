//! Reads the values of a JSON text one by one, each with the path of its member, such as `challenges.type`.
//!
//! An authority may add members at any time (RFC 8555 §7.1), so a reader takes the paths that it knows and
//! passes the rest.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("limits.zig");

const TextReader = stdx.encoding.json.TextReader;

pub const Value = union(enum) {
    string: []const u8,
    number: []const u8,
    boolean: bool,
    null,
};

pub const Item = struct {
    /// The names from the outermost object to the value. Empty for a value that no path can name.
    path: []const u8,
    /// Where the value is in the array that the outermost object holds, from 0. 0 when there is no array.
    index: usize,
    value: Value,
};

pub const Walk = struct {
    reader: TextReader,
    /// The bytes of the text, which bound each loop: a token takes one byte or more.
    text_len: usize,
    levels: [limits.json_depth_max]Level = undefined,
    depth: usize = 0,
    path: [limits.json_path_bytes_max]u8 = undefined,
    index: usize = 0,

    /// An object or an array that is open.
    const Level = struct {
        is_array: bool,
        /// The length of the path to this level, or null when it does not fit.
        path_len: ?usize,
        /// The length of the path to the member that is read now.
        member_len: ?usize,
        values: usize = 0,
    };

    /// `strings` takes the strings that the text escapes. A string of an item is there until the next call.
    pub fn init(text: []const u8, strings: []u8, features: stdx.platform.CpuFeatures) Walk {
        var walk: Walk = .{ .reader = .init(text, strings, .text, features), .text_len = text.len };
        _ = walk.reader.next_text();
        return walk;
    }

    /// The next value that is no object and no array. Null at the end of a text that is valid to its end.
    pub fn next(walk: *Walk) error{NotJson}!?Item {
        for (0..walk.text_len + 1) |_| {
            const token = walk.reader.next() catch return error.NotJson;
            switch (token orelse return null) {
                .begin_object => try walk.open(false),
                .begin_array => try walk.open(true),
                .end_object, .end_array => walk.depth -= 1,
                .name => |name| walk.enter(name),
                .string => |text| return walk.item(.{ .string = text }),
                .number => |text| return walk.item(.{ .number = text }),
                .true => return walk.item(.{ .boolean = true }),
                .false => return walk.item(.{ .boolean = false }),
                .null => return walk.item(.null),
            }
        }
        return error.NotJson;
    }

    fn open(walk: *Walk, is_array: bool) error{NotJson}!void {
        if (walk.depth == limits.json_depth_max) return error.NotJson;
        const path_len = if (walk.depth == 0) 0 else walk.begin_value();
        walk.levels[walk.depth] = .{ .is_array = is_array, .path_len = path_len, .member_len = path_len };
        walk.depth += 1;
    }

    /// Counts the value in its array, and gives the length of its path.
    fn begin_value(walk: *Walk) ?usize {
        const level = &walk.levels[walk.depth - 1];
        const is_member_of_first_array = walk.depth == 2 and level.is_array;
        if (is_member_of_first_array) walk.index = level.values;
        if (walk.depth == 1) walk.index = 0;
        level.values += 1;
        return level.member_len;
    }

    fn enter(walk: *Walk, name: []const u8) void {
        const level = &walk.levels[walk.depth - 1];
        level.member_len = null;
        const start = level.path_len orelse return;
        const dot = @intFromBool(start > 0);
        // A name with a dot would look like two names.
        if (std.mem.indexOfScalar(u8, name, '.') != null or name.len == 0) return;
        if (start + dot + name.len > walk.path.len) return;
        if (dot == 1) walk.path[start] = '.';
        @memcpy(walk.path[start + dot ..][0..name.len], name);
        level.member_len = start + dot + name.len;
    }

    fn item(walk: *Walk, value: Value) Item {
        const path_len = if (walk.depth == 0) 0 else walk.begin_value() orelse 0;
        return .{ .path = walk.path[0..path_len], .index = walk.index, .value = value };
    }
};

const testing = std.testing;

fn expect_items(text: []const u8, expected: []const Item) !void {
    var strings: [256]u8 = undefined;
    var walk: Walk = .init(text, &strings, .target());
    for (expected) |want| {
        const got = (try walk.next()).?;
        try testing.expectEqualStrings(want.path, got.path);
        try testing.expectEqual(want.index, got.index);
        try testing.expectEqualDeep(want.value, got.value);
    }
    try testing.expectEqual(null, try walk.next());
}

test "each value comes with its path and its place in the array" {
    try expect_items(
        \\{"status":"pending","challenges":[{"type":"dns-01","error":{"type":"dns"}},{"type":"http-01"}],"wildcard":true,"n":[1,2],"last":null}
    , &.{
        .{ .path = "status", .index = 0, .value = .{ .string = "pending" } },
        .{ .path = "challenges.type", .index = 0, .value = .{ .string = "dns-01" } },
        .{ .path = "challenges.error.type", .index = 0, .value = .{ .string = "dns" } },
        .{ .path = "challenges.type", .index = 1, .value = .{ .string = "http-01" } },
        .{ .path = "wildcard", .index = 0, .value = .{ .boolean = true } },
        .{ .path = "n", .index = 0, .value = .{ .number = "1" } },
        .{ .path = "n", .index = 1, .value = .{ .number = "2" } },
        .{ .path = "last", .index = 0, .value = .null },
    });
}

test "a name that could look like another path has none" {
    const long = "a" ** (limits.json_path_bytes_max + 1);
    try expect_items("{\"a.b\":1,\"" ++ long ++ "\":{\"c\":2},\"\":3,\"d\":4}", &.{
        .{ .path = "", .index = 0, .value = .{ .number = "1" } },
        .{ .path = "", .index = 0, .value = .{ .number = "2" } },
        .{ .path = "", .index = 0, .value = .{ .number = "3" } },
        .{ .path = "d", .index = 0, .value = .{ .number = "4" } },
    });
}

test "a text that is not JSON to its end, or is too deep, is refused" {
    const deep = "[" ** (limits.json_depth_max + 1) ++ "]" ** (limits.json_depth_max + 1);
    for ([_][]const u8{ "", "{", "{\"a\":1", "<html>", "{}x", deep }) |text| {
        var strings: [64]u8 = undefined;
        var walk: Walk = .init(text, &strings, .target());
        const result = for (0..text.len + 1) |_| {
            const found = walk.next() catch |err| break err;
            if (found == null) break error.NoError;
        } else error.NoEnd;
        try testing.expectEqual(error.NotJson, result);
    }
}
