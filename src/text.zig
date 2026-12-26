//! A string that has a place of its own, with a bound, so that no value points into an answer that is gone.
const std = @import("std");

pub fn Text(comptime bytes_max: usize) type {
    return struct {
        const Self = @This();

        bytes: [bytes_max]u8 = undefined,
        len: usize = 0,

        pub fn from(text: []const u8) error{TooLong}!Self {
            var self: Self = .{};
            try self.set(text);
            return self;
        }

        pub fn set(self: *Self, text: []const u8) error{TooLong}!void {
            if (text.len > bytes_max) return error.TooLong;
            @memcpy(self.bytes[0..text.len], text);
            self.len = text.len;
        }

        pub fn append(self: *Self, text: []const u8) error{TooLong}!void {
            if (text.len > bytes_max - self.len) return error.TooLong;
            @memcpy(self.bytes[self.len..][0..text.len], text);
            self.len += text.len;
        }

        /// Keeps the start of a text that is too long. Only for a text that a person reads.
        pub fn set_start(self: *Self, text: []const u8) void {
            self.set(text[0..@min(text.len, bytes_max)]) catch unreachable;
        }

        pub fn slice(self: *const Self) []const u8 {
            return self.bytes[0..self.len];
        }

        pub fn is_empty(self: *const Self) bool {
            return self.len == 0;
        }
    };
}

test "a text holds its last byte and no more" {
    var text: Text(4) = try .from("abcd");
    try std.testing.expectEqualStrings("abcd", text.slice());
    try std.testing.expectError(error.TooLong, text.set("abcde"));
    try std.testing.expectEqualStrings("abcd", text.slice());
    try text.set("ab");
    try text.append("cd");
    try std.testing.expectError(error.TooLong, text.append("e"));
    try std.testing.expectEqualStrings("abcd", text.slice());
    text.set_start("vwxyz");
    try std.testing.expectEqualStrings("vwxy", text.slice());
}
