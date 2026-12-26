//! The form of each object in the storage: one flat JSON object, whose members are the fields of a struct.
//!
//! A record that holds a member that this version does not know is refused, and so is another `format`. A copy
//! of the program that is older than the record would otherwise write it back with a part missing.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const json_walk = @import("../json_walk.zig");
const Time = @import("../time.zig").Time;

const TextWriter = stdx.encoding.json.TextWriter;

/// The last `count_max` times of something, the newest last.
pub fn Times(comptime count_max: usize) type {
    return struct {
        const Self = @This();

        times: [count_max]Time = @splat(0),
        len: usize = 0,

        pub fn slice(self: *const Self) []const Time {
            return self.times[0..self.len];
        }

        /// Adds a time. The oldest one goes when there is no more space.
        pub fn add(self: *Self, time: Time) void {
            if (self.len == count_max) {
                std.mem.copyForwards(Time, self.times[0 .. count_max - 1], self.times[1..]);
                self.len -= 1;
            }
            self.times[self.len] = time;
            self.len += 1;
        }

        /// When one more is allowed, if no `period_ms` may hold more than `count_max`.
        pub fn next_free(self: *const Self, period_ms: Time) Time {
            return if (self.len < count_max) std.math.minInt(Time) else self.times[0] + period_ms;
        }
    };
}

/// The last `count_max` texts of something, the newest last. The oldest one goes when there is no more space.
pub fn Texts(comptime count_max: usize, comptime Item: type) type {
    return struct {
        const Self = @This();

        texts: [count_max]Item = @splat(.{}),
        len: usize = 0,

        pub fn slice(self: *const Self) []const Item {
            return self.texts[0..self.len];
        }

        pub fn add(self: *Self, item: Item) void {
            if (self.len == count_max) self.remove(0);
            self.texts[self.len] = item;
            self.len += 1;
        }

        pub fn index_of(self: *const Self, text: []const u8) ?usize {
            for (self.slice(), 0..) |*item, index| if (std.mem.eql(u8, item.slice(), text)) return index;
            return null;
        }

        pub fn remove(self: *Self, index: usize) void {
            std.mem.copyForwards(Item, self.texts[index .. self.len - 1], self.texts[index + 1 .. self.len]);
            self.len -= 1;
        }
    };
}

/// Writes each field that has a value.
pub fn write(out: []u8, record: anytype, features: stdx.platform.CpuFeatures) error{TooLong}![]const u8 {
    var writer: TextWriter = .init(out, .text, features);
    write_fields(&writer, record) catch return error.TooLong;
    return writer.written();
}

fn write_fields(writer: *TextWriter, record: anytype) !void {
    try writer.begin_object();
    inline for (@typeInfo(@TypeOf(record.*)).@"struct".fields) |field| {
        try write_member(writer, field.name, &@field(record, field.name));
    }
    try writer.end_object();
}

fn write_member(writer: *TextWriter, name: []const u8, value: anytype) !void {
    const Value = @TypeOf(value.*);
    switch (@typeInfo(Value)) {
        .optional => if (value.*) |*inner| try write_member(writer, name, inner),
        .bool => try writer.member_boolean(name, value.*),
        .int => |int| if (int.signedness == .signed) try writer.member_signed(name, value.*) else try writer.member_unsigned(name, value.*),
        .@"enum" => try writer.member_string(name, @tagName(value.*)),
        .@"struct" => try write_struct(writer, name, value),
        else => comptime unreachable,
    }
}

/// Writes a text or a list that is not empty. Only a list of times is written when it is empty.
fn write_struct(writer: *TextWriter, name: []const u8, value: anytype) !void {
    const Value = @TypeOf(value.*);
    if (!@hasField(Value, "times") and !@hasField(Value, "texts")) {
        return if (value.is_empty()) {} else writer.member_string(name, value.slice());
    }
    if (@hasField(Value, "texts") and value.len == 0) return;
    try writer.member_begin_array(name);
    for (value.slice()) |*item| if (@hasField(Value, "times")) try writer.signed(item.*) else try writer.string(item.slice());
    try writer.end_array();
}

/// Reads a record that `write` made.
pub fn read(comptime Record: type, body: []const u8, features: stdx.platform.CpuFeatures) error{RecordUnreadable}!Record {
    var record: Record = .{};
    record.format = 0;
    var strings: [limits.object_bytes_max]u8 = undefined;
    var walk: json_walk.Walk = .init(body, &strings, features);
    while (walk.next() catch return error.RecordUnreadable) |item| {
        try read_member(Record, &record, item);
    }
    const known: Record = .{};
    return if (record.format == known.format) record else error.RecordUnreadable;
}

fn read_member(comptime Record: type, record: *Record, item: json_walk.Item) error{RecordUnreadable}!void {
    inline for (@typeInfo(Record).@"struct".fields) |field| {
        if (std.mem.eql(u8, item.path, field.name)) return read_value(field.type, &@field(record, field.name), item.value);
    }
    return error.RecordUnreadable;
}

fn read_value(comptime Value: type, place: *Value, value: json_walk.Value) error{RecordUnreadable}!void {
    switch (@typeInfo(Value)) {
        .optional => |optional| {
            var inner: optional.child = undefined;
            try read_value(optional.child, &inner, value);
            place.* = inner;
        },
        .bool => place.* = if (value == .boolean) value.boolean else return error.RecordUnreadable,
        .int => place.* = try read_number(Value, value),
        .@"enum" => place.* = std.meta.stringToEnum(Value, try read_string(value)) orelse return error.RecordUnreadable,
        .@"struct" => try read_struct(Value, place, value),
        else => comptime unreachable,
    }
}

/// Reads a text, or the next item of a list.
fn read_struct(comptime Value: type, place: *Value, value: json_walk.Value) error{RecordUnreadable}!void {
    if (@hasField(Value, "times")) {
        if (place.len == place.times.len) return error.RecordUnreadable;
        return place.add(try read_number(Time, value));
    }
    const text = try read_string(value);
    if (!@hasField(Value, "texts")) return place.set(text) catch error.RecordUnreadable;
    if (place.len == place.texts.len) return error.RecordUnreadable;
    place.add(@TypeOf(place.texts[0]).from(text) catch return error.RecordUnreadable);
}

fn read_string(value: json_walk.Value) error{RecordUnreadable}![]const u8 {
    return if (value == .string) value.string else error.RecordUnreadable;
}

/// No number of a record is below zero, or so large that a sum of it could overflow.
fn read_number(comptime T: type, value: json_walk.Value) error{RecordUnreadable}!T {
    if (value != .number) return error.RecordUnreadable;
    const number = std.fmt.parseInt(T, value.number, 10) catch return error.RecordUnreadable;
    return if (number < 0 or number > limits.record_number_max) error.RecordUnreadable else number;
}

const testing = std.testing;
const Text = @import("../text.zig").Text;

const Example = struct {
    format: u32 = 1,
    name: Text(8) = .{},
    at: ?Time = null,
    kind: ?enum { small, large } = null,
    is_new: bool = false,
    orders: Times(2) = .{},
    names: Texts(2, Text(8)) = .{},
};

test "a record comes back as it was" {
    var example: Example = .{ .at = 5, .kind = .large, .is_new = true, .name = try .from("a\"b\nc") };
    example.orders.add(1);
    example.orders.add(2);
    example.orders.add(3);
    var out: [256]u8 = undefined;
    const body = try write(&out, &example, .target());
    try testing.expectEqualStrings("{\"format\":1,\"name\":\"a\\\"b\\nc\",\"at\":5,\"kind\":\"large\",\"is_new\":true,\"orders\":[2,3]}", body);
    const back = try read(Example, body, .target());
    try testing.expectEqualStrings("a\"b\nc", back.name.slice());
    try testing.expectEqual(5, back.at.?);
    try testing.expectEqual(.large, back.kind.?);
    try testing.expectEqualSlices(Time, &.{ 2, 3 }, back.orders.slice());
    try testing.expectEqual(null, (try read(Example, "{\"format\":1}", .target())).at);
    try testing.expectError(error.TooLong, write(out[0..20], &example, .target()));
}

test "a record that this version does not know to its end is refused" {
    for ([_][]const u8{
        "",
        "{}",
        "{\"format\":2}",
        "{\"format\":1,\"more\":1}",
        "{\"format\":1,\"name\":{\"x\":1}}",
        "{\"format\":1,\"name\":1}",
        "{\"format\":1,\"name\":\"123456789\"}",
        "{\"format\":1,\"at\":\"5\"}",
        "{\"format\":1,\"at\":-5}",
        "{\"format\":1,\"at\":99999999999999999999}",
        "{\"format\":1,\"at\":9007199254740993}",
        "{\"format\":1,\"kind\":\"huge\"}",
        "{\"format\":1,\"is_new\":1}",
        "{\"format\":1,\"orders\":[1,2,3]}",
        "{\"format\":1,\"names\":[\"a\",\"b\",\"c\"]}",
        "{\"format\":1,\"names\":[\"123456789\"]}",
        "{\"format\":1,\"names\":[1]}",
        "{\"format\":1",
    }) |body| try testing.expectError(error.RecordUnreadable, read(Example, body, .target()));
}

test "one more time is allowed when the oldest is a period old" {
    var times: Times(2) = .{};
    try testing.expect(times.next_free(10) < 0);
    times.add(1);
    times.add(4);
    try testing.expectEqual(11, times.next_free(10));
}

test "a list of texts keeps the last ones, and comes back in its order" {
    var example: Example = .{};
    for ([_][]const u8{ "a", "b", "c" }) |name| example.names.add(try .from(name));
    var out: [256]u8 = undefined;
    const body = try write(&out, &example, .target());
    try testing.expectEqualStrings("{\"format\":1,\"is_new\":false,\"orders\":[],\"names\":[\"b\",\"c\"]}", body);
    var back = try read(Example, body, .target());
    try testing.expectEqual(1, back.names.index_of("c").?);
    try testing.expectEqual(null, back.names.index_of("a"));
    back.names.remove(0);
    try testing.expectEqualStrings("c", back.names.slice()[0].slice());
}
