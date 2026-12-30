//! The JSON of a request, from a struct whose fields are its members. A field with no value is left out.
const stdx = @import("stdx");

const json = stdx.encoding.json;

pub fn write(out: []u8, body: anytype, features: stdx.platform.CpuFeatures) error{TooLong}![]const u8 {
    return json.encode_value(@TypeOf(body), &body, out, .{ .framing = .text, .whitespace = .minified, .null_members = .omitted, .escapes = .required }, features) catch error.TooLong;
}
