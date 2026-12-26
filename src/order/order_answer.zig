//! An order: the authority's record of one certificate that a program asked for (RFC 8555 §7.1.3).
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const json_walk = @import("../json_walk.zig");
const message = @import("../message.zig");
const problem_module = @import("../problem.zig");

pub const Status = enum { pending, ready, processing, valid, invalid };

pub const Order = struct {
    status: Status,
    authorization: message.Url,
    finalize: message.Url,
    /// Empty until the status is `valid`.
    certificate: message.Url,
    /// Why the order is `invalid`.
    problem: problem_module.Problem,
};

pub const ReadError = error{
    /// The answer is no order, or is one with more than one name.
    OrderUnreadable,
};

pub fn read(body: []const u8, features: stdx.platform.CpuFeatures) ReadError!Order {
    var status: ?Status = null;
    var order: Order = .{ .status = .pending, .authorization = .{}, .finalize = .{}, .certificate = .{}, .problem = .{} };
    var strings: [limits.response_bytes_max]u8 = undefined;
    var walk: json_walk.Walk = .init(body, &strings, features);
    while (walk.next() catch return error.OrderUnreadable) |item| {
        if (try take(&order, item)) |found| status = found;
    }
    order.status = status orelse return error.OrderUnreadable;
    if (order.authorization.is_empty() or order.finalize.is_empty()) return error.OrderUnreadable;
    if (order.status == .valid and order.certificate.is_empty()) return error.OrderUnreadable;
    return order;
}

fn take(order: *Order, item: json_walk.Item) ReadError!?Status {
    const error_prefix = "error.";
    if (std.mem.startsWith(u8, item.path, error_prefix)) order.problem.take(item.path[error_prefix.len..], item.value);
    const text = if (item.value == .string) item.value.string else return null;
    if (std.mem.eql(u8, item.path, "status")) return std.meta.stringToEnum(Status, text) orelse error.OrderUnreadable;
    if (std.mem.eql(u8, item.path, "finalize")) order.finalize = try read_url(text);
    if (std.mem.eql(u8, item.path, "certificate")) order.certificate = try read_url(text);
    if (std.mem.eql(u8, item.path, "authorizations")) {
        // The library orders one name, and the authority gives one authorization for each.
        if (item.index != 0) return error.OrderUnreadable;
        order.authorization = try read_url(text);
    }
    return null;
}

fn read_url(text: []const u8) ReadError!message.Url {
    return message.read_url(text) catch error.OrderUnreadable;
}

const testing = std.testing;

test "an order is read" {
    const order = try read(
        \\{"status":"valid","expires":"2026-01-02T03:04:05Z","identifiers":[{"type":"dns","value":"a.test"}],"profile":"tlsserver",
        \\"authorizations":["https://ca.test/z/1"],"finalize":"https://ca.test/f/1","certificate":"https://ca.test/cert/1"}
    , .target());
    try testing.expectEqual(Status.valid, order.status);
    try testing.expectEqualStrings("https://ca.test/z/1", order.authorization.slice());
    try testing.expectEqualStrings("https://ca.test/f/1", order.finalize.slice());
    try testing.expectEqualStrings("https://ca.test/cert/1", order.certificate.slice());
}

test "what is no order of one name is refused" {
    const bodies = [_][]const u8{
        "",
        "{}",
        "{\"status\":\"new\",\"authorizations\":[\"https://ca.test/1\"],\"finalize\":\"https://ca.test/f\"}",
        "{\"status\":\"pending\",\"authorizations\":[],\"finalize\":\"https://ca.test/f\"}",
        "{\"status\":\"pending\",\"authorizations\":[\"https://ca.test/1\",\"https://ca.test/2\"],\"finalize\":\"https://ca.test/f\"}",
        "{\"status\":\"valid\",\"authorizations\":[\"https://ca.test/1\"],\"finalize\":\"https://ca.test/f\"}",
        "{\"status\":\"pending\",\"authorizations\":[\"http://ca.test/1\"],\"finalize\":\"https://ca.test/f\"}",
    };
    for (bodies) |body| try testing.expectError(error.OrderUnreadable, read(body, .target()));
}
