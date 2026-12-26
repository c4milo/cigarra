//! One issuance whose answers a test writes itself.
const std = @import("std");
const cigarra = @import("cigarra");
const stdx = @import("stdx");
const program_module = @import("program.zig");

const testing = std.testing;
const Response = cigarra.message.Response;
pub const start: cigarra.time.Time = 1_800_000_000_000;

/// An issuance that goes on from a saved order, and a clock.
pub const Desk = struct {
    random: program_module.Random = .{},
    crypto: stdx.crypto.Context = undefined,
    account_key: cigarra.message.Key = .{},
    certificate_key: cigarra.message.Key = .{},
    directory: cigarra.authority.Directory = .{},
    issuance: cigarra.Issuance = undefined,
    now: cigarra.time.Time = start,

    pub const Setup = struct {
        saved_order: ?[]const u8 = null,
        account_url: ?[]const u8 = "https://ca.test/accounts/0",
        profile: ?[]const u8 = null,
        needs_external_account: bool = false,
    };

    pub fn init(desk: *Desk, saved_order: ?[]const u8) !void {
        try desk.begin_with_nonce(&.{ .saved_order = saved_order });
    }

    /// Begins an issuance that has its first nonce.
    pub fn begin_with_nonce(desk: *Desk, setup: *const Setup) !void {
        try desk.begin(setup);
        try desk.answer("https://ca.test/nonce", .{ .status = 200, .nonce = "n0" });
    }

    /// Begins an issuance that has sent nothing yet.
    pub fn begin(desk: *Desk, setup: *const Setup) !void {
        desk.* = .{};
        desk.crypto = desk.random.context();
        try desk.crypto.certificate_request.generate_key(&desk.account_key);
        try desk.crypto.certificate_request.generate_key(&desk.certificate_key);
        try desk.directory.new_nonce.set("https://ca.test/nonce");
        try desk.directory.new_account.set("https://ca.test/account");
        try desk.directory.new_order.set("https://ca.test/order");
        desk.directory.needs_external_account = setup.needs_external_account;
        try desk.issuance.init(&.{
            .crypto = &desk.crypto,
            .directory = &desk.directory,
            .account_key = &desk.account_key,
            .account_url = setup.account_url,
            .agrees_to_terms = setup.account_url == null,
            .name = "a.test",
            .challenge = .dns_01,
            .profile = setup.profile,
            .order_url = setup.saved_order,
            .certificate_key = if (setup.saved_order == null) null else &desk.certificate_key,
        });
    }

    /// Waits as the issuance asks, takes its request, and answers it.
    pub fn answer(desk: *Desk, url: []const u8, response: Response) !void {
        try desk.expect_request(url);
        desk.issuance.received(&response, desk.now);
    }

    pub fn expect_request(desk: *Desk, url: []const u8) !void {
        try testing.expectEqualStrings(url, (try desk.take_request()).url);
    }

    /// Waits as the issuance asks, and gives its request.
    pub fn take_request(desk: *Desk) !cigarra.message.Request {
        const step = desk.issuance.next(desk.now);
        if (step != .wait) return step.send;
        desk.now = step.wait;
        return desk.issuance.next(desk.now).send;
    }

    /// Refuses as many nonces of one request as an authority may.
    pub fn refuse_nonces(desk: *Desk, url: []const u8) !void {
        for (0..cigarra.limits.nonce_tries_max) |_| try desk.answer(url, problem_with(400, "badNonce"));
    }

    pub fn expect_stop(desk: *Desk, reason: cigarra.issuance.Reason, until: ?cigarra.time.Time) !void {
        const refusal = desk.issuance.next(desk.now).stopped;
        try testing.expectEqual(reason, refusal.reason);
        try testing.expectEqual(until, refusal.until);
    }
};

pub const order_url = "https://ca.test/orders/0";

pub fn order_with(comptime status: []const u8) Response {
    return .{ .status = 200, .nonce = "n1", .body = "{\"status\":\"" ++ status ++ "\",\"authorizations\":[\"https://ca.test/z\"],\"finalize\":\"https://ca.test/f\",\"certificate\":\"https://ca.test/c\"}" };
}

pub fn problem_with(status: u16, comptime kind: []const u8) Response {
    return .{ .status = status, .nonce = "n1", .retry_after = "600", .body = "{\"type\":\"urn:ietf:params:acme:error:" ++ kind ++ "\"}" };
}
