//! Gets and renews certificates from step-ca, a private certificate authority, over real connections. It differs
//! from Let's Encrypt: its directory has no profiles and gives no renewal windows, and a certificate lasts a day.
//! `step_ca_check.sh` starts step-ca, and then this program with the file of its root.
const std = @import("std");
const cigarra = @import("cigarra");
const World = @import("server").World;

const directory_url = "https://localhost:14001/acme/acme/directory";

/// Too large for a stack.
var shared_world: World = undefined;

pub fn main(process: std.process.Init) !void {
    const world = &shared_world;
    try world.init(process, &.{ .name = "step-ca", .directory_url = directory_url });
    // Two thirds of the day are over, and no window says when to renew.
    try world.get_and_renew(&.{ .name = "*.us.example.test" }, 17 * cigarra.time.hour_ms);
    try world.get_and_renew(&.{ .name = "id.example.test", .challenge = .http_01 }, 17 * cigarra.time.hour_ms);
    try unknown_profile(world);
}

/// The directory lists no profile, so the program asks for no order.
fn unknown_profile(world: *World) !void {
    try world.connect(directory_url);
    try world.start_renewer(&.{ .name = "profile.example.test", .profile = "tlsserver" });
    defer world.renewer.deinit();
    _ = try world.run_renewer(false);
    const report = world.renewer.report(world.now());
    if (report.reason != .request_refused) return error.ProfileAskedFor;
    try world.disconnect();
    std.debug.print("step-ca: a profile that it does not list is not asked for\n", .{});
}
