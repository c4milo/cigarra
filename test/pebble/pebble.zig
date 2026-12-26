//! Gets and renews certificates from Pebble, Let's Encrypt's test server, over real connections. `pebble_check.sh`
//! starts Pebble, and then this program with the file of Pebble's CA.
const std = @import("std");
const cigarra = @import("cigarra");
const rotor = @import("rotor");
const server = @import("server");

const World = server.World;

const directory_url = "https://localhost:14000/dir";

/// Too large for a stack.
var shared_world: World = undefined;

pub fn main(process: std.process.Init) !void {
    const world = &shared_world;
    try world.init(process, &.{ .name = "pebble", .directory_url = directory_url });

    // Pebble's certificates last 90 days, and it says to renew after 60.
    try world.get_and_renew(&.{ .name = "*.us.example.test", .profile = "default" }, 70 * cigarra.time.day_ms);
    try world.get_and_renew(&.{ .name = "id.example.test", .challenge = .http_01, .profile = "default" }, 70 * cigarra.time.day_ms);
    try world.expect_wrong_proof_refused(&.{ .name = "wrong.example.test", .profile = "default" });
    try wrong_server(world);
    try silent_server(world);
}

/// Neither a server whose certificate has another name nor a port with no server gives an answer.
fn wrong_server(world: *World) !void {
    for ([_][]const u8{ "https://other.example.test:14000/dir", "https://localhost:14999/dir" }) |url| {
        try world.connect(url);
        // As a program does after a new lookup of the name.
        world.authority.set_addresses((&server.loopback)[0..1]);
        world.authority.send(&.{ .method = .GET, .url = url }, world.loop.now_ns());
        if (try world.wait_for_answer() != .lost) return error.WrongServerTrusted;
        try world.disconnect();
    }
    std.debug.print("pebble: a server with another name, and a closed port, give no answer\n", .{});
}

/// A server that takes the connection and says nothing. The client gives up in time, and ends the connection.
fn silent_server(world: *World) !void {
    const listener = try rotor.sync.listen(&.ipv4(.{ 127, 0, 0, 1 }, 0), .{ .backlog = 4, .reuse_port = false });
    defer rotor.sync.close_now(listener);
    var buffer: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&buffer, "https://localhost:{d}/dir", .{(try rotor.sync.local_address(listener)).port});
    try world.connect(url);
    for (1..3) |tries| {
        world.authority.send(&.{ .method = .GET, .url = url }, world.loop.now_ns());
        for (0..5) |_| try world.pass();
        if (world.authority.take_answer(world.loop.now_ns()) != null) return error.AnswerTooEarly;
        world.loop.skipped_ns += world.authority.wake_time().? - world.loop.now_ns();
        if (try world.wait_for_answer() != .lost) return error.SilenceIsAnAnswer;
        for (0..5) |_| try world.pass();
        if (world.authority_host.sockets.has_open()) return error.ConnectionStays;
        if (world.authority_host.sockets.opened != tries) return error.ConnectionNotNew;
    }
    try world.disconnect();
    std.debug.print("pebble: a silent server is given up after {d} seconds\n", .{cigarra.limits.answer_wait_ns_max / std.time.ns_per_s});
}
