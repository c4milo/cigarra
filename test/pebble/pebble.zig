//! Gets and renews certificates from Pebble, Let's Encrypt's test server, over real connections. `pebble_check.sh`
//! starts Pebble, and then this program with the file of Pebble's CA.
const std = @import("std");
const cigarra = @import("cigarra");
const rotor = @import("rotor");
const server = @import("server");

const World = server.World;

const directory_url = "https://localhost:14000/dir";

/// The end of a connection takes a few turns of the loop.
const close_wait_ns_max = 5 * std.time.ns_per_s;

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
    try silent_handshake(world);
}

/// Neither a server whose certificate has another name nor a port with no server gives an answer.
fn wrong_server(world: *World) !void {
    for ([_][]const u8{ "https://other.example.test:14000/dir", "https://localhost:14999/dir" }) |url| {
        try world.connect(url);
        // As a program does after a new lookup of the name.
        world.authority.set_addresses((&server.loopback)[0..1]);
        world.authority.send(&.{ .method = .GET, .url = url });
        if (try world.wait_for_answer() != .lost) return error.WrongServerTrusted;
        try world.disconnect();
    }
    std.debug.print("pebble: a server with another name, and a closed port, give no answer\n", .{});
}

/// The client ends the connection by itself. How many turns of the loop that takes depends on the machine.
fn wait_for_close(world: *World) !void {
    const start_ns = world.reactor.now_ns();
    for (0..World.passes_max) |_| {
        if (try world.authority_port() == null) return;
        if (world.reactor.now_ns() - start_ns >= close_wait_ns_max) break;
        try world.pass();
    }
    return error.ConnectionStays;
}

/// A server that takes the request and gives no answer: the one of `pebble_check.sh`. The client gives up in time,
/// and ends the connection.
fn silent_server(world: *World) !void {
    const url = "https://localhost:14443/dir";
    try world.connect(url);
    var last_port: ?u16 = null;
    for (0..2) |_| {
        world.authority.send(&.{ .method = .GET, .url = url });
        for (0..5) |_| try world.pass();
        if (world.authority.take_answer() != null) return error.AnswerTooEarly;
        const port = try world.authority_port();
        if (port == null or port == last_port) return error.ConnectionNotNew;
        last_port = port;
        // As if the whole time limit had passed.
        world.authority.exchange.deadline_ns = world.reactor.now_ns();
        if (try world.wait_for_answer() != .lost) return error.SilenceIsAnAnswer;
        try wait_for_close(world);
    }
    try world.disconnect();
    std.debug.print("pebble: a silent server is given up after {d} seconds\n", .{cigarra.limits.answer_wait_ns_max / std.time.ns_per_s});
}

/// A server that takes the connection and does not answer the TLS handshake. colibri has its own time limit for
/// this, and its clock is the reactor's, so the test waits for real.
fn silent_handshake(world: *World) !void {
    const listener = try rotor.sync.listen(&.ipv4(.{ 127, 0, 0, 1 }, 0), .{ .backlog = 4, .reuse_port = false });
    defer rotor.sync.close_now(listener);
    var buffer: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&buffer, "https://localhost:{d}/dir", .{(try rotor.sync.local_address(listener)).port});
    try world.connect(url);
    world.authority.send(&.{ .method = .GET, .url = url });
    const start_ns = world.reactor.now_ns();
    if (try world.wait_for_answer() != .lost) return error.SilenceIsAnAnswer;
    if (world.reactor.now_ns() - start_ns >= cigarra.limits.answer_wait_ns_max) return error.HandshakeHasNoLimit;
    try wait_for_close(world);
    try world.disconnect();
    std.debug.print("pebble: a server that does not answer the TLS handshake is given up too\n", .{});
}
