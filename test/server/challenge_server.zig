//! The server that gives the proofs to Pebble: Pebble's own `pebble-challtestsrv`, which answers for each name.
//! A program publishes a proof with a request to its management port.
const std = @import("std");
const cigarra = @import("cigarra");
const colibri = @import("colibri");

const reactor_module = @import("reactor.zig");

const Http = cigarra.HttpClient;

pub const ChallengeServer = struct {
    http: Http,
    request: colibri.client.Request,
    response: colibri.client.Response,
    body: [1024]u8,
    is_finished: bool,

    pub fn init(server: *ChallengeServer, address: *const colibri.client.Address, port: u16, features: @FieldType(colibri.client.Config, "cpu_features"), attached: *const cigarra.AttachedOptions) !void {
        try server.http.init(&.{
            .loop = attached.loop,
            .group = attached.group,
            .destination = .{ .addresses = address[0..1], .port = port },
            .pool = .{ .authority = "localhost", .protocols = .{ .h2 = false, .h3 = false }, .cpu_features = features },
            .unix_seconds = 0,
        }, server);
    }

    /// Asks the server to answer with the proof, or with `content` in place of the right one.
    pub fn publish(server: *ChallengeServer, proof: *const cigarra.challenge.Proof, content: []const u8) !void {
        const place = proof.place.slice();
        return switch (proof.kind) {
            .dns_01 => server.send("/set-txt", "{{\"host\":\"{s}.\",\"value\":\"{s}\"}}", .{ place, content }),
            .http_01 => server.send("/add-http01", "{{\"token\":\"{s}\",\"content\":\"{s}\"}}", .{ token_in(place), content }),
        };
    }

    pub fn remove(server: *ChallengeServer, proof: *const cigarra.challenge.Proof) !void {
        const place = proof.place.slice();
        return switch (proof.kind) {
            .dns_01 => server.send("/clear-txt", "{{\"host\":\"{s}.\"}}", .{place}),
            .http_01 => server.send("/del-http01", "{{\"token\":\"{s}\"}}", .{token_in(place)}),
        };
    }

    fn token_in(place: []const u8) []const u8 {
        return place[std.mem.lastIndexOfScalar(u8, place, '/').? + 1 ..];
    }

    fn send(server: *ChallengeServer, path: []const u8, comptime format: []const u8, values: anytype) !void {
        server.request = .{ .method = "POST", .path = path, .body = try std.fmt.bufPrint(&server.body, format, values) };
        server.response = .{};
        server.is_finished = false;
        _ = try server.http.request(&server.request, &server.response);
    }

    /// Whether the server did what the last request asked. Null until it answered.
    pub fn answer(server: *const ChallengeServer) ?bool {
        if (!server.is_finished) return null;
        return server.response.result == .response and server.response.status == .ok;
    }

    pub fn on_finished(server: *ChallengeServer, _: *Http, _: colibri.client.Finished) void {
        server.is_finished = true;
    }
};
