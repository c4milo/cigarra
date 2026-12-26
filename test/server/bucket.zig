//! A bucket of a real object storage, for a check that uses one in place of the simulated storage.
const cigarra = @import("cigarra");
const client_host = @import("client_host.zig");

pub const Bucket = struct {
    client: cigarra.storage.Client,
    host: client_host.Host,

    pub fn init(bucket: *Bucket, loop: *client_host.Loop, options: *const cigarra.storage.ClientOptions) !void {
        try bucket.client.init(options);
        bucket.host = .{ .client = &bucket.client.http, .sockets = .{ .loop = loop, .client_number = 2 } };
    }
};
