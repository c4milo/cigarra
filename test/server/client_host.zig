//! Runs a hosted client of colibri on a rotor loop: it starts each operation that the client asks for, and gives
//! it what came of each. A server has such code for its other clients. This one is colibri's example
//! `colibri_shared_rotor`, for clients alone.
const std = @import("std");
const colibri = @import("colibri");
const rotor = @import("rotor");
const Dns = @import("dns.zig").Dns;

/// The type of each client of a check.
const Client = @import("cigarra").authority.Client.HttpClient;
const Kind = std.meta.Tag(colibri.Operation.Kind);

/// The high half of the user data of an operation. colibri's id of the operation is the low half.
pub const Tag = packed struct(u32) {
    socket: u16,
    kind: u8,
    client: u8,

    pub fn of(event: rotor.Event) Tag {
        return @bitCast(@as(u32, @truncate(event.user_data >> 32)));
    }
};

pub const Loop = struct {
    /// The authority, the server of the proofs, the bucket, Cloudflare, the public bucket, and a web server.
    const clients_max = 6;
    /// What asks the DNS has the number after theirs.
    pub const dns_number = clients_max;
    const operations_max = clients_max * (Client.operations_max + Client.sockets_max) + Dns.operations_max;
    const options: rotor.Loop.Options = .{ .operations = operations_max };

    memory: [rotor.Loop.memory_bytes(&options)]u8 align(rotor.memory_alignment),
    rotor: rotor.Loop,
    events: [operations_max]rotor.Event,
    /// What a test adds to the clock, so that it waits for no time limit.
    skipped_ns: u64,

    pub fn init(loop: *Loop) !void {
        loop.skipped_ns = 0;
        try loop.rotor.init(&loop.memory, &options);
        _ = try loop.rotor.tick(&loop.events, 0);
    }

    pub fn now_ns(loop: *const Loop) u64 {
        return loop.rotor.now_ns() + loop.skipped_ns;
    }
};

/// The host of one client, which is number `sockets.client_number` of the loop.
pub const Host = struct {
    client: *Client,
    sockets: Sockets,

    /// Turns the client, and returns how long the loop may wait.
    pub fn turn(host: *Host, wait_ns_max: u64) u64 {
        const loop = host.sockets.loop;
        if (host.client.stopped()) return wait_ns_max;
        var operations: [Client.operations_max + Client.sockets_max]colibri.Operation = undefined;
        const turned = host.client.turn(loop.now_ns(), &operations);
        var has_ended_early = false;
        for (operations[0..turned.operations]) |*operation| {
            const result = host.sockets.start(operation) orelse continue;
            host.client.complete(&.{ .id = operation.id, .result = result }, loop.now_ns());
            has_ended_early = true;
        }
        return if (has_ended_early) 0 else turned.wait.timeout_ns(loop.now_ns(), wait_ns_max);
    }

    /// Gives the client what came of an operation.
    pub fn complete(host: *Host, event: rotor.Event) void {
        const completion = host.sockets.end(event);
        host.client.complete(&completion, host.sockets.loop.now_ns());
    }
};

/// A client of the library with its host.
pub fn Hosted(comptime LibraryClient: type, comptime Options: type, comptime client_number: u8) type {
    return struct {
        client: LibraryClient,
        host: Host,

        pub fn init(hosted: *@This(), loop: *Loop, options: *const Options) !void {
            try hosted.client.init(options);
            hosted.host = .{ .client = &hosted.client.http, .sockets = .{ .loop = loop, .client_number = client_number } };
        }
    };
}

/// The sockets of one client. Its numbers for them are the places here.
pub const Sockets = struct {
    const count_max = Client.sockets_max;

    loop: *Loop,
    client_number: u8,
    descriptors: [count_max]?rotor.Descriptor = @splat(null),
    addresses: [count_max]rotor.Address = undefined,
    /// The connects that run, which alone a cancel can name.
    connects: [count_max]?struct { id: colibri.OperationId, handle: rotor.Handle } = @splat(null),
    opened: usize = 0,

    pub fn has_open(sockets: *const Sockets) bool {
        for (sockets.descriptors) |descriptor| if (descriptor != null) return true;
        return false;
    }

    /// Starts an operation. Returns the result of one that ended at once.
    fn start(sockets: *Sockets, operation: *const colibri.Operation) ?colibri.Completion.Result {
        const id = operation.id;
        switch (operation.kind) {
            .connect => |named| return sockets.connect(id, @intFromEnum(named.socket), &named.address),
            .receive => |named| _ = sockets.submit(.receive(sockets.user_data(.receive, named.socket, id), sockets.descriptor_of(named.socket), named.buffer)),
            .send => |named| _ = sockets.submit(.send(sockets.user_data(.send, named.socket, id), sockets.descriptor_of(named.socket), named.bytes)),
            .shutdown_send => |named| _ = sockets.submit(.shutdown(sockets.user_data(.shutdown_send, named.socket, id), sockets.descriptor_of(named.socket), .send)),
            .close => |named| {
                // The system refused the socket of a connect, so there is nothing to close.
                const descriptor = sockets.descriptors[@intFromEnum(named.socket)] orelse return .closed;
                _ = sockets.submit(.close(sockets.user_data(.close, named.socket, id), descriptor));
            },
            .cancel => |named| sockets.cancel_connect(named.target),
            .accept, .receive_datagram, .send_datagram => unreachable, // A client over TCP has none.
        }
        return null;
    }

    fn connect(sockets: *Sockets, id: colibri.OperationId, socket: u16, address: *const colibri.client.Address) ?colibri.Completion.Result {
        sockets.addresses[socket] = if (address.len == 4) .ipv4(address.octets[0..4].*, address.port) else .ipv6(address.octets, address.port, address.scope_id);
        const descriptor = rotor.sync.open_socket(sockets.addresses[socket].family) catch return .{ .failed = .other };
        sockets.descriptors[socket] = descriptor;
        sockets.opened += 1;
        const handle = sockets.submit(.connect(sockets.user_data(.connect, @enumFromInt(socket), id), descriptor, &sockets.addresses[socket]));
        sockets.connects[socket] = .{ .id = id, .handle = handle };
        return null;
    }

    fn cancel_connect(sockets: *Sockets, target: colibri.OperationId) void {
        for (sockets.connects) |running| {
            const held = running orelse continue;
            if (held.id == target) sockets.loop.rotor.cancel(held.handle);
        }
    }

    fn submit(sockets: *Sockets, operation: rotor.Operation) rotor.Handle {
        var handles: [1]rotor.Handle = undefined;
        std.debug.assert(sockets.loop.rotor.submit(&.{operation}, &handles) == 1);
        return handles[0];
    }

    fn descriptor_of(sockets: *const Sockets, socket: colibri.SocketId) rotor.Descriptor {
        return sockets.descriptors[@intFromEnum(socket)].?;
    }

    fn user_data(sockets: *const Sockets, kind: Kind, socket: colibri.SocketId, id: colibri.OperationId) u64 {
        const tag: Tag = .{ .socket = @intFromEnum(socket), .kind = @intFromEnum(kind), .client = sockets.client_number };
        return @as(u64, @as(u32, @bitCast(tag))) << 32 | @intFromEnum(id);
    }

    fn end(sockets: *Sockets, event: rotor.Event) colibri.Completion {
        const tag: Tag = .of(event);
        const kind: Kind = @enumFromInt(tag.kind);
        if (kind == .connect) sockets.connects[tag.socket] = null;
        const result: colibri.Completion.Result = if (event.outcome()) |count| succeeded(kind, count) else |failure| failed(failure);
        if (kind == .close and result != .canceled) sockets.descriptors[tag.socket] = null;
        return .{ .id = @enumFromInt(@as(u32, @truncate(event.user_data))), .result = result };
    }
};

fn succeeded(kind: Kind, count: u32) colibri.Completion.Result {
    return switch (kind) {
        .connect => .connected,
        .receive => .{ .received = count },
        .send => .{ .sent = count },
        .shutdown_send => .shut_down,
        .close => .closed,
        .accept, .cancel, .receive_datagram, .send_datagram => unreachable, // A client over TCP starts none.
    };
}

fn failed(failure: rotor.Error) colibri.Completion.Result {
    return switch (failure) {
        error.Canceled, error.Timeout => .canceled,
        error.ConnectionRefused => .{ .failed = .refused },
        error.ConnectionReset, error.ConnectionAborted, error.BrokenPipe => .{ .failed = .reset },
        else => .{ .failed = .other },
    };
}
