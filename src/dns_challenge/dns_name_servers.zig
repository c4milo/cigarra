//! The name servers of one zone, and which of them show a proof. An authority asks one of them, and nobody knows
//! which, so each one that answers must show it.
const std = @import("std");
const cocuyo = @import("cocuyo");
const limits = @import("../limits.zig");
const Time = @import("../time.zig").Time;
const dns_answer = @import("dns_answer.zig");
const look_wait_ms = @import("../challenge/publish_pace.zig").look_wait_ms;

const NameServer = struct {
    name: cocuyo.Name,
    ipv4: ?cocuyo.Address = null,
    ipv6: ?cocuyo.Address = null,
    shows: bool = false,
    /// It answered once, so it is there, and the authority can ask it. Then it is never left out.
    has_answered: bool = false,
    timeouts: u32 = 0,
};

/// What came of one look at one name server.
pub const CheckResult = enum { found, missing, no_answer };

pub const List = struct {
    all: [limits.name_servers_max]NameServer = undefined,
    count: usize = 0,
    /// The one that is asked now.
    index: usize = 0,
    /// Whether the question about the current one is for its IPv6 address, which comes second.
    asks_ipv6: bool = false,
    /// The rounds of looks that ended.
    looks: u32 = 0,

    pub fn current(list: *const List) *const NameServer {
        std.debug.assert(list.index < list.count);
        return &list.all[list.index];
    }

    /// Takes the names of an answer about NS records. Whether it has one.
    pub fn take_names(list: *List, answer: *const cocuyo.Answer) bool {
        list.* = .{};
        const records = answer.records orelse return false;
        for (0..answer.record_count) |index| {
            if (list.count == limits.name_servers_max) break;
            const name = dns_answer.name_in(records.at(index), .ns) orelse continue;
            list.all[list.count] = .{ .name = name };
            list.count += 1;
        }
        return list.count > 0;
    }

    /// Takes an address of the current server, or null when it has none of the kind that was asked for. A server
    /// with no address at all is left out: nobody can ask it.
    pub fn take_address(list: *List, address: ?cocuyo.Address) enum { more, ready, none } {
        const server = &list.all[list.index];
        (if (list.asks_ipv6) &server.ipv6 else &server.ipv4).* = address;
        list.asks_ipv6 = !list.asks_ipv6;
        if (list.asks_ipv6) return .more;
        if (server.ipv4 == null and server.ipv6 == null) {
            list.count -= 1;
            server.* = list.all[list.count];
        } else list.index += 1;
        if (list.index < list.count) return .more;
        list.index = 0;
        return if (list.count == 0) .none else .ready;
    }

    pub const Next = union(enum) { more, wait: Time, shown, hidden };

    /// Takes what the current server showed, and says what comes next. A server that showed the proof is not asked
    /// again.
    pub fn see(list: *List, result: CheckResult) Next {
        const server = &list.all[list.index];
        server.shows = result == .found;
        if (result == .no_answer) server.timeouts += 1 else server.has_answered = true;
        if (list.next_hidden(list.index + 1)) |index| {
            list.index = index;
            return .more;
        }
        if (list.is_shown()) return .shown;
        list.looks += 1;
        if (list.looks == limits.proof_looks_max) return .hidden;
        list.index = list.next_hidden(0).?; // With none, the proof is shown.
        return .{ .wait = look_wait_ms(list.looks) };
    }

    /// The next server from here on that did not show the proof yet.
    fn next_hidden(list: *const List, from: usize) ?usize {
        for (list.all[from..list.count], from..) |*server, index| if (!server.shows) return index;
        return null;
    }

    /// Whether one server or more show the proof, and each other one never answered and was asked often enough.
    fn is_shown(list: *const List) bool {
        var shown: usize = 0;
        for (list.all[0..list.count]) |*server| {
            if (server.shows) shown += 1 else if (server.has_answered or server.timeouts < limits.name_server_timeouts_max) return false;
        }
        return shown > 0;
    }
};
