//! When a publisher goes on: how often it tries a step, how long it waits, and when it gives up. It reads no clock.
const std = @import("std");
const limits = @import("../limits.zig");
const Time = @import("../time.zig").Time;

pub const Pace = struct {
    /// Whether the program must still say what came of the last step.
    is_awaiting: bool = false,
    tries: u32 = 0,
    /// When the first step was given. The whole work has a time limit.
    started_at: ?Time = null,
    waits_since: Time = 0,
    waits_until: Time = 0,

    pub const Next = union(enum) { wait: Time, go, late };

    pub fn next(pace: *Pace, now: Time) Next {
        std.debug.assert(!pace.is_awaiting);
        // A clock that went back ends the wait.
        if (now >= pace.waits_since and now < pace.waits_until) return .{ .wait = pace.waits_until };
        pace.waits_until = 0;
        const started_at = pace.started_at orelse now;
        pace.started_at = started_at;
        return if (now - started_at >= limits.publish_ms_max) .late else .go;
    }

    /// The program gets a step that needs an answer.
    pub fn begin_step(pace: *Pace) void {
        std.debug.assert(!pace.is_awaiting);
        pace.is_awaiting = true;
    }

    /// The step has an answer.
    pub fn end_step(pace: *Pace) void {
        std.debug.assert(pace.is_awaiting);
        pace.is_awaiting = false;
        pace.tries = 0;
    }

    /// The step has no answer. Returns whether to do it again, after a wait.
    pub fn try_again(pace: *Pace, now: Time) bool {
        std.debug.assert(pace.is_awaiting);
        pace.is_awaiting = false;
        pace.tries += 1;
        if (pace.tries == limits.publish_tries_max) {
            pace.tries = 0;
            return false;
        }
        pace.wait(limits.publish_wait_ms, now);
        return true;
    }

    pub fn wait(pace: *Pace, wait_ms: Time, now: Time) void {
        pace.waits_since = now;
        pace.waits_until = now + wait_ms;
    }
};

/// The wait before the next look for a proof, after this many looks. Each one is twice the last, up to a limit.
pub fn look_wait_ms(looks: u32) Time {
    std.debug.assert(looks > 0);
    const doublings = @min(looks - 1, 16);
    return @min(@as(Time, limits.proof_look_wait_ms_min) << @intCast(doublings), limits.proof_look_wait_ms_max);
}
