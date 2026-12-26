//! What an issuance does with each answer of the authority, and when none comes.
const std = @import("std");
const limits = @import("../limits.zig");
const message = @import("../message.zig");
const problem_module = @import("../problem.zig");
const time_module = @import("../time.zig");
const order_answer = @import("../order/order_answer.zig");
const challenge_authorization = @import("../challenge/challenge_authorization.zig");
const challenge_proof = @import("../challenge/challenge_proof.zig");
const certificate_chain = @import("../certificate/certificate_chain.zig");
const issuance_module = @import("issuance.zig");

const Issuance = issuance_module.Issuance;
const Reason = issuance_module.Reason;
const Refusal = issuance_module.Refusal;
const State = issuance_module.State;
const Time = time_module.Time;

pub fn stop(issuance: *Issuance, refusal: Refusal) void {
    issuance.refusal = refusal;
    issuance.state = .stopped;
}

pub fn receive(issuance: *Issuance, response: *const message.Response, now: Time) void {
    const awaited = issuance.awaited;
    std.debug.assert(awaited != .nothing);
    issuance.awaited = .nothing;
    issuance.quiet_until = now + limits.request_gap_ms;
    // Each answer to a POST brings the nonce of the next one (RFC 8555 §6.5).
    if (response.nonce) |text| issuance.nonce = message.read_nonce(text) orelse .{};
    const until = retry_time(response, now);
    if (!response.is_success()) return take_problem(issuance, response, now);
    if (awaited == .answer) return take_answer(issuance, response, now);
    if (issuance.nonce.is_empty()) stop(issuance, .{ .reason = .authority_unavailable, .until = until });
}

fn retry_time(response: *const message.Response, now: Time) ?Time {
    return time_module.from_retry_after(response.retry_after orelse return null, now);
}

fn take_answer(issuance: *Issuance, response: *const message.Response, now: Time) void {
    issuance.nonce_tries = 0;
    const result = switch (issuance.state) {
        .account => take_account(issuance, response),
        .order => take_new_order(issuance, response),
        .order_read, .finalize => take_order(issuance, response, now),
        .authorization_read => take_authorization(issuance, response, now),
        .challenge_answer => take_challenge(issuance, response, now),
        .download => take_certificate(issuance, response, now),
        else => unreachable, // No other state sends.
    };
    result catch |err| stop(issuance, .{
        .reason = switch (err) {
            error.ChallengeNotOffered => .challenge_not_offered,
            // An authority that writes what nobody can read is broken, and may be well later.
            else => .authority_unavailable,
        },
        .until = retry_time(response, now),
    });
}

const AnswerError = error{ LocationMissing, ChainUnreadable } || error{NotAUrl} || order_answer.ReadError || challenge_authorization.ReadError;

fn take_account(issuance: *Issuance, response: *const message.Response) AnswerError!void {
    issuance.account_url = try read_location(issuance, response);
    issuance.state = .account_saving;
}

/// The URL of what a request made. A relative one is on the host that answered (RFC 9110 §10.2.2). The program saves
/// it, and then takes it back only when it is of this authority.
fn read_location(issuance: *const Issuance, response: *const message.Response) AnswerError!message.Url {
    const url = try message.read_location(response.location orelse return error.LocationMissing, issuance.request_url());
    return if (issuance.options.directory.has_host_of(url.slice())) url else error.NotAUrl;
}

fn take_new_order(issuance: *Issuance, response: *const message.Response) AnswerError!void {
    issuance.order_url = try read_location(issuance, response);
    issuance.order = try order_answer.read(response.body, issuance.options.crypto.features);
    issuance.state = .order_saving;
}

fn take_order(issuance: *Issuance, response: *const message.Response, now: Time) AnswerError!void {
    issuance.order = try order_answer.read(response.body, issuance.options.crypto.features);
    const is_waiting = switch (issuance.order.status) {
        .processing => issuance.has_key,
        .pending => issuance.is_proved,
        // The authority took the certificate request, and has not begun with it.
        .ready => issuance.state == .finalize,
        .valid, .invalid => false,
    };
    if (is_waiting) return poll(issuance, .order_read, response, now);
    follow_order(issuance);
}

/// Goes on from what the order says. It is also where an issuance continues after a crash.
pub fn follow_order(issuance: *Issuance) void {
    switch (issuance.order.status) {
        .invalid => return stop(issuance, .{ .reason = .order_ended, .problem = issuance.order.problem }),
        .processing, .valid => if (!issuance.has_key) return stop(issuance, .{ .reason = .key_missing }),
        // From here on the authority may give a certificate, and it counts against a limit. A key that is saved
        // now is therefore the sign of one, and a proof that fails uses up none.
        .ready => if (!issuance.has_key) {
            issuance.state = .key_saving;
            return;
        },
        .pending => {},
    }
    issuance.state = switch (issuance.order.status) {
        .pending => .authorization_read,
        .ready => .finalize,
        .valid => .download,
        .processing => .order_read,
        .invalid => unreachable, // It stopped above.
    };
}

fn take_authorization(issuance: *Issuance, response: *const message.Response, now: Time) AnswerError!void {
    const options = &issuance.options;
    issuance.authorization = try challenge_authorization.read(response.body, options.challenge, options.name, options.crypto.features);
    const authorization = &issuance.authorization;
    switch (authorization.status) {
        .valid => {
            issuance.is_proved = true;
            issuance.state = .order_read;
        },
        .invalid => stop(issuance, .{ .reason = .challenge_failed, .problem = authorization.problem }),
        .deactivated, .expired, .revoked => stop(issuance, .{ .reason = .order_ended, .problem = authorization.problem }),
        .pending, .processing => take_pending(issuance, response, now),
    }
}

fn take_pending(issuance: *Issuance, response: *const message.Response, now: Time) void {
    const authorization = &issuance.authorization;
    if (authorization.challenge_status == .invalid) return stop(issuance, .{ .reason = .challenge_failed, .problem = authorization.problem });
    if (issuance.is_answered or authorization.challenge_status != .pending) return poll(issuance, .authorization_read, response, now);
    if (issuance.is_published) {
        issuance.state = .challenge_answer;
        return;
    }
    const options = &issuance.options;
    issuance.proof = .init(options.crypto, options.account_key, options.challenge, options.name, &authorization.token);
    issuance.state = .publishing;
}

fn take_challenge(issuance: *Issuance, response: *const message.Response, now: Time) AnswerError!void {
    issuance.is_answered = true;
    poll(issuance, .authorization_read, response, now);
}

fn take_certificate(issuance: *Issuance, response: *const message.Response, now: Time) AnswerError!void {
    issuance.chain.set(response.body) catch return error.ChainUnreadable;
    issuance.certificate = certificate_chain.check(issuance.chain.slice(), &issuance.key, issuance.options.name, now) catch |err| return switch (err) {
        // The order still has its certificate, and a new order would count against a limit.
        error.ChainUnreadable => error.ChainUnreadable,
        error.KeyMismatch, error.NameMissing => stop(issuance, .{ .reason = .certificate_wrong }),
        // The certificate is minutes or days old, and each one lasts for longer than an order is continued.
        error.DatesWrong => stop(issuance, .{ .reason = .clock_wrong }),
    };
    issuance.state = .done;
}

/// Asks again later. The wait doubles, and is never shorter than the one that the authority asks for.
fn poll(issuance: *Issuance, state: State, response: *const message.Response, now: Time) void {
    const until = retry_time(response, now);
    if (issuance.polls == limits.polls_max) return stop(issuance, .{ .reason = .slow, .until = until });
    if (until) |time| if (time - now > limits.poll_retry_after_ms_max) return stop(issuance, .{ .reason = .slow, .until = time });
    issuance.quiet_until = @max(until orelse now, now + backoff(issuance.polls));
    issuance.polls += 1;
    issuance.state = state;
}

fn backoff(tries: u32) Time {
    const doublings: u6 = @intCast(@min(tries, 16));
    return @min(@as(Time, limits.poll_wait_ms_min) << doublings, limits.poll_wait_ms_max);
}

fn take_problem(issuance: *Issuance, response: *const message.Response, now: Time) void {
    const problem = problem_module.read(response.body, issuance.options.crypto.features);
    const until = retry_time(response, now);
    if (problem.kind == .bad_nonce and issuance.nonce_tries < limits.nonce_tries_max) {
        issuance.nonce_tries += 1;
        return;
    }
    issuance.nonce_tries = 0;
    // The order may have moved on since the program last saw it, so look before giving up.
    if (issuance.state == .finalize and problem.kind == .order_not_ready) return poll(issuance, .order_read, response, now);
    const is_refused_challenge = issuance.state == .challenge_answer and response.status < 500 and problem.kind == .other;
    if (is_refused_challenge) return poll(issuance, .authorization_read, response, now);
    stop(issuance, .{ .reason = reason_of(issuance, response.status, &problem), .until = until, .problem = problem });
}

const too_many_requests = 429;
const not_found = 404;
const gone = 410;

fn reason_of(issuance: *const Issuance, status: u16, problem: *const problem_module.Problem) Reason {
    return switch (problem.kind) {
        .rate_limited => .rate_limited,
        .bad_nonce, .server_internal => .authority_unavailable,
        .already_replaced => .replaces_refused,
        .account_does_not_exist, .user_action_required => .account_refused,
        .invalid_profile, .rejected_identifier, .unsupported_identifier => .request_refused,
        .order_not_ready, .other => reason_of_status(issuance, status, problem.is_acme),
    };
}

fn reason_of_status(issuance: *const Issuance, status: u16, is_acme: bool) Reason {
    if (status == too_many_requests) return .rate_limited;
    // An answer with no problem of ACME is from a proxy before the authority, or answers a HEAD, which has no body.
    // It says nothing about the order.
    if (status >= 500 or !is_acme) return .authority_unavailable;
    switch (issuance.state) {
        .account => return .account_refused,
        .order => return if (issuance.options.replaces == null) .request_refused else .replaces_refused,
        else => {},
    }
    // The authority may have made a certificate of the key. Only the order itself says that it did not.
    if (issuance.has_key) return .authority_unavailable;
    const is_gone = status == not_found or status == gone;
    return if (is_gone and issuance.state != .finalize) .order_ended else .request_refused;
}

pub fn lose(issuance: *Issuance, now: Time) void {
    std.debug.assert(issuance.awaited != .nothing);
    const awaited = issuance.awaited;
    issuance.awaited = .nothing;
    issuance.nonce_tries = 0;
    // A second order could count twice against a limit, so the program's own count decides about it.
    const may_have_ordered = awaited == .answer and issuance.state == .order;
    if (may_have_ordered or issuance.lost_answers == limits.lost_answers_max) return stop(issuance, .{ .reason = .authority_unavailable });
    issuance.quiet_until = now + backoff(issuance.lost_answers);
    issuance.lost_answers += 1;
    if (awaited == .nonce) return;
    // The order says what the authority did.
    if (issuance.state == .finalize or issuance.state == .challenge_answer) issuance.state = .order_read;
}
