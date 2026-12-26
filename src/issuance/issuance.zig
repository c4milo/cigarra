//! One certificate, from the order to the file. It does no I/O: `next` says what the program must do, and the
//! program tells it what came of that. A second issuance can continue from the order that the first one saved.
const std = @import("std");
const stdx = @import("stdx");
const limits = @import("../limits.zig");
const envelope = @import("../envelope.zig");
const message = @import("../message.zig");
const problem_module = @import("../problem.zig");
const Text = @import("../text.zig").Text;
const Time = @import("../time.zig").Time;
const Directory = @import("../authority/authority_directory.zig").Directory;
const account_requests = @import("../account/account_requests.zig");
const order_answer = @import("../order/order_answer.zig");
const order_requests = @import("../order/order_requests.zig");
const challenge_authorization = @import("../challenge/challenge_authorization.zig");
const challenge_proof = @import("../challenge/challenge_proof.zig");
const Certificate = @import("../certificate/certificate_chain.zig").Certificate;
const issuance_answer = @import("issuance_answer.zig");

/// Each slice and pointer must stay until the issuance ends.
pub const Options = struct {
    crypto: *const stdx.crypto.Context,
    directory: *const Directory,
    account_key: *const message.Key,
    /// The URL of the account, once `save_account` gave it.
    account_url: ?[]const u8 = null,
    /// Whether the person who owns the account agrees to the terms of the authority. A new account needs it.
    agrees_to_terms: bool,
    name: []const u8,
    challenge: challenge_proof.Kind,
    /// The profile of the certificate, such as `tlsserver`. Null for the authority's default one.
    profile: ?[]const u8 = null,
    /// `Certificate.id` of the certificate that this one replaces.
    replaces: ?[]const u8 = null,
    /// What an issuance that stopped before its end saved: its order, and the key of its certificate.
    order_url: ?[]const u8 = null,
    certificate_key: ?*const message.Key = null,
};

pub const InitError = challenge_proof.NameError || error{
    /// A new account needs a person who agrees to the terms.
    TermsNotAgreed,
    /// The URL of the account or of the order is not one of the authority.
    UrlInvalid,
    /// The profile or `replaces` is longer than its limit.
    TooLong,
};

/// What the program must do next.
pub const Step = union(enum) {
    /// Send this, and give the answer to `received`, or call `lost` when none came.
    send: message.Request,
    /// Call `next` again at this time.
    wait: Time,
    /// Save the URL of the account, and then call `saved`.
    save_account: []const u8,
    /// Save the URL of the order, and then call `saved`.
    save_order: []const u8,
    /// Encrypt and save the key of the new certificate, and then call `saved`. It comes before the authority can
    /// give a certificate of the key, so no certificate is lost with its key.
    save_key: *const message.Key,
    /// Publish the proof, and look it up as the authority will. Call `published` only when it is there: a failed
    /// validation counts against a limit, and a lookup does not.
    publish: *const challenge_proof.Proof,
    /// The certificate is here, and it is checked. Take the proof away.
    done: Done,
    /// There is no certificate. Take the proof away, unless a later issuance goes on with the order: the authority
    /// may still look for it.
    stopped: *const Refusal,
};

pub const Done = struct {
    /// The certificate and its intermediates, in PEM.
    chain: []const u8,
    key: *const message.Key,
    certificate: *const Certificate,
};

pub const Refusal = struct {
    reason: Reason,
    /// When the authority allows a new try, if it said so. No copy of the program may ask before.
    until: ?Time = null,
    problem: problem_module.Problem = .{},
};

pub const Reason = enum {
    /// A limit of the authority is reached.
    rate_limited,
    /// The authority failed, or its answers were lost. Continue later, from the saved order if there is one.
    authority_unavailable,
    /// The authority needs more time. Continue later from the saved order.
    slow,
    /// The authority did not find the proof. It counts as a failed validation.
    challenge_failed,
    /// The order has ended with no certificate. Start again with a new one.
    order_ended,
    /// The order has a certificate, and its key is not here. Start again with a new order.
    key_missing,
    /// The authority does not take the certificate of `replaces`: another one replaced it already, or it is of
    /// another account. The next order must name none.
    replaces_refused,
    /// The authority does not take the account, or wants one that the person made with it before. A person must
    /// look.
    account_refused,
    /// The authority does not take the name or the request, or does not list the profile. A person must look.
    request_refused,
    /// The authority offers no challenge of the kind that the program asked for.
    challenge_not_offered,
    /// The certificate is not the one that the program asked for.
    certificate_wrong,
    /// The new certificate is not valid yet, or no longer, so the clock of the program is wrong. Continue later from
    /// the saved order: the certificate stays there. A person must look.
    clock_wrong,
    /// The program could not publish the proof, or did not find it when it looked it up. The authority was not
    /// told to look, so it is no failed validation.
    proof_unpublished,
};

pub const State = enum {
    account,
    account_saving,
    order,
    order_saving,
    order_read,
    key_saving,
    authorization_read,
    publishing,
    challenge_answer,
    finalize,
    download,
    done,
    stopped,
};

pub const Issuance = struct {
    options: Options,
    state: State,
    /// What the last `send` asked for, until its answer comes.
    awaited: enum { nothing, nonce, answer } = .nothing,
    /// The library sends nothing before this time.
    quiet_until: Time = 0,
    nonce: message.Nonce = .{},
    nonce_tries: u32 = 0,
    lost_answers: u32 = 0,
    polls: u32 = 0,

    account_url: message.Url = .{},
    order_url: message.Url = .{},
    order: order_answer.Order = undefined,
    has_key: bool = false,
    key: message.Key = .{},
    authorization: challenge_authorization.Authorization = undefined,
    proof: challenge_proof.Proof = undefined,
    is_published: bool = false,
    /// The authority was told to look for the proof.
    is_answered: bool = false,
    /// The authority found the proof.
    is_proved: bool = false,
    chain: Text(limits.chain_bytes_max) = .{},
    certificate: Certificate = undefined,
    refusal: Refusal = undefined,
    request_body: [limits.request_bytes_max]u8 = undefined,

    pub fn init(issuance: *Issuance, options: *const Options) InitError!void {
        try options.challenge.check_name(options.name);
        if (options.account_url == null and !options.agrees_to_terms) return error.TermsNotAgreed;
        if (options.profile) |profile| if (profile.len > limits.profile_bytes_max) return error.TooLong;
        if (options.replaces) |id| if (id.len > limits.certificate_id_bytes_max) return error.TooLong;
        issuance.* = .{ .options = options.*, .state = .account };
        if (options.account_url) |url| issuance.account_url = try read_saved_url(options.directory, url);
        if (options.order_url) |url| issuance.order_url = try read_saved_url(options.directory, url);
        if (options.certificate_key) |key| {
            issuance.key = key.*;
            issuance.has_key = true;
        }
        if (options.account_url != null) issuance.state = issuance.after_account();
        if (issuance.early_refusal()) |reason| issuance_answer.stop(issuance, .{ .reason = reason });
    }

    /// Why the authority would refuse the first request, when its directory says so already.
    fn early_refusal(issuance: *const Issuance) ?Reason {
        const options = &issuance.options;
        if (issuance.state == .account and options.directory.needs_external_account) return .account_refused;
        const profile = options.profile orelse return null;
        // An order that is open has its profile.
        const is_refused = issuance.order_url.is_empty() and !options.directory.offers_profile(profile);
        return if (is_refused) .request_refused else null;
    }

    fn read_saved_url(directory: *const Directory, url: []const u8) error{UrlInvalid}!message.Url {
        if (!directory.has_host_of(url)) return error.UrlInvalid;
        return message.read_url(url) catch error.UrlInvalid;
    }

    /// Writes zeros over the key of the certificate.
    pub fn deinit(issuance: *Issuance) void {
        issuance.key.wipe();
        issuance.* = undefined;
    }

    /// What to do now. After `send`, the program calls `received` or `lost` before it calls this again.
    pub fn next(issuance: *Issuance, now: Time) Step {
        std.debug.assert(issuance.awaited == .nothing);
        return switch (issuance.state) {
            .account_saving => .{ .save_account = issuance.account_url.slice() },
            .order_saving => .{ .save_order = issuance.order_url.slice() },
            .key_saving => issuance.make_key(),
            .publishing => .{ .publish = &issuance.proof },
            .done => .{ .done = .{ .chain = issuance.chain.slice(), .key = &issuance.key, .certificate = &issuance.certificate } },
            .stopped => .{ .stopped = &issuance.refusal },
            .account, .order, .order_read, .authorization_read, .challenge_answer, .finalize, .download => issuance.send(now),
        };
    }

    /// The program saved what the last step gave.
    pub fn saved(issuance: *Issuance) void {
        switch (issuance.state) {
            .account_saving => issuance.state = issuance.after_account(),
            .order_saving => issuance_answer.follow_order(issuance),
            .key_saving => {
                issuance.has_key = true;
                issuance_answer.follow_order(issuance);
            },
            else => unreachable, // No other step saves.
        }
    }

    /// The proof is there for each person who looks.
    pub fn published(issuance: *Issuance) void {
        std.debug.assert(issuance.state == .publishing);
        issuance.is_published = true;
        issuance.state = .challenge_answer;
    }

    /// The proof did not appear. The order stays open for a later try.
    pub fn unpublished(issuance: *Issuance) void {
        std.debug.assert(issuance.state == .publishing);
        issuance_answer.stop(issuance, .{ .reason = .proof_unpublished });
    }

    pub fn received(issuance: *Issuance, response: *const message.Response, now: Time) void {
        issuance_answer.receive(issuance, response, now);
    }

    /// No answer came, so nobody knows whether the authority did what the request asked for.
    pub fn lost(issuance: *Issuance, now: Time) void {
        issuance_answer.lose(issuance, now);
    }

    fn after_account(issuance: *const Issuance) State {
        return if (issuance.order_url.is_empty()) .order else .order_read;
    }

    /// The key is made again when the program asks twice before it saved: neither was used.
    fn make_key(issuance: *Issuance) Step {
        issuance.options.crypto.certificate_request.generate_key(&issuance.key) catch
            @panic("the source of random bytes gives zeros");
        return .{ .save_key = &issuance.key };
    }

    fn send(issuance: *Issuance, now: Time) Step {
        // A wait that is longer than any of the library means that the clock went back.
        const is_quiet = now < issuance.quiet_until and issuance.quiet_until - now <= limits.poll_retry_after_ms_max;
        if (is_quiet) return .{ .wait = issuance.quiet_until };
        if (issuance.nonce.is_empty()) {
            issuance.awaited = .nonce;
            return .{ .send = .{ .method = .HEAD, .url = issuance.options.directory.new_nonce.slice() } };
        }
        const request = issuance.write_request() catch {
            issuance_answer.stop(issuance, .{ .reason = .request_refused });
            return .{ .stopped = &issuance.refusal };
        };
        issuance.nonce = .{};
        issuance.awaited = .answer;
        return .{ .send = request };
    }

    fn write_request(issuance: *Issuance) (envelope.Error || order_requests.FinalizeError)!message.Request {
        const url = issuance.request_url();
        var payload: [limits.payload_bytes_max]u8 = undefined;
        const body = try envelope.seal(&issuance.request_body, &.{
            .crypto = issuance.options.crypto,
            .key = issuance.options.account_key,
            .signer = if (issuance.state == .account) .key else .{ .account = issuance.account_url.slice() },
            .nonce = issuance.nonce.slice(),
            .url = url,
            .payload = try issuance.write_payload(&payload),
        });
        return .{ .method = .POST, .url = url, .body = body };
    }

    /// Where the request of this state goes.
    pub fn request_url(issuance: *const Issuance) []const u8 {
        return switch (issuance.state) {
            .account => issuance.options.directory.new_account.slice(),
            .order => issuance.options.directory.new_order.slice(),
            .order_read => issuance.order_url.slice(),
            .authorization_read => issuance.order.authorization.slice(),
            .challenge_answer => issuance.authorization.challenge_url.slice(),
            .finalize => issuance.order.finalize.slice(),
            .download => issuance.order.certificate.slice(),
            .account_saving, .order_saving, .key_saving, .publishing, .done, .stopped => unreachable, // They send nothing.
        };
    }

    fn write_payload(issuance: *const Issuance, out: []u8) (envelope.Error || order_requests.FinalizeError)![]const u8 {
        const options = &issuance.options;
        return switch (issuance.state) {
            .account => account_requests.write_new(out, options.crypto.features),
            .order => order_requests.write_new(out, &.{
                .name = options.name,
                .profile = options.profile,
                // An authority that gives no window need not know the member (RFC 9773 §5).
                .replaces = if (options.directory.renewal_info.is_empty()) null else options.replaces,
            }, options.crypto.features),
            .finalize => order_requests.write_finalize(out, options.crypto, &issuance.key, options.name),
            .challenge_answer => "{}",
            else => "",
        };
    }
};
