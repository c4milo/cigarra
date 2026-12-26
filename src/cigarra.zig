//! cigarra: certificates from Let's Encrypt, and from each other authority that speaks ACME (RFC 8555).
//!
//! The protocol opens no socket, reads no clock and draws no random byte of its own: the program gives it each of
//! these. The clients that send its requests, each named `Client`, work on the program's reactor.
pub const limits = @import("limits.zig");
pub const time = @import("time.zig");
pub const message = @import("message.zig");
pub const problem = @import("problem.zig");
pub const authority = @import("authority/authority.zig");
pub const challenge = @import("challenge/challenge_proof.zig");
pub const dns_challenge = @import("dns_challenge/dns_publisher.zig");
pub const http_challenge = @import("http_challenge/http_publisher.zig");
pub const cloudflare = @import("cloudflare/cloudflare.zig");
pub const certificate = @import("certificate/certificate_chain.zig");
pub const renewal = @import("renewal/renewal_plan.zig");
pub const name = @import("name.zig");
pub const AttachedOptions = @import("https_exchange.zig").AttachedOptions;
/// The type of `http` in each client.
pub const HttpClient = @import("https_exchange.zig").Http;

pub const storage = @import("storage/storage_object.zig");
pub const stored_certificate = @import("storage/stored_certificate.zig");
pub const StorageKey = @import("storage/sealed_key.zig").StorageKey;

pub const renewer = @import("renewer/renewer.zig");
pub const Renewer = renewer.Renewer;

pub const reader = @import("reader/reader.zig");
pub const Reader = reader.Reader;

pub const issuance = @import("issuance/issuance.zig");
pub const Issuance = issuance.Issuance;

test {
    _ = @import("text.zig");
    _ = @import("json_walk.zig");
    _ = @import("envelope.zig");
    _ = @import("account/account_requests.zig");
    _ = @import("order/order_answer.zig");
    _ = @import("order/order_requests.zig");
    _ = @import("challenge/challenge_authorization.zig");
    _ = @import("issuance/issuance_answer.zig");
    _ = @import("ledger/ledger.zig");
    _ = @import("storage/stored_record.zig");
    _ = @import("renewer/renewer_storage.zig");
    @import("std").testing.refAllDecls(@This());
}
