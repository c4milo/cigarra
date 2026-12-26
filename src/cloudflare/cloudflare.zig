//! Cloudflare as the DNS provider of a zone that holds proofs.
const cloudflare_client = @import("cloudflare_client.zig");

pub const Client = cloudflare_client.Client;
pub const ClientOptions = cloudflare_client.Options;
pub const Answer = cloudflare_client.Answer;
pub const Failure = cloudflare_client.Failure;
pub const api_url = cloudflare_client.api_url;

test {
    _ = cloudflare_client;
    _ = @import("cloudflare_answer.zig");
}
