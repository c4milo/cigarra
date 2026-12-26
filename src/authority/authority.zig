//! An authority: where its URLs are, and the client that sends it requests.
const authority_directory = @import("authority_directory.zig");
const authority_client = @import("authority_client.zig");

pub const Directory = authority_directory.Directory;
pub const ReadError = authority_directory.ReadError;
pub const read = authority_directory.read;
pub const staging_url = authority_directory.staging_url;
pub const production_url = authority_directory.production_url;

pub const Client = authority_client.Client;
pub const ClientOptions = authority_client.Options;
pub const Answer = authority_client.Answer;

test {
    _ = authority_directory;
    _ = authority_client;
}
