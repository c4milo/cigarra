//! Every bound of the library. Each buffer and each loop has one here.
const time = @import("time.zig");

/// The longest URL that an authority may give, in bytes. Let's Encrypt's have fewer than 100.
pub const url_bytes_max = 512;
/// The longest nonce, in bytes. RFC 8555 §6.5.1 gives no bound. Let's Encrypt's have fewer than 50.
pub const nonce_bytes_max = 128;
/// The longest token of a challenge, in bytes.
pub const token_bytes_max = 128;
/// The longest host name, in bytes (RFC 1035 §2.3.4).
pub const name_bytes_max = 253;
/// The longest label of a host name, in bytes (RFC 1035 §2.3.4).
pub const label_bytes_max = 63;
/// The longest name of a certificate profile, in bytes.
pub const profile_bytes_max = 64;
/// The profiles of one directory. Let's Encrypt has 3.
pub const profiles_max = 16;
/// The longest identifier of a certificate, as RFC 9773 §4.1 writes one: an authority key identifier and a
/// serial number of 20 bytes each take 27 letters each.
pub const certificate_id_bytes_max = 128;
/// What the library keeps of the type and of the text of an error. The rest is cut.
pub const problem_type_bytes_max = 64;
pub const problem_detail_bytes_max = 512;

/// The payload of one request, before base64url. The largest one holds a certificate request.
pub const payload_bytes_max = 2048;
/// The protected header of one request, before base64url: a nonce and two URLs.
pub const protected_bytes_max = 2048;
/// The body of one request.
pub const request_bytes_max = 8192;
/// The longest answer that a program gives to the library, in bytes.
pub const response_bytes_max = 65536;
/// The headers of one answer, in bytes. Let's Encrypt's have fewer than 1 KiB.
pub const response_header_bytes_max = 8192;
/// The longest wait for an answer, with the time to connect.
pub const answer_wait_ns_max = 30 * time.second_ms * time.ms_ns;
/// The PEM file of a certificate and its intermediates. Let's Encrypt's have fewer than 8 KiB.
pub const chain_bytes_max = 16384;
/// The certificates of one chain.
pub const chain_certificates_max = 8;
/// The names that one certificate may hold, for the search for ours. Let's Encrypt puts at most 100.
pub const certificate_names_max = 100;
/// The extensions of one certificate, for the search for one.
pub const certificate_extensions_max = 64;

/// How deep the JSON of an answer may go, and how long the path of a member may be.
pub const json_depth_max = 16;
pub const json_path_bytes_max = 64;

/// How often a request is sent again with a new nonce, after the authority refused the last one.
pub const nonce_tries_max = 3;
/// How often an answer may be lost before the issuance stops.
pub const lost_answers_max = 3;
/// How often the library asks for the state of an authorization or of an order.
pub const polls_max = 30;

/// The wait before the library asks again. Each one is twice the last, up to the second value.
pub const poll_wait_ms_min = 1_000;
pub const poll_wait_ms_max = 16_000;
/// The longest `Retry-After` that an issuance waits for. After a longer one it stops, and the program starts it
/// again later from the saved order.
pub const poll_retry_after_ms_max = 5 * time.minute_ms;
/// The time between two requests to the authority. Let's Encrypt takes 20 requests a second on its
/// slowest shared endpoint, so 10 a second is always allowed.
pub const request_gap_ms = 100;

/// How long a program may keep the directory.
pub const directory_age_ms_max = time.day_ms;
/// The shortest and the longest wait that the authority may ask for between two questions about the renewal
/// window. They are the ones of RFC 9773 §4.3.2.
pub const renewal_check_ms_min = time.minute_ms;
pub const renewal_check_ms_max = time.day_ms;
/// The wait after an answer that names none, or that did not come (RFC 9773 §4.3.3).
pub const renewal_check_ms_default = 6 * time.hour_ms;
/// When the authority gives no window, renew once this part of the lifetime is left: a third.
pub const renewal_lifetime_divisor = 3;

/// The longest object that the library writes to the storage, in bytes: a chain as JSON, and its key. A line end or
/// a quote of the chain takes two bytes in JSON, and no other byte that a chain may hold takes more.
pub const object_bytes_max = 2 * chain_bytes_max + 1024;
/// The largest number of an object: 2^53, which each reader of JSON can hold, and which no sum here overflows.
pub const record_number_max = 1 << 53;
/// The longest path of an object: the authority, the name of the certificate and the number of one.
pub const object_path_bytes_max = 600;
/// The longest version that a storage gives an object. S3's `ETag` has 34 bytes.
pub const object_version_bytes_max = 128;
/// The longest name of the service that owns a certificate.
pub const owner_bytes_max = 64;
/// The longest name of an error of the storage, in bytes.
pub const storage_error_bytes_max = 64;
/// How often a read or a write of the storage is tried before the library waits for the next check.
pub const storage_tries_max = 3;

/// The orders of one certificate in `orders_period_ms`. Let's Encrypt takes 300 from one account in 3 hours, so
/// one account can serve 75 certificates that all fail at once.
pub const orders_max = 4;
pub const orders_period_ms = 3 * time.hour_ms;
/// The certificates of one name in `certificates_period_ms`. Let's Encrypt gives 5 in 7 days.
pub const certificates_max = 3;
pub const certificates_period_ms = 7 * time.day_ms;
/// The waits after the first failures in a row. Each later one waits for the last value, a day. Let's Encrypt
/// takes 5 failed validations in an hour, and forgives one failure in a row each day.
pub const failure_waits_ms = [_]i64{ time.minute_ms, 10 * time.minute_ms, 100 * time.minute_ms, time.day_ms };
/// The longest wait that the library takes from the authority after a refusal. Let's Encrypt's longest limit has a
/// period of 7 days.
pub const retry_wait_ms_max = 7 * time.day_ms;
/// How far the clock of one copy may be before the one of another. A ledger with a later time than this means that
/// a clock is wrong, and then nobody can count what happened in a period.
pub const clock_difference_ms_max = time.hour_ms;
/// The longest wait for the next check. A clock that was wrong and is right again then stops nobody for longer.
pub const check_wait_ms_max = time.day_ms;
/// How long an order that does not end is continued. Then a new one takes its place.
pub const order_age_ms_max = 2 * time.day_ms;
/// How long a copy of the program may work before another one takes over. It saves time and no more: the
/// conditions of the writes keep two copies apart.
pub const claim_ms = 10 * time.minute_ms;
/// The proofs of one certificate that wait to be taken away. When there is one more, the oldest is forgotten, so a
/// provider that takes none away never stops a renewal.
pub const proofs_max = 4;
/// The wait after a proof could not be taken away, before the next try.
pub const removal_wait_ms = time.hour_ms;
/// The wait after the storage or the authority's directory failed, and after a failure that a person must end.
pub const failure_wait_ms = time.minute_ms;
pub const person_wait_ms = time.hour_ms;
/// The alarm comes when less than this part of the lifetime is left: 12 days of 45, 3 days after the renewal.
pub const alarm_lifetime_numerator = 4;
pub const alarm_lifetime_divisor = 15;
/// With no certificate yet, the alarm comes after this many failures in a row.
pub const alarm_failures = 3;

/// The time between two looks of a program for a newer certificate. It starts to use one this long after the
/// renewer stored it, at most.
pub const reader_check_ms = 5 * time.minute_ms;
/// The copy that a program keeps on its own disk: the number of the certificate in a line, and its object.
pub const reader_copy_bytes_max = object_bytes_max + 128;

/// The aliases that lead from the name of a proof to the place of its record. DNS resolvers follow about as many.
pub const aliases_max = 8;
/// The name servers of a zone that are asked for a proof. Most zones have 2 to 4, and the root itself has 13.
pub const name_servers_max = 16;
/// How often a question to a resolver, or a change of a record, is tried, and the wait before the next try.
pub const publish_tries_max = 3;
pub const publish_wait_ms = 2 * time.second_ms;
/// How long all the work for one proof may take. Name servers show a new record after seconds, and some after minutes.
/// It ends well before `claim_ms`, when another copy goes on with the order.
pub const publish_ms_max = 4 * time.minute_ms;
/// The wait before the name servers, or a web server, are asked again. Each one is twice the last, up to the second value.
pub const proof_look_wait_ms_min = time.second_ms;
pub const proof_look_wait_ms_max = 15 * time.second_ms;
/// How often each one is asked at most, also when the clock goes back.
pub const proof_looks_max = 30;
/// A name server that never answers is left out after this many looks, when another one shows the proof.
pub const name_server_timeouts_max = 3;
/// The responses of a DNS responder over UDP. Each resolver takes 512 bytes (RFC 1035 §4.2.1), and 1,232 go through each
/// network in one piece.
pub const dns_udp_payload_bytes_min = 512;
pub const dns_udp_payload_bytes_max = 1232;
/// The longest response of a DNS responder, with its length over TCP. It has space for more than 60 proofs.
pub const dns_response_bytes_max = 4096;
/// The longest query that a program reads for a DNS responder. A real one has fewer than 400 bytes.
pub const dns_query_bytes_max = dns_udp_payload_bytes_max;
/// The records after the question of a query. There is an OPT record, and there can be a signature.
pub const dns_additional_records_max = 4;
/// How long a resolver may keep the name servers of a DNS responder, in seconds.
pub const dns_name_server_ttl_seconds = 300;
/// How long a resolver may keep the record of a proof, in seconds. It is the shortest time that Cloudflare takes.
pub const proof_ttl_seconds = 60;
/// The requests of one look for a file: the first one, one for each redirect, and one more when nobody answers at an
/// IPv6 address. Let's Encrypt sends as many (`maxRequests` in Boulder's `va/http.go`).
pub const file_requests_max = 10;
/// The longest answer that Let's Encrypt reads, in bytes (`maxResponseSize` there). A proof has about 90.
pub const file_bytes_max = 128;
/// How often a web server is asked for a proof, from the first address on. A storage shows a new file at once.
pub const file_looks_max = 8;
/// Cloudflare's identifier of a zone, in bytes, and the longest one of a record.
pub const cloudflare_zone_id_bytes = 32;
pub const cloudflare_record_id_bytes_max = 32;
/// The longest token of Cloudflare's API, in bytes. Its tokens have 40 to 53.
pub const cloudflare_token_bytes_max = 256;
/// The content of a record: one string of a TXT record (RFC 1035 §3.3).
pub const cloudflare_content_bytes_max = 255;
/// The path of a request to Cloudflare, and its body.
pub const cloudflare_path_bytes_max = 512;
pub const cloudflare_body_bytes_max = 1024;
/// The records of one name that Cloudflare gives in one answer. A name of a proof has one or two.
pub const cloudflare_records_max = 100;
