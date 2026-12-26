//! A question that a publisher has for the DNS.
const cocuyo = @import("cocuyo");

/// Ask this question of the servers of this configuration. Both stay in place until the publisher's next step.
pub const Ask = struct {
    config: *const cocuyo.Config,
    question: *const cocuyo.Question,
};

/// Whether the DNS said that there is no such record. Each other failure says nothing about it.
pub fn has_none(failure: *const cocuyo.Failure) bool {
    return failure.err == error.NoData or failure.err == error.NameNotFound;
}
