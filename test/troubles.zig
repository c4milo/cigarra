//! Clocks that are wrong, and a storage that somebody changed.
test {
    _ = @import("clock_test.zig");
    _ = @import("storage_changed_test.zig");
}
