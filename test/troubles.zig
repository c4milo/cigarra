//! Clocks that are wrong, a storage that somebody changed, and an authority that takes less than before.
test {
    _ = @import("clock_test.zig");
    _ = @import("directory_changed_test.zig");
    _ = @import("storage_changed_test.zig");
}
