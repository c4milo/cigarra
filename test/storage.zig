//! A simulated object storage with conditional writes. A test can make one of its answers fail.
const std = @import("std");
const cigarra = @import("cigarra");

const Write = cigarra.storage.Write;

/// What goes wrong with one read or one write.
pub const Fault = enum {
    /// The request never came, and the program hears nothing.
    request_lost,
    /// The storage did it, and the program hears nothing.
    answer_lost,
    /// The answer is lost, and the write happens only at the next request, after the program looked.
    late,
};

pub const Found = struct { body: []const u8, version: []const u8 };
pub const ReadAnswer = union(enum) { found: Found, absent, unread };
pub const WriteAnswer = union(enum) { written: []const u8, refused, unwritten };

pub const Storage = struct {
    arena: std.mem.Allocator,
    objects: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// The number of the request that fails, from 0, and how.
    fault: ?struct { at: usize, kind: Fault } = null,
    is_down: bool = false,
    handled: usize = 0,
    late_write: ?Write = null,

    pub fn read(storage: *Storage, path: []const u8) !ReadAnswer {
        const fault = storage.next_fault();
        defer storage.do_late_write();
        if (fault != null or storage.is_down) return .unread;
        const body = storage.objects.get(path) orelse return .absent;
        return .{ .found = .{ .body = body, .version = try storage.version_of(body) } };
    }

    pub fn write(storage: *Storage, wanted: *const Write) !WriteAnswer {
        const arena = storage.arena;
        const kept: Write = .{
            .path = try arena.dupe(u8, wanted.path),
            .body = try arena.dupe(u8, wanted.body),
            .condition = switch (wanted.condition) {
                .is_new => .is_new,
                .has_version => |version| .{ .has_version = try arena.dupe(u8, version) },
            },
        };
        const fault = storage.next_fault();
        storage.do_late_write();
        if (storage.is_down) return .unwritten;
        const kind = fault orelse {
            return if (try storage.apply(&kept)) .{ .written = try storage.version_of(kept.body) } else .refused;
        };
        switch (kind) {
            .request_lost => {},
            .answer_lost => _ = try storage.apply(&kept),
            .late => storage.late_write = kept,
        }
        return .unwritten;
    }

    fn do_late_write(storage: *Storage) void {
        const late = storage.late_write orelse return;
        storage.late_write = null;
        _ = storage.apply(&late) catch unreachable;
    }

    fn apply(storage: *Storage, wanted: *const Write) !bool {
        const last = storage.objects.get(wanted.path);
        const holds = switch (wanted.condition) {
            .is_new => last == null,
            .has_version => |version| last != null and std.mem.eql(u8, version, try storage.version_of(last.?)),
        };
        if (holds) try storage.objects.put(storage.arena, wanted.path, wanted.body);
        return holds;
    }

    fn next_fault(storage: *Storage) ?Fault {
        defer storage.handled += 1;
        const fault = storage.fault orelse return null;
        return if (fault.at == storage.handled) fault.kind else null;
    }

    /// S3 makes the version from the bytes alone, so the same bytes have the same version again.
    fn version_of(storage: *Storage, body: []const u8) ![]const u8 {
        return std.fmt.allocPrint(storage.arena, "\"{x}\"", .{std.hash.Wyhash.hash(0, body)});
    }
};

test "a write happens only while its condition holds" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var storage: Storage = .{ .arena = arena.allocator() };
    const first = (try storage.write(&.{ .path = "a", .body = "1", .condition = .is_new })).written;
    try std.testing.expectEqual(.refused, try storage.write(&.{ .path = "a", .body = "2", .condition = .is_new }));
    try std.testing.expect(try storage.write(&.{ .path = "a", .body = "2", .condition = .{ .has_version = first } }) == .written);
    try std.testing.expectEqual(.refused, try storage.write(&.{ .path = "a", .body = "3", .condition = .{ .has_version = first } }));
    try std.testing.expectEqualStrings("2", (try storage.read("a")).found.body);
    try std.testing.expectEqual(.absent, try storage.read("b"));
}
