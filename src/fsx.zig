//! Small filesystem helpers.
//!
//! Everything here is written to be safe to run as root against files that keep
//! SSH usable (/etc/pam.d/sshd): writes are atomic, and replacements never
//! leave a half-written PAM stack behind.

const std = @import("std");

/// Read a file, returning null when it does not exist.
pub fn readOptional(
    allocator: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    limit: usize,
) !?[]u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(limit)) catch |err| switch (err) {
        error.FileNotFound => null,
        else => |e| return e,
    };
}

/// Create every missing component of an absolute directory path.
pub fn ensureDir(io: std.Io, path: []const u8) !void {
    try std.Io.Dir.cwd().createDirPath(io, path);
}

/// Replace a file atomically, creating parent directories if needed.
pub fn writeAtomic(
    io: std.Io,
    path: []const u8,
    data: []const u8,
    mode: u32,
) !void {
    const permissions = std.Io.File.Permissions.fromMode(@intCast(mode));

    var atomic = try std.Io.Dir.cwd().createFileAtomic(io, path, .{
        .permissions = permissions,
        .make_path = true,
        .replace = true,
    });
    defer atomic.deinit(io);

    var buffer: [4096]u8 = undefined;
    var writer = atomic.file.writer(io, &buffer);
    try writer.interface.writeAll(data);
    try writer.flush();

    try atomic.replace(io);
}
