//! Process detachment.
//!
//! `pam_exec.so` runs us in the foreground and sshd waits for us to exit, so
//! the very first thing the hook does is fork. The parent returns to PAM in
//! well under a millisecond; the child starts a new session, points its stdio
//! at /dev/null, and performs the network request where a slow DNS lookup or a
//! TLS handshake can never delay a login or disturb a pending scp/sftp stream.
//!
//! The fork happens before any work is done, so no Zig runtime threads exist
//! yet and the child inherits a consistent heap. The child never returns: it
//! exits with `std.process.exit` once the notification is attempted.

const std = @import("std");

pub const Role = enum { parent, child };

pub const Error = error{DetachFailed};

pub fn detach(io: std.Io) Error!Role {
    const pid = std.c.fork();
    if (pid < 0) return error.DetachFailed;
    if (pid > 0) return .parent;

    // New session: drop the controlling terminal so a hangup of the login
    // session cannot SIGKILL a notification that is already in flight.
    _ = std.c.setsid();
    redirectStdio(io);
    return .child;
}

fn redirectStdio(io: std.Io) void {
    const devnull = std.c.open("/dev/null", .{ .ACCMODE = .RDWR });
    if (devnull < 0) return;

    _ = std.c.dup2(devnull, std.posix.STDIN_FILENO);
    _ = std.c.dup2(devnull, std.posix.STDOUT_FILENO);
    _ = std.c.dup2(devnull, std.posix.STDERR_FILENO);

    // The duplicated descriptors above keep /dev/null alive; drop the extra.
    if (devnull > std.posix.STDERR_FILENO) {
        const file: std.Io.File = .{
            .handle = devnull,
            .flags = .{ .nonblocking = false },
        };
        file.close(io);
    }
}
