//! sshnitch entry point.
//!
//! One binary serves two very different callers:
//!
//!   1. A login hook (PAM `pam_exec.so`, or `/etc/ssh/sshrc`). It must return
//!      to sshd instantly, so it forks immediately and lets the child talk to
//!      the network.
//!   2. A human running `sshnitch init|test|status`.
//!
//! Hook detection only runs when there are no subcommand arguments, so running
//! `sshnitch test` inside an SSH session does the obvious thing rather than
//! pretending to be a login.

const std = @import("std");
const cli = @import("cli.zig");
const config = @import("config.zig");
const detach = @import("detach.zig");
const notify = @import("notify.zig");
const session = @import("session.zig");

pub fn main(init: std.process.Init) u8 {
    const gpa = init.gpa;
    const io = init.io;

    const arena = init.arena.allocator();
    const args = init.minimal.args.toSlice(arena) catch {
        std.debug.print("sshnitch: unable to read command line\n", .{});
        return 1;
    };

    const config_path = init.environ_map.get("SSHNITCH_CONFIG") orelse
        config.default_path;

    // PAM is auto-detected: pam_exec always sets PAM_TYPE and passes no args.
    if (args.len <= 1 and session.hasPamContext(init.environ_map)) {
        if (session.pamHookFromEnv(init.environ_map)) |hook| {
            runHook(gpa, io, hook, config_path);
        }
        return 0;
    }

    // sshrc has no reliable marker of its own, so the installed line calls
    // `sshnitch hook` explicitly instead of inferring from SSH_CONNECTION.
    if (args.len == 2 and std.mem.eql(u8, args[1], "hook")) {
        if (session.sshrcHookFromEnv(init.environ_map)) |hook| {
            runHook(gpa, io, hook, config_path);
        }
        return 0;
    }

    var buffer: [8192]u8 = undefined;
    var file_writer: std.Io.File.Writer = .init(.stdout(), io, &buffer);
    const out = &file_writer.interface;

    const code = cli.run(gpa, io, out, init.environ_map, args);
    out.flush() catch {};
    return code;
}

fn runHook(
    gpa: std.mem.Allocator,
    io: std.Io,
    hook: session.Hook,
    config_path: []const u8,
) void {
    const role = detach.detach(io) catch {
        // fork() failed (very rare, usually exhausted process limits). Fall
        // back to delivering inline, bounded by a watchdog, rather than
        // dropping the alert silently.
        deliver(gpa, io, hook, config_path, 10);
        return;
    };

    // Parent: return to pam_exec / sshd right away.
    if (role == .parent) return;

    // Child: detached, stdio on /dev/null, free to take its time.
    deliver(gpa, io, hook, config_path, null);
    std.process.exit(0);
}

fn deliver(
    gpa: std.mem.Allocator,
    io: std.Io,
    hook: session.Hook,
    config_path: []const u8,
    forced_timeout: ?u32,
) void {
    // No configuration means nothing to do and nobody to tell.
    var loaded = config.load(gpa, io, config_path) catch return;
    defer loaded.deinit();
    const cfg = loaded.value();

    if (session.isIgnored(cfg, hook.user, hook.ip)) return;

    var host_buffer: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const hostname = std.posix.gethostname(&host_buffer) catch "unknown-host";

    const event = notify.Event{
        .kind = .login,
        .user = hook.user,
        .ip = hook.ip,
        .hostname = hostname,
        .service = hook.service,
        .tty = hook.tty,
    };

    // Hard watchdog: a wedged TCP connection must never leave a stray process
    // behind. SIGALRM keeps its default action (terminate).
    const timeout = forced_timeout orelse cfg.timeout_seconds;
    _ = std.c.alarm(@intCast(@min(timeout, 120)));

    notify.send(gpa, io, cfg, event) catch {};
}
