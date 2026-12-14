//! Login-context detection for both supported hook styles:
//!
//!   * PAM via `pam_exec.so` (preferred). pam_exec exports PAM_TYPE,
//!     PAM_USER, PAM_RHOST, PAM_SERVICE and PAM_TTY.
//!   * `/etc/ssh/sshrc` (fallback). Only USER and SSH_CONNECTION exist there.
//!
//! The same binary therefore works no matter how it is wired in, and every
//! parsing rule lives here where it can be unit tested.

const std = @import("std");
const config = @import("config.zig");

pub const Kind = enum { pam, sshrc };

pub const Hook = struct {
    kind: Kind,
    user: []const u8,
    ip: []const u8,
    service: ?[]const u8 = null,
    tty: ?[]const u8 = null,
};

const Environ = std.process.Environ.Map;

/// True when pam_exec launched us. Uses PAM_TYPE because that is the one
/// variable pam_exec always sets, for both session open and close.
pub fn hasPamContext(env: *const Environ) bool {
    return env.get("PAM_TYPE") != null;
}

/// Returns the login context for a PAM session-open event.
///
/// Returns null for close_session (and any other PAM_TYPE), so the caller can
/// exit quietly without notifying and without printing anything.
pub fn pamHookFromEnv(env: *const Environ) ?Hook {
    const pam_type = env.get("PAM_TYPE") orelse return null;

    // pam_exec fires for open_session and close_session. Only the former is a
    // login; notifying on logout is noise.
    if (!std.mem.eql(u8, pam_type, "open_session")) return null;

    return .{
        .kind = .pam,
        .user = nonEmpty(env.get("PAM_USER")) orelse "unknown",
        .ip = normalizeIp(env.get("PAM_RHOST")),
        .service = nonEmpty(env.get("PAM_SERVICE")),
        .tty = nonEmpty(env.get("PAM_TTY")),
    };
}

/// Returns the login context for the `hook` subcommand used from sshrc.
/// There is no reliable marker for a real sshrc invocation other than the SSH
/// variables themselves, which is why sshrc mode is an explicit subcommand
/// rather than inferred from a bare run.
pub fn sshrcHookFromEnv(env: *const Environ) ?Hook {
    const connection = env.get("SSH_CONNECTION") orelse return null;
    return .{
        .kind = .sshrc,
        .user = nonEmpty(env.get("USER")) orelse
            nonEmpty(env.get("LOGNAME")) orelse "unknown",
        .ip = normalizeIp(firstField(connection)),
        .service = "sshd",
        .tty = nonEmpty(env.get("SSH_TTY")),
    };
}

/// SSH_CONNECTION looks like "203.0.113.7 54321 10.0.0.2 22".
/// The first field is the client address.
fn firstField(value: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, value, ' ');
    return it.next();
}

fn nonEmpty(value: ?[]const u8) ?[]const u8 {
    if (value) |v| {
        if (v.len == 0) return null;
        return v;
    }
    return null;
}

fn normalizeIp(value: ?[]const u8) []const u8 {
    const v = nonEmpty(value) orelse return "local";
    // PAM can report an empty rhost for console logins.
    if (std.mem.eql(u8, v, "unknown")) return "local";
    return v;
}

/// True when this login should be silently dropped.
pub fn isIgnored(cfg: config.Config, user: []const u8, ip: []const u8) bool {
    for (cfg.ignore_users) |rule| {
        if (std.mem.eql(u8, rule, user)) return true;
    }
    for (cfg.ignore_ips) |rule| {
        if (ipMatches(ip, rule)) return true;
    }
    return false;
}

/// Match an address against either an exact string or a CIDR block.
pub fn ipMatches(ip_text: []const u8, rule: []const u8) bool {
    if (std.mem.eql(u8, ip_text, rule)) return true;

    const slash = std.mem.indexOfScalar(u8, rule, '/') orelse return false;
    const prefix = std.fmt.parseInt(u8, rule[slash + 1 ..], 10) catch return false;
    const net = parseIp(rule[0..slash]) orelse return false;
    const addr = parseIp(ip_text) orelse return false;

    return switch (net) {
        .ip4 => |n4| switch (addr) {
            .ip4 => |a4| prefixEqual(&n4.bytes, &a4.bytes, prefix, 32),
            else => false,
        },
        .ip6 => |n6| switch (addr) {
            .ip6 => |a6| prefixEqual(&n6.bytes, &a6.bytes, prefix, 128),
            else => false,
        },
    };
}

const IpAddress = std.Io.net.IpAddress;

fn parseIp(text: []const u8) ?IpAddress {
    if (IpAddress.parseIp4(text, 0)) |addr| return addr else |_| {}
    if (IpAddress.parseIp6(text, 0)) |addr| return addr else |_| {}
    return null;
}

fn prefixEqual(a: []const u8, b: []const u8, prefix: u8, max_bits: u8) bool {
    if (prefix > max_bits) return false;
    const full_bytes = prefix / 8;
    const rem = prefix % 8;
    if (!std.mem.eql(u8, a[0..full_bytes], b[0..full_bytes])) return false;
    if (rem == 0) return true;
    const shift: u3 = @intCast(8 - rem);
    const mask: u8 = @as(u8, 0xff) << shift;
    return (a[full_bytes] & mask) == (b[full_bytes] & mask);
}

fn testEnv(pairs: []const [2][]const u8) !Environ {
    var map = Environ.init(std.testing.allocator);
    errdefer map.deinit();
    for (pairs) |pair| try map.put(pair[0], pair[1]);
    return map;
}

test "PAM open_session is a login" {
    var env = try testEnv(&.{
        .{ "PAM_TYPE", "open_session" },
        .{ "PAM_USER", "alice" },
        .{ "PAM_RHOST", "203.0.113.7" },
        .{ "PAM_SERVICE", "sshd" },
        .{ "PAM_TTY", "ssh" },
    });
    defer env.deinit();

    const hook = pamHookFromEnv(&env).?;
    try std.testing.expectEqual(Kind.pam, hook.kind);
    try std.testing.expectEqualStrings("alice", hook.user);
    try std.testing.expectEqualStrings("203.0.113.7", hook.ip);
    try std.testing.expectEqualStrings("sshd", hook.service.?);
}

test "PAM close_session is ignored" {
    var env = try testEnv(&.{
        .{ "PAM_TYPE", "close_session" },
        .{ "PAM_USER", "alice" },
    });
    defer env.deinit();
    try std.testing.expect(hasPamContext(&env));
    try std.testing.expectEqual(@as(?Hook, null), pamHookFromEnv(&env));
}

test "sshrc parses the client address out of SSH_CONNECTION" {
    var env = try testEnv(&.{
        .{ "USER", "bob" },
        .{ "SSH_CONNECTION", "198.51.100.4 51515 10.0.0.2 22" },
    });
    defer env.deinit();

    const hook = sshrcHookFromEnv(&env).?;
    try std.testing.expectEqual(Kind.sshrc, hook.kind);
    try std.testing.expectEqualStrings("bob", hook.user);
    try std.testing.expectEqualStrings("198.51.100.4", hook.ip);
}

test "no hook context and local logins" {
    var empty = try testEnv(&.{});
    defer empty.deinit();
    try std.testing.expect(!hasPamContext(&empty));
    try std.testing.expectEqual(@as(?Hook, null), pamHookFromEnv(&empty));
    try std.testing.expectEqual(@as(?Hook, null), sshrcHookFromEnv(&empty));

    var local = try testEnv(&.{
        .{ "PAM_TYPE", "open_session" },
        .{ "PAM_USER", "root" },
        .{ "PAM_RHOST", "" },
    });
    defer local.deinit();
    try std.testing.expectEqualStrings("local", pamHookFromEnv(&local).?.ip);
}

test "exact and CIDR ignore rules" {
    try std.testing.expect(ipMatches("203.0.113.7", "203.0.113.7"));
    try std.testing.expect(!ipMatches("203.0.113.7", "203.0.113.8"));

    try std.testing.expect(ipMatches("10.4.5.6", "10.0.0.0/8"));
    try std.testing.expect(!ipMatches("11.4.5.6", "10.0.0.0/8"));
    try std.testing.expect(ipMatches("192.168.1.130", "192.168.1.128/25"));
    try std.testing.expect(!ipMatches("192.168.1.10", "192.168.1.128/25"));

    try std.testing.expect(ipMatches("2001:db8::5", "2001:db8::/32"));
    try std.testing.expect(!ipMatches("2001:db9::5", "2001:db8::/32"));

    // malformed rules never match, and never crash
    try std.testing.expect(!ipMatches("10.0.0.1", "10.0.0.1/64"));
    try std.testing.expect(!ipMatches("10.0.0.1", "nonsense/8"));
}

test "ignore rules cover users and addresses" {
    const cfg = config.Config{
        .ntfy_url = "https://ntfy.sh/x",
        .ignore_users = &.{"monitoring"},
        .ignore_ips = &.{"10.0.0.0/8"},
    };
    try std.testing.expect(isIgnored(cfg, "monitoring", "203.0.113.9"));
    try std.testing.expect(isIgnored(cfg, "alice", "10.9.9.9"));
    try std.testing.expect(!isIgnored(cfg, "alice", "203.0.113.9"));
}
