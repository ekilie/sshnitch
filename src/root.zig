//! Library surface used by the test suite.
//!
//! The executable lives in main.zig; this file only re-exports the modules so
//! `zig build test` can collect every `test` block in one place.

const std = @import("std");

pub const config = @import("config.zig");
pub const session = @import("session.zig");
pub const notify = @import("notify.zig");
pub const detach = @import("detach.zig");
pub const fsx = @import("fsx.zig");
pub const pam = @import("pam.zig");
pub const cli = @import("cli.zig");

test {
    std.testing.refAllDecls(@This());
}
