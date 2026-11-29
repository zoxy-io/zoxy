//! The backend the shipped binary runs (DESIGN.md §4): `ZevIo`, zev's
//! io_uring on Linux and its kqueue on macOS. One name for `app.zig`, so
//! the application never names a backend.

pub const Io = @import("ZevIo.zig");
