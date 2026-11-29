//! The backend the shipped binary runs (DESIGN.md §4): `ZevIo` over zev's
//! platform backend, io_uring on Linux and kqueue on macOS. One name for
//! `app.zig`, so the application never names a backend.

const zev = @import("zev");

pub const Io = @import("zev_io.zig").ZevIoOver(zev.Platform);
