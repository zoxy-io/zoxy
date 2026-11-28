//! The backend the shipped binary runs (DESIGN.md §4): `XevIo`, or `ZevIo`
//! under `-Dio-backend=zev`. One name for `app.zig`, so the choice is the
//! build's and the application never names a backend.

const io_options = @import("io_options");

pub const Io = switch (io_options.backend) {
    .default, .epoll => @import("XevIo.zig"),
    .zev => @import("ZevIo.zig"),
};
