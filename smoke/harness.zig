//! What the live harnesses — the Tier-0.5 gate (main.zig), h2spec's and
//! h3spec's — share about running zoxy beside them: a port the kernel
//! assigns, and the proxy's own output when a run fails. One copy, so the
//! three cannot drift apart in how they bind or what a failure shows.

const std = @import("std");

const Io = std.Io;

const assert = std.debug.assert;

/// The most of zoxy's log a failing run prints: its head, which holds the
/// banner and whatever it said before giving up.
const log_print_bytes_max = 16 * 1024;

/// One loopback port the kernel is not using, released for zoxy to bind.
/// There is a window between the release and zoxy's bind; nothing can
/// close it from out here, and it is far smaller than the collision a
/// hard-coded port would carry on a shared runner.
pub fn reservePort(io: Io) !u16 {
    var address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{ .mode = .stream });
    const port = listener.socket.address.getPort();
    listener.deinit(io);
    assert(port != 0);
    return port;
}

/// The head of zoxy's captured output at `log_path`, for a failing run.
/// Best-effort: this runs when something has already gone wrong, so an
/// unreadable log must not replace the failure that is being reported.
pub fn printZoxyLog(io: Io, log_path: []const u8) void {
    assert(log_path.len >= 1);
    var buffer: [log_print_bytes_max]u8 = undefined;
    const file = Io.Dir.cwd().openFile(io, log_path, .{}) catch return;
    defer file.close(io);
    var read_buffer: [4096]u8 = undefined;
    var file_reader = file.reader(io, &read_buffer);
    const read = file_reader.interface.readSliceShort(&buffer) catch return;
    assert(read <= buffer.len);
    if (read == 0) return;
    std.debug.print("-- {s} --\n{s}\n", .{ log_path, buffer[0..read] });
}
