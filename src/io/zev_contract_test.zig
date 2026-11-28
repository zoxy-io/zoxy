//! The contract suite over `ZevIo` (§9), compiled only into a build with
//! zev (`-Dio-backend=zev`): the generic scenarios `XevIo` runs, and what
//! this backend synthesizes rather than inherits from zev — timer cancels
//! on both sides of the race, the posted close callback, a listener close
//! cancelling an accept armed in the same tick, the access log across a
//! reopen, the signal wait's re-arm, and a refused dial.

const std = @import("std");

const contract = @import("contract_test.zig");
const Io = @import("io.zig");
const ZevIo = @import("ZevIo.zig");

const assert = std.debug.assert;
const posix = std.posix;
const testing = std.testing;

const ticks_max: u32 = 10_000;

fn initTestIo(zev_io: *ZevIo, arena: std.mem.Allocator) !void {
    try ZevIo.init(
        zev_io,
        arena,
        0,
        contract.listeners_reserved,
        contract.buffer_group_count,
        contract.buffer_group_bytes,
        ZevIo.log_sink_stdout,
        null,
    );
}

/// Tick until `done` holds: for scenarios a signal wait keeps from idling.
fn tickUntil(zev_io: *ZevIo, done: *const bool) !void {
    var ticks: u32 = 0;
    while (!done.*) : (ticks += 1) {
        try testing.expect(ticks < ticks_max);
        try zev_io.loop.tick(.wait);
    }
}

const loopback = "127.0.0.1:0";

test "contract: echo on ZevIo over real loopback" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var scenario: contract.EchoScenario(ZevIo) = .{ .io = &zev_io };
    try scenario.start(try std.Io.net.IpAddress.parseLiteral(loopback));
    try zev_io.run();
    try scenario.verify();
}

test "contract: the provided-buffer group on ZevIo over real loopback" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    try contract.runGroupContract(ZevIo, &zev_io);
}

test "contract: fillRandom on ZevIo" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    try contract.runRandomContract(ZevIo, &zev_io);
}

test "contract: a read-half shutdown forces an armed recv on ZevIo" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    try contract.runReadShutdownContract(ZevIo, &zev_io);
}

test "contract: datagram echo on ZevIo over real loopback" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var scenario: contract.DatagramScenario(ZevIo) = .{ .io = &zev_io };
    try scenario.start(try std.Io.net.IpAddress.parseLiteral(loopback));
    try zev_io.run();
    try scenario.verify();
}

test "contract: a segmented send arrives as its datagrams on ZevIo over real loopback" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var scenario: contract.SegmentScenario(ZevIo) = .{ .io = &zev_io };
    if (!try scenario.start(try std.Io.net.IpAddress.parseLiteral(loopback))) return error.SkipZigTest;
    try zev_io.run();
    try scenario.verify();
}

/// Records deliveries in order: `f` fired, `c` cancelled, `x` the cancel's
/// own callback, `a` accepted, `r` refused, `k` closed.
const Probe = struct {
    timer: ZevIo.Completion = .{},
    cancel: ZevIo.Completion = .{},
    order: [8]u8 = undefined,
    order_len: u8 = 0,
    accepted: ?(Io.AcceptError!ZevIo.Socket) = null,
    dialed: ?(Io.ConnectError!ZevIo.Socket) = null,
    signals: [4]Io.Signal = undefined,
    signals_len: u8 = 0,
    done: bool = false,

    fn note(probe: *Probe, mark: u8) void {
        assert(probe.order_len < probe.order.len);
        probe.order[probe.order_len] = mark;
        probe.order_len += 1;
    }

    fn marks(probe: *const Probe) []const u8 {
        return probe.order[0..probe.order_len];
    }

    fn onTimer(probe: *Probe, result: Io.TimerError!void) void {
        if (result) |_| probe.note('f') else |_| probe.note('c');
    }

    fn onCancel(probe: *Probe) void {
        probe.note('x');
    }

    fn onClosed(probe: *Probe) void {
        probe.note('k');
    }

    fn onAccept(probe: *Probe, result: Io.AcceptError!ZevIo.Socket) void {
        probe.accepted = result;
        probe.note('a');
    }

    fn onConnect(probe: *Probe, result: Io.ConnectError!ZevIo.Socket) void {
        probe.dialed = result;
        probe.note('r');
    }

    fn onSignal(probe: *Probe, signal: Io.Signal) void {
        probe.signals[probe.signals_len] = signal;
        probe.signals_len += 1;
        probe.done = probe.signals_len == 2;
    }
};

test "zevio: a cancelled timer delivers Canceled, then the cancel's callback" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var probe: Probe = .{};
    zev_io.timerStart(&probe.timer, std.time.ns_per_s * 60, Probe, &probe, Probe.onTimer);
    zev_io.timerCancel(&probe.timer, &probe.cancel, Probe, &probe, Probe.onCancel);
    // Never inline with the call that cancelled.
    try testing.expectEqual(@as(u8, 0), probe.order_len);
    try zev_io.run();
    try testing.expectEqualStrings("cx", probe.marks());
}

test "zevio: cancelling a timer that already fired runs only the cancel's callback" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var probe: Probe = .{};
    zev_io.timerStart(&probe.timer, 0, Probe, &probe, Probe.onTimer);
    try zev_io.run();
    zev_io.timerCancel(&probe.timer, &probe.cancel, Probe, &probe, Probe.onCancel);
    try zev_io.run();
    try testing.expectEqualStrings("fx", probe.marks());
}

test "zevio: closing a listener cancels an accept armed in the same tick" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var probe: Probe = .{};
    const listener = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    zev_io.accept(listener, &probe.timer, Probe, &probe, Probe.onAccept);
    zev_io.listenClose(listener);
    try zev_io.run();
    try testing.expectEqualStrings("a", probe.marks());
    try testing.expectError(error.Canceled, probe.accepted.?);
}

test "zevio: a dial to a closed port is Refused, and close posts its callback" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var probe: Probe = .{};
    const listener = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    const address: Io.Address = .{ .ip = zev_io.listenerAddress(listener) };
    zev_io.listenClose(listener);
    zev_io.connect(&address, &probe.timer, Probe, &probe, Probe.onConnect);
    try zev_io.run();
    try testing.expectError(error.Refused, probe.dialed.?);

    // A live socket to close: a connected pair over a fresh listener.
    const live = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    const live_address: Io.Address = .{ .ip = zev_io.listenerAddress(live) };
    zev_io.accept(live, &probe.cancel, Probe, &probe, Probe.onAccept);
    zev_io.connect(&live_address, &probe.timer, Probe, &probe, Probe.onConnect);
    try zev_io.run();
    // The refused dial, then the accept and the dial in either order.
    try testing.expectEqual(@as(u8, 3), probe.order_len);
    const client = try probe.dialed.?;
    zev_io.closeNow(try probe.accepted.?);
    zev_io.close(client, &probe.timer, Probe, &probe, Probe.onClosed);
    const before = probe.order_len;
    try zev_io.run();
    try testing.expectEqual(before + 1, probe.order_len);
    try testing.expectEqual(@as(u8, 'k'), probe.order[before]);
    zev_io.listenClose(live);
}

const LogProbe = struct {
    write: ZevIo.Completion = .{},
    written: ?(Io.LogWriteError!u32) = null,

    fn onWrite(probe: *LogProbe, result: Io.LogWriteError!u32) void {
        probe.written = result;
    }
};

fn readFile(path: [*:0]const u8, buffer: []u8) []const u8 {
    const opened = posix.system.open(path, .{ .ACCMODE = .RDONLY }, @as(posix.mode_t, 0));
    if (posix.errno(opened) != .SUCCESS) return &.{};
    const fd: posix.fd_t = @intCast(opened);
    defer _ = posix.system.close(fd);
    const length = posix.system.read(fd, buffer.ptr, buffer.len);
    if (posix.errno(length) != .SUCCESS) return &.{};
    return buffer[0..@intCast(length)];
}

test "zevio: access-log writes land, and a reopen moves them to the new file" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const path = "/tmp/zoxy-zevio-access.log";
    const rotated = "/tmp/zoxy-zevio-access.log.1";
    _ = posix.system.unlink(path);
    _ = posix.system.unlink(rotated);
    defer _ = posix.system.unlink(path);
    defer _ = posix.system.unlink(rotated);
    const sink = try ZevIo.openLogSink(path);
    var zev_io: ZevIo = undefined;
    try ZevIo.init(&zev_io, arena_state.allocator(), 0, contract.listeners_reserved, contract.buffer_group_count, contract.buffer_group_bytes, sink, path);
    defer zev_io.deinit();
    var probe: LogProbe = .{};
    zev_io.logWrite("one\n", &probe.write, LogProbe, &probe, LogProbe.onWrite);
    try zev_io.run();
    try testing.expectEqual(@as(u32, 4), try probe.written.?);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(posix.system.rename(path, rotated)));
    try zev_io.logReopen();
    zev_io.logWrite("two\n", &probe.write, LogProbe, &probe, LogProbe.onWrite);
    try zev_io.run();
    var buffer: [16]u8 = undefined;
    try testing.expectEqualStrings("one\n", readFile(rotated, &buffer));
    try testing.expectEqualStrings("two\n", readFile(path, &buffer));
    ZevIo.closeLogSink(zev_io.log_sink_fd);
    zev_io.log_sink_fd = ZevIo.log_sink_stdout;
    zev_io.log_sink_path = null;
}

test "zevio: the signal wait re-arms after every wake" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var probe: Probe = .{};
    zev_io.signalWait(Probe, &probe, Probe.onSignal);
    zev_io.notifySignalFromHandler(.terminate);
    var first = false;
    var ticks: u32 = 0;
    while (!first) : (ticks += 1) {
        try testing.expect(ticks < ticks_max);
        try zev_io.loop.tick(.wait);
        first = probe.signals_len == 1;
    }
    zev_io.notifySignalFromHandler(.reopen_log);
    try tickUntil(&zev_io, &probe.done);
    try testing.expectEqual(Io.Signal.terminate, probe.signals[0]);
    try testing.expectEqual(Io.Signal.reopen_log, probe.signals[1]);
}
