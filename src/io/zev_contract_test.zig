//! The contract suite over `ZevIo` (§9): the generic scenarios of
//! `contract_test.zig`, on the production backend and again over zev's
//! simulator (#509); what the adapter synthesizes rather than inherits
//! from zev (timer cancels on both sides of the race, the posted close
//! callback, listener closes cancelling an armed accept, the access log
//! across a reopen, the signal wait's re-arm); the simulated process and
//! seam (X2, X3); and the seam-translation arms only a real kernel pins.

const builtin = @import("builtin");
const std = @import("std");

const contract = @import("contract_test.zig");
const Io = @import("io.zig");
const ZevIo = @import("production.zig").Io;

const assert = std.debug.assert;
const posix = std.posix;
const testing = std.testing;

const ticks_max: u32 = 10_000;

const on_io_uring = builtin.os.tag == .linux;

fn initTestIo(zev_io: *ZevIo, arena: std.mem.Allocator) !void {
    try initTestIoWith(zev_io, arena, .{});
}

/// A test ring's `ZevIo.init` arguments, defaulting to the suite's own.
const TestRing = struct {
    cq_entries: u32 = 0,
    listeners: u32 = contract.listeners_reserved,
    buffer_count: u32 = contract.buffer_group_count,
    buffer_bytes: u32 = contract.buffer_group_bytes,
    log_sink_fd: posix.fd_t = ZevIo.log_sink_stdout,
    log_sink_path: ?[]const u8 = null,
};

const init_attempts_max: u8 = 5;

/// Every test builds its ring through this. io_uring ring teardown is
/// deferred in the kernel, so on a saturated box (the parallel ci graph)
/// freed rings outlive their test long enough that a fresh setup
/// transiently hits the per-user accounting ceiling: ENOMEM, which zev
/// reports as `SystemResources`, with gigabytes free (measured 2026-07-28
/// on an 8 MiB-memlock box: about half the parallel runs failed around the
/// tenth ring). A bounded retry with a short pause is the honest answer to
/// a transient; production creates one ring at startup and fails loudly.
fn initTestIoWith(zev_io: *ZevIo, arena: std.mem.Allocator, ring: TestRing) !void {
    var attempt: u8 = 1;
    while (true) : (attempt += 1) {
        assert(attempt <= init_attempts_max);
        if (ZevIo.init(zev_io, arena, ring.cq_entries, ring.listeners, ring.buffer_count, ring.buffer_bytes, ring.log_sink_fd, ring.log_sink_path)) |_| {
            return;
        } else |err| {
            // Widened: a backend whose init cannot report the transient
            // still compiles, and still fails on the first error.
            const any: anyerror = err;
            if (any != error.SystemResources) return err;
            if (attempt == init_attempts_max) return err;
        }
        // The pause is what lets the kernel's deferred frees land.
        if (comptime on_io_uring) {
            const pause: std.os.linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
            _ = std.os.linux.nanosleep(&pause, null);
        }
    }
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

test "zevio: closing a listener cancels an accept armed before the first tick" {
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
    try initTestIoWith(&zev_io, arena_state.allocator(), .{ .log_sink_fd = sink, .log_sink_path = path });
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

// --- Seam translation on a real kernel ---------------------------------------
//
// The arms zev's simulator cannot reach, because it never produces the
// kernel's own errnos for them (issue #106, kind D): every named arm
// is either pinned below on a real socket or has a written verdict here,
// decided per arm, never by omission. The io_uring-only ones skip off
// Linux by authority: the arm under test is the production ring's.
//
//   listen  AddressInUse       tested: the squatted-port test.
//   listen  AddressUnavailable tested: the TEST-NET-3 bind test, its
//           EADDRNOTAVAIL pinned (a full listener table reports the
//           same error with no errno: the admin-slot test).
//   listen  AccessDenied       tested, environment-guarded: the
//           privileged-port test skips where the port is grantable.
//   listen  PathNotSocket      tested: the unix lifecycle test.
//   accept  Canceled           tested: both listener-close tests.
//   connect Refused            tested: the closed-port dial test.
//   connect Canceled           tested: the stuck-dial cancel test.
//   connect Unreachable        not tested: EHOSTUNREACH needs a
//           packet-dropping route (root-only netns setup) and ETIMEDOUT
//           needs seconds of dropped SYNs; zev classifies both
//           (`unreachable_host`, `timed_out`) and the §8 dial-deadline
//           behavior above it is sim-covered. Revisit if a netns harness
//           ever lands.
//   recv    EndOfStream        tested: the echo scenario's FIN path.
//   recv    Reset              tested: the linger-RST recv test, its
//           ECONNRESET pinned.
//   send    Reset (EPIPE)      tested: the write-shutdown send test, its
//           EPIPE pinned.
//   send    Reset (ECONNRESET) not tested directly: pinning the errno
//           needs a send already blocked when the RST lands, and an
//           unread-data close races the submission otherwise. The arm
//           shares its class with the recv test's pin, so a regression
//           cannot change what the caller observes.
//   recv/send Canceled         unreachable through the seam today: no
//           caller cancels a data op (§5 cancels connects and timers
//           only); the arms stay mapped for a future drain that does.
//   *       else => Unexpected counts as kernel pressure (§8), and
//           `lastPressure` keeps the raw errno beside it, ETIMEDOUT on data
//           ops included. (zev classifies ENETUNREACH on a dial as
//           unreachable, so it arrives as Unreachable, not Unexpected.)

/// A raw loopback listener the seam did not make: no SO_REUSEPORT, and
/// the backlog the test asks for.
fn rawListener(backlog: u31) !posix.socket_t {
    assert(backlog <= 128);
    const rc = posix.system.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    if (posix.errno(rc) != .SUCCESS) return error.SocketFailed;
    const fd: posix.socket_t = @intCast(rc);
    assert(fd >= 0);
    errdefer closeRawFd(fd);
    var address = loopbackSockaddr(0);
    if (posix.errno(posix.system.bind(fd, @ptrCast(&address), @sizeOf(posix.sockaddr.in))) != .SUCCESS) {
        return error.BindFailed;
    }
    if (posix.errno(posix.system.listen(fd, backlog)) != .SUCCESS) return error.ListenFailed;
    assert((ZevIo.boundPort(fd) catch 0) != 0);
    return fd;
}

fn closeRawFd(fd: posix.socket_t) void {
    const errno = posix.errno(posix.system.close(fd));
    assert(errno == .SUCCESS or errno == .INTR);
}

fn loopbackSockaddr(port: u16) posix.sockaddr.in {
    return .{
        .family = posix.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
}

fn loopbackPort(port: u16) std.Io.net.IpAddress {
    var address = std.Io.net.IpAddress.parseLiteral(loopback) catch unreachable;
    address.setPort(port);
    return address;
}

/// One delivery of any seam op, kept for the test to inspect, with the
/// pressure errno the backend recorded before the callback ran.
fn Outcome(comptime T: type) type {
    return struct {
        io: *ZevIo,
        value: ?T = null,
        errno: u16 = 0,

        fn record(outcome: *@This(), result: T) void {
            assert(outcome.value == null);
            outcome.value = result;
            outcome.errno = outcome.io.lastPressure().errno;
        }
    };
}

test "zevio: a deep completion queue is accepted end to end" {
    // The CQSIZE passthrough (§8, the c10k lever): 16384 is deeper than
    // the default, so on io_uring the ring is sized to at least the request.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIoWith(&zev_io, arena_state.allocator(), .{ .cq_entries = 16384 });
    defer zev_io.deinit();
    if (comptime on_io_uring) try testing.expect(zev_io.loop.backend.ring.cq.cqes.len >= 16384);
}

/// The seam's clock as a callback sees it: two timers due in one batch,
/// and a third armed from the first and due two milliseconds later.
const ClockProbe = struct {
    io: *ZevIo,
    first: ZevIo.Completion = .{},
    second: ZevIo.Completion = .{},
    later: ZevIo.Completion = .{},
    first_ns: ?u64 = null,
    second_ns: ?u64 = null,
    later_ns: ?u64 = null,

    const later_delay_ns: u64 = 2 * std.time.ns_per_ms;

    fn onFirst(probe: *ClockProbe, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels these timers.
        assert(probe.first_ns == null);
        probe.first_ns = probe.io.nowNs();
        probe.io.timerStart(&probe.later, later_delay_ns, ClockProbe, probe, onLater);
    }

    fn onSecond(probe: *ClockProbe, result: Io.TimerError!void) void {
        result catch unreachable;
        assert(probe.second_ns == null);
        probe.second_ns = probe.io.nowNs();
    }

    fn onLater(probe: *ClockProbe, result: Io.TimerError!void) void {
        result catch unreachable;
        assert(probe.later_ns == null);
        probe.later_ns = probe.io.nowNs();
    }
};

test "zevio: the clock is frozen within a batch and advances across ticks" {
    // zev reads the clock once per tick, after the wait: every callback in
    // one batch sees that reading, and a later tick sees a later one. The
    // property libxev's lazily refreshed clock once got wrong, asked of the
    // reads the server actually makes, inside callbacks.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var probe: ClockProbe = .{ .io = &zev_io };
    // Both due at once: one tick's timer batch runs both callbacks.
    zev_io.timerStart(&probe.first, 0, ClockProbe, &probe, ClockProbe.onFirst);
    zev_io.timerStart(&probe.second, 0, ClockProbe, &probe, ClockProbe.onSecond);
    try zev_io.run();
    const first = probe.first_ns orelse return error.TimerNeverFired;
    try testing.expectEqual(first, probe.second_ns orelse return error.TimerNeverFired);
    try testing.expect((probe.later_ns orelse return error.TimerNeverFired) >= first + ClockProbe.later_delay_ns);
}

test "zevio: a send after our own write shutdown is Reset, not kernel pressure" {
    // The EPIPE collapse: a peer that left mid-write was counted as the
    // §8 resource rung, 227,628 times in one c10k run. EPIPE made
    // deterministic by shutting our own write side first. io_uring only,
    // by authority: zev's kqueue (SO_NOSIGPIPE) maps it too, but it is a
    // development backend and no claim is made there.
    if (comptime !on_io_uring) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var pairing: contract.GroupContract(ZevIo) = .{ .io = &zev_io };
    const listener = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    const client, const server = try pairing.pair(listener);
    defer zev_io.closeNow(client);
    defer zev_io.closeNow(server);
    zev_io.listenClose(listener);
    zev_io.shutdown(client, .write);
    var outcome: Outcome(Io.SendError!u32) = .{ .io = &zev_io };
    var completion: ZevIo.Completion = .{};
    zev_io.send(client, "after-shutdown", &completion, @TypeOf(outcome), &outcome, @TypeOf(outcome).record);
    try zev_io.run();
    try testing.expectError(error.Reset, outcome.value orelse return error.SendNeverCompleted);
    try testing.expectEqual(@as(u16, @backingInt(posix.E.PIPE)), outcome.errno);
}

test "zevio: bind failures are diagnosed distinctly, not all AddressInUse" {
    // An address this host does not have (TEST-NET-3, RFC 5737) is
    // AddressUnavailable: "in use" would send an operator hunting for a
    // conflicting process that does not exist.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const unavailable = try std.Io.net.IpAddress.parseLiteral("203.0.113.1:0");
    try testing.expectError(error.AddressUnavailable, zev_io.listen(&.{ .ip = unavailable }, null));
    // The kernel's errno, not a full listener table (which reports the
    // same error with none).
    if (comptime on_io_uring) {
        try testing.expectEqual(@as(u16, @backingInt(posix.E.ADDRNOTAVAIL)), zev_io.lastPressure().errno);
    }
}

test "zevio: SO_REUSEPORT lets two listeners share one port" {
    // Process-per-port scale-out (§1, §3): without SO_REUSEPORT the second
    // bind fails EADDRINUSE, so this fails if the option is ever dropped.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const first = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    defer zev_io.listenClose(first);
    const port = zev_io.listenerAddress(first).getPort();
    try testing.expect(port != 0);
    const second = try zev_io.listen(&.{ .ip = loopbackPort(port) }, null);
    defer zev_io.listenClose(second);
    try testing.expectEqual(port, zev_io.listenerAddress(second).getPort());
}

test "zevio: a port squatted without SO_REUSEPORT is AddressInUse" {
    // A genuine conflict needs a squatter that did not set SO_REUSEPORT;
    // then the seam's bind fails EADDRINUSE and must say "in use".
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const squatter = try rawListener(1);
    defer closeRawFd(squatter);
    const port = try ZevIo.boundPort(squatter);
    try testing.expectError(error.AddressInUse, zev_io.listen(&.{ .ip = loopbackPort(port) }, null));
}

test "zevio: binding a privileged port without the capability is AccessDenied" {
    // Port 1 needs CAP_NET_BIND_SERVICE. Where low ports are granted
    // anyway there is nothing to prove; never accept a third diagnosis.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    if (zev_io.listen(&.{ .ip = loopbackPort(1) }, null)) |listener| {
        zev_io.listenClose(listener);
        return error.SkipZigTest;
    } else |err| {
        try testing.expectEqual(Io.ListenError.AccessDenied, err);
    }
}

/// The drain shape: production closes listeners from inside the running
/// loop, after the accept has reached the ring.
const DrainCloser = struct {
    io: *ZevIo,
    listener: ZevIo.Listener,
    timer: ZevIo.Completion = .{},

    fn onTimer(closer: *DrainCloser, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels this timer.
        closer.io.listenClose(closer.listener);
    }
};

test "zevio: closing a listener cancels its armed accept" {
    // The §8 drain contract on a real ring: the armed accept terminates
    // Canceled — it never hangs and never invents a socket.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const listener = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    var outcome: Outcome(Io.AcceptError!ZevIo.Socket) = .{ .io = &zev_io };
    var completion: ZevIo.Completion = .{};
    zev_io.accept(listener, &completion, @TypeOf(outcome), &outcome, @TypeOf(outcome).record);
    var closer: DrainCloser = .{ .io = &zev_io, .listener = listener };
    zev_io.timerStart(&closer.timer, 0, DrainCloser, &closer, DrainCloser.onTimer);
    try zev_io.run();
    try testing.expectError(error.Canceled, outcome.value orelse return error.AcceptNeverCompleted);
}

/// #203's shape: the accept armed inside one callback and the listener
/// closed inside another, in the same tick's batch, with no submission
/// between them — the admin plane's own sequence.
const SameTickDrain = struct {
    io: *ZevIo,
    listener: ZevIo.Listener,
    arm_timer: ZevIo.Completion = .{},
    close_timer: ZevIo.Completion = .{},
    accept_completion: ZevIo.Completion = .{},
    outcome: ?(Io.AcceptError!ZevIo.Socket) = null,
    armed: bool = false,
    closed: bool = false,

    fn onArm(drain: *SameTickDrain, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels this timer.
        assert(!drain.closed);
        drain.io.accept(drain.listener, &drain.accept_completion, SameTickDrain, drain, onAccept);
        drain.armed = true;
    }

    fn onClose(drain: *SameTickDrain, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels this timer.
        assert(drain.armed);
        drain.io.listenClose(drain.listener);
        drain.closed = true;
    }

    fn onAccept(drain: *SameTickDrain, result: Io.AcceptError!ZevIo.Socket) void {
        assert(drain.outcome == null);
        drain.outcome = result;
    }
};

test "zevio: closing a listener cancels an accept armed in the same tick's batch" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const listener = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    var drain: SameTickDrain = .{ .io = &zev_io, .listener = listener };
    // Both due at once: one tick's timer batch runs both callbacks.
    zev_io.timerStart(&drain.arm_timer, 0, SameTickDrain, &drain, SameTickDrain.onArm);
    zev_io.timerStart(&drain.close_timer, 0, SameTickDrain, &drain, SameTickDrain.onClose);
    try zev_io.run();
    try testing.expectError(error.Canceled, drain.outcome orelse return error.AcceptNeverCompleted);
}

test "zevio: a recv against a linger-RST close is Reset, with the errno pinned" {
    // Deterministic: the close(2) fires the RST before run() submits the
    // recv, so it completes ECONNRESET — the peer's verdict, never EOF and
    // never the §8 pressure rung. The errno pins which arm fired. io_uring
    // only, by authority, as above.
    if (comptime !on_io_uring) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    var pairing: contract.GroupContract(ZevIo) = .{ .io = &zev_io };
    const listener = try zev_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    const client, const server = try pairing.pair(listener);
    defer zev_io.closeNow(client);
    zev_io.listenClose(listener);
    var outcome: Outcome(Io.RecvError!u32) = .{ .io = &zev_io };
    var buffer: [16]u8 = undefined;
    var completion: ZevIo.Completion = .{};
    zev_io.recv(client, &buffer, &completion, @TypeOf(outcome), &outcome, @TypeOf(outcome).record);
    try zev_io.setLingerRst(server);
    zev_io.closeNow(server);
    try zev_io.run();
    try testing.expectError(error.Reset, outcome.value orelse return error.RecvNeverCompleted);
    try testing.expectEqual(@as(u16, @backingInt(posix.E.CONNRESET)), outcome.errno);
}

test "zevio: canceling a stuck dial delivers Canceled and releases the op" {
    // The §5 reap for a black-holed dial, from loopback parts: a raw
    // listener with a zero backlog whose one queue slot a filler holds,
    // so the victim's SYN is dropped and the dial pends until cancelled.
    // Linux drops on a full accept queue where BSD answers RST.
    if (comptime !on_io_uring) return error.SkipZigTest;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const stuck = try rawListener(0);
    defer closeRawFd(stuck);
    const port = try ZevIo.boundPort(stuck);
    const filler_rc = posix.system.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(filler_rc));
    const filler: posix.socket_t = @intCast(filler_rc);
    defer closeRawFd(filler);
    var filler_address = loopbackSockaddr(port);
    try testing.expectEqual(posix.E.SUCCESS, posix.errno(posix.system.connect(filler, @ptrCast(&filler_address), @sizeOf(posix.sockaddr.in))));

    var outcome: Outcome(Io.ConnectError!ZevIo.Socket) = .{ .io = &zev_io };
    var connect_completion: ZevIo.Completion = .{};
    zev_io.connect(&.{ .ip = loopbackPort(port) }, &connect_completion, @TypeOf(outcome), &outcome, @TypeOf(outcome).record);
    var probe: Probe = .{};
    zev_io.connectCancel(&connect_completion, &probe.cancel, Probe, &probe, Probe.onCancel);
    try zev_io.run();
    try testing.expectEqualStrings("x", probe.marks());
    try testing.expectError(error.Canceled, outcome.value orelse return error.ConnectNeverCompleted);
}

test "zevio: the listener table reserves a slot for the admin listener" {
    // The admin listener binds through the same `listen`, so a table sized
    // to exactly the configured listeners failed every admin-enabled start
    // with AddressUnavailable. One configured listener, no buffer group.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIoWith(&zev_io, arena_state.allocator(), .{ .listeners = 1, .buffer_count = 0, .buffer_bytes = 1 });
    defer zev_io.deinit();
    const address = try std.Io.net.IpAddress.parseLiteral(loopback);
    const configured = try zev_io.listen(&.{ .ip = address }, null);
    defer zev_io.listenClose(configured);
    const admin = try zev_io.listen(&.{ .ip = address }, null);
    defer zev_io.listenClose(admin);
    // And the reservation is exactly one — not open-ended.
    try testing.expectError(error.AddressUnavailable, zev_io.listen(&.{ .ip = address }, null));
}

test "zevio: a datagram port already bound is AddressInUse, with no SO_REUSEPORT to share it" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const first = try zev_io.udpBind(try std.Io.net.IpAddress.parseLiteral(loopback));
    defer zev_io.udpClose(first);
    try testing.expectError(error.AddressInUse, zev_io.udpBind(zev_io.udpAddress(first)));
}

// --- Unix listeners (#303) ----------------------------------------------------
//
// A real path in a real filesystem, which no simulator can hold an opinion
// about. zev never deletes a socket file, so everything here is the
// adapter's own: the startup unlink of a stale socket, the refusal of a
// path that is not one, the unlink at close, and the mode.

fn pathExists(path: [*:0]const u8) bool {
    return ZevIo.fileTypeAt(path) != null;
}

fn pathIsSocket(path: [*:0]const u8) bool {
    return ZevIo.fileTypeAt(path) orelse false;
}

test "zevio unix: the socket file's lifecycle (#303)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIoWith(&zev_io, arena_state.allocator(), .{ .listeners = 2 });
    defer zev_io.deinit();
    const path = "/tmp/zoxy-zev-listener.sock";
    _ = posix.system.unlink(path);
    defer _ = posix.system.unlink(path);

    // 1. A clean bind creates the file, and closing takes it away.
    {
        const listener = try zev_io.listen(&.{ .unix = path }, null);
        try testing.expect(pathIsSocket(path));
        zev_io.listenClose(listener);
        try testing.expect(!pathExists(path));
    }
    // 2. A file left behind by a killed process does not wedge the next
    //    start: without the startup unlink this is EADDRINUSE forever.
    {
        const abandoned = try zev_io.listen(&.{ .unix = path }, null);
        defer zev_io.listenClose(abandoned);
        try testing.expect(pathIsSocket(path));
        var second: ZevIo = undefined;
        var second_arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer second_arena.deinit();
        try initTestIoWith(&second, second_arena.allocator(), .{ .listeners = 2 });
        defer second.deinit();
        const listener = try second.listen(&.{ .unix = path }, null);
        try testing.expect(pathIsSocket(path));
        second.listenClose(listener);
    }
    // 3. A path that names something that is not a socket is refused,
    //    not cleared: a typo in `bind` must not be a delete.
    {
        _ = posix.system.unlink(path);
        const fd = posix.system.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true }, @as(posix.mode_t, 0o600));
        try testing.expectEqual(posix.E.SUCCESS, posix.errno(fd));
        _ = posix.system.close(@intCast(fd));
        try testing.expectError(error.PathNotSocket, zev_io.listen(&.{ .unix = path }, null));
        try testing.expect(pathExists(path));
    }
}

test "zevio unix: a mode lands on the file (#303)" {
    // Asserted against the filesystem, which is what a connecting process
    // is judged by, rather than against the config.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIoWith(&zev_io, arena_state.allocator(), .{ .listeners = 1 });
    defer zev_io.deinit();
    const path = "/tmp/zoxy-zev-listener-mode.sock";
    _ = posix.system.unlink(path);
    defer _ = posix.system.unlink(path);
    const listener = try zev_io.listen(&.{ .unix = path }, .{ .bits = 0o660 });
    defer zev_io.listenClose(listener);
    try testing.expectEqual(@as(u16, 0o660), permissionBitsOf(path));
}

fn permissionBitsOf(path: [*:0]const u8) u16 {
    if (comptime builtin.os.tag == .linux) {
        var info: std.os.linux.Statx = undefined;
        const rc = std.os.linux.statx(posix.AT.FDCWD, path, 0, .{ .MODE = true }, &info);
        assert(@as(isize, @bitCast(rc)) >= 0);
        return @intCast(info.mode & 0o777);
    }
    var info: posix.Stat = undefined;
    const rc = posix.system.fstatat(posix.AT.FDCWD, path, &info, 0);
    assert(posix.errno(rc) == .SUCCESS);
    return @intCast(info.mode & 0o777);
}

test "zevio unix: a byte stream crosses a socket path both ways (#303)" {
    // An AF_UNIX dial is a real `sockaddr_un` reaching a real kernel; above
    // the connect a unix stream is indistinguishable from a TCP one.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var zev_io: ZevIo = undefined;
    try initTestIo(&zev_io, arena_state.allocator());
    defer zev_io.deinit();
    const path = "/tmp/zoxy-zev-unix-echo.sock";
    _ = posix.system.unlink(path);
    defer _ = posix.system.unlink(path);
    const listener = try zev_io.listen(&.{ .unix = path }, null);
    defer zev_io.listenClose(listener);
    var accepted: Outcome(Io.AcceptError!ZevIo.Socket) = .{ .io = &zev_io };
    var dialed: Outcome(Io.ConnectError!ZevIo.Socket) = .{ .io = &zev_io };
    var accept_completion: ZevIo.Completion = .{};
    var connect_completion: ZevIo.Completion = .{};
    zev_io.accept(listener, &accept_completion, @TypeOf(accepted), &accepted, @TypeOf(accepted).record);
    zev_io.connect(&.{ .unix = path }, &connect_completion, @TypeOf(dialed), &dialed, @TypeOf(dialed).record);
    try zev_io.run();
    const client = try (dialed.value orelse return error.ConnectNeverCompleted);
    defer zev_io.closeNow(client);
    const server = try (accepted.value orelse return error.AcceptNeverCompleted);
    defer zev_io.closeNow(server);
    try testing.expect(client != server);

    var echoed: [contract.echo_token.len]u8 = undefined;
    try transfer(&zev_io, client, server, contract.echo_token, &echoed);
    var returned: [contract.echo_token.len]u8 = undefined;
    try transfer(&zev_io, server, client, &echoed, &returned);
    try testing.expectEqualStrings(contract.echo_token, &returned);
}

/// One send from `from` and the receive at `to` that takes it, through the
/// seam, in one run: the token is short enough to cross in one segment.
fn transfer(zev_io: *ZevIo, from: ZevIo.Socket, to: ZevIo.Socket, bytes: []const u8, into: []u8) !void {
    assert(bytes.len == into.len);
    var sent: Outcome(Io.SendError!u32) = .{ .io = zev_io };
    var received: Outcome(Io.RecvError!u32) = .{ .io = zev_io };
    var send_completion: ZevIo.Completion = .{};
    var recv_completion: ZevIo.Completion = .{};
    zev_io.send(from, bytes, &send_completion, @TypeOf(sent), &sent, @TypeOf(sent).record);
    zev_io.recv(to, into, &recv_completion, @TypeOf(received), &received, @TypeOf(received).record);
    try zev_io.run();
    try testing.expectEqual(@as(u32, @intCast(bytes.len)), try (sent.value orelse return error.SendNeverCompleted));
    try testing.expectEqual(@as(u32, @intCast(bytes.len)), try (received.value orelse return error.RecvNeverCompleted));
}

// --- The generic scenarios over zev's simulator --------------------------------
//
// The same adapter over `zev.Simulator` instead of the platform's ring: the
// first step of running zoxy's simulation on zev's (#509). Every scenario
// above that is generic runs here too, with no faults and then under zev's
// adversary — completions delayed and reordered, transfers cut short.

const zev = @import("zev");

const SimZevIo = @import("zev_io.zig").ZevIoOver(zev.Simulator);

const constants = @import("../constants.zig");

/// The simulator's tables, sized to what the scenarios hold at once, as
/// zev's own conformance suite sizes them: a handful of stream sockets
/// (a pair, each dial taking two slots), two UDP sockets with a few
/// datagrams queued, the largest a 100-byte GSO segment, and payloads
/// under the receive inbox. Listeners match the adapter's own table.
const sim_options: zev.Simulator.Options = .{
    .seed = 0,
    .sockets_max = 16,
    .listeners_max = contract.listeners_reserved + constants.admin_listeners,
    .udp_sockets_max = 4,
    .socket_buffer_bytes = 256,
    .datagrams_max = 8,
    .datagram_bytes_max = 128,
    .files_max = 1,
    .file_bytes_max = 256,
    .notifiers_max = 1,
    .faults = zev.Simulator.Faults.none,
};

fn initSimTestIo(sim_io: *SimZevIo, arena: std.mem.Allocator, seed: u64, faults: zev.Simulator.Faults) !void {
    var options = sim_options;
    options.seed = seed;
    options.faults = faults;
    try sim_io.initOn(arena, 0, contract.listeners_reserved, contract.buffer_group_count, contract.buffer_group_bytes, SimZevIo.log_sink_stdout, null, options);
    assert(!sim_io.loop.hasWork());
}

/// zev's own conformance adversary: delays of up to 2 ms that reorder
/// completions across sockets, time charged per reap, and half of all
/// transfers cut short.
const adversary: zev.Simulator.Faults = blk: {
    var faults = zev.Simulator.Faults.none;
    faults.delay_ns_max = 2 * std.time.ns_per_ms;
    faults.tick_ns_max = 100 * std.time.ns_per_us;
    faults.partial_ppm = 500_000;
    break :blk faults;
};

fn runSimScenarios(seed: u64, faults: zev.Simulator.Faults) !void {
    inline for (.{ "echo", "group", "random", "read_shutdown", "datagram", "segment" }) |name| {
        var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena_state.deinit();
        var sim_io: SimZevIo = undefined;
        try initSimTestIo(&sim_io, arena_state.allocator(), seed, faults);
        defer sim_io.deinit();
        try runSimScenario(name, &sim_io);
        // Every stream and datagram socket the scenario opened is closed
        // again, and every provided buffer it took is back.
        try testing.expect(sim_io.socketsReleased());
        try testing.expect(sim_io.udpReleased());
        try testing.expect(sim_io.groupReleased());
    }
}

fn runSimScenario(comptime name: []const u8, sim_io: *SimZevIo) !void {
    const address = try std.Io.net.IpAddress.parseLiteral(loopback);
    if (comptime std.mem.eql(u8, name, "echo")) {
        var scenario: contract.EchoScenario(SimZevIo) = .{ .io = sim_io };
        try scenario.start(address);
        try sim_io.run();
        return scenario.verify();
    }
    if (comptime std.mem.eql(u8, name, "group")) return contract.runGroupContract(SimZevIo, sim_io);
    if (comptime std.mem.eql(u8, name, "random")) return contract.runRandomContract(SimZevIo, sim_io);
    if (comptime std.mem.eql(u8, name, "read_shutdown")) return contract.runReadShutdownContract(SimZevIo, sim_io);
    if (comptime std.mem.eql(u8, name, "datagram")) {
        var scenario: contract.DatagramScenario(SimZevIo) = .{ .io = sim_io };
        try scenario.start(address);
        try sim_io.run();
        return scenario.verify();
    }
    comptime assert(std.mem.eql(u8, name, "segment"));
    var scenario: contract.SegmentScenario(SimZevIo) = .{ .io = sim_io };
    // The simulator segments: a skip here would pass without running.
    try testing.expect(try scenario.start(address));
    try sim_io.run();
    try scenario.verify();
}

test "contract: the generic scenarios on ZevIo over zev's simulator, no faults" {
    try runSimScenarios(1, zev.Simulator.Faults.none);
}

test "contract: the generic scenarios on ZevIo over zev's simulator, under its adversary" {
    for (0..8) |seed| try runSimScenarios(seed, adversary);
}

// --- The simulated process twin (#509, X2) -------------------------------------
//
// Over zev's simulator, `ZevIo` asks the simulated twin for what it asks the
// process for elsewhere. Each of those calls, against the virtual clock.

const sim_process = @import("sim_process.zig");

/// A timer, a signal wait and a log write over the simulated backend.
const SimProbe = struct {
    sim_io: *SimZevIo,
    timer: SimZevIo.Completion = .{},
    write: SimZevIo.Completion = .{},
    fired_at_ns: ?u64 = null,
    written: ?(Io.LogWriteError!u32) = null,
    signals: [4]Io.Signal = undefined,
    signals_len: u8 = 0,

    fn onTimer(probe: *SimProbe, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels it.
        assert(probe.fired_at_ns == null);
        probe.fired_at_ns = probe.sim_io.nowNs();
    }

    fn onSignal(probe: *SimProbe, signal: Io.Signal) void {
        assert(probe.signals_len < probe.signals.len);
        probe.signals[probe.signals_len] = signal;
        probe.signals_len += 1;
    }

    fn onWrite(probe: *SimProbe, result: Io.LogWriteError!u32) void {
        assert(probe.written == null);
        probe.written = result;
    }
};

fn drawKeys(seed: u64, out: []u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), seed, zev.Simulator.Faults.none);
    defer sim_io.deinit();
    sim_io.fillRandom(out);
}

test "zevio sim: a seed replays its key stream, and another seed draws another" {
    var first: [32]u8 = undefined;
    var again: [32]u8 = undefined;
    var other: [32]u8 = undefined;
    try drawKeys(1, &first);
    try drawKeys(1, &again);
    try drawKeys(2, &other);
    try testing.expectEqualSlices(u8, &first, &again);
    try testing.expect(!std.mem.eql(u8, &first, &other));
}

test "zevio sim: the wall clock follows the virtual one, and a step moves only the wall" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    defer sim_io.deinit();
    try testing.expectEqual(sim_process.wall_epoch_ns, sim_io.nowWallNs());
    var probe: SimProbe = .{ .sim_io = &sim_io };
    sim_io.timerStart(&probe.timer, 5 * std.time.ns_per_s, SimProbe, &probe, SimProbe.onTimer);
    try sim_io.run();
    const monotonic = sim_io.nowNs();
    const wall = sim_io.nowWallNs();
    try testing.expect(wall >= sim_process.wall_epoch_ns + 5 * std.time.ns_per_s);
    sim_io.simProcess().advanceWallClock(std.time.ns_per_hour);
    try testing.expectEqual(wall + std.time.ns_per_hour, sim_io.nowWallNs());
    try testing.expectEqual(monotonic, sim_io.nowNs());
}

test "zevio sim: the alarm watchdog ends a run that has not ended itself" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    defer sim_io.deinit();
    const start = sim_io.nowNs();
    sim_io.alarmStart(2 * std.time.ns_per_s, 7, .loop_stalled);
    try sim_io.run();
    const process = sim_io.simProcess();
    try testing.expectEqual(@as(?u8, 7), process.aborted_with);
    try testing.expect(process.alarm_fired);
    try testing.expectEqual(Io.AlarmReason.loop_stalled, process.alarm_reason.?);
    try testing.expect(sim_io.nowNs() >= start + 2 * std.time.ns_per_s);
}

test "zevio sim: a cancelled alarm never fires, and the run ends clean" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    defer sim_io.deinit();
    sim_io.alarmStart(2 * std.time.ns_per_s, 7, .drain_stalled);
    sim_io.alarmCancel();
    try sim_io.run();
    try testing.expectEqual(@as(?u8, null), sim_io.simProcess().aborted_with);
    try testing.expect(!sim_io.simProcess().alarm_fired);
}

test "zevio sim: a scheduled signal reaches the signal wait at its virtual time" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    defer sim_io.deinit();
    var probe: SimProbe = .{ .sim_io = &sim_io };
    sim_io.signalWait(SimProbe, &probe, SimProbe.onSignal);
    const at = sim_io.nowNs() + 3 * std.time.ns_per_s;
    sim_io.simProcess().scheduleSignal(.terminate, at);
    sim_io.simProcess().scheduleSignal(.reopen_log, at + std.time.ns_per_s);
    var ticks: u32 = 0;
    while (probe.signals_len < 2) : (ticks += 1) {
        try testing.expect(ticks < ticks_max);
        try sim_io.loop.tick(.wait);
    }
    try testing.expectEqual(Io.Signal.terminate, probe.signals[0]);
    try testing.expectEqual(Io.Signal.reopen_log, probe.signals[1]);
    try testing.expect(sim_io.nowNs() >= at + std.time.ns_per_s);
}

test "zevio sim: access-log writes land in the simulator's file, across a reopen" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    // A file sink, as a config with a log path asks for; the simulator's file stands in.
    try sim_io.initOn(arena_state.allocator(), 0, contract.listeners_reserved, contract.buffer_group_count, contract.buffer_group_bytes, 3, "/sim/access.log", sim_options);
    defer sim_io.deinit();
    var probe: SimProbe = .{ .sim_io = &sim_io };
    sim_io.logWrite("one\n", &probe.write, SimProbe, &probe, SimProbe.onWrite);
    try sim_io.run();
    try testing.expectEqual(@as(u32, 4), try probe.written.?);
    try sim_io.logReopen();
    probe.written = null;
    sim_io.logWrite("two\n", &probe.write, SimProbe, &probe, SimProbe.onWrite);
    try sim_io.run();
    try testing.expectEqualStrings("one\ntwo\n", sim_io.simProcess().sinkBytes());
    try testing.expectEqual(@as(u32, 1), sim_io.simProcess().sink_reopen_count);
}

test "zevio sim unix: a listener's socket path, its mode, and a file that is not one" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    defer sim_io.deinit();
    const process = sim_io.simProcess();
    const path = "/sim/zoxy.sock";
    const listener = try sim_io.listen(&.{ .unix = path }, .{ .bits = 0o660 });
    try testing.expectEqual(sim_process.PathKind.socket, process.pathKind(path).?);
    try testing.expectEqual(@as(?u16, 0o660), process.pathMode(path));
    // A clean stop removes its own socket file.
    sim_io.listenClose(listener);
    try testing.expectEqual(@as(?sim_process.PathKind, null), process.pathKind(path));
    // A path that names something that is not a socket is refused, not cleared.
    process.placeFile(path);
    try testing.expectError(error.PathNotSocket, sim_io.listen(&.{ .unix = path }, null));
    try testing.expectEqual(sim_process.PathKind.file, process.pathKind(path).?);
}

test "zevio sim: a failed reopen keeps the old sink writing" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try sim_io.initOn(arena_state.allocator(), 0, contract.listeners_reserved, contract.buffer_group_count, contract.buffer_group_bytes, 3, "/sim/access.log", sim_options);
    defer sim_io.deinit();
    sim_io.simProcess().failNextReopen();
    try testing.expectError(error.Unexpected, sim_io.logReopen());
    try testing.expectEqual(@as(u32, 0), sim_io.simProcess().sink_reopen_count);
    var probe: SimProbe = .{ .sim_io = &sim_io };
    sim_io.logWrite("kept\n", &probe.write, SimProbe, &probe, SimProbe.onWrite);
    try sim_io.run();
    try testing.expectEqualStrings("kept\n", sim_io.simProcess().sinkBytes());
    // The failure was one-shot: the next reopen succeeds.
    try sim_io.logReopen();
    try testing.expectEqual(@as(u32, 1), sim_io.simProcess().sink_reopen_count);
}

test "zevio sim: drawing key material does not move the simulator's own stream" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var drawn: SimZevIo = undefined;
    var undrawn: SimZevIo = undefined;
    try initSimTestIo(&drawn, arena_state.allocator(), 9, adversary);
    defer drawn.deinit();
    try initSimTestIo(&undrawn, arena_state.allocator(), 9, adversary);
    defer undrawn.deinit();
    var keys: [Io.random_bytes_max]u8 = undefined;
    drawn.fillRandom(&keys);
    try testing.expectEqualSlices(u64, &undrawn.loop.backend.prng.state, &drawn.loop.backend.prng.state);
}

test "zevio sim unix: a stale socket file, as a killed process leaves it, is cleared" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    defer sim_io.deinit();
    const path = "/sim/stale.sock";
    sim_io.simProcess().addSocketPath(path, null);
    const listener = try sim_io.listen(&.{ .unix = path }, null);
    try testing.expectEqual(sim_process.PathKind.socket, sim_io.simProcess().pathKind(path).?);
    sim_io.listenClose(listener);
}

/// An accept left armed when the alarm ends the run: what a stalled
/// server leaves when its watchdog fires.
const ArmedAccept = struct {
    completion: SimZevIo.Completion = .{},
    delivered: bool = false,

    fn onAccept(armed: *ArmedAccept, result: Io.AcceptError!SimZevIo.Socket) void {
        _ = result catch {};
        armed.delivered = true;
    }
};

test "zevio sim: an abort with ops still armed tears down to its arena" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    const listener = try sim_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    var armed: ArmedAccept = .{};
    sim_io.accept(listener, &armed.completion, ArmedAccept, &armed, ArmedAccept.onAccept);
    sim_io.alarmStart(std.time.ns_per_s, 9, .loop_stalled);
    try sim_io.run();
    try testing.expectEqual(@as(?u8, 9), sim_io.simProcess().aborted_with);
    try testing.expect(!armed.delivered);
    // With the accept still armed: a teardown that asserts would fail here.
    sim_io.deinit();
}

// --- The simulated seam: its trace, census and strands (#509, X3) --------------

fn echoTrace(seed: u64) !struct { hash: u64, recvs: u64, accepts: u64 } {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), seed, adversary);
    defer sim_io.deinit();
    try runSimScenario("echo", &sim_io);
    return .{
        .hash = sim_io.traceHash(),
        .recvs = sim_io.deliveredCount(.recv),
        .accepts = sim_io.deliveredCount(.accept),
    };
}

test "zevio sim: a seed replays its trace, delivery for delivery, and the census counts them" {
    const first = try echoTrace(3);
    const again = try echoTrace(3);
    try testing.expectEqual(first.hash, again.hash);
    try testing.expect(first.recvs >= 1);
    try testing.expect(first.accepts >= 1);
    // Another seed under the adversary is another schedule.
    try testing.expect((try echoTrace(4)).hash != first.hash);
}

/// A seam timer, its cancel, an accept, a dial and a log write, for the
/// strand hooks.
const StrandProbe = struct {
    timer: SimZevIo.Completion = .{},
    cancel: SimZevIo.Completion = .{},
    accept: SimZevIo.Completion = .{},
    dial: SimZevIo.Completion = .{},
    write: SimZevIo.Completion = .{},
    timer_result: ?(Io.TimerError!void) = null,
    canceled: bool = false,
    accepted: bool = false,
    connected: ?(Io.ConnectError!SimZevIo.Socket) = null,
    written: bool = false,

    fn onTimer(probe: *StrandProbe, result: Io.TimerError!void) void {
        assert(probe.timer_result == null);
        probe.timer_result = result;
    }

    fn onCancel(probe: *StrandProbe) void {
        assert(!probe.canceled);
        probe.canceled = true;
    }

    fn onAccept(probe: *StrandProbe, result: Io.AcceptError!SimZevIo.Socket) void {
        _ = result catch {};
        probe.accepted = true;
    }

    fn onConnect(probe: *StrandProbe, result: Io.ConnectError!SimZevIo.Socket) void {
        probe.connected = result;
    }

    fn onWrite(probe: *StrandProbe, result: Io.LogWriteError!u32) void {
        _ = result catch {};
        probe.written = true;
    }
};

test "zevio sim: stranded seam timers never fire, a cancel delivers only itself, and the alarm is spared" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    var probe: StrandProbe = .{};
    sim_io.timerStart(&probe.timer, std.time.ns_per_s, StrandProbe, &probe, StrandProbe.onTimer);
    sim_io.alarmStart(2 * std.time.ns_per_s, 5, .drain_stalled);
    try testing.expect(sim_io.hasPending(.timer));
    try testing.expectEqual(@as(u32, 1), sim_io.strandPending(.timer));
    try testing.expect(!sim_io.hasPending(.timer));
    sim_io.timerCancel(&probe.timer, &probe.cancel, StrandProbe, &probe, StrandProbe.onCancel);
    try sim_io.run();
    // The watchdog reports the silence; it does not break it.
    try testing.expectEqual(@as(?u8, 5), sim_io.simProcess().aborted_with);
    try testing.expect(sim_io.simProcess().alarm_fired);
    try testing.expect(probe.canceled);
    try testing.expect(probe.timer_result == null);
    try testing.expectEqual(@as(u64, 0), sim_io.deliveredCount(.timer));
    sim_io.deinit();
}

test "zevio sim: strandNext takes a timer's cancel whole, and the timer runs to completion" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    var probe: StrandProbe = .{};
    sim_io.timerStart(&probe.timer, std.time.ns_per_ms, StrandProbe, &probe, StrandProbe.onTimer);
    sim_io.strandNext(.initMany(&.{ .timer_cancel, .connect_cancel }));
    try testing.expect(sim_io.strandedNext() == null);
    sim_io.timerCancel(&probe.timer, &probe.cancel, StrandProbe, &probe, StrandProbe.onCancel);
    try testing.expectEqual(@as(?sim_process.OpKind, .timer_cancel), sim_io.strandedNext());
    try sim_io.run();
    // The cancel never delivered, and the timer it named fired instead.
    try testing.expect(!probe.canceled);
    try probe.timer_result.?;
    sim_io.deinit();
}

test "zevio sim: a stranded accept never delivers, and the run reports Deadlock" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    const listener = try sim_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral(loopback) }, null);
    var probe: StrandProbe = .{};
    sim_io.accept(listener, &probe.accept, StrandProbe, &probe, StrandProbe.onAccept);
    try testing.expect(sim_io.hasPending(.accept));
    try testing.expect(!sim_io.hasPending(.recv));
    try testing.expectEqual(@as(u32, 1), sim_io.strandPending(.accept));
    try testing.expect(!sim_io.hasPending(.accept));
    try testing.expectEqual(@as(u32, 0), sim_io.strandPending(.recv));
    const address: Io.Address = .{ .ip = sim_io.listenerAddress(listener) };
    sim_io.connect(&address, &probe.dial, StrandProbe, &probe, StrandProbe.onConnect);
    try testing.expectError(error.Deadlock, sim_io.run());
    // The dial landed in the backlog; the accept that would take it is lost.
    _ = try probe.connected.?;
    try testing.expect(!probe.accepted);
    sim_io.deinit();
}

test "zevio sim: strandNext on a backend op takes it at submit, before it writes anything" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    var probe: StrandProbe = .{};
    sim_io.strandNext(.initOne(.log_write));
    sim_io.logWrite("never\n", &probe.write, StrandProbe, &probe, StrandProbe.onWrite);
    try testing.expectEqual(@as(?sim_process.OpKind, .log_write), sim_io.strandedNext());
    try testing.expectEqual(zev.Simulator.StrandKind.write, sim_io.loop.backend.strandedNext().?);
    try testing.expectError(error.Deadlock, sim_io.run());
    try testing.expect(!probe.written);
    try testing.expectEqual(@as(usize, 0), sim_io.simProcess().sinkBytes().len);
    sim_io.deinit();
}

test "zevio sim: a strand of the seam's timers spares a scheduled signal" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimZevIo = undefined;
    try initSimTestIo(&sim_io, arena_state.allocator(), 1, zev.Simulator.Faults.none);
    var probe: SimProbe = .{ .sim_io = &sim_io };
    var strand: StrandProbe = .{};
    sim_io.signalWait(SimProbe, &probe, SimProbe.onSignal);
    sim_io.timerStart(&strand.timer, std.time.ns_per_s, StrandProbe, &strand, StrandProbe.onTimer);
    sim_io.simProcess().scheduleSignal(.reopen_log, sim_io.nowNs() + 2 * std.time.ns_per_s);
    try testing.expectEqual(@as(u32, 1), sim_io.strandPending(.timer));
    sim_io.simProcess().alarmStart(3 * std.time.ns_per_s, 7, .drain_stalled);
    try sim_io.run();
    // The signal came, the seam's timer never did, and the alarm ended it.
    try testing.expectEqual(@as(u8, 1), probe.signals_len);
    try testing.expectEqual(Io.Signal.reopen_log, probe.signals[0]);
    try testing.expect(strand.timer_result == null);
    try testing.expectEqual(@as(?u8, 7), sim_io.simProcess().aborted_with);
    sim_io.deinit();
}
