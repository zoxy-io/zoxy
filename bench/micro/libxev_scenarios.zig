//! Tier-0 micro bench (§9): zev's wall-clock scenarios, run on libxev —
//! the loop zoxy ships — as the reference point zoxy-io/zev#4 asks for.
//! Each scenario is a twin of zoxy-io/zev `bench/main.zig` at befddb1:
//! the same counts, message sizes, verification and measured window, and
//! the same one-JSON-line-per-scenario output on stderr, so one script
//! reads both binaries. A reference point, not a gate: run the two
//! interleaved on one host, pinned (`taskset -c 2`), and never compare
//! bands across hosts or kernels.
//!
//! The ring is the one zoxy builds (`XevIo.initLoop`): `SINGLE_ISSUER |
//! COOP_TASKRUN | DEFER_TASKRUN`, with the completion queue zev sizes for
//! the same budget (16,384 for 8,192 ops and 4,096 cancels) and zev's
//! submission depths (4,096, and 256 for the cancel storm).
//!
//! Timers cost what zoxy's deadlines cost on libxev. A deadline moved later
//! is a compare and a store (zoxy's lazy rule: the kernel timeout is left
//! to fire early and re-arm, which a deadline an hour out never does
//! here). A move earlier, a stop-and-set, or a timer coming due is one
//! timeout removal and one re-arm, because a kernel timeout cannot move:
//! zoxy issues them as `timerCancel` then `timerStart` once both
//! deliveries drain (`Server.rebaseDeadline`); the twin issues the same
//! two SQEs and two CQEs through `timer_reset`, without zoxy's two
//! callbacks and extra tick, so it is if anything kind to libxev. That
//! difference is the one the timer scenario exists to measure.
//!
//!   zig build bench-micro && taskset -c 2 ./zig-out/bin/zoxy-bench-libxev_scenarios

const builtin = @import("builtin");
const std = @import("std");
const xev = @import("xev");

const assert = std.debug.assert;
const linux = std.os.linux;

comptime {
    assert(builtin.os.tag == .linux);
    assert(xev.backend == .io_uring);
}

/// zev's `completionEntries(8192, 4096)` rounded to a power of two.
const completion_entries: u32 = 16384;
const pairs_max: u32 = 1000;
const timers_count: u32 = 4096;
const buffer_count: u16 = 1024;
const buffer_bytes: u32 = 512;
const buffer_group_id: u16 = 0;
/// zev's `drive` bound.
const ticks_max: u64 = 100_000_000;

const Result = struct { ops: u64, ns: u64 };

pub fn main(init: std.process.Init) !void {
    _ = init;
    raiseFdLimit();
    printHost();
    const scenarios = .{
        .{ "timer_churn_4096", timerChurn, 4096 },
        .{ "echo_1", Echo(1).run, 4096 },
        .{ "echo_100", Echo(100).run, 4096 },
        .{ "echo_1000", Echo(1000).run, 4096 },
        // zev runs the cancel storm on a 256-entry queue, so its inline
        // flush is in the window; libxev's answer is its overflow list.
        .{ "cancel_storm_1000", cancelStorm, 256 },
        .{ "accept_burst_500", acceptBurst, 4096 },
        .{ "head_receives_1000", headReceives, 4096 },
    };
    inline for (scenarios) |entry| {
        var loop = try initLoop(entry[2]);
        defer loop.deinit();
        const result = try entry[1](&loop);
        assert(result.ops >= 1);
        assert(loop.active == 0);
        assert(loop.submissions.empty());
        std.debug.print("{{\"scenario\":\"{s}\",\"ops\":{d},\"ns\":{d}}}\n", .{ entry[0], result.ops, result.ns });
    }
}

fn initLoop(entries: u16) !xev.Loop {
    assert(std.math.isPowerOfTwo(entries));
    assert(completion_entries >= entries);
    return xev.Loop.init(.{
        .entries = entries,
        .io_uring_flags = linux.IORING_SETUP_SINGLE_ISSUER |
            linux.IORING_SETUP_COOP_TASKRUN | linux.IORING_SETUP_DEFER_TASKRUN,
        .cq_entries = completion_entries,
    });
}

fn printHost() void {
    const name = std.posix.uname();
    const release = std.mem.sliceTo(&name.release, 0);
    const machine = std.mem.sliceTo(&name.machine, 0);
    std.debug.print("{{\"host\":\"{s}\",\"kernel\":\"{s}\",\"backend\":\"libxev io_uring\"}}\n", .{ machine, release });
}

/// Best-effort, as zev's bench does it: a limit left low fails loudly
/// later, at the accept or connect that hits it (each panics), so a failed
/// raise cannot skew a number.
fn raiseFdLimit() void {
    var limit = std.posix.getrlimit(.NOFILE) catch return;
    limit.cur = limit.max;
    std.posix.setrlimit(.NOFILE, limit) catch {};
}

/// libxev's `submit` leaves the last partial batch of its overflow list in
/// the ring, unsubmitted; zev's tick flushes everything it queued. Arming
/// must be fully submitted before a window opens, or the window pays for it.
fn submitAll(loop: *xev.Loop) !void {
    try loop.submit();
    if (loop.ring.sq_ready() != 0) _ = try loop.ring.submit();
    assert(loop.submissions.empty());
    assert(loop.ring.sq_ready() == 0);
}

/// The raw clock, as zev's bench reads `backend.nowNs()`: libxev's own
/// cached clock is milliseconds.
fn nowNs() u64 {
    var spec: linux.timespec = undefined;
    const rc = linux.clock_gettime(.MONOTONIC, &spec);
    assert(linux.errno(rc) == .SUCCESS);
    return @as(u64, @intCast(spec.sec)) * std.time.ns_per_s + @as(u64, @intCast(spec.nsec));
}

/// zev's `drive`: tick until `done`, each tick one wait for at least one
/// completion. `.once` because a `no_wait` tick never enters with
/// GETEVENTS, which a `DEFER_TASKRUN` ring needs to post completions.
fn drive(loop: *xev.Loop, comptime Context: type, context: *const Context, comptime done: fn (*const Context) bool) !void {
    var ticks: u64 = 0;
    while (!done(context)) : (ticks += 1) {
        if (ticks > ticks_max) return error.BenchStalled;
        try loop.run(.once);
    }
}

/// Nothing in flight and nothing waiting in libxev's overflow list, whose
/// completions `active` does not count.
fn idle(loop: *const xev.Loop) bool {
    return loop.active == 0 and loop.submissions.empty();
}

/// Checked: Nagle left on would change every echo number.
fn setNodelay(fd: linux.fd_t) void {
    assert(fd >= 0);
    const one: i32 = 1;
    const result = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&one), @sizeOf(i32));
    assert(linux.errno(result) == .SUCCESS);
}

/// A cancel the bench issues always finds its target: the target is armed
/// and nothing else completes it. A failed one would leave the target armed
/// and block the next wait, so it is a crash instead.
fn cancelled(result: xev.CancelError!void) void {
    result catch |err| std.debug.panic("bench: a cancel failed: {s}", .{@errorName(err)});
}

fn closeFd(fd: linux.fd_t) void {
    assert(fd >= 0);
    assert(linux.errno(linux.close(fd)) != .BADF);
}

// --- Timer churn ------------------------------------------------------------

const Churner = struct {
    timer: xev.Completion = .{},
    remove: xev.Completion = .{},
    /// zev's `timer.armed()`: set, and neither fired nor stopped since.
    armed: bool = false,
    /// The deadline a move later stores, as zoxy's lazy rule does.
    deadline_ms: u64 = 0,

    fn onFire(churner: ?*Churner, loop: *xev.Loop, completion: *xev.Completion, result: xev.Timer.RunError!void) xev.CallbackAction {
        _ = loop;
        assert(completion == &churner.?.timer);
        result catch |err| {
            // Only the teardown removes a timer outright; a reset's
            // removal re-arms inside libxev and never reaches here.
            assert(err == error.Canceled);
            return .disarm;
        };
        assert(churner.?.armed);
        churner.?.armed = false;
        assert(churn_state.armed_count >= 1);
        assert(churn_state.due_pending >= 1);
        churn_state.armed_count -= 1;
        churn_state.due_pending -= 1;
        return .disarm;
    }

    fn onRemoved(churner: ?*Churner, loop: *xev.Loop, completion: *xev.Completion, result: xev.Timer.CancelError!void) xev.CallbackAction {
        _ = loop;
        assert(completion == &churner.?.remove);
        // A removal that missed would leave an hour-long timeout armed.
        result catch |err| std.debug.panic("bench: a timer removal failed: {s}", .{@errorName(err)});
        return .disarm;
    }
};

var churners: [timers_count]Churner = undefined;

/// What a round still owes, so it can settle before the next one: zev's
/// `timerSet` is synchronous, so its round's work is done when the round
/// is, and the twin's must be too. Settling also keeps libxev from
/// coalescing a reset into a removal still in flight, which would leave a
/// timer at its old key.
const ChurnState = struct {
    /// Churners whose kernel timeout is pending: `loop.active` equals
    /// this once no removal is in flight.
    armed_count: u32 = 0,
    /// Churners set due this round that have not fired yet.
    due_pending: u32 = 0,
};

var churn_state: ChurnState = .{};

fn roundSettled(loop: *const xev.Loop) bool {
    assert(loop.active >= churn_state.armed_count);
    if (churn_state.due_pending != 0) return false;
    if (!loop.submissions.empty()) return false;
    return loop.active == churn_state.armed_count;
}

fn timerChurn(loop: *xev.Loop) !Result {
    const timer = try xev.Timer.init();
    for (&churners) |*churner| churner.* = .{};
    churn_state = .{ .armed_count = timers_count };
    const rounds: u32 = 1024;
    const far_ms: u64 = std.time.ms_per_hour;
    for (&churners) |*churner| {
        churner.armed = true;
        churner.deadline_ms = far_ms;
        timer.run(loop, &churner.timer, far_ms, Churner, churner, Churner.onFire);
    }
    try submitAll(loop);
    assert(loop.active == timers_count);
    const start = nowNs();
    for (0..rounds) |round| {
        for (&churners, 0..) |*churner, index| churn(loop, timer, churner, index, round, far_ms);
        // Fires the timers made due this round, as zev's one tick does,
        // and lands every removal the round issued.
        try drive(loop, xev.Loop, loop, roundSettled);
    }
    const ns = nowNs() - start;
    try stopChurners(loop, timer);
    return .{ .ops = @as(u64, rounds) * timers_count, .ns = ns };
}

/// zev's `churn`, operation for operation: 1 in 256 per round comes due
/// and fires, every 64th is stopped and set again, every 16th moves
/// before its key, and the rest move later. A round starts settled, so
/// every reset of a pending timeout issues its own removal.
fn churn(loop: *xev.Loop, timer: xev.Timer, churner: *Churner, index: usize, round: usize, far_ms: u64) void {
    assert(churner.remove.state() == .dead);
    if (churner.armed) assert(churner.timer.state() == .active);
    if (index % 256 == round % 256) {
        churn_state.due_pending += 1;
        return set(loop, timer, churner, 0);
    }
    if (index % 64 == 0) {
        // A stop and a set: one removal, one re-arm.
        return set(loop, timer, churner, far_ms);
    }
    if (index % 16 == 0) {
        if (churner.armed) {
            // zev moves this one before its key. A kernel timeout cannot
            // move, so any new deadline is a removal and a re-arm; the
            // value (an hour less a millisecond from now) is not itself
            // earlier, and libxev's cost does not depend on it.
            return set(loop, timer, churner, far_ms - 1);
        }
    }
    if (churner.armed) {
        // Later: a compare and a store, the kernel timeout untouched.
        churner.deadline_ms = @max(far_ms + round, churner.deadline_ms + 1);
        return;
    }
    // A timer that fired is set again: an insert, one timeout.
    set(loop, timer, churner, far_ms);
}

/// `timer_reset`: a removal and a re-arm if the timeout is pending, an
/// insert if it fired.
fn set(loop: *xev.Loop, timer: xev.Timer, churner: *Churner, next_ms: u64) void {
    assert(churner.remove.state() == .dead);
    if (!churner.armed) {
        assert(churner.timer.state() == .dead);
        churner.armed = true;
        churn_state.armed_count += 1;
    }
    churner.deadline_ms = next_ms;
    timer.reset(loop, &churner.timer, &churner.remove, next_ms, Churner, churner, Churner.onFire);
    assert(churner.timer.state() == .active);
}

/// Outside the window: remove every pending timeout. The last round
/// settled, so no reset is still in flight: a timeout whose `ECANCELED`
/// was still unreaped would re-arm on its stored reset, the removal would
/// miss, and the drive would wait out the hour.
fn stopChurners(loop: *xev.Loop, timer: xev.Timer) !void {
    assert(churn_state.due_pending == 0);
    for (&churners) |*churner| {
        assert(churner.remove.state() == .dead);
        if (churner.timer.state() == .dead) continue;
        assert(churner.timer.op.timer.reset == null);
        timer.cancel(loop, &churner.timer, &churner.remove, Churner, churner, Churner.onRemoved);
    }
    try drive(loop, xev.Loop, loop, idle);
    assert(churn_state.armed_count == timers_count - countFired());
}

fn countFired() u32 {
    var fired: u32 = 0;
    for (&churners) |*churner| fired += @intFromBool(!churner.armed);
    return fired;
}

// --- Connected pairs --------------------------------------------------------

const Pairs = struct {
    accept: xev.Completion = .{},
    listener: xev.TCP = undefined,
    address: std.Io.net.IpAddress = undefined,
    servers: []linux.fd_t,
    clients: []linux.fd_t,
    accepted: u32 = 0,
    connectors: []Connector,
    loop: *xev.Loop,

    fn open(pairs: *Pairs) !void {
        const loop = pairs.loop;
        const any: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
        pairs.listener = try xev.TCP.init(any);
        try pairs.listener.bind(any);
        try pairs.listener.listen(4096);
        pairs.address = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = listenerPort(pairs.listener.fd) } };
        pairs.listener.accept(loop, &pairs.accept, Pairs, pairs, onAccept);
        for (pairs.connectors, 0..) |*connector, index| {
            connector.* = .{ .pairs = pairs, .index = @intCast(index) };
            const socket = try xev.TCP.init(pairs.address);
            socket.connect(loop, &connector.connect, pairs.address, Connector, connector, Connector.onConnect);
        }
        try drive(loop, Pairs, pairs, opened);
    }

    fn opened(pairs: *const Pairs) bool {
        if (pairs.accepted < pairs.servers.len) return false;
        for (pairs.connectors) |*connector| {
            if (!connector.connected) return false;
        }
        return true;
    }

    fn onAccept(context: ?*Pairs, loop: *xev.Loop, completion: *xev.Completion, result: xev.AcceptError!xev.TCP) xev.CallbackAction {
        const pairs = context.?;
        assert(completion == &pairs.accept);
        const socket = result catch @panic("bench: accept failed");
        pairs.servers[pairs.accepted] = socket.fd;
        setNodelay(socket.fd);
        pairs.accepted += 1;
        if (pairs.accepted < pairs.servers.len) pairs.listener.accept(loop, &pairs.accept, Pairs, pairs, onAccept);
        return .disarm;
    }

    fn close(pairs: *Pairs) void {
        for (pairs.servers[0..pairs.accepted]) |fd| closeFd(fd);
        for (pairs.connectors) |*connector| {
            if (connector.connected) closeFd(pairs.clients[connector.index]);
        }
        closeFd(pairs.listener.fd);
    }
};

fn listenerPort(fd: linux.fd_t) u16 {
    var address: linux.sockaddr.in = undefined;
    var length: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    assert(linux.errno(linux.getsockname(fd, @ptrCast(&address), &length)) == .SUCCESS);
    assert(address.family == linux.AF.INET);
    return std.mem.bigToNative(u16, address.port);
}

const Connector = struct {
    connect: xev.Completion = .{},
    pairs: *Pairs,
    index: u32,
    connected: bool = false,

    fn onConnect(context: ?*Connector, loop: *xev.Loop, completion: *xev.Completion, socket: xev.TCP, result: xev.ConnectError!void) xev.CallbackAction {
        _ = loop;
        const connector = context.?;
        assert(completion == &connector.connect);
        result catch @panic("bench: connect failed");
        connector.pairs.clients[connector.index] = socket.fd;
        setNodelay(socket.fd);
        connector.connected = true;
        return .disarm;
    }
};

const PairStorage = struct {
    pairs: Pairs = undefined,
    servers: [pairs_max]linux.fd_t = undefined,
    clients: [pairs_max]linux.fd_t = undefined,
    connectors: [pairs_max]Connector = undefined,
};

var pair_storage: PairStorage = .{};

fn openPairs(loop: *xev.Loop, count: u32) !*Pairs {
    assert(count >= 1);
    assert(count <= pairs_max);
    pair_storage.pairs = .{
        .servers = pair_storage.servers[0..count],
        .clients = pair_storage.clients[0..count],
        .connectors = pair_storage.connectors[0..count],
        .loop = loop,
    };
    try pair_storage.pairs.open();
    return &pair_storage.pairs;
}

// --- Echo ping-pong ---------------------------------------------------------

const message_bytes: u32 = 64;

const Bouncer = struct {
    recv: xev.Completion = .{},
    send: xev.Completion = .{},
    loop: *xev.Loop,
    socket: xev.TCP,
    buffer: [message_bytes]u8 = @splat(7),
    held: u32 = 0,
    sent: u32 = 0,
    rounds_left: u32,
    initiator: bool,

    fn start(bouncer: *Bouncer) void {
        if (bouncer.initiator) {
            bouncer.held = message_bytes;
            return bouncer.armSend();
        }
        bouncer.armRecv();
    }

    fn armRecv(bouncer: *Bouncer) void {
        assert(bouncer.held < message_bytes);
        bouncer.socket.read(bouncer.loop, &bouncer.recv, .{ .slice = bouncer.buffer[bouncer.held..] }, Bouncer, bouncer, onRecv);
    }

    fn armSend(bouncer: *Bouncer) void {
        assert(bouncer.sent < bouncer.held);
        bouncer.socket.write(bouncer.loop, &bouncer.send, .{ .slice = bouncer.buffer[bouncer.sent..bouncer.held] }, Bouncer, bouncer, onSend);
    }

    fn onRecv(context: ?*Bouncer, loop: *xev.Loop, completion: *xev.Completion, socket: xev.TCP, buffer: xev.ReadBuffer, result: xev.ReadError!usize) xev.CallbackAction {
        _ = loop;
        _ = socket;
        _ = buffer;
        const bouncer = context.?;
        assert(completion == &bouncer.recv);
        bouncer.held += @intCast(result catch @panic("bench: recv failed"));
        if (bouncer.held < message_bytes) {
            bouncer.armRecv();
            return .disarm;
        }
        if (bouncer.initiator) {
            bouncer.rounds_left -= 1;
            if (bouncer.rounds_left == 0) return .disarm;
        }
        bouncer.sent = 0;
        bouncer.armSend();
        return .disarm;
    }

    fn onSend(context: ?*Bouncer, loop: *xev.Loop, completion: *xev.Completion, socket: xev.TCP, buffer: xev.WriteBuffer, result: xev.WriteError!usize) xev.CallbackAction {
        _ = loop;
        _ = socket;
        _ = buffer;
        const bouncer = context.?;
        assert(completion == &bouncer.send);
        bouncer.sent += @intCast(result catch @panic("bench: send failed"));
        if (bouncer.sent < bouncer.held) {
            bouncer.armSend();
            return .disarm;
        }
        bouncer.held = 0;
        bouncer.sent = 0;
        // The responder's last echo is answered by no one: it stops here.
        if (!bouncer.initiator and bouncer.rounds_left == 1) return .disarm;
        if (!bouncer.initiator) bouncer.rounds_left -= 1;
        bouncer.armRecv();
        return .disarm;
    }
};

var bouncers: [2 * pairs_max]Bouncer = undefined;

fn Echo(comptime connections: u32) type {
    return struct {
        const rounds: u32 = @max(@divFloor(20_000, connections), 20);

        fn run(loop: *xev.Loop) !Result {
            const pairs = try openPairs(loop, connections);
            defer pairs.close();
            for (0..connections) |index| {
                bouncers[2 * index] = .{ .loop = loop, .socket = xev.TCP.initFd(pairs.clients[index]), .rounds_left = rounds, .initiator = true };
                bouncers[2 * index + 1] = .{ .loop = loop, .socket = xev.TCP.initFd(pairs.servers[index]), .rounds_left = rounds, .initiator = false };
            }
            const start = nowNs();
            for (bouncers[0 .. 2 * connections]) |*bouncer| bouncer.start();
            try drive(loop, xev.Loop, loop, idle);
            return .{ .ops = @as(u64, connections) * rounds, .ns = nowNs() - start };
        }
    };
}

// --- Cancel storm -----------------------------------------------------------

const Idler = struct {
    recv: xev.Completion = .{},
    cancel: xev.Completion = .{},
    buffer: [16]u8 = undefined,

    fn onRecv(context: ?*Idler, loop: *xev.Loop, completion: *xev.Completion, socket: xev.TCP, buffer: xev.ReadBuffer, result: xev.ReadError!usize) xev.CallbackAction {
        _ = loop;
        _ = socket;
        _ = buffer;
        assert(completion == &context.?.recv);
        _ = result catch |err| assert(err == error.Canceled);
        return .disarm;
    }

    /// The cancel's own completion: the second delivery per cancel that
    /// zev consumes inside the loop and libxev hands to the caller.
    fn onCancel(context: ?*Idler, loop: *xev.Loop, completion: *xev.Completion, result: xev.CancelError!void) xev.CallbackAction {
        _ = loop;
        assert(completion == &context.?.cancel);
        cancelled(result);
        return .disarm;
    }
};

var idlers: [pairs_max]Idler = undefined;

fn cancelStorm(loop: *xev.Loop) !Result {
    const pairs = try openPairs(loop, pairs_max);
    defer pairs.close();
    // zev's count since befddb1: a window the guard can see.
    const rounds: u32 = 256;
    var ns: u64 = 0;
    for (0..rounds) |_| {
        for (&idlers, pairs.servers) |*idler, fd| {
            idler.* = .{};
            xev.TCP.initFd(fd).read(loop, &idler.recv, .{ .slice = &idler.buffer }, Idler, idler, Idler.onRecv);
        }
        // zev's `tick(.nowait)`: every receive in the kernel, none reaped.
        try submitAll(loop);
        assert(loop.active == pairs_max);
        const start = nowNs();
        for (&idlers) |*idler| loop.cancel(&idler.recv, &idler.cancel, Idler, idler, Idler.onCancel);
        try drive(loop, xev.Loop, loop, idle);
        ns += nowNs() - start;
    }
    return .{ .ops = @as(u64, rounds) * pairs_max, .ns = ns };
}

// --- Accept burst -----------------------------------------------------------

fn acceptBurst(loop: *xev.Loop) !Result {
    const count: u32 = 500;
    const rounds: u32 = 8;
    var ns: u64 = 0;
    for (0..rounds) |_| {
        const start = nowNs();
        const pairs = try openPairs(loop, count);
        ns += nowNs() - start;
        pairs.close();
    }
    return .{ .ops = @as(u64, rounds) * count, .ns = ns };
}

// --- Provided-buffer receives, most sockets idle ----------------------------

const head_bytes: u32 = 128;

const Group = struct {
    ring: *align(std.heap.page_size_min) linux.io_uring_buf_ring,
    slab: []u8,
    mask: u16,

    fn slice(group: *const Group, id: u16) []u8 {
        assert(id < buffer_count);
        return group.slab[@as(usize, id) * buffer_bytes ..][0..buffer_bytes];
    }

    /// zoxy's `XevIo` return: two stores and a tail bump.
    fn give(group: *const Group, id: u16) void {
        linux.IoUring.buf_ring_add(group.ring, group.slice(id), id, group.mask, 0);
        linux.IoUring.buf_ring_advance(group.ring, 1);
    }
};

var head_bytes_received: u64 = 0;

const HeadReader = struct {
    recv: xev.Completion = .{},
    cancel: xev.Completion = .{},
    fd: linux.fd_t,
    group: *const Group,
    loop: *xev.Loop,

    fn arm(reader: *HeadReader) void {
        reader.recv = .{
            .op = .{ .recv_group = .{ .fd = reader.fd, .group_id = buffer_group_id, .max_len = buffer_bytes } },
            .userdata = reader,
            .callback = onRecv,
        };
        reader.loop.add(&reader.recv);
    }

    fn onRecv(context: ?*anyopaque, loop: *xev.Loop, completion: *xev.Completion, result: xev.Result) xev.CallbackAction {
        _ = loop;
        const reader: *HeadReader = @ptrCast(@alignCast(context.?));
        assert(completion == &reader.recv);
        const bytes = result.recv_group catch |err| {
            assert(err == error.Canceled);
            return .disarm;
        };
        assert(bytes >= 1);
        head_bytes_received += bytes;
        reader.group.give(completion.bufferId() orelse @panic("bench: data without a buffer"));
        reader.arm();
        return .disarm;
    }

    fn onCancel(context: ?*HeadReader, loop: *xev.Loop, completion: *xev.Completion, result: xev.CancelError!void) xev.CallbackAction {
        _ = loop;
        assert(completion == &context.?.cancel);
        cancelled(result);
        return .disarm;
    }
};

const HeadWriter = struct {
    send: xev.Completion = .{},
    bytes: [head_bytes]u8 = @splat('h'),
    sent: u32 = 0,

    fn onSend(context: ?*HeadWriter, loop: *xev.Loop, completion: *xev.Completion, socket: xev.TCP, buffer: xev.WriteBuffer, result: xev.WriteError!usize) xev.CallbackAction {
        _ = loop;
        _ = socket;
        _ = buffer;
        const writer = context.?;
        assert(completion == &writer.send);
        writer.sent += @intCast(result catch @panic("bench: send failed"));
        return .disarm;
    }
};

var readers: [pairs_max]HeadReader = undefined;
const writers_count: u32 = @divExact(pairs_max, 10);

var writers: [writers_count]HeadWriter = undefined;

fn initGroup(loop: *xev.Loop, slab: []u8) !Group {
    assert(slab.len == @as(usize, buffer_count) * buffer_bytes);
    const ring = try linux.IoUring.setup_buf_ring(loop.ring.fd, buffer_count, buffer_group_id, .{ .inc = false });
    const group: Group = .{ .ring = ring, .slab = slab, .mask = linux.IoUring.buf_ring_mask(buffer_count) };
    linux.IoUring.buf_ring_init(ring);
    for (0..buffer_count) |index| {
        const id: u16 = @intCast(index);
        linux.IoUring.buf_ring_add(ring, group.slice(id), id, group.mask, id);
    }
    linux.IoUring.buf_ring_advance(ring, buffer_count);
    return group;
}

var group_slab: [@as(usize, buffer_count) * buffer_bytes]u8 = undefined;

fn headReceives(loop: *xev.Loop) !Result {
    const group = try initGroup(loop, &group_slab);
    defer linux.IoUring.free_buf_ring(loop.ring.fd, group.ring, buffer_count, buffer_group_id);
    const pairs = try openPairs(loop, pairs_max);
    defer pairs.close();
    for (&readers, pairs.servers) |*reader, fd| {
        reader.* = .{ .fd = fd, .group = &group, .loop = loop };
        reader.arm();
    }
    const rounds: u32 = 200;
    head_bytes_received = 0;
    const start = nowNs();
    for (0..rounds) |round| {
        for (&writers, 0..) |*writer, index| {
            writer.* = .{};
            // A different tenth of the clients speaks each round.
            const client = pairs.clients[(index * 10 + round) % pairs_max];
            xev.TCP.initFd(client).write(loop, &writer.send, .{ .slice = &writer.bytes }, HeadWriter, writer, HeadWriter.onSend);
        }
        try drive(loop, [writers_count]HeadWriter, &writers, headsSent);
    }
    // The window closes when the last head has arrived, not when it was sent.
    const expected: u64 = @as(u64, rounds) * writers_count * head_bytes;
    try drive(loop, u64, &expected, headsArrived);
    const ns = nowNs() - start;
    for (&readers) |*reader| loop.cancel(&reader.recv, &reader.cancel, HeadReader, reader, HeadReader.onCancel);
    try drive(loop, xev.Loop, loop, idle);
    return .{ .ops = @as(u64, rounds) * writers_count, .ns = ns };
}

fn headsArrived(expected: *const u64) bool {
    return head_bytes_received >= expected.*;
}

fn headsSent(sending: *const [writers_count]HeadWriter) bool {
    for (sending) |*writer| {
        if (writer.send.state() == .active) return false;
    }
    return true;
}
