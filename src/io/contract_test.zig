//! The two-backend contract suite (§9): one generic set of scenarios runs
//! byte-identically against `SimIo` (virtual sockets, adversarial
//! scheduling) and `ZevIo` (real loopback through zev's io_uring), the
//! latter from `zev_contract_test.zig`. A sim that is kinder than the
//! kernel proves nothing — this file is what keeps the two backends
//! semantically aligned.
//!
//! Seam-translation coverage (issue #106, kind D) lives beside the
//! production backend, in `zev_contract_test.zig`: `SimIo` never runs its
//! errno mapping, so every named arm is pinned there on a real socket or
//! has a written verdict, decided per arm, never by omission.

const std = @import("std");

const Io = @import("io.zig");
const SimIo = @import("SimIo.zig");

const assert = std.debug.assert;

/// What the old `listeners_max` used to supply implicitly: contract tests
/// bind a handful of sockets, so a small fixed reservation covers every
/// scenario here.
pub const listeners_reserved: u32 = 8;
/// Every test ring registers a small provided-buffer group, sized so the
/// group tests can exhaust it on purpose while the rest never notice it.
pub const buffer_group_count: u32 = 2;
pub const buffer_group_bytes: u32 = 512;

pub const echo_token = "echo-contract-token-0123456789abcdef";

/// Client sends the token, server echoes it back and FINs, client sees
/// EndOfStream and closes both ends plus the listener. Every send and
/// recv loops on partial completions, so 1-byte adversarial deliveries
/// and real short writes take the same paths.
pub fn EchoScenario(comptime IoType: type) type {
    Io.assertIoInterface(IoType);

    return struct {
        io: *IoType,
        listener: IoType.Listener = undefined,
        accept_completion: IoType.Completion = .{},
        connect_completion: IoType.Completion = .{},
        client: Peer = .{},
        server: Peer = .{},
        failed: bool = false,

        const Scenario = @This();

        const Peer = struct {
            socket: IoType.Socket = undefined,
            recv_completion: IoType.Completion = .{},
            send_completion: IoType.Completion = .{},
            received: [128]u8 = undefined,
            received_len: u32 = 0,
            sent_len: u32 = 0,
            eof: bool = false,
        };

        pub fn start(scenario: *Scenario, bind_address: std.Io.net.IpAddress) !void {
            scenario.listener = try scenario.io.listen(&.{ .ip = bind_address }, null);
            scenario.io.accept(
                scenario.listener,
                &scenario.accept_completion,
                Scenario,
                scenario,
                onAccept,
            );
            scenario.io.connect(
                &.{ .ip = scenario.io.listenerAddress(scenario.listener) },
                &scenario.connect_completion,
                Scenario,
                scenario,
                onConnect,
            );
        }

        pub fn verify(scenario: *const Scenario) !void {
            try std.testing.expect(!scenario.failed);
            try std.testing.expect(scenario.client.eof);
            try std.testing.expectEqualStrings(
                echo_token,
                scenario.server.received[0..scenario.server.received_len],
            );
            try std.testing.expectEqualStrings(
                echo_token,
                scenario.client.received[0..scenario.client.received_len],
            );
        }

        fn onAccept(scenario: *Scenario, result: Io.AcceptError!IoType.Socket) void {
            scenario.server.socket = result catch return scenario.fail();
            scenario.armServerRecv();
        }

        fn onConnect(scenario: *Scenario, result: Io.ConnectError!IoType.Socket) void {
            scenario.client.socket = result catch return scenario.fail();
            scenario.armClientSend();
        }

        fn armClientSend(scenario: *Scenario) void {
            assert(scenario.client.sent_len < echo_token.len);
            scenario.io.send(
                scenario.client.socket,
                echo_token[scenario.client.sent_len..],
                &scenario.client.send_completion,
                Scenario,
                scenario,
                onClientSend,
            );
        }

        fn onClientSend(scenario: *Scenario, result: Io.SendError!u32) void {
            const n = result catch return scenario.fail();
            scenario.client.sent_len += n;
            assert(scenario.client.sent_len <= echo_token.len);
            if (scenario.client.sent_len < echo_token.len) {
                scenario.armClientSend();
            } else {
                scenario.armClientRecv();
            }
        }

        fn armServerRecv(scenario: *Scenario) void {
            scenario.io.recv(
                scenario.server.socket,
                scenario.server.received[scenario.server.received_len..],
                &scenario.server.recv_completion,
                Scenario,
                scenario,
                onServerRecv,
            );
        }

        fn onServerRecv(scenario: *Scenario, result: Io.RecvError!u32) void {
            const n = result catch return scenario.fail();
            scenario.server.received_len += n;
            assert(scenario.server.received_len <= echo_token.len);
            if (scenario.server.received_len < echo_token.len) {
                scenario.armServerRecv();
            } else {
                scenario.armServerSend();
            }
        }

        fn armServerSend(scenario: *Scenario) void {
            assert(scenario.server.sent_len < scenario.server.received_len);
            scenario.io.send(
                scenario.server.socket,
                scenario.server.received[scenario.server.sent_len..scenario.server.received_len],
                &scenario.server.send_completion,
                Scenario,
                scenario,
                onServerSend,
            );
        }

        fn onServerSend(scenario: *Scenario, result: Io.SendError!u32) void {
            const n = result catch return scenario.fail();
            scenario.server.sent_len += n;
            assert(scenario.server.sent_len <= scenario.server.received_len);
            if (scenario.server.sent_len < scenario.server.received_len) {
                scenario.armServerSend();
            } else {
                // Echo done: announce the close with a FIN (§6 half-close).
                scenario.io.shutdown(scenario.server.socket, .write);
            }
        }

        fn armClientRecv(scenario: *Scenario) void {
            scenario.io.recv(
                scenario.client.socket,
                scenario.client.received[scenario.client.received_len..],
                &scenario.client.recv_completion,
                Scenario,
                scenario,
                onClientRecv,
            );
        }

        fn onClientRecv(scenario: *Scenario, result: Io.RecvError!u32) void {
            const n = result catch |err| {
                if (err != error.EndOfStream) return scenario.fail();
                scenario.client.eof = true;
                scenario.io.closeNow(scenario.client.socket);
                scenario.io.closeNow(scenario.server.socket);
                scenario.io.listenClose(scenario.listener);
                return;
            };
            scenario.client.received_len += n;
            assert(scenario.client.received_len <= echo_token.len);
            scenario.armClientRecv();
        }

        fn fail(scenario: *Scenario) void {
            scenario.failed = true;
            scenario.io.stop();
        }
    };
}

test "contract: echo on SimIo under the adversary" {
    var seed: u64 = 1;
    while (seed <= 20) : (seed += 1) {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();

        var sim_io: SimIo = undefined;
        try sim_io.init(arena_state.allocator(), .{
            .seed = seed,
            .adversary = .{ .partial_io = true, .connect_delay_ns_max = 5_000_000 },
        });

        var scenario: EchoScenario(SimIo) = .{ .io = &sim_io };
        try scenario.start(try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"));
        try sim_io.run();
        try scenario.verify();
        try std.testing.expect(sim_io.sockets.isFullyReleased());
    }
}

/// The provided-buffer group contract, one story over any backend: a
/// group-recv binds a buffer only when data arrives; a mid-message
/// continuation is a classic recv into the bound buffer; exhaustion is
/// `NoBuffers` delivered as a completion; a returned buffer is selectable
/// again; and EOF consumes nothing. Driven under the SimIo adversary
/// (splits every delivery) and over ZevIo's real loopback alike.
pub fn GroupContract(comptime IoType: type) type {
    Io.assertIoInterface(IoType);
    return struct {
        io: *IoType,
        accept_completion: IoType.Completion = .{},
        connect_completion: IoType.Completion = .{},
        op_completion: IoType.Completion = .{},
        accepted: ?IoType.Socket = null,
        connected: ?IoType.Socket = null,
        sent: ?u32 = null,
        group: ?(Io.RecvGroupError!Io.GroupRecv) = null,
        classic: ?(Io.RecvError!u32) = null,

        const Contract = @This();
        const payload = "0123456789abcdefghijklmnopqrstuvwxyz-ok!";

        fn onAccept(c: *Contract, result: Io.AcceptError!IoType.Socket) void {
            c.accepted = result catch null;
        }
        fn onConnect(c: *Contract, result: Io.ConnectError!IoType.Socket) void {
            c.connected = result catch null;
        }
        fn onSend(c: *Contract, result: Io.SendError!u32) void {
            c.sent = result catch 0;
        }
        fn onGroup(c: *Contract, result: Io.RecvGroupError!Io.GroupRecv) void {
            c.group = result;
        }
        fn onClassic(c: *Contract, result: Io.RecvError!u32) void {
            c.classic = result;
        }

        /// A connected loopback pair over `listener`, client first: both
        /// completions have delivered when this returns.
        pub fn pair(c: *Contract, listener: IoType.Listener) !struct { IoType.Socket, IoType.Socket } {
            c.accepted = null;
            c.connected = null;
            c.accept_completion = .{};
            c.connect_completion = .{};
            c.io.accept(listener, &c.accept_completion, Contract, c, onAccept);
            c.io.connect(
                &.{ .ip = c.io.listenerAddress(listener) },
                &c.connect_completion,
                Contract,
                c,
                onConnect,
            );
            try c.io.run();
            return .{
                c.connected orelse return error.ConnectNeverCompleted,
                c.accepted orelse return error.AcceptNeverCompleted,
            };
        }

        /// Send the whole payload, looping on the short writes both the
        /// adversary and a real kernel may deal.
        fn sendAll(c: *Contract, socket: IoType.Socket) !void {
            var offset: u32 = 0;
            while (offset < payload.len) {
                c.sent = null;
                c.op_completion = .{};
                c.io.send(socket, payload[offset..], &c.op_completion, Contract, c, onSend);
                try c.io.run();
                const n = c.sent orelse return error.SendNeverCompleted;
                if (n == 0) return error.SendFailed;
                offset += n;
            }
        }

        /// Group-recv the payload's first bytes, then continue with
        /// classic recvs into the bound buffer — the §5 head-read shape.
        fn recvWholePayload(c: *Contract, socket: IoType.Socket) !u16 {
            c.group = null;
            c.op_completion = .{};
            c.io.recvGroup(socket, &c.op_completion, Contract, c, onGroup);
            try c.io.run();
            const first = try (c.group orelse return error.RecvNeverCompleted);
            try std.testing.expect(first.len >= 1);
            const buffer = c.io.bufferGroupSlice(first.buffer_id);
            var total: u32 = first.len;
            while (total < payload.len) {
                c.classic = null;
                c.op_completion = .{};
                c.io.recv(socket, buffer[total..], &c.op_completion, Contract, c, onClassic);
                try c.io.run();
                total += try (c.classic orelse return error.RecvNeverCompleted);
            }
            try std.testing.expectEqualSlices(u8, payload, buffer[0..payload.len]);
            return first.buffer_id;
        }

        /// One armed group-recv, one delivery, whatever it carries.
        fn recvOnce(c: *Contract, socket: IoType.Socket) !Io.RecvGroupError!Io.GroupRecv {
            c.group = null;
            c.op_completion = .{};
            c.io.recvGroup(socket, &c.op_completion, Contract, c, onGroup);
            try c.io.run();
            return c.group orelse return error.RecvNeverCompleted;
        }
    };
}

/// The story needs a group of exactly two 512-byte buffers — what the
/// ZevIo test harness registers, and what the SimIo variant passes.
pub fn runGroupContract(comptime IoType: type, io: *IoType) !void {
    const Contract = GroupContract(IoType);
    var c: Contract = .{ .io = io };
    const listener = try io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0") }, null);

    // Selection, and the classic-recv continuation into the bound buffer.
    const client_a, const server_a = try c.pair(listener);
    try c.sendAll(client_a);
    const id_a = try c.recvWholePayload(server_a);

    // Second delivery binds the other buffer; the group is now empty.
    const client_b, const server_b = try c.pair(listener);
    try c.sendAll(client_b);
    const id_b = try c.recvWholePayload(server_b);
    try std.testing.expect(id_a != id_b);

    // Exhaustion: data waiting, group empty — NoBuffers as a completion.
    const client_c, const server_c = try c.pair(listener);
    try c.sendAll(client_c);
    try std.testing.expectError(error.NoBuffers, try c.recvOnce(server_c));

    // Return one buffer and the same bytes deliver into it: with exactly
    // one buffer in the group, every backend must select it.
    io.bufferGroupReturn(id_a);
    const retry = try (try c.recvOnce(server_c));
    try std.testing.expectEqual(id_a, retry.buffer_id);
    try std.testing.expect(retry.len >= 1);
    io.bufferGroupReturn(retry.buffer_id);
    io.bufferGroupReturn(id_b);

    // EOF consumes nothing: after the peer closes, both buffers must
    // still be selectable — two concurrent data deliveries prove it.
    io.closeNow(client_a);
    const eof = try c.recvOnce(server_a);
    try std.testing.expectError(error.EndOfStream, eof);
    try c.sendAll(client_b);
    const after_b = try (try c.recvOnce(server_b));
    try c.sendAll(client_c);
    const after_c = try (try c.recvOnce(server_c));
    try std.testing.expect(after_b.buffer_id != after_c.buffer_id);
    io.bufferGroupReturn(after_b.buffer_id);
    io.bufferGroupReturn(after_c.buffer_id);

    io.closeNow(server_a);
    for ([_]IoType.Socket{ client_b, server_b, client_c, server_c }) |socket| {
        io.closeNow(socket);
    }
    io.listenClose(listener);
}

test "contract: the provided-buffer group on SimIo under the adversary" {
    var seed: u64 = 1;
    while (seed <= 10) : (seed += 1) {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();

        var sim_io: SimIo = undefined;
        try sim_io.init(arena_state.allocator(), .{
            .seed = seed,
            .adversary = .{ .partial_io = true, .connect_delay_ns_max = 5_000_000 },
            .buffer_group_count = 2,
            .buffer_group_bytes = 512,
        });
        try runGroupContract(SimIo, &sim_io);
        try std.testing.expect(sim_io.sockets.isFullyReleased());
        try std.testing.expectEqual(@as(u32, 0), sim_io.group_in_use);
    }
}

/// How many draws the fill contract takes. Every byte position must be
/// written by at least one of them; a backend that left a position alone
/// would have to draw the sentinel there `random_draws` times running,
/// which at 1/256 per draw is not a flake anyone will meet.
const random_draws: u8 = 8;
const random_sentinel: u8 = 0xAA;

/// What `fillRandom` owes its callers, whichever backend answers: every
/// byte of the request is written, and two draws do not repeat. Key
/// material is the one thing the data path cannot check for itself — a
/// stuck source produces a handshake that looks perfectly well-formed.
pub fn runRandomContract(comptime IoType: type, io: *IoType) !void {
    var draws: [random_draws][Io.random_bytes_max]u8 = @splat(@splat(random_sentinel));
    for (&draws) |*draw| {
        io.fillRandom(draw[0..]);
    }

    // Every position written by someone.
    for (0..Io.random_bytes_max) |index| {
        var untouched = true;
        for (&draws) |*draw| {
            if (draw[index] != random_sentinel) untouched = false;
        }
        try std.testing.expect(!untouched);
    }

    // No two draws alike: a source that answers once and then repeats
    // would satisfy the check above and still be useless.
    for (0..random_draws) |first| {
        for (first + 1..random_draws) |second| {
            try std.testing.expect(!std.mem.eql(u8, &draws[first], &draws[second]));
        }
    }

    // A short request writes exactly what was asked for and nothing past it.
    var bounded: [Io.random_bytes_max]u8 = @splat(random_sentinel);
    io.fillRandom(bounded[0..1]);
    try std.testing.expectEqualSlices(
        u8,
        &@as([Io.random_bytes_max - 1]u8, @splat(random_sentinel)),
        bounded[1..],
    );
}

test "contract: fillRandom on SimIo" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{ .seed = 7 });
    try runRandomContract(SimIo, &sim_io);
}

// `abort` is the one seam decl this file cannot run on both backends,
// and the asymmetry is the point rather than a gap: ZevIo's *is* a
// process exit, so calling it would take the test runner with it. What
// holds it to the contract is the compile-time `required_decls` check
// (`assertIoInterface`) plus `Server.onDrainStuck`'s single caller,
// which is gated on SimIo in `admin_test.zig` (the stuck-drain test).
// Recorded here with the other per-arm verdicts above, so it is decided
// rather than omitted.
test "simio: abort records the code and stops the loop" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{ .seed = 11 });
    try std.testing.expectEqual(@as(?u8, null), sim_io.abortedWith());

    sim_io.abort(4);
    try std.testing.expectEqual(@as(?u8, 4), sim_io.abortedWith());
    // Stopped, so `run` returns rather than draining what is left: a
    // process that has given up does not take another tick.
    try sim_io.run();
    try std.testing.expectEqual(@as(?u8, 4), sim_io.abortedWith());
}

const DroppedAccept = struct {
    io: *SimIo,
    completion: SimIo.Completion = .{},
    outcome: ?(Io.AcceptError!SimIo.Socket) = null,

    fn onAccept(self: *DroppedAccept, result: Io.AcceptError!SimIo.Socket) void {
        assert(self.outcome == null);
        self.outcome = result;
    }
};

// #206's whole point, in the shape #203 took: an accept the backend
// took and then never delivered, so the op stays armed for the rest of
// the process's life and whatever is waiting on it waits forever.
test "simio: a dropped accept is never delivered, where a live one is" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    // The control first: closing a listener completes its armed accept
    // with Canceled, which is what every backend the seam supports does
    // and what the rest of this simulator has always modelled.
    var live_io: SimIo = undefined;
    try live_io.init(arena_state.allocator(), .{ .seed = 3 });
    var live: DroppedAccept = .{ .io = &live_io };
    const live_listener = try live_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:9301") }, null);
    live_io.accept(live_listener, &live.completion, DroppedAccept, &live, DroppedAccept.onAccept);
    live_io.listenClose(live_listener);
    try live_io.run();
    try std.testing.expectError(error.Canceled, live.outcome.?);

    // Now the same sequence with the accept dropped. The close still
    // happens; the completion never comes. `run` has nothing left that
    // can become ready and nothing that ever will, which is a deadlock —
    // and a deadlock is exactly what a hung process looks like from
    // inside, so this is the outcome the gate wants to see.
    var stuck_io: SimIo = undefined;
    try stuck_io.init(arena_state.allocator(), .{
        .seed = 3,
        // The hang is the assertion, so its forensics are noise here.
        .dump_on_deadlock = false,
    });
    var stuck: DroppedAccept = .{ .io = &stuck_io };
    const stuck_listener = try stuck_io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:9301") }, null);
    stuck_io.accept(
        stuck_listener,
        &stuck.completion,
        DroppedAccept,
        &stuck,
        DroppedAccept.onAccept,
    );
    // What the sweep picks a kind to strand from (`sim/Harness.zig`):
    // armed now, and *not* armed once taken, so a later pick cannot spend
    // itself on ops that are already stranded.
    try std.testing.expect(stuck_io.hasPendingOp(.accept));
    try std.testing.expect(!stuck_io.hasPendingOp(.recv));
    try std.testing.expectEqual(@as(u32, 1), stuck_io.dropPendingOps(.accept));
    try std.testing.expect(!stuck_io.hasPendingOp(.accept));
    stuck_io.listenClose(stuck_listener);
    try std.testing.expectError(error.Deadlock, stuck_io.run());
    try std.testing.expect(stuck.outcome == null);

    // And dropping what is not armed is a no-op that says so, so a
    // scenario can tell "I dropped it" from "there was nothing to drop".
    try std.testing.expectEqual(@as(u32, 0), stuck_io.dropPendingOps(.recv));
}

const StrandedTimer = struct {
    io: *SimIo,
    completion: SimIo.Completion = .{},
    fired: bool = false,

    fn onTimer(self: *StrandedTimer, result: Io.TimerError!void) void {
        result catch return;
        self.fired = true;
    }
};

// #206, and now #226's other half: what a stranded timer costs a process
// with no watchdog under it.
//
// `Server.onDrainStuck` is a timer. A backend that strands timers strands
// that one too, so nothing is left to notice and the run ends in the
// simulator's deadlock — a hung process, from outside — rather than in a
// diagnostic. This is the *unwatched* case, kept because it is the
// baseline the watchdog is measured against; the test below arms one and
// gets an answer instead.
test "simio: a stranded timer has nothing left to report it" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{
        .seed = 17,
        // The deadlock is the assertion; its forensics are noise here.
        .dump_on_deadlock = false,
    });

    var watchdog: StrandedTimer = .{ .io = &sim_io };
    sim_io.timerStart(
        &watchdog.completion,
        std.time.ns_per_s,
        StrandedTimer,
        &watchdog,
        StrandedTimer.onTimer,
    );
    try std.testing.expectEqual(@as(u32, 1), sim_io.dropPendingOps(.timer));

    try std.testing.expectError(error.Deadlock, sim_io.run());
    // Stated as an assertion rather than left implicit: the watchdog
    // never ran, so whatever it was watching went unreported.
    try std.testing.expect(!watchdog.fired);
    try std.testing.expectEqual(@as(?u8, null), sim_io.abortedWith());
}

const LatchedCancel = struct {
    timer: SimIo.Completion = .{},
    cancel: SimIo.Completion = .{},
    timer_delivered: bool = false,
    cancel_delivered: bool = false,

    fn onTimer(self: *LatchedCancel, result: Io.TimerError!void) void {
        result catch {};
        self.timer_delivered = true;
    }

    fn onCancel(self: *LatchedCancel) void {
        self.cancel_delivered = true;
    }
};

// #206's second strand, pinned: `armDropNext` waits for an op that is in
// no table yet — the cancel a teardown arms once the drain is already
// under way — where `dropPendingOps` can only take what is armed now.
//
// The end state is what makes it the #203 shape. The cancel never lands,
// so the caller's armed set never empties and its slot is never released;
// the timer it was cancelling completes on its own schedule, so nothing
// about the run *looks* stuck from the inside. Only a backstop that
// notices the drain never finished can report it.
test "simio: a latched cancel is stranded when it is finally submitted" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{
        .seed = 23,
        // The deadlock is the assertion; its forensics are noise here.
        .dump_on_deadlock = false,
    });

    var state: LatchedCancel = .{};
    sim_io.timerStart(
        &state.timer,
        std.time.ns_per_ms,
        LatchedCancel,
        &state,
        LatchedCancel.onTimer,
    );
    // Armed while the only pending op is one the latch is not waiting for:
    // nothing is taken until the cancel below is submitted.
    sim_io.armDropNext(&[_]SimIo.OpKind{ .timer_cancel, .connect_cancel });
    try std.testing.expectEqual(@as(?SimIo.OpKind, null), sim_io.droppedNextOp());

    sim_io.timerCancel(&state.timer, &state.cancel, LatchedCancel, &state, LatchedCancel.onCancel);
    try std.testing.expectEqual(@as(?SimIo.OpKind, .timer_cancel), sim_io.droppedNextOp());

    try std.testing.expectError(error.Deadlock, sim_io.run());
    // The cancel never delivered, so whoever armed it still counts it as
    // in flight — and the timer it named ran to completion instead of
    // being cancelled, which is why nothing else looks wrong.
    try std.testing.expect(!state.cancel_delivered);
    try std.testing.expect(state.timer_delivered);
}

// #226: the same stranded timer, with the watchdog armed.
//
// `alarmStart` is not an op. Production arms `alarm(2)` and the kernel
// raises SIGALRM whatever the process is doing; here the run loop compares
// the virtual clock against a deadline no completion carries. Either way
// the property is the one the timers cannot have: it happens even when
// nothing else can.
//
// So the run that deadlocked above ends in a give-up carrying the code it
// was armed with. That is the whole of #226 in two assertions — and the
// sweep pays for it in `sim/Harness.zig`, where `.timer` went back into
// the strand draw and two seeds per 4096 that used to fail with
// `error.Deadlock` now report instead.
test "simio: an armed watchdog answers where a stranded timer cannot" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{ .seed = 17 });

    var watchdog: StrandedTimer = .{ .io = &sim_io };
    sim_io.timerStart(
        &watchdog.completion,
        std.time.ns_per_s,
        StrandedTimer,
        &watchdog,
        StrandedTimer.onTimer,
    );
    try std.testing.expectEqual(@as(u32, 1), sim_io.dropPendingOps(.timer));
    // Past the stranded timer's own deadline, so what fires is the alarm
    // and not some artefact of the clock stopping short of it.
    sim_io.alarmStart(2 * std.time.ns_per_s, 5, .drain_stalled);

    try sim_io.run();
    try std.testing.expect(sim_io.alarmFired());
    try std.testing.expectEqual(@as(?u8, 5), sim_io.abortedWith());
    // The timer it was watching still never delivered: the watchdog
    // reports the silence, it does not break it.
    try std.testing.expect(!watchdog.fired);
}

// #202: some bounds are measured in hours against scenarios that run for
// a virtual second. ZevIo has no counterpart and needs none — this is
// scenario control like `injectLogWriteError`, not a seam decl.
test "simio: a wall-clock step leaves the monotonic clock alone" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{ .seed = 13 });
    const mono_before = sim_io.nowNs();
    const wall_before = sim_io.nowWallNs();

    const step_ns: u64 = 6 * 60 * 60 * std.time.ns_per_s;
    sim_io.advanceWallClock(step_ns);

    // The asymmetry is the point: moving the monotonic clock instead
    // would fire every armed deadline at once, which is a different
    // scenario and not a useful one.
    try std.testing.expectEqual(mono_before, sim_io.nowNs());
    try std.testing.expectEqual(wall_before + step_ns, sim_io.nowWallNs());

    // Steps accumulate rather than replace, so a scenario can cross a
    // bound twice.
    sim_io.advanceWallClock(step_ns);
    try std.testing.expectEqual(wall_before + 2 * step_ns, sim_io.nowWallNs());
    try std.testing.expectEqual(mono_before, sim_io.nowNs());
}

test "simio: one seed replays one key stream, and a different seed does not" {
    // The §9 property TLS rides on: a seeded run's handshake is byte-exact,
    // which is only true if the key material replays with everything else.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var first: SimIo = undefined;
    var again: SimIo = undefined;
    var other: SimIo = undefined;
    try first.init(arena, .{ .seed = 42 });
    try again.init(arena, .{ .seed = 42 });
    try other.init(arena, .{ .seed = 43 });

    var first_bytes: [64]u8 = undefined;
    var again_bytes: [64]u8 = undefined;
    var other_bytes: [64]u8 = undefined;
    first.fillRandom(&first_bytes);
    again.fillRandom(&again_bytes);
    other.fillRandom(&other_bytes);

    try std.testing.expectEqualSlices(u8, &first_bytes, &again_bytes);
    try std.testing.expect(!std.mem.eql(u8, &first_bytes, &other_bytes));
}

test "simio: drawing key material does not move the adversary's stream" {
    // Why `key_prng` is its own stream: if TLS drew from `prng`, adding one
    // handshake would re-roll every later scheduling decision in the
    // scenario — silently re-rolling the sweep's non-TLS coverage while the
    // sweep still reported green.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var undrawn: SimIo = undefined;
    var drawn: SimIo = undefined;
    try undrawn.init(arena, .{ .seed = 11 });
    try drawn.init(arena, .{ .seed = 11 });

    var key_bytes: [32]u8 = undefined;
    drawn.fillRandom(&key_bytes);

    try std.testing.expectEqual(
        undrawn.prng.random().int(u64),
        drawn.prng.random().int(u64),
    );
}

/// The §4 contract a head-read verdict rests on (#247): a read-half
/// shutdown forces an armed recv to completion **and leaves the socket
/// writable**.
///
/// Both halves matter and neither is obvious. Answering `408` to a client
/// that stopped mid-head means writing on the very socket a recv is armed
/// on, and §5 never cancels a data op — it forces one. `.both` would
/// force it and take the write half with it, which is the one thing the
/// verdict cannot afford; `.write` leaves the recv armed forever. So the
/// whole feature turns on a variant that does exactly one of the two, and
/// on both backends agreeing about it.
///
/// Asked of the kernel rather than reasoned about: on io_uring the armed
/// recv completes `EndOfStream`, which is the shape `SimIo` already
/// modelled for a FIN.
pub fn runReadShutdownContract(comptime IoType: type, io: *IoType) !void {
    const Contract = GroupContract(IoType);
    var c: Contract = .{ .io = io };
    const listener = try io.listen(&.{ .ip = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0") }, null);
    defer io.listenClose(listener);
    const client, const server = try c.pair(listener);
    defer io.closeNow(client);
    defer io.closeNow(server);

    // Armed with the peer silent, so nothing but the shutdown can end it.
    var buffer: [64]u8 = undefined;
    var recv_outcome: ?Io.RecvError!u32 = null;
    var recv_completion: IoType.Completion = .{};
    io.recv(client, &buffer, &recv_completion, @TypeOf(recv_outcome), &recv_outcome, (struct {
        fn onRecv(state: *?Io.RecvError!u32, result: Io.RecvError!u32) void {
            state.* = result;
        }
    }).onRecv);

    io.shutdown(client, .read);
    try io.run();

    const recv_result = recv_outcome orelse return error.RecvNeverCompleted;
    try std.testing.expectError(error.EndOfStream, recv_result);

    // And the half the verdict answers through is still open. Without
    // this the first half would be satisfied by `.both`, which is the
    // variant #247 could not use.
    var send_outcome: ?Io.SendError!u32 = null;
    var send_completion: IoType.Completion = .{};
    const payload = "still-writable";
    io.send(client, payload, &send_completion, @TypeOf(send_outcome), &send_outcome, (struct {
        fn onSend(state: *?Io.SendError!u32, result: Io.SendError!u32) void {
            state.* = result;
        }
    }).onSend);
    try io.run();
    const sent = try (send_outcome orelse return error.SendNeverCompleted);
    try std.testing.expect(sent >= 1);
    try std.testing.expect(sent <= payload.len);
}

test "contract: a read-half shutdown forces an armed recv on SimIo" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();

    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{ .seed = 247 });
    try runReadShutdownContract(SimIo, &sim_io);
}

/// The datagram contract (#449), one story over any backend: a client
/// sends `datagram_count` distinct datagrams, the server echoes each to
/// whoever sent it, and the client counts what came back. The server's
/// last armed receive is then cancelled, which is how a drain closes a
/// datagram socket, and both sockets close. Without an adversary every
/// datagram must make the round trip whole.
pub fn DatagramScenario(comptime IoType: type) type {
    Io.assertIoInterface(IoType);
    return struct {
        io: *IoType,
        server: IoType.UdpSocket = undefined,
        client: IoType.UdpSocket = undefined,
        server_address: std.Io.net.IpAddress = undefined,
        server_recv: IoType.DatagramCompletion = .{},
        server_send: IoType.DatagramCompletion = .{},
        client_recv: IoType.DatagramCompletion = .{},
        client_send: IoType.DatagramCompletion = .{},
        cancel_completion: IoType.Completion = .{},
        server_buffer: [256]u8 = undefined,
        client_buffer: [256]u8 = undefined,
        echo: [256]u8 = undefined,
        echo_len: u32 = 0,
        echo_peer: std.Io.net.IpAddress = undefined,
        sent: u8 = 0,
        echoed: u8 = 0,
        received: u8 = 0,
        mismatched: u8 = 0,
        server_canceled: bool = false,
        cancel_issued: bool = false,
        cancel_done: bool = false,
        closed: bool = false,

        const Self = @This();
        const datagram_count: u8 = 8;

        fn payload(index: u8, out: *[16]u8) []const u8 {
            return std.fmt.bufPrint(out, "datagram-{d:0>2}", .{index}) catch unreachable;
        }

        pub fn start(scenario: *Self, address: std.Io.net.IpAddress) !void {
            scenario.server = try scenario.io.udpBind(address);
            scenario.server_address = scenario.io.udpAddress(scenario.server);
            assert(scenario.server_address.getPort() != 0);
            scenario.client = try scenario.io.udpBind(address);
            scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
            scenario.io.recvFrom(scenario.client, &scenario.client_buffer, &scenario.client_recv, Self, scenario, onClientRecv);
            scenario.sendNext();
        }

        fn sendNext(scenario: *Self) void {
            assert(scenario.sent < datagram_count);
            var bytes: [16]u8 = undefined;
            const token = payload(scenario.sent, &bytes);
            @memcpy(scenario.echo[0..token.len], token);
            scenario.io.sendTo(scenario.client, scenario.echo[0..token.len], 0, &scenario.server_address, &scenario.client_send, Self, scenario, onClientSent);
        }

        fn onClientSent(scenario: *Self, result: Io.SendToError!u32) void {
            const sent = result catch unreachable;
            assert(sent == "datagram-00".len);
            scenario.sent += 1;
            scenario.maybeSendNext();
            scenario.maybeCancelServer();
        }

        /// The next datagram is owed once the last one has both finished
        /// sending and come back: its send's completion and its echo are
        /// not ordered, so both callbacks ask, and the second sends. Until
        /// then the send cell may still be armed.
        fn maybeSendNext(scenario: *Self) void {
            // Neither event runs more than one datagram ahead of the other.
            assert(scenario.sent <= scenario.received + 1);
            assert(scenario.received <= scenario.sent + 1);
            if (scenario.sent == datagram_count) return;
            if (scenario.received != scenario.sent) return;
            scenario.sendNext();
        }

        fn onServerRecv(scenario: *Self, result: Io.RecvFromError!Io.Datagram) void {
            const datagram = result catch |err| {
                assert(err == error.Canceled);
                scenario.server_canceled = true;
                return scenario.maybeClose();
            };
            assert(datagram.len < scenario.server_buffer.len);
            scenario.echo_len = datagram.len;
            scenario.echo_peer = datagram.peer;
            scenario.io.sendTo(scenario.server, scenario.server_buffer[0..datagram.len], 0, &scenario.echo_peer, &scenario.server_send, Self, scenario, onEchoed);
        }

        fn onEchoed(scenario: *Self, result: Io.SendToError!u32) void {
            const sent = result catch unreachable;
            assert(sent == scenario.echo_len);
            scenario.echoed += 1;
            scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
            scenario.maybeCancelServer();
        }

        fn onClientRecv(scenario: *Self, result: Io.RecvFromError!Io.Datagram) void {
            const datagram = result catch unreachable;
            var bytes: [16]u8 = undefined;
            const expected = payload(scenario.received, &bytes);
            if (!std.mem.eql(u8, scenario.client_buffer[0..datagram.len], expected)) scenario.mismatched += 1;
            scenario.received += 1;
            if (scenario.received < datagram_count) {
                scenario.maybeSendNext();
                scenario.io.recvFrom(scenario.client, &scenario.client_buffer, &scenario.client_recv, Self, scenario, onClientRecv);
                return;
            }
            scenario.maybeCancelServer();
        }

        /// Once every echo is back, the server's last echo has been sent,
        /// and the client's last send has completed: then the server's
        /// re-armed receive is the one op left, and a cancel is what ends
        /// it. They can come in any order — a send's completion and its
        /// datagram's arrival at the peer are not ordered — so all three
        /// callbacks ask, and the last issues the cancel.
        fn maybeCancelServer(scenario: *Self) void {
            if (scenario.received < datagram_count) return;
            if (scenario.echoed < datagram_count) return;
            if (scenario.sent < datagram_count) return;
            assert(!scenario.cancel_issued);
            scenario.cancel_issued = true;
            scenario.io.datagramCancel(&scenario.server_recv, &scenario.cancel_completion, Self, scenario, onCancelDone);
        }

        fn onCancelDone(scenario: *Self) void {
            scenario.cancel_done = true;
            scenario.maybeClose();
        }

        /// Once both the forced receive and its cancel have delivered:
        /// only then is nothing armed on either socket.
        fn maybeClose(scenario: *Self) void {
            if (!scenario.server_canceled or !scenario.cancel_done) return;
            assert(!scenario.closed);
            scenario.closed = true;
            scenario.io.udpClose(scenario.server);
            scenario.io.udpClose(scenario.client);
        }

        pub fn verify(scenario: *const Self) !void {
            try std.testing.expectEqual(datagram_count, scenario.sent);
            try std.testing.expectEqual(datagram_count, scenario.echoed);
            try std.testing.expectEqual(datagram_count, scenario.received);
            try std.testing.expectEqual(@as(u8, 0), scenario.mismatched);
            try std.testing.expect(scenario.server_canceled);
            try std.testing.expect(scenario.closed);
        }
    };
}

test "contract: datagram echo on SimIo" {
    var seed: u64 = 1;
    while (seed <= 20) : (seed += 1) {
        var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena_state.deinit();
        var sim_io: SimIo = undefined;
        try sim_io.init(arena_state.allocator(), .{ .seed = seed });
        var scenario: DatagramScenario(SimIo) = .{ .io = &sim_io };
        try scenario.start(try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"));
        try sim_io.run();
        try scenario.verify();
        try std.testing.expect(sim_io.udpFullyReleased());
    }
}

/// One segmented send (UDP GSO) of three datagrams, two of `segment`
/// octets and a shorter last one: the receiver must see three datagrams,
/// in order, each its own slice of what was sent.
pub fn SegmentScenario(comptime IoType: type) type {
    Io.assertIoInterface(IoType);
    return struct {
        io: *IoType,
        server: IoType.UdpSocket = undefined,
        client: IoType.UdpSocket = undefined,
        server_address: std.Io.net.IpAddress = undefined,
        server_recv: IoType.DatagramCompletion = .{},
        client_send: IoType.DatagramCompletion = .{},
        server_buffer: [256]u8 = undefined,
        burst: [2 * segment + tail]u8 = undefined,
        sent: u32 = 0,
        send_done: bool = false,
        received: u8 = 0,
        mismatched: u8 = 0,
        closed: bool = false,

        const Self = @This();
        const segment: u16 = 100;
        const tail: usize = 37;
        const datagram_count: u8 = 3;

        /// False when the backend cannot segment on this socket: nothing
        /// is sent, and the caller skips.
        pub fn start(scenario: *Self, address: std.Io.net.IpAddress) !bool {
            scenario.server = try scenario.io.udpBind(address);
            scenario.server_address = scenario.io.udpAddress(scenario.server);
            scenario.client = try scenario.io.udpBind(address);
            if (scenario.io.udpSegmentsMax(scenario.client) < datagram_count) {
                scenario.io.udpClose(scenario.server);
                scenario.io.udpClose(scenario.client);
                return false;
            }
            for (&scenario.burst, 0..) |*octet, index| octet.* = @intCast(index % 251);
            scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
            scenario.io.sendTo(scenario.client, &scenario.burst, segment, &scenario.server_address, &scenario.client_send, Self, scenario, onSent);
            return true;
        }

        fn onSent(scenario: *Self, result: Io.SendToError!u32) void {
            scenario.sent = result catch unreachable;
            scenario.send_done = true;
            scenario.maybeClose();
        }

        fn onServerRecv(scenario: *Self, result: Io.RecvFromError!Io.Datagram) void {
            const datagram = result catch unreachable;
            const from = @as(usize, scenario.received) * segment;
            const expected = scenario.burst[from..@min(from + segment, scenario.burst.len)];
            if (!std.mem.eql(u8, scenario.server_buffer[0..datagram.len], expected)) scenario.mismatched += 1;
            scenario.received += 1;
            if (scenario.received < datagram_count) {
                scenario.io.recvFrom(scenario.server, &scenario.server_buffer, &scenario.server_recv, Self, scenario, onServerRecv);
                return;
            }
            scenario.maybeClose();
        }

        /// Once the send has delivered and all three datagrams are in:
        /// nothing is armed on either socket.
        fn maybeClose(scenario: *Self) void {
            if (!scenario.send_done or scenario.received < datagram_count) return;
            assert(!scenario.closed);
            scenario.closed = true;
            scenario.io.udpClose(scenario.server);
            scenario.io.udpClose(scenario.client);
        }

        pub fn verify(scenario: *const Self) !void {
            try std.testing.expectEqual(@as(u32, scenario.burst.len), scenario.sent);
            try std.testing.expectEqual(datagram_count, scenario.received);
            try std.testing.expectEqual(@as(u8, 0), scenario.mismatched);
            try std.testing.expect(scenario.closed);
        }
    };
}

test "contract: a segmented send arrives as its datagrams on SimIo" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{ .seed = 7 });
    var scenario: SegmentScenario(SimIo) = .{ .io = &sim_io };
    try std.testing.expect(try scenario.start(try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0")));
    try sim_io.run();
    try scenario.verify();
    try std.testing.expect(sim_io.udpFullyReleased());
}

/// One datagram sent through the simulated network under a given
/// adversary, and what reached the receiver: how many copies, and whether
/// each arrived intact and from where.
const DatagramFate = struct {
    io: *SimIo,
    receiver: SimIo.UdpSocket = undefined,
    recv_completion: SimIo.DatagramCompletion = .{},
    send_completion: SimIo.DatagramCompletion = .{},
    timer_completion: SimIo.Completion = .{},
    cancel_completion: SimIo.Completion = .{},
    buffer: [64]u8 = undefined,
    copies: u8 = 0,
    intact: u8 = 0,
    last_peer_port: u16 = 0,
    done: bool = false,

    const token = "fate-of-one-datagram";

    fn onRecv(fate: *DatagramFate, result: Io.RecvFromError!Io.Datagram) void {
        const datagram = result catch return;
        fate.copies += 1;
        if (std.mem.eql(u8, fate.buffer[0..datagram.len], token)) fate.intact += 1;
        fate.last_peer_port = datagram.peer.getPort();
        fate.io.recvFrom(fate.receiver, &fate.buffer, &fate.recv_completion, DatagramFate, fate, onRecv);
    }

    fn onSent(fate: *DatagramFate, result: Io.SendToError!u32) void {
        assert(!fate.done);
        _ = result catch unreachable;
    }

    fn onTimer(fate: *DatagramFate, result: Io.TimerError!void) void {
        result catch unreachable;
        fate.io.datagramCancel(&fate.recv_completion, &fate.cancel_completion, DatagramFate, fate, onCancel);
    }

    fn onCancel(fate: *DatagramFate) void {
        fate.done = true;
    }
};

fn sendOneDatagram(adversary: SimIo.Adversary, seed: u64) !DatagramFate {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var sim_io: SimIo = undefined;
    try sim_io.init(arena_state.allocator(), .{ .seed = seed, .adversary = adversary });
    var fate: DatagramFate = .{ .io = &sim_io };
    const any = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0");
    fate.receiver = try sim_io.udpBind(any);
    const sender = try sim_io.udpBind(any);
    const to = sim_io.udpAddress(fate.receiver);
    sim_io.recvFrom(fate.receiver, &fate.buffer, &fate.recv_completion, DatagramFate, &fate, DatagramFate.onRecv);
    sim_io.sendTo(sender, DatagramFate.token, 0, &to, &fate.send_completion, DatagramFate, &fate, DatagramFate.onSent);
    // Long past any delay the adversary may add: whatever was coming has
    // landed by then, and the cancel ends the receive left armed.
    sim_io.timerStart(&fate.timer_completion, 50 * std.time.ns_per_ms, DatagramFate, &fate, DatagramFate.onTimer);
    try sim_io.run();
    try std.testing.expect(fate.done);
    sim_io.udpClose(sender);
    sim_io.udpClose(fate.receiver);
    try std.testing.expect(sim_io.udpFullyReleased());
    var result = fate;
    result.io = undefined;
    return result;
}

test "simio: the datagram adversary drops, doubles, corrupts and rebinds" {
    const clean = try sendOneDatagram(.{}, 7);
    try std.testing.expectEqual(@as(u8, 1), clean.copies);
    try std.testing.expectEqual(@as(u8, 1), clean.intact);
    const dropped = try sendOneDatagram(.{ .udp_drop_percent = 100 }, 7);
    try std.testing.expectEqual(@as(u8, 0), dropped.copies);
    const doubled = try sendOneDatagram(.{ .udp_duplicate_percent = 100 }, 7);
    try std.testing.expectEqual(@as(u8, 2), doubled.copies);
    try std.testing.expectEqual(@as(u8, 2), doubled.intact);
    const corrupted = try sendOneDatagram(.{ .udp_corrupt_percent = 100 }, 7);
    try std.testing.expectEqual(@as(u8, 1), corrupted.copies);
    try std.testing.expectEqual(@as(u8, 0), corrupted.intact);
    const rebound = try sendOneDatagram(.{ .udp_rebind_percent = 100 }, 7);
    try std.testing.expectEqual(@as(u8, 1), rebound.copies);
    try std.testing.expect(rebound.last_peer_port != clean.last_peer_port);
}

// The generic scenarios on ZevIo, and the arms only a real kernel can pin.
test {
    _ = @import("zev_contract_test.zig");
}
