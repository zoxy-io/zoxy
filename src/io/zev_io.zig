//! The Io seam's contract over zev's loop (DESIGN.md §4), generic over
//! zev's backend: `production.zig` names the shipped instance, over
//! io_uring on Linux and kqueue for macOS development, and tests run it
//! over `zev.Simulator` too (#509). It replaced the libxev fork's `XevIo`
//! with the contract unchanged, after an A/B on the bench host found no
//! regression (zoxy-io/zev#2; it rules out a large one, not a small one),
//! so nothing above `src/io/` changed.
//!
//! Each `Completion` the data path embeds is a small zev owner: one op
//! cell, one timer and one post. What the seam's shape still asks for that
//! zev no longer needs is synthesized here, never in the data path:
//!
//!   - a timer cancel is a synchronous `timerStop`; the timer's `Canceled`
//!     and the cancel's own callback are posted to the next tick, so both
//!     still arrive exactly once and never inline;
//!   - a connect or datagram cancel is zev's own cancel (one call, the
//!     target delivers once), and the cancel completion's callback is a
//!     post;
//!   - `close` is synchronous and its callback a post.
//!
//! Process-level calls that have nothing to do with the loop — fd limits,
//! the log sink, the alarm watchdog, entropy, the wall clock — come from
//! `process.zig` on a real backend, and from the simulated twin
//! (`sim_process.zig`) over zev's simulator.

const builtin = @import("builtin");
const std = @import("std");
const zev = @import("zev");

const constants = @import("../constants.zig");
const Io = @import("io.zig");
const process = @import("process.zig");
const sim_process = @import("sim_process.zig");

const assert = std.debug.assert;
const posix = std.posix;

/// The Io seam over one of zev's backends: `zev.Platform` in production
/// (`production.zig`), or `zev.Simulator` under test (§9). The backend
/// also picks the process: over the simulator, entropy, the wall clock,
/// signals, the alarm, `abort`, the log sink and unix paths go to the
/// simulated twin (`sim_process.zig`); otherwise to `process.zig`.
pub fn ZevIoOver(comptime Backend: type) type {
    return struct {
        const ZevIo = @This();
        const Loop = zev.Loop(Backend);
        /// Over zev's simulator the process is simulated too.
        const simulated = Backend == zev.Simulator;
        pub const SimProcess = sim_process.SimProcess(Loop);
        /// The seam's op kinds, as the census counts and a strand names them.
        pub const OpKind = sim_process.OpKind;

        loop: Loop,
        arena: std.mem.Allocator,
        listeners: []ListenerEntry,
        listeners_count: u16,
        log_sink_fd: posix.fd_t,
        log_sink_path: ?[]const u8,
        /// The classified cause of the op just delivered, or of the synchronous
        /// call that just failed (§8).
        last_pressure: Io.Pressure,
        group_bytes: u32,
        notifier: Loop.Notifier,
        signal_cell: SignalCell,
        signal_mask: std.atomic.Value(u8),
        signal_callback: ?*const fn (?*anyopaque, Io.Signal) void,
        signal_userdata: ?*anyopaque,
        /// The simulated process twin; nothing on a real backend.
        sim: if (simulated) SimProcess else void,

        pub const log_sink_stdout = process.log_sink_stdout;
        pub const FdLimit = process.FdLimit;
        pub const fdLimit = process.fdLimit;
        pub const ensureFdBudget = process.ensureFdBudget;
        pub const refuseLoop = process.refuseLoop;
        pub const openLogSink = process.openLogSink;
        pub const closeLogSink = process.closeLogSink;
        pub const fileTypeAt = process.fileTypeAt;
        pub const boundPort = process.boundPort;

        const listener_none: u16 = std.math.maxInt(u16);
        /// Every signal bit `signalBit` can set.
        const signal_bits_all: u8 = (1 << @typeInfo(Io.Signal).@"enum".field_names.len) - 1;

        pub const Socket = zev.Socket;
        pub const UdpSocket = zev.UdpSocket;

        pub const Listener = struct {
            index: u16,
        };

        /// One seam completion: a zev owner with the cells any one seam op needs.
        /// The data path uses each completion for one kind of op at a time, so
        /// what only one kind needs shares `use`.
        pub const Completion = struct {
            owner: Loop.Owner = .{},
            op: Loop.Op = .{},
            timer: Loop.Timer = .{},
            post: Loop.Post = .{},
            /// The seam caller's userdata, type-erased.
            context: ?*anyopaque = null,
            io: ?*ZevIo = null,
            use: Use = .{ .idle = {} },

            const Use = union {
                idle: void,
                /// A dial's destination in zev's form, which must outlive the op.
                dial: zev.Address,
                /// The listener an armed accept belongs to.
                listener: u16,
                /// A cancelled timer's `Canceled`, posted: the callback is comptime
                /// at the arm, so it is kept here for the post to call.
                canceled: *const fn (*Completion) void,
            };

            /// Nothing of this completion is in the loop: a cell its owner may
            /// reuse.
            pub fn idle(completion: *const Completion) bool {
                if (completion.op.armed()) return false;
                if (completion.timer.armed()) return false;
                return !completion.post.queued();
            }
        };

        pub const DatagramCompletion = struct {
            owner: Loop.Owner = .{},
            datagram: Loop.DatagramOp = .{},
            context: ?*anyopaque = null,
            io: ?*ZevIo = null,
        };

        const ListenerEntry = struct {
            listener: zev.Listener,
            address: Io.Address,
            armed_accept: ?*Completion,
            open: bool,
            /// `listenClose` asked for the close while an accept was armed: the
            /// accept's delivery finishes it, so the descriptor is never closed
            /// under an op the ring has not consumed.
            closing: bool,
        };

        /// The signal wait's own owner: one waiter, re-armed after every wake.
        const SignalCell = struct {
            owner: Loop.Owner = .{},
            wait: Loop.Op = .{},
            io: *ZevIo,
        };

        /// The parameters `app.zig` and the tests construct the backend with.
        pub fn init(
            io: *ZevIo,
            arena: std.mem.Allocator,
            cq_entries: u32,
            configured_listeners: u32,
            buffer_group_count: u32,
            buffer_group_bytes: u32,
            log_sink_fd: posix.fd_t,
            log_sink_path: ?[]const u8,
        ) !void {
            // A real backend takes no options; the simulator must be given its own.
            comptime assert(@sizeOf(Backend.Options) == 0);
            return io.initOn(arena, cq_entries, configured_listeners, buffer_group_count, buffer_group_bytes, log_sink_fd, log_sink_path, .{});
        }

        /// `init` with the backend's own options: the simulator's seed, tables
        /// and faults. A real backend takes none.
        pub fn initOn(
            io: *ZevIo,
            arena: std.mem.Allocator,
            cq_entries: u32,
            configured_listeners: u32,
            buffer_group_count: u32,
            buffer_group_bytes: u32,
            log_sink_fd: posix.fd_t,
            log_sink_path: ?[]const u8,
            backend_options: Backend.Options,
        ) !void {
            assert(configured_listeners <= std.math.maxInt(u16) - constants.admin_listeners);
            assert(log_sink_fd >= 0);
            assert((log_sink_path != null) == (log_sink_fd != log_sink_stdout));
            assert(buffer_group_count <= constants.buffer_group_entries_max);
            assert(buffer_group_bytes >= 1);
            assert(cq_entries <= constants.completion_queue_entries_max);
            // Zero asks for the ring's own default: as deep as its submission queue.
            const completion_entries = if (cq_entries == 0) constants.ring_entries else cq_entries;
            // zev bounds armed ops and cancels by their *sum*, and every one of
            // each is an op the seam's closed form already charges (timers, which
            // it also charges, cost zev no completion). So the sum is the seam's
            // own `cq_entries`, and the split below is only a partition: the
            // asserted sum keeps it safe whatever the traffic's mix.
            const cancels = @max(@divFloor(completion_entries, 4), 1);
            io.* = .{
                .loop = undefined,
                .arena = arena,
                .listeners = try arena.alloc(ListenerEntry, configured_listeners + constants.admin_listeners),
                .listeners_count = 0,
                .log_sink_fd = log_sink_fd,
                .log_sink_path = log_sink_path,
                .last_pressure = Io.Pressure.none,
                .group_bytes = buffer_group_bytes,
                .notifier = .{},
                .signal_cell = .{ .io = io },
                .signal_mask = std.atomic.Value(u8).init(0),
                .signal_callback = null,
                .signal_userdata = null,
                .sim = if (simulated) undefined else {},
            };
            try io.loop.init(arena, .{
                .ops_max = completion_entries - cancels,
                .cancels_max = cancels,
                // The seam's timers, and over the simulator the twin's own.
                .timers_max = completion_entries + if (simulated) sim_process.timers_max else 0,
                .submission_entries = constants.ring_entries,
                .buffer_count = @intCast(buffer_group_count),
                .buffer_bytes = buffer_group_bytes,
                .backend = backend_options,
            });
            assert(Loop.completionEntries(completion_entries - cancels, cancels) == completion_entries);
            errdefer io.loop.deinit(arena);
            try io.loop.notifierInit(&io.notifier);
            errdefer io.loop.notifierDeinit(&io.notifier);
            if (comptime simulated) {
                try io.sim.init(&io.loop, .{ .context = io, .deliver = deliverSimulatedSignal });
            }
            assert(io.listeners.len >= 1);
        }

        /// How zoxy's tests and its harness build the simulated seam (#509,
        /// X4): the simulator's tables as wide as any of them needs, as
        /// the retired SimIo's were, so a scenario names only its seed and
        /// its faults.
        pub const SimOptions = struct {
            seed: u64,
            faults: zev.Simulator.Faults = zev.Simulator.Faults.none,
            /// The provided-buffer group `recvGroup` selects from: one buffer
            /// per possible socket by default, production-sized, so no
            /// scenario sheds unless it asks to.
            buffer_group_count: u32 = sim_sockets_max,
            buffer_group_bytes: u32 = constants.head_buffer_bytes_default,
            /// A socket's receive buffer: the most one receive can deliver,
            /// however much the peer wrote.
            socket_buffer_bytes: u32 = 4096,
            /// Listeners besides the admin one.
            listeners: u32 = 16,
            /// Print the counters when a caller gives up (§8). Gates that
            /// provoke that path on purpose turn it off.
            dump_on_abort: bool = true,
            /// How long each access-log write takes to complete (§8): a sink
            /// that has fallen behind.
            log_write_stall_ns: u64 = 0,
        };

        /// The retired SimIo's widths: stream sockets, and the datagram
        /// sockets QUIC,
        /// DNS and their peers bind, each with a queue of datagrams.
        pub const sim_sockets_max: u16 = 1024;
        pub const sim_udp_sockets_max: u8 = 64;
        pub const sim_datagrams_max: u16 = 32;
        pub const sim_datagram_bytes_max: u16 = 2048;
        pub const sim_sink_bytes_max: u32 = 1024 * 1024;
        /// The largest datagram a simulated network carries: what a test's
        /// peer (`testing.Nameserver`) sizes its buffer by. Only the
        /// simulator has one to name.
        pub const datagram_bytes_max: u32 = if (simulated)
            sim_datagram_bytes_max
        else
            @compileError("zev_io: datagram_bytes_max is the simulated network's");
        /// Completions in flight at once: zev's ops and cancels together.
        const sim_completion_entries: u32 = 16 * 1024;
        /// The sink is a virtual file at a path that names nothing on disk,
        /// so `logReopen` runs the file arm.
        const sim_log_sink_fd: posix.fd_t = 3;
        pub const sim_log_sink_path = "/sim/access.log";

        pub fn initSim(io: *ZevIo, arena: std.mem.Allocator, options: SimOptions) !void {
            comptime assert(simulated);
            assert(options.listeners + constants.admin_listeners <= std.math.maxInt(u8));
            try io.initOn(arena, sim_completion_entries, options.listeners, options.buffer_group_count, options.buffer_group_bytes, sim_log_sink_fd, sim_log_sink_path, .{
                .seed = options.seed,
                .sockets_max = sim_sockets_max,
                .listeners_max = @intCast(options.listeners + constants.admin_listeners),
                .udp_sockets_max = sim_udp_sockets_max,
                .socket_buffer_bytes = options.socket_buffer_bytes,
                .datagrams_max = sim_datagrams_max,
                .datagram_bytes_max = sim_datagram_bytes_max,
                .files_max = 1,
                .file_bytes_max = sim_sink_bytes_max,
                .notifiers_max = 1,
                .faults = options.faults,
            });
            io.sim.dump_on_abort = options.dump_on_abort;
            if (options.log_write_stall_ns != 0) io.loop.backend.stallWrites(io.sim.sink_file, options.log_write_stall_ns);
            assert(!io.loop.hasWork());
        }

        /// The simulated twin's handle, for a scenario to drive and read.
        pub fn simProcess(io: *ZevIo) *SimProcess {
            comptime assert(simulated);
            assert(io.sim.loop == &io.loop);
            return &io.sim;
        }

        // --- Over the simulator: the trace, the census and strands (X3) -------

        /// Every delivery and every step of the twin, in one word: two runs
        /// of a seed must agree on it.
        pub fn traceHash(io: *const ZevIo) u64 {
            comptime assert(simulated);
            return io.sim.trace.hash;
        }

        // Faults a scenario aims at one op, named by the cause the seam
        // reports for them (§8): the simulator fails the op with an errno
        // of that class, so `notePressure`'s own mapping is what turns it
        // back into the cause.

        /// The next dial to `address` fails, under `cause`.
        pub fn failNextDial(io: *ZevIo, address: *const Io.Address, cause: Io.Pressure.Cause) void {
            comptime assert(simulated);
            assert(io.sim.loop == &io.loop);
            io.loop.backend.failNextDial(&zevAddress(address), causeErrno(cause));
        }

        /// Every dial to `address` hangs until cancelled, whether or not
        /// anything listens there.
        pub fn blackHole(io: *ZevIo, address: *const Io.Address) void {
            comptime assert(simulated);
            assert(io.sim.loop == &io.loop);
            io.loop.backend.blackHole(&zevAddress(address));
        }

        /// The next accept on `listener` that finds a connection fails,
        /// under `cause`; the connection waits for the next accept.
        pub fn failNextAccept(io: *ZevIo, listener: Listener, cause: Io.Pressure.Cause) void {
            comptime assert(simulated);
            assert(listener.index < io.listeners_count);
            io.loop.backend.failNextAccept(io.listeners[listener.index].listener, causeErrno(cause));
        }

        /// The next `setNodelay` or `setLingerRst` fails, under `cause`.
        pub fn failNextSetOption(io: *ZevIo, cause: Io.Pressure.Cause) void {
            comptime assert(simulated);
            assert(io.sim.loop == &io.loop);
            io.loop.backend.failNextSetOption(causeErrno(cause));
        }

        /// The next receive or send on `socket` fails, under `cause`.
        pub fn failNextTransfer(io: *ZevIo, socket: Socket, cause: Io.Pressure.Cause) void {
            comptime assert(simulated);
            assert(io.sim.loop == &io.loop);
            io.loop.backend.failNextTransfer(socket, causeErrno(cause));
        }

        /// An errno the simulator classes as `cause`, so the delivery's
        /// pressure reads back as it.
        pub fn causeErrno(cause: Io.Pressure.Cause) zev.Simulator.Errno {
            comptime assert(simulated);
            return switch (cause) {
                .out_of_buffers => .no_buffers,
                .out_of_memory => .out_of_memory,
                .fd_limit => .fd_limit,
                .address_unavailable => .address_unavailable,
                .other => .invalid,
            };
        }

        fn zevAddress(address: *const Io.Address) zev.Address {
            return switch (address.*) {
                .ip => |ip| .{ .ip = ip },
                .unix => |path| .{ .unix = path },
            };
        }

        /// The socket at the other end of a connection a scenario holds one
        /// end of: how a test aims a fault at the proxy's side of it.
        pub fn peerSocket(io: *const ZevIo, socket: Socket) ?Socket {
            comptime assert(simulated);
            assert(io.loop.backend.openSockets() >= 1);
            return io.loop.backend.peerSocket(socket);
        }

        /// Every stream socket a scenario opened is closed again.
        pub fn socketsReleased(io: *const ZevIo) bool {
            comptime assert(simulated);
            assert(io.loop.backend.openSockets() <= sim_sockets_max);
            return io.loop.backend.openSockets() == 0;
        }

        /// Every provided buffer a scenario took is back in the group.
        pub fn groupReleased(io: *const ZevIo) bool {
            comptime assert(simulated);
            assert(io.loop.backend.buffer_free_len <= io.loop.bufferCount());
            return io.loop.backend.buffer_free_len == io.loop.bufferCount();
        }

        /// Every datagram socket a scenario bound is closed again.
        pub fn udpReleased(io: *const ZevIo) bool {
            comptime assert(simulated);
            assert(io.loop.backend.openUdpSockets() <= sim_udp_sockets_max);
            return io.loop.backend.openUdpSockets() == 0;
        }

        /// Deliveries so far of one seam op kind, for the census.
        pub fn deliveredCount(io: *const ZevIo, kind: sim_process.OpKind) u64 {
            comptime assert(simulated);
            return io.sim.trace.deliveredCount(kind);
        }

        /// Strand every armed seam op of `kind`: armed for good, never
        /// delivered, as a loop that has stopped delivering leaves them.
        /// Timers are the seam's own, the twin's alarm and signals spared:
        /// a stranded one is left idle in zev, so it could be armed again,
        /// which the retired SimIo's could not, but its callback never comes
        /// to do so.
        /// The rest are zev's simulator's to take. A cancel's or a close's
        /// callback is a post, out of reach once queued: only `strandNext`
        /// takes one, and naming one here is a mistake. Returns how many.
        pub fn strandPending(io: *ZevIo, kind: sim_process.OpKind) u32 {
            comptime assert(simulated);
            // A post is out of reach: asking for one is a mistake, not a miss.
            assert(kind == .timer or kind.backendKind() != null);
            const taken = if (kind == .timer)
                io.strandTimers()
            else
                io.loop.backend.strandPending(kind.backendKind().?);
            io.sim.strands_taken += taken;
            io.sim.trace.mix(0x5354_5244 ^ (@as(u64, @backingInt(kind)) << 32) ^ taken);
            assert(!io.hasPending(kind));
            return taken;
        }

        /// Strand the next seam op submitted of any kind in `kinds`, and only
        /// that one; `strandedNext` says which it took.
        pub fn strandNext(io: *ZevIo, kinds: std.EnumSet(sim_process.OpKind)) void {
            comptime assert(simulated);
            assert(kinds.count() >= 1);
            assert(!kinds.contains(.close));
            assert(!kinds.contains(.none));
            assert(io.sim.strand_next.count() == 0);
            io.sim.strand_next = kinds;
            io.sim.stranded_next = null;
            io.sim.trace.mix(0x4e45_5854 ^ @as(u64, kinds.bits.mask));
        }

        pub fn strandedNext(io: *const ZevIo) ?sim_process.OpKind {
            comptime assert(simulated);
            return io.sim.stranded_next;
        }

        /// Whether a seam op of `kind` is armed and may still deliver.
        pub fn hasPending(io: *ZevIo, kind: sim_process.OpKind) bool {
            comptime assert(simulated);
            assert(io.sim.loop == &io.loop);
            if (kind == .timer) return io.seamTimer() != null;
            const backend_kind = kind.backendKind() orelse return false;
            return io.loop.backend.hasPending(backend_kind);
        }

        /// Stop every armed seam timer without delivering it: the cell is
        /// left idle in zev, and a cancel of it delivers only its own
        /// callback, as a cancel of a lost op does. zev's timers never reach
        /// the backend, so this is the seam's to do.
        fn strandTimers(io: *ZevIo) u32 {
            var taken: u32 = 0;
            // Bounded by the heap: each pass stops one timer, and stopping
            // re-sifts it, so the search starts again.
            while (io.seamTimer()) |timer| : (taken += 1) {
                assert(taken < io.loop.timers.capacity());
                const cell: *Completion = @fieldParentPtr("timer", timer);
                io.loop.timerStop(Completion, .timer, cell);
                assert(!cell.timer.armed());
            }
            return taken;
        }

        /// An armed seam timer in the loop's heap, if any: every timer there
        /// that is not the twin's is a `Completion`'s.
        fn seamTimer(io: *ZevIo) ?*Loop.Timer {
            assert(io.loop.timers.count <= io.loop.timers.capacity());
            for (io.loop.timers.nodes[0..io.loop.timers.count]) |timer| {
                assert(timer.armed());
                if (!io.sim.ownsTimer(timer)) return timer;
            }
            return null;
        }

        /// A scheduled signal comes due: delivered as a real handler would.
        fn deliverSimulatedSignal(context: *anyopaque, signal: Io.Signal) void {
            const io: *ZevIo = @ptrCast(@alignCast(context));
            assert(io.sim.loop == &io.loop);
            io.notifySignalFromHandler(signal);
        }

        /// After a drain: every listener still open is closed, and an armed signal
        /// wait is cancelled and its delivery taken, so nothing is left in flight.
        pub fn deinit(io: *ZevIo) void {
            assert(io.listeners_count <= io.listeners.len);
            if (comptime simulated) {
                // After an abort a real process is gone with its ops armed;
                // a simulated one leaves them to its arena, which owns every
                // byte the loop and the simulator hold.
                if (io.sim.aborted_with != null) return;
                // Stranded ops stay armed for good, and leave the same: an op
                // in flight beside the signal wait is one of them.
                const waiting: u32 = @intFromBool(io.signal_cell.wait.armed());
                if (io.sim.strands_taken != 0 and io.loop.ops_in_flight > waiting) return;
            }
            for (io.listeners[0..io.listeners_count]) |*entry| {
                if (!entry.open) continue;
                assert(entry.armed_accept == null);
                io.finishListenClose(entry);
            }
            // Before the drain below: an armed alarm would keep it busy until it fired.
            if (comptime simulated) io.sim.deinit();
            if (io.signal_cell.wait.armed()) {
                io.signal_callback = null;
                io.loop.cancel(SignalCell, .wait, &io.signal_cell);
                var ticks: u32 = 0;
                while (io.loop.hasWork()) : (ticks += 1) {
                    assert(ticks < 64);
                    io.loop.tick(.wait) catch break;
                }
            }
            io.loop.notifierDeinit(&io.notifier);
            io.loop.deinit(io.arena);
        }

        fn userdataOf(comptime Userdata: type, context: ?*anyopaque) *Userdata {
            return @ptrCast(@alignCast(context.?));
        }

        fn bind(io: *ZevIo, completion: *Completion, userdata: *anyopaque) void {
            // One `context` serves the completion's three cells: only one may be
            // in the loop at a time.
            assert(completion.idle());
            assert(@intFromPtr(userdata) != 0);
            completion.context = userdata;
            completion.io = io;
        }

        /// The classified cause of the op being delivered (§8), from its errno:
        /// reset by every delivery, so it always describes the one just made.
        fn notePressure(io: *ZevIo, errno: u16) void {
            if (errno == 0) {
                io.last_pressure = Io.Pressure.none;
                return;
            }
            const cause: Io.Pressure.Cause = switch (Loop.errorClass(errno)) {
                .no_buffers => .out_of_buffers,
                .out_of_memory => .out_of_memory,
                .fd_limit => .fd_limit,
                .address_unavailable => .address_unavailable,
                else => .other,
            };
            io.last_pressure = .{ .cause = cause, .errno = errno };
            assert(io.last_pressure.errno == errno);
        }

        /// A synchronous call failed: its errno, kept by zev, is the pressure.
        fn noteSyncFailure(io: *ZevIo) void {
            const errno = io.loop.lastErrno();
            io.notePressure(errno);
            assert(io.last_pressure.errno == errno);
        }

        pub fn lastPressure(io: *const ZevIo) Io.Pressure {
            return io.last_pressure;
        }

        /// Run `callback(userdata)` on the next tick, on `completion`'s post:
        /// the delivery of a seam op of `kind` that zev completes inline.
        fn postCallback(
            io: *ZevIo,
            completion: *Completion,
            comptime kind: sim_process.OpKind,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata) void,
        ) void {
            assert(!completion.post.queued());
            assert(!completion.op.armed());
            completion.context = userdata;
            completion.io = io;
            io.loop.post(Completion, .post, completion, struct {
                fn run(cell: *Completion) void {
                    cell.io.?.traced(kind, 0);
                    callback(userdataOf(Userdata, cell.context));
                }
            }.run);
        }

        /// Over the simulator, one delivery into the trace and the census.
        fn traced(io: *ZevIo, comptime kind: sim_process.OpKind, detail: u64) void {
            if (comptime simulated) io.sim.trace.deliver(kind, detail);
        }

        /// `traced` for a zev outcome. The detail is worked out only over the
        /// simulator, so a delivery on a real backend does nothing here.
        fn tracedOutcome(io: *ZevIo, comptime kind: sim_process.OpKind, outcome: anytype) void {
            if (comptime !simulated) return;
            io.traced(kind, outcomeDetail(outcome));
        }

        /// What a delivery says about how it went, for the trace: its value,
        /// or its error's name hashed, with the top bit set: a name, unlike an
        /// error's number, is the same in every build.
        fn outcomeDetail(outcome: anytype) u64 {
            comptime assert(simulated);
            const error_bit: u64 = 1 << 63;
            const value = outcome.value catch |err| {
                return error_bit | (std.hash.Fnv1a_64.hash(@errorName(err)) >> 1);
            };
            const Value = @TypeOf(value);
            if (Value == u32) return value;
            if (Value == zev.Socket) return @intCast(@backingInt(value));
            if (Value == zev.Selected) return (@as(u64, value.buffer_id) << 32) | value.len;
            if (Value == zev.Datagram) return (@as(u64, value.peer.getPort()) << 32) | value.len;
            @compileError("zev_io: no trace detail for " ++ @typeName(Value));
        }

        /// Over the simulator, whether `strandNext` takes this seam timer or
        /// cancel whole, so the caller must not perform it.
        fn strandSkips(io: *ZevIo, comptime kind: sim_process.OpKind) bool {
            comptime assert(kind.backendKind() == null);
            comptime assert(kind != .close);
            if (comptime !simulated) return false;
            return io.sim.takeStrandNext(kind);
        }

        /// Over the simulator, an op that reaches the backend and that
        /// `strandNext` takes: performed as ever, with zev's simulator told
        /// to strand it at submit, before it reaches anything.
        fn strandAtSubmit(io: *ZevIo, comptime kind: sim_process.OpKind) void {
            const backend_kind = comptime kind.backendKind().?;
            if (comptime !simulated) return;
            if (!io.sim.takeStrandNext(kind)) return;
            assert(io.sim.strand_next.count() == 0);
            io.loop.backend.strandNext(.initOne(backend_kind));
            assert(io.loop.backend.strandedNext() == null);
        }

        // --- Streams ----------------------------------------------------------------

        pub fn listen(io: *ZevIo, address: *const Io.Address, mode: ?Io.FileMode) Io.ListenError!Listener {
            assert(io.listeners_count <= io.listeners.len);
            if (io.listeners_count == io.listeners.len) return error.AddressUnavailable;
            switch (address.*) {
                .ip => |ip| {
                    assert(mode == null);
                    const listener = io.loop.listen(&.{ .ip = ip }, .{
                        .backlog = constants.accept_backlog,
                        .reuse_port = true,
                    }) catch |err| return io.listenError(err);
                    return io.register(.{ .ip = io.loop.listenerAddress(listener) }, listener);
                },
                .unix => |path| return io.listenUnix(path, mode),
            }
        }

        fn listenUnix(io: *ZevIo, path: []const u8, mode: ?Io.FileMode) Io.ListenError!Listener {
            assert(path.len >= 1);
            if (path.len > Loop.unix_path_bytes_max) return error.Unexpected;
            if (comptime simulated) return io.listenUnixSimulated(path, mode);
            var terminated: [Loop.unix_path_bytes_max + 1]u8 = @splat(0);
            @memcpy(terminated[0..path.len], path);
            const path_pointer: [*:0]const u8 = @ptrCast(&terminated);
            // zev never deletes a socket file; a stale one from this proxy's last
            // run is this process's to clear, and anything else is refused (#303).
            if (fileTypeAt(path_pointer)) |is_socket| {
                if (!is_socket) return error.PathNotSocket;
                if (posix.errno(posix.system.unlink(path_pointer)) != .SUCCESS) return error.AccessDenied;
            }
            const listener = io.loop.listen(&.{ .unix = path }, .{
                .backlog = constants.accept_backlog,
                .reuse_port = false,
            }) catch |err| return io.listenError(err);
            if (mode) |requested| {
                const result = posix.system.fchmodat(posix.AT.FDCWD, path_pointer, requested.bits, 0);
                if (posix.errno(result) != .SUCCESS) {
                    io.loop.closeListener(listener);
                    _ = posix.system.unlink(path_pointer);
                    return error.AccessDenied;
                }
            }
            return io.register(.{ .unix = path }, listener);
        }

        /// `listenUnix` against the twin's paths: the same stale-socket
        /// clearing and refusal, and the mode recorded where a scenario
        /// can read it.
        fn listenUnixSimulated(io: *ZevIo, path: []const u8, mode: ?Io.FileMode) Io.ListenError!Listener {
            comptime assert(simulated);
            if (io.sim.pathKind(path)) |kind| {
                if (kind != .socket) return error.PathNotSocket;
                io.sim.removePath(path);
            }
            const listener = io.loop.listen(&.{ .unix = path }, .{
                .backlog = constants.accept_backlog,
                .reuse_port = false,
            }) catch |err| return io.listenError(err);
            io.sim.addSocketPath(path, if (mode) |requested| requested.bits else null);
            assert(io.sim.pathKind(path).? == .socket);
            return io.register(.{ .unix = path }, listener);
        }

        fn listenError(io: *ZevIo, err: zev.ListenError) Io.ListenError {
            io.noteSyncFailure();
            return switch (err) {
                error.AddressInUse => error.AddressInUse,
                error.AddressUnavailable, error.AddressFamilyUnsupported => error.AddressUnavailable,
                error.AccessDenied => error.AccessDenied,
                error.NameTooLong, error.SystemResources, error.Unexpected => error.Unexpected,
            };
        }

        fn register(io: *ZevIo, address: Io.Address, listener: zev.Listener) Listener {
            assert(io.listeners_count < io.listeners.len);
            const index = io.listeners_count;
            io.listeners[index] = .{
                .listener = listener,
                .address = address,
                .armed_accept = null,
                .open = true,
                .closing = false,
            };
            io.listeners_count += 1;
            return .{ .index = index };
        }

        pub fn listenerAddress(io: *const ZevIo, listener: Listener) std.Io.net.IpAddress {
            assert(listener.index < io.listeners_count);
            const entry = &io.listeners[listener.index];
            assert(entry.open);
            assert(entry.address == .ip);
            return entry.address.ip;
        }

        /// Close a listener (drain, §8). An armed accept is cancelled and its
        /// delivery finishes the close, so the descriptor outlives every op on it.
        pub fn listenClose(io: *ZevIo, listener: Listener) void {
            assert(listener.index < io.listeners_count);
            const entry = &io.listeners[listener.index];
            assert(entry.open);
            assert(!entry.closing);
            if (entry.armed_accept) |completion| {
                entry.closing = true;
                io.loop.cancel(Completion, .op, completion);
                return;
            }
            io.finishListenClose(entry);
        }

        fn finishListenClose(io: *ZevIo, entry: *ListenerEntry) void {
            assert(entry.open);
            assert(entry.armed_accept == null);
            io.loop.closeListener(entry.listener);
            entry.open = false;
            entry.closing = false;
            // A socket file outlives the socket; a clean stop removes its own (#303).
            if (entry.address == .unix) {
                if (comptime simulated) {
                    io.sim.removePath(entry.address.unix);
                } else {
                    var terminated: [Loop.unix_path_bytes_max + 1]u8 = @splat(0);
                    @memcpy(terminated[0..entry.address.unix.len], entry.address.unix);
                    _ = posix.system.unlink(@ptrCast(&terminated));
                }
            }
        }

        pub fn accept(
            io: *ZevIo,
            listener: Listener,
            completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.AcceptError!Socket) void,
        ) void {
            assert(listener.index < io.listeners_count);
            const entry = &io.listeners[listener.index];
            assert(entry.open);
            assert(!entry.closing);
            assert(entry.armed_accept == null);
            io.bind(completion, userdata);
            completion.use = .{ .listener = listener.index };
            entry.armed_accept = completion;
            io.strandAtSubmit(.accept);
            io.loop.accept(Completion, .op, completion, entry.listener, struct {
                fn deliver(cell: *Completion, outcome: zev.Accept) void {
                    const owner = cell.io.?;
                    owner.tracedOutcome(.accept, outcome);
                    const accepted_on = &owner.listeners[cell.use.listener];
                    assert(accepted_on.armed_accept == cell);
                    accepted_on.armed_accept = null;
                    owner.notePressure(outcome.errno);
                    if (accepted_on.closing) owner.finishListenClose(accepted_on);
                    callback(userdataOf(Userdata, cell.context), outcome.value);
                }
            }.deliver);
        }

        /// Dial one endpoint (§4): an IP address or a unix path.
        pub fn connect(
            io: *ZevIo,
            address: *const Io.Address,
            completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.ConnectError!Socket) void,
        ) void {
            io.bind(completion, userdata);
            completion.use = .{ .dial = switch (address.*) {
                .ip => |ip| .{ .ip = ip },
                .unix => |path| .{ .unix = path },
            } };
            io.strandAtSubmit(.connect);
            io.loop.connect(Completion, .op, completion, &completion.use.dial, struct {
                fn deliver(cell: *Completion, outcome: zev.Connect) void {
                    cell.io.?.tracedOutcome(.connect, outcome);
                    cell.io.?.notePressure(outcome.errno);
                    callback(userdataOf(Userdata, cell.context), outcome.value);
                }
            }.deliver);
        }

        /// Teardown of a pending connect (§5): zev's cancel, after which the dial
        /// delivers once — `Canceled`, or its own result if it won the race.
        pub fn connectCancel(
            io: *ZevIo,
            connect_completion: *Completion,
            cancel_completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata) void,
        ) void {
            assert(connect_completion != cancel_completion);
            assert(!cancel_completion.post.queued());
            if (io.strandSkips(.connect_cancel)) return;
            io.loop.cancel(Completion, .op, connect_completion);
            io.postCallback(cancel_completion, .connect_cancel, Userdata, userdata, callback);
        }

        pub fn recv(
            io: *ZevIo,
            socket: Socket,
            buffer: []u8,
            completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.RecvError!u32) void,
        ) void {
            assert(buffer.len >= 1);
            io.bind(completion, userdata);
            io.strandAtSubmit(.recv);
            io.loop.recv(Completion, .op, completion, socket, buffer, struct {
                fn deliver(cell: *Completion, outcome: zev.Recv) void {
                    cell.io.?.tracedOutcome(.recv, outcome);
                    cell.io.?.notePressure(outcome.errno);
                    callback(userdataOf(Userdata, cell.context), outcome.value);
                }
            }.deliver);
        }

        /// A receive that carries no buffer (§5's head-buffer ring).
        pub fn recvGroup(
            io: *ZevIo,
            socket: Socket,
            completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.RecvGroupError!Io.GroupRecv) void,
        ) void {
            assert(io.loop.bufferCount() >= 1);
            io.bind(completion, userdata);
            io.strandAtSubmit(.recv_group);
            io.loop.recvSelect(Completion, .op, completion, socket, struct {
                fn deliver(cell: *Completion, outcome: zev.RecvSelect) void {
                    cell.io.?.tracedOutcome(.recv_group, outcome);
                    cell.io.?.notePressure(outcome.errno);
                    const context = userdataOf(Userdata, cell.context);
                    const selected = outcome.value catch |err| return callback(context, err);
                    callback(context, .{ .len = selected.len, .buffer_id = selected.buffer_id });
                }
            }.deliver);
        }

        pub fn bufferGroupSlice(io: *ZevIo, buffer_id: u16) []u8 {
            return io.loop.bufferSlice(buffer_id);
        }

        pub fn bufferGroupReturn(io: *ZevIo, buffer_id: u16) void {
            io.loop.bufferReturn(buffer_id);
        }

        pub fn bufferGroupCount(io: *const ZevIo) u32 {
            return io.loop.bufferCount();
        }

        pub fn bufferGroupBytes(io: *const ZevIo) u32 {
            assert(io.group_bytes >= 1);
            return io.group_bytes;
        }

        pub fn send(
            io: *ZevIo,
            socket: Socket,
            bytes: []const u8,
            completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.SendError!u32) void,
        ) void {
            assert(bytes.len >= 1);
            io.bind(completion, userdata);
            io.strandAtSubmit(.send);
            io.loop.send(Completion, .op, completion, socket, bytes, struct {
                fn deliver(cell: *Completion, outcome: zev.Send) void {
                    cell.io.?.tracedOutcome(.send, outcome);
                    cell.io.?.notePressure(outcome.errno);
                    callback(userdataOf(Userdata, cell.context), outcome.value);
                }
            }.deliver);
        }

        /// Synchronous: nothing may be armed on the socket. The callback is the
        /// seam's, and still arrives on the next tick.
        pub fn close(
            io: *ZevIo,
            socket: Socket,
            completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata) void,
        ) void {
            io.loop.closeSocket(socket);
            io.postCallback(completion, .close, Userdata, userdata, callback);
        }

        pub fn closeNow(io: *ZevIo, socket: Socket) void {
            io.loop.closeSocket(socket);
        }

        /// A harness's teardown once the loop stopped with dials or accepts
        /// its peers made still owed (the server stops it the moment its
        /// drain ends): the simulator made each one's socket, and its owner
        /// never learned it. Each is abandoned.
        pub fn abandonQueuedSockets(io: *ZevIo) u32 {
            comptime assert(simulated);
            const abandoned = io.loop.backend.abandonQueuedSockets();
            io.sim.strands_taken += abandoned;
            io.sim.trace.mix(0x4449_414c ^ @as(u64, abandoned));
            return abandoned;
        }

        /// A test peer's teardown close (§9): over the simulator, whatever
        /// the peer still has armed on the socket is abandoned with it, as a
        /// peer process that exits leaves its ops; on a real backend,
        /// `closeNow`. Never what is under test, whose closes stay held to
        /// nothing armed.
        pub fn closeAbandoning(io: *ZevIo, socket: Socket) void {
            if (comptime !simulated) return io.closeNow(socket);
            const stranded = io.loop.backend.abandon(socket);
            io.sim.strands_taken += stranded;
            io.sim.trace.mix(0x4142_444e ^ @as(u64, stranded));
        }

        pub fn shutdown(io: *ZevIo, socket: Socket, how: Io.ShutdownHow) void {
            io.loop.shutdown(socket, switch (how) {
                .read => .read,
                .write => .write,
                .both => .both,
            });
        }

        pub fn setNodelay(io: *ZevIo, socket: Socket) Io.SetOptionError!void {
            io.loop.setNodelay(socket) catch |err| {
                io.noteSyncFailure();
                return err;
            };
        }

        pub fn setLingerRst(io: *ZevIo, socket: Socket) Io.SetOptionError!void {
            io.loop.setLingerRst(socket) catch |err| {
                io.noteSyncFailure();
                return err;
            };
        }

        pub fn peerAddress(io: *ZevIo, socket: Socket) std.Io.net.IpAddress {
            return io.loop.peerAddress(socket);
        }

        pub fn localAddress(io: *ZevIo, socket: Socket) std.Io.net.IpAddress {
            return io.loop.localAddress(socket);
        }

        // --- The access log (§8) -----------------------------------------------------

        pub fn logWrite(
            io: *ZevIo,
            bytes: []const u8,
            completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.LogWriteError!u32) void,
        ) void {
            assert(bytes.len >= 1);
            io.bind(completion, userdata);
            const file: zev.File = if (comptime simulated) io.sim.sink_file else @fromBackingInt(io.log_sink_fd);
            io.strandAtSubmit(.log_write);
            io.loop.write(Completion, .op, completion, file, bytes, struct {
                fn deliver(cell: *Completion, outcome: zev.Write) void {
                    cell.io.?.tracedOutcome(.log_write, outcome);
                    cell.io.?.notePressure(outcome.errno);
                    const context = userdataOf(Userdata, cell.context);
                    const written = outcome.value catch return callback(context, error.Unexpected);
                    callback(context, written);
                }
            }.deliver);
        }

        /// Swap the file sink's fd between writes, never under one (§8 rotation).
        pub fn logReopen(io: *ZevIo) Io.LogReopenError!void {
            const path = io.log_sink_path orelse unreachable;
            if (comptime simulated) return io.sim.reopenSink();
            assert(io.log_sink_fd != log_sink_stdout);
            const new_fd = openLogSink(path) catch return error.Unexpected;
            assert(new_fd >= 0);
            closeLogSink(io.log_sink_fd);
            io.log_sink_fd = new_fd;
        }

        // --- Timers -------------------------------------------------------------------

        pub fn timerStart(
            io: *ZevIo,
            completion: *Completion,
            delay_ns: u64,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.TimerError!void) void,
        ) void {
            assert(completion.idle());
            assert(delay_ns <= std.math.maxInt(u64) - io.loop.now());
            completion.context = userdata;
            completion.io = io;
            const Thunks = struct {
                fn fired(cell: *Completion) void {
                    cell.io.?.traced(.timer, 0);
                    callback(userdataOf(Userdata, cell.context), {});
                }

                fn canceled(cell: *Completion) void {
                    cell.io.?.traced(.timer, 1);
                    callback(userdataOf(Userdata, cell.context), error.Canceled);
                }
            };
            completion.use = .{ .canceled = Thunks.canceled };
            // Stranded, the timer is never armed: it never fires, and a cancel
            // of it delivers only the cancel's own callback.
            if (io.strandSkips(.timer)) return;
            // Outside a tick zev reads the clock afresh, so a timer armed during
            // startup is measured from when it was armed.
            io.loop.timerSet(Completion, .timer, completion, io.loop.now() + delay_ns, Thunks.fired);
        }

        /// The timer stops now; its `Canceled` and the cancel's callback follow on
        /// the next tick, in that order. A timer that already fired delivers
        /// nothing more, and the cancel's callback still runs — the race the seam
        /// has always allowed (§4).
        pub fn timerCancel(
            io: *ZevIo,
            timer_completion: *Completion,
            cancel_completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata) void,
        ) void {
            assert(timer_completion != cancel_completion);
            if (timer_completion.timer.armed()) assert(!timer_completion.post.queued());
            if (io.strandSkips(.timer_cancel)) return;
            if (timer_completion.timer.armed()) {
                io.loop.timerStop(Completion, .timer, timer_completion);
                io.loop.post(Completion, .post, timer_completion, deliverSynthesized);
            }
            io.postCallback(cancel_completion, .timer_cancel, Userdata, userdata, callback);
        }

        fn deliverSynthesized(cell: *Completion) void {
            assert(!cell.timer.armed());
            const canceled = cell.use.canceled;
            canceled(cell);
        }

        pub fn nowNs(io: *ZevIo) u64 {
            return io.loop.now();
        }

        pub fn nowWallNs(io: *ZevIo) u64 {
            if (comptime simulated) return io.sim.nowWallNs(io.loop.now());
            return process.nowWallNs();
        }

        // --- Signals, the alarm watchdog, entropy -------------------------------------

        pub fn signalWait(
            io: *ZevIo,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.Signal) void,
        ) void {
            assert(io.signal_callback == null);
            io.signal_userdata = userdata;
            io.signal_callback = struct {
                fn erased(context: ?*anyopaque, signal: Io.Signal) void {
                    callback(userdataOf(Userdata, context), signal);
                }
            }.erased;
            io.armSignalWait();
        }

        fn armSignalWait(io: *ZevIo) void {
            assert(io.signal_callback != null);
            io.loop.wait(SignalCell, .wait, &io.signal_cell, &io.notifier, onSignalWake);
        }

        fn onSignalWake(cell: *SignalCell, outcome: zev.Wait) void {
            const io = cell.io;
            _ = outcome.value catch |err| {
                // Only `deinit` cancels the wait, and then nothing re-arms it.
                assert(err == error.Canceled);
                assert(io.signal_callback == null);
                return;
            };
            const mask = io.signal_mask.swap(0, .acquire);
            assert(mask & ~signal_bits_all == 0);
            const callback = io.signal_callback.?;
            if (mask & signalBit(.terminate) != 0) callback(io.signal_userdata, .terminate);
            if (mask & signalBit(.hangup) != 0) callback(io.signal_userdata, .hangup);
            io.armSignalWait();
        }

        fn signalBit(signal: Io.Signal) u8 {
            return @as(u8, 1) << @intCast(@backingInt(signal));
        }

        /// Async-signal-safe: an atomic store and the notifier's `write(2)`.
        pub fn notifySignalFromHandler(io: *ZevIo, signal: Io.Signal) void {
            _ = io.signal_mask.fetchOr(signalBit(signal), .release);
            io.notifier.notify();
        }

        var signal_target: ?*ZevIo = null;

        /// The process's signal dispositions, aimed at this backend.
        pub fn installProcessSignals(io: *ZevIo) void {
            // sigaction is process-wide: only the platform instance installs.
            comptime assert(Backend == zev.Platform);
            assert(signal_target == null);
            signal_target = io;
            const action = posix.Sigaction{ .handler = .{ .handler = onRawSignal }, .mask = posix.sigemptyset(), .flags = 0 };
            posix.sigaction(.TERM, &action, null);
            posix.sigaction(.INT, &action, null);
            posix.sigaction(.HUP, &action, null);
            const alarm_action = posix.Sigaction{ .handler = .{ .handler = onAlarm }, .mask = posix.sigemptyset(), .flags = 0 };
            posix.sigaction(.ALRM, &alarm_action, null);
            process.alarmHandlerInstalled();
            const ignore = posix.Sigaction{ .handler = .{ .handler = posix.SIG.IGN }, .mask = posix.sigemptyset(), .flags = 0 };
            posix.sigaction(.PIPE, &ignore, null);
            posix.sigaction(.USR1, &ignore, null);
            assert(signal_target == io);
        }

        fn onAlarm(signal_number: posix.SIG) callconv(.c) void {
            if (signal_number != .ALRM) return;
            process.onAlarmFromHandler();
        }

        fn onRawSignal(signal_number: posix.SIG) callconv(.c) void {
            const signal: Io.Signal = switch (signal_number) {
                .TERM, .INT => .terminate,
                .HUP => .hangup,
                else => return,
            };
            const io = signal_target orelse return;
            io.notifySignalFromHandler(signal);
        }

        /// `alarm(2)` and its handler are process state, not the loop's: the
        /// watchdog that must work when the loop does not (§8).
        pub fn alarmStart(io: *ZevIo, after_ns: u64, exit_code: u8, reason: Io.AlarmReason) void {
            if (comptime simulated) return io.sim.alarmStart(after_ns, exit_code, reason);
            process.alarmStart(after_ns, exit_code, reason);
        }

        pub fn alarmCancel(io: *ZevIo) void {
            if (comptime simulated) return io.sim.alarmCancel();
            process.alarmCancel();
        }

        // --- Files read again while serving (#538) -------------------------------------

        pub fn fileIdentity(io: *ZevIo, path: []const u8) ?Io.FileIdentity {
            if (comptime simulated) return io.sim.fileIdentity(path);
            return process.fileIdentity(path);
        }

        /// The whole file, in `buffer`.
        pub fn fileRead(io: *ZevIo, path: []const u8, buffer: []u8) Io.FileReadError![]const u8 {
            if (comptime simulated) return io.sim.fileRead(path, buffer);
            return process.fileRead(path, buffer);
        }

        pub fn fillRandom(io: *ZevIo, buffer: []u8) void {
            if (comptime simulated) return io.sim.fillRandom(buffer);
            process.fillRandom(buffer);
        }

        // --- The loop ------------------------------------------------------------------

        pub fn run(io: *ZevIo) Io.RunError!void {
            io.loop.run() catch |err| switch (err) {
                // Only zev's simulator reports one: pending work that nothing can
                // ever make ready, a liveness bug the simulation fails its seed on.
                error.Deadlock => {
                    // A real backend never reports one.
                    if (comptime !simulated) unreachable;
                    return error.Deadlock;
                },
                error.SystemResources, error.Unexpected => return error.Unexpected,
            };
        }

        pub fn stop(io: *ZevIo) void {
            io.loop.stop();
        }

        pub fn wantsOperatorDump(io: *const ZevIo) bool {
            if (comptime simulated) return io.sim.dump_on_abort;
            return true;
        }

        pub fn abort(io: *ZevIo, code: u8) void {
            assert(code != 0);
            if (comptime simulated) return io.sim.abort(code);
            std.process.exit(code);
        }

        // --- Datagrams (#449) ------------------------------------------------------------

        pub fn udpBind(io: *ZevIo, address: std.Io.net.IpAddress) Io.ListenError!UdpSocket {
            return io.loop.udpBind(&address) catch |err| io.listenError(err);
        }

        pub fn udpAddress(io: *ZevIo, socket: UdpSocket) std.Io.net.IpAddress {
            return io.loop.udpAddress(socket);
        }

        pub fn udpSegmentsMax(io: *ZevIo, socket: UdpSocket) u16 {
            return io.loop.udpSegmentsMax(socket);
        }

        pub fn udpClose(io: *ZevIo, socket: UdpSocket) void {
            io.loop.closeUdp(socket);
        }

        pub fn recvFrom(
            io: *ZevIo,
            socket: UdpSocket,
            buffer: []u8,
            completion: *DatagramCompletion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.RecvFromError!Io.Datagram) void,
        ) void {
            assert(buffer.len >= 1);
            completion.context = userdata;
            completion.io = io;
            io.strandAtSubmit(.recv_from);
            io.loop.recvFrom(DatagramCompletion, .datagram, completion, socket, buffer, struct {
                fn deliver(cell: *DatagramCompletion, outcome: zev.RecvFrom) void {
                    cell.io.?.tracedOutcome(.recv_from, outcome);
                    cell.io.?.notePressure(outcome.errno);
                    const context = userdataOf(Userdata, cell.context);
                    const datagram = outcome.value catch |err| return callback(context, err);
                    callback(context, .{ .len = datagram.len, .peer = datagram.peer });
                }
            }.deliver);
        }

        pub fn sendTo(
            io: *ZevIo,
            socket: UdpSocket,
            bytes: []const u8,
            segment: u16,
            peer: *const std.Io.net.IpAddress,
            completion: *DatagramCompletion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata, Io.SendToError!u32) void,
        ) void {
            completion.context = userdata;
            completion.io = io;
            io.strandAtSubmit(.send_to);
            io.loop.sendTo(DatagramCompletion, .datagram, completion, socket, bytes, segment, peer, struct {
                fn deliver(cell: *DatagramCompletion, outcome: zev.SendTo) void {
                    cell.io.?.tracedOutcome(.send_to, outcome);
                    cell.io.?.notePressure(outcome.errno);
                    callback(userdataOf(Userdata, cell.context), outcome.value);
                }
            }.deliver);
        }

        /// Forces an armed `recvFrom` to deliver `Canceled`: a drain's way to close
        /// a datagram socket.
        pub fn datagramCancel(
            io: *ZevIo,
            target: *DatagramCompletion,
            cancel_completion: *Completion,
            comptime Userdata: type,
            userdata: *Userdata,
            comptime callback: fn (*Userdata) void,
        ) void {
            assert(target.datagram.armed());
            assert(!cancel_completion.post.queued());
            if (io.strandSkips(.datagram_cancel)) return;
            io.loop.cancel(DatagramCompletion, .datagram, target);
            io.postCallback(cancel_completion, .datagram_cancel, Userdata, userdata, callback);
        }

        comptime {
            Io.assertIoInterface(ZevIo);
            assert(builtin.os.tag == .linux or builtin.os.tag.isDarwin());
            // Every bit `signalBit` sets fits the mask's byte.
            assert(signal_bits_all < std.math.maxInt(u8));
        }
    };
}
