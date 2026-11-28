//! Production Io backend (DESIGN.md §4): thin adapters over libxev's
//! io_uring loop. Discipline enforced here, not hoped for elsewhere:
//! every callback returns `.disarm` and re-submission is always explicit
//! (except the internal signal wait, where `.rearm` is the documented
//! xev pattern); timer re-arm is a fresh run, never `.rearm` (stale
//! absolute expiry); timer cancel consumes its second caller-owned
//! completion; sockets stay *blocking* — libxev's deliberate io_uring
//! choice — so data I/O must go through the ring, and only the sync
//! control ops below touch the fd directly. `CompletionQueueOvercommitted`
//! is an invariant violation (§8: the budget makes it unreachable).

const builtin = @import("builtin");
const std = @import("std");
/// Which libxev backend this build talks to. The platform's own choice
/// unless `-Dio-backend=epoll` asks otherwise — see build.zig, but the
/// short version is that io_uring and kqueue are different *models*
/// (completion versus readiness), each platform exercises exactly one,
/// and epoll is the only way to run the other one on a box that has
/// io_uring. Comptime, so a build is one backend and the conditionals
/// below fold away.
const xev_root = @import("xev");
const xev = switch (@import("io_options").backend) {
    // Under `-Dio-backend=zev` this backend still builds — for the contract
    // suite's A/B — on the platform's own libxev backend.
    .default, .zev => xev_root,
    .epoll => xev_root.Epoll,
};
/// Socket addresses are POSIX, not a backend's: libxev exports `net` from
/// its root only, so `xev.net` does not exist once `xev` is one backend's
/// own API (`-Dio-backend=epoll`).
const xev_net = xev_root.net;

const constants = @import("../constants.zig");
const Io = @import("io.zig");
const process = @import("process.zig");

const assert = std.debug.assert;
const posix = std.posix;
const linux = std.os.linux;

const XevIo = @This();

// The process utilities this backend has always exported (src/io/process.zig).
pub const log_sink_stdout = process.log_sink_stdout;
pub const openLogSink = process.openLogSink;
pub const closeLogSink = process.closeLogSink;
pub const fileTypeAt = process.fileTypeAt;
pub const ensureFdBudget = process.ensureFdBudget;
pub const FdLimit = process.FdLimit;
pub const fdLimit = process.fdLimit;
pub const boundPort = process.boundPort;
pub const alarmHandlerInstalled = process.alarmHandlerInstalled;
pub const onAlarmFromHandler = process.onAlarmFromHandler;

pub fn alarmStart(io: *XevIo, after_ns: u64, exit_code: u8, reason: Io.AlarmReason) void {
    _ = io;
    process.alarmStart(after_ns, exit_code, reason);
}

pub fn alarmCancel(io: *XevIo) void {
    _ = io;
    process.alarmCancel();
}

pub fn fillRandom(io: *XevIo, buffer: []u8) void {
    _ = io;
    process.fillRandom(buffer);
}

pub fn nowWallNs(io: *XevIo) u64 {
    _ = io;
    return process.nowWallNs();
}

/// kqueue (macOS, local bench runs) dispatches `.close` ops — and the
/// access log's file writes — to a thread pool; io_uring performs both
/// inside the ring, so Linux never spawns a thread. Pool threads only
/// perform the blocking syscall; completion callbacks still run on the
/// loop thread, so the single-threaded discipline holds.
const needs_thread_pool = xev.backend != .io_uring;
/// Whether the provided-buffer group is the kernel's (a registered
/// buf_ring the fork's `recv_group` op selects from) or an app-side
/// emulation. Only io_uring has the real thing; everywhere else the
/// buffer binds at arm time — correct and testable on the macOS dev box,
/// but the idle-socket density win is the io_uring deployment's alone.
const uses_buf_ring = xev.backend == .io_uring;
/// The one buffer group this backend registers (§5's head-buffer ring).
const buffer_group_id: u16 = 0;

/// Whether cancelling an armed accept makes the backend deliver that
/// accept's completion.
///
/// Asked of the backend's own error set rather than of its name, because
/// the error set is the backend *stating* the answer: a backend that can
/// deliver a cancelled accept has `Canceled` in `AcceptError`, and one
/// that cannot does not. io_uring and kqueue both name it. epoll does
/// not — libxev implements its `.cancel` as `stop_completion`, which
/// drops the op without calling anything back, so a caller waiting for
/// its accept waits forever (#203) and the seam owes the delivery.
///
/// Keying this on `backend == .io_uring` instead was a real regression:
/// it put *kqueue* on the synthesized path, changing behaviour on a
/// shipped platform on the strength of an inference from epoll, and
/// macOS CI hung. The rule is now that this only ever changes what a
/// backend does when that backend has said, in its types, that it cannot
/// do the other thing.
///
/// What the error set promises is *conditional*, and `listenClose` pays
/// that condition: kqueue delivers the cancel only for an accept it has
/// already submitted. See `submitPending`, which is how it pays it.
const delivers_accept_cancel = reportsCanceled(xev.AcceptError);

/// Whether a libxev error set can report a cancelled op at all.
///
/// It is not universal, and that is the point of asking: io_uring and
/// kqueue both name `Canceled` on an accept, and epoll does not — its
/// accept has no cancel to report. Anything that maps such an error has
/// to ask rather than assume, or it fails to compile on the backend that
/// cannot.
fn reportsCanceled(comptime Set: type) bool {
    for (@typeInfo(Set).error_set.error_names.?) |candidate| {
        if (std.mem.eql(u8, candidate, "Canceled")) return true;
    }
    return false;
}

/// `Canceled` where the backend has it, `Unexpected` for everything else
/// — including, on a backend without it, the cancel that cannot arrive.
fn mapAcceptError(err: xev.AcceptError) Io.AcceptError {
    if (comptime reportsCanceled(xev.AcceptError)) {
        return switch (err) {
            error.Canceled => error.Canceled,
            else => error.Unexpected,
        };
    }
    return error.Unexpected;
}

loop: xev.Loop,
timer: xev.Timer,
notifier: xev.Async,
/// Where `logWrite` sends its bytes (§8): `log_sink_stdout`, or the file
/// fd the caller obtained from `openLogSink`. Held until `logReopen`
/// swaps it or the process exits — never closed under a write, which is
/// what the access log's swap-between-completions discipline guarantees.
log_sink_fd: posix.fd_t,
/// The path behind a `file` sink, or null for stdout — what `logReopen`
/// opens again at rotation (§8). Config-arena memory, process lifetime.
log_sink_path: ?[]const u8,
thread_pool: if (needs_thread_pool) xev_root.ThreadPool else void,
notifier_completion: xev.Completion,
signal_mask: std.atomic.Value(u8),
signal_callback: ?*const fn (?*anyopaque, Io.Signal) void,
signal_userdata: ?*anyopaque,
listeners: []ListenerEntry,
listeners_count: u16,
/// The classified cause of the most recent op failure (§8). Written by the
/// callback adapters from the forked `Completion.result_errno` just before
/// they hand `error.Unexpected` to the caller, and read by the witness in
/// the same callback — the loop is single-threaded and callbacks do not
/// nest, so "most recent" is "the one being delivered".
last_pressure: Io.Pressure,
/// The provided-buffer group's slab: `group_count × group_bytes`, arena-
/// allocated at init. On io_uring every buffer is published to the
/// registered buf_ring and the kernel owns selection; the app touches the
/// ring again only to return an id (a tail bump, no syscall).
group_slab: []u8,
group_count: u32,
group_bytes: u32,
group_br: if (uses_buf_ring) ?*align(std.heap.page_size_min) linux.io_uring_buf_ring else void,
group_mask: if (uses_buf_ring) u16 else void,
/// Emulation only (non-io_uring): the free ids as a stack, filled so the
/// pop order starts at 0 — the same lowest-first shape SimIo picks, so a
/// test reading ids behaves alike over all three backends.
group_free: if (uses_buf_ring) void else []u16,
group_free_len: if (uses_buf_ring) void else u32,
/// True from the delivery that handed an id out until its return — on
/// both arms. The kernel cannot observe a double return (it would just
/// republish the id and let two receives alias one buffer, silently), so
/// the seam tracks ownership itself and makes the corruption an assert.
group_checked_out: []bool,

pub const Socket = enum(i32) { _ };

pub const Listener = struct {
    index: u16,
};

/// Which libxev backend this build selected. Exported so a test can ask
/// the seam rather than re-deriving it from the platform: with
/// `-Dio-backend`, `@import("xev").backend` and the one `XevIo` actually
/// talks to are no longer the same answer.
pub const backend = xev.backend;

pub const Completion = xev.Completion;

/// A datagram socket (#449): an fd, like `Socket`, kept a type of its own
/// so a stream op cannot be handed one.
pub const UdpSocket = enum(i32) { _ };

/// A datagram op's completion (#449): the loop's, and the state libxev's
/// UDP watcher builds for it — the message header and address storage
/// recvmsg and sendmsg point into, which must live as long as the op does.
pub const DatagramCompletion = struct {
    completion: xev.Completion = .{},
    state: xev.UDP.State = undefined,
    /// A segmented send's message (`sendTo` with a segment): libxev's UDP
    /// watcher writes no control data, so this op is built here, and its
    /// header, address and `UDP_SEGMENT` control message live as long as it.
    segmented: Segmented = undefined,

    const Segmented = struct {
        msghdr: linux.msghdr_const,
        iov: [1]posix.iovec_const,
        address: xev_net.Address,
        control: SegmentControl,
    };
};

/// UDP GSO's control message: one `cmsghdr` carrying `UDP_SEGMENT`'s
/// `u16`, laid out as the kernel reads it on a 64-bit target — the header's
/// `size_t` length, level and type, then the data, padded to `CMSG_SPACE`.
const SegmentControl = extern struct {
    len: usize,
    level: i32,
    kind: i32,
    segment: u16,
    padding: [6]u8 = @splat(0),

    /// `CMSG_LEN(sizeof(u16))`: the header and the data, not the padding.
    const length: usize = @offsetOf(SegmentControl, "segment") + @sizeOf(u16);
};

/// `SOL_UDP` and `UDP_SEGMENT` (linux/udp.h, since 4.18), and the most
/// datagrams one segmented send may carry (`UDP_MAX_SEGMENTS`).
const sol_udp: i32 = 17;
const udp_segment: i32 = 103;
const udp_segments_max: u16 = 64;

comptime {
    // `CMSG_SPACE` of a `u16` on the targets zoxy ships (x86_64, aarch64).
    assert(@sizeOf(usize) == 8);
    assert(@sizeOf(SegmentControl) == 24);
    assert(SegmentControl.length == 18);
}

const ListenerEntry = struct {
    fd: posix.socket_t,
    address: Io.Address,
    armed_accept: ?*xev.Completion,
    cancel_completion: xev.Completion,
    open: bool,
    /// Who to tell when a `listenClose` orphans an armed accept, on the
    /// backends that will not tell them itself (`delivers_accept_cancel`).
    /// Type-erased because `accept` is generic over its userdata and this
    /// has to outlive that call — the seam owes the delivery, so the seam
    /// keeps what it needs to make it.
    orphan_callback: ?*const fn (*anyopaque, Io.AcceptError!Socket) void,
    orphan_userdata: ?*anyopaque,
};

/// `cq_entries` is the completion-queue depth to request for this
/// deployment (`constants.completionQueueDepthFor` of the effective config,
/// §8) — the io_uring backend sizes its ring to it; other backends ignore it.
pub fn init(
    io: *XevIo,
    arena: std.mem.Allocator,
    cq_entries: u32,
    /// Configured data-path listeners — the config's own count, *not*
    /// including the admin listener (§5). There is no compiled ceiling to
    /// size this against any more.
    ///
    /// The admin reservation is added here rather than asked of the
    /// caller, the same way `fdsRequired`, `inFlightOps` and
    /// `completionQueueDepthFor` all fold in `admin_listeners`
    /// internally. That is not tidiness: sizing this array to exactly the
    /// configured count leaves `Admin.start` — which binds through this
    /// same `listen` — with nowhere to go, and it fails as
    /// `AddressUnavailable`, which reads as a bad bind rather than a full
    /// table. Every admin-enabled deployment hits it, and nothing in the
    /// test suite would: `Server(.{ .Io = XevIo })` is instantiated only by main.
    configured_listeners: u32,
    /// The provided-buffer group (§5's head-buffer ring): how many
    /// buffers, how wide each. Zero count is a group nobody registered —
    /// legal, and what an L4-only deployment gets; arming `recvGroup`
    /// against it is asserted misuse.
    buffer_group_count: u32,
    buffer_group_bytes: u32,
    /// The §8 access-log sink `logWrite` targets: `log_sink_stdout`, or
    /// the fd `openLogSink` returned. A parameter rather than opened here
    /// so the caller owning the config error report also owns the path.
    log_sink_fd: posix.fd_t,
    /// The path that fd came from — non-null exactly for a `file` sink —
    /// kept so `logReopen` can open it again at rotation (§8).
    log_sink_path: ?[]const u8,
) !void {
    assert(configured_listeners <= std.math.maxInt(u16) - constants.admin_listeners);
    // Stdout or a real opened file — never a sentinel, never closed-over.
    assert(log_sink_fd >= 0);
    // The path travels with exactly the fd that came from it: a file
    // sink's fd without its path would make `logReopen` unanswerable.
    assert((log_sink_path != null) == (log_sink_fd != log_sink_stdout));
    const listeners = configured_listeners + constants.admin_listeners;
    assert(listeners >= 1);
    if (comptime needs_thread_pool) {
        io.thread_pool = xev_root.ThreadPool.init(.{});
    }
    errdefer if (comptime needs_thread_pool) {
        io.thread_pool.shutdown();
        io.thread_pool.deinit();
    };
    io.loop = try initLoop(
        cq_entries,
        if (comptime needs_thread_pool) &io.thread_pool else null,
    );
    errdefer io.loop.deinit();
    io.notifier = try xev.Async.init();
    errdefer io.notifier.deinit();
    io.timer = try xev.Timer.init();
    errdefer io.timer.deinit();
    io.listeners = try arena.alloc(ListenerEntry, listeners);
    io.listeners_count = 0;
    io.log_sink_fd = log_sink_fd;
    io.log_sink_path = log_sink_path;
    io.last_pressure = Io.Pressure.none;
    io.notifier_completion = .{};
    io.signal_mask = std.atomic.Value(u8).init(0);
    io.signal_callback = null;
    io.signal_userdata = null;
    try io.initBufferGroup(arena, buffer_group_count, buffer_group_bytes);
    // cached_now is undefined until the first tick; ops armed before
    // run() (accepts, timers at startup) must see a sane clock.
    io.loop.update_now();
}

/// Set up the provided-buffer group: slab from the arena, published to a
/// kernel buf_ring on io_uring, to the app-side free stack elsewhere.
/// Split from `init` the way `initLoop` is — for the length limit, and
/// because the two backends' setup shares nothing but the slab.
fn initBufferGroup(io: *XevIo, arena: std.mem.Allocator, count: u32, bytes: u32) !void {
    assert(bytes >= 1);
    assert(count <= constants.buffer_group_entries_max);
    io.group_slab = try arena.alloc(u8, @as(usize, count) * bytes);
    // Slab pages become resident when a receive touches them (§5). The
    // kernel selects buffers in FIFO order, so sustained traffic cycles
    // through the ring even if a short read touches only part of a buffer.
    io.group_checked_out = try arena.alloc(bool, count);
    @memset(io.group_checked_out, false);
    io.group_count = count;
    io.group_bytes = bytes;
    if (comptime uses_buf_ring) {
        io.group_br = null;
        io.group_mask = 0;
        if (count == 0) return;
        const entries: u16 = @intCast(std.math.ceilPowerOfTwo(u32, count) catch unreachable);
        const br = linux.IoUring.setup_buf_ring(
            io.loop.ring.fd,
            entries,
            buffer_group_id,
            .{ .inc = false },
        ) catch |err| switch (err) {
            // EINVAL with known-good arguments: the kernel predates
            // IORING_REGISTER_PBUF_RING (5.19). No silent downgrade — a
            // deployment that asked for head buffers gets the density it
            // asked for or a refusal it can read at startup.
            error.ArgumentsInvalid => return error.BufferRingUnsupported,
            else => return err,
        };
        linux.IoUring.buf_ring_init(br);
        io.group_mask = linux.IoUring.buf_ring_mask(entries);
        var index: u16 = 0;
        while (index < count) : (index += 1) {
            linux.IoUring.buf_ring_add(br, io.sliceForId(index), index, io.group_mask, index);
        }
        linux.IoUring.buf_ring_advance(br, @intCast(count));
        io.group_br = br;
    } else {
        io.group_free = try arena.alloc(u16, count);
        var index: u32 = 0;
        // Filled descending so the stack pops lowest-first — the same
        // shape SimIo picks, so a test reading ids behaves alike over
        // every backend.
        while (index < count) : (index += 1) {
            io.group_free[index] = @intCast(count - 1 - index);
        }
        io.group_free_len = count;
    }
}

/// Build the event loop with zoxy's ring discipline (§3, §4, §8). Split
/// from `init` so the setup — the fast-ring flags, the deep CQ, and the
/// old-kernel degrade — stays under the function-length limit.
fn initLoop(cq_entries: u32, thread_pool: ?*xev_root.ThreadPool) !xev.Loop {
    // SINGLE_ISSUER + COOP_TASKRUN + DEFER_TASKRUN: completion task-work
    // stays on the loop thread and is batched at the GETEVENTS reap point
    // instead of interrupting it (measured 2026-07-12: eliminates the
    // ~10.7% of loop cycles spent in interrupt-driven task_work at the
    // Tier-1 steady band, ~-3.4% loop CPU). Sound by construction here:
    // the loop thread is the only submitter (§3), and the loop only runs
    // .until_done, which always enters the kernel with GETEVENTS (the
    // fork's Options doc records that DEFER_TASKRUN contract). Kernels
    // older than 6.1 reject these flags with EINVAL; degrade to a plain
    // ring rather than refuse to start.
    const fast_ring_flags: u32 = if (comptime xev.backend == .io_uring)
        std.os.linux.IORING_SETUP_SINGLE_ISSUER |
            std.os.linux.IORING_SETUP_COOP_TASKRUN |
            std.os.linux.IORING_SETUP_DEFER_TASKRUN
    else
        0;
    // Request the completion queue this deployment needs
    // (IORING_SETUP_CQSIZE via the fork) rather than trusting the kernel's
    // default CQ = 2 × SQ to coincide with the budget: the caller passes
    // `completionQueueDepthFor` of the effective config, so a small
    // deployment gets a shallow ring and a c10k one the full 65536,
    // independent of the SQ. CQSIZE lands in 5.5, older than the 6.1 the
    // fast flags need, so it survives the plain-ring degrade below.
    assert(cq_entries <= constants.completion_queue_entries_max);
    const completion_queue_depth: u32 = if (comptime xev.backend == .io_uring)
        cq_entries
    else
        0;
    // The fork requires a CQSIZE request to be at least the SQ depth (0
    // means "kernel default"); constants.zig comptime-asserts the ceiling.
    assert(completion_queue_depth == 0 or completion_queue_depth >= constants.ring_entries);
    return xev.Loop.init(.{
        .entries = constants.ring_entries,
        .io_uring_flags = fast_ring_flags,
        .cq_entries = completion_queue_depth,
        .thread_pool = thread_pool,
    }) catch |err| retry: {
        // Only the io_uring backend rejects these setup flags
        // (EINVAL -> ArgumentsInvalid on kernels < 6.1). On other
        // backends fast_ring_flags is 0 and Loop.init's error set has
        // no ArgumentsInvalid member, so this prong must be pruned at
        // comptime rather than referenced unconditionally. The deeper CQ
        // is kept on the retry — CQSIZE predates the flags that failed.
        if (comptime xev.backend == .io_uring) switch (err) {
            error.ArgumentsInvalid => break :retry try xev.Loop.init(.{
                .entries = constants.ring_entries,
                .cq_entries = completion_queue_depth,
                .thread_pool = thread_pool,
            }),
            else => {},
        };
        return err;
    };
}

/// Test-only teardown; production never exits except through drain.
pub fn deinit(io: *XevIo) void {
    if (comptime uses_buf_ring) {
        if (io.group_br) |br| {
            const entries: u16 = @intCast(std.math.ceilPowerOfTwo(u32, io.group_count) catch unreachable);
            linux.IoUring.free_buf_ring(io.loop.ring.fd, br, entries, buffer_group_id);
        }
    }
    for (io.listeners[0..io.listeners_count]) |*entry| {
        assert(!entry.open or entry.armed_accept == null);
        if (entry.open) {
            closeFd(entry.fd);
        }
    }
    io.timer.deinit();
    io.notifier.deinit();
    io.loop.deinit();
    if (comptime needs_thread_pool) {
        io.thread_pool.shutdown();
        io.thread_pool.deinit();
    }
}

pub fn listen(io: *XevIo, address: *const Io.Address, mode: ?Io.FileMode) Io.ListenError!Listener {
    assert(io.listeners_count <= io.listeners.len);
    if (io.listeners_count == io.listeners.len) {
        return error.AddressUnavailable;
    }
    switch (address.*) {
        .ip => |ip| {
            // A `mode` is a property of a file, and an IP listener binds
            // none. The loader rejects the pairing (#303), so reaching
            // here with one is a caller past config validation.
            assert(mode == null);
            return listenIp(io, ip);
        },
        .unix => |path| return listenUnix(io, path, mode),
    }
}

/// Bind and listen on a filesystem socket (#303).
///
/// No `SO_REUSEPORT`: the option is meaningless for a pathname socket —
/// two processes cannot bind one path — so the §3 scale-out story does
/// not reach this family, and the listener half of #303 is for chaining
/// on one host rather than for spreading across processes.
fn listenUnix(io: *XevIo, path: []const u8, mode: ?Io.FileMode) Io.ListenError!Listener {
    assert(path.len >= 1);
    assert(io.listeners_count < io.listeners.len);
    const address = xev_net.Address.initUnix(path) catch {
        // The loader bounds the path (§5), so this is a caller past it.
        return error.Unexpected;
    };
    try clearStaleSocket(&address);
    const socket = xev.TCP.initAddress(address) catch return error.Unexpected;
    const bind_rc = posix.system.bind(socket.fd, &address.any, address.getOsSockLen());
    if (posix.errno(bind_rc) != .SUCCESS) {
        const failure = bindErrorOf(bind_rc);
        closeFd(socket.fd);
        return failure;
    }
    if (posix.errno(posix.system.listen(socket.fd, constants.accept_backlog)) != .SUCCESS) {
        closeFd(socket.fd);
        return error.Unexpected;
    }
    // After the bind, because the file does not exist before it — and
    // the window between the two is why an operator who needs the socket
    // itself to be the ACL should also own the directory (§7).
    if (mode) |requested| {
        const path_z: [*:0]const u8 = @ptrCast(&address.un.path);
        const rc = posix.system.fchmodat(posix.AT.FDCWD, path_z, requested.bits, 0);
        if (posix.errno(rc) != .SUCCESS) {
            closeFd(socket.fd);
            _ = posix.system.unlink(path_z);
            return error.AccessDenied;
        }
    }
    return registerListener(io, .{ .unix = path }, socket.fd);
}

/// What a stale socket file costs, answered once at startup (#303): a
/// path left behind by a killed process makes `bind` fail with
/// `EADDRINUSE` forever, so the file is removed — but *only* when it is
/// a socket. Anything else is refused, because a typo in `bind` must not
/// be a delete.
///
/// The window between the look and the unlink, and between the unlink
/// and the bind, is real and deliberately not closed: another process
/// can recreate the path in either. Closing it would mean binding a
/// temporary name and renaming over the target, which trades this race
/// for a different one — the rename would silently replace whatever the
/// refusal above exists to protect. The exposure is bounded by who can
/// write the directory, which is the same permission this feature asks
/// an operator to set anyway (§7), and the loser of the race is a
/// startup that fails loudly rather than a request served wrongly.
fn clearStaleSocket(address: *const xev_net.Address) Io.ListenError!void {
    const path: [*:0]const u8 = @ptrCast(&address.un.path);
    // Nothing there is the ordinary case, and every other failure to
    // look is answered by the bind that follows — reporting it here
    // would name the wrong syscall.
    const is_socket = fileTypeAt(path) orelse return;
    if (!is_socket) {
        return error.PathNotSocket;
    }
    if (posix.errno(posix.system.unlink(path)) != .SUCCESS) {
        return error.AccessDenied;
    }
}

/// The bind failure map. Distinct diagnoses, because they send an
/// operator to different places: a conflicting process, a permission
/// wall, or a directory that is not there.
fn bindErrorOf(rc: anytype) Io.ListenError {
    return switch (posix.errno(rc)) {
        .ADDRINUSE => error.AddressInUse,
        .ACCES, .PERM => error.AccessDenied,
        .NOENT, .NOTDIR, .ADDRNOTAVAIL => error.AddressUnavailable,
        else => error.Unexpected,
    };
}

fn listenIp(io: *XevIo, address: std.Io.net.IpAddress) Io.ListenError!Listener {
    const tcp = xev.TCP.init(address) catch return error.Unexpected;
    // SO_REUSEPORT before bind is what makes horizontal scale-out real
    // (§1, §3): N independent zoxy processes bind the same port and the
    // kernel load-balances new connections across them, with share-nothing
    // isolation at the process boundary. The intra-process accept imbalance
    // that made SO_REUSEPORT a liability in the previous iteration (§3)
    // cannot arise here — each process still has exactly one accepting loop,
    // so the kernel balances between processes, never between contending
    // loops. Must precede bind; libxev sets SO_REUSEADDR inside bind, so the
    // two options compose. On the io_uring kernels zoxy targets REUSEPORT is
    // always available, so a failure here is genuinely unexpected.
    const reuse: i32 = 1;
    posix.setsockopt(
        tcp.fd,
        posix.SOL.SOCKET,
        posix.SO.REUSEPORT,
        std.mem.asBytes(&reuse),
    ) catch {
        closeFd(tcp.fd);
        return error.Unexpected;
    };
    tcp.bind(address) catch |err| {
        closeFd(tcp.fd);
        // Distinct failures get distinct diagnoses: "address in use" sends
        // an operator hunting for a conflicting process, which is exactly
        // wrong for a missing host address or a privileged port.
        return switch (err) {
            error.AddressInUse => error.AddressInUse,
            error.AddressNotAvailable => error.AddressUnavailable,
            error.AccessDenied => error.AccessDenied,
            else => error.Unexpected,
        };
    };
    tcp.listen(constants.accept_backlog) catch {
        closeFd(tcp.fd);
        return error.Unexpected;
    };
    var effective = address;
    effective.setPort(boundPort(tcp.fd) catch {
        closeFd(tcp.fd);
        return error.Unexpected;
    });
    assert(effective.getPort() != 0);
    return registerListener(io, .{ .ip = effective }, tcp.fd);
}

/// Take a bound, listening fd into the table. Shared by both families,
/// so a listener's bookkeeping cannot differ by the address it answers.
fn registerListener(io: *XevIo, address: Io.Address, fd: posix.socket_t) Listener {
    assert(io.listeners_count < io.listeners.len);
    const index = io.listeners_count;
    io.listeners[index] = .{
        .fd = fd,
        .address = address,
        .armed_accept = null,
        .cancel_completion = .{},
        .open = true,
        .orphan_callback = null,
        .orphan_userdata = null,
    };
    io.listeners_count += 1;
    return .{ .index = index };
}

pub fn listenerAddress(io: *const XevIo, listener: Listener) std.Io.net.IpAddress {
    const entry = io.listenerEntryConst(listener);
    assert(entry.open);
    // The effective *port* is what this answers, which only an IP bind
    // has: a socket file's effective address is the path the caller
    // already holds, and nothing asks (#303).
    assert(entry.address == .ip);
    return entry.address.ip;
}

/// Hand the backend every op still queued, so an op armed during this
/// tick is one the backend has actually taken.
///
/// libxev submits at the top of a tick and never inside its callback
/// loop, so an accept armed from a callback is still queued when a
/// `listenClose` later in that same tick cancels it — and cancelling a
/// queued op only marks it dead: no completion, no callback, and a drain
/// waiting on that accept waits forever (#203). The admin plane arms
/// exactly that way, re-arming from `maybeFinish` in the same tick a
/// signal's `beginDrain` can close the listener in.
///
/// Safe to call from inside a callback, which is the whole point: this
/// fires no callbacks of its own — it is a syscall, not a tick — so it
/// cannot re-enter the caller mid-drain, the hazard that forces the
/// synthesized delivery in `listenClose` to be asynchronous.
fn submitPending(loop: *xev.Loop) void {
    // What a failed submit costs is the backend's to say, and they do not
    // say the same thing: io_uring fails before touching its queue, so
    // the ops are merely still queued — the state this path was in before
    // it called here at all — while kqueue says plainly that some events
    // may be lost. Neither is worse than not calling this, which is the
    // exposure #203 is, and both are exceptional by the backends' own
    // account. All but one: `CompletionQueueOvercommitted` is the §8
    // budget violated rather than a submit that did not happen, and it
    // panics for the same reason `run` panics on it.
    //
    // anyerror: that error exists only on io_uring's error set.
    loop.submit() catch |err| switch (@as(anyerror, err)) {
        error.CompletionQueueOvercommitted => @panic(
            "ring budget violated: completion queue overcommitted (DESIGN.md §8)",
        ),
        else => {},
    };
}

/// Sync listener close (drain, §8). The armed accept — if any — must be
/// reaped through an async cancel: an io_uring op holds its own file
/// reference, so closing the fd alone would leave the accept in flight
/// forever and the drain would never finish.
pub fn listenClose(io: *XevIo, listener: Listener) void {
    const entry = io.listenerEntry(listener);
    assert(entry.open);
    if (entry.armed_accept) |accept_completion| {
        if (comptime delivers_accept_cancel) {
            // What the backend promises about a cancelled accept it owes
            // only for an accept it has already taken (#203) — so make
            // sure it has taken this one before cancelling it.
            submitPending(&io.loop);
            loopCancel(
                &io.loop,
                accept_completion,
                &entry.cancel_completion,
                void,
                null,
                onCancelReaped,
            );
        } else {
            // The backend will not tell the caller, so the seam does —
            // on the next tick rather than from inside this call. A
            // synchronous callback here would re-enter the caller from
            // the middle of its own drain: `Server.beginDrain` closes
            // every listener in a loop, and the admin's accept callback
            // runs `maybeStopAfterDrain`, which may stop the loop. A
            // zero-delay timer keeps the delivery asynchronous, which is
            // the shape every caller is already written against.
            //
            // The listener's own cancel completion carries it: this arm
            // never submits a cancel, so it is free, and one delivery per
            // `listenClose` is exactly one use of it.
            entry.armed_accept = null;
            io.timer.run(
                &io.loop,
                &entry.cancel_completion,
                0,
                ListenerEntry,
                entry,
                onOrphanedAccept,
            );
        }
    }
    closeFd(entry.fd);
    entry.open = false;
    // A socket file outlives the socket, so a clean stop takes its own
    // away (#303): the drain that closes listeners is the last moment
    // this process knows the path was its own to remove. A kill leaves
    // it behind, which is exactly what the startup unlink is for — this
    // is the tidy path, not the correctness one.
    if (entry.address == .unix) {
        unlinkSocketPath(entry.address.unix);
    }
}

/// Remove a socket file this process created. Best effort by
/// construction: the path may already be gone, or replaced by something
/// that is no longer ours, and a proxy on its way down has no verdict to
/// deliver about either.
fn unlinkSocketPath(path: []const u8) void {
    // The same path bound successfully, so it fits — this cannot fail
    // for a reason the caller could act on, and silently returning would
    // leave the file behind with nothing said.
    const address = xev_net.Address.initUnix(path) catch unreachable;
    _ = posix.system.unlink(@as([*:0]const u8, @ptrCast(&address.un.path)));
}

/// Deliver the `Canceled` an armed accept is owed when its listener
/// closed and the backend dropped the op without a word (#203).
fn onOrphanedAccept(
    entry: ?*ListenerEntry,
    _: *xev.Loop,
    _: *xev.Completion,
    result: xev.Timer.RunError!void,
) xev.CallbackAction {
    // Nothing cancels this timer: it is armed once per `listenClose` and
    // the listener does not reopen.
    result catch unreachable;
    const listener_entry = entry.?;
    assert(listener_entry.armed_accept == null); // Cleared at the close.
    const callback = listener_entry.orphan_callback.?;
    const userdata = listener_entry.orphan_userdata.?;
    listener_entry.orphan_callback = null;
    listener_entry.orphan_userdata = null;
    callback(userdata, error.Canceled);
    return .disarm;
}

pub fn accept(
    io: *XevIo,
    listener: Listener,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.AcceptError!Socket) void,
) void {
    const entry = io.listenerEntry(listener);
    assert(entry.open);
    assert(entry.armed_accept == null);
    entry.armed_accept = completion;
    if (comptime !delivers_accept_cancel) {
        // Kept only so `listenClose` can make the delivery the backend
        // will not. Erased through a shim rather than stored generically:
        // one entry serves every `accept` on this listener, and they all
        // share the caller's type.
        entry.orphan_userdata = userdata;
        entry.orphan_callback = (struct {
            fn erased(context: *anyopaque, result: Io.AcceptError!Socket) void {
                callback(@ptrCast(@alignCast(context)), result);
            }
        }).erased;
    }
    const tcp = xev.TCP.initFd(entry.fd);
    tcp.accept(&io.loop, completion, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            accept_completion: *xev.Completion,
            result: xev.AcceptError!xev.TCP,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            io_inner.clearArmedAccept(accept_completion);
            io_inner.recordPressure(accept_completion);
            callback(context.?, if (result) |conn|
                @as(Socket, @fromBackingInt(@intCast(conn.fd)))
            else |err|
                mapAcceptError(err));
            return .disarm;
        }
    }).adapter);
}

/// Dial one endpoint (§4). The address union's branch lives here, which
/// is the point of taking a union at the seam: `AF_UNIX` needs a
/// different socket family and a different `sockaddr`, and both are
/// syscall-shaped facts that §4 confines to this file.
pub fn connect(
    io: *XevIo,
    address: *const Io.Address,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.ConnectError!Socket) void,
) void {
    const posix_address = posixAddressOf(address) catch {
        // A path the loader accepted cannot overflow a `sockaddr_un`, so
        // this arm is a caller that reached past config validation —
        // reported as this op's failure rather than asserted, because
        // the seam's contract is that every dial reaches a completion.
        return failConnect(io, completion, Userdata, userdata, callback);
    };
    const tcp = xev.TCP.initAddress(posix_address) catch {
        // Kernel pressure (§8): report as this op's failure, through
        // the same deferred path the address arm above takes.
        return failConnect(io, completion, Userdata, userdata, callback);
    };
    tcp.connectAddress(&io.loop, completion, posix_address, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            connect_completion: *xev.Completion,
            socket: xev.TCP,
            result: xev.ConnectError!void,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            io_inner.recordPressure(connect_completion);
            if (result) |_| {
                callback(context.?, @as(Socket, @fromBackingInt(@intCast(socket.fd))));
            } else |err| {
                closeFd(socket.fd);
                // Widened to anyerror: each xev backend exposes a different
                // ConnectError set (io_uring says TimedOut, kqueue says
                // ConnectionTimedOut), and a switch may only name members.
                callback(context.?, switch (@as(anyerror, err)) {
                    error.ConnectionRefused => error.Refused,
                    // A routing failure and a dial timeout are both "the
                    // endpoint could not be reached" — distinct from
                    // kernel-pressure/unknown (Unexpected), so upstream
                    // health logic (deferred) can tell them apart.
                    error.HostUnreachable => error.Unreachable,
                    error.TimedOut, error.ConnectionTimedOut => error.Unreachable,
                    error.Canceled => error.Canceled,
                    else => error.Unexpected,
                });
            }
            return .disarm;
        }
    }).adapter);
}

/// The posix form of a seam address, built here because a `sockaddr` is
/// a syscall's shape and §4 keeps those in this file.
fn posixAddressOf(address: *const Io.Address) error{NameTooLong}!xev_net.Address {
    return switch (address.*) {
        .ip => |ip| xev_net.Address.fromIpAddress(ip),
        .unix => |path| try xev_net.Address.initUnix(path),
    };
}

/// Deliver a connect failure the caller can still act on: asynchronously,
/// via a zero-delay timer, so a callback never runs inline with the
/// submission that asked for it — the invariant every other op here
/// holds, and the reason a failed dial still reaches a terminal
/// completion and releases its slot (§5).
fn failConnect(
    io: *XevIo,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.ConnectError!Socket) void,
) void {
    io.timer.run(&io.loop, completion, 0, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            timer_completion: *xev.Completion,
            result: xev.Timer.RunError!void,
        ) xev.CallbackAction {
            _ = loop;
            _ = timer_completion;
            result catch {};
            callback(context.?, error.Unexpected);
            return .disarm;
        }
    }).adapter);
}

/// Teardown of a pending connect (§5): IORING_OP_ASYNC_CANCEL on the
/// connect op, so even a black-holed dial reaches a terminal completion
/// (error.Canceled) and its slot can be released.
pub fn connectCancel(
    io: *XevIo,
    connect_completion: *Completion,
    cancel_completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata) void,
) void {
    loopCancel(&io.loop, connect_completion, cancel_completion, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            inner_completion: *xev.Completion,
            result: xev.CancelError!void,
        ) xev.CallbackAction {
            _ = loop;
            _ = inner_completion;
            // NotFound: the connect already completed — a legal race.
            result catch {};
            callback(context.?);
            return .disarm;
        }
    }).adapter);
}

pub fn recv(
    io: *XevIo,
    socket: Socket,
    buffer: []u8,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.RecvError!u32) void,
) void {
    assert(buffer.len >= 1);
    const tcp = xev.TCP.initFd(@backingInt(socket));
    tcp.read(&io.loop, completion, .{ .slice = buffer }, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            read_completion: *xev.Completion,
            tcp_inner: xev.TCP,
            read_buffer: xev.ReadBuffer,
            result: xev.ReadError!usize,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            io_inner.recordPressure(read_completion);
            _ = tcp_inner;
            _ = read_buffer;
            // anyerror: kqueue's ReadError has no ConnectionResetByPeer.
            callback(context.?, if (result) |n|
                @as(u32, @intCast(n))
            else |err| switch (@as(anyerror, err)) {
                error.EOF => error.EndOfStream,
                error.ConnectionResetByPeer => error.Reset,
                error.Canceled => error.Canceled,
                else => error.Unexpected,
            });
            return .disarm;
        }
    }).adapter);
}

/// A recv that carries no buffer (§5's head-buffer ring). On io_uring the
/// fork's `recv_group` op lets the kernel bind one at delivery time; on
/// other backends the free stack binds one here at arm time — same
/// contract, no density win, which only the io_uring deployment claims.
pub fn recvGroup(
    io: *XevIo,
    socket: Socket,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.RecvGroupError!Io.GroupRecv) void,
) void {
    assert(io.group_count >= 1);
    if (comptime uses_buf_ring) {
        assert(io.group_br != null);
        completion.* = .{
            .op = .{ .recv_group = .{
                .fd = @backingInt(socket),
                .group_id = buffer_group_id,
                .max_len = io.group_bytes,
            } },
            .userdata = userdata,
            .callback = (struct {
                fn adapter(
                    context: ?*anyopaque,
                    loop: *xev.Loop,
                    inner: *xev.Completion,
                    result: xev.Result,
                ) xev.CallbackAction {
                    const io_inner: *XevIo = @fieldParentPtr("loop", loop);
                    io_inner.recordPressure(inner);
                    const typed: *Userdata = @ptrCast(@alignCast(context.?));
                    callback(typed, if (result.recv_group) |n| ok: {
                        // Bytes delivered ⇒ the kernel selected a buffer
                        // and said so in the cqe flags; trust its word
                        // over any assumption (the fork pins this).
                        const id = inner.bufferId() orelse unreachable;
                        assert(n >= 1);
                        assert(!io_inner.group_checked_out[id]);
                        io_inner.group_checked_out[id] = true;
                        break :ok Io.GroupRecv{ .len = @intCast(n), .buffer_id = id };
                    } else |err| switch (err) {
                        error.EOF => error.EndOfStream,
                        error.ConnectionResetByPeer => error.Reset,
                        error.Canceled => error.Canceled,
                        error.NoBuffers => error.NoBuffers,
                        else => error.Unexpected,
                    });
                    return .disarm;
                }
            }).adapter,
        };
        io.loop.add(completion);
    } else {
        io.recvGroupEmulated(socket, completion, Userdata, userdata, callback);
    }
}

/// The non-io_uring arm of `recvGroup`: bind a free buffer now and issue a
/// classic recv into it; with none free, deliver NoBuffers through a
/// zero-delay timer so exhaustion still arrives as a completion, never
/// re-entrantly from inside the arm call.
fn recvGroupEmulated(
    io: *XevIo,
    socket: Socket,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.RecvGroupError!Io.GroupRecv) void,
) void {
    if (io.group_free_len == 0) {
        io.timer.run(&io.loop, completion, 0, Userdata, userdata, (struct {
            fn adapter(
                context: ?*Userdata,
                loop: *xev.Loop,
                timer_completion: *xev.Completion,
                result: xev.Timer.RunError!void,
            ) xev.CallbackAction {
                _ = loop;
                _ = timer_completion;
                result catch @panic("zero-delay timer failed");
                callback(context.?, error.NoBuffers);
                return .disarm;
            }
        }).adapter);
        return;
    }
    io.group_free_len -= 1;
    const id = io.group_free[io.group_free_len];
    const tcp = xev.TCP.initFd(@backingInt(socket));
    tcp.read(&io.loop, completion, .{ .slice = io.sliceForId(id) }, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            read_completion: *xev.Completion,
            tcp_inner: xev.TCP,
            read_buffer: xev.ReadBuffer,
            result: xev.ReadError!usize,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            io_inner.recordPressure(read_completion);
            _ = tcp_inner;
            // The id rides back in the buffer itself: its offset in the
            // slab is the id, so nothing per-op has to store it.
            const bound: u16 = @intCast(@divExact(
                @intFromPtr(read_buffer.slice.ptr) - @intFromPtr(io_inner.group_slab.ptr),
                io_inner.group_bytes,
            ));
            callback(context.?, if (result) |n| ok: {
                assert(n >= 1);
                assert(!io_inner.group_checked_out[bound]);
                io_inner.group_checked_out[bound] = true;
                break :ok Io.GroupRecv{ .len = @intCast(n), .buffer_id = bound };
            } else |err| refund: {
                // No bytes ⇒ no consumption, matching the kernel twin:
                // the buffer goes back before the error is delivered.
                io_inner.group_free[io_inner.group_free_len] = bound;
                io_inner.group_free_len += 1;
                // anyerror: kqueue's ReadError has no ConnectionResetByPeer.
                break :refund switch (@as(anyerror, err)) {
                    error.EOF => error.EndOfStream,
                    error.ConnectionResetByPeer => error.Reset,
                    error.Canceled => error.Canceled,
                    else => error.Unexpected,
                };
            });
            return .disarm;
        }
    }).adapter);
}

/// The bytes behind a `GroupRecv.buffer_id`, valid until returned.
pub fn bufferGroupSlice(io: *XevIo, buffer_id: u16) []u8 {
    // Only the holder of a delivered id may read it — the same ownership
    // assert SimIo makes, backed here by the seam's own tracking.
    assert(io.group_checked_out[buffer_id]);
    return io.sliceForId(buffer_id);
}

fn sliceForId(io: *XevIo, buffer_id: u16) []u8 {
    assert(buffer_id < io.group_count);
    return io.group_slab[@as(usize, buffer_id) * io.group_bytes ..][0..io.group_bytes];
}

/// The group's capacity — what a caller's own in-use accounting must
/// agree with, asserted at the composition site rather than trusted.
pub fn bufferGroupCount(io: *const XevIo) u32 {
    return io.group_count;
}

/// One buffer's size, on the same asserted-not-trusted terms.
pub fn bufferGroupBytes(io: *const XevIo) u32 {
    return io.group_bytes;
}

/// Give a selected buffer back to the group: on io_uring two stores and an
/// atomic tail bump — no syscall — republishing the id to the kernel; on
/// the emulation, a push onto the free stack.
pub fn bufferGroupReturn(io: *XevIo, buffer_id: u16) void {
    assert(buffer_id < io.group_count);
    // A double return would republish the id and let two receives alias
    // one buffer — corruption the kernel delivers silently, so it must
    // die here instead.
    assert(io.group_checked_out[buffer_id]);
    io.group_checked_out[buffer_id] = false;
    if (comptime uses_buf_ring) {
        const br = io.group_br orelse unreachable;
        linux.IoUring.buf_ring_add(br, io.sliceForId(buffer_id), buffer_id, io.group_mask, 0);
        linux.IoUring.buf_ring_advance(br, 1);
    } else {
        assert(io.group_free_len < io.group_count);
        io.group_free[io.group_free_len] = buffer_id;
        io.group_free_len += 1;
    }
}

pub fn send(
    io: *XevIo,
    socket: Socket,
    bytes: []const u8,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.SendError!u32) void,
) void {
    assert(bytes.len >= 1);
    const tcp = xev.TCP.initFd(@backingInt(socket));
    tcp.write(&io.loop, completion, .{ .slice = bytes }, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            write_completion: *xev.Completion,
            tcp_inner: xev.TCP,
            write_buffer: xev.WriteBuffer,
            result: xev.WriteError!usize,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            io_inner.recordPressure(write_completion);
            _ = tcp_inner;
            _ = write_buffer;
            // anyerror: kqueue's WriteError has no ConnectionResetByPeer.
            callback(context.?, if (result) |n|
                @as(u32, @intCast(n))
            else |err| switch (@as(anyerror, err)) {
                error.ConnectionResetByPeer => error.Reset,
                // EPIPE. The peer is gone and this write can never land —
                // the same verdict as a reset, and emphatically not the §8
                // kernel-pressure rung it used to fall into. libxev maps
                // the errno for us (`.PIPE => error.BrokenPipe`); naming it
                // here is what was missing, and it made ordinary client
                // disconnects read as resource exhaustion.
                error.BrokenPipe => error.Reset,
                error.Canceled => error.Canceled,
                else => error.Unexpected,
            });
            return .disarm;
        }
    }).adapter);
}

/// Reopen the `file` sink at its configured path (§8 rotation): open the
/// new fd *first* — on failure the old one stays and the caller keeps
/// writing where lines were already landing — then close the old and
/// swap. Legal only between log writes: the caller (the access log's
/// swap-between-completions discipline) is what guarantees no in-flight
/// op holds the fd being closed. Asking this of a stdout sink is
/// asserted misuse — stdout has no path to reopen.
///
/// Deliberately synchronous on the live loop, unlike every data-path op
/// and unlike the rule `logWrite` states below — a priced exception, not
/// an oversight: rotation is operator-initiated and rare (per day, not
/// per request), the pair costs two metadata syscalls on the filesystem
/// the operator chose for their logs, and the async alternative is a
/// fork op (`IORING_OP_OPENAT` — the op union is closed, §4 pin policy)
/// plus a swap state machine, bought for an event that happens less
/// often than a health probe. What the trade accepts: a log directory on
/// a *hung* filesystem (NFS with a dead server) stalls the loop for the
/// open's duration at rotation time. An operator whose log directory can
/// hang has a deployment problem no proxy can absorb.
pub fn logReopen(io: *XevIo) Io.LogReopenError!void {
    const path = io.log_sink_path orelse unreachable;
    assert(io.log_sink_fd != log_sink_stdout);
    const new_fd = openLogSink(path) catch return error.Unexpected;
    assert(new_fd >= 0);
    closeFd(io.log_sink_fd);
    io.log_sink_fd = new_fd;
}

/// Write one batch of access-log bytes to the sink (§8). A ring op, not a
/// direct `write`: the sink is whatever the operator pointed stdout at, or
/// a file on whatever filesystem they named, and a pipe whose reader has
/// stalled — or a disk that is busy — would block the whole loop for as
/// long as it stays stalled, the one thing this proxy must never do. Through
/// the ring the kernel punts a would-block write to its own worker and the
/// loop keeps serving; the caller's staging buffer absorbs the interval and
/// drops when it cannot (§8's ladder, applied to logging).
///
/// `xev.File` rather than `xev.TCP`: the io_uring backend submits `send`
/// for a TCP write, which a non-socket fd answers with ENOTSOCK.
pub fn logWrite(
    io: *XevIo,
    bytes: []const u8,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.LogWriteError!u32) void,
) void {
    assert(bytes.len >= 1);
    const file = xev.File.initFd(io.log_sink_fd);
    file.write(&io.loop, completion, .{ .slice = bytes }, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            write_completion: *xev.Completion,
            file_inner: xev.File,
            write_buffer: xev.WriteBuffer,
            result: xev.WriteError!usize,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            // The sink's failures are not §8 kernel pressure and must not be
            // witnessed as it, but a classified cause left over from an
            // earlier op would be read as this one's — clear it, the same
            // honest reset `setNodelay` performs when it has no completion
            // to classify from.
            io_inner.recordPressure(write_completion);
            _ = file_inner;
            _ = write_buffer;
            callback(context.?, if (result) |n|
                @as(u32, @intCast(n))
            else |_|
                error.Unexpected);
            return .disarm;
        }
    }).adapter);
}

/// Who is on the other end of an accepted socket (§8 access log). A
/// `getpeername` rather than the sockaddr libxev's accept op fills:
/// that field is a bare `posix.sockaddr`, 16 bytes, so the kernel
/// truncates every IPv6 peer into it. One syscall per admitted connection
/// — against the accept's ring op, the `setNodelay` setsockopt, and the
/// dial that follows it, an unmeasurable addition on a path that runs once
/// per connection, never per request.
pub fn peerAddress(io: *XevIo, socket: Socket) std.Io.net.IpAddress {
    _ = io;
    return process.addressOf(@backingInt(socket), posix.system.getpeername);
}

/// This end of the pair: the address the peer connected *to*, which is
/// the destination a §6 send header states. Same syscall trade as
/// `peerAddress`, and asked at the one site that needs it rather than
/// stored — the socket is live for the whole call by construction.
pub fn localAddress(io: *XevIo, socket: Socket) std.Io.net.IpAddress {
    _ = io;
    return process.addressOf(@backingInt(socket), posix.system.getsockname);
}

pub fn close(
    io: *XevIo,
    socket: Socket,
    completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata) void,
) void {
    const tcp = xev.TCP.initFd(@backingInt(socket));
    tcp.close(&io.loop, completion, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            close_completion: *xev.Completion,
            tcp_inner: xev.TCP,
            result: xev.CloseError!void,
        ) xev.CallbackAction {
            _ = loop;
            _ = close_completion;
            _ = tcp_inner;
            // Close failures carry no actionable signal; the fd is gone
            // either way.
            result catch {};
            callback(context.?);
            return .disarm;
        }
    }).adapter);
}

pub fn timerStart(
    io: *XevIo,
    completion: *Completion,
    delay_ns: u64,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.TimerError!void) void,
) void {
    // Round up: a deadline may fire late, never early (§4).
    const delay_ms = std.math.divCeil(u64, delay_ns, std.time.ns_per_ms) catch unreachable;
    io.timer.run(&io.loop, completion, delay_ms, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            timer_completion: *xev.Completion,
            result: xev.Timer.RunError!void,
        ) xev.CallbackAction {
            _ = loop;
            _ = timer_completion;
            callback(context.?, if (result) |_| {} else |err| switch (err) {
                error.Canceled => error.Canceled,
                error.Unexpected => @panic("kernel timer op failed"),
            });
            return .disarm;
        }
    }).adapter);
}

pub fn timerCancel(
    io: *XevIo,
    timer_completion: *Completion,
    cancel_completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata) void,
) void {
    io.timer.cancel(&io.loop, timer_completion, cancel_completion, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            inner_completion: *xev.Completion,
            result: xev.Timer.CancelError!void,
        ) xev.CallbackAction {
            _ = loop;
            _ = inner_completion;
            // NotFound means the timer already fired — a legal race (§4).
            result catch {};
            callback(context.?);
            return .disarm;
        }
    }).adapter);
}

pub fn signalWait(
    io: *XevIo,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.Signal) void,
) void {
    assert(io.signal_callback == null);
    io.signal_userdata = userdata;
    io.signal_callback = (struct {
        fn erased(context: ?*anyopaque, signal: Io.Signal) void {
            callback(@ptrCast(@alignCast(context.?)), signal);
        }
    }).erased;
    io.notifier.wait(&io.loop, &io.notifier_completion, XevIo, io, onNotifierWake);
}

/// Async-signal-safe: an atomic bitmask store plus an eventfd write. One
/// of the two functions in the codebase legal to call from a sigaction
/// handler (§4) — `onAlarmFromHandler` is the other, and the pair differ
/// in the one way that matters: this hands the signal to the loop, that
/// one gives up on the loop entirely.
pub fn notifySignalFromHandler(io: *XevIo, signal: Io.Signal) void {
    _ = io.signal_mask.fetchOr(signalBit(signal), .release);
    io.notifier.notify() catch {};
}

// -- the process (#417) --
//
// What only a program owning a process may do: raise its descriptor
// limit and install its signal dispositions. Here rather than in the
// application, so the one place raw syscalls are written stays this
// directory, and an embedder's binary inherits the sequence `zoxy.App`
// runs instead of copying it.

/// The loop a SIGTERM, SIGINT or SIGHUP is delivered to. Set once, by
/// `installProcessSignals`, before any handler that reads it exists.
var signal_target: ?*XevIo = null;

/// Install the process's signal dispositions (§4, §8), aimed at `io`:
///
/// - SIGTERM and SIGINT start the drain, and SIGHUP reopens the access
///   log, each through the loop's own eventfd;
/// - SIGALRM is the watchdogs' (#226, #311): it never reaches the loop,
///   because a loop that stopped delivering is what it exists to report;
/// - SIGPIPE and SIGUSR1 are ignored.
///
/// Before `Server.start`, which arms the serving watchdog: the seam
/// refuses to arm an alarm whose handler is not installed, since
/// SIGALRM's default action is to terminate. Installing early also means
/// a SIGTERM that arrives during startup is recorded and drained once the
/// loop runs, rather than killing a process mid-bind.
pub fn installProcessSignals(io: *XevIo) void {
    assert(signal_target == null);
    signal_target = io;
    const action = posix.Sigaction{
        .handler = .{ .handler = onRawSignal },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(.TERM, &action, null);
    posix.sigaction(.INT, &action, null);
    posix.sigaction(.HUP, &action, null);
    const alarm_action = posix.Sigaction{
        .handler = .{ .handler = onAlarm },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(.ALRM, &alarm_action, null);
    // Only now may anything arm one.
    alarmHandlerInstalled();
    // A proxy must not die because something downstream of it went away.
    // The access log writes to a pipe the operator owns (§8), and a
    // `write` to a pipe with no reader raises SIGPIPE, whose default
    // action is to terminate — an operator closing `zoxy config.json | jq`
    // would take the data path with it. Ignoring it turns that into the
    // EPIPE the sink already handles by declaring itself broken. Socket
    // sends are covered too: io_uring sets MSG_NOSIGNAL for them, but a
    // proxy relying on that for its liveness is relying on a detail of a
    // dependency's submission path.
    const ignore = posix.Sigaction{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(.PIPE, &ignore, null);
    // SIGUSR1 carried the counter dump until #310 removed it, and its
    // default disposition is *terminate*: ignored, so an operator's muscle
    // memory cannot become an outage.
    posix.sigaction(.USR1, &ignore, null);
    assert(signal_target == io);
}

/// Async-signal-safe by delegation: one `write` and one `_exit`. Nothing
/// here reads process state or asserts — a panic locks stdio and captures
/// a stack trace, none of which a signal handler may do.
fn onAlarm(signal_number: posix.SIG) callconv(.c) void {
    if (signal_number != .ALRM) return;
    onAlarmFromHandler();
}

/// Async-signal-safe: the loop's atomic mask and eventfd wake (§4), and
/// nothing else.
fn onRawSignal(signal_number: posix.SIG) callconv(.c) void {
    const signal: Io.Signal = switch (signal_number) {
        .TERM, .INT => .terminate,
        .HUP => .reopen_log,
        else => return,
    };
    const io = signal_target orelse return;
    io.notifySignalFromHandler(signal);
}

/// The classified cause of the op currently being delivered (§8). Valid
/// only inside a completion callback: the adapters set it immediately
/// before invoking the caller, so anything reading it later sees a stale
/// answer. `Server.witnessKernelPressure` reads it in the callback, which
/// is the only place it means anything.
pub fn lastPressure(io: *const XevIo) Io.Pressure {
    return io.last_pressure;
}

/// Classify the completion's recorded errno into a cause the operator can
/// act on. The errno itself rides along, so a `.other` is still a lead
/// rather than a dead end.
///
/// `result_errno` comes from the audited fork (zoxy-io/libxev#2): libxev's
/// own mapping funnels every unnamed errno through `posix.unexpectedErrno`
/// and keeps nothing, so without that field this classification would have
/// no input at all.
fn recordPressure(io: *XevIo, completion: *const Completion) void {
    // io_uring only: `result_errno` is the audited fork's field, and the
    // fork touched only that backend. kqueue keeps macOS usable as a dev
    // box (§4) and must build, so it reports unclassified rather than
    // guessing — the same honest fallback `setNodelay` uses when it has no
    // completion to read. If macOS ever needs the classification, the
    // kqueue backend needs the field first.
    if (comptime xev.backend != .io_uring) {
        io.last_pressure = Io.Pressure.none;
        return;
    }
    const errno = completion.result_errno;
    io.last_pressure = .{
        .cause = switch (errno) {
            .NOBUFS => .out_of_buffers,
            .NOMEM => .out_of_memory,
            .MFILE, .NFILE => .fd_limit,
            .ADDRNOTAVAIL => .address_unavailable,
            else => .other,
        },
        .errno = @backingInt(errno),
    };
}

pub fn setNodelay(io: *XevIo, socket: Socket) Io.SetOptionError!void {
    const enable: i32 = 1;
    posix.setsockopt(
        @backingInt(socket),
        posix.IPPROTO.TCP,
        posix.TCP.NODELAY,
        std.mem.asBytes(&enable),
    ) catch {
        // Synchronous, so there is no completion to read: `setsockopt`
        // already mapped the errno to a Zig error and kept nothing either.
        // Reported as unclassified rather than guessed at.
        io.last_pressure = Io.Pressure.none;
        return error.Unexpected;
    };
}

comptime {
    // `recordPressure` reaches for a field only the io_uring backend has.
    // Pinning that here means a kqueue build fails at this assertion with
    // a reason, rather than at the field access with a bare "no field
    // named result_errno" three call layers away.
    if (xev.backend == .io_uring) {
        assert(@hasField(Completion, "result_errno"));
    }
}

pub fn setLingerRst(io: *XevIo, socket: Socket) Io.SetOptionError!void {
    const value: posix.linger = .{ .onoff = 1, .linger = 0 };
    posix.setsockopt(
        @backingInt(socket),
        posix.SOL.SOCKET,
        posix.SO.LINGER,
        std.mem.asBytes(&value),
    ) catch {
        // Same reasoning as `setNodelay`: synchronous, no completion, so
        // unclassified rather than guessed. Symmetric on purpose — today
        // the only caller swallows this error (§8 shedding never blocks),
        // but a future one that witnesses it must not read the *previous*
        // failure's cause.
        io.last_pressure = Io.Pressure.none;
        return error.Unexpected;
    };
}

pub fn shutdown(io: *XevIo, socket: Socket, how: Io.ShutdownHow) void {
    _ = io;
    const posix_how: i32 = switch (how) {
        .read => posix.SHUT.RD,
        .write => posix.SHUT.WR,
        .both => posix.SHUT.RDWR,
    };
    const rc = posix.system.shutdown(@backingInt(socket), posix_how);
    const errno = posix.errno(rc);
    // NOTCONN: the peer tore the connection down first — a legal race.
    assert(errno == .SUCCESS or errno == .NOTCONN);
}

pub fn closeNow(io: *XevIo, socket: Socket) void {
    _ = io;
    closeFd(@backingInt(socket));
}

/// Monotonic nanoseconds, refreshed at most once per tick (DESIGN.md §4):
/// every `nowNs` inside one tick answers with the same value.
///
/// The io_uring backend does NOT refresh `cached_now` each tick — the tick
/// only marks it `now_outdated` and refreshes lazily (in `loop.now()`, or
/// when a timer is armed). Reading the field raw would return the time of
/// the last timer submission, arbitrarily stale, so deadlines set on
/// activity would never actually move. Refresh here when stale, through
/// libxev's own `update_now` — which only assigns on a successful read, so
/// a failed one leaves the flag set and the next caller retries.
///
/// **Precise**, where this read `CLOCK_MONOTONIC_COARSE` until now (#39).
/// That choice was right for the consumers it had: every one was a
/// second-scale deadline (idle/connect/drain/max-lifetime), ~ms resolution
/// was ample, and the coarse read is a vvar-page load with no TSC access.
/// #299 gave the clock a consumer of a different kind — the §8 latency
/// histogram, and the access log's duration beside it — and for a 45 µs
/// exchange a millisecond granule is not a rounding error, it is the whole
/// measurement. Paying the precise read *here* is what buys those two the
/// right to be free: one read per tick, amortized across the completion
/// batch, in place of the two `clock_gettime`s per *request* that #299
/// first put on the exchange path. §9 measured the swap.
///
/// The added cost is small and partly already spent: `update_now` is the
/// same call libxev makes whenever it arms a timer, so a tick that touches
/// any deadline pays nothing new. It also retires the coarse/precise split
/// that let one tick's `cached_now` be coarse and the next one's precise —
/// one clock, one resolution, and a timeline that cannot step backwards,
/// which is what lets the duration sites subtract without saturating.
///
/// The hash pin (build.zig.zon) fixes the field layout reached into here.
/// The kqueue backend (macOS bench runs) has no `now_outdated` flag: its
/// tick refreshes `cached_now` itself, so the raw read is already current.
pub fn nowNs(io: *XevIo) u64 {
    if (comptime @hasField(@FieldType(xev.Loop, "flags"), "now_outdated")) {
        if (io.loop.flags.now_outdated) io.loop.update_now();
    }
    const cached = io.loop.cached_now;
    // `update_now` reads CLOCK_MONOTONIC, which is non-negative on a
    // running kernel; the casts below would panic rather than wrap, so the
    // invariant is stated where it is relied on.
    assert(cached.sec >= 0);
    assert(cached.nsec >= 0);
    return @as(u64, @intCast(cached.sec)) * std.time.ns_per_s +
        @as(u64, @intCast(cached.nsec));
}

pub fn run(io: *XevIo) Io.RunError!void {
    // anyerror: CompletionQueueOvercommitted exists only on io_uring.
    io.loop.run(.until_done) catch |err| switch (@as(anyerror, err)) {
        error.CompletionQueueOvercommitted => @panic(
            "ring budget violated: completion queue overcommitted (DESIGN.md §8)",
        ),
        else => return error.Unexpected,
    };
}

pub fn stop(io: *XevIo) void {
    io.loop.stop();
}

/// Always: this process's stderr is an operator's, and a give-up is the
/// last thing it will ever say. Only the simulator has a reason to answer
/// otherwise.
pub fn wantsOperatorDump(io: *const XevIo) bool {
    _ = io;
    return true;
}

/// Give up on this process: the caller has found a state it cannot
/// recover from and has already said what it was (§8's drain backstop is
/// the one caller). Behind the seam because a raw process exit is a
/// syscall, and those live here — but also because a caller that exits
/// directly can never be gated: the simulator would lose the process it
/// is running the scenario in, so the one path that matters would be the
/// one no test could enter.
///
/// Not `noreturn`, though this one never returns: the signature is the
/// seam's, and the simulator's implementation has to come back so the
/// scenario it is running can be asked what happened.
pub fn abort(io: *XevIo, code: u8) void {
    assert(code != 0); // A give-up is never a success.
    _ = io;
    std.process.exit(code);
}

fn onNotifierWake(
    context: ?*XevIo,
    loop: *xev.Loop,
    completion: *xev.Completion,
    result: xev.Async.WaitError!void,
) xev.CallbackAction {
    _ = loop;
    _ = completion;
    result catch @panic("signal eventfd wait failed");
    const io = context.?;
    const mask = io.signal_mask.swap(0, .acquire);
    const callback = io.signal_callback orelse return .rearm;
    if (mask & signalBit(.terminate) != 0) {
        callback(io.signal_userdata, .terminate);
    }
    if (mask & signalBit(.reopen_log) != 0) {
        callback(io.signal_userdata, .reopen_log);
    }
    // The internal signal wait is the one legitimate `.rearm`: an eventfd
    // read has no stale-time hazard, unlike timers.
    return .rearm;
}

/// Bind a datagram socket (#449). No SO_REUSEPORT, unlike `listenIp`: for
/// TCP the kernel hands a process whole connections, but for UDP it
/// hashes each datagram's 4-tuple to a socket, so a client whose address
/// changed would land on a sibling process holding none of its state. A
/// second process asking for the same port is therefore refused with
/// `AddressInUse`, which an operator reads, where sharing it would break
/// connections at random.
pub fn udpBind(io: *XevIo, address: std.Io.net.IpAddress) Io.ListenError!UdpSocket {
    // socket() failing — EMFILE, ENFILE — is unclassified here, as for
    // `listenIp`: startup binds every listener before serving, and the fd
    // budget it asserts first is what keeps those out of reach.
    io.last_pressure = Io.Pressure.none;
    const udp = xev.UDP.init(address) catch return error.Unexpected;
    const posix_address = xev_net.Address.fromIpAddress(address);
    const rc = posix.system.bind(udp.fd, &posix_address.any, posix_address.getOsSockLen());
    const errno = posix.errno(rc);
    if (errno != .SUCCESS) {
        closeFd(udp.fd);
        return switch (errno) {
            .ADDRINUSE => error.AddressInUse,
            .ADDRNOTAVAIL => error.AddressUnavailable,
            .ACCES => error.AccessDenied,
            else => error.Unexpected,
        };
    }
    assert(udp.fd >= 0);
    return @fromBackingInt(@intCast(udp.fd));
}

/// The address a datagram socket is bound to, its port resolved when the
/// bind asked for zero.
pub fn udpAddress(io: *XevIo, socket: UdpSocket) std.Io.net.IpAddress {
    _ = io;
    var storage: posix.sockaddr.storage = undefined;
    var length: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    const rc = posix.system.getsockname(@backingInt(socket), @ptrCast(&storage), &length);
    // A bound socket this process owns: getsockname has nothing to refuse.
    assert(posix.errno(rc) == .SUCCESS);
    const address = xev_net.Address.initPosix(@ptrCast(&storage)).toIpAddress();
    assert(address.getPort() != 0);
    return address;
}

/// One datagram into `buffer` (#449). An empty datagram is legal, and
/// libxev reports it as end of stream, which a datagram socket has none
/// of: it is delivered as a zero-length datagram instead.
pub fn recvFrom(
    io: *XevIo,
    socket: UdpSocket,
    buffer: []u8,
    completion: *DatagramCompletion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.RecvFromError!Io.Datagram) void,
) void {
    assert(buffer.len >= 1);
    assert(buffer.len <= std.math.maxInt(u32));
    const udp = xev.UDP.initFd(@backingInt(socket));
    udp.read(&io.loop, &completion.completion, &completion.state, .{ .slice = buffer }, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            inner: *xev.Completion,
            state: *xev.UDP.State,
            peer: std.Io.net.IpAddress,
            udp_inner: xev.UDP,
            read_buffer: xev.ReadBuffer,
            result: xev.ReadError!usize,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            io_inner.recordPressure(inner);
            _ = state;
            _ = udp_inner;
            if (result) |n| assert(n <= read_buffer.slice.len) else |_| {}
            callback(context.?, if (result) |n|
                Io.Datagram{ .len = @intCast(n), .peer = peer }
            else |err| switch (@as(anyerror, err)) {
                error.EOF => Io.Datagram{ .len = 0, .peer = peer },
                error.Canceled => error.Canceled,
                else => error.Unexpected,
            });
            return .disarm;
        }
    }).adapter);
}

/// How many datagrams one `sendTo` may carry on `socket`: UDP GSO's limit
/// where the kernel takes `UDP_SEGMENT` (asked by setting it to zero, which
/// is no segmenting at all and changes nothing), one where it does not, and
/// one off io_uring, whose op this backend builds for it.
pub fn udpSegmentsMax(io: *XevIo, socket: UdpSocket) u16 {
    _ = io;
    if (comptime xev.backend != .io_uring) return 1;
    const zero: i32 = 0;
    posix.setsockopt(@backingInt(socket), sol_udp, udp_segment, std.mem.asBytes(&zero)) catch return 1;
    return udp_segments_max;
}

/// Datagrams to `peer` (#449): one, or with `segment` set, `bytes` cut into
/// datagrams of that many octets by the kernel (UDP GSO) — one op and one
/// trip through the stack for all of them. The address is copied into the
/// op's state, so the caller's need not outlive the call.
pub fn sendTo(
    io: *XevIo,
    socket: UdpSocket,
    bytes: []const u8,
    segment: u16,
    peer: *const std.Io.net.IpAddress,
    completion: *DatagramCompletion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.SendToError!u32) void,
) void {
    assert(bytes.len >= 1);
    assert(peer.getPort() != 0);
    if (comptime xev.backend == .io_uring) {
        if (segment != 0 and bytes.len > segment) {
            return io.sendSegmented(socket, bytes, segment, peer, completion, Userdata, userdata, callback);
        }
    } else {
        // `udpSegmentsMax` answers one off io_uring, so no caller segments
        // here; the op that carries the segment is io_uring's alone.
        assert(segment == 0 or bytes.len <= segment);
    }
    const udp = xev.UDP.initFd(@backingInt(socket));
    udp.write(&io.loop, &completion.completion, &completion.state, peer.*, .{ .slice = bytes }, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            inner: *xev.Completion,
            state: *xev.UDP.State,
            udp_inner: xev.UDP,
            write_buffer: xev.WriteBuffer,
            result: xev.WriteError!usize,
        ) xev.CallbackAction {
            const io_inner: *XevIo = @fieldParentPtr("loop", loop);
            io_inner.recordPressure(inner);
            _ = state;
            _ = udp_inner;
            _ = write_buffer;
            callback(context.?, if (result) |n|
                @as(u32, @intCast(n))
            else |err| switch (@as(anyerror, err)) {
                error.Canceled => error.Canceled,
                else => error.Unexpected,
            });
            return .disarm;
        }
    }).adapter);
}

/// `sendTo`'s segmented half: a sendmsg op built here, because libxev's
/// UDP watcher writes no control message, carrying `UDP_SEGMENT`.
fn sendSegmented(
    io: *XevIo,
    socket: UdpSocket,
    bytes: []const u8,
    segment: u16,
    peer: *const std.Io.net.IpAddress,
    completion: *DatagramCompletion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata, Io.SendToError!u32) void,
) void {
    comptime assert(xev.backend == .io_uring);
    assert(segment >= 1);
    assert(bytes.len > segment);
    assert(bytes.len <= @as(usize, segment) * udp_segments_max);
    const message = &completion.segmented;
    message.address = xev_net.Address.fromIpAddress(peer.*);
    message.iov = .{.{ .base = bytes.ptr, .len = bytes.len }};
    message.control = .{
        .len = SegmentControl.length,
        .level = sol_udp,
        .kind = udp_segment,
        .segment = segment,
    };
    message.msghdr = .{
        .name = &message.address.any,
        .namelen = message.address.getOsSockLen(),
        .iov = &message.iov,
        .iovlen = 1,
        .control = &message.control,
        .controllen = @sizeOf(SegmentControl),
        .flags = 0,
    };
    completion.completion = .{
        .op = .{ .sendmsg = .{ .fd = @backingInt(socket), .msghdr = &message.msghdr } },
        .userdata = userdata,
        .callback = (struct {
            fn adapter(
                context: ?*anyopaque,
                loop: *xev.Loop,
                inner: *xev.Completion,
                result: xev.Result,
            ) xev.CallbackAction {
                const io_inner: *XevIo = @fieldParentPtr("loop", loop);
                io_inner.recordPressure(inner);
                const owner: *Userdata = @ptrCast(@alignCast(context.?));
                callback(owner, if (result.sendmsg) |n|
                    @as(u32, @intCast(n))
                else |err| switch (@as(anyerror, err)) {
                    error.Canceled => error.Canceled,
                    // What a kernel or device that cannot segment answers
                    // (udp_send_skb: EIO without checksum offload; EINVAL
                    // for a segment it will not cut).
                    else => switch (inner.result_errno) {
                        .IO, .INVAL, .OPNOTSUPP, .NOPROTOOPT => error.Unsupported,
                        else => error.Unexpected,
                    },
                });
                return .disarm;
            }
        }).adapter,
    };
    io.loop.add(&completion.completion);
}

/// Force an armed `recvFrom` (or `sendTo`) to deliver: a drain's way to
/// close a socket whose receives would otherwise wait forever (#449).
pub fn datagramCancel(
    io: *XevIo,
    target: *DatagramCompletion,
    cancel_completion: *Completion,
    comptime Userdata: type,
    userdata: *Userdata,
    comptime callback: fn (*Userdata) void,
) void {
    loopCancel(&io.loop, &target.completion, cancel_completion, Userdata, userdata, (struct {
        fn adapter(
            context: ?*Userdata,
            loop: *xev.Loop,
            inner_completion: *xev.Completion,
            result: xev.CancelError!void,
        ) xev.CallbackAction {
            _ = loop;
            _ = inner_completion;
            // NotFound: the op already completed — a legal race.
            result catch {};
            callback(context.?);
            return .disarm;
        }
    }).adapter);
}

/// Close a datagram socket with nothing armed on it (#449).
pub fn udpClose(io: *XevIo, socket: UdpSocket) void {
    _ = io;
    closeFd(@backingInt(socket));
}

/// Portable stand-in for the io_uring backend's `Loop.cancel` helper.
/// The kqueue backend (macOS, local bench runs) implements the same
/// `.cancel` op and `Result.cancel` plumbing but never grew the
/// convenience wrapper, so we build the completion by hand — the exact
/// body of io_uring's `Loop.cancel`.
fn loopCancel(
    loop: *xev.Loop,
    c: *xev.Completion,
    c_cancel: *xev.Completion,
    comptime Userdata: type,
    userdata: ?*Userdata,
    comptime cb: *const fn (
        ud: ?*Userdata,
        l: *xev.Loop,
        c: *xev.Completion,
        r: xev.CancelError!void,
    ) xev.CallbackAction,
) void {
    c_cancel.* = .{
        .op = .{
            .cancel = .{
                .c = c,
            },
        },
        .userdata = userdata,
        .callback = (struct {
            fn callback(
                ud: ?*anyopaque,
                l_inner: *xev.Loop,
                c_inner: *xev.Completion,
                r: xev.Result,
            ) xev.CallbackAction {
                return @call(.always_inline, cb, .{
                    @as(?*Userdata, if (Userdata == void) null else @ptrCast(@alignCast(ud))),
                    l_inner,
                    c_inner,
                    if (r.cancel) |_| {} else |err| err,
                });
            }
        }).callback,
    };
    loop.add(c_cancel);
}

fn onCancelReaped(
    context: ?*void,
    loop: *xev.Loop,
    completion: *xev.Completion,
    result: xev.CancelError!void,
) xev.CallbackAction {
    _ = context;
    _ = loop;
    _ = completion;
    // NotFound: the accept completed before the cancel landed. Fine —
    // either way its CQE has been or will be delivered.
    result catch {};
    return .disarm;
}

fn signalBit(signal: Io.Signal) u8 {
    const shift: u3 = @intCast(@backingInt(signal));
    return @as(u8, 1) << shift;
}

fn clearArmedAccept(io: *XevIo, completion: *xev.Completion) void {
    for (io.listeners[0..io.listeners_count]) |*entry| {
        if (entry.armed_accept == completion) {
            entry.armed_accept = null;
            return;
        }
    }
    unreachable; // Every accept completion belongs to a listener entry.
}

fn listenerEntry(io: *XevIo, listener: Listener) *ListenerEntry {
    assert(listener.index < io.listeners_count);
    return &io.listeners[listener.index];
}

fn listenerEntryConst(io: *const XevIo, listener: Listener) *const ListenerEntry {
    assert(listener.index < io.listeners_count);
    return &io.listeners[listener.index];
}

/// The answer when a socket cannot name an end of its pair. Distinguishable
/// in a log line — no real peer connects from port 0 — without needing an
/// optional at every consumer.
fn closeFd(fd: posix.socket_t) void {
    const rc = posix.system.close(fd);
    const errno = posix.errno(rc);
    assert(errno == .SUCCESS or errno == .INTR);
}
