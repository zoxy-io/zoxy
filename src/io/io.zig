//! The Io seam (DESIGN.md §4): the data path never names zev or an fd —
//! it is generic over a backend type that satisfies this contract
//! (`assertIoInterface`). One adapter implements it: `ZevIo`, generic over
//! zev's backend — the shipped one over io_uring, or kqueue for macOS
//! development, and `SimIo`, the same adapter over zev's deterministic
//! simulator (virtual sockets, virtual clock, seeded adversarial
//! scheduler — §9), which the tests and the sim harness run (#509).
//!
//! Contract shape, which every backend of the adapter mirrors (callbacks are comptime fn
//! parameters in last position and run to completion, §4):
//!
//!   Socket, Listener, Completion                        (types)
//!   listen(io, address, mode) ListenError!Listener      (sync; `mode`
//!       sets a unix socket's file mode, null for an IP listener)
//!   listenerAddress(io, listener) IpAddress             (effective bound address)
//!   listenClose(io, listener) void                      (sync; cancels accept)
//!   accept(io, listener, c, U, u, cb(u, AcceptError!Socket))
//!   connect(io, address, c, U, u, cb(u, ConnectError!Socket))
//!   connectCancel(io, connect_c, cancel_c, U, u, cb(u))  (teardown, or
//!       the §8 dial-timeout verdict, aborting a pending connect — a
//!       black-holed dial must still reach a terminal completion or its
//!       slot could never be released, §5)
//!   recv(io, socket, buffer, c, U, u, cb(u, RecvError!u32))
//!   recvGroup(io, socket, c, U, u, cb(u, RecvGroupError!GroupRecv))
//!       (a recv that carries no buffer: the backend binds one from its
//!       provided-buffer group only when data arrives, so an armed idle
//!       socket pins no memory — §5's head-buffer ring rides on this)
//!   bufferGroupSlice(io, buffer_id) []u8               (sync; the bytes)
//!   bufferGroupReturn(io, buffer_id) void              (sync; no syscall)
//!   bufferGroupCount(io) u32                           (sync; the group's
//!       capacity — what the caller's own accounting must agree with)
//!   bufferGroupBytes(io) u32                           (sync; one buffer's
//!       size — what the caller's own limits must agree with)
//!   send(io, socket, bytes, c, U, u, cb(u, SendError!u32))
//!   close(io, socket, c, U, u, cb(u))
//!   logWrite(io, bytes, c, U, u, cb(u, LogWriteError!u32))   (§8 access log)
//!   logReopen(io) LogReopenError!void                   (sync; §8 rotation,
//!       file sink only — swap the sink fd between writes, never under one)
//!   timerStart(io, c, delay_ns, U, u, cb(u, TimerError!void))
//!   timerCancel(io, timer_c, cancel_c, U, u, cb(u))     (teardown, or a
//!       re-base to an earlier target)
//!   alarmStart(io, after_ns, exit_code, reason) void    (sync; §8's two
//!       watchdogs — a deadline with no completion, so it survives a loop
//!       that has stopped delivering. Takes the process down itself.
//!       `after_ns` is at least a second: production is `alarm(2)`, whose
//!       granularity is whole seconds, and both sides enforce the floor so
//!       a caller cannot ask the simulator for a bound production would
//!       silently round. Re-arming replaces the pending deadline, which is
//!       `alarm(2)`'s own contract and what lets #311's serving watchdog
//!       refresh one rather than cancel and re-arm every tick.)
//!   alarmCancel(io) void                                (sync)
//!   signalWait(io, U, u, cb(u, Signal))                 (persistent waiter)
//!   setNodelay / setLingerRst (io, socket) SetOptionError!void   (sync;
//!       setNodelay on TCP sockets only: a socket file has no Nagle, and
//!       Linux refuses the option there with EOPNOTSUPP)
//!   shutdown(io, socket, how) void                      (sync control op)
//!   closeNow(io, socket) void                           (sync; un-admitted sheds)
//!   peerAddress(io, socket) IpAddress                   (sync; who connected)
//!   localAddress(io, socket) IpAddress                  (sync; this end —
//!       what the peer connected *to*, §6's send-header destination)
//!   fileIdentity(io, path) ?FileIdentity, fileRead(io, path, buffer)
//!       FileReadError![]const u8                        (sync; a small local
//!       file the process reads again while it serves, #538)
//!   fillRandom(io, buffer) void                         (sync; key material —
//!       the OS CSPRNG in production, the scenario's seeded stream in the
//!       simulator, which is what makes a handshake replayable at all)
//!   lastPressure(io) Pressure                           (classified cause
//!       of the op just delivered, §8)
//!   nowNs(io) u64                                       (per-tick clock, §4)
//!   nowWallNs(io) u64                                   (epoch clock, §8 log)
//!   run(io) RunError!void, stop(io) void
//!   abort(io, code) void                                (give up on this
//!       process — a real exit in production, a recorded fact in the
//!       simulator, so the one path a caller takes when it cannot
//!       continue is not the one path no gate can enter, §8/#206)
//!   wantsOperatorDump(io) bool                          (whether a
//!       give-up should also spend the whole counter set on stderr)
//!
//! Datagrams (#449, QUIC), on a socket type of their own so a stream op
//! cannot be handed one, and a completion type of their own because a
//! datagram op carries its message header beside the loop's completion:
//!
//!   UdpSocket, DatagramCompletion                       (types)
//!   udpBind(io, address) ListenError!UdpSocket          (sync; no
//!       SO_REUSEPORT: the kernel would hash each datagram to a process,
//!       and a connection's next datagram to a sibling with no state for
//!       it — so a second process asking for the port is refused, loudly)
//!   udpAddress(io, socket) IpAddress                    (the bound
//!       address, its port resolved when the bind asked for zero)
//!   recvFrom(io, socket, buffer, dc, U, u, cb(u, RecvFromError!Datagram))
//!       (one datagram, or its first `buffer.len` octets: a delivery that
//!       fills the buffer may have been cut, so a caller sizes the buffer
//!       past the largest datagram it accepts and drops one that fills it)
//!   sendTo(io, socket, bytes, segment, peer, dc, U, u, cb(u, SendToError!u32))
//!       (`segment` zero: `bytes` is one datagram. Otherwise `bytes` is
//!       datagrams of `segment` octets each, the last possibly shorter, sent
//!       as one op — UDP GSO — and at most `udpSegmentsMax` of them)
//!   udpSegmentsMax(io, socket) u16                      (how many datagrams
//!       one `sendTo` may carry: 1 when the backend or kernel cannot segment)
//!   datagramCancel(io, target_dc, cancel_c, U, u, cb(u)) (forces an armed
//!       recvFrom to deliver Canceled: a drain's way to close a socket
//!       whose receives would otherwise wait forever)
//!   udpClose(io, socket) void                           (sync; nothing
//!       may be armed on it)

const std = @import("std");

const constants = @import("../constants.zig");

/// The seam over zev's simulator: what the tests and the sim harness run.
pub const SimIo = @import("simulated.zig").Io;
/// Its faults, errnos and the like, for code outside `src/io/`, which may
/// not import zev.
pub const simulated = @import("simulated.zig");
pub const ZevIo = @import("production.zig").Io;

/// Signals the loop reacts to, delivered through the seam so the
/// simulator can inject drain as just another scheduled event (§4).
pub const Signal = enum(u8) {
    terminate,
    /// SIGHUP: take up again the files the process holds — the access
    /// log's sink, which a rotation moved (§8), and the certificates,
    /// which a renewal replaced (§4, #538). Not the config: zoxy does not
    /// reload it (§1 non-goal: the §5 pools are startup-fixed, so a config
    /// change is a restart).
    hangup,
};

/// Which watchdog armed the alarm, and so which line the handler writes
/// when it fires (§8).
///
/// The seam carries this rather than the message itself because the
/// handler reads it from a signal context: one atomic `u8` cannot be
/// read half-updated, where a pointer and a length refreshed on the loop
/// thread can be — and a torn pair would have the handler write one
/// message's bytes at another's length. What a caller loses is the
/// freedom to invent wording; what it keeps is the only distinction an
/// operator reading a status with no output actually has.
pub const AlarmReason = enum(u8) {
    /// The drain could not finish and nothing could say so (#226).
    drain_stalled,
    /// The serving loop stopped delivering (#311). Distinct because the
    /// two happen in different phases and mean different things: one
    /// process was on its way out, the other was answering traffic.
    loop_stalled,
};

/// A dial destination (#303): an IP address, or the path of a
/// filesystem `AF_UNIX` socket.
///
/// One union rather than a second `connectUnix` entry point, so the seam
/// keeps one call site per operation and every dial site — `Server`, the
/// L7 proxy, the health checker — stays a single call. The branch lives
/// where the syscall does, which is the only place §4 lets it.
///
/// The path is borrowed, not owned: it points into the config arena,
/// which outlives every dial by construction (§1, parse-once). Nothing
/// here allocates and nothing copies the bytes until a backend builds
/// the `sockaddr_un` a submission needs.
pub const Address = union(enum) {
    ip: std.Io.net.IpAddress,
    unix: []const u8,

    /// The loader's own bound on a socket path, which lives in
    /// `constants.zig` beside every other §5 term rather than here: the
    /// access log's line bound is a function of it too, and one number
    /// with two homes is the one that goes stale.
    pub const unix_path_bytes_max = constants.unix_socket_path_bytes_max;

    /// Whether a socket path is safe to render verbatim: printable
    /// ASCII with no quote and no backslash.
    ///
    /// The loader is the only caller that *decides* with this — an
    /// address that fails it is refused at load (§5) — and the renderers
    /// assert on it, because an endpoint literal goes into a JSON log
    /// line and a Prometheus label unescaped, where one bad byte spoils
    /// the whole line and the whole scrape rather than one field. One
    /// definition, so the rule and the bound that rests on it cannot
    /// drift apart.
    pub fn pathIsRenderable(path: []const u8) bool {
        for (path) |byte| {
            if (byte <= 0x20 or byte >= 0x7f or byte == '"' or byte == '\\') {
                return false;
            }
        }
        return true;
    }

    /// The two forms compare by value, which stickiness and the endpoint
    /// tables both need: a `hash` cluster's identity is derived from the
    /// address, so two spellings of one endpoint must be one endpoint.
    pub fn eql(a: *const Address, b: *const Address) bool {
        return switch (a.*) {
            .ip => |lhs| switch (b.*) {
                .ip => |rhs| lhs.eql(&rhs),
                .unix => false,
            },
            .unix => |lhs| switch (b.*) {
                .ip => false,
                .unix => |rhs| std.mem.eql(u8, lhs, rhs),
            },
        };
    }

    /// Render as the config spells it — an IP literal, or the `unix:`
    /// prefix the #305 grammar settled on. One renderer, so the access
    /// log, the metrics label and the startup banner cannot disagree
    /// about what an endpoint is called.
    pub fn format(address: Address, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (address) {
            .ip => |ip| try writer.print("{f}", .{ip}),
            .unix => |path| {
                try writer.writeAll("unix:");
                try writer.writeAll(path);
            },
        }
    }
};

/// The permission bits a `unix:` listener asks for its socket file
/// (#303). A struct rather than a bare integer so a caller cannot pass a
/// decimal literal where an octal one was meant — the classic way to
/// widen a mode by accident.
pub const FileMode = struct {
    bits: u16,

    /// Every bit a mode may set: the nine permission bits plus setuid,
    /// setgid and sticky. A listener has no use for the top three, and
    /// the loader refuses them, but the type states the file-system
    /// vocabulary rather than one caller's subset.
    pub const bits_max: u16 = 0o7777;
};

pub const ShutdownHow = enum(u8) {
    /// Force an armed *recv* to completion while the connection stays
    /// writable (#247). The write half is untouched, which is the whole
    /// point: a verdict that must answer cannot shut the socket it is
    /// answering on.
    read,
    write,
    both,
};

pub const ListenError = error{
    AddressInUse,
    /// The bind address is not assigned to this host.
    AddressUnavailable,
    /// Privileged port without the capability, or similar permission wall.
    AccessDenied,
    /// A `unix:` bind path names something that already exists and is not
    /// a socket (#303). Distinct from `AddressInUse` because the operator
    /// action differs: `AddressInUse` sends them hunting a process, while
    /// this one says the path itself is wrong — and a proxy that cleared
    /// the way by deleting whatever it found would make a typo in `bind`
    /// destructive.
    PathNotSocket,
    Unexpected,
};

pub const AcceptError = error{
    /// The listener was closed while the accept was armed (drain, §8).
    Canceled,
    Unexpected,
};

pub const ConnectError = error{
    Refused,
    Unreachable,
    Canceled,
    Unexpected,
};

pub const RecvError = error{
    /// Orderly FIN from the peer — half-close is a normal relay event (§6).
    EndOfStream,
    Reset,
    Canceled,
    Unexpected,
};

/// One datagram a `recvFrom` delivered (#449): its length — zero is a
/// legal datagram — and who sent it. `len == buffer.len` means it may have
/// been cut; see `recvFrom`.
pub const Datagram = struct {
    len: u32,
    peer: std.Io.net.IpAddress,
};

/// A datagram receive's failures (#449). No end of stream and no reset: a
/// datagram socket has neither. An ICMP error reaching an unconnected
/// socket is not reported by the kernel either.
pub const RecvFromError = error{
    /// `datagramCancel` forced it: the socket is being closed.
    Canceled,
    Unexpected,
};

/// A datagram send's failures (#449). `Unexpected` covers ENOBUFS and
/// friends, which `lastPressure` classifies; a datagram is not retried,
/// since QUIC's own loss recovery already resends what was lost.
pub const SendToError = error{
    Canceled,
    /// A segmented send the kernel or the device refused (UDP GSO wants
    /// the device's checksum offload, and a kernel since 4.18). Its
    /// datagrams are lost; the caller stops segmenting.
    Unsupported,
    Unexpected,
};

/// What a `recvGroup` delivers on success: the byte count and which of the
/// backend's provided buffers the bytes landed in. The id is the caller's
/// claim ticket — `bufferGroupSlice` to read, `bufferGroupReturn` to give
/// it back — and stays valid until returned.
pub const GroupRecv = struct {
    len: u32,
    buffer_id: u16,
};

/// `RecvError` plus the one failure a bufferless receive exists to report.
pub const RecvGroupError = error{
    EndOfStream,
    Reset,
    Canceled,
    /// Data arrived and the buffer group was empty. Backpressure, not a
    /// fault: the bytes are still in the socket, and the §8 answer is a
    /// shed — a caller that instead re-arms without returning a buffer
    /// first spins on the same bytes forever.
    NoBuffers,
    Unexpected,
};

pub const SendError = error{
    /// The connection is gone and this write can never land: the peer's
    /// RST (ECONNRESET) *and* our own half-close (EPIPE) both arrive here.
    /// One case because they want one response — stop writing, tear down —
    /// and because keeping them apart tempted the send adapter into
    /// leaving EPIPE unnamed, where it fell through to `Unexpected` and
    /// spent months being counted as §8 kernel pressure.
    Reset,
    Canceled,
    Unexpected,
};

pub const TimerError = error{
    /// `timerCancel` stopped it: teardown, or a re-base to an earlier
    /// target (§4).
    Canceled,
};

/// The access-log sink's only failure (§8). One error rather than a set,
/// because there is exactly one response to any of them: the sink is
/// declared broken, the failure is counted, and further lines are dropped.
/// An operator's log pipe closing (EPIPE) and a full disk are the same
/// event to a proxy whose job is not to log — a distinction nobody could
/// act on differently from inside the loop.
pub const LogWriteError = error{
    Unexpected,
};

/// The file sink's reopen failing (§8 rotation). One error for the same
/// reason `LogWriteError` has one: there is exactly one response — keep
/// the old fd, count `access_log_reopen_failed`, and keep writing where
/// the lines were already landing. A reopen can only be asked of a
/// `file` sink; the backends assert that, they do not error on it.
pub const LogReopenError = error{
    Unexpected,
};

/// Which file a path names and what it held, as much as tells two looks
/// apart (#538): a file replaced has another inode, and one written in
/// place another size or time. Never compared across processes.
pub const FileIdentity = struct {
    device: u64,
    inode: u64,
    bytes: u64,
    /// When its contents, and when anything about it, last changed.
    modified_ns: i128,
    changed_ns: i128,
};

/// A whole file not read (#538). Told apart because the operator's next
/// move differs; every other reason is the first.
pub const FileReadError = error{
    /// It is not there, not a regular file, or not this process's to read.
    Unreadable,
    TooLarge,
};

pub const SetOptionError = error{
    Unexpected,
};

/// Why the most recent op failed with `error.Unexpected`, as much as the
/// backend can tell (§8). `Unexpected` is the right shape for *control
/// flow* — no caller should switch on twenty errnos — but it is the wrong
/// shape for an operator, who needs to know whether to shed load or widen
/// a limit. This carries that answer alongside the error rather than
/// widening every error set with cases nobody branches on.
///
/// A backend-neutral cause rather than a raw errno because the numbers are
/// platform-specific and the *response* is not: "out of buffers" means the
/// same thing wherever it comes from. The raw errno rides along anyway, so
/// a cause of `.other` is still diagnosable.
pub const Pressure = struct {
    cause: Cause,
    /// The platform errno, or 0 when the backend could not supply one.
    /// Reported as a gauge so an `.other` is never a dead end.
    errno: u16,

    pub const Cause = enum {
        /// ENOBUFS — socket buffer memory. Shed load.
        out_of_buffers,
        /// ENOMEM — kernel allocation. Shed load.
        out_of_memory,
        /// EMFILE/ENFILE — the fd table, per-process or system-wide.
        /// Raise the limit; shedding does not help if the fds are leaked.
        fd_limit,
        /// EADDRNOTAVAIL — the ephemeral port range is exhausted. Widen
        /// the range or reuse connections; unrelated to memory.
        address_unavailable,
        /// Outside the set worth acting on differently. Not a failure to
        /// classify — read `errno` to see which one.
        other,
    };

    pub const none: Pressure = .{ .cause = .other, .errno = 0 };
};

/// The largest buffer one `fillRandom` may ask for. Linux's `getrandom`
/// promises short-read-free, uninterruptible service only up to 256 bytes;
/// rather than write a partial-fill loop no caller needs, the promise is a
/// precondition the adapter asserts on every backend. Key material comes a
/// key at a time.
pub const random_bytes_max: u32 = 256;

pub const RunError = error{
    /// The simulator only (`SimIo`, ZevIo over zev's): pending work
    /// exists but nothing can ever become ready —
    /// a liveness bug in the scenario or the data path (§9 invariant).
    Deadlock,
    Unexpected,
};

/// Comptime contract check: every backend passes through here at the
/// composition site, so a drifted backend fails to compile with a named
/// missing declaration instead of a template soup error.
pub fn assertIoInterface(comptime IoType: type) void {
    comptime {
        const required_decls = [_][]const u8{
            "Socket",
            "Listener",
            "Completion",
            "listen",
            "listenerAddress",
            "listenClose",
            "accept",
            "connect",
            "connectCancel",
            "recv",
            "recvGroup",
            "bufferGroupSlice",
            "bufferGroupReturn",
            "bufferGroupCount",
            "bufferGroupBytes",
            "send",
            "close",
            "logWrite",
            "logReopen",
            "timerStart",
            "timerCancel",
            "alarmStart",
            "alarmCancel",
            "signalWait",
            "setNodelay",
            "setLingerRst",
            "shutdown",
            "closeNow",
            "peerAddress",
            "localAddress",
            "fillRandom",
            "lastPressure",
            "nowNs",
            "nowWallNs",
            "run",
            "stop",
            "abort",
            "wantsOperatorDump",
            "UdpSocket",
            "DatagramCompletion",
            "udpBind",
            "udpAddress",
            "recvFrom",
            "sendTo",
            "udpSegmentsMax",
            "datagramCancel",
            "udpClose",
        };
        for (required_decls) |decl_name| {
            if (!@hasDecl(IoType, decl_name)) {
                @compileError("Io backend " ++ @typeName(IoType) ++
                    " is missing required decl: " ++ decl_name);
            }
        }
    }
}

test "assertIoInterface: the adapter over the simulator and over the platform satisfies the contract" {
    comptime assertIoInterface(SimIo);
    comptime assertIoInterface(ZevIo);
}
