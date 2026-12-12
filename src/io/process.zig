//! What only a program owning a process may do (#417): the fd limit, the access log's file sink, a unix
//! path's file type and a socket's bound port, the `alarm(2)` watchdog
//! and its handler, entropy, and the wall clock. None of it is an event
//! loop's, so none of it is zev's: `ZevIo` re-exports these, and raw
//! syscalls still live only under `src/io/`
//! (DESIGN.md §4).

const builtin = @import("builtin");
const std = @import("std");

const constants = @import("../constants.zig");
const Io = @import("io.zig");

const assert = std.debug.assert;
const posix = std.posix;
const linux = std.os.linux;

/// Which door the OS CSPRNG is behind. Linux has the `getrandom` syscall;
/// Darwin publishes no stable syscall ABI, so `fillRandom` goes through
/// libSystem there. Keyed on the OS, not on the event loop's backend — the event
/// backend and the entropy source are unrelated choices.
const uses_getrandom_syscall = builtin.os.tag == .linux;

/// How many times `fillRandom` retries an interrupted `getrandom` before
/// declaring the entropy source broken. Generous: EINTR needs an unseeded
/// pool *and* a signal, so even one retry is already the unusual path.
const getrandom_attempts_max: u8 = 16;

/// The access-log sink's `stdout` arm (§8): the process's own stdout,
/// inherited, never opened and never closed — already one of the three
/// stdio descriptors `fdsRequired` reserves, so it costs nothing. The
/// `file` arm is `openLogSink`'s fd instead, counted by `fdsRequired`'s
/// `access_log_files` term.
pub const log_sink_stdout: posix.fd_t = 1;

/// Whether `path` names a socket, or null when it names nothing.
///
/// `AT_SYMLINK_NOFOLLOW` throughout, so a symlink is judged as itself: a
/// link pointing at a socket is not a stale socket this proxy left
/// behind, and unlinking it would delete somebody's pointer.
///
/// Two spellings because the stdlib has two: on Linux `std.c.fstatat` is
/// deliberately absent (glibc's versioned `stat` symbols), so the raw
/// `statx` syscall is the portable-within-Linux answer, and everywhere
/// else `fstatat` is what exists. This file is the one §4 lets carry
/// that knowledge.
pub fn fileTypeAt(path: [*:0]const u8) ?bool {
    if (comptime builtin.os.tag == .linux) {
        var info: std.os.linux.Statx = undefined;
        const rc = std.os.linux.statx(
            posix.AT.FDCWD,
            path,
            posix.AT.SYMLINK_NOFOLLOW,
            .{ .TYPE = true },
            &info,
        );
        // The sign, not `posix.errno`: this is a raw syscall return,
        // and `posix.errno` under libc only reads `errno` when the
        // result is exactly -1 — a raw `-ENOENT` would read as success
        // and hand back an uninitialised mode. Which error it is does
        // not matter here; that it failed does.
        if (@as(isize, @bitCast(rc)) < 0) return null;
        return info.mode & posix.S.IFMT == posix.S.IFSOCK;
    }
    var info: posix.Stat = undefined;
    const rc = posix.system.fstatat(posix.AT.FDCWD, path, &info, posix.AT.SYMLINK_NOFOLLOW);
    if (posix.errno(rc) != .SUCCESS) return null;
    return info.mode & posix.S.IFMT == posix.S.IFSOCK;
}

/// Open the §8 access log's `file` sink: append-only, created if absent,
/// never truncated. `O_APPEND` rather than a positioned write, for two
/// reasons that both bite later if skipped: the ring's write op targets
/// the fd's own position (zev submits offset −1), and append-only is
/// what makes an external copy-truncate rotation safe — every write lands
/// at the current end, wherever a rotation just put it. Standalone and
/// synchronous: one open at startup before the loop exists, under
/// src/io/ because fds are made only here (§4's boundary); the caller
/// owns the error report, since it owns the path the operator wrote.
pub fn openLogSink(path: []const u8) !posix.fd_t {
    assert(path.len >= 1);
    // 0644: the operator's tooling reads the log; only this process
    // writes it. The umask tightens it further if the deployment says so.
    return posix.openat(posix.AT.FDCWD, path, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .CLOEXEC = true,
    }, 0o644);
}

/// Give back an `openLogSink` fd the caller will not write through.
///
/// A serving process never does — it holds its sink for the process's
/// life — so this exists for `--check` (#301), the one mode that opens
/// the sink solely to learn whether it opens. Asking it about the
/// inherited stdout is asserted misuse: that fd was not this seam's to
/// hand out and is not its to close.
pub fn closeLogSink(fd: posix.fd_t) void {
    assert(fd != log_sink_stdout);
    assert(fd >= 0);
    closeFd(fd);
}

/// Which file `path` names now, links followed, or null when there is
/// none to be had (#538). `statx` on Linux for `fileTypeAt`'s reason.
pub fn fileIdentity(path: []const u8) ?Io.FileIdentity {
    assert(path.len >= 1);
    const path_z = posix.toPosixPath(path) catch return null;
    if (comptime builtin.os.tag == .linux) {
        var info: linux.Statx = undefined;
        const rc = linux.statx(posix.AT.FDCWD, &path_z, 0, linux.STATX.BASIC_STATS, &info);
        if (linux.errno(rc) != .SUCCESS) return null;
        return .{
            .device = @as(u64, info.dev_major) << 32 | info.dev_minor,
            .inode = info.ino,
            .bytes = info.size,
            .modified_ns = @as(i128, info.mtime.sec) * std.time.ns_per_s + info.mtime.nsec,
            .changed_ns = @as(i128, info.ctime.sec) * std.time.ns_per_s + info.ctime.nsec,
        };
    }
    var info: posix.Stat = undefined;
    if (posix.errno(posix.system.fstatat(posix.AT.FDCWD, &path_z, &info, 0)) != .SUCCESS) return null;
    const modified = info.mtime();
    const changed = info.ctime();
    return .{
        .device = @intCast(info.dev),
        .inode = @intCast(info.ino),
        .bytes = @intCast(info.size),
        .modified_ns = @as(i128, modified.sec) * std.time.ns_per_s + modified.nsec,
        .changed_ns = @as(i128, changed.sec) * std.time.ns_per_s + changed.nsec,
    };
}

/// Read the whole of the regular file at `path` into `buffer`, which must
/// be longer than the file may be (#538).
///
/// Synchronous, on the loop, as `openLogSink`'s reopen is: a certificate
/// is a few kilobytes on a local filesystem, and a Kubernetes Secret is a
/// tmpfs. `NONBLOCK` so a path that names a pipe is refused and not
/// waited on; it changes nothing for a regular file.
pub fn fileRead(path: []const u8, buffer: []u8) Io.FileReadError![]const u8 {
    assert(path.len >= 1);
    assert(buffer.len >= 1);
    const fd = posix.openat(posix.AT.FDCWD, path, .{
        .ACCMODE = .RDONLY,
        .CLOEXEC = true,
        .NONBLOCK = true,
    }, 0) catch return error.Unreadable;
    defer closeFd(fd);
    var length: usize = 0;
    // Bounded: every pass but the last reads at least one octet of room
    // that only shrinks.
    while (length < buffer.len) {
        const count = posix.read(fd, buffer[length..]) catch return error.Unreadable;
        if (count == 0) return buffer[0..length];
        length += count;
    }
    assert(length == buffer.len);
    return error.TooLarge;
}

/// The exit code the alarm handler will use, and whether
/// `installProcessSignals` has installed the handler that reads it.
/// Module-level because a signal handler takes no arguments: the whole
/// point of this watchdog is that nothing between the kernel and the exit
/// is the loop's (#226).
var alarm_exit_code = std.atomic.Value(u8).init(0);

var alarm_handler_installed = std.atomic.Value(bool).init(false);

/// Which watchdog is armed, so the handler's one line says which silence
/// it is reporting. A single `u8` for the reason `Io.AlarmReason` gives:
/// the handler reads it from a signal context, and one atomic cannot be
/// caught half-written the way a pointer and a length can.
var alarm_reason = std.atomic.Value(u8).init(@backingInt(Io.AlarmReason.drain_stalled));

/// §8's drain watchdog (#226): a deadline that is not a completion.
///
/// Every other bound in this proxy is an op — `timerStart` submits one and
/// the loop delivers it — which makes them all useless against the one
/// failure they would most like to report. `Server.onDrainStuck` is a
/// timer, so a backend that has stopped delivering has stopped delivering
/// the thing that would have said so, and the process hangs with no
/// diagnostic (#203 was the shape; #206's simulator can strand it on
/// demand).
///
/// `alarm(2)` answers a different question: the kernel raises SIGALRM
/// whatever this process is doing, and the handler exits without ever
/// re-entering the loop. Coarse — whole seconds — which is right for a
/// backstop measured in them, and the informative report still comes from
/// `onDrainStuck` when the loop is alive to produce one.
pub fn alarmStart(after_ns: u64, exit_code: u8, reason: Io.AlarmReason) void {
    assert(exit_code != 0); // A give-up is never a success.
    assert(after_ns >= std.time.ns_per_s);
    // Without the handler, SIGALRM's default action terminates the
    // process silently — the hang would become a death with even less to
    // say than before. `installProcessSignals` puts it in place before
    // the loop ever runs; a caller arming this without one is a wiring
    // bug, not a fallback.
    assert(alarm_handler_installed.load(.acquire));
    const seconds = (after_ns + std.time.ns_per_s - 1) / std.time.ns_per_s;
    assert(seconds >= 1);
    assert(seconds <= std.math.maxInt(c_uint));
    alarm_reason.store(@backingInt(reason), .release);
    alarm_exit_code.store(exit_code, .release);
    // `alarm(2)` replaces whatever was pending and returns the seconds
    // that were left on it, which is what makes #311's refresh one
    // syscall rather than a cancel and an arm — and what lets the drain
    // watchdog take the alarm over from the serving one at `beginDrain`
    // without either knowing about the other.
    _ = std.c.alarm(@intCast(seconds));
}

/// Disarm: the drain finished, so the watchdog has nothing left to watch.
/// `alarm(0)` cancels whatever was pending, which is exactly the contract.
pub fn alarmCancel() void {
    alarm_exit_code.store(0, .release);
    _ = std.c.alarm(0);
}

/// Called by `installProcessSignals` once the SIGALRM handler is in
/// place, so `alarmStart` can refuse to arm a signal nothing hears.
pub fn alarmHandlerInstalled() void {
    alarm_handler_installed.store(true, .release);
}

/// The watchdog firing: one `write` and one `_exit`, both async-signal-
/// safe, and deliberately nothing else. The rich report — which plane is
/// stuck, which ops it is waiting on — belongs to `onDrainStuck`, which
/// runs in the loop and can read the state safely; reaching *here* means
/// the loop never got there, so all this can honestly say is that it
/// didn't.
///
/// The body lives on this side of the seam because `write` and `_exit`
/// are syscalls and those live here (§4), as does the sigaction that
/// points at it (`installProcessSignals`).
pub fn onAlarmFromHandler() noreturn {
    const drain_message = "zoxy: drain watchdog fired, the event loop stopped " ++
        "delivering (DESIGN.md §8, #226)\n";
    const loop_message = "zoxy: loop watchdog fired, the event loop stopped " ++
        "delivering while serving (DESIGN.md §8, #311)\n";
    // Both are string literals, so both live in the binary's constant
    // data for the whole process: nothing here dereferences anything a
    // refresh could have moved.
    // Switched on the raw byte rather than through `@enumFromInt`: that
    // conversion carries a safety check whose failure path is a panic,
    // and a panic is not async-signal-safe. Only `alarmStart` ever writes
    // this and only from an `Io.AlarmReason`, so the else is unreachable
    // by inspection — and answering it with the drain's line rather than
    // asserting keeps the one thing this handler owes an operator, which
    // is a line at all.
    const message = switch (alarm_reason.load(.acquire)) {
        @backingInt(Io.AlarmReason.loop_stalled) => loop_message,
        else => drain_message,
    };
    _ = std.c.write(2, message.ptr, message.len);
    const code = alarm_exit_code.load(.acquire);
    // Armed with a non-zero code, so a zero here would mean the alarm
    // outlived its `alarmCancel` — exiting 0 on a wedged drain is the one
    // outcome worse than exiting late.
    std.c._exit(if (code == 0) 1 else code);
}

/// fds are pre-budgeted, not shed (§8): raise the soft limit up to the
/// hard limit, and refuse to start if even that cannot cover the budget.
///
/// One error for every way this can fail, the kernel's included, because
/// they all mean the same thing to whoever reads it — this box will not
/// give this config the descriptors it needs — and because `--check`
/// classifies on the error (#301): a distinct value here is what keeps
/// "run it elsewhere" from ever being reported as "change the file". The
/// specific reason is printed instead of returned, here where the numbers
/// that produced it are still in hand.
pub fn ensureFdBudget(fds_required: u32) error{FdBudgetUnsatisfiable}!void {
    assert(fds_required > 0);
    const required: u64 = fds_required;
    var limits = posix.getrlimit(.NOFILE) catch |err| {
        std.debug.print("zoxy: cannot read RLIMIT_NOFILE: {t}\n", .{err});
        return error.FdBudgetUnsatisfiable;
    };
    assert(limits.max >= limits.cur);
    if (limits.cur >= required) return;
    if (limits.max < required) {
        std.debug.print(
            "zoxy: RLIMIT_NOFILE hard limit {d} is below the fd budget {d} (§8)\n",
            .{ limits.max, required },
        );
        return error.FdBudgetUnsatisfiable;
    }
    limits.cur = required;
    posix.setrlimit(.NOFILE, limits) catch |err| {
        std.debug.print(
            "zoxy: cannot raise RLIMIT_NOFILE to the fd budget {d}: {t}\n",
            .{ required, err },
        );
        return error.FdBudgetUnsatisfiable;
    };
}

/// The event loop could not be built: say why on stderr, and collapse
/// every way it can fail into one error, for `ensureFdBudget`'s reason —
/// `--check` classifies on it (#301), and a bare `PermissionDenied` is
/// also what a file the config names answers. A container runtime's
/// default seccomp profile denies io_uring (#536), so a first start under
/// one ends here.
pub fn refuseLoop(err: anyerror) error{EventLoopUnavailable} {
    // Collapsed once, here: an error already collapsed lost its reason.
    assert(err != error.EventLoopUnavailable);
    const reason = loopRefusalReason(err);
    assert(reason.len >= 1);
    std.debug.print("zoxy: cannot build the event loop: {t} ({s})\n", .{ err, reason });
    return error.EventLoopUnavailable;
}

/// What an operator checks first for a refusal of the loop. The errors are
/// zev's, whose names say what the kernel answered and not what on this
/// box made it answer so.
fn loopRefusalReason(err: anyerror) []const u8 {
    return switch (err) {
        error.PermissionDenied => "io_uring is denied by a seccomp profile, as container runtimes " ++
            "do by default, or by kernel.io_uring_disabled",
        error.Unsupported => "there is no io_uring here: the kernel or sandbox has none, " ++
            "or a seccomp profile hides it",
        error.KernelTooOld => "zoxy needs the io_uring of Linux 6.1 or later, " ++
            "with no part of it blocked by a seccomp profile",
        error.SystemResources => "the kernel refused it memory or a descriptor; " ++
            "some kernels charge the ring to RLIMIT_MEMLOCK",
        error.OutOfMemory => "its tables and buffers could not be allocated",
        else => "the kernel gave no reason zoxy knows",
    };
}

/// `RLIMIT_NOFILE` as `--check` reports it (#301): each bound in
/// descriptors, or null for `RLIM_INFINITY`.
pub const FdLimit = struct {
    soft: ?u64,
    hard: ?u64,
};

/// The limit as this process found it. `--check` reads it before
/// `ensureFdBudget`, which raises the soft limit: read afterwards, it would
/// report what the check did rather than what the box had.
pub fn fdLimit() error{FdLimitUnreadable}!FdLimit {
    const limits = posix.getrlimit(.NOFILE) catch return error.FdLimitUnreadable;
    assert(limits.max >= limits.cur);
    const limit: FdLimit = .{
        .soft = if (limits.cur == posix.RLIM.INFINITY) null else limits.cur,
        .hard = if (limits.max == posix.RLIM.INFINITY) null else limits.max,
    };
    // The soft limit never exceeds the hard one, so a finite hard limit
    // has a finite soft one beneath it.
    if (limit.hard != null) assert(limit.soft != null);
    return limit;
}

/// Key material for the TLS engine (§4): the OS CSPRNG, read here because
/// `src/io/` is the only place a raw syscall may live. Production
/// randomness is never derived from the clock or a seed — the simulated
/// twin (`sim_process.zig`) alone substitutes a deterministic stream, and
/// only so the simulator can replay a handshake byte-for-byte (§9).
///
/// A CSPRNG that cannot answer is not a condition to degrade around, so
/// this panics rather than hand back weak key material: every caller is a
/// key or a nonce, and there is no such thing as serving one badly.
pub fn fillRandom(buffer: []u8) void {
    assert(buffer.len > 0);
    assert(buffer.len <= Io.random_bytes_max);
    if (uses_getrandom_syscall) {
        // Bounded, per TIGER_STYLE: EINTR is only reachable before the
        // kernel pool is seeded, where the call blocks and a signal can cut
        // it short. A pool that stays unseeded across this many attempts is
        // a boot the proxy cannot serve from anyway.
        for (0..getrandom_attempts_max) |_| {
            const rc = linux.getrandom(buffer.ptr, buffer.len, 0);
            // `linux.errno`, not `posix.errno`: this is a raw syscall
            // return, and with libc linked `posix.errno` reads `errno`
            // only when the result is exactly -1 — a raw `-EINTR` would
            // read as success and trip the length assert below instead of
            // retrying (`fileTypeAt` has the same hazard).
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    // At or under `random_bytes_max` a seeded pool fills the
                    // whole request, so a short answer is a broken promise,
                    // not a case to loop around.
                    assert(rc == buffer.len);
                    return;
                },
                .INTR => continue,
                else => |err| std.debug.panic("getrandom failed: {t}", .{err}),
            }
        }
        std.debug.panic(
            "getrandom interrupted {d} times",
            .{getrandom_attempts_max},
        );
    } else {
        // Darwin publishes no stable syscall interface; libSystem's CSPRNG
        // is the supported door and cannot fail — it aborts internally
        // rather than return unseeded bytes, which is this function's own
        // policy already.
        std.c.arc4random_buf(buffer.ptr, buffer.len);
    }
}

/// Wall-clock nanoseconds since the Unix epoch: the *date* an access-log
/// line carries (§8), and nothing else.
///
/// A second clock beside `nowNs` because the two answer different
/// questions. `nowNs` is a monotonic stopwatch — it says how far apart two
/// moments are and is immune to an NTP step, which is what a duration
/// wants and what every duration now uses. This one names a moment on the
/// operator's calendar, which no monotonic clock can do; a line has to say
/// *when*, not only *how long*.
///
/// Read once per logged request, and only when a sink is configured — the
/// callers restore that guard, so a deployment with the log off (the
/// default) reads this clock zero times per request. It used to be read
/// twice per exchange whether or not anyone had asked for a log, because
/// #299 borrowed it for the histogram's duration; that borrowing is what
/// the swap to `nowNs` undid.
pub fn nowWallNs() u64 {
    var ts: posix.timespec = undefined;
    // The read stands on its own line, never inside the assert: an
    // assertion argument is not the place for the syscall the function
    // exists to make. CLOCK_REALTIME with a valid pointer has no failure
    // mode on a running kernel — EFAULT and EINVAL are both unreachable
    // from here — so the result is an invariant, asserted rather than
    // absorbed into a zero stamp that would date every line to 1970 and
    // report a fifty-year duration. The read goes through `posix.system`,
    // so its return convention matches the `posix.errno` that checks it:
    // libc is linked on every target, so both speak libc's -1 sentinel.
    // A bare `linux.clock_gettime` here would pair a kernel-ABI return (a
    // positive errno, never -1) with a libc-ABI `posix.errno`, which reads
    // .SUCCESS and lets a garbage timespec through — the macOS live-gate
    // panic of #184.
    const rc = posix.system.clock_gettime(posix.CLOCK.REALTIME, &ts);
    assert(posix.errno(rc) == .SUCCESS);
    assert(ts.sec >= 0);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s +
        @as(u64, @intCast(ts.nsec));
}

/// Reads the kernel-assigned port back from an ephemeral bind. Public
/// for the contract tests' raw sockets, which live under src/io/ too. (A
/// peer's address comes from zev, through `ZevIo.peerAddress`.)
pub fn boundPort(fd: posix.socket_t) error{Unexpected}!u16 {
    var storage: posix.sockaddr.in6 = undefined;
    var length: posix.socklen_t = @sizeOf(posix.sockaddr.in6);
    const rc = posix.system.getsockname(fd, @ptrCast(&storage), &length);
    if (posix.errno(rc) != .SUCCESS) return error.Unexpected;
    // sockaddr.in and sockaddr.in6 share the family/port prefix layout,
    // so one read serves both families.
    const family_port: *const posix.sockaddr.in = @ptrCast(&storage);
    assert(family_port.family == posix.AF.INET or family_port.family == posix.AF.INET6);
    assert(length >= @sizeOf(posix.sockaddr.in));
    const port = std.mem.bigToNative(u16, family_port.port);
    // A socket that is somehow still unbound reads back as zero, which is
    // no port a listener may serve on: the caller's answer is the same as
    // to a failed getsockname — refuse to start.
    if (port == 0) return error.Unexpected;
    return port;
}

fn closeFd(fd: posix.socket_t) void {
    const rc = posix.system.close(fd);
    const errno = posix.errno(rc);
    assert(errno == .SUCCESS or errno == .INTR);
}

test "refuseLoop: each refusal a box can give has a reason of its own (#536)" {
    const refusals = [_]anyerror{
        error.PermissionDenied,
        error.Unsupported,
        error.KernelTooOld,
        error.SystemResources,
        error.OutOfMemory,
    };
    const unknown = loopRefusalReason(error.Unexpected);
    for (refusals, 0..) |refusal, index| {
        const reason = loopRefusalReason(refusal);
        try std.testing.expect(!std.mem.eql(u8, reason, unknown));
        for (refusals[0..index]) |earlier| {
            try std.testing.expect(!std.mem.eql(u8, reason, loopRefusalReason(earlier)));
        }
    }
    // The one a container's first start meets names what denied it.
    const denied = loopRefusalReason(error.PermissionDenied);
    try std.testing.expect(std.mem.indexOf(u8, denied, "seccomp") != null);
}
