//! The process twin over zev's simulator (#509, X2): what `ZevIo` asks of
//! the process rather than of the loop — entropy, the wall clock, the
//! alarm watchdog, signals, `abort`, the access-log sink and unix socket
//! paths — simulated against the loop's virtual clock, so a seed replays
//! it exactly. The real twin is `process.zig`; `ZevIo` picks by backend.
//!
//! Entropy draws from its own stream, seeded from the simulator's seed
//! but never from the simulator's PRNG, so key material a scenario draws
//! does not move the network's schedule. The alarm and scheduled signals
//! are zev timers on the loop's own heap: an armed alarm keeps `run`
//! going until it fires, as a real watchdog keeps its deadline whether or
//! not the loop is busy (SimIo returned at quiescence with it armed).

const std = @import("std");
const zev = @import("zev");

const Io = @import("io.zig");

const assert = std.debug.assert;

/// 2020-01-01T00:00:00Z, where the simulated wall clock starts.
pub const wall_epoch_ns: u64 = 1_577_836_800 * std.time.ns_per_s;
/// Signals scheduled and not yet delivered, at once.
pub const signals_scheduled_max: u8 = 8;
/// Unix socket paths, and files placed at paths, tracked at once.
pub const paths_max: u8 = 16;
/// The twin's timers: the alarm and every schedulable signal, which the
/// loop's timer budget must hold beside the seam's own.
pub const timers_max: u32 = 1 + signals_scheduled_max;
/// Salts the key stream's seed apart from the simulator's.
const key_stream_salt: u64 = 0x7a746c736b657900;

pub const PathKind = enum(u8) { socket, file };

/// The seam's op kinds, as the census counts their deliveries and a strand
/// names what it takes (#509, X3): what the retired SimIo counted, so the
/// census reads
/// the same.
pub const OpKind = enum(u8) {
    /// No op: the census's index zero, never delivered nor stranded.
    none,
    accept,
    connect,
    recv,
    recv_group,
    send,
    close,
    log_write,
    timer,
    timer_cancel,
    connect_cancel,
    recv_from,
    send_to,
    datagram_cancel,

    /// The kind zev's simulator strands for this one, if its op reaches the
    /// backend at all: timers are the loop's, and a cancel's callback, like
    /// `close`'s, is a post.
    pub fn backendKind(kind: OpKind) ?zev.Simulator.StrandKind {
        return switch (kind) {
            .accept => .accept,
            .connect => .connect,
            .recv => .recv,
            .recv_group => .recv_select,
            .send => .send,
            .log_write => .write,
            .recv_from => .recv_from,
            .send_to => .send_to,
            .none, .close, .timer, .timer_cancel, .connect_cancel, .datagram_cancel => null,
        };
    }
};

/// What a seed did, delivery by delivery: every seam delivery and every
/// step of the twin is folded into one hash, so two runs of a seed compare
/// in one word, and each delivery is counted by kind for the census.
pub const Trace = struct {
    hash: u64 = std.hash.Fnv1a_64.init().value,
    delivered: [kind_count]u64 = @splat(0),

    const kind_count = @typeInfo(OpKind).@"enum".field_names.len;

    pub fn mix(trace: *Trace, value: u64) void {
        var fnv: std.hash.Fnv1a_64 = .{ .value = trace.hash };
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, value, .little);
        fnv.update(&bytes);
        trace.hash = fnv.final();
    }

    pub fn deliver(trace: *Trace, kind: OpKind, detail: u64) void {
        assert(kind != .none);
        const before = trace.delivered[@backingInt(kind)];
        trace.delivered[@backingInt(kind)] = before + 1;
        trace.mix(@backingInt(kind));
        trace.mix(detail);
        assert(trace.delivered[@backingInt(kind)] > before);
    }

    pub fn deliveredCount(trace: *const Trace, kind: OpKind) u64 {
        assert(@backingInt(kind) < kind_count);
        return trace.delivered[@backingInt(kind)];
    }
};

/// A file a scenario scripts (#538): what its path holds, from each
/// phase's instant on. The first phase begins at zero, the run's start.
pub const ScriptedFile = struct {
    path: []const u8,
    phases: []const Phase,

    pub const Phase = struct {
        from_ns: u64,
        /// Null while there is no file to read there.
        contents: ?[]const u8,
    };
};

pub fn SimProcess(comptime Loop: type) type {
    comptime {
        // A path's length is a `u8` in the table.
        assert(Loop.unix_path_bytes_max <= std.math.maxInt(u8));
    }
    return struct {
        const Self = @This();

        loop: *Loop,
        key_prng: zev.Simulator.Prng,
        /// Where the monotonic clock stood at init: the wall clock's zero.
        monotonic_start_ns: u64,
        wall_offset_ns: u64 = 0,
        aborted_with: ?u8 = null,
        alarm: AlarmCell = .{},
        alarm_fired: bool = false,
        alarm_reason: ?Io.AlarmReason = null,
        signals: [signals_scheduled_max]SignalCell = @splat(.{}),
        signal_sink: SignalSink,
        sink_file: zev.File,
        sink_reopen_count: u32 = 0,
        /// Reopens still to fail, one each: a scenario's injected fault.
        sink_reopen_failures: u8 = 0,
        paths: [paths_max]PathEntry = undefined,
        paths_count: u8 = 0,
        dump_on_abort: bool = true,
        /// The files the process may read again while it serves (#538).
        files: []const ScriptedFile = &.{},
        trace: Trace = .{},
        /// The kinds `strandNext` waits for, and the kind it took once it has.
        strand_next: std.EnumSet(OpKind) = .empty,
        stranded_next: ?OpKind = null,
        /// Ops stranded so far: a run that stranded any is left, like one
        /// that aborted, to its arena, with its ops armed for good.
        strands_taken: u32 = 0,

        /// Where a scheduled signal goes when it comes due: the seam's own
        /// handler path, so the simulated one is the real one's.
        pub const SignalSink = struct {
            context: *anyopaque,
            deliver: *const fn (*anyopaque, Io.Signal) void,
        };

        const AlarmCell = struct {
            owner: Loop.Owner = .{},
            timer: Loop.Timer = .{},
            process: ?*Self = null,
            exit_code: u8 = 0,
            reason: Io.AlarmReason = undefined,

            fn onFire(cell: *AlarmCell) void {
                const process = cell.process.?;
                assert(&process.alarm == cell);
                assert(cell.exit_code != 0);
                process.alarm_fired = true;
                process.alarm_reason = cell.reason;
                process.trace.mix(0x414c_524d ^ @as(u64, cell.exit_code));
                // The watchdog ends a process that has not ended itself; one
                // that has is stopped all the same.
                if (process.aborted_with == null) return process.abort(cell.exit_code);
                process.loop.stop();
            }
        };

        const SignalCell = struct {
            owner: Loop.Owner = .{},
            timer: Loop.Timer = .{},
            process: ?*Self = null,
            signal: Io.Signal = undefined,

            fn onFire(cell: *SignalCell) void {
                const process = cell.process.?;
                assert(!cell.timer.armed());
                assert(@intFromPtr(cell) >= @intFromPtr(&process.signals));
                process.trace.mix(0x5349_4700 ^ @as(u64, @backingInt(cell.signal)));
                process.signal_sink.deliver(process.signal_sink.context, cell.signal);
            }
        };

        const PathEntry = struct {
            path: [Loop.unix_path_bytes_max]u8,
            len: u8,
            kind: PathKind,
            mode: ?u16,

            fn name(entry: *const PathEntry) []const u8 {
                assert(entry.len >= 1);
                assert(entry.len <= entry.path.len);
                return entry.path[0..entry.len];
            }
        };

        /// What the files of `files` hold at this instant: the last phase
        /// begun. A path no script names is a file that is not there.
        fn scripted(process: *const Self, path: []const u8) ?struct { phase: usize, contents: []const u8 } {
            assert(path.len >= 1);
            const elapsed_ns = process.loop.now() - process.monotonic_start_ns;
            const file = for (process.files) |*file| {
                if (std.mem.eql(u8, file.path, path)) break file;
            } else return null;
            assert(file.phases.len >= 1);
            var current: usize = 0;
            for (file.phases, 0..) |*phase, index| {
                if (phase.from_ns <= elapsed_ns) current = index;
            }
            const contents = file.phases[current].contents orelse return null;
            return .{ .phase = current, .contents = contents };
        }

        /// Each phase is another file put in the path's place, so it has an
        /// inode of its own.
        pub fn fileIdentity(process: *const Self, path: []const u8) ?Io.FileIdentity {
            const found = process.scripted(path) orelse return null;
            return .{
                .device = 1,
                .inode = found.phase + 1,
                .bytes = found.contents.len,
                .modified_ns = 0,
                .changed_ns = 0,
            };
        }

        pub fn fileRead(process: *const Self, path: []const u8, buffer: []u8) Io.FileReadError![]const u8 {
            assert(buffer.len >= 1);
            const found = process.scripted(path) orelse return error.Unreadable;
            if (found.contents.len >= buffer.len) return error.TooLarge;
            @memcpy(buffer[0..found.contents.len], found.contents);
            return buffer[0..found.contents.len];
        }

        /// After the loop's own init: the sink is one of the simulator's
        /// files — so its `files_max` must leave one for it — and the key
        /// stream is seeded from its seed.
        pub fn init(process: *Self, loop: *Loop, signal_sink: SignalSink) error{SystemResources}!void {
            assert(loop.backend.options.files_max >= 1);
            process.* = .{
                .loop = loop,
                .key_prng = zev.Simulator.Prng.init(loop.backend.options.seed ^ key_stream_salt),
                .monotonic_start_ns = loop.now(),
                .signal_sink = signal_sink,
                .sink_file = try loop.backend.fileCreate(),
            };
            process.alarm.process = process;
            for (&process.signals) |*cell| cell.process = process;
            assert(process.paths_count == 0);
        }

        /// Before the loop's deinit: nothing of the twin stays armed.
        pub fn deinit(process: *Self) void {
            assert(process.alarm.process == process);
            process.loop.timerStop(AlarmCell, .timer, &process.alarm);
            for (&process.signals) |*cell| process.loop.timerStop(SignalCell, .timer, cell);
            assert(!process.alarm.timer.armed());
        }

        // --- Entropy and the wall clock ------------------------------------

        /// Little-endian words, so a seed draws the same bytes on any host.
        pub fn fillRandom(process: *Self, buffer: []u8) void {
            assert(buffer.len >= 1);
            assert(buffer.len <= Io.random_bytes_max);
            var offset: usize = 0;
            while (offset < buffer.len) {
                var word: [8]u8 = undefined;
                std.mem.writeInt(u64, &word, process.key_prng.next(), .little);
                const take = @min(word.len, buffer.len - offset);
                @memcpy(buffer[offset..][0..take], word[0..take]);
                offset += take;
            }
            assert(offset == buffer.len);
        }

        /// The epoch plus the virtual time elapsed since init, plus every
        /// step the scenario took.
        pub fn nowWallNs(process: *const Self, now_ns: u64) u64 {
            assert(now_ns >= process.monotonic_start_ns);
            const wall = wall_epoch_ns + (now_ns - process.monotonic_start_ns) + process.wall_offset_ns;
            assert(wall >= wall_epoch_ns);
            return wall;
        }

        /// Steps the wall clock and leaves the monotonic one alone: a clock
        /// the operator moves, or NTP slewing a long way.
        pub fn advanceWallClock(process: *Self, step_ns: u64) void {
            assert(step_ns >= 1);
            const before = process.wall_offset_ns;
            process.wall_offset_ns += step_ns;
            assert(process.wall_offset_ns > before);
            // Two runs of a seed step alike, or they are different runs.
            process.trace.mix(0x5741_4c4c ^ step_ns);
        }

        // --- The alarm watchdog and abort ----------------------------------

        pub fn alarmStart(process: *Self, after_ns: u64, exit_code: u8, reason: Io.AlarmReason) void {
            // The seam's contract: at least a second, as alarm(2) counts.
            assert(after_ns >= std.time.ns_per_s);
            assert(exit_code != 0);
            // A watchdog that already fired has ended this process.
            assert(!process.alarm_fired);
            process.alarm.exit_code = exit_code;
            process.alarm.reason = reason;
            process.loop.timerSet(AlarmCell, .timer, &process.alarm, process.loop.now() + after_ns, AlarmCell.onFire);
        }

        pub fn alarmCancel(process: *Self) void {
            assert(process.alarm.process == process);
            process.loop.timerStop(AlarmCell, .timer, &process.alarm);
            assert(!process.alarm.timer.armed());
        }

        /// What a real abort ends, a simulated one records: its code, and a
        /// loop that runs no further. There is only ever one: a second would
        /// mean the first stopped nothing.
        pub fn abort(process: *Self, code: u8) void {
            assert(code != 0);
            assert(process.aborted_with == null);
            process.aborted_with = code;
            process.trace.mix(0x4142_5254 ^ @as(u64, code));
            process.loop.stop();
        }

        /// Whether `timer` is one of the twin's own (the alarm, a scheduled
        /// signal): a strand of the seam's timers spares them, as a stalled
        /// loop does not stop the kernel's alarm (zoxy-io/zev#12).
        pub fn ownsTimer(process: *const Self, timer: *const Loop.Timer) bool {
            assert(process.alarm.process == process);
            if (timer == &process.alarm.timer) return true;
            for (&process.signals) |*cell| {
                if (timer == &cell.timer) return true;
            }
            return false;
        }

        /// Takes the `strandNext` latch if it waits for `kind`.
        pub fn takeStrandNext(process: *Self, kind: OpKind) bool {
            if (!process.strand_next.contains(kind)) return false;
            assert(process.stranded_next == null);
            process.strand_next = .empty;
            process.stranded_next = kind;
            process.strands_taken += 1;
            process.trace.mix(0x5354_524e ^ @as(u64, @backingInt(kind)));
            return true;
        }

        // --- Signals --------------------------------------------------------

        /// A signal the scenario sends at `at_ns`, delivered through the
        /// seam's handler path when the virtual clock reaches it.
        pub fn scheduleSignal(process: *Self, signal: Io.Signal, at_ns: u64) void {
            assert(at_ns >= process.loop.now());
            for (&process.signals) |*cell| {
                if (cell.timer.armed()) continue;
                assert(cell.process == process);
                cell.signal = signal;
                process.loop.timerSet(SignalCell, .timer, cell, at_ns, SignalCell.onFire);
                assert(cell.timer.armed());
                return;
            }
            @panic("sim_process: more than signals_scheduled_max signals pending");
        }

        // --- The access-log sink --------------------------------------------

        /// Everything written to the sink, through every reopen.
        pub fn sinkBytes(process: *Self) []const u8 {
            const bytes = process.loop.backend.fileBytes(process.sink_file);
            assert(bytes.len <= process.loop.backend.options.file_bytes_max);
            return bytes;
        }

        /// A rotation's reopen: the simulated file stays the one the sink
        /// writes, so `sinkBytes` reads across rotations; the count is
        /// what a scenario checks. An injected failure keeps the old sink,
        /// as a real failed reopen does.
        pub fn reopenSink(process: *Self) Io.LogReopenError!void {
            assert(process.sink_reopen_count < std.math.maxInt(u32));
            if (process.sink_reopen_failures != 0) {
                process.sink_reopen_failures -= 1;
                return error.Unexpected;
            }
            process.sink_reopen_count += 1;
        }

        /// The sink's next write fails with `code` (`.io` for EIO, `.no_space`
        /// for ENOSPC), writing nothing: the broken-sink path (§8).
        pub fn failNextSinkWrite(process: *Self, code: zev.Simulator.Errno) void {
            assert(code != .canceled);
            assert(process.loop.backend.options.files_max >= 1);
            process.loop.backend.failNextWrite(process.sink_file, code);
        }

        /// Under `ppm` odds each sink write moves only part of what it
        /// asked, as a sink on a pipe does: the resume path (§8).
        pub fn shortSinkWrites(process: *Self, ppm: u32) void {
            assert(ppm <= 1_000_000);
            process.loop.backend.shortWrites(process.sink_file, ppm);
        }

        /// The next reopen fails: a rotation whose new file cannot be opened.
        pub fn failNextReopen(process: *Self) void {
            assert(process.sink_reopen_failures < std.math.maxInt(u8));
            process.sink_reopen_failures += 1;
            assert(process.sink_reopen_failures >= 1);
        }

        // --- Unix socket paths ----------------------------------------------

        pub fn pathKind(process: *const Self, path: []const u8) ?PathKind {
            const index = process.findPath(path) orelse return null;
            assert(std.mem.eql(u8, process.paths[index].name(), path));
            return process.paths[index].kind;
        }

        pub fn pathMode(process: *const Self, path: []const u8) ?u16 {
            const index = process.findPath(path) orelse return null;
            assert(process.paths[index].kind == .socket);
            return process.paths[index].mode;
        }

        /// A file the scenario put at `path`: what a typo in `bind` names.
        pub fn placeFile(process: *Self, path: []const u8) void {
            assert(process.findPath(path) == null);
            process.addPath(path, .file, null);
            assert(process.pathKind(path).? == .file);
        }

        /// A listener's socket file appeared at `path`, with `mode` if asked.
        /// A scenario may also place one, as a killed process leaves it.
        pub fn addSocketPath(process: *Self, path: []const u8, mode: ?u16) void {
            assert(process.findPath(path) == null);
            if (mode) |bits| assert(bits <= Io.FileMode.bits_max);
            process.addPath(path, .socket, mode);
            assert(process.pathKind(path).? == .socket);
        }

        /// The file at `path` goes, in the twin's table and in the
        /// simulator's, which keeps a socket path until it is unlinked.
        pub fn removePath(process: *Self, path: []const u8) void {
            const index = process.findPath(path) orelse return;
            assert(index < process.paths_count);
            if (process.paths[index].kind == .socket) {
                var terminated: [Loop.unix_path_bytes_max + 1]u8 = @splat(0);
                @memcpy(terminated[0..path.len], path);
                process.loop.backend.testUnlink(@ptrCast(&terminated));
            }
            process.paths_count -= 1;
            process.paths[index] = process.paths[process.paths_count];
            assert(process.findPath(path) == null);
        }

        fn addPath(process: *Self, path: []const u8, kind: PathKind, mode: ?u16) void {
            assert(path.len >= 1);
            assert(path.len <= Loop.unix_path_bytes_max);
            if (process.paths_count == paths_max) @panic("sim_process: more than paths_max paths");
            var entry: PathEntry = .{ .path = undefined, .len = @intCast(path.len), .kind = kind, .mode = mode };
            @memcpy(entry.path[0..path.len], path);
            process.paths[process.paths_count] = entry;
            process.paths_count += 1;
        }

        fn findPath(process: *const Self, path: []const u8) ?u8 {
            assert(process.paths_count <= paths_max);
            assert(path.len >= 1);
            for (process.paths[0..process.paths_count], 0..) |*entry, index| {
                if (std.mem.eql(u8, entry.name(), path)) return @intCast(index);
            }
            return null;
        }
    };
}
