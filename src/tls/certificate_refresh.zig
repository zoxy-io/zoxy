//! Looks at the files of every certificate that names them, and offers a
//! changed pair to the store (DESIGN.md §4, #538), so a renewal serves new
//! handshakes without a restart.
//!
//! One loop citizen with one timer. A sweep looks at every pair once:
//! every `timeouts.certificate_refresh_ms`, and when a SIGHUP asks. A look
//! is two `stat`s. Only a pair whose files are not the ones last judged is
//! read, and only bytes that differ from the live pair's are loaded.
//!
//! The reads are synchronous, on the loop, as a log rotation's open is
//! (§8): a few kilobytes from a local filesystem. What costs more is
//! proving the key is the certificate's, about a handshake's work, so a
//! tick that read a pair looks at no other.
//!
//! Polled rather than watched. A Kubernetes Secret changes by a rename of
//! a link two directories up, which a watch on the file never sees, and a
//! poll is the same on every filesystem and kernel.
//!
//! A pair is two files, and a tool may be between writing them. The half
//! written pair fails the store's check that the key is the certificate's,
//! the live one stays, and the second write makes it a changed pair again.

const std = @import("std");

const CertificateStore = @import("CertificateStore.zig");
const config_module = @import("../config.zig");
const constants = @import("../constants.zig");
const Runtime = @import("../extension.zig").Runtime;
const Io = @import("../io/io.zig");

const assert = std.debug.assert;

pub fn CertificateRefresh(comptime runtime: Runtime) type {
    const IoType = runtime.Io;
    const ServerType = @import("../Server.zig").Server(runtime);
    return struct {
        const Self = @This();

        server: *ServerType,
        /// Per pair of the store; empty where no pair names its files, and
        /// then nothing here ever runs.
        looks: []Look,
        /// One pair's PEM at a time, each a byte longer than a file may be,
        /// so a longer one is found out.
        cert_buffer: []u8,
        key_buffer: []u8,
        /// The next pair of the sweep under way, if one is.
        cursor: ?u32,
        /// A SIGHUP asked for a sweep that has not begun.
        asked: bool,
        due_ns: u64,
        timer: IoType.Completion,
        timer_armed: bool,

        /// What the last look at a pair's files left to remember.
        const Look = struct {
            /// The files whose contents were judged, or null when the next
            /// look must read them whatever they are.
            judged: ?Files = null,
            /// Why the pair was last refused, so one reason is said once
            /// and not at every sweep.
            refusal: ?anyerror = null,
        };

        const Files = struct {
            cert: ?Io.FileIdentity,
            key: ?Io.FileIdentity,
        };

        pub fn init(refresh: *Self, arena: std.mem.Allocator, server: *ServerType) error{OutOfMemory}!void {
            const any = server.config.renewableCertificates() >= 1;
            const buffer_bytes = if (any) pem_buffer_bytes else 0;
            refresh.* = .{
                .server = server,
                .looks = try arena.alloc(Look, if (any) server.config.certificateCount() else 0),
                .cert_buffer = try arena.alloc(u8, buffer_bytes),
                .key_buffer = try arena.alloc(u8, buffer_bytes),
                .cursor = null,
                .asked = false,
                .due_ns = 0,
                .timer = .{},
                .timer_armed = false,
            };
            @memset(refresh.looks, .{});
        }

        const pem_buffer_bytes: usize = constants.tls_pem_bytes_max + 1;

        /// The banner's term (§5): everything `init` reserves for `config`.
        pub fn bytesFor(config: *const config_module.Config) u64 {
            if (config.renewableCertificates() == 0) return 0;
            return @as(u64, config.certificateCount()) * @sizeOf(Look) + 2 * pem_buffer_bytes;
        }

        pub fn start(refresh: *Self) void {
            assert(!refresh.timer_armed);
            if (refresh.looks.len == 0) return;
            assert(refresh.looks.len == refresh.store().pairs.len);
            const now_ns = refresh.server.io.nowNs();
            refresh.due_ns = now_ns + refresh.intervalNs();
            refresh.arm(now_ns);
        }

        /// SIGHUP: look at every pair at the next tick, and read each one
        /// again even if its files were judged before.
        pub fn ask(refresh: *Self) void {
            assert(refresh.looks.len == 0 or refresh.looks.len == refresh.store().pairs.len);
            refresh.asked = refresh.looks.len >= 1;
            for (refresh.looks) |*look| look.* = .{};
        }

        fn store(refresh: *Self) *CertificateStore {
            return refresh.server.certificates.?;
        }

        fn intervalNs(refresh: *const Self) u64 {
            return @as(u64, refresh.server.config.certificate_refresh_ms) * std.time.ns_per_ms;
        }

        /// At the next pair while a sweep runs, else at the next sweep,
        /// and never further out than a tick: a SIGHUP moves no timer.
        fn arm(refresh: *Self, now_ns: u64) void {
            assert(!refresh.timer_armed);
            assert(!refresh.server.draining);
            const tick_ns = @as(u64, constants.certificate_refresh_tick_ms) * std.time.ns_per_ms;
            const delay_ns = if (refresh.cursor != null)
                std.time.ns_per_ms
            else if (refresh.intervalNs() == 0)
                tick_ns
            else
                std.math.clamp(refresh.due_ns -| now_ns, std.time.ns_per_ms, tick_ns);
            refresh.timer_armed = true;
            refresh.server.io.timerStart(&refresh.timer, delay_ns, Self, refresh, onTimer);
        }

        fn onTimer(refresh: *Self, result: Io.TimerError!void) void {
            assert(refresh.timer_armed);
            refresh.timer_armed = false;
            // Nothing cancels this timer: a drain lets the last one
            // expire, as it does the loop watchdog's, and the loop stops
            // without waiting for it.
            result catch unreachable;
            if (refresh.server.draining) return;
            // Whether or not a sweep is due: a key that was replaced goes
            // as soon as the last handshake under it has.
            for (0..refresh.looks.len) |index| refresh.store().retire(index);
            const now_ns = refresh.server.io.nowNs();
            refresh.step(now_ns);
            refresh.arm(now_ns);
        }

        /// One tick of a sweep, begun here if one is due or asked for.
        fn step(refresh: *Self, now_ns: u64) void {
            assert(refresh.looks.len >= 1);
            if (refresh.cursor == null) {
                const due = refresh.intervalNs() != 0 and refresh.due_ns <= now_ns;
                if (!due and !refresh.asked) return;
                refresh.asked = false;
                refresh.due_ns = now_ns + refresh.intervalNs();
                refresh.cursor = 0;
            }
            var index = refresh.cursor.?;
            const last = @min(refresh.looks.len, @as(usize, index) + constants.certificate_checks_per_tick);
            while (index < last) {
                const read = refresh.lookAt(index);
                index += 1;
                if (read) break;
            }
            refresh.cursor = if (index == refresh.looks.len) null else index;
        }

        /// Look at pair `index`, and answer whether it was read.
        fn lookAt(refresh: *Self, index: u32) bool {
            assert(index < refresh.looks.len);
            const pair = &refresh.store().pairs[index];
            const source = pair.source orelse return false;
            assert(pair.generations.len == constants.tls_certificate_generations);
            const io = refresh.server.io;
            const held = &refresh.looks[index];
            // Before the read, so files that change under it are seen as
            // changed again next time.
            const files: Files = .{
                .cert = io.fileIdentity(source.cert_path),
                .key = io.fileIdentity(source.key_path),
            };
            if (held.judged) |*judged| {
                if (std.meta.eql(judged.*, files)) return false;
            }
            defer std.crypto.secureZero(u8, refresh.key_buffer);
            const renewal = refresh.offer(index, &source) catch |err| {
                refresh.refused(index, err);
                return true;
            };
            switch (renewal) {
                // A handshake from before the last renewal is still open.
                // It ends by its own deadline, so ask again at each tick
                // rather than leave the pair to the next sweep.
                .busy => refresh.asked = true,
                .unchanged => held.* = .{ .judged = files },
                .renewed => {
                    held.* = .{ .judged = files };
                    refresh.server.counters.increment("tls_certificates_renewed");
                    refresh.say("serves the renewed", index, null);
                },
                .refused => |err| {
                    refresh.refused(index, err);
                    // What this box lacked it may have at the next sweep;
                    // what is wrong with the files waits for other files.
                    const box = err == error.OutOfMemory or err == error.LibcryptoFailed;
                    held.judged = if (box) null else files;
                },
            }
            return true;
        }

        /// Read pair `index` and offer it to the store.
        fn offer(
            refresh: *Self,
            index: u32,
            source: *const config_module.Config.Listener.CertificateSource,
        ) Io.FileReadError!CertificateStore.Renewal {
            assert(source.cert_path.len >= 1);
            assert(source.key_path.len >= 1);
            const io = refresh.server.io;
            const cert_pem = try io.fileRead(source.cert_path, refresh.cert_buffer);
            const key_pem = try io.fileRead(source.key_path, refresh.key_buffer);
            return refresh.store().renew(index, cert_pem, key_pem);
        }

        fn refused(refresh: *Self, index: u32, err: anyerror) void {
            assert(index < refresh.looks.len);
            refresh.server.counters.increment("tls_certificate_renewals_refused");
            const held = &refresh.looks[index];
            if (held.refusal) |said| {
                if (said == err) return;
            }
            held.refusal = err;
            refresh.say("keeps the certificate it has, and cannot use", index, err);
        }

        /// One line on stderr: an operator who renewed a certificate looks
        /// for what became of it, and the counters do not name the pair.
        fn say(refresh: *Self, what: []const u8, index: u32, err: ?anyerror) void {
            if (!refresh.server.io.wantsOperatorDump()) return;
            const pair = &refresh.store().pairs[index];
            assert(pair.label.len >= 1);
            std.debug.print("zoxy: listener {d} {s} {s}", .{ pair.listener_index, what, pair.label });
            if (err) |reason| std.debug.print(": {t}", .{reason});
            std.debug.print("\n", .{});
        }
    };
}
