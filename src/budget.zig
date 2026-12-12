//! The startup budget (DESIGN.md §5): the closed form that prices
//! every pool this process holds for its life, the fd and ring demands
//! the *effective* config makes, and the banner that prints both.
//!
//! It lives beside `Server` rather than in an application because it is
//! the one part of startup no build (§13) can reasonably rewrite: the
//! closed form has to price exactly what `Server.init` reserves, and a
//! second derivation that drifted would break §5's promise — that the
//! printed total covers everything this process holds — while still
//! looking correct. `zoxy.App` runs it as the first step of every start,
//! the stock binary's and a custom build's alike (#417).
//!
//! Generic over the `Runtime` for the same reason `Server` is: a conn
//! slot's size and an upstream slot's size are properties of the backend
//! it names, so the closed form cannot be stated without one.

const std = @import("std");

const Runtime = @import("extension.zig").Runtime;
const config_module = @import("config.zig");
const defaults = @import("defaults.zig");
const constants = @import("constants.zig");
const Io = @import("io/io.zig");
const RelayBuffer = @import("net/relay.zig").RelayBuffer;
const Server = @import("Server.zig").Server;
const TlsEngine = @import("tls/Engine.zig");
const H3Slot = @import("http/h3/Connection.zig").Slot;
const H3Tombstone = @import("http/h3/Connection.zig").Tombstone;
const H3Scratch = @import("http/h3/exchange.zig").Scratch;
const upstream_module = @import("net/upstream.zig");

const assert = std.debug.assert;

pub fn Budget(comptime runtime: Runtime) type {
    const IoType = runtime.Io;
    Io.assertIoInterface(IoType);

    return struct {
        const ServerType = Server(runtime);
        const UpstreamType = upstream_module.UpstreamPool(IoType).Upstream;

        /// What the effective config demands of the process before a
        /// single connection is admitted (§5): both are pre-budgeted
        /// rather than shed, so both are known here and neither is ever
        /// a ladder rung.
        pub const Demands = struct {
            /// Listeners + conn slots + upstream slots + the ring, async
            /// and signal fds, asserted against `RLIMIT_NOFILE` by
            /// whoever can raise it.
            fds: u32,
            /// The depth the ring must be *created* with, so the
            /// worst-case in-flight ops stay within the configured fill
            /// (§4). Not the SQ, which is `constants.ring_entries`.
            cq_entries: u32,
        };

        /// What the banner's first line stamps. The name on it is zoxy's
        /// either way — what follows is the budget of zoxy's pools, and
        /// `bench/run.zig` parses these lines from outside the process —
        /// so an embedder names itself on a line of its own rather than
        /// through this.
        pub const Build = struct {
            version: []const u8,
            /// The binary's `git describe` suffix, or empty where the build
            /// cannot say what it is. Printed verbatim, separator
            /// included.
            id_suffix: []const u8 = "",
        };

        /// The §5 demands of the *effective* config, not the compiled
        /// ceilings — a lean deployment neither demands the c10k
        /// `RLIMIT_NOFILE` nor asks the kernel for a 65536-deep ring.
        pub fn demandsFor(config: *const config_module.Config) Demands {
            assert(config.listeners.len >= 1);
            const listeners_count: u32 = @intCast(config.listeners.len);
            const access_log_files: u32 = if (config.access_log_sink) |sink|
                @intFromBool(sink == .file)
            else
                0;
            // The prober's effective probe count (§7, #132): a config
            // with no `check` block anywhere reserves the one probe's
            // worth it always did, so this term moves nothing for a
            // deployment that did not ask for health checks.
            const health_probes = config.healthProbes();
            const demands: Demands = .{
                .fds = constants.fdsRequired(
                    config.limits.conn_slots,
                    config.limits.upstream_slots,
                    listeners_count,
                    access_log_files,
                    health_probes,
                    config.limits.h2_origin_connections,
                    ServerType.quicListenerCount(config),
                    config.dnsSockets(),
                    @intFromBool(config.renewableCertificates() >= 1),
                ),
                .cq_entries = constants.completionQueueDepthFor(
                    config.limits.conn_slots,
                    config.limits.stream_slots,
                    listeners_count,
                    health_probes,
                    config.limits.h2_origin_connections,
                    ServerType.quicListenerCount(config),
                    config.resolverOps(),
                    config.limits.cq_fill_eighths,
                ),
            };
            // The effective config never exceeds the compiled ceilings
            // (§5): the pools, the ring and the fd demand all fit what
            // the constants proved. A demand of zero would mean a proxy
            // that reserved nothing — the closed form broke.
            assert(demands.cq_entries <= constants.completion_queue_entries);
            assert(demands.fds > 0);
            return demands;
        }

        /// The §5 pool-size vector for the effective config: every term
        /// the closed form takes, sourced from the limit or `@sizeOf`
        /// that owns it.
        pub fn poolSizesFor(config: *const config_module.Config) constants.PoolSizes {
            const limits = config.limits;
            // The head-sized side buffers (§5): Server owns the closed
            // form and asserts its own allocations against it, so
            // pricing it here cannot drift from what init reserves.
            const head_scratch_bytes = ServerType.headScratchBytes(limits, config.healthProbes());
            assert(head_scratch_bytes >= limits.head_buffer_bytes);
            assert(limits.conn_slots >= 1);
            return .{
                .conn_slots = limits.conn_slots,
                .conn_bytes = @sizeOf(ServerType.ConnType),
                // One stream per connection (#274) plus the shared HTTP/2
                // pool (#275), derived from the same limits `Server.init`
                // sizes the pool from, so the printed number and the
                // reserved one cannot disagree.
                .stream_slots = constants.streamSlotsFor(limits.conn_slots, limits.stream_slots),
                .stream_bytes = @sizeOf(ServerType.StreamType),
                .relay_buffers = limits.relay_buffers,
                // The pool element (free-list header and the two slab
                // slices) plus both halves it points at, the same shape
                // `upstream_head_buffer_bytes` below uses.
                .relay_buffer_pair_bytes = @sizeOf(RelayBuffer) +
                    2 * @as(u64, limits.relay_buffer_bytes),
                .upstream_slots = limits.upstream_slots,
                .upstream_bytes = @sizeOf(UpstreamType),
                .access_log_bytes = constants.accessLogBytes(limits.access_log_buffer_bytes),
                .log_header_bytes = ServerType.logHeaderBytes(config, constants.streamSlotsFor(limits.conn_slots, limits.stream_slots)),
                .endpoint_table_bytes = ServerType.endpointTableBytes(config),
                .metrics_bytes = ServerType.metricsBytes(config),
                .answer_bytes = ServerType.AnswerTable.bytes,
                .policy_edit_bytes = ServerType.PolicyEdits.tableBytes(config, constants.streamSlotsFor(limits.conn_slots, limits.stream_slots)),
                .consult_bytes = ServerType.consultBytes(config),
                .resolver_bytes = ServerType.resolverBytes(config),
                .certificate_bytes = ServerType.certificateBytes(config),
                .head_buffers = limits.head_buffers,
                .head_buffer_bytes = limits.head_buffer_bytes,
                .upstream_head_buffers = limits.upstream_head_buffers,
                // The pool element (the free-list header and the slab
                // slice) plus its share of the slab itself.
                .upstream_head_buffer_bytes = @sizeOf(upstream_module.HeadBuffer) +
                    limits.head_buffer_bytes,
                .head_scratch_bytes = head_scratch_bytes,
                // Zero unless a listener allows an upgrade, on the same
                // terms as the TLS terms below: a feature nobody asked
                // for costs nothing. Same element as a shared relay
                // buffer, reserved apart from it (§5) — the point of the
                // pool, not an accident of it.
                .tunnels = limits.tunnels,
                .tunnel_buffer_pair_bytes = if (limits.tunnels == 0)
                    0
                else
                    @sizeOf(RelayBuffer) + 2 * @as(u64, limits.relay_buffer_bytes),
                // Zero unless a listener terminates TLS, which is what
                // makes the whole feature free to a deployment that did
                // not ask for it. The three terms move together:
                // `limits.tls_engines` is zero exactly when no listener
                // has a `tls` block.
                .tls_engines = limits.tls_engines,
                .tls_engine_bytes = if (limits.tls_engines == 0) 0 else @sizeOf(TlsEngine),
                .tls_plaintext_bytes = if (limits.tls_engines == 0)
                    0
                else
                    TlsEngine.plaintextBytesFor(limits.head_buffer_bytes),
                // The whole compiled reservation, not this config's
                // share of it: the storage is one static array sized at
                // `tls_engines_max` (it must outlive the arena — see
                // `app.zig`'s `libcrypto_heap_storage`), so that is what
                // the process holds for its life whatever `tls_engines`
                // says, and §5 prices what is held.
                .libcrypto_heap_bytes = if (limits.tls_engines == 0 and !config_module.originTls(config.clusters))
                    0
                else
                    constants.libcrypto_heap_bytes,
                // Zero unless a listener speaks HTTP/2 (#275), the four
                // together: a session pool, and a head per shared stream.
                .h2_connections = limits.h2_connections,
                .h2_session_bytes = ServerType.h2SessionBytes(&limits),
                // Zero unless a listener serves QUIC (#449): the pool, its
                // owner table and its closing records (#476), an endpoint
                // per binding, and the scratch.
                .quic_connections = limits.quic_connections,
                .h3_slot_bytes = if (limits.quic_connections == 0)
                    0
                else
                    @sizeOf(H3Slot) + @sizeOf(?*anyopaque) + @sizeOf(H3Tombstone),
                .quic_endpoints = ServerType.quicListenerCount(config),
                .quic_endpoint_bytes = if (limits.quic_connections == 0) 0 else ServerType.QuicEndpoint.bytes,
                .h3_scratch_bytes = if (limits.quic_connections == 0) 0 else H3Scratch.bytes,
                .stream_head_buffers = limits.stream_slots,
                .stream_head_buffer_bytes = if (limits.stream_slots == 0)
                    0
                else
                    @sizeOf(upstream_module.HeadBuffer) + limits.head_buffer_bytes,
                // Zero unless a cluster speaks HTTP/2, `h2c` or `h2` (§7).
                .h2_origin_connections = limits.h2_origin_connections,
                .h2_origin_bytes = ServerType.h2OriginBytes(config),
                .h2_origin_streams = limits.h2_origin_streams,
                .h2_origin_stream_bytes = ServerType.h2OriginStreamBytes(&limits),
                // Zero unless an HTTPS cluster exists (#296).
                .upstream_tls_sessions = limits.upstream_tls_sessions,
                .upstream_tls_session_bytes = ServerType.upstreamTlsSessionBytes(&limits),
            };
        }

        /// Everything this process holds for its life, in bytes.
        ///
        /// The config arena is a term because it is never freed, and it
        /// is the one term *measured* rather than derived: there is no
        /// constant bounding a config file's size, so what the operator
        /// writes is what it costs and the only honest thing the budget
        /// can do is report it (§5).
        pub fn totalBytes(
            config: *const config_module.Config,
            config_arena_bytes: u64,
        ) u64 {
            const sizes = poolSizesFor(config);
            return totalBytesFor(&sizes, config_arena_bytes);
        }

        /// The same total for a caller that already holds the vector —
        /// the banner does, and deriving it twice would price one config
        /// through two evaluations of a form that must have exactly one.
        pub fn totalBytesFor(
            sizes: *const constants.PoolSizes,
            config_arena_bytes: u64,
        ) u64 {
            const total = constants.memoryBytesTotal(sizes) + config_arena_bytes;
            // A total of zero would be a proxy that reserved nothing.
            assert(total > 0);
            assert(total >= config_arena_bytes);
            return total;
        }

        /// Where a banner goes.
        ///
        /// Two sinks rather than two renderings: `--check` (#301) prints
        /// the same budget to stdout, and a second copy of these format
        /// strings would be a second thing to keep in step with the
        /// closed form. The union is what lets one body serve both.
        pub const Sink = union(enum) {
            /// **stderr**, through `std.debug.print`: the banner is
            /// diagnostics, and stdout belongs to the data an operator
            /// may point there — the access log's `stdout` sink must
            /// stay one uncontaminated JSON line per event. Stderr is
            /// where the counter dump already goes, and via the same
            /// plain-write path, so the two interleave whole-lines even
            /// when both land in one redirected file (a positional
            /// writer here would be silently overwritten by the dump's
            /// shared-offset writes).
            diagnostics,
            /// A writer the caller owns and flushes. This is the arm a
            /// check run takes, where the banner is not diagnostics
            /// printed beside a result — it *is* the result.
            writer: *std.Io.Writer,
        };

        /// One chunk of banner to whichever sink. The `.diagnostics` arm
        /// cannot fail (`std.debug.print` ignores its own write errors),
        /// so every error this returns belongs to the caller's writer.
        fn emit(
            sink: Sink,
            comptime format: []const u8,
            args: anytype,
        ) std.Io.Writer.Error!void {
            switch (sink) {
                .diagnostics => std.debug.print(format, args),
                .writer => |writer| try writer.print(format, args),
            }
        }

        /// The §5 banner, to stderr — `Sink.diagnostics` carries why
        /// that and not stdout.
        pub fn print(
            config: *const config_module.Config,
            demands: Demands,
            /// What the config text and its parsed structures took from
            /// the startup arena, measured (§5).
            config_arena_bytes: u64,
            build: Build,
        ) void {
            // `unreachable` rather than `catch {}`: `emit`'s
            // `.diagnostics` arm never calls `try`, so this error does
            // not exist — and stating that is what makes a future
            // fallible diagnostics path fail loudly instead of writing
            // half a banner and saying nothing.
            emitBanner(.diagnostics, config, demands, config_arena_bytes, build) catch unreachable;
        }

        /// The same banner to a writer the caller owns and flushes —
        /// `--check`'s stdout (#301). One body, so a check run and the
        /// start it predicts can never price one config two ways.
        pub fn printTo(
            writer: *std.Io.Writer,
            config: *const config_module.Config,
            demands: Demands,
            config_arena_bytes: u64,
            build: Build,
        ) std.Io.Writer.Error!void {
            return emitBanner(.{ .writer = writer }, config, demands, config_arena_bytes, build);
        }

        /// The banner itself, once, for whichever sink asked. Both
        /// public entry points land here, which is the property that
        /// matters: the startup banner and the `--check` report are the
        /// same closed form evaluated once, not two renderings that
        /// happen to agree today.
        fn emitBanner(
            sink: Sink,
            config: *const config_module.Config,
            demands: Demands,
            config_arena_bytes: u64,
            build: Build,
        ) std.Io.Writer.Error!void {
            assert(config.listeners.len >= 1);
            assert(demands.fds > 0);
            // Every budget reflects the *effective* config (§5): the
            // config may shrink the pools, the fd demand and the
            // requested ring below the compiled ceilings, and all three
            // are shown as actually sized.
            const limits = config.limits;
            const in_flight = constants.inFlightOps(
                limits.conn_slots,
                limits.stream_slots,
                @intCast(config.listeners.len),
                config.healthProbes(),
                limits.h2_origin_connections,
                ServerType.quicListenerCount(config),
                config.resolverOps(),
            );
            const access_log_bytes = constants.accessLogBytes(limits.access_log_buffer_bytes);
            const sizes = poolSizesFor(config);
            const memory_total = totalBytesFor(&sizes, config_arena_bytes);
            try emitMemoryBanner(sink, config, &sizes, memory_total, access_log_bytes, config_arena_bytes, build);
            // A stack temporary in a function that runs once at startup,
            // not a reservation (§5).
            var fact_buffer: [failure_detection_fact_bytes]u8 = undefined;
            try emit(sink,
                \\  fds     {d} required (asserted against RLIMIT_NOFILE)
                \\  ring    {d} entries, completion queue {d}, in-flight ops <= {d}
                \\  config  {d} listener(s), {d} cluster(s), {d} error page(s), access log {s}{s}
                \\
            , .{
                demands.fds,
                constants.ring_entries,
                demands.cq_entries,
                in_flight,
                config.listeners.len,
                config.clusters.len,
                // Their rendered bytes live in the config arena term
                // above — read and pre-rendered at load (#159), so the
                // measured number already covers them; this count is
                // what says why it grew.
                config.error_pages.len,
                if (config.access_log_sink) |log_sink| @tagName(log_sink) else "off",
                failureDetectionFact(config, &fact_buffer),
            });
        }

        /// The rendering `failure_detection_fact_bytes` is the width of.
        /// One literal, used by the format below *and* by the buffer that
        /// holds it, so a reworded fact cannot silently outgrow its
        /// buffer — the two used to agree only by a copied string.
        const failure_detection_fact_format = ", {d} cluster(s) without failure detection";

        /// The widest that fact can render: the literal with a `u32` at
        /// full width in place of `{d}`.
        const failure_detection_fact_bytes =
            failure_detection_fact_format.len - "{d}".len +
            std.fmt.count("{d}", .{std.math.maxInt(u32)});

        /// The §7 failure-detection fact (#230), appended to the config
        /// line: how many clusters could lose an endpoint and never
        /// notice.
        ///
        /// Empty when there are none, which is deliberately unlike the
        /// tunnel and TLS terms above — those print their zeros to say
        /// "you are not paying for this", where a *pool* at zero is a
        /// standing fact about the deployment. This is not a pool; it is
        /// a count of a gap, and a gap that does not exist has nothing to
        /// report rather than a zero worth reading.
        ///
        /// This is the whole visibility answer #230 asked for, and it is
        /// deliberately not a warning. The banner is what a bug report
        /// pastes, so "why did traffic keep going to a dead backend?"
        /// becomes answerable without a round trip; a warning on a valid
        /// config would decay into noise and take the rest of stderr with
        /// it. It is §5's idea applied to a gap: the budget is printed,
        /// not hoped for.
        fn failureDetectionFact(
            config: *const config_module.Config,
            buffer: []u8,
        ) []const u8 {
            // The claim the `catch unreachable` below rests on, checked
            // rather than argued: this buffer is the one `print` sized.
            assert(buffer.len == failure_detection_fact_bytes);
            const count = config.clustersWithoutFailureDetection();
            if (count == 0) return "";
            const rendered = std.fmt.bufPrint(
                buffer,
                failure_detection_fact_format,
                .{count},
            ) catch unreachable; // The assert above covers every u32.
            assert(rendered.len <= failure_detection_fact_bytes);
            return rendered;
        }

        /// The banner's version and memory lines — the §5 closed form
        /// itemized. Split from `emitBanner` for the length limit; the
        /// two emissions are sequential same-thread writes to one sink,
        /// so nothing interleaves.
        fn emitMemoryBanner(
            sink: Sink,
            config: *const config_module.Config,
            sizes: *const constants.PoolSizes,
            memory_total: u64,
            access_log_bytes: u64,
            config_arena_bytes: u64,
            build: Build,
        ) std.Io.Writer.Error!void {
            assert(memory_total > 0);
            assert(config.listeners.len >= 1);
            const limits = config.limits;
            // The version leads, because this banner is what a bug
            // report pastes and `--version` is what it does not think to
            // run.
            try emit(sink,
                \\zoxy {s}{s}
                \\budgets (DESIGN.md §5/§8; closed-form except where marked):
                \\  memory  total {d} KiB = conn slots {d} x {d} B + stream slots {d} x {d} B
                \\          + relay buffers {d} x {d} B
                \\          + upstream slots {d} x {d} B + head buffers {d} x {d} B (+ ring {d} B)
                \\          + upstream head buffers {d} x {d} B + head scratch {d} B
                \\          + access log {d} KiB (+ logged headers {d} B)
                \\          + endpoint tables {d} B ({d} cluster(s) x {d} wide)
                \\          + labeled metrics {d} B (tables, labels and render buffers)
                \\          + policy answers {d} B (a build's own pages, four variants each)
                \\          + policy edits {d} B (a build's request edits, every stream slot)
                \\          + consult slots {d} B (a build's consult requests and replies)
                \\          + tunnels {d} x {d} B (their own relay buffers, never HTTP's)
                \\          + tls engines {d} x {d} B (+ plaintext {d} B each, libcrypto heap {d} KiB)
                \\
            , .{
                build.version,
                build.id_suffix,
                memory_total / 1024,
                limits.conn_slots,
                sizes.conn_bytes,
                sizes.stream_slots,
                sizes.stream_bytes,
                limits.relay_buffers,
                sizes.relay_buffer_pair_bytes,
                limits.upstream_slots,
                sizes.upstream_bytes,
                limits.head_buffers,
                // The +1 ownership byte stays out of the banner's
                // per-unit figure; the closed-form total above carries it.
                limits.head_buffer_bytes,
                constants.bufferGroupDescriptorBytes(limits.head_buffers),
                limits.upstream_head_buffers,
                sizes.upstream_head_buffer_bytes,
                sizes.head_scratch_bytes,
                access_log_bytes / 1024,
                sizes.log_header_bytes,
                sizes.endpoint_table_bytes,
                config.clusters.len,
                ServerType.endpointKeysFor(config).stride,
                sizes.metrics_bytes,
                // Zero unless a build's policies declare answers (#431):
                // printed on the same terms as the lines around it.
                sizes.answer_bytes,
                sizes.policy_edit_bytes,
                sizes.consult_bytes,
                // Both read zero unless a listener allows an upgrade —
                // printed rather than omitted, on the same terms as the
                // TLS line below.
                limits.tunnels,
                sizes.tunnel_buffer_pair_bytes,
                // All four read zero on a plaintext deployment, which is
                // the line saying "you are not paying for this" rather
                // than omitting itself and leaving the reader to wonder.
                limits.tls_engines,
                sizes.tls_engine_bytes,
                sizes.tls_plaintext_bytes,
                sizes.libcrypto_heap_bytes / 1024,
            });
            try emitH2Banner(sink, sizes, config, config_arena_bytes);
        }

        /// Apart from the memory block only because one format call takes
        /// at most 32 arguments. The HTTP/2 terms read zero unless a
        /// listener speaks HTTP/2 (#275), or a cluster does (§7), and the
        /// resolver's unless a cluster follows names (#481) — printed
        /// rather than omitted, like the tunnel and TLS lines — and the
        /// arena stays last, the one term measured rather than derived.
        fn emitH2Banner(
            sink: Sink,
            sizes: *const constants.PoolSizes,
            /// What the resolver's term is sized for (#481), and the
            /// certificates' (#538).
            config: *const config_module.Config,
            config_arena_bytes: u64,
        ) std.Io.Writer.Error!void {
            assert(sizes.h2_connections == 0 or sizes.h2_session_bytes > 0);
            assert(sizes.h2_origin_connections == 0 or sizes.h2_origin_bytes > 0);
            assert(sizes.upstream_tls_sessions == 0 or sizes.upstream_tls_session_bytes > 0);
            const resolver_queries = config.dnsQueries();
            assert((resolver_queries == 0) == (sizes.resolver_bytes == 0));
            assert((config.certificateCount() == 0) == (sizes.certificate_bytes == 0));
            try emit(sink,
                \\          + h2 sessions {d} x {d} B + stream heads {d} x {d} B
                \\          + h3 connections {d} x {d} B + quic endpoints {d} x {d} B + h3 scratch {d} B
                \\          + h2 origins {d} x {d} B + origin streams {d} x {d} B
                \\          + https origin sessions {d} x {d} B
                \\          + dns resolver {d} B ({d} queries, for clusters that follow names)
                \\          + certificates {d} B ({d} held, {d} renewed from their files)
                \\          + config arena {d} KiB (measured, not closed-form)
                \\
            , .{
                sizes.h2_connections,
                sizes.h2_session_bytes,
                sizes.stream_head_buffers,
                sizes.stream_head_buffer_bytes,
                sizes.quic_connections,
                sizes.h3_slot_bytes,
                sizes.quic_endpoints,
                sizes.quic_endpoint_bytes,
                sizes.h3_scratch_bytes,
                sizes.h2_origin_connections,
                sizes.h2_origin_bytes,
                sizes.h2_origin_streams,
                sizes.h2_origin_stream_bytes,
                sizes.upstream_tls_sessions,
                sizes.upstream_tls_session_bytes,
                sizes.resolver_bytes,
                resolver_queries,
                sizes.certificate_bytes,
                config.certificateCount(),
                config.renewableCertificates(),
                config_arena_bytes / 1024,
            });
        }
    };
}

const testing = std.testing;

/// `config/example.json`, stated as options: the shipped example, priced
/// here without the JSON front-end, which is not this module's (#417).
/// Kept in step by hand; the front-end's own test pins what the file
/// resolves to.
const example_options: @import("Options.zig") = .{
    .listeners = &.{.{
        .bind = .{ .ip = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 8080 } } },
        .protocol = .{ .l4 = .{ .target = .{ .cluster = "origin" } } },
    }},
    .clusters = &.{.{
        .name = "origin",
        .endpoints = &.{
            .{ .address = .{ .ip = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 9000 } } } },
            .{ .address = .{ .ip = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 9001 } } }, .weight = 3 },
        },
        .pick = defaults.pick,
        .check = .{
            .kind = .tcp,
            .fall = 3,
            .rise = 2,
            .timeout_ms = defaults.timeouts.connect_ms,
        },
    }},
    .timeouts = defaults.timeouts,
    .limits = defaults.limits,
    .access_log = .{ .sink = .stdout },
};

test "demandsFor: the effective config sizes both demands, not the ceilings" {
    const SimIo = @import("io/simulated.zig").Io;
    const BudgetSim = Budget(.{ .Io = SimIo });

    var arena_instance = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_instance.deinit();
    const config = try config_module.resolve(arena_instance.allocator(), &example_options);

    const demands = BudgetSim.demandsFor(&config);
    // Both demands are the config's, so both must sit under what the
    // constants compiled — the assert `demandsFor` itself makes, restated
    // here against a config the loader actually accepted.
    try testing.expect(demands.cq_entries <= constants.completion_queue_entries);
    try testing.expect(demands.fds > config.limits.conn_slots);
    // A lean config must not demand the c10k ring: that is the whole
    // reason the depth is derived from the effective config (§4).
    try testing.expect(demands.cq_entries < constants.completion_queue_entries);
}

test "totalBytes: the measured arena joins the closed form" {
    const SimIo = @import("io/simulated.zig").Io;
    const BudgetSim = Budget(.{ .Io = SimIo });

    var arena_instance = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_instance.deinit();
    const config = try config_module.resolve(arena_instance.allocator(), &example_options);

    const pools_only = BudgetSim.totalBytes(&config, 0);
    const with_arena = BudgetSim.totalBytes(&config, 4096);
    // §5's promise is that the printed total covers everything held for
    // the process's life, the arena included — so the arena is a term,
    // not a rounding.
    try testing.expectEqual(pools_only + 4096, with_arena);
    try testing.expect(pools_only > 0);
}

test "h2 pools: `Server.init` reserves exactly what the budget prices (#275)" {
    const SimIo = @import("io/simulated.zig").Io;
    const BudgetSim = Budget(.{ .Io = SimIo });

    var arena_instance = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_instance.deinit();
    const arena = arena_instance.allocator();
    // An L4 shape is enough: the pools are sized from the limits alone,
    // whatever the listeners speak, and nothing here serves a byte.
    var io: SimIo = undefined;
    try io.initSim(arena, .{ .seed = 1, .buffer_group_count = 0 });
    const endpoints = [_]Io.Address{.{ .ip = std.Io.net.IpAddress.parseLiteral("127.0.0.1:19401") catch unreachable }};
    const clusters = [_]config_module.Config.Cluster{.{ .name = "origin", .endpoints = &endpoints }};
    const routes = [_]@import("http/router.zig").Route{.{ .prefix = "/", .cluster_index = 0 }};
    const listeners = [_]config_module.Config.Listener{.{
        .bind_address = .{ .ip = std.Io.net.IpAddress.parseLiteral("127.0.0.1:19402") catch unreachable },
        .bind_mode = null,
        .routes = &routes,
        .protocol = .l4,
    }};
    var config: config_module.Config = .{
        .listeners = &listeners,
        .clusters = &clusters,
        .connect_timeout_ms = 1000,
        .idle_timeout_ms = 5000,
        .head_timeout_ms = 5000,
        .drain_deadline_ms = 1000,
        .loop_watchdog_ms = 0,
        .max_lifetime_ms = 0,
        .request_timeout_ms = 0,
        .tunnel_timeout_ms = constants.tunnel_ms_default,
    };
    config.limits = .{ .conn_slots = 4, .relay_buffers = 1, .h2_connections = 2, .stream_slots = 8 };

    const sizes = BudgetSim.poolSizesFor(&config);
    var server: Server(.{ .Io = SimIo }) = undefined;
    try server.init(arena, &io, &config, config.limits);

    // The stream slots: one per connection in admission's own pool, and
    // the shared eight in theirs — priced as one count, reserved as two.
    try testing.expectEqual(@as(u32, 4 + 8), sizes.stream_slots);
    try testing.expectEqual(@as(usize, 4), server.streams.slots.len);
    try testing.expectEqual(@as(usize, 8), server.shared_streams.slots.len);
    try testing.expectEqual(@as(usize, sizes.stream_slots), server.streams.slots.len + server.shared_streams.slots.len);
    // A head per shared stream, each a whole head buffer.
    try testing.expectEqual(@as(usize, sizes.stream_head_buffers), server.stream_head_buffers.slots.len);
    for (server.stream_head_buffers.slots) |head_buffer| {
        try testing.expectEqual(@as(usize, config.limits.head_buffer_bytes), head_buffer.data.len);
    }
    // The session slab, at the shape the budget prices it: the advertised
    // concurrency is the shared pool here, under the advertisement's cap.
    // Priced as a pair of terms, as the head pools are: the pool's own
    // element, and the slab unit carved for it.
    const H2Slot = @import("http/h2/Connection.zig").Slot;
    const unit = sizes.h2_session_bytes - @sizeOf(H2Slot);
    try testing.expectEqual(@as(usize, sizes.h2_connections), server.h2_sessions.slots.len);
    try testing.expectEqual(@as(u64, server.h2_session_slab.len), sizes.h2_connections * unit);
    // Every unit starts where a session can live: the stride is the
    // layout's, padded to its alignment, not a byte sum — and each slot's
    // session was carved inside the slab, once, at init.
    try testing.expectEqual(@as(u64, 0), unit % @import("http/h2/Session.zig").Layout.unit_align);
    const slab_start = @intFromPtr(server.h2_session_slab.ptr);
    for (server.h2_sessions.slots) |slot| {
        try testing.expect(@intFromPtr(slot.session) >= slab_start);
        try testing.expect(@intFromPtr(slot.session) < slab_start + server.h2_session_slab.len);
    }
    try testing.expect(sizes.h2_session_bytes > 0);
    // And the closed form takes all of it without tripping its own
    // all-or-nothing assertions.
    try testing.expect(constants.memoryBytesTotal(&sizes) > 0);
}

test "head scratch: the HTTP/2 origins' mapping scratch is priced where it is reserved (§5)" {
    const SimIo = @import("io/simulated.zig").Io;
    const ServerSim = Server(.{ .Io = SimIo });

    // No cluster speaks HTTP/2: `initOriginPools` reserves no scratch,
    // and the banner prices none.
    var limits: config_module.Config.Limits = .{ .conn_slots = 4, .relay_buffers = 1 };
    const without = ServerSim.headScratchBytes(limits, 1);
    // An origin pool: one scratch for the process, whatever its size.
    limits.h2_origin_connections = 2;
    limits.h2_origin_streams = 2;
    const with = ServerSim.headScratchBytes(limits, 1);
    try testing.expectEqual(without + ServerSim.OriginScratch.bytesFor(limits.head_buffer_bytes), with);
    limits.h2_origin_connections = 8;
    try testing.expectEqual(with, ServerSim.headScratchBytes(limits, 1));
}
