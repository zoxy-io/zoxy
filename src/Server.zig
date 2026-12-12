//! The composition root (DESIGN.md §3, §5, §8): owns the pools, the
//! listeners, the counters, and the drain flag; generic over a
//! `Runtime` — the Io backend and the build's extensions (#417) — so the
//! simulator instantiates the whole serving path without main. All admission decisions happen here — the ladder's single
//! choke point. Admission forks on the listener's protocol: an `l4`
//! listener runs the strict TCP relay (`net/relay.zig`), an `http`
//! listener runs the L7 state machine (`http/proxy.zig`); the shared
//! accept gate, deadline, and teardown machinery serve both, as do the
//! §8 pressure watermarks (one rule, five pools) and the deadline's
//! request-expiry verdict fork (§8: 504 when answerable, teardown
//! otherwise).

const std = @import("std");

const extension = @import("extension.zig");
const Runtime = extension.Runtime;
const access_log_module = @import("access_log.zig");
const admin_module = @import("admin.zig");
const Balancer = @import("balancer.zig").Balancer;
const config_module = @import("config.zig");
const constants = @import("constants.zig");
const counters_module = @import("counters.zig");
const extension_metrics = @import("extension_metrics.zig");
const conn_module = @import("net/Conn.zig");
const stream_module = @import("net/Stream.zig");
const health_module = @import("net/health.zig");
const dns_resolver = @import("dns/resolver.zig");
const Io = @import("io/io.zig");
const Pool = @import("mem/Pool.zig").Pool;
const parser = @import("http/parser.zig");
const proxy = @import("http/proxy.zig");
const consult_module = @import("http/consult.zig");
const router = @import("http/router.zig");
const filter = @import("http/filter.zig");
const proxy_protocol = @import("net/proxy_protocol.zig");
const client_hello = @import("net/client_hello.zig");
const sni_router = @import("net/sni_router.zig");
const endpoint_sets = @import("endpoint_sets.zig");
const relay = @import("net/relay.zig");
const shed = @import("shed.zig");
const Credentials = @import("tls/Credentials.zig");
const CertificateChoice = @import("tls/certificate_set.zig").Choice;
const Tickets = @import("tls/Tickets.zig");
const TlsEngine = @import("tls/Engine.zig");
const H2Session = @import("http/h2/Session.zig");
const H2Connection = @import("http/h2/Connection.zig");
const H2Slot = H2Connection.Slot;
const H2Exchange = @import("http/h2/exchange.zig");
const H3Connection = @import("http/h3/Connection.zig");
const H3Slot = H3Connection.Slot;
const H3Exchange = @import("http/h3/exchange.zig");
const QuicCrypto = @import("tls/QuicCrypto.zig");
const H2Origin = @import("http/h2/origin_pool.zig");
const OriginClient = @import("tls/OriginClient.zig");
const h2_origin_fields = @import("http/h2/origin.zig");
const upstream_module = @import("net/upstream.zig");
const upstream_tls_module = @import("net/upstream_tls.zig");

const assert = std.debug.assert;

pub fn Server(comptime runtime: Runtime) type {
    const IoType = runtime.Io;
    Io.assertIoInterface(IoType);
    comptime extension.assertExtensions(runtime.extensions);

    return struct {
        io: *IoType,
        config: *const config_module.Config,
        conns: Pool(ConnType),
        /// The §5 stream pool (#274): one exchange per slot, and exactly
        /// one slot per admitted connection — its admission stream.
        ///
        /// Sized to `conn_slots` rather than given a limit of its own: at
        /// one stream per connection the pool cannot be exhausted
        /// independently, so it adds no shed rung and no counter, and the
        /// ring budget it re-derives comes out where it was. The exchanges
        /// a connection multiplexes draw from `shared_streams` instead,
        /// which is sized for concurrent *streams* and has the
        /// operator-facing limit and the rung (`REFUSED_STREAM`).
        streams: Pool(StreamType),
        relay_buffers: Pool(relay.RelayBuffer),
        /// The §5 tunnel pool (#180): relay buffers for upgraded
        /// connections, deliberately *not* the pool above.
        ///
        /// Same element, separate reservation, and the separation is the
        /// whole feature. Every other pool here is sized for concurrent
        /// activity — a keep-alive connection holds no head buffer, a
        /// parked upstream holds no head — while a tunnel pins its buffer
        /// for the connection's entire life and can never return to
        /// keep-alive. Sharing one pool between the two shapes would let
        /// long-lived sessions consume the buffers ordinary traffic sheds
        /// on, so tunnels cannot starve HTTP because they never touch
        /// what HTTP draws from. Zero exactly when no listener allows an
        /// upgrade, which is what makes the feature free to a deployment
        /// that did not ask for it.
        tunnel_buffers: Pool(relay.RelayBuffer),
        /// The shared upstream connection pool (§3, §5): leased per L7
        /// exchange, and parked between exchanges for keep-alive reuse.
        upstreams: upstream_module.UpstreamPool(IoType),
        /// The §5 upstream head buffers, pooled apart from the slots so a
        /// parked connection holds a socket and ~48 B of slot, never 8 KiB
        /// of head. App-side (not the seam's kernel ring) because the
        /// acquire is synchronous: a render needs the bytes now.
        upstream_head_buffers: Pool(upstream_module.HeadBuffer),
        upstream_head_pressure: bool,
        /// The HTTP/2 session slab (#275): `limits.h2_connections` units
        /// of `h2SessionBytes`, reserved as §5 prices it and carved by
        /// `Session.Layout.carve`, so aligned to the layout's unit. Empty
        /// on a deployment that speaks no HTTP/2.
        h2_session_slab: []align(H2Session.Layout.unit_align) u8,
        /// The pool that hands the slab's units out, one per connection that
        /// speaks HTTP/2, each already carved (`initH2Sessions`).
        h2_sessions: Pool(H2Slot),
        /// The §5 HTTP/3 pool (#449, `limits.quic_connections`): a QUIC
        /// connection's transport and session per slot, the better part of
        /// a megabyte each, laid out once and initialized in place.
        h3_slots: Pool(H3Slot),
        /// The connection each HTTP/3 slot serves, by slot index — what a
        /// connection ID this server minted names (`QuicEndpoint.find`) —
        /// or null for a free slot.
        h3_owners: []?*ConnType,
        /// The closing or draining period of the connection a slot last
        /// served, by slot index, once the slot is given back (#476,
        /// `H3Connection.Tombstone`).
        h3_tombstones: []H3Connection.Tombstone,
        /// One per listener with a QUIC binding, in config order: its UDP
        /// socket and the datagrams in flight on it.
        quic_endpoints: []QuicEndpoint,
        /// Where a request's field section is decoded and an answer's
        /// encoded, one per process (`H3Exchange.Scratch`).
        h3_scratch: H3Exchange.Scratch,
        /// The layout every slot was carved to, or null with no sessions.
        h2_layout: ?H2Session.Layout,
        /// SETTINGS_INITIAL_WINDOW_SIZE as every session advertises it
        /// (#275): what one stream's request body can have outstanding,
        /// sized so it always fits the relay buffer it is forwarded through
        /// (`h2RequestWindow`).
        h2_request_window: u31,
        /// The shared stream pool (#275): the exchanges HTTP/2 and HTTP/3
        /// multiplex (#449), `limits.h2_streams` of them. A pool of its own
        /// beside `streams`, not a tail on it, so admission's one stream
        /// per connection stays a reservation nothing else can draw down —
        /// and `admitStream`'s acquire stays one that cannot fail.
        shared_streams: Pool(StreamType),
        /// One head buffer per shared stream slot (#275) — what a
        /// multiplexed exchange's request is written into by the downgrade
        /// and its response rendered in. App-side for the reason the
        /// upstream heads are: the acquire is synchronous, at the stream's
        /// first frame, not at a kernel-chosen recv.
        stream_head_buffers: Pool(upstream_module.HeadBuffer),
        /// Where a multiplexed exchange's rendered response head is mapped
        /// to the field section HTTP/2 or HTTP/3 sends (#275, #449): one per
        /// process, lent for one mapping at a time — the session copies the
        /// section out before the mapping returns. Empty where no stream is
        /// shared: no listener speaks HTTP/2 and none binds QUIC.
        h2_scratch: H2Exchange.Scratch,
        /// The §7 HTTP/2 origin pools: connections to `h2c` endpoints, each
        /// a carved client session unit from `h2_origin_slab`, and the
        /// staging buffers the exchanges on them hold their answers in.
        /// Empty unless a cluster speaks h2c.
        h2_origin_slab: []align(H2Session.Layout.unit_align) u8,
        h2_origins: Pool(OriginMux.Slot),
        h2_origin_staging: Pool(H2Origin.Staging),
        h2_origin_layout: ?H2Session.Layout,
        /// One TLS client per origin connection, wired to its slot, where
        /// some cluster speaks `h2`; empty otherwise.
        h2_origin_tls: []OriginClient,
        /// The window an origin stream advertises and the head an answer is
        /// held to, as the pools were sized (`initOriginPools`).
        h2_origin_window: u31,
        h2_origin_head_bytes: u32,
        /// TLS sessions for HTTPS origins' connections (#296), one per
        /// upstream connection to an `http1` cluster with `tls`, each a
        /// whole client with its buffers inline. Empty unless one exists.
        upstream_tls: Pool(UpstreamTls.Session),
        /// Where a leg's request head is mapped to an origin's fields: one
        /// per process, used inside one call and never across one.
        h2_origin_scratch: OriginScratch,
        /// Live L4 relayed connections per endpoint (§7), the other half
        /// of `upstream_module.Load`. The pool cannot hold this: an L4
        /// connection leases no upstream slot, so it is the server —
        /// which owns the conn slots such a connection *does* hold —
        /// that counts them. Charged at the dial, released with the conn
        /// slot, so the two move together.
        ///
        /// `u16` for the same reason `leased_counts` is: one charge per
        /// live conn slot bounds every entry by `conn_slots_max`, which
        /// `constants` asserts fits (`conn_slots_max - 1 <= maxInt(u16)`).
        l4_inflight: []u16,
        /// #393's retry permits: per cluster, the retry dials in flight —
        /// taken where a retry arms its connect, given back when that
        /// connect completes, however it completes. What a cluster's
        /// `retries.budget` is compared against.
        retry_dials: []u16,
        listeners: []ListenerState,
        listeners_count: u16,
        /// One slot per listener, null where that listener is plaintext
        /// (§4). Parsed before `start` by whoever holds the process —
        /// `zoxy.App` in a binary, the harness in a test — because doing
        /// it takes the libcrypto heap, and that is the process's to
        /// install. Empty until then, and
        /// empty for the whole process on a deployment with no `tls`
        /// block anywhere.
        tls_credentials: []const ?Credentials,
        /// #297: per listener, the certificates its ClientHello's server
        /// name chooses among (the default first), or empty where it holds
        /// one. Empty for the whole process until `setTlsCertificateSets`.
        tls_certificate_sets: []const []const CertificateChoice,
        /// The §4 TLS engine pool: one engine per session being
        /// handshaked or terminated, drawn at admission on a listener
        /// that terminates and returned at teardown. Empty — reserving
        /// nothing — when no listener does, which is the shape `Pool`'s
        /// zero-slot support exists for.
        ///
        /// A pool rather than a `Conn` field because an engine is ~92 KiB
        /// against a conn slot's ~1.7: a deployment pays for the TLS it
        /// serves concurrently, not for every slot it could admit (§5).
        tls_engines: Pool(TlsEngine),
        /// The §4 session-ticket sealing keys — two slots, rotated, and
        /// process-lifetime by design: a ticket is a bearer credential
        /// for a resumed session, so the key that opens one never reaches
        /// disk. A restart therefore costs every returning client one
        /// full handshake, which is the price of that.
        ///
        /// Sized by nothing: unlike the engine pool this is fixed state
        /// (two keys), which is what makes stateless tickets free of a
        /// per-session table (§5).
        tls_tickets: Tickets,
        /// The load-balancing policy: resolves a cluster to the endpoint to
        /// dial. Owns its own per-cluster state so the serving path never
        /// hardcodes how an endpoint is chosen (§7).
        balancer: Balancer,
        /// #417: whether the config selects any extension instance, read
        /// once at `init`; `start` refuses to serve one never bound.
        selects_extensions: bool,
        /// Set by `bindExtensions`, the startup step that hands each
        /// selected instance the cluster it serves before its first pick.
        extensions_bound: bool,
        /// A picker's `endpointsChanged` is running (#428): an update from
        /// inside it would recurse, and is the build's bug.
        endpoints_notifying: bool,
        counters: counters_module.Counters,
        /// The #179 labeled breakdown beside the process totals: which
        /// backend, per cluster and endpoint. Tables sized by the loaded
        /// config's endpoint index space; every labeled witness site
        /// also moves the matching bare counter, and `reconcile` holds
        /// the partitions equal.
        labeled: counters_module.Labeled,
        /// The build's own counters and gauges (#435): one block per site
        /// and metered type, handed into the serving calls made for it.
        /// Empty in a build that meters nothing.
        extension_metrics: ExtensionMetrics,
        /// The pages a build's request policies answer with (#431); empty
        /// in a build whose policies declare none.
        answers: AnswerTable,
        /// Every stream slot's scratch for the edits its request's
        /// policies make (#424); empty in a build whose policies edit
        /// nothing.
        policy_edits: PolicyEdits,
        /// The buffers a build's policy consults send their requests from
        /// and read their replies into (#437); empty in a build whose
        /// policies consult nothing.
        consult_slots: consult_module.Slots,
        /// Staging for the §8 exit tally: the
        /// full exposition — counters then labeled — no longer fits a
        /// fixed stack buffer once its length is the config's, so it is
        /// arena memory priced in the banner (`metricsBytes`).
        dump_buffer: []u8,
        draining: bool,
        /// §8 watermark state, one flag per pool: set once a pool crosses
        /// its high watermark, cleared once it drains back below the low
        /// one (hysteresis, `constants.poolPressureOn/Off`). Relay and
        /// conn pressure shorten the idle timeout so quiet connections
        /// return their buffers and slots before the wall is reached;
        /// relay pressure alone also stops honoring keep-alive
        /// (`keepAliveSuppressed` — conn-slot occupancy stays out, #57);
        /// upstream pressure shortens parked-connection deadlines so idle
        /// parked sockets free their slots for fresh dials before the
        /// 503 wall.
        relay_pressure: bool,
        conn_pressure: bool,
        upstream_pressure: bool,
        /// The head-buffer ring's watermark flag (§8). Unlike the other
        /// three it drives no timeout or keep-alive bias: an idle
        /// connection holds no head buffer, so there is no idle occupancy
        /// to evict — the only remedy for ring pressure is the shed rung
        /// itself, and the flag exists for the gauge and the engage
        /// counter an operator alerts on.
        head_pressure: bool,
        /// Ring buffers currently bound to connections: incremented at the
        /// delivery that binds one, decremented by `returnHeadBuffer` —
        /// the seam's kernel side cannot count for us, so the server is
        /// the one owner of this number (§5). `head_buffers_capacity`
        /// mirrors `limits.head_buffers`, asserted at init to equal the
        /// group the Io backend actually registered.
        head_buffers_in_use: u32,
        head_buffers_capacity: u32,
        /// The one shared lingering-close discard sink (§7): every
        /// draining connection recvs into it concurrently, which is sound
        /// precisely because no path reads it — bytes land, interleave,
        /// and die. Inline rather than arena so it is part of no budget
        /// term and can never be under-counted.
        drain_sink: [constants.drain_sink_bytes]u8,
        /// The §7 canonicalization scratches for the serving path (the
        /// balancer's `eligible_scratch` precedent): their length is the
        /// config's `head_buffer_bytes`, and a runtime-length stack array
        /// is exactly the dynamic allocation §5 forbids — allocated once
        /// at init, reused per request. Two, not one: on the checkout
        /// path the routed views still alias the target scratch while the
        /// filter rewrite writes the other. Sound because the loop is
        /// single-threaded and neither window suspends or re-enters.
        /// Empty on an L4-only config, which never canonicalizes.
        target_scratch: []u8,
        rewrite_scratch: []u8,
        /// Where a build's handler writes its answer (#434), before it is
        /// rendered into the head buffer: `handler_scratch_bytes`, empty in
        /// a build with no handlers. Lent for one call, on the same terms
        /// as the two above.
        handler_scratch: []u8,
        /// The serving path's one header scratch, on the same terms as the
        /// two above and for a sharper reason: a `parser.HeaderStorage`
        /// local is 0xaa-filled on every call under ReleaseSafe, and §9's
        /// flamegraph put that fill at 62% of user cycles under L7 load —
        /// ~9.2 KiB per request across the four frames a keep-alive
        /// exchange parses. Lent once per parse and filled once at init.
        ///
        /// One, not two, and the argument has two halves. Across callbacks:
        /// §4 runs each to completion and never nests one inside another,
        /// so two borrows cannot interleave that way. Within a callback: no
        /// synchronous chain from a borrow site reaches a second one —
        /// `parseAndDispatch`'s borrow stays live through `routeRequest`
        /// into `beginUpstream`'s reuse path and on into
        /// `renderRequestAndStartLegs`, none of which parse again, and the
        /// paths that do parse again are the ones reached *after* an await,
        /// where §7 parses the accumulated head afresh precisely because
        /// nothing parsed survives its callback — which is also why
        /// `head_cursor` carries an offset and not a partial parse.
        /// `header_scratch_lent` makes the whole of
        /// that a checked fact rather than a reviewed one.
        ///
        /// Comptime-sized, so inline like `drain_sink`: part of no budget
        /// term, and never under-counted.
        header_scratch: parser.HeaderStorage,
        /// Whether `header_scratch` is out on loan (see the field). Only
        /// ever true inside one parse-and-consume window.
        header_scratch_lent: bool,
        /// A multiplexed exchange whose interim head was handed to its
        /// session while a response parse held the header scratch (#275):
        /// the next step parses again, and must wait for that borrow to end
        /// (`Proxy.parseResponseAndDispatch` runs it then). At most one: the
        /// parse that defers it runs it before any other can.
        h2_interim_owed: ?*StreamType,
        /// The serving path's render scratches, on exactly the terms
        /// `header_scratch` sets out and for the same measured reason:
        /// these are the locals the render path was still filling once the
        /// parse path stopped. See `proxy.RenderScratch` for what a render
        /// borrows and why one aggregate covers both hops.
        render_scratch: proxy.RenderScratch,
        /// Whether `render_scratch` is out on loan (see the field). Only
        /// ever true inside one render-and-send window.
        render_scratch_lent: bool,
        /// The §8 static responses in writable memory, because each now
        /// carries a `Date` slot (#234). Comptime-sized and held inline:
        /// a closed status set times two persistence variants, so this is
        /// a fixed field like `drain_sink`, not a budget the config can
        /// move.
        static_responses: shed.StaticTable,
        /// The one rendering of the current second every proxy-generated
        /// response is stamped from, and the second it renders. Cached
        /// because the calendar arithmetic is per-second work and the
        /// responses that need it arrive per-request; re-rendered lazily,
        /// on the first tick of a new second.
        ///
        /// Never read by a send — only ever copied *out of*, into a
        /// response's own slot — so unlike those slots this one is safe
        /// to rewrite at any moment.
        date_line: [shed.date_bytes]u8,
        date_second: u64,
        /// The `nowNs` tick this pair was last refreshed on, which is what
        /// keeps the wall clock *off* the per-response path (§9).
        ///
        /// `nowWallNs` is deliberately precise and deliberately uncached —
        /// it exists to date an access-log line, and a line names the
        /// moment its own request began, not the moment whichever earlier
        /// request shared its batch did. Neither property is worth paying
        /// for here: a `Date` is a *second*, and a shed storm answers a
        /// whole completion batch from this one line. So the wall clock is
        /// read at most once per tick — §4 guarantees `nowNs` returns one
        /// value for the whole of a tick — rather than once per response,
        /// and what a batch of responses shares is a date that is at worst
        /// one tick old.
        date_tick_ns: u64,
        /// How many static responses are on the wire right now (#234):
        /// armed and not yet fully written, counting the whole span
        /// because a partial write re-arms on the same shared bytes.
        ///
        /// This is what makes patching a `Date` in place safe rather than
        /// merely conventional. A submitted send holds a pointer the
        /// kernel may read at any point before its completion, so a patch
        /// landing underneath one could put a torn date on the wire —
        /// nginx lives with exactly that race; this does not. A stamp
        /// happens only while this reads zero, so the bytes a send was
        /// handed can never change under it. The cost is the right way
        /// round: under a sustained shed storm the date goes *stale*,
        /// never malformed.
        ///
        /// A claim, not a tally: `Stream.static_send` records which
        /// exchange holds one — an admission stream's or a shared one's,
        /// so the bound is both pools — and the release is a no-op
        /// wherever nothing was taken, with the stream's own release path
        /// as the backstop. A leak would freeze
        /// the date silently, which is why `isIdle` asserts a drained
        /// server holds none.
        static_sends_inflight: u32,
        /// The #140 capture table: one value slot per connection slot per
        /// named header, and the length of each. A logged value is copied
        /// out of the head buffer while it is still live (the response
        /// render writes over it, §7 rotation) and read back when the
        /// line is written, so it needs storage that survives the awaits
        /// between — per connection, because that is the unit an
        /// in-flight request belongs to.
        ///
        /// A side table rather than fields on `Conn`, and the reason is
        /// the #179 precedent: sized by the config, so a deployment that
        /// names no headers allocates nothing and every `Conn` stays the
        /// width it was. Addressed by `conns.indexOf`, which is stable
        /// across reuse.
        log_header_values: []u8,
        log_header_lens: []u16,
        /// Named headers per connection — the config's two lists summed,
        /// zero when it named none. Stored because every index into the
        /// tables above is a multiple of it.
        log_headers_per_conn: u32,
        /// Highest armed-op count any one connection has reached (§8),
        /// counting both of its slots since #274: `Conn.arm` asserts the
        /// `conn_ops_max` budget and `Stream.arm` the `stream_ops_max`
        /// one, and both record this *combined* peak — which is the
        /// number the CQ is charged per admitted connection, and so the
        /// one that must not move when ops change slots. Recorded with
        /// runtime safety enabled (Debug and ReleaseSafe), so a test can
        /// assert that a race reached the budgeted worst case.
        armed_ops_peak: u8,
        /// The stream half of that peak (#274), tracked beside it because
        /// the combined number cannot distinguish the two shapes the
        /// budget rests on: `stream_ops_max` is two only because a dial
        /// and the data legs are disjoint, and a seed that ever co-armed
        /// three stream ops would be a divisor that has to move. The
        /// assert in `Stream.arm` is what fails first; this is what a
        /// test reads to claim the peak was *reached*, not merely
        /// respected.
        stream_armed_ops_peak: u8,
        /// The raw errno of the most recent kernel-pressure failure, or 0
        /// (§8). Reported as a gauge rather than a counter because it is a
        /// level — "what is failing now" — and because an errno space is
        /// far too wide for a counter each.
        last_pressure_errno: u16,
        drain_deadline_completion: IoType.Completion,
        /// The backstop behind that deadline: a teardown that cannot
        /// finish has nothing else watching it (#203, `onDrainStuck`).
        drain_stuck_completion: IoType.Completion,
        /// #311's serving watchdog, which is a tick rather than a
        /// deadline: it refreshes an alarm the kernel owns, so what it
        /// proves is that the loop is still delivering *something*.
        /// Armed for the whole serving phase when a config names a bound,
        /// and never re-armed once the drain starts (§8).
        loop_watchdog_completion: IoType.Completion,
        /// The one timer covering every parked upstream (§5): a parked
        /// connection holds no armed op, so this sweep compares stored
        /// deadlines against the clock and reaps overdue connections with
        /// a synchronous close. Armed only while anything is parked, so
        /// an idle process (and a quiescent simulator run) has no ticking
        /// timer.
        upstream_sweep_completion: IoType.Completion,
        upstream_sweep_armed: bool,
        /// The dedicated admin/metrics listener (§8): one
        /// reserved scrape slot off the shared pools, budgeted separately
        /// (`constants.admin_*`). Off unless a bind is set before `start`.
        admin: admin_module.Admin(runtime),
        /// The access log (§8): one JSON line per exchange and per L4
        /// connection, off unless the config names a sink. It holds one
        /// ring op and two staging buffers, both reserved unconditionally
        /// in the budgets and allocated only when it is on.
        access_log: AccessLogType,
        /// The §7 active health prober: `config.healthProbes()` probes in
        /// flight, budgeted separately (`constants.health_probe_ops_max`
        /// each). Off unless a cluster sets `check`; its `healthy` mask
        /// is what the balancer picks through.
        health: health_module.Checker(runtime),
        /// #481: the clusters that follow names, asked again as their
        /// TTLs run out.
        resolver: dns_resolver.Resolver(runtime),

        const Self = @This();

        pub const ConnType = conn_module.Conn(runtime);
        /// The slots behind a build's own counters and gauges (#435).
        pub const ExtensionMetrics = extension_metrics.Table(runtime.extensions);
        /// A build's own policy answers, rendered at startup (#431).
        pub const AnswerTable = @import("extension_answers.zig").Table(runtime.extensions);
        /// The header edits a build's request policies make (#424).
        pub const PolicyEdits = @import("policy_edits.zig").Table(runtime.extensions);
        /// A build's policy consults (#437), on their streams' own legs.
        pub const ConsultEngine = consult_module.Engine(runtime);
        pub const StreamType = ConnType.StreamType;
        pub const AccessLogType = access_log_module.AccessLog(runtime);
        pub const Proxy = proxy.Proxy(runtime);
        const H2Driver = H2Connection.Driver(runtime);
        const H3Driver = @import("http/h3/driver.zig").Driver(runtime);
        pub const QuicEndpoint = @import("http/h3/Endpoint.zig").Endpoint(runtime);
        const H2ExchangeType = H2Exchange.Exchange(runtime);
        pub const OriginMux = H2Origin.Mux(runtime);
        pub const UpstreamTls = upstream_tls_module.Driver(runtime);

        /// `h2_origin_scratch`'s shape: a parse's headers, the fields an
        /// origin is sent, and the octets of the names they lowercase.
        pub const OriginScratch = struct {
            headers: parser.HeaderStorage,
            fields: []h2_origin_fields.Field,
            bytes: []u8,

            pub const empty: OriginScratch = .{ .headers = undefined, .fields = &.{}, .bytes = &.{} };

            /// What `initOriginPools` reserves at `head_buffer_bytes`.
            pub fn bytesFor(head_buffer_bytes: u32) u64 {
                assert(head_buffer_bytes >= constants.head_buffer_bytes_min);
                const bytes = @as(u64, h2_origin_fields.request_fields_max) * @sizeOf(h2_origin_fields.Field) +
                    head_buffer_bytes;
                assert(bytes > head_buffer_bytes);
                return bytes;
            }
        };

        /// Pool sizes are injectable so tests and the simulator can force
        /// every exhaustion rung; production passes the config's resolved
        /// `limits` (§5) — one type, so a new limit cannot silently
        /// default in a hand-written bridge.
        pub const InitOptions = config_module.Config.Limits;

        const ListenerState = struct {
            server: *Self,
            /// This listener's index in the config, which an extension
            /// reads to tell its listeners apart (#417).
            listener_index: u16,
            listener: IoType.Listener,
            accept_completion: IoType.Completion,
            /// Backoff timer for kernel-pressure accept failures; never
            /// armed while the accept itself is armed, so the per-listener
            /// ring budget stays one op (§5).
            retry_completion: IoType.Completion,
            cluster_index: u16,
            /// The listener's §7 route table, handed to each admitted L7
            /// connection so `routeRequest` can pick a cluster by path.
            routes: []const router.Route,
            /// The §6 SNI table (#298); empty on every listener that does
            /// not route by name, which is what says the peek never runs.
            sni_routes: []const sni_router.Route,
            /// The listener's §7 request filter rules, handed to each
            /// admitted L7 connection so `routeRequest` can evaluate
            /// policy.
            request_filters: []const filter.Rule,
            /// The listener's #417 request policies, handed over the same
            /// way and run ahead of the filters.
            request_policies: []const extension.Selection,
            /// The listener's #424 response policies, the same way.
            response_policies: []const extension.Selection,
            /// The listener's #175 response filter rules, handed over the
            /// same way so the response re-render can apply its edits.
            response_filters: []const filter.ResponseRule,
            /// The listener's #180 upgrade allowlist, carried for the same
            /// reason as the tables above: an admitted connection asks its
            /// own socket what it may carry.
            upgrades: config_module.Config.Listener.Upgrades,
            /// The listener's h2c-by-prior-knowledge switch (#275),
            /// carried like the upgrade allowlist beside it.
            h2c: bool,
            max_body_bytes: u64,
            /// The listener's #237 keep-alive request cap (#305), carried
            /// for the same reason as the caps beside it.
            keepalive_requests: u32,
            /// The listener's §7 client-address forwarding mode (null = off),
            /// handed over the same way: trust depends on what is in front
            /// of this socket, so it cannot live on the cluster.
            forwarded: ?config_module.Config.Listener.Forwarded,
            /// The listener's #300 opt-in: whether the pages this proxy
            /// renders itself name why they refused. Per listener for the
            /// same reason as `forwarded` — what may be said on the wire
            /// depends on who is in front of this socket.
            proxy_status: bool,
            /// Whether this listener binds a socket file (#303), so
            /// admission knows there is no peer address to ask for.
            /// Copied like everything else here rather than reached back
            /// through the config, on `installListenerState`'s reasoning.
            unix_bind: bool,
            /// The listener's PROXY protocol expectation (#142, null =
            /// first bytes are payload). Read at admission only — the
            /// receive phase is entered before the connection has any
            /// state of its own — so nothing is copied onto the conn.
            proxy_protocol: ?config_module.Config.Listener.ProxyProtocol,
            /// Copied from config so admission forks without reaching back
            /// through the listener index (§6, §7).
            protocol: config_module.Config.Listener.Protocol,
            /// This listener's certificate chain and signing key (§4), or
            /// null on a plaintext socket. Borrowed from the startup-lived
            /// table `setTlsCredentials` handed over, and shared by every
            /// engine this listener drives — a chain and a libcrypto key
            /// are parsed once per listener, never per connection.
            credentials: ?*const Credentials,
            /// #297: what a ClientHello's server name chooses among, the
            /// default (`credentials`) first; empty where there is one.
            certificates: []const CertificateChoice,
            /// What this listener offers in ALPN (#271), most preferred
            /// first — canonical `tls/alpn.zig` tokens borrowed from the
            /// config, which lives for the process. Empty on a plaintext
            /// socket and on an `l4` listener, which names no protocol.
            alpn_protocols: []const []const u8,
            /// What it offers instead when HTTP/2 is in that list and no
            /// session is free to speak it with (#275): the list less `h2`
            /// (`alpn.withoutH2`). The same slice as `alpn_protocols` when
            /// that names no `h2`.
            alpn_fallback: []const []const u8,
            /// `alpn_protocols` names `h2`, so admission reserves a session
            /// before it offers it (`acquireTlsAdmission`).
            alpn_h2: bool,
            /// The key-exchange groups this listener accepts, most
            /// preferred first (`tls.groups`), borrowed from the config.
            /// Empty on a plaintext socket.
            key_exchange_groups: []const u16,
            /// The listener's #304 client CA, borrowed from the config, or
            /// null when it asks no client for a certificate.
            client_ca: ?*const config_module.Config.Listener.ClientCa,
            accepting: bool,
        };

        /// The endpoint index space this config needs (§7): one row per
        /// cluster, each `stride` wide, where `stride` is the widest
        /// cluster the operator declared. Derived from the loaded config
        /// rather than from a compiled ceiling, so the tables cost what
        /// this deployment uses.
        pub fn endpointKeysFor(
            config: *const config_module.Config,
        ) upstream_module.EndpointKeys {
            assert(config.clusters.len >= 1);
            var stride: u16 = 1;
            for (config.clusters) |cluster| {
                assert(cluster.endpoints.len >= 1);
                stride = @max(stride, @as(u16, @intCast(cluster.endpoints.len)));
            }
            assert(stride >= 1);
            return .init(@intCast(config.clusters.len), stride);
        }

        /// What the endpoint-keyed tables take from the startup arena for
        /// this config (§5) — closed-form in the config, like every pool
        /// term, so the printed budget stays a prediction rather than a
        /// measurement. Every width comes from the owning module's own
        /// element type: a table that changes type changes this number
        /// without anyone remembering to.
        ///
        /// `init` below allocates exactly these, in this order.
        pub fn endpointTableBytes(config: *const config_module.Config) u64 {
            const keys = endpointKeysFor(config);
            const count: u64 = keys.count;
            const per_key =
                @sizeOf(u32) + // UpstreamPool.idle_heads
                @sizeOf(u16) + // UpstreamPool.leased_counts
                @sizeOf(u64) + // Balancer.endpoint_hashes
                @sizeOf(i64) + // Balancer.policiesFor: the round-robin totals
                @sizeOf(u16) + // Server.l4_inflight
                @sizeOf(bool) + // Checker.healthy
                @sizeOf(u8) + // Checker.fail_streaks
                @sizeOf(u8) + // Checker.ok_streaks
                @sizeOf(u8) + // Checker.passive_streaks (#230)
                @sizeOf(u64) + // Checker.eject_deadline_ns (#230)
                @sizeOf(u8) + // Checker.passive_levels (#394)
                @sizeOf(u64); // Checker.restored_at_ns (#394)
            const scratch = @as(u64, keys.stride) * @sizeOf(u16);
            // Server.retry_dials (#393) and Balancer.policies (#417): one
            // count and one stock picker per cluster.
            const per_cluster = @as(u64, config.clusters.len) * (@sizeOf(u16) + @sizeOf(Balancer.Policy));
            const total = count * per_key + scratch + per_cluster;
            assert(total > 0);
            return total;
        }

        /// What the #179 labeled metrics take from the startup arena for
        /// this config (§5): the tables and prebuilt label strings, plus
        /// the two staging buffers sized to the full exposition — the
        /// admin response (head + counters + labeled) and the dump. Its
        /// own banner term rather than a fold into the endpoint tables,
        /// because the issue's whole point is that the cost of labelling
        /// your metrics should be visible next to everything else you
        /// pay for. `init` allocates exactly this.
        pub fn metricsBytes(config: *const config_module.Config) u64 {
            assert(config.clusters.len >= 1);
            const keys = endpointKeysFor(config);
            const tables = counters_module.Labeled.tableBytes(config, keys) +
                ExtensionMetrics.tableBytes(config);
            // The whole exposition `renderExposition` writes: zoxy's
            // counters, its labeled breakdown, and the build's own (#435).
            const exposition = counters_module.Counters.render_bytes_max +
                counters_module.Labeled.renderBytesMaxFor(config) +
                ExtensionMetrics.renderBytesMaxFor(config);
            const admin_response = admin_module.response_head.len + exposition;
            const dump_staging = exposition;
            const total = tables + admin_response + dump_staging;
            assert(total > 0);
            return total;
        }

        pub fn init(
            server: *Self,
            arena: std.mem.Allocator,
            io: *IoType,
            config: *const config_module.Config,
            options: InitOptions,
        ) error{OutOfMemory}!void {
            assert(config.listeners.len >= 1);
            assert(config.listeners.len <= std.math.maxInt(u16));
            // The deadline handoff depends on this ordering (§4/§5): a
            // connection's first deadline is armed at the connect budget
            // and `onConnect` re-stores it to the idle one, but the armed
            // timer never moves earlier — so an idle budget at or below the
            // dial budget fires late instead of shortening at the handoff.
            // The loader rejects it (`TimeoutOrderInvalid`); asserted again
            // here because the simulator and the tests build a `Config`
            // directly and would otherwise be measuring a config production
            // cannot load.
            assert(config.connect_timeout_ms < config.idle_timeout_ms);
            // The #235 head budget sits between the two, and its relations
            // matter here more than the pair above rather than less: every
            // hand-built config now states this field, so a test or a seed
            // that inverted it would silently reproduce the failure the
            // split exists to prevent — a head read left running under the
            // wider window — with no loader in the way to say so.
            assert(config.connect_timeout_ms < config.head_timeout_ms);
            assert(config.head_timeout_ms <= config.idle_timeout_ms);
            // `Pool` permits an empty pool — that is how an unconfigured
            // feature reserves nothing (§5) — so the requirement that these
            // three are non-empty lives here, where it is true: a proxy with
            // no conn slots, no relay buffers or no upstream slots cannot
            // serve a single request. `relay_buffers` was always checked
            // here; the other two move down from `Pool.init`.
            assert(options.conn_slots >= 1);
            assert(options.relay_buffers >= 1);
            assert(options.upstream_slots >= 1);
            assert(options.relay_buffers <= options.conn_slots);
            assert(options.head_buffers <= options.conn_slots);
            // The ring the backend registered and the limits this server
            // accounts against must agree — count and unit size both — or
            // the shed rung fires at a shape no config names. A zero
            // count is the L4-only shape; the size holds regardless,
            // because the health prober's buffer follows it too.
            assert(io.bufferGroupCount() == options.head_buffers);
            assert(io.bufferGroupBytes() == options.head_buffer_bytes);
            server.io = io;
            server.config = config;
            // The static answers, and the clock they will be stamped from
            // (#234). Seeded from the real clock here rather than left at
            // the epoch, because `currentDate` now re-reads the wall clock
            // only when the `nowNs` tick advances: a table stamped by
            // `initDateSlots` before the first advance must already hold a
            // real date, not 1970. The three fields are written together
            // so the line, the second it renders and the tick it was taken
            // on cannot disagree.
            server.static_responses.init();
            server.date_tick_ns = server.io.nowNs();
            server.date_second = server.nowUnix();
            shed.formatHttpDate(server.date_second, &server.date_line);
            server.static_sends_inflight = 0;
            // A build's answer pages (#431) are stamped with zoxy's own;
            // `App` refuses a head buffer an HTTP/2 stream could not map
            // the widest of them through.
            if (AnswerTable.enabled) assert(AnswerTable.head_bytes_max <= config.limits.head_buffer_bytes);
            try server.answers.init(arena);
            server.initDateSlots();
            try server.conns.init(arena, options.conn_slots);
            // One stream per connection (#274). The shared HTTP/2 streams
            // are a pool of their own (`initH2Pools`), so this one stays
            // pinned to the conn count and admission's acquire stays one
            // that cannot fail.
            try server.streams.init(arena, options.conn_slots);
            assert(server.streams.capacity() == server.conns.capacity());
            // The §6 peek stages a whole ClientHello in a relay half — the
            // peek's own bound plus the room a sending cluster's PROXY
            // header is prepended into — and the loader refuses a narrower
            // one under SNI routing (`LimitRelayBufferUnderSniRouting`).
            // Limits handed in by code pass no loader, so the same floor
            // is held here, before anything is allocated: a narrower half
            // would be read past by the first long hello.
            if (routesBySni(config)) assert(options.relay_buffer_bytes >= constants.client_hello_bytes_max);
            try server.relay_buffers.init(arena, options.relay_buffers);
            try wireRelayHalves(arena, server.relay_buffers.slots, options.relay_buffer_bytes);
            try server.initTunnelBuffers(arena, &options);
            // One index space, derived once and shared by every
            // endpoint-keyed table so they cannot disagree about a key.
            const keys = endpointKeysFor(config);
            try server.upstreams.init(arena, options.upstream_slots, keys);
            assert(options.upstream_head_buffers <= options.upstream_slots);
            try server.upstream_head_buffers.init(arena, options.upstream_head_buffers);
            try server.initHeadBuffers(arena, &options);
            try server.initTlsEngines(arena, &options);
            try server.initH2Pools(arena, &options);
            try server.initH3Pools(arena, &options, config);
            try server.initOriginPools(arena, &options);
            try server.initUpstreamTls(arena, &options);
            server.l4_inflight = try arena.alloc(u16, keys.count);
            @memset(server.l4_inflight, 0);
            server.retry_dials = try arena.alloc(u16, config.clusters.len);
            @memset(server.retry_dials, 0);
            server.listeners = try arena.alloc(ListenerState, config.listeners.len);
            server.listeners_count = @intCast(config.listeners.len);
            // Empty until `setTlsCredentials`, which is before `start` when
            // there is anything to hand over and never otherwise.
            server.tls_credentials = &.{};
            server.tls_certificate_sets = &.{};
            // Dead until `start` draws a key: `init` runs in tests that
            // never start a loop, and a sealing key drawn here would be
            // one the Io seam had not been asked for.
            server.tls_tickets.init();
            try server.balancer.init(arena, config, keys);
            server.selects_extensions = selectsExtensions(config);
            server.extensions_bound = false;
            server.endpoints_notifying = false;
            try server.initMetrics(arena, config, keys);
            server.resetRuntimeState(&options);
            try server.admin.init(server, config.admin_bind, arena);
            server.access_log.init(server, config.access_log_sink, options.access_log_buffer_bytes);
            try server.access_log.reserve(arena);
            try server.health.init(arena, server, keys, probeBufferBytes(options));
            try server.resolver.init(arena, server);
        }

        /// One HTTP/2 session's shape at this config (#275): fields of up
        /// to a head buffer — what the downgrade writes a request into —
        /// and the concurrency `Session` advertises, capped by the shared
        /// stream pool. `Session.Layout` states what that shape costs and
        /// how it is laid out; this only names it, once, for the slab, the
        /// carve, `Session.init` and the §5 banner alike.
        pub fn h2Layout(limits: *const config_module.Config.Limits) H2Session.Layout {
            assert(limits.h2_connections >= 1);
            assert(limits.stream_slots >= 1);
            return .{
                .header_list_size_max = limits.head_buffer_bytes,
                .concurrent_streams_max = @min(H2Session.concurrent_streams_advertised_max, limits.stream_slots),
            };
        }

        /// What one session costs (§5): its pool element and its unit of
        /// the slab — the same pair-of-terms shape the head pools price.
        pub fn h2SessionBytes(limits: *const config_module.Config.Limits) u64 {
            if (limits.h2_connections == 0) return 0;
            return @sizeOf(H2Slot) + h2Layout(limits).bytes();
        }

        /// What `Session.init` is given: the layout every slot was carved
        /// to, kept from the carve itself rather than re-derived, so the
        /// two cannot be given different limits.
        pub fn h2SessionConfig(server: *const Self) H2Session.Config {
            const layout = server.h2_layout.?;
            return .{
                .concurrent_streams_max = layout.concurrent_streams_max,
                .header_list_size_max = layout.header_list_size_max,
                .initial_window_size = server.h2_request_window,
            };
        }

        /// The HTTP/2 pools (#275): the session slab and the pool that hands
        /// its units out, the shared streams, and a head per shared stream.
        /// Reserved exactly as §5 prices them, and — like the head slabs —
        /// not faulted in: a page is resident once a session or an exchange
        /// first writes it. All-or-nothing together, which the budget
        /// asserts of its own terms too.
        fn initH2Pools(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
        ) error{OutOfMemory}!void {
            assert(options.h2_connections <= options.conn_slots);
            // Shared streams exist exactly where something multiplexes them:
            // HTTP/2's sessions, HTTP/3's connections, or both (#449).
            if (options.h2_connections == 0 and options.quic_connections == 0) assert(options.stream_slots == 0);
            try server.initH2Sessions(arena, options);
            try server.shared_streams.init(arena, options.stream_slots);
            assert(server.streams.capacity() + server.shared_streams.capacity() ==
                constants.streamSlotsFor(options.conn_slots, options.stream_slots));
            try server.stream_head_buffers.init(arena, options.stream_slots);
            const slab = try arena.alloc(u8, @as(usize, options.stream_slots) * options.head_buffer_bytes);
            for (server.stream_head_buffers.slots, 0..) |*head_buffer, index| {
                head_buffer.data = slab[index * options.head_buffer_bytes ..][0..options.head_buffer_bytes];
            }
            assert(server.stream_head_buffers.slots.len == options.stream_slots);
        }

        /// The session slab, carved once: every slot's session and buffers
        /// are laid out here and never moved, so a connection that takes a
        /// slot only has to `Session.init` what it found.
        fn initH2Sessions(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
        ) error{OutOfMemory}!void {
            try server.h2_sessions.init(arena, options.h2_connections);
            server.h2_layout = null;
            server.h2_request_window = H2Session.window_default;
            if (options.h2_connections == 0) {
                server.h2_session_slab = &.{};
                return;
            }
            const layout = h2Layout(options);
            server.h2_layout = layout;
            server.h2_request_window = H2Exchange.requestWindow(options.relay_buffer_bytes);
            const unit: usize = @intCast(layout.bytes());
            server.h2_session_slab = try arena.alignedAlloc(
                u8,
                .fromByteUnits(H2Session.Layout.unit_align),
                @as(usize, options.h2_connections) * unit,
            );
            for (server.h2_sessions.slots, 0..) |*slot, index| {
                const piece: []align(H2Session.Layout.unit_align) u8 =
                    @alignCast(server.h2_session_slab[index * unit ..][0..unit]);
                const carved = layout.carve(piece);
                slot.session = carved.session;
                slot.buffers = carved.buffers;
                slot.reset();
            }
            assert(server.h2_sessions.slots.len == options.h2_connections);
        }

        /// The HTTP/3 pools (#449): the slots, the table naming each slot's
        /// connection, an endpoint per QUIC binding, and the field-section
        /// scratch — all of it nothing on a deployment that serves no QUIC.
        fn initH3Pools(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
            config: *const config_module.Config,
        ) error{OutOfMemory}!void {
            assert(options.quic_connections <= options.conn_slots);
            try server.h3_slots.init(arena, options.quic_connections);
            server.h3_owners = try arena.alloc(?*ConnType, options.quic_connections);
            @memset(server.h3_owners, null);
            server.h3_tombstones = try arena.alloc(H3Connection.Tombstone, options.quic_connections);
            @memset(server.h3_tombstones, .empty);
            const endpoints = quicListenerCount(config);
            assert((endpoints == 0) == (options.quic_connections == 0));
            server.quic_endpoints = try arena.alloc(QuicEndpoint, endpoints);
            server.h3_scratch = if (endpoints == 0) .empty else try H3Exchange.Scratch.init(arena);
            assert(server.h3_owners.len == server.h3_slots.capacity());
            assert(server.h3_tombstones.len == server.h3_owners.len);
        }

        /// The listeners with a QUIC binding (#449): one endpoint each.
        pub fn quicListenerCount(config: *const config_module.Config) u16 {
            var count: u16 = 0;
            for (config.listeners) |*listener| {
                if (listener.quic != null) count += 1;
            }
            assert(count <= config.listeners.len);
            return count;
        }

        /// A shared stream and a stream head for multiplexed stream `id` on
        /// `conn` (#275, #449) — an HTTP/2 stream or an HTTP/3 request
        /// stream — bound to it and linked into the connection's list, or
        /// null when either pool is empty, the caller's to refuse. The pair
        /// is all-or-nothing: an exchange cannot begin without the buffer
        /// its request is written into.
        pub fn acquireSharedStream(server: *Self, conn: *ConnType, id: StreamType.MuxId) ?*StreamType {
            switch (id) {
                .h2 => |h2_id| {
                    assert(conn.state == .h2);
                    assert(h2_id != 0);
                },
                .h3 => assert(conn.state == .h3),
            }
            const stream = server.shared_streams.acquire() orelse return null;
            const head = server.stream_head_buffers.acquire() orelse {
                server.shared_streams.release(stream);
                return null;
            };
            stream.prepare(conn);
            switch (id) {
                .h2 => |h2_id| {
                    stream.mux = .h2;
                    stream.h2_id = h2_id;
                },
                .h3 => |h3_id| {
                    stream.mux = .h3;
                    stream.h3_id = h3_id;
                },
            }
            stream.h2_head = head;
            stream.h2_next = conn.h2_streams;
            conn.h2_streams = stream;
            // The listener's starting cluster, as admission gives its own
            // stream (§7); routing overwrites it once the head parses.
            stream.cluster_index = conn.stream.cluster_index;
            server.resetLogHeaders(stream);
            assert(stream.conn.stream != stream);
            return stream;
        }

        /// Give a shared stream back (#275): its line written if it owes
        /// one — an exchange that ended unanswered says so, as teardown
        /// does for a connection's own — what it holds released, and its
        /// place in the connection's list given up. Nothing on it is armed:
        /// its client half is the session's, and no upstream runs on one.
        pub fn releaseSharedStream(server: *Self, stream: *StreamType) void {
            const conn = stream.conn;
            const streams_max = conn.multiplexedMax();
            assert(stream.muxed());
            assert(stream.armedCount() == 0);
            // No tunnel is ever claimed for one: HTTP/2 and HTTP/3 refuse
            // `upgrade` as connection-specific (RFC 9113 §8.2.2, RFC 9114
            // §4.2) before §7 could read it.
            assert(conn.tunnel_buffer == null);
            // An exchange ended mid-flight still holds its upstream half:
            // nothing is armed on it any more, so it closes synchronously.
            server.upstreamClose(stream);
            // And a consult's slot, ended while it consulted (#437).
            server.releaseConsultSlot(stream);
            if (stream.upstream) |leased| {
                server.releaseUpstream(leased);
                stream.upstream = null;
            }
            if (stream.relay_buffer) |buffer| {
                server.releaseRelayBuffer(buffer);
                stream.relay_buffer = null;
            }
            // #423: a pick no outcome claimed ended with its stream.
            server.completePickAtRelease(stream);
            server.logExchange(stream);
            // #429: the line's hook completed whatever policies it owed.
            if (comptime ConnType.completes_policies) assert(!stream.policies.owed());
            server.releaseStaticSend(stream);
            if (stream.h2_head != null) server.returnHeadBuffer(stream);
            var link: *?*StreamType = &conn.h2_streams;
            var visited: u32 = 0;
            while (link.*) |current| : (link = &current.h2_next) {
                assert(visited < streams_max);
                visited += 1;
                if (current != stream) continue;
                link.* = stream.h2_next;
                stream.h2_next = null;
                stream.h2_id = 0;
                stream.h3_id = 0;
                stream.mux = .none;
                server.shared_streams.release(stream);
                return;
            }
            unreachable; // A shared stream is on its connection's list.
        }

        /// The teardown's first pass over the exchanges a multiplexed
        /// connection carries: each forced, none released — the release is
        /// the last op's, or the teardown's once nothing is armed at all.
        fn quiesceSharedStreams(server: *Self, conn: *ConnType) void {
            const streams_max = conn.multiplexedMax();
            if (streams_max == 0) return;
            var cursor = conn.h2_streams;
            var visited: u32 = 0;
            while (cursor) |stream| : (cursor = stream.h2_next) {
                assert(visited < streams_max);
                visited += 1;
                if (!stream.ending) server.quiesceSharedStream(stream);
            }
        }

        /// Every exchange a multiplexed connection is carrying, ended with
        /// it: the connection is torn down, so none of them can answer.
        fn releaseSharedStreams(server: *Self, conn: *ConnType) void {
            // Only a connection that spoke HTTP/2 or HTTP/3 multiplexed
            // anything; `multiplexedMax` asserts the list empty otherwise.
            const streams_max = conn.multiplexedMax();
            if (streams_max == 0) return;
            var released: u32 = 0;
            while (conn.h2_streams) |stream| : (released += 1) {
                assert(released < streams_max);
                server.releaseSharedStream(stream);
            }
            assert(conn.h2_streams == null);
        }

        /// One HTTP/2 origin connection's session shape (§7): an answer's
        /// head up to a head buffer — what the exchange reads it back into
        /// — and as many streams as the staging pool could ever fill, up to
        /// what one connection sensibly carries.
        pub fn h2OriginLayout(limits: *const config_module.Config.Limits) H2Session.Layout {
            assert(limits.h2_origin_connections >= 1);
            assert(limits.h2_origin_streams >= 1);
            return .{
                .header_list_size_max = limits.head_buffer_bytes,
                .concurrent_streams_max = @min(H2Session.concurrent_streams_advertised_max, limits.h2_origin_streams),
            };
        }

        /// What one origin connection costs (§5): its pool element, its
        /// unit of the slab, and its TLS client where a cluster speaks `h2`.
        pub fn h2OriginBytes(config: *const config_module.Config) u64 {
            const limits = &config.limits;
            if (limits.h2_origin_connections == 0) return 0;
            const tls: u64 = if (config_module.h2OriginTls(config.clusters)) @sizeOf(OriginClient) else 0;
            return @sizeOf(OriginMux.Slot) + h2OriginLayout(limits).bytes() + tls;
        }

        /// What one origin stream's staging costs: its pool element and its
        /// buffer.
        pub fn h2OriginStreamBytes(limits: *const config_module.Config.Limits) u64 {
            if (limits.h2_origin_streams == 0) return 0;
            const window = H2Origin.streamWindow(limits.relay_buffer_bytes);
            return @sizeOf(H2Origin.Staging) + H2Origin.stagingBytes(limits.head_buffer_bytes, window);
        }

        /// What an origin connection's `Session.init` is given: the client
        /// role on the carved layout, its window the relay buffer's read.
        pub fn h2OriginSessionConfig(server: *const Self) H2Session.Config {
            const layout = server.h2_origin_layout.?;
            return .{
                .role = .client,
                .concurrent_streams_max = layout.concurrent_streams_max,
                .header_list_size_max = layout.header_list_size_max,
                .initial_window_size = server.h2_origin_window,
            };
        }

        /// The §7 origin pools, reserved as §5 prices them: the session
        /// slab carved once, the staging slab wired once, and the scratch
        /// a request head is mapped in.
        fn initOriginPools(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
        ) error{OutOfMemory}!void {
            assert(options.h2_origin_streams <= options.upstream_slots);
            try server.h2_origins.init(arena, options.h2_origin_connections);
            try server.h2_origin_staging.init(arena, options.h2_origin_streams);
            server.h2_origin_layout = null;
            server.h2_origin_tls = &.{};
            server.h2_origin_slab = &.{};
            server.h2_origin_scratch = OriginScratch.empty;
            server.h2_origin_window = H2Origin.streamWindow(options.relay_buffer_bytes);
            server.h2_origin_head_bytes = options.head_buffer_bytes;
            if (options.h2_origin_connections == 0) {
                assert(options.h2_origin_streams == 0);
                return;
            }
            const layout = h2OriginLayout(options);
            server.h2_origin_layout = layout;
            const unit: usize = @intCast(layout.bytes());
            server.h2_origin_slab = try arena.alignedAlloc(
                u8,
                .fromByteUnits(H2Session.Layout.unit_align),
                @as(usize, options.h2_origin_connections) * unit,
            );
            for (server.h2_origins.slots, 0..) |*slot, index| {
                const piece: []align(H2Session.Layout.unit_align) u8 =
                    @alignCast(server.h2_origin_slab[index * unit ..][0..unit]);
                const carved = layout.carve(piece);
                slot.session = carved.session;
                slot.buffers = carved.buffers;
                slot.tls = null;
                // Dead until a dial arms them, as every pooled op starts.
                slot.op_io = .{};
                slot.op_send = .{};
                slot.op_timer = .{};
                slot.op_cancel = .{};
                slot.reset();
            }
            try server.initOriginTls(arena, options);
            const window = H2Origin.streamWindow(options.relay_buffer_bytes);
            const staging_bytes = H2Origin.stagingBytes(options.head_buffer_bytes, window);
            const staging_slab = try arena.alloc(u8, @as(usize, options.h2_origin_streams) * staging_bytes);
            for (server.h2_origin_staging.slots, 0..) |*staging, index| {
                staging.data = staging_slab[index * staging_bytes ..][0..staging_bytes];
            }
            server.h2_origin_scratch = .{
                .headers = undefined,
                .fields = try arena.alloc(h2_origin_fields.Field, h2_origin_fields.request_fields_max),
                .bytes = try arena.alloc(u8, options.head_buffer_bytes),
            };
            // `headScratchBytes` prices this; the sum is what it prices.
            assert(server.h2_origin_scratch.fields.len * @sizeOf(h2_origin_fields.Field) +
                server.h2_origin_scratch.bytes.len == h2OriginScratchBytes(options));
            assert(server.h2_origins.slots.len == options.h2_origin_connections);
            assert(server.h2_origin_staging.slots.len == options.h2_origin_streams);
        }

        /// The HTTPS origins' sessions (#296), reserved as §5 prices them:
        /// each a client, idle until a dial takes it.
        fn initUpstreamTls(server: *Self, arena: std.mem.Allocator, options: *const InitOptions) error{OutOfMemory}!void {
            assert(options.upstream_tls_sessions <= options.upstream_slots);
            try server.upstream_tls.init(arena, options.upstream_tls_sessions);
            for (server.upstream_tls.slots) |*session| {
                session.client.started = false;
                session.stream = null;
                // Dead until a session's socket arms them.
                session.op_send = .{};
                session.op_recv = .{};
            }
            assert(server.upstream_tls.slots.len == options.upstream_tls_sessions);
        }

        /// What one HTTPS origin session costs (§5, #296): the pool element,
        /// its client's buffers inline.
        pub fn upstreamTlsSessionBytes(limits: *const config_module.Config.Limits) u64 {
            if (limits.upstream_tls_sessions == 0) return 0;
            return @sizeOf(UpstreamTls.Session);
        }

        /// A TLS client per origin connection, where some cluster speaks
        /// `h2` (§7): each wired to its slot once, its buffers inline.
        fn initOriginTls(server: *Self, arena: std.mem.Allocator, options: *const InitOptions) error{OutOfMemory}!void {
            assert(options.h2_origin_connections >= 1);
            if (!config_module.h2OriginTls(server.config.clusters)) return;
            server.h2_origin_tls = try arena.alloc(OriginClient, options.h2_origin_connections);
            for (server.h2_origins.slots, server.h2_origin_tls) |*slot, *client| {
                client.started = false;
                slot.tls = client;
            }
            assert(server.h2_origin_tls.len == server.h2_origins.slots.len);
        }

        // -- the upstream half's dispatch (§7) --
        //
        // An exchange's upstream is a leased socket or, for an h2c cluster,
        // a leg on a shared connection. Every op the exchange arms on it
        // goes through these four, so neither half of the proxy has to ask
        // which it has.

        /// Whether the exchange has an upstream to arm ops on.
        pub fn upstreamAttached(stream: *const StreamType) bool {
            return stream.upstream_socket != null or stream.h2_origin.attached();
        }

        /// Whether the exchange's socket speaks TLS to an HTTPS origin
        /// (#296): its ops go to the session riding the slot.
        fn upstreamTls(stream: *const StreamType) bool {
            const upstream = stream.upstream orelse return false;
            return upstream.tls != null and stream.upstream_socket != null;
        }

        pub fn upstreamSend(
            server: *Self,
            stream: *StreamType,
            bytes: []const u8,
            completion: *IoType.Completion,
            comptime callback: fn (*StreamType, Io.SendError!u32) void,
        ) void {
            if (stream.h2_origin.attached()) return OriginMux.send(server, stream, bytes, completion, callback);
            if (upstreamTls(stream)) return UpstreamTls.send(server, stream, bytes, completion, callback);
            server.io.send(stream.upstream_socket.?, bytes, completion, StreamType, stream, callback);
        }

        pub fn upstreamRecv(
            server: *Self,
            stream: *StreamType,
            buffer: []u8,
            completion: *IoType.Completion,
            comptime callback: fn (*StreamType, Io.RecvError!u32) void,
        ) void {
            if (stream.h2_origin.attached()) return OriginMux.recv(server, stream, buffer, completion, callback);
            if (upstreamTls(stream)) return UpstreamTls.recv(server, stream, buffer, completion, callback);
            server.io.recv(stream.upstream_socket.?, buffer, completion, StreamType, stream, callback);
        }

        /// Force what the exchange has armed on its upstream to deliver.
        pub fn upstreamShutdown(server: *Self, stream: *StreamType) void {
            if (stream.h2_origin.attached()) return OriginMux.shutdown(server, stream);
            if (upstreamTls(stream)) return UpstreamTls.shutdown(server, stream);
            if (stream.upstream_socket) |socket| server.io.shutdown(socket, .both);
        }

        /// Let go of the upstream with nothing armed on it: a socket closes,
        /// a leg leaves its connection.
        pub fn upstreamClose(server: *Self, stream: *StreamType) void {
            if (stream.h2_origin.attached()) {
                assert(stream.upstream_socket == null);
                return OriginMux.detach(server, stream);
            }
            if (upstreamTls(stream)) return UpstreamTls.close(server, stream);
            if (stream.upstream_socket) |socket| server.io.closeNow(socket);
            stream.upstream_socket = null;
        }

        /// A session for a connection about to speak HTTP/2, or null when
        /// the pool is empty — the caller's to shed or to fall back from.
        pub fn acquireH2Session(server: *Self) ?*H2Slot {
            const slot = server.h2_sessions.acquire() orelse return null;
            assert(slot.sending == 0);
            assert(!slot.receiving);
            return slot;
        }

        fn releaseH2Session(server: *Self, slot: *H2Slot) void {
            assert(slot.sending == 0);
            assert(!slot.receiving);
            slot.reset();
            server.h2_sessions.release(slot);
        }

        /// The §5 upstream head slab wiring and the serving path's two
        /// canonicalization scratches — split from `init` for the length
        /// limit, called once right after the upstream head pool exists.
        fn initHeadBuffers(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
        ) error{OutOfMemory}!void {
            assert(server.upstream_head_buffers.slots.len == options.upstream_head_buffers);
            // The pool's slab, wired once: `Pool` never touches `data`,
            // so the wiring survives every acquire/release cycle.
            const upstream_head_slab = try arena.alloc(
                u8,
                @as(usize, options.upstream_head_buffers) * options.head_buffer_bytes,
            );
            // Pages become resident as exchanges use them (§5).
            // Reads are limited to bytes already written into the slab.
            for (server.upstream_head_buffers.slots, 0..) |*head_buffer, index| {
                head_buffer.data =
                    upstream_head_slab[index * options.head_buffer_bytes ..][0..options.head_buffer_bytes];
            }
            // The serving path's canonicalization scratches (see the
            // fields): sized only where a head can exist to canonicalize.
            // `headScratchBytes` is the closed form the banner prints;
            // asserting the sum here is what keeps the two from drifting.
            const scratch_bytes: usize =
                if (options.head_buffers >= 1) options.head_buffer_bytes else 0;
            server.target_scratch = try arena.alloc(u8, scratch_bytes);
            server.rewrite_scratch = try arena.alloc(u8, scratch_bytes);
            // The prober's share is one head buffer per probe. Taken from
            // the config rather than from `server.health.probes`, which
            // `Checker.init` has not sized yet at this point in startup —
            // and which is sourced from this same `healthProbes()`, so
            // the two cannot disagree.
            const health_probes = server.config.healthProbes();
            const probe_scratch_bytes: u64 =
                @as(u64, health_probes) * probeBufferBytes(options.*);
            // Every multiplexed answer is mapped through it, HTTP/3's as
            // HTTP/2's (#449): reserved wherever a shared stream can run.
            server.h2_scratch = if (options.stream_slots >= 1)
                try H2Exchange.Scratch.init(arena, options.head_buffer_bytes)
            else
                .empty;
            server.handler_scratch = try arena.alloc(u8, handler_scratch_bytes);
            // The origins' share is reserved later, by `initOriginPools`,
            // which asserts its own allocation against the same term.
            assert(server.target_scratch.len + server.rewrite_scratch.len +
                probe_scratch_bytes + h2ScratchBytes(options) + h2OriginScratchBytes(options) +
                server.handler_scratch.len == headScratchBytes(options.*, health_probes));
            try server.initLogHeaders(arena, options);
            // #424: every stream slot's scratch for its request's policy
            // edits — the bytes the banner prices, asserted at `init`.
            const stream_slots = constants.streamSlotsFor(options.conn_slots, options.stream_slots);
            try server.policy_edits.init(arena, server.config, stream_slots);
            // #437: the consult slots the banner prices, as `consultBytes`.
            const policies = runtime.extensions.request_policies;
            const consult_slots = consult_module.slotsFor(policies, options);
            const consult_slot_bytes = if (consult_slots == 0) 0 else consult_module.slotBytes(policies, options.head_buffer_bytes);
            try server.consult_slots.init(arena, consult_slots, consult_slot_bytes);
            assert(server.consult_slots.buffers.len == consult_module.bytesFor(policies, options));
        }

        /// Every consult slot's bytes under `config` (#437): §5's
        /// `consult_bytes` term.
        pub fn consultBytes(config: *const config_module.Config) u64 {
            return consult_module.bytesFor(runtime.extensions.request_policies, &config.limits);
        }

        /// The resolver's tables under `config` (#481): §5's
        /// `resolver_bytes` term.
        pub fn resolverBytes(config: *const config_module.Config) u64 {
            return dns_resolver.Resolver(runtime).bytesFor(config);
        }

        /// Lend the serving path's header scratch for one parse and the
        /// window that reads it (§7: nothing parsed survives its callback,
        /// so that window ends where the callback does — hence the `defer
        /// returnHeaderScratch` at every call site).
        ///
        /// The assert is the whole safety argument. A borrow that outlives
        /// its parse was always wrong; what is new is that a *second*
        /// borrow taken while the first is live would hand two parses the
        /// same array, and the first one's `headers` slice would change
        /// under it. Nothing reaches that today, and this is what says so
        /// if something ever does.
        pub fn borrowHeaderScratch(server: *Self) *parser.HeaderStorage {
            assert(!server.header_scratch_lent);
            server.header_scratch_lent = true;
            return &server.header_scratch;
        }

        /// Return what `borrowHeaderScratch` lent. The bytes stay as the
        /// parse left them: the next borrow overwrites the prefix it fills
        /// and reads no further, which is what makes one buffer reusable
        /// without a clear between loans.
        pub fn returnHeaderScratch(server: *Self) void {
            assert(server.header_scratch_lent);
            server.header_scratch_lent = false;
        }

        /// Whether a parse holds the header scratch now — what decides
        /// whether a multiplexed exchange's next parse can run at once, and
        /// whether its driver may step its session (#275).
        pub fn headerScratchLent(server: *const Self) bool {
            return server.header_scratch_lent;
        }

        /// Whether a render holds the render scratches now, for the same
        /// reason (#275).
        pub fn renderScratchLent(server: *const Self) bool {
            return server.render_scratch_lent;
        }

        /// Lend the serving path's render scratches for one head render
        /// and the send it feeds. The window ends where the callback does,
        /// same as the header scratch, and for the same §7 reason: the
        /// rendered bytes are copied into the upstream head buffer (or the
        /// client's) before this returns, so nothing here outlives it.
        ///
        /// A request render and a response render are each reached from
        /// their own completion callback and neither suspends, so the two
        /// are never live together — which is what lets one aggregate
        /// serve both hops. The assert is what says so if that changes.
        pub fn borrowRenderScratch(server: *Self) *proxy.RenderScratch {
            assert(!server.render_scratch_lent);
            server.render_scratch_lent = true;
            return &server.render_scratch;
        }

        /// Return what `borrowRenderScratch` lent (see `returnHeaderScratch`
        /// for why the bytes are left as they are).
        pub fn returnRenderScratch(server: *Self) void {
            assert(server.render_scratch_lent);
            server.render_scratch_lent = false;
        }

        /// Whether any listener chooses its route by the ClientHello's name.
        fn routesBySni(config: *const config_module.Config) bool {
            assert(config.listeners.len >= 1);
            for (config.listeners) |*listener| {
                if (listener.sni_routes.len >= 1) return true;
            }
            return false;
        }

        /// Wire a relay pool's halves onto a slab (§5). `Pool` never
        /// touches these fields, so one pass at init holds for every
        /// acquire/release afterwards — the same contract
        /// `initHeadBuffers` relies on.
        ///
        /// Pages become resident as relays use them (§5). The pump reads
        /// only bytes already written into the buffer.
        fn wireRelayHalves(
            arena: std.mem.Allocator,
            slots: []relay.RelayBuffer,
            relay_buffer_bytes: u32,
        ) error{OutOfMemory}!void {
            assert(relay_buffer_bytes >= constants.relay_buffer_bytes_min);
            assert(relay_buffer_bytes <= constants.relay_buffer_bytes_max);
            if (slots.len == 0) {
                return;
            }
            const half: usize = @as(usize, relay_buffer_bytes);
            const slab = try arena.alloc(u8, slots.len * 2 * half);
            for (slots, 0..) |*buffer, index| {
                const base = index * 2 * half;
                buffer.client_to_upstream = slab[base..][0..half];
                buffer.upstream_to_client = slab[base + half ..][0..half];
            }
            assert(slots[slots.len - 1].upstream_to_client.len == half);
        }

        /// The §5 tunnel pool (#180), split from `init` for the length
        /// limit like `initHeadBuffers` beside it.
        ///
        /// A second pool of the *same element* as `relay_buffers`, and the
        /// separation is the feature rather than an implementation
        /// detail: a tunnel holds its buffer for the connection's whole
        /// life, so sharing one reservation with traffic sized for
        /// concurrent activity would let long-lived sessions consume what
        /// ordinary requests shed against. Zero slots is a deployment
        /// that allows no upgrade, which is what `Pool`'s zero-slot
        /// support is for.
        fn initTunnelBuffers(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
        ) error{OutOfMemory}!void {
            // A tunnel is an accepted client connection holding one of
            // these, so a pool past the connections that could hold one is
            // unreachable capacity — and the fd and ring budgets are
            // derived from `conn_slots` on the strength of that bound
            // (§5), so this is the assert those budgets rest on. The
            // loader refuses the config-level version of the same rule.
            assert(options.tunnels <= options.conn_slots);
            try server.tunnel_buffers.init(arena, options.tunnels);
            assert(server.tunnel_buffers.slots.len == options.tunnels);
            try wireRelayHalves(arena, server.tunnel_buffers.slots, options.relay_buffer_bytes);
        }

        /// The §4 engine pool and the one slab its plaintext destinations
        /// carve out of. Both are empty on a deployment where no listener
        /// terminates TLS — the whole feature reserving nothing, which is
        /// what `limits.tls_engines == 0` means and what `Pool`'s
        /// zero-slot support is for.
        fn initTlsEngines(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
        ) error{OutOfMemory}!void {
            assert(options.tls_engines <= options.conn_slots);
            try server.tls_engines.init(arena, options.tls_engines);
            if (options.tls_engines == 0) {
                return;
            }
            // One buffer per slot, sized by the engine's own closed form —
            // the same call the startup banner makes, which is what keeps the
            // printed §5 total and this reservation the same number.
            // Two destinations per slot: the head (which the response head
            // renders back over) and the request body, which §7 lets run
            // concurrently with it. `plaintextBytesFor` prices the pair.
            const plaintext_bytes = TlsEngine.plaintextBytesFor(options.head_buffer_bytes);
            const head_slice_bytes = plaintext_bytes - TlsEngine.plaintext_bytes_min;
            const slab = try arena.alloc(
                u8,
                @as(usize, options.tls_engines) * plaintext_bytes,
            );
            // Not faulted in, like the upstream head slab beside it: pages
            // become resident as sessions actually use them, so the printed
            // total is a ceiling RSS approaches under load rather than a
            // startup floor. Nothing reads a byte it did not first write.
            for (server.tls_engines.slots, 0..) |*engine, index| {
                const slot = slab[index * plaintext_bytes ..][0..plaintext_bytes];
                engine.bindPlaintext(
                    slot[0..head_slice_bytes],
                    slot[head_slice_bytes..],
                    // The slice is as wide as a decrypt needs; the *limit*
                    // is the operator's, and they are different numbers
                    // whenever the config sits below the engine's floor.
                    options.head_buffer_bytes,
                );
            }
            assert(server.tls_engines.slots.len == options.tls_engines);
        }

        /// The #140 capture table, sized by the config's named headers
        /// times the stream slots that can each hold one request's
        /// worth (#274: the captures share `LogState`'s unit, and that
        /// is the slot it lives on). Both allocations are empty when no header is named,
        /// which is what makes the feature free to a deployment that
        /// does not use it.
        fn initLogHeaders(
            server: *Self,
            arena: std.mem.Allocator,
            options: *const InitOptions,
        ) error{OutOfMemory}!void {
            const per_conn = logHeadersPerConn(server.config);
            server.log_headers_per_conn = per_conn;
            // One slice per *stream* slot (#274): the captures share
            // `LogState`'s unit, and that is the slot the line lives on —
            // a multiplexed exchange writes a line of its own (#275).
            const stream_slots = constants.streamSlotsFor(options.conn_slots, options.stream_slots);
            const slots: usize = @as(usize, stream_slots) * per_conn;
            server.log_header_values = try arena.alloc(
                u8,
                slots * constants.access_log_header_bytes_max,
            );
            server.log_header_lens = try arena.alloc(u16, slots);
            @memset(server.log_header_lens, 0);
            assert(server.log_header_values.len ==
                logHeaderBytes(server.config, stream_slots) -
                    server.log_header_lens.len * @sizeOf(u16));
        }

        /// The metrics state (§8, #179): the process totals, the labeled
        /// tables, and the dump staging sized to the full exposition.
        /// Split from `init` for the length limit; `admin.init` depends
        /// on the labeled render bound this establishes.
        fn initMetrics(
            server: *Self,
            arena: std.mem.Allocator,
            config: *const config_module.Config,
            keys: upstream_module.EndpointKeys,
        ) error{OutOfMemory}!void {
            assert(keys.count >= 1);
            server.counters = .{};
            try server.labeled.init(arena, config, keys);
            try server.extension_metrics.init(arena, config);
            server.dump_buffer = try arena.alloc(u8, server.expositionBytesMax());
            assert(server.dump_buffer.len > counters_module.Counters.render_bytes_max);
        }

        /// Every runtime scalar `init` owes a first value — the flags,
        /// levels, peaks and embedded completions. Split from `init` for
        /// the length limit; allocation-free by construction.
        fn resetRuntimeState(server: *Self, options: *const InitOptions) void {
            server.draining = false;
            server.relay_pressure = false;
            server.conn_pressure = false;
            server.upstream_pressure = false;
            server.head_pressure = false;
            server.head_buffers_in_use = 0;
            server.head_buffers_capacity = options.head_buffers;
            server.upstream_head_pressure = false;
            // Deliberately not zeroed: a discard sink's contents are never
            // read, the same argument the head buffers make (§5).
            server.drain_sink = undefined;
            // Same argument, and the reason the scratch exists: every parse
            // writes the prefix it then reads. The one fill this costs is
            // this one, at startup, instead of one per parse.
            server.header_scratch = undefined;
            server.header_scratch_lent = false;
            server.h2_interim_owed = null;
            server.render_scratch = undefined;
            server.render_scratch_lent = false;
            server.armed_ops_peak = 0;
            server.stream_armed_ops_peak = 0;
            server.last_pressure_errno = 0;
            server.drain_deadline_completion = .{};
            server.drain_stuck_completion = .{};
            server.loop_watchdog_completion = .{};
            server.upstream_sweep_completion = .{};
            server.upstream_sweep_armed = false;
            assert(!server.draining);
            assert(server.head_buffers_in_use == 0);
        }

        /// Override the admin/metrics bind before `start` — the simulator
        /// and tests set it directly; production seeds it from the config's
        /// `admin` block in `init`. Must be called before `start`.
        pub fn setAdminBind(server: *Self, bind_address: std.Io.net.IpAddress) void {
            server.admin.setBind(bind_address);
        }

        /// Hand over the per-listener TLS credentials before `start` (§4).
        /// A setter rather than an `init` argument because parsing them
        /// takes the libcrypto heap, which is the process's to install
        /// before the first credential: `zoxy.App` parses, this holds.
        ///
        /// The table must outlive the server: every engine on a listener
        /// borrows that listener's entry for the session's life.
        pub fn setTlsCredentials(server: *Self, credentials: []const ?Credentials) void {
            assert(credentials.len == server.config.listeners.len);
            server.tls_credentials = credentials;
        }

        /// This listener's credentials, or null where it is plaintext or
        /// none were handed over. Borrowed from the caller's table, so the
        /// pointer is to the entry rather than to a copy: a `Credentials`
        /// holds a libcrypto key object, and two copies pointing at one
        /// key would be two owners of something with a single `deinit`.
        fn credentialsFor(server: *Self, index: usize) ?*const Credentials {
            if (index >= server.tls_credentials.len) return null;
            if (server.tls_credentials[index]) |*entry| return entry;
            return null;
        }

        /// Hand over the #297 certificate sets before `start`, from the
        /// same caller and for the same reason as `setTlsCredentials`.
        /// One entry per listener, empty where it holds one certificate;
        /// a set's first choice is that listener's default credentials.
        pub fn setTlsCertificateSets(server: *Self, sets: []const []const CertificateChoice) void {
            assert(sets.len == server.config.listeners.len);
            for (sets) |set| assert(set.len != 1);
            server.tls_certificate_sets = sets;
        }

        /// This listener's certificate set, or empty where it holds one.
        fn certificatesFor(server: *Self, index: usize) []const CertificateChoice {
            if (index >= server.tls_certificate_sets.len) return &.{};
            return server.tls_certificate_sets[index];
        }

        /// Draw a sealing key, which is what turns resumption on (§4).
        ///
        /// At `start` rather than `init` for the same reason the engine
        /// seeds are drawn where they are: the key has to come through the
        /// Io seam, so that a seeded run's tickets are part of what it
        /// replays (§9). Nothing here decides *whether* to draw — a
        /// deployment with no terminating listener simply never asks an
        /// engine for one, and two unused keys are 64 bytes.
        fn installTicketKey(server: *Self) void {
            var key: [Tickets.key_bytes]u8 = undefined;
            server.io.fillRandom(&key);
            server.tls_tickets.rotate(key, server.nowUnix());
            assert(server.tls_tickets.ready());
        }

        /// Replace the sealing key if it has been sealing for its whole
        /// interval (#202). Asked where a key is used to seal — TCP's
        /// `stageTlsTickets` and the HTTP/3 driver's `issueTickets` (#455) —
        /// rather than on a timer: see `tls/Tickets.zig` for why that is the
        /// bound worth holding and the cheaper one to hold.
        pub fn maybeRotateTicketKey(server: *Self) void {
            // Reached only from the seal, which the caller has already
            // established has a key to seal with.
            assert(server.tls_tickets.ready());
            if (!server.tls_tickets.dueForRotation(
                server.nowUnix(),
                constants.tls_ticket_key_rotation_s,
            )) return;
            server.installTicketKey();
            server.counters.increment("tls_ticket_keys_rotated");
            assert(!server.tls_tickets.dueForRotation(
                server.nowUnix(),
                constants.tls_ticket_key_rotation_s,
            ));
        }

        /// The §8 wall clock in seconds, which is what a ticket's issue
        /// time and its key's sealing clock are both measured on.
        pub fn nowUnix(server: *const Self) u64 {
            return @divFloor(server.io.nowWallNs(), std.time.ns_per_s);
        }

        /// The current second as a `Date` value (#234). Safe to call at
        /// any moment: nothing sends these bytes, they are only ever
        /// copied into a response's own slot.
        ///
        /// Two nested caches, and the outer one is the point. The inner
        /// skips the calendar arithmetic while the second has not turned
        /// over; the outer skips the *clock read itself* while the tick
        /// has not. Without it a shed storm — the load this path exists
        /// for (§8) — would pay one precise `CLOCK_REALTIME` read per
        /// response, on the path that is otherwise one send from memory
        /// that is neither assembled nor copied. `nowNs` is the
        /// tick-cached clock §4 already refreshes once per tick, so the
        /// gate costs a load and a compare and a whole completion batch
        /// reads the wall clock once between them.
        pub fn currentDate(server: *Self) *const [shed.date_bytes]u8 {
            const tick_ns = server.io.nowNs();
            if (tick_ns != server.date_tick_ns) {
                server.date_tick_ns = tick_ns;
                const second = server.nowUnix();
                if (second != server.date_second) {
                    shed.formatHttpDate(second, &server.date_line);
                    server.date_second = second;
                }
            }
            // Both caches, stated as the cheap invariants they are — this
            // runs per response in a ReleaseSafe binary, so an assertion
            // that re-rendered the line to compare it would cost more than
            // the clock read this function exists to avoid.
            assert(server.date_tick_ns == tick_ns);
            // Seeded from a real clock at `init` and only ever moved
            // forward by one, so a zero here means a slot is about to be
            // stamped from a second nothing measured.
            assert(server.date_second >= 1);
            return &server.date_line;
        }

        /// Stamp a *shared* static response's `Date` slot — the one thing
        /// `currentDate` is not enough for, because those bytes may be
        /// under a submitted send (#234).
        ///
        /// The whole rule is the early return: with a send outstanding,
        /// the kernel may read this slot at any moment before its
        /// completion, so the response goes out carrying whatever second
        /// it was last stamped with. That is a stale `Date`, which is
        /// legal and honest; patching anyway would risk a torn one, which
        /// is neither.
        pub fn stampStaticDate(server: *Self, slot: *[shed.date_bytes]u8) void {
            if (server.static_sends_inflight != 0) {
                server.counters.increment("l7_static_date_stale");
                return;
            }
            @memcpy(slot, server.currentDate());
            // Startup stamped every slot, and nothing writes one but this,
            // so a placeholder surviving a stamp is impossible — said here
            // because it is the property the wire depends on, and the one a
            // future slot that escaped `initDateSlots` would break.
            assert(!std.mem.eql(u8, slot, shed.date_placeholder));
        }

        /// Stamp every shared `Date` slot with the second the server
        /// started (#234) — the static table's, and every #159 page the
        /// config rendered.
        ///
        /// Without this, a slot's *first* use could fall while some other
        /// static send was in flight, and `stampStaticDate` would rightly
        /// decline to patch it — putting the un-stamped placeholder on the
        /// wire, which is not a date at all. Here nothing is in flight by
        /// construction, so every slot holds a real one from the first
        /// response onward and the in-flight rule can only ever cost
        /// freshness, which is what it was chosen to cost.
        ///
        /// The pages are reached through the config rather than through a
        /// list the loader hands over, because the simulator and the
        /// directed tests build their `Config` by hand: a list would be a
        /// field they could each forget, and the walk cannot be.
        fn initDateSlots(server: *Self) void {
            // Nothing has been served yet, which is exactly what makes this
            // the one moment a slot can be written unconditionally.
            assert(server.static_sends_inflight == 0);
            const now = server.currentDate();
            server.static_responses.stampAll(now);
            for (server.config.error_pages) |page| {
                @memcpy(page.keep_date, now);
                @memcpy(page.close_date, now);
            }
            // A `respond` action's page is shared with every other
            // reference to the same body and status (#159), so a page
            // reached twice is stamped twice with the same bytes.
            for (server.config.listeners) |listener| {
                for (listener.request_filters) |rule| {
                    for (rule.actions) |action| {
                        switch (action) {
                            .respond => |page| {
                                @memcpy(page.keep_date, now);
                                @memcpy(page.close_date, now);
                            },
                            else => {},
                        }
                    }
                }
            }
            // A build's policy answers (#431), every variant.
            for (server.answers.pages) |*pages| {
                for ([_]*const shed.StaticPage{ &pages.plain, &pages.denied }) |page| {
                    @memcpy(page.keep_date, now);
                    @memcpy(page.close_date, now);
                }
            }
        }

        /// Take the claim that says this exchange's pending write is
        /// reading shared static bytes (#234). Paired with
        /// `releaseStaticSend`, which every path out of that write runs.
        pub fn claimStaticSend(server: *Self, stream: *StreamType) void {
            // One write at a time per exchange (`armClientWrite`), so a
            // stream already holding one would mean two are in flight.
            assert(!stream.static_send);
            stream.static_send = true;
            server.static_sends_inflight += 1;
            assert(server.static_sends_inflight <=
                server.streams.capacity() + server.shared_streams.capacity());
        }

        /// Hand back the claim, if this exchange holds one. A no-op
        /// otherwise, so the paths that end a write do not each re-test
        /// what they were writing — and so the stream's own release can be
        /// the backstop for the ones that end it abruptly.
        pub fn releaseStaticSend(server: *Self, stream: *StreamType) void {
            if (!stream.static_send) {
                return;
            }
            stream.static_send = false;
            assert(server.static_sends_inflight >= 1);
            server.static_sends_inflight -= 1;
        }

        pub fn start(server: *Self) Io.ListenError!void {
            assert(!server.draining);
            assert(server.listeners_count >= 1);
            // An extension instance is handed its cluster before it is
            // asked to pick there (#417): a start that skipped the step
            // would call a picker that was never told where it serves.
            if (server.selects_extensions) assert(server.extensions_bound);
            server.installTicketKey();
            // The QUIC bindings first (#449): a TCP listener that answers is
            // then one whose QUIC binding, if it has one, is bound too —
            // the order a client probing the port, or a gate, may rely on.
            try server.openQuicEndpoints();
            for (server.config.listeners, 0..) |listener_config, index| {
                const state = &server.listeners[index];
                const offer: []const []const u8 = if (listener_config.tls) |tls| tls.alpn else &.{};
                state.* = .{
                    .server = server,
                    .listener_index = @intCast(index),
                    .listener = try server.io.listen(
                        &listener_config.bind_address,
                        listener_config.bind_mode,
                    ),
                    .accept_completion = .{},
                    .retry_completion = .{},
                    // L4 has one route (the whole listener → one cluster);
                    // L7 admits under the first route and refines to the
                    // path's route once the head parses (§7).
                    .cluster_index = listener_config.routes[0].cluster_index,
                    .routes = listener_config.routes,
                    .sni_routes = listener_config.sni_routes,
                    .upgrades = listener_config.upgrades,
                    .h2c = listener_config.h2c,
                    .max_body_bytes = listener_config.max_body_bytes,
                    .keepalive_requests = listener_config.keepalive_requests,
                    .request_filters = listener_config.request_filters,
                    .request_policies = listener_config.request_policies,
                    .response_policies = listener_config.response_policies,
                    .response_filters = listener_config.response_filters,
                    .forwarded = listener_config.forwarded,
                    .proxy_status = listener_config.proxy_status,
                    .proxy_protocol = listener_config.proxy_protocol,
                    .unix_bind = listener_config.bind_address == .unix,
                    .protocol = listener_config.protocol,
                    .credentials = server.credentialsFor(index),
                    .certificates = server.certificatesFor(index),
                    .alpn_protocols = offer,
                    .alpn_fallback = config_module.alpn.withoutH2(offer),
                    .alpn_h2 = config_module.alpn.namesH2(offer),
                    .key_exchange_groups = if (server.config.listeners[index].tls) |*tls| tls.groups else &.{},
                    // Through the config's own element, never the loop's
                    // copy: the state outlives this iteration, and a
                    // pointer into `listener_config` would dangle.
                    .client_ca = clientCaOf(&server.config.listeners[index]),
                    .accepting = false,
                };
                // A listener the config says terminates TLS must have
                // credentials by now: `zoxy.App` parses them before `start`, and
                // starting without them would bind a socket that answers
                // every handshake with a teardown.
                assert((listener_config.tls != null) == (state.credentials != null));
                if (state.certificates.len > 0) assert(state.certificates[0].credentials == state.credentials.?);
                server.armAccept(state);
            }
            try server.admin.start();
            server.health.start();
            try server.resolver.start();
            server.io.signalWait(Self, server, onSignal);
            // Last, and after every op above is armed: the watchdog bounds
            // a loop that has work to deliver, so arming it before there
            // is any would be counting a startup that has not finished
            // against a proxy that has not begun.
            if (server.config.loop_watchdog_ms != 0) server.armLoopWatchdog();
        }

        /// #311's serving watchdog: the one bound in this proxy that is
        /// not an op.
        ///
        /// Every deadline the server owns — the idle timer, the request
        /// deadline, the drain's own two — is submitted to the loop and
        /// delivered by it, so none of them can bound the loop itself. A
        /// loop parked in a blocking syscall delivers nothing, including
        /// the timer that would have said so, and the observable result
        /// is a process that is alive, health-checked, holding its
        /// listeners and answering none of them. Worse under
        /// `SO_REUSEPORT`, where the kernel keeps hashing new connections
        /// onto it: a process that exits is replaced, a process that
        /// hangs takes its share of the group down with it.
        ///
        /// So the bound is `alarm(2)`, which the kernel raises whatever
        /// this process is doing, and the thing that keeps pushing it out
        /// is a timer the loop *does* have to deliver. A loop that keeps
        /// ticking never lets the alarm land; a loop that stops delivering
        /// stops refreshing, and the kernel finishes the sentence.
        ///
        /// What it proves is delivery, not progress — a loop can tick
        /// while doing nothing useful, and this would not notice. That is
        /// the honest reading of the mechanism and it is the failure
        /// actually seen in the field (#310): not a busy loop, a blocked
        /// one.
        ///
        /// Only when the operator names a bound. #226's lesson in the
        /// other direction: a watchdog nobody asked for is a restart this
        /// proxy chose on its own, and the number depends on what the
        /// deployment considers a stall — a box that swaps has longer
        /// legitimate pauses than one that does not.
        fn armLoopWatchdog(server: *Self) void {
            assert(!server.draining);
            assert(server.config.loop_watchdog_ms != 0);
            assert(server.config.loop_watchdog_ms >= constants.loop_watchdog_ms_min);
            const bound_ns = @as(u64, server.config.loop_watchdog_ms) *
                std.time.ns_per_ms;
            // Re-arming replaces the pending alarm — `alarm(2)`'s own
            // contract, and what makes the refresh one syscall instead of
            // a cancel and an arm.
            server.io.alarmStart(bound_ns, loop_watchdog_exit_code, .loop_stalled);
            // Half the bound, so a tick has to be missed *twice* before
            // the alarm lands and one late delivery is not a kill. It is
            // also why `loop_watchdog_ms_min` is what it is: the seam
            // refuses an alarm under a second, and this is the division
            // that has to clear it.
            const refresh_ns = bound_ns / 2;
            assert(refresh_ns >= std.time.ns_per_s);
            assert(refresh_ns < bound_ns);
            server.io.timerStart(
                &server.loop_watchdog_completion,
                refresh_ns,
                Self,
                server,
                onLoopWatchdogTick,
            );
        }

        /// The loop is alive: push the alarm out and ask again.
        ///
        /// Reaching this at all is the whole signal. It carries no state
        /// and inspects nothing — a tick that had to read the server to
        /// decide anything would be a tick that could fail for reasons
        /// other than the loop stopping.
        fn onLoopWatchdogTick(server: *Self, result: Io.TimerError!void) void {
            // Only ever armed by `armLoopWatchdog`, which the config gates
            // — so reaching here without one is a tick from a watchdog
            // that was never configured.
            assert(server.config.loop_watchdog_ms != 0);
            // Nothing cancels this timer: the drain lets the last one
            // expire rather than reaping it, for the same reason the
            // drain deadline is never cancelled either.
            result catch unreachable;
            // The drain owns the alarm from `beginDrain` onward, and the
            // two want different bounds — a drain legitimately takes
            // longer than a serving tick, so refreshing here would keep
            // resetting a deadline the drain watchdog set deliberately.
            // Standing down is also what leaves an uncapped drain
            // uncapped: the operator who declined `drain_deadline_ms`
            // asked for a wait with no bound, and a serving watchdog that
            // kept firing into it would overrule that (§8).
            if (server.draining) return;
            server.armLoopWatchdog();
        }

        /// Distinct from the drain's two so a supervisor reading a status
        /// with no output can tell the three silences apart: 4 is a drain
        /// that could not finish and said which plane held it, 5 is a
        /// loop that stopped answering *during* a drain, 6 is a loop that
        /// stopped answering while serving traffic — the one that means
        /// the connections it was holding were live.
        pub const loop_watchdog_exit_code: u8 = 6;

        /// Drain, not just death (§8): close listeners (armed accepts
        /// cancel), let admitted work finish under one server-owned drain
        /// timer, stop when the pools drain. A per-conn deadline clamp
        /// would not work: a lazily re-armed timer never notices a
        /// deadline moving *earlier* (§4) — so stragglers are reaped by
        /// this one timer instead.
        pub fn beginDrain(server: *Self) void {
            if (server.draining) return;
            server.draining = true;
            for (server.listeners[0..server.listeners_count]) |*state| {
                server.io.listenClose(state.listener);
            }
            // The admin listener stops accepting and any in-flight scrape
            // is torn down under the same drain (§8).
            server.admin.beginDrain();
            // The prober stops too: a drain has no routing decisions left
            // for its verdicts to inform, and its armed ops must drain
            // before the loop may stop (§8).
            server.health.beginStop();
            // So does the resolver (#481): a set it found now would only
            // reach endpoints nothing will be routed to.
            server.resolver.beginStop();
            // Parked upstreams are idle capacity; the drain sheds them
            // first (§8). Synchronous closes: no armed op to wait for.
            server.reapParked(true);
            server.drainMultiplexedConnections();
            OriginMux.beginDrain(server);
            // A zero deadline is "no cap" (§5): the drain waits for the
            // last connection however long that takes, which is what
            // nginx, HAProxy and Caddy all do by default. Whoever sent
            // the signal owns the upper bound — systemd's
            // `TimeoutStopSec`, Kubernetes' `terminationGracePeriodSeconds`
            // — and answers a drain that will not end with SIGKILL. Not
            // arming the timer is what makes that true rather than
            // merely documented.
            if (server.config.drain_deadline_ms != 0) {
                server.io.timerStart(
                    &server.drain_deadline_completion,
                    @as(u64, server.config.drain_deadline_ms) * std.time.ns_per_ms,
                    Self,
                    server,
                    onDrainDeadline,
                );
                server.armDrainWatchdog();
            } else {
                // No drain watchdog to take the alarm over, so #311's
                // serving one has to let go of it here rather than at its
                // next tick — which may be a second away, and by then the
                // alarm it armed is counting down against a drain the
                // operator explicitly declined to bound. Unconditional:
                // `alarmCancel` on an unarmed alarm is a no-op on both
                // sides of the seam, so this does not have to ask whether
                // the watchdog was configured.
                server.io.alarmCancel();
                if (server.tunnel_buffers.slots.len >= 1) {
                    // A zero deadline says "wait for the last connection",
                    // and a tunnel has no message boundary to be the last
                    // thing it does — so one idle session would hold the
                    // drain open until the supervisor's SIGKILL, turning a
                    // millisecond drain into every rolling restart waiting
                    // out `TimeoutStopSec` (§8, #180). Tunnels alone are
                    // bounded here; `drain_deadline_ms` keeps its exact
                    // present meaning for every other connection, which is
                    // why this arms only when the branch above did not.
                    //
                    // The same completion the configured deadline would have
                    // used, so the ring budget is unchanged: the two are
                    // mutually exclusive by construction.
                    // Mutually exclusive with the branch above by
                    // construction, and stated so: both arm the same
                    // completion, and arming it twice would double-arm a
                    // ring op the drain then has to account for.
                    assert(server.config.drain_deadline_ms == 0);
                    server.io.timerStart(
                        &server.drain_deadline_completion,
                        @as(u64, constants.tunnel_drain_ms) * std.time.ns_per_ms,
                        Self,
                        server,
                        onTunnelDrainDeadline,
                    );
                }
            }
            server.maybeStopAfterDrain();
        }

        /// Whether every QUIC endpoint has closed, closing each that has not
        /// begun to: only ever asked once no connection is left.
        fn quicEndpointsClosed(server: *Self) bool {
            assert(server.draining);
            assert(server.h3_slots.isFullyReleased());
            var closed = true;
            for (server.quic_endpoints) |*endpoint| {
                endpoint.close();
                if (!endpoint.closed) closed = false;
            }
            return closed;
        }

        /// Every connection that multiplexes is told of a drain rather
        /// than waited on (§8; #275, #449): an idle one has nothing that
        /// would make it notice, and its client is owed a GOAWAY — HTTP/2's
        /// or HTTP/3's — saying which streams were taken, so it can retry
        /// the rest elsewhere instead of finding them cut. The streams
        /// already taken finish.
        fn drainMultiplexedConnections(server: *Self) void {
            assert(server.draining);
            for (server.conns.slots) |*conn| {
                if (!server.conns.isAcquired(conn)) continue;
                switch (conn.state) {
                    .h2 => H2Driver.beginDrain(server, conn),
                    .h3 => H3Driver.beginDrain(server, conn),
                    else => {},
                }
            }
        }

        /// The #180 tunnel-only drain bound fired: cut the tunnels and
        /// leave everything else alone.
        ///
        /// The difference from `onDrainDeadline` is the whole point of
        /// having a second handler. That one tears down every live
        /// connection because the operator named a deadline for the
        /// drain; this one fires when they named *none*, so it may only
        /// end the connections that can never end themselves. An ordinary
        /// exchange still finishes on its own terms, and a zero
        /// `drain_deadline_ms` still means what it has always meant for
        /// it.
        fn onTunnelDrainDeadline(server: *Self, result: Io.TimerError!void) void {
            assert(server.draining);
            assert(server.config.drain_deadline_ms == 0);
            // Nothing ever cancels this timer, the same as its sibling.
            result catch unreachable;
            for (server.conns.slots) |*conn| {
                if (!server.conns.isAcquired(conn)) continue;
                if (conn.state != .relaying) continue;
                // Relaying and holding a tunnel: an L4 connection is also
                // `.relaying` and is deliberately untouched, because it
                // *can* end on its own when its peers do.
                if (conn.tunnel_buffer == null) continue;
                if (conn.isTearingDown()) continue;
                server.counters.increment("tunnels_drained");
                server.beginTeardown(conn);
            }
            server.maybeStopAfterDrain();
        }

        fn onDrainDeadline(server: *Self, result: Io.TimerError!void) void {
            assert(server.draining);
            // Nothing ever cancels the drain timer.
            result catch unreachable;
            for (server.conns.slots) |*conn| {
                if (server.conns.isAcquired(conn)) {
                    if (conn.state != .tearing_down) {
                        server.counters.increment("drained_at_deadline");
                        server.beginTeardown(conn);
                    }
                }
            }
            // Tearing a connection down does not finish it: `continueTeardown`
            // waits for every armed op, and an op the backend never delivers
            // leaves the slot unreleasable forever. The deadline above fires
            // once and skips anything already tearing down, so that state has
            // no backstop at all — the process simply never exits, and SIGTERM
            // stops meaning anything (#203).
            //
            // Waiting longer cannot help a teardown that cannot finish, so
            // this one reports rather than waits again.
            server.io.timerStart(
                &server.drain_stuck_completion,
                drain_stuck_grace_ns,
                Self,
                server,
                onDrainStuck,
            );
        }

        /// The last line of defence under the two timers above (#226).
        ///
        /// Both of them are ops the loop delivers, which makes them blind
        /// to the one failure they would most like to report: a backend
        /// that has stopped delivering has stopped delivering *them*, so
        /// the process hangs and SIGTERM stops meaning anything — with not
        /// even the diagnostic `onDrainStuck` exists to print. #203 was
        /// that shape on a real runner, and #206's simulator reproduces it
        /// on demand by stranding a timer.
        ///
        /// The seam's alarm is not an op. In production it is `alarm(2)`:
        /// the kernel raises SIGALRM whatever this process is doing, and
        /// the handler writes one line and exits without re-entering the
        /// loop. So this fires *whether or not anything else can*.
        ///
        /// Armed here rather than beside `onDrainStuck`, deliberately —
        /// that timer is started by the deadline one, so arming the
        /// watchdog there would make it depend on the very delivery it is
        /// the backstop for.
        ///
        /// Only when a deadline is configured. A zero `drain_deadline_ms`
        /// is "no cap" (§5): the operator asked for a drain that waits for
        /// the last connection however long it takes, and killing that
        /// process after a bound it never named would be this proxy
        /// overruling a configuration rather than backstopping it. Whoever
        /// declined the cap owns the SIGKILL, which is #220's lesson in
        /// the other direction.
        fn armDrainWatchdog(server: *Self) void {
            assert(server.draining);
            assert(server.config.drain_deadline_ms != 0);
            const deadline_ns = @as(u64, server.config.drain_deadline_ms) *
                std.time.ns_per_ms;
            server.io.alarmStart(
                deadline_ns + drain_stuck_grace_ns + drain_watchdog_margin_ns,
                drain_watchdog_exit_code,
                .drain_stalled,
            );
        }

        /// How long past the point `onDrainStuck` would have reported the
        /// watchdog waits, so a live loop always gets to say the useful
        /// thing first. Generous because the two answers are not equal: a
        /// named plane and its armed ops is worth waiting for, and this
        /// line can only ever say that nobody said anything.
        const drain_watchdog_margin_ns: u64 = 5 * std.time.ns_per_s;

        /// Distinct from `drain_stuck_exit_code` because the two describe
        /// different failures, and an operator reading a status without
        /// output has only this to go on: 4 means the drain could not
        /// finish and the process said which plane held it, 5 means the
        /// loop stopped answering and nothing could be said at all.
        pub const drain_watchdog_exit_code: u8 = 5;

        /// How long after the drain deadline a teardown gets to finish
        /// before it is called stuck. Generous against the work it covers —
        /// every torn-down connection has only its armed ops to deliver, no
        /// I/O it could still be waiting on a peer for — so reaching this is
        /// a defect rather than a slow machine.
        const drain_stuck_grace_ns: u64 = 5 * std.time.ns_per_s;

        /// Distinct from every ordinary exit so a supervisor can tell "the
        /// drain failed" from "the config was bad" without parsing output.
        pub const drain_stuck_exit_code: u8 = 4;

        /// Which of the planes a drain waits on had finished when its grace
        /// ran out (`onDrainStuck`).
        const DrainPlanes = struct {
            conns: bool,
            admin: bool,
            access_log: bool,
            health: bool,
            origins: bool,
            listeners: bool,
        };

        /// Every listener's accept has delivered since `beginDrain`
        /// cancelled it: the plane `maybeStopAfterDrain` waits on first.
        pub fn listenersDone(server: *const Self) bool {
            assert(server.listeners_count <= server.listeners.len);
            for (server.listeners[0..server.listeners_count]) |*state| {
                if (state.accepting) return false;
            }
            return true;
        }

        /// The drain could not finish. Say what it is waiting on and stop.
        ///
        /// Exiting rather than force-releasing: a slot with an armed op is
        /// still referenced by that op, and releasing it is precisely the
        /// corruption the generation counter exists to catch (§5). The
        /// honest move is to report and go, with a status that says the
        /// drain failed — an operator's process manager gets an answer
        /// instead of a hang, and the report names the connection and the
        /// ops it is stuck on rather than leaving it to be guessed.
        fn onDrainStuck(server: *Self, result: Io.TimerError!void) void {
            assert(server.draining);
            result catch unreachable;
            // The ordinary case: everything finished inside the grace and
            // the loop is already stopping. Ask every question
            // `maybeStopAfterDrain` does, not just the first — asking only
            // about conn slots is how the first version of this reported
            // "nothing stuck" while the admin plane held an armed accept
            // that would never be delivered (#203), and asking all but the
            // origins is how a later one stayed silent while an HTTP/2
            // origin connection held the drain, leaving the watchdog to say
            // only that the loop had stopped.
            const conns_done = server.conns.isFullyReleased();
            const admin_done = server.admin.isQuiescent();
            const log_done = server.access_log.isQuiescent();
            // The resolver (#481) is a background plane as the prober is,
            // and is reported with it.
            const health_done = server.health.isQuiescent() and server.resolver.isQuiescent();
            // The connections the proxy holds toward origins and over
            // QUIC (#275, #449), which outlive the listeners' sockets.
            // QUIC's endpoints are asked, as `maybeStopAfterDrain` asks
            // them, only once every connection is gone: before that the
            // conns plane is what is stuck, and closing them is its due.
            // So "done" here can mean "not yet askable": the conns plane
            // then reads STUCK, which is the report that matters.
            const quic_done = !conns_done or !server.h3_slots.isFullyReleased() or server.quicEndpointsClosed();
            const origins_done = server.h2_origins.isFullyReleased() and quic_done;
            // A listener's accept the drain cancelled and the kernel never
            // delivered (#509).
            const listeners_done = server.listenersDone();
            if (conns_done and admin_done and log_done and health_done and origins_done and listeners_done) return;
            // The forensics are for an operator reading the last thing
            // this process will ever say. A gate that provokes this path
            // on purpose wants none of them: stderr from a passing step
            // makes the build runner print "failed command" under a build
            // that exited zero, which costs a reader more than the lines
            // are worth. What the gate asserts is the part with teeth —
            // that the give-up happened, with the code that names it, and
            // that the plane it blames is the one that is actually stuck.
            if (server.io.wantsOperatorDump()) {
                server.reportStuckDrain(.{
                    .conns = conns_done,
                    .admin = admin_done,
                    .access_log = log_done,
                    .health = health_done,
                    .origins = origins_done,
                    .listeners = listeners_done,
                });
            }
            // Through the seam, not `std.process.exit`: a raw exit here
            // would be a syscall outside `src/io/` (§4), and — the reason
            // that matters — it would make this the one branch no gate
            // could ever enter, since taking the exit takes the test
            // process with it.
            server.io.abort(drain_stuck_exit_code);
        }

        /// What an operator gets from a process that is about to stop
        /// existing: which of the six planes never finished, what every
        /// still-held connection slot was waiting on, and the counters.
        /// Split from the decision above so that decision stays readable,
        /// and because a gate provoking this path wants the give-up
        /// without the forensics (`wantsOperatorDump`).
        fn reportStuckDrain(server: *const Self, done: DrainPlanes) void {
            assert(!(done.conns and done.admin and done.access_log and done.health and done.origins and done.listeners));
            std.debug.print(
                "zoxy: drain did not finish {d}s after its deadline (#203). " ++
                    "conns={s} admin={s} access_log={s} health={s} origins={s} listeners={s}\n",
                .{
                    drain_stuck_grace_ns / std.time.ns_per_s,
                    if (done.conns) "done" else "STUCK",
                    if (done.admin) "done" else "STUCK",
                    if (done.access_log) "done" else "STUCK",
                    if (done.health) "done" else "STUCK",
                    if (done.origins) "done" else "STUCK",
                    if (done.listeners) "done" else "STUCK",
                },
            );
            for (server.conns.slots, 0..) |*conn, index| {
                if (!server.conns.isAcquired(conn)) continue;
                std.debug.print(
                    "  slot {d}: state={t} armed={d} " ++
                        "(c2u={} u2c={} connect={} connect_cancel={} " ++
                        "deadline={} deadline_cancel={}) tls={}\n",
                    .{
                        index,
                        conn.state,
                        conn.armedCount() + conn.stream.armedCount(),
                        conn.stream.armed.data_client_to_upstream,
                        conn.stream.armed.data_upstream_to_client,
                        conn.stream.armed.connect,
                        conn.stream.armed.connect_cancel,
                        conn.armed.deadline,
                        conn.armed.deadline_cancel,
                        conn.tls != null,
                    },
                );
            }
            server.dumpMetrics();
        }

        fn onSignal(server: *Self, signal: Io.Signal) void {
            switch (signal) {
                .terminate => server.beginDrain(),
                .reopen_log => server.access_log.requestReopen(),
            }
        }

        /// The §8 exit tally: the exact exposition the scrape serves —
        /// counters then the labeled breakdown — through the same two
        /// renderers, so the dump and the endpoint can never disagree on
        /// the wire format. Staged in the arena buffer sized for both at
        /// init; one print, so the two halves cannot interleave with
        /// other stderr writers.
        ///
        /// Blocking, and that is now a property of *where it runs* rather
        /// than a hazard (#310). SIGUSR1 used to call it from a live loop,
        /// which is what #310 was — a dump that reached 1.6 MB on a stderr
        /// pipe parked the whole proxy in one `writev`. The signal no
        /// longer carries this; `/metrics` does, framed as a response and
        /// non-blocking.
        ///
        /// The two callers left are both past the point a stall can cost
        /// anything, for two *different* reasons:
        ///
        ///   - `zoxy.App` prints the final tally after `run` has returned, so
        ///     there is no loop to park and no op that could complete.
        ///   - `reportStuckDrain` runs immediately before an unconditional
        ///     `abort`: the process is already committed to a hard exit,
        ///     so there is no serving left to delay. And a stall there is
        ///     bounded rather than open-ended — the alarm watchdog
        ///     (`armDrainWatchdog`) is not an op the loop delivers, so it
        ///     fires through a blocked `writev` and ends the process.
        ///     Deliberately *not* the argument that the loop has stopped
        ///     delivering: `onDrainStuck` is itself a timer completion the
        ///     loop delivered, which is the whole reason the alarm exists
        ///     beside it (#226).
        ///
        /// Called *once* per process either way, which is what keeps the
        /// output honest: Prometheus exposition is a snapshot, so two of
        /// them concatenated repeat every series and parse as neither.
        pub fn dumpMetrics(server: *const Self) void {
            assert(server.dump_buffer.len == server.expositionBytesMax());
            std.debug.print("{s}", .{server.renderExposition(server.dump_buffer)});
        }

        /// The whole exposition, zero-alloc into `buffer` (§5): the
        /// counters and gauges, the #179 labeled breakdown, then the
        /// build's own series (#435). The scrape and the exit tally both
        /// render through here, so they cannot disagree on the wire
        /// format. The gauges and the labeled live views are sampled now.
        pub fn renderExposition(server: *const Self, buffer: []u8) []const u8 {
            assert(buffer.len >= server.expositionBytesMax());
            const snapshot = server.gauges();
            const text = server.counters.render(&snapshot, buffer);
            const views = server.labeledViews();
            const labeled = server.labeled.render(&views, buffer[text.len..]);
            const own = server.extension_metrics.render(buffer[text.len + labeled.len ..]);
            const total = text.len + labeled.len + own.len;
            assert(total <= server.expositionBytesMax());
            return buffer[0..total];
        }

        /// `renderExposition`'s exact bound for this server.
        pub fn expositionBytesMax(server: *const Self) usize {
            return counters_module.Counters.render_bytes_max +
                server.labeled.render_bytes_max +
                server.extension_metrics.render_bytes_max;
        }

        /// The live views the labeled gauges read at render time (§8,
        /// #179): the same load view the balancer picks through and the
        /// same mask the prober owns — borrowed at the moment of the
        /// scrape, so a labeled level can never drift from the truth its
        /// owner holds.
        pub fn labeledViews(server: *const Self) counters_module.Labeled.LiveViews {
            return .{
                .load = server.endpointLoad(),
                .healthy = server.health.healthy,
            };
        }

        pub fn maybeStopAfterDrain(server: *Self) void {
            if (!server.draining) return;
            if (!server.conns.isFullyReleased()) return;
            // Nor while a listener's accept is still owed: `beginDrain`'s
            // cancel races it, and one that wins delivers a connection the
            // drain sheds (`onAccept`). Stopping first would leave that
            // socket open and its listener unclosed (#509, found by zev's
            // simulator, whose cancels land a delay after they are asked).
            if (!server.listenersDone()) return;
            // The QUIC endpoints outlive their listeners' sockets, since the
            // connections on them need them to finish (#449): each closes
            // once the last of those is gone, and the loop stops once its
            // last op is in.
            if (!server.quicEndpointsClosed()) return;
            // An in-flight scrape holds no pool slot but does hold an armed
            // op and the admin fd; the loop must not stop until it drains.
            if (!server.admin.isQuiescent()) return;
            // Nor until the access log has flushed: the lines describing
            // the drain are the ones an operator is most likely to be
            // reading, and stopping the loop over an armed sink write
            // would lose exactly those (§8).
            if (!server.access_log.isQuiescent()) return;
            // Same rule for the prober's armed ops (§8), and the
            // resolver's (#481).
            if (!server.health.isQuiescent()) return;
            if (!server.resolver.isQuiescent()) return;
            // And for the HTTP/2 origin connections (§7): each ends once its
            // last exchange has, and its GOAWAY and close take ops of their own.
            if (!server.h2_origins.isFullyReleased()) return;
            // Every stream released ahead of the conn that owned it
            // (#274, `continueTeardown`), and the check above says every
            // conn is gone — so an outstanding stream here is the split's
            // own leak, one layer below the one this enumeration was
            // written for.
            assert(server.streams.isFullyReleased());
            assert(server.relay_buffers.isFullyReleased());
            // A tunnel holds its buffer for its connection's life (#180),
            // and every connection is gone. Stated for the §9 leak
            // invariant: a pool added to the server but not to this
            // enumeration is a leak nothing would report.
            assert(server.tunnel_buffers.isFullyReleased());
            // beginDrain reaped every parked slot synchronously and no
            // conn is left to lease one, so the pool must be empty.
            assert(server.upstreams.isFullyReleased());
            // Every conn released its ring buffer on the way out, so the
            // in-use count the server owns must have followed to zero —
            // and every released or parked upstream let go of its head.
            assert(server.head_buffers_in_use == 0);
            assert(server.upstream_head_buffers.isFullyReleased());
            // Every HTTP/2 session and multiplexed stream went back with
            // the connection that held it (#275, #449); stated for the
            // tunnel pool's reason above.
            assert(server.h2_sessions.isFullyReleased());
            assert(server.shared_streams.isFullyReleased());
            assert(server.stream_head_buffers.isFullyReleased());
            assert(server.h2_origin_staging.isFullyReleased());
            // The drain finished, so the watchdog has nothing left to
            // watch. Unconditional: `alarmCancel` on an unarmed alarm is
            // a no-op on both sides of the seam, and the alternative is
            // this line asking the same question `armDrainWatchdog` did
            // and getting a different answer after a config reload.
            server.io.alarmCancel();
            server.io.stop();
        }

        /// Reap parked upstream connections: all of them (drain), or only
        /// those past their stored idle deadline (the sweep). Bounded by
        /// the pool capacity; closes are synchronous — a parked slot has
        /// no armed op (§5), so unpark + close + release is one step.
        fn reapParked(server: *Self, reap_all: bool) void {
            const now = server.io.nowNs();
            for (server.upstreams.slot_pool.slots) |*upstream| {
                if (!server.upstreams.slot_pool.isAcquired(upstream)) continue;
                if (!upstream.parked) continue;
                if (!reap_all and upstream.deadline_ns > now) continue;
                server.upstreams.unpark(upstream);
                server.io.closeNow(upstream.socket);
                server.releaseUpstream(upstream);
                if (!reap_all) {
                    server.counters.increment("upstream_idle_reaped");
                }
            }
        }

        /// Arm the sweep if anything is parked and it is not ticking; the
        /// half-interval keeps worst-case parked overstay under 1.5x the
        /// idle timeout. The §8 pressure bias shortens the interval
        /// lazily, at the next re-arm — an already-ticking sweep is never
        /// touched, the same never-move-earlier rule as every timer (§4).
        pub fn ensureUpstreamSweep(server: *Self) void {
            if (server.upstream_sweep_armed) return;
            if (server.upstreams.idle_count == 0) return;
            server.upstream_sweep_armed = true;
            const interval_ms = @max(server.parkedTimeoutMs() / 2, 1);
            server.io.timerStart(
                &server.upstream_sweep_completion,
                @as(u64, interval_ms) * std.time.ns_per_ms,
                Self,
                server,
                onUpstreamSweep,
            );
        }

        fn onUpstreamSweep(server: *Self, result: Io.TimerError!void) void {
            assert(server.upstream_sweep_armed);
            server.upstream_sweep_armed = false;
            // Nothing ever cancels the sweep timer.
            result catch unreachable;
            server.reapParked(false);
            server.ensureUpstreamSweep();
        }

        /// Every L4 endpoint charge has been released (§7). A scan, not a
        /// running total: a second counter would be one more thing that
        /// can disagree with the table it summarises, and this is asked
        /// only at the idle checks, never on the serving path.
        pub fn l4Released(server: *const Self) bool {
            for (server.l4_inflight) |count| {
                if (count != 0) return false;
            }
            // And no #393 retry permit outlived its dial: a leaked one
            // would shrink the cluster's budget for the process's life.
            for (server.retry_dials) |count| {
                if (count != 0) return false;
            }
            return true;
        }

        /// The simulator's leak invariant (§9). The admin conn holds no
        /// pool slot, but a leaked armed op or an open admin fd is a leak
        /// all the same, so its quiescence is part of "idle" — and so is
        /// an endpoint left carrying a charge for a connection that ended.
        pub fn isIdle(server: *const Self) bool {
            // Every #234 claim is a stream's, so released stream pools and
            // an outstanding claim contradict each other — and a leaked
            // one would silently freeze the `Date`. Asserted here
            // rather than merely reported, because an idle server with a
            // claim standing is a bug in the release path, not a state a
            // caller should be asked to handle.
            if (server.streams.isFullyReleased() and server.shared_streams.isFullyReleased()) {
                assert(server.static_sends_inflight == 0);
            }
            return server.l4Released() and
                server.conns.isFullyReleased() and
                // Both pools drain to zero, which is the #274 half of
                // this invariant: a stream leaked without its connection
                // is exactly the bug the split makes possible.
                server.streams.isFullyReleased() and
                server.relay_buffers.isFullyReleased() and
                server.tunnel_buffers.isFullyReleased() and
                server.upstreams.isFullyReleased() and
                server.upstream_head_buffers.isFullyReleased() and
                server.h2_sessions.isFullyReleased() and
                server.shared_streams.isFullyReleased() and
                server.stream_head_buffers.isFullyReleased() and
                server.h2_origins.isFullyReleased() and
                server.h2_origin_staging.isFullyReleased() and
                server.head_buffers_in_use == 0 and
                // #437: a slot is a stream's from `begin` until its
                // `consulted` returns, so an idle server holds none — and
                // a leaked one would read only as a later consult's
                // `slots_exhausted`, never as a leak.
                server.consult_slots.busyCount() == 0 and
                server.admin.isQuiescent() and
                server.access_log.isQuiescent() and
                server.health.isQuiescent() and
                server.resolver.isQuiescent();
        }

        pub fn activeCount(server: *const Self) u32 {
            return server.conns.acquired_count;
        }

        /// Counter reconciliation (§8/§9) supplying the in-flight term
        /// from the pool the server owns, so no caller has to guess it —
        /// holds mid-scenario, not only when idle. The labeled partition
        /// identities (#179) ride along: every labeled family must sum
        /// to the process total it breaks down, under every seed the
        /// simulator runs this on.
        pub fn reconcile(server: *const Self) bool {
            server.labeled.reconciles(&server.counters);
            server.resolver.reconciles(&server.counters);
            return server.counters.reconcile(server.activeCount());
        }

        fn armAccept(server: *Self, state: *ListenerState) void {
            assert(!state.accepting);
            assert(!server.draining);
            state.accepting = true;
            server.io.accept(
                state.listener,
                &state.accept_completion,
                ListenerState,
                state,
                onAccept,
            );
        }

        /// The accept gate (§8): re-arm before admitting — accept never
        /// pauses; exhaustion sheds the new socket, never the accept.
        fn onAccept(state: *ListenerState, result: Io.AcceptError!IoType.Socket) void {
            const server = state.server;
            assert(state.accepting);
            state.accepting = false;
            const client_socket = result catch |err| {
                if (err == error.Canceled) {
                    assert(server.draining);
                    // The drain may have been waiting on this accept alone.
                    server.maybeStopAfterDrain();
                    return;
                }
                // Kernel pressure (ENFILE-class): the failed connection
                // stays in the backlog, so an immediate re-arm completes
                // instantly with the same error — a tight spin starving
                // the loop. Back off through a short timer instead; the
                // shed ladder never engages here because there is no
                // socket to shed (§8).
                server.witnessKernelPressure(.accept, err);
                if (!server.draining) {
                    server.io.timerStart(
                        &state.retry_completion,
                        @as(u64, constants.accept_retry_delay_ms) * std.time.ns_per_ms,
                        ListenerState,
                        state,
                        onAcceptRetry,
                    );
                } else {
                    server.maybeStopAfterDrain();
                }
                return;
            };
            server.counters.increment("accepted");
            if (server.draining) {
                // An accept completion can already be in flight when the
                // drain begins; it is shed, not served.
                server.witnessShed("shed_draining");
                shed.closeQuietly(IoType, server.io, client_socket);
                server.maybeStopAfterDrain();
                return;
            }
            server.armAccept(state);
            server.admit(state, client_socket);
        }

        fn onAcceptRetry(state: *ListenerState, result: Io.TimerError!void) void {
            const server = state.server;
            // Nothing ever cancels the retry timer; a drain begun while it
            // was pending is handled by not re-arming below.
            result catch return;
            assert(!state.accepting);
            if (!server.draining) {
                server.armAccept(state);
            }
        }

        /// The admission fork (§6, §7): every protocol shares the accept
        /// gate, the conn slot, the deadline, and teardown. They diverge in
        /// exactly two places, and this is the first — what a protocol must
        /// already hold to be admitted at all. An L4 connection relays for
        /// its whole life, so a missing relay buffer is an admission-time
        /// shed (§8), counted before `admitted`; an idle L7 connection
        /// holds a slot only — its head buffer binds at the first byte,
        /// its relay buffer per body leg (§5). The second divergence is
        /// `startProtocol`.
        fn admit(server: *Self, state: *ListenerState, client_socket: IoType.Socket) void {
            assert(!server.draining);
            const conn = server.admitConn(client_socket) orelse return;
            const buffer: ?*relay.RelayBuffer = switch (state.protocol) {
                .l4 => server.acquireRelayBuffer() orelse {
                    server.abortAdmission(conn, client_socket, "shed_relay_buffers");
                    return;
                },
                .http => null,
            };
            // The engine before the tail, so a shed here is an admission
            // rung like the relay buffer's above and never counts
            // `admitted` (§8, §9). Acquired at admission rather than at
            // the handshake's first byte because that is where a shed can
            // still be one — past `finishAdmission` the connection is in
            // the gate identity and the answer would have to be a teardown.
            const tls: ?TlsAdmission = if (state.credentials != null)
                server.acquireTlsAdmission(state, conn, client_socket, buffer) orelse return
            else
                null;
            const engine: ?*TlsEngine = if (tls) |held| held.engine else null;
            server.finishAdmission(conn, client_socket, buffer, engine, state);
            // After `prepare`, which clears it: the session the offer the
            // engine makes is a promise of, if it makes one.
            if (tls) |held| conn.h2 = held.h2;
            // #425: a listener that takes a PROXY header knows its client
            // once the header is read, and asks its policies then.
            if (state.proxy_protocol == null) {
                if (!server.admittedByPolicies(conn)) return;
            }
            if (state.proxy_protocol != null) {
                // The loader rejects the block on an http listener, so a
                // non-null here can only be an l4 one (#142).
                assert(state.protocol == .l4);
                server.startProxyHeaderPhase(conn);
            } else if (conn.tls != null) {
                server.startTlsPhase(conn);
            } else if (state.sni_routes.len >= 1) {
                // The config refuses this beside `tls`, so reaching here
                // means the hello is still in the client's hands (#298).
                assert(state.protocol == .l4);
                server.startSniPeekPhase(conn);
            } else {
                server.startProtocol(conn, state.protocol);
            }
        }

        /// What a terminating listener holds a connection to before the
        /// handshake: its engine, and the HTTP/2 session the engine's offer
        /// promises, when it offers `h2` (#275).
        const TlsAdmission = struct { engine: *TlsEngine, h2: ?*H2Slot };

        /// The engine, offering `h2` only with a session reserved to speak
        /// it — so a handshake that selects it can never find the pool
        /// empty, and a client that could not have been served HTTP/2 is
        /// offered HTTP/1.1 instead, in the handshake, rather than turned
        /// away after it (#275). The reservation goes back at the handshake's
        /// end if the client chose otherwise. Null when the engine could
        /// not be had: the admission is shed, and what it held released.
        fn acquireTlsAdmission(
            server: *Self,
            state: *const ListenerState,
            conn: *ConnType,
            client_socket: IoType.Socket,
            buffer: ?*relay.RelayBuffer,
        ) ?TlsAdmission {
            const credentials = state.credentials.?;
            const h2: ?*H2Slot = if (state.alpn_h2) server.acquireH2Session() else null;
            assert(h2 == null or state.alpn_h2);
            // A listener offering HTTP/2 alone has no HTTP/1.1 to fall back
            // to: with no session free it sheds here, before a handshake is
            // spent on a client it could not serve (#275) — an admission
            // rung like the engine's below, and counted the same way.
            if (state.alpn_h2 and h2 == null and state.alpn_fallback.len == 0) {
                if (buffer) |acquired| server.releaseRelayBuffer(acquired);
                server.abortAdmission(conn, client_socket, "shed_h2_sessions");
                return null;
            }
            const offer = if (h2 != null) state.alpn_protocols else state.alpn_fallback;
            assert(offer.len <= config_module.alpn.protocols_max);
            const engine = server.acquireTlsEngine(credentials, state.certificates, offer, state.key_exchange_groups, state.client_ca) catch |err| {
                // The two causes want opposite answers from an operator —
                // provision more engines, or size the libcrypto heap — so
                // they keep separate rungs (§8). These are the first rungs
                // that fire with something already in hand — every earlier
                // one aborts because it could not get what it needed, so
                // `abortAdmission` has never had anything to give back.
                // Returning it here rather than teaching that function
                // about buffers and sessions keeps the ordering visible:
                // acquire, then acquire, then release what the failed
                // step's predecessors took.
                if (h2) |slot| server.releaseH2Session(slot);
                if (buffer) |acquired| server.releaseRelayBuffer(acquired);
                // Two calls rather than a switch on the rung name:
                // `abortAdmission` takes it comptime, which is what makes
                // `witnessShed` check the `shed_` prefix that puts a rung
                // in the reconcile identity (§9).
                switch (err) {
                    error.EnginesExhausted => server.abortAdmission(
                        conn,
                        client_socket,
                        "shed_tls_engines",
                    ),
                    error.CryptoUnavailable => server.abortAdmission(
                        conn,
                        client_socket,
                        "shed_tls_crypto",
                    ),
                }
                return null;
            };
            return .{ .engine = engine, .h2 = h2 };
        }

        /// The state a protocol's connection starts serving in, in one
        /// place so nothing else carries the mapping.
        fn entryState(protocol: config_module.Config.Listener.Protocol) ConnType.State {
            return switch (protocol) {
                .l4 => .connecting,
                .http => .l7,
            };
        }

        /// The first deadline that connection runs under: an L4 connection
        /// is dialing, so it gets the connect budget (§8); an L7 one has
        /// said nothing yet, so it gets the *idle* window.
        ///
        /// Not the head budget, and the distinction is #235's: a connection
        /// that has connected and not spoken is quiet, not slow, and
        /// bounding it as a slowloris would reap the honest client that
        /// opened early. The slowloris clock starts where the head proves
        /// to be *fragmented* — `installHeadBudget`, on the first parse
        /// that returns Incomplete — and narrows this to the head budget
        /// or this same window, whichever is tighter. A client mid-sentence
        /// meets that or `limits.head_buffer_bytes`, whichever comes first
        /// (§7); a head that arrived whole never needed either.
        fn entryTimeoutMs(
            server: *const Self,
            protocol: config_module.Config.Listener.Protocol,
        ) u32 {
            return switch (protocol) {
                .l4 => server.config.connect_timeout_ms,
                .http => server.idleTimeoutMs(),
            };
        }

        /// Start a protocol on an admitted connection: its serving state,
        /// its first deadline, and its first op. Split from the admission
        /// tail so it is callable from either side of the fork — at
        /// admission for a fresh connection, and by any phase that runs
        /// *ahead* of the protocol and hands a live connection over when it
        /// finishes. TLS termination is the reason (§4): it is orthogonal
        /// to l4/http, so the protocol fork happens after the handshake
        /// rather than at accept.
        ///
        /// It takes the protocol as an argument rather than reading it off
        /// the slot deliberately: a field with one writer and one reader
        /// would be state kept for the caller's convenience (§1), and
        /// every caller knows the protocol without asking: admission, and
        /// the hand-over of each receive phase that can precede it — the
        /// PROXY header (#142), the TLS handshake (#125) and the SNI peek
        /// (#298).
        ///
        /// The state and deadline stores are idempotent at admission — the
        /// tail below set exactly these values from the same protocol, and
        /// `admit` reaches here through one synchronous chain, so the clock
        /// and the pressure flags `entryTimeoutMs` reads cannot have moved
        /// between the two writes — and they are load-bearing for a
        /// hand-over, which arrives in whatever state its phase ran in.
        /// Keeping them here is what makes every caller a single call.
        ///
        /// No `!draining` assert, deliberately: admission's path asserts
        /// it at `admit`, but a hand-over may legally complete mid-drain —
        /// an admitted connection finishing its work is exactly what the
        /// drain waits for (§8), so the phase proceeds to the dial and the
        /// drain timer bounds it like any other straggler.
        fn startProtocol(
            server: *Self,
            conn: *ConnType,
            protocol: config_module.Config.Listener.Protocol,
        ) void {
            assert(!conn.isTearingDown());
            // The one timer this connection ever arms is already armed
            // (§4: a state transition only ever *stores* a new deadline).
            assert(conn.armed.deadline);
            conn.enter(entryState(protocol));
            server.storeDeadline(conn, server.entryTimeoutMs(protocol));
            switch (protocol) {
                .l4 => {
                    // A recv must always have a buffer posted (§6).
                    assert(conn.stream.relay_buffer != null);
                    server.armConnect(conn, conn.stream.cluster_index);
                },
                .http => {
                    // An idle L7 connection holds no relay buffer (§5).
                    assert(conn.stream.relay_buffer == null);
                    Proxy.start(server, conn.stream);
                },
            }
        }

        /// Bind every QUIC binding's UDP socket and begin receiving (#449),
        /// once the packet-protection contexts exist: libcrypto's, made once
        /// for the process (`QuicCrypto`) on the heap the engines use.
        fn openQuicEndpoints(server: *Self) Io.ListenError!void {
            if (server.quic_endpoints.len == 0) return;
            if (!QuicCrypto.initialized()) QuicCrypto.init() catch return error.Unexpected;
            var next: u16 = 0;
            for (server.config.listeners, 0..) |*listener, index| {
                const quic = listener.quic orelse continue;
                try server.quic_endpoints[next].open(server, next, @intCast(index), quic.bind_address);
                next += 1;
            }
            assert(next == server.quic_endpoints.len);
            assert(QuicCrypto.initialized());
        }

        /// Whether the QUIC pool is full enough that a new connection is
        /// Retried before it is admitted (RFC 9000 §8.1.2).
        pub fn quicUnderPressure(server: *const Self) bool {
            const capacity: u64 = server.h3_slots.capacity();
            const held: u64 = server.h3_slots.acquired_count;
            assert(held <= capacity);
            return held * 8 >= capacity * constants.quic_retry_watermark_eighths;
        }

        /// What a QUIC connection is admitted from: its first Initial's
        /// Destination Connection ID, a Retry's vouched-for original if
        /// there was one, and where it came from.
        pub const QuicInitial = struct {
            destination: H3Connection.ConnectionId,
            retry: ?H3Connection.Quic.Retried,
            peer: std.Io.net.IpAddress,
        };

        /// Why a first Initial was not admitted, which decides what it is
        /// answered with (`QuicEndpoint.admit`).
        pub const QuicAdmitError = error{
            /// No room: a conn slot, an HTTP/3 slot, a TLS engine or
            /// libcrypto's heap. Refused with CONNECTION_REFUSED (#454).
            Shed,
            /// Turned away for what it is — a Retry token it cannot hold,
            /// or a connection policy — and left unanswered.
            Declined,
        };

        /// A QUIC connection admitted from its first Initial (#449): a conn
        /// slot and its stream, an HTTP/3 slot begun in place with an ID
        /// minted for it, an engine from its listener's credentials carrying
        /// the slot's transport parameters, and its listener's tables. An
        /// error is a rung shed or a refusal, counted, with everything taken
        /// given back. Outside the accept gate's identity — no socket was
        /// accepted — and inside the flow's: admitted, and completed when it
        /// goes.
        pub fn admitQuic(server: *Self, endpoint: *const QuicEndpoint, initial: *const QuicInitial) QuicAdmitError!*ConnType {
            assert(!server.draining);
            const conn = server.conns.acquire() orelse {
                server.counters.increment("h3_shed_connections");
                return error.Shed;
            };
            conn.stream = server.admitStream(conn);
            server.updateConnPressure();
            const slot = server.h3_slots.acquire() orelse {
                server.releaseConn(conn);
                server.counters.increment("h3_shed_connections");
                return error.Shed;
            };
            const engine = server.beginQuicSlot(endpoint, slot, initial) catch |err| {
                server.h3_slots.release(slot);
                server.releaseConn(conn);
                return err;
            };
            const state = &server.listeners[endpoint.listener_index];
            conn.prepare(server, null, engine, .l7, .http, initial.peer);
            server.installListenerState(conn, null, state);
            conn.h3 = slot;
            server.h3_owners[server.h3_slots.indexOf(slot)] = conn;
            server.counters.increment("h3_admitted");
            server.storeDeadline(conn, server.idleTimeoutMs());
            server.armDeadline(conn);
            assert(conn.armed.deadline);
            // The listener's connection policies, as every connection it
            // admits meets them, before its handshake (#425). A refusal
            // has begun the teardown; its Initial goes unanswered.
            if (!server.admittedByPolicies(conn)) return error.Declined;
            return conn;
        }

        /// The slot begun from the Initial under an ID minted for it — its
        /// pool index, then four random octets, so the ID names the slot —
        /// and the engine that will run its handshake; an error is a
        /// counted rung, nothing of either left held.
        fn beginQuicSlot(
            server: *Self,
            endpoint: *const QuicEndpoint,
            slot: *H3Slot,
            initial: *const QuicInitial,
        ) QuicAdmitError!*TlsEngine {
            var octets: [constants.h3_connection_id_bytes]u8 = undefined;
            std.mem.writeInt(u32, octets[0..4], server.h3_slots.indexOf(slot), .big);
            server.io.fillRandom(octets[4..]);
            const source = H3Connection.ConnectionId.init(&octets) catch unreachable; // Eight octets.
            slot.begin(&.{
                .initial_destination = initial.destination,
                .source = source,
                .retry = initial.retry,
                .idle_timeout_ms = server.idleTimeoutMs(),
                .stateless_reset_token = endpoint.resetToken(&source),
                .endpoint_index = endpoint.index,
                .peer = initial.peer,
            }) catch {
                // A Retry token naming the ID the client uses now, which no
                // token this side minted does.
                server.counters.increment("h3_tokens_refused");
                return error.Declined;
            };
            const state = &server.listeners[endpoint.listener_index];
            assert(state.credentials != null); // A QUIC binding requires `tls`.
            const engine = server.acquireQuicEngine(state, slot.transportParameters()) catch |err| {
                switch (err) {
                    error.EnginesExhausted => server.counters.increment("h3_shed_tls_engines"),
                    error.CryptoUnavailable => server.counters.increment("h3_shed_tls_crypto"),
                }
                return error.Shed;
            };
            assert(engine.isQuic());
            return engine;
        }

        /// The connection's HTTP/3 slot back (#449), its place in its
        /// endpoint's send queue given up.
        fn releaseH3(server: *Self, conn: *ConnType) void {
            const slot = conn.h3 orelse return;
            assert(conn.h2_streams == null);
            QuicEndpoint.forget(server, conn);
            const index = server.h3_slots.indexOf(slot);
            assert(server.h3_owners[index] == conn);
            server.h3_owners[index] = null;
            server.h3_slots.release(slot);
            conn.h3 = null;
        }

        /// The shared conn-slot rung (§8): both protocols shed the same
        /// way when slots run out, so the rung lives in one place.
        fn admitConn(server: *Self, client_socket: IoType.Socket) ?*ConnType {
            assert(!server.draining);
            const conn = server.conns.acquire() orelse {
                server.witnessShed("shed_conn_slots");
                shed.closeWithRst(IoType, server.io, client_socket);
                return null;
            };
            // The pair is taken together, not at the admission tail, and
            // that is what makes the 1:1 claim structural rather than a
            // property of one code path: every route that gives a conn
            // slot back gives its stream back with it, including the §8
            // rungs that abort before `finishAdmission` ever runs. Taken
            // apart, those rungs would release a slot whose stream
            // pointer was never set — and `releaseConn`'s own #234
            // backstop reads through it.
            conn.stream = server.admitStream(conn);
            server.updateConnPressure();
            return conn;
        }

        /// Witness one admission-gate shed: a connection the kernel handed us
        /// that never became `admitted`. The name is checked here because
        /// `reconcile` sums the gate identity by exactly this prefix (§9), so
        /// naming a rung is what puts it in the sum — one door for every rung,
        /// rather than the rule holding only where someone remembered it.
        fn witnessShed(server: *Self, comptime rung: []const u8) void {
            comptime assert(std.mem.startsWith(u8, rung, "shed_"));
            server.counters.increment(rung);
        }

        /// Undo an admission that cannot proceed: a connection already
        /// holding a conn slot whose protocol could not get the rest of what
        /// it needs (§8). Every rung past the slot itself ends the same three
        /// ways — return the slot with its pressure re-derived (§5), witness
        /// the rung, close the socket — and none of them ever counted
        /// `admitted`, which is what keeps the reconcile identity exact (§9).
        ///
        /// One call rather than three lines because of the pressure update:
        /// only its engage crossing carries a counter (§8), so a release that
        /// omits it leaves the flag engaged over a pool that just shrank with
        /// nothing witnessing that — every idle timeout quietly divides
        /// instead of anything failing.
        ///
        /// The close is a plain FIN, not the conn-slot rung's RST — §8's
        /// table names the RST for the slot rung alone, and `shed.zig` owns
        /// the split; every rung past the slot closes quietly.
        fn abortAdmission(
            server: *Self,
            conn: *ConnType,
            client_socket: IoType.Socket,
            comptime rung: []const u8,
        ) void {
            assert(!server.draining);
            server.releaseConn(conn);
            // Through the one door, so the gate identity's naming rule holds
            // here exactly as it does at the other rungs (§9).
            server.witnessShed(rung);
            shed.closeQuietly(IoType, server.io, client_socket);
        }

        /// What the listener decided, written onto the two slots it was
        /// decided for (§5, §7). Split from `finishAdmission` for the
        /// length limit, and the seam is the one the split of #274 made
        /// natural: the caller owns the connection's *lifecycle* — the
        /// count, the reset, the socket options, the one deadline it
        /// arms — while this owns the values a listener contributes to
        /// the connection and to the exchange starting on it.
        fn installListenerState(
            server: *Self,
            conn: *ConnType,
            buffer: ?*relay.RelayBuffer,
            listener: *const ListenerState,
        ) void {
            // The L7 path routes and filters once the head parses (§7);
            // every connection gets its listener's tables and the protocol
            // decides whether it reads them — an l4 listener resolves to
            // exactly one catch-all route and no filters, so this is one
            // rule rather than a third fork.
            conn.listener_index = listener.listener_index;
            conn.routes = listener.routes;
            conn.sni_routes = listener.sni_routes;
            conn.request_filters = listener.request_filters;
            conn.request_policies = listener.request_policies;
            conn.response_policies = listener.response_policies;
            conn.response_filters = listener.response_filters;
            conn.upgrades = listener.upgrades;
            conn.h2c = listener.h2c;
            conn.max_body_bytes = listener.max_body_bytes;
            conn.keepalive_requests = listener.keepalive_requests;
            conn.forwarded = listener.forwarded;
            conn.proxy_status = listener.proxy_status;
            // The exchange's starting cluster, from the same listener and
            // for the same reason as the tables above — the L7 path
            // overwrites it at routing once the head parses (§7).
            conn.stream.cluster_index = listener.cluster_index;
            // The L4 relay buffer is claimed after the conn slot, so it
            // arrives after the stream that will carry it — installed
            // here rather than threaded through `Stream.prepare`, which
            // ran at acquisition, before this buffer existed.
            //
            // Deliberately *unlike* `engine`, which is a `Conn.prepare`
            // parameter precisely so a reset cannot orphan it. The
            // asymmetry is safe because the two are claimed on opposite
            // sides of that reset: an engine is in hand before `prepare`
            // runs and would be overwritten by it, where this arrives
            // after and has nothing left to overwrite it. Null on the L7
            // path, which acquires one only when a body relay starts (§5).
            conn.stream.relay_buffer = buffer;
            // The #140 captures live in a side table addressed by pool
            // slot, so a slot's bytes outlive the connection that wrote
            // them. Clearing on acquire is what keeps them from being
            // read as this client's: a head that never parses reaches no
            // capture at all, and its line would otherwise report
            // whatever the slot's *previous* occupant sent.
            server.resetLogHeaders(conn.stream);
            // An L4 connection is its own log unit and starts its clocks
            // here — the first point at which a listener has said it is
            // one. An L7 exchange starts only when its first head byte
            // lands, so an idle keep-alive connection reaped without ever
            // being asked anything owes no line. The stamping itself is
            // `beginRequest`'s, called rather than repeated: two copies of
            // "which clock is conditional on what" is exactly the shape
            // that drifted once already (#237).
            if (listener.protocol == .l4) server.beginRequest(conn.stream);
            assert(conn.routes.len >= 1);
            assert(conn.stream.conn == conn);
        }

        /// The shared admission tail (§8 single choke point): counting,
        /// slot prepare, socket options and the one deadline timer this
        /// connection ever arms are identical across protocols — the
        /// protocol only chooses which values go in, through `entryState`
        /// and `entryTimeoutMs`. What a *listener* contributes to the two
        /// slots is `installListenerState`'s, split out for the length
        /// limit.
        fn finishAdmission(
            server: *Self,
            conn: *ConnType,
            client_socket: IoType.Socket,
            buffer: ?*relay.RelayBuffer,
            engine: ?*TlsEngine,
            listener: *const ListenerState,
        ) void {
            assert(!server.draining);
            // Whatever a listener terminates, it terminates for every
            // connection: an engine without a credentialed listener would
            // be one this slot leaks, and a credentialed listener without
            // one would serve ciphertext as if it were a request.
            assert((engine != null) == (listener.credentials != null));
            server.counters.increment("admitted");
            conn.prepare(
                server,
                client_socket,
                engine,
                entryState(listener.protocol),
                listener.protocol,
                // Asked once, here, and kept: at log time the socket may
                // already be closed (§8). A socket file has no peer to
                // ask about (#303), and the seam says so rather than
                // inventing one.
                if (listener.unix_bind)
                    null
                else
                    server.io.peerAddress(client_socket),
            );
            server.disableNagle(client_socket, listener.unix_bind);
            server.installListenerState(conn, buffer, listener);
            server.storeDeadline(conn, server.entryTimeoutMs(listener.protocol));
            server.armDeadline(conn);
            assert(conn.deadline_ns > 0);
            assert(conn.armed.deadline);
        }

        /// L7 body relays acquire their buffer mid-connection (§5), so
        /// the proxy needs the acquire-with-pressure-update pair the L4
        /// admission does inline. Null is the §8 relay-buffer rung.
        pub fn acquireRelayBuffer(server: *Self) ?*relay.RelayBuffer {
            const buffer = server.relay_buffers.acquire() orelse return null;
            server.updateRelayPressure();
            return buffer;
        }

        /// Take a tunnel's relay buffer, or null when the pool is full
        /// (§8: the upgrade is refused up front with a `503`, before the
        /// handshake is forwarded, rather than admitted and torn down
        /// once it is live).
        ///
        /// No pressure recompute, unlike its sibling above, and that is
        /// the difference between a watermark and a wall. The shared
        /// pools bias idle deadlines as they fill, so ordinary traffic
        /// returns buffers sooner; there is nothing equivalent to ask of
        /// a tunnel, whose whole contract is to hold its buffer until the
        /// session ends. The pool's ceiling is the only answer it has.
        pub fn acquireTunnelBuffer(server: *Self) ?*relay.RelayBuffer {
            return server.tunnel_buffers.acquire();
        }

        /// Give one back when the tunnel closes — to the pool it came
        /// from, never the shared one.
        ///
        /// Worth being exact about what enforces that, because it is less
        /// than it looks: the two pools hold the *same* element type, so
        /// a buffer from either type-checks at either release site.
        /// `Pool.indexOf`'s bounds assert does catch a crossed release
        /// today, but only because the two reservations occupy disjoint
        /// arena ranges — a property of allocation order, not of the type
        /// system. So this is a discipline the caller keeps, backed by a
        /// check that happens to hold, rather than a guarantee. Naming it
        /// here because the slice that gives tunnels a lifecycle is the
        /// one that could get it wrong.
        pub fn releaseTunnelBuffer(server: *Self, buffer: *relay.RelayBuffer) void {
            server.tunnel_buffers.release(buffer);
        }

        /// The release pair: an L7 connection going idle on keep-alive
        /// returns its buffer so idle costs a slot + head buffer only (§5).
        pub fn releaseRelayBuffer(server: *Self, buffer: *relay.RelayBuffer) void {
            server.relay_buffers.release(buffer);
            server.updateRelayPressure();
        }

        /// Why a session could not get an engine (§4, §8). Two causes, and
        /// deliberately not one `null`: an operator's response to them
        /// differs completely, and this is the last frame where they are
        /// still distinguishable.
        pub const AcquireEngineError = error{
            /// Every engine is in use. Ordinary backpressure — the §8 wall
            /// `limits.tls_engines` names, answered by shedding, and fixed
            /// by provisioning more if the memory is there.
            EnginesExhausted,
            /// libcrypto could not serve the key derivation. Under the
            /// fixed heap (§4) that means the heap is out, which is a
            /// sizing failure rather than a load one: more engines would
            /// not help, and no amount of shedding frees it.
            CryptoUnavailable,
        };

        /// A listener's #304 client CA as a pointer into the process-lived
        /// config, or null when it asks no client for a certificate.
        fn clientCaOf(
            listener: *const config_module.Config.Listener,
        ) ?*const config_module.Config.Listener.ClientCa {
            const tls = if (listener.tls) |*tls| tls else return null;
            const client_ca = if (tls.client_ca) |*client_ca| client_ca else return null;
            assert(client_ca.anchors.len >= 1);
            return client_ca;
        }

        /// A TLS engine for one session (§4), initialized against the
        /// listener's credentials and this run's key material.
        ///
        /// Key material comes through the Io seam so the simulator's
        /// seeded stream drives it (§9): a handshake is only replayable if
        /// its randomness came from the run's seed, and nothing below this
        /// line could know that. One draw for both seeds — the seam serves
        /// a whole request or panics, so two calls would buy nothing.
        pub fn acquireTlsEngine(
            server: *Self,
            credentials: *const Credentials,
            certificates: []const CertificateChoice,
            alpn_protocols: []const []const u8,
            groups: []const u16,
            client_ca: ?*const config_module.Config.Listener.ClientCa,
        ) AcquireEngineError!*TlsEngine {
            return server.acquireEngine(credentials, certificates, alpn_protocols, groups, client_ca, null);
        }

        /// A QUIC connection's engine (#449): its listener's credentials,
        /// certificates and client CA, in QUIC mode — the handshake at the
        /// message level, `h3` its one protocol, and the connection's
        /// transport parameters carried in its EncryptedExtensions.
        pub fn acquireQuicEngine(
            server: *Self,
            listener: *const ListenerState,
            transport_parameters: []const u8,
        ) AcquireEngineError!*TlsEngine {
            assert(transport_parameters.len >= 1);
            return server.acquireEngine(
                listener.credentials.?,
                listener.certificates,
                &.{},
                listener.key_exchange_groups,
                listener.client_ca,
                .{ .transport_parameters = transport_parameters },
            );
        }

        fn acquireEngine(
            server: *Self,
            credentials: *const Credentials,
            certificates: []const CertificateChoice,
            alpn_protocols: []const []const u8,
            groups: []const u16,
            client_ca: ?*const config_module.Config.Listener.ClientCa,
            quic: ?TlsEngine.Quic,
        ) AcquireEngineError!*TlsEngine {
            assert(credentials.chain.len >= 1);
            assert(groups.len >= 1);
            if (certificates.len > 0) assert(certificates[0].credentials == credentials);
            const engine = server.tls_engines.acquire() orelse
                return error.EnginesExhausted;
            // The key-exchange secret, then the ServerHello random: 96
            // bytes, one draw (§4).
            const random_bytes = @typeInfo(@FieldType(TlsEngine.Config, "random")).array.len;
            var seeds: [TlsEngine.key_share_seed_bytes + random_bytes]u8 = undefined;
            comptime assert(seeds.len == 96);
            server.io.fillRandom(&seeds);
            defer std.crypto.secureZero(u8, &seeds);
            engine.init(&.{
                .key_share_seed = seeds[0..TlsEngine.key_share_seed_bytes].*,
                .random = seeds[TlsEngine.key_share_seed_bytes..][0..random_bytes].*,
                .groups = groups,
                .credentials = credentials,
                .certificates = certificates,
                // Only once a key is installed: before that the engine
                // would offer resumption it could not honour, and every
                // ticket it opened would be one it never sealed.
                //
                // And never where the listener asks for client
                // certificates (#304): a ticket seals the PSK alone, and
                // a resumed handshake asks for no certificate (RFC 8446
                // §4.3.2), so a resumed session would reach the origin
                // with no identity at all — on a `required` listener, an
                // unauthenticated session of exactly the kind it exists
                // to refuse. No keys means no ticket issued, and none
                // opened.
                .tickets = if (client_ca == null and server.tls_tickets.ready()) &server.tls_tickets else null,
                .now_unix = server.nowUnix(),
                .alpn_protocols = alpn_protocols,
                .client_auth = if (client_ca) |ca| .{
                    .anchors = ca.anchors,
                    .require = ca.verify == .required,
                } else null,
                .quic = quic,
            }) catch {
                // Deriving the ephemeral keypair is the one fallible step,
                // and under the OpenSSL backend it *allocates*
                // (`EVP_PKEY_new_raw_private_key`) — from the fixed heap,
                // so this is that heap running out rather than the seed
                // being bad. Give the slot back before reporting: the
                // connection is lost either way, and a leaked engine would
                // cost every later one too.
                server.tls_engines.release(engine);
                return error.CryptoUnavailable;
            };
            assert(!engine.isConnected());
            assert(engine.plaintext.len >= TlsEngine.plaintext_bytes_min);
            return engine;
        }

        /// The release pair, at teardown. Unlike a relay buffer this is
        /// never returned mid-connection: the engine holds the session's
        /// keys, so a terminated connection needs it until it is gone.
        pub fn releaseTlsEngine(server: *Self, engine: *TlsEngine) void {
            engine.deinit();
            server.tls_engines.release(engine);
        }

        /// The ring pair (§5): the bind side is the seam's — the kernel
        /// selects the buffer, `onHeadGroupRecv` reports it here — and the
        /// return side hands the id back and clears the conn's claim, so a
        /// double return dies in the seam's ownership assert rather than
        /// as aliased receives. Both sides recompute the watermark.
        pub fn noteHeadBufferBound(server: *Self) void {
            assert(server.head_buffers_in_use < server.head_buffers_capacity);
            server.head_buffers_in_use += 1;
            server.updateHeadPressure();
        }

        pub fn returnHeadBuffer(server: *Self, stream: *StreamType) void {
            // A multiplexed exchange's head is a stream head (#275), from a
            // pool of its own: neither the ring nor an engine.
            if (stream.muxed()) {
                server.stream_head_buffers.release(stream.h2_head.?);
                stream.h2_head = null;
                return;
            }
            // A terminated connection's head lives in its engine, not the
            // ring (§4): it never bound a buffer, so there is none to give
            // back and no in-use count to decrement. Every site that
            // returns a buffer on the L7 path reaches here, so the fork
            // lives once rather than at each of them.
            if (stream.conn.tls != null) {
                assert(stream.head_buffer_id == StreamType.head_buffer_none);
                return;
            }
            assert(stream.head_buffer_id != StreamType.head_buffer_none);
            assert(server.head_buffers_in_use >= 1);
            server.io.bufferGroupReturn(stream.head_buffer_id);
            stream.head_buffer_id = StreamType.head_buffer_none;
            server.head_buffers_in_use -= 1;
            server.updateHeadPressure();
        }

        /// Whether the exchange holds a head buffer of any kind — the ring's
        /// or, on a multiplexed exchange, a stream head (#275).
        pub fn holdsHeadBuffer(stream: *const StreamType) bool {
            if (stream.muxed()) return stream.h2_head != null;
            return stream.head_buffer_id != StreamType.head_buffer_none;
        }

        /// The shared lingering-close discard target (§7) — see the field.
        pub fn drainSink(server: *Self) []u8 {
            return server.drain_sink[0..];
        }

        /// The head-sized side buffers' closed form (§5): the two serving
        /// scratches (only where a head can exist), one response buffer
        /// for each of the prober's concurrent probes (§7, #132) — always
        /// at least one, because the prober reserves a floor of one probe
        /// whatever the config checks — the multiplexed mapping scratch,
        /// the HTTP/2 origins' (where a cluster speaks HTTP/2) and the
        /// handlers'. The budget banner prints this; `init` asserts its
        /// allocations sum to it, so the printed number cannot drift from
        /// what is actually reserved.
        pub fn headScratchBytes(options: InitOptions, health_probes: u32) u64 {
            assert(health_probes >= 1);
            assert(health_probes <= constants.health_probe_concurrency_max);
            const serving: u64 = if (options.head_buffers >= 1) 2 else 0;
            return serving * options.head_buffer_bytes +
                @as(u64, health_probes) * probeBufferBytes(options) + h2ScratchBytes(&options) +
                h2OriginScratchBytes(&options) + handler_scratch_bytes;
        }

        /// The one scratch a build's handlers answer into (#434): the
        /// widest any declares, since a handler runs to completion on the
        /// loop and the next one finds it free. Zero in a build with none.
        pub const handler_scratch_bytes: u32 = extension.handlerResponseBytesMax(runtime.extensions);

        /// One probe's response buffer: a head buffer, so an http probe
        /// accepts exactly the heads the data path does — widened to the
        /// widest reply a build's check kind declares (#436), which is a
        /// compile-time fact of the build.
        pub fn probeBufferBytes(options: InitOptions) u32 {
            const declared = comptime extension.probeReplyBytesMax(runtime.extensions);
            assert(options.head_buffer_bytes >= constants.head_buffer_bytes_min);
            return @max(options.head_buffer_bytes, declared);
        }

        /// The multiplexed mapping scratch's share of the head-sized side
        /// buffers (#275, #449): nothing where no shared stream can run.
        fn h2ScratchBytes(options: *const InitOptions) u64 {
            if (options.stream_slots == 0) return 0;
            const bytes = H2Exchange.Scratch.bytesFor(options.head_buffer_bytes);
            assert(bytes > options.head_buffer_bytes);
            return bytes;
        }

        /// The HTTP/2 origins' share (§7): the scratch a request head is
        /// mapped into fields in, one per process. Nothing where no
        /// cluster speaks HTTP/2, which is where `initOriginPools`
        /// reserves none.
        fn h2OriginScratchBytes(options: *const InitOptions) u64 {
            if (options.h2_origin_connections == 0) return 0;
            assert(options.h2_origin_connections <= constants.h2_origin_connections_max);
            return OriginScratch.bytesFor(options.head_buffer_bytes);
        }

        /// Named headers one connection can be holding values for (#140):
        /// both configured lists, since a single exchange captures from
        /// the request on the way in and the response on the way out.
        pub fn logHeadersPerConn(config: *const config_module.Config) u32 {
            const total = config.access_log_request_headers.len +
                config.access_log_response_headers.len;
            // The loader's shared cap, restated where every table sized
            // by it is about to be allocated (§9: a config a test builds
            // by hand never reaches `resolve`).
            assert(total <= constants.access_log_headers_max);
            return @intCast(total);
        }

        /// The #140 capture table's closed form — values plus their
        /// lengths — for the banner and for `initLogHeaders` to assert
        /// against. Zero for a config that names no headers.
        pub fn logHeaderBytes(config: *const config_module.Config, stream_slots: u32) u64 {
            const slots: u64 = @as(u64, stream_slots) * logHeadersPerConn(config);
            return slots * constants.access_log_header_bytes_max + slots * @sizeOf(u16);
        }

        /// A stream's place across both stream pools (#275): the admission
        /// streams first, then the shared ones — the order every side table
        /// sized by `constants.streamSlotsFor` lays them out in. An
        /// admission stream is the one its connection names; a shared one
        /// belongs to a connection whose own stream is another.
        pub fn streamIndex(server: *const Self, stream: *const StreamType) u32 {
            if (stream.conn.stream == stream) {
                const index = server.streams.indexOf(stream);
                assert(index < server.streams.capacity());
                return index;
            }
            const index = server.streams.capacity() + server.shared_streams.indexOf(stream);
            assert(index < server.streams.capacity() + server.shared_streams.capacity());
            return index;
        }

        /// One exchange's slice of the capture table: `per_conn` value
        /// slots, addressed by the stream's place across both stream pools
        /// (`streamIndex`) — stable across reuse, and the same index for
        /// the whole life of the slot holding it. Split from the capture
        /// and the read so both speak one piece of arithmetic.
        ///
        /// Keyed by the stream since #274, because these are the fields
        /// `LogState` could not hold inline and they share its unit
        /// exactly: one request on the L7 path, cleared at every
        /// turnaround. Addressing them by the conn slot while the line
        /// they belong to lives on the stream would be two units for one
        /// log entry. The table is sized for every stream slot, the
        /// shared HTTP/2 pool's included (#275), since a multiplexed
        /// exchange writes a line of its own.
        fn logHeaderSlot(server: *Self, stream: *const StreamType, index: u32) []u8 {
            assert(index < server.log_headers_per_conn);
            const stream_index = server.streamIndex(stream);
            const slot = stream_index * server.log_headers_per_conn + index;
            assert(slot < server.log_header_lens.len);
            const bytes = constants.access_log_header_bytes_max;
            return server.log_header_values[slot * bytes ..][0..bytes];
        }

        fn logHeaderLen(server: *Self, stream: *const StreamType, index: u32) *u16 {
            assert(index < server.log_headers_per_conn);
            const stream_index = server.streamIndex(stream);
            const slot = stream_index * server.log_headers_per_conn + index;
            assert(slot < server.log_header_lens.len);
            return &server.log_header_lens[slot];
        }

        /// Capture one direction's named headers out of a parsed head
        /// (#140), while its zero-copy slices are still live. Values are
        /// truncated to `access_log_header_bytes_max` on the same terms
        /// as `path` — the prefix is what identifies a value — and an
        /// absent header records nothing, which the render reads as
        /// "omit this key".
        ///
        /// First occurrence wins, because `parser.headerValue`'s does:
        /// what the line reports is then the same value zoxy itself read,
        /// which is the property that makes a logged header worth
        /// anything when the two disagree.
        fn captureLogHeaders(
            server: *Self,
            stream: *StreamType,
            headers: []const parser.Header,
            names: []const []const u8,
            first_index: u32,
        ) void {
            assert(first_index + names.len <= server.log_headers_per_conn);
            for (names, 0..) |name, offset| {
                const index = first_index + @as(u32, @intCast(offset));
                const slot = server.logHeaderSlot(stream, index);
                const value = parser.headerValue(headers, name) orelse {
                    server.logHeaderLen(stream, index).* = 0;
                    continue;
                };
                const captured = access_log_module.captureTruncated(slot, value);
                server.logHeaderLen(stream, index).* = @intCast(captured.len);
            }
        }

        /// One direction's captured values, paired with the names they
        /// were captured for — what a `Record` carries. The values alias
        /// the capture table, which the caller reads out before the next
        /// request touches it (the `Record` contract).
        fn loggedHeaders(
            server: *Self,
            stream: *const StreamType,
            names: []const []const u8,
            first_index: u32,
            out: *[constants.access_log_headers_max][]const u8,
        ) access_log_module.NamedHeaders {
            assert(first_index + names.len <= server.log_headers_per_conn);
            for (names, 0..) |_, offset| {
                const index = first_index + @as(u32, @intCast(offset));
                const len = server.logHeaderLen(stream, index).*;
                assert(len <= constants.access_log_header_bytes_max);
                out[offset] = server.logHeaderSlot(stream, index)[0..len];
            }
            return .{ .names = names, .values = out[0..names.len] };
        }

        /// The #140 request capture, called where the parsed head is
        /// still live (§7 rotation writes over it). A no-op for a config
        /// that names none, which is every config that did not ask.
        pub fn captureRequestLogHeaders(
            server: *Self,
            stream: *StreamType,
            headers: []const parser.Header,
        ) void {
            assert(stream.conn.protocol == .http); // Only a parsed head has headers.
            assert(headers.len <= constants.headers_max);
            if (server.config.access_log_request_headers.len == 0) return;
            server.captureLogHeaders(
                stream,
                headers,
                server.config.access_log_request_headers,
                0,
            );
        }

        /// The response half, from the origin's parsed head — same
        /// liveness rule, one direction over.
        pub fn captureResponseLogHeaders(
            server: *Self,
            stream: *StreamType,
            headers: []const parser.Header,
        ) void {
            assert(stream.conn.protocol == .http); // An l4 relay parses no response.
            assert(headers.len <= constants.headers_max);
            if (server.config.access_log_response_headers.len == 0) return;
            server.captureLogHeaders(
                stream,
                headers,
                server.config.access_log_response_headers,
                @intCast(server.config.access_log_request_headers.len),
            );
        }

        /// A line's worth of #140 value slices, one array per direction
        /// — the storage `loggedHeaderPair` fills and the `Record`
        /// borrows for exactly as long as the render runs.
        const LoggedHeaderValues = struct {
            request: [constants.access_log_headers_max][]const u8,
            response: [constants.access_log_headers_max][]const u8,
        };

        /// Both directions' logged headers for one line. L4 lines carry
        /// none: they have no head to have read one from, and the
        /// config's lists say nothing about relayed bytes.
        fn loggedHeaderPair(
            server: *Self,
            stream: *const StreamType,
            values: *LoggedHeaderValues,
        ) struct {
            request: access_log_module.NamedHeaders,
            response: access_log_module.NamedHeaders,
        } {
            if (stream.conn.protocol != .http) {
                return .{ .request = .{}, .response = .{} };
            }
            const request_names = server.config.access_log_request_headers;
            return .{
                .request = server.loggedHeaders(stream, request_names, 0, &values.request),
                .response = server.loggedHeaders(
                    stream,
                    server.config.access_log_response_headers,
                    @intCast(request_names.len),
                    &values.response,
                ),
            };
        }

        /// Forget this exchange's captured values, so a kept-alive
        /// turnaround cannot report the previous request's headers on
        /// the next one's line — `LogState.reset`'s rule for the fields
        /// that live in the side table instead of on the slot.
        pub fn resetLogHeaders(server: *Self, stream: *const StreamType) void {
            assert(server.log_header_lens.len ==
                (@as(usize, server.streams.capacity()) + server.shared_streams.capacity()) *
                    server.log_headers_per_conn);
            var index: u32 = 0;
            while (index < server.log_headers_per_conn) : (index += 1) {
                server.logHeaderLen(stream, index).* = 0;
            }
        }

        /// The stream slot for a connection just admitted (#274).
        ///
        /// Not a shed rung, and the `orelse unreachable` is the argument
        /// rather than an omission: the pool is sized to `conn_slots`,
        /// every stream is acquired strictly after a conn slot and
        /// released strictly before one, so occupancy is equal at every
        /// point and a conn slot in hand *is* a stream slot in hand. The
        /// exchanges a connection multiplexes (#275, #449) draw from
        /// `shared_streams`, never from here, which is what keeps the two
        /// counts pinned; the assert below states that equality where it
        /// is relied on.
        fn admitStream(server: *Self, conn: *ConnType) *StreamType {
            assert(!server.draining);
            assert(server.streams.acquired_count < server.streams.capacity());
            const stream = server.streams.acquire() orelse unreachable;
            stream.prepare(conn);
            assert(stream.conn == conn);
            assert(stream.relay_buffer == null);
            return stream;
        }

        /// The same pair for conn slots, with `admitConn` as its acquire
        /// side: pressure follows occupancy in both directions (§5, §8), so
        /// every slot return goes through here and the flag can never
        /// outlive the occupancy that raised it.
        fn releaseConn(server: *Self, conn: *ConnType) void {
            // The backstop for the #234 claim: a static answer torn down
            // mid-write ends here like every other, and a claim that
            // outlived its connection would freeze the `Date` for the
            // life of the process.
            server.releaseStaticSend(conn.stream);
            // §5's release rule, one level deeper (#274): the stream goes
            // back before the connection that owns it, never after — a
            // pool that outlived its owner is how a release order becomes
            // a leak.
            //
            // The stream's own set is asserted; the connection's is not,
            // and the asymmetry is real rather than an omission. An §8
            // admission rung returns the slot before `Conn.prepare` has
            // run, so `conn.armed` here may still hold the *previous*
            // occupant's bits — which is why this release site has never
            // asserted anything about the conn slot's contents.
            // `continueTeardown` is where a prepared slot is checked, and
            // it asserts both sets before it closes a single fd. The
            // stream is safe to read on either path because it is
            // prepared at acquisition, one line after the slot itself.
            assert(conn.stream.armedCount() == 0);
            assert(conn.stream.conn == conn);
            server.streams.release(conn.stream);
            server.conns.release(conn);
            assert(server.streams.acquired_count == server.conns.acquired_count);
            server.updateConnPressure();
        }

        /// Enter the §6 PROXY-protocol receive phase (#142) on an admitted
        /// L4 connection: read the fronting proxy's header before the dial,
        /// because the dial consumes `client_address` (the hash pick, §7)
        /// and the header is what makes that the real client. Runs under
        /// the connect budget `finishAdmission` already stored — the
        /// fronting proxy speaks immediately after connecting, so a silent
        /// peer is reaped on a dial-scale clock, and the hand-over's fresh
        /// connect deadline only ever moves *later*, which the lazily
        /// re-armed timer absorbs without a rebase (§4).
        fn startProxyHeaderPhase(server: *Self, conn: *ConnType) void {
            assert(!conn.isTearingDown());
            assert(conn.state == .connecting);
            assert(conn.stream.relay_buffer != null);
            assert(conn.armed.deadline);
            assert(conn.stream.head_len == 0);
            conn.enter(.l4_reading_proxy_header);
            server.armProxyHeaderRecv(conn);
        }

        /// One recv into the staging window past what has accumulated.
        /// The window ends at the cap, not the buffer: a header the cap
        /// rejects should be rejected by the parser's verdict, never by
        /// outreading the staging the §5 budget assigned this phase.
        fn armProxyHeaderRecv(server: *Self, conn: *ConnType) void {
            assert(conn.state == .l4_reading_proxy_header);
            assert(conn.stream.relay_buffer != null);
            assert(conn.stream.head_len < constants.proxy_header_bytes_max);
            const staging = conn.stream.relay_buffer.?
                .client_to_upstream[0..constants.proxy_header_bytes_max];
            conn.stream.arm(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            server.io.recv(
                conn.clientSocket(),
                staging[conn.stream.head_len..],
                &conn.stream.op_data_client_to_upstream.completion,
                ConnType,
                conn,
                onProxyHeaderRecv,
            );
        }

        /// Accumulate and re-judge from byte 0 (detect-and-retry, §7's
        /// discipline): the parser's verdicts are monotonic, so a partial
        /// header reads `need_more` until its last byte lands.
        fn onProxyHeaderRecv(conn: *ConnType, result: Io.RecvError!u32) void {
            const server = conn.server;
            conn.stream.delivered(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            if (conn.isTearingDown()) {
                server.continueTeardown(conn);
                return;
            }
            assert(conn.state == .l4_reading_proxy_header);
            const received = result catch |err| {
                if (err == error.EndOfStream) {
                    // A peer that hangs up mid-header was not the
                    // configured proxy; same verdict as garbage bytes.
                    server.counters.increment("l4_proxy_header_invalid");
                } else {
                    server.witnessKernelPressure(.recv, err);
                }
                server.beginTeardown(conn);
                return;
            };
            assert(received >= 1);
            conn.stream.head_len += received;
            assert(conn.stream.head_len <= constants.proxy_header_bytes_max);
            const staged = conn.stream.relay_buffer.?.client_to_upstream[0..conn.stream.head_len];
            const parsed = proxy_protocol.parse(staged);
            switch (parsed) {
                .need_more => server.armProxyHeaderRecv(conn),
                .invalid => {
                    server.counters.increment("l4_proxy_header_invalid");
                    server.beginTeardown(conn);
                },
                .ok => |*header| server.finishProxyHeader(conn, header),
            }
        }

        /// The hand-over (#142): believe the header, stage any coalesced
        /// payload as the relay's opening debt, and start the protocol —
        /// `startProtocol`'s second caller, after admission.
        fn finishProxyHeader(
            server: *Self,
            conn: *ConnType,
            header: *const proxy_protocol.Header,
        ) void {
            assert(conn.state == .l4_reading_proxy_header);
            assert(header.bytes_len >= 1);
            assert(header.bytes_len <= conn.stream.head_len);
            server.counters.increment("l4_proxy_header_accepted");
            // Null keeps the observed peer (LOCAL/UNKNOWN, §6): the
            // fronting proxy's own health checks arrive that way.
            if (header.client) |client| {
                conn.client_address = client;
            }
            if (!server.admittedByPolicies(conn)) return;
            const leftover_len = conn.stream.head_len - header.bytes_len;
            const staging = conn.stream.relay_buffer.?.client_to_upstream;
            const leftover = staging[header.bytes_len..conn.stream.head_len];
            if (conn.tls) |engine| {
                // On a terminating listener those leftover bytes are the
                // client's first handshake record, not payload: the PROXY
                // header rides in the clear *outside* the session, so
                // everything past it already belongs to TLS. Framing them
                // as relay debt would send a ClientHello to the origin.
                assert(leftover_len <= engine.plaintext.len);
                conn.stream.head_len = 0;
                conn.stream.head_cursor.reset();
                server.startTlsPhaseWith(conn, leftover);
                return;
            }
            if (conn.sni_routes.len >= 1) {
                // The composition §6 states: the header is the outer
                // envelope, and what rode behind it is the hello the peek
                // exists to read (#298). Moved to the buffer's start so
                // the peek accumulates from byte 0 like any other entry —
                // and *not* framed as relay debt, because this connection
                // has not chosen a backend yet.
                if (leftover_len >= 1) {
                    std.mem.copyForwards(u8, staging[0..leftover_len], leftover);
                }
                conn.stream.head_len = leftover_len;
                conn.stream.head_cursor.reset();
                server.startSniPeekPhase(conn);
                return;
            }
            if (leftover_len >= 1) {
                // Payload the last recv delivered behind the header. Move
                // it to the buffer's start and frame it as the client→
                // upstream direction's debt; `Relay.start` enters the
                // pump mid-cycle on exactly this state.
                std.mem.copyForwards(u8, staging[0..leftover_len], leftover);
                // The payload is client bytes that crossed the wire — the
                // access log's `bytes_in` unit (§8) — which the relay's
                // own counting will never see; the header is metadata the
                // origin never receives, so it stays uncounted.
                conn.stream.log.bytes_in += leftover_len;
                const direction = &conn.stream.directions[
                    @backingInt(StreamType.Direction.client_to_upstream)
                ];
                assert(direction.phase == .idle);
                direction.phase = .receiving;
                direction.owe(leftover_len);
            }
            conn.stream.head_len = 0;
            conn.stream.head_cursor.reset();
            server.startProtocol(conn, .l4);
        }

        /// Enter the §6 SNI peek phase (#298) on an admitted L4
        /// connection whose listener routes by name: read the client's
        /// ClientHello before the dial, because the dial consumes the
        /// cluster and the name is what picks it.
        ///
        /// The PROXY-header phase's shape, under the same connect budget
        /// and for the same reason — a client that connects to a TLS
        /// service speaks immediately, so a silent one is reaped on a
        /// dial-scale clock. Ordered after that phase where both are
        /// configured: the header is the outer envelope, and the hello is
        /// the payload it wraps.
        fn startSniPeekPhase(server: *Self, conn: *ConnType) void {
            assert(!conn.isTearingDown());
            assert(conn.protocol == .l4);
            assert(conn.tls == null);
            assert(conn.sni_routes.len >= 1);
            assert(conn.stream.relay_buffer != null);
            assert(conn.armed.deadline);
            assert(conn.stream.head_len < constants.sni_peek_bytes_max);
            conn.enter(.l4_peeking_client_hello);
            // Judged before any recv is armed, because this phase can be
            // entered *holding* bytes: the PROXY-header phase reads past
            // its own header routinely, and what it read past is the
            // start of the hello. A client that sent both in one segment
            // is waiting on the backend's ServerHello and will send
            // nothing more, so arming a read first would stall it until
            // the deadline reaped it.
            server.judgeSniPeek(conn);
        }

        /// Parse whatever is staged and act on the verdict. The one place
        /// the three outcomes are handled, so both entries into this
        /// phase — a fresh admission and the header hand-over — and every
        /// subsequent delivery reach them the same way.
        fn judgeSniPeek(server: *Self, conn: *ConnType) void {
            assert(conn.state == .l4_peeking_client_hello);
            assert(conn.stream.relay_buffer != null);
            assert(conn.stream.head_len <= constants.sni_peek_bytes_max);
            const staged = conn.stream.relay_buffer.?.client_to_upstream[0..conn.stream.head_len];
            switch (client_hello.parse(staged)) {
                .ok => |hello| return server.finishSniPeek(conn, hello.server_name),
                // The parser waits up to the record layer's ceiling; the
                // peek stops a sent header's width short of it. A hello
                // still incomplete at that edge is one this listener
                // cannot stage, refused on the terms a malformed one is.
                .need_more => if (conn.stream.head_len < constants.sni_peek_bytes_max) {
                    return server.armSniPeekRecv(conn);
                },
                .invalid => {},
            }
            server.counters.increment("l4_sni_invalid");
            server.beginTeardown(conn);
        }

        /// One recv into the staging window past what has accumulated.
        /// The window ends at the peek's edge, not the buffer, on
        /// `armProxyHeaderRecv`'s rule: what lies past it is the room a
        /// sending cluster's header is prepended into (§6, #142 send).
        /// The loader guarantees the half is wide enough for both
        /// (`LimitRelayBufferUnderSniRouting`), so the edge is reachable
        /// rather than aspirational.
        fn armSniPeekRecv(server: *Self, conn: *ConnType) void {
            assert(conn.state == .l4_peeking_client_hello);
            assert(conn.stream.relay_buffer != null);
            assert(conn.stream.head_len < constants.sni_peek_bytes_max);
            const staging = conn.stream.relay_buffer.?
                .client_to_upstream[0..constants.sni_peek_bytes_max];
            conn.stream.arm(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            server.io.recv(
                conn.clientSocket(),
                staging[conn.stream.head_len..],
                &conn.stream.op_data_client_to_upstream.completion,
                ConnType,
                conn,
                onSniPeekRecv,
            );
        }

        /// Accumulate and re-judge from byte 0, the same detect-and-retry
        /// the PROXY header and the HTTP head both use: the parser's
        /// verdicts are monotonic, so a partial hello reads `need_more`
        /// until its last byte lands.
        fn onSniPeekRecv(conn: *ConnType, result: Io.RecvError!u32) void {
            const server = conn.server;
            conn.stream.delivered(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            if (conn.isTearingDown()) {
                server.continueTeardown(conn);
                return;
            }
            assert(conn.state == .l4_peeking_client_hello);
            const received = result catch |err| {
                if (err == error.EndOfStream) {
                    // A peer that hangs up mid-hello never said what it
                    // wanted; same verdict as bytes that were not one.
                    server.counters.increment("l4_sni_invalid");
                } else {
                    server.witnessKernelPressure(.recv, err);
                }
                server.beginTeardown(conn);
                return;
            };
            assert(received >= 1);
            conn.stream.head_len += received;
            assert(conn.stream.head_len <= constants.sni_peek_bytes_max);
            server.judgeSniPeek(conn);
        }

        /// The hand-over (#298): pick the cluster from the name, frame the
        /// whole hello as the relay's opening debt, and dial.
        ///
        /// **Nothing is consumed.** The PROXY header is an envelope this
        /// proxy strips, so `finishProxyHeader` forwards only what came
        /// *after* it; a ClientHello is the client's first payload and the
        /// backend must receive every byte of it, so the debt is the whole
        /// staged run.
        fn finishSniPeek(server: *Self, conn: *ConnType, server_name: ?[]const u8) void {
            assert(conn.state == .l4_peeking_client_hello);
            assert(conn.stream.head_len >= 1);
            assert(conn.sni_routes.len >= 1);
            // Canonicalized before the lookup, exactly as §7 canonicalizes
            // a `Host` before consulting its own table: the config's names
            // are stored canonical, and a hello naming `API.Example.com`
            // asked for the same service as one naming `api.example.com`.
            var host_scratch: [constants.host_bytes_max]u8 = undefined;
            const canonical: ?[]const u8 = if (server_name) |raw|
                parser.canonicalHost(raw, &host_scratch)
            else
                null;
            const routed = sni_router.routeIndex(conn.sni_routes, canonical);
            // `absent` is a fact about the client and is counted whatever
            // the table did with it; the other two are facts about the
            // table, so they are the ones the fork picks between.
            if (server_name == null) {
                server.counters.increment("l4_sni_absent");
            } else if (routed != null) {
                server.counters.increment("l4_sni_routed");
            } else {
                server.counters.increment("l4_sni_no_route");
            }
            const route_index = routed orelse {
                // Nothing claimed this connection and the operator wrote
                // no catch-all, which is them saying to close it rather
                // than send it somewhere they did not name (§6).
                server.beginTeardown(conn);
                return;
            };
            // The provisional cluster admission stored is replaced here,
            // before the dial can consume it — the whole reason
            // `admittedCluster` is allowed to be provisional at all.
            conn.stream.cluster_index = conn.sni_routes[route_index].cluster_index;
            // #425: the route's policies, before its hello counts as sent.
            if (!server.admittedByRoutePolicies(conn, route_index, canonical)) return;
            // Every staged byte is payload the origin receives, so every
            // one of them counts (§8). This is where the hello differs
            // from the PROXY header rather than where it differs from the
            // rule: that header is uncounted because it is *stripped*,
            // and the rule both obey is that `bytes_in` is what crossed
            // to the backend.
            conn.stream.log.bytes_in += conn.stream.head_len;
            const direction = &conn.stream.directions[
                @backingInt(StreamType.Direction.client_to_upstream)
            ];
            assert(direction.phase == .idle);
            direction.phase = .receiving;
            direction.owe(conn.stream.head_len);
            // Unlike `finishProxyHeader` the bytes stay where they are:
            // nothing was stripped, so there is no prefix to move off.
            conn.stream.head_len = 0;
            conn.stream.head_cursor.reset();
            server.startProtocol(conn, .l4);
        }

        /// Enter the §4 TLS handshake phase (#125) on an admitted
        /// connection whose listener terminates. Runs *after* the PROXY
        /// header phase where both are configured — that header travels in
        /// the clear, outside the session, by the spec's own rule — and
        /// *before* the protocol, because termination is orthogonal to
        /// whether the plaintext is then relayed or proxied.
        ///
        /// Under whatever deadline admission stored: a client that
        /// connects and says nothing is a slowloris whichever phase it
        /// stalls in, and the hand-over's fresh deadline only ever moves
        /// later, which the lazily re-armed timer absorbs (§4).
        fn startTlsPhase(server: *Self, conn: *ConnType) void {
            server.startTlsPhaseWith(conn, &.{});
        }

        /// The same entry for a phase that already holds the session's
        /// first bytes: the PROXY-header phase reads past its own header
        /// routinely, and on a terminating listener what it read past is a
        /// ClientHello. Feeding them here rather than waiting for a read
        /// is not an optimization — no later read will produce them again.
        fn startTlsPhaseWith(server: *Self, conn: *ConnType, opening: []const u8) void {
            assert(!conn.isTearingDown());
            assert(conn.tls != null);
            assert(conn.armed.deadline);
            assert(!conn.tls.?.isConnected());
            assert(conn.tls_pending_len == 0);
            conn.enter(.tls_handshaking);
            if (opening.len == 0) {
                server.armTlsRecv(conn);
                return;
            }
            var sink: TlsHandshakeSink = .{ .conn = conn };
            conn.tls.?.feed(opening, &sink.sink()) catch |err| {
                server.failTlsHandshake(conn, err);
                return;
            };
            server.pumpTlsOutbound(conn);
        }

        /// One ciphertext read, straight into the engine's record buffer —
        /// there is no second buffer between the socket and reassembly.
        /// The engine bounds what it hands out, so a record split across
        /// any number of reads costs round trips and nothing else.
        fn armTlsRecv(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tls_handshaking);
            assert(conn.tls != null);
            const destination = conn.tls.?.recvBuffer();
            assert(destination.len >= 1);
            conn.stream.arm(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            server.io.recv(
                conn.clientSocket(),
                destination,
                &conn.stream.op_data_client_to_upstream.completion,
                ConnType,
                conn,
                onTlsRecv,
            );
        }

        fn onTlsRecv(conn: *ConnType, result: Io.RecvError!u32) void {
            const server = conn.server;
            conn.stream.delivered(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            if (conn.isTearingDown()) {
                server.continueTeardown(conn);
                return;
            }
            assert(conn.state == .tls_handshaking);
            const received = result catch |err| {
                if (err == error.EndOfStream) {
                    // A peer that hangs up mid-handshake never became a
                    // session. Counted as a failed handshake rather than as
                    // kernel pressure: nothing here is under strain, the
                    // client simply left.
                    server.counters.increment("tls_handshake_failed");
                } else {
                    server.witnessKernelPressure(.recv, err);
                }
                server.beginTeardown(conn);
                return;
            };
            assert(received >= 1);
            server.driveTlsHandshake(conn, received);
        }

        /// Feed what arrived and act on where that leaves the session.
        /// Split from the completion so the reentrancy rule is visible in
        /// one place: `pumpTlsOutbound` may complete synchronously and
        /// begin the next step, so nothing may touch `conn` after it.
        fn driveTlsHandshake(server: *Self, conn: *ConnType, received: u32) void {
            assert(conn.state == .tls_handshaking);
            const engine = conn.tls.?;
            var sink: TlsHandshakeSink = .{ .conn = conn };
            engine.received(received, &sink.sink()) catch |err| {
                server.failTlsHandshake(conn, err);
                return;
            };
            // A client that closed the session mid-handshake said goodbye
            // to something that never existed. Same verdict as a FIN.
            if (engine.peerClosed()) {
                server.counters.increment("tls_handshake_failed");
                server.beginTeardown(conn);
                return;
            }
            server.pumpTlsOutbound(conn);
        }

        /// A handshake step returned an error. Any protocol error is this
        /// connection's — a malformed record, an unacceptable parameter —
        /// and the peer gets a teardown rather than a diagnosis: telling it
        /// which of those it was is telling an attacker. A record that did
        /// not decrypt is counted the same but owed `bad_record_mac`
        /// (RFC 8446 §5.2), which tells its sender only what it did.
        ///
        /// Two exceptions, both the RFCs' rather than ours, and both
        /// counted apart from `tls_handshake_failed`. A client that
        /// offered ALPN and named nothing this listener speaks is owed
        /// `no_application_protocol` (RFC 7301 §3.2, #271): nothing
        /// failed, the client was told no. And a client that presented no
        /// certificate where the listener's `client_ca` requires one is
        /// owed `certificate_required` (RFC 8446 §4.4.2.4, #304). Each
        /// alert says only what the client already knows, so neither is
        /// an oracle. A presented client chain that fails verification is
        /// counted with the second but gets the bare teardown.
        fn failTlsHandshake(server: *Self, conn: *ConnType, err: anyerror) void {
            assert(conn.state == .tls_handshaking);
            assert(!conn.tls_session_up);
            if (err == error.NoApplicationProtocol) {
                server.counters.increment("tls_alpn_refused");
                conn.tls.?.refuseApplicationProtocol();
                server.pumpTlsOutbound(conn);
                return;
            }
            // #304: a client the listener's `client_ca` turned away —
            // counted apart, because only an operator issuing or trusting
            // certificates can change the outcome. A missing certificate
            // is owed `certificate_required`; a refused chain gets the
            // bare teardown every other failure gets.
            if (err == error.CertificateRequired) {
                server.counters.increment("tls_client_cert_refused");
                conn.tls.?.refuseMissingCertificate();
                server.pumpTlsOutbound(conn);
                return;
            }
            if (conn.tls.?.clientCertRefused()) {
                server.counters.increment("tls_client_cert_refused");
                server.beginTeardown(conn);
                return;
            }
            server.counters.increment("tls_handshake_failed");
            // RFC 8446 §5.2: a record that did not decrypt is owed
            // `bad_record_mac`, which says only what its sender did — as a
            // refusal while the handshake is still being built, and as a
            // session's is once it is connected: a bad record riding the
            // client's Finished, whose alert teardown flushes.
            const engine = conn.tls.?;
            if (err == error.AuthenticationFailed) {
                if (!engine.isConnected()) {
                    if (engine.refuseCorruptRecord()) return server.pumpTlsOutbound(conn);
                } else {
                    oweRecordAlert(conn);
                }
            }
            server.beginTeardown(conn);
        }

        /// Write whatever the engine staged, then take the next step. The
        /// send's completion re-enters here, so the loop is: drain the
        /// outbox, and only once it is empty decide whether the session is
        /// up (hand over) or still handshaking (read again).
        fn pumpTlsOutbound(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tls_handshaking);
            const engine = conn.tls.?;
            // A drained outbox on a connected session is exactly once per
            // handshake, and exactly the moment the post-handshake flight
            // is owed (§4). Staging it here rather than in
            // `finishTlsHandshake` keeps it inside this pump: the tickets
            // go out through the same send path as the server flight,
            // partial writes included, and the hand-over below happens on
            // a later pass once they have drained too.
            //
            // Before the send rather than after it, so this stays one
            // pass over the outbox: whatever is staged leaves through the
            // single send below, whether it is the server flight or the
            // tickets that follow it.
            if (engine.outbound().len == 0 and engine.isConnected() and !conn.tls_session_up) {
                conn.tls_session_up = true;
                // Counted *here*, not at the hand-over: the client's
                // Finished has been processed, so this handshake has
                // succeeded whatever becomes of the flight that follows
                // it. A peer that leaves while the tickets are going out
                // is a session that ended, not one that never happened.
                server.counters.increment("tls_handshakes_completed");
                if (engine.isResumed()) server.counters.increment("tls_resumed");
                if (engine.signedWithRsa()) server.counters.increment("tls_rsa_signed");
                _ = server.stageTlsTickets(conn);
            }
            const staged = engine.outbound();
            if (staged.len >= 1) {
                conn.stream.arm(&conn.stream.op_data_upstream_to_client, "data_upstream_to_client");
                server.io.send(
                    conn.clientSocket(),
                    staged,
                    &conn.stream.op_data_upstream_to_client.completion,
                    ConnType,
                    conn,
                    onTlsSent,
                );
                return;
            }
            // A refusal's alert has drained: there is nothing left to say.
            // The client may still be talking, though — a TLS 1.3 client
            // sends its first request straight after its Finished, before
            // it can know a `certificate_required` (#304) is coming — and
            // closing on bytes not read is a reset, which can overtake the
            // alert and leave the client nothing but a dead connection. So
            // the close lingers (§7): the write side ends, what arrives is
            // discarded, and the client's own end — or the deadline the
            // TLS phase already runs under — finishes it.
            if (engine.isRefused()) {
                assert(!engine.isConnected());
                assert(conn.armed.deadline);
                server.io.shutdown(conn.clientSocket(), .write);
                server.armTlsRefusalDrain(conn);
                return;
            }
            assert(conn.tls_session_up or !engine.isConnected());
            if (engine.isConnected()) {
                server.finishTlsHandshake(conn);
            } else {
                server.armTlsRecv(conn);
            }
        }

        /// One discarding read of a refused connection's lingering close,
        /// into the shared drain sink (§7) — nobody reads what lands.
        fn armTlsRefusalDrain(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tls_handshaking);
            assert(conn.tls.?.isRefused());
            conn.stream.arm(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            server.io.recv(
                conn.clientSocket(),
                server.drainSink(),
                &conn.stream.op_data_client_to_upstream.completion,
                ConnType,
                conn,
                onTlsRefusalDrainRecv,
            );
        }

        fn onTlsRefusalDrainRecv(conn: *ConnType, result: Io.RecvError!u32) void {
            const server = conn.server;
            conn.stream.delivered(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            if (conn.isTearingDown()) {
                server.continueTeardown(conn);
                return;
            }
            assert(conn.state == .tls_handshaking);
            assert(conn.tls.?.isRefused());
            const discarded = result catch |err| {
                // EOF or error: the client's side is done, so the close is
                // a FIN rather than a reset. Pressure on the read is still
                // witnessed (§8), as every drain's is.
                server.witnessKernelPressure(.recv, err);
                server.beginTeardown(conn);
                return;
            };
            // Landed in the sink, which nobody reads.
            assert(discarded >= 1);
            server.armTlsRefusalDrain(conn);
        }

        /// Issue this session's NewSessionTickets, returning whether any
        /// were staged.
        ///
        /// Best-effort on purpose: a deployment with no sealing key, or a
        /// suite whose resumption secret zssl will not hand over, gets a
        /// working session without resumption rather than a failed
        /// handshake. Resumption is an optimisation, and a client that is
        /// offered no ticket simply does a full handshake next time.
        fn stageTlsTickets(server: *Self, conn: *ConnType) bool {
            const engine = conn.tls.?;
            assert(engine.isConnected());
            assert(engine.outbound().len == 0);
            if (engine.tickets == null) return false;
            // Before the first seal of this handshake, so the key these
            // tickets are sealed under is never older than its interval.
            server.maybeRotateTicketKey();

            // One counter, not two: `break` leaves before the index
            // advances, so "how many were staged" and "how far the loop
            // got" are the same number and keeping both would be two
            // names for one fact.
            var issued: u8 = 0;
            while (issued < constants.tls_tickets_per_handshake) {
                // Per-ticket randomness, drawn through the seam so a
                // seeded run replays the tickets it issued (§9). The
                // sealing nonce must never repeat under one key, so it is
                // drawn fresh for each rather than derived from anything.
                var material: [Tickets.nonce_bytes + 4]u8 = undefined;
                server.io.fillRandom(&material);
                // RFC 8446 §4.6.1 wants the nonce unique per ticket
                // within a connection; the index is that, and being one
                // byte it keeps the message small.
                const ticket_nonce = [_]u8{issued};
                engine.sendSessionTicket(
                    &ticket_nonce,
                    std.mem.readInt(u32, material[Tickets.nonce_bytes..][0..4], .big),
                    material[0..Tickets.nonce_bytes].*,
                ) catch break;
                issued += 1;
                server.counters.increment("tls_tickets_issued");
            }
            if (issued == 0) return false;
            assert(engine.outbound().len >= 1);
            return true;
        }

        fn onTlsSent(conn: *ConnType, result: Io.SendError!u32) void {
            const server = conn.server;
            conn.stream.delivered(&conn.stream.op_data_upstream_to_client, "data_upstream_to_client");
            if (conn.isTearingDown()) {
                server.continueTeardown(conn);
                return;
            }
            assert(conn.state == .tls_handshaking);
            const sent = result catch |err| {
                // Only while the session is still being built. Past that
                // this send is the post-handshake ticket flight, and a
                // peer that leaves during it has not failed a handshake —
                // it completed one and then went away, which teardown
                // already accounts for.
                if (err == error.Reset) {
                    // A reset under a refusal's alert is a refusal the
                    // client did not stay to hear; it was counted when it
                    // was decided, and counting it again would make one
                    // handshake both refused and failed.
                    if (!conn.tls_session_up and !conn.tls.?.isRefused()) {
                        server.counters.increment("tls_handshake_failed");
                    }
                } else {
                    server.witnessKernelPressure(.send, err);
                }
                server.beginTeardown(conn);
                return;
            };
            assert(sent >= 1);
            // A short send credits partially and comes back here; the
            // staged bytes never move, so the remainder is still valid.
            conn.tls.?.outboundSent(sent);
            server.pumpTlsOutbound(conn);
        }

        /// The hand-over: the session is up, so start the protocol the
        /// listener configured — `startProtocol`'s third caller, and the
        /// one its doc comment was written for.
        fn finishTlsHandshake(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tls_handshaking);
            assert(conn.tls.?.isConnected());
            assert(conn.tls.?.outbound().len == 0);
            assert(conn.tls_session_up); // The pump counted it on the way here.
            // What the session negotiated (#271): HTTP/2 (#275), or
            // HTTP/1.1 — chosen, or assumed by a client that offered no
            // ALPN, on a listener that offers HTTP/1.1; one offering `h2`
            // alone refused it in the handshake (`refusesUnnamedClient`).
            // An `l4` listener offers none, so negotiates nothing.
            const selected = conn.tls.?.alpnSelected();
            if (conn.protocol == .l4) assert(selected == null);
            if (selected == .h2) {
                assert(conn.protocol == .http);
                H2Driver.startTls(server, conn);
                return;
            }
            // Offered and not chosen. Back now rather than at teardown,
            // which a keep-alive connection may put a long way off: the
            // session is the next handshake's to offer.
            if (conn.h2) |slot| {
                server.releaseH2Session(slot);
                conn.h2 = null;
            }
            // An L4 connection relays for its whole life and must hold a
            // buffer before the dial (§6); an L7 one takes its per-leg.
            // Admission already settled that, so nothing is acquired here.
            if (conn.protocol == .l4) {
                assert(conn.stream.relay_buffer != null);
                stageTlsPending(conn);
            }
            server.startProtocol(conn, conn.protocol);
        }

        /// Frame whatever plaintext arrived with the handshake as the
        /// relay's opening debt — the same mid-cycle entry a PROXY header's
        /// coalesced payload uses (#142), and for the same reason: those
        /// bytes crossed the wire once and no later read will produce them
        /// again.
        ///
        /// Not an edge case. A client with nothing to wait for writes its
        /// request straight after its Finished, and TCP delivers both in
        /// one segment — so a relay that only ever armed a fresh read would
        /// sit waiting for bytes it was already holding, until the idle
        /// deadline reaped a connection that had done nothing wrong.
        fn stageTlsPending(conn: *ConnType) void {
            assert(conn.state == .tls_handshaking);
            assert(conn.protocol == .l4);
            if (conn.tls_pending_len == 0) return;
            const engine = conn.tls.?;
            assert(conn.tls_pending_len <= engine.plaintext.len);
            // At the buffer's front, which is where `sendSlice` reads a
            // TLS direction's pending window from.
            const direction = &conn.stream.directions[
                @backingInt(StreamType.Direction.client_to_upstream)
            ];
            assert(direction.phase == .idle);
            direction.phase = .receiving;
            direction.owe(conn.tls_pending_len);
            conn.tls_pending_len = 0;
        }

        /// Where the handshake's decrypted output goes. A handshake
        /// yields no application data of its own, so anything arriving
        /// here is the client speaking early — its request coalesced with
        /// its Finished, which is what a client that has nothing to wait
        /// for does. Kept rather than dropped: those bytes crossed the
        /// wire once and no later read will produce them again.
        const TlsHandshakeSink = struct {
            conn: *ConnType,

            fn sink(self: *TlsHandshakeSink) TlsEngine.Sink {
                return .{ .ctx = self, .appData = appData, .closed = closed };
            }

            fn appData(ctx: *anyopaque, bytes: []const u8) void {
                const self: *TlsHandshakeSink = @ptrCast(@alignCast(ctx));
                const conn = self.conn;
                const engine = conn.tls.?;
                // The engine decrypts into its own buffer and hands back a
                // slice of it, so this both *is* where the bytes already
                // are and where the protocol will look for them. Copying
                // to the front is what makes `tls_pending_len` mean "from
                // byte zero" for a protocol that never saw this phase.
                assert(conn.tls_pending_len + bytes.len <= engine.plaintext.len);
                std.mem.copyForwards(
                    u8,
                    engine.plaintext[conn.tls_pending_len..][0..bytes.len],
                    bytes,
                );
                conn.tls_pending_len += @intCast(bytes.len);
                conn.stream.log.bytes_in += bytes.len;
            }

            fn closed(ctx: *anyopaque) void {
                // Recorded on the engine, which `driveTlsHandshake` asks
                // after the feed returns. Nothing to do here: a callback
                // that tore the connection down would do it underneath the
                // engine still walking its own records.
                _ = ctx;
            }
        };

        /// Stage the PROXY header a sending cluster's origin expects
        /// (#142 send) as the client→upstream direction's front debt:
        /// written ahead of whatever payload the receive phase already
        /// framed, so `Relay.start`'s pre-owed-debt entry sends it before
        /// any relayed byte with no new state and no new op. Runs at the
        /// dial, the first moment the endpoint is settled and the last
        /// where the client socket is guaranteed answerable for its
        /// local address (the header's destination field).
        fn stageProxySendHeader(
            server: *Self,
            conn: *ConnType,
            version: config_module.Config.Cluster.ProxyProtocolSend,
        ) void {
            assert(conn.state == .connecting);
            assert(conn.stream.relay_buffer != null);
            var header_buffer: [proxy_protocol.send_bytes_max]u8 = undefined;
            // Both halves exist because the loader says so: a `unix:`
            // listener has neither a peer address nor a local one, and
            // routing one to a cluster that announces a header is
            // refused as a pair (`ListenerUnixBindClusterSend`, #303).
            const client_address = &conn.client_address.?;
            const local_address = server.io.localAddress(conn.clientSocket());
            const header = switch (version) {
                .v1 => proxy_protocol.writeV1(&header_buffer, client_address, &local_address),
                .v2 => proxy_protocol.writeV2(&header_buffer, client_address, &local_address),
            };
            const direction = &conn.stream.directions[
                @backingInt(StreamType.Direction.client_to_upstream)
            ];
            const staging = conn.stream.relay_buffer.?.client_to_upstream;
            const framed = direction.framed_len;
            // Both receive phases that frame payload leave this header
            // room, comptime-pinned in proxy_protocol: a PROXY header's
            // leftover is under `proxy_header_bytes_max`, and the SNI
            // peek stops at `sni_peek_bytes_max`, a header short of the
            // floor the loader holds an SNI listener's half to.
            assert(header.len + framed <= staging.len);
            if (framed >= 1) {
                // Receive-phase payload sits at the front; move it over.
                // Backwards copy: the regions overlap and the move is to
                // the right.
                assert(direction.phase == .receiving);
                std.mem.copyBackwards(
                    u8,
                    staging[header.len..][0..framed],
                    staging[0..framed],
                );
            } else {
                assert(direction.phase == .idle);
                direction.phase = .receiving;
            }
            @memcpy(staging[0..header.len], header);
            direction.stageFront(@intCast(header.len));
            // Counted at the stage: a dial that fails tears the whole
            // connection down, so "staged" and "reached the wire" differ
            // only by fates the dial counters already witness.
            server.counters.increment("l4_proxy_header_sent");
        }

        fn armConnect(server: *Self, conn: *ConnType, cluster_index: u16) void {
            assert(conn.state == .connecting);
            const pick = server.pickEndpoint(
                cluster_index,
                if (conn.client_address) |*address| address else null,
                // An L4 connection dials once and relays whatever the
                // dial produced, so there is nothing tried to exclude
                // (#181): a failed L4 dial has no request to re-send.
                &.{},
                // L4 parses no head, so there is no request to read — and
                // resolving keeps request-keyed clusters off l4 listeners
                // (#178), so a `hash` here keys on the address alone.
                null,
                // #425: the connection's tag, its policies' or none.
                conn.stream.log.tag,
            );
            const dial = switch (pick) {
                .dial => |chosen| blk: {
                    server.witnessPick(cluster_index, &chosen);
                    server.notePick(conn.stream, cluster_index, chosen.endpoint_index, false); // One dial: no retry.
                    break :blk chosen;
                },
                // Unreachable with nothing tried: only a retry can run
                // the routable set empty.
                .exhausted => unreachable,
                // `pickEndpoint` finishes every extension pick itself.
                .extension => unreachable,
                .cluster_capped => {
                    // #392's cap, answered the way L4 answers every cap:
                    // a close, before anything was armed for a dial.
                    server.counters.increment("l4_shed_total_inflight");
                    server.labeled.incrementCluster(.l4_shed_total_inflight, cluster_index);
                    assert(!conn.stream.armed.connect);
                    server.beginTeardown(conn);
                    return;
                },
                .capped => {
                    // Every endpoint is at its §8 cap. An L4 listener has no
                    // way to say so — it relays bytes, and there is no
                    // protocol to answer in — so the ladder's L4 answer
                    // applies: close. Counted outside the gate identity,
                    // because this connection was admitted before an
                    // endpoint was ever picked (§8) — which is also why
                    // the labeled twin carries only the cluster: no
                    // endpoint was full, all of them were.
                    server.counters.increment("l4_shed_endpoint_inflight");
                    server.labeled.incrementCluster(.l4_shed_inflight, cluster_index);
                    // Nothing was armed for this dial yet — the arm below
                    // is the first — so teardown here cancels only the
                    // deadline admission left running (§5).
                    assert(!conn.stream.armed.connect);
                    server.beginTeardown(conn);
                    return;
                },
            };
            conn.stream.arm(&conn.stream.op_connect, "connect");
            // An L4 dial holds no slot to record the endpoint on, so the
            // access log takes it here — the only place that knows which
            // origin this connection is being relayed to (§8).
            conn.stream.log.endpoint_index = dial.endpoint_index;
            server.chargeEndpoint(conn, cluster_index, dial.endpoint_index);
            if (server.config.clusters[cluster_index].proxy_protocol_send) |version| {
                server.stageProxySendHeader(conn, version);
            }
            server.io.connect(
                &dial.address,
                &conn.stream.op_connect.completion,
                ConnType,
                conn,
                onConnect,
            );
        }

        fn onConnect(conn: *ConnType, result: Io.ConnectError!IoType.Socket) void {
            const server = conn.server;
            conn.stream.delivered(&conn.stream.op_connect, "connect");
            if (conn.isTearingDown()) {
                // The teardown raced the dial. A socket that arrived
                // anyway must still be shut down and closed.
                if (result) |socket| {
                    conn.stream.upstream_socket = socket;
                    server.io.shutdown(socket, .both);
                } else |_| {}
                server.continueTeardown(conn);
                return;
            }
            assert(conn.state == .connecting);
            const socket = result catch |err| {
                server.counters.increment("upstream_connect_failed");
                // The labeled twin (#179): the pick did not survive the
                // await, but the charge did — `chargeEndpoint` recorded the
                // endpoint this dial was for, and the charge is released
                // only at teardown, after this line.
                assert(conn.charged_endpoint != stream_module.LogState.endpoint_none);
                server.labeled.incrementEndpoint(
                    .connect_failed,
                    server.upstreams.keys.key(conn.charged_cluster, conn.charged_endpoint),
                );
                // Refused/timed-out/unreachable arrive typed and are the
                // origin's verdict; anything else is resource pressure on
                // our side — ephemeral ports and socket memory both land
                // here — and wants the opposite response. The dial counter
                // cannot tell them apart, so witness the pressure too (§8).
                server.witnessKernelPressure(.connect, err);
                // #230's dial signal, on the same split and for the same
                // reason as the L7 path: an L4 cluster's endpoints share
                // the one health mask, so a refusing backend an operator
                // asked to have detected must be detected whichever
                // protocol found it.
                if (err != error.Unexpected) {
                    server.health.witnessPassiveFailure(
                        conn.charged_cluster,
                        conn.charged_endpoint,
                    );
                }
                server.completePick(conn.stream, .connect_failed);
                server.beginTeardown(conn);
                return;
            };
            conn.stream.upstream_socket = socket;
            server.notePickConnected(conn.stream);
            server.disableNagle(
                socket,
                server.endpointIsUnix(conn.charged_cluster, conn.charged_endpoint),
            );
            conn.enter(.relaying);
            server.storeDeadline(conn, server.idleTimeoutMs());
            relay.Relay(runtime).start(server, conn.stream);
        }

        /// Teardown is a state, not an event (§5): shutdown both fds,
        /// cancel pending connect/timer (the only legal cancels, §4),
        /// then wait; the delivery that empties the armed set closes
        /// both fds synchronously and releases the slot. An owed
        /// `bad_record_mac` (§4) is the one exception: the client's write
        /// side stays open and the timer armed until its flush is over.
        pub fn beginTeardown(server: *Self, conn: *ConnType) void {
            if (conn.isTearingDown()) return;
            assert(conn.isLive());
            // Decided before the state moves: §5.2's alert, if one is owed
            // and can be flushed, holds the write side open and keeps the
            // deadline armed to bound its send (`flushTlsAlert`).
            conn.tls_alert_owed = tlsAlertFlushable(conn);
            conn.enter(.tearing_down);
            if (conn.tls_alert_owed) {
                server.flushTlsAlert(conn);
            } else if (conn.close_with_rst) {
                // #425: refused before anything was read for its protocol,
                // so nothing is armed on the client socket to force — and a
                // shutdown would write the FIN the RST is chosen over.
                assert(conn.stream.armedCount() == 0);
                // Benign, as `shed.closeWithRst`'s: the refusal must close
                // either way, and a failed option leaves the client a FIN.
                // `conn_policy_reset` counts the decision, not the wire. A
                // QUIC connection has no socket to reset: its refusal is
                // the silence its client's Initial meets (#449).
                if (conn.client_socket) |socket| server.io.setLingerRst(socket) catch {};
            } else if (conn.client_socket) |socket| {
                server.io.shutdown(socket, .both);
            }
            // A socket, or an HTTP/2 origin leg (§7): either way, what is
            // armed on it is forced.
            server.upstreamShutdown(conn.stream);
            // A dial-timeout verdict (§8) may already have a cancel in
            // flight; submitting a second would double-arm the op.
            if (conn.stream.armed.connect and !conn.stream.armed.connect_cancel) {
                server.armConnectCancel(conn.stream);
            }
            // Every exchange it multiplexes ends with it (#275): forced now,
            // released once the last of their ops delivers.
            server.quiesceSharedStreams(conn);
            if (!conn.tls_alert_owed) server.cancelTeardownDeadline(conn);
            server.continueTeardown(conn);
        }

        /// The deadline has nothing left to bound. A dial rebase (§8) may
        /// already have this timer's cancel in flight (onDeadlineRebase);
        /// submitting a second would double-arm the op. Its drain routes
        /// to teardown via the isTearingDown checks, so teardown needs no
        /// cancel of its own then.
        fn cancelTeardownDeadline(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tearing_down);
            assert(!conn.tls_alert_owed);
            if (conn.armed.deadline and !conn.armed.deadline_cancel) {
                conn.arm(&conn.op_deadline_cancel, "deadline_cancel");
                server.io.timerCancel(
                    &conn.op_deadline.completion,
                    &conn.op_deadline_cancel.completion,
                    ConnType,
                    conn,
                    onDeadlineCancel,
                );
            }
        }

        /// A record from the client failed to decrypt on a session that is
        /// up (RFC 8446 §5.2), which every TLS transport counts here on its
        /// way to teardown, and which is owed `bad_record_mac`
        /// (`oweRecordAlert`).
        pub fn noteTlsRecordFailed(server: *Self, conn: *ConnType, err: anyerror) void {
            server.counters.increment("tls_relay_failed");
            assert(conn.tls != null);
            assert(!conn.tls_alert_owed);
            if (err != error.AuthenticationFailed or conn.isTearingDown()) return;
            oweRecordAlert(conn);
        }

        /// Stage §5.2's alert for teardown to flush — only with an empty
        /// outbox. Every byte a TLS transport writes to its client leaves
        /// from the outbox, and a send's slice stays there until its
        /// completion credits it, so an empty one means nothing is on the
        /// wire to the client: a second send could not be interleaved with
        /// one, so then the teardown goes alone. The flush rides the
        /// client read's op, which the read that failed has just delivered.
        fn oweRecordAlert(conn: *ConnType) void {
            assert(!conn.tls_alert_owed);
            const engine = conn.tls.?;
            if (engine.outbound().len != 0 or conn.stream.armed.data_client_to_upstream) return;
            conn.tls_alert_owed = engine.stageRecordAlert();
            assert(!conn.tls_alert_owed or engine.outbound().len >= 1);
        }

        /// Whether teardown can flush an owed alert: a client socket to
        /// write it on, and a deadline running to bound the send — one with
        /// a cancel already in flight bounds nothing, and a flush that a
        /// client which stopped reading could hold open forever would hold
        /// its slot with it.
        fn tlsAlertFlushable(conn: *const ConnType) bool {
            if (!conn.tls_alert_owed) return false;
            assert(conn.tls != null);
            assert(!conn.stream.armed.data_client_to_upstream);
            if (conn.close_with_rst or conn.client_socket == null) return false;
            return conn.armed.deadline and !conn.armed.deadline_cancel;
        }

        /// Teardown's first step when §5.2's alert is owed, in place of the
        /// client socket's `.both`: no read is armed on it to force — the
        /// one that failed has delivered (`oweRecordAlert`) — so the
        /// socket is left whole and the outbox goes out on it.
        fn flushTlsAlert(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tearing_down);
            assert(conn.tls_alert_owed);
            assert(!conn.stream.armed.data_client_to_upstream);
            const staged = conn.tls.?.outbound();
            assert(staged.len >= 1);
            conn.stream.arm(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            server.io.send(
                conn.clientSocket(),
                staged,
                &conn.stream.op_data_client_to_upstream.completion,
                ConnType,
                conn,
                onTlsAlertSent,
            );
        }

        /// A short send comes back for the rest; a failed one, or the
        /// deadline forcing it (`onDeadline`), ends the flush where it is.
        /// Either way the write side then closes and the deadline the flush
        /// ran under is let go of, and teardown goes on as it always does.
        fn onTlsAlertSent(conn: *ConnType, result: Io.SendError!u32) void {
            const server = conn.server;
            conn.stream.delivered(&conn.stream.op_data_client_to_upstream, "data_client_to_upstream");
            assert(conn.state == .tearing_down);
            assert(conn.tls_alert_owed);
            const engine = conn.tls.?;
            if (result) |sent| {
                assert(sent >= 1);
                engine.outboundSent(sent);
                if (engine.outbound().len >= 1) return server.flushTlsAlert(conn);
            } else |err| {
                server.witnessKernelPressure(.send, err);
            }
            conn.tls_alert_owed = false;
            server.io.shutdown(conn.clientSocket(), .write);
            server.cancelTeardownDeadline(conn);
            server.continueTeardown(conn);
        }

        /// Every pool slot this connection drew from, returned in the one
        /// order that is safe (§5). Split out of `continueTeardown` for
        /// the length limit, and it is the right seam: the caller owns
        /// *when* a release may happen — the armed-set check and the fd
        /// closes that check licenses — while this owns *what* is
        /// released and in what order. Its precondition is the caller's
        /// postcondition, restated rather than assumed.
        fn releasePooledResources(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tearing_down);
            assert(conn.armedCount() == 0);
            assert(conn.stream.armedCount() == 0);
            // Both fds are shut: nothing here may reference a socket, and
            // the upstream one is the field the caller cleared.
            assert(conn.stream.upstream_socket == null);
            // The §5 tunnel buffer first, and the order matters: a live
            // tunnel's `relay_buffer` *aliases* its `tunnel_buffer`
            // (#180), so releasing the shared way would hand one pool's
            // slot to the other — which `Pool.indexOf` catches, but only
            // after the accounting is already wrong. One owner, checked
            // before the alias is read.
            if (conn.tunnel_buffer) |buffer| {
                // The alias holds only once `beginTunnel` swapped this
                // buffer in (#180). *Before* `101` the two fields are
                // distinct buffers from distinct pools — the claim, and
                // the ordinary relay buffer the exchange is still using —
                // so clearing the second on the strength of the first
                // would drop a live pool slot without releasing it. The
                // pointer compare says exactly which case this is.
                if (conn.stream.relay_buffer == buffer) {
                    conn.stream.relay_buffer = null;
                }
                server.releaseTunnelBuffer(buffer);
                conn.tunnel_buffer = null;
            }
            // An idle L7 connection holds no relay buffer (§5); only
            // release one that was actually acquired.
            if (conn.stream.relay_buffer) |buffer| {
                server.releaseRelayBuffer(buffer);
                conn.stream.relay_buffer = null;
            }
            // Same rule for the ring buffer: nothing armed references it
            // (asserted above), so the return cannot race a landing recv.
            if (conn.stream.head_buffer_id != StreamType.head_buffer_none) {
                server.returnHeadBuffer(conn.stream);
            }
            // The leased upstream slot rides the same release rule: its
            // socket (if any) was closed by the caller, so the slot is
            // inert (§5). A reusable one was parked at its exchange's end
            // and is not leased here.
            if (conn.stream.upstream) |leased| {
                server.releaseUpstream(leased);
                conn.stream.upstream = null;
            }
            // The L4 endpoint charge rides the same rule: the socket that
            // made this connection work against an origin is closed, so
            // the origin is no longer carrying it (§7).
            server.releaseL4(conn);
            // The TLS engine, last of the per-connection resources and the
            // only one held for the whole life of the connection rather
            // than a phase of it (§4): it holds the session's keys, so
            // there is no point before now at which it could go back.
            if (conn.tls) |engine| {
                server.releaseTlsEngine(engine);
                conn.tls = null;
                conn.tls_pending_len = 0;
            }
            // The exchanges it multiplexed end with it (#275), before the
            // session whose streams they were.
            server.releaseSharedStreams(conn);
            if (conn.h2) |slot| {
                server.releaseH2Session(slot);
                conn.h2 = null;
            }
            server.releaseH3(conn);
            assert(conn.tls == null);
            assert(conn.h2 == null);
            assert(conn.h3 == null);
            assert(conn.stream.relay_buffer == null);
            assert(conn.tunnel_buffer == null);
            assert(conn.stream.upstream == null);
            assert(conn.charged_endpoint == stream_module.LogState.endpoint_none);
        }

        /// Public for the relay: a completion delivered during teardown
        /// re-enters here (§5). The delivery that empties *both* armed
        /// sets finishes the whole teardown synchronously: nothing
        /// references either fd any more, so the closes are plain
        /// syscalls — the same close-after-full-drain discipline
        /// `detachUpstream` and the parked reap already use — and the two
        /// slots release in the same call instead of waiting out two
        /// close completions. A dial completing against its own teardown
        /// still peaks at four armed ops, split two and two across the
        /// slots since #274: the `conn_ops_max + stream_ops_max` budget
        /// the CQ is sized by (§5).
        pub fn continueTeardown(server: *Self, conn: *ConnType) void {
            assert(conn.state == .tearing_down);
            // §5's release rule, one level deeper since #274: the conn
            // slot goes back when *its* armed set is empty **and** every
            // stream it owns has emptied its own. The exchange's four
            // completions live on the stream now, so a check that read
            // only this set would close both fds out from under an armed
            // recv — which is the shape of bug the rule exists to make
            // impossible, and which the sim finds on the first idle
            // timeout when it is got wrong.
            if (conn.armedCount() != 0 or conn.stream.armedCount() != 0) return;
            if (sharedStreamsArmed(conn)) return;
            // An HTTP/3 connection holds no op of its own while its timer
            // is being delivered, so a teardown decided inside its driver's
            // pass could release the slot the pass is still reading. The
            // pass's end comes back here (#449).
            if (conn.h3) |slot| {
                if (slot.driving) return;
            }
            // Nothing armed on either slot: no op references either fd,
            // which is what makes the synchronous closes and the two
            // releases safe.
            assert(conn.armedCount() == 0);
            assert(conn.stream.armedCount() == 0);
            // A QUIC connection has no socket of its own: its datagrams were
            // its endpoint's (#449).
            if (conn.client_socket) |socket| server.io.closeNow(socket);
            server.upstreamClose(conn.stream);
            // A request torn down while it consulted (#437).
            server.releaseConsultSlot(conn.stream);
            server.releasePooledResources(conn);
            // The last chance to say anything about this connection (§8).
            // An exchange that reached a verdict already spoke and is
            // skipped by `emitted`; what is left here is everything that
            // ended without one — a client that left mid-request, a
            // truncated body, a drain straggler — and every L4 connection,
            // whose whole life is the unit being logged.
            // #423: likewise the last chance to complete a pick.
            server.completePickAtRelease(conn.stream);
            server.logExchange(conn.stream);
            if (comptime ConnType.completes_policies) assert(!conn.stream.policies.owed());
            // #425: its connection policies hear how it ended, every line
            // it owed counted.
            server.completeConnectionPolicies(conn);
            if (comptime ConnType.completes_connection_policies) assert(!conn.connection_policies.owed());
            // Which returns the stream with it (§5).
            server.releaseConn(conn);
            server.counters.increment("completed");
            server.maybeStopAfterDrain();
        }

        /// Start this log unit's clocks, if it has not started them (§8),
        /// and its tag at its connection's (#425).
        /// The L7 path calls it when a request's first head byte lands —
        /// which is when the request begins, not when its head finishes
        /// parsing, so a slowloris's line reports the whole time it spent
        /// dribbling. The L4 path calls it at admission, where the unit is
        /// the whole connection rather than a request on it; the two
        /// clocks and the guard between them are the same either way,
        /// which is why there is one function and not two.
        ///
        /// Two stamps, on two clocks, for two different questions, and
        /// only the first is unconditional:
        ///
        ///   - `started_ns` is the monotonic per-tick clock (§4) and the
        ///     interval every duration is measured over — the #299
        ///     histogram's and the log's alike. Always taken, because the
        ///     histogram is always on and the read is free: the tick has
        ///     already refreshed the clock.
        ///   - `started_wall_ns` is the calendar date a log line prints,
        ///     and it is a real `CLOCK_REALTIME` read, so it is taken only
        ///     when a sink is configured to print it.
        ///
        /// That split is what #299 was missing. It needed a duration in
        /// every deployment, correctly rejected gating the stamp on a sink
        /// (which would have left the default deployment reporting no
        /// latency at all), and reached for the wall clock it already had —
        /// putting two `CLOCK_REALTIME` reads per request on a path that
        /// had none, log or no log. §9 priced them at ~100 cycles per
        /// request. The duration never needed a wall clock; it needed a
        /// stopwatch, and §4's tick clock had been one all along.
        pub fn beginRequest(server: *Self, stream: *StreamType) void {
            if (stream.log.started_ns != 0) return;
            // #425: a request starts with its connection's tag; an L4
            // line, begun at admission, before any policy set one.
            assert(stream.log.tag == 0);
            stream.log.tag = stream.conn.tag;
            // #424: a request begins with no policy edits of its own.
            if (comptime PolicyEdits.enabled) server.policy_edits.reset(server.streamIndex(stream));
            stream.log.started_ns = server.io.nowNs();
            assert(stream.log.started_ns != 0);
            if (server.access_log.sink == null) return;
            stream.log.started_wall_ns = server.io.nowWallNs();
            assert(stream.log.started_wall_ns != 0);
        }

        /// Write the access-log line this exchange owes, if any (§8): an L7
        /// exchange's, or an L4 connection's, whose whole life is its one.
        ///
        /// The caller sets `stream.log.status` and `stream.log.outcome` when it
        /// knows them; the defaults — status 0, outcome `aborted` — are
        /// deliberately the answer for the caller that does not, which is
        /// teardown. That is what lets one function serve both the path
        /// that decided an outcome and the path that never got one, with
        /// `emitted` deciding which of the two speaks for an exchange that
        /// took both.
        pub fn logExchange(server: *Self, stream: *StreamType) void {
            // #429: the policies a request owes hear of it at this line's
            // moment, logged or not.
            server.completePoliciesAtLine(stream);
            accountConnectionLine(stream);
            if (server.access_log.sink == null) return;
            if (stream.log.emitted) return;
            // Nothing was asked of this exchange: an L7 slot that idled
            // out between requests, or one reaped before its first byte.
            // The monotonic stamp is the one that answers this, because it
            // is the one taken unconditionally; the wall stamp beside it
            // says only whether a date was wanted.
            if (stream.log.started_ns == 0) return;
            stream.log.emitted = true;
            // Reached only past the `sink == null` return above, and the
            // sink is fixed at startup — `init` is its one writer, and
            // SIGHUP reopens the file behind it without ever clearing it.
            // So a stamp taken under "the log is on" cannot be missing by
            // the time the line is written.
            assert(stream.log.started_wall_ns != 0);
            // One clock for the interval, and it is not this line's date
            // clock. `nowNs` is monotonic and cannot step backwards, so
            // the subtraction below needs no saturation — where the wall
            // clock this used to read needed it against NTP.
            const now_ns = server.io.nowNs();
            assert(now_ns >= stream.log.started_ns);
            // Both indices are pool/config positions this connection has
            // carried since routing; a stale one would name another
            // operator's backend in the line, so they are checked here
            // rather than left to Zig's bounds check to turn into a panic.
            assert(stream.cluster_index < server.config.clusters.len);
            const cluster = server.config.clusters[stream.cluster_index];
            if (stream.log.endpoint_index != stream_module.LogState.endpoint_none) {
                assert(stream.log.endpoint_index < cluster.endpoints.len);
            }
            var values: LoggedHeaderValues = undefined;
            const logged = server.loggedHeaderPair(stream, &values);
            var client_cert_hex: [TlsEngine.client_fingerprint_hex_bytes]u8 = undefined;
            const entry: access_log_module.Record = .{
                .kind = switch (stream.conn.protocol) {
                    .l4 => .l4,
                    .http => .http,
                },
                .outcome = stream.log.outcome,
                .started_wall_ns = stream.log.started_wall_ns,
                .duration_ns = now_ns - stream.log.started_ns,
                .client = stream.conn.client_address,
                .upstream = if (stream.log.endpoint_index == stream_module.LogState.endpoint_none)
                    null
                else
                    cluster.endpoints[stream.log.endpoint_index],
                // A handler route sends to no cluster (#434).
                .cluster = if (stream.l7.handler_route == null) cluster.name else "",
                .bytes_in = stream.log.bytes_in,
                .bytes_out = stream.log.bytes_out,
                .method = stream.log.methodSlice(),
                .host = stream.log.hostSlice(),
                .path = stream.log.pathSlice(),
                .status = stream.log.status,
                .upstream_reused = stream.l7.upstream_was_reused,
                .upstream_replayed = stream.l7.replay_used,
                .request_headers = logged.request,
                .response_headers = logged.response,
                .client_cert_sha256 = clientCertHex(stream.conn, &client_cert_hex),
                .tag = stream.log.tag,
            };
            // A duration is never negative once saturated, and a line
            // always names a start: both are what `renderLine` prints
            // without checking, so they are checked here.
            assert(entry.started_wall_ns != 0);
            server.access_log.record(&entry);
        }

        /// The connection's verified client fingerprint as hex (#304), or
        /// null on a plaintext connection or one with no verified client.
        fn clientCertHex(
            conn: *const ConnType,
            out: *[TlsEngine.client_fingerprint_hex_bytes]u8,
        ) ?[]const u8 {
            const engine = conn.tls orelse return null;
            return engine.clientFingerprintHex(out);
        }

        /// The pick both data paths make (§7). The balancer narrows the
        /// cluster's endpoints by every rule it owns; a cluster that selected
        /// an extension picker (#417) then has that picker choose among what
        /// is left. Never returns `.extension`: that outcome ends here.
        pub fn pickEndpoint(
            server: *Self,
            cluster_index: u16,
            client: ?*const std.Io.net.IpAddress,
            tried: []const u16,
            /// The request, on the L7 path of a cluster whose pick reads it
            /// — a build's picker, or `hash` on a header or a cookie.
            request: ?*const extension.Request,
            /// The tag of what is picked for (#425): the request's, or on
            /// L4 the connection's.
            tag: u64,
        ) Balancer.Outcome {
            if (request) |view| assert(view.tag == tag);
            const load = server.endpointLoad();
            const outcome = server.balancer.pick(cluster_index, &load, server.health.healthy, client, request, tried);
            const choice = switch (outcome) {
                .extension => |choice| choice,
                .dial, .capped, .exhausted, .cluster_capped => return outcome,
            };
            assert(server.extensions_bound);
            const candidates = server.balancer.extensionCandidates(cluster_index, choice, &load);
            const input: extension.PickInput = .{
                .cluster_index = cluster_index,
                .client = client,
                .request = request,
                .tag = tag,
                .retry = tried.len >= 1,
                .panicked = choice.panicked,
                .now_ns = load.now_ns,
                .random = &server.balancer.random,
                .metrics = server.extension_metrics.picker(cluster_index),
            };
            const selection = server.config.clusters[cluster_index].pick.extension;
            const slot = callPicker(selection, &candidates, &input);
            const finished = server.balancer.finishExtension(cluster_index, choice, slot, &load, server.health.healthy);
            assert(finished.pick.endpoint_index < server.config.clusters[cluster_index].endpoints.len);
            if (!finished.fell_back) assert(slot < choice.count);
            if (finished.fell_back) {
                server.counters.increment("upstream_fallback_picks");
                server.labeled.incrementCluster(.fallback_picks, cluster_index);
            }
            return .{ .dial = finished.pick };
        }

        /// The selected picker's `pick`, by the comptime list: a switch the
        /// compiler unrolls, never a function pointer, and nothing at all
        /// in a build that lists no pickers.
        fn callPicker(
            selection: extension.Selection,
            candidates: *const extension.Candidates,
            input: *const extension.PickInput,
        ) u16 {
            assert(selection.index < runtime.extensions.pickers.len);
            assert(candidates.count() >= 1);
            inline for (runtime.extensions.pickers, 0..) |Picker, index| {
                if (selection.index == index) {
                    const picker: *Picker = @ptrCast(@alignCast(selection.instance));
                    return Picker.pick(picker, candidates, input);
                }
            }
            unreachable;
        }

        /// Whether `config` selects a request policy that consults (#437),
        /// at a listener or at one of its routes: what a build must
        /// reserve consult slots for, which `App` refuses at step zero and
        /// `bindExtensions` again for a server composed by hand.
        pub fn selectsConsultingPolicy(config: *const config_module.Config) bool {
            if (comptime !extension.listsConsultingPolicy(runtime.extensions.request_policies)) return false;
            assert(config.listeners.len >= 1);
            for (config.listeners) |*listener| {
                if (selectionsConsult(listener.request_policies)) return true;
                for (listener.routes) |*route| {
                    if (selectionsConsult(route.request_policies)) return true;
                }
            }
            return false;
        }

        fn selectionsConsult(selections: []const extension.Selection) bool {
            for (selections) |selection| {
                assert(selection.index < runtime.extensions.request_policies.len);
                inline for (runtime.extensions.request_policies, 0..) |Policy, index| {
                    if (comptime extension.policyConsults(Policy)) {
                        if (selection.index == index) return true;
                    }
                }
            }
            return false;
        }

        /// Whether `config` selects any extension (#417), checking every
        /// selection against the build's list on the way: `select` proves
        /// the index at compile time, but a hand-built config can write one.
        fn selectsExtensions(config: *const config_module.Config) bool {
            assert(config.clusters.len >= 1);
            var selects = false;
            for (config.clusters) |*cluster| {
                switch (cluster.pick) {
                    .extension => |selection| {
                        assert(selection.index < runtime.extensions.pickers.len);
                        selects = true;
                    },
                    .rr, .p2c, .hash => {},
                }
                const check = cluster.check orelse continue;
                if (check.probe) |selection| {
                    assert(selection.index < runtime.extensions.probes.len);
                    selects = true;
                }
            }
            for (config.listeners) |*listener| {
                for (listener.connection_policies) |selection| {
                    assert(selection.index < runtime.extensions.connection_policies.len);
                    selects = true;
                }
                // An SNI table belongs to an l4 listener alone (#298).
                if (listener.sni_routes.len >= 1) assert(listener.protocol == .l4);
                for (listener.sni_routes) |*route| {
                    for (route.connection_policies) |selection| {
                        assert(selection.index < runtime.extensions.connection_policies.len);
                        selects = true;
                    }
                }
                // A policy reads a request, and an l4 listener has none.
                if (listener.request_policies.len >= 1) assert(listener.protocol == .http);
                for (listener.request_policies) |selection| {
                    assert(selection.index < runtime.extensions.request_policies.len);
                    selects = true;
                }
                // A response policy reads a response, which an l4 listener
                // relays none of (#424).
                if (listener.response_policies.len >= 1) assert(listener.protocol == .http);
                for (listener.response_policies) |selection| {
                    assert(selection.index < runtime.extensions.response_policies.len);
                    selects = true;
                }
                for (listener.routes) |*route| {
                    if (selectsOnRoute(route)) {
                        assert(listener.protocol == .http);
                        selects = true;
                    }
                }
            }
            const lists = runtime.extensions.pickers.len + runtime.extensions.request_policies.len +
                runtime.extensions.response_policies.len + runtime.extensions.connection_policies.len +
                runtime.extensions.probes.len + runtime.extensions.handlers.len;
            if (lists == 0) assert(!selects);
            return selects;
        }

        /// Whether an http route selects any extension — a policy of
        /// either kind, or a handler (#434) — each checked against the
        /// build's list on the way.
        fn selectsOnRoute(route: *const router.Route) bool {
            for (route.request_policies) |selection| {
                assert(selection.index < runtime.extensions.request_policies.len);
            }
            for (route.response_policies) |selection| {
                assert(selection.index < runtime.extensions.response_policies.len);
            }
            if (route.handler) |selection| assert(selection.index < runtime.extensions.handlers.len);
            return route.request_policies.len + route.response_policies.len >= 1 or route.handler != null;
        }

        /// Hand every selected extension instance the cluster it serves
        /// (#417), once, before `start`. An instance's `bind` may take what
        /// it needs from the startup arena, and may refuse; a refusal stops
        /// the start with the instance's own error, which is why the set is
        /// `anyerror` — it is the extension author's, not this proxy's.
        pub fn bindExtensions(server: *Self, given: *const extension.Startup) anyerror!void {
            assert(!server.extensions_bound);
            assert(server.config.clusters.len >= 1);
            // #437: a consulting policy with no slot to consult from would
            // fail every request it sees — refused here, where both the
            // selections and the reservation are known.
            if (selectsConsultingPolicy(server.config) and server.consult_slots.free.len == 0) {
                return error.ConsultSlotsRequired;
            }
            // #428: what lends a build its clusters' endpoint sets.
            var lent = given.*;
            lent.endpoints_context = server;
            lent.endpoints_lookup = lookupEndpointSet;
            const startup = &lent;
            for (server.config.clusters, 0..) |*cluster, index| {
                const site: extension.ClusterSite = .{
                    .index = @intCast(index),
                    .name = cluster.name,
                    .endpoints = cluster.endpoints,
                    .states = if (cluster.slots) |slots| slots.states else &.{},
                };
                switch (cluster.pick) {
                    .extension => |selection| try bindPicker(selection, &site, startup),
                    .rr, .p2c, .hash => {},
                }
                // #436: a cluster's check kind, bound with the same site.
                const check = cluster.check orelse continue;
                if (check.probe) |selection| try bindProbe(selection, &site, startup);
            }
            for (server.config.listeners, 0..) |*listener, index| {
                const site: extension.PolicySite = .{
                    .listener_index = @intCast(index),
                    .route_index = null,
                    .cluster_index = null,
                    .routes = listener.routes,
                    .clusters = server.config.clusters,
                };
                for (listener.connection_policies) |selection| {
                    try bindFrom(runtime.extensions.connection_policies, selection, &site, startup);
                }
                for (listener.request_policies) |selection| {
                    try bindFrom(runtime.extensions.request_policies, selection, &site, startup);
                }
                for (listener.response_policies) |selection| {
                    try bindFrom(runtime.extensions.response_policies, selection, &site, startup);
                }
                try bindRoutePolicies(listener, @intCast(index), server.config.clusters, startup);
                try bindSniRoutePolicies(listener, @intCast(index), server.config.clusters, startup);
            }
            server.extensions_bound = true;
        }

        /// One l4 listener's SNI-route connection policies (#425), each
        /// bound with its route's index in the SNI table and its cluster.
        fn bindSniRoutePolicies(
            listener: *const config_module.Config.Listener,
            listener_index: u16,
            clusters: []const config_module.Config.Cluster,
            startup: *const extension.Startup,
        ) anyerror!void {
            assert(listener.sni_routes.len <= std.math.maxInt(u16));
            if (listener.sni_routes.len >= 1) assert(listener.protocol == .l4);
            for (listener.sni_routes, 0..) |*route, route_index| {
                const site: extension.PolicySite = .{
                    .listener_index = listener_index,
                    .route_index = @intCast(route_index),
                    .cluster_index = route.cluster_index,
                    .routes = listener.routes,
                    .clusters = clusters,
                };
                for (route.connection_policies) |selection| {
                    try bindFrom(runtime.extensions.connection_policies, selection, &site, startup);
                }
            }
        }

        /// One listener's route-phase policies (#417), each bound with the
        /// route it sits on and the cluster that route sends to.
        fn bindRoutePolicies(
            listener: *const config_module.Config.Listener,
            listener_index: u16,
            clusters: []const config_module.Config.Cluster,
            startup: *const extension.Startup,
        ) anyerror!void {
            assert(listener.routes.len >= 1);
            assert(listener_index < std.math.maxInt(u16));
            for (listener.routes, 0..) |*route, route_index| {
                const site: extension.PolicySite = .{
                    .listener_index = listener_index,
                    .route_index = @intCast(route_index),
                    // A handler route sends to no cluster (#434).
                    .cluster_index = if (route.handler == null) route.cluster_index else null,
                    .routes = listener.routes,
                    .clusters = clusters,
                };
                for (route.request_policies) |selection| {
                    try bindFrom(runtime.extensions.request_policies, selection, &site, startup);
                }
                for (route.response_policies) |selection| {
                    try bindFrom(runtime.extensions.response_policies, selection, &site, startup);
                }
                if (route.handler) |selection| try bindFrom(runtime.extensions.handlers, selection, &site, startup);
            }
        }

        /// Run the listener's connection policies over a connection whose
        /// client is known (#425), before anything is read for its
        /// protocol. True lets it on; false has refused it, its teardown
        /// begun. Nothing at all in a build that lists none.
        fn admittedByPolicies(server: *Self, conn: *ConnType) bool {
            if (comptime runtime.extensions.connection_policies.len == 0) return true;
            assert(conn.isLive());
            assert(conn.listener_index < server.config.listeners.len);
            const selections = server.config.listeners[conn.listener_index].connection_policies;
            const metrics = server.extension_metrics.connectionPolicies(conn.listener_index);
            var view: extension.Connection = .{
                .client = if (conn.client_address) |*address| address else null,
                .listener_index = conn.listener_index,
                .now_ns = server.io.nowNs(),
                .tag = conn.tag,
            };
            return server.admittedBy(conn, selections, metrics, &view);
        }

        /// The same, at an SNI route's phase (#425): once the hello named
        /// the route, before the dial, with the name and the cluster.
        fn admittedByRoutePolicies(
            server: *Self,
            conn: *ConnType,
            route_index: u16,
            server_name: ?[]const u8,
        ) bool {
            if (comptime runtime.extensions.connection_policies.len == 0) return true;
            assert(conn.state == .l4_peeking_client_hello);
            assert(route_index < conn.sni_routes.len);
            const route = &conn.sni_routes[route_index];
            var view: extension.Connection = .{
                .client = if (conn.client_address) |*address| address else null,
                .listener_index = conn.listener_index,
                .now_ns = server.io.nowNs(),
                .tag = conn.tag,
                .route_index = route_index,
                .cluster_index = route.cluster_index,
                .server_name = server_name,
            };
            const metrics = server.extension_metrics.sniRoutePolicies(conn.listener_index, route_index);
            return server.admittedBy(conn, route.connection_policies, metrics, &view);
        }

        /// One site's connection policies over `view`, in order; the first
        /// refusal refuses the connection and ends the run. A tag lands on
        /// the connection and in the view the next policy reads.
        fn admittedBy(
            server: *Self,
            conn: *ConnType,
            selections: []const extension.Selection,
            /// The site's slots, parallel to `selections`; empty in a build
            /// that meters nothing (#435).
            metrics: []const extension.Metrics,
            view: *extension.Connection,
        ) bool {
            assert(view.listener_index == conn.listener_index);
            assert(view.tag == conn.tag);
            assert(view.now_ns >= 1);
            assert(metrics.len == 0 or metrics.len == selections.len);
            if (selections.len == 0) return true;
            for (selections, 0..) |selection, position| {
                view.metrics = if (metrics.len == 0) .{} else metrics[position];
                switch (callConnectionPolicy(selection, view)) {
                    .proceed => noteConnectionProceeded(conn, view),
                    .proceed_with => |proceed| {
                        noteConnectionProceeded(conn, view);
                        const tag = proceed.tag orelse continue;
                        view.tag = tag;
                        conn.tag = tag;
                        // An L4 connection's line is its whole life, begun
                        // at admission; an http one's lines begin later,
                        // each from `conn.tag`.
                        if (conn.protocol == .l4) conn.stream.log.tag = tag;
                    },
                    .reject => {
                        server.refuseConnection(conn, .fin);
                        return false;
                    },
                    .reset => {
                        server.refuseConnection(conn, .rst);
                        return false;
                    },
                }
            }
            view.metrics = .{};
            return true;
        }

        /// A connection a policy refused (#425): counted, its line owed
        /// `rejected`, and its teardown begun — abortive, for an RST.
        fn refuseConnection(server: *Self, conn: *ConnType, comptime close: enum { fin, rst }) void {
            assert(conn.isLive());
            assert(!conn.close_with_rst);
            server.counters.increment("conn_policy_rejected");
            if (close == .rst) server.counters.increment("conn_policy_reset");
            conn.close_with_rst = close == .rst;
            conn.policy_refused = true;
            // An L4 connection's line began at admission; an http one's
            // would at its first head byte, which it will never read.
            server.beginRequest(conn.stream);
            conn.stream.log.outcome = .rejected;
            server.beginTeardown(conn);
            assert(conn.isTearingDown());
        }

        /// One connection policy proceeded on `conn` at `view`'s site
        /// (#425), and is owed the connection's completion. The ones that
        /// proceed are a prefix of each list: the first refusal ends a run.
        fn noteConnectionProceeded(conn: *ConnType, view: *const extension.Connection) void {
            if (comptime !ConnType.completes_connection_policies) return;
            const pending = &conn.connection_policies;
            if (view.route_index) |route_index| {
                if (pending.routed) assert(pending.route_index == route_index);
                pending.routed = true;
                pending.route_index = route_index;
                pending.route_proceeded += 1;
            } else {
                // The listener's phase runs first, and only once.
                assert(!pending.routed);
                pending.listener_proceeded += 1;
            }
        }

        /// Fold an exchange's line into its connection's sums, once
        /// (#425): what a connection policy's completion reports. An
        /// exchange that never began has no line to count.
        fn accountConnectionLine(stream: *StreamType) void {
            if (comptime !ConnType.completes_connection_policies) return;
            if (stream.log.started_ns == 0) return;
            if (stream.log.accounted) return;
            assert(stream.conn.isLive() or stream.conn.isTearingDown());
            stream.log.accounted = true;
            const pending = &stream.conn.connection_policies;
            // Sums of `u64` byte counts a connection can never approach
            // wrapping: checked rather than assumed.
            assert(pending.bytes_from_client <= std.math.maxInt(u64) - stream.log.bytes_in);
            pending.bytes_from_client += stream.log.bytes_in;
            pending.bytes_to_client += stream.log.bytes_out;
        }

        /// Every connection policy that proceeded on `conn` hears how it
        /// ended, once, at release (#425): the route's first, then the
        /// listener's, as a stack unwinds.
        fn completeConnectionPolicies(server: *Self, conn: *ConnType) void {
            if (comptime !ConnType.completes_connection_policies) return;
            const pending = conn.connection_policies;
            conn.connection_policies = .{};
            if (!pending.owed()) return;
            assert(conn.listener_index < server.config.listeners.len);
            var done: extension.ConnectionCompletion = .{
                .client = if (conn.client_address) |*address| address else null,
                .listener_index = conn.listener_index,
                .route_index = null,
                .tag = conn.tag,
                .outcome = connectionOutcome(conn),
                .started_ns = conn.birth_ns,
                .done_ns = server.io.nowNs(),
                .bytes_from_client = pending.bytes_from_client,
                .bytes_to_client = pending.bytes_to_client,
            };
            assert(done.done_ns >= done.started_ns);
            if (pending.routed) {
                assert(pending.route_index < conn.sni_routes.len);
                const route = &conn.sni_routes[pending.route_index];
                done.route_index = pending.route_index;
                completeConnectionList(
                    route.connection_policies[0..pending.route_proceeded],
                    server.extension_metrics.sniRoutePolicies(conn.listener_index, pending.route_index),
                    &done,
                );
                done.route_index = null;
            }
            const listener = &server.config.listeners[conn.listener_index];
            completeConnectionList(
                listener.connection_policies[0..pending.listener_proceeded],
                server.extension_metrics.connectionPolicies(conn.listener_index),
                &done,
            );
        }

        /// How a connection ended, as its policies hear it (#425).
        fn connectionOutcome(conn: *const ConnType) extension.ConnectionCompletion.Outcome {
            assert(conn.state == .tearing_down);
            // A refusal's line says so on either protocol.
            if (conn.policy_refused) assert(conn.stream.log.outcome == .rejected);
            if (conn.policy_refused) return .rejected;
            // Its requests had outcomes of their own.
            if (conn.protocol == .http) return .closed;
            return switch (conn.stream.log.outcome) {
                .closed => .closed,
                .aborted => .aborted,
                // A relay's line ends drained or not: a refusal is a
                // policy's, counted above, and the rest are an exchange's.
                .rejected, .shed, .timed_out, .upstream_failed => unreachable,
                .ok, .redirected, .responded => unreachable,
            };
        }

        /// One site's proceeded policies, in list order, each hearing the
        /// same completion.
        fn completeConnectionList(
            selections: []const extension.Selection,
            /// The site's slots, parallel to its whole list, of which
            /// `selections` is the proceeded prefix.
            metrics: []const extension.Metrics,
            done: *extension.ConnectionCompletion,
        ) void {
            assert(done.done_ns >= done.started_ns);
            assert(metrics.len == 0 or metrics.len >= selections.len);
            // A route's list completes only when one of its policies
            // proceeded; a listener's may be empty, its route's alone owed.
            if (done.route_index != null) assert(selections.len >= 1);
            for (selections, 0..) |selection, position| {
                done.metrics = if (metrics.len == 0) .{} else metrics[position];
                callConnectionPolicyComplete(selection, done);
            }
            done.metrics = .{};
        }

        /// The selected connection policy's `complete`, by the comptime
        /// list; nothing for a type that declares none.
        fn callConnectionPolicyComplete(
            selection: extension.Selection,
            done: *const extension.ConnectionCompletion,
        ) void {
            assert(selection.index < runtime.extensions.connection_policies.len);
            assert(done.listener_index < std.math.maxInt(u16));
            inline for (runtime.extensions.connection_policies, 0..) |Policy, index| {
                if (selection.index == index) {
                    // A type that takes no completion owes none.
                    if (comptime !extension.connectionPolicyCompletes(Policy)) return;
                    const policy: *Policy = @ptrCast(@alignCast(selection.instance));
                    return Policy.complete(policy, done);
                }
            }
            unreachable;
        }

        /// The selected connection policy's `evaluate`, by the comptime
        /// list.
        fn callConnectionPolicy(
            selection: extension.Selection,
            view: *const extension.Connection,
        ) extension.ConnectionVerdict {
            assert(selection.index < runtime.extensions.connection_policies.len);
            assert(view.listener_index < std.math.maxInt(u16));
            inline for (runtime.extensions.connection_policies, 0..) |Policy, index| {
                if (selection.index == index) {
                    const policy: *Policy = @ptrCast(@alignCast(selection.instance));
                    return Policy.evaluate(policy, view);
                }
            }
            unreachable;
        }

        /// Run the route's and the listener's response policies over a
        /// response head (#424), copying their edits for the render; false
        /// when one asked for an edit zoxy refuses. Nothing at all in a
        /// build that lists none.
        pub fn evaluateResponsePolicies(server: *Self, stream: *const StreamType, response: *const parser.ResponseHead) bool {
            if (comptime runtime.extensions.response_policies.len == 0) return true;
            const conn = stream.conn;
            assert(stream.route_index < conn.routes.len);
            const route = &conn.routes[stream.route_index];
            server.policy_edits.resetResponse();
            if (route.response_policies.len + conn.response_policies.len == 0) return true;
            const view: extension.Response = .{
                .status = response.status,
                .headers = response.headers,
                .listener_index = conn.listener_index,
                .route_index = stream.route_index,
                .cluster_index = stream.cluster_index,
                .tag = stream.log.tag,
                .now_ns = server.io.nowNs(),
            };
            if (!server.runResponsePolicies(route.response_policies, &view, true)) return false;
            return server.runResponsePolicies(conn.response_policies, &view, false);
        }

        fn runResponsePolicies(
            server: *Self,
            selections: []const extension.Selection,
            view: *const extension.Response,
            route_phase: bool,
        ) bool {
            assert(view.status >= 100);
            assert(view.listener_index < server.config.listeners.len);
            assert(selections.len <= std.math.maxInt(u16));
            for (selections) |selection| {
                const verdict = callResponsePolicy(selection, view);
                const bound = PolicyEdits.responseEditBytesOf(selection);
                server.policy_edits.takeResponse(route_phase, verdict.edits, bound) catch {
                    server.counters.increment("l7_response_policy_edit_refused");
                    return false;
                };
            }
            return true;
        }

        fn callResponsePolicy(selection: extension.Selection, view: *const extension.Response) extension.ResponseVerdict {
            assert(selection.index < runtime.extensions.response_policies.len);
            inline for (runtime.extensions.response_policies, 0..) |Policy, index| {
                if (selection.index == index) {
                    const policy: *Policy = @ptrCast(@alignCast(selection.instance));
                    return Policy.evaluate(policy, view);
                }
            }
            unreachable;
        }

        /// Bind one request or response policy (#417, #424) at its site,
        /// through the list its selection indexes.
        fn bindFrom(
            comptime list: []const type,
            selection: extension.Selection,
            site: *const extension.PolicySite,
            startup: *const extension.Startup,
        ) anyerror!void {
            assert(selection.index < list.len);
            assert(site.listener_index < std.math.maxInt(u16));
            inline for (list, 0..) |Policy, index| {
                if (selection.index == index) {
                    if (comptime !@hasDecl(Policy, "bind")) return;
                    const policy: *Policy = @ptrCast(@alignCast(selection.instance));
                    return Policy.bind(policy, site, startup);
                }
            }
            unreachable;
        }

        /// What one site's policies decided (#417): the first reject, or
        /// null when every one handed the request on — and how many did
        /// before that reject, the ones it now owes a completion (#429).
        pub const PolicyRun = struct {
            stop: ?Stop,
            proceeded: u16,
            /// The route the last policy to choose one chose (#430), as
            /// it was given: the caller judges it against its table.
            route: ?u16,

            /// What stopped the request: a status from the static reject
            /// set, or one of the stopping policy type's own answers (#431).
            pub const Stop = union(enum) {
                reject: extension.RejectStatus,
                respond: Answered,
                /// A consult that could not be made or answered, on a type
                /// that fails closed (#437): a `503`.
                unavailable,
                /// Parked on the stopping policy's consult (#437): its
                /// reply, or its failure, resumes the run.
                parked,
            };

            pub const Answered = struct {
                policy_index: u8,
                answer_index: u16,
            };

            /// The run a consult resumes (#437): from the policy that
            /// consulted, at the listener's phase or its route's, with its
            /// reply — null when the consult failed — and the route chosen
            /// before it.
            pub const Resumed = struct {
                position: u16,
                route_phase: bool,
                reply: ?*const extension.ConsultReply,
                chosen_route: ?u16,
            };
        };

        /// A run stopped by the policy at `position`, which did not
        /// proceed, with the route chosen before it.
        fn stopAt(stop: PolicyRun.Stop, position: usize, route: ?u16) PolicyRun {
            assert(position <= std.math.maxInt(u16));
            return .{ .stop = stop, .proceeded = @intCast(position), .route = route };
        }

        /// What became of a policy's consult (#437): the request parked
        /// on it, or — not made — its type's declared failure, letting
        /// the run go on or refusing the request.
        const ConsultTaken = enum { parked, open, refused };

        /// A policy's `consult` (#437): begun, the stream parked on it, or
        /// — when it cannot be made — the type's declared failure.
        fn takeConsult(
            server: *Self,
            selection: extension.Selection,
            consult: extension.Consult,
            request: *const extension.Request,
            stream: *StreamType,
            park: consult_module.Park,
        ) ConsultTaken {
            // The index came from `clusterNamed`, which finds only a
            // cluster a consult can ask.
            assert(consult.cluster_index < server.config.clusters.len);
            assert(extension.consultable(&server.config.clusters[consult.cluster_index]));
            assert(consult.request.len >= 1);
            const declared = declaredConsult(selection);
            // The tag the run has set so far is the request's (#433): the
            // consult's pick reads it, and its completion carries it, before
            // the run's caller would have written it back.
            stream.log.tag = request.tag;
            if (ConsultEngine.begin(server, stream, consult, declared.bounds, request, park)) return .parked;
            return server.consultFailed(declared.failure);
        }

        /// A consult that was not made or not answered (#437), decided by
        /// the type's declared failure: `open` lets the run go on,
        /// `closed` refuses — that refusal's own count is the `503`
        /// answer's, by `respond`.
        fn consultFailed(server: *Self, failure: extension.ConsultFailure) ConsultTaken {
            server.counters.increment("l7_policy_consult_failed");
            return switch (failure) {
                .open => .open,
                .closed => .refused,
            };
        }

        /// The verdict of the policy whose consult the run resumes (#437):
        /// its `consulted`, on the reply, or its declared failure — null
        /// for one failing closed. The consult slot goes back here, once
        /// the reply in it is read, so a later policy may consult in turn.
        fn resumedVerdict(
            server: *Self,
            selection: extension.Selection,
            request: *const extension.Request,
            stream: *StreamType,
            reply: ?*const extension.ConsultReply,
        ) ?extension.Verdict {
            assert(stream.l7.consult.slot != StreamType.L7State.Consult.slot_none);
            const declared = declaredConsult(selection);
            const decided: ?extension.Verdict = if (reply) |answer| callConsulted(selection, request, answer) else null;
            server.releaseConsultSlot(stream);
            if (decided) |verdict| {
                server.counters.increment("l7_policy_consult_replied");
                // Once per request: a second consult is the type's failure.
                if (verdict != .consult) return verdict;
            }
            return switch (server.consultFailed(declared.failure)) {
                .open => .proceed,
                .refused => null,
                .parked => unreachable,
            };
        }

        /// What the selected type declares of its consults (#437). Only a
        /// type that declares `consulted` may consult: a consult from any
        /// other is the build's bug, held to that as a `respond` naming no
        /// answer is, and named so the panic says whose.
        fn declaredConsult(selection: extension.Selection) struct {
            failure: extension.ConsultFailure,
            bounds: consult_module.Bounds,
        } {
            assert(selection.index < runtime.extensions.request_policies.len);
            inline for (runtime.extensions.request_policies, 0..) |Policy, index| {
                if (selection.index == index) {
                    if (comptime !extension.policyConsults(Policy)) {
                        @panic(@typeName(Policy) ++ " returned `consult` but declares no `consulted`");
                    }
                    return .{ .failure = Policy.consult_failure, .bounds = .{
                        .request_bytes_max = Policy.consult_request_bytes_max,
                        .reply_bytes_max = Policy.consult_reply_bytes_max,
                        .timeout_ms = Policy.consult_timeout_ms,
                    } };
                }
            }
            unreachable;
        }

        /// The selected type's `consulted` (#437): only a type that
        /// consults parked, `declaredConsult` saw to that.
        fn callConsulted(
            selection: extension.Selection,
            request: *const extension.Request,
            reply: *const extension.ConsultReply,
        ) extension.Verdict {
            assert(selection.index < runtime.extensions.request_policies.len);
            assert(reply.body.len <= constants.consult_reply_bytes_max);
            inline for (runtime.extensions.request_policies, 0..) |Policy, index| {
                if (selection.index == index) {
                    if (comptime !extension.policyConsults(Policy)) unreachable;
                    const policy: *Policy = @ptrCast(@alignCast(selection.instance));
                    return Policy.consulted(policy, request, reply);
                }
            }
            unreachable;
        }

        /// Give back the consult slot `stream` holds (#437), if any: after
        /// its reply is read, and wherever the stream ends.
        pub fn releaseConsultSlot(server: *Self, stream: *StreamType) void {
            const slot = stream.l7.consult.slot;
            if (slot == StreamType.L7State.Consult.slot_none) return;
            server.consult_slots.give(slot);
            stream.l7.consult.slot = StreamType.L7State.Consult.slot_none;
        }

        /// #424: a `proceed_with`'s edits, copied now — the view behind
        /// them is gone by the render — or false, the request refused:
        /// counted here and, through `respondPolicy`, as the policy reject
        /// it is answered as.
        fn takeEdits(
            server: *Self,
            selection: extension.Selection,
            edits: []const extension.Edit,
            stream: *const StreamType,
            route_phase: bool,
        ) bool {
            assert(selection.index < runtime.extensions.request_policies.len);
            const bound = PolicyEdits.editBytesOfSelection(selection);
            server.policy_edits.take(server.streamIndex(stream), route_phase, edits, bound) catch {
                server.counters.increment("l7_policy_edit_refused");
                return false;
            };
            return true;
        }

        /// Run `selections` over `request` in order (#417): the first
        /// reject wins. Dispatch is the comptime list's, like
        /// `callPicker`. A consult parks the run (#437); its reply or its
        /// failure resumes it from the policy that asked.
        pub fn evaluatePolicies(
            server: *Self,
            selections: []const extension.Selection,
            /// The site's slots, parallel to `selections` (#435), or empty
            /// in a build that meters nothing.
            metrics: []const extension.Metrics,
            /// The site's view, whose `tag` each `proceed_with` that sets
            /// one overwrites, so the next policy reads it (#433). The
            /// caller keeps that tag whatever the verdict.
            request: *extension.Request,
            /// The exchange the policies' edits are for (#424), and the one
            /// a consult parks.
            stream: *StreamType,
            /// Whether these are its route's policies, whose edits follow
            /// its listener's.
            route_phase: bool,
            resumed: ?PolicyRun.Resumed,
        ) PolicyRun {
            assert(server.extensions_bound);
            assert(selections.len >= 1);
            assert(selections.len <= std.math.maxInt(u16));
            assert(metrics.len == 0 or metrics.len == selections.len);
            if (resumed) |run| {
                assert(run.position < selections.len);
                assert(run.route_phase == route_phase);
            }
            // Each policy's slots are its own: none outlives its call, so
            // a later view of the request — a picker's — carries none.
            defer request.metrics = .{};
            const first: u16 = if (resumed) |run| run.position else 0;
            var route: ?u16 = if (resumed) |run| run.chosen_route else null;
            for (selections[first..], first..) |selection, position| {
                request.metrics = if (metrics.len == 0) .{} else metrics[position];
                const verdict = if (resumed != null and position == first)
                    server.resumedVerdict(selection, request, stream, resumed.?.reply) orelse
                        return stopAt(.unavailable, position, route)
                else
                    callPolicy(selection, request);
                switch (verdict) {
                    .proceed => {},
                    .proceed_with => |proceed| {
                        if (proceed.tag) |tag| request.tag = tag;
                        if (proceed.route) |index| route = index;
                        if (!server.takeEdits(selection, proceed.edits, stream, route_phase)) {
                            return stopAt(.{ .reject = .bad_request }, position, route);
                        }
                    },
                    .reject => |status| return stopAt(.{ .reject = status }, position, route),
                    .consult => |consult| {
                        const park: consult_module.Park = .{ .position = @intCast(position), .route_phase = route_phase, .chosen_route = route };
                        switch (server.takeConsult(selection, consult, request, stream, park)) {
                            .parked => return stopAt(.parked, position, route),
                            .refused => return stopAt(.unavailable, position, route),
                            .open => {},
                        }
                    },
                    .respond => |answer_index| {
                        // `extension.respond` names a declared answer; a
                        // verdict built by hand is held to the same.
                        assert(answer_index < AnswerTable.countOf(selection.index));
                        const answered: PolicyRun.Answered = .{
                            .policy_index = selection.index,
                            .answer_index = answer_index,
                        };
                        return stopAt(.{ .respond = answered }, position, route);
                    },
                }
            }
            return .{ .stop = null, .proceeded = @intCast(selections.len), .route = route };
        }

        /// The policies of one phase that handed the request on (#429):
        /// a listener's, or the route's named by `route_index`. A request
        /// owes nothing when its listener phase begins, which is the
        /// exactly-once a policy's `complete` is promised.
        pub fn notePoliciesProceeded(
            server: *Self,
            stream: *StreamType,
            route_index: ?u16,
            proceeded: u16,
            /// Whether this is a run a consult resumed (#437), which raises
            /// the count its park noted rather than noting one afresh.
            resumed: bool,
        ) void {
            if (comptime !ConnType.completes_policies) return;
            const listener = &server.config.listeners[stream.conn.listener_index];
            if (route_index) |index| {
                assert(index < listener.routes.len);
                assert(proceeded <= listener.routes[index].request_policies.len);
                if (resumed) {
                    assert(stream.policies.route_index == index);
                    assert(proceeded >= stream.policies.route_proceeded);
                } else {
                    assert(stream.policies.route_proceeded == 0);
                }
                stream.policies.route_index = index;
                stream.policies.route_proceeded = proceeded;
            } else {
                assert(proceeded <= listener.request_policies.len);
                if (resumed) {
                    assert(proceeded >= stream.policies.listener_proceeded);
                } else {
                    assert(!stream.policies.owed());
                }
                stream.policies.listener_proceeded = proceeded;
            }
        }

        /// The route and cluster routing chose: for the response policies a
        /// response meets (#424), and the completions a request owes (#429).
        pub fn noteRouted(server: *Self, stream: *StreamType, route_index: u16, cluster_index: ?u16) void {
            assert(route_index < stream.conn.routes.len);
            // Null exactly on a handler route (#434).
            assert((cluster_index == null) == (stream.conn.routes[route_index].handler != null));
            if (cluster_index) |index| assert(index < server.config.clusters.len);
            // #424: whose response policies the response head meets.
            stream.route_index = route_index;
            if (comptime !ConnType.completes_policies) return;
            stream.policies.routed = true;
            stream.policies.cluster_index = cluster_index;
        }

        /// Hand every completion the request owes (#429) over, as its
        /// access-log line would read: the hook `logExchange` runs whether
        /// or not a sink is configured, and whatever calls it first for an
        /// exchange delivers.
        pub fn completePoliciesAtLine(server: *Self, stream: *StreamType) void {
            if (comptime !ConnType.completes_policies) return;
            if (!stream.policies.owed()) return;
            // A request that ran a policy began: its first head byte set it.
            assert(stream.log.started_ns != 0);
            assert(stream.conn.protocol == .http);
            server.completePolicies(stream, switch (stream.log.outcome) {
                .ok => .ok,
                .rejected => .rejected,
                .redirected => .redirected,
                .responded => .responded,
                .shed => .shed,
                .timed_out => .timed_out,
                .upstream_failed => .upstream_failed,
                .aborted => .aborted,
                // Owed policies are an L7 request's, and an upgrade's were
                // completed at its `101`: no line that ends `closed` owes.
                .closed => unreachable,
            });
        }

        /// Every policy that handed the request on hears how it ended,
        /// once: the route's first, then the listener's, as a stack
        /// unwinds.
        pub fn completePolicies(server: *Self, stream: *StreamType, outcome: extension.RequestCompletion.Outcome) void {
            if (comptime !ConnType.completes_policies) return;
            if (!stream.policies.owed()) return;
            const pending = stream.policies;
            stream.policies = .{};
            const listener_index = stream.conn.listener_index;
            const listener = &server.config.listeners[listener_index];
            const now_ns = server.io.nowNs();
            assert(stream.log.started_ns != 0);
            assert(now_ns >= stream.log.started_ns);
            var done: extension.RequestCompletion = .{
                .listener_index = listener_index,
                .route_index = null,
                .cluster_index = pending.cluster_index,
                .tag = stream.log.tag,
                .status = stream.log.status,
                .outcome = outcome,
                .started_ns = stream.log.started_ns,
                .done_ns = now_ns,
            };
            if (pending.route_proceeded >= 1) {
                done.route_index = pending.route_index;
                const route = &listener.routes[pending.route_index];
                const metrics = server.extension_metrics.routePolicies(listener_index, pending.route_index);
                completeList(route.request_policies[0..pending.route_proceeded], metrics, &done);
            }
            done.route_index = null;
            const metrics = server.extension_metrics.listenerPolicies(listener_index);
            completeList(listener.request_policies[0..pending.listener_proceeded], metrics, &done);
        }

        fn completeList(
            selections: []const extension.Selection,
            metrics: []const extension.Metrics,
            done: *extension.RequestCompletion,
        ) void {
            assert(metrics.len == 0 or metrics.len >= selections.len);
            // Bounded by the list the site was configured with.
            for (selections, 0..) |selection, position| {
                done.metrics = if (metrics.len == 0) .{} else metrics[position];
                callPolicyComplete(selection, done);
            }
            done.metrics = .{};
        }

        fn callPolicyComplete(selection: extension.Selection, done: *const extension.RequestCompletion) void {
            assert(selection.index < runtime.extensions.request_policies.len);
            assert(done.done_ns >= done.started_ns);
            inline for (runtime.extensions.request_policies, 0..) |Policy, index| {
                if (selection.index == index) {
                    // A type that takes no completion owes none.
                    if (comptime !extension.policyCompletes(Policy)) return;
                    const policy: *Policy = @ptrCast(@alignCast(selection.instance));
                    return Policy.complete(policy, done);
                }
            }
            unreachable;
        }

        fn callPolicy(selection: extension.Selection, request: *const extension.Request) extension.Verdict {
            assert(selection.index < runtime.extensions.request_policies.len);
            assert(request.path.len >= 1);
            inline for (runtime.extensions.request_policies, 0..) |Policy, index| {
                if (selection.index == index) {
                    const policy: *Policy = @ptrCast(@alignCast(selection.instance));
                    return Policy.evaluate(policy, request);
                }
            }
            unreachable;
        }

        /// The endpoint set of the cluster named `cluster_name` (#428), for
        /// a build to change while it serves: null for a cluster that
        /// reserved no slots, or none of that name.
        pub fn lookupEndpointSet(context: *anyopaque, cluster_name: []const u8) ?extension.EndpointSet {
            const server: *Self = @ptrCast(@alignCast(context));
            assert(server.config.clusters.len >= 1);
            for (server.config.clusters, 0..) |*cluster, index| {
                if (!std.mem.eql(u8, cluster.name, cluster_name)) continue;
                if (cluster.slots == null) return null;
                // The resolver writes a cluster that follows names (#481):
                // a build's own updates would race it.
                if (cluster.dns != null) return null;
                return .{ .context = server, .cluster_index = @intCast(index), .replace_fn = replaceThunk };
            }
            return null;
        }

        fn replaceThunk(
            context: *anyopaque,
            cluster_index: u16,
            endpoints: []const extension.EndpointSet.Endpoint,
        ) extension.EndpointSet.UpdateError!void {
            const server: *Self = @ptrCast(@alignCast(context));
            return server.replaceEndpoints(cluster_index, endpoints);
        }

        /// Whether anything still holds slot (`cluster_index`,
        /// `endpoint_index`) (#428): a lease or an L4 connection, a parked
        /// connection, a stream whose line or owed completion names it, an
        /// HTTP/2 origin connection, or a probe still out. Scanned rather
        /// than counted: an update is a control-plane call, and the scan is
        /// bounded by the pools.
        pub fn endpointReferenced(server: *const Self, cluster_index: u16, endpoint_index: u16) bool {
            assert(cluster_index < server.config.clusters.len);
            assert(endpoint_index < server.config.clusters[cluster_index].endpoints.len);
            const key = server.upstreams.keys.key(cluster_index, endpoint_index);
            if (server.endpointLoad().inFlight(key) != 0) return true;
            if (server.upstreams.parkedAt(key)) return true;
            if (streamsName(&server.streams, cluster_index, endpoint_index)) return true;
            if (streamsName(&server.shared_streams, cluster_index, endpoint_index)) return true;
            for (server.h2_origins.slots) |*slot| {
                if (!server.h2_origins.isAcquired(slot)) continue;
                if (slot.cluster_index == cluster_index and slot.endpoint_index == endpoint_index) return true;
            }
            return server.health.probing(cluster_index, endpoint_index);
        }

        fn streamsName(pool: *const Pool(StreamType), cluster_index: u16, endpoint_index: u16) bool {
            assert(endpoint_index <= constants.endpoint_index_max);
            for (pool.slots) |*stream| {
                if (!pool.isAcquired(stream)) continue;
                // The owed completion first: it names its own cluster,
                // whatever routing has since made of the stream's.
                if (comptime ConnType.completes_picks) {
                    const pick = &stream.pick;
                    if (pick.active and pick.cluster_index == cluster_index and pick.endpoint_index == endpoint_index) return true;
                }
                if (stream.cluster_index != cluster_index) continue;
                if (stream.log.endpoint_index == endpoint_index) return true;
            }
            return false;
        }

        /// Tell cluster `cluster_index`'s picker its endpoints changed
        /// (#428), when it selects a build's picker that declares
        /// `endpointsChanged`: the site as `bind` saw it, the slots as they
        /// now stand.
        pub fn notifyEndpointsChanged(server: *Self, cluster_index: u16) void {
            assert(cluster_index < server.config.clusters.len);
            assert(!server.endpoints_notifying);
            const cluster = &server.config.clusters[cluster_index];
            const selection = switch (cluster.pick) {
                .extension => |selection| selection,
                .rr, .p2c, .hash => return,
            };
            assert(selection.index < runtime.extensions.pickers.len);
            const site: extension.ClusterSite = .{
                .index = cluster_index,
                .name = cluster.name,
                .endpoints = cluster.endpoints,
                .states = if (cluster.slots) |slots| slots.states else &.{},
            };
            if (site.states.len != 0) assert(site.states.len == site.endpoints.len);
            inline for (runtime.extensions.pickers, 0..) |Picker, index| {
                if (selection.index == index) {
                    if (comptime !@hasDecl(Picker, "endpointsChanged")) return;
                    const picker: *Picker = @ptrCast(@alignCast(selection.instance));
                    server.endpoints_notifying = true;
                    defer server.endpoints_notifying = false;
                    return Picker.endpointsChanged(picker, &site);
                }
            }
            unreachable;
        }

        /// Make `endpoints` the set of cluster `cluster_index`, which must
        /// have reserved slots (#428): see `endpoint_sets.replace`.
        pub fn replaceEndpoints(
            server: *Self,
            cluster_index: u16,
            endpoints: []const extension.EndpointSet.Endpoint,
        ) extension.EndpointSet.UpdateError!void {
            assert(cluster_index < server.config.clusters.len);
            assert(server.config.clusters[cluster_index].slots != null);
            // Never from inside a picker's `endpointsChanged`: that would
            // recurse through this very call.
            assert(!server.endpoints_notifying);
            return endpoint_sets.replace(server, cluster_index, endpoints);
        }

        fn bindProbe(
            selection: extension.Selection,
            site: *const extension.ClusterSite,
            startup: *const extension.Startup,
        ) anyerror!void {
            assert(selection.index < runtime.extensions.probes.len);
            assert(site.endpoints.len >= 1);
            inline for (runtime.extensions.probes, 0..) |Probe, index| {
                if (selection.index == index) {
                    if (comptime !@hasDecl(Probe, "bind")) return;
                    const instance: *Probe = @ptrCast(@alignCast(selection.instance));
                    return Probe.bind(instance, site, startup);
                }
            }
            unreachable;
        }

        fn bindPicker(
            selection: extension.Selection,
            site: *const extension.ClusterSite,
            startup: *const extension.Startup,
        ) anyerror!void {
            assert(selection.index < runtime.extensions.pickers.len);
            assert(site.endpoints.len >= 1);
            inline for (runtime.extensions.pickers, 0..) |Picker, index| {
                if (selection.index == index) {
                    if (comptime !@hasDecl(Picker, "bind")) return;
                    const picker: *Picker = @ptrCast(@alignCast(selection.instance));
                    return Picker.bind(picker, site, startup);
                }
            }
            unreachable;
        }

        /// Record a pick whose completion is owed (#423), when its
        /// cluster's picker declares `complete`. Every pick finds none
        /// owed — on any cluster — because the attempt it replaces
        /// completed first: that is the exactly-once the contract states.
        pub fn notePick(
            server: *Self,
            stream: *StreamType,
            cluster_index: u16,
            endpoint_index: u16,
            retry: bool,
        ) void {
            if (comptime !ConnType.completes_picks) return;
            assert(!stream.pick.active);
            assert(endpoint_index < server.config.clusters[cluster_index].endpoints.len);
            const selection = switch (server.config.clusters[cluster_index].pick) {
                .extension => |selection| selection,
                .rr, .p2c, .hash => return,
            };
            if (!selectionCompletes(selection)) return;
            stream.pick = .{
                .active = true,
                .retry = retry,
                .cluster_index = cluster_index,
                .endpoint_index = endpoint_index,
                .picked_ns = server.io.nowNs(),
            };
        }

        /// The owed pick's attempt has a connection to send on (#423): a
        /// dial completed, a parked one was taken, or its stream opened on
        /// an HTTP/2 origin connection.
        pub fn notePickConnected(server: *Self, stream: *StreamType) void {
            if (comptime !ConnType.completes_picks) return;
            if (!stream.pick.active) return;
            assert(stream.pick.connected_ns == 0);
            stream.pick.connected_ns = server.io.nowNs();
            assert(stream.pick.connected_ns >= stream.pick.picked_ns);
        }

        /// The owed pick's response head arrived (#423).
        pub fn notePickHead(server: *Self, stream: *StreamType) void {
            if (comptime !ConnType.completes_picks) return;
            if (!stream.pick.active) return;
            assert(stream.pick.head_ns == 0);
            stream.pick.head_ns = server.io.nowNs();
            assert(stream.pick.head_ns >= stream.pick.picked_ns);
        }

        /// Hand the owed completion over, if one is owed (#423): called at
        /// every place an attempt's outcome becomes final, the first of
        /// which delivers it, and at every place a stream is turned round
        /// or released, which delivers whatever no outcome claimed.
        pub fn completePick(server: *Self, stream: *StreamType, outcome: extension.Completion.Outcome) void {
            if (comptime !ConnType.completes_picks) return;
            if (!stream.pick.active) return;
            const pending = stream.pick;
            stream.pick = .{};
            const now_ns = server.io.nowNs();
            assert(now_ns >= pending.picked_ns);
            const cluster = &server.config.clusters[pending.cluster_index];
            assert(pending.endpoint_index < cluster.endpoints.len);
            const key = server.balancer.keys.key(pending.cluster_index, pending.endpoint_index);
            const l4 = stream.conn.protocol == .l4;
            const done: extension.Completion = .{
                .cluster_index = pending.cluster_index,
                .endpoint_index = pending.endpoint_index,
                .identity = server.balancer.endpoint_hashes[key],
                .retry = pending.retry,
                .picked_ns = pending.picked_ns,
                .connected_ns = if (pending.connected_ns == 0) null else pending.connected_ns,
                .head_ns = if (pending.head_ns == 0) null else pending.head_ns,
                .done_ns = now_ns,
                .outcome = outcome,
                .tag = stream.log.tag,
                .bytes_from_client = if (l4) stream.log.bytes_in else 0,
                .bytes_to_client = if (l4) stream.log.bytes_out else 0,
                .metrics = server.extension_metrics.picker(pending.cluster_index),
            };
            callComplete(cluster.pick.extension, &done);
        }

        /// An attempt that failed on the origin's side (#423): it completes
        /// `connect_failed` when it never had a connection to send on — an
        /// HTTP/2 origin connection its exchange waited on, still dialing,
        /// handshaking, or with no stream free for it yet — and `failed`
        /// once it had.
        pub fn completePickFailed(server: *Self, stream: *StreamType) void {
            if (comptime !ConnType.completes_picks) return;
            if (!stream.pick.active) return;
            server.completePick(stream, if (stream.pick.connected_ns == 0) .connect_failed else .failed);
        }

        /// The last chance to complete a stream's pick (#423), as the
        /// stream is given back. An L4 relay that connected ends here, and
        /// `closed` is its ordinary outcome; whatever else is still owed
        /// here ended before any outcome could claim it.
        fn completePickAtRelease(server: *Self, stream: *StreamType) void {
            if (comptime !ConnType.completes_picks) return;
            if (!stream.pick.active) return;
            const relayed = stream.conn.protocol == .l4 and stream.pick.connected_ns != 0;
            server.completePick(stream, if (relayed) .closed else .aborted);
        }

        fn selectionCompletes(selection: extension.Selection) bool {
            assert(selection.index < runtime.extensions.pickers.len);
            inline for (runtime.extensions.pickers, 0..) |Picker, index| {
                if (selection.index == index) return comptime extension.pickerCompletes(Picker);
            }
            unreachable;
        }

        fn callComplete(selection: extension.Selection, done: *const extension.Completion) void {
            assert(selection.index < runtime.extensions.pickers.len);
            assert(done.done_ns >= done.picked_ns);
            inline for (runtime.extensions.pickers, 0..) |Picker, index| {
                if (selection.index == index) {
                    // `notePick` owes completions only to pickers that take them.
                    if (comptime !extension.pickerCompletes(Picker)) unreachable;
                    const picker: *Picker = @ptrCast(@alignCast(selection.instance));
                    return Picker.complete(picker, done);
                }
            }
            unreachable;
        }

        /// Count what a pick did beyond dialing (#390): it chose an
        /// endpoint the health mask had ejected, or its cluster sat below
        /// its panic threshold. One site for both pick callers — the L7
        /// exchange (every try, retries included) and the L4 dial — so
        /// the per-cluster families and their process totals cannot be
        /// written apart, which `Labeled.reconciles` holds them to.
        pub fn witnessPick(server: *Self, cluster_index: u16, chosen: *const Balancer.Pick) void {
            assert(cluster_index < server.config.clusters.len);
            assert(chosen.endpoint_index < server.config.clusters[cluster_index].endpoints.len);
            if (chosen.ejected) {
                server.counters.increment("upstream_ejected_picks");
                server.labeled.incrementCluster(.ejected_picks, cluster_index);
            }
            if (chosen.panicked) {
                server.counters.increment("upstream_panic_picks");
                server.labeled.incrementCluster(.panic_picks, cluster_index);
            }
            if (chosen.standby) {
                server.counters.increment("upstream_standby_picks");
                server.labeled.incrementCluster(.standby_picks, cluster_index);
            }
        }

        /// Turn Nagle off on a connected socket (§4), unless it is a
        /// socket file's (#303). A unix socket has no Nagle to turn off,
        /// and Linux refuses the TCP-level option there with EOPNOTSUPP:
        /// asking would count a kernel-pressure error on every connection
        /// a `unix:` listener or endpoint carries, on the counter whose
        /// rises are meant to page someone. The caller knows which the
        /// socket is — the listener's bind for an accepted one, the
        /// endpoint for a dialed one — so it says.
        pub fn disableNagle(server: *Self, socket: IoType.Socket, unix_socket: bool) void {
            if (unix_socket) return;
            server.io.setNodelay(socket) catch |err| {
                server.witnessKernelPressure(.set_option, err);
            };
        }

        /// Whether a cluster's endpoint is a socket path (#303): what a
        /// dialed socket's `disableNagle` is told.
        pub fn endpointIsUnix(server: *const Self, cluster_index: u16, endpoint_index: u16) bool {
            assert(cluster_index < server.config.clusters.len);
            const endpoints = server.config.clusters[cluster_index].endpoints;
            assert(endpoint_index < endpoints.len);
            return endpoints[endpoint_index] == .unix;
        }

        /// Count Unexpected failures under kernel pressure (§8).
        /// Each call records the operation and the seam's classification.
        /// zev delivers the raw errno beside every result, on both of its
        /// backends, including network errors that fall through to
        /// Unexpected.
        pub fn witnessKernelPressure(
            server: *Self,
            comptime op: counters_module.Counters.KernelPressureOp,
            err: anyerror,
        ) void {
            if (err != error.Unexpected) return;
            server.counters.increment("kernel_pressure_errors");
            server.counters.increment(comptime op.counter());
            // The seam classified this while the completion was still in
            // hand; reading it here is why the op and the cause always
            // describe the same failure. Both partition the same total.
            const pressure = server.io.lastPressure();
            switch (pressure.cause) {
                inline else => |cause| server.counters.increment(
                    comptime counters_module.Counters.causeCounter(cause),
                ),
            }
            // Kept raw so an `.other` is a lead rather than a dead end: the
            // classification names only the errnos worth acting on
            // differently, and this is how the rest stay visible.
            server.last_pressure_errno = pressure.errno;
            // The partition, checked where it is maintained rather than
            // only where `reconcile` happens to run. A site that increments
            // the total on its own leaves the two unequal, and the next
            // witness call trips here — which is how the third `setNodelay`
            // site was found still doing exactly that, on a path the old
            // simulator could not fail and so 64 sim seeds never reached.
            assert(server.counters.kernelPressureTotal() ==
                server.counters.get("kernel_pressure_errors"));
            assert(server.counters.kernelPressureCauseTotal() ==
                server.counters.get("kernel_pressure_errors"));
        }

        /// §8 watermarks before walls: recompute one pool's pressure flag
        /// with hysteresis after an acquire/release. The engage crossing
        /// is witnessed by its counter; the wall (the pool's shed rung)
        /// still backs it up if pressure fails to relieve the load in
        /// time. One rule for all five pools.
        fn updatePressureFlag(
            server: *Self,
            flag: *bool,
            held: u32,
            capacity: u32,
            comptime counter: []const u8,
        ) void {
            assert(held <= capacity);
            // The comptime block pins the watermark shape at production
            // size only; these pin it for every injected pool size too.
            assert(constants.poolPressureOn(capacity) > constants.poolPressureOff(capacity));
            assert(constants.poolPressureOn(capacity) <= capacity);
            if (flag.*) {
                if (held <= constants.poolPressureOff(capacity)) {
                    flag.* = false;
                }
            } else if (held >= constants.poolPressureOn(capacity)) {
                flag.* = true;
                server.counters.increment(counter);
            }
        }

        fn updateRelayPressure(server: *Self) void {
            server.updatePressureFlag(
                &server.relay_pressure,
                server.relay_buffers.acquired_count,
                @intCast(server.relay_buffers.slots.len),
                "relay_pressure_engaged",
            );
        }

        fn updateConnPressure(server: *Self) void {
            server.updatePressureFlag(
                &server.conn_pressure,
                server.conns.acquired_count,
                @intCast(server.conns.slots.len),
                "conn_pressure_engaged",
            );
        }

        fn updateUpstreamPressure(server: *Self) void {
            server.updatePressureFlag(
                &server.upstream_pressure,
                server.upstreams.slot_pool.acquired_count,
                @intCast(server.upstreams.slot_pool.slots.len),
                "upstream_pressure_engaged",
            );
        }

        fn updateUpstreamHeadPressure(server: *Self) void {
            // Reachable only through an acquire or release, both of which
            // imply a nonzero pool — the watermark math needs that.
            assert(server.upstream_head_buffers.slots.len >= 1);
            server.updatePressureFlag(
                &server.upstream_head_pressure,
                server.upstream_head_buffers.acquired_count,
                @intCast(server.upstream_head_buffers.slots.len),
                "upstream_head_pressure_engaged",
            );
        }

        fn updateHeadPressure(server: *Self) void {
            // Reachable only through a bind or return, both of which imply
            // a registered ring — so the capacity the watermark math needs
            // to be nonzero always is.
            assert(server.head_buffers_capacity >= 1);
            server.updatePressureFlag(
                &server.head_pressure,
                server.head_buffers_in_use,
                server.head_buffers_capacity,
                "head_pressure_engaged",
            );
        }

        /// Any pressure an *idle* downstream connection holds capacity
        /// against (§8): it pins a conn slot, and its next body relay
        /// claims a relay buffer. Drives only the idle-timeout division —
        /// quiet connections reap sooner; serving ones are untouched.
        pub fn downstreamPressured(server: *const Self) bool {
            return server.relay_pressure or server.conn_pressure;
        }

        /// The §8 keep-alive suppression signal for the L7 render's
        /// persistence decision: relay pressure only. Conn-slot occupancy
        /// deliberately stays out — a conn pool held by *serving*
        /// connections is the steady state of a keep-alive workload, not
        /// imminent exhaustion, and closing them churns the population
        /// into synchronized reconnect waves (#57). Slot scarcity is
        /// answered by the idle-timeout division and the admit-time wall,
        /// never by closing connections that are doing work.
        pub fn keepAliveSuppressed(server: *const Self) bool {
            return server.relay_pressure;
        }

        /// The live occupancy of all five pools, read straight off them
        /// for a scrape or the exit tally (§8). The only producer of
        /// `Counters.Gauges` — nothing mirrors these levels, so nothing
        /// can disagree with the pool it reports.
        ///
        /// This is what the `*_shed_*` counters cannot show: a shed says
        /// the wall was *hit*, and by then the connection is already being
        /// answered 503. The levels show the approach, which is the only
        /// way to size `limits` before a run rather than after it.
        pub fn gauges(server: *const Self) counters_module.Counters.Gauges {
            const snapshot: counters_module.Counters.Gauges = .{
                .conn_slots_in_use = server.conns.acquired_count,
                .conn_slots_capacity = server.conns.capacity(),
                .relay_buffers_in_use = server.relay_buffers.acquired_count,
                .relay_buffers_capacity = server.relay_buffers.capacity(),
                .upstream_slots_leased = server.upstreams.leasedCount(),
                .upstream_slots_parked = server.upstreams.parkedCount(),
                .upstream_slots_capacity = server.upstreams.capacity(),
                .head_buffers_in_use = server.head_buffers_in_use,
                .head_buffers_capacity = server.head_buffers_capacity,
                .upstream_head_buffers_in_use = server.upstream_head_buffers.acquired_count,
                .upstream_head_buffers_capacity = server.upstream_head_buffers.capacity(),
                .kernel_pressure_last_errno = server.last_pressure_errno,
                .health_endpoints_checked = server.health.checked_count,
                .health_endpoints_ejectable = server.health.ejectable_count,
                .health_endpoints_unhealthy = server.health.unhealthy_count,
            };
            // Asserted at the producer, not in the renderer: a level past
            // its capacity would mean a pool miscounted, and that is a bug
            // here, not a formatting problem there.
            assert(snapshot.valid());
            return snapshot;
        }

        /// The §8 upstream-pool acquire/release pair: the pressure flag
        /// recomputes on exactly the transitions that move
        /// `acquired_count` (park/checkout do not), so the callers can
        /// never miss a crossing.
        pub fn acquireUpstream(
            server: *Self,
            cluster_index: u16,
            endpoint_index: u16,
        ) ?*upstream_module.UpstreamPool(IoType).Upstream {
            const leased = server.upstreams.acquire(cluster_index, endpoint_index) orelse return null;
            // The pool honored the request: a freshly leased slot is
            // unparked and carries the identity the pressure recompute and
            // the P2C load table now read back.
            assert(!leased.parked);
            assert(leased.cluster_index == cluster_index);
            assert(leased.endpoint_index == endpoint_index);
            server.updateUpstreamPressure();
            return leased;
        }

        /// The per-endpoint in-flight view both policies read (§7): the
        /// pool's L7 leases beside the server's L4 charges. Built at the
        /// read rather than stored, so it cannot drift from either
        /// writer.
        pub fn endpointLoad(server: *const Self) upstream_module.Load {
            return .{
                .l7 = server.upstreams.leased_counts,
                .l4 = server.l4_inflight,
                .restored_at_ns = server.health.restored_at_ns,
                .now_ns = server.io.nowNs(),
            };
        }

        /// Charge one endpoint for a connection this proxy is carrying
        /// that holds no upstream *slot* — an L4 relay's dial about to go
        /// out, or a #180 tunnel, which after `101` is the same thing: the
        /// counterpart of `acquireUpstream`. The `max_inflight` view sums
        /// this beside the pool's L7 leases precisely because both are work
        /// the origin is carrying (§7), so a tunnel keeps being counted for
        /// its whole life without pinning a shared slot. The endpoint is
        /// recorded on the connection so the release cannot guess, and so a
        /// slot that never dialed releases nothing.
        pub fn chargeEndpoint(server: *Self, conn: *ConnType, cluster_index: u16, endpoint_index: u16) void {
            assert(conn.protocol == .l4 or conn.stream.phase == .exchanging);
            assert(conn.charged_endpoint == stream_module.LogState.endpoint_none);
            const key = server.upstreams.keys.key(cluster_index, endpoint_index);
            server.l4_inflight[key] += 1;
            // Every charge is held by a live conn slot, so one endpoint's
            // count can never pass the conn pool's own size — the same
            // shape `leased_counts` asserts against the upstream pool, and
            // a far tighter canary for a missed release than the type's
            // ceiling would be.
            assert(server.l4_inflight[key] <= server.conns.capacity());
            conn.charged_cluster = cluster_index;
            conn.charged_endpoint = endpoint_index;
        }

        /// The release side, from the one place every L4 teardown passes
        /// through. Idempotent by the sentinel: a connection shed before
        /// its dial, or torn down twice, has nothing charged.
        fn releaseL4(server: *Self, conn: *ConnType) void {
            if (conn.charged_endpoint == stream_module.LogState.endpoint_none) return;
            const key = server.upstreams.keys.key(conn.charged_cluster, conn.charged_endpoint);
            assert(server.l4_inflight[key] >= 1);
            server.l4_inflight[key] -= 1;
            conn.charged_endpoint = stream_module.LogState.endpoint_none;
        }

        pub fn releaseUpstream(
            server: *Self,
            leased: *upstream_module.UpstreamPool(IoType).Upstream,
        ) void {
            // A parked slot must be unparked before release (its idle-list
            // links would dangle), and at least this slot is leased.
            assert(!leased.parked);
            assert(server.upstreams.leasedCount() >= 1);
            // A slot released mid-exchange — teardown, a static response,
            // a stale replay — usually still holds its head buffer; one
            // that never got one (the shed at its own head acquire) or
            // released it at park arrives here empty-handed. One
            // conditional chokepoint, so no release path can leak it.
            if (leased.head_buffer != null) {
                server.releaseUpstreamHeadBuffer(leased);
            }
            // The same chokepoint for an HTTPS origin's session (#296):
            // every release path — teardown, reap, ejection, replay —
            // gives it back here, so none can leak a libcrypto session.
            if (leased.tls != null) UpstreamTls.release(server, leased);
            server.upstreams.release(leased);
            server.updateUpstreamPressure();
        }

        /// The §5 upstream head-buffer pair: acquired at the request-head
        /// render, released before the slot parks or with the slot itself.
        /// Both sides recompute the watermark.
        pub fn acquireUpstreamHeadBuffer(server: *Self) ?*upstream_module.HeadBuffer {
            const head_buffer = server.upstream_head_buffers.acquire() orelse return null;
            server.updateUpstreamHeadPressure();
            return head_buffer;
        }

        pub fn releaseUpstreamHeadBuffer(
            server: *Self,
            leased: *upstream_module.UpstreamPool(IoType).Upstream,
        ) void {
            const head_buffer = leased.head_buffer orelse unreachable;
            leased.head_buffer = null;
            server.upstream_head_buffers.release(head_buffer);
            server.updateUpstreamHeadPressure();
        }

        /// The idle timeout to apply now, shortened under downstream
        /// pressure so quiet connections return their buffers and slots
        /// sooner (§8). Only the idle deadline is biased — the connect
        /// deadline is a correctness bound and stays fixed. Because a
        /// timer never moves *earlier* once armed (§4), this reaches a
        /// connection at its next deadline store (activity or
        /// half-close), not retroactively; the admit-time wall covers
        /// connections that never transact again.
        pub fn idleTimeoutMs(server: *const Self) u32 {
            const configured = server.config.idle_timeout_ms;
            if (!server.downstreamPressured()) return configured;
            return @max(configured / constants.pressure_idle_divisor, 1);
        }

        /// The deadline for a connection parked from now on, further
        /// shortened under upstream pressure so idle parked sockets free
        /// their slots for fresh dials before the 503 wall (§8). It
        /// bases on `idleTimeoutMs`, so downstream pressure alone already
        /// shortens parked deadlines — a deliberate cross-pool coupling:
        /// under any pressure, idle capacity of every kind reaps sooner.
        /// Lazy like the idle bias: it reaches a connection at its next
        /// park, never retroactively.
        pub fn parkedTimeoutMs(server: *const Self) u32 {
            const base = server.idleTimeoutMs();
            if (!server.upstream_pressure) return base;
            return @max(base / constants.pressure_idle_divisor, 1);
        }

        /// An exchange's next deadline, `timeout_ms` from now: an
        /// admission stream's is its connection's, and a multiplexed
        /// exchange's (#275, #449) is its own, kept behind the connection's
        /// one timer (`storeSharedDeadline`).
        pub fn storeExchangeDeadline(server: *Self, stream: *StreamType, timeout_ms: u32) void {
            assert(stream.conn.stream == stream or stream.muxed());
            assert(timeout_ms >= 1);
            if (stream.muxed()) return server.storeSharedDeadline(stream, timeout_ms);
            server.storeDeadline(stream.conn, timeout_ms);
        }

        /// A multiplexed exchange's deadline (#275): its own, clamped under
        /// its request cap as an admission stream's is under the
        /// connection's — and covered by the connection's one timer, which
        /// a deadline earlier than its target moves and re-bases. A later
        /// one is found when the timer next fires (`H2Driver.expire`).
        fn storeSharedDeadline(server: *Self, stream: *StreamType, timeout_ms: u32) void {
            const conn = stream.conn;
            assert(stream.muxed());
            const expected: ConnType.State = if (stream.mux == .h2) .h2 else .h3;
            assert(conn.state == expected);
            var deadline_ns = server.io.nowNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
            if (stream.l7.request_deadline_ns != 0) {
                deadline_ns = @min(deadline_ns, stream.l7.request_deadline_ns);
            }
            stream.deadline_ns = deadline_ns;
            assert(stream.deadline_ns != 0);
            if (deadline_ns >= conn.deadline_ns) return;
            conn.deadline_ns = deadline_ns;
            server.rebaseTimer(conn);
        }

        /// An HTTP/2 connection's own idle window, from its client's latest
        /// activity (#275): kept in its slot apart from the exchanges'
        /// deadlines, the connection's timer aimed at the first of them all.
        /// Only ever later than before, so the lazy re-arm finds it (§4).
        pub fn storeH2IdleDeadline(server: *Self, conn: *ConnType) void {
            const slot = conn.h2.?;
            assert(conn.state == .h2);
            server.storeDeadline(conn, server.idleTimeoutMs());
            slot.idle_deadline_ns = conn.deadline_ns;
            refreshH2Deadline(conn);
        }

        /// Aim an HTTP/2 connection's stored deadline at the first of its
        /// idle window and its exchanges' deadlines.
        pub fn refreshH2Deadline(conn: *ConnType) void {
            const slot = conn.h2.?;
            assert(conn.state == .h2);
            var deadline_ns = slot.idle_deadline_ns;
            const streams_max = slot.session.config.concurrent_streams_max;
            var cursor = conn.h2_streams;
            var visited: u32 = 0;
            while (cursor) |stream| : (cursor = stream.h2_next) {
                assert(visited < streams_max);
                visited += 1;
                // An ending exchange waits on its forced ops, not a clock.
                if (stream.ending) continue;
                if (stream.deadline_ns != 0) deadline_ns = @min(deadline_ns, stream.deadline_ns);
            }
            assert(deadline_ns != 0);
            conn.deadline_ns = deadline_ns;
        }

        /// The §6 max-lifetime cap has passed for `conn`.
        pub fn lifetimeOver(server: *const Self, conn: *const ConnType) bool {
            assert(conn.birth_ns != 0);
            if (server.config.max_lifetime_ms == 0) return false;
            const cap_ns = conn.birth_ns + @as(u64, server.config.max_lifetime_ms) * std.time.ns_per_ms;
            return server.io.nowNs() >= cap_ns;
        }

        /// Re-base the timer under an exchange's narrowed deadline: its
        /// connection's, for the reason `storeExchangeDeadline` gives.
        pub fn rebaseExchangeDeadline(server: *Self, stream: *StreamType) void {
            assert(!stream.conn.isTearingDown());
            // A multiplexed exchange's store re-based already, if it had to.
            if (stream.muxed()) return;
            assert(stream.conn.stream == stream);
            server.rebaseDeadline(stream.conn);
        }

        /// Whether the exchange on `stream` is ending under a completion
        /// just delivered on it — today exactly when its connection is
        /// being torn down, the one way an exchange ends with ops still in
        /// flight. Every completion on an exchange's op asks this first, so
        /// an exchange that can end apart from its connection (#275)
        /// changes the answer here rather than at every op.
        pub fn exchangeEnding(stream: *const StreamType) bool {
            assert(stream.conn.stream == stream or stream.muxed());
            if (stream.ending) assert(stream.muxed());
            return stream.ending or stream.conn.isTearingDown();
        }

        /// Go on with whatever is ending the exchange — its connection's
        /// teardown — now that one more of its ops has delivered.
        pub fn continueExchangeEnd(server: *Self, stream: *StreamType) void {
            assert(exchangeEnding(stream));
            if (stream.muxed()) return server.continueSharedStreamEnd(stream);
            assert(stream.conn.state == .tearing_down);
            server.continueTeardown(stream.conn);
        }

        /// End an exchange that cannot finish, its client told so: an
        /// admission stream's by tearing its connection down, which is the
        /// one way its client can be told; a multiplexed one's by resetting
        /// its stream, the connection serving on (#275).
        pub fn endExchange(server: *Self, stream: *StreamType) void {
            assert(!exchangeEnding(stream));
            if (!stream.muxed()) return server.beginTeardown(stream.conn);
            H2ExchangeType.fail(server, stream);
        }

        /// A multiplexed exchange ends on its own (#275): everything it has
        /// in flight forced — its upstream shut, its dial cancelled — and
        /// its slot back once the last of that delivers. Idempotent: an
        /// exchange already ending is on its way.
        pub fn endSharedStream(server: *Self, stream: *StreamType) void {
            assert(stream.muxed());
            if (stream.ending) return;
            server.quiesceSharedStream(stream);
            server.continueSharedStreamEnd(stream);
        }

        /// What `endSharedStream` and a connection's teardown both do to a
        /// multiplexed exchange before waiting for it: mark it ending, and
        /// force every op it has armed to deliver.
        fn quiesceSharedStream(server: *Self, stream: *StreamType) void {
            assert(stream.muxed());
            assert(!stream.ending);
            stream.ending = true;
            // Its deadline no longer applies: the forced ops end it.
            stream.deadline_ns = 0;
            server.upstreamShutdown(stream);
            // A dial-timeout verdict may already have its cancel in flight.
            if (stream.armed.connect and !stream.armed.connect_cancel) {
                server.armConnectCancel(stream);
            }
        }

        /// One more of an ending multiplexed exchange's ops delivered: once
        /// none is left, the slot goes back — and a connection tearing down
        /// that waited on it goes on.
        fn continueSharedStreamEnd(server: *Self, stream: *StreamType) void {
            assert(stream.muxed());
            assert(stream.ending);
            assert(stream.deadline_ns == 0);
            if (stream.armedCount() != 0) return;
            const conn = stream.conn;
            server.releaseSharedStream(stream);
            if (conn.isTearingDown()) server.continueTeardown(conn);
        }

        /// Whether any exchange this connection multiplexes still has an op
        /// in flight: a teardown waits for every one (§5's release rule).
        fn sharedStreamsArmed(conn: *const ConnType) bool {
            const streams_max = conn.multiplexedMax();
            if (streams_max == 0) return false;
            var cursor = conn.h2_streams;
            var visited: u32 = 0;
            while (cursor) |stream| : (cursor = stream.h2_next) {
                assert(visited < streams_max);
                visited += 1;
                if (stream.armedCount() != 0) return true;
            }
            return false;
        }

        /// `exchangeEnding`, and if so `continueExchangeEnd`: the shape every
        /// completion on an exchange's op opens with. True when the exchange
        /// is over and the completion has nothing left to do.
        pub fn exchangeOver(server: *Self, stream: *StreamType) bool {
            if (!exchangeEnding(stream)) return false;
            server.continueExchangeEnd(stream);
            return true;
        }

        /// Public for the relay: activity pushes the idle deadline out;
        /// only the stored value moves, never the armed timer op (§4).
        pub fn storeDeadline(server: *Self, conn: *ConnType, timeout_ms: u32) void {
            assert(timeout_ms >= 1);
            var deadline_ns = server.io.nowNs() + @as(u64, timeout_ms) * std.time.ns_per_ms;
            // Max-lifetime rides the same deadline (§6): clamp the
            // activity-driven value to the absolute age cap so a
            // continuously busy connection is still reaped. 0 disables it.
            // The clamp only ever moves the deadline *earlier*, which the
            // lazy re-arm in onDeadline handles for free — deadline_ns stays
            // <= cap, so every arm targets <= cap and the connection dies at
            // the cap even though the armed timer never moves earlier (§4).
            if (server.config.max_lifetime_ms != 0) {
                const cap_ns = conn.birth_ns +
                    @as(u64, server.config.max_lifetime_ms) * std.time.ns_per_ms;
                deadline_ns = @min(deadline_ns, cap_ns);
            }
            // The §8 request deadline rides the same timer for the same
            // reason, one exchange rather than one connection: zero while
            // no request is in flight (L4 never sets it, and a keep-alive
            // turnaround clears `l7`), so the clamp is inert outside an
            // exchange. Its arming side re-bases the armed timer, which is
            // what makes it fire *on* time rather than at the next tick.
            if (conn.stream.l7.request_deadline_ns != 0) {
                deadline_ns = @min(deadline_ns, conn.stream.l7.request_deadline_ns);
            }
            conn.deadline_ns = deadline_ns;
        }

        /// Retire this exchange's §8 request deadline. One rule, two
        /// moments that satisfy it: the deadline fires, or some other rung
        /// commits to an answer first. After either, the cap is in the past
        /// or irrelevant, and leaving it in place would clamp the very
        /// writes that deliver the answer — expiring the connection a
        /// second time before a byte of the verdict reached the client. A
        /// deadline must never cut short the delivery of the answer it
        /// caused. What is left to bound is a client that will not read:
        /// the idle timeout's job, and the keep-alive turnaround installs a
        /// fresh cap for the next request.
        ///
        /// Caller obligation, because this only retires the *cap*:
        /// `conn.deadline_ns` still stands wherever the cap clamped it, so
        /// every caller must store a fresh deadline afterwards or the
        /// retirement changes nothing that is already armed. `respond`
        /// widens to the idle budget; `expireDeadline`'s two verdict
        /// branches store their fixed grace window.
        pub fn clearRequestDeadline(stream: *StreamType) void {
            stream.l7.request_deadline_ns = 0;
        }

        pub fn armDeadline(server: *Self, conn: *ConnType) void {
            const delay_ns = conn.deadline_ns -| server.io.nowNs();
            conn.deadline_armed_ns = conn.deadline_ns;
            conn.arm(&conn.op_deadline, "deadline");
            server.io.timerStart(
                &conn.op_deadline.completion,
                delay_ns,
                ConnType,
                conn,
                onDeadline,
            );
        }

        /// Store a target and re-base only if it actually moved *earlier*
        /// — `storeDeadline` and `rebaseDeadline` as one step, for the
        /// caller that cannot prove the narrowing statically.
        ///
        /// The two callers that can prove it — the dial's per-try connect
        /// budget and the routing cap — say so by calling the pair
        /// directly. #235's head budget cannot: it is a config value
        /// compared against a window that shrinks under pressure, so
        /// whether it narrows anything is a runtime fact. Asking here
        /// keeps the cancel off the keep-alive hot path in the common
        /// case, where the head budget is already the wider of the two and
        /// §4's lazy tick-and-compare re-arms for a later target for free.
        pub fn narrowDeadline(server: *Self, conn: *ConnType, timeout_ms: u32) void {
            assert(timeout_ms >= 1);
            // A connection with no deadline stored has none to narrow:
            // every state that reaches here was given one on entry.
            assert(conn.deadline_ns != 0);
            const previous_ns = conn.deadline_ns;
            server.storeDeadline(conn, timeout_ms);
            assert(conn.deadline_ns != 0);
            // Compared against the previously *stored* target, not the
            // armed timer's (`deadline_armed_ns`). That is sound for
            // this caller because nothing stores a deadline between the
            // entry window and the head budget: in `.reading_head` the
            // only prior store is the idle window, and the armed timer is
            // aimed at it. Said that narrowly on purpose — "the armed
            // target is always at or before the stored one" is *not* a
            // general §4 fact, since `storeDeadline`'s max-lifetime clamp
            // can move the stored target earlier with no rebase and leave
            // `onDeadline` to self-heal a tick late. Where the two can
            // diverge, this comparison would only ever decline a cancel
            // that was unnecessary, never skip one that was needed.
            if (conn.deadline_ns >= previous_ns) return;
            server.rebaseDeadline(conn);
        }

        /// Re-base an admission stream's armed deadline to the freshly
        /// stored (earlier) target: the lazy timer does not move *earlier*
        /// on its own (§4), so it is cancelled here (`rebaseTimer`) and
        /// re-armed. onDeadlineRebase and onDeadline re-arm at the stored
        /// target once both the cancel and the timer's Canceled have drained
        /// (so the cancel cannot match the fresh timer). A path that already
        /// delivered the timer has no armed op to re-base, so it arms fresh.
        pub fn rebaseDeadline(server: *Self, conn: *ConnType) void {
            // Four callers, all storing a target earlier than the armed
            // timer. The dial's per-try connect budget (`.dialing`); the
            // request deadline installed at routing (`.reading_head`,
            // §8), which must re-base here because the reuse path never
            // reaches the dial; a consult's timeout inside it (#437), also
            // from `.reading_head`; and the #235 head budget, installed on
            // the first parse that comes back Incomplete — also from
            // `.reading_head`, but a different narrowing: routing
            // tightens to the *exchange* cap, this one tightens the idle
            // window to the head read. That last one reaches here through
            // `narrowDeadline`, which is what establishes "earlier" for it
            // rather than assuming it.
            assert(conn.stream.phase == .dialing or conn.stream.phase == .reading_head);
            server.rebaseTimer(conn);
        }

        /// The mechanics of a re-base, for `rebaseDeadline`'s callers and
        /// for a multiplexed exchange's earlier deadline (#275): cancel the
        /// armed timer so it re-arms at the stored target, or arm one if
        /// none is out.
        pub fn rebaseTimer(server: *Self, conn: *ConnType) void {
            assert(!conn.isTearingDown());
            assert(conn.deadline_ns != 0);
            // A prior dial's rebase cancel can still be draining if the
            // exchange outran it across a keep-alive turnaround. It re-arms
            // the timer at the target this dial just stored (deadline_ns is
            // shared), so defer — a second cancel would double-arm the op.
            if (conn.armed.deadline_cancel) return;
            if (!conn.armed.deadline) {
                server.armDeadline(conn);
                return;
            }
            conn.arm(&conn.op_deadline_cancel, "deadline_cancel");
            server.io.timerCancel(
                &conn.op_deadline.completion,
                &conn.op_deadline_cancel.completion,
                ConnType,
                conn,
                onDeadlineRebase,
            );
        }

        /// Lazy tick-and-compare (§4): the stored deadline is the truth;
        /// a fire before it is due re-arms for the remainder.
        fn onDeadline(conn: *ConnType, result: Io.TimerError!void) void {
            const server = conn.server;
            conn.delivered(&conn.op_deadline, "deadline");
            if (result) |_| {
                if (conn.isTearingDown()) {
                    // Fired while the cancel was in flight — legal race;
                    // the cancel completion still arrives (§4). Or while
                    // §5.2's alert was flushing under it, with no cancel:
                    // a client that stopped reading has had its bound, and
                    // the send is forced the way `.both` forces any op.
                    if (conn.tls_alert_owed) server.io.shutdown(conn.clientSocket(), .both);
                    server.continueTeardown(conn);
                    return;
                }
                // A rebase cancel (§8) in flight owns the re-arm — it is
                // still matching against this very completion, so no path
                // here may arm a fresh timer for it to find; onDeadline-
                // Rebase re-arms at the stored target once it drains.
                // Expiry is not exempt: the §6 lifetime clamp can store a
                // target already in the past, so the dial's own re-base
                // leaves the deadline due the moment this delivery lands.
                if (conn.armed.deadline_cancel) return;
                if (server.io.nowNs() >= conn.deadline_ns) {
                    server.expireDeadline(conn);
                } else {
                    server.armDeadline(conn);
                }
            } else |err| {
                assert(err == error.Canceled);
                if (conn.isTearingDown()) {
                    // The teardown waits for this delivery (and every
                    // other armed op) before it closes and releases, so
                    // the slot is still live here.
                    server.continueTeardown(conn);
                    return;
                }
                // A live Canceled means a re-base (`rebaseTimer`) cancelled
                // this timer for an earlier stored target — the one deadline
                // cancel outside teardown, whichever narrowing asked for it.
                // Re-arm at the stored target, but only once the cancel op
                // has drained, so the cancel cannot match the fresh timer;
                // otherwise onDeadlineRebase re-arms.
                if (!conn.armed.deadline_cancel) {
                    server.armDeadline(conn);
                }
            }
        }

        /// The rebase cancel's completion: `rebaseTimer` cancelled the armed
        /// timer so it could re-arm at an earlier stored target — a dial's
        /// connect budget, the routing cap, a consult's timeout or the #235
        /// head budget (`rebaseDeadline`), or a multiplexed exchange's
        /// deadline (`storeSharedDeadline`, the HTTP/3 driver). This cancel
        /// and the timer's own Canceled delivery both land; whichever
        /// arrives second (its sibling op now free) re-arms at the stored
        /// target. Teardown overtakes both via the isTearingDown drain,
        /// leaving the timer down for the closes.
        fn onDeadlineRebase(conn: *ConnType) void {
            const server = conn.server;
            conn.delivered(&conn.op_deadline_cancel, "deadline_cancel");
            if (conn.isTearingDown()) {
                server.continueTeardown(conn);
                return;
            }
            if (!conn.armed.deadline) {
                server.armDeadline(conn);
            }
        }

        /// The stored deadline is due. An L7 exchange that can still be
        /// answered gets the §8 request-deadline verdict — 504 instead of
        /// a silent teardown — with the deadline re-armed to bound the
        /// verdict's own delivery: a second expiry with the verdict still
        /// pending falls through to teardown, the escape hatch. A timed-
        /// out L7 dial earns the same verdict (RFC 9110 §15.6.5: no
        /// timely response from the upstream — a connect that never
        /// completes is exactly that) via the one connect cancel outside
        /// teardown; a refused dial keeps its prompt 502. Every other
        /// state (L4 — its PROXY-header read included, whose silent peer
        /// this is the reaper for — head read's slowloris, the
        /// static-response drain, a pending verdict) tears down as before.
        fn expireDeadline(server: *Self, conn: *ConnType) void {
            assert(!conn.isTearingDown());
            assert(!conn.armed.deadline); // Delivered; re-armed only below.
            // Both verdict branches re-arm: the caller must have drained the
            // rebase cancel first, or it could match the fresh timer (§8).
            assert(!conn.armed.deadline_cancel);
            // A multiplexed connection's timer serves many deadlines, and its
            // driver looks for which are due (#275, #449).
            if (conn.state == .h2) return H2Driver.expire(server, conn);
            if (conn.state == .h3) return H3Driver.expire(server, conn);
            server.counters.increment("deadline_expired");
            // A consult's timeout, or the request's under it (#437): the
            // consult takes it, its request deadline still in place.
            if (conn.stream.phase == .consulting) return ConsultEngine.expire(server, conn.stream);
            // #423: an L4 dial out of time ends its pick here, the one place
            // that knows why — the teardown it ends in says nothing.
            if (conn.state == .connecting) {
                assert(conn.protocol == .l4);
                server.completePick(conn.stream, .timed_out);
            }
            // Before either verdict branch stores its grace window: both
            // grace deadlines run through `storeDeadline`, which would
            // clamp them straight back to this already-expired cap.
            clearRequestDeadline(conn.stream);
            if (conn.stream.phase == .exchanging and
                conn.stream.l7.pending_verdict == .none and
                Proxy.expiryAnswerable(conn.stream))
            {
                // The verdict grace bounds the escape hatch, not idle
                // shedding: use the fixed configured idle timeout, never the
                // pressure-biased one (which collapses toward 1ms and could
                // tear the verdict down before its forced completions land).
                server.storeDeadline(conn, server.config.idle_timeout_ms);
                server.armDeadline(conn);
                Proxy.beginExpiry(server, conn.stream);
                return;
            }
            if (conn.stream.phase == .dialing and conn.stream.l7.pending_verdict == .none) {
                // At loop-rest a dialing L7 connection always has its
                // connect in flight, no data ops, and no response byte.
                assert(conn.stream.armed.connect);
                assert(!conn.stream.armed.connect_cancel);
                assert(!conn.stream.l7.response_started);
                conn.stream.l7.pending_verdict = .gateway_timeout;
                // Same fixed grace as the exchange verdict above.
                server.storeDeadline(conn, server.config.idle_timeout_ms);
                server.armDeadline(conn);
                server.armConnectCancel(conn.stream);
                return;
            }
            if (server.expireHeadBudget(conn)) return;
            server.beginTeardown(conn);
        }

        /// The #235 head budget's own reap, witnessed (#258): true when it
        /// answered, and the caller stops. Every path in `expireDeadline`
        /// before it answers *something*; this one would otherwise tear
        /// down silently, so without a counter the budget firing and the
        /// idle window firing are the same event to every oracle the
        /// simulator has — which is exactly how two defects in that
        /// budget reached 0.4.0.
        ///
        /// `head_budget_installed` is the discriminator rather than the
        /// state: a connection in `.reading_head` may still be on the idle
        /// window, because the budget is installed at the first
        /// `Incomplete` and not at the first byte.
        fn expireHeadBudget(server: *Self, conn: *ConnType) bool {
            assert(!conn.isTearingDown());
            assert(conn.state != .h2);
            if (conn.stream.phase == .reading_head and conn.stream.l7.head_budget_installed and
                conn.stream.l7.pending_verdict == .none)
            {
                // Gated on the verdict, not merely on the state: the
                // grace window this branch installs could in principle
                // fire again before the forced recv's completion lands,
                // and counting that would be two reaps for one. The same
                // re-entrancy the exchange and dial branches above guard,
                // guarded the same way.
                server.counters.increment("l7_head_budget_expired");
                if (Proxy.headExpiryAnswerable(conn.stream)) {
                    // The same fixed grace the other two verdicts take:
                    // the pressure-biased window can collapse toward 1 ms
                    // and tear the verdict down before its forced
                    // completion lands.
                    server.storeDeadline(conn, server.config.idle_timeout_ms);
                    server.armDeadline(conn);
                    Proxy.beginHeadExpiry(server, conn.stream);
                    return true;
                }
            }
            return false;
        }

        /// The connect cancel arm+submit shared by teardown and the §8
        /// dial-timeout verdict — the two paths that abort an in-flight
        /// dial (§4: the one cancel outside data-op drain). Callers guard
        /// the double-arm themselves: a verdict cancel may already be in
        /// flight when teardown starts.
        pub fn armConnectCancel(server: *Self, stream: *StreamType) void {
            assert(stream.armed.connect);
            assert(!stream.armed.connect_cancel);
            stream.arm(&stream.op_connect_cancel, "connect_cancel");
            server.io.connectCancel(
                &stream.op_connect.completion,
                &stream.op_connect_cancel.completion,
                StreamType,
                stream,
                onConnectCancel,
            );
        }

        fn onConnectCancel(stream: *StreamType) void {
            const server = stream.conn.server;
            stream.delivered(&stream.op_connect_cancel, "connect_cancel");
            if (server.exchangeOver(stream)) return;
            // A consult's dial its expiry cancelled (#437): settled once
            // the dial delivers too, whichever lands second.
            if (stream.phase == .consulting) return ConsultEngine.settle(server, stream);
            // A §8 dial-timeout cancel: the connect completion itself
            // carries the verdict (it may deliver before or after this
            // one), so there is nothing to do here. The verdict is still
            // pending, or the 504 answer is already under way.
            assert(stream.phase == .dialing or stream.phase == .responding or
                stream.phase == .draining_request);
            // Still dialing implies the verdict is still pending: only the
            // connect completion's divert clears it, and that divert
            // leaves .dialing in the same callback.
            if (stream.phase == .dialing) {
                assert(stream.l7.pending_verdict == .gateway_timeout);
            }
        }

        fn onDeadlineCancel(conn: *ConnType) void {
            conn.delivered(&conn.op_deadline_cancel, "deadline_cancel");
            conn.server.continueTeardown(conn);
        }
    };
}
