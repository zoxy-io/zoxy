//! Active health checks (DESIGN.md §7, HAProxy's `check` model): one
//! prober per server sweeps every endpoint of every checked cluster,
//! probing each under the check's own `timeout_ms`. What a probe
//! proves is the cluster's choice: a `tcp` check dials and takes the
//! SYN/ACK as its answer, while an `http` check goes on to send a
//! request and require the configured status — the difference between
//! knowing the port accepts and knowing the application answered. A
//! `grpc` check, on an HTTP/2 cluster, asks the standard health service
//! (`grpc.health.v1.Health/Check`) for SERVING over the cluster's own
//! pooled connections (`origin_pool.zig`), TLS and all: it holds no socket of
//! its own, only a stream, and its verdict comes back on one completion.
//! Anything else (refused, unreachable, timed out, a wrong status, a
//! head that will not parse, kernel pressure) is a fail — except a
//! `grpc` probe the origin pool had no room for, which has no verdict:
//! that limit is this proxy's, and says nothing of the endpoint. `fall`
//! consecutive fails eject an endpoint from balancing and close its
//! parked pooled connections (the §5 obligation: a parked socket to a
//! dead origin is a stale replay waiting to be spent); `rise`
//! consecutive passes restore it. Endpoints start healthy — probing
//! demotes, never gates startup — and an unchecked endpoint is
//! permanently healthy, so the balancer applies the mask unconditionally
//! (§7 fail-open lives there, not here).
//!
//! A sweep runs `constants.healthProbeConcurrency` probes at once — one
//! per checked endpoint, capped at `health_probe_concurrency_max` — all
//! drawing from one cursor, and the interval paces sweep-end to
//! sweep-start (#132). Serially was the shape until #133 removed the
//! endpoint ceilings: detection time is `fall × (sweep + interval)`, and
//! a serial sweep makes the first term the endpoint count times a whole
//! `timeout_ms` whenever the endpoints are black-holed rather than
//! refused. What a probe costs did not change, only how many of them the
//! prober waits for at once.
//!
//! An `extension` check (#436) is a build's own kind over the same legs:
//! the dial and the deadline are zoxy's, and the type speaks the origin's
//! protocol in rounds — each a request, maybe empty, and a reply judged
//! as it arrives — up to `health_check_rounds_max`. A probe's round is
//! kept here, on the probe, since one instance serves them all.
//!
//! One probe's legs still run in sequence — dial, then send, then recv —
//! which is what keeps the reservation closed-form whichever kind is
//! configured (`health_probe_ops_max` ring ops and one fd *per probe*,
//! §5): a probe's peak is one leg, the deadline, and at most one cancel.
//! The rest timer and the cancel the drain spends on it are disjoint
//! from every probe, so they add nothing to that.
//!
//! What is per-probe and what is per-prober is drawn as a type boundary:
//! `Probe` owns a target, a verdict, a socket, the two buffers and every
//! op it may arm, while the checker owns what a sweep shares — the mask,
//! the streaks, the cursor and the rest timer. The cursor is the whole
//! coordination story: `takeNextTarget` claims an endpoint and advances
//! in one step, so no two probes are ever handed the same one, and a
//! verdict is applied against the probe's own target rather than a
//! cursor that has long since moved on.
//!
//! Ending a probe early depends on which leg is armed, because data ops
//! are never canceled (§4, §5). A dial takes the one legal cancel; a
//! send or recv is ended by shutting the socket down, which makes it
//! complete. So a `tcp` probe's socket is closed inside the dial's own
//! delivery and never stored — it wanted the verdict, not a connection —
//! while an `http` probe holds its socket across the data legs and
//! closes it once every armed op has drained, the same
//! release-when-quiescent rule `continueTeardown` follows.

const std = @import("std");

const extension = @import("../extension.zig");
const Runtime = extension.Runtime;
const config_module = @import("../config.zig");
const constants = @import("../constants.zig");
const Io = @import("../io/io.zig");
const parser = @import("../http/parser.zig");
const Origin = @import("../http/h2/origin_pool.zig");
const upstream = @import("upstream.zig");

const assert = std.debug.assert;

pub fn Checker(comptime runtime: Runtime) type {
    const IoType = runtime.Io;
    const ServerType = @import("../Server.zig").Server(runtime);

    return struct {
        server: *ServerType,
        /// The §7 balancing mask, indexed by `upstream.EndpointKeys`. All
        /// true at start; only probed (checked) endpoints ever flip.
        healthy: []bool,
        /// Consecutive failed probes toward the cluster's `check.fall`;
        /// tracked only while the endpoint is healthy, reset by any pass.
        fail_streaks: []u8,
        /// Consecutive passed probes toward the cluster's `check.rise`;
        /// tracked only while the endpoint is ejected, reset by any fail.
        ok_streaks: []u8,
        /// Consecutive failed *requests* toward `passive_ejection.fall`
        /// (#230), tracked only while the endpoint is healthy and reset
        /// by any success — the passive twin of `fail_streaks`, kept
        /// apart because the two are denominated in different thresholds
        /// and a cluster may configure either without the other.
        passive_streaks: []u8,
        /// When a passively ejected endpoint may be let back, on the §4
        /// tick clock; zero for an endpoint that is not passively
        /// ejected. Recorded at the ejection and consumed by the
        /// re-admission sweep — recovery cannot itself be passive,
        /// because an ejected endpoint receives no traffic to learn from.
        eject_deadline_ns: []u64,
        /// #394's backoff: how many passive ejections in a row this
        /// endpoint has taken without a sustained stay in rotation since,
        /// and when it last came back (0 for never ejected). Allocated for
        /// every endpoint like the tables above, and priced with them;
        /// read only where `passive_ejection.recovery_ms_max` is set.
        passive_levels: []u8,
        restored_at_ns: []u64,
        /// Endpoints under checks — static after `init` (the sum of
        /// `endpoints.len` over every `check` cluster); zero leaves the
        /// prober `.off` forever unless some cluster opted into passive
        /// ejection, which needs the loop for its cooldowns (#230).
        checked_count: u32,
        /// Endpoints any failure detection may remove — `check`,
        /// `passive_ejection`, or both (#230). The bound `unhealthy_count`
        /// is held against, and no longer `checked_count`: passive
        /// ejection can remove an endpoint no probe ever dialled.
        ejectable_count: u32,
        /// Whether any cluster opted into passive ejection. Distinct from
        /// `ejectable_count > checked_count`, which a cluster configuring
        /// both would make false while still needing the loop to run.
        passive_configured: bool,
        /// Endpoints currently ejected; the gauge level (§8).
        unhealthy_count: u32,
        /// When the first sweep is scheduled to begin, on the loop's clock
        /// (#395): `start`
        /// plus its random offset, or 0 while the prober has not started
        /// or never will. Kept so an oracle that times a sweep can time it
        /// from where the sweep began, rather than from a process start
        /// the offset has deliberately moved it away from.
        first_sweep_at_ns: u64,
        state: State,
        /// The sweep cursor: the *next* endpoint to hand out, not the one
        /// being probed. It advances at the hand-off (`dispatchNext`) and
        /// never when a verdict lands, so an endpoint is handed out once
        /// per sweep no matter how many probes are drawing from it. Which
        /// endpoint a verdict belongs to is therefore the probe's own
        /// question, answered by `Probe.target_cluster`/`target_endpoint`
        /// rather than by reading a cursor that has already moved on.
        cursor_cluster: u16,
        cursor_endpoint: u16,
        /// The probes drawing from the cursor (§7, #132):
        /// `constants.healthProbeConcurrency` of them, so a config with
        /// two checked endpoints allocates two and only a large one pays
        /// for the ceiling. Never empty — the floor of one is what keeps
        /// the prober's reservation unconditional (§8).
        probes: []Probe,
        /// The between-sweeps timer, and the cancel the drain spends on
        /// it. Neither ever co-arms with any probe — `.resting` and
        /// `.probing` are disjoint — so these two never add to the
        /// per-probe `health_probe_ops_max` the budget reserves.
        armed_rest: bool,
        armed_rest_cancel: bool,
        /// Whether the drain has already spent its cancel on the rest
        /// timer; the same "never re-cancel an op whose delivery is still
        /// in flight" rule `Probe.canceled` keeps for the probe's ops.
        canceled_rest: bool,
        op_rest: IoType.Completion,
        op_rest_cancel: IoType.Completion,

        const Self = @This();

        pub const State = enum(u8) {
            /// Not started, or no cluster configures `check` or
            /// `passive_ejection`: nothing ever arms.
            off,
            /// A sweep is running: up to `probes.len` of them in flight,
            /// each against an endpoint the cursor has already handed out.
            probing,
            /// Between sweeps: the rest timer is armed for the interval.
            resting,
            /// Drain (§8): canceling whatever is armed — one cancel at a
            /// time per probe, all probes advancing together.
            stopping,
            /// Quiescent; never re-arms.
            stopped,
        };

        pub const Verdict = enum(u8) {
            none,
            pass,
            fail,
            /// A `grpc` probe the origin pool could not carry: neither
            /// streak moves (`health_probes_skipped`).
            skipped,
        };

        /// One probe: the endpoint it was handed, the verdict it has
        /// reached, and every op it may arm. It is the callback context
        /// for all of them, so a delivery knows which probe it belongs to
        /// without consulting the checker's cursor — which is exactly
        /// what lets the cursor run ahead of the verdicts.
        pub const Probe = struct {
            checker: *Self,
            /// The endpoint `dispatchNext` handed this probe. Valid while
            /// the probe is busy, and the key a settled verdict is
            /// applied against.
            target_cluster: u16,
            target_endpoint: u16,
            /// This probe's outcome, decided by whichever of the dial,
            /// its data legs, or its deadline lands first; applied only
            /// once every armed op has drained (the §5 release
            /// discipline).
            pending_verdict: Verdict,
            /// The http or extension probe's socket, held across its send
            /// and recv legs. Null for a tcp probe, which closes inline in
            /// the dial's own delivery — it wanted the SYN/ACK, not a
            /// connection.
            socket: ?IoType.Socket,
            /// An extension probe's round (#436): which request went out
            /// and which reply is being judged.
            round: u8,
            /// Whether this probe's socket has been shut down already. Data
            /// ops are never canceled (§4/§5): a deadline or a drain that
            /// must end an armed send or recv shuts the socket down instead,
            /// which makes the op complete — and must do so exactly once.
            shutdown_done: bool,
            /// The rendered request, and how much of it has gone out.
            request: [constants.health_check_request_bytes_max]u8,
            request_len: u32,
            request_sent: u32,
            /// The response head, or an extension's round reply, as it
            /// accumulates. Sized at init to at least what the data path's
            /// own parser accepts (`limits.head_buffer_bytes`), so a head
            /// this proxy would forward is never one the probe rejects for
            /// being too big — and widened to the widest reply a build's
            /// check kind declares (#436, `Server.probeBufferBytes`).
            response: []u8,
            response_len: u32,
            armed: Armed,
            /// Ops a cancel was already spent on (never `.cancel` itself):
            /// what keeps the serialized drain from re-canceling an op whose
            /// terminal delivery is still in flight.
            canceled: Armed,
            /// The instant the deadline's cancel went out, once it has: a
            /// fire in that same instant is a tie, not a late cancel
            /// (`onProbeDeadline`).
            deadline_canceled_ns: ?u64,
            op_connect: IoType.Completion,
            /// The http probe's two data legs. They never co-arm — the
            /// request goes out in full before a byte is read — so one
            /// completion each is the whole story.
            op_send: IoType.Completion,
            op_recv: IoType.Completion,
            op_deadline: IoType.Completion,
            /// The `grpc` probe's stream, on a connection of the cluster's
            /// pool, and the completion its verdict is delivered on.
            origin: Origin.ProbeLeg,
            op_call: IoType.Completion,
            /// The one cancel completion, reused across this probe's
            /// targets — legal because a probe's cancels are serialized
            /// (`armed.cancel` gates every submission).
            op_cancel: IoType.Completion,

            /// One bit per op this probe may arm; the probe is quiescent
            /// only when clear. At most three are ever set
            /// (`health_probe_ops_max`): the legs run one at a time
            /// (dial, then send, then recv), and the cancel is serialized
            /// — so the peak is one leg + the deadline + one cancel
            /// however far an http probe gets.
            pub const Armed = packed struct(u8) {
                connect: bool = false,
                send: bool = false,
                recv: bool = false,
                deadline: bool = false,
                cancel: bool = false,
                /// A `grpc` probe's call: the one leg it has, in place of
                /// the other three.
                call: bool = false,
                _pad: u2 = 0,
            };

            fn init(
                probe: *Probe,
                arena: std.mem.Allocator,
                checker: *Self,
                /// The probe's response buffer size: `Server.probeBufferBytes`.
                response_bytes: u32,
            ) error{OutOfMemory}!void {
                assert(response_bytes >= constants.head_buffer_bytes_min);
                probe.checker = checker;
                probe.response = try arena.alloc(u8, response_bytes);
                probe.target_cluster = 0;
                probe.target_endpoint = 0;
                probe.pending_verdict = .none;
                probe.socket = null;
                probe.round = 0;
                probe.shutdown_done = false;
                probe.request_len = 0;
                probe.request_sent = 0;
                probe.response_len = 0;
                probe.armed = .{};
                probe.canceled = .{};
                probe.deadline_canceled_ns = null;
                probe.op_connect = .{};
                probe.op_send = .{};
                probe.op_recv = .{};
                probe.op_deadline = .{};
                probe.origin = .{};
                probe.op_call = .{};
                probe.op_cancel = .{};
                assert(probe.armedCount() == 0);
            }

            fn armedCount(probe: *const Probe) u32 {
                return @popCount(@as(u8, @bitCast(probe.armed)));
            }

            /// Take the endpoint the sweep just handed out and dial it.
            fn begin(
                probe: *Probe,
                cluster: *const config_module.Config.Cluster,
                cluster_index: u16,
                endpoint_index: u16,
            ) void {
                const checker = probe.checker;
                assert(checker.state == .probing);
                assert(probe.armedCount() == 0);
                // The disjointness the op budget rests on, asserted where
                // it could break rather than argued in the field comment:
                // a probe never starts beside a live rest timer, which is
                // what keeps the peak at `health_probe_ops_max` (§8). It
                // is stated on the probe's own bits rather than on
                // `checker.armedCount() == 0`, which a concurrent sweep
                // would make false for a reason that is not a defect.
                assert(!checker.armed_rest and !checker.armed_rest_cancel);
                assert(cluster.check != null);
                assert(endpoint_index < cluster.endpoints.len);
                assert(probe.pending_verdict == .none);
                const server = checker.server;
                const check = &cluster.check.?;
                probe.target_cluster = cluster_index;
                probe.target_endpoint = endpoint_index;
                probe.round = 0;
                server.counters.increment("health_probes_sent");
                // The concurrency witness (#132): this probe is starting
                // beside a sibling that has not settled. Counted at the
                // hand-off, where the overlap is a fact rather than an
                // inference from timings nothing records.
                if (checker.busyProbes() >= 1) {
                    server.counters.increment("health_probes_concurrent");
                }
                probe.canceled = .{};
                probe.deadline_canceled_ns = null;
                // One budget covers the whole probe (§7) — the dial alone for
                // a tcp check, dial + request + response for an http one —
                // because what an operator cares about is how long an
                // endpoint may take to prove itself, not which leg was slow.
                probe.armed.deadline = true;
                server.io.timerStart(
                    &probe.op_deadline,
                    @as(u64, check.timeout_ms) * std.time.ns_per_ms,
                    Probe,
                    probe,
                    onProbeDeadline,
                );
                if (check.kind == .grpc) return probe.beginCall(check);
                probe.armed.connect = true;
                server.io.connect(
                    &cluster.endpoints[endpoint_index],
                    &probe.op_connect,
                    Probe,
                    probe,
                    onProbeConnect,
                );
                assert(probe.armedCount() <= constants.health_probe_ops_max);
            }

            /// A `grpc` probe's one leg: the health call, on a connection
            /// of the cluster's pool. Its delivery is a ring op of this
            /// probe's (a zero-delay timer); the dial and stream it rides
            /// are the pool's, priced there (§5).
            fn beginCall(probe: *Probe, check: *const config_module.Config.Cluster.Check) void {
                assert(check.kind == .grpc);
                assert(!probe.armed.call);
                probe.armed.call = true;
                ServerType.OriginMux.probe(
                    probe.checker.server,
                    &probe.origin,
                    probe.target_cluster,
                    probe.target_endpoint,
                    check.grpc_service,
                    &probe.op_call,
                    probe,
                    onCallVerdict,
                );
                assert(probe.armedCount() <= constants.health_probe_ops_max);
            }

            fn onCallVerdict(context: *anyopaque, verdict: Origin.ProbeLeg.Verdict) void {
                const probe: *Probe = @ptrCast(@alignCast(context));
                const checker = probe.checker;
                assert(probe.armed.call);
                probe.armed.call = false;
                if (checker.state == .stopping) {
                    checker.continueStop();
                    return;
                }
                assert(checker.state == .probing);
                // First outcome wins, as for a dial: a call that answers
                // after its deadline failed the probe keeps the fail.
                if (probe.pending_verdict == .none) {
                    probe.pending_verdict = switch (verdict) {
                        .pass => .pass,
                        .fail => .fail,
                        .skipped => .skipped,
                    };
                }
                probe.settle();
            }

            fn onProbeConnect(probe: *Probe, result: Io.ConnectError!IoType.Socket) void {
                const checker = probe.checker;
                assert(probe.armed.connect);
                probe.armed.connect = false;
                const kind = checker.checkOf(probe.target_cluster).kind;
                const speaks = checker.state == .probing and
                    probe.pending_verdict == .none and
                    (kind == .http or kind == .extension);
                if (result) |socket| {
                    if (speaks) {
                        // An http or extension probe's dial is the beginning
                        // of the probe, not its verdict: the socket is
                        // stored and carries the request and response legs.
                        probe.socket = socket;
                        if (kind == .http) probe.beginRequest(socket) else probe.beginRound(socket, 0);
                        probe.settle();
                        return;
                    }
                    // A tcp probe wanted the SYN/ACK, not a connection — and
                    // a socket that was never stored cannot leak (§9). The
                    // same holds for a dial that lands after its own verdict
                    // or into a drain: there is nothing left to send it.
                    checker.server.io.closeNow(socket);
                } else |_| {}
                if (checker.state == .stopping) {
                    checker.continueStop();
                    return;
                }
                assert(checker.state == .probing);
                if (result) |_| {
                    // First outcome wins: a dial landing after its deadline
                    // already failed the probe keeps the fail — a late
                    // answer is no answer (§7).
                    if (probe.pending_verdict == .none) {
                        probe.pending_verdict = .pass;
                    }
                } else |err| switch (err) {
                    // The deadline fired first and canceled the dial; the
                    // fail verdict is already pending.
                    error.Canceled => assert(probe.pending_verdict == .fail),
                    else => {
                        if (probe.pending_verdict == .none) {
                            probe.pending_verdict = .fail;
                        }
                        // Typed refusals are the origin's verdict; only
                        // kernel pressure on our side is witnessed (§8) —
                        // the same split the data-path dial makes.
                        checker.server.witnessKernelPressure(.connect, err);
                    },
                }
                probe.settle();
            }

            /// Render this probe's request and start writing it. The render
            /// cannot fail: `health_check_request_bytes_max` is derived from
            /// the path and Host bounds the loader already enforced (§5).
            fn beginRequest(probe: *Probe, socket: IoType.Socket) void {
                const checker = probe.checker;
                assert(checker.state == .probing);
                assert(!probe.armed.send);
                assert(!probe.armed.recv);
                const check = checker.checkOf(probe.target_cluster);
                assert(check.kind == .http);
                const http = check.http.?;
                const cluster = &checker.server.config.clusters[probe.target_cluster];
                const endpoint = cluster.endpoints[probe.target_endpoint];
                // An operator's `host` wins. Without one an IP endpoint
                // names itself, but a socket path names no host — `unix:/…`
                // is not one RFC 9110 allows — so `localhost` stands in,
                // the gRPC probe's rule (`ProbeLeg.authorize`) and curl's
                // for `--unix-socket`.
                const named: ?[]const u8 = http.host orelse switch (endpoint) {
                    .unix => "localhost",
                    .ip => null,
                };
                // `Connection: close` because the probe never reuses this
                // socket: it asks one question and hangs up, which also frees
                // the origin from parking a connection nobody will return to.
                const rendered = if (named) |host|
                    std.fmt.bufPrint(
                        &probe.request,
                        "GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n",
                        .{ http.path, host },
                    ) catch unreachable
                else
                    std.fmt.bufPrint(
                        &probe.request,
                        "GET {s} HTTP/1.1\r\nHost: {f}\r\nConnection: close\r\n\r\n",
                        .{ http.path, endpoint },
                    ) catch unreachable;
                probe.request_len = @intCast(rendered.len);
                probe.request_sent = 0;
                probe.response_len = 0;
                assert(probe.request_len >= 1);
                probe.armSend(socket);
            }

            /// An extension probe's round `round` (#436): the type's request,
            /// copied into the probe's own buffer, then its reply read from
            /// empty. An empty request is a protocol whose server speaks
            /// first, and the round only reads.
            fn beginRound(probe: *Probe, socket: IoType.Socket, round: u8) void {
                const checker = probe.checker;
                assert(checker.state == .probing);
                assert(round < constants.health_check_rounds_max);
                assert(!probe.armed.send);
                assert(!probe.armed.recv);
                const bytes = callProbeRequest(checker.checkOf(probe.target_cluster).probe.?, round);
                // Past the bound (`health_check_request_bytes_max`), the
                // probe fails rather than the proxy: a later round's request
                // may be built from what the origin sent, so its length is
                // not the build's alone to promise.
                if (bytes.len > probe.request.len) {
                    checker.server.counters.increment("health_probe_request_oversize");
                    probe.pending_verdict = .fail;
                    return;
                }
                @memcpy(probe.request[0..bytes.len], bytes);
                probe.round = round;
                probe.request_len = @intCast(bytes.len);
                probe.request_sent = 0;
                probe.response_len = 0;
                if (bytes.len == 0) probe.armRecv(socket) else probe.armSend(socket);
            }

            /// How much of the response buffer a reply may fill: the whole
            /// head buffer for an http probe, the type's own declared
            /// bound for an extension one (#436).
            fn replyCap(probe: *const Probe) u32 {
                const check = probe.checker.checkOf(probe.target_cluster);
                if (check.kind != .extension) return @intCast(probe.response.len);
                const cap = probeReplyBytes(check.probe.?);
                assert(cap >= 1);
                assert(cap <= probe.response.len);
                return cap;
            }

            fn armSend(probe: *Probe, socket: IoType.Socket) void {
                const checker = probe.checker;
                assert(checker.state == .probing);
                assert(!probe.armed.send);
                assert(probe.request_sent < probe.request_len);
                probe.armed.send = true;
                checker.server.io.send(
                    socket,
                    probe.request[probe.request_sent..probe.request_len],
                    &probe.op_send,
                    Probe,
                    probe,
                    onProbeSend,
                );
                assert(probe.armedCount() <= constants.health_probe_ops_max);
            }

            fn onProbeSend(probe: *Probe, result: Io.SendError!u32) void {
                const checker = probe.checker;
                assert(probe.armed.send);
                probe.armed.send = false;
                if (checker.state == .stopping) {
                    checker.continueStop();
                    return;
                }
                assert(checker.state == .probing);
                const sent = result catch |err| {
                    // Never a cancel: data ops are ended by the shutdown in
                    // `endArmedLeg`, never by one (§4, §5). A Canceled here
                    // would mean some path reached for a cancel op that this
                    // design says does not exist for a data leg.
                    assert(err != error.Canceled);
                    // The origin hung up on the request, or the deadline shut
                    // this socket down. Either way the probe has its answer.
                    if (probe.pending_verdict == .none) {
                        probe.pending_verdict = .fail;
                        checker.server.witnessKernelPressure(.send, err);
                    }
                    probe.settle();
                    return;
                };
                probe.request_sent += sent;
                assert(probe.request_sent <= probe.request_len);
                // A verdict already reached (the deadline fired and shut this
                // socket down) ends the probe here: arming another leg would
                // only spend an op to be told what is already known.
                if (probe.pending_verdict == .none) {
                    const socket = probe.socket.?;
                    if (probe.request_sent < probe.request_len) {
                        // A short write is ordinary (§6): resume where it left off.
                        probe.armSend(socket);
                    } else {
                        probe.armRecv(socket);
                    }
                }
                probe.settle();
            }

            fn armRecv(probe: *Probe, socket: IoType.Socket) void {
                const checker = probe.checker;
                assert(checker.state == .probing);
                assert(!probe.armed.recv);
                const cap = probe.replyCap();
                assert(probe.response_len < cap);
                probe.armed.recv = true;
                checker.server.io.recv(
                    socket,
                    probe.response[probe.response_len..cap],
                    &probe.op_recv,
                    Probe,
                    probe,
                    onProbeRecv,
                );
                assert(probe.armedCount() <= constants.health_probe_ops_max);
            }

            fn onProbeRecv(probe: *Probe, result: Io.RecvError!u32) void {
                const checker = probe.checker;
                assert(probe.armed.recv);
                probe.armed.recv = false;
                if (checker.state == .stopping) {
                    checker.continueStop();
                    return;
                }
                assert(checker.state == .probing);
                const received = result catch |err| {
                    assert(err != error.Canceled); // Same rule as the send leg.
                    // EOF or reset before a whole head arrived: an origin
                    // that hangs up mid-status has not answered the check.
                    if (probe.pending_verdict == .none) {
                        probe.pending_verdict = .fail;
                        checker.server.witnessKernelPressure(.recv, err);
                    }
                    probe.settle();
                    return;
                };
                probe.response_len += received;
                assert(probe.response_len <= probe.replyCap());
                if (probe.pending_verdict == .none) {
                    probe.judgeResponse();
                }
                // Undecided, and no next round armed: the reply is still
                // arriving. A full buffer with no verdict in it is the §7
                // oversize-head verdict, not a shortfall — and the same
                // for an extension's reply at its declared bound (#436).
                if (probe.pending_verdict == .none and !probe.armed.send and !probe.armed.recv) {
                    if (probe.response_len == probe.replyCap()) {
                        probe.pending_verdict = .fail;
                    } else {
                        probe.armRecv(probe.socket.?);
                    }
                }
                probe.settle();
            }

            /// Judge what has arrived so far, by the check's kind.
            fn judgeResponse(probe: *Probe) void {
                assert(probe.pending_verdict == .none);
                switch (probe.checker.checkOf(probe.target_cluster).kind) {
                    .http => probe.judgeHead(),
                    .extension => probe.judgeReply(),
                    // Neither reads a reply over the probe's socket.
                    .tcp, .grpc => unreachable,
                }
            }

            /// An extension probe's judge over the round's reply so far
            /// (#436): a verdict, more to read, or the next round — begun
            /// here, so its first leg is armed when this returns.
            fn judgeReply(probe: *Probe) void {
                const checker = probe.checker;
                assert(probe.pending_verdict == .none);
                assert(probe.round < constants.health_check_rounds_max);
                const selection = checker.checkOf(probe.target_cluster).probe.?;
                const reply = probe.response[0..probe.response_len];
                switch (callProbeJudge(selection, probe.round, reply)) {
                    .pass => probe.pending_verdict = .pass,
                    .fail => probe.pending_verdict = .fail,
                    .read_more => {},
                    .next => {
                        const next_round = probe.round + 1;
                        if (next_round == constants.health_check_rounds_max) {
                            checker.server.counters.increment("health_probe_rounds_exhausted");
                            probe.pending_verdict = .fail;
                            return;
                        }
                        probe.beginRound(probe.socket.?, next_round);
                    },
                }
            }

            /// An http probe's head so far, leaving the verdict `.none`
            /// while it is merely incomplete. The head parser is the data
            /// path's own (§7), so a probe accepts exactly the responses
            /// this proxy would forward — and nothing it would reject.
            fn judgeHead(probe: *Probe) void {
                assert(probe.checker.state == .probing);
                assert(probe.pending_verdict == .none);
                const expect_status = probe.checker.checkOf(probe.target_cluster).http.?.expect_status;
                var storage: parser.HeaderStorage = undefined;
                const head = parser.parseResponseHead(
                    probe.response[0..probe.response_len],
                    false,
                    &storage,
                    .get,
                ) catch |err| {
                    if (err == error.Incomplete) return;
                    probe.pending_verdict = .fail;
                    return;
                };
                probe.pending_verdict = if (head.status == expect_status) .pass else .fail;
            }

            fn onProbeDeadline(probe: *Probe, result: Io.TimerError!void) void {
                const checker = probe.checker;
                assert(probe.armed.deadline);
                probe.armed.deadline = false;
                if (checker.state == .stopping) {
                    result catch {};
                    checker.continueStop();
                    return;
                }
                assert(checker.state == .probing);
                if (result) |_| {
                    if (probe.pending_verdict == .none) {
                        // Fired first: the probe outlived its budget. It
                        // fails, and whatever leg is armed is forced to a
                        // terminal completion so even a black-holed endpoint
                        // or a mute origin releases the prober (§5).
                        probe.pending_verdict = .fail;
                        probe.endArmedLeg();
                    } else if (probe.deadline_canceled_ns != checker.server.io.nowNs()) {
                        // The fire raced its own cancel (a legal §4 race): the
                        // outcome is decided, this delivery is op accounting
                        // only. Counted because "rare race" and "the cancel is
                        // never issued" produce the same *outcomes* and differ
                        // only in how much budget each probe burns — which is
                        // exactly the shape of #130, where every probe idled
                        // out its whole `timeout_ms` and every check still
                        // reported the right verdict.
                        checker.server.counters.increment("health_probe_deadline_raced");
                    }
                    // Else a tie: the verdict landed in the very instant the
                    // budget ran out, and the cancel went out with it — a
                    // `grpc` probe whose pool dial times out at the cluster's
                    // connect budget, which is the check's default
                    // `timeout_ms`, meets one on every black-holed endpoint.
                    // No budget was burned, so it is not the race this
                    // counts, and counting it would read as #130.
                } else |err| {
                    assert(err == error.Canceled);
                    assert(probe.pending_verdict != .none);
                }
                probe.settle();
            }

            fn onProbeCancel(probe: *Probe) void {
                const checker = probe.checker;
                assert(probe.armed.cancel);
                probe.armed.cancel = false;
                if (checker.state == .stopping) {
                    checker.continueStop();
                    return;
                }
                assert(checker.state == .probing);
                probe.settle();
            }

            /// End whichever leg is armed, by the only means each allows: a
            /// dial takes the one legal cancel (§4), while a send or recv is
            /// never canceled (§5) — shutting the socket down is what makes
            /// it complete. Both are idempotent here, because a deadline and
            /// a drain can each reach this for the same probe.
            fn endArmedLeg(probe: *Probe) void {
                // Only ever called with a leg outstanding: a deadline fires
                // against the leg it was armed beside, and the drain ladder
                // reaches here only under its own armed guard.
                assert(probe.armed.connect or probe.armed.send or probe.armed.recv or probe.armed.call);
                assert(probe.checker.state == .probing or probe.checker.state == .stopping);
                if (probe.armed.call and !probe.canceled.call) {
                    // The stream is reset and the verdict delivered — a
                    // fail — on the call's own completion.
                    probe.canceled.call = true;
                    ServerType.OriginMux.cancelProbe(probe.checker.server, &probe.origin);
                    return;
                }
                if (probe.armed.connect and !probe.armed.cancel and !probe.canceled.connect) {
                    probe.armCancelConnect();
                    return;
                }
                if ((probe.armed.send or probe.armed.recv) and !probe.shutdown_done) {
                    // A data leg exists only for an http or extension probe,
                    // the kinds that hold a socket to shut down.
                    assert(probe.socket != null);
                    probe.shutdown_done = true;
                    probe.checker.server.io.shutdown(probe.socket.?, .both);
                }
            }

            /// The probe's socket, once no op can reference it. Closing is
            /// synchronous for the same reason `continueTeardown`'s is: by
            /// here the armed set is empty, so nothing is left to deliver
            /// against this fd (§5).
            fn closeSocket(probe: *Probe) void {
                // This probe's own ops, not the prober's: a sibling probe
                // may still be mid-flight against a different endpoint,
                // and its armed op says nothing about this fd.
                assert(probe.armedCount() == 0);
                assert(probe.checker.state == .probing or probe.checker.state == .stopping);
                if (probe.socket) |socket| {
                    probe.checker.server.io.closeNow(socket);
                    probe.socket = null;
                }
                probe.shutdown_done = false;
            }

            /// The delivery that empties this probe's armed set applies the
            /// verdict and moves the sweep along — never earlier, so no
            /// completion can land on a probe that already advanced (§5).
            fn settle(probe: *Probe) void {
                const checker = probe.checker;
                assert(checker.state == .probing);
                // A decided probe has no use for its budget. Cancelling here
                // rather than at each verdict site is what makes every leg —
                // dial, send, recv — advance the sweep the moment it knows,
                // instead of idling until the deadline fires: an http probe
                // that answered in a microsecond must not hold the prober
                // for the whole `timeout_ms`.
                if (probe.pending_verdict != .none and
                    probe.armed.deadline and !probe.armed.cancel)
                {
                    probe.armCancelDeadline();
                }
                if (probe.armedCount() != 0) return;
                assert(probe.pending_verdict != .none);
                probe.closeSocket();
                const verdict = probe.pending_verdict;
                probe.pending_verdict = .none;
                switch (verdict) {
                    .none => unreachable,
                    .pass => checker.witnessPass(probe.target_cluster, probe.target_endpoint),
                    .fail => checker.witnessFail(probe.target_cluster, probe.target_endpoint),
                    .skipped => checker.server.counters.increment("health_probes_skipped"),
                }
                checker.dispatchNext();
            }

            fn armCancelDeadline(probe: *Probe) void {
                assert(probe.armed.deadline);
                assert(!probe.armed.cancel);
                probe.armed.cancel = true;
                probe.canceled.deadline = true;
                // `settle` may cancel again when the first cancel's own
                // completion lands before the timer's: the first instant is
                // when the budget stopped mattering.
                const now_ns = probe.checker.server.io.nowNs();
                if (probe.deadline_canceled_ns == null) probe.deadline_canceled_ns = now_ns;
                assert(probe.deadline_canceled_ns.? <= now_ns);
                probe.checker.server.io.timerCancel(
                    &probe.op_deadline,
                    &probe.op_cancel,
                    Probe,
                    probe,
                    onProbeCancel,
                );
                assert(probe.armedCount() <= constants.health_probe_ops_max);
            }

            fn armCancelConnect(probe: *Probe) void {
                assert(probe.armed.connect);
                assert(!probe.armed.cancel);
                probe.armed.cancel = true;
                probe.canceled.connect = true;
                probe.checker.server.io.connectCancel(
                    &probe.op_connect,
                    &probe.op_cancel,
                    Probe,
                    probe,
                    onProbeCancel,
                );
                assert(probe.armedCount() <= constants.health_probe_ops_max);
            }

            /// This probe's rung of the drain ladder: spend a cancel on the
            /// next armed op that has not had one, and report whether the
            /// checker must now wait for a delivery. An op whose cancel
            /// already ran but whose own terminal delivery is still in
            /// flight is waited on, never re-canceled.
            fn continueStop(probe: *Probe) bool {
                assert(probe.checker.state == .stopping);
                if (probe.armed.cancel) return true;
                if (probe.armed.deadline and !probe.canceled.deadline) {
                    probe.armCancelDeadline();
                    return true;
                }
                if (probe.armed.connect and !probe.canceled.connect) {
                    probe.armCancelConnect();
                    return true;
                }
                // A data leg takes no cancel op at all (§5): the shutdown
                // makes it complete, and its delivery re-enters the ladder.
                // It therefore reports no wait — the shutdown consumes no
                // completion to wait on, so the checker's armed check is
                // what decides whether anything is still outstanding. The
                // guard lives inside `endArmedLeg`, which is idempotent, so
                // this states only that a leg is what it is being called for.
                if (probe.armed.send or probe.armed.recv or probe.armed.call) {
                    probe.endArmedLeg();
                }
                return false;
            }
        };

        pub fn init(
            checker: *Self,
            arena: std.mem.Allocator,
            server: *ServerType,
            keys: upstream.EndpointKeys,
            /// Each probe's response buffer size: `Server.probeBufferBytes`,
            /// at least `limits.head_buffer_bytes`, so a probe accepts every
            /// head the data path does.
            response_bytes: u32,
        ) error{OutOfMemory}!void {
            assert(keys.count >= 1);
            assert(response_bytes >= constants.head_buffer_bytes_min);
            checker.server = server;
            checker.healthy = try arena.alloc(bool, keys.count);
            checker.fail_streaks = try arena.alloc(u8, keys.count);
            checker.ok_streaks = try arena.alloc(u8, keys.count);
            checker.passive_streaks = try arena.alloc(u8, keys.count);
            checker.eject_deadline_ns = try arena.alloc(u64, keys.count);
            checker.passive_levels = try arena.alloc(u8, keys.count);
            checker.restored_at_ns = try arena.alloc(u64, keys.count);
            @memset(checker.healthy, true);
            @memset(checker.fail_streaks, 0);
            @memset(checker.ok_streaks, 0);
            @memset(checker.passive_streaks, 0);
            @memset(checker.eject_deadline_ns, 0);
            @memset(checker.passive_levels, 0);
            @memset(checker.restored_at_ns, 0);
            checker.checked_count = 0;
            checker.ejectable_count = 0;
            checker.passive_configured = false;
            checker.unhealthy_count = 0;
            checker.first_sweep_at_ns = 0;
            checker.state = .off;
            checker.cursor_cluster = 0;
            checker.cursor_endpoint = 0;
            checker.armed_rest = false;
            checker.armed_rest_cancel = false;
            checker.canceled_rest = false;
            checker.op_rest = .{};
            checker.op_rest_cancel = .{};
            const probe_count = server.config.healthProbes();
            assert(probe_count >= 1);
            assert(probe_count <= constants.health_probe_concurrency_max);
            checker.probes = try arena.alloc(Probe, probe_count);
            for (checker.probes) |*probe| {
                try probe.init(arena, checker, response_bytes);
            }
            const clusters = server.config.clusters;
            assert(clusters.len >= 1);
            // Same pairing check the balancer makes: `keys` must describe
            // this config, or the mask is sized for one shape and indexed
            // for another. `clusters.len <= healthy.len` does *not* say
            // that — it holds for any `stride >= 1`.
            assert(keys.count == @as(u32, @intCast(clusters.len)) * keys.stride);
            // The config's own count, not a second walk of the same
            // clusters: the budget prices the prober from this number and
            // the prober sizes itself from it, and §5's closed form is
            // only closed while there is exactly one reading of it.
            checker.checked_count = server.config.checkedEndpoints();
            const ejectable = ejectableEndpoints(clusters);
            checker.ejectable_count = ejectable.count;
            checker.passive_configured = ejectable.passive_configured;
            checker.assertSized(probe_count);
        }

        /// What `init` must leave true about the tables it just sized —
        /// split out because it is the part that grows every time a new
        /// verdict learns to write the mask, and `init` has no room left.
        fn assertSized(checker: *const Self, probe_count: u32) void {
            assert(checker.checked_count <= checker.healthy.len);
            // Every checked endpoint is ejectable; the reverse does not
            // hold, and that gap is exactly what #230 adds.
            assert(checker.checked_count <= checker.ejectable_count);
            assert(checker.ejectable_count <= checker.healthy.len);
            // What `Server.initHeadBuffers` priced the prober's scratch
            // at, checked where the probes are actually allocated.
            assert(probe_count == constants.healthProbeConcurrency(checker.checked_count));
            assert(checker.probes.len == probe_count);
            // Never more probes than there are endpoints to hand them: an
            // idle probe is a reservation nothing can spend. The floor of
            // one is the exception, and it goes unused whether the prober
            // stays `.off` or runs for cooldowns alone (#230).
            assert(checker.probes.len <= @max(1, checker.checked_count));
            assert(checker.armedCount() == 0);
        }

        /// What one walk of the cluster table tells the checker about
        /// what it may remove (#230).
        const Ejectable = struct {
            /// Endpoints any failure detection may remove: `check`,
            /// `passive_ejection`, or both. The union rather than either
            /// count, because one mask serves both verdicts and it is
            /// the mask's capacity `unhealthy_count` is bounded by.
            count: u32,
            /// Whether the loop must run at all for passive ejection's
            /// cooldowns — which `count` cannot answer, since a cluster
            /// configuring both check and passive contributes to it
            /// either way.
            passive_configured: bool,
        };

        fn ejectableEndpoints(clusters: []const config_module.Config.Cluster) Ejectable {
            var ejectable: Ejectable = .{ .count = 0, .passive_configured = false };
            for (clusters) |cluster| {
                if (cluster.passive_ejection != null) ejectable.passive_configured = true;
                if (cluster.check == null and cluster.passive_ejection == null) continue;
                ejectable.count += @intCast(cluster.endpoints.len);
            }
            assert(!ejectable.passive_configured or ejectable.count >= 1);
            return ejectable;
        }

        /// Begin probing, or stay `.off` when no cluster opted in. The
        /// first sweep starts within the first interval rather than an
        /// interval from now: a fresh process should learn its endpoints'
        /// state before the first interval elapses.
        ///
        /// Within it, not at its start (#395). Processes started together
        /// — a rollout, an SO_REUSEPORT fleet — would otherwise sweep the
        /// same origins at the same instant on every interval for as long
        /// as they live, since nothing ever re-phases them. A random
        /// offset under one `health_interval_ms` de-phases them once, and
        /// every pause after it is the configured interval exactly. The
        /// offset comes from `fillRandom`: the OS CSPRNG in production, so
        /// processes differ, and the scenario's stream in the simulator,
        /// so a seed replays the same schedule.
        pub fn start(checker: *Self) void {
            assert(checker.state == .off);
            assert(checker.armedCount() == 0);
            // Passive ejection needs the loop even with nothing to probe
            // (#230). Its cooldowns expire on wall-clock time, and an
            // ejected endpoint receives no traffic to notice with — so
            // something must tick, and the loop that already ticks is
            // cheaper than a second one. A sweep with no checked endpoint
            // dispatches nothing and rests immediately, which makes this
            // the rest timer alone, on the interval it already had.
            if (checker.checked_count == 0 and !checker.passive_configured) return;
            const offset_ns = checker.startOffsetNs();
            checker.first_sweep_at_ns = checker.server.io.nowNs() + offset_ns;
            if (offset_ns == 0) return checker.startSweep();
            // Resting, so the first sweep arrives through `onRest` like
            // every later one, and a drain before it cancels the one
            // timer it would cancel at any other rest.
            checker.state = .resting;
            checker.armRest(offset_ns);
        }

        /// The first sweep's offset into the first interval (#395),
        /// uniform over `[0, health_interval_ms)` up to a modulo bias no
        /// schedule could notice: the interval is at most
        /// `timeout_ms_max`, which is far below 2^64 nanoseconds.
        fn startOffsetNs(checker: *Self) u64 {
            const interval_ns = @as(u64, checker.server.config.health_interval_ms) * std.time.ns_per_ms;
            assert(interval_ns >= std.time.ns_per_ms);
            var entropy: [8]u8 = undefined;
            checker.server.io.fillRandom(&entropy);
            const offset_ns = std.mem.readInt(u64, &entropy, .little) % interval_ns;
            assert(offset_ns < interval_ns);
            return offset_ns;
        }

        /// Drain (§8): discard every in-flight probe's verdict and cancel
        /// the armed ops — serially within a probe, together across them.
        /// `maybeStopAfterDrain` fires once the armed set empties.
        pub fn beginStop(checker: *Self) void {
            if (checker.state == .stopping or checker.state == .stopped) return;
            if (checker.state == .off) {
                assert(checker.armedCount() == 0);
                checker.state = .stopped;
                return;
            }
            // Live states always hold work: probing keeps probe ops armed,
            // resting keeps the rest timer armed.
            assert(checker.armedCount() >= 1);
            // The same condition `start` runs on: a passive-only config
            // has a live loop with nothing to probe, ticking the rest
            // timer for its cooldowns alone (#230).
            assert(checker.checked_count >= 1 or checker.passive_configured);
            checker.state = .stopping;
            for (checker.probes) |*probe| {
                probe.pending_verdict = .none;
            }
            checker.continueStop();
        }

        /// The simulator's leak invariant (§9): a leaked armed op is a
        /// leak like any other. The probe socket needs no term — it is
        /// closed inside the connect delivery and never held across
        /// callbacks.
        pub fn isQuiescent(checker: *const Self) bool {
            return checker.armedCount() == 0;
        }

        pub fn armedCount(checker: *const Self) u32 {
            const rest_ops: u32 = @as(u32, @intFromBool(checker.armed_rest)) +
                @as(u32, @intFromBool(checker.armed_rest_cancel));
            var probe_ops: u32 = 0;
            for (checker.probes) |*probe| {
                const armed = probe.armedCount();
                assert(armed <= constants.health_probe_ops_max);
                probe_ops += armed;
            }
            // The disjointness itself, not merely a bound loose enough to
            // survive it: the rest timer and every probe are never armed
            // at the same moment, which is *why* the reservation is
            // `probes.len × health_probe_ops_max` and not that plus two.
            // A bound alone would let a co-armed rest timer hide inside
            // the slack of an idle probe (§8).
            assert(rest_ops == 0 or probe_ops == 0);
            assert(probe_ops <=
                @as(u32, @intCast(checker.probes.len)) * constants.health_probe_ops_max);
            assert(rest_ops <= 2);
            return rest_ops + probe_ops;
        }

        fn startSweep(checker: *Self) void {
            assert(checker.armedCount() == 0);
            assert(checker.checked_count >= 1 or checker.passive_configured);
            checker.state = .probing;
            // Before the probes, because a re-admitted endpoint should be
            // probed on the sweep that readmitted it rather than wait a
            // whole interval to be looked at.
            checker.readmitExpired();
            checker.cursor_cluster = 0;
            checker.cursor_endpoint = 0;
            checker.dispatchNext();
        }

        /// Return passively ejected endpoints whose cooldown has run out
        /// (#230). Recovery cannot be passive — an ejected endpoint gets
        /// no traffic to be judged by — so the cooldown expiring is the
        /// whole mechanism: traffic is let back and judges it again, and
        /// `fall` more failures put it straight back out.
        ///
        /// Checked once per sweep rather than on its own timer, which
        /// costs the §5 ring budget nothing and makes `health_interval_ms`
        /// the granularity of re-admission as well as of probing. So a
        /// cooldown is honoured to within one interval and never expires
        /// early: up to an interval late is the price of having no timer
        /// of its own. An operator who wants a 1 s cooldown observed to
        /// the second wants a 1 s interval too, and that is one knob
        /// rather than two that can disagree.
        ///
        /// A bounded scan of the endpoint table, on a tick that already
        /// walks every cluster.
        fn readmitExpired(checker: *Self) void {
            assert(checker.state == .probing);
            if (checker.unhealthy_count == 0) return;
            const now = checker.server.io.nowNs();
            var restored: u32 = 0;
            for (checker.eject_deadline_ns, 0..) |deadline_ns, index| {
                if (deadline_ns == 0) continue; // Not passively ejected.
                if (deadline_ns > now) continue;
                const key: u32 = @intCast(index);
                // A passive ejection is the only writer of a non-zero
                // deadline, and `restore` clears it — so a deadline
                // standing means the endpoint is still out.
                assert(!checker.healthy[key]);
                checker.restore(key);
                restored += 1;
                assert(restored <= checker.ejectable_count);
            }
        }

        /// One endpoint of a sweep, claimed from the cursor.
        const Target = struct {
            cluster: *const config_module.Config.Cluster,
            cluster_index: u16,
            endpoint_index: u16,
        };

        /// Claim the next checked endpoint, or null once the sweep has
        /// handed out every one. The cursor advances *here*, as part of
        /// the claim and before the caller arms anything, which is what
        /// makes it impossible for two probes to be handed the same
        /// endpoint. Bounded: the walk visits each cluster at most once
        /// past the cursor.
        fn takeNextTarget(checker: *Self) ?Target {
            assert(checker.state == .probing);
            const clusters = checker.server.config.clusters;
            while (checker.cursor_cluster < clusters.len) {
                const cluster = &clusters[checker.cursor_cluster];
                if (cluster.check == null or checker.cursor_endpoint >= cluster.endpoints.len) {
                    checker.cursor_cluster += 1;
                    checker.cursor_endpoint = 0;
                    continue;
                }
                // A slot with no endpoint of the set — free, or draining
                // out of it (#428) — has nothing to prove.
                if (!cluster.liveAt(checker.cursor_endpoint)) {
                    checker.cursor_endpoint += 1;
                    continue;
                }
                const target: Target = .{
                    .cluster = cluster,
                    .cluster_index = checker.cursor_cluster,
                    .endpoint_index = checker.cursor_endpoint,
                };
                checker.cursor_endpoint += 1;
                return target;
            }
            return null;
        }

        /// Probes with an op still armed — the ones that own an endpoint
        /// whose verdict has not landed yet.
        fn busyProbes(checker: *const Self) u32 {
            var busy: u32 = 0;
            for (checker.probes) |*probe| {
                if (probe.armedCount() != 0) busy += 1;
            }
            assert(busy <= checker.probes.len);
            return busy;
        }

        /// Fill every idle probe from the cursor, and — once the cursor
        /// is exhausted and no probe is still working — end the sweep
        /// and rest for the interval.
        ///
        /// Resting is gated on the probes rather than on the cursor
        /// alone: a probe still in flight owns an endpoint whose verdict
        /// has not been applied, and starting the interval on top of it
        /// would pace the next sweep against a mask this one had not
        /// finished writing.
        fn dispatchNext(checker: *Self) void {
            assert(checker.state == .probing);
            // The disjointness the op reservation rests on, at the end of
            // the hand-off where it could break: a sweep never dispatches
            // beside a live rest timer.
            assert(!checker.armed_rest and !checker.armed_rest_cancel);
            var dispatched: u32 = 0;
            for (checker.probes) |*probe| {
                if (probe.armedCount() != 0) continue;
                assert(probe.pending_verdict == .none);
                const target = checker.takeNextTarget() orelse break;
                probe.begin(target.cluster, target.cluster_index, target.endpoint_index);
                // The §4 seam never delivers a completion inside the call
                // that arms it — zev queues every delivery for the tick,
                // and ZevIo posts the ones it synthesizes, so it cannot. This
                // loop is where that guarantee earns its keep: a
                // reentrant delivery would run `settle` and then this
                // function again from inside this frame, and the next
                // iteration would arm against a state the inner call had
                // already moved to `.resting`. Stated as an assert rather
                // than trusted, because the single-probe sweep would only
                // have misbehaved locally where this one trips.
                assert(checker.state == .probing);
                dispatched += 1;
                assert(dispatched <= checker.probes.len);
            }
            if (checker.busyProbes() == 0) checker.rest();
        }

        /// The selected check kind's request for `round` (#436), by the
        /// comptime list.
        fn callProbeRequest(selection: extension.Selection, round: u8) []const u8 {
            assert(selection.index < runtime.extensions.probes.len);
            assert(round < constants.health_check_rounds_max);
            inline for (runtime.extensions.probes, 0..) |Kind, index| {
                if (selection.index == index) {
                    const instance: *Kind = @ptrCast(@alignCast(selection.instance));
                    return Kind.request(instance, round);
                }
            }
            unreachable;
        }

        /// The selected check kind's judgement of `round`'s reply so far.
        fn callProbeJudge(selection: extension.Selection, round: u8, reply: []const u8) extension.ProbeJudgement {
            assert(selection.index < runtime.extensions.probes.len);
            assert(round < constants.health_check_rounds_max);
            inline for (runtime.extensions.probes, 0..) |Kind, index| {
                if (selection.index == index) {
                    const instance: *Kind = @ptrCast(@alignCast(selection.instance));
                    return Kind.judge(instance, round, reply);
                }
            }
            unreachable;
        }

        /// The selected check kind's declared reply bound.
        fn probeReplyBytes(selection: extension.Selection) u32 {
            assert(selection.index < runtime.extensions.probes.len);
            inline for (runtime.extensions.probes, 0..) |Kind, index| {
                if (selection.index == index) return Kind.reply_bytes_max;
            }
            unreachable;
        }

        /// The cluster's resolved check policy. Only a checked cluster is
        /// ever probed, so the option is settled by the walk in
        /// `dispatchNext` before anything here reads it.
        fn checkOf(checker: *const Self, cluster_index: u16) *const config_module.Config.Cluster.Check {
            assert(cluster_index < checker.server.config.clusters.len);
            const check = &checker.server.config.clusters[cluster_index].check;
            assert(check.* != null);
            return &check.*.?;
        }

        fn witnessPass(checker: *Self, cluster_index: u16, endpoint_index: u16) void {
            const rise = checker.checkOf(cluster_index).rise;
            assert(rise >= 1);
            // A verdict on a slot whose endpoint left while it was out
            // (#428) is about nothing in the set.
            if (!checker.liveSlot(cluster_index, endpoint_index)) return;
            const key = checker.server.upstreams.keys.key(cluster_index, endpoint_index);
            checker.fail_streaks[key] = 0;
            if (checker.healthy[key]) {
                assert(checker.ok_streaks[key] == 0);
                return;
            }
            checker.ok_streaks[key] += 1;
            assert(checker.ok_streaks[key] <= rise);
            if (checker.ok_streaks[key] < rise) return;
            checker.restore(key);
        }

        /// Whether a slot holds an endpoint of its cluster's set (#428).
        fn liveSlot(checker: *const Self, cluster_index: u16, endpoint_index: u16) bool {
            assert(cluster_index < checker.server.config.clusters.len);
            return checker.server.config.clusters[cluster_index].liveAt(endpoint_index);
        }

        /// An endpoint took slot `endpoint_index` (#428). On a checked
        /// cluster it is out until its first probe passes — one pass short
        /// of `rise` — so traffic does not reach an instance still coming
        /// up; on any other it is in at once. Either way its slow start,
        /// where one is configured, ramps from now. A pass from a probe
        /// sent before the slot left and rejoined counts: it is the same
        /// address.
        pub fn arrive(checker: *Self, cluster_index: u16, endpoint_index: u16) void {
            const key = checker.server.upstreams.keys.key(cluster_index, endpoint_index);
            // A slot comes back to the set from `depart`'s state, or a free
            // one's: in, with nothing pending against it.
            assert(checker.healthy[key]);
            assert(checker.eject_deadline_ns[key] == 0);
            checker.fail_streaks[key] = 0;
            checker.ok_streaks[key] = 0;
            checker.passive_streaks[key] = 0;
            checker.passive_levels[key] = 0;
            checker.restored_at_ns[key] = checker.server.io.nowNs();
            const check = checker.server.config.clusters[cluster_index].check orelse return;
            assert(check.rise >= 1);
            checker.healthy[key] = false;
            checker.unhealthy_count += 1;
            assert(checker.unhealthy_count <= checker.ejectable_count);
            checker.ok_streaks[key] = check.rise - 1;
            // Down from its arrival, so the `up` its first pass earns has
            // a `down` to answer — the reconcile identity and its labeled
            // twin hold for it as for an ejection.
            checker.server.counters.increment("health_endpoint_down");
            checker.server.counters.increment("health_endpoint_down_arrival");
            checker.server.labeled.incrementEndpoint(.health_down, key);
        }

        /// An endpoint left slot `endpoint_index` (#428): out of the mask's
        /// reckoning — in, no streak, no cooldown — since a slot that holds
        /// no endpoint of the set takes neither picks nor verdicts.
        pub fn depart(checker: *Self, cluster_index: u16, endpoint_index: u16) void {
            const key = checker.server.upstreams.keys.key(cluster_index, endpoint_index);
            assert(!checker.server.config.clusters[cluster_index].liveAt(endpoint_index));
            if (!checker.healthy[key]) {
                checker.healthy[key] = true;
                assert(checker.unhealthy_count >= 1);
                checker.unhealthy_count -= 1;
            }
            checker.fail_streaks[key] = 0;
            checker.ok_streaks[key] = 0;
            checker.passive_streaks[key] = 0;
            checker.eject_deadline_ns[key] = 0;
        }

        /// Whether a probe is still out against a slot (#428): its verdict
        /// would land on whatever the slot held.
        pub fn probing(checker: *const Self, cluster_index: u16, endpoint_index: u16) bool {
            assert(cluster_index < checker.server.config.clusters.len);
            for (checker.probes) |*probe| {
                if (probe.armedCount() == 0) continue;
                if (probe.target_cluster == cluster_index and probe.target_endpoint == endpoint_index) return true;
            }
            return false;
        }

        /// Close an endpoint's parked connections as it leaves the set
        /// (#428): the ejection path's own obligation, for the same reason.
        pub fn closeParkedOf(checker: *Self, cluster_index: u16, endpoint_index: u16) void {
            assert(!checker.server.config.clusters[cluster_index].liveAt(endpoint_index));
            checker.reapParkedOf(cluster_index, endpoint_index, "endpoints_parked_closed");
        }

        /// Close and release every parked connection to an endpoint,
        /// counting each under `counter`: the one loop an ejection and a
        /// departure share (#428), so the departure's close is the
        /// ejection's, walked by its tests.
        fn reapParkedOf(checker: *Self, cluster_index: u16, endpoint_index: u16, comptime counter: []const u8) void {
            assert(cluster_index < checker.server.config.clusters.len);
            const server = checker.server;
            const capacity = server.upstreams.capacity();
            var reaped: u32 = 0;
            while (server.upstreams.checkout(cluster_index, endpoint_index)) |parked| {
                server.io.closeNow(parked.socket);
                server.releaseUpstream(parked);
                server.counters.increment(counter);
                reaped += 1;
                assert(reaped <= capacity);
            }
        }

        /// Return an endpoint to balancing (§7). The one writer of the
        /// mask's rising edge, for the same reason `eject` is of the
        /// falling one — and the reason it takes no cause: a restore is a
        /// restore, and **every** streak against this endpoint stops
        /// meaning anything the moment it is back in rotation.
        ///
        /// That completeness is load-bearing, not tidiness. A cluster may
        /// configure `check` and `passive_ejection` together, and then the
        /// two verdicts interleave: a cooldown can expire while probes
        /// have a partial `rise` built up, and a probe's `rise` can lift
        /// an endpoint that traffic ejected while a cooldown is still
        /// standing. Leaving either behind desynchronises the next cycle
        /// — found by the simulator at seed 1918, where a cooldown
        /// restored an endpoint mid-`rise` and the next passing probe met
        /// `witnessPass`'s "healthy implies no streak" invariant.
        fn restore(checker: *Self, key: u32) void {
            assert(!checker.healthy[key]);
            checker.healthy[key] = true;
            checker.fail_streaks[key] = 0;
            checker.ok_streaks[key] = 0;
            checker.passive_streaks[key] = 0;
            checker.eject_deadline_ns[key] = 0;
            // The backoff level survives a restore — a probe's `rise` can
            // lift an endpoint early, and that says the probe path works,
            // not that traffic will (#394). Only time in rotation decays
            // it, judged at the next ejection against this stamp.
            checker.restored_at_ns[key] = checker.server.io.nowNs();
            assert(checker.unhealthy_count >= 1);
            checker.unhealthy_count -= 1;
            checker.server.counters.increment("health_endpoint_up");
            // The labeled twin (#179): a transition always knows its
            // endpoint — the probe was addressed to it.
            checker.server.labeled.incrementEndpoint(.health_up, key);
        }

        fn witnessFail(checker: *Self, cluster_index: u16, endpoint_index: u16) void {
            const fall = checker.checkOf(cluster_index).fall;
            assert(fall >= 1);
            checker.server.counters.increment("health_probes_failed");
            if (!checker.liveSlot(cluster_index, endpoint_index)) return;
            const key = checker.server.upstreams.keys.key(cluster_index, endpoint_index);
            checker.ok_streaks[key] = 0;
            // Already ejected: nothing further to count — streaks resume
            // meaning only once a pass starts a recovery.
            if (!checker.healthy[key]) return;
            assert(checker.fail_streaks[key] < fall);
            checker.fail_streaks[key] += 1;
            if (checker.fail_streaks[key] < fall) return;
            checker.fail_streaks[key] = 0;
            checker.eject(cluster_index, endpoint_index, .probe);
        }

        /// What decided an ejection. One event, two causes (#230): the
        /// mask is a single bit and the balancer reads a single thing, so
        /// *how* an endpoint left the rotation is a fact about the
        /// verdict rather than about the state.
        pub const Cause = enum(u8) { probe, passive };

        /// Remove an endpoint from balancing (§7). The one writer of the
        /// mask's falling edge, whichever verdict reached it, which is
        /// what keeps the §5 obligation below from being forgotten on a
        /// path that grew later: a parked socket to a dead origin is a
        /// stale replay waiting to be spent.
        fn eject(
            checker: *Self,
            cluster_index: u16,
            endpoint_index: u16,
            cause: Cause,
        ) void {
            const key = checker.server.upstreams.keys.key(cluster_index, endpoint_index);
            assert(checker.healthy[key]);
            checker.healthy[key] = false;
            checker.unhealthy_count += 1;
            assert(checker.unhealthy_count <= checker.ejectable_count);
            checker.server.counters.increment("health_endpoint_down");
            switch (cause) {
                // A partial passive streak is deliberately left where it
                // is: it is inert while the endpoint is out (every
                // passive witness returns early on an unhealthy key), and
                // `restore` clears it on the way back in. Clearing here
                // as well would be two owners for one reset.
                .probe => checker.server.counters.increment("health_endpoint_down_probe"),
                .passive => {
                    checker.server.counters.increment("health_endpoint_down_passive");
                    // The cooldown starts here, not at the first failure:
                    // what it bounds is how long the endpoint stays out,
                    // and a streak that took a minute to build should not
                    // shorten that.
                    const passive = checker.passiveOf(cluster_index).?;
                    const now_ns = checker.server.io.nowNs();
                    checker.eject_deadline_ns[key] = now_ns + checker.passiveCooldownNs(passive, key, now_ns);
                    assert(checker.eject_deadline_ns[key] > 0);
                },
            }
            // The labeled twin (#179), same key the mask just flipped.
            // Unlabelled by cause: a dashboard asking "which backend is
            // out" is asking about the endpoint, not about who said so.
            checker.server.labeled.incrementEndpoint(.health_down, key);
            checker.closeParked(cluster_index, endpoint_index);
        }

        /// The cooldown this passive ejection earns (#394), advancing the
        /// endpoint's backoff level. Without `recovery_ms_max` it is
        /// `recovery_ms` every time, as before the key. With it, an
        /// endpoint that stayed in rotation for the whole ceiling since it
        /// last came back starts over; otherwise each ejection doubles the
        /// last, up to the ceiling.
        fn passiveCooldownNs(
            checker: *Self,
            passive: *const config_module.Config.Cluster.PassiveEjection,
            key: u32,
            now_ns: u64,
        ) u64 {
            const max_ms = passive.recovery_ms_max orelse return @as(u64, passive.recovery_ms) * std.time.ns_per_ms;
            const max_ns = @as(u64, max_ms) * std.time.ns_per_ms;
            const level = decayedLevel(checker.passive_levels[key], checker.restored_at_ns[key], now_ns, max_ns);
            if (level < constants.passive_backoff_level_max) checker.passive_levels[key] = level + 1;
            assert(checker.passive_levels[key] <= constants.passive_backoff_level_max);
            const cooldown_ns = backoffCooldownNs(passive.recovery_ms, max_ms, level);
            assert(cooldown_ns >= @as(u64, passive.recovery_ms) * std.time.ns_per_ms);
            assert(cooldown_ns <= max_ns);
            return cooldown_ns;
        }

        /// The cluster's passive-ejection policy, or null where the
        /// operator did not opt in — which is the common case, and the
        /// reason every passive witness below starts by asking.
        fn passiveOf(
            checker: *const Self,
            cluster_index: u16,
        ) ?*const config_module.Config.Cluster.PassiveEjection {
            assert(cluster_index < checker.server.config.clusters.len);
            const passive = &checker.server.config.clusters[cluster_index].passive_ejection;
            return if (passive.* == null) null else &passive.*.?;
        }

        /// Real traffic reported this endpoint dead (#230): a dial that
        /// failed for the endpoint's own reasons, or an exchange that
        /// produced no response byte before its deadline.
        ///
        /// Silently ignored for a cluster that did not opt in, rather
        /// than asserted against: the call sites are on the data path and
        /// know nothing about which clusters configured what, and making
        /// them ask first would put this policy in two places.
        pub fn witnessPassiveFailure(
            checker: *Self,
            cluster_index: u16,
            endpoint_index: u16,
        ) void {
            const passive = checker.passiveOf(cluster_index) orelse return;
            assert(passive.fall >= 1);
            // Traffic that outlived its endpoint's place in the set (#428).
            if (!checker.liveSlot(cluster_index, endpoint_index)) return;
            const key = checker.server.upstreams.keys.key(cluster_index, endpoint_index);
            // Already out: a request in flight when the ejection landed
            // can still fail afterwards, and counting it would deepen a
            // streak that no longer means anything.
            if (!checker.healthy[key]) return;
            assert(checker.passive_streaks[key] < passive.fall);
            checker.passive_streaks[key] += 1;
            if (checker.passive_streaks[key] < passive.fall) return;
            checker.passive_streaks[key] = 0;
            checker.eject(cluster_index, endpoint_index, .passive);
        }

        /// This endpoint served a response (#230), so whatever streak was
        /// building against it is not a pattern. Consecutive means
        /// consecutive: one success is the whole reset.
        pub fn witnessPassiveSuccess(
            checker: *Self,
            cluster_index: u16,
            endpoint_index: u16,
        ) void {
            const passive = checker.passiveOf(cluster_index) orelse return;
            if (!checker.liveSlot(cluster_index, endpoint_index)) return;
            const key = checker.server.upstreams.keys.key(cluster_index, endpoint_index);
            // A streak that had reached the threshold would already have
            // ejected and reset, so anything a success lands on is
            // sub-threshold by construction.
            assert(checker.passive_streaks[key] < passive.fall);
            checker.passive_streaks[key] = 0;
        }

        /// The §5 obligation: ejection closes the endpoint's parked
        /// pooled connections. Synchronous closes — a parked slot holds
        /// no armed op (§5), so checkout + close + release is one step,
        /// the reap discipline `Server.reapParked` set.
        ///
        /// Private, with exactly one caller — `eject` — and that is the
        /// invariant the obligation's coverage rests on rather than a
        /// tidiness preference. No directed test proves the *passive*
        /// verdict discharges it (the signal needs traffic, and that
        /// traffic leases the very connection that would otherwise be
        /// parked), so what makes it true for both causes is that there
        /// is one ejection path and the probe test already walks it.
        /// A second call site would quietly end that argument. Its loop,
        /// `reapParkedOf`, is shared with a departure's close (#428),
        /// which that same walk is what covers.
        fn closeParked(checker: *Self, cluster_index: u16, endpoint_index: u16) void {
            // Only an ejection reaches here: the endpoint was just marked
            // unhealthy by the caller.
            assert(!checker.healthy[checker.server.upstreams.keys.key(cluster_index, endpoint_index)]);
            checker.reapParkedOf(cluster_index, endpoint_index, "health_parked_closed");
        }

        fn rest(checker: *Self) void {
            assert(checker.state == .probing);
            assert(checker.armedCount() == 0);
            checker.state = .resting;
            checker.armRest(@as(u64, checker.server.config.health_interval_ms) * std.time.ns_per_ms);
        }

        /// Arm the one rest timer: the pause between sweeps, or the
        /// first sweep's offset (`start`). Both end in `onRest`.
        fn armRest(checker: *Self, duration_ns: u64) void {
            assert(checker.state == .resting);
            assert(!checker.armed_rest);
            assert(checker.armedCount() == 0);
            checker.armed_rest = true;
            checker.server.io.timerStart(&checker.op_rest, duration_ns, Self, checker, onRest);
        }

        fn onRest(checker: *Self, result: Io.TimerError!void) void {
            assert(checker.armed_rest);
            checker.armed_rest = false;
            if (checker.state == .stopping) {
                result catch {};
                checker.continueStop();
                return;
            }
            // The rest timer is canceled only by the drain (§4), which
            // flips `.stopping` first — a live delivery is always a fire.
            result catch unreachable;
            assert(checker.state == .resting);
            checker.startSweep();
        }

        fn onRestCancel(checker: *Self) void {
            assert(checker.armed_rest_cancel);
            checker.armed_rest_cancel = false;
            // Nothing but the drain ever cancels the rest timer, and the
            // drain flips `.stopping` before it does.
            assert(checker.state == .stopping);
            checker.continueStop();
        }

        /// Toward quiescence: the rest timer first, then every probe's
        /// own ladder, then — once every delivery has drained — stop.
        ///
        /// The probes advance together rather than one at a time. Each
        /// owns its cancel completion, so "cancels are serialized" is a
        /// per-probe rule (`Probe.armed.cancel`) and never a per-prober
        /// one; draining them in sequence would only make a drain take
        /// as long as the slowest chain of them.
        fn continueStop(checker: *Self) void {
            assert(checker.state == .stopping);
            if (checker.armed_rest_cancel) return;
            if (checker.armed_rest and !checker.canceled_rest) {
                checker.armed_rest_cancel = true;
                checker.canceled_rest = true;
                checker.server.io.timerCancel(
                    &checker.op_rest,
                    &checker.op_rest_cancel,
                    Self,
                    checker,
                    onRestCancel,
                );
                // The rest timer and its cancel are the only ops a
                // resting prober holds, and no probe co-arms with them.
                assert(checker.armedCount() <= 2);
                return;
            }
            var outstanding = false;
            for (checker.probes) |*probe| {
                if (probe.continueStop()) outstanding = true;
            }
            if (outstanding) return;
            if (checker.armedCount() != 0) return;
            assert(checker.isQuiescent());
            // Nothing can reference a probe's fd once every op has
            // drained, which is what makes closing them here safe (§5).
            for (checker.probes) |*probe| {
                probe.closeSocket();
            }
            checker.state = .stopped;
            checker.server.maybeStopAfterDrain();
        }
    };
}

/// The backoff level an ejection starts from (#394): reset to zero when
/// the endpoint has stayed in rotation for the whole ceiling since it
/// last came back — sustained recovery — and kept otherwise. An endpoint
/// never ejected (`restored_at_ns == 0`) is at zero already.
pub fn decayedLevel(level: u8, restored_at_ns: u64, now_ns: u64, max_ns: u64) u8 {
    assert(max_ns >= 1);
    assert(level <= constants.passive_backoff_level_max);
    if (restored_at_ns == 0) return level;
    assert(now_ns >= restored_at_ns);
    return if (now_ns - restored_at_ns >= max_ns) 0 else level;
}

test "health: a backoff level resets only after a whole ceiling in rotation (#394)" {
    const max_ns: u64 = 30 * std.time.ns_per_s;
    const back_at: u64 = 100 * std.time.ns_per_s;
    // Ejected again inside the ceiling: the level stands.
    try std.testing.expectEqual(@as(u8, 3), decayedLevel(3, back_at, back_at + max_ns - 1, max_ns));
    // A full ceiling in rotation is sustained recovery: start over.
    try std.testing.expectEqual(@as(u8, 0), decayedLevel(3, back_at, back_at + max_ns, max_ns));
    // Never ejected before: nothing to decay.
    try std.testing.expectEqual(@as(u8, 0), decayedLevel(0, 0, back_at, max_ns));
}

/// `base_ms` doubled `level` times, never past `max_ms` (#394). Pure, so
/// the arithmetic — the shift that would overflow, the ceiling — is
/// tested apart from the prober that drives it.
pub fn backoffCooldownNs(base_ms: u32, max_ms: u32, level: u8) u64 {
    assert(base_ms >= 1);
    assert(max_ms >= base_ms);
    assert(level <= constants.passive_backoff_level_max);
    const max_ns = @as(u64, max_ms) * std.time.ns_per_ms;
    var cooldown_ns = @as(u64, base_ms) * std.time.ns_per_ms;
    // Bounded by the level cap; stops as soon as the ceiling is met, so
    // the doubling never reaches a shift that could overflow.
    var doubled: u8 = 0;
    while (doubled < level and cooldown_ns < max_ns) : (doubled += 1) cooldown_ns *= 2;
    const clamped = @min(cooldown_ns, max_ns);
    assert(clamped >= @as(u64, base_ms) * std.time.ns_per_ms);
    return clamped;
}

test "health: a passive cooldown doubles per ejection up to its ceiling (#394)" {
    try std.testing.expectEqual(@as(u64, 1_000) * std.time.ns_per_ms, backoffCooldownNs(1_000, 30_000, 0));
    try std.testing.expectEqual(@as(u64, 2_000) * std.time.ns_per_ms, backoffCooldownNs(1_000, 30_000, 1));
    try std.testing.expectEqual(@as(u64, 16_000) * std.time.ns_per_ms, backoffCooldownNs(1_000, 30_000, 4));
    // The ceiling holds exactly, not the next doubling past it.
    try std.testing.expectEqual(@as(u64, 30_000) * std.time.ns_per_ms, backoffCooldownNs(1_000, 30_000, 5));
    try std.testing.expectEqual(
        @as(u64, 30_000) * std.time.ns_per_ms,
        backoffCooldownNs(1_000, 30_000, constants.passive_backoff_level_max),
    );
    // A ceiling equal to the base is a fixed cooldown at every level.
    try std.testing.expectEqual(@as(u64, 5_000) * std.time.ns_per_ms, backoffCooldownNs(5_000, 5_000, 9));
    // The widest legal values do not overflow on the way to the ceiling.
    try std.testing.expectEqual(
        @as(u64, constants.timeout_ms_max) * std.time.ns_per_ms,
        backoffCooldownNs(1, constants.timeout_ms_max, constants.passive_backoff_level_max),
    );
}
