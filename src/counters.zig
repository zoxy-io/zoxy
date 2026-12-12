//! Per-rung and lifecycle counters (DESIGN.md §8): written and read only
//! by the loop thread, as plain `u64` — one writer, and every reader is
//! that same writer, so there is no race for an ordering to rule out.
//! These were relaxed atomics until the §9 profile priced the `lock`
//! prefix on the #299 exchange path; `Value` carries the full reasoning.
//! A metrics or admin *thread* would change that answer, and nothing in
//! §3's one-thread-one-ring model proposes one. The simulator asserts
//! `reconcile` under every seed: work is never lost, every shed is
//! witnessed.

const std = @import("std");

const config_module = @import("config.zig");
const constants = @import("constants.zig");
const io_module = @import("io/io.zig");
const upstream_module = @import("net/upstream.zig");

const assert = std.debug.assert;

pub const Counters = struct {
    /// Connections the kernel handed us.
    accepted: Value = Value.init(0),
    /// Connections that passed the admission gate (slot + relay buffer).
    admitted: Value = Value.init(0),
    /// Admitted connections fully torn down (slot released).
    completed: Value = Value.init(0),
    /// Admitted connections a build's connection policy refused (#425),
    /// before a handshake, a peek or a first head. Not `shed_`: the
    /// connection was admitted and completes as any other does.
    conn_policy_rejected: Value = Value.init(0),
    /// Of those, the ones refused with an RST rather than a FIN.
    conn_policy_reset: Value = Value.init(0),
    /// §8 rung: conn slots exhausted at accept → RST.
    shed_conn_slots: Value = Value.init(0),
    /// §8 rung: relay buffers exhausted at admission → close.
    shed_relay_buffers: Value = Value.init(0),
    /// §8 rung: the §4 engine pool was full at admission → close. The
    /// TLS wall `limits.tls_engines` names, and the one an operator
    /// answers by provisioning more if the memory is there.
    shed_tls_engines: Value = Value.init(0),
    /// §8 rung: libcrypto could not serve a session's key derivation →
    /// close. Its own rung rather than the one above because the answer
    /// is the opposite: engines are not what ran out, the fixed heap (§4)
    /// is, and more engines would consume it faster. Expected to sit at
    /// zero forever; any value at all means `libcrypto_heap_bytes` is
    /// undersized for the concurrency this deployment reaches.
    shed_tls_crypto: Value = Value.init(0),
    /// §8 rung: a listener offering HTTP/2 alone had no session free at
    /// accept (#275) → close. It has no HTTP/1.1 to offer instead, so the
    /// connection goes before a handshake is spent on it. An admission
    /// rung, in the accepted = admitted + shed identity — unlike
    /// `h2_shed_sessions`, whose h2c connection was admitted first.
    shed_h2_sessions: Value = Value.init(0),
    /// §8 "watermarks before walls": pool pressure engaged (false→true
    /// crossings of a pool's high watermark), one counter per pool. Not
    /// sheds — biases that precede the walls — so they stay out of
    /// `reconcile`.
    relay_pressure_engaged: Value = Value.init(0),
    conn_pressure_engaged: Value = Value.init(0),
    upstream_pressure_engaged: Value = Value.init(0),
    /// The head-buffer ring's crossing (§5, §8). Unlike the other three
    /// this bias drives nothing — an idle connection holds no head
    /// buffer, so there is no idle occupancy a timeout could evict — and
    /// the counter is the alert an operator sizes `limits.head_buffers`
    /// by, before the wall (`l7_shed_head_buffers`) starts refusing.
    head_pressure_engaged: Value = Value.init(0),
    /// The upstream head pool's crossing, on the same no-bias terms: a
    /// parked upstream holds no head buffer, so there is nothing idle to
    /// evict — the alert for sizing `limits.upstream_head_buffers`.
    upstream_head_pressure_engaged: Value = Value.init(0),
    /// §8 rung: request/idle deadline fired → teardown.
    deadline_expired: Value = Value.init(0),
    /// Upstream dial failed (refused/unreachable/canceled-by-teardown).
    upstream_connect_failed: Value = Value.init(0),
    /// L7 reject responses (§7): a malformed head (400), an oversize
    /// request line (414) or header section (431), or an unsupported
    /// method/upgrade (501). Not sheds — the connection was admitted and
    /// answered a static response, so they stay out of `reconcile`'s shed
    /// sum; these are pure observability.
    ///
    /// They do not share one persistence rule, because they do not share
    /// one cause. `l7_uri_too_long` and `l7_headers_too_large` close
    /// when the parser could not find the message boundary — their
    /// original spelling — with one #176 exception on the first: a
    /// redirect whose composed Location cannot be carried answers 414
    /// from a request that *did* parse, a clean boundary the ordinary
    /// keep-or-close decision then reads (§8). `l7_not_implemented` answers a head that parsed
    /// cleanly and follows the general keep rule (§8). `l7_bad_request`
    /// covers both — a parser-rejected head, which closes, and a head that
    /// parsed but whose target would not canonicalize, which keeps. The
    /// counter deliberately does not split: the client sees one status,
    /// and `staticResponseResyncable` decides from the stream rather than
    /// from the status.
    l7_bad_request: Value = Value.init(0),
    l7_uri_too_long: Value = Value.init(0),
    l7_headers_too_large: Value = Value.init(0),
    /// A terminated connection whose head *fit* but whose body did not
    /// (§4, #125): one TLS record decrypts to up to 16 KiB at once, so a
    /// client that sent its head and a large payload in one record
    /// overruns the head buffer with bytes that are payload, not headers.
    /// Answered 413 rather than 431 — the parser is asked which it was,
    /// because telling a client its headers are too large when its body
    /// is sends it chasing the wrong thing. Unreachable on the plaintext
    /// path, where a read cannot deliver more than the buffer holds.
    l7_body_too_large: Value = Value.init(0),
    l7_not_implemented: Value = Value.init(0),
    /// A proxy-generated response that went out carrying a `Date` older
    /// than the current second (#234), because another static answer was
    /// already on the wire when this one was armed.
    ///
    /// That is the deliberate cost of stamping a shared slot only while
    /// nothing is reading it: a submitted send holds a pointer the kernel
    /// may read at any moment, so patching under one could put a *torn*
    /// date on the wire. Stale is the trade, and this is what makes the
    /// trade visible rather than merely argued — a rate of these says how
    /// concurrent this proxy's own answers are, and the §9 census is what
    /// keeps the branch reachable rather than dead.
    l7_static_date_stale: Value = Value.init(0),
    /// An `OPTIONS` this proxy answered as the final recipient, because
    /// its `Max-Forwards` had reached zero (RFC 9110 §7.6.2, #240).
    ///
    /// An answer, not a refusal: the client asked to be told about this
    /// hop rather than the origin, and was. It is counted apart from
    /// `l7_responded` — which is a configured body, the operator's
    /// content — because this one is the proxy describing *itself*, and
    /// the two say different things about a deployment. A rate of these
    /// at all is worth noticing: almost nothing sends the field.
    l7_max_forwards_exhausted: Value = Value.init(0),
    /// A request whose target arrived in absolute-form (RFC 9112 §3.2.2,
    /// #233), counted where the parser's split is read. Neither a reject
    /// nor an outcome: the request goes on to be routed, filtered or
    /// refused exactly like an origin-form one, and this records only
    /// that the client named its own authority in the request line.
    ///
    /// It earns a counter because it is the single signal that something
    /// is addressing this listener as though it were a forward proxy —
    /// a JVM client with `http.proxyHost` set, a synthetic-check agent,
    /// an old cache. The form is one a server MUST accept, so this is
    /// not an error; a *rate* of it is still nearly always a client
    /// misconfiguration worth finding.
    l7_absolute_form: Value = Value.init(0),
    /// No route matched the request's canonical path (§7), answered 404.
    /// A valid head, so the connection keeps serving when its stream is
    /// still on a message boundary — see `l7_shed_*` below.
    l7_no_route: Value = Value.init(0),
    /// A §7 filter rule rejected the request with its policy status
    /// (403/404/429/400). A reject, not a shed; same persistence rule as
    /// `l7_no_route`.
    l7_filtered: Value = Value.init(0),
    /// A #417 request policy — an extension the build selected in code,
    /// on the listener or the route — rejected the request with one of
    /// the same statuses. Apart from `l7_filtered` so an operator can tell
    /// a JSON rule from compiled code; answered the same way, so outside
    /// `reconcile`'s shed sum like it.
    l7_policy_rejected: Value = Value.init(0),
    /// A build's listener policy chose the request's route (#430), and
    /// the request took it in place of the route table's match.
    l7_policy_routed: Value = Value.init(0),
    /// A build's policy chose a route the listener does not have, or
    /// chose one at the route phase, when the route is already chosen
    /// (#430): the table's own match stood. A picker's out-of-set slot is
    /// `upstream_fallback_picks`; this is the same mistake one step up.
    l7_policy_route_fallback: Value = Value.init(0),
    /// A build's policy asked to edit a header zoxy writes itself, or to
    /// write a value that is not a field value (#424): the request was
    /// refused with a `400` rather than edited — a value from the request
    /// must never become a header of zoxy's, or a second header.
    l7_policy_edit_refused: Value = Value.init(0),
    /// The same refusal on the way out (#424): a build's response policy
    /// asked for an edit zoxy would refuse a request's, and the exchange
    /// failed as an unrenderable origin head does, with a `502`.
    l7_response_policy_edit_refused: Value = Value.init(0),
    /// Consults a build's policies began (#437), their requests parked on
    /// them.
    l7_policy_consult_started: Value = Value.init(0),
    /// Of those, the ones answered: their replies read by `consulted`.
    l7_policy_consult_replied: Value = Value.init(0),
    /// Consults that could not be made or answered (#437), each then
    /// taking the type's declared failure — and a `consulted` that asked
    /// again, once per request being the limit.
    l7_policy_consult_failed: Value = Value.init(0),
    /// Of those, the ones on a type failing closed: answered `503`.
    l7_policy_consult_refused: Value = Value.init(0),
    /// Why one was not made: a request past its type's bound, no consult
    /// slot free, or the consulted cluster's pick or upstream pool
    /// shedding it.
    l7_policy_consult_oversize: Value = Value.init(0),
    l7_policy_consult_slots_exhausted: Value = Value.init(0),
    l7_policy_consult_shed: Value = Value.init(0),
    /// Why one was not answered: its own `consult_timeout_ms` ran out.
    l7_policy_consult_timed_out: Value = Value.init(0),
    /// Requests whose own deadline ran out while they consulted: answered
    /// `504`, whatever the type declared.
    l7_policy_consult_expired: Value = Value.init(0),
    /// A build's handler answered the request (#434), from its own code.
    l7_handled: Value = Value.init(0),
    /// A handler route's request declared a body wider than the head
    /// buffer holds beside its head (#434): a `413`.
    l7_handler_body_too_large: Value = Value.init(0),
    /// A handler's answer could not be sent as written — it overflowed
    /// what the type declared, carried a header zoxy writes itself or a
    /// value that is not one field, or gave a `204` or `304` a body — and
    /// zoxy answered `502` in its place (#434).
    l7_handler_answer_refused: Value = Value.init(0),
    /// A §7 filter rule answered the request with a redirect (#176):
    /// one of the closed statuses plus a Location rendered per request.
    /// `l7_filtered`'s sibling — admitted and answered, so outside
    /// `reconcile`'s shed sum — but not folded into it: "policy refused
    /// this" and "policy sent this elsewhere" are opposite directions
    /// on a dashboard, and a redirect storm is a different diagnosis
    /// from a reject storm.
    l7_redirected: Value = Value.init(0),
    /// A §7 filter rule answered the request from a configured body
    /// (#159) — this proxy serving as the origin rather than refusing
    /// or relocating. `l7_filtered`'s sibling like `l7_redirected`, and
    /// outside `reconcile`'s shed sum for the same reason: the request
    /// was admitted and answered. Kept apart from `l7_filtered` even
    /// where the status matches one a reject could carry, because
    /// "policy refused this" and "policy served this" are opposite
    /// facts about the same traffic.
    l7_responded: Value = Value.init(0),
    /// #178 cookie stickiness, counted once per forwarded response on a
    /// cookie-keyed cluster — at the response render, so a replayed try
    /// counts once and a torn-down exchange not at all. The three
    /// partition those responses. `followed`: the request's tag named
    /// the endpoint that served it, nothing to announce. `assigned`: the
    /// request carried no usable tag — a session's first request — and
    /// the response announces one (the Set-Cookie stamp). `repicked`:
    /// the request named an endpoint it did not get (ejected, drained,
    /// capped, config-removed, or forged) and the response re-announces;
    /// a *rate* of these is the interesting signal — endpoints flapping
    /// under a sticky population.
    l7_sticky_followed: Value = Value.init(0),
    l7_sticky_assigned: Value = Value.init(0),
    l7_sticky_repicked: Value = Value.init(0),
    /// §8 rungs at the L7 request level, answered 503: relay buffers or
    /// upstream slots exhausted when a valid request needed them. Like the
    /// reject counters, the connection was admitted, so these stay out of
    /// `reconcile`'s shed sum — but it does not necessarily *end* here: a
    /// shed whose client stream is still on a message boundary keeps
    /// serving (§8 "then keep or close per pressure"), so one connection
    /// can carry many of these. Counting them is not counting connections,
    /// and the ratio to `accepted` is the churn signal.
    l7_shed_relay_buffers: Value = Value.init(0),
    l7_shed_upstream_slots: Value = Value.init(0),
    /// §8 rung: a client spoke while the head-buffer ring was empty —
    /// answered 503 and, uniquely among the sheds, *always* closed: the
    /// request's bytes were never read (no buffer was ever bound), so a
    /// kept connection would re-arm onto the same bytes and shed the same
    /// request forever. `respond` enforces the close at comptime.
    l7_shed_head_buffers: Value = Value.init(0),
    /// §8 rung: the upstream head pool was empty at the request-head
    /// render — answered 503 with the ordinary keep-or-close rules (the
    /// request was fully read and parsed, unlike the ring rung above).
    /// Distinct from `l7_shed_upstream_slots` the way that one is
    /// distinct from the endpoint cap: slots say the proxy ran out of
    /// connections, this says it ran out of head staging — different
    /// knobs (`upstream_slots` vs `upstream_head_buffers`), and an
    /// operator widening the wrong one fixes nothing.
    l7_shed_upstream_head_buffers: Value = Value.init(0),
    /// §8 rungs for an `h2c` cluster (§7): no connection to the endpoint
    /// had room for another stream and none was free to dial
    /// (`limits.upstream_h2_connections`), or no stream could hold an answer
    /// (`limits.upstream_h2_streams`). Answered 503, as the slot rung is.
    l7_shed_h2_origin_connections: Value = Value.init(0),
    l7_shed_h2_origin_streams: Value = Value.init(0),
    /// The §8 rung for an HTTPS cluster (#296): a fresh connection found no
    /// TLS session free (`limits.upstream_tls_sessions`). Answered 503.
    l7_shed_upstream_tls: Value = Value.init(0),
    /// HTTP/2 origin connections dialed (§7), and the dials refused,
    /// unreachable or past their budget — each of which fails every
    /// exchange that was waiting on it.
    h2_origin_connections: Value = Value.init(0),
    h2_origin_connect_failed: Value = Value.init(0),
    /// Origin connections ended for having carried nothing for an idle
    /// window: told GOAWAY, then closed.
    h2_origin_idle_closed: Value = Value.init(0),
    /// Streams to an origin it reset, or refused past its GOAWAY — the
    /// exchange fails as on a reset socket, and may be replayed (§7).
    h2_origin_streams_reset: Value = Value.init(0),
    /// A request head HTTP/2 could not carry, or an answer HTTP/1.1 could
    /// not: the exchange fails, as on an unparseable origin head.
    h2_origin_refused_heads: Value = Value.init(0),
    /// TLS to an origin that failed (§7): a chain that did not verify for
    /// the cluster's `server_name` against its anchors, an origin that did
    /// not select `h2`, or a record that did not open. The connection, and
    /// every exchange on it, fails.
    h2_origin_tls_failed: Value = Value.init(0),
    /// Handshakes completed to HTTPS origins (#296): one per fresh
    /// connection, none for a parked one checked out — what reuse saves.
    upstream_tls_handshakes: Value = Value.init(0),
    /// TLS to an HTTPS origin that failed (#296): a chain that did not
    /// verify, a protocol other than HTTP/1.1, an alert, a record that did
    /// not open, a hangup mid-handshake. The exchange's own verdict — a
    /// `502` on a fresh connection — is counted where it always is.
    upstream_tls_failed: Value = Value.init(0),
    h2_origin_refused_answers: Value = Value.init(0),
    /// §8 requests answered 503 because every endpoint of their cluster
    /// was already carrying its configured `max_inflight`. Distinct from
    /// `l7_shed_upstream_slots` on purpose: that one says this proxy ran
    /// out of slots, this one says the origins were protected — opposite
    /// diagnoses, and an operator widening the wrong limit fixes neither.
    l7_shed_endpoint_inflight: Value = Value.init(0),
    /// Requests refused because their cluster's total in-flight work sat
    /// at its #392 `max_total_inflight` — this cluster's share of the
    /// process spent, apart from one origin being full
    /// (`l7_shed_endpoint_inflight`) or the process's own pools running
    /// out (`l7_shed_upstream_slots`).
    l7_shed_total_inflight: Value = Value.init(0),
    /// The L4 twin: connections closed for the same cap.
    l4_shed_total_inflight: Value = Value.init(0),
    /// Upstream leg failed before any response byte reached the client:
    /// answered 502 (§7, §8). A spent-replay second failure lands here
    /// too — the one free §7 replay never loops.
    l7_bad_gateway: Value = Value.init(0),
    /// The §8 request-deadline verdict: the deadline expired mid-exchange
    /// with no response byte sent, answered 504. A verdict, not a shed —
    /// the connection completes normally — but every one rides a
    /// `deadline_expired`, an inequality `reconcile` asserts.
    l7_gateway_timeout: Value = Value.init(0),
    /// The same verdict for a gRPC call whose own `grpc-timeout` was the
    /// deadline (§8): answered DEADLINE_EXCEEDED (`grpc-status: 4`) rather
    /// than `504`, and not witnessed against the endpoint — the client's
    /// limit ran out, not the origin's time. Rides a `deadline_expired`
    /// like its sibling.
    l7_grpc_deadline_exceeded: Value = Value.init(0),
    /// Completed L7 exchanges: a parsed origin response relayed back.
    l7_responses: Value = Value.init(0),
    /// Responses whose coalesced body excess did not fit beside the
    /// rendered head and left in a second write of its own (§7) — one
    /// extra ring round trip, paid whenever the origin's delivery fills
    /// the head buffer and the render grows the head. The client receives
    /// the same bytes either way, so this counter is the only witness
    /// that the branch ran: without it neither an operator nor a test can
    /// tell the two paths apart (#77). Pure observability, so it stays
    /// out of `reconcile`.
    l7_response_excess_sent: Value = Value.init(0),
    /// Exchanges served over a parked upstream connection instead of a
    /// fresh dial — the §3 reuse win, witnessed.
    upstream_reused: Value = Value.init(0),
    /// A reused connection was stale (dead on arrival, no response byte)
    /// and its request took the one free §7 replay on a fresh dial.
    /// Every replay rides a reuse — an inequality `reconcile` asserts.
    upstream_replayed: Value = Value.init(0),
    /// Dials taken as a #181 retry: a previous endpoint refused or was
    /// unreachable and the request was sent to an untried one. Every
    /// retry rides a connect failure — an inequality `reconcile` asserts
    /// — which is also why this counter has to exist: without it
    /// `upstream_connect_failed` climbs while requests succeed, and an
    /// operator reads a recovery as an outage.
    upstream_retried: Value = Value.init(0),
    /// Requests allowed to retry that found no untried endpoint left and
    /// answered 502. Separate from the shed counters on purpose: this is
    /// "none of them would talk to us", not "all of them are full". On a
    /// single-endpoint cluster it fires on every dial failure, which is
    /// the honest reading — a retry budget there can never be spent.
    upstream_retries_exhausted: Value = Value.init(0),
    /// Retries refused because their cluster's #393 budget of retry dials
    /// in flight was spent; each was answered `502` instead. Apart from
    /// `upstream_retries_exhausted`, which is one request running out of
    /// endpoints, where this is the cluster running out of permits.
    upstream_retry_budget_exhausted: Value = Value.init(0),
    /// Picks that chose an endpoint the health mask had ejected: the
    /// fail-open rule at zero healthy, or a cluster below its #390 panic
    /// threshold. Every one of them was invisible before this counter —
    /// the dial just went out — and it is the number that says health
    /// checks have stopped steering, whether the origins are really down
    /// or a probe path is failing under load.
    upstream_ejected_picks: Value = Value.init(0),
    /// Picks made while their cluster sat below its #390 panic threshold,
    /// healthy endpoint or not. A rising rate is the cluster *in* panic;
    /// zero wherever no threshold is configured. Only picks that chose an
    /// endpoint count — a pick that found every candidate at its
    /// `max_inflight` is a shed, and its own counter says so.
    upstream_panic_picks: Value = Value.init(0),
    /// Picks that went to a #396 standby tier because every tier below it
    /// had nothing usable — ejected, drained or full. A rising rate is
    /// failover spending its reserved capacity.
    upstream_standby_picks: Value = Value.init(0),
    /// Extension picks (#417) whose slot named no candidate, sent instead
    /// by p2c's load-aware placement over the same narrowed set. Every one
    /// is a picker bug — zoxy offered a set and the answer was not in it —
    /// and this is how its author finds out without the proxy crashing.
    upstream_fallback_picks: Value = Value.init(0),
    /// Upgrade requests refused for want of a §5 tunnel (#180). Its own
    /// rung rather than a share of the other sheds: each of those says
    /// "widen this pool", and they name different pools. Counted before
    /// the handshake is forwarded, so a refusal here contacted no origin.
    l7_shed_tunnels: Value = Value.init(0),
    /// Upgrades carried through to `101` and handed to the relay (#180).
    /// The live count is a gauge read off the pool, not a counter: this
    /// is how many sessions were *established*, which is the number that
    /// answers "is the feature being used" long after they closed.
    tunnels_established: Value = Value.init(0),
    /// Tunnels cut by the #180 drain bound — the connections a zero
    /// `drain_deadline_ms` could otherwise wait on forever. Its own
    /// counter rather than a share of `drained_at_deadline`: that one
    /// says an operator's deadline expired, this one says a deadline
    /// they never named was supplied for them (§8).
    tunnels_drained: Value = Value.init(0),
    /// Connections that started speaking HTTP/2 (#275): an h2c preface on
    /// a listener that allows it. Established ones, not live ones — the
    /// live count is the session pool's occupancy, a gauge.
    h2_connections: Value = Value.init(0),
    /// h2c prefaces turned away because the session pool was empty
    /// (#275), and the connection with them: a client that sent HTTP/2's
    /// preface cannot be answered in HTTP/1.1. Outside the admission
    /// identity's shed sum on purpose — the connection was admitted, and
    /// it counts as completed when it goes.
    h2_shed_sessions: Value = Value.init(0),
    /// HTTP/2 requests refused with REFUSED_STREAM because the shared
    /// stream pool, or the stream heads beside it, were empty (#275): the
    /// stream is refused before any work, which the client may retry, and
    /// the connection goes on serving the others.
    h2_shed_streams: Value = Value.init(0),
    /// Request-body DATA frames held because their stream's relay buffer
    /// had no room for them (#373), each counted once, when it is first
    /// held. Not a shed: the frame waits, and is forwarded once the
    /// stream's send makes room, or dropped if the stream ends first. But
    /// while it waits its connection reads nothing else, so every other
    /// stream on it waits too. A client that sends before it
    /// applies this side's window can cause it, and so can a full 16 KiB
    /// frame of a body without a declared length, which overruns the
    /// default buffer by the octets its chunk framing takes.
    h2_frames_held: Value = Value.init(0),
    /// QUIC connections admitted from a client's first Initial (#449).
    /// Inside the flow identity beside `admitted` — each holds a conn slot
    /// and counts `completed` when it goes — and outside the accept gate's,
    /// since no socket was accepted for one.
    h3_admitted: Value = Value.init(0),
    /// QUIC handshakes confirmed: the client's Finished verified (RFC 9001
    /// §4.1.2).
    h3_handshakes: Value = Value.init(0),
    /// QUIC handshakes that resumed a session with a ticket this server
    /// sealed, rather than running a full one (#455): no certificate sent
    /// and no signature made. `tls_resumed` counts TCP's.
    h3_resumed: Value = Value.init(0),
    /// NewSessionTickets issued to QUIC clients, on the application level's
    /// CRYPTO stream (#455), never with early data. `tls_tickets_issued`
    /// counts TCP's.
    h3_tickets_issued: Value = Value.init(0),
    /// First Initials shed because a conn slot or an HTTP/3 slot was free
    /// for neither, each refused (`h3_refused`). Outside the accept gate's
    /// shed sum, as no socket was accepted.
    h3_shed_connections: Value = Value.init(0),
    /// First Initials shed for want of a TLS engine, every one in use
    /// (#449's share of `limits.tls_engines`), each refused (`h3_refused`).
    h3_shed_tls_engines: Value = Value.init(0),
    /// First Initials shed because libcrypto could not serve the engine's
    /// key derivation: the fixed heap out (§4). Each refused (`h3_refused`).
    h3_shed_tls_crypto: Value = Value.init(0),
    /// Shed first Initials answered with CONNECTION_CLOSE and
    /// CONNECTION_REFUSED (RFC 9000 §5.2.2, #454), so the client fails at
    /// once rather than at its handshake timeout. One per shed above, but
    /// for a shed whose refusal could not go out (`h3_datagrams_dropped`):
    /// no send buffer free, or one too small to write it into.
    h3_refused: Value = Value.init(0),
    /// Segmented sends (UDP GSO) the kernel or device refused. The first
    /// turns segmenting off for that endpoint, and its datagrams are lost,
    /// which QUIC recovers; so this is one per endpoint at most.
    h3_segments_refused: Value = Value.init(0),
    /// HTTP/3 requests rejected with H3_REQUEST_REJECTED because the shared
    /// stream pool, or its stream heads, were empty: unprocessed, which the
    /// client may retry (RFC 9114 §4.1.1).
    h3_shed_streams: Value = Value.init(0),
    /// QUIC and HTTP/3 connection errors an authenticated client caused,
    /// each closing its connection with the code its RFC names.
    h3_protocol_errors: Value = Value.init(0),
    /// Request field sections that did not decode: QPACK's connection
    /// error (RFC 9204 §2.2).
    h3_qpack_failures: Value = Value.init(0),
    /// Requests whose decoded fields were not a valid message, each
    /// cancelled with H3_MESSAGE_ERROR (RFC 9114 §4.1.2).
    h3_malformed_requests: Value = Value.init(0),
    /// Packets the transport's loss detection declared lost (RFC 9002).
    h3_packets_lost: Value = Value.init(0),
    /// Connections the idle timer closed silently (RFC 9000 §10.1).
    h3_idle_closed: Value = Value.init(0),
    /// Transport events dropped because they came faster than a pass
    /// polled them: each pass then reads every request stream again.
    h3_events_overflowed: Value = Value.init(0),
    /// Datagrams no connection holds and nothing answers: too short, an
    /// Initial that may not start one, one arriving during a drain, one
    /// from source port 0, or one with no send buffer free to answer.
    h3_datagrams_dropped: Value = Value.init(0),
    /// Version Negotiation packets sent for a version this side does not
    /// speak (RFC 9000 §6).
    h3_version_negotiations: Value = Value.init(0),
    /// Retries sent: a new connection while the QUIC pool was under
    /// pressure, asked to prove its address first (RFC 9000 §8.1.2).
    h3_retries: Value = Value.init(0),
    /// Stateless resets sent for a short header no connection holds (RFC
    /// 9000 §10.3).
    h3_stateless_resets: Value = Value.init(0),
    /// CONNECTION_CLOSE datagrams sent again for a packet that arrived in
    /// its connection's closing period (RFC 9000 §10.2.1), from the
    /// connection's record once its slot was given back (#476).
    h3_closes_repeated: Value = Value.init(0),
    /// Initials whose token vouched for nothing — forged, another
    /// address's, or past its life — dropped.
    h3_tokens_refused: Value = Value.init(0),
    /// A connection's datagrams from an address other than the one it began
    /// from, dropped: this side advertises `disable_active_migration`, and
    /// a rebound path is not validated (RFC 9000 §9).
    h3_migration_dropped: Value = Value.init(0),
    /// HTTP/2 connections ended GOAWAY(ENHANCE_YOUR_CALM) for overrunning
    /// a per-connection budget (#276), one counter per budget: each is a
    /// client inside the protocol's rules and expensive anyway, and what
    /// it spent is the operator's question. Rapid Reset (CVE-2023-44487):
    /// more streams reset before their answers ended than answers ended,
    /// past `Session.resets_unpaid_max`.
    h2_calm_rapid_reset: Value = Value.init(0),
    /// Floods of frames that ask for no work of their own — PING and
    /// SETTINGS (and ACKs this side never asked for), WINDOW_UPDATE,
    /// frames read and ignored (PRIORITY, unknown types), and DATA with no
    /// octets and no END_STREAM — each past its bound in
    /// `Session.Unpaid.max` since the connection last did work for the
    /// client.
    h2_calm_ping: Value = Value.init(0),
    h2_calm_settings: Value = Value.init(0),
    h2_calm_window_update: Value = Value.init(0),
    h2_calm_ignored: Value = Value.init(0),
    h2_calm_empty_data: Value = Value.init(0),
    /// The CONTINUATION flood: a field block across more frames than the
    /// assembler allows, which empty fragments make cost no octets.
    h2_calm_continuation: Value = Value.init(0),
    /// A field block, or the list it decodes to, past its octet bound —
    /// an HPACK bomb, or a head past what this side advertised. A head
    /// too large is 431 in HTTP/1.1; in HTTP/2 the decoder has stopped
    /// mid-table, so the connection cannot go on.
    h2_calm_field_block: Value = Value.init(0),
    /// Requests refused for a body over the listener's cap (#236).
    /// Distinct from `l7_body_too_large` beside it, which answers the
    /// same `413` for a different question — that one is a *buffer*
    /// verdict, a head that fit whose payload overran the head buffer in
    /// the same delivery. This one is policy: a body the operator said
    /// their origin should not be asked to carry.
    l7_body_over_limit: Value = Value.init(0),
    /// Chunked requests cut mid-body for outgrowing the listener's cap
    /// (#236). Its own counter beside `l7_body_over_limit`, because the
    /// two answer differently and an operator reading either wants to
    /// know which: a declared length is refused `413` before the origin
    /// is dialed, while a chunked body announces no size and can only be
    /// caught as it streams — by which point the response leg is armed
    /// and no status can be sent, so it is a teardown. A cap that caught
    /// only the declared case would be bypassed by an encoding any client
    /// can choose, which is worse than none for reading as protection.
    l7_body_cut_mid_stream: Value = Value.init(0),
    /// Connections the §5 request cap (#237) ended. On HTTP/1.1 that is the
    /// response announcing `Connection: close`. On HTTP/2 it is the
    /// GOAWAY(NO_ERROR) sent when the stream reaching the cap is admitted,
    /// counted once per connection, not per stream. Counted only where the
    /// cap is the *binding* reason — a connection already closing for
    /// pressure, a drain or the client's own ask did not need this rung —
    /// so a rising count is the cap doing its job rather than churn it
    /// merely coincided with.
    l7_keepalive_requests_capped: Value = Value.init(0),
    /// Connections reaped by the #235 head-read budget — a client that
    /// began a request and stopped mid-sentence (#258).
    ///
    /// It exists because that reap is otherwise *invisible*. Every other
    /// deadline verdict answers something a transcript can show; this one
    /// tears down silently (#247), so a budget that fired at the wrong
    /// moment, or that was never installed at all, produces a run
    /// indistinguishable from one where the idle window did the work.
    /// Both of #235's defects reached 0.4.0 that way, found by reading
    /// rather than by the gate.
    ///
    /// A witness, not a health signal: a proxy on a hostile network
    /// should see this rise. What it protects is the *reachability* of
    /// the axis — the census fails if no seed ever gets a head
    /// outstanding long enough to be reaped, which was true of every
    /// sweep before `dribbled_head` existed.
    /// The same budget bounds a handler route's body (#434), on a socket
    /// and on an HTTP/2 stream alike, and its reap counts here too.
    l7_head_budget_expired: Value = Value.init(0),
    /// Head-budget reaps answered `408` rather than reset (#247) — a
    /// client that began a request and stopped, told why it is being
    /// closed. A subset of `l7_head_budget_expired`: the reaps it does
    /// *not* count are the ones no status was due for, which today is
    /// none of them, and `reconcile` holds the inequality so a future
    /// unanswerable shape cannot pass unnoticed.
    l7_request_timeout: Value = Value.init(0),
    /// Interim `1xx` responses relayed to the client (#232). Forwarded
    /// rather than absorbed, which is what both references do: a `103` is
    /// worthless to a client that never sees it, and a `100` the client is
    /// blocked waiting for is the whole point of `Expect`. Counted per
    /// interim, so an exchange carrying several moves it several times.
    l7_interim_forwarded: Value = Value.init(0),
    /// Exchanges torn down for exceeding `interim_responses_max` (#232) —
    /// an origin that kept sending `1xx` and never answered. Its own
    /// counter because it is a *bound* being hit rather than an origin
    /// speaking badly: the head parsed fine every time.
    l7_interim_overrun: Value = Value.init(0),
    /// Parked upstream connections reaped by the idle sweep (§5).
    upstream_idle_reaped: Value = Value.init(0),
    /// §7 active health probes dispatched — one per checked endpoint per
    /// sweep. Not in the gate identity: a probe is the prober's own dial,
    /// never an accepted connection.
    health_probes_sent: Value = Value.init(0),
    /// Probes that failed: refused, unreachable, timed out under the
    /// connect budget, or kernel pressure on our side (§7). The pressure
    /// case also lands in `kernel_pressure_connect`, same as a data-path
    /// dial.
    health_probes_failed: Value = Value.init(0),
    /// `grpc` probes that reached no verdict (§7): the origin pool had no
    /// connection to the endpoint and no room to dial one — a limit of
    /// this proxy's (`limits.upstream_h2_connections`), which must not
    /// eject an endpoint. Neither streak moves. A deployment that sees it
    /// rise has sized the pool below its endpoints.
    health_probes_skipped: Value = Value.init(0),
    /// A build's check kind (#436) asked for another round past
    /// `health_check_rounds_max`, and the probe failed at the bound: a
    /// protocol the kind does not finish in time, or a judge that never
    /// decides. Its fails are counted with every other probe's too.
    health_probe_rounds_exhausted: Value = Value.init(0),
    /// A build's check kind (#436) asked to send a round's request past
    /// `health_check_request_bytes_max`, and the probe failed rather than
    /// sending a cut one.
    health_probe_request_oversize: Value = Value.init(0),
    /// Endpoints ejected from balancing (§7), whatever decided it. Their
    /// parked connections are closed at the transition (§5,
    /// `health_parked_closed`).
    ///
    /// The **total**; the two `_probe`/`_passive` counters below
    /// partition it by cause, the same shape `kernel_pressure_errors`
    /// takes. One event with two causes rather than two events, because
    /// the mask is one bit and the balancer reads one thing: an endpoint
    /// is out or it is not, and how it got there is a question about the
    /// verdict, not about the state.
    health_endpoint_down: Value = Value.init(0),
    /// Ejections a probe decided, after `check.fall` consecutive failed
    /// probes (§7). This is the claim `reconcile` used to make of
    /// `health_endpoint_down` itself, before passive ejection gave the
    /// mask a second writer (#230).
    health_endpoint_down_probe: Value = Value.init(0),
    /// Ejections real traffic decided, after `passive_ejection.fall`
    /// consecutive failed requests (#230). The signals are a dial that
    /// failed for the endpoint's own reasons and an exchange that
    /// produced no response byte — never an origin `5xx`, which is a
    /// software bug rather than an unhealthy endpoint.
    health_endpoint_down_passive: Value = Value.init(0),
    /// Endpoints an update brought into a checked cluster (#428), out
    /// until their first probe passes: down from their arrival, so the
    /// `up` that pass earns has a `down` to answer.
    health_endpoint_down_arrival: Value = Value.init(0),
    /// Ejected endpoints restored to balancing (§7): after `check.rise`
    /// consecutive successful probes, or — for a passively ejected one —
    /// when its `recovery_ms` cooldown expires and traffic is let back to
    /// judge it again.
    health_endpoint_up: Value = Value.init(0),
    /// Parked upstream connections closed because their endpoint was
    /// ejected (§5): a parked socket to a dead origin is a stale replay
    /// waiting to be spent.
    health_parked_closed: Value = Value.init(0),
    /// Endpoints a build's update added to a cluster's set (#428): into a
    /// free slot, or back from draining.
    endpoints_arrived: Value = Value.init(0),
    /// Endpoints an update took out of a set: draining, never picked
    /// again, their in-flight work running to its end.
    endpoints_departed: Value = Value.init(0),
    /// Draining slots an update found nothing still holding, and freed for
    /// endpoints to come (#428).
    endpoints_reclaimed: Value = Value.init(0),
    /// Endpoints an update kept whose weight or tier it changed in place.
    endpoints_reweighted: Value = Value.init(0),
    /// Parked connections closed because their endpoint left its set —
    /// the ejection path's obligation, for a departure.
    endpoints_parked_closed: Value = Value.init(0),
    /// #481's resolver: queries begun, each one name's records of one
    /// type asked of one nameserver. Each ends in exactly one of the six
    /// outcomes below or is still out, which `Resolver.reconciles` holds.
    dns_queries_sent: Value = Value.init(0),
    /// A reply that proved itself the query's and answered NOERROR.
    dns_answered: Value = Value.init(0),
    /// NXDOMAIN: the name is gone, and its addresses are kept.
    dns_nxdomain: Value = Value.init(0),
    /// SERVFAIL, REFUSED or another RCODE: the next nameserver is asked.
    dns_servfail: Value = Value.init(0),
    /// The TC bit: the reply would not fit `dns_message_bytes_max`, and
    /// the name keeps its addresses.
    dns_truncated: Value = Value.init(0),
    /// No reply within `resolver.timeout_ms`: the next nameserver is
    /// asked.
    dns_timed_out: Value = Value.init(0),
    /// Out when the drain stopped the resolver.
    dns_canceled: Value = Value.init(0),
    /// Datagrams that answered no query out: cut, malformed, or from
    /// another peer, under another ID or for another question — what a
    /// spoofed or late reply is.
    dns_replies_dropped: Value = Value.init(0),
    /// Answers carrying more addresses than the cluster's `addresses_max`:
    /// the first in address order are taken.
    dns_answers_truncated: Value = Value.init(0),
    /// Sets the resolver gave its clusters, once their names' answers
    /// changed.
    dns_updates_applied: Value = Value.init(0),
    /// Sets a cluster refused: no room while the set before drains, or no
    /// endpoint at all. The cluster keeps serving the set it has, and the
    /// next refresh asks again.
    dns_updates_refused: Value = Value.init(0),
    /// Probe deadlines that fired *after* the verdict was already known —
    /// the §4 race between a timer and its own cancel, where the delivery
    /// is accounting and nothing else. Counts the race only while
    /// probing: the same shape during a stop is discarded with the rest
    /// of the prober's drain, where no verdict is waiting on it.
    ///
    /// A fire in the same instant its cancel went out is a tie, not this
    /// race, and is not counted: the verdict landed as the budget ran out,
    /// which a `grpc` probe whose pool dial times out at the connect budget
    /// — the check's default `timeout_ms` — meets on every black-holed
    /// endpoint, and which burns no budget. The instant is the loop's
    /// clock: in production, one tick of it.
    ///
    /// It exists to be small. A prober that reaches its verdict and then
    /// forgets to cancel the deadline still reports every check
    /// correctly; the only thing it gets wrong is how long each probe
    /// holds the prober, and this counter is the difference between the
    /// race happening occasionally and it happening every time (#130).
    health_probe_deadline_raced: Value = Value.init(0),
    /// Probes dispatched while a sibling probe was already in flight
    /// (§7, #132) — the witness that the sweep is concurrent and not
    /// serial-in-disguise. Zero is the correct value for any deployment
    /// whose clusters check one endpoint between them, and for one whose
    /// origins answer faster than the prober can hand out the next
    /// target; it rises with the checked-endpoint count, which is the
    /// case the concurrency exists for.
    ///
    /// It is a witness rather than a health signal: nothing is wrong at
    /// any value. What it protects against is a regression that quietly
    /// re-serializes the sweep — every verdict would still be correct,
    /// and only detection *time* would regress, which no counter or
    /// transcript oracle in the tree can see.
    health_probes_concurrent: Value = Value.init(0),
    /// §8 rung: ENOBUFS/ENOMEM-class op failures, one per treated op —
    /// across every completion (accept, connect, setNodelay, and the relay
    /// recv/send data path). The total; the per-op
    /// `kernel_pressure_<op>` counters below partition it.
    kernel_pressure_errors: Value = Value.init(0),
    /// The same failures split by the syscall that produced them.
    ///
    /// Why the split exists: a c10k run recorded 227,628 of these against
    /// 736,843 churned connections, and one number could not distinguish
    /// "the NIC queue is full on send" from "we are out of fds on accept"
    /// — opposite problems with opposite fixes. The op says which syscall
    /// to look at; the cause counters below say what to do about it.
    ///
    /// `kernelPressureTotal` must equal `kernel_pressure_errors` — every
    /// witness increments exactly one of these alongside the total, which
    /// `reconcile` asserts.
    kernel_pressure_accept: Value = Value.init(0),
    kernel_pressure_connect: Value = Value.init(0),
    kernel_pressure_recv: Value = Value.init(0),
    kernel_pressure_send: Value = Value.init(0),
    kernel_pressure_set_option: Value = Value.init(0),
    /// The same failures split a second way — by *why* the kernel refused,
    /// recovered from the errno zev delivers beside every result (its
    /// `Outcome.errno`, classified by `Loop.errorClass`). Two partitions of
    /// one total, because
    /// the op and the cause answer different questions: the op says which
    /// syscall to look at, the cause says what to do about it.
    ///
    /// Shed load for `out_of_buffers`/`out_of_memory`; raise a limit for
    /// `fd_limit`; widen the port range or reuse connections for
    /// `address_unavailable`. Reading them off one number was the original
    /// problem — `.other` keeps that honest by never pretending to be a
    /// classification, and `kernel_pressure_last_errno` (a gauge) carries
    /// the raw value so an unlisted errno is still a lead.
    kernel_pressure_out_of_buffers: Value = Value.init(0),
    kernel_pressure_out_of_memory: Value = Value.init(0),
    kernel_pressure_fd_limit: Value = Value.init(0),
    kernel_pressure_address_unavailable: Value = Value.init(0),
    kernel_pressure_other_cause: Value = Value.init(0),
    /// Admin/metrics scrapes whose full response was written (§8).
    /// Pure observability: the admin plane sits entirely outside
    /// `reconcile`'s accepted/admitted/shed accounting, so these never enter
    /// the gate identity.
    admin_served: Value = Value.init(0),
    /// Admin scrapes reaped by the scrape deadline before completing — a
    /// stalled or slowloris client freed from the single reserved slot (§8).
    admin_reaped: Value = Value.init(0),
    /// Access-log lines rendered and accepted into a staging buffer (§8),
    /// and lines dropped because there was no room for them or the sink
    /// had already failed. Every loggable outcome increments exactly one
    /// of the two, so their sum is how many exchanges and connections the
    /// log had to describe — the identity the simulator checks.
    ///
    /// A drop is backpressure, not a bug: the sink is a pipe an operator
    /// owns, and §8's answer to a resource running out is to shed the
    /// newest work rather than to block. A nonzero `access_log_dropped`
    /// says the log is incomplete and by how much; a rising one says the
    /// sink cannot keep up with the request rate.
    access_log_lines: Value = Value.init(0),
    access_log_dropped: Value = Value.init(0),
    /// Sink writes that failed (§8). At most one is ever recorded: the
    /// first failure marks the sink broken, because what reaches here is a
    /// closed pipe or a dead file rather than a transient — the ring
    /// already absorbed every would-block. Nonzero therefore means two
    /// things at once: some already-accepted lines never reached the sink,
    /// and every line since has been counted as dropped.
    access_log_write_failed: Value = Value.init(0),
    /// SIGHUP rotations of the `file` sink that took (§8): the old fd
    /// closed between writes, the path reopened, and — when the sink had
    /// been marked broken — the break healed, because what broke was the
    /// fd this rotation just replaced.
    access_log_reopened: Value = Value.init(0),
    /// SIGHUP rotations that could not open the path (§8). The old fd is
    /// kept and lines keep landing where they already were: a failed
    /// rotation must not destroy a working log. Rising alongside a
    /// rotation schedule means the log directory has a problem the
    /// rotation tooling is not reporting.
    access_log_reopen_failed: Value = Value.init(0),
    /// §8 L4 connections closed because every endpoint of their cluster
    /// was already carrying its configured `max_inflight`. An L4 listener
    /// has no way to say "try later", so the ladder's L4 answer applies:
    /// close. Deliberately **not** `shed_`-prefixed — the connection was
    /// admitted before an endpoint could be picked, so it counts in the
    /// flow identity as an ordinary completion, and folding it into the
    /// admission-gate sum would make that identity false.
    l4_shed_endpoint_inflight: Value = Value.init(0),
    /// §7 client-address forwarding: an inbound `X-Forwarded-For` chain
    /// too long to carry, dropped so the emitted line states only the peer
    /// this proxy observed. Not an error — the bound exists because a chain
    /// is client-supplied and unbounded by the protocol — but a rising
    /// count means someone is sending chains no real topology produces,
    /// which is worth knowing.
    forwarded_chain_dropped: Value = Value.init(0),
    /// §6 PROXY protocol receive (#142): connections a `proxy_protocol`
    /// listener closed because the peer's opening bytes were not a valid
    /// header — malformed, over `proxy_header_bytes_max`, or EOF
    /// mid-header. Deliberately **not** `shed_`-prefixed, on
    /// `l4_shed_endpoint_inflight`'s exact reasoning: the connection was
    /// admitted before its header could be judged, so it counts in the
    /// flow identity as an ordinary completion. A rising count means
    /// something other than the configured fronting proxy is reaching a
    /// listener whose mode exists to refuse exactly that.
    l4_proxy_header_invalid: Value = Value.init(0),
    /// Headers a `proxy_protocol` listener accepted, address-bearing or
    /// not — `LOCAL` and `UNKNOWN` keep the observed peer, and a
    /// fronting proxy's health checks arrive exactly that way (§6).
    l4_proxy_header_accepted: Value = Value.init(0),
    /// §6 SNI routing (#298): connections routed by the name their
    /// ClientHello asked for. Deliberately **not** `shed_`-prefixed, on
    /// `l4_proxy_header_invalid`'s exact reasoning — the connection was
    /// admitted before it could be judged, so all four of these count in
    /// the flow identity as ordinary completions.
    l4_sni_routed: Value = Value.init(0),
    /// Connections whose hello carried no `server_name` and which the
    /// listener's any-name route therefore answered. A real and common
    /// case (an IP-only client, an old stack), not an error — and
    /// counted apart from `l4_sni_routed` because "nobody asked" and
    /// "asked for this" are different facts about a deployment.
    ///
    /// Also counted when there is no any-name route and the connection
    /// was closed: what the operator wants to know is how many clients
    /// named nothing, and that number does not depend on whether they
    /// wrote a catch-all for them.
    l4_sni_absent: Value = Value.init(0),
    /// Connections that named a server no route claimed, closed because
    /// the listener had no any-name route (§6). A rising count is a name
    /// reaching this listener that its table does not cover — a
    /// certificate rotated onto a new hostname, or a client pointed at
    /// the wrong address.
    l4_sni_no_route: Value = Value.init(0),
    /// Connections closed because their opening bytes were not a
    /// ClientHello — not TLS at all, malformed, longer than the peek
    /// stages (`sni_peek_bytes_max`), fragmented across records (which this
    /// proxy does not reassemble, see `net/client_hello.zig`), or EOF
    /// mid-hello. A rising count on a listener fronting real TLS
    /// services is the signal that the fragmentation limit stopped being
    /// theoretical.
    l4_sni_invalid: Value = Value.init(0),
    /// Headers staged for a sending cluster's origin (#142 send), one
    /// per dialed L4 connection there. Counted at the stage, not the
    /// wire: a dial that fails tears the connection down whole, so the
    /// difference is exactly the fates `upstream_connect_failed` and the
    /// teardown counters already witness. Pure observability.
    l4_proxy_header_sent: Value = Value.init(0),
    /// §4 TLS sessions that reached application data (#125). The
    /// denominator for everything a terminating listener does, and — read
    /// against `admitted` on a TLS-only listener — what says whether
    /// clients are getting through at all.
    tls_handshakes_completed: Value = Value.init(0),
    /// Handshakes that ended without a session: a protocol error, a
    /// client that hung up or closed mid-flight, a reset while the
    /// server's flight was going out. Deliberately **not**
    /// `shed_`-prefixed, on `l4_proxy_header_invalid`'s exact reasoning —
    /// the connection was admitted before its handshake could fail, so it
    /// counts in the flow identity as an ordinary completion.
    ///
    /// One counter for every cause on purpose. The distinctions matter to
    /// whoever is debugging a client, and to nobody operating the proxy;
    /// worse, publishing which step a handshake died at is a probing
    /// oracle, so the peer learns nothing and neither does this. Two
    /// handshake endings without a session are *not* counted here: an
    /// ALPN refusal, which is not a failure (`tls_alpn_refused`), and a
    /// client turned away by its listener's `client_ca`
    /// (`tls_client_cert_refused`, #304), which only an operator fixes.
    tls_handshake_failed: Value = Value.init(0),
    /// Handshakes refused because the client offered ALPN and named no
    /// protocol this listener speaks (#271), each answered with RFC 7301's
    /// `no_application_protocol` before the teardown.
    ///
    /// Apart from `tls_handshake_failed`, and disjoint from it, because the
    /// reason to count these is the opposite of the reason to lump those:
    /// nothing went wrong, the client asked for something the listener
    /// does not offer, and only an operator can change that. A rising count
    /// is clients wanting a protocol — `h2`, most likely — that the
    /// listener's `tls.alpn` does not name. The peer was already told
    /// exactly this by the alert, so the split publishes nothing the wire
    /// did not. And the four never overlap: no handshake is counted as
    /// more than one of completed, failed, ALPN-refused and
    /// client-certificate-refused (#304) — including one whose client
    /// resets while a refusal is still going out.
    tls_alpn_refused: Value = Value.init(0),
    /// Handshakes a listener's #304 `client_ca` refused: a client that
    /// presented no certificate where one is required (answered with
    /// `certificate_required`), or presented a chain that did not verify.
    /// Disjoint from `tls_handshake_failed` on `tls_alpn_refused`'s
    /// reasoning: a rising count is clients without a certificate this
    /// listener trusts, which only issuing or trusting certificates fixes.
    tls_client_cert_refused: Value = Value.init(0),
    /// Established sessions torn down by a TLS-layer failure while
    /// relaying: a record that would not decrypt, or an engine outbox
    /// with no room for what the next step would stage. Distinct from
    /// `tls_handshake_failed` because the session *worked* — a rising
    /// count here is a peer misbehaving mid-stream or a far side too slow
    /// to drain, neither of which a handshake counter would attribute.
    tls_relay_failed: Value = Value.init(0),
    /// NewSessionTickets issued (§4), `tls_tickets_per_handshake` per
    /// completed handshake that had a sealing key. Read against
    /// `tls_handshakes_completed` it says whether resumption is being
    /// *offered* — a deployment whose ratio is zero has tickets
    /// configured and never sends one, which is invisible from the
    /// handshake counters alone.
    tls_tickets_issued: Value = Value.init(0),
    /// Handshakes that resumed a previous session rather than running a
    /// full one — a ticket this server sealed, offered back and accepted.
    /// The other half of the pair above: issuing tickets nobody redeems
    /// and redeeming none are different failures, and only two counters
    /// tell them apart. Also the one that moves the handshake CPU: a
    /// resumed handshake skips the signature entirely.
    tls_resumed: Value = Value.init(0),
    /// Full handshakes whose CertificateVerify an RSA key signed (#411):
    /// ~0.5 ms of the loop at 2048 bits and ~2.4 ms at 4096, where an
    /// ECDSA P-256 sign is ~15 µs. Read against `tls_handshakes_completed`
    /// it is the share of handshake CPU an operator is paying for RSA —
    /// and on a listener holding both kinds, the clients that could not
    /// verify the ECDSA certificate, which says when the RSA one can go.
    tls_rsa_signed: Value = Value.init(0),
    /// Certificates renewed while serving (#538): the pair's files changed,
    /// and what they hold passed every check a start makes. Handshakes
    /// begun since are shown it.
    tls_certificates_renewed: Value = Value.init(0),
    /// Renewals refused (#538): a file that cannot be read, a chain that
    /// does not parse, a key that is not the certificate's. The old
    /// certificate keeps serving until it expires, so this rising without
    /// the one above following is the alert to set. One or two beside a
    /// renewal that took is a tool writing the two files one at a time.
    tls_certificate_renewals_refused: Value = Value.init(0),
    /// Sealing keys replaced (#202). Rotation is driven from the seal, so
    /// this counts intervals *that saw traffic* — a proxy idle across one
    /// rotates once, at its next handshake, and that is the intended
    /// reading rather than a miss: a key that sealed nothing has nothing
    /// to expose. An operator watching this flat while
    /// `tls_tickets_issued` climbs is watching a clock that is not
    /// advancing.
    tls_ticket_keys_rotated: Value = Value.init(0),
    /// Accept completions that landed after the drain began (§8).
    shed_draining: Value = Value.init(0),
    /// Drain deadline tore down stragglers (§8).
    drained_at_deadline: Value = Value.init(0),

    /// One counter cell. A plain `u64`, not `std.atomic.Value(u64)`.
    ///
    /// Nothing here is shared between threads, so nothing here needs a
    /// locked read-modify-write. `src/` spawns no thread — scale-out is N
    /// processes behind `SO_REUSEPORT`, never threads sharing memory
    /// (DESIGN.md §3) — the Prometheus render runs on the event loop that
    /// writes these, and SIGUSR1 stopped reading them in #310, which was
    /// the one asynchronous reader they ever had. The `.monotonic` orders
    /// these carried bought nothing on x86 either: an ordering is a
    /// promise between threads, and there is only one.
    ///
    /// It was not free. `fetchAdd` lowers to a `lock`-prefixed RMW — ~20
    /// cycles apiece, uncontended — and #299 put four of them on every
    /// exchange. The §9 profile priced the pair of them (`observeExchange`
    /// plus the `fetchAdd` line) at ~45 cycles per request.
    ///
    /// The method names say what they do rather than borrowing the atomic
    /// spelling: a `fetchAdd` that is not atomic would read as one that is.
    const Value = struct {
        /// `total`, not `count`: most of these cells tally events, but
        /// `cluster_duration_sum_ns` holds a sum of nanoseconds, and a
        /// field named `count` would say the wrong thing about it.
        total: u64,

        pub fn init(initial: u64) Value {
            return .{ .total = initial };
        }

        /// Add `delta` and answer the total *before* it — the shape every
        /// caller wants, because each one asserts the counter did not wrap.
        pub fn add(value: *Value, delta: u64) u64 {
            const previous = value.total;
            assert(previous <= std.math.maxInt(u64) - delta);
            value.total = previous + delta;
            assert(value.total >= previous);
            return previous;
        }

        pub fn get(value: *const Value) u64 {
            return value.total;
        }

        pub fn set(value: *Value, to: u64) void {
            value.total = to;
        }
    };

    /// Every counter's field name, in declaration order — the one place
    /// the set is enumerated. `render` walks it, `render_bytes_max` sizes
    /// against it, `shedTotal` picks the `shed_` prefix out of it, and the
    /// §9 sweep's coverage census requires each name to have moved. A
    /// counter added above joins all four without being listed anywhere
    /// else.
    pub const names: []const []const u8 = blk: {
        var collected: []const []const u8 = &.{};
        const info = @typeInfo(Counters).@"struct";
        for (info.field_names, info.field_types) |name, FieldType| {
            if (FieldType != Value) continue;
            collected = collected ++ [_][]const u8{name};
        }
        break :blk collected;
    };

    /// Live pool occupancy against capacity (§8 "watermarks before
    /// walls"). Gauges, not counters: they go both ways, and a scrape
    /// wants the level, not the history.
    ///
    /// Read from the pools at render time rather than mirrored on every
    /// acquire/release — a mirror is one missed release away from
    /// disagreeing with the pool it describes, and the pools already
    /// count what this reports. `Server.gauges` is the only producer.
    ///
    /// Why they exist: without them a scrape sees a wall only *after* it
    /// is hit. The `shed_*` and `l7_shed_*` counters fire at exhaustion
    /// and the `*_pressure_engaged` counters at the 3/4 watermark, so a
    /// pool can run at 74% forever and look identical to an idle one.
    /// The occupancy is what shows the approach.
    pub const Gauges = struct {
        conn_slots_in_use: u32,
        conn_slots_capacity: u32,
        relay_buffers_in_use: u32,
        relay_buffers_capacity: u32,
        /// Upstream slots serving a request right now. This is the level
        /// that reaches `upstream_slots_capacity` and turns a request
        /// into `l7_shed_upstream_slots` (§8).
        upstream_slots_leased: u32,
        /// Upstream slots held open for reuse (§5). Parked slots are
        /// *occupied*: leased + parked is what the wall is measured
        /// against, which is why both are reported rather than a single
        /// in-use figure.
        upstream_slots_parked: u32,
        upstream_slots_capacity: u32,
        /// Head-ring buffers bound to connections right now (§5). This is
        /// the level whose wall answers `l7_shed_head_buffers`; with the
        /// ring sized to its default (conn_slots) it cannot reach the
        /// capacity, and the *gap* between this and `conn_slots_in_use`
        /// is the density the ring buys — idle connections appear in the
        /// conn level but not here.
        head_buffers_in_use: u32,
        head_buffers_capacity: u32,
        /// Upstream head buffers held by exchanges right now (§5): the
        /// render-to-park window, so with parking healthy this sits far
        /// below the leased count — the gap is what the pool buys.
        upstream_head_buffers_in_use: u32,
        upstream_head_buffers_capacity: u32,
        /// The raw errno of the most recent kernel-pressure failure, or 0
        /// for "none since start". A gauge, not a counter: the question is
        /// which errno is failing *now*, and the `kernel_pressure_*` cause
        /// counters already carry the history. This is what keeps an
        /// `other_cause` diagnosable instead of merely counted.
        kernel_pressure_last_errno: u32,
        /// Endpoints under §7 active checks — static per config (the
        /// sum of `endpoints` over every `check` cluster).
        health_endpoints_checked: u32,
        /// Endpoints any failure detection may remove — the sum of
        /// `endpoints` over every cluster with `check`, `passive_ejection`
        /// or both (#230). The capacity the unhealthy level is read
        /// against, and no longer the same number as `checked`: passive
        /// ejection can remove an endpoint no probe ever dialled.
        ///
        /// Kept beside `checked` rather than replacing it, so a dashboard
        /// that has always read "how many are probed" keeps reading
        /// exactly that.
        health_endpoints_ejectable: u32,
        /// Endpoints currently ejected from balancing (§7). A level, not
        /// a counter: `health_endpoint_down`/`_up` carry the history; a
        /// scrape wants how many are out *now*.
        health_endpoints_unhealthy: u32,

        /// The invariant every producer owes: a level never exceeds its
        /// own capacity, and the two upstream levels share one.
        pub fn valid(gauges: *const Gauges) bool {
            if (gauges.conn_slots_in_use > gauges.conn_slots_capacity) return false;
            if (gauges.relay_buffers_in_use > gauges.relay_buffers_capacity) return false;
            if (gauges.head_buffers_in_use > gauges.head_buffers_capacity) return false;
            if (gauges.upstream_head_buffers_in_use > gauges.upstream_head_buffers_capacity) return false;
            // Against `ejectable`, not `checked`: a passively ejected
            // endpoint need never have been probed (#230). `checked` is
            // still a subset of it, which is its own claim worth holding.
            if (gauges.health_endpoints_checked > gauges.health_endpoints_ejectable) return false;
            if (gauges.health_endpoints_unhealthy > gauges.health_endpoints_ejectable) return false;
            const upstream_in_use = @as(u64, gauges.upstream_slots_leased) +
                gauges.upstream_slots_parked;
            return upstream_in_use <= gauges.upstream_slots_capacity;
        }
    };

    /// Loop thread only — the single writer (§8).
    pub fn increment(counters: *Counters, comptime name: []const u8) void {
        const previous = @field(counters, name).add(1);
        assert(previous < std.math.maxInt(u64));
    }

    /// `increment`, by more than one: a batch the transport reports as a
    /// count (#449's lost packets).
    pub fn incrementBy(counters: *Counters, comptime name: []const u8, delta: u64) void {
        const previous = @field(counters, name).add(delta);
        assert(previous <= std.math.maxInt(u64) - delta);
    }

    pub fn get(counters: *const Counters, comptime name: []const u8) u64 {
        return @field(counters, name).get();
    }

    /// The metric-name prefix for the Prometheus exposition rendering
    /// (`render`). Every counter is exposed as `zoxy_<field>`.
    pub const metric_prefix = "zoxy_";

    /// Exact byte bound on a full `render` (§5: the caller sizes a fixed
    /// buffer to it, so rendering never allocates and never truncates).
    /// Per metric: a `# TYPE …` line plus a sample line whose value is at
    /// most its type's maximum — 20 digits for a `u64` counter, 10 for a
    /// `u32` gauge. Comptime-summed over the real field sets, so it tracks
    /// both as they are added or removed.
    pub const render_bytes_max: usize = blk: {
        const u64_digits_max = 20; // len("18446744073709551615")
        const u32_digits_max = 10; // len("4294967295")
        var total: usize = 0;
        for (names) |name| {
            const name_len = metric_prefix.len + name.len;
            total += "# TYPE ".len + name_len + " counter\n".len;
            total += name_len + " ".len + u64_digits_max + "\n".len;
        }
        const gauge_info = @typeInfo(Gauges).@"struct";
        for (gauge_info.field_names, gauge_info.field_types) |name, FieldType| {
            assert(FieldType == u32);
            const name_len = metric_prefix.len + name.len;
            total += "# TYPE ".len + name_len + " gauge\n".len;
            total += name_len + " ".len + u32_digits_max + "\n".len;
        }
        break :blk total;
    };

    /// Render every counter and gauge as Prometheus exposition text into a
    /// caller-owned buffer (zero-alloc, §5) — the single renderer shared by
    /// the exit tally and the admin endpoint. The buffer must be
    /// at least `render_bytes_max`; that bound is exact, so a correctly
    /// sized caller can never truncate. Returns the filled prefix.
    ///
    /// `gauges` is a snapshot the caller reads off the live pools, not
    /// state this module owns: `counters.zig` is imported by `Server.zig`,
    /// so the dependency cannot run the other way.
    pub fn render(counters: *const Counters, gauges: *const Gauges, buffer: []u8) []const u8 {
        // `gauges.valid()` is asserted where the snapshot is produced
        // (`Server.gauges`), not here: the renderer must stay able to emit
        // every field at its type's maximum, which is what makes
        // `render_bytes_max` an exactly reachable bound rather than a
        // merely sufficient one.
        assert(buffer.len >= render_bytes_max);
        var cursor: usize = 0;
        inline for (names) |name| {
            // The format string is fully comptime (only the value is
            // runtime), so bufPrint cannot fail for a value that fits u64
            // in a buffer sized to render_bytes_max.
            const written = std.fmt.bufPrint(
                buffer[cursor..],
                "# TYPE " ++ metric_prefix ++ name ++ " counter\n" ++
                    metric_prefix ++ name ++ " {d}\n",
                .{counters.get(name)},
            ) catch unreachable;
            cursor += written.len;
        }
        inline for (@typeInfo(Gauges).@"struct".field_names) |name| {
            // Same argument as the counter loop above, against the gauge
            // half of the bound: the format string is comptime and every
            // gauge is a u32, whose widest rendering `render_bytes_max`
            // reserves 10 digits for.
            const written = std.fmt.bufPrint(
                buffer[cursor..],
                "# TYPE " ++ metric_prefix ++ name ++ " gauge\n" ++
                    metric_prefix ++ name ++ " {d}\n",
                .{@field(gauges, name)},
            ) catch unreachable;
            cursor += written.len;
        }
        assert(cursor >= 1);
        assert(cursor <= render_bytes_max);
        return buffer[0..cursor];
    }

    /// The §9 invariant: admitted work is completed or still active, and
    /// every accepted connection was admitted or shed — no third outcome.
    /// The prefix that makes a counter part of the gate identity below.
    /// Naming is the membership rule on purpose: every rung is witnessed
    /// through `Server.witnessShed`, which comptime-asserts the name (§8), so
    /// a new admission shed joins `shedTotal` by being named rather than by
    /// being remembered — which is what the previous hand-written sum could
    /// not promise.
    ///
    /// The `l7_shed_*` counters sit outside it deliberately: those
    /// connections were admitted and answered a 503, so they complete
    /// normally and belong to the flow identity, not the gate one.
    const shed_prefix = "shed_";

    /// How many counters the prefix selects. Comptime, so a rename that
    /// emptied the sum would fail the build instead of making the gate
    /// identity vacuously true.
    const shed_rung_count: usize = blk: {
        var count: usize = 0;
        for (names) |name| {
            if (std.mem.startsWith(u8, name, shed_prefix)) count += 1;
        }
        break :blk count;
    };

    /// Every admission shed, summed off the field set rather than a list.
    fn shedTotal(counters: *const Counters) u64 {
        comptime assert(shed_rung_count >= 1);
        var total: u64 = 0;
        inline for (names) |name| {
            if (comptime !std.mem.startsWith(u8, name, shed_prefix)) continue;
            total += counters.get(name);
        }
        return total;
    }

    /// Which syscall a kernel-pressure failure came from (§8). Closed set:
    /// a new op has to name itself here and grow a counter, rather than
    /// disappearing into the total.
    pub const KernelPressureOp = enum {
        accept,
        connect,
        recv,
        send,
        set_option,

        /// The counter this op increments. A `switch` rather than a name
        /// built by concatenation, so a typo is a compile error and the
        /// mapping reads in one place.
        pub fn counter(op: KernelPressureOp) []const u8 {
            return switch (op) {
                .accept => "kernel_pressure_accept",
                .connect => "kernel_pressure_connect",
                .recv => "kernel_pressure_recv",
                .send => "kernel_pressure_send",
                .set_option => "kernel_pressure_set_option",
            };
        }
    };

    /// The counter for an `Io.Pressure.Cause`. Lives here rather than on
    /// the seam's enum so `io.zig` stays free of counter names.
    pub fn causeCounter(cause: io_module.Pressure.Cause) []const u8 {
        return switch (cause) {
            .out_of_buffers => "kernel_pressure_out_of_buffers",
            .out_of_memory => "kernel_pressure_out_of_memory",
            .fd_limit => "kernel_pressure_fd_limit",
            .address_unavailable => "kernel_pressure_address_unavailable",
            .other => "kernel_pressure_other_cause",
        };
    }

    /// The per-op split summed — equal to `kernel_pressure_errors` by
    /// construction, and asserted so in `reconcile`.
    pub fn kernelPressureTotal(counters: *const Counters) u64 {
        var total: u64 = 0;
        inline for (comptime std.enums.values(KernelPressureOp)) |op| {
            total += counters.get(comptime op.counter());
        }
        return total;
    }

    /// The per-cause split summed. The second partition of the same total,
    /// so it must agree with `kernelPressureTotal` as well as with the
    /// total itself — both asserted in `reconcile`.
    pub fn kernelPressureCauseTotal(counters: *const Counters) u64 {
        var total: u64 = 0;
        inline for (comptime std.enums.values(io_module.Pressure.Cause)) |cause| {
            total += counters.get(comptime causeCounter(cause));
        }
        return total;
    }

    pub fn reconcile(counters: *const Counters, active_count: u32) bool {
        const admitted = counters.get("admitted");
        const completed = counters.get("completed");
        const accepted = counters.get("accepted");
        const shed = counters.shedTotal();
        assert(completed <= admitted + counters.get("h3_admitted"));
        assert(admitted <= accepted);
        // #425: a policy refuses an admitted connection, by RST or not.
        assert(counters.get("conn_policy_reset") <= counters.get("conn_policy_rejected"));
        assert(counters.get("conn_policy_rejected") <= admitted);
        // Every 504 verdict rides a deadline expiry (§8) — the verdict
        // path increments both, the teardown path only the expiry.
        assert(counters.get("l7_gateway_timeout") + counters.get("l7_grpc_deadline_exceeded") +
            counters.get("l7_policy_consult_expired") <= counters.get("deadline_expired"));
        // Every `408` rides a head-budget reap (#247): the verdict is
        // reached from that expiry and nowhere else. The inequality
        // rather than an equality, because a reap that cannot be
        // answered is legal — today none exist, and this is what would
        // notice if one arrived.
        assert(counters.get("l7_request_timeout") <=
            counters.get("l7_head_budget_expired"));
        // #437: a type failing closed answers the consults that failed it;
        // a reply answers a consult begun; and the causes of the failures
        // are among them.
        assert(counters.get("l7_policy_consult_refused") <= counters.get("l7_policy_consult_failed"));
        assert(counters.get("l7_policy_consult_replied") <= counters.get("l7_policy_consult_started"));
        assert(counters.get("l7_policy_consult_oversize") + counters.get("l7_policy_consult_slots_exhausted") +
            counters.get("l7_policy_consult_shed") + counters.get("l7_policy_consult_timed_out") <=
            counters.get("l7_policy_consult_failed"));
        // Every §7 replay rides a checkout: only a reused connection's
        // early failure is blamed on staleness.
        assert(counters.get("upstream_replayed") <= counters.get("upstream_reused"));
        // Every #181 retry rides a connect failure, and so does every
        // exhaustion: both are answers to a dial the origin refused.
        assert(counters.get("upstream_retried") <= counters.get("upstream_connect_failed"));
        assert(counters.get("upstream_retries_exhausted") <=
            counters.get("upstream_connect_failed"));
        // A resumed session is a completed handshake that skipped the
        // certificate, not a separate kind of event — so it can never
        // outrun the handshakes it is a subset of. Worth stating because
        // the two are credited on different paths: the completion at the
        // handover, the resumption from the engine's own view of what it
        // negotiated.
        assert(counters.get("tls_resumed") <= counters.get("tls_handshakes_completed"));
        assert(counters.get("h3_resumed") <= counters.get("h3_handshakes"));
        // A resumed handshake signs nothing, so the RSA-signed ones are
        // the full ones' subset, disjoint from the resumed (#411).
        assert(counters.get("tls_rsa_signed") <= counters.get("tls_handshakes_completed"));
        assert(counters.get("tls_rsa_signed") + counters.get("tls_resumed") <=
            counters.get("tls_handshakes_completed"));
        // A probe can only fail if it was sent; an ejection needs at least
        // one failed probe; a restore needs a prior ejection (endpoints
        // start healthy, §7).
        assert(counters.get("health_probes_failed") <= counters.get("health_probes_sent"));
        // The cause split partitions the ejection total exactly (#230),
        // the same identity the kernel-pressure split carries. This is
        // what replaced `health_endpoint_down <= health_probes_failed`:
        // that assert *was* the claim "ejections come only from probes",
        // and passive ejection is precisely the thing that makes it
        // false. Narrowed to the cause it was always about, it still
        // holds — and now says something the total no longer can.
        assert(counters.get("health_endpoint_down_probe") +
            counters.get("health_endpoint_down_passive") +
            counters.get("health_endpoint_down_arrival") ==
            counters.get("health_endpoint_down"));
        assert(counters.get("health_endpoint_down_probe") <=
            counters.get("health_probes_failed"));
        assert(counters.get("health_endpoint_up") <= counters.get("health_endpoint_down"));
        // The op split partitions the total exactly: a witness that
        // incremented one without the other would make the split lie about
        // where the pressure is, which is the only thing it exists to say.
        assert(counters.kernelPressureTotal() == counters.get("kernel_pressure_errors"));
        assert(counters.kernelPressureCauseTotal() == counters.get("kernel_pressure_errors"));
        // A QUIC connection is admitted from a datagram, not accepted from
        // a socket (#449): in the flow, and never in the gate.
        const flow_holds = admitted + counters.get("h3_admitted") == completed + active_count;
        const gate_holds = accepted == admitted + shed;
        return flow_holds and gate_holds;
    }
};

/// The per-cluster and per-endpoint breakdown of the exposition (§8,
/// #179): which backend, not only how many. Same single-writer,
/// single-reader discipline as `Counters`, in tables sized by the loaded
/// config's endpoint index space (`EndpointKeys`) rather than by a field
/// list — the first counter tables among the §7 endpoint-keyed state.
///
/// Each labeled family **partitions** one process total above, the
/// kernel-pressure op/cause precedent: the bare counter stays the total a
/// dashboard already reads, the labeled series say *where*, and
/// `reconciles` holds the two views equal so neither can drift — a
/// witness that moves one side without the other is a bug the simulator
/// trips on every seed, not a state.
///
/// Label cardinality is bounded by config, and that property is what
/// makes labelling safe at all: there is no user-controlled dimension —
/// no per-path, no per-status — and there must never be one. The label
/// strings are prebuilt here at init, so a scrape renders them with the
/// same zero-allocation discipline as everything else (§5).
pub const Labeled = struct {
    keys: upstream_module.EndpointKeys,
    /// Rendered `{cluster="…",endpoint="…"}` per key — empty at the
    /// ragged holes between clusters, which no render row ever reads.
    /// Cluster names are escaped (an operator identifier may hold any
    /// byte); the endpoint half is an address literal and cannot need it.
    endpoint_labels: [][]const u8,
    /// Each slot's reserved label room, on a cluster with endpoint slots
    /// (#428), where an arriving endpoint's label is written; empty for
    /// every other key.
    label_room: [][]u8,
    /// Rendered `{cluster="…"}` per cluster, for the families whose
    /// witness site cannot know an endpoint.
    cluster_labels: [][]const u8,
    /// Endpoints per cluster — the row bound every walk below shares, so
    /// a ragged config's holes are skipped by construction.
    endpoint_counts: []u16,
    /// Which clusters run §7 checks: the healthy gauge renders only
    /// where a prober actually writes a verdict.
    cluster_checked: []bool,
    /// Per-endpoint counters (`EndpointKeys`-keyed). Each partitions the
    /// like-named process total — see `reconciles`.
    connect_failed: []Value,
    responses: []Value,
    /// Exchanges this endpoint was picked for that produced **no response
    /// byte** before the deadline — the `504` path, per endpoint (#230).
    ///
    /// The pair `connect_failed`/`no_response` is what tells a wedged
    /// backend from a refusing one: a refused dial is answered in a round
    /// trip, where an accepted-but-silent origin costs a whole budget and
    /// is exactly what a `tcp` probe cannot see. Both are the endpoint's
    /// own fault in a way a `5xx` is not, which is why *this* is the
    /// signal passive ejection may act on: `expiryAnswerable` refuses to
    /// answer `504` once a response has started, so an origin that
    /// returned 500s can never land here.
    no_response: []Value,
    health_down: []Value,
    health_up: []Value,
    /// Per-cluster counters: the inflight sheds fire precisely because
    /// *no* endpoint could be picked, so a per-endpoint label would be an
    /// invention — the cluster is everything the witness knows.
    l7_shed_inflight: []Value,
    /// Responses by status class, per cluster (#299): `clusters x
    /// StatusClass.count`, indexed `cluster * count + class`. The gap
    /// this closes is that an origin returning 500 to every request was
    /// invisible to a scrape — every proxy-generated status had a
    /// counter, and the origin's own had none.
    ///
    /// Per cluster rather than per endpoint, and that is a measured
    /// choice: the per-endpoint families are what make a large
    /// deployment's exposition large (5 MB at 4096 endpoints), and
    /// per-endpoint 5xx is already observed — passive ejection (#230)
    /// ejects on it and counts what it ejected.
    cluster_responses: []Value,
    /// The §8 latency histogram, per cluster (#299): `clusters x
    /// (buckets + 1)`, indexed `cluster * stride + bucket`, with the
    /// final slot the `+Inf` overflow. Counts are per bucket, not
    /// cumulative — the render accumulates, so an observation is one
    /// add rather than a walk.
    cluster_duration_buckets: []Value,
    /// Nanoseconds observed and observations made, per cluster: the
    /// `_sum` and `_count` a Prometheus histogram owes. `_count` equals
    /// this cluster's completed exchanges by construction — both are
    /// written at `finishExchange` — which `reconciles` asserts.
    cluster_duration_sum_ns: []Value,
    cluster_duration_count: []Value,
    l4_shed_inflight: []Value,
    /// #390's two pick families, per cluster: picks that landed on an
    /// ejected endpoint, and picks made below the panic threshold. Per
    /// cluster because both are a cluster's state — fail-open and panic
    /// are decided over its whole routable set, not by one endpoint.
    ejected_picks: []Value,
    panic_picks: []Value,
    standby_picks: []Value,
    /// #417's out-of-set extension picks, per cluster: a picker is chosen
    /// per cluster, so the cluster is the label that names whose bug it is.
    fallback_picks: []Value,
    /// #392's sheds, per cluster: a cluster-wide cap names the cluster
    /// and nothing narrower.
    l7_shed_total_inflight: []Value,
    l4_shed_total_inflight: []Value,
    /// Exact byte bound on one `render` of this config — the runtime
    /// sibling of `Counters.render_bytes_max`, tight the same way, and
    /// the term the caller sizes its buffer (and the memory banner its
    /// budget) from.
    render_bytes_max: usize,

    const Value = Counters.Value;
    const metric_prefix = Counters.metric_prefix;

    const u64_digits_max = 20; // len("18446744073709551615")
    /// The inflight gauge sums two u16 tables, so its reachable maximum
    /// is 131070 — six digits, and the tightness test fills the buffer
    /// exactly because this is the true ceiling rather than a u32's.
    const inflight_digits_max = 6;
    const inflight_max: u32 = 2 * @as(u32, std.math.maxInt(u16));
    comptime {
        assert(inflight_max >= 100_000);
        assert(inflight_max < 1_000_000);
    }
    /// Healthy is a 0/1 gauge: one digit is its widest rendering.
    const healthy_digits_max = 1;

    /// The per-endpoint families, tag names matching the field they
    /// count into — `incrementEndpoint` resolves the table by tag, so a
    /// rename that split the two would not compile.
    pub const EndpointFamily = enum {
        connect_failed,
        responses,
        no_response,
        health_down,
        health_up,

        /// The exposition name (behind `zoxy_`). A switch, not
        /// concatenation, so the rendered vocabulary reads in one place.
        fn name(family: EndpointFamily) []const u8 {
            return switch (family) {
                .connect_failed => "endpoint_connect_failed",
                .responses => "endpoint_responses",
                .no_response => "endpoint_no_response",
                .health_down => "endpoint_health_down",
                .health_up => "endpoint_health_up",
            };
        }
    };

    /// The status classes a response is bucketed into (#299). Closed and
    /// small on purpose: `passive_ejection` already reasons in classes
    /// (`status_class` in its config), so this is an observation zoxy
    /// makes turned into one an operator can alert on, not a new
    /// vocabulary. A status below 100 or above 599 cannot reach here —
    /// the parser refuses it — so there is no "other" arm to render.
    pub const StatusClass = enum(u8) {
        informational,
        success,
        redirection,
        client_error,
        server_error,

        pub const count = @typeInfo(StatusClass).@"enum".field_names.len;

        /// The `class` label's value, which is Prometheus convention and
        /// the same spelling `passive_ejection`'s config accepts.
        fn label(class: StatusClass) []const u8 {
            return switch (class) {
                .informational => "1xx",
                .success => "2xx",
                .redirection => "3xx",
                .client_error => "4xx",
                .server_error => "5xx",
            };
        }

        pub fn of(status: u16) StatusClass {
            assert(status >= 100);
            assert(status <= 599);
            return switch (status / 100) {
                1 => .informational,
                2 => .success,
                3 => .redirection,
                4 => .client_error,
                5 => .server_error,
                else => unreachable, // The asserts above bound the divide.
            };
        }
    };

    /// Buckets plus the `+Inf` overflow every Prometheus histogram ends
    /// with — the stride of one cluster's row in `cluster_duration_buckets`.
    pub const duration_bucket_count = constants.duration_buckets_ns.len + 1;

    pub const ClusterFamily = enum {
        l7_shed_inflight,
        l4_shed_inflight,
        ejected_picks,
        panic_picks,
        standby_picks,
        fallback_picks,
        l7_shed_total_inflight,
        l4_shed_total_inflight,

        fn name(family: ClusterFamily) []const u8 {
            return switch (family) {
                .l7_shed_inflight => "cluster_l7_shed_inflight",
                .l4_shed_inflight => "cluster_l4_shed_inflight",
                .ejected_picks => "cluster_upstream_ejected_picks",
                .panic_picks => "cluster_upstream_panic_picks",
                .standby_picks => "cluster_upstream_standby_picks",
                .fallback_picks => "cluster_upstream_fallback_picks",
                .l7_shed_total_inflight => "cluster_l7_shed_total_inflight",
                .l4_shed_total_inflight => "cluster_l4_shed_total_inflight",
            };
        }
    };

    /// What the gauges read at render time, borrowed from their owners
    /// exactly as the balancer borrows them (§7): the pool and the
    /// server own the load, the prober owns the mask, and reading live
    /// beats mirroring — a mirror is one missed release from lying.
    pub const LiveViews = struct {
        load: upstream_module.Load,
        healthy: []const bool,
    };

    pub fn init(
        labeled: *Labeled,
        arena: std.mem.Allocator,
        config: *const config_module.Config,
        keys: upstream_module.EndpointKeys,
    ) error{OutOfMemory}!void {
        assert(config.clusters.len >= 1);
        assert(keys.count == @as(u32, @intCast(config.clusters.len)) * keys.stride);
        labeled.keys = keys;
        const cluster_count = config.clusters.len;
        labeled.endpoint_labels = try arena.alloc([]const u8, keys.count);
        labeled.label_room = try arena.alloc([]u8, keys.count);
        @memset(labeled.label_room, &.{});
        labeled.cluster_labels = try arena.alloc([]const u8, cluster_count);
        labeled.endpoint_counts = try arena.alloc(u16, cluster_count);
        labeled.cluster_checked = try arena.alloc(bool, cluster_count);
        // One table per family, walked off the same enums `tableBytes`
        // counts, so a family added to either is allocated and priced as
        // one change.
        inline for (comptime std.enums.values(EndpointFamily)) |family| {
            @field(labeled, @tagName(family)) = try allocValues(arena, keys.count);
        }
        inline for (comptime std.enums.values(ClusterFamily)) |family| {
            @field(labeled, @tagName(family)) = try allocValues(arena, cluster_count);
        }
        labeled.cluster_responses =
            try allocValues(arena, cluster_count * StatusClass.count);
        labeled.cluster_duration_buckets =
            try allocValues(arena, cluster_count * duration_bucket_count);
        labeled.cluster_duration_sum_ns = try allocValues(arena, cluster_count);
        labeled.cluster_duration_count = try allocValues(arena, cluster_count);
        // Holes stay empty — the one answer to "what did init leave
        // here", and the tripwire `incrementEndpoint` asserts against.
        @memset(labeled.endpoint_labels, "");
        for (config.clusters, 0..) |*cluster, cluster_index| {
            assert(cluster.endpoints.len >= 1);
            assert(cluster.endpoints.len <= keys.stride);
            labeled.endpoint_counts[cluster_index] = @intCast(cluster.endpoints.len);
            labeled.cluster_checked[cluster_index] = cluster.check != null;
            labeled.cluster_labels[cluster_index] = try clusterLabel(arena, cluster.name);
            for (cluster.endpoints, 0..) |*address, endpoint_index| {
                const key = keys.key(@intCast(cluster_index), @intCast(endpoint_index));
                if (cluster.slots == null) {
                    labeled.endpoint_labels[key] = try endpointLabel(arena, cluster.name, address);
                } else {
                    labeled.label_room[key] = try arena.alloc(u8, label_scratch_bytes);
                    labeled.endpoint_labels[key] = slotLabel(labeled.label_room[key], cluster, endpoint_index);
                }
            }
        }
        labeled.render_bytes_max = renderBytesMaxFor(config);
        assert(labeled.render_bytes_max >= 1);
    }

    fn allocValues(arena: std.mem.Allocator, count: usize) error{OutOfMemory}![]Value {
        assert(count >= 1);
        const values = try arena.alloc(Value, count);
        for (values) |*value| value.* = Value.init(0);
        return values;
    }

    /// What `,class="5xx"` adds to a cluster label, minus the `}` the
    /// splice replaces. Every class token is three bytes, so this is
    /// exact rather than a bound.
    const class_suffix_bytes = ",class=\"5xx\"}".len - "}".len;

    comptime {
        // The constant above reads one class token's width off a literal,
        // which is only sound while every token is that width. Tied to
        // the labels themselves rather than left as a coincidence: a
        // class spelled differently would otherwise shrink the render
        // bound with nothing to say so.
        for (std.enums.values(StatusClass)) |class| {
            assert(class.label().len == "5xx".len);
        }
    }

    /// The widest `_sum`: nanoseconds rendered as seconds, so the integer
    /// part is bounded by `maxInt(u64) / 1e9` — eleven digits, not the
    /// twenty a bare u64 would take — plus the point and nine fractional
    /// digits.
    const sum_digits_max = std.fmt.count("{d}.{d:0>9}", .{
        std.math.maxInt(u64) / std.time.ns_per_s,
        std.math.maxInt(u64) % std.time.ns_per_s,
    });

    /// What `,le="<bound>"` adds to a cluster label, for one bound. The
    /// render writes seconds as `{d}.{d:0>9}` from the ladder's integer
    /// nanoseconds, so this counts the same thing the same way.
    fn leSuffixBytes(comptime bound: u64) usize {
        return ",le=\"\"}".len - "}".len + std.fmt.count("{d}.{d:0>9}", .{
            bound / std.time.ns_per_s,
            bound % std.time.ns_per_s,
        });
    }

    /// Widest rendered endpoint literal. A bracketed IPv6 address with
    /// its port is 47 bytes, and truly the widest of that family, since
    /// `parseLiteral` cannot carry a scope id and the `{f}` render omits
    /// scopes anyway. A socket path is longer (#303): the `unix:` prefix
    /// plus what a `sockaddr_un` carries, which the loader enforces
    /// rather than truncating. Escaping cannot widen either — the loader
    /// admits nothing an escape would touch (`Address.pathIsRenderable`,
    /// asserted at the renderer below) — so this is a bound and not an
    /// estimate.
    const endpoint_literal_bytes_max = @max(
        64,
        io_module.Address.unix_path_bytes_max + config_module.unix_address_prefix.len,
    );

    /// Scratch wide enough for any label this config could produce: the
    /// grammar, a fully-escaped cluster name (every byte doubling), and
    /// the widest endpoint literal.
    const label_scratch_bytes = "{cluster=\"".len +
        2 * @as(usize, constants.cluster_name_bytes_max) +
        "\",endpoint=\"".len + endpoint_literal_bytes_max + "\"}".len;

    fn clusterLabel(arena: std.mem.Allocator, name: []const u8) error{OutOfMemory}![]const u8 {
        var scratch: [label_scratch_bytes]u8 = undefined;
        return try arena.dupe(u8, renderClusterLabel(&scratch, name));
    }

    /// A slot of a cluster that takes endpoints while serving (#428): room
    /// for the widest label, reserved now, so an endpoint that arrives
    /// later is labeled in place. A free slot's label is empty, which is
    /// what keeps it out of every render.
    fn slotLabel(
        room: []u8,
        cluster: *const config_module.Config.Cluster,
        endpoint_index: usize,
    ) []const u8 {
        assert(cluster.slots != null);
        assert(room.len == label_scratch_bytes);
        if (!cluster.occupiedAt(endpoint_index)) return room[0..0];
        const rendered = renderEndpointLabel(room, cluster.name, &cluster.endpoints[endpoint_index]);
        assert(rendered.ptr == room.ptr);
        return rendered;
    }

    fn endpointLabel(
        arena: std.mem.Allocator,
        name: []const u8,
        address: *const io_module.Address,
    ) error{OutOfMemory}![]const u8 {
        var scratch: [label_scratch_bytes]u8 = undefined;
        return try arena.dupe(u8, renderEndpointLabel(&scratch, name, address));
    }

    /// The label built in caller scratch — shared by `init`, which dupes
    /// it into the arena, and the config-walking budget forms
    /// (`tableBytes`, `renderBytesMaxFor`), which only measure it: one
    /// renderer, so the banner cannot price a label init did not build.
    fn renderClusterLabel(scratch: []u8, name: []const u8) []const u8 {
        assert(name.len >= 1);
        assert(name.len <= constants.cluster_name_bytes_max);
        assert(scratch.len >= label_scratch_bytes);
        var writer = std.Io.Writer.fixed(scratch);
        // The scratch is sized to the loader's own bounds just above, so
        // the fixed writer cannot fill.
        writer.writeAll("{cluster=\"") catch unreachable;
        writeEscaped(&writer, name) catch unreachable;
        writer.writeAll("\"}") catch unreachable;
        return writer.buffered();
    }

    fn renderEndpointLabel(
        scratch: []u8,
        name: []const u8,
        address: *const io_module.Address,
    ) []const u8 {
        assert(name.len >= 1);
        assert(name.len <= constants.cluster_name_bytes_max);
        assert(scratch.len >= label_scratch_bytes);
        var writer = std.Io.Writer.fixed(scratch);
        // Same cannot-fill argument as `renderClusterLabel`; the address
        // half is bounded by the widest endpoint literal above. It is
        // written unescaped, which the loader is what makes safe: an
        // address carries nothing an escape would touch, and a label
        // that did carry one would corrupt the whole exposition rather
        // than one series.
        if (address.* == .unix) {
            assert(io_module.Address.pathIsRenderable(address.unix));
        }
        writer.writeAll("{cluster=\"") catch unreachable;
        writeEscaped(&writer, name) catch unreachable;
        writer.print("\",endpoint=\"{f}\"}}", .{address.*}) catch unreachable;
        return writer.buffered();
    }

    /// The per-endpoint and per-cluster tables `init` allocates, one per
    /// family: counted off the enums `init` walks, so there is no count
    /// here to fall behind them.
    const endpoint_tables: u64 = @typeInfo(EndpointFamily).@"enum".field_names.len;
    const cluster_tables: u64 = @typeInfo(ClusterFamily).@"enum".field_names.len;

    /// What `init` takes from the startup arena for this config (§5):
    /// the value tables, the label slice headers and the label bytes
    /// themselves, and the two per-cluster scalars. Closed-form in the
    /// config — it renders the same labels init dupes, through the same
    /// renderer — so the banner's term is a prediction `init` then meets
    /// exactly.
    pub fn tableBytes(
        config: *const config_module.Config,
        keys: upstream_module.EndpointKeys,
    ) u64 {
        assert(config.clusters.len >= 1);
        assert(keys.count >= 1);
        const cluster_count: u64 = config.clusters.len;
        var total: u64 = 0;
        total += @as(u64, keys.count) * @sizeOf([]const u8); // endpoint_labels
        total += @as(u64, keys.count) * @sizeOf([]u8); // label_room
        total += cluster_count * @sizeOf([]const u8); // cluster_labels
        total += cluster_count * @sizeOf(u16); // endpoint_counts
        total += cluster_count * @sizeOf(bool); // cluster_checked
        // Every family table `init` allocates: the families once grew
        // past hand-counted terms without the price following, which is
        // why the counts come off the enums, and a test now holds the two
        // to agree exactly.
        total += endpoint_tables * @as(u64, keys.count) * @sizeOf(Value);
        total += cluster_tables * cluster_count * @sizeOf(Value);
        // #299's four tables, priced here because `init` allocates them:
        // §5's promise is that the printed total covers everything this
        // process holds, and a table the banner does not know about is
        // the one way that stops being true.
        total += cluster_count * StatusClass.count * @sizeOf(Value);
        total += cluster_count * duration_bucket_count * @sizeOf(Value);
        total += 2 * cluster_count * @sizeOf(Value); // duration sum + count
        var scratch: [label_scratch_bytes]u8 = undefined;
        for (config.clusters) |*cluster| {
            total += renderClusterLabel(&scratch, cluster.name).len;
            // A slot's room is the widest label, whatever it holds now.
            if (cluster.slots != null) {
                total += @as(u64, cluster.endpoints.len) * label_scratch_bytes;
                continue;
            }
            for (cluster.endpoints) |*address| {
                total += renderEndpointLabel(&scratch, cluster.name, address).len;
            }
        }
        assert(total >= 1);
        return total;
    }

    /// Prometheus label-value escaping: backslash, quote, newline. The
    /// loader bounds a cluster name's *length*, not its bytes, and a
    /// label that broke the exposition grammar would corrupt the whole
    /// scrape, not one line.
    pub fn writeEscaped(writer: *std.Io.Writer, value: []const u8) std.Io.Writer.Error!void {
        for (value) |byte| {
            switch (byte) {
                '\\' => try writer.writeAll("\\\\"),
                '"' => try writer.writeAll("\\\""),
                '\n' => try writer.writeAll("\\n"),
                else => try writer.writeByte(byte),
            }
        }
    }

    /// An endpoint arrived in a free slot (#428): its label written into
    /// the slot's room. Its series are the slot's: a free slot has never
    /// held an endpoint until reuse, which keeps every family's per-
    /// endpoint rows summing to its process total.
    pub fn relabel(labeled: *Labeled, key: u32, cluster: *const config_module.Config.Cluster, endpoint_index: usize) void {
        assert(key < labeled.keys.count);
        assert(labeled.label_room[key].len == label_scratch_bytes);
        labeled.endpoint_labels[key] = slotLabel(labeled.label_room[key], cluster, endpoint_index);
        assert(labeled.endpoint_labels[key].len >= 1);
    }

    /// A slot freed (#428): its label empty, so no render reaches it. Its
    /// series stay, for the endpoint that next takes the slot: what keeps
    /// every family's per-endpoint rows summing to its process total.
    pub fn vacate(labeled: *Labeled, key: u32) void {
        assert(key < labeled.keys.count);
        assert(labeled.label_room[key].len == label_scratch_bytes);
        labeled.endpoint_labels[key] = labeled.label_room[key][0..0];
    }

    /// Loop thread only — the single writer (§8), like `Counters`.
    /// `key` must name a configured endpoint: the empty-label assert is
    /// what turns "charged a hole" from a silent lost count into a bug.
    pub fn incrementEndpoint(
        labeled: *Labeled,
        comptime family: EndpointFamily,
        key: u32,
    ) void {
        assert(key < labeled.keys.count);
        assert(labeled.endpoint_labels[key].len >= 1);
        const table = @field(labeled, @tagName(family));
        const previous = table[key].add(1);
        assert(previous < std.math.maxInt(u64));
    }

    /// Record one completed exchange (#299): its status class and how
    /// long it took, both against the cluster that served it.
    ///
    /// One call rather than two because they are one event — the site
    /// that has a status has the duration, and splitting them invites a
    /// caller that reports half of it. `_count` therefore equals the
    /// cluster's completed exchanges by construction, which is the
    /// identity `reconciles` asserts rather than hopes for.
    pub fn observeExchange(
        labeled: *Labeled,
        cluster_index: u16,
        status: u16,
        duration_ns: u64,
    ) void {
        assert(cluster_index < labeled.cluster_labels.len);
        assert(status >= 100);
        assert(status <= 599);
        const class = StatusClass.of(status);
        const class_at = @as(usize, cluster_index) * StatusClass.count + @backingInt(class);
        assert(class_at < labeled.cluster_responses.len);
        const class_previous = labeled.cluster_responses[class_at].add(1);
        assert(class_previous < std.math.maxInt(u64));

        // The first bound this duration does not exceed, or the `+Inf`
        // slot past the ladder's end. A linear walk over the ladder's
        // eighteen comptime-known bounds, on a path that runs once per
        // exchange — a binary search over eighteen entries would trade a
        // predictable scan for a branch pattern, on no measurement.
        var bucket: usize = constants.duration_buckets_ns.len;
        for (constants.duration_buckets_ns, 0..) |bound, index| {
            if (duration_ns <= bound) {
                bucket = index;
                break;
            }
        }
        assert(bucket < duration_bucket_count);
        const bucket_at = @as(usize, cluster_index) * duration_bucket_count + bucket;
        assert(bucket_at < labeled.cluster_duration_buckets.len);
        const bucket_previous = labeled.cluster_duration_buckets[bucket_at].add(1);
        assert(bucket_previous < std.math.maxInt(u64));
        // The one counter here that does not add one: it takes a whole
        // duration, so it is the only place in this file where the
        // guard is about the *addend* as much as the total.
        const sum_previous =
            labeled.cluster_duration_sum_ns[cluster_index].add(duration_ns);
        assert(sum_previous <= std.math.maxInt(u64) - duration_ns);
        const count_previous = labeled.cluster_duration_count[cluster_index].add(1);
        assert(count_previous < std.math.maxInt(u64));
    }

    pub fn incrementCluster(
        labeled: *Labeled,
        comptime family: ClusterFamily,
        cluster_index: u16,
    ) void {
        assert(cluster_index < labeled.cluster_labels.len);
        const table = @field(labeled, @tagName(family));
        const previous = table[cluster_index].add(1);
        assert(previous < std.math.maxInt(u64));
    }

    /// Render every labeled family as Prometheus exposition text —
    /// `Counters.render`'s dialect, appended after it by the callers
    /// that serve both. Zero-alloc into a caller-owned buffer of at
    /// least `render_bytes_max`, a bound that is exact for the same
    /// reason the comptime one is: every row is priced at its type's
    /// widest rendering.
    pub fn render(labeled: *const Labeled, views: *const LiveViews, buffer: []u8) []const u8 {
        assert(buffer.len >= labeled.render_bytes_max);
        assert(views.load.l7.len == labeled.keys.count);
        assert(views.load.l4.len == labeled.keys.count);
        assert(views.healthy.len == labeled.keys.count);
        var writer = std.Io.Writer.fixed(buffer);
        inline for (comptime std.enums.values(EndpointFamily)) |family| {
            labeled.renderEndpointFamily(&writer, family);
        }
        inline for (comptime std.enums.values(ClusterFamily)) |family| {
            labeled.renderClusterFamily(&writer, family);
        }
        labeled.renderStatusClasses(&writer);
        labeled.renderDuration(&writer);
        labeled.renderInflight(&writer, views);
        labeled.renderHealthy(&writer, views);
        const text = writer.buffered();
        assert(text.len >= 1);
        assert(text.len <= labeled.render_bytes_max);
        return text;
    }

    fn renderEndpointFamily(
        labeled: *const Labeled,
        writer: *std.Io.Writer,
        comptime family: EndpointFamily,
    ) void {
        const table = @field(labeled, @tagName(family));
        assert(table.len == labeled.keys.count);
        // Every write below is inside `render_bytes_max`, which `init`
        // computed over exactly these rows — the cannot-fail argument
        // `Counters.render` makes against its comptime bound.
        writer.print(
            "# TYPE {s}{s} counter\n",
            .{ metric_prefix, comptime family.name() },
        ) catch unreachable;
        for (0..labeled.endpoint_counts.len) |cluster_index| {
            for (0..labeled.endpoint_counts[cluster_index]) |endpoint_index| {
                const key = labeled.keys.key(@intCast(cluster_index), @intCast(endpoint_index));
                // A free slot (#428) has no endpoint to report.
                if (labeled.endpoint_labels[key].len == 0) continue;
                writer.print("{s}{s}{s} {d}\n", .{
                    metric_prefix,
                    comptime family.name(),
                    labeled.endpoint_labels[key],
                    table[key].get(),
                }) catch unreachable;
            }
        }
    }

    fn renderClusterFamily(
        labeled: *const Labeled,
        writer: *std.Io.Writer,
        comptime family: ClusterFamily,
    ) void {
        const table = @field(labeled, @tagName(family));
        assert(table.len == labeled.cluster_labels.len);
        writer.print(
            "# TYPE {s}{s} counter\n",
            .{ metric_prefix, comptime family.name() },
        ) catch unreachable;
        for (labeled.cluster_labels, table) |label, *value| {
            writer.print("{s}{s}{s} {d}\n", .{
                metric_prefix,
                comptime family.name(),
                label,
                value.get(),
            }) catch unreachable;
        }
    }

    /// Responses by class, per cluster (#299) — the half of the RED triad
    /// a scrape could not answer, because every status this proxy
    /// *generates* had a counter and the origin's own had none.
    fn renderStatusClasses(labeled: *const Labeled, writer: *std.Io.Writer) void {
        assert(labeled.cluster_responses.len ==
            labeled.cluster_labels.len * StatusClass.count);
        writer.print(
            "# TYPE {s}cluster_responses counter\n",
            .{metric_prefix},
        ) catch unreachable;
        for (labeled.cluster_labels, 0..) |label, cluster_index| {
            inline for (comptime std.enums.values(StatusClass)) |class| {
                const at = cluster_index * StatusClass.count + @backingInt(class);
                // The label is rendered `{cluster="x"}`, so the class
                // joins it by replacing the closing brace — one splice
                // rather than a second label table to keep in step.
                assert(label.len >= 2);
                assert(label[label.len - 1] == '}');
                writer.print("{s}cluster_responses{s},class=\"{s}\"}} {d}\n", .{
                    metric_prefix,
                    label[0 .. label.len - 1],
                    comptime class.label(),
                    labeled.cluster_responses[at].get(),
                }) catch unreachable;
            }
        }
    }

    /// The §8 latency histogram, per cluster (#299): the Duration half of
    /// the RED triad, which a scrape could not answer at all.
    ///
    /// Buckets are stored per-bucket and accumulated here, because
    /// Prometheus wants cumulative `le` counts and an observation should
    /// be one add rather than a walk over the ladder.
    fn renderDuration(labeled: *const Labeled, writer: *std.Io.Writer) void {
        assert(labeled.cluster_duration_buckets.len ==
            labeled.cluster_labels.len * duration_bucket_count);
        writer.print(
            "# TYPE {s}cluster_duration_seconds histogram\n",
            .{metric_prefix},
        ) catch unreachable;
        for (labeled.cluster_labels, 0..) |label, cluster_index| {
            assert(label.len >= 2);
            assert(label[label.len - 1] == '}');
            const inner = label[0 .. label.len - 1];
            var cumulative: u64 = 0;
            const base = cluster_index * duration_bucket_count;
            inline for (constants.duration_buckets_ns, 0..) |bound, index| {
                cumulative += labeled.cluster_duration_buckets[base + index].get();
                // Seconds, as Prometheus base units require, rendered from
                // the integer nanoseconds the ladder is written in so the
                // boundary text cannot drift from the comparison.
                writer.print("{s}cluster_duration_seconds_bucket{s},le=\"{d}.{d:0>9}\"}} {d}\n", .{
                    metric_prefix,
                    inner,
                    bound / std.time.ns_per_s,
                    bound % std.time.ns_per_s,
                    cumulative,
                }) catch unreachable;
            }
            cumulative += labeled.cluster_duration_buckets[base + constants.duration_buckets_ns.len]
                .get();
            writer.print("{s}cluster_duration_seconds_bucket{s},le=\"+Inf\"}} {d}\n", .{
                metric_prefix, inner, cumulative,
            }) catch unreachable;
            const sum_ns = labeled.cluster_duration_sum_ns[cluster_index].get();
            writer.print("{s}cluster_duration_seconds_sum{s} {d}.{d:0>9}\n", .{
                metric_prefix,
                label,
                sum_ns / std.time.ns_per_s,
                sum_ns % std.time.ns_per_s,
            }) catch unreachable;
            writer.print("{s}cluster_duration_seconds_count{s} {d}\n", .{
                metric_prefix,
                label,
                labeled.cluster_duration_count[cluster_index].get(),
            }) catch unreachable;
            // The `+Inf` bucket is every observation, which is what
            // `_count` reports — a histogram whose two disagreed would be
            // rejected by a scraper rather than merely wrong.
            assert(cumulative == labeled.cluster_duration_count[cluster_index].get());
        }
    }

    /// The per-endpoint in-flight level — the §7 total the balancer
    /// compares and `max_inflight` caps, seen from the scrape. Read off
    /// the owners' live tables at render time, never mirrored.
    fn renderInflight(
        labeled: *const Labeled,
        writer: *std.Io.Writer,
        views: *const LiveViews,
    ) void {
        assert(views.load.l7.len == labeled.keys.count);
        writer.print(
            "# TYPE {s}endpoint_inflight gauge\n",
            .{metric_prefix},
        ) catch unreachable;
        for (0..labeled.endpoint_counts.len) |cluster_index| {
            for (0..labeled.endpoint_counts[cluster_index]) |endpoint_index| {
                const key = labeled.keys.key(@intCast(cluster_index), @intCast(endpoint_index));
                // A free slot (#428) has no endpoint to report.
                if (labeled.endpoint_labels[key].len == 0) continue;
                const level = views.load.inFlight(key);
                assert(level <= inflight_max);
                writer.print("{s}endpoint_inflight{s} {d}\n", .{
                    metric_prefix,
                    labeled.endpoint_labels[key],
                    level,
                }) catch unreachable;
            }
        }
    }

    /// The §7 verdict per checked endpoint, 1 healthy / 0 ejected. Only
    /// for clusters with a `check` block: an unprobed endpoint has no
    /// verdict, and rendering a constant 1 for it would dress "unknown"
    /// as "known good".
    fn renderHealthy(
        labeled: *const Labeled,
        writer: *std.Io.Writer,
        views: *const LiveViews,
    ) void {
        assert(views.healthy.len == labeled.keys.count);
        if (labeled.checkedClusterCount() == 0) {
            return;
        }
        assert(labeled.checkedClusterCount() >= 1);
        writer.print(
            "# TYPE {s}endpoint_healthy gauge\n",
            .{metric_prefix},
        ) catch unreachable;
        for (0..labeled.endpoint_counts.len) |cluster_index| {
            if (!labeled.cluster_checked[cluster_index]) continue;
            for (0..labeled.endpoint_counts[cluster_index]) |endpoint_index| {
                const key = labeled.keys.key(@intCast(cluster_index), @intCast(endpoint_index));
                // A free slot (#428) has no endpoint to report.
                if (labeled.endpoint_labels[key].len == 0) continue;
                writer.print("{s}endpoint_healthy{s} {d}\n", .{
                    metric_prefix,
                    labeled.endpoint_labels[key],
                    @intFromBool(views.healthy[key]),
                }) catch unreachable;
            }
        }
    }

    fn checkedClusterCount(labeled: *const Labeled) u16 {
        var count: u16 = 0;
        for (labeled.cluster_checked) |checked| {
            if (checked) count += 1;
        }
        assert(count <= labeled.cluster_checked.len);
        return count;
    }

    /// The exact bound `render` is held to, priced over the same rows
    /// render walks. A function of the *config* rather than of a built
    /// `Labeled`, so the memory banner can state it before `Server.init`
    /// runs — `init` stores the same number on the instance. Exact
    /// because every term is, which is what lets the tightness test
    /// prove it by filling the buffer to the last byte.
    pub fn renderBytesMaxFor(config: *const config_module.Config) usize {
        assert(config.clusters.len >= 1);
        var total: usize = 0;
        inline for (comptime std.enums.values(EndpointFamily)) |family| {
            total += typeLineLen(family.name(), "counter");
        }
        inline for (comptime std.enums.values(ClusterFamily)) |family| {
            total += typeLineLen(family.name(), "counter");
        }
        total += typeLineLen("endpoint_inflight", "gauge");
        total += typeLineLen("cluster_responses", "counter");
        total += typeLineLen("cluster_duration_seconds", "histogram");
        var checked_clusters: usize = 0;
        var scratch: [label_scratch_bytes]u8 = undefined;
        for (config.clusters) |*cluster| {
            const cluster_label_len = renderClusterLabel(&scratch, cluster.name).len;
            const cluster_checked = cluster.check != null;
            inline for (comptime std.enums.values(ClusterFamily)) |family| {
                total += rowLen(family.name(), cluster_label_len, u64_digits_max);
            }
            // #299's two families, priced exactly like the rest. The
            // label widens by `,class="5xx"` or `,le="..."`, so each row
            // is the cluster label plus that suffix — the reason the
            // cardinality decision was to keep both per *cluster*: this
            // whole block is multiplied by clusters, where the endpoint
            // block below is multiplied by endpoints.
            total += StatusClass.count *
                rowLen("cluster_responses", cluster_label_len + class_suffix_bytes, u64_digits_max);
            // Summed per bound rather than the widest times the count:
            // the bound this file promises is *exactly reachable*, and a
            // ladder whose short `le` values were priced as the longest
            // would make it merely sufficient.
            inline for (constants.duration_buckets_ns) |bound| {
                total += rowLen(
                    "cluster_duration_seconds_bucket",
                    cluster_label_len + comptime leSuffixBytes(bound),
                    u64_digits_max,
                );
            }
            total += rowLen(
                "cluster_duration_seconds_bucket",
                cluster_label_len + ",le=\"+Inf\"}".len - "}".len,
                u64_digits_max,
            );
            // `_sum` renders seconds with nine fractional digits.
            total += rowLen("cluster_duration_seconds_sum", cluster_label_len, sum_digits_max);
            total += rowLen("cluster_duration_seconds_count", cluster_label_len, u64_digits_max);
            if (cluster_checked) checked_clusters += 1;
            for (cluster.endpoints) |*address| {
                // A slot may come to hold any endpoint (#428): its rows
                // are bounded at the widest label.
                const label_len = if (cluster.slots == null)
                    renderEndpointLabel(&scratch, cluster.name, address).len
                else
                    label_scratch_bytes;
                inline for (comptime std.enums.values(EndpointFamily)) |family| {
                    total += rowLen(family.name(), label_len, u64_digits_max);
                }
                total += rowLen("endpoint_inflight", label_len, inflight_digits_max);
                if (cluster_checked) {
                    total += rowLen("endpoint_healthy", label_len, healthy_digits_max);
                }
            }
        }
        if (checked_clusters >= 1) {
            total += typeLineLen("endpoint_healthy", "gauge");
        }
        assert(total >= 1);
        return total;
    }

    fn typeLineLen(name: []const u8, kind: []const u8) usize {
        assert(name.len >= 1);
        assert(kind.len >= 1);
        return "# TYPE ".len + metric_prefix.len + name.len + " ".len + kind.len + "\n".len;
    }

    fn rowLen(name: []const u8, label_len: usize, digits: usize) usize {
        assert(name.len >= 1);
        assert(label_len >= "{cluster=\"\"}".len);
        assert(digits >= 1);
        return metric_prefix.len + name.len + label_len + " ".len + digits + "\n".len;
    }

    fn tableTotal(values: []const Value) u64 {
        assert(values.len >= 1);
        var total: u64 = 0;
        for (values) |*value| {
            total += value.get();
        }
        return total;
    }

    /// The #179 partition identities: each labeled family sums to the
    /// process total it breaks down — two views of one number, the
    /// kernel-pressure op/cause contract. Asserted rather than returned,
    /// exactly like `reconcile`'s inequalities: a witness that moved one
    /// side without the other is a bug for the simulator to trip on, not
    /// a state to report — which is why there is no `false` to return.
    pub fn reconciles(labeled: *const Labeled, counters: *const Counters) void {
        assert(tableTotal(labeled.connect_failed) == counters.get("upstream_connect_failed"));
        assert(tableTotal(labeled.responses) == counters.get("l7_responses"));
        // Both `504` sites — the dial that outlived its budget and the
        // exchange that did — know the endpoint they were dialling, so
        // the partition is total (#230).
        assert(tableTotal(labeled.no_response) == counters.get("l7_gateway_timeout"));
        assert(tableTotal(labeled.health_down) == counters.get("health_endpoint_down"));
        assert(tableTotal(labeled.health_up) == counters.get("health_endpoint_up"));
        assert(tableTotal(labeled.l7_shed_inflight) ==
            counters.get("l7_shed_endpoint_inflight"));
        assert(tableTotal(labeled.l4_shed_inflight) ==
            counters.get("l4_shed_endpoint_inflight"));
        assert(tableTotal(labeled.ejected_picks) == counters.get("upstream_ejected_picks"));
        assert(tableTotal(labeled.panic_picks) == counters.get("upstream_panic_picks"));
        assert(tableTotal(labeled.standby_picks) == counters.get("upstream_standby_picks"));
        assert(tableTotal(labeled.fallback_picks) == counters.get("upstream_fallback_picks"));
        assert(tableTotal(labeled.l7_shed_total_inflight) == counters.get("l7_shed_total_inflight"));
        assert(tableTotal(labeled.l4_shed_total_inflight) == counters.get("l4_shed_total_inflight"));
        // #299's two families partition the same total, because both are
        // written at `finishExchange` beside the `l7_responses` it
        // increments — one observation per completed exchange, and every
        // completed exchange observed. A histogram whose `_count` drifted
        // from the responses it claims to measure would be worse than
        // absent: it would read as a latency distribution over some other
        // population.
        assert(tableTotal(labeled.cluster_responses) == counters.get("l7_responses"));
        assert(tableTotal(labeled.cluster_duration_count) == counters.get("l7_responses"));
        assert(tableTotal(labeled.cluster_duration_buckets) == counters.get("l7_responses"));
    }
};

test "counters: reconcile holds across a lifecycle" {
    var counters: Counters = .{};
    try std.testing.expect(counters.reconcile(0));

    counters.increment("accepted");
    counters.increment("admitted");
    try std.testing.expect(counters.reconcile(1));
    try std.testing.expect(!counters.reconcile(0));

    counters.increment("completed");
    try std.testing.expect(counters.reconcile(0));

    counters.increment("accepted");
    counters.increment("shed_conn_slots");
    try std.testing.expect(counters.reconcile(0));
    try std.testing.expectEqual(@as(u64, 1), counters.get("shed_conn_slots"));
}

/// A valid, distinguishable snapshot for the render tests.
const test_gauges: Counters.Gauges = .{
    .conn_slots_in_use = 7,
    .conn_slots_capacity = 64,
    .relay_buffers_in_use = 3,
    .relay_buffers_capacity = 32,
    .upstream_slots_leased = 5,
    .upstream_slots_parked = 11,
    .upstream_slots_capacity = 16,
    .head_buffers_in_use = 2,
    .head_buffers_capacity = 8,
    .upstream_head_buffers_in_use = 1,
    .upstream_head_buffers_capacity = 6,
    .kernel_pressure_last_errno = 105, // ENOBUFS on Linux
    .health_endpoints_checked = 4,
    .health_endpoints_ejectable = 6,
    .health_endpoints_unhealthy = 1,
};

test "counters: render emits Prometheus exposition for every field" {
    var counters: Counters = .{};
    counters.increment("accepted");
    counters.increment("accepted");
    counters.increment("l7_responses");

    var buffer: [Counters.render_bytes_max]u8 = undefined;
    const text = counters.render(&test_gauges, &buffer);

    // Every counter appears exactly once as a TYPE line and a sample line,
    // and the sample carries the live value.
    try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE zoxy_accepted counter\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_accepted 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_l7_responses 1\n") != null);
    // Untouched counters still render at zero — a scrape sees the whole set.
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_completed 0\n") != null);

    // Gauges ride the same rendering, typed `gauge` — a scrape that read
    // an occupancy as a counter would chart nonsense through `rate()`.
    try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE zoxy_upstream_slots_leased gauge\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_upstream_slots_leased 5\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_upstream_slots_parked 11\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_upstream_slots_capacity 16\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_conn_slots_in_use 7\n") != null);
    // No gauge is rendered as a counter, and no counter as a gauge.
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_upstream_slots_leased counter") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_accepted gauge") == null);

    // One TYPE line per counter *and* gauge field: the rendering is complete.
    var type_lines: usize = 0;
    var search: usize = 0;
    while (std.mem.indexOfPos(u8, text, search, "# TYPE ")) |at| {
        type_lines += 1;
        search = at + "# TYPE ".len;
    }
    var field_count: usize = 0;
    inline for (@typeInfo(Counters).@"struct".field_types) |FieldType| {
        if (FieldType == Counters.Value) field_count += 1;
    }
    field_count += @typeInfo(Counters.Gauges).@"struct".field_names.len;
    try std.testing.expectEqual(field_count, type_lines);
}

test "counters: gauge validity is a level-against-capacity rule" {
    try std.testing.expect(test_gauges.valid());
    // Parked slots occupy the pool too: leased + parked is what the wall
    // is measured against, so a pair that fits individually but not
    // together is invalid — the case a single in-use figure would hide.
    var over = test_gauges;
    over.upstream_slots_parked = 12;
    try std.testing.expect(!over.valid());
    var conn_over = test_gauges;
    conn_over.conn_slots_in_use = conn_over.conn_slots_capacity + 1;
    try std.testing.expect(!conn_over.valid());
    var relay_over = test_gauges;
    relay_over.relay_buffers_in_use = relay_over.relay_buffers_capacity + 1;
    try std.testing.expect(!relay_over.valid());
    // A pool sitting exactly at its wall is valid — that is the state the
    // gauges exist to show.
    var full = test_gauges;
    full.upstream_slots_leased = full.upstream_slots_capacity;
    full.upstream_slots_parked = 0;
    try std.testing.expect(full.valid());
}

test "counters: render bound holds at the maximum value" {
    // The render_bytes_max bound must survive every counter at maxInt(u64)
    // and every gauge at maxInt(u32) — the widest possible sample lines —
    // so a saturated proxy never truncates or overruns the buffer.
    var counters: Counters = .{};
    const info = @typeInfo(Counters).@"struct";
    inline for (info.field_names, info.field_types) |name, FieldType| {
        if (FieldType == Counters.Value) {
            @field(counters, name).set(std.math.maxInt(u64));
        }
    }
    var gauges: Counters.Gauges = undefined;
    inline for (@typeInfo(Counters.Gauges).@"struct".field_names) |name| {
        @field(gauges, name) = std.math.maxInt(u32);
    }
    var buffer: [Counters.render_bytes_max]u8 = undefined;
    const text = counters.render(&gauges, &buffer);
    // With every value at its type's maximum, the render fills the buffer
    // exactly — proving render_bytes_max is a tight bound, not just an upper
    // one (the "exact" claim in its doc comment). This is also why `render`
    // does not assert `gauges.valid()`: an all-maximum snapshot is not a
    // producible pool state, but it *is* the widest rendering.
    try std.testing.expectEqual(Counters.render_bytes_max, text.len);
    try std.testing.expect(std.mem.indexOf(u8, text, "18446744073709551615\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "4294967295\n") != null);
    try std.testing.expect(!gauges.valid());
}

test "counters: the gate identity sums exactly today's admission rungs" {
    // Membership is by name (`shed_prefix`), so this pins what that rule
    // currently selects: a new `shed_*` counter changes the gate identity,
    // and should change this list in the same commit that adds it. The
    // `l7_shed_*` rejects must stay out — those connections were admitted.
    const expected = [_][]const u8{
        "shed_conn_slots",
        "shed_relay_buffers",
        // Both §4 admission rungs (#125): a session that could not get an
        // engine, and one whose key derivation libcrypto refused. Two
        // rungs because an operator answers them oppositely, and both in
        // the gate identity because neither ever counted `admitted`.
        "shed_tls_engines",
        "shed_tls_crypto",
        // A listener offering HTTP/2 alone with no session free (#275):
        // shed before its handshake, so it never counted `admitted`.
        "shed_h2_sessions",
        "shed_draining",
    };
    comptime var actual_count: usize = 0;
    const info = @typeInfo(Counters).@"struct";
    inline for (info.field_names, info.field_types) |field_name, FieldType| {
        if (FieldType != Counters.Value) continue;
        if (!comptime std.mem.startsWith(u8, field_name, Counters.shed_prefix)) continue;
        actual_count += 1;
        comptime var listed = false;
        inline for (expected) |name| {
            if (comptime std.mem.eql(u8, name, field_name)) listed = true;
        }
        if (!listed) {
            std.debug.print("unlisted shed counter: {s}\n", .{field_name});
            return error.UnlistedShedCounter;
        }
    }
    try std.testing.expectEqual(expected.len, actual_count);
}

test "counters: every kernel-pressure op has its own counter, and they partition the total" {
    // The mapping must be total and injective: an op sharing a counter
    // with another would silently re-create the bucket this split exists
    // to break up.
    var counters: Counters = .{};
    var seen: [std.enums.values(Counters.KernelPressureOp).len][]const u8 = undefined;
    var index: usize = 0;
    inline for (comptime std.enums.values(Counters.KernelPressureOp)) |op| {
        const name = comptime op.counter();
        // Names an existing field: `get` would not compile otherwise, and
        // the zero read here pins that it starts clean.
        try std.testing.expectEqual(@as(u64, 0), counters.get(name));
        for (seen[0..index]) |previous| {
            try std.testing.expect(!std.mem.eql(u8, previous, name));
        }
        seen[index] = name;
        index += 1;
    }
    try std.testing.expectEqual(std.enums.values(Counters.KernelPressureOp).len, index);

    // The cause split is a second partition of the same total, so every
    // witness moves three counters together: the total, one op, one cause.
    inline for (comptime std.enums.values(io_module.Pressure.Cause)) |cause| {
        try std.testing.expectEqual(@as(u64, 0), counters.get(comptime Counters.causeCounter(cause)));
    }
    counters.increment("kernel_pressure_errors");
    counters.increment("kernel_pressure_send");
    counters.increment("kernel_pressure_out_of_buffers");
    try std.testing.expectEqual(@as(u64, 1), counters.kernelPressureTotal());
    try std.testing.expectEqual(@as(u64, 1), counters.kernelPressureCauseTotal());
    try std.testing.expect(counters.reconcile(0));

    // A total that moved without an op is exactly the old behaviour: the
    // two diverge, and `reconcile` would trip its assertion rather than
    // return false — which is why it is not called here. The sim runs
    // `reconcile` under every seed, so that assertion is the enforcement;
    // this pins the divergence it fires on.
    counters.increment("kernel_pressure_errors");
    try std.testing.expectEqual(@as(u64, 1), counters.kernelPressureTotal());
    try std.testing.expectEqual(@as(u64, 2), counters.get("kernel_pressure_errors"));
}

test "counters: an admission shed and an L7 reject land on opposite sides" {
    var counters: Counters = .{};
    // A rung that fires before admission keeps the gate balanced on its own.
    counters.increment("accepted");
    counters.increment("shed_relay_buffers");
    try std.testing.expect(counters.reconcile(0));

    // The L7 503 is not a gate shed: its connection was admitted, so it has
    // to complete for the books to balance.
    counters.increment("accepted");
    counters.increment("admitted");
    counters.increment("l7_shed_relay_buffers");
    try std.testing.expect(!counters.reconcile(0));
    counters.increment("completed");
    try std.testing.expect(counters.reconcile(0));
}

/// A two-cluster, deliberately ragged shape for the `Labeled` tests:
/// "api" (checked, two endpoints) beside "solo" (unchecked, one), under
/// a stride of 2 — so key (1,1) is a hole, and a walk that forgot the
/// per-cluster row bound would read it.
fn labeledTestConfig(clusters: []const config_module.Config.Cluster) config_module.Config {
    return .{
        .listeners = &.{},
        .clusters = clusters,
        .connect_timeout_ms = 1,
        .idle_timeout_ms = 1,
        .head_timeout_ms = 1,
        .drain_deadline_ms = 1,
        .loop_watchdog_ms = 0,
        .max_lifetime_ms = 0,
        .request_timeout_ms = 0,
        .tunnel_timeout_ms = constants.tunnel_ms_default,
    };
}

fn labeledTestAddress(comptime literal: []const u8) io_module.Address {
    return .{ .ip = std.Io.net.IpAddress.parseLiteral(literal) catch unreachable };
}

const labeled_test_keys: upstream_module.EndpointKeys = .init(2, 2);

fn labeledTestClusters() [2]config_module.Config.Cluster {
    const api_endpoints = struct {
        const list = [_]io_module.Address{
            labeledTestAddress("10.0.0.1:8080"),
            labeledTestAddress("10.0.0.2:8080"),
        };
    };
    const solo_endpoints = struct {
        const list = [_]io_module.Address{
            labeledTestAddress("[2001:db8::1]:9000"),
        };
    };
    return .{
        .{
            .name = "api",
            .endpoints = &api_endpoints.list,
            .check = .{ .timeout_ms = 50 },
        },
        .{
            .name = "solo",
            .endpoints = &solo_endpoints.list,
        },
    };
}

test "counters: labeled init builds one label per configured endpoint" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const clusters = labeledTestClusters();
    const config = labeledTestConfig(&clusters);
    var labeled: Labeled = undefined;
    try labeled.init(arena_state.allocator(), &config, labeled_test_keys);

    try std.testing.expectEqualStrings(
        "{cluster=\"api\",endpoint=\"10.0.0.1:8080\"}",
        labeled.endpoint_labels[labeled_test_keys.key(0, 0)],
    );
    try std.testing.expectEqualStrings(
        "{cluster=\"api\",endpoint=\"10.0.0.2:8080\"}",
        labeled.endpoint_labels[labeled_test_keys.key(0, 1)],
    );
    try std.testing.expectEqualStrings("{cluster=\"solo\"}", labeled.cluster_labels[1]);
    // The IPv6 literal renders bracketed, port attached — the exact text
    // an operator grep for their own config's endpoint will match.
    try std.testing.expect(std.mem.indexOf(
        u8,
        labeled.endpoint_labels[labeled_test_keys.key(1, 0)],
        "[2001:db8::1]:9000",
    ) != null);
    // The ragged hole carries no label — and `incrementEndpoint` asserts
    // on that emptiness, so charging a hole is a crash, not a lost count.
    try std.testing.expectEqual(@as(usize, 0), labeled.endpoint_labels[labeled_test_keys.key(1, 1)].len);
    try std.testing.expectEqual(true, labeled.cluster_checked[0]);
    try std.testing.expectEqual(false, labeled.cluster_checked[1]);
}

test "counters: labeled labels escape what the exposition grammar reserves" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const endpoints = struct {
        const list = [_]io_module.Address{labeledTestAddress("127.0.0.1:1")};
    };
    const clusters = [_]config_module.Config.Cluster{
        .{ .name = "we\"ird\\name", .endpoints = &endpoints.list },
    };
    const config = labeledTestConfig(&clusters);
    var labeled: Labeled = undefined;
    try labeled.init(arena_state.allocator(), &config, .init(1, 1));

    // A quote or backslash in a cluster name must not break the label
    // grammar: the loader bounds a name's length, never its bytes.
    try std.testing.expectEqualStrings(
        "{cluster=\"we\\\"ird\\\\name\"}",
        labeled.cluster_labels[0],
    );
}

test "counters: labeled render speaks the exposition dialect" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const clusters = labeledTestClusters();
    const config = labeledTestConfig(&clusters);
    var labeled: Labeled = undefined;
    try labeled.init(arena_state.allocator(), &config, labeled_test_keys);

    labeled.incrementEndpoint(.responses, labeled_test_keys.key(0, 1));
    labeled.incrementEndpoint(.responses, labeled_test_keys.key(0, 1));
    labeled.incrementCluster(.l7_shed_inflight, 1);

    var l7: [labeled_test_keys.count]u16 = @splat(0);
    var l4: [labeled_test_keys.count]u16 = @splat(0);
    l7[labeled_test_keys.key(0, 0)] = 3;
    l4[labeled_test_keys.key(0, 0)] = 2;
    var healthy: [labeled_test_keys.count]bool = @splat(true);
    healthy[labeled_test_keys.key(0, 1)] = false;
    const views: Labeled.LiveViews = .{
        .load = .{ .l7 = &l7, .l4 = &l4 },
        .healthy = &healthy,
    };

    const buffer = try arena_state.allocator().alloc(u8, labeled.render_bytes_max);
    const text = labeled.render(&views, buffer);

    // Counters carry their values, and untouched series render at zero —
    // a scrape sees the whole configured set, exactly like `Counters`.
    try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE zoxy_endpoint_responses counter\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_endpoint_responses{cluster=\"api\",endpoint=\"10.0.0.2:8080\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_endpoint_connect_failed{cluster=\"api\",endpoint=\"10.0.0.1:8080\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_cluster_l7_shed_inflight{cluster=\"solo\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_cluster_l4_shed_inflight{cluster=\"api\"} 0\n") != null);
    // The inflight gauge reads the live view: both protocols summed.
    try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE zoxy_endpoint_inflight gauge\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_endpoint_inflight{cluster=\"api\",endpoint=\"10.0.0.1:8080\"} 5\n") != null);
    // Healthy renders the prober's verdict for checked endpoints only:
    // an unprobed endpoint has no verdict to dress up as a 1.
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_endpoint_healthy{cluster=\"api\",endpoint=\"10.0.0.2:8080\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_endpoint_healthy{cluster=\"api\",endpoint=\"10.0.0.1:8080\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_endpoint_healthy{cluster=\"solo\"") == null);

    // #299's two families. The class joins the cluster label rather than
    // replacing it, and every class renders even at zero — a scrape that
    // saw 5xx appear only once it was non-zero could not alert on the
    // transition.
    labeled.observeExchange(0, 503, 3_000_000);
    labeled.observeExchange(0, 200, 30_000);
    const with_observations = labeled.render(&views, buffer);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "# TYPE zoxy_cluster_responses counter\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_responses{cluster=\"api\",class=\"5xx\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_responses{cluster=\"api\",class=\"2xx\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_responses{cluster=\"api\",class=\"4xx\"} 0\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_responses{cluster=\"solo\",class=\"2xx\"} 0\n") != null);
    // The histogram is cumulative: the 30us observation is inside every
    // bound, the 3ms one only from 5ms up.
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "# TYPE zoxy_cluster_duration_seconds histogram\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_duration_seconds_bucket{cluster=\"api\",le=\"0.000050000\"} 1\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_duration_seconds_bucket{cluster=\"api\",le=\"0.005000000\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_duration_seconds_bucket{cluster=\"api\",le=\"+Inf\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_duration_seconds_count{cluster=\"api\"} 2\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, with_observations, "zoxy_cluster_duration_seconds_sum{cluster=\"api\"} 0.003030000\n") != null);

    // One TYPE line per family: the five endpoint counters, the eight
    // cluster counters (`ClusterFamily`), #299's status classes and
    // histogram, the inflight gauge, and healthy (a checked cluster
    // exists).
    var type_lines: usize = 0;
    var search: usize = 0;
    while (std.mem.indexOfPos(u8, text, search, "# TYPE ")) |at| {
        type_lines += 1;
        search = at + "# TYPE ".len;
    }
    try std.testing.expectEqual(@as(usize, 17), type_lines);
    try std.testing.expect(std.mem.indexOf(u8, text, "# TYPE zoxy_cluster_upstream_panic_picks counter\n") != null);
}

test "counters: labeled render bound is exact at the maximum values" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const clusters = labeledTestClusters();
    const config = labeledTestConfig(&clusters);
    var labeled: Labeled = undefined;
    try labeled.init(arena_state.allocator(), &config, labeled_test_keys);

    for ([_][]Counters.Value{
        labeled.connect_failed,          labeled.responses,
        labeled.no_response,             labeled.health_down,
        labeled.health_up,               labeled.l7_shed_inflight,
        labeled.l4_shed_inflight,        labeled.cluster_responses,
        labeled.cluster_duration_sum_ns, labeled.cluster_duration_count,
        labeled.ejected_picks,           labeled.panic_picks,
        labeled.standby_picks,           labeled.l7_shed_total_inflight,
        labeled.l4_shed_total_inflight,  labeled.fallback_picks,
    }) |table| {
        for (table) |*value| value.set(std.math.maxInt(u64));
    }
    // The histogram is the one table that cannot be saturated slot by
    // slot: its rows render *cumulatively*, so a maximal reading is the
    // first bucket holding everything and the rest holding nothing —
    // every `le` row then reports the same maximum, which is exactly
    // what the bound prices and the only way it can be reached.
    for (labeled.cluster_duration_buckets, 0..) |*value, index| {
        const first = index % Labeled.duration_bucket_count == 0;
        value.set(if (first) std.math.maxInt(u64) else 0);
    }
    // The widest live view either owner can produce: both u16 tables
    // saturated (the inflight bound is their sum, not a u32's), and a
    // healthy verdict — "1" — on every checked endpoint.
    var l7: [labeled_test_keys.count]u16 = @splat(std.math.maxInt(u16));
    var l4: [labeled_test_keys.count]u16 = @splat(std.math.maxInt(u16));
    const healthy: [labeled_test_keys.count]bool = @splat(true);
    const views: Labeled.LiveViews = .{
        .load = .{ .l7 = &l7, .l4 = &l4 },
        .healthy = &healthy,
    };

    const buffer = try arena_state.allocator().alloc(u8, labeled.render_bytes_max);
    const text = labeled.render(&views, buffer);
    // Every value at its type's reachable maximum fills the buffer
    // exactly: the bound is tight, not merely sufficient — the same
    // claim `Counters.render_bytes_max` proves at comptime.
    try std.testing.expectEqual(labeled.render_bytes_max, text.len);
    try std.testing.expect(std.mem.indexOf(u8, text, "18446744073709551615\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, " 131070\n") != null);
}

test "counters: labeled render drops the healthy family with nothing checked" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const endpoints = struct {
        const list = [_]io_module.Address{labeledTestAddress("127.0.0.1:1")};
    };
    const clusters = [_]config_module.Config.Cluster{
        .{ .name = "quiet", .endpoints = &endpoints.list },
    };
    const config = labeledTestConfig(&clusters);
    var labeled: Labeled = undefined;
    try labeled.init(arena_state.allocator(), &config, .init(1, 1));

    var l7 = [_]u16{0};
    var l4 = [_]u16{0};
    const healthy = [_]bool{true};
    const views: Labeled.LiveViews = .{
        .load = .{ .l7 = &l7, .l4 = &l4 },
        .healthy = &healthy,
    };
    const buffer = try arena_state.allocator().alloc(u8, labeled.render_bytes_max);
    const text = labeled.render(&views, buffer);
    // No prober, no verdicts: the whole family is absent, TYPE line and
    // all, rather than a page of constant 1s meaning "unknown".
    try std.testing.expect(std.mem.indexOf(u8, text, "endpoint_healthy") == null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_endpoint_inflight{cluster=\"quiet\"") != null);
}

test "counters: the labeled families partition their process totals" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const clusters = labeledTestClusters();
    const config = labeledTestConfig(&clusters);
    var labeled: Labeled = undefined;
    try labeled.init(arena_state.allocator(), &config, labeled_test_keys);
    var counters: Counters = .{};

    // Every witness moves both views of its total: the bare counter and
    // one labeled cell. The sums then agree, whatever the distribution.
    counters.increment("upstream_connect_failed");
    labeled.incrementEndpoint(.connect_failed, labeled_test_keys.key(0, 0));
    // A completed exchange moves three labeled views, not one: the
    // endpoint that served it, and #299's class and duration against the
    // cluster. `observeExchange` writes the last two together for exactly
    // this reason — a caller that reported half an exchange would break
    // the partition here rather than at a scrape nobody was reading.
    counters.increment("l7_responses");
    counters.increment("l7_responses");
    labeled.incrementEndpoint(.responses, labeled_test_keys.key(0, 1));
    labeled.observeExchange(0, 200, 40_000);
    labeled.incrementEndpoint(.responses, labeled_test_keys.key(1, 0));
    labeled.observeExchange(1, 503, 2_000_000_000);
    counters.increment("health_endpoint_down");
    labeled.incrementEndpoint(.health_down, labeled_test_keys.key(0, 0));
    counters.increment("l4_shed_endpoint_inflight");
    labeled.incrementCluster(.l4_shed_inflight, 0);
    labeled.reconciles(&counters);
}

test "counters: a cluster with endpoint slots labels its occupied slots, priced at the widest (#428)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var addresses = [_]io_module.Address{
        labeledTestAddress("10.0.0.1:8080"),
        config_module.free_slot_address,
        config_module.free_slot_address,
    };
    var weights = [_]u16{ 1, 0, 0 };
    var priorities = [_]u8{ 0, 0, 0 };
    var states = [_]config_module.Config.EndpointState{ .live, .free, .free };
    var slots: config_module.Config.Slots = .{
        .addresses = &addresses,
        .weights = &weights,
        .priorities = &priorities,
        .states = &states,
    };
    const clusters = [_]config_module.Config.Cluster{.{
        .name = "api",
        .endpoints = &addresses,
        .weights = &weights,
        .priorities = &priorities,
        .slots = &slots,
    }};
    const config = labeledTestConfig(&clusters);
    const keys = upstream_module.EndpointKeys.init(1, 3);

    var counting = std.testing.FailingAllocator.init(arena, .{});
    var labeled: Labeled = undefined;
    try labeled.init(counting.allocator(), &config, keys);
    try std.testing.expectEqual(Labeled.tableBytes(&config, keys), counting.allocated_bytes);

    try std.testing.expectEqualStrings(
        "{cluster=\"api\",endpoint=\"10.0.0.1:8080\"}",
        labeled.endpoint_labels[keys.key(0, 0)],
    );
    try std.testing.expectEqual(@as(usize, 0), labeled.endpoint_labels[keys.key(0, 1)].len);
    // The free slots render nothing: one endpoint row per family.
    const healthy = [_]bool{ true, true, true };
    var l4 = [_]u16{ 0, 0, 0 };
    var l7 = [_]u16{ 0, 0, 0 };
    const views: Labeled.LiveViews = .{ .healthy = &healthy, .load = .{ .l4 = &l4, .l7 = &l7 } };
    const buffer = try arena.alloc(u8, labeled.render_bytes_max);
    const text = labeled.render(&views, buffer);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, text, "endpoint_inflight{"));
}

test "counters: labeled init allocates exactly what the banner prices" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const clusters = labeledTestClusters();
    const config = labeledTestConfig(&clusters);
    var counting = std.testing.FailingAllocator.init(arena_state.allocator(), .{});
    var labeled: Labeled = undefined;
    try labeled.init(counting.allocator(), &config, labeled_test_keys);
    try std.testing.expectEqual(Labeled.tableBytes(&config, labeled_test_keys), counting.allocated_bytes);
}
