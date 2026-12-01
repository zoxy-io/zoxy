//! The L7 request scripts (§9), as data: one `Spec` per script names its
//! wire bytes and every oracle bound the client enforces — how many
//! responses a clean seed demands, the most any legal transcript can
//! contain, the exact golden status, the method context for response
//! parsing, and the closed set of statuses an adversarial seed may
//! legally see. Adding a script is adding one enum member and one table
//! entry; the compiler rejects a table with a hole, and the client's
//! comptime checks reject an entry whose bounds contradict each other.

const std = @import("std");

const zoxy = @import("zoxy");

const canon = @import("canon.zig");
const constants = zoxy.constants;
const parser = zoxy.http.parser;

const assert = std.debug.assert;
const repeat = zoxy.testing.repeat;

/// The valid shapes, the §7 reject shapes (each pinned to its exact
/// verdict on clean seeds), and the connection patterns (keep-alive
/// reuse, pipelining, silence).
pub const Script = enum(u8) {
    /// A bodyless GET; expects one canonical 200.
    get,
    /// A GET of `canon.no_content_path`, which every origin answers `204`:
    /// a head with no body and no framing field, on a connection that
    /// goes on. An origin drawn to answer at accept answers before the
    /// request is read, so a 200 is legal too, off clean seeds.
    no_content,
    /// A HEAD of `canon.head_path`, answered with the sized 200's head and
    /// no body (RFC 9110 §9.3.2).
    head,
    /// A GET of `canon.not_modified_path` naming its validator, answered
    /// `304` with no body (RFC 9110 §15.4.5); a 200 off clean seeds, as
    /// `no_content`'s.
    not_modified,
    /// A POST with a 24-byte sized body; expects one canonical 200.
    post_sized,
    /// A POST with a 6000-byte sized body: bigger than one virtual-socket
    /// push, so the body spans multiple deliveries — the excess-forward
    /// and body-pump paths race the response leg for the head buffer
    /// (§7 buffer rotation), which is where a misbehaving instant origin
    /// meets the deferred render.
    post_big,
    /// A POST with a valid chunked body; expects one canonical 200.
    post_chunked,
    /// A POST with a chunked body too big for one delivery. `post_big`'s
    /// shape without a declared length, and the only script that can
    /// reach the #236 cap's *streaming* half: a declared body is refused
    /// before a byte is pumped, so cutting one mid-stream needs a body
    /// whose size the head never states and a cap it outgrows only after
    /// the first delivery has already passed under it.
    post_chunked_big,
    /// A chunked POST whose first body byte violates chunk framing —
    /// the silent-teardown-instead-of-400 shape (§7): clean seeds
    /// demand the 400.
    post_chunked_malformed,
    /// A chunked POST that ends with a trailer section its head owes
    /// (§7): relayed verbatim, so the origin must read it exactly; 200.
    post_chunked_trailers,
    /// A chunked POST whose trailer names a header the proxy manages — a
    /// `Content-Length` after the body, the smuggling shape (§7). It
    /// arrives with the head, so clean seeds demand the 400; a later one
    /// is a teardown, and the origin never reads the field either way.
    post_chunked_trailer_managed,
    /// A bare-LF head terminator (smuggling shape); 400.
    malformed_head,
    /// A request line alone overflowing the proxy's 8 KiB head buffer;
    /// 414.
    oversize_uri,
    /// CONNECT is a §1 non-goal; 501.
    connect_method,
    /// A WebSocket handshake (#180). What it earns depends on the
    /// listener: `101` and a tunnel where the config allows the token,
    /// the unchanged `501` where it does not — so one script covers both
    /// halves of the gate, and the seeds that never enable upgrades keep
    /// proving the refusal that every config had before the feature.
    upgrade_request,
    /// Two sequential GETs on one connection: the §5 parking/checkout
    /// path — the second is sent only after the first 200 settles
    /// reusable.
    keepalive_pair,
    /// Two GETs in one send: the proxy answers the first, announces
    /// close (§7), and never serves the second.
    pipelined,
    /// Connects and sends nothing: the head-read deadline reaps it;
    /// any response byte is a violation.
    silent,
    /// Begins a head and never finishes it — a request line and one
    /// header, no terminating blank line — then holds the connection
    /// open. Earns the #247 `408`.
    ///
    /// Not `silent` with fewer bytes, and the difference is the whole
    /// reason this exists (#258). `silent` says nothing at all, so it
    /// sits on the *idle* window and is owed nothing; the #235 head
    /// budget starts at the client's first byte, so only a client
    /// mid-sentence is ever under it — and only such a client is owed a
    /// status. Before this script no seed in the sweep had a head
    /// outstanding at all: the axis was unreachable, which is why
    /// forcing every adversary seed to a one-millisecond head budget
    /// changed nothing and two defects in that budget reached 0.4.0 by
    /// way of a reader rather than the gate.
    dribbled_head,
    /// A GET whose path only reaches the routable resource after
    /// canonicalization — an encoded `..` that collapses a segment away
    /// (`/deep/%2e%2e/sim` → `/sim`). It must route and forward exactly as
    /// `/sim` would; the origin's canonical oracle catches a raw-path
    /// forward, and a router matching raw bytes would route it elsewhere.
    confusion,
    /// A `TRACE` with a hop budget (#240). §7 answers it `501` and never
    /// forwards it, whatever the budget says — the refusal precedes
    /// routing, so the origin must never see one.
    trace_method,
    /// An `OPTIONS` whose `Max-Forwards` is already zero (#240). RFC 9110
    /// §7.6.2 makes this proxy the final recipient: it answers `200` with
    /// an `Allow` describing itself, and no origin is dialed.
    options_final,
    /// An `OPTIONS` with a budget left to spend (#240). It routes and
    /// forwards like any other request, except that the header the origin
    /// reads is this hop's decrement rather than the client's value — the
    /// origin's own oracle is what checks that.
    options_hop,
    /// A GET whose request line is absolute-form (#233), beside a `Host`
    /// naming somewhere else. RFC 9112 §3.2.2 has the authority win, so
    /// this must route, forward and log exactly as `get` does — the
    /// request the origin sees is `get`'s, byte for byte. What proves it
    /// is the origin's own oracle: it refuses any forwarded head still
    /// in absolute-form, and any carrying the overridden Host.
    absolute_form,
    /// A GET under `/reject`: a §7 filter rejects it with 403 before any
    /// resource is acquired or origin dialed. The golden outcome is exactly
    /// that 403, and the origin must never see the request.
    filter_reject,
    /// A GET under `/policy`: the listener's #417 request policy rejects
    /// it with 403 ahead of the filters, before any resource is acquired
    /// or origin dialed. The golden outcome is exactly that 403 — the
    /// configured page and all, since the policy answers with the filter
    /// reject's own static set — and the origin must never see it.
    policy_reject,
    /// A GET of `/guarded/deny`: it routes to the guarded route, whose own
    /// #417 policy answers it with its own 403 page (#431) — after the
    /// route is chosen, before the request takes a relay buffer or an
    /// upstream slot. The golden outcome is that 403, and the origin must
    /// never see the request.
    route_policy_reject,
    /// A GET under `/consult`: the listener's consulting policy (#437)
    /// asks the http cluster before it decides, parking the request on
    /// its own leg; answered `200` it hands the request on to that same
    /// cluster. It fails open, so a consult the adversary breaks lets the
    /// request on as well: every outcome is `get`'s.
    consult_get,
    /// A GET under `/redirect`: a §7 filter answers 301 with a Location
    /// composed from the request's own host and path (#176), before any
    /// resource is acquired or origin dialed — `filter_reject`'s shape
    /// with the one response this proxy renders per request instead of
    /// serving from static memory.
    filter_redirect,
    /// A GET under `/respond`: a §7 filter answers `200` from a
    /// configured body (#159) — this proxy as the origin. Timed like
    /// `filter_reject`: answered before any post-parse resource is
    /// acquired or origin dialed. The client demands the exact body,
    /// and — because a configured page is a static — that it carries
    /// *neither* response-side stamp, which is how the sweep proves
    /// from outside that a page bypasses the response render.
    filter_respond,
    /// A GET under `/handled`: a build's handler answers it (#434) from
    /// its own code — this proxy as the origin, as `filter_respond` is,
    /// with a body the handler writes. Neither response-side stamp.
    handler_get,
    /// A POST under `/handled` with a declared body, which the handler
    /// reads whole and echoes after its own line.
    handler_post,
    /// A POST under `/handled` declaring a body no head buffer holds: the
    /// route refuses it with `413` before the handler runs.
    handler_post_big,
    /// A GET under `/allow`: a §7 `allow` rule stops the filter walk
    /// before the 403 written beneath it (#331), so the request routes
    /// and the origin answers it like any other. The golden outcome is
    /// a plain GET's 200 — which is exactly the point: an allow that
    /// failed to stop the walk would answer 403 here, and a reject that
    /// leaked past one would too.
    filter_allow,
    /// A GET under `/edit`: a §7 filter adds a header to the forwarded
    /// request. It routes and succeeds (200); the origin's §7 oracle proves
    /// the edited head still forwards canonical.
    filter_edit,
    /// A GET under `/rewrite`: a §7 filter rewrites the forwarded path to
    /// `/sim`. It routes on the original path and succeeds (200); the
    /// origin sees a canonical rewritten path, never `//`-merged.
    filter_rewrite,
    /// A GET carrying an inbound `X-Forwarded-For` chain, spread over two
    /// header lines of which the second is already a chain itself (§7).
    /// The listener's drawn mode decides what the origin sees: `append`
    /// joins all three hops ahead of the peer it observed, `replace`
    /// discards them, and forwarding off passes both lines through
    /// untouched. Without a script sending one, `append` and `replace`
    /// render identical bytes and drawing the mode proves nothing about
    /// either — the join and the render's suppression of inbound copies
    /// are reachable only from here.
    forwarded_inbound,
    /// The same shape with a chain past `forwarded_chain_bytes_max`,
    /// which an `append` listener must drop *whole* rather than truncate
    /// (§7). Only seeds that drew `append` reach the rung, and
    /// `forwarded_chain_dropped` witnesses it.
    forwarded_oversize,
    /// A GET carrying the pinned #178 tag of the one http endpoint. On
    /// a sticky seed it is *followed* — the client oracle demands the
    /// response carry no re-stamp, the idempotence half — and
    /// `l7_sticky_followed` fires. On any other seed the cookie is
    /// inert bytes the origin sees verbatim.
    sticky_follow,
    /// A GET carrying a well-formed tag (the minted grammar) that names
    /// no endpoint of any cluster. Served like any GET; on a sticky
    /// seed the response must re-announce (`l7_sticky_repicked`) — the
    /// forged-cookie / shrunk-config shape.
    sticky_repick,
};

/// Everything the client's oracles need to know about one script. The
/// bounds encode §9's tiering: `allowed_statuses` is the adversarial
/// prefix oracle's set, `golden_status`/`expected_responses` the clean
/// seeds' exact demand, `transcript_cap` the walker's surplus bound.
pub const Spec = struct {
    /// The wire bytes sent on connect (empty only for `silent`).
    request: []const u8,
    /// Complete responses a clean seed's exact transcript contains.
    expected_responses: u8,
    /// The most complete responses ANY legal transcript can contain —
    /// one more than `expected_responses` only where adversarial
    /// delivery can legally produce a surplus (see `pipelined`).
    transcript_cap: u8,
    /// The exact status every response of a clean seed must carry.
    /// 0 only when `expected_responses` is 0 (the value is never read).
    golden_status: u16,
    /// The method context for response parsing (HEAD-shaped body rules).
    method: parser.Method,
    /// Statuses a complete response may legally carry under the
    /// adversary. Empty means any complete response is a violation.
    allowed_statuses: []const u16,
    /// Application-data payloads this script puts on the wire, where
    /// that differs from `expected_responses`. Null means the two are
    /// equal, which is true of every script that *finishes* what it
    /// starts: one request earns one answer.
    ///
    /// `dribbled_head` is why the override exists (#258). It sends a
    /// payload and is owed nothing, so the terminating oracle's "what
    /// went out cannot exceed what the spec describes" check needs to
    /// be told about the request rather than about the answer — the two
    /// having always coincided is what let one number stand for both.
    payloads_sent: ?u8 = null,
    /// Append a second GET once the first response settles reusable —
    /// the §5 parked-connection checkout under schedule fuzz. Such a
    /// script degrades to a single-exchange transcript when its first
    /// response refuses reuse.
    second_request_when_reusable: bool = false,
    /// Clean seeds demand the first response announces close (§7) —
    /// the pipelined shape: the proxy serves the first request and
    /// refuses to look at the second.
    golden_first_announces_close: bool = false,
    /// This script's 200 is this proxy's own answer rather than an
    /// origin's, and carries no body at all (#240): the final-recipient
    /// `OPTIONS`. Like a #159 page it crosses neither response-side
    /// render, but unlike one it has no configured body to demand — so
    /// the two flags are separate, and a script claiming both would be
    /// claiming a bodiless response with a body.
    answered_here: bool = false,
    /// This script's 200 is answered from a configured page (#159) rather
    /// than proxied, so it crosses neither response-side render — no #175
    /// stamp, no #178 cookie — and its body is the page's, byte for byte.
    /// A property of the request's path, which only the table knows: 403
    /// pages are blanket by status, but a 200 from memory is
    /// indistinguishable from a proxied one without this.
    respond_page: bool = false,
    /// This script's 200 is a build's handler's answer (#434), and this
    /// is its body, byte for byte: like a #159 page it crosses neither
    /// response-side render, but its bytes are written per request.
    handler_body: ?[]const u8 = null,
    /// The request already names an endpoint in the #178 grammar, so its
    /// proxied 200 owes *no* re-stamp — idempotence is the contract.
    /// Every other routed request is assigned or repicked and owes the
    /// pinned cookie.
    sticky_request_pinned: bool = false,
    /// This script sends a request body, so the #236 cap can refuse it
    /// where a listener draws one. Stated rather than sniffed out of the
    /// request bytes: the property decides which oracle the script is
    /// entitled to, and a table that inferred it would let a bodyless
    /// script widen its own legal set by accident.
    carries_body: bool = false,
    /// This script routes to an origin and its 200 is the canonical body
    /// with the standard stamps — nothing about the response tells it
    /// apart from a plain `get`'s. That is what lets the terminating
    /// population (#215) follow one with a second request and judge the
    /// pair by a single spec; a script whose response is a static, a
    /// redirect, a rejection or an un-stamped 200 cannot be paired that
    /// way, because one spec cannot describe both halves. Held to its
    /// meaning by the comptime block below rather than trusted.
    routed_canonical: bool = false,

    /// How many application-data payloads this script puts on the wire.
    /// The same number as `expected_responses` unless a script overrides
    /// it, which only one does — see `payloads_sent`.
    pub fn payloadsSent(entry: Spec) u8 {
        return entry.payloads_sent orelse entry.expected_responses;
    }
};

const post_body = "request-body-24-bytes-ab";
/// The #140 trace header, on the two scripts that carry one: enough for
/// the access-log verifier to see captured values under every schedule
/// the adversary produces. The scripts that omit it are not an
/// absent-case oracle — one canonical value is shared by every sender,
/// so a stale capture bleeding it into a line that should carry none is
/// indistinguishable from a fresh one here. That regression is the
/// directed tests' (`http_proxy_test.zig` chains two connections
/// through one pool slot); what the sweep adds is that no *other* value
/// can ever appear.
const trace_line = canon.log_request_header ++ ": " ++ canon.log_request_value ++ "\r\n";
pub const get_request = "GET /sim HTTP/1.1\r\nHost: sim\r\n" ++ trace_line ++ "\r\n";
/// The same request with an explicit close, for a caller that has no
/// script driving it and needs the exchange to end the connection: the
/// §4 terminating population sends one request and is done, so a
/// kept-alive connection would leave it waiting on a peer with nothing
/// left to say.
pub const get_request_close = "GET /sim HTTP/1.1\r\nHost: sim\r\nConnection: close\r\n" ++
    trace_line ++ "\r\n";
/// The #233 absolute-form spelling of `get_request`: the same resource,
/// named the way a client with `http.proxyHost` set names it, with a
/// `Host` that disagrees. Once the split and the override are right,
/// what the proxy forwards is `get_request` — the comptime block below
/// pins the two halves the render assembles it from, so an edit to
/// either spelling has to keep them in step.
pub const absolute_form_request = "GET http://sim/sim HTTP/1.1\r\n" ++
    "Host: " ++ canon.overridden_host ++ "\r\n" ++ trace_line ++ "\r\n";
comptime {
    // The authority names the same host the origin-form script sends, so
    // the two route identically and any difference the sweep sees comes
    // from the form alone.
    assert(std.mem.indexOf(u8, absolute_form_request, "http://sim/sim") != null);
    assert(std.mem.indexOf(u8, get_request, "Host: " ++ canon.script_host ++ "\r\n") != null);
    // And the Host it carries is the one no origin may ever see.
    assert(std.mem.indexOf(u8, absolute_form_request, canon.overridden_host) != null);
}

/// A keep-alive POST for the same caller (#204): the request-body leg,
/// which a GET cannot reach, on a connection the exchange leaves open so
/// a second request can follow it. Byte-identical to `post_sized`'s
/// request, so the origin's §7 oracle judges it by the rule it already
/// has rather than by a second spelling of the same thing.
pub const post_request = "POST /sim HTTP/1.1\r\nHost: sim\r\n" ++ trace_line ++
    "Content-Length: 24\r\n\r\n" ++ post_body;
/// Deterministic 6000-byte body for `post_big`, cycled so the
/// origin-side §7 oracle can spot any reordering.
const big_body = blk: {
    @setEvalBranchQuota(30_000);
    var bytes: [6000]u8 = undefined;
    for (&bytes, 0..) |*byte, index| {
        byte.* = 'a' + @as(u8, @intCast(index % 26));
    }
    const frozen = bytes;
    break :blk frozen;
};
/// `post_chunked_big`'s payload — `big_body`'s bytes, so the two scripts
/// differ in their *framing* alone and any difference the sweep sees
/// comes from the declared length rather than the size. Public because
/// the harness sizes the #236 cap against it, and that relation is
/// asserted where both halves are visible rather than guessed at from
/// either side.
pub const chunked_big_body_bytes: u32 = big_body.len;

/// That payload in one chunk, framed so the head states no length at all.
const big_chunked_wire = std.fmt.comptimePrint("{x}\r\n", .{big_body.len}) ++
    big_body ++ "\r\n0\r\n\r\n";

comptime {
    assert(post_body.len == 24);
    assert(big_body.len == 6000);
}

/// The two `X-Forwarded-For` lines `forwarded_inbound` sends — the second
/// already comma-joined, so the §7 join is exercised both across lines
/// and within one. The head is built from these rather than from a second
/// copy of the same bytes, so the bound asserted below is a check on what
/// is actually sent instead of one that would keep passing after an edit.
const forwarded_inbound_lines = [_][]const u8{ "1.1.1.1", "2.2.2.2, 3.3.3.3" };

/// Every hop a script claims in its own `X-Forwarded-For`: what the origin
/// may read in a chain besides the client the proxy observed (§7).
pub const forwarded_hops = [_][]const u8{ "1.1.1.1", "2.2.2.2", "3.3.3.3", "10.11.12.13" };

/// An inbound chain small enough that every mode carries it whole.
const forwarded_inbound_head = "GET /sim HTTP/1.1\r\nHost: sim\r\n" ++
    "X-Forwarded-For: " ++ forwarded_inbound_lines[0] ++ "\r\n" ++
    "X-Forwarded-For: " ++ forwarded_inbound_lines[1] ++ "\r\n\r\n";

/// One line of the oversize chain: hops enough to reach three quarters of
/// the §7 chain bound, so a single line fits and two cannot. Built from
/// the constant rather than a literal, so raising the bound keeps the
/// script oversize instead of silently making it a second `get`.
const forwarded_oversize_line = blk: {
    const hop = forwarded_hops[3];
    const target = @divFloor(@as(usize, constants.forwarded_chain_bytes_max) * 3, 4);
    var chain: []const u8 = hop;
    while (chain.len + 2 + hop.len <= target) chain = chain ++ ", " ++ hop;
    const frozen = chain;
    break :blk frozen;
};

const forwarded_oversize_head = "GET /sim HTTP/1.1\r\nHost: sim\r\n" ++
    "X-Forwarded-For: " ++ forwarded_oversize_line ++ "\r\n" ++
    "X-Forwarded-For: " ++ forwarded_oversize_line ++ "\r\n\r\n";

comptime {
    // The inbound chain fits, so no mode drops it — this script proves
    // the join, never the bound. Joined as `appendInboundChain` joins it:
    // the lines in order, separated by ", ".
    assert(forwarded_inbound_lines[0].len + 2 + forwarded_inbound_lines[1].len <=
        constants.forwarded_chain_bytes_max);
    // One oversize line fits the bound and two cannot, so the drop is
    // reached only after the first line has already been joined — the
    // accumulating path, not a single header oversize on its own.
    assert(forwarded_oversize_line.len <= constants.forwarded_chain_bytes_max);
    assert(2 * forwarded_oversize_line.len + 2 > constants.forwarded_chain_bytes_max);
    // Both heads must reach the origin as heads, not as 414/431 verdicts:
    // the proxy's own cap is the ceiling either way.
    assert(forwarded_inbound_head.len < constants.head_buffer_bytes_default);
    assert(forwarded_oversize_head.len < constants.head_buffer_bytes_default);
}

/// Valid requests meet the canonical 200, the §8 rungs (503), an
/// upstream the adversary killed (502), or the §8 request-deadline
/// verdict (504) — a mute or stalled origin (adversarial delivery can
/// stall any of them) earns the 504 once the deadline expires with no
/// response byte sent. Clean seeds pin the origin to `sized` and never
/// stall, so `golden_status` still demands exact outcomes there.
const statuses_routed: []const u16 = &.{ 200, 408, 502, 503, 504 };
/// The routed set plus the #236 body cap's `413`, for the scripts that
/// carry a body. Only an adversarial seed draws a cap — a clean seed's
/// script asked for a `200` and a refusal is not it — so the golden
/// outcome is unchanged and this only widens what a cut seed may legally
/// show.
const statuses_routed_body: []const u16 = &.{ 200, 408, 413, 502, 503, 504 };
/// The head routes and forwards before its body is validated, so several
/// outcomes can precede the 400: the §8 rungs, a killed dial, and — the
/// subtlety — an early origin response. An instant origin answers 200
/// before the proxy ever pumps the malformed body (which it then
/// contains, never forwarding it: the origin's §7 oracle still holds).
const statuses_body_reject: []const u16 = &.{ 400, 200, 408, 502, 503, 504 };
/// The same, plus the #236 body cap's `413`, for a script whose refusal
/// lies past whole body bytes: a cap drawn under them is met first. A
/// framing violation in the first body byte is refused before any byte is
/// counted, so `post_chunked_malformed` keeps the set without it.
const statuses_body_reject_capped: []const u16 = &.{ 400, 200, 408, 413, 502, 503, 504 };

const specs = std.enums.EnumArray(Script, Spec).init(.{
    .get = .{
        .request = get_request,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    .no_content = .{
        .request = "GET " ++ canon.no_content_path ++ " HTTP/1.1\r\nHost: sim\r\n" ++ trace_line ++ "\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 204,
        .method = .get,
        .allowed_statuses = &.{ 200, 204, 408, 502, 503, 504 },
    },
    .head = .{
        .request = "HEAD " ++ canon.head_path ++ " HTTP/1.1\r\nHost: sim\r\n" ++ trace_line ++ "\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .head,
        .allowed_statuses = statuses_routed,
    },
    .not_modified = .{
        .request = "GET " ++ canon.not_modified_path ++ " HTTP/1.1\r\nHost: sim\r\n" ++
            "If-None-Match: " ++ canon.not_modified_etag ++ "\r\n" ++ trace_line ++ "\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 304,
        .method = .get,
        .allowed_statuses = &.{ 200, 304, 408, 502, 503, 504 },
    },
    .post_sized = .{
        .request = post_request,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .post,
        .allowed_statuses = statuses_routed_body,
        .carries_body = true,
        .routed_canonical = true,
    },
    .post_big = .{
        .request = "POST /big HTTP/1.1\r\nHost: sim\r\n" ++
            "Content-Length: 6000\r\n\r\n" ++ big_body,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .post,
        .allowed_statuses = statuses_routed_body,
        .carries_body = true,
        .routed_canonical = true,
    },
    .post_chunked = .{
        .request = "POST /sim HTTP/1.1\r\nHost: sim\r\n" ++
            "Transfer-Encoding: chunked\r\n\r\n" ++ "8\r\nabcdefgh\r\n0\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .post,
        .allowed_statuses = statuses_routed_body,
        .carries_body = true,
        .routed_canonical = true,
    },
    .post_chunked_big = .{
        // No declared length, so nothing about this request is refusable
        // before the body is pumped — which is what makes it the one
        // script that can reach the #236 cap's streaming half.
        .request = "POST /sim HTTP/1.1\r\nHost: sim\r\n" ++
            "Transfer-Encoding: chunked\r\n\r\n" ++ big_chunked_wire,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .post,
        .allowed_statuses = statuses_routed_body,
        .carries_body = true,
        .routed_canonical = true,
    },
    .post_chunked_trailers = .{
        .request = "POST /sim HTTP/1.1\r\nHost: sim\r\n" ++
            "Transfer-Encoding: chunked\r\n" ++
            canon.request_trailer_owed_header ++ ": 1\r\n\r\n" ++
            "8\r\nabcdefgh\r\n0\r\n" ++ canon.request_trailer_section,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .post,
        .allowed_statuses = statuses_routed_body,
        .carries_body = true,
        .routed_canonical = true,
    },
    .post_chunked_trailer_managed = .{
        // Owes no trailer, so the origin's oracle fails the seed if the
        // managed field is ever forwarded. Its eight body octets come
        // before the managed field, so a body cap under them is met first
        // (seed 11656: a 413 where the field would have earned a 400).
        .request = "POST /sim HTTP/1.1\r\nHost: sim\r\n" ++
            "Transfer-Encoding: chunked\r\n\r\n" ++
            "8\r\nabcdefgh\r\n0\r\nContent-Length: 8\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 400,
        .method = .post,
        .allowed_statuses = statuses_body_reject_capped,
    },
    .post_chunked_malformed = .{
        // "Z" is no chunk-size digit: the framing violation is in the
        // first body byte, coalesced with the head.
        .request = "POST /sim HTTP/1.1\r\nHost: sim\r\n" ++
            "Transfer-Encoding: chunked\r\n\r\nZ",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 400,
        .method = .post,
        .allowed_statuses = statuses_body_reject,
    },
    .malformed_head = .{
        // A bare LF terminating the request line (§7 smuggling shape).
        // The parse verdict precedes routing, so no post-parse rung or
        // dial failure can precede the 400 — but the §5 head ring gates
        // the read *before* the parse, so its 503 can.
        .request = "GET /sim HTTP/1.1\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 400,
        .method = .get,
        .allowed_statuses = &.{ 400, 408, 503 },
    },
    .oversize_uri = .{
        // The request line alone must overflow the proxy's 8 KiB head
        // buffer with no newline in sight: 414, not 431. The §5 head
        // ring gates the read before any byte accumulates, so its 503
        // can precede the verdict.
        .request = "GET /" ++ repeat("a", 8500) ++ " HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 414,
        .method = .get,
        .allowed_statuses = &.{ 414, 408, 503 },
    },
    .connect_method = .{
        // The 501 verdict precedes routing. The method context maps to
        // GET: the parser refuses to represent a CONNECT response (the
        // proxy rejects the method before dialing), and the 501 static
        // carries no body either way.
        .request = "CONNECT origin:443 HTTP/1.1\r\nHost: origin\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 501,
        .method = .get,
        // Only the §5 head ring's 503 precedes the parse the 501 rides on.
        .allowed_statuses = &.{ 501, 408, 503 },
    },
    .upgrade_request = .{
        .request = "GET /ws HTTP/1.1\r\nHost: origin\r\n" ++
            "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        // The allowed answer, which a seed that enables upgrades demands.
        // A seed that does not is held to `501` instead — the client
        // carries that fact, because it is the *listener's* config and
        // not the script's (`Client.upgrades`).
        .golden_status = 101,
        .method = .get,
        // 101 where carried, 501 where the token is not allowed, 503
        // where the tunnel pool or a pool before it had nothing left —
        // and 502/504 because a handshake is forwarded like any request
        // and meets the same origin fates on the way.
        //
        // 200 because an origin may *decline*, which is legal and which
        // the adversary reaches through the instant modes: those answer
        // at accept, before reading, so they refuse an upgrade they never
        // saw. A clean seed's origin always reads first and always
        // answers `101`, which is why the golden above can still be
        // exact.
        .allowed_statuses = &.{ 101, 200, 408, 501, 502, 503, 504 },
    },
    .keepalive_pair = .{
        // The second GET is appended at run time, only after the first
        // 200 settles reusable.
        .request = get_request,
        .expected_responses = 2,
        .transcript_cap = 2,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .second_request_when_reusable = true,
    },
    .pipelined = .{
        // The cap admits one more than the clean expectation: when
        // adversarial fragmentation lands exactly on the request
        // boundary, the proxy never observes the pipelined bytes and
        // legally serves both requests as plain keep-alive. The clean
        // tier still pins pipelined to exactly one (detection is
        // deterministic there).
        .request = get_request ++ get_request,
        .expected_responses = 1,
        .transcript_cap = 2,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .golden_first_announces_close = true,
    },
    .silent = .{
        // Never produces a response; the zero-response transcript makes
        // the golden status unread.
        .request = "",
        .expected_responses = 0,
        .transcript_cap = 0,
        .golden_status = 0,
        .method = .get,
        .allowed_statuses = &.{},
    },
    .dribbled_head = .{
        // A request line and one header, and deliberately no terminating
        // blank line: the parser returns Incomplete and the proxy waits
        // under the head budget rather than the idle window. The client
        // sends exactly this and never sends more, so what ends the
        // connection is always a deadline of the proxy's.
        //
        // Zero responses today, and that is a claim about behaviour
        // rather than a shrug: a head-read timeout tears down silently
        // (#247). Should this proxy ever learn to answer `408`, this is
        // the spec that fails and has to be told about it.
        .request = "GET /sim HTTP/1.1\r\nHost: sim\r\n",
        // One, and it is the point: the head-read budget answers `408`
        // rather than resetting (#247). This entry read zero until that
        // landed, with a note saying it would have to be told — and it
        // was, by seed 796, which is the spec doing its job rather than
        // the change being caught late.
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 408,
        .method = .get,
        // `503` remains legal beside it: the *first byte* of a partial
        // head meets §8's head-buffer rung, which answers before the
        // parse and so before any budget is installed. That is the whole
        // difference from `silent`, which sends no byte and meets no rung
        // at all — and it is why this script has two legal answers where
        // most have one.
        .allowed_statuses = &.{ 408, 503 },
    },
    .confusion = .{
        // Canonicalizes to /sim (the `/deep` segment is popped by the
        // decoded `..`), so it routes and forwards as /sim.
        .request = "GET /deep/%2e%2e/sim HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    .trace_method = .{
        // The 501 verdict precedes routing, like CONNECT's. The method
        // context maps to GET: the refusal carries no body either way.
        .request = "TRACE /sim HTTP/1.1\r\nHost: sim\r\nMax-Forwards: " ++
            canon.max_forwards_sent ++ "\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 501,
        .method = .get,
        // Only the §5 head ring's 503 precedes the parse the 501 rides on.
        .allowed_statuses = &.{ 501, 408, 503 },
    },
    .options_final = .{
        // Answered here, so the only rung that can precede it is the head
        // ring's — nothing past the parse is ever acquired.
        .request = "OPTIONS * HTTP/1.1\r\nHost: sim\r\nMax-Forwards: 0\r\n" ++
            trace_line ++ "\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .options,
        .allowed_statuses = &.{ 200, 408, 503 },
        // A `200` from this proxy's own memory, not from an origin: it
        // crosses neither response-side render, and carries no body.
        .answered_here = true,
    },
    .options_hop = .{
        .request = "OPTIONS /sim HTTP/1.1\r\nHost: sim\r\nMax-Forwards: " ++
            canon.max_forwards_sent ++ "\r\n" ++ trace_line ++ "\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .options,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    .absolute_form = .{
        // Absolute-form, so what routes is the request line's authority
        // rather than the Host beside it (#233). Indistinguishable from
        // `get` from here on: same route, same forwarded head, same 200.
        .request = absolute_form_request,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    // §7 filter scripts: a distinct path per action so the listener's
    // rules fire only for these, never the others.
    .filter_reject = .{
        // A reject is answered before any post-parse resource is
        // acquired or origin dialed, so no such rung or dial failure can
        // precede it — but the request must first be *read*, and the §5
        // head ring gates that: its 503 is the one verdict that can
        // arrive instead.
        .request = "GET /reject HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 403,
        .method = .get,
        .allowed_statuses = &.{ 403, 408, 503 },
    },
    .policy_reject = .{
        // `filter_reject`'s timing exactly: the policy runs before the
        // filters, so the §5 head ring's 503 is again the one verdict
        // that can arrive instead.
        .request = "GET " ++ canon.policy_prefix ++ " HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 403,
        .method = .get,
        .allowed_statuses = &.{ 403, 408, 503 },
    },
    .route_policy_reject = .{
        // Answered after routing and before the first post-parse
        // resource, so the §5 head ring's 503 is still the one verdict
        // that can arrive instead: no rung sits between the two.
        .request = "GET " ++ canon.route_policy_path ++ " HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 403,
        .method = .get,
        .allowed_statuses = &.{ 403, 408, 503 },
    },
    .consult_get = .{
        // `get`'s outcomes, reached through a consult: answered, refused
        // by its failing open, or timed out under the request's deadline.
        .request = "GET " ++ canon.consult_prefix ++ " HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    .filter_redirect = .{
        // `filter_reject`'s timing exactly — answered before any
        // post-parse resource — so the same one preemption applies: the
        // §5 head ring's 503. The 301's Location is asserted by the
        // client's own walk (#176), composed from this request's host
        // and path.
        .request = "GET /redirect HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 301,
        .method = .get,
        .allowed_statuses = &.{ 301, 408, 503 },
    },
    .handler_get = .{
        // `filter_respond`'s timing: answered after routing and before any
        // post-parse resource, so the §5 head ring's 503 is the one
        // verdict that can arrive instead.
        .request = "GET " ++ canon.handler_prefix ++ " HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = &.{ 200, 408, 503 },
        .handler_body = canon.handler_get_body,
    },
    .handler_post = .{
        // As `handler_get`, and its body can draw the #236 cap's 413, or
        // meet the head budget's 408 when the adversary holds it back.
        .request = "POST " ++ canon.handler_prefix ++ " HTTP/1.1\r\nHost: sim\r\n" ++
            std.fmt.comptimePrint("Content-Length: {d}\r\n\r\n", .{canon.handler_post_payload.len}) ++
            canon.handler_post_payload,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .post,
        .allowed_statuses = &.{ 200, 408, 413, 503 },
        .handler_body = canon.handler_post_body,
        .carries_body = true,
    },
    .handler_post_big = .{
        // Two MiB declared, past the widest head buffer: refused on its
        // head alone, the body never sent.
        .request = "POST " ++ canon.handler_prefix ++ " HTTP/1.1\r\nHost: sim\r\n" ++
            "Content-Length: 2097152\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 413,
        .method = .post,
        .allowed_statuses = &.{ 408, 413, 503 },
        .carries_body = true,
    },
    .filter_respond = .{
        // `filter_reject`'s timing exactly — the answer precedes every
        // post-parse resource — so the §5 head ring's 503 is again the
        // one verdict that can arrive instead.
        .request = "GET /respond HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = &.{ 200, 408, 503 },
        .respond_page = true,
    },
    .filter_allow = .{
        // Routes and forwards like a plain GET — the allow answers
        // nothing — so the §8 rungs and a killed dial can precede the
        // 200, and 403 is *not* in the legal set: the reject beneath the
        // allow is unreachable for this target, under every schedule.
        .request = "GET /allow HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    .filter_edit = .{
        // Routes and forwards like a plain GET, so the §8 rungs and a
        // killed dial can precede the 200.
        .request = "GET /edit HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    .filter_rewrite = .{
        .request = "GET /rewrite HTTP/1.1\r\nHost: sim\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    // §7 client-address forwarding: both route and forward like a plain
    // GET, so the §8 rungs and a killed dial can precede the 200. What
    // they change is what the *origin* is told, which the client cannot
    // see. What they buy is reach, not verdicts: the assembly runs under
    // the adversarial schedule, and the origin's oracle holds it to a
    // head that parses. Which hops survived and in what order is pinned
    // by the directed tests in src/http_proxy_test.zig, not here — a join
    // bug that stayed well-formed would pass this seed and fail those.
    .forwarded_inbound = .{
        .request = forwarded_inbound_head,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    .forwarded_oversize = .{
        .request = forwarded_oversize_head,
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
    // #178: both route and forward like a plain GET, so the §8 rungs and
    // a killed dial can precede the 200. What they change is the sticky
    // verdict, which the client's stamp oracle reads off every response
    // head — and on non-sticky seeds they degrade to `get` with inert
    // cookie bytes, which is itself worth sweeping (a cookie must never
    // do anything on a cluster that is not keyed on it).
    .sticky_follow = .{
        .request = "GET /sim HTTP/1.1\r\nHost: sim\r\n" ++
            "Cookie: " ++ canon.sticky_cookie_name ++ "=" ++ canon.sticky_tag ++ "\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .sticky_request_pinned = true,
    },
    .sticky_repick = .{
        .request = "GET /sim HTTP/1.1\r\nHost: sim\r\n" ++
            "Cookie: " ++ canon.sticky_cookie_name ++ "=ffffffffffffffff\r\n\r\n",
        .expected_responses = 1,
        .transcript_cap = 1,
        .golden_status = 200,
        .method = .get,
        .allowed_statuses = statuses_routed,
        .routed_canonical = true,
    },
});

/// The §4 terminating population's transcript when its drawn script is
/// `routed_canonical` (#215): that script's request, then `get`'s with an
/// explicit close on the same connection, described so the plaintext
/// response oracle can judge both responses. Each is a 200 judged as a
/// plain GET's, so what comes back owes exactly what a plaintext
/// client's would.
///
/// A `Spec` and not a `Script`, deliberately: the plaintext population
/// draws its script with `enumValue`, so a member added for a population
/// that never draws would re-roll every seed's script and take the §9
/// census margins with it.
///
/// `request` is never sent: the session sends its drawn script's bytes
/// and then the close-GET, and a `Spec` must name one. `method` reaches
/// the parser only as the HEAD-shaped body rule, which every
/// `routed_canonical` script's method shares, so one context is right
/// for both responses.
pub const terminating_pair: Spec = .{
    .request = post_request,
    .expected_responses = 2,
    .transcript_cap = 2,
    .golden_status = 200,
    .method = .post,
    .allowed_statuses = statuses_routed,
};

comptime {
    // What `method` stands for is held where `routed_canonical` is: no
    // script this spec judges is a HEAD (the block over `specs` below).
    assert(terminating_pair.method != .head);
    assert(terminating_pair.expected_responses == terminating_pair.transcript_cap);
    assert(!terminating_pair.respond_page);
    assert(!terminating_pair.sticky_request_pinned);
}

/// What the §4 terminating population may draw (#215). Every script but
/// two: this client sends the drawn request over a terminated listener,
/// so the filter, redirect, static, rejection and sticky paths finally
/// ride the transform instead of only the plaintext listener.
///
/// `silent` is out because it sends nothing — a session with no request
/// completes no exchange, never closes, and would test only the
/// scenario-end reaper the L4 population already exercises.
///
/// `keepalive_pair` is out because its second request is a *runtime*
/// decision: the plaintext client sends it only once the first response
/// settles reusable, read off its own walk. The terminating client's
/// follow-up is unconditional, so drawing that script would send a second
/// request into a connection the first response may have closed. The
/// turnaround it exists for is covered anyway — every `routed_canonical`
/// draw takes a follow-up.
pub const terminating_scripts = [_]Script{
    .get,
    .no_content,
    .not_modified,
    .post_sized,
    .post_big,
    .post_chunked,
    .post_chunked_big,
    .post_chunked_malformed,
    .post_chunked_trailers,
    .post_chunked_trailer_managed,
    .malformed_head,
    .oversize_uri,
    .connect_method,
    .pipelined,
    .confusion,
    .trace_method,
    .options_final,
    .options_hop,
    .absolute_form,
    .filter_reject,
    .policy_reject,
    .route_policy_reject,
    .consult_get,
    .filter_redirect,
    .filter_respond,
    .handler_get,
    .handler_post,
    .handler_post_big,
    .filter_allow,
    .filter_edit,
    .filter_rewrite,
    .forwarded_inbound,
    .forwarded_oversize,
    .sticky_follow,
    .sticky_repick,
    // Drawn here deliberately, where `silent` is not (#258). The two
    // 0.4.0 defects were both about *where* the head budget is
    // installed, and one of them was that the terminating arm installed
    // it somewhere else — so a slowloris that only ever ran plaintext
    // would miss the half that was actually broken. Unlike `silent` this
    // one sends bytes, so the session it opens is a real one that the
    // proxy's own deadline ends.
    .dribbled_head,
};

comptime {
    // Every script is either drawable there or one of the three named
    // exceptions, so a script added to the table cannot quietly skip the
    // terminating population — someone has to decide which it is.
    //
    // `upgrade_request` is excepted because the terminating listener
    // allows no upgrade token, so drawing it there could only ever prove
    // the `501` a second time. Both halves of that gate are already
    // covered on the plaintext listener, which is the one the #180 draw
    // configures — and an upgrade over a terminated connection is its
    // own feature, not this script run through a different socket.
    //
    // `head` is excepted because the TLS test client frames an answer by
    // its own headers, and a HEAD's answer declares a length with no body
    // behind it: the client refuses a scripted HEAD rather than mis-frame
    // whatever follows. The plaintext and HTTP/2 and HTTP/3 clients ask
    // it.

    // Quadratic in the table, which grows: the quota follows it.
    @setEvalBranchQuota(4 * std.enums.values(Script).len * terminating_scripts.len);
    for (std.enums.values(Script)) |script| {
        const excepted = script == .silent or script == .keepalive_pair or
            script == .upgrade_request or script == .head;
        var drawable = false;
        for (terminating_scripts) |candidate| {
            if (candidate == script) drawable = true;
        }
        assert(drawable != excepted);
    }
}

pub fn spec(script: Script) Spec {
    return specs.get(script);
}

comptime {
    // Per-entry consistency: the clean demand can never exceed the legal
    // cap, an empty request implies a zero-response transcript, a golden
    // status of 0 is exactly the no-response case, and every golden
    // status is a member of its own adversarial set (clean outcomes are
    // legal outcomes).
    for (std.enums.values(Script)) |script| {
        const entry = specs.get(script);
        assert(entry.expected_responses <= entry.transcript_cap);
        assert(entry.transcript_cap <= entry.expected_responses + 1);
        if (entry.request.len == 0) assert(entry.expected_responses == 0);
        if (entry.golden_status == 0) assert(entry.expected_responses == 0);
        if (entry.golden_status != 0) {
            assert(std.mem.indexOfScalar(u16, entry.allowed_statuses, entry.golden_status) != null);
        }
        if (entry.second_request_when_reusable) assert(entry.expected_responses == 2);
        if (entry.golden_first_announces_close) assert(entry.transcript_cap == 2);
        // A page is answered from memory, so its script can only ever see
        // the one status the page carries — and a pinned request is one
        // that routes, which a page never does.
        if (entry.respond_page) assert(entry.golden_status == 200);
        // A handler's answer is its own: neither a page's nor the
        // bodiless final-recipient one.
        if (entry.handler_body != null) {
            assert(entry.golden_status == 200);
            assert(!entry.respond_page);
            assert(!entry.answered_here);
        }
        if (entry.respond_page) assert(!entry.sticky_request_pinned);
        // "Judged exactly as a plain GET is", spelled out: same legal
        // status set, same golden outcome, neither render exception, and
        // one response per request. A script that drifts from any of
        // those stops being pairable and has to say so here first.
        if (entry.routed_canonical) {
            // The legal set is a plain GET's — or that set plus the #236
            // cap's `413`, and only for a script that actually carries a
            // body. The two differ by *leg*, which is the truth rather
            // than a weakening: the harness draws a body cap on the
            // plaintext listener only, so a terminated run of the same
            // script cannot earn a `413`, and a terminated run is judged
            // by `terminating_pair`'s spec rather than this one. The
            // body test is what keeps a bodyless script from taking the
            // exception and quietly widening its own oracle.
            if (std.mem.eql(u16, entry.allowed_statuses, statuses_routed_body)) {
                assert(entry.carries_body);
            } else {
                assert(std.mem.eql(u16, entry.allowed_statuses, statuses_routed));
            }
            assert(entry.golden_status == 200);
            assert(entry.expected_responses == 1);
            assert(entry.transcript_cap == 1);
            assert(!entry.respond_page);
            assert(!entry.sticky_request_pinned);
            // And the one bound the substitution rests on: a paired
            // transcript is judged by `terminating_pair`'s method, so a
            // script whose responses parse under a *different* body rule
            // cannot be paired. GET and POST share theirs; HEAD does not,
            // and would have its bodiless responses read as truncated.
            assert(entry.method != .head);
        }
    }

    // `payloads_sent` held to its meaning too (#258), rather than left
    // as the one conditional field on trust. Two claims:
    //
    // A script is never owed more answers than it asks questions — that
    // is what the terminating oracle reads it for, and an entry
    // declaring otherwise would make a *wider* transcript legal than the
    // session could produce.
    //
    // And an override equal to the default is noise: it would read as a
    // deliberate statement while saying exactly what null already says,
    // which is how a field like this quietly spreads to entries that do
    // not need it.
    for (std.enums.values(Script)) |script| {
        const entry = specs.get(script);
        assert(entry.payloadsSent() >= entry.expected_responses);
        if (entry.payloads_sent) |override| {
            assert(override != entry.expected_responses);
        }
    }
}
