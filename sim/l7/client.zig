//! The script-driven HTTP client of the simulation gate (§9), generic
//! over the Io backend. Sends its script's request bytes, reads until
//! the expected responses complete (or the connection dies), and
//! verifies the oracles at scenario end.
//!
//! Oracles, not expectations: the client asserts that whatever bytes it
//! got back are a prefix of some legal transcript — parseable heads,
//! statuses drawn from its script's allowed set, 200-bodies matching the
//! origin's canonical wire bytes. On clean seeds (adversary off, origin
//! well-behaved) the oracle hardens to exact: the scripted outcome must
//! happen, byte-for-byte — a silently torn-down exchange that should
//! have been answered is a failure, not an accepted cut.
//!
//! Every script-specific bound lives in the `scripts.Spec` table; this
//! file contains no per-script branches, so a new script changes the
//! table and nothing here.

const std = @import("std");

const zoxy = @import("zoxy");

const canon = @import("canon.zig");
const scripts = @import("scripts.zig");

const Io = zoxy.Io;
const parser = zoxy.http.parser;
const Script = scripts.Script;
const Spec = scripts.Spec;

const assert = std.debug.assert;

/// A verify-time verdict over everything the client received.
pub const ClientError = error{
    /// A whole chunked 200 whose trailer section (§7) is not what its head
    /// owed: missing where `x-sim-trailer-owed` says one is coming,
    /// present where it does not, or a `Trailer` announcement not relayed.
    TrailersMismatched,
    /// An origin's 200 reached the client with none of the interim `100`s
    /// its seed's origin prefixes to every answer (#232): §7 relays a
    /// `1xx`, and a proxy that dropped it answers with the rest intact.
    InterimUnrelayed,
    /// Received bytes that no legal transcript starts with.
    ResponseCorrupted,
    /// A complete response carried a status outside the script's set.
    ResponseStatusUnexpected,
    /// A `101` reached the client without the participating
    /// `Upgrade`/`Connection` pair §7 exists to let through (#180).
    UpgradePairMissing,
    /// A 200 body diverged from every canonical origin body.
    ResponseBodyCorrupted,
    /// More response bytes than any legal transcript contains.
    ResponseOverrun,
    /// A clean seed did not produce the script's exact golden outcome.
    GoldenOutcomeMissed,
    /// A proxied 200 arrived without the #175 response-filter stamp the
    /// harness configures unconditionally: the edit path did not run.
    ResponseEditMissing,
    /// A 301 without the exact Location the harness's one redirect rule
    /// composes (#176): the per-request render carried the wrong target.
    RedirectLocationWrong,
    /// A response carried an edit it must not: the stamp on a static
    /// (which bypasses the response render), or the 5xx rule's edit
    /// anywhere (the scripted origin answers no 5xx) — either way a
    /// predicate fired where it could not have.
    ResponseEditForged,
    /// A `200` this proxy answered as the final recipient of an
    /// `OPTIONS` (#240) carried no `Allow`, or one naming methods this
    /// hop does not offer — which is the whole of what the answer was
    /// asked for.
    AllowMissing,
    /// A hop-by-hop header the origin sent survived the hop (RFC 9110
    /// §7.6.1, §7): `Keep-Alive`, the header the origin's `Connection`
    /// nominated, or a `Connection` carrying anything but this proxy's own
    /// close announcement.
    ResponseHopByHopLeaked,
    /// A response this proxy originated arrived without the `Date` and
    /// `Server` lines RFC 9110 §6.6.1 requires of it (#234) — or with a
    /// `Date` still holding the un-stamped placeholder, which is the
    /// shape a slot never patched would take.
    ProxyDateMissing,
    /// A `Date` that is not an IMF-fixdate: the value is fixed-width by
    /// construction, so any other width is a slot patched wrongly rather
    /// than a formatting preference.
    ProxyDateMalformed,
    /// A *forwarded* response carried a `Date` or `Server` the sim origin
    /// never sent, which would mean the proxy is stamping responses that
    /// are not its own to stamp.
    ProxyDateForged,
    /// A sticky seed's proxied 200 arrived without the exact #178
    /// Set-Cookie stamp the drawn cookie cluster owes it — every routed
    /// request but `sticky_follow`'s is assigned or repicked, and the
    /// one endpoint's tag is pinned, so the whole value is demanded.
    StickyStampMissing,
    /// The #178 stamp where it must not be: on `sticky_follow`'s 200
    /// (the request already named the endpoint — idempotence is the
    /// contract), on a static, or on any response of a seed that never
    /// drew a cookie cluster.
    StickyStampForged,
};

/// What the connection under the responses was, which two of the
/// oracles below need and no script can describe: the same request over a
/// terminated listener earns a different stamp from the same render.
pub const Connection = struct {
    /// The seed drew the #178 cookie-keyed cluster, so every routed 200
    /// owes the stamp.
    sticky: bool,
    /// The client reached the proxy over a listener that terminates TLS,
    /// so that stamp owes `Secure` (#125).
    terminated: bool = false,
    /// The seed's origin prefixes an interim `100` to every answer (#232),
    /// so every 200 it gave arrives behind one: §7 relays a `1xx`.
    interim_owed: bool = false,
};

pub fn Client(comptime IoType: type) type {
    return struct {
        io: *IoType = undefined,
        address: std.Io.net.IpAddress = undefined,
        on_ended: ?*const fn (?*anyopaque) void = null,
        context: ?*anyopaque = null,
        script: Script = .get,
        /// Clean seeds harden the prefix oracle to the exact golden
        /// outcome — nothing may be cut, shed, or silently torn down.
        clean: bool = false,
        /// This client's listener allows the #180 upgrade token, which
        /// decides what its handshake script is *entitled* to: the `101`
        /// and a tunnel, or the `501` every config had before the
        /// feature. A property of the listener rather than the script,
        /// which is why it rides the client and not the spec.
        upgrades: bool = false,
        /// The seed drew the #178 cookie-keyed http cluster, so the
        /// stamp oracle runs over every parsed response head.
        sticky: bool = false,
        /// Set by the harness after `prepare` (`Connection.interim_owed`).
        interim_owed: bool = false,
        connect_completion: IoType.Completion = .{},
        connect_cancel_completion: IoType.Completion = .{},
        recv_completion: IoType.Completion = .{},
        send_completion: IoType.Completion = .{},
        request: [request_bytes_max]u8 = undefined,
        request_len: u32 = 0,
        receive_buffer: [receive_bytes_max]u8 = undefined,
        received_len: u32 = 0,
        /// Bytes past the buffer land here; any arrival is an overrun.
        overrun_scratch: [1]u8 = undefined,
        overrun: bool = false,
        socket: IoType.Socket = undefined,
        connected: bool = false,
        connect_settled: bool = false,
        cancel_requested: bool = false,
        script_satisfied: bool = false,
        /// The keep-alive pair's second request has been appended.
        second_sent: bool = false,
        closed: bool = false,
        ended: bool = false,
        send_pending: bool = false,
        recv_terminal: bool = false,
        sent_len: u32 = 0,

        const Self = @This();
        /// Room for the oversize-URI script, which must overflow the
        /// proxy's 8 KiB head buffer to earn its 414.
        pub const request_bytes_max: u32 = 9216;
        pub const receive_bytes_max: u32 = 4096;
        const responses_max: u8 = 4;

        comptime {
            // Every script's wire bytes must fit the request buffer —
            // including the second GET a reusable first exchange appends.
            for (std.enums.values(Script)) |script| {
                const entry = scripts.spec(script);
                var needed = entry.request.len;
                if (entry.second_request_when_reusable) {
                    needed += scripts.get_request.len;
                }
                assert(needed <= request_bytes_max);
                // The walker's fixed response arrays must cover the cap.
                assert(entry.transcript_cap <= responses_max);
            }
        }

        pub fn prepare(
            client: *Self,
            io: *IoType,
            address: std.Io.net.IpAddress,
            script: Script,
            clean: bool,
            upgrades: bool,
            sticky: bool,
        ) void {
            client.io = io;
            client.address = address;
            client.script = script;
            client.clean = clean;
            client.upgrades = upgrades;
            client.sticky = sticky;
            const bytes = scripts.spec(script).request;
            assert(bytes.len <= client.request.len);
            @memcpy(client.request[0..bytes.len], bytes);
            client.request_len = @intCast(bytes.len);
        }

        pub fn begin(client: *Self) void {
            // An empty request is the silent script's shape: it expects
            // no response, only the head-read deadline's reap.
            if (client.request_len == 0) {
                assert(scripts.spec(client.script).expected_responses == 0);
            }
            client.io.connect(
                &.{ .ip = client.address },
                &client.connect_completion,
                Self,
                client,
                onConnect,
            );
        }

        fn onConnect(client: *Self, result: Io.ConnectError!IoType.Socket) void {
            client.connect_settled = true;
            client.socket = result catch {
                client.end();
                return;
            };
            client.connected = true;
            client.armRecv();
            if (client.request_len >= 1) {
                client.armSend();
            }
        }

        fn armSend(client: *Self) void {
            assert(client.sent_len < client.request_len);
            assert(!client.send_pending);
            client.send_pending = true;
            client.io.send(
                client.socket,
                client.request[client.sent_len..client.request_len],
                &client.send_completion,
                Self,
                client,
                onSend,
            );
        }

        fn onSend(client: *Self, result: Io.SendError!u32) void {
            assert(client.send_pending);
            client.send_pending = false;
            const sent = result catch {
                client.settleIfTerminal();
                return;
            };
            client.sent_len += sent;
            assert(client.sent_len <= client.request_len);
            if (client.recv_terminal or client.script_satisfied) {
                client.settleIfTerminal();
            } else if (client.sent_len < client.request_len) {
                client.armSend();
            }
        }

        fn armRecv(client: *Self) void {
            const buffer: []u8 = if (client.received_len == client.receive_buffer.len)
                &client.overrun_scratch
            else
                client.receive_buffer[client.received_len..];
            client.io.recv(
                client.socket,
                buffer,
                &client.recv_completion,
                Self,
                client,
                onRecv,
            );
        }

        fn onRecv(client: *Self, result: Io.RecvError!u32) void {
            const received = result catch {
                client.recv_terminal = true;
                client.settleIfTerminal();
                return;
            };
            assert(received >= 1);
            if (client.received_len == client.receive_buffer.len) {
                client.overrun = true;
                client.armRecv();
                return;
            }
            client.received_len += received;
            assert(client.received_len <= client.receive_buffer.len);
            const walk = walkResponses(
                client.receive_buffer[0..client.received_len],
                scripts.spec(client.script),
                client.connectionFacts(),
            );
            client.maybeSendSecondRequest(&walk);
            if (walk.violation == null and walk.complete_count >= responsesTarget(client.script, &walk)) {
                // The script's transcript is fully in hand: close from
                // this side — the proxy honors keep-alive, so waiting for
                // its FIN would hang until the drain.
                client.script_satisfied = true;
                client.settleIfTerminal();
                return;
            }
            client.armRecv();
        }

        /// The first exchange settled as a reusable success: a 200 that
        /// did not announce close.
        fn firstExchangeReusable(walk: *const Walk) bool {
            assert(walk.complete_count >= 1);
            return walk.statuses[0] == 200 and walk.keep_alives[0];
        }

        /// A second-request script's follow-up starts only after the
        /// first 200 settles reusable — the §5 parked-connection checkout
        /// under schedule fuzz.
        fn maybeSendSecondRequest(client: *Self, walk: *const Walk) void {
            if (!scripts.spec(client.script).second_request_when_reusable) return;
            if (client.second_sent) return;
            if (walk.violation != null) return;
            if (walk.complete_count != 1) return;
            if (!firstExchangeReusable(walk)) return;
            // A complete first response implies the proxy consumed the
            // whole first request, so the send op has settled.
            assert(!client.send_pending);
            assert(client.sent_len == client.request_len);
            const second = scripts.get_request;
            assert(client.request_len + second.len <= client.request.len);
            @memcpy(client.request[client.request_len..][0..second.len], second);
            client.request_len += @intCast(second.len);
            client.second_sent = true;
            client.armSend();
        }

        /// How many responses the script still legally expects, given
        /// what has arrived: a second-request script degrades to a single
        /// exchange when its first response refuses reuse (an error
        /// status, or an announced close under pressure or drain).
        fn responsesTarget(script: Script, walk: *const Walk) u8 {
            const entry = scripts.spec(script);
            if (!entry.second_request_when_reusable) return entry.expected_responses;
            if (walk.complete_count >= 1 and !firstExchangeReusable(walk)) {
                return 1;
            }
            return entry.expected_responses;
        }

        /// Scenario end: a connect the adversary black-holed must still
        /// be reaped, the same seam the proxy relies on (§5).
        pub fn cancelIfStuck(client: *Self) void {
            if (client.connect_settled or client.cancel_requested) return;
            client.cancel_requested = true;
            client.io.connectCancel(
                &client.connect_completion,
                &client.connect_cancel_completion,
                Self,
                client,
                onConnectCanceled,
            );
        }

        fn onConnectCanceled(client: *Self) void {
            if (!client.connect_settled) {
                client.connect_settled = true;
                client.end();
            }
        }

        fn settleIfTerminal(client: *Self) void {
            assert(client.recv_terminal or client.script_satisfied or !client.send_pending);
            if (client.send_pending) return;
            if (client.recv_terminal or client.script_satisfied) {
                client.closeIfOpen();
                client.end();
            }
        }

        pub fn closeIfOpen(client: *Self) void {
            if (client.connected and !client.closed) {
                client.closed = true;
                client.io.closeAbandoning(client.socket);
            }
        }

        fn end(client: *Self) void {
            if (client.ended) return;
            client.ended = true;
            if (client.on_ended) |ended| {
                ended(client.context);
            }
        }

        /// What the walk is told of this client's connection.
        fn connectionFacts(client: *const Self) Connection {
            assert(client.received_len <= client.receive_buffer.len);
            return .{ .sticky = client.sticky, .interim_owed = client.interim_owed };
        }

        /// Whole bodiless answers walked — the 204, the HEAD's 200, the 304,
        /// in `canon.bodiless_answers`' order — for the census; read once
        /// `verify` has passed.
        pub fn bodilessHeard(client: *const Self) [canon.bodiless_answers.len]u32 {
            const bytes = client.receive_buffer[0..client.received_len];
            const walk = walkResponses(bytes, scripts.spec(client.script), client.connectionFacts());
            assert(walk.violation == null);
            var heard: [canon.bodiless_answers.len]u32 = @splat(0);
            for (walk.statuses[0..walk.complete_count]) |status| {
                heard[0] += @intFromBool(status == 204);
                heard[1] += @intFromBool(status == 200 and client.script == .head);
                heard[2] += @intFromBool(status == 304);
            }
            assert(heard[0] + heard[1] + heard[2] <= walk.complete_count);
            return heard;
        }

        /// Interim heads walked, on a seed that owed them, for the census;
        /// read once `verify` has passed. Heads rather than answers, as
        /// HTTP/1.1 relays them, where the HTTP/2 and HTTP/3 clients count
        /// the 200s that came behind one; the census asks only for one.
        pub fn interimsHeard(client: *const Self) u32 {
            if (!client.interim_owed) return 0;
            const bytes = client.receive_buffer[0..client.received_len];
            const walk = walkResponses(bytes, scripts.spec(client.script), client.connectionFacts());
            assert(walk.violation == null);
            return walk.interim_count;
        }

        /// Responses whose trailer section reached this client whole, for
        /// the census (§9); read once `verify` has judged this client (the
        /// census skips a seed whose drain gave up, which judges none).
        pub fn trailersHeard(client: *const Self) u32 {
            assert(client.received_len <= client.receive_buffer.len);
            const bytes = client.receive_buffer[0..client.received_len];
            const walk = walkResponses(bytes, scripts.spec(client.script), client.connectionFacts());
            assert(walk.violation == null);
            assert(walk.trailers_count <= walk.complete_count);
            return walk.trailers_count;
        }

        /// The §9 verdict over everything received. Adversarial seeds get
        /// the prefix oracle; clean seeds additionally demand the exact
        /// golden outcome — count, status, and byte coverage all pinned,
        /// so a shed, a wrong verdict, or a silent teardown fails the
        /// seed instead of passing as a "cut".
        pub fn verify(client: *const Self) ClientError!void {
            assert(client.received_len <= client.receive_buffer.len);
            if (client.overrun) return ClientError.ResponseOverrun;
            const bytes = client.receive_buffer[0..client.received_len];
            const entry = scripts.spec(client.script);
            const walk = walkResponses(bytes, entry, client.connectionFacts());
            if (walk.violation) |violation| return violation;
            assert(walk.offset <= client.received_len);
            if (client.clean) {
                if (walk.complete_count != entry.expected_responses) {
                    return ClientError.GoldenOutcomeMissed;
                }
                if (walk.offset != client.received_len) {
                    return ClientError.GoldenOutcomeMissed;
                }
                // A handshake earns the `101` only where the listener
                // allows the token; everywhere else it earns the refusal
                // the spec's own golden cannot name, because which of the
                // two is right is the listener's fact (#180).
                const golden: u16 = if (client.script == .upgrade_request and !client.upgrades)
                    501
                else
                    entry.golden_status;
                for (walk.statuses[0..walk.complete_count]) |status| {
                    if (status != golden) {
                        return ClientError.GoldenOutcomeMissed;
                    }
                }
                // §7: a pipelined first response must announce the close
                // that follows it.
                if (entry.golden_first_announces_close and walk.keep_alives[0]) {
                    return ClientError.GoldenOutcomeMissed;
                }
            }
        }

        pub const Walk = struct {
            complete_count: u8,
            /// Interim `1xx` heads walked past (#232). Kept apart from
            /// `complete_count` because they are not responses — an
            /// exchange that carried three of them still answered once.
            interim_count: u8,
            /// Interims relayed since the last complete response: on a seed
            /// that owes them, the origin's next 200 needs one.
            interims_pending: u8,
            offset: u32,
            statuses: [responses_max]u16,
            /// Per-response persistence verdicts (§7): version defaults
            /// plus Connection tokens, as the parser computed them.
            keep_alives: [responses_max]bool,
            /// Complete chunked responses whose trailer section (§7)
            /// arrived whole: the census's proof the relay was walked.
            trailers_count: u8,
            violation: ?ClientError,

            /// A walk that has read nothing yet. A decl on the type
            /// rather than a literal at the one call site: the zero value
            /// of a `Walk` is a property of the type, and stating it here
            /// keeps the walk itself about walking.
            pub const empty: Walk = .{
                .complete_count = 0,
                .interim_count = 0,
                .interims_pending = 0,
                .offset = 0,
                .statuses = @splat(0),
                .keep_alives = @splat(false),
                .trailers_count = 0,
                .violation = null,
            };
        };

        /// Walk the received bytes as a sequence of responses, validating
        /// each complete one: parseable head, status in the script's set,
        /// 200-bodies matching a canonical origin body. A partial tail is
        /// a legal prefix (the adversary cuts mid-anything); bytes that
        /// can never extend to a legal transcript — or one complete
        /// response more than the transcript contains — are a violation.
        /// The per-status header oracles (#176, #240, #180): the three
        /// statuses whose *content* is the claim under test, where a
        /// status check alone would pass a render that dropped or
        /// corrupted the header carrying it. Null when the head is
        /// consistent with what its status promises.
        ///
        /// Split from `walkResponses` for the length limit, and the seam
        /// is what each half is: this one judges one head, the caller
        /// walks a byte stream of them.
        fn checkStatusHeaders(response: parser.ResponseHead, entry: Spec) ?ClientError {
            // The #176 oracle: `filter_redirect` is the only script
            // that earns a 301, its rule composes from the request's
            // own host and canonical path, and both are fixed — so
            // every 301 must carry exactly the canonical Location.
            if (response.status == 301) {
                if (!headerEquals(response.headers, "Location", canon.redirect_location)) {
                    return ClientError.RedirectLocationWrong;
                }
            }
            // The #240 oracle: a final-recipient answer's whole
            // content is what it says about this hop, so a `200` that
            // reached the client without an exact `Allow` answered
            // the question with nothing.
            if (response.status == 200 and entry.answered_here) {
                if (!headerEquals(response.headers, "Allow", parser.allow_value)) {
                    return ClientError.AllowMissing;
                }
            }
            // The #180 oracle, and the mirror of the redirect check
            // above: §7 lets the participating `Upgrade` survive
            // hop-by-hop stripping precisely so the client is told
            // *what* it was upgraded to, and the proxy writes its own
            // `Connection: upgrade` rather than echoing whatever
            // arrived. A status check alone cannot see either — a
            // render that dropped or corrupted the pair would still
            // produce a `101` and pass — so the headers are demanded
            // by name, byte for byte.
            if (response.status == 101) {
                if (!headerEquals(response.headers, "upgrade", "websocket") or
                    !headerEquals(response.headers, "connection", "upgrade"))
                {
                    return ClientError.UpgradePairMissing;
                }
            }
            return null;
        }

        pub fn walkResponses(bytes: []const u8, entry: Spec, connection: Connection) Walk {
            var walk: Walk = .empty;
            while (walk.complete_count < responses_max) {
                assert(walk.offset <= bytes.len);
                if (walk.offset == bytes.len) return walk;
                var storage: parser.HeaderStorage = undefined;
                const response = parser.parseResponseHead(
                    bytes[walk.offset..],
                    false,
                    &storage,
                    entry.method,
                ) catch |err| {
                    if (err == error.Incomplete and tailAnchored(bytes[walk.offset..])) {
                        return walk;
                    }
                    walk.violation = ClientError.ResponseCorrupted;
                    return walk;
                };
                // An interim `1xx` is not the response (#232): the origin
                // has not answered yet, so it advances the walk without
                // counting toward the transcript or its allowed set. That
                // is what lets every existing script stay exactly as it
                // was while an origin drawn into an interim mode prefixes
                // one — and it is the oracle half of the bug, since a
                // proxy that *settled* on the interim would leave the
                // real answer unwalked and the count short.
                // `101` is excluded on the same grounds the proxy excludes
                // it: a protocol switch, not a continuation. It *is* the
                // answer to an upgrade (#180), and walking past it would
                // leave that transcript looking like no response at all.
                if (response.status >= 100 and response.status < 200 and response.status != 101) {
                    walk.interim_count +|= 1;
                    walk.interims_pending +|= 1;
                    walk.offset += response.head_len;
                    continue;
                }
                if (headViolation(connection, entry, &response)) |violation| {
                    walk.violation = violation;
                    return walk;
                }
                const body = bytes[walk.offset + response.head_len ..];
                const verdict = walkBody(response, body, entry) orelse return walk;
                if (verdict.violation) |violation| {
                    walk.violation = violation;
                    return walk;
                }
                assert(verdict.body_len <= body.len);
                if (interimViolation(connection, entry, &walk, response.status)) |violation| {
                    walk.violation = violation;
                    return walk;
                }
                if (recordComplete(&walk, &response, verdict)) |violation| {
                    walk.violation = violation;
                    return walk;
                }
                // A complete response beyond the script's transcript is a
                // duplication bug, not a legal prefix.
                if (walk.complete_count > entry.transcript_cap) {
                    walk.violation = ClientError.ResponseOverrun;
                    return walk;
                }
            }
            return walk;
        }

        /// The #175 oracle over one parsed response head: every 200 is
        /// proxied through the response render, so it must carry the
        /// harness's unconditional stamp; every legal non-200 here is a
        /// static that bypasses that render, so the stamp on one means a
        /// static grew filter edits; and the 5xx rule's edit anywhere
        /// means the class predicate fired on a class the origin never
        /// answers. Distinguishes the two render paths from outside the
        /// process, under every schedule the adversary produces.
        fn responseEditViolation(entry: Spec, response: *const parser.ResponseHead) ?ClientError {
            assert(response.status >= 100);
            assert(response.headers.len <= zoxy.constants.headers_max);
            const stamped = headerEquals(
                response.headers,
                canon.response_edit_name,
                canon.response_edit_value,
            );
            // A #159 page is a static however good its status looks: it
            // is sent from immutable memory and never crosses the
            // response render, so the stamp on one would mean a
            // configured body had grown filter edits.
            const from_memory = pageBodyFor(entry, response.status) != null or
                (response.status == 200 and entry.answered_here);
            // The render forwards every origin answer, and nothing else
            // this proxy sends.
            if (originStatus(response.status) and !from_memory) {
                if (!stamped) {
                    return ClientError.ResponseEditMissing;
                }
            } else {
                if (stamped) {
                    return ClientError.ResponseEditForged;
                }
            }
            if (headerPresent(response.headers, canon.response_never_name)) {
                return ClientError.ResponseEditForged;
            }
            return null;
        }

        /// The §7 strip oracle over one parsed response head: nothing the
        /// origin sent as hop-by-hop may reach the client.
        ///
        /// The sized origin answers with `Keep-Alive`, a `Connection` that
        /// both is hop-by-hop itself and nominates a third header, and that
        /// nominated header (`canon.hop_by_hop_lines`). Two of the three can
        /// be demanded absent outright: this proxy writes no header called
        /// either, so a sighting can only be a forward.
        ///
        /// `Connection` needs the narrower rule, because it is the one such
        /// name this proxy writes itself — to announce a close (§7), which
        /// several scripts earn. So any value but `close` is a leak: the
        /// origin's `keep-alive` above all, which is what a verbatim
        /// forward produces. A `101` is exempt and checked elsewhere
        /// (`UpgradePairMissing`): there the participating pair travels on
        /// purpose, which is §7's one hop-by-hop exemption (#180).
        fn hopByHopViolation(response: *const parser.ResponseHead) ?ClientError {
            assert(response.status >= 100);
            assert(response.headers.len <= zoxy.constants.headers_max);
            if (response.status == 101) return null;
            if (headerPresent(response.headers, "Keep-Alive")) {
                return ClientError.ResponseHopByHopLeaked;
            }
            if (headerPresent(response.headers, canon.hop_nominated_header)) {
                return ClientError.ResponseHopByHopLeaked;
            }
            // Every `Connection` line, not the first: a leaked one and this
            // proxy's own announcement can both be present, and which lands
            // first is the renderer's business rather than this oracle's.
            for (response.headers) |header| {
                if (!std.ascii.eqlIgnoreCase(header.name, "connection")) continue;
                if (!std.ascii.eqlIgnoreCase(header.value, "close")) {
                    return ClientError.ResponseHopByHopLeaked;
                }
            }
            return null;
        }

        /// The final statuses the sweep's origins answer with: the canonical
        /// 200s, and the 204 and 304 of the bodiless paths. Every other one
        /// a client hears is this proxy's own, or a `101` that switched.
        fn originStatus(status: u16) bool {
            assert(status >= 100);
            return status == 200 or status == 204 or status == 304;
        }

        /// The #234 oracle over one parsed response head: whatever this
        /// proxy *originates* carries a `Date` and a `Server`, and
        /// whatever it merely *forwards* carries neither.
        ///
        /// Both halves have teeth. The sim origin sends no `Date` and no
        /// `Server` on any of its canonical responses, so the forwarded
        /// half proves the proxy is not stamping answers that are not its
        /// own — the shape a `Date` written on the response render rather
        /// than on the static path would take. The originated half proves
        /// the slot was actually patched: an un-stamped one still has the
        /// right width and the right shape, and would pass every check
        /// but the placeholder comparison.
        ///
        /// Which is which comes from the same predicate `#175`'s oracle
        /// uses, because it is the same distinction: an `originStatus` that
        /// is not a #159 page came from an origin, a `101` is the origin's
        /// switch (#180), and every other status here is one this proxy
        /// raised — the §8 ladder's, a filter's reject, a redirect.
        fn dateViolation(entry: Spec, response: *const parser.ResponseHead) ?ClientError {
            assert(response.status >= 100);
            const from_memory = pageBodyFor(entry, response.status) != null or
                (response.status == 200 and entry.answered_here);
            const forwarded = !from_memory and
                (originStatus(response.status) or response.status == 101);
            const stamped_server = headerEquals(response.headers, "Server", "zoxy");
            const date = parser.headerValue(response.headers, "Date");
            if (forwarded) {
                if (stamped_server or date != null) {
                    return ClientError.ProxyDateForged;
                }
                return null;
            }
            if (!stamped_server) {
                return ClientError.ProxyDateMissing;
            }
            const value = date orelse return ClientError.ProxyDateMissing;
            if (std.mem.eql(u8, value, zoxy.shed.date_placeholder)) {
                return ClientError.ProxyDateMissing; // The slot was never patched.
            }
            if (value.len != zoxy.shed.date_bytes) {
                return ClientError.ProxyDateMalformed;
            }
            if (!std.mem.endsWith(u8, value, " GMT")) {
                return ClientError.ProxyDateMalformed;
            }
            if (value[3] != ',') {
                return ClientError.ProxyDateMalformed;
            }
            return null;
        }

        /// The #178 oracle over one parsed head. On a sticky seed the
        /// drawn cookie cluster serves every routed request, so every
        /// proxied 200 owes the client the exact pinned stamp — except
        /// `sticky_follow`'s, whose request already named the endpoint
        /// (idempotence is the contract). A non-200 here is a static or
        /// a per-request redirect, neither of which runs the response
        /// render's stamp path, so the cookie's *name* appearing at all
        /// is forged — and on a seed that drew no cookie cluster, so is
        /// any appearance anywhere. Like `responseEditViolation`, this
        /// distinguishes the render paths from outside the process,
        /// under every schedule the adversary produces.
        fn stickyViolation(
            connection: Connection,
            entry: Spec,
            response: *const parser.ResponseHead,
        ) ?ClientError {
            assert(response.status >= 100);
            assert(response.headers.len <= zoxy.constants.headers_max);
            const named = stickyNamePresent(response.headers);
            if (!connection.sticky) {
                if (named) return ClientError.StickyStampForged;
                return null;
            }
            // Same rule as the #175 stamp, one mechanism over: an answer
            // this proxy raised itself — a configured page (#159) or the
            // final-recipient `OPTIONS` (#240) — reaches no origin and
            // runs no response render, so a cookie on one would be the
            // stamp path firing for an exchange that never happened.
            const raised_here = pageBodyFor(entry, response.status) != null or entry.answered_here;
            if (!originStatus(response.status) or raised_here) {
                if (named) return ClientError.StickyStampForged;
                return null;
            }
            if (entry.sticky_request_pinned) {
                if (named) return ClientError.StickyStampForged;
                return null;
            }
            // The one place the two populations differ, and the reason
            // this oracle needs to know which it is serving: where zoxy
            // terminated, the render knows the client-facing scheme is
            // https and the stamp carries `Secure` (#125).
            const expected = if (connection.terminated)
                canon.sticky_set_cookie_value_secure
            else
                canon.sticky_set_cookie_value;
            if (!headerEquals(response.headers, "set-cookie", expected)) {
                return ClientError.StickyStampMissing;
            }
            return null;
        }

        /// Any Set-Cookie line claiming the #178 name, whatever its
        /// value — the must-not-appear direction's test, looser than
        /// the exact-value demand so a wrong-tag stamp cannot pass as
        /// absent.
        fn stickyNamePresent(headers: []const parser.Header) bool {
            assert(headers.len <= zoxy.constants.headers_max);
            const prefix = canon.sticky_cookie_name ++ "=";
            for (headers) |header| {
                if (!std.ascii.eqlIgnoreCase(header.name, "set-cookie")) continue;
                if (std.mem.startsWith(u8, header.value, prefix)) return true;
            }
            return false;
        }

        fn headerEquals(headers: []const parser.Header, name: []const u8, value: []const u8) bool {
            assert(name.len >= 1);
            assert(headers.len <= zoxy.constants.headers_max);
            for (headers) |header| {
                if (!std.ascii.eqlIgnoreCase(header.name, name)) continue;
                if (std.mem.eql(u8, header.value, value)) return true;
            }
            return false;
        }

        fn headerPresent(headers: []const parser.Header, name: []const u8) bool {
            assert(name.len >= 1);
            assert(headers.len <= zoxy.constants.headers_max);
            for (headers) |header| {
                if (std.ascii.eqlIgnoreCase(header.name, name)) return true;
            }
            return false;
        }

        /// Every legal response starts "HTTP/1."; a partial tail that
        /// already diverges from that anchor can never extend into one.
        fn tailAnchored(tail: []const u8) bool {
            assert(tail.len >= 1);
            const anchor = "HTTP/1.";
            const check_len = @min(tail.len, anchor.len);
            assert(check_len >= 1);
            return std.mem.eql(u8, tail[0..check_len], anchor[0..check_len]);
        }

        /// What a final response's head owes before its body is walked: a
        /// status the script allows, the edits and stamps the harness
        /// configures, no hop-by-hop field, and the fields its status
        /// carries. The first it fails, or null.
        fn headViolation(connection: Connection, entry: Spec, response: *const parser.ResponseHead) ?ClientError {
            assert(response.status >= 100);
            assert(entry.allowed_statuses.len >= 1);
            if (std.mem.indexOfScalar(u16, entry.allowed_statuses, response.status) == null) {
                return ClientError.ResponseStatusUnexpected;
            }
            if (responseEditViolation(entry, response)) |violation| return violation;
            if (dateViolation(entry, response)) |violation| return violation;
            if (hopByHopViolation(response)) |violation| return violation;
            if (stickyViolation(connection, entry, response)) |violation| return violation;
            return checkStatusHeaders(response.*, entry);
        }

        /// Whether a `status` answer to `entry` is the origin's: a 200 that
        /// is not a configured page's, the final recipient's own (#240), or
        /// the handler's (#434). Its statics and refusals are the proxy's.
        fn originAnswered(entry: Spec, status: u16) bool {
            assert(status >= 100);
            if (status != 200) return false;
            // A bodiless path is answered in its own way, with no interim.
            if (entry.method == .head) return false;
            // A handler's 200 is a page's too: `pageBodyFor` names its body.
            if (pageBodyFor(entry, status) != null) return false;
            assert(entry.handler_body == null);
            return !entry.answered_here;
        }

        /// An origin's 200 on a connection owed an interim (#232), with none
        /// walked since the last complete response: §7 relays a `1xx`, and
        /// one precedes the final head on the wire, so no cut excuses it.
        fn interimViolation(connection: Connection, entry: Spec, walk: *const Walk, status: u16) ?ClientError {
            assert(walk.interims_pending <= walk.interim_count);
            if (!connection.interim_owed) return null;
            if (!originAnswered(entry, status)) return null;
            if (walk.interims_pending >= 1) return null;
            return ClientError.InterimUnrelayed;
        }

        /// The #159 body a configured page carries for this (script,
        /// status), or null when the response is not one. Two pages are
        /// configured by the harness: `403` — the status a filter
        /// reject earns, so every 403 in the sweep is one — and the
        /// `200` the `/respond` rule answers, which reaches no origin. A
        /// third source answers from this proxy's memory too: a build's
        /// handler's `200` (#434), whose bytes it writes per request.
        ///
        /// This doubles as "answered from memory": a page is a static,
        /// so it bypasses the response render and therefore *both*
        /// response-side mechanisms — the #175 stamp and the #178
        /// cookie. The three oracles below all key off this one
        /// predicate, so the sweep cannot come to disagree with itself
        /// about which responses were rendered.
        fn pageBodyFor(entry: Spec, status: u16) ?[]const u8 {
            assert(status >= 100);
            assert(status <= 599);
            if (status == 403) {
                // Blanket by status, mirroring the server: a configured
                // page answers *any* path that raises 403, not only the
                // `/reject` rule that raises one today.
                assert(canon.error_page_body.len >= 1);
                return canon.error_page_body;
            }
            if (status == 200 and entry.respond_page) {
                assert(canon.respond_body.len >= 1);
                return canon.respond_body;
            }
            // A handler's answer (#434): this proxy's own, from the bytes
            // the handler wrote.
            if (status == 200) {
                if (entry.handler_body) |body| return body;
            }
            return null;
        }

        const BodyVerdict = struct {
            body_len: u32,
            violation: ?ClientError,
            /// A chunked body ended with the trailing origin's section.
            trailers: bool = false,
        };

        const body_corrupted: BodyVerdict = .{ .body_len = 0, .violation = ClientError.ResponseBodyCorrupted };

        /// Null means the body is still incomplete (a legal partial
        /// tail); otherwise the verdict carries the wire length consumed
        /// and any corruption found. Framings are pinned before any byte
        /// comparison: a 200 carries exactly one canonical body per
        /// framing (the proxy relays body wire bytes verbatim), and
        /// every legal non-200 is a static with Content-Length 0 — so a
        /// corrupted length fails even before its body arrives.
        fn walkBody(response: parser.ResponseHead, body: []const u8, entry: Spec) ?BodyVerdict {
            // A `101` is bodiless by status, not by header (#180): the
            // bytes after it are the tunnel's, and belong to no response
            // at all. The framing arm below reads `.none` as corruption
            // because until upgrades existed nothing legal could carry
            // it — every canonical 200 has a body and every static an
            // explicit `Content-Length: 0`.
            if (response.status == 101) {
                return .{ .body_len = 0, .violation = null };
            }
            if (response.status == 204) return noContentVerdict(&response);
            if (response.status == 304) return notModifiedVerdict(&response);
            if (entry.method == .head) return headVerdict(&response, entry);
            const page_body = pageBodyFor(entry, response.status);
            switch (response.framing) {
                .content_length => |length| return sizedVerdict(response.status, body, entry, page_body, length),
                // A page is always Content-Length framed — the loader
                // renders it that way — so either streaming framing on
                // one is the render inventing a shape.
                .chunked => {
                    if (response.status != 200 or page_body != null or entry.answered_here) {
                        return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
                    }
                    return chunkedVerdict(body);
                },
                .until_close => {
                    if (response.status != 200 or page_body != null or entry.answered_here) {
                        return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
                    }
                    return untilCloseVerdict(body);
                },
                // No canonical 200 is bodiless, and the statics carry an
                // explicit Content-Length: 0.
                .none => return .{
                    .body_len = 0,
                    .violation = ClientError.ResponseCorrupted,
                },
            }
        }

        /// A 204 says by its status that nothing follows (RFC 9110
        /// §15.3.5), so a framing field on one is a lie in either
        /// direction (§8.6, §6.4.1) — whatever framing it implies.
        fn noContentVerdict(response: *const parser.ResponseHead) BodyVerdict {
            assert(response.status == 204);
            const framed = headerPresent(response.headers, "Content-Length") or
                headerPresent(response.headers, "Transfer-Encoding");
            if (framed) return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
            return .{ .body_len = 0, .violation = null };
        }

        /// A 304 has no content either (RFC 9110 §15.4.5): no body, no
        /// transfer coding to frame one, and a length only if it is the one
        /// the GET would have carried (§8.6). Its origin declares none.
        fn notModifiedVerdict(response: *const parser.ResponseHead) BodyVerdict {
            assert(response.status == 304);
            if (headerPresent(response.headers, "Transfer-Encoding")) {
                return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
            }
            if (parser.headerValue(response.headers, "Content-Length")) |length| {
                const declared = std.fmt.parseUnsigned(u32, length, 10) catch
                    return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
                if (declared != canon.sized_body.len) return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
            }
            return .{ .body_len = 0, .violation = null };
        }

        /// A HEAD is answered with a head alone (RFC 9110 §9.3.2). The
        /// origin's 200 says the length a GET would carry, and the proxy
        /// relays it as it does any other field; anything else it says is
        /// the proxy's own, with no body after it either way.
        fn headVerdict(response: *const parser.ResponseHead, entry: Spec) BodyVerdict {
            assert(entry.method == .head);
            assert(response.status >= 200);
            if (response.status == 200 and pageBodyFor(entry, response.status) == null) {
                const length = parser.headerValue(response.headers, "Content-Length") orelse
                    return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
                const declared = std.fmt.parseUnsigned(u32, length, 10) catch
                    return .{ .body_len = 0, .violation = ClientError.ResponseCorrupted };
                if (declared != canon.sized_body.len) return body_corrupted;
            }
            return .{ .body_len = 0, .violation = null };
        }

        /// A Content-Length body: a configured page's, byte-exact (#159) —
        /// rendered once at load, so any drift is the static path
        /// corrupting immutable memory; the #240 final recipient's, which
        /// answers in headers alone; the origin's canonical sized one; or a
        /// static's empty one.
        fn sizedVerdict(status: u16, body: []const u8, entry: Spec, page_body: ?[]const u8, length: u64) ?BodyVerdict {
            assert(status >= 200);
            if (page_body) |expected| {
                if (length != expected.len) return body_corrupted;
                return prefixVerdict(body, expected, @intCast(length));
            }
            if (status == 200 and entry.answered_here) {
                if (length != 0) return body_corrupted;
                return .{ .body_len = 0, .violation = null };
            }
            if (status == 200) {
                if (length != canon.sized_body.len) return body_corrupted;
                return prefixVerdict(body, canon.sized_body, @intCast(length));
            }
            if (length != 0) return body_corrupted;
            return .{ .body_len = 0, .violation = null };
        }

        /// The FIN delimits this body, so it is transcript-final: bytes
        /// beyond the canonical body — or past where the close must fall —
        /// are corruption, and whatever arrived counts as the (possibly
        /// cut) complete response.
        fn untilCloseVerdict(body: []const u8) BodyVerdict {
            assert(canon.until_close_body.len >= 1);
            if (body.len > canon.until_close_body.len) return body_corrupted;
            const have: u32 = @intCast(body.len);
            if (!std.mem.eql(u8, body[0..have], canon.until_close_body[0..have])) {
                return .{ .body_len = have, .violation = ClientError.ResponseBodyCorrupted };
            }
            return .{ .body_len = have, .violation = null };
        }

        /// Counts one complete response into the walk — its status, its
        /// persistence, its trailer section — once every check of it has
        /// passed but the trailer one, which needs whether the body ended
        /// with the section.
        fn recordComplete(walk: *Walk, response: *const parser.ResponseHead, verdict: BodyVerdict) ?ClientError {
            assert(walk.complete_count < responses_max);
            assert(verdict.violation == null);
            if (verdict.trailers) assert(response.framing == .chunked);
            const body_len = verdict.body_len;
            if (trailerViolation(response, verdict.trailers)) |violation| return violation;
            walk.statuses[walk.complete_count] = response.status;
            walk.keep_alives[walk.complete_count] = response.keep_alive;
            walk.complete_count += 1;
            walk.interims_pending = 0;
            if (verdict.trailers) walk.trailers_count += 1;
            walk.offset += response.head_len + body_len;
            assert(walk.trailers_count <= walk.complete_count);
            return null;
        }

        /// A whole chunked answer carries the trailer section its head owed,
        /// and only then (§7): the proxy relays the section, and the head's
        /// `Trailer` announcement with it, verbatim.
        fn trailerViolation(response: *const parser.ResponseHead, heard: bool) ?ClientError {
            assert(response.status >= 100);
            if (response.framing != .chunked) return null;
            const owed = headerEquals(response.headers, canon.response_trailer_owed_header, "1");
            const announced = headerEquals(response.headers, "Trailer", canon.response_trailer_name);
            if (owed != heard) return ClientError.TrailersMismatched;
            if (owed != announced) return ClientError.TrailersMismatched;
            return null;
        }

        /// A chunked canonical 200, decoded rather than matched: the proxy
        /// frames an HTTP/2 origin's answer one chunk per DATA run, so the
        /// chunk sizes are its own, and only the payload and the section
        /// after the last chunk are the origin's. The payload must be a
        /// prefix of the chunked body, and whole once the last chunk says
        /// the end. Null while a legal answer is still arriving.
        fn chunkedVerdict(body: []const u8) ?BodyVerdict {
            const canonical = canon.chunked_body;
            var at: usize = 0;
            var payload: usize = 0;
            // Every chunk but the last carries an octet of the body.
            for (0..canonical.len + 1) |_| {
                const size = switch (chunkSizeLine(body[at..])) {
                    .partial => return null,
                    .corrupt => return body_corrupted,
                    .size => |line| line,
                };
                at += size.line_len;
                assert(at <= body.len);
                if (size.value == 0) return chunkedEnd(body, at, payload == canonical.len);
                if (size.value > canonical.len - payload) return body_corrupted;
                const have = @min(size.value, body.len - at);
                if (!std.mem.eql(u8, body[at..][0..have], canonical[payload..][0..have])) return body_corrupted;
                if (have < size.value) return null;
                at += size.value;
                payload += size.value;
                const crlf = @min(2, body.len - at);
                if (!std.mem.eql(u8, body[at..][0..crlf], "\r\n"[0..crlf])) return body_corrupted;
                if (crlf < 2) return null;
                at += 2;
                assert(payload <= canonical.len);
            }
            return body_corrupted;
        }

        const ChunkSizeLine = union(enum) {
            partial,
            corrupt,
            size: struct { value: usize, line_len: usize },
        };

        /// A chunk's size line, `HEX CRLF` with no extension — what both the
        /// proxy and the chunked origins write.
        fn chunkSizeLine(bytes: []const u8) ChunkSizeLine {
            // The body's own length fits in this many hex digits.
            const digits_max = 4;
            comptime assert(canon.chunked_body.len < 1 << (4 * digits_max));
            var value: usize = 0;
            for (bytes, 0..) |octet, index| {
                if (index > digits_max) return .corrupt;
                if (octet == '\r') {
                    if (index == 0) return .corrupt;
                    if (index + 1 == bytes.len) return .partial;
                    if (bytes[index + 1] != '\n') return .corrupt;
                    assert(index >= 1 and index <= digits_max);
                    return .{ .size = .{ .value = value, .line_len = index + 2 } };
                }
                const digit = std.fmt.charToDigit(octet, 16) catch return .corrupt;
                value = value * 16 + digit;
            }
            assert(bytes.len <= digits_max + 1);
            return .partial;
        }

        /// After the last chunk: no section, or the trailing origin's one
        /// field (§7). A payload short of whole is a cut the proxy passed
        /// off as an answer when it framed the end.
        fn chunkedEnd(body: []const u8, at: usize, whole: bool) ?BodyVerdict {
            assert(at <= body.len);
            if (!whole) return body_corrupted;
            const rest = body[at..];
            const sections = [_][]const u8{ "\r\n", canon.chunked_trailer_section };
            for (sections, [_]bool{ false, true }) |section, trailers| {
                const have = @min(rest.len, section.len);
                if (!std.mem.eql(u8, rest[0..have], section[0..have])) continue;
                if (have < section.len) return null;
                assert(at + section.len <= std.math.maxInt(u32));
                return .{ .body_len = @intCast(at + section.len), .violation = null, .trailers = trailers };
            }
            return body_corrupted;
        }

        /// Verdict for a wire-exact canonical body: the received prefix
        /// must match byte-for-byte; short is incomplete (null), full is
        /// complete at exactly `wire_len`.
        fn prefixVerdict(body: []const u8, canonical: []const u8, wire_len: u32) ?BodyVerdict {
            assert(canonical.len == wire_len);
            const have: u32 = @intCast(@min(body.len, canonical.len));
            if (!std.mem.eql(u8, body[0..have], canonical[0..have])) {
                return .{ .body_len = have, .violation = ClientError.ResponseBodyCorrupted };
            }
            if (body.len < wire_len) return null;
            return .{ .body_len = wire_len, .violation = null };
        }
    };
}
