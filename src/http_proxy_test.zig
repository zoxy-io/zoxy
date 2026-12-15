//! Directed L7 scenarios over SimIo (§9), separate from the L4 harness
//! in server_test.zig so neither over-generalizes the other. Covers head
//! ingestion and static-response rejects (before any dial), and the full
//! upstream leg against a scripted HTTP origin: request head + framed
//! body forwarded, response head + framed body relayed back, byte-exact
//! under short transfers. Every scenario ends with counters reconciled
//! and all pools drained.

const std = @import("std");

const Balancer = @import("balancer.zig").Balancer;
const config_module = @import("config.zig");
const shed = @import("shed.zig");

/// The `Date` and `Server` every proxy-generated response carries
/// (#234), as this bed's clock renders them. `SimIo`'s wall clock starts
/// at a fixed epoch and a directed scenario rarely spans a second, so
/// this is the value nearly every expectation below wants — the few
/// scenarios that *do* cross a second spell their own, which is the
/// clock proving it is live rather than pinned.
const expected_date = "Date: Wed, 01 Jan 2020 00:00:00 GMT\r\nServer: zoxy\r\n";

/// The `Date` and `Server` the bed's *origin* sends on the fixtures that
/// carry them — deliberately unlike anything this proxy would write
/// (#234). A forwarded response keeps the origin's own headers, and an
/// origin spelling them the way the proxy does would make that property
/// invisible: the bytes would match whether they were passed through or
/// silently replaced.
const origin_date = "Date: Tue, 31 Dec 2019 23:59:59 GMT\r\nServer: origin/1.0\r\n";
const constants = @import("constants.zig");
const counters_module = @import("counters.zig");
const router = @import("http/router.zig");
const filter = @import("http/filter.zig");
const Io = @import("io/io.zig");
const parser = @import("http/parser.zig");
const Server = @import("Server.zig").Server;
const simulated = @import("io/simulated.zig");
const SimIo = simulated.Io;
const CertificateStore = @import("tls/CertificateStore.zig");
const Credentials = @import("tls/Credentials.zig");
const TlsClient = @import("tls/TestClient.zig").TestClient(SimIo);

const assert = std.debug.assert;
const repeat = @import("testing/bytes.zig").repeat;

// The throwaway self-signed fixtures (`tls/testdata/README.md`),
// embedded rather than read: this file runs under the Io seam.
const fixture_cert_pem = @embedFile("tls/testdata/cert.pem");
const fixture_key_pem = @embedFile("tls/testdata/key.pem");
/// The fixture certificate SAN a TLS client must offer.
const fixture_host_name = "spike.zoxy.test";

const extension = @import("extension.zig");
const ScriptedPicker = @import("testing/picker.zig").ScriptedPicker;
const ScriptedPolicy = @import("testing/policy.zig").ScriptedPolicy;
const ScriptedResponsePolicy = @import("testing/response_policy.zig").ScriptedResponsePolicy;
const ScriptedConnectionPolicy = @import("testing/connection_policy.zig").ScriptedConnectionPolicy;
const ScriptedHandler = @import("testing/handler.zig").ScriptedHandler;
const ScriptedConsultPolicy = @import("testing/consult.zig").ScriptedConsult(.closed);
const ScriptedConsultOpenPolicy = @import("testing/consult.zig").ScriptedConsult(.open);

/// The beds' runtime lists one picker and one request policy (#417), so a
/// scenario can select an instance of either; every scenario that selects
/// none runs the stock path.
const runtime: extension.Runtime = .{ .Io = SimIo, .extensions = .{
    .pickers = &.{ScriptedPicker},
    .request_policies = &.{ ScriptedPolicy, ScriptedConsultPolicy, ScriptedConsultOpenPolicy },
    .response_policies = &.{ScriptedResponsePolicy},
    .connection_policies = &.{ScriptedConnectionPolicy},
    .handlers = &.{ScriptedHandler},
} };
const ServerSim = Server(runtime);

/// A scripted HTTP client: sends `request` (the adversary may split the
/// send), then reads until the peer closes, recording the response bytes
/// and whether the close was an orderly FIN or an RST — the §7 property
/// (a delivered response must end in FIN, never a data-discarding RST).
const HttpClient = struct {
    io: *SimIo = undefined,
    server: *ServerSim = undefined,
    connect_completion: SimIo.Completion = .{},
    send_completion: SimIo.Completion = .{},
    recv_completion: SimIo.Completion = .{},
    delay_completion: SimIo.Completion = .{},
    read_delay_completion: SimIo.Completion = .{},
    socket: SimIo.Socket = undefined,
    address: std.Io.net.IpAddress = undefined,
    request: []const u8 = undefined,
    /// Hold the head back this long after connecting. The scenario that
    /// needs the head to land at a chosen instant (not at once, under the
    /// frozen intra-batch clock) sets it; 0 sends immediately.
    send_delay_ms: u32 = 0,
    /// Sent on the same connection once the first response is complete —
    /// sequential keep-alive, never pipelining.
    second_request: ?[]const u8 = null,
    /// Sent on the same connection `later_after_ms` after the first write
    /// is out, whatever has been heard: the next frames of a client that
    /// reads nothing, so they land once the server's answers back up.
    later_request: ?[]const u8 = null,
    later_after_ms: u32 = 0,
    /// An optional third write one more `later_after_ms` after the second.
    final_request: ?[]const u8 = null,
    /// A client that does not read at first (`reads` false) starts this
    /// long after connecting, once what it held back has backed up.
    reads_after_ms: u32 = 0,
    /// A client to start when this one finishes (upstream-reuse tests
    /// chain connections deterministically).
    next: ?*HttpClient = null,
    /// The last client begins the drain; a scenario that wants to watch
    /// the idle sweep instead arms a drain timer and clears this.
    drain_on_finish: bool = true,
    /// Close from the client side once the response is in, rather than
    /// waiting for the proxy to close. This is what an ordinary keep-alive
    /// client does — curl, a browser, any pooled HTTP client — and it is
    /// the only way to reach the read that ends an *idle* kept-alive
    /// connection, which no `Connection: close` scenario can.
    close_after_response: bool = false,
    /// Never read: a client whose socket fills and stays full, so what the
    /// proxy sends it waits on room that never comes.
    reads: bool = true,
    sent_len: u32 = 0,
    send_in_flight: bool = false,
    /// Past twice the proxy's head buffer: a response that fills that
    /// buffer and then grows in the render exceeds it, and the
    /// separate-excess scenario needs the whole response in one place to
    /// compare against — and an HTTPS origin's answer spans several TLS
    /// records (#296).
    receive_buffer: [64 * 1024]u8 = undefined,
    received_len: u32 = 0,
    outcome: Outcome = .pending,

    const Outcome = enum(u8) { pending, fin, reset };

    fn start(client: *HttpClient, io: *SimIo, server: *ServerSim, address: std.Io.net.IpAddress) void {
        client.startAt(io, server, .{ .ip = address });
    }

    /// Dial the proxy at whichever family this scenario binds (#303).
    /// `start` is the IP-only sugar over it, kept because every
    /// pre-existing scenario says `bindAddress()` and means one thing.
    fn startAt(client: *HttpClient, io: *SimIo, server: *ServerSim, address: Io.Address) void {
        client.io = io;
        client.server = server;
        // Only the IP arm has an address to remember; a socket-file
        // scenario never reads this field back.
        if (address == .ip) {
            client.address = address.ip;
        }
        io.connect(&address, &client.connect_completion, HttpClient, client, onConnect);
    }

    fn onConnect(client: *HttpClient, result: Io.ConnectError!SimIo.Socket) void {
        client.socket = result catch unreachable;
        if (client.reads) client.armRecv();
        if (!client.reads and client.reads_after_ms != 0) {
            client.io.timerStart(
                &client.read_delay_completion,
                @as(u64, client.reads_after_ms) * std.time.ns_per_ms,
                HttpClient,
                client,
                onReadDelay,
            );
        }
        // An empty request is a client that connects and says nothing —
        // a legal shape the proxy has its own answer for (the idle
        // window, never the #235 head budget), and one the simulator's
        // own l7 client has always been able to express. Guarded here
        // rather than asserted against, so a bed can state that boundary.
        if (client.request.len == 0) return;
        if (client.send_delay_ms == 0) {
            client.armSend();
            return;
        }
        client.io.timerStart(
            &client.delay_completion,
            @as(u64, client.send_delay_ms) * std.time.ns_per_ms,
            HttpClient,
            client,
            onSendDelay,
        );
    }

    fn onSendDelay(client: *HttpClient, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels the client's send delay.
        // The server may have reaped the silent connection while the delay
        // ran; its socket is already closed, so there is nothing to send.
        if (client.outcome != .pending) return;
        client.armSend();
    }

    fn armSend(client: *HttpClient) void {
        assert(client.sent_len < client.request.len);
        assert(!client.send_in_flight);
        client.send_in_flight = true;
        client.io.send(
            client.socket,
            client.request[client.sent_len..],
            &client.send_completion,
            HttpClient,
            client,
            onSend,
        );
    }

    fn onSend(client: *HttpClient, result: Io.SendError!u32) void {
        client.send_in_flight = false;
        // A reject may close the connection before the whole request is
        // sent; a send failure then is expected, not an error.
        const sent = result catch {
            client.finish();
            return;
        };
        client.sent_len += sent;
        assert(client.sent_len <= client.request.len);
        if (client.sent_len < client.request.len) {
            client.armSend();
            return;
        }
        if (client.later_request != null and client.outcome == .pending) {
            client.io.timerStart(
                &client.delay_completion,
                @as(u64, client.later_after_ms) * std.time.ns_per_ms,
                HttpClient,
                client,
                onLater,
            );
            return;
        }
        client.finish();
    }

    fn onReadDelay(client: *HttpClient, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels the client's timer.
        if (client.outcome != .pending) return;
        client.reads = true;
        client.armRecv();
    }

    fn onLater(client: *HttpClient, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels the client's timer.
        const later = client.later_request.?;
        client.later_request = client.final_request;
        client.final_request = null;
        // The server may have ended the connection meanwhile.
        if (client.outcome != .pending) return client.finish();
        client.request = later;
        client.sent_len = 0;
        client.armSend();
    }

    fn armRecv(client: *HttpClient) void {
        client.io.recv(
            client.socket,
            client.receive_buffer[client.received_len..],
            &client.recv_completion,
            HttpClient,
            client,
            onRecv,
        );
    }

    /// The peer's close ends this client — but not before its own send has
    /// drained: closing under a pending send would leave the simulator a
    /// stale handle (a §5 violation it asserts on), so whichever of the
    /// close and the send lands second finishes.
    fn finish(client: *HttpClient) void {
        if (client.outcome == .pending) return;
        if (client.send_in_flight) return;
        client.io.closeNow(client.socket);
        if (client.next) |successor| {
            client.next = null;
            successor.start(client.io, client.server, client.address);
            return;
        }
        if (client.drain_on_finish) {
            // Begin the drain so the run winds down instead of idling
            // on the armed accept — the L4 harness does the same.
            client.server.beginDrain();
        }
    }

    fn onRecv(client: *HttpClient, result: Io.RecvError!u32) void {
        const received = result catch |err| {
            client.outcome = if (err == error.Reset) .reset else .fin;
            client.finish();
            return;
        };
        assert(received >= 1);
        client.received_len += received;
        assert(client.received_len <= client.receive_buffer.len);
        client.maybeSendSecond();
        if (client.maybeCloseAfterResponse()) return;
        client.armRecv();
    }

    /// Whether the first response has fully arrived — head plus whatever
    /// body its framing declared.
    fn firstResponseComplete(client: *const HttpClient) bool {
        var storage: parser.HeaderStorage = undefined;
        const first = parser.parseResponseHead(
            client.receive_buffer[0..client.received_len],
            false,
            &storage,
            .get,
        ) catch return false; // Incomplete head: keep reading.
        const body_len: u32 = switch (first.framing) {
            .content_length => |length| @intCast(length),
            else => 0,
        };
        return client.received_len >= first.head_len + body_len;
    }

    /// Sequential keep-alive: once the first response is complete, send
    /// the queued second request on the same connection.
    fn maybeSendSecond(client: *HttpClient) void {
        const queued = client.second_request orelse return;
        if (!firstResponseComplete(client)) return;
        client.second_request = null;
        client.request = queued;
        client.sent_len = 0;
        client.armSend();
    }

    /// Hang up from this end once the exchange is done, leaving the proxy
    /// to observe the close on a connection it was keeping alive. Returns
    /// whether the client is finished, so the caller does not re-arm a
    /// read on a socket that is gone.
    fn maybeCloseAfterResponse(client: *HttpClient) bool {
        if (!client.close_after_response) return false;
        if (client.second_request != null) return false;
        if (!firstResponseComplete(client)) return false;
        // The connection ended cleanly; that this end sent the FIN rather
        // than received one is not a distinction any caller draws.
        client.outcome = .fin;
        client.finish();
        return true;
    }

    fn response(client: *const HttpClient) []const u8 {
        return client.receive_buffer[0..client.received_len];
    }
};

/// A scripted HTTP origin: reads requests (head + framed body, tracked
/// with zoxy's own parser so the test asserts on exactly what the proxy
/// forwarded) and answers each with the canned `response`. It keeps its
/// connection alive between requests — parked upstream connections come
/// back to it — unless `close_after_response` scripts the origin-side
/// close (until-close bodies, and the stale-parked scenario). Two
/// connections per scenario: the second accept serves the §7 replay's
/// fresh dial; tests that must prove reuse assert `accepted_count == 1`.
const HttpOrigin = struct {
    io: *SimIo = undefined,
    listener: SimIo.Listener = undefined,
    accept_completion: SimIo.Completion = .{},
    listening: bool = false,
    response: []const u8 = "",
    close_after_response: bool = false,
    /// Read the whole request, then never answer — the stalled origin
    /// that drives the §8 request-deadline 504 verdict.
    mute: bool = false,
    /// Stall from the Nth request onward instead of from the first:
    /// `maxInt` (the default) never stalls, `1` stalls the second and
    /// later. The only way to reach the *reuse* path with a stalled
    /// exchange — a parked upstream exists only after one was served.
    mute_after_served: u32 = std.math.maxInt(u32),
    /// From the Nth request on, answer with a bare `100 Continue` and
    /// close (#232). The sibling of `mute_after_served`, and for the same
    /// reason: it is the only way to park an upstream on a served
    /// exchange and then have the *reused* one relay an interim and die,
    /// which is the shape that decides whether a replay is legal.
    interim_then_close_after_served: u32 = std.math.maxInt(u32),
    /// Answer a request with a body with a bare `100 Continue` as soon as
    /// its head is in, before reading any of the body, as an origin
    /// answering `Expect: 100-continue` does (RFC 9110 §10.1.1). Then it
    /// reads and answers nothing more, so the proxy's body pump stays
    /// armed against it. A bodiless request is answered as `response`.
    interim_before_body: bool = false,
    /// Close the second accepted connection immediately: the replayed
    /// try fails too, pinning the one-replay budget (§7).
    close_second_at_accept: bool = false,
    /// The second accept serves the §7 replay's fresh dial, and a
    /// `check` scenario's probes each accept-and-vanish too — hence four
    /// slots, not two. Tests that must prove reuse assert
    /// `accepted_count == 1`.
    /// Client-driven dials (fresh, replay, post-ejection) plus one per
    /// http health probe, which accepts and hangs up but still consumes a
    /// slot — conns are tracked monotonically, never recycled. Tests that
    /// must prove reuse assert `accepted_count == 1` regardless.
    conns: [16]OConn = @splat(.{}),
    accepted_count: u32 = 0,
    requests_served: u32 = 0,
    /// Read a second request in full, then lose the connection before replying.
    close_on_reuse: bool = false,

    const OConn = struct {
        origin: *HttpOrigin = undefined,
        socket: SimIo.Socket = undefined,
        recv_completion: SimIo.Completion = .{},
        send_completion: SimIo.Completion = .{},
        request_buffer: [16384]u8 = undefined,
        request_len: u32 = 0,
        /// Start of the request currently being read; earlier requests
        /// stay captured in the buffer for the tests' assertions.
        request_offset: u32 = 0,
        request_complete: bool = false,
        /// This connection answers a bare interim and dies (#232).
        interim_then_close: bool = false,
        /// This connection answered its head with an early interim and
        /// does nothing more (`interim_before_body`).
        early_interim: bool = false,
        closed: bool = false,
        /// Total bytes expected for the current request (head + framed
        /// body), known once its head parses. 0 means not parsed yet.
        request_expected: u32 = 0,
        /// The request in flight is chunked, so its total is unknown and
        /// this connection only drains (#236).
        chunked_request: bool = false,
        /// A chunked request body's end, found as it arrives: an origin
        /// answers once the last chunk is in, as a real one does (#275).
        chunk_scanner: parser.ChunkedScanner = .{},
        chunk_scanned: u32 = 0,
        response_sent: u32 = 0,

        fn armRecv(oconn: *OConn) void {
            oconn.origin.io.recv(
                oconn.socket,
                oconn.request_buffer[oconn.request_len..],
                &oconn.recv_completion,
                OConn,
                oconn,
                onRecv,
            );
        }

        fn onRecv(oconn: *OConn, result: Io.RecvError!u32) void {
            const received = result catch {
                oconn.origin.io.closeNow(oconn.socket);
                oconn.closed = true;
                return;
            };
            oconn.request_len += received;
            oconn.tryAdvance();
        }

        /// Parse the head once to learn the total request size (head +
        /// content-length body — the only body shape these tests send),
        /// then read until the whole request has arrived and respond.
        fn tryAdvance(oconn: *OConn) void {
            if (oconn.request_expected == 0) {
                var storage: parser.HeaderStorage = undefined;
                const request = parser.parseRequestHead(
                    oconn.request_buffer[oconn.request_offset..oconn.request_len],
                    false,
                    &storage,
                    null,
                ) catch |err| {
                    if (err == error.Incomplete) {
                        oconn.armRecv();
                        return;
                    }
                    oconn.origin.io.closeNow(oconn.socket);
                    oconn.closed = true;
                    return;
                };
                const body_length: u32 = switch (request.framing) {
                    .content_length => |length| @intCast(length),
                    // A chunked body has no length to expect (#236's
                    // streaming half is the only thing that sends one
                    // here). Read whatever arrives and let the proxy's own
                    // verdict — a teardown at the cap — end the exchange;
                    // the assert below would otherwise fire on the first
                    // body byte, since nothing was expected past the head.
                    .chunked => {
                        oconn.chunked_request = true;
                        oconn.request_expected = request.head_len;
                        // The body may have come with the head: look at it
                        // before reading on.
                        return oconn.tryAdvance();
                    },
                    else => 0,
                };
                oconn.request_expected = request.head_len + body_length;
                if (oconn.origin.interim_before_body and body_length >= 1) {
                    oconn.early_interim = true;
                    return oconn.armSend();
                }
            }
            if (oconn.chunked_request) {
                if (!oconn.chunkedBodyDone()) {
                    oconn.armRecv();
                    return;
                }
                oconn.request_expected = oconn.request_len - oconn.request_offset;
            }
            const current_len = oconn.request_len - oconn.request_offset;
            assert(current_len <= oconn.request_expected);
            if (current_len < oconn.request_expected) {
                oconn.armRecv();
                return;
            }
            oconn.request_complete = true;
            if (oconn.origin.close_on_reuse) {
                if (oconn.request_offset > 0) {
                    oconn.origin.io.closeNow(oconn.socket);
                    oconn.closed = true;
                    return;
                }
            }
            if (oconn.origin.mute or
                oconn.origin.requests_served >= oconn.origin.mute_after_served)
            {
                // The stalled origin: request read in full, no answer, no
                // armed op — the proxy's deadline is the only way out.
                // `mute_after_served` stalls only from the Nth request on,
                // so a test can park an upstream on a served exchange and
                // then stall the *reused* one.
                return;
            }
            if (oconn.origin.requests_served >= oconn.origin.interim_then_close_after_served) {
                oconn.interim_then_close = true;
            }
            oconn.armSend();
        }

        /// Scan what arrived of a chunked body since the last look; true
        /// once its last chunk is in. A body the scanner refuses never ends,
        /// and the proxy's own verdict is what closes on it.
        fn chunkedBodyDone(oconn: *OConn) bool {
            const body_start = oconn.request_offset + oconn.request_expected;
            if (oconn.chunk_scanned < body_start) oconn.chunk_scanned = body_start;
            if (oconn.chunk_scanned == oconn.request_len) return false;
            const progress = oconn.chunk_scanner.feed(
                oconn.request_buffer[oconn.chunk_scanned..oconn.request_len],
            ) catch return false;
            oconn.chunk_scanned += progress.consumed;
            return progress.done;
        }

        fn responseBytes(oconn: *const OConn) []const u8 {
            if (oconn.interim_then_close or oconn.early_interim) return "HTTP/1.1 100 Continue\r\n\r\n";
            return oconn.origin.response;
        }

        fn armSend(oconn: *OConn) void {
            assert(oconn.response_sent < oconn.responseBytes().len);
            oconn.origin.io.send(
                oconn.socket,
                oconn.responseBytes()[oconn.response_sent..],
                &oconn.send_completion,
                OConn,
                oconn,
                onSend,
            );
        }

        fn onSend(oconn: *OConn, result: Io.SendError!u32) void {
            const sent = result catch {
                oconn.origin.io.closeNow(oconn.socket);
                oconn.closed = true;
                return;
            };
            oconn.response_sent += sent;
            if (oconn.response_sent < oconn.responseBytes().len) {
                oconn.armSend();
                return;
            }
            // The early interim is out; this origin now neither reads nor
            // answers.
            if (oconn.early_interim) return;
            if (oconn.interim_then_close) {
                // The interim went out and the origin dies on it: the
                // client has been told to go ahead by an origin that then
                // stopped answering.
                oconn.origin.io.closeNow(oconn.socket);
                oconn.closed = true;
                return;
            }
            oconn.origin.requests_served += 1;
            if (oconn.origin.close_after_response) {
                oconn.origin.io.closeNow(oconn.socket);
                oconn.closed = true;
                return;
            }
            // Keep-alive: the next request appends after this one (the
            // buffer keeps every request for the tests' assertions).
            oconn.request_offset = oconn.request_len;
            oconn.request_expected = 0;
            oconn.response_sent = 0;
            oconn.armRecv();
        }
    };

    fn start(origin: *HttpOrigin, io: *SimIo, address: std.Io.net.IpAddress) !void {
        origin.io = io;
        origin.listener = try io.listen(&.{ .ip = address }, null);
        origin.listening = true;
        origin.armAccept();
    }

    /// The same origin on a socket path (#303): everything past the
    /// listen is identical, which is the fact the scenarios below rest
    /// on — a UDS is a stream socket with a different name, so the L7
    /// path above the dial cannot tell which it got.
    fn startUnix(origin: *HttpOrigin, io: *SimIo, path: []const u8) !void {
        origin.io = io;
        origin.listener = try io.listen(&.{ .unix = path }, null);
        origin.listening = true;
        origin.armAccept();
    }

    fn armAccept(origin: *HttpOrigin) void {
        // Again, unless the origin stopped listening: an accept that won its
        // race against the listener's cancel delivers a connection, and the
        // listener is gone after it.
        if (!origin.listening) return;
        origin.io.accept(origin.listener, &origin.accept_completion, HttpOrigin, origin, onAccept);
    }

    fn onAccept(origin: *HttpOrigin, result: Io.AcceptError!SimIo.Socket) void {
        const socket = result catch |err| {
            assert(err == error.Canceled);
            return;
        };
        assert(origin.accepted_count < origin.conns.len);
        const oconn = &origin.conns[origin.accepted_count];
        origin.accepted_count += 1;
        if (origin.close_second_at_accept and origin.accepted_count == 2) {
            // The replay's fresh dial meets an instant close: its try
            // fails with no response byte, and no second replay exists.
            origin.io.closeNow(socket);
            oconn.closed = true;
            return;
        }
        oconn.origin = origin;
        oconn.socket = socket;
        oconn.armRecv();
        origin.armAccept();
    }

    /// Close still-open origin-side connections at scenario end so the
    /// socket leak check is exact — their EOF delivery may race the loop
    /// stop (the L4 harness does the same).
    fn closeRemaining(origin: *HttpOrigin) void {
        for (origin.conns[0..origin.accepted_count]) |*oconn| {
            if (!oconn.closed) {
                origin.io.closeNow(oconn.socket);
                oconn.closed = true;
            }
        }
    }

    fn stopListening(origin: *HttpOrigin) void {
        if (origin.listening) {
            origin.io.listenClose(origin.listener);
            origin.listening = false;
        }
    }
};

/// The #296 scenarios' HTTPS origin: HTTP/1.1 behind TLS, the trust
/// fixtures' leaf for `origin.zoxy.test` (`testing/https_origin.zig`).
const HttpsOrigin = @import("testing/https_origin.zig").HttpsOrigin(SimIo, 4);

/// Single-listener L7 harness: one http listener, a scripted origin, one
/// client.
/// One per-endpoint labeled value (#179). `Labeled`'s read path is the
/// exposition, so nothing exposes a single value — a test that wants
/// *attribution* rather than a total has to index the table. Named here
/// so the passive-ejection work (#230), which asks "which endpoint" of
/// nearly every signal it adds, does not spread raw field access through
/// these tests.
fn endpointCounter(
    server: anytype,
    comptime family: counters_module.Labeled.EndpointFamily,
    cluster_index: u16,
    endpoint_index: u16,
) u64 {
    const table = @field(server.labeled, @tagName(family));
    return table[server.upstreams.keys.key(cluster_index, endpoint_index)].get();
}

const Http1Bed = struct {
    arena_state: std.heap.ArenaAllocator,
    sim_io: SimIo,
    endpoints: [2]Io.Address,
    endpoints_count: u16,
    clusters: [1]config_module.Config.Cluster,
    routes: [1]router.Route,
    listeners: [1]config_module.Config.Listener,
    config: config_module.Config,
    server: ServerSim,
    origin: HttpOrigin,
    /// The HTTP/2 origin an `origin_h2` scenario answers from (§7).
    h2_origin: H2TestOrigin,
    /// The HTTPS origin an `origin_https` scenario answers from (#296).
    https_origin: HttpsOrigin,
    client: HttpClient,
    client2: HttpClient,
    drain_timer_completion: SimIo.Completion,
    origin_stop_completion: SimIo.Completion,
    certificates: ?CertificateStore,

    const idle_timeout_ms: u32 = 1000;
    /// Deliberately 20× tighter than the idle timeout so a test can witness
    /// the §8 dial re-base: a hung L7 dial must fire 504 at this budget, not
    /// the far looser head-read/idle deadline (finding #1).
    const connect_timeout_ms: u32 = 50;

    pub fn bindAddress() std.Io.net.IpAddress {
        return std.Io.net.IpAddress.parseLiteral("127.0.0.1:8080") catch unreachable;
    }

    fn originAddress() std.Io.net.IpAddress {
        return std.Io.net.IpAddress.parseLiteral("127.0.0.1:9000") catch unreachable;
    }

    /// The same origin reached over a socket path (#303) — the shape a
    /// zoxy on the same host as its application actually deploys in.
    const origin_socket_path = "/run/zoxy-test/origin.sock";

    /// Where a `unix_listener` scenario accepts (#303) — the other half
    /// of the same deployment, zoxy reached through a file by something
    /// local rather than over a port.
    const listener_socket_path = "/run/zoxy-test/zoxy.sock";

    /// An address no origin binds, so `SimIo` refuses every dial to it
    /// through its own listener lookup — the same answer a kernel gives
    /// for a port nothing is on, and the failure #181 exists to survive.
    fn refusingEndpointAddress() std.Io.net.IpAddress {
        return std.Io.net.IpAddress.parseLiteral("127.0.0.1:9002") catch unreachable;
    }

    const Options = struct {
        seed: u64,
        /// The simulator's short transfers (`simulated.short_transfers`):
        /// half of all sends and receives cut short, at a uniform length.
        short_transfers: bool = false,
        /// Terminate TLS on the one listener (#125). The bed loads the
        /// checked-in fixtures and hands them over before `start`,
        /// standing in for what `zoxy.App` does — this file runs under the Io
        /// seam, where a filesystem is what does not exist.
        tls: bool = false,
        /// #304: the TLS listener's client CA, when `tls` is set.
        tls_client_ca: ?config_module.Config.Listener.ClientCa = null,
        /// A socket's receive buffer, the most one receive can deliver,
        /// null for the simulator's 4 KiB (§9). The default is narrower
        /// than a head buffer, so no delivery can fill one in a single
        /// read; a scenario that needs the shape production takes raises
        /// it. Independent of `short_transfers`, which cuts short what the
        /// buffer was willing to carry.
        socket_buffer_bytes: ?u32 = null,
        origin_response: []const u8 = "",
        /// The bed's origin speaks HTTP/2 by prior knowledge (§7): the
        /// cluster is `h2c`, and `h2_origin` answers in place of `origin`.
        origin_h2: bool = false,
        /// That origin is behind TLS (the cluster is `h2`): the proxy must
        /// verify it as `origin_tls_name` against the fixtures' CA, and it
        /// selects from `origin_tls_alpn`.
        origin_tls: bool = false,
        origin_tls_name: []const u8 = "origin.zoxy.test",
        origin_tls_alpn: []const []const u8 = &.{"h2"},
        /// The bed's origin speaks HTTP/1.1 over TLS (#296): the cluster
        /// is `http1` with `tls`, verified as `origin_tls_name`, and
        /// `https_origin` answers, selecting from `origin_https_alpn`.
        origin_https: bool = false,
        origin_https_alpn: []const []const u8 = &.{"http/1.1"},
        upstream_tls_sessions: u32 = 2,
        h2_origin_connections: u32 = 2,
        /// The #181 dial-retry budget on the bed's one cluster.
        retries: u16 = 0,
        /// #393's cluster-wide budget on retry dials in flight.
        retry_budget: ?u16 = null,
        /// The #180 upgrade allowlist and tunnel pool. Both off by
        /// default, which is the shape every pre-#180 config has.
        upgrades: config_module.Config.Listener.Upgrades = .{},
        tunnels: u32 = 0,
        /// h2c by prior knowledge on the one listener (#275), and the
        /// session and shared-stream pools it draws on. All off by
        /// default — the shape of every config until the knobs land.
        h2c: bool = false,
        h2_connections: u32 = 0,
        stream_slots: u32 = 0,
        /// What a `tls` listener offers in ALPN (#271), `h2` included
        /// (#275) — set straight on the listener, as `h2c` is.
        alpn: []const []const u8 = config_module.alpn.http_default,
        /// The listener's key-exchange groups, as `tls.groups` resolves.
        groups: []const u16 = config_module.group.default_offer,
        /// The §8 drain deadline. The bed's default is a real one; a
        /// tunnel scenario needs the zero case, which is production's
        /// default and the one #180 had to answer for.
        drain_deadline_ms: u32 = 1000,
        /// The #235 head-read budget; absent mirrors the bed's idle window.
        head_timeout_ms: ?u32 = null,
        /// The #236 request-body cap; 0 accepts any size.
        max_body_bytes: u64 = constants.request_body_bytes_default,
        /// The §5 relay buffer half: what an HTTP/2 stream's request body
        /// window is sized from (#275), so a scenario can make it small.
        relay_buffer_bytes: u32 = constants.relay_buffer_bytes_default,
        /// The #237 keep-alive request cap; 0 is unlimited.
        keepalive_requests: u32 = constants.keepalive_requests_default,
        /// Put an endpoint nothing listens on *ahead* of the origin, so
        /// the first pick of an `rr` cluster is always the one that
        /// refuses and the retry is the only way to reach the origin.
        refusing_endpoint_first: bool = false,
        origin_listens: bool = true,
        origin_closes: bool = false,
        /// The origin reads the whole request and never answers (§8 504).
        origin_mute: bool = false,
        /// The origin answers this many requests and stalls from then on,
        /// so a test can stall a *reused* upstream rather than a fresh
        /// dial. Default never stalls.
        origin_mute_after_served: u32 = std.math.maxInt(u32),
        /// From the Nth request on, the origin answers `100 Continue` and
        /// closes — the reused-upstream-dies-after-an-interim shape.
        origin_interim_then_close_after_served: u32 = std.math.maxInt(u32),
        origin_interim_before_body: bool = false,
        /// The origin closes the second accepted connection at accept —
        /// the replayed try fails too, pinning the one-replay budget.
        close_second_at_accept: bool = false,
        /// Pool sizes, injectable so a test can cross the §8 watermarks.
        conn_slots: u32 = 4,
        relay_buffers: u32 = 2,
        upstream_slots: u32 = 2,
        /// The §5 head-buffer ring; null follows conn_slots (never
        /// sheds), a number drives the `l7_shed_head_buffers` rung.
        head_buffers: ?u32 = null,
        /// The §5 upstream head pool; null follows upstream_slots (never
        /// sheds), a number drives `l7_shed_upstream_head_buffers`.
        upstream_head_buffers: ?u32 = null,
        /// Bytes per head buffer — the configured largest-accepted head.
        head_buffer_bytes: u32 = constants.head_buffer_bytes_default,
        /// The §6 absolute age cap; 0 (the default) disables it. A cap the
        /// exchange outlives clamps every stored deadline to it, so a
        /// re-based target can already be in the past.
        max_lifetime_ms: u32 = 0,
        /// The §8 per-exchange cap; 0 (the default) disables it. Unlike the
        /// age cap it starts at routing, so a test sets it against the
        /// origin's response delay rather than the connection's birth.
        request_timeout_ms: u32 = 0,
        /// Hold the client's head back this long after it connects, so it
        /// lands at a chosen instant rather than at once.
        send_delay_ms: u32 = 0,
        /// Delay every completion by up to this, which lets a deadline land
        /// inside an op that would otherwise finish first (#509).
        delay_ns_max: u64 = 0,
        /// The single route's prefix; "/" is the catch-all. A narrower
        /// prefix lets a test drive the no-route 404 path (§7).
        route_prefix: []const u8 = "/",
        /// The single route's host scope; null is any-host. A canonical
        /// host lets a test drive host routing and its 404 (§7).
        route_host: ?[]const u8 = null,
        /// The listener's §7 request filter rules; empty by default so
        /// existing scenarios are unfiltered. A test supplies compiled
        /// rules to drive the filter reject/edit paths.
        request_filters: []const filter.Rule = &.{},
        /// #417's request policies on the listener, selected from the
        /// beds' runtime; empty for every other scenario.
        request_policies: []const extension.Selection = &.{},
        /// #417's request policies on the bed's one route.
        route_request_policies: []const extension.Selection = &.{},
        /// #437's consult slots, for a consulting policy to ask from.
        consult_slots: u32 = 0,
        /// #434's handler on the bed's one route, in place of its cluster.
        route_handler: ?*ScriptedHandler = null,
        /// #425's connection policies on the listener.
        connection_policies: []const extension.Selection = &.{},
        /// #424's response policies on the listener and on its one route.
        response_policies: []const extension.Selection = &.{},
        route_response_policies: []const extension.Selection = &.{},
        /// The listener's #175 response filter rules; empty by default
        /// on the same terms.
        response_filters: []const filter.ResponseRule = &.{},
        /// The §7 client-address forwarding mode; null (the default)
        /// leaves `X-Forwarded-For` untouched, as every pre-existing
        /// scenario expects.
        forwarded: ?config_module.Config.Listener.Forwarded = null,
        /// The #300 opt-in; off by default, so every pre-existing
        /// scenario still asserts on pages with no `Proxy-Status`.
        proxy_status: bool = false,
        /// Accept on a socket file instead of a TCP port (#303). Off by
        /// default: every pre-existing scenario is about something other
        /// than which family the *client* leg speaks.
        unix_listener: bool = false,
        /// Reach the origin over a Unix socket instead of loopback
        /// (#303). Off by default: every pre-existing scenario is about
        /// something other than which family the upstream leg speaks.
        unix_origin: bool = false,
        /// Turn the §8 access log on. Off by default so every existing
        /// scenario keeps paying nothing for it; a test that turns it on
        /// reads the emitted lines straight out of SimIo's virtual sink.
        access_log: bool = false,
        /// The #140 headers each line records; empty for every
        /// pre-existing scenario, so their lines stay byte-identical.
        /// Names must already be lowercase — the loader lowercases, and
        /// a bed builds its `Config` directly.
        access_log_request_headers: []const []const u8 = &.{},
        access_log_response_headers: []const []const u8 = &.{},
        /// §7 active health checks on the one cluster; null by default so
        /// existing scenarios see no probe traffic.
        check: ?config_module.Config.Cluster.Check = null,
        /// §7 passive ejection on the one cluster (#230); null by default
        /// so no pre-existing scenario can have an endpoint removed under it.
        passive_ejection: ?config_module.Config.Cluster.PassiveEjection = null,
        /// §8 per-endpoint concurrency cap; null leaves the cluster
        /// uncapped, which is what every pre-existing scenario wants.
        max_inflight: ?u32 = null,
        /// #392's cluster-wide cap; null leaves the cluster uncapped.
        max_total_inflight: ?u32 = null,
        /// The #159 pre-rendered error pages; empty for every
        /// pre-existing scenario, so the comptime statics keep serving.
        error_pages: []const *const config_module.Config.StaticPage = &.{},
        /// The one cluster's §7 pick policy; p2c, the config default,
        /// for every pre-existing scenario.
        pick: config_module.Config.Cluster.Pick = .p2c,
        /// What a `hash` cluster keys on (#178); `source_ip` is inert
        /// beside any other policy, matching the loader's contract.
        hash_key: config_module.Config.Cluster.HashKey = .source_ip,
        /// Probe pacing for `check` scenarios — tight, so fall/rise fit
        /// inside a short virtual run.
        health_interval_ms: u32 = 40,
    };

    /// The bed's `Config`, assembled apart from the rest of `setUp` for
    /// the length limit. It is the natural half: everything here is what
    /// the *loader* would have produced, where the caller's remaining
    /// half is what the runtime does with it.
    fn buildConfig(bed: *Http1Bed, options: Options) void {
        bed.config = .{
            .listeners = &bed.listeners,
            .clusters = &bed.clusters,
            // `InitOptions` sizes the pools; the bed keeps `limits` at
            // its struct defaults, which is what every test before this
            // one was measuring against. The #237 cap moved onto the
            // listener with the freeze (#305) and is set there.
            .limits = .{},
            .connect_timeout_ms = connect_timeout_ms,
            .idle_timeout_ms = idle_timeout_ms,
            // Mirrors the idle window unless a test is about the split
            // (#235): the bed's timeouts are milliseconds, so a flat
            // default would sit far above the window it must tighten.
            .head_timeout_ms = options.head_timeout_ms orelse idle_timeout_ms,
            .drain_deadline_ms = options.drain_deadline_ms,
            .loop_watchdog_ms = 0,
            .max_lifetime_ms = options.max_lifetime_ms,
            .request_timeout_ms = options.request_timeout_ms,
            .tunnel_timeout_ms = constants.tunnel_ms_default,
            .access_log_sink = if (options.access_log) .stdout else null,
            .health_interval_ms = options.health_interval_ms,
            .error_pages = options.error_pages,
            .access_log_request_headers = options.access_log_request_headers,
            .access_log_response_headers = options.access_log_response_headers,
        };
    }

    /// The bed's one cluster: its endpoints and policies, and what its
    /// origins speak — HTTP/1.1, h2c, or HTTP/2 over TLS verified against
    /// the origin trust fixtures (§7). Split from `setUp` for the length
    /// limit.
    fn installCluster(bed: *Http1Bed, arena: std.mem.Allocator, options: Options) !void {
        bed.clusters = .{.{
            .name = "origin",
            .endpoints = bed.endpoints[0..bed.endpoints_count],
            .check = options.check,
            .passive_ejection = options.passive_ejection,
            .max_inflight = options.max_inflight,
            .max_total_inflight = options.max_total_inflight,
            .pick = options.pick,
            .hash_key = options.hash_key,
            .retries = options.retries,
            .retry_budget = options.retry_budget,
            .protocol = if (options.origin_tls) .h2 else if (options.origin_h2) .h2c else .http1,
        }};
        if (!options.origin_tls and !options.origin_https) return;
        bed.clusters[0].tls = .{
            .server_name = options.origin_tls_name,
            .anchors = try trust.parseAnchors(arena, @embedFile("tls/testdata/origin-ca.pem")),
            .groups = config_module.group.default_offer,
        };
    }

    /// The listener this scenario binds. Split from `setUp` for the
    /// length limit, on the seam #303 made natural: what a listener
    /// accepts on is one decision, and everything `setUp` does around it
    /// is the same either way.
    fn installListener(bed: *Http1Bed, options: Options) void {
        bed.listeners = .{.{
            .bind_address = if (options.unix_listener)
                .{ .unix = listener_socket_path }
            else
                .{ .ip = bindAddress() },
            .bind_mode = null,
            .routes = &bed.routes,
            .request_filters = options.request_filters,
            .request_policies = options.request_policies,
            .response_policies = options.response_policies,
            .connection_policies = options.connection_policies,
            .response_filters = options.response_filters,
            .protocol = .http,
            .upgrades = options.upgrades,
            .h2c = options.h2c,
            .max_body_bytes = options.max_body_bytes,
            .keepalive_requests = options.keepalive_requests,
            .forwarded = options.forwarded,
            .proxy_status = options.proxy_status,
            // What `loadCertificates` loads the bed's store from.
            .tls = if (options.tls)
                .{
                    .cert_pem = fixture_cert_pem,
                    .key_pem = fixture_key_pem,
                    .label = "the bed's fixture",
                    .alpn = options.alpn,
                    .groups = options.groups,
                    .client_ca = options.tls_client_ca,
                }
            else
                null,
        }};
    }

    /// The cluster's endpoint list for one scenario. Split from `setUp`
    /// for the length limit, along the seam #303 made natural: which
    /// family the upstream leg speaks is one decision, and every other
    /// thing `setUp` wires is unaffected by it.
    fn installEndpoints(bed: *Http1Bed, options: Options) void {
        if (options.unix_origin) {
            // The refusing endpoint is an IP literal nothing binds, and
            // the two options answer the same question — a scenario that
            // asked for both would be asking which family a refusal has.
            assert(!options.refusing_endpoint_first);
            bed.endpoints = .{ .{ .unix = origin_socket_path }, undefined };
            bed.endpoints_count = 1;
            return;
        }
        bed.endpoints = if (options.refusing_endpoint_first)
            .{ .{ .ip = refusingEndpointAddress() }, .{ .ip = originAddress() } }
        else
            .{ .{ .ip = originAddress() }, .{ .ip = originAddress() } };
        bed.endpoints_count = if (options.refusing_endpoint_first) 2 else 1;
    }

    fn setUp(bed: *Http1Bed, gpa: std.mem.Allocator, options: Options) !void {
        bed.arena_state = std.heap.ArenaAllocator.init(gpa);
        errdefer bed.arena_state.deinit();
        const arena = bed.arena_state.allocator();

        var faults: simulated.Faults = if (options.short_transfers) simulated.short_transfers else .none;
        faults.delay_ns_max = options.delay_ns_max;
        // One number on both sides (§5): the ring the sim registers is
        // the limit the server accounts against — Server.init asserts
        // the match, so a bed cannot drift them apart.
        const head_buffers = options.head_buffers orelse options.conn_slots;
        try bed.sim_io.initSim(arena, .{
            .seed = options.seed,
            .faults = faults,
            .socket_buffer_bytes = options.socket_buffer_bytes orelse 4096,
            .buffer_group_count = head_buffers,
            .buffer_group_bytes = options.head_buffer_bytes,
        });
        bed.installEndpoints(options);
        try bed.installCluster(arena, options);
        bed.routes = .{.{
            .host = options.route_host,
            .prefix = options.route_prefix,
            .cluster_index = 0,
            .handler = if (options.route_handler) |handler| extension.select(runtime.extensions.handlers, handler) else null,
            .request_policies = options.route_request_policies,
            .response_policies = options.route_response_policies,
        }};
        bed.installListener(options);
        bed.buildConfig(options);
        try bed.server.init(arena, &bed.sim_io, &bed.config, .{
            .conn_slots = options.conn_slots,
            .relay_buffers = options.relay_buffers,
            .relay_buffer_bytes = options.relay_buffer_bytes,
            .upstream_slots = options.upstream_slots,
            .head_buffers = head_buffers,
            .upstream_head_buffers = options.upstream_head_buffers orelse options.upstream_slots,
            .head_buffer_bytes = options.head_buffer_bytes,
            .access_log_buffer_bytes = if (options.access_log)
                constants.access_log_buffer_bytes_default
            else
                0,
            .tls_engines = if (options.tls) options.conn_slots else 0,
            .tunnels = options.tunnels,
            .h2_connections = options.h2_connections,
            .stream_slots = options.stream_slots,
            .h2_origin_connections = if (options.origin_h2) options.h2_origin_connections else 0,
            // Two streams, as many as the connections' default: no
            // scenario has needed another figure.
            .h2_origin_streams = if (options.origin_h2) 2 else 0,
            .upstream_tls_sessions = if (options.origin_https) options.upstream_tls_sessions else 0,
            .consult_slots = options.consult_slots,
        });
        try bed.server.bindExtensions(&.{ .arena = arena });
        try bed.loadCertificates(arena, options.tls);
        try bed.server.start();
        bed.origin = .{
            .response = options.origin_response,
            .close_after_response = options.origin_closes,
            .mute = options.origin_mute,
            .mute_after_served = options.origin_mute_after_served,
            .interim_then_close_after_served = options.origin_interim_then_close_after_served,
            .interim_before_body = options.origin_interim_before_body,
            .close_second_at_accept = options.close_second_at_accept,
        };
        try bed.startOrigins(arena, options);
        bed.client = .{ .send_delay_ms = options.send_delay_ms };
        bed.client2 = .{};
        bed.drain_timer_completion = .{};
        bed.origin_stop_completion = .{};
    }

    /// The origin this scenario answers from: HTTP/1.1, HTTP/2 or HTTPS,
    /// on an address or a socket path — or none, for one that dials
    /// nothing listening. Split from `setUp` for the length limit.
    fn startOrigins(bed: *Http1Bed, arena: std.mem.Allocator, options: Options) !void {
        bed.h2_origin = .{ .tls = options.origin_tls, .tls_alpn = options.origin_tls_alpn };
        bed.https_origin = .{
            .response = options.origin_response,
            .close_after_response = options.origin_closes,
            .mute = options.origin_mute,
            .alpn = options.origin_https_alpn,
        };
        if (!options.origin_listens) return;
        if (options.origin_h2) {
            const address: Io.Address = if (options.unix_origin)
                .{ .unix = origin_socket_path }
            else
                .{ .ip = originAddress() };
            return bed.h2_origin.start(arena, &bed.sim_io, &address);
        }
        if (options.origin_https) {
            assert(!options.unix_origin);
            return bed.https_origin.start(arena, &bed.sim_io, originAddress());
        }
        if (options.unix_origin) return bed.origin.startUnix(&bed.sim_io, origin_socket_path);
        try bed.origin.start(&bed.sim_io, originAddress());
    }

    /// A sweep-observation scenario cannot let the client drive the drain
    /// (the drain reaps parked upstreams instantly); this timer drains
    /// after the idle sweep has had time to act.
    /// `armDrainTimer`, timed from the prober's first sweep rather than
    /// from now: #395 starts that sweep at a random offset into the first
    /// interval, so a health oracle that counts sweeps in a window has to
    /// open the window where the sweeps begin.
    fn armDrainAfterFirstSweep(bed: *Http1Bed, delay_ms: u32) void {
        const first_sweep_ns = bed.server.health.first_sweep_at_ns;
        const now_ns = bed.sim_io.nowNs();
        assert(first_sweep_ns >= now_ns);
        const offset_ms: u32 = @intCast(std.math.divCeil(u64, first_sweep_ns - now_ns, std.time.ns_per_ms) catch unreachable);
        bed.armDrainTimer(offset_ms + delay_ms);
    }

    fn armDrainTimer(bed: *Http1Bed, delay_ms: u32) void {
        bed.sim_io.timerStart(
            &bed.drain_timer_completion,
            @as(u64, delay_ms) * std.time.ns_per_ms,
            Http1Bed,
            bed,
            onDrainTimer,
        );
    }

    fn onDrainTimer(bed: *Http1Bed, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels the test drain timer.
        bed.server.beginDrain();
    }

    /// Stop the origin's listener mid-run at a chosen instant — how a
    /// health scenario turns a serving origin into a refusing one while
    /// probes are in flight (§7).
    fn armOriginStopTimer(bed: *Http1Bed, delay_ms: u32) void {
        bed.sim_io.timerStart(
            &bed.origin_stop_completion,
            @as(u64, delay_ms) * std.time.ns_per_ms,
            Http1Bed,
            bed,
            onOriginStopTimer,
        );
    }

    fn onOriginStopTimer(bed: *Http1Bed, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels the origin-stop timer.
        bed.origin.stopListening();
    }

    /// Stand in for what `zoxy.App` does before `start` (§4): this file runs
    /// under the Io seam, so it embeds the fixtures rather than reading
    /// them. Its own function for `setUp`'s length limit.
    fn loadCertificates(bed: *Http1Bed, arena: std.mem.Allocator, on: bool) !void {
        bed.certificates = null;
        if (!on) return;
        bed.certificates = @as(CertificateStore, undefined);
        // Deterministic signatures, so a seeded run replays a
        // byte-exact handshake (§9). Never set in production.
        try bed.certificates.?.init(arena, &bed.config, .{ .deterministic_nonce = true });
        bed.server.setCertificates(&bed.certificates.?);
    }

    fn tearDown(bed: *Http1Bed) void {
        if (bed.certificates) |*certificates| certificates.deinit();
        bed.arena_state.deinit();
    }

    /// Send one request and run to quiescence. The client begins the
    /// drain when it sees the connection close, so a single run winds the
    /// whole scenario down; by the time it returns the client has its
    /// outcome and the pools have drained.
    fn exchange(bed: *Http1Bed, request: []const u8) !void {
        bed.client.request = request;
        bed.client.startAt(&bed.sim_io, &bed.server, bed.listeners[0].bind_address);
        try bed.sim_io.run();
        bed.origin.stopListening();
        bed.h2_origin.stopListening();
        bed.https_origin.stopListening();
    }

    fn expectDrained(bed: *Http1Bed) !void {
        // The server stops the loop the moment its drain ends; the origins'
        // connections are still owed the end of stream its closes sent
        // them, which each closes itself on. A still-listening origin keeps
        // an accept armed that nothing will answer: that run ends in
        // Deadlock, and is settled all the same. What is left open after
        // has no op armed, so closing it is legal.
        bed.sim_io.run() catch |err| if (err != error.Deadlock) return err;
        bed.origin.closeRemaining();
        bed.h2_origin.closeRemaining();
        bed.https_origin.closeRemaining();
        try std.testing.expect(bed.server.isIdle());
        try std.testing.expect(bed.server.reconcile());
        try std.testing.expect(bed.sim_io.socketsReleased());
    }
};

// ---------------------------------------------------------------------------
// h2c by prior knowledge (#275): the HTTP/2 connection driver, through a
// real server. This file may not import `h2` (it is confined to
// src/http/h2/), so the few frames these scenarios send are written out as
// bytes and the replies are read by their nine-octet headers alone.
// ---------------------------------------------------------------------------

const h2_preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// An empty SETTINGS frame: the rest of the client's connection preface.
const h2_settings = "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
/// HEADERS on stream 1, END_STREAM | END_HEADERS: `GET http://a/` from the
/// static table (`:method GET`, `:scheme http`, `:path /`) and `:authority a`
/// as a literal on its static name.
const h2_get = "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x01\x01a";

const H2Frame = struct { length: u32, frame_type: u8, flags: u8, stream: u31, payload: []const u8 };

/// The frames in `bytes`, by header alone, into `out`; answers how many.
/// Every byte must belong to a whole frame — a server that sent half of one
/// is a defect these scenarios are here to catch.
fn h2Frames(bytes: []const u8, out: []H2Frame) !usize {
    var offset: usize = 0;
    var count: usize = 0;
    while (offset < bytes.len) : (count += 1) {
        try std.testing.expect(count < out.len);
        try std.testing.expect(bytes.len - offset >= 9);
        const header = bytes[offset..][0..9];
        const length = (@as(u32, header[0]) << 16) | (@as(u32, header[1]) << 8) | header[2];
        try std.testing.expect(bytes.len - offset - 9 >= length);
        out[count] = .{
            .length = length,
            .frame_type = header[3],
            .flags = header[4],
            .stream = @intCast(std.mem.readInt(u32, header[5..9], .big) & 0x7fff_ffff),
            .payload = bytes[offset + 9 ..][0..length],
        };
        offset += 9 + length;
    }
    return count;
}

fn h2BedOptions(seed: u64) Http1Bed.Options {
    return .{
        .seed = seed,
        .h2c = true,
        .h2_connections = 2,
        .stream_slots = 4,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    };
}

test "h2c: a preface is answered in HTTP/2 — SETTINGS, its ACK, and the origin's response" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2BedOptions(1));
    defer bed.tearDown();

    try bed.exchange(h2_preface ++ h2_settings ++ h2_get);

    var frames: [8]H2Frame = undefined;
    const count = try h2Frames(bed.client.response(), &frames);
    try std.testing.expectEqual(@as(usize, 5), count);
    // The server's preface: its SETTINGS, which leads whatever else it says.
    try std.testing.expectEqual(@as(u8, 0x4), frames[0].frame_type);
    try std.testing.expectEqual(@as(u8, 0), frames[0].flags);
    // The client's SETTINGS, acknowledged.
    try std.testing.expectEqual(@as(u8, 0x4), frames[1].frame_type);
    try std.testing.expectEqual(@as(u8, 0x1), frames[1].flags);
    // The origin's answer on stream 1: its head, then its body, which ends
    // the stream.
    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(usize, 2), answers[0].body);
    try std.testing.expect(answers[0].ended);
    // And once it sat idle, the end of it said: GOAWAY(NO_ERROR), naming
    // the stream it served (RFC 9113 §6.8).
    const goaway = frames[count - 1];
    try std.testing.expectEqual(@as(u8, 0x7), goaway.frame_type);
    try std.testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, goaway.payload[0..4], .big));
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, goaway.payload[4..8], .big));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    // Nothing of HTTP/1.1 happened: no request began, no line, no verdict.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_request"));
    try bed.expectDrained();
}

test "h2c: a preface split across reads is still recognized" {
    var options = h2BedOptions(7);
    options.short_transfers = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    try bed.exchange(h2_preface ++ h2_settings ++ h2_get);

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expect(answers[0].ended);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    try bed.expectDrained();
}

test "h2c: a drain sends GOAWAY(NO_ERROR) naming no stream, and ends the connection" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2BedOptions(3));
    defer bed.tearDown();

    // Inside the idle window, so it is the drain that ends the connection.
    bed.armDrainTimer(50);
    try bed.exchange(h2_preface ++ h2_settings);

    var frames: [8]H2Frame = undefined;
    const count = try h2Frames(bed.client.response(), &frames);
    try std.testing.expectEqual(@as(usize, 3), count);
    const goaway = frames[2];
    try std.testing.expectEqual(@as(u8, 0x7), goaway.frame_type);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, goaway.payload[0..4], .big)); // Last stream.
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, goaway.payload[4..8], .big)); // NO_ERROR.
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try bed.expectDrained();
}

test "h2c: a client overrunning a budget is told ENHANCE_YOUR_CALM, counted by the budget, and closed (#276)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2BedOptions(5));
    defer bed.tearDown();

    // PINGs and nothing else: every one answered up to the bound, and the
    // one past it answered with the end of the connection.
    var wire: H2Wire = .{};
    wire.preface(&.{});
    var index: u64 = 0;
    while (index <= H2Session.Unpaid.max.ping) : (index += 1) wire.ping(index);
    try bed.exchange(wire.written());

    var frames: [64]H2Frame = undefined;
    const count = try h2Frames(bed.client.response(), &frames);
    var pongs: u32 = 0;
    for (frames[0..count]) |one| {
        if (one.frame_type == 0x6) pongs += 1;
    }
    try std.testing.expectEqual(H2Session.Unpaid.max.ping, pongs);
    const goaway = frames[count - 1];
    try std.testing.expectEqual(@as(u8, 0x7), goaway.frame_type);
    try std.testing.expectEqual(@as(u32, 0xb), std.mem.readInt(u32, goaway.payload[4..8], .big)); // ENHANCE_YOUR_CALM.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_calm_ping"));
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try bed.expectDrained();
}

test "h2c: a GOAWAY its client never reads is given one window more, then the connection is closed" {
    // A one-octet socket the client never reads: the server's SETTINGS
    // never get out, so neither does the idle window's GOAWAY behind them.
    var options = h2BedOptions(9);
    options.socket_buffer_bytes = 1;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    bed.client.reads = false;
    bed.client.drain_on_finish = false;
    // Past two idle windows: the one that said GOAWAY, and the one that
    // ended the connection for never hearing it.
    bed.armDrainTimer(3 * Http1Bed.idle_timeout_ms);
    try bed.exchange(h2_preface ++ h2_settings);

    // Counted once, by the window that said it; torn down by the next.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    bed.sim_io.closeNow(bed.client.socket);
    try bed.expectDrained();
}

test "h2c: a connection admitted before a drain and speaking after it is owed its GOAWAY at once" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2BedOptions(13));
    defer bed.tearDown();

    // Connected before the drain, preface after it: `beginDrain` found no
    // HTTP/2 connection to tell, so the driver must tell this one itself.
    bed.armDrainTimer(10);
    bed.client.send_delay_ms = 40;
    try bed.exchange(h2_preface ++ h2_settings);

    var frames: [8]H2Frame = undefined;
    const count = try h2Frames(bed.client.response(), &frames);
    try std.testing.expect(count >= 2);
    try std.testing.expectEqual(@as(u8, 0x4), frames[0].frame_type); // SETTINGS.
    const goaway = frames[count - 1];
    try std.testing.expectEqual(@as(u8, 0x7), goaway.frame_type);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, goaway.payload[4..8], .big)); // NO_ERROR.
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try bed.expectDrained();
}

test "h2c: with the session pool empty, a preface is turned away and counted" {
    var options = h2BedOptions(5);
    options.h2_connections = 1;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // The first holds the one session for its idle window; the second,
    // started once the first is in, finds none.
    bed.client.drain_on_finish = false;
    bed.client.next = null;
    bed.client2.request = h2_preface ++ h2_settings;
    bed.client2.send_delay_ms = 20;
    bed.client2.startAt(&bed.sim_io, &bed.server, bed.listeners[0].bind_address);
    try bed.exchange(h2_preface ++ h2_settings);

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_shed_sessions"));
    // Told nothing — HTTP/1.1 has no answer it would read — and closed.
    try std.testing.expectEqual(@as(usize, 0), bed.client2.response().len);
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client2.outcome);
    try bed.expectDrained();
}

test "h2c: an HTTP/1.1 request on an h2c listener is still HTTP/1.1, and a preface elsewhere is a 400" {
    {
        var bed: Http1Bed = undefined;
        var options = h2BedOptions(9);
        options.origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 OK\r\n"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("h2_connections"));
        try bed.expectDrained();
    }
    {
        // Without `h2c`, the preface is what RFC 9113 §3.4 built it to be
        // to an HTTP/1.1 server: a request line it refuses.
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 11 });
        defer bed.tearDown();
        try bed.exchange(h2_preface ++ h2_settings);
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 400 Bad Request\r\n"));
        try bed.expectDrained();
    }
}

// ---------------------------------------------------------------------------
// HTTP/2 exchanges (#275): a stream's request run through §7 on a shared
// stream slot. The client's octets are composed here — every field a
// literal without indexing on a new name (RFC 7541 §6.2.2), the one
// representation that needs no table — and the server's field sections
// are read back through `ResponseReader`, which lends `h2`'s decoder.
// ---------------------------------------------------------------------------

const ResponseReader = @import("http/h2/ResponseReader.zig");
const H2TestOrigin = @import("http/h2/TestOrigin.zig").TestOrigin(SimIo);
const trust = @import("tls/trust.zig");
const H2Session = @import("http/h2/Session.zig");
const H2Slot = @import("http/h2/Connection.zig").Slot;

/// A client's octets, frame by frame.
const H2Wire = struct {
    bytes: [16 * 1024]u8 = undefined,
    len: usize = 0,

    /// The client preface (RFC 9113 §3.4): the magic, then its SETTINGS.
    fn preface(wire: *H2Wire, settings: []const [2]u32) void {
        wire.append(h2_preface);
        const start = wire.frameHeader(settings.len * 6, 0x4, 0, 0);
        for (settings, 0..) |setting, index| {
            std.mem.writeInt(u16, wire.bytes[start + index * 6 ..][0..2], @intCast(setting[0]), .big);
            std.mem.writeInt(u32, wire.bytes[start + index * 6 + 2 ..][0..4], setting[1], .big);
        }
        wire.len = start + settings.len * 6;
    }

    fn headers(wire: *H2Wire, id: u31, fields: []const [2][]const u8, end_stream: bool) void {
        const start = wire.frameHeader(0, 0x1, 0x4 | @as(u8, if (end_stream) 0x1 else 0), id);
        wire.len = start;
        for (fields) |field| {
            wire.append("\x00");
            wire.literal(field[0]);
            wire.literal(field[1]);
        }
        std.mem.writeInt(u24, wire.bytes[start - 9 ..][0..3], @intCast(wire.len - start), .big);
    }

    /// A bodiless request for `path`, from the static `GET http://a`.
    fn get(wire: *H2Wire, id: u31, method: []const u8, path: []const u8) void {
        wire.headers(id, &.{ .{ ":method", method }, .{ ":scheme", "http" }, .{ ":path", path }, .{ ":authority", "a" } }, true);
    }

    fn data(wire: *H2Wire, id: u31, bytes: []const u8, end_stream: bool) void {
        const start = wire.frameHeader(bytes.len, 0x0, if (end_stream) 0x1 else 0, id);
        wire.len = start;
        wire.append(bytes);
    }

    fn reset(wire: *H2Wire, id: u31, code: u32) void {
        const start = wire.frameHeader(4, 0x3, 0, id);
        std.mem.writeInt(u32, wire.bytes[start..][0..4], code, .big);
        wire.len = start + 4;
    }

    /// The client's acknowledgement of this side's SETTINGS (§6.5.3):
    /// from here on, its streams have the window the server advertised.
    fn settingsAck(wire: *H2Wire) void {
        wire.len = wire.frameHeader(0, 0x4, 0x1, 0);
    }

    fn ping(wire: *H2Wire, opaque_data: u64) void {
        const start = wire.frameHeader(8, 0x6, 0, 0);
        std.mem.writeInt(u64, wire.bytes[start..][0..8], opaque_data, .big);
        wire.len = start + 8;
    }

    fn windowUpdate(wire: *H2Wire, id: u31, increment: u31) void {
        const start = wire.frameHeader(4, 0x8, 0, id);
        std.mem.writeInt(u32, wire.bytes[start..][0..4], increment, .big);
        wire.len = start + 4;
    }

    fn written(wire: *const H2Wire) []const u8 {
        return wire.bytes[0..wire.len];
    }

    fn frameHeader(wire: *H2Wire, length: usize, frame_type: u8, flags: u8, id: u31) usize {
        const header = wire.bytes[wire.len..][0..9];
        std.mem.writeInt(u24, header[0..3], @intCast(length), .big);
        header[3] = frame_type;
        header[4] = flags;
        std.mem.writeInt(u32, header[5..9], id, .big);
        return wire.len + 9;
    }

    fn literal(wire: *H2Wire, bytes: []const u8) void {
        assert(bytes.len < 127); // A one-octet length (RFC 7541 §5.1).
        wire.bytes[wire.len] = @intCast(bytes.len);
        wire.len += 1;
        wire.append(bytes);
    }

    fn append(wire: *H2Wire, bytes: []const u8) void {
        @memcpy(wire.bytes[wire.len..][0..bytes.len], bytes);
        wire.len += bytes.len;
    }
};

/// What one stream got back: its final status, a `location` if it carried
/// one, its body's length, whether it ended, and how it was reset if it was.
const H2Answer = struct {
    stream: u31,
    status: u16 = 0,
    content_length: ?u64 = null,
    location: [32]u8 = undefined,
    location_len: usize = 0,
    body: usize = 0,
    /// The body's first octets, for the scenarios that check them.
    data: [32]u8 = undefined,
    ended: bool = false,
    reset: ?u32 = null,
    /// The answer carried a `transfer-encoding` field, which HTTP/2 must not.
    chunked_field: bool = false,
    /// A `grpc-status` the final head carried — gRPC's Trailers-Only form.
    head_grpc_status: ?u8 = null,
    /// Its trailing field section, as `name=value;` per field, when a
    /// HEADERS followed the final head.
    trailers: [96]u8 = undefined,
    trailers_len: usize = 0,
    trailer_blocks: u32 = 0,

    fn trailersSlice(answer: *const H2Answer) []const u8 {
        return answer.trailers[0..answer.trailers_len];
    }

    fn locationSlice(answer: *const H2Answer) []const u8 {
        return answer.location[0..answer.location_len];
    }

    fn dataSlice(answer: *const H2Answer) []const u8 {
        return answer.data[0..@min(answer.body, answer.data.len)];
    }
};

/// Every stream's answer in `bytes`, field sections decoded in the order
/// they went out — the decoder's table carries from one to the next.
fn h2Answers(bytes: []const u8, out: []H2Answer) ![]H2Answer {
    var frames: [32]H2Frame = undefined;
    const count = try h2Frames(bytes, &frames);
    var reader: ResponseReader = undefined;
    reader.init();
    var answers: usize = 0;
    for (frames[0..count]) |one| {
        if (one.stream == 0) continue;
        const answer = for (out[0..answers]) |*known| {
            if (known.stream == one.stream) break known;
        } else blk: {
            out[answers] = .{ .stream = one.stream };
            answers += 1;
            break :blk &out[answers - 1];
        };
        switch (one.frame_type) {
            0x1 => {
                try std.testing.expect(one.flags & 0x4 != 0); // Whole, one frame.
                const fields = try reader.decode(one.payload);
                // A HEADERS after the final head is its trailer section.
                if (answer.status >= 200) {
                    try std.testing.expect(ResponseReader.value(fields, ":status") == null);
                    answer.trailer_blocks += 1;
                    for (fields) |field| {
                        const written = try std.fmt.bufPrint(answer.trailers[answer.trailers_len..], "{s}={s};", .{ field.name, field.value });
                        answer.trailers_len += written.len;
                    }
                    if (one.flags & 0x1 != 0) answer.ended = true;
                    continue;
                }
                answer.status = try std.fmt.parseUnsigned(u16, ResponseReader.value(fields, ":status").?, 10);
                if (ResponseReader.value(fields, "content-length")) |length| {
                    answer.content_length = try std.fmt.parseUnsigned(u64, length, 10);
                }
                answer.chunked_field = ResponseReader.value(fields, "transfer-encoding") != null;
                if (ResponseReader.value(fields, "grpc-status")) |grpc_status| {
                    answer.head_grpc_status = try std.fmt.parseUnsigned(u8, grpc_status, 10);
                }
                if (ResponseReader.value(fields, "location")) |location| {
                    @memcpy(answer.location[0..location.len], location);
                    answer.location_len = location.len;
                }
            },
            0x0 => {
                // Only the first octets are kept: past them, a later DATA
                // frame only counts.
                const room = answer.data.len -| answer.body;
                const take = @min(room, one.payload.len);
                if (take != 0) @memcpy(answer.data[answer.body..][0..take], one.payload[0..take]);
                answer.body += one.payload.len;
            },
            0x3 => answer.reset = std.mem.readInt(u32, one.payload[0..4], .big),
            else => {},
        }
        if (one.frame_type <= 0x1 and one.flags & 0x1 != 0) answer.ended = true;
    }
    return out[0..answers];
}

fn h2AnswerFor(answers: []const H2Answer, stream: u31) !*const H2Answer {
    for (answers) |*answer| {
        if (answer.stream == stream) return answer;
    }
    return error.NoSuchStream;
}

test "h2: §7 answers each stream itself — no route, a filter, a redirect, a malformed path, a HEAD, a CONNECT" {
    const rules = [_]filter.Rule{
        .{ .match = .{ .path_prefix = "/deny" }, .actions = &.{.{ .reject = 403 }} },
        .{
            .match = .{ .path_prefix = "/old" },
            .actions = &.{.{ .redirect = .{ .status = 301, .target = .{ .location = "https://a/new" } } }},
        },
    };
    var options = h2BedOptions(21);
    options.request_filters = &rules;
    options.route_prefix = "/api";
    options.error_pages = &.{&TestNotFound.page};
    options.access_log = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // Seven streams in one write, each answered on its own: what §7 decides
    // for one says nothing about the next.
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/nowhere");
    wire.get(3, "GET", "/deny");
    wire.get(5, "GET", "/old");
    wire.get(7, "GET", "nopath"); // Not origin-form: the downgrade refuses it.
    wire.get(9, "HEAD", "/nowhere");
    wire.get(11, "GET", "/api/x"); // Routed: the origin answers.
    // §8.5's CONNECT, an authority and nothing else: it reaches §7 as the
    // HTTP/1.1 CONNECT it stands for, and is refused as that one is.
    wire.headers(13, &.{ .{ ":method", "CONNECT" }, .{ ":authority", "a:443" } }, true);
    try bed.exchange(wire.written());

    var storage: [8]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 7), answers.len);
    const no_route = try h2AnswerFor(answers, 1);
    try std.testing.expectEqual(@as(u16, 404), no_route.status);
    try std.testing.expectEqual(@as(usize, test_page_body.len), no_route.body);
    try std.testing.expect(no_route.ended);
    try std.testing.expectEqual(@as(u16, 403), (try h2AnswerFor(answers, 3)).status);
    const moved = try h2AnswerFor(answers, 5);
    try std.testing.expectEqual(@as(u16, 301), moved.status);
    try std.testing.expectEqualStrings("https://a/new", moved.locationSlice());
    try std.testing.expectEqual(@as(u16, 400), (try h2AnswerFor(answers, 7)).status);
    // A HEAD's answer: the page's head, its length, and no body.
    const head = try h2AnswerFor(answers, 9);
    try std.testing.expectEqual(@as(u16, 404), head.status);
    try std.testing.expectEqual(@as(?u64, test_page_body.len), head.content_length);
    try std.testing.expectEqual(@as(usize, 0), head.body);
    try std.testing.expect(head.ended);
    const proxied = try h2AnswerFor(answers, 11);
    try std.testing.expectEqual(@as(u16, 200), proxied.status);
    try std.testing.expectEqual(@as(usize, 2), proxied.body);
    try std.testing.expectEqual(@as(u16, 501), (try h2AnswerFor(answers, 13)).status);
    // Every answer ended its stream, and none needed a reset: each request
    // had ended its own half.
    for (answers) |*answer| {
        try std.testing.expect(answer.ended);
        try std.testing.expectEqual(@as(?u32, null), answer.reset);
    }
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_no_route"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_redirected"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_not_implemented"));
    // A line per stream, each its own exchange's.
    try std.testing.expectEqual(@as(u64, 7), bed.server.counters.get("access_log_lines"));
    const line = try accessLogLineFor(&bed, "\"path\":\"/deny\"");
    try std.testing.expect(std.mem.indexOf(u8, line, "\"status\":403") != null);
    try bed.expectDrained();
}

test "h2: an answer the window holds back goes on at WINDOW_UPDATE, and a body still arriving is dropped" {
    var options = h2BedOptions(23);
    options.route_prefix = "/api";
    options.error_pages = &.{&TestNotFound.page};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // A window of nothing: the 404's head goes out, its body waits. The
    // request's body arrives meanwhile, for an exchange that will never
    // read it, and is consumed so the client's window does not starve.
    var wire: H2Wire = .{};
    wire.preface(&.{.{ 0x4, 0 }}); // SETTINGS_INITIAL_WINDOW_SIZE.
    wire.headers(1, &.{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/nowhere" }, .{ ":authority", "a" } }, false);
    wire.data(1, "abc", false);
    wire.windowUpdate(1, 64);
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    const answer = answers[0];
    try std.testing.expectEqual(@as(u16, 404), answer.status);
    try std.testing.expectEqual(@as(usize, test_page_body.len), answer.body);
    try std.testing.expect(answer.ended);
    // Answered while the client was still sending: told to stop (§8.1).
    try std.testing.expectEqual(@as(?u32, 0x0), answer.reset);
    try bed.expectDrained();
}

test "h2: with the shared stream pool empty, a request is refused and the connection serves on" {
    var options = h2BedOptions(25);
    options.route_prefix = "/api";
    options.error_pages = &.{&TestNotFound.page};
    options.stream_slots = 1;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // The first connection's answer waits on a window that never opens, so
    // its stream holds the one shared slot; the second connection's request
    // finds none.
    var first: H2Wire = .{};
    first.preface(&.{.{ 0x4, 0 }});
    first.get(1, "GET", "/nowhere");
    var second: H2Wire = .{};
    second.preface(&.{});
    second.get(1, "GET", "/nowhere");
    bed.client.drain_on_finish = false;
    bed.client.next = null;
    bed.client2.request = second.written();
    bed.client2.send_delay_ms = 20;
    bed.client2.startAt(&bed.sim_io, &bed.server, bed.listeners[0].bind_address);
    try bed.exchange(first.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client2.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(?u32, 0x7), answers[0].reset); // REFUSED_STREAM.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_shed_streams"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("h2_connections"));
    try bed.expectDrained();
}

test "h2: a pool's rung answers its stream — and the sibling holding the pool is answered after it (#276)" {
    // On HTTP/1.1 these rungs answer 503 and keep or close per pressure;
    // on a multiplexed connection closing would take the siblings with
    // it — work already admitted — so the answer is the stream's alone.
    // Stream 1 takes the one unit of each pool and dials; stream 3, in the
    // same read, finds none. Stream 1's 200 coming back after stream 3's
    // 503, on the same connection, is the connection serving on.
    const Rung = struct {
        counter: []const u8,
        relay_buffers: u32 = 2,
        upstream_slots: u32 = 2,
        upstream_head_buffers: ?u32 = null,
        max_inflight: ?u32 = null,
        max_total_inflight: ?u32 = null,
    };
    const rungs = [_]Rung{
        .{ .counter = "l7_shed_relay_buffers", .relay_buffers = 1 },
        .{ .counter = "l7_shed_upstream_slots", .upstream_slots = 1 },
        .{ .counter = "l7_shed_upstream_head_buffers", .upstream_head_buffers = 1 },
        .{ .counter = "l7_shed_endpoint_inflight", .max_inflight = 1 },
        // #392: the cluster's whole share, one unit, held by stream 1.
        .{ .counter = "l7_shed_total_inflight", .max_total_inflight = 1 },
    };
    inline for (rungs, 0..) |rung, index| {
        var options = h2BedOptions(60 + index);
        options.relay_buffers = rung.relay_buffers;
        options.upstream_slots = rung.upstream_slots;
        options.upstream_head_buffers = rung.upstream_head_buffers;
        options.max_inflight = rung.max_inflight;
        options.max_total_inflight = rung.max_total_inflight;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.get(1, "GET", "/a");
        wire.get(3, "GET", "/b");
        try bed.exchange(wire.written());

        var storage: [4]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 2), answers.len);
        const held = try h2AnswerFor(answers, 1);
        try std.testing.expectEqual(@as(u16, 200), held.status);
        try std.testing.expectEqualStrings("ok", held.dataSlice());
        const refused = try h2AnswerFor(answers, 3);
        try std.testing.expectEqual(@as(u16, 503), refused.status);
        // Answered and ended, not reset: a client reads why.
        for (answers) |*answer| {
            try std.testing.expect(answer.ended);
            try std.testing.expectEqual(@as(?u32, null), answer.reset);
        }
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get(rung.counter));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
        try expectAnsweredAfterShed(bed.client.response(), 3, 1);
        // What ended the connection is its idle window, after both, and
        // it said so with the one GOAWAY.
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
        try bed.expectDrained();
    }
}

/// The shed stream's head went out before the held one's, and the one
/// GOAWAY the connection heard is NO_ERROR: the shed ended nothing but
/// its stream.
fn expectAnsweredAfterShed(response: []const u8, shed_stream: u31, held_stream: u31) !void {
    var frames: [32]H2Frame = undefined;
    const count = try h2Frames(response, &frames);
    var shed_head: ?usize = null;
    var held_head: ?usize = null;
    var goaways: u32 = 0;
    for (frames[0..count], 0..) |frame, index| {
        if (frame.frame_type == 0x1 and frame.stream == shed_stream) shed_head = shed_head orelse index;
        if (frame.frame_type == 0x1 and frame.stream == held_stream) held_head = held_head orelse index;
        if (frame.frame_type != 0x7) continue;
        goaways += 1;
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, frame.payload[4..8], .big));
    }
    try std.testing.expect(shed_head != null);
    try std.testing.expect(held_head != null);
    try std.testing.expect(shed_head.? < held_head.?);
    try std.testing.expectEqual(@as(u32, 1), goaways);
}

test "h2: an origin's body comes back as DATA — chunking undone, a close-delimited one ended at its FIN" {
    const Case = struct { response: []const u8, closes: bool, body: []const u8 };
    const cases = [_]Case{
        .{
            .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            .closes = false,
            .body = "abcde",
        },
        .{ .response = "HTTP/1.1 200 OK\r\n\r\nhello", .closes = true, .body = "hello" },
    };
    for (cases, 0..) |case, index| {
        var options = h2BedOptions(30 + index);
        options.origin_response = case.response;
        options.origin_closes = case.closes;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.get(1, "GET", "/");
        try bed.exchange(wire.written());

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        try std.testing.expectEqual(@as(u16, 200), answers[0].status);
        try std.testing.expectEqualStrings(case.body, answers[0].dataSlice());
        try std.testing.expect(answers[0].ended);
        // DATA frames the body: the HTTP/1.1 framing is gone with its field.
        try std.testing.expect(!answers[0].chunked_field);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
        try bed.expectDrained();
    }
}

test "h2: an origin's trailer section comes back as trailing HEADERS, ending the stream" {
    const Case = struct { response: []const u8, short_transfers: bool, body: []const u8, trailers: []const u8 };
    const cases = [_]Case{
        // Small enough to ride the head: the section is met in the excess.
        .{
            .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Grpc-Status\r\n\r\n" ++
                "3\r\nabc\r\n0\r\nGrpc-Status: 0\r\nGrpc-Message: \tok \r\n\r\n",
            .short_transfers = false,
            .body = "abc",
            .trailers = "grpc-status=0;grpc-message=ok;",
        },
        // Fragmented reads: the section arrives across the body pump's
        // reads, and is put back together at the relay buffer's front.
        .{
            .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" ++
                "5\r\nhello\r\n0\r\nX-Checksum: 5d41402a\r\nX-Count: 1\r\n\r\n",
            .short_transfers = true,
            .body = "hello",
            .trailers = "x-checksum=5d41402a;x-count=1;",
        },
        // No payload at all: the head must not end the stream the
        // section is still to end.
        .{
            .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nGrpc-Status: 13\r\n\r\n",
            .short_transfers = false,
            .body = "",
            .trailers = "grpc-status=13;",
        },
        // A section with no field is no HEADERS: DATA ends the stream.
        .{
            .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
            .short_transfers = true,
            .body = "hi",
            .trailers = "",
        },
    };
    for (cases, 0..) |case, index| {
        // Fragmenting is the seed's choice, so a split case runs under
        // enough of them to meet the section cut at every place.
        const seeds: u64 = if (case.short_transfers) 32 else 1;
        for (0..seeds) |round| {
            var options = h2BedOptions(40 + index * 64 + round);
            options.origin_response = case.response;
            options.short_transfers = case.short_transfers;
            try expectTrailers(options, case.body, case.trailers);
        }
    }
}

fn expectTrailers(options: Http1Bed.Options, body: []const u8, trailers: []const u8) !void {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqualStrings(body, answers[0].dataSlice());
    try std.testing.expectEqualStrings(trailers, answers[0].trailersSlice());
    try std.testing.expectEqual(@as(u32, @intFromBool(trailers.len >= 1)), answers[0].trailer_blocks);
    try std.testing.expect(answers[0].ended);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

// ---------------------------------------------------------------------------
// HTTP/2 to the origin (§7): an `h2c` cluster's exchanges share connections
// as streams. The client side is either protocol; the origin is
// `H2TestOrigin`, a `Session` on the server role.
// ---------------------------------------------------------------------------

fn h2OriginOptions(seed: u64) Http1Bed.Options {
    return .{ .seed = seed, .origin_h2 = true };
}

test "h2 origin: an h2c origin on a socket path carries a request (#303)" {
    // The pool's own dial, the one `upstream` path a socket-path endpoint
    // reaches without the exchange's: a unix socket has no Nagle, so the
    // dial must not ask for TCP_NODELAY — production would count the
    // kernel's refusal as pressure. The simulator does not refuse it, so
    // every option asked for fails here instead, and the pressure counter
    // counts the asks: the client's socket is the one.
    var options = h2OriginOptions(74);
    options.unix_origin = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    bed.h2_origin.body = "hello";
    bed.sim_io.failNextSetOption(.out_of_buffers);
    bed.sim_io.failNextSetOption(.out_of_buffers);

    try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 OK\r\n"));
    try std.testing.expectEqual(@as(u32, 1), bed.h2_origin.accepted_count);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("kernel_pressure_set_option"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("kernel_pressure_errors"));
    try bed.expectDrained();
}

test "h2 origin: an HTTP/1.1 request reaches an h2c origin as HTTP/2, and its answer comes back chunked" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2OriginOptions(70 + @as(u64, @intFromBool(short_transfers)));
        options.short_transfers = short_transfers;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.h2_origin.headers = &.{.{ "content-type", "text/plain" }};
        bed.h2_origin.body = "hello";

        try bed.exchange("GET /greet?x=1 HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");

        const response = bed.client.response();
        try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, response, "content-type: text/plain\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, response, "transfer-encoding: chunked\r\n") != null);
        try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\n5\r\nhello\r\n0\r\n\r\n"));
        // What the origin heard: the request line and Host as pseudo-headers,
        // and the one TE HTTP/2 allows.
        try std.testing.expectEqualStrings("GET", bed.h2_origin.last_method.slice());
        try std.testing.expectEqualStrings("http", bed.h2_origin.last_scheme.slice());
        try std.testing.expectEqualStrings("/greet?x=1", bed.h2_origin.last_path.slice());
        try std.testing.expectEqualStrings("a", bed.h2_origin.last_authority.slice());
        try std.testing.expectEqualStrings("trailers", bed.h2_origin.last_te.slice());
        try std.testing.expectEqual(@as(u32, 1), bed.h2_origin.accepted_count);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_origin_connections"));
        try bed.expectDrained();
    }
}

test "h2 origin: a declared length goes both ways as itself, and an origin's trailers reach an HTTP/1.1 client" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2OriginOptions(72));
    defer bed.tearDown();
    bed.h2_origin.headers = &.{.{ "content-length", "2" }};
    bed.h2_origin.body = "ok";

    try bed.exchange("POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");

    const response = bed.client.response();
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response, "content-length: 2\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\nok"));
    try std.testing.expectEqualStrings("hello", bed.h2_origin.last_body.slice());
    try std.testing.expectEqualStrings("POST", bed.h2_origin.last_method.slice());
    try bed.expectDrained();

    var trailed: Http1Bed = undefined;
    try trailed.setUp(std.testing.allocator, h2OriginOptions(73));
    defer trailed.tearDown();
    trailed.h2_origin.body = "abc";
    trailed.h2_origin.trailers = &.{ .{ "grpc-status", "0" }, .{ "content-length", "9" } };
    try trailed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    // The managed name in the trailer section is not said (#244); the rest is.
    try std.testing.expect(std.mem.endsWith(u8, trailed.client.response(), "3\r\nabc\r\n0\r\ngrpc-status: 0\r\n\r\n"));
    try trailed.expectDrained();
}

test "h2 origin: a HEAD's answer keeps the length a GET would carry, and a 304 its own (RFC 9110 §8.6)" {
    // The session binds no body to a bodiless answer's length, which is
    // right, and once handed only the binding the downgrade had nothing to
    // write: an origin's HEAD answer reached the client without the length
    // it declared. The sweep's HEAD clients found it.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2OriginOptions(90));
    defer bed.tearDown();
    bed.h2_origin.headers = &.{.{ "content-length", "32" }};
    try bed.exchange("HEAD / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    const response = bed.client.response();
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response, "content-length: 32\r\n") != null);
    // A head alone: nothing after its blank line.
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\n"));
    try std.testing.expectEqualStrings("HEAD", bed.h2_origin.last_method.slice());
    try bed.expectDrained();

    var revalidated: Http1Bed = undefined;
    try revalidated.setUp(std.testing.allocator, h2OriginOptions(91));
    defer revalidated.tearDown();
    revalidated.h2_origin.status = "304";
    revalidated.h2_origin.headers = &.{.{ "content-length", "32" }};
    try revalidated.exchange("GET / HTTP/1.1\r\nHost: a\r\nIf-None-Match: \"v\"\r\nConnection: close\r\n\r\n");
    const not_modified = revalidated.client.response();
    try std.testing.expect(std.mem.startsWith(u8, not_modified, "HTTP/1.1 304 Not Modified\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, not_modified, "content-length: 32\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, not_modified, "\r\n\r\n"));
    try revalidated.expectDrained();
}

test "h2 origin: a gRPC call from an HTTP/2 client reaches the origin and its trailers come back" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2BedOptions(74 + @as(u64, @intFromBool(short_transfers)));
        options.origin_h2 = true;
        options.short_transfers = short_transfers;
        options.origin_response = "";
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.h2_origin.headers = &.{.{ "content-type", "application/grpc" }};
        bed.h2_origin.body = "\x00\x00\x00\x00\x03abc";
        bed.h2_origin.trailers = &.{ .{ "grpc-status", "0" }, .{ "grpc-message", "OK" } };

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.headers(1, &.{
            .{ ":method", "POST" },
            .{ ":scheme", "http" },
            .{ ":path", "/helloworld.Greeter/SayHello" },
            .{ ":authority", "a" },
            .{ "content-type", "application/grpc" },
            .{ "te", "trailers" },
        }, false);
        wire.data(1, "\x00\x00\x00\x00\x02hi", true);
        try bed.exchange(wire.written());

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        try std.testing.expectEqual(@as(u16, 200), answers[0].status);
        try std.testing.expectEqualStrings("\x00\x00\x00\x00\x03abc", answers[0].dataSlice());
        try std.testing.expectEqualStrings("grpc-status=0;grpc-message=OK;", answers[0].trailersSlice());
        try std.testing.expect(answers[0].ended);
        try std.testing.expectEqualStrings("/helloworld.Greeter/SayHello", bed.h2_origin.last_path.slice());
        try std.testing.expectEqualStrings("application/grpc", bed.h2_origin.last_content_type.slice());
        try std.testing.expectEqualStrings("trailers", bed.h2_origin.last_te.slice());
        try std.testing.expectEqualStrings("\x00\x00\x00\x00\x02hi", bed.h2_origin.last_body.slice());
        try bed.expectDrained();
    }
}

test "h2 origin: a declared length counts DATA but does not end the stream before trailers" {
    const Case = struct { length: []const u8, body: []const u8, trailers: bool };
    for ([_]Case{
        .{ .length = "8", .body = "\x00\x00\x00\x00\x03abc", .trailers = true },
        .{ .length = "0", .body = "", .trailers = true },
        .{ .length = "2", .body = "ok", .trailers = false },
        .{ .length = "0", .body = "", .trailers = false },
    }) |case| {
        var options = h2BedOptions(74);
        options.origin_h2 = true;
        options.short_transfers = true;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.h2_origin.headers = &.{.{ "content-length", case.length }};
        bed.h2_origin.body = case.body;
        if (case.trailers) bed.h2_origin.trailers = &.{ .{ "grpc-status", "0" }, .{ "grpc-message", "OK" } };

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.get(1, "GET", "/");
        try bed.exchange(wire.written());

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        const answer = &answers[0];
        try std.testing.expectEqual(@as(u16, 200), answer.status);
        try std.testing.expectEqual(@as(?u64, case.body.len), answer.content_length);
        try std.testing.expect(!answer.chunked_field);
        try std.testing.expectEqualStrings(case.body, answer.dataSlice());
        try std.testing.expectEqual(@as(u32, @intFromBool(case.trailers)), answer.trailer_blocks);
        try std.testing.expectEqualStrings(if (case.trailers) "grpc-status=0;grpc-message=OK;" else "", answer.trailersSlice());
        try std.testing.expect(answer.ended);
        try std.testing.expect(answer.reset == null);
        try bed.expectDrained();
    }
}

test "h2 origin: a bidirectional call is answered while its request is still arriving, and ends after it" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2BedOptions(84 + @as(u64, @intFromBool(short_transfers)));
        options.origin_h2 = true;
        options.short_transfers = short_transfers;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.h2_origin.answer_at_head = true;
        bed.h2_origin.headers = &.{.{ "content-type", "application/grpc" }};
        bed.h2_origin.body = "\x00\x00\x00\x00\x04pong";
        bed.h2_origin.trailers = &.{.{ "grpc-status", "0" }};

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.headers(1, &.{
            .{ ":method", "POST" },
            .{ ":scheme", "http" },
            .{ ":path", "/echo.Echo/Chat" },
            .{ ":authority", "a" },
            .{ "content-type", "application/grpc" },
            .{ "te", "trailers" },
        }, false);
        wire.data(1, "\x00\x00\x00\x00\x05ping1", false);
        wire.data(1, "\x00\x00\x00\x00\x05ping2", true);
        try bed.exchange(wire.written());

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        try std.testing.expectEqual(@as(u16, 200), answers[0].status);
        try std.testing.expectEqualStrings("\x00\x00\x00\x00\x04pong", answers[0].dataSlice());
        try std.testing.expectEqualStrings("grpc-status=0;", answers[0].trailersSlice());
        try std.testing.expect(answers[0].reset == null);
        try std.testing.expectEqualStrings("\x00\x00\x00\x00\x05ping1\x00\x00\x00\x00\x05ping2", bed.h2_origin.last_body.slice());
        try bed.expectDrained();
    }
}

test "h2 origin: two client streams share one origin connection, each on a stream of its own" {
    var options = h2BedOptions(76);
    options.origin_h2 = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    bed.h2_origin.body = "ok";

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    for (answers) |answer| {
        try std.testing.expectEqual(@as(u16, 200), answer.status);
        try std.testing.expectEqualStrings("ok", answer.dataSlice());
        try std.testing.expect(answer.ended);
    }
    try std.testing.expectEqual(@as(u32, 1), bed.h2_origin.accepted_count);
    try std.testing.expectEqual(@as(u32, 2), bed.h2_origin.answered);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_origin_connections"));
    try bed.expectDrained();
}

const h2_origin_answer: [8000]u8 = @splat('a');
const h2_origin_upload_body: [100_000]u8 = @splat('q');
const h2_origin_upload = "POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n" ++ h2_origin_upload_body;

test "h2 origin: bodies past every window go whole, both ways, a window at a time" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2OriginOptions(80 + @as(u64, @intFromBool(short_transfers)));
        options.short_transfers = short_transfers;
        // A kilobyte of window per stream: the answer crosses it eight times.
        options.relay_buffer_bytes = constants.relay_buffer_bytes_min;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.h2_origin.body = &h2_origin_answer;

        try bed.exchange(h2_origin_upload);

        // The upload overran the origin's own windows, and went whole.
        try std.testing.expectEqual(@as(u64, h2_origin_upload_body.len), bed.h2_origin.last_body_len);
        const response = bed.client.response();
        try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
        const body_start = std.mem.indexOf(u8, response, "\r\n\r\n").? + 4;
        var scanner: parser.ChunkedScanner = .{};
        var copy: [2 * constants.head_buffer_bytes_default]u8 = undefined;
        const wire = copy[0 .. response.len - body_start];
        @memcpy(wire, response[body_start..]);
        const dechunked = try scanner.dechunk(wire);
        try std.testing.expect(dechunked.done);
        try std.testing.expectEqualSlices(u8, &h2_origin_answer, wire[0..dechunked.payload_len]);
        try bed.expectDrained();
    }
}

test "h2 origin: an answer the origin never finishes ends the exchange at its deadline, and the drain still ends" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2OriginOptions(79));
    defer bed.tearDown();
    bed.h2_origin.body = "part";
    bed.h2_origin.stall_after_body = true;
    try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    // The answer began, so the deadline cannot be a 504: the exchange ends.
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, bed.client.response(), "4\r\npart\r\n"));
    try bed.expectDrained();
}

fn h2TlsOriginOptions(seed: u64) Http1Bed.Options {
    var options = h2OriginOptions(seed);
    options.origin_tls = true;
    return options;
}

// ---------------------------------------------------------------------------
// HTTPS origins (#296): an `http1` cluster with `tls`, its connections
// verified, sealed, parked and reused like any other.
// ---------------------------------------------------------------------------

fn httpsOriginOptions(seed: u64) Http1Bed.Options {
    return .{
        .seed = seed,
        .origin_https = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsealed",
    };
}

test "https origin: a verified origin is reached by its name, and a parked connection serves again unhandshaken" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = httpsOriginOptions(400 + @as(u64, @intFromBool(short_transfers)));
        options.short_transfers = short_transfers;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        bed.client.second_request = "GET /two HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        try bed.exchange("GET /one HTTP/1.1\r\nHost: a\r\n\r\n");

        const response = bed.client.response();
        try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, response, "\r\n\r\nsealed"));
        // One connection, one handshake, two requests: the second rode the
        // parked connection and its session as they were.
        try std.testing.expectEqual(@as(u32, 1), bed.https_origin.accepted_count);
        try std.testing.expectEqual(@as(u32, 2), bed.https_origin.requests_served);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_tls_handshakes"));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_tls_failed"));
        try std.testing.expectEqual(@as(u32, 0), bed.https_origin.tls_failures);
        try std.testing.expect(std.mem.startsWith(u8, bed.https_origin.lastHead(), "GET /two HTTP/1.1\r\n"));
        try bed.expectDrained();
    }
}

const https_answer_body: [40_000]u8 = @splat('s');
comptime {
    // Three records' worth, and whole in the test client's buffer.
    assert(https_answer_body.len > 2 * constants.tls_record_plaintext_bytes_max);
    assert(https_answer_body.len + 64 <= @as(HttpClient, .{}).receive_buffer.len);
}
const https_answer = "HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n" ++ https_answer_body;

test "https origin: bodies past a record go whole both ways, sealed and opened a record at a time" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = httpsOriginOptions(402 + @as(u64, @intFromBool(short_transfers)));
        options.short_transfers = short_transfers;
        options.origin_response = https_answer;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        try bed.exchange(h2_origin_upload);

        const response = bed.client.response();
        try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, response, &https_answer_body));
        try std.testing.expectEqual(@as(u64, h2_origin_upload_body.len), bed.https_origin.last_body_len);
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_tls_failed"));
        try bed.expectDrained();
    }
}

test "https origin: a chain for another name, or a refusal to speak HTTP/1.1, fails the dial as a 502, counted" {
    {
        var options = httpsOriginOptions(404);
        options.origin_tls_name = "elsewhere.zoxy.test";
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 502 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_tls_failed"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_tls_handshakes"));
        // Nothing of the request reached an origin that could not prove
        // whose it was.
        try std.testing.expectEqual(@as(u32, 0), bed.https_origin.requests);
        try bed.expectDrained();
    }
    {
        // An origin that will speak only HTTP/2 to a client that offered
        // only HTTP/1.1 refuses the handshake.
        var options = httpsOriginOptions(405);
        options.origin_https_alpn = &.{"h2"};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 502 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_tls_failed"));
        try std.testing.expectEqual(@as(u32, 0), bed.https_origin.requests);
        try bed.expectDrained();
    }
}

test "https origin: an origin that selects no protocol is spoken to as HTTP/1.1" {
    var options = httpsOriginOptions(406);
    options.origin_https_alpn = &.{};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    try std.testing.expect(std.mem.endsWith(u8, bed.client.response(), "\r\n\r\nsealed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_tls_handshakes"));
    try bed.expectDrained();
}

test "https origin: an origin that closed a parked connection costs the next request its free replay" {
    var options = httpsOriginOptions(407);
    options.origin_closes = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /one HTTP/1.1\r\nHost: a\r\n\r\n");

    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, bed.client.response(), "\r\n\r\nsealed"));
    // The parked connection was found closed by the request it carried,
    // and the replay dialed — and handshook — a fresh one.
    try std.testing.expectEqual(@as(u32, 2), bed.https_origin.accepted_count);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("upstream_tls_handshakes"));
    try bed.expectDrained();
}

test "https origin: an origin that never answers is a 504, its session given back" {
    var options = httpsOriginOptions(408);
    options.origin_mute = true;
    options.request_timeout_ms = 30;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 504 "));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    try std.testing.expectEqual(@as(u32, 1), bed.https_origin.requests);
    try bed.expectDrained();
}

test "https origin: a fresh connection with no session free is answered 503, counted" {
    var options = h2BedOptions(409);
    options.origin_https = true;
    options.origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsealed";
    options.upstream_tls_sessions = 1;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 1)).status);
    try std.testing.expectEqual(@as(u16, 503), (try h2AnswerFor(answers, 3)).status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_shed_upstream_tls"));
    try bed.expectDrained();
}

test "h2 origin over TLS: a verified origin is reached by its name, h2 selected, and its trailers come back" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2TlsOriginOptions(90 + @as(u64, @intFromBool(short_transfers)));
        options.short_transfers = short_transfers;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.h2_origin.body = "sealed";
        bed.h2_origin.trailers = &.{.{ "grpc-status", "0" }};

        try bed.exchange("GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");

        const response = bed.client.response();
        try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.endsWith(u8, response, "6\r\nsealed\r\n0\r\ngrpc-status: 0\r\n\r\n"));
        try std.testing.expectEqualStrings("GET", bed.h2_origin.last_method.slice());
        // The scheme the client asked over is not the one the origin is
        // dialed by: a sealed leg is `https`, whatever the client spoke.
        try std.testing.expectEqualStrings("https", bed.h2_origin.last_scheme.slice());
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("h2_origin_tls_failed"));
        try std.testing.expectEqual(@as(u32, 0), bed.h2_origin.tls_failures);
        try bed.expectDrained();
    }
}

test "h2 origin over TLS: bodies past every window go whole both ways, records waiting their turn" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2TlsOriginOptions(94 + @as(u64, @intFromBool(short_transfers)));
        options.short_transfers = short_transfers;
        options.relay_buffer_bytes = constants.relay_buffer_bytes_min;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.h2_origin.body = &h2_origin_answer;

        try bed.exchange(h2_origin_upload);

        try std.testing.expectEqual(@as(u64, h2_origin_upload_body.len), bed.h2_origin.last_body_len);
        const response = bed.client.response();
        try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
        const body_start = std.mem.indexOf(u8, response, "\r\n\r\n").? + 4;
        var scanner: parser.ChunkedScanner = .{};
        var copy: [2 * constants.head_buffer_bytes_default]u8 = undefined;
        const wire = copy[0 .. response.len - body_start];
        @memcpy(wire, response[body_start..]);
        const dechunked = try scanner.dechunk(wire);
        try std.testing.expect(dechunked.done);
        try std.testing.expectEqualSlices(u8, &h2_origin_answer, wire[0..dechunked.payload_len]);
        try bed.expectDrained();
    }
}

test "h2 origin over TLS: a certificate for another name, or no h2, fails the dial — a 502, counted" {
    const Case = struct { name: []const u8, alpn: []const []const u8 };
    const cases = [_]Case{
        .{ .name = "elsewhere.zoxy.test", .alpn = &.{"h2"} },
        .{ .name = "origin.zoxy.test", .alpn = &.{} },
    };
    for (cases, 0..) |case, index| {
        var options = h2TlsOriginOptions(92 + @as(u64, index));
        options.origin_tls_name = case.name;
        options.origin_tls_alpn = case.alpn;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        try bed.exchange("GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 502 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_origin_tls_failed"));
        try std.testing.expectEqual(@as(u32, 0), bed.h2_origin.requests);
        try bed.expectDrained();
    }
}

/// A unary gRPC call on stream 1, its own deadline `timeout`.
fn grpcCall(wire: *H2Wire, comptime timeout: []const u8) void {
    wire.headers(1, &.{
        .{ ":method", "POST" },
        .{ ":scheme", "http" },
        .{ ":path", "/echo.Echo/Say" },
        .{ ":authority", "a" },
        .{ "content-type", "application/grpc" },
        .{ "te", "trailers" },
        .{ "grpc-timeout", timeout },
    }, false);
    wire.data(1, "\x00\x00\x00\x00\x02hi", true);
}

test "grpc deadline: a call's own grpc-timeout runs out at the proxy as DEADLINE_EXCEEDED, not a 504" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2BedOptions(300 + @as(u64, @intFromBool(short_transfers)));
        options.origin_h2 = true;
        options.short_transfers = short_transfers;
        // Passive ejection at its most eager: one witnessed failure would
        // eject the endpoint — and a client's deadline must not be one.
        options.passive_ejection = .{ .fall = 1, .recovery_ms = 60_000 };
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        // Reads the call and never answers: only the client's deadline
        // can end it, there being no `request_ms` here at all.
        bed.h2_origin.mute = true;

        var wire: H2Wire = .{};
        wire.preface(&.{});
        grpcCall(&wire, "30m");
        try bed.exchange(wire.written());

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        // Trailers-Only: one HEADERS, `200` and `grpc-status: 4`, ending
        // the stream — what a gRPC client reads as its own deadline.
        try std.testing.expectEqual(@as(u16, 200), answers[0].status);
        try std.testing.expectEqual(@as(?u8, 4), answers[0].head_grpc_status);
        try std.testing.expectEqual(@as(usize, 0), answers[0].body);
        try std.testing.expect(answers[0].ended);
        try std.testing.expect(answers[0].reset == null);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_grpc_deadline_exceeded"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_gateway_timeout"));
        // The origin heard the call, deadline and all — and its endpoint
        // was not blamed for the client's limit.
        try std.testing.expectEqual(@as(u32, 1), bed.h2_origin.requests);
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_endpoint_down"));
        try std.testing.expect(bed.server.health.healthy[0]);
        try bed.expectDrained();
    }
}

test "grpc deadline: a call answered inside its deadline is untouched by it" {
    var options = h2BedOptions(302);
    options.origin_h2 = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    bed.h2_origin.headers = &.{.{ "content-type", "application/grpc" }};
    bed.h2_origin.body = "\x00\x00\x00\x00\x02ok";
    bed.h2_origin.trailers = &.{.{ "grpc-status", "0" }};

    var wire: H2Wire = .{};
    wire.preface(&.{});
    grpcCall(&wire, "5S");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(?u8, null), answers[0].head_grpc_status);
    try std.testing.expectEqualStrings("grpc-status=0;", answers[0].trailersSlice());
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_grpc_deadline_exceeded"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_gateway_timeout"));
    try bed.expectDrained();
}

test "grpc deadline: the deployment's request cap, when it is the earlier, still answers 504" {
    var options = h2BedOptions(303);
    options.origin_mute = true;
    options.request_timeout_ms = 20;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    // Five seconds is the client's; twenty milliseconds is this proxy's,
    // and its own limit ran out first — the origin's time, as ever.
    grpcCall(&wire, "5S");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 504), answers[0].status);
    try std.testing.expectEqual(@as(?u8, null), answers[0].head_grpc_status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_grpc_deadline_exceeded"));
    try bed.expectDrained();
}

test "grpc deadline: an HTTP/1.1 origin's call runs out the same way, the call's deadline under the cap" {
    var options = h2BedOptions(304);
    options.origin_mute = true;
    options.request_timeout_ms = 5_000;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    grpcCall(&wire, "20000u");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(?u8, 4), answers[0].head_grpc_status);
    try std.testing.expect(answers[0].ended);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_grpc_deadline_exceeded"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_gateway_timeout"));
    // The origin was sent the call's own deadline, untouched.
    const oconn = &bed.origin.conns[0];
    const heard = oconn.request_buffer[0..oconn.request_len];
    try std.testing.expect(std.mem.indexOf(u8, heard, "grpc-timeout: 20000u\r\n") != null);
    try bed.expectDrained();
}

test "h2 origin: an origin nobody answers for is a 502, and a mute one a 504" {
    {
        var options = h2OriginOptions(77);
        options.origin_listens = false;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 502 "));
        try bed.expectDrained();
    }
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, h2OriginOptions(78));
        defer bed.tearDown();
        bed.h2_origin.mute = true;
        try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 504 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
        try bed.expectDrained();
    }
}

test "h2: two streams on one connection reach the origin side by side, each with its own line" {
    var options = h2BedOptions(32);
    options.access_log = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    for (answers) |*answer| {
        try std.testing.expectEqual(@as(u16, 200), answer.status);
        try std.testing.expectEqualStrings("ok", answer.dataSlice());
        try std.testing.expect(answer.ended);
    }
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_responses"));
    const line = try accessLogLineFor(&bed, "\"path\":\"/b\"");
    try std.testing.expect(std.mem.indexOf(u8, line, "\"status\":200") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"ok\"") != null);
    try bed.expectDrained();
}

test "h2: the request cap counts streams, and the one reaching it ends the connection with GOAWAY naming it (#237)" {
    var options = h2BedOptions(44);
    options.keepalive_requests = 2;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // Three streams in one write, against a cap of two. The second
    // reaches the cap, so the third, already on the wire, is refused.
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    wire.get(5, "GET", "/c");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 3), answers.len);
    for (answers) |*answer| {
        if (answer.stream == 5) {
            try std.testing.expectEqual(@as(?u32, 0x7), answer.reset); // REFUSED_STREAM.
            try std.testing.expectEqual(@as(u16, 0), answer.status);
            continue;
        }
        try std.testing.expectEqual(@as(u16, 200), answer.status);
        try std.testing.expectEqualStrings("ok", answer.dataSlice());
        try std.testing.expect(answer.ended);
    }

    var frames: [16]H2Frame = undefined;
    const count = try h2Frames(bed.client.response(), &frames);
    var goaways: u32 = 0;
    for (frames[0..count]) |frame| {
        if (frame.frame_type != 0x7) continue;
        goaways += 1;
        try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, frame.payload[0..4], .big)); // Last stream.
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, frame.payload[4..8], .big)); // NO_ERROR.
    }
    try std.testing.expectEqual(@as(u32, 1), goaways);
    // Once for the connection the cap ended. The stream answered after
    // the cap was reached does not count again.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_keepalive_requests_capped"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_responses"));
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try bed.expectDrained();
}

test "h2: one stream short of the request cap, every stream is served and nothing is counted (#237)" {
    var options = h2BedOptions(45);
    options.keepalive_requests = 3;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    try bed.exchange(wire.written());

    // The connection still ends, but by its idle window, not the cap. That
    // window's GOAWAY is #367's, so a GOAWAY here proves nothing either
    // way. A refused stream, or a count, would mean the cap fired early.
    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    for (answers) |*answer| {
        try std.testing.expectEqual(@as(u16, 200), answer.status);
        try std.testing.expectEqual(@as(?u32, null), answer.reset);
    }
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_keepalive_requests_capped"));
    try bed.expectDrained();
}

/// Begins the drain at the instant a nightly soak found (seed 444046625): an
/// HTTP/2 session over while its connection does not know yet, the close
/// owed to the send carrying the last stream's last frame. Polled once a
/// batch by a timer that is due at once, which the bed's clock allows: no
/// op of its waits on time.
const DrainWhileClosing = struct {
    bed: *Http1Bed,
    completion: SimIo.Completion = .{},
    polls: u32 = 0,
    hit: bool = false,

    const polls_max: u32 = 100_000;

    fn arm(watch: *DrainWhileClosing) void {
        assert(watch.polls < polls_max);
        watch.bed.sim_io.timerStart(&watch.completion, 0, DrainWhileClosing, watch, onPoll);
    }

    fn onPoll(watch: *DrainWhileClosing, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels it.
        watch.polls += 1;
        const server = &watch.bed.server;
        if (server.draining) return; // The client's own drain came first.
        for (server.conns.slots) |*conn| {
            if (!server.conns.isAcquired(conn)) continue;
            if (conn.state != .h2) continue;
            const slot = conn.h2.?;
            if (slot.closing) continue;
            if (slot.session.state != .closed) continue;
            assert(slot.sending >= 1); // What the close waits on.
            watch.hit = true;
            server.beginDrain();
            return;
        }
        if (watch.polls < polls_max) watch.arm();
    }
};

test "h2: a drain reaching a session its last stream just closed leaves it to close, unasked (#237)" {
    // The request cap's GOAWAY is staged as the stream that reaches it
    // opens, so the origin's answer, staged under the parse's scratch
    // borrow, is what ends the session. The batch order decides whether the poll lands in the gap
    // before that frame's send completes, so a few seeds are swept and at
    // least one must.
    var hits: u32 = 0;
    for (0..16) |index| {
        var options = h2BedOptions(100 + index);
        options.keepalive_requests = 1;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        var watch: DrainWhileClosing = .{ .bed = &bed };
        watch.arm();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.get(1, "GET", "/a");
        try bed.exchange(wire.written());
        if (watch.hit) hits += 1;

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        try std.testing.expectEqual(@as(u16, 200), answers[0].status);
        try std.testing.expectEqualStrings("ok", answers[0].dataSlice());
        try std.testing.expect(answers[0].ended);
        // The cap's GOAWAY alone. A session already over owes the drain
        // none of its own.
        var frames: [8]H2Frame = undefined;
        const count = try h2Frames(bed.client.response(), &frames);
        var goaways: u32 = 0;
        for (frames[0..count]) |frame| {
            if (frame.frame_type == 0x7) goaways += 1;
        }
        try std.testing.expectEqual(@as(u32, 1), goaways);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_keepalive_requests_capped"));
        try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
        try bed.expectDrained();
    }
    try std.testing.expect(hits >= 1);
}

/// Holds a mute origin until the session's own verdict has ended its
/// connection, then lets it answer: the answer lands while the verdict's
/// GOAWAY is still going out and the teardown waits behind it, the window
/// a nightly soak found (seed 448270645, and three more like it). Polled
/// once a batch by a timer due at once; nothing before the release waits
/// on time.
const AnswerAfterVerdict = struct {
    bed: *Http1Bed,
    completion: SimIo.Completion = .{},
    polls: u32 = 0,
    released: bool = false,

    const polls_max: u32 = 1_000_000;

    fn arm(watch: *AnswerAfterVerdict) void {
        assert(watch.polls < polls_max);
        watch.bed.sim_io.timerStart(&watch.completion, 0, AnswerAfterVerdict, watch, onPoll);
    }

    fn onPoll(watch: *AnswerAfterVerdict, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels it.
        watch.polls += 1;
        const server = &watch.bed.server;
        const origin = &watch.bed.origin;
        if (origin.accepted_count == 1 and origin.conns[0].request_complete) {
            for (server.conns.slots) |*conn| {
                if (!server.conns.isAcquired(conn)) continue;
                if (conn.state != .h2) continue;
                const slot = conn.h2.?;
                if (!slot.closing) continue;
                assert(slot.session.state == .closed);
                assert(slot.sending >= 1); // The GOAWAY, held by a full socket.
                origin.conns[0].armSend();
                watch.released = true;
                return;
            }
        }
        if (watch.polls < polls_max) watch.arm();
    }
};

test "h2: an origin's answer for a connection its session already ended ends the exchange, unsaid (#276)" {
    // A one-octet socket its client never reads, so the verdict's GOAWAY
    // stays in flight, and a mute origin released only once that verdict
    // is in: the stream's answer arrives for a session that can say
    // nothing more, on a connection not yet tearing down.
    var options = h2BedOptions(120);
    options.socket_buffer_bytes = 1;
    options.origin_mute = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    bed.client.reads = false;
    bed.client.drain_on_finish = false;
    // Past the idle window that ends a connection whose GOAWAY never got
    // out (`goingAway`), so the run winds down.
    bed.armDrainTimer(3 * Http1Bed.idle_timeout_ms);
    var watch: AnswerAfterVerdict = .{ .bed = &bed };
    watch.arm();

    // A request, then PINGs past their budget: the stream is open at the
    // origin when the session's verdict ends the connection.
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    var index: u64 = 0;
    while (index <= H2Session.Unpaid.max.ping) : (index += 1) wire.ping(index);
    try bed.exchange(wire.written());

    try std.testing.expect(watch.released);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_calm_ping"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    bed.sim_io.closeNow(bed.client.socket);
    try bed.expectDrained();
}

test "h2: an origin's failure is its stream's alone — a refused dial's 502, a stalled origin's 504" {
    {
        var options = h2BedOptions(33);
        options.refusing_endpoint_first = true;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.get(1, "GET", "/");
        try bed.exchange(wire.written());

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(u16, 502), answers[0].status);
        try std.testing.expect(answers[0].ended);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
        try bed.expectDrained();
    }
    {
        // The origin reads and never answers; the request deadline is the
        // stream's own, served by the connection's timer — and the other
        // stream, answered by §7 meanwhile, is untouched by it.
        var options = h2BedOptions(34);
        options.origin_mute = true;
        options.request_timeout_ms = 100;
        options.route_prefix = "/api";
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.get(1, "GET", "/api/slow");
        wire.get(3, "GET", "/nowhere");
        try bed.exchange(wire.written());

        var storage: [4]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 2), answers.len);
        try std.testing.expectEqual(@as(u16, 504), (try h2AnswerFor(answers, 1)).status);
        try std.testing.expectEqual(@as(u16, 404), (try h2AnswerFor(answers, 3)).status);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
        try bed.expectDrained();
    }
}

/// The body the origin read on its one connection, after the head.
fn originBody(bed: *Http1Bed) []u8 {
    const oconn = &bed.origin.conns[0];
    const raw = oconn.request_buffer[0..oconn.request_len];
    const head_end = std.mem.indexOf(u8, raw, "\r\n\r\n").? + 4;
    return raw[head_end..];
}

test "h2: upload progress refreshes only the stream's idle window (§8)" {
    // At 600 ms the second frame can push the 1 s idle deadline past
    // the final frame at 1200 ms. An empty frame cannot, and a request
    // cap at 900 ms stays put even when the upload makes progress.
    const Case = enum { active, empty, capped };
    for ([_]Case{ .active, .empty, .capped }) |case| {
        var options = h2BedOptions(40);
        if (case == .capped) options.request_timeout_ms = 900;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.headers(1, &.{
            .{ ":method", "POST" }, .{ ":scheme", "http" },     .{ ":path", "/upload" },
            .{ ":authority", "a" }, .{ "content-length", "5" },
        }, false);
        wire.data(1, "a", false);
        var more: H2Wire = .{};
        more.data(1, if (case == .empty) "" else "bc", false);
        var end: H2Wire = .{};
        end.data(1, if (case == .empty) "bcde" else "de", true);
        bed.client.later_after_ms = 600;
        bed.client.later_request = more.written();
        bed.client.final_request = end.written();
        try bed.exchange(wire.written());

        var storage: [1]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        const status: u16 = if (case == .active) 200 else 504;
        try std.testing.expectEqual(status, answers[0].status);
        const expected = switch (case) {
            .active => "abcde",
            .empty => "a",
            .capped => "abc",
        };
        try std.testing.expectEqualStrings(expected, originBody(&bed));
        try bed.expectDrained();
    }
}

test "h2: a request body goes to the origin — a declared length as sent, an undeclared one chunked" {
    for ([_]bool{ true, false }, 0..) |declared, index| {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, h2BedOptions(40 + index));
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        const method = .{ ":method", "POST" };
        const rest = .{ .{ ":scheme", "http" }, .{ ":path", "/upload" }, .{ ":authority", "a" } };
        if (declared) {
            wire.headers(1, &(.{method} ++ rest ++ .{.{ "content-length", "10" }}), false);
        } else {
            wire.headers(1, &(.{method} ++ rest), false);
        }
        wire.data(1, "hello", false);
        wire.data(1, "world", true);
        try bed.exchange(wire.written());

        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(u16, 200), answers[0].status);
        try std.testing.expect(answers[0].ended);
        const oconn = &bed.origin.conns[0];
        const head = oconn.request_buffer[0..oconn.request_len];
        const body = originBody(&bed);
        if (declared) {
            try std.testing.expect(std.ascii.findIgnoreCase(head, "content-length: 10\r\n") != null);
            try std.testing.expectEqualStrings("helloworld", body);
        } else {
            // HTTP/2 framed it; HTTP/1.1 has to be told how it ends.
            try std.testing.expect(std.ascii.findIgnoreCase(head, "transfer-encoding: chunked\r\n") != null);
            var scanner: parser.ChunkedScanner = .{};
            const dechunked = try scanner.dechunk(body);
            try std.testing.expect(dechunked.done);
            try std.testing.expectEqualStrings("helloworld", body[0..dechunked.payload_len]);
        }
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
        // The default buffer has room for a small body: nothing is held.
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("h2_frames_held"));
        try bed.expectDrained();
    }
}

test "h2: the origin hears :authority as its one Host, and the cookie crumbs as one line" {
    // A client that names one authority in `:authority` and another in a
    // `host` field: the one that routed is the one the origin hears, once,
    // as #233 settled for an absolute-form target — the other is gone.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2BedOptions(42));
    defer bed.tearDown();
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.headers(1, &.{
        .{ ":method", "GET" },  .{ ":scheme", "http" },   .{ ":path", "/h2" },
        .{ ":authority", "a" }, .{ "host", "evil.test" }, .{ "cookie", "a=1" },
        .{ "cookie", "b=2" },
    }, true);
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    const oconn = &bed.origin.conns[0];
    const head = oconn.request_buffer[0..oconn.request_len];
    try std.testing.expect(std.ascii.findIgnoreCase(head, "\r\nhost: a\r\n") != null);
    try std.testing.expect(std.ascii.findIgnoreCase(head, "evil.test") == null);
    try std.testing.expect(std.ascii.findIgnoreCase(head, "\r\ncookie: a=1; b=2\r\n") != null);
    try bed.expectDrained();
}

test "h2: a body past the buffer before the client heard the window is held, and arrives whole" {
    // A small relay buffer, and a client that never acknowledges this
    // side's SETTINGS: its streams keep the protocol's 65535-octet window,
    // and it sends more than the buffer holds. The connection's input waits
    // on the body's sends instead, and every octet reaches the origin — a
    // declared length as sent, and an undeclared one chunked, whose framing
    // is what must never run past the buffer.
    for ([_]bool{ true, false }, 0..) |declared, index| try expectHeldBody(42 + index, declared);
}

test "h2: past the client's ACK, a frame many times a small buffer's room is held, and arrives whole (#277)" {
    // The window is never below one frame (`requestWindow`), so a client
    // that heard it may send, into the smallest relay buffer, a frame
    // fifteen times its room: held, and drained in pieces — each its own
    // chunk when the length was not declared.
    for ([_]bool{ true, false }, 0..) |declared, index| try expectHeldFrame(44 + index, declared);
}

fn expectHeldFrame(seed: u64, declared: bool) !void {
    var options = h2BedOptions(seed);
    options.relay_buffer_bytes = constants.relay_buffer_bytes_min;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // Inside the origin's request buffer, head and framing included.
    var payload: [15_000]u8 = undefined;
    for (&payload, 0..) |*octet, index| octet.* = 'a' + @as(u8, @intCast(index % 26));
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.settingsAck();
    const pseudo = .{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/upload" }, .{ ":authority", "a" } };
    if (declared) {
        wire.headers(1, &(pseudo ++ .{.{ "content-length", "15000" }}), false);
    } else {
        wire.headers(1, &pseudo, false);
    }
    wire.data(1, &payload, true);
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(?u32, null), answers[0].reset);
    var body = originBody(&bed);
    if (!declared) {
        var scanner: parser.ChunkedScanner = .{};
        const dechunked = try scanner.dechunk(body);
        try std.testing.expect(dechunked.done);
        body = body[0..dechunked.payload_len];
    }
    try std.testing.expectEqualStrings(&payload, body);
    // One frame, held once: the offers that drained it are not counted.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_frames_held"));
    try bed.expectDrained();
}

fn expectHeldBody(seed: u64, declared: bool) !void {
    var options = h2BedOptions(seed);
    options.relay_buffer_bytes = 1024;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var payload: [1400]u8 = undefined;
    for (&payload, 0..) |*octet, index| octet.* = 'a' + @as(u8, @intCast(index % 26));
    var wire: H2Wire = .{};
    wire.preface(&.{});
    const pseudo = .{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/upload" }, .{ ":authority", "a" } };
    if (declared) {
        wire.headers(1, &(pseudo ++ .{.{ "content-length", "2800" }}), false);
    } else {
        wire.headers(1, &pseudo, false);
    }
    wire.data(1, &payload, false);
    wire.data(1, &payload, true);
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    var body = originBody(&bed);
    if (!declared) {
        var scanner: parser.ChunkedScanner = .{};
        const dechunked = try scanner.dechunk(body);
        try std.testing.expect(dechunked.done);
        body = body[0..dechunked.payload_len];
    }
    try std.testing.expectEqual(@as(usize, 2800), body.len);
    try std.testing.expectEqualStrings(&payload, body[0..1400]);
    try std.testing.expectEqualStrings(&payload, body[1400..]);
    // Sent before the client heard the window: held at least once.
    try std.testing.expect(bed.server.counters.get("h2_frames_held") >= 1);
    try bed.expectDrained();
}

/// Answers for a mute origin once it has the request's head and the
/// stream's last DATA frame is held for room, with the request cap's
/// GOAWAY already staged (#373). The answer is whole, so it ends the
/// session's last stream, and the session closes with the rest of that
/// frame still held. Polled once a batch by a timer due at once.
const AnswerOverHeld = struct {
    bed: *Http1Bed,
    /// Whether the held frame ends the client's half.
    end_stream: bool,
    completion: SimIo.Completion = .{},
    send_completion: SimIo.Completion = .{},
    polls: u32 = 0,
    sent: u32 = 0,
    answered: bool = false,

    const polls_max: u32 = 1_000_000;

    fn arm(watch: *AnswerOverHeld) void {
        assert(watch.polls < polls_max);
        watch.bed.sim_io.timerStart(&watch.completion, 0, AnswerOverHeld, watch, onPoll);
    }

    fn onPoll(watch: *AnswerOverHeld, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels it.
        watch.polls += 1;
        if (watch.heldSlot()) |slot| {
            // The cap's GOAWAY is out: only the stream keeps the session
            // open.
            assert(slot.held.?.end_stream == watch.end_stream);
            assert(slot.session.self_going_away);
            assert(!slot.session.goaway_owed);
            watch.answered = true;
            watch.armSend();
            return;
        }
        if (watch.polls < polls_max) watch.arm();
    }

    /// The connection holding a frame, once the origin has the request's
    /// head to answer.
    fn heldSlot(watch: *AnswerOverHeld) ?*H2Slot {
        const server = &watch.bed.server;
        const origin = &watch.bed.origin;
        if (origin.accepted_count != 1) return null;
        if (origin.conns[0].request_expected == 0) return null;
        for (server.conns.slots) |*conn| {
            if (!server.conns.isAcquired(conn)) continue;
            if (conn.state != .h2) continue;
            const slot = conn.h2.?;
            if (slot.held != null) return slot;
        }
        return null;
    }

    fn armSend(watch: *AnswerOverHeld) void {
        const response = watch.bed.origin.response;
        assert(watch.sent < response.len);
        watch.bed.sim_io.send(
            watch.bed.origin.conns[0].socket,
            response[watch.sent..],
            &watch.send_completion,
            AnswerOverHeld,
            watch,
            onSend,
        );
    }

    fn onSend(watch: *AnswerOverHeld, result: Io.SendError!u32) void {
        const sent = result catch unreachable; // The proxy reads its answer.
        watch.sent += sent;
        if (watch.sent < watch.bed.origin.response.len) watch.armSend();
    }
};

test "h2: a frame held for room goes with its session, when its stream's answer ends both (#373)" {
    // The smallest relay buffer, and a POST in one DATA frame fifteen times
    // its room: held from the first offer. The request cap's GOAWAY went
    // out as the stream opened, so the answer that ends the stream also
    // closes the session. With END_STREAM on the frame, the answer's own
    // END_STREAM releases the stream. Without it, the RST_STREAM(NO_ERROR)
    // that stops the body does.
    for ([_]bool{ true, false }) |end_stream| {
        for (0..8) |index| try expectHeldAtClose(140 + index, end_stream);
    }
}

fn expectHeldAtClose(seed: u64, end_stream: bool) !void {
    var options = h2BedOptions(seed);
    options.relay_buffer_bytes = constants.relay_buffer_bytes_min;
    options.keepalive_requests = 1;
    options.origin_mute = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    var watch: AnswerOverHeld = .{ .bed = &bed, .end_stream = end_stream };
    watch.arm();

    var payload: [15_000]u8 = undefined;
    for (&payload, 0..) |*octet, offset| octet.* = 'a' + @as(u8, @intCast(offset % 26));
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.settingsAck();
    wire.headers(1, &.{
        .{ ":method", "POST" },
        .{ ":scheme", "http" },
        .{ ":path", "/upload" },
        .{ ":authority", "a" },
        .{ "content-length", "15000" },
    }, false);
    wire.data(1, &payload, end_stream);
    try bed.exchange(wire.written());

    try std.testing.expect(watch.answered);
    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqualStrings("ok", answers[0].dataSlice());
    try std.testing.expect(answers[0].ended);
    // A client that ended its half is owed no reset. One still sending is
    // told to stop: NO_ERROR (§8.1).
    const reset: ?u32 = if (end_stream) null else 0x0;
    try std.testing.expectEqual(reset, answers[0].reset);
    // Its body unread, the origin's upstream is not one to park.
    try std.testing.expect(originBody(&bed).len < payload.len);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_keepalive_requests_capped"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try bed.expectDrained();
}

/// One deadline pass over two exchanges, as the soak's seed 456163385
/// met it (#373). Stream 1 is still dialing an endpoint that never
/// answers, its relay buffer full, and its DATA frame held for room.
/// Stream 3 is pumping its body, nothing in flight, and its last frame
/// waits behind stream 1's. The pass condemns both: stream 1's dial is
/// canceled, and stream 3's upstream is shut down to force its response
/// recv. Then the two completions race. If stream 1's cancel lands first,
/// its 504 drives the session, the held frame goes with it, and stream
/// 3's last frame reaches an exchange whose upstream is shut. Run through
/// `expireExchange`, as the connection's own pass runs it, once the
/// setup holds. The deadlines that would set it off are seconds apart.
/// The pass's closing `kick` is left out: it would find stream 1 still
/// forwarding, and the completions drive the session after it anyway.
const ExpireBehindHeld = struct {
    bed: *Http1Bed,
    completion: SimIo.Completion = .{},
    polls: u32 = 0,
    expired: bool = false,

    const polls_max: u32 = 10_000;
    const poll_ns: u64 = 100 * std.time.ns_per_us;
    const Proxy = @TypeOf(@as(Http1Bed, undefined).server).Proxy;

    fn arm(watch: *ExpireBehindHeld) void {
        assert(watch.polls < polls_max);
        watch.bed.sim_io.timerStart(&watch.completion, poll_ns, ExpireBehindHeld, watch, onPoll);
    }

    fn onPoll(watch: *ExpireBehindHeld, result: Io.TimerError!void) void {
        result catch unreachable; // Nothing cancels it.
        watch.polls += 1;
        const server = &watch.bed.server;
        for (server.conns.slots) |*conn| {
            if (!server.conns.isAcquired(conn)) continue;
            if (conn.state != .h2) continue;
            const slot = conn.h2.?;
            const held = slot.held orelse continue;
            if (held.stream != 1) continue;
            const dialing = H2Exchange.find(conn, 1) orelse continue;
            const pumping = H2Exchange.find(conn, 3) orelse continue;
            if (!dialing.armed.connect) continue;
            if (!idlePumping(pumping)) continue;
            // As `Driver.expire` scans, counted as it counts: a pass, so
            // what the expiries stage waits for its end.
            slot.driving = true;
            server.counters.increment("deadline_expired");
            Proxy.expireExchange(server, pumping);
            server.counters.increment("deadline_expired");
            Proxy.expireExchange(server, dialing);
            slot.driving = false;
            assert(pumping.l7.pending_verdict == .gateway_timeout);
            assert(dialing.l7.pending_verdict == .gateway_timeout);
            watch.expired = true;
            return;
        }
        if (watch.polls < polls_max) watch.arm();
    }

    /// Its body pumping, nothing of it in flight, and its response awaited:
    /// the one op its expiry forces.
    fn idlePumping(stream: anytype) bool {
        if (stream.l7.attempt.request_leg != .pumping_body) return false;
        if (stream.h2_body.inFlight()) return false;
        if (stream.armed.data_client_to_upstream) return false;
        return stream.armed.data_upstream_to_client;
    }

    const H2Exchange = @import("http/h2/exchange.zig").Exchange(runtime);
};

test "h2: a frame for an exchange its deadline condemned is dropped, not sent (#373)" {
    // Stream 1 dials an endpoint that never answers, and its one DATA frame
    // is fifteen times the smallest relay buffer's room: held. Stream 3
    // reaches the origin with half its body, and its other half waits
    // behind stream 1's frame. Which completion of the pass lands first is
    // the batch order's, so seeds are swept. Each must end both exchanges
    // with a 504. Some meet the order the soak met: without the fix, they
    // send on the shut socket, which the simulator refuses.
    for (0..16) |index| {
        var options = h2BedOptions(160 + index);
        options.relay_buffer_bytes = constants.relay_buffer_bytes_min;
        options.refusing_endpoint_first = true;
        options.pick = .rr;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.sim_io.blackHole(&.{ .ip = Http1Bed.refusingEndpointAddress() });
        var watch: ExpireBehindHeld = .{ .bed = &bed };
        watch.arm();

        var payload: [15_000]u8 = undefined;
        for (&payload, 0..) |*octet, offset| octet.* = 'a' + @as(u8, @intCast(offset % 26));
        const post = .{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/upload" }, .{ ":authority", "a" } };
        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.settingsAck();
        wire.headers(1, &(post ++ .{.{ "content-length", "15000" }}), false);
        wire.headers(3, &(post ++ .{.{ "content-length", "20" }}), false);
        wire.data(3, payload[0..10], false);
        wire.data(1, &payload, true);
        wire.data(3, payload[10..20], true);
        try bed.exchange(wire.written());

        try std.testing.expect(watch.expired);
        var storage: [4]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(u16, 504), (try h2AnswerFor(answers, 1)).status);
        try std.testing.expectEqual(@as(u16, 504), (try h2AnswerFor(answers, 3)).status);
        try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_gateway_timeout"));
        try bed.expectDrained();
    }
}

test "h2: an undeclared body that ends exactly at its buffer's room goes whole, last chunk and all" {
    // The room `bodyRoom` gathers into while the dial is out: the buffer
    // less the size line's headroom before it and the tail after it. One
    // DATA frame of exactly that, END_STREAM on it, so the frame that
    // carries it also carries the last chunk, and fills the tail the next
    // frame's size line would have used. Soak seeds 460156680, 462868281
    // and 463170863 met it.
    const exchange_module = @import("http/h2/exchange.zig");
    const headroom = @import("http/render.zig").chunk_prefix_bytes_max;
    const room = constants.relay_buffer_bytes_min - headroom - exchange_module.chunk_tail_bytes;
    var options = h2BedOptions(48);
    options.relay_buffer_bytes = constants.relay_buffer_bytes_min;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var payload: [room]u8 = undefined;
    for (&payload, 0..) |*octet, offset| octet.* = 'a' + @as(u8, @intCast(offset % 26));
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.headers(1, &.{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/upload" }, .{ ":authority", "a" } }, false);
    wire.data(1, &payload, true);
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(?u32, null), answers[0].reset);
    var scanner: parser.ChunkedScanner = .{};
    const body = originBody(&bed);
    const dechunked = try scanner.dechunk(body);
    try std.testing.expect(dechunked.done);
    try std.testing.expectEqualStrings(&payload, body[0..dechunked.payload_len]);
    try bed.expectDrained();
}

test "h2: a body over the listener's cap resets its stream, and the connection serves on" {
    var options = h2BedOptions(43);
    options.max_body_bytes = 8;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.headers(1, &.{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/upload" }, .{ ":authority", "a" } }, false);
    wire.data(1, "0123456789", true);
    wire.get(3, "GET", "/after");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(?u32, 0x2), (try h2AnswerFor(answers, 1)).reset); // INTERNAL_ERROR.
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 3)).status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_body_cut_mid_stream"));
    try bed.expectDrained();
}

test "h2: a stream its client resets mid-dial ends alone, and gives back what it held" {
    var options = h2BedOptions(35);
    options.origin_mute = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // The reset rides the same write: the exchange has begun its dial when
    // it lands, so the stream ends with an op in flight.
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/");
    wire.reset(1, 0x8); // CANCEL.
    wire.get(3, "GET", "/nowhere-routed");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    // Nothing for the cancelled stream; the next one is served regardless
    // — its origin stalls too, so the connection's idle window ends it.
    for (answers) |*answer| try std.testing.expect(answer.stream != 1);
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "h2: a connection torn down mid-exchange takes its streams with it" {
    // Across seeds: which of the connection's read and the stream's forced
    // one delivers first is the simulator's to choose, and the teardown
    // must wait for both whichever it is.
    var seed: u64 = 36;
    while (seed < 52) : (seed += 1) try expectTeardownTakesStreams(seed);
}

fn expectTeardownTakesStreams(seed: u64) !void {
    var options = h2BedOptions(seed);
    options.origin_mute = true;
    options.drain_deadline_ms = 100;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // The drain sends GOAWAY and lets the stream run; its deadline then
    // tears the connection down with the exchange still waiting on its
    // origin, which must be forced and released, not leaked.
    bed.armDrainTimer(20);
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    for (answers) |*answer| try std.testing.expectEqual(@as(u16, 0), answer.status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("drained_at_deadline"));
    try bed.expectDrained();
}

// ---------------------------------------------------------------------------
// HTTP/2 over TLS (#275): `h2` selected in ALPN, the same driver behind the
// engine. The listener offers `h2` straight from the bed.
// ---------------------------------------------------------------------------

const h2_offer: []const []const u8 = &.{ "h2", "http/1.1" };

fn h2TlsBedOptions(seed: u64) Http1Bed.Options {
    return .{
        .seed = seed,
        .tls = true,
        .alpn = h2_offer,
        .h2_connections = 2,
        .stream_slots = 4,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    };
}

/// One client selecting `h2`, a refused request, and a drain to end it: the
/// frames come back whole through the engine, read or written in whatever
/// pieces `short_transfers` makes of them.
fn expectH2OverTls(seed: u64, short_transfers: bool) !void {
    var options = h2TlsBedOptions(seed);
    options.short_transfers = short_transfers;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = h2_preface ++ h2_settings ++ h2_get,
        .alpn = h2_offer,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    // Inside the idle window, so it is the drain that ends the connection.
    bed.armDrainTimer(50);
    try bed.sim_io.run();

    try std.testing.expectEqualStrings("h2", client.alpnSelected().?);
    var frames: [8]H2Frame = undefined;
    const count = try h2Frames(client.app_received[0..client.app_received_len], &frames);
    try std.testing.expect(count >= 5);
    try std.testing.expectEqual(@as(u8, 0x4), frames[0].frame_type); // SETTINGS.
    try std.testing.expectEqual(@as(u8, 0), frames[0].flags);
    try std.testing.expectEqual(@as(u8, 0x4), frames[1].frame_type); // Its ACK.
    try std.testing.expectEqual(@as(u8, 0x1), frames[1].flags);
    try std.testing.expectEqual(@as(u8, 0x1), frames[2].frame_type); // The origin's HEADERS,
    // its DATA, as many frames as the body arrived in (a short read upstream
    // splits it), only the last ending the stream,
    const body = frames[3 .. count - 1];
    for (body, 0..) |frame, index| {
        try std.testing.expectEqual(@as(u8, 0x0), frame.frame_type);
        const last = index == body.len - 1;
        try std.testing.expectEqual(@as(u8, @intFromBool(last)), frame.flags & 0x1);
    }
    try std.testing.expectEqual(@as(u8, 0x7), frames[count - 1].frame_type); // GOAWAY,
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, frames[count - 1].payload[4..8], .big)); // NO_ERROR.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_handshakes_completed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_relay_failed"));
    // Nothing of HTTP/1.1 happened.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_request"));
    try bed.expectDrained();
}

test "h2: `h2` in ALPN is answered in HTTP/2 over TLS — SETTINGS, its ACK, the response, a drain's GOAWAY" {
    try expectH2OverTls(58, false);
    try expectH2OverTls(59, true);
}

test "h2: over TLS, §7's answer comes back sealed on the stream that asked" {
    var options = h2TlsBedOptions(65);
    options.route_prefix = "/api";
    options.error_pages = &.{&TestNotFound.page};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = h2_preface ++ h2_settings ++ h2_get,
        .alpn = h2_offer,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    bed.armDrainTimer(50);
    try bed.sim_io.run();

    // The request's head lives in a stream head, not the engine's buffer:
    // the engine decrypts frames, and the downgrade writes the head.
    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(client.app_received[0..client.app_received_len], &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 404), answers[0].status);
    try std.testing.expectEqual(@as(usize, test_page_body.len), answers[0].body);
    try std.testing.expect(answers[0].ended);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_no_route"));
    try bed.expectDrained();
}

test "h2: a client choosing HTTP/1.1, or naming nothing, on an h2 listener is served HTTP/1.1" {
    const offers = [_][]const []const u8{ config_module.alpn.http_default, &.{} };
    for (offers, 0..) |offer, index| {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, h2TlsBedOptions(60 + index));
        defer bed.tearDown();

        var client: TlsClient = undefined;
        try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
            .host_name = fixture_host_name,
            .app_data = "GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
            .alpn = offer,
            .exchange_end = .http_response,
        });
        var wind_down: TlsWindDown = .{ .bed = &bed };
        wind_down.attach(&client);
        try bed.sim_io.run();

        if (offer.len >= 1) try std.testing.expectEqualStrings("http/1.1", client.alpnSelected().?);
        if (offer.len == 0) try std.testing.expectEqual(@as(?[]const u8, null), client.alpnSelected());
        try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            client.app_received[0..client.app_received_len],
        );
        // The session reserved for the offer went back unused — at the
        // handshake's end, which `Proxy.start` asserts — and the pools
        // are whole again.
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("h2_connections"));
        try bed.expectDrained();
    }
}

test "h2: a listener offering h2 alone sheds at accept when no session is free" {
    // One session, two clients. Whichever is admitted first reserves it
    // and is served; the other finds the pool empty, and a listener with no
    // HTTP/1.1 to offer instead closes it before a handshake is spent —
    // an admission rung, inside the accepted = admitted + shed identity.
    var options = h2TlsBedOptions(66);
    options.alpn = &.{"h2"};
    options.h2_connections = 1;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var clients: [2]TlsClient = undefined;
    var wind_down: TlsWindDownAll = .{ .bed = &bed, .clients = clients.len };
    for (&clients, 0..) |*client, index| {
        const seed: u8 = @intCast(0x40 + 3 * index);
        try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
            .host_name = fixture_host_name,
            .app_data = h2_preface ++ h2_settings ++ h2_get,
            .alpn = &.{"h2"},
            .key_exchange_seed = @splat(seed),
            .random = @splat(seed + 2),
        });
        wind_down.attach(client);
    }
    // The served connection holds its session until the drain ends it.
    bed.armDrainTimer(50);
    try bed.sim_io.run();

    const served_index: usize = if (clients[0].alpnSelected() != null) 0 else 1;
    const served = &clients[served_index];
    const turned_away = &clients[1 - served_index];
    try std.testing.expectEqualStrings("h2", served.alpnSelected().?);
    try std.testing.expect(!turned_away.handshake_done);
    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(served.app_received[0..served.app_received_len], &storage);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("shed_h2_sessions"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_handshakes_completed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("admitted"));
    try bed.expectDrained();
}

test "h2: a listener offering h2 alone refuses a client that names no protocol (§4)" {
    // HTTP/2 over TLS is reached through ALPN alone (RFC 9113 §3.2), and
    // the HTTP/1.1 a client naming nothing is assumed to speak is not on
    // this listener's list. So it is refused at the hello, before a
    // ServerHello is staged, and counted as the failed handshake it is —
    // with no alert, `no_application_protocol` being for an offer with no
    // overlap — and the session reserved at admission goes back.
    var options = h2TlsBedOptions(67);
    options.alpn = &.{"h2"};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var client: TlsClient = undefined;
    var wind_down: TlsWindDownAll = .{ .bed = &bed, .clients = 1 };
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
    });
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expect(!client.handshake_done);
    try std.testing.expectEqual(@as(?u8, null), client.peerAlert());
    try std.testing.expectEqual(@as(u32, 0), client.app_received_len);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_handshake_failed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_alpn_refused"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_handshakes_completed"));
    try bed.expectDrained();
}

test "h2: a client refused in ALPN on an h2 listener leaves no session held" {
    // The reservation is made at admission, before the client has named
    // anything; a client naming only what the listener does not speak is
    // refused in the handshake, and the teardown gives the session back.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, h2TlsBedOptions(63));
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = h2_preface ++ h2_settings,
        .alpn = &.{"spdy/3.1"},
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expect(client.refusedForAlpn());
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_alpn_refused"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("h2_connections"));
    try bed.expectDrained();
}

test "tls: a verified client's fingerprint reaches the origin and the log, and a forged one never does (#304)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const anchors = try trust.parseAnchors(arena, @embedFile("tls/testdata/client-ca.pem"));
    var client_credentials = try Credentials.load(
        arena,
        @embedFile("tls/testdata/client-cert.pem"),
        @embedFile("tls/testdata/client-key.pem"),
        .{},
    );
    defer client_credentials.deinit();

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 304,
        .tls = true,
        .tls_client_ca = .{ .anchors = anchors, .verify = .required },
        .access_log = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        // The client claims an identity of its own; only the verified one
        // may reach the origin.
        .app_data = "GET / HTTP/1.1\r\nHost: a\r\nX-Client-Cert-SHA256: forged\r\n\r\n",
        .exchange_end = .http_response,
        .client_credentials = &client_credentials.inner,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    const fingerprint = "f1fd192cff76490baf1534f777226e96dbb03d9751a657648e0955116d0d4fcb";
    const heard = bed.origin.conns[0].request_buffer[0..bed.origin.conns[0].request_len];
    try std.testing.expect(std.mem.indexOf(u8, heard, "\r\nX-Client-Cert-SHA256: " ++ fingerprint ++ "\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, heard, "forged") == null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, heard, "X-Client-Cert-SHA256"));
    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"client_cert_sha256\":\"" ++ fingerprint ++ "\"") != null);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_handshakes_completed"));
    try bed.expectDrained();
}

test "tls: a listener that asks for client certificates issues no ticket (#304)" {
    // A ticket seals the PSK alone, and a resumed handshake asks for no
    // certificate (RFC 8446 §4.3.2): a session resumed on this listener
    // would reach the origin with no identity. So none is issued — the
    // simulator found the resumption the ticket would have bought.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const anchors = try trust.parseAnchors(arena, @embedFile("tls/testdata/client-ca.pem"));
    var client_credentials = try Credentials.load(
        arena,
        @embedFile("tls/testdata/client-cert.pem"),
        @embedFile("tls/testdata/client-key.pem"),
        .{},
    );
    defer client_credentials.deinit();

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 305,
        .tls = true,
        .tls_client_ca = .{ .anchors = anchors, .verify = .required },
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        .exchange_end = .http_response,
        .client_credentials = &client_credentials.inner,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expect(client.handshake_done);
    try std.testing.expect(!client.ticket_captured);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_handshakes_completed"));
    try bed.expectDrained();
}

test "tls: a client refused for want of a certificate hears why, though it already sent its request (#304)" {
    // `certificate_required` follows the client's Finished, and a TLS 1.3
    // client sends its request straight after that. Closing on the unread
    // request would be a reset that can overtake the alert, so the close
    // lingers until the client's own end.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const anchors = try trust.parseAnchors(arena, @embedFile("tls/testdata/client-ca.pem"));

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 306,
        .tls = true,
        .tls_client_ca = .{ .anchors = anchors, .verify = .required },
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        .exchange_end = .http_response,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expect(client.refusedForClientCertificate());
    try std.testing.expectEqual(@as(u32, 0), client.app_received_len);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_client_cert_refused"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

/// Winds the scenario down once every one of `clients` clients has ended,
/// where `TlsWindDown` does at the first: a client that ends early must
/// not stop the origin under another's request.
const TlsWindDownAll = struct {
    bed: *Http1Bed,
    clients: u32,
    ended: u32 = 0,

    fn onEnd(context: ?*anyopaque) void {
        const self: *TlsWindDownAll = @ptrCast(@alignCast(context.?));
        self.ended += 1;
        assert(self.ended <= self.clients);
        if (self.ended < self.clients) return;
        self.bed.server.beginDrain();
        self.bed.origin.stopListening();
    }

    fn attach(self: *TlsWindDownAll, client: *TlsClient) void {
        client.on_end = onEnd;
        client.on_end_context = self;
    }
};

test "h2: with no session free, a client offering h2 is offered HTTP/1.1 in the handshake instead" {
    // One session, two clients offering both. Whichever is admitted first
    // reserves the session and selects `h2`; the other is offered what is
    // left, and is served HTTP/1.1 rather than turned away. Both send an
    // HTTP/1.1 request, not knowing which they will be — so the HTTP/2 one
    // sends a bad preface, and is ended for it.
    var options = h2TlsBedOptions(62);
    options.h2_connections = 1;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var clients: [2]TlsClient = undefined;
    var wind_down: TlsWindDownAll = .{ .bed = &bed, .clients = clients.len };
    for (&clients, 0..) |*client, index| {
        const seed: u8 = @intCast(0x70 + 3 * index);
        try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
            .host_name = fixture_host_name,
            .app_data = "GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
            .alpn = h2_offer,
            .exchange_end = .http_response,
            .key_exchange_seed = @splat(seed),
            .random = @splat(seed + 2),
        });
        wind_down.attach(client);
    }
    try bed.sim_io.run();

    const h2_index: usize = if (std.mem.eql(u8, clients[0].alpnSelected().?, "h2")) 0 else 1;
    const h2 = &clients[h2_index];
    const h1 = &clients[1 - h2_index];
    try std.testing.expectEqualStrings("h2", h2.alpnSelected().?);
    try std.testing.expectEqualStrings("http/1.1", h1.alpnSelected().?);
    // The HTTP/2 one: the server's preface, then the connection error its
    // request line earned — GOAWAY(PROTOCOL_ERROR), sealed and sent before
    // the close.
    var frames: [4]H2Frame = undefined;
    const count = try h2Frames(h2.app_received[0..h2.app_received_len], &frames);
    try std.testing.expectEqual(@as(usize, 2), count);
    try std.testing.expectEqual(@as(u8, 0x4), frames[0].frame_type);
    try std.testing.expectEqual(@as(u8, 0x7), frames[1].frame_type);
    try std.testing.expectEqual(@as(u32, 0x1), std.mem.readInt(u32, frames[1].payload[4..8], .big));
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        h1.app_received[0..h1.app_received_len],
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_connections"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("h2_shed_sessions"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("tls_handshakes_completed"));
    try bed.expectDrained();
}

test "l7: a malformed request head is answered 400 and closed with FIN" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 1 });
    defer bed.tearDown();

    // A bare LF terminator is a smuggling shape the parser rejects (§7).
    try bed.exchange("GET / HTTP/1.1\nHost: a\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: a malformed chunked body coalesced with the head is answered 400" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 7,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // The head is valid, so it is sent upstream and the response leg is
    // about to arm — but the chunk-size line coalesced behind it opens with
    // a non-hex byte, a framing violation the moment it is fed. The client
    // still gets a 400, not the bare teardown a post-arm detection forces
    // (§7): the body is validated before the response recv commits its op.
    try bed.exchange("POST /x HTTP/1.1\r\nHost: o\r\nTransfer-Encoding: chunked\r\n\r\nZ");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: a trailer naming a framing header is answered 400, never forwarded (#244)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 7,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // The shape HTTP Garden found: framing this proxy committed to in the
    // head, restated by the client in the trailer section, where no §7
    // rule used to look. It is refused as framing rather than stripped,
    // because the relay forwards a prefix of what it consumed and has no
    // seam at which a trailer could be removed instead — so the verdict is
    // the parser's, and this is the operator-visible half of it: a body
    // that arrives with its head still earns a status.
    try bed.exchange(
        "POST /x HTTP/1.1\r\nHost: o\r\nTransfer-Encoding: chunked\r\n\r\n" ++
            "0\r\nContent-Length: 100\r\n\r\n",
    );

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: oversize request line is 414, oversize header section is 431" {
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 2 });
        defer bed.tearDown();

        const long_target = "/" ++ repeat("a", 9000);
        try bed.exchange("GET " ++ long_target ++ " HTTP/1.1\r\n");

        try std.testing.expectEqualStrings(
            "HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_uri_too_long"));
        try bed.expectDrained();
    }
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 3 });
        defer bed.tearDown();

        const filler = "X-Filler: " ++ repeat("v", 200) ++ "\r\n";
        var request: [10000]u8 = undefined;
        var len: usize = 0;
        const prefix = "GET / HTTP/1.1\r\nHost: a\r\n";
        @memcpy(request[0..prefix.len], prefix);
        len += prefix.len;
        while (len + filler.len <= request.len) {
            @memcpy(request[len..][0..filler.len], filler);
            len += filler.len;
        }
        try bed.exchange(request[0..len]);

        try std.testing.expectEqualStrings(
            "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_headers_too_large"));
        try bed.expectDrained();
    }
}

/// The shared close of the two post-dial 431 arms. They answer the same
/// bytes as the head-parse 431 above, so the assertion that tells them apart
/// is the origin: it accepted a connection and never saw a request on it.
fn expectRejectedAfterDial(bed: *const Http1Bed) !void {
    try std.testing.expectEqualStrings(
        "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_headers_too_large"));
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
}

/// Parses what the origin actually received as a request head, into
/// `storage` — caller-owned so the returned head's slices (into
/// `storage` and the origin's own request buffer) stay valid as long as
/// the caller needs them.
fn forwardedRequest(bed: *const Http1Bed, storage: *parser.HeaderStorage) !parser.RequestHead {
    return parser.parseRequestHead(
        bed.origin.conns[0].request_buffer[0..bed.origin.conns[0].request_len],
        false,
        storage,
        null,
    );
}

test "l7: a head that fits on arrival but not after forwarding is 431" {
    // Two arms the head-parse verdicts above cannot reach: a head the parser
    // accepted, rejected only when the proxy renders what it will forward
    // (#87).
    {
        // An added header pushes an exactly-`head_buffer_bytes_default` head over.
        const rules = [_]filter.Rule{.{
            .match = .{ .path_prefix = "/api" },
            .actions = &.{.{ .header_add = .{ .name = "X-Trace", .value = "on" } }},
        }};
        const prefix = "GET /api HTTP/1.1\r\nHost: o\r\nX-Pad: ";
        const suffix = "\r\n\r\n";
        var request: [constants.head_buffer_bytes_default]u8 = undefined;
        @memcpy(request[0..prefix.len], prefix);
        @memset(request[prefix.len..][0 .. request.len - prefix.len - suffix.len], 'p');
        @memcpy(request[request.len - suffix.len ..][0..suffix.len], suffix);

        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 5,
            .request_filters = &rules,
            .route_prefix = "/api",
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange(&request);

        try expectRejectedAfterDial(&bed);
        try bed.expectDrained();
    }
    {
        // A rewrite whose `to` dwarfs the prefix it replaces overruns the
        // path scratch — on a head less than half full, so nothing about the
        // arrival size is what rejects it.
        const rules = [_]filter.Rule{.{
            .match = .{},
            .actions = &.{.{ .rewrite_prefix = .{ .from = "/r", .to = "/" ++ repeat("b", 5000) } }},
        }};
        const request = "GET /r/" ++ repeat("c", 4000) ++ " HTTP/1.1\r\nHost: o\r\n\r\n";

        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 11,
            .request_filters = &rules,
            .route_prefix = "/r",
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange(request);

        try expectRejectedAfterDial(&bed);
        try bed.expectDrained();
    }
}

test "l7: an absolute-form target routes on its authority, not on Host" {
    // RFC 9112 §3.2.2 makes accepting absolute-form a MUST and has the
    // received Host ignored in favour of the target's authority (#233).
    // Both halves are asserted: what the policy saw, and what the origin
    // saw — they must be the same name, or the router and the origin
    // disagree about which resource was named (§7).
    {
        // The rule matches the *authority*, and the disagreeing Host is
        // the name it would have matched had the override not happened.
        const rules = [_]filter.Rule{.{
            .match = .{ .host = "api.example" },
            .actions = &.{.{ .reject = 403 }},
        }};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 41, .request_filters = &rules });
        defer bed.tearDown();

        try bed.exchange("GET http://API.Example/v2/x HTTP/1.1\r\nHost: stale.example\r\n\r\n");

        // Case is folded on the way to the routing key, exactly as a Host
        // header's would be, so the mixed-case authority still matches.
        try std.testing.expectEqualStrings(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_absolute_form"));
        try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
        try bed.expectDrained();
    }
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 42,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange(
            "GET http://api.example:8080/v2/../x?q=1 HTTP/1.1\r\nHost: stale.example\r\n\r\n",
        );

        var storage: parser.HeaderStorage = undefined;
        const forwarded = try forwardedRequest(&bed, &storage);
        // Origin-form upstream, canonicalized like any other target, and
        // carrying exactly one Host — the authority, port and all.
        try std.testing.expectEqualStrings("/x?q=1", forwarded.target);
        try std.testing.expectEqualStrings("api.example:8080", forwarded.host.?);
        try std.testing.expectEqual(@as(?[]const u8, null), forwarded.authority);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_absolute_form"));
        try bed.expectDrained();
    }
}

test "l7: an unsupported absolute-form scheme is 400" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 43 });
    defer bed.tearDown();

    // §7 speaks http and https; a target naming anything else is refused
    // at the boundary rather than routed by its path alone (#233).
    try bed.exchange("GET ftp://files.example/x HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
    // The head never parsed, so nothing counted the form it was in.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_absolute_form"));
    try bed.expectDrained();
}

// Both heads parse cleanly and carry no body, so the 501 keeps the
// connection (§8) — the method is refused, not the framing.
test "l7: CONNECT, TRACE and Upgrade are answered 501" {
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 4 });
        defer bed.tearDown();
        try bed.exchange("CONNECT origin:443 HTTP/1.1\r\nHost: origin\r\n\r\n");
        try std.testing.expectEqualStrings(
            "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_not_implemented"));
        try bed.expectDrained();
    }
    {
        // TRACE reflects the request back, which is the Cross-Site
        // Tracing vector and, through a gateway, an echo of a message
        // the client never sent (#240). Refused here rather than
        // forwarded, whatever `Max-Forwards` says — the header is read
        // only where the request would otherwise travel.
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 45,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();
        try bed.exchange("TRACE /echo HTTP/1.1\r\nHost: o\r\nMax-Forwards: 5\r\n\r\n");
        try std.testing.expectEqualStrings(
            "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_not_implemented"));
        // The refusal precedes routing, so no origin was ever dialed.
        try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
        try bed.expectDrained();
    }
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 5 });
        defer bed.tearDown();
        try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n");
        try std.testing.expectEqualStrings(
            "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_not_implemented"));
        try bed.expectDrained();
    }
}

test "l7: a zero Max-Forwards stops at this proxy and describes it (#240)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 46,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // RFC 9110 §7.6.2: at zero the intermediary MUST NOT forward, and
    // MUST respond as the final recipient. What it has to say about
    // itself is `Allow`, which names this hop rather than the origin's
    // resource — the origin was deliberately never asked.
    try bed.exchange("OPTIONS * HTTP/1.1\r\nHost: o\r\nMax-Forwards: 0\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" ++
            "Allow: " ++ parser.allow_value ++ "\r\n" ++ expected_date ++
            "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("l7_max_forwards_exhausted"),
    );
    try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
    // Neither refused nor forwarded: CONNECT and TRACE are the 501s, and
    // this is the opposite verdict reached through the same machinery.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_not_implemented"));
    try bed.expectDrained();
}

test "l7: a non-zero Max-Forwards travels decremented (#240)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 47,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("OPTIONS /x HTTP/1.1\r\nHost: o\r\nMax-Forwards: 5\r\n\r\n");

    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    // Exactly one budget reaches the origin, and it counts down: the
    // inbound copy is suppressed by tag and this hop writes its own.
    var seen: u32 = 0;
    for (forwarded.headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "max-forwards")) {
            seen += 1;
            try std.testing.expectEqualStrings("4", header.value);
        }
    }
    try std.testing.expectEqual(@as(u32, 1), seen);
    try std.testing.expectEqual(
        @as(u64, 0),
        bed.server.counters.get("l7_max_forwards_exhausted"),
    );
    try bed.expectDrained();
}

test "l7: Max-Forwards is read for OPTIONS alone, and must parse there (#240)" {
    {
        // Garbage on a method the field MAY be ignored for is ignored —
        // and travels untouched, because this hop is not in its chain.
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 48,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("GET /x HTTP/1.1\r\nHost: o\r\nMax-Forwards: not-a-number\r\n\r\n");

        var storage: parser.HeaderStorage = undefined;
        const forwarded = try forwardedRequest(&bed, &storage);
        try std.testing.expectEqualStrings(
            "not-a-number",
            parser.headerValue(forwarded.headers, "max-forwards").?,
        );
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_request"));
        try bed.expectDrained();
    }
    {
        // The same value on the method that binds this hop is a 400: two
        // readings of one budget is not something to guess between.
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 49 });
        defer bed.tearDown();

        try bed.exchange("OPTIONS /x HTTP/1.1\r\nHost: o\r\nMax-Forwards: not-a-number\r\n\r\n");

        // Kept, not closed — the distinction `l7_bad_request` documents:
        // the head *parsed*, so the message boundary is known and the
        // connection can serve the next request. Only a head the parser
        // could not frame closes.
        try std.testing.expectEqualStrings(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
        try bed.expectDrained();
    }
    {
        // Two of them, on OPTIONS: same verdict, same reason.
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 50 });
        defer bed.tearDown();

        try bed.exchange(
            "OPTIONS /x HTTP/1.1\r\nHost: o\r\nMax-Forwards: 1\r\nMax-Forwards: 9\r\n\r\n",
        );

        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
        try bed.expectDrained();
    }
}

test "l7: OPTIONS asterisk-form is forwarded as \"*\", not as the \"/\" it matched" {
    // §7 keeps two views of a target: the *match* view, which routes and
    // filters asterisk-form as the origin root, and the *forward* view,
    // which sends "*" verbatim. They are built together from one
    // canonicalization, so nothing but this test stops the forward view
    // from silently becoming the match view — which would turn a
    // server-wide OPTIONS into a request for the root resource.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 21,
        .origin_response = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
    });
    defer bed.tearDown();

    try bed.exchange("OPTIONS * HTTP/1.1\r\nHost: origin.example\r\n\r\n");

    try std.testing.expect(bed.origin.conns[0].request_complete);
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    try std.testing.expectEqual(parser.Method.options, forwarded.method);
    try std.testing.expectEqualStrings("*", forwarded.target);
    try bed.expectDrained();
}

test "l7: a listener on a socket file serves a request (#303)" {
    // The other half of the local-origin shape: something on this host
    // reaches zoxy through a file rather than a port. Above the accept
    // nothing changes — routing, filters, framing and the upstream leg
    // are all the same code answering the same way.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 93,
        .unix_listener = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    });
    defer bed.tearDown();

    try bed.exchange("GET /path HTTP/1.1\r\nHost: origin.example\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        bed.client.response(),
    );
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    try std.testing.expectEqualStrings("/path", forwarded.target);
    try bed.expectDrained();
}

test "l7: a socket-file listener logs no client address (#303)" {
    // There is none, and the line says so rather than inventing one.
    // `null` is the same answer `upstream` gives when no endpoint was
    // picked — a reader can tell "there is none" from "here is one"
    // without knowing which listener served the request.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 94,
        .unix_listener = true,
        .access_log = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const line = bed.sim_io.simProcess().sinkBytes();
    try std.testing.expect(std.mem.indexOf(u8, line, "\"client\":null") != null);
    // Still one valid JSON object, which is the whole contract the field
    // had to stay inside.
    var parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, std.mem.trimEnd(u8, line, "\n"), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(std.json.Value.null, parsed.value.object.get("client").?);
    try std.testing.expectEqualStrings(
        "127.0.0.1:9000",
        parsed.value.object.get("upstream").?.string,
    );
    try bed.expectDrained();
}

test "l7: a Unix-socket endpoint carries a request end to end (#303)" {
    // The deployment this exists for: zoxy on the same host as its
    // application, reaching it over a socket file rather than loopback —
    // no ephemeral port per request, and filesystem permissions as the
    // ACL. Above the dial nothing changes, which is the claim: a UDS is
    // a stream socket with a different kind of name.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 90,
        .unix_origin = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    });
    defer bed.tearDown();

    try bed.exchange("GET /path HTTP/1.1\r\nHost: origin.example\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        bed.client.response(),
    );
    try std.testing.expect(bed.origin.conns[0].request_complete);
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    try std.testing.expectEqualStrings("/path", forwarded.target);
    // The `Host` the origin sees is the client's, untouched: which
    // family this leg speaks is not a routing fact (§7).
    try std.testing.expectEqualStrings("origin.example", forwarded.host.?);
    try bed.expectDrained();
}

test "l7: a Unix endpoint is named as the config spells it (#303)" {
    // One renderer for the access log, the metrics label and the banner,
    // so an operator greps the same string everywhere — and it is the
    // string they wrote, prefix included, rather than a path stripped of
    // what says it is a path.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 91,
        .unix_origin = true,
        .access_log = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const line = bed.sim_io.simProcess().sinkBytes();
    try std.testing.expect(std.mem.indexOf(
        u8,
        line,
        "\"upstream\":\"unix:" ++ Http1Bed.origin_socket_path ++ "\"",
    ) != null);
    try bed.expectDrained();
}

test "l7: a dial to a socket nothing binds is refused, not hung (#303)" {
    // The failure an operator actually meets first — a typo in the path,
    // or an application that has not started yet. A UDS connect to an
    // unbound path returns immediately; what matters is that it reaches
    // the same §8 verdict a refused TCP dial does rather than parking
    // the exchange on the request deadline.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 92,
        .unix_origin = true,
        .origin_listens = false,
    });
    defer bed.tearDown();

    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++
            "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try bed.expectDrained();
}

test "l7: a GET is proxied and the origin's response relayed back" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 6,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
    });
    defer bed.tearDown();

    try bed.exchange("GET /path HTTP/1.1\r\nHost: origin.example\r\nConnection: close\r\n\r\n");

    // The client saw the origin's response, rewritten with Connection:
    // close (the proxy announces the coming close), ending in a FIN.
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        bed.client.response(),
    );
    // The origin received the request, rewritten with Connection: close.
    try std.testing.expect(bed.origin.conns[0].request_complete);
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    try std.testing.expectEqual(parser.Method.get, forwarded.method);
    try std.testing.expectEqualStrings("/path", forwarded.target);
    // The client asked to close, but that is hop-by-hop: the upstream
    // connection stays reusable (§5) — the client's Connection header is
    // stripped and no close is injected toward the origin.
    try std.testing.expect(forwarded.keep_alive);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: the origin sees the canonical path, query verbatim (§7)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 12,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // Dot-segments collapse, %2E decodes then collapses; the query is
    // opaque and forwarded byte-for-byte, %2F and all.
    try bed.exchange("GET /a/%2e%2e/b/./c?x=1%2F2 HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    // Router and origin agree on the same canonical resource: /a/.. pops
    // to /, then /b/./c collapses to /b/c; the query rides along untouched.
    try std.testing.expectEqualStrings("/b/c?x=1%2F2", forwarded.target);
    try bed.expectDrained();
}

test "l7: an opted-in listener names why it refused (#300)" {
    // RFC 9209 exists for exactly the ambiguity §8 documents: this 404 is
    // *this proxy* having no route, not the origin having no resource,
    // and until the header the two were the same three digits. The origin
    // is never dialed here, which is the fact the field states.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 13,
        .route_prefix = "/api",
        .proxy_status = true,
    });
    defer bed.tearDown();

    try bed.exchange("GET /elsewhere HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n" ++ expected_date ++
            "Proxy-Status: zoxy; error=destination_not_found\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 0), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: two 404s, two causes — the field says which (#300)" {
    // The reason the token is keyed on the rung and not the status: a
    // filter answering `404` and an empty routing table answering `404`
    // are the same three digits, and a client acting on them differs —
    // one is "ask someone else", the other is "you were refused".
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/api/private" },
        .actions = &.{.{ .reject = 404 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 15,
        .route_prefix = "/api",
        .request_filters = &rules,
        .proxy_status = true,
    });
    defer bed.tearDown();

    try bed.exchange("GET /api/private/x HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n" ++ expected_date ++
            "Proxy-Status: zoxy; error=http_request_denied\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
    try std.testing.expectEqual(@as(u64, 0), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: the opt-in is silent where the registry has nothing to add" {
    // A `400` is the request's own fault and 9209's only fitting token
    // restates the status line. Emitting it would train a client to read
    // a field that never distinguishes anything; this pins the silence,
    // so a later "complete the table" cannot quietly undo the decision.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 14,
        .proxy_status = true,
    });
    defer bed.tearDown();

    try bed.exchange("GET /one HTTP/1.1\r\nHost o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++
            "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try bed.expectDrained();
}

test "l7: an unroutable path is answered 404" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 13, .route_prefix = "/api" });
    defer bed.tearDown();

    // The only route is /api; /elsewhere matches nothing, so the origin is
    // never dialed and the client gets a 404 (§7, §8). The head parsed and
    // the request has no body, so the reject keeps the connection (§8) —
    // no `Connection: close`.
    try bed.exchange("GET /elsewhere HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_no_route"));
    try std.testing.expectEqual(@as(u64, 0), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a structure-changing escape in the path is answered 400" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 14 });
    defer bed.tearDown();

    // %2F is an encoded slash: it would change the path's structure, so
    // the canonicalizer rejects it before routing (§7). Unlike the
    // malformed-head 400 above, the *head* parsed cleanly here — only the
    // target would not canonicalize — so the byte stream is still on a
    // message boundary and the connection keeps serving (§8).
    try bed.exchange("GET /a%2Fb HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
    try bed.expectDrained();
}

test "l7: the Host header selects a host-scoped route, case- and port-insensitively" {
    // The route is scoped to a canonical host; a request whose canonical
    // Host equals it routes there, whatever the wire case or port (§7).
    const wire_hosts = [_][]const u8{ "api.example", "API.Example", "Api.Example:8080" };
    for (wire_hosts, 0..) |host, index| {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 20 + index,
            .route_host = "api.example",
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        var request_buffer: [128]u8 = undefined;
        const request = try std.fmt.bufPrint(
            &request_buffer,
            "GET /x HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n",
            .{host},
        );
        try bed.exchange(request);

        try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
        try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            bed.client.response(),
        );
        // The origin got the request verbatim-Host'd (host is a routing
        // key, forwarded as sent — here the wire Host rides along).
        try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
        try bed.expectDrained();
    }
}

test "l7: a request to a host with no route is answered 404" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 24, .route_host = "api.example" });
    defer bed.tearDown();

    // The only route is scoped to api.example; another host has no
    // any-host route to fall back to, so it is 404 and never dialed (§7).
    try bed.exchange("GET /x HTTP/1.1\r\nHost: other.example\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_no_route"));
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a filter reject answers its policy status before the origin is dialed" {
    // One rule: POST under /admin is 403. The origin would answer 200,
    // but the filter rejects before any dial, so the client sees 403 and
    // the origin serves nothing (§7).
    const rules = [_]filter.Rule{.{
        .match = .{
            .methods = blk: {
                var set = std.EnumSet(parser.Method){};
                set.insert(.post);
                break :blk set;
            },
            .path_prefix = "/admin",
        },
        .actions = &.{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 27,
        .request_filters = &rules,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("POST /admin/users HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a request the filter does not match is proxied untouched" {
    // The same /admin rule; a GET to /public matches nothing, so it routes
    // and reaches the origin normally — the filter is a no-op (§7).
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin", .methods = blk: {
            var set = std.EnumSet(parser.Method){};
            set.insert(.post);
            break :blk set;
        } },
        .actions = &.{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 28,
        .request_filters = &rules,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("GET /public HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_filtered"));
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a filter reject survives short transfers across seeds" {
    // A header-matched 429 must land whole however the head is chopped up.
    const rules = [_]filter.Rule{.{
        .match = .{ .headers = &.{.{ .name = "X-Env", .kind = .equals, .value = "prod" }} },
        .actions = &.{.{ .reject = 429 }},
    }};
    var seed: u64 = 40;
    while (seed < 44) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .short_transfers = true,
            .request_filters = &rules,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("GET /x HTTP/1.1\r\nHost: o\r\nX-Env: prod\r\n\r\n");

        try std.testing.expectEqualStrings(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
        try bed.expectDrained();
    }
}

test "l7: an upstream-slot shed keeps the connection, and the client's ask decides" {
    // The rung that collapsed the c10k benchmark. An empty upstream pool
    // sheds every request with 503, so this drives the wall directly.
    //
    // Both requests are answered on ONE connection: the shed is a static
    // response, not a teardown (§8 "then keep or close per pressure").
    // That is the whole point — a close costs the client a handshake and
    // the proxy an accept plus a conn slot, which is how a shed storm ends
    // up more expensive per request than the work it sheds.
    //
    // The two responses differ in exactly one header, and the difference is
    // the *client's* ask, not the status: keep-alive is kept, `Connection:
    // close` is honored (§7). One test, both spellings, so neither branch
    // can rot into the other.
    // The single upstream slot goes to a client the origin never answers,
    // so it stays leased and every other request meets the wall.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 60,
        .upstream_slots = 1,
        .origin_mute = true,
    });
    defer bed.tearDown();

    // client holds the slot and must not end the run; client2 arrives once
    // it is held, sheds twice, and winds the scenario down.
    bed.client.drain_on_finish = false;
    bed.client2.send_delay_ms = 100;
    bed.client2.request = "GET /one HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.client2.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.exchange("GET /held HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n" ++
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client2.response(),
    );
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_shed_upstream_slots"));
    // Two sheds, and client2 was accepted once. This is the ratio that
    // would have caught the collapse: on the old always-close path every
    // shed cost an accept, and accept/s tracking shed/s one-for-one *was*
    // the churn loop.
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("accepted"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("admitted"));
    try bed.expectDrained();
}

test "l7: a head-ring shed answers 503 and always closes" {
    // The §5 rung that precedes the parse: the client spoke while every
    // ring buffer was bound. Unlike every other shed this one can never
    // keep — the request's bytes were never read (no buffer was ever
    // bound), so a kept connection would re-arm onto the same bytes and
    // shed the same request forever. `respond` enforces the close at
    // comptime; this pins the wire truth of both halves: the 503, and
    // the announced close that follows it.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 61,
        .head_buffers = 1,
        .origin_mute = true,
    });
    defer bed.tearDown();

    // client binds the single ring buffer and holds it (a mute origin
    // keeps its exchange open); client2 arrives to an empty ring.
    bed.client.drain_on_finish = false;
    bed.client2.send_delay_ms = 100;
    bed.client2.request = "GET /one HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.exchange("GET /held HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client2.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_shed_head_buffers"));
    try bed.expectDrained();
}

test "l7: keep-alive returns the head buffer between requests" {
    // The §5 headline: an idle keep-alive connection holds no head
    // bytes. Observed through the watermark counter rather than a
    // mid-run probe: with a one-buffer ring every bind engages the
    // pressure flag (the high watermark of capacity 1 is 1) and every
    // return clears it, so two sequential keep-alive requests on one
    // connection must count exactly two engages. A ring buffer held
    // across the idle gap would count one — and shed the second
    // request besides, which the zero shed count rules out.
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 62,
        .origin_response = response,
        .head_buffers = 1,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_head_buffers"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("head_pressure_engaged"));
    try bed.expectDrained();
}

test "l7: an upstream head-pool shed keeps the connection like any post-parse rung" {
    // The §5 upstream head pool's wall, distinct from the slot wall: two
    // slots free, one head buffer — the first exchange holds it from the
    // moment its slot was obtained (a mute origin never lets it park), so
    // the second request gets a slot and sheds at the head acquire right
    // beside it. Unlike the client-side ring rung this request was fully
    // read and parsed, so the ordinary keep-or-close rules apply — pinned
    // the same way the slot-shed test pins them: two requests answered on
    // one connection, the close spelling honoring the client's own ask.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 63,
        .upstream_slots = 2,
        .upstream_head_buffers = 1,
        .origin_mute = true,
    });
    defer bed.tearDown();

    bed.client.drain_on_finish = false;
    bed.client2.send_delay_ms = 100;
    bed.client2.request = "GET /one HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.client2.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.exchange("GET /held HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_relay_buffers"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_head_buffers"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_upstream_slots"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_shed_upstream_head_buffers"));
    try std.testing.expectEqualStrings(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n" ++
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client2.response(),
    );
    try bed.expectDrained();
}

test "l7: the configured head size is the accepted head size" {
    // The §5 size knob is behaviour, not just memory: at 1024 bytes a
    // request line that would sail through the 8 KiB default dies as the
    // 414 the smaller buffer makes of it, and an ordinary GET still fits.
    // The oversize half proves the wall moved down with the config; the
    // ordinary half proves it did not move below what it promises.
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 64,
        .origin_response = response,
        .head_buffer_bytes = constants.head_buffer_bytes_min,
    });
    defer bed.tearDown();

    // 1100 path bytes: past the 1024 buffer with no newline in sight —
    // the request line alone overflows, which is the 414 shape.
    const oversize = "GET /" ++ repeat("a", 1100) ++ " HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.client2.send_delay_ms = 50;
    bed.client2.request = oversize;
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.exchange("GET /ok HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_uri_too_long"));
    try std.testing.expectEqualStrings(
        "HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client2.response(),
    );
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 OK"));
    try bed.expectDrained();
}

test "l7: kernel pressure on a socket option is witnessed per op, on both sockets" {
    // A fresh L7 exchange sets TCP_NODELAY twice: once on the accepted
    // client socket (`Server` admission) and once on the dialled upstream
    // (`onUpstreamConnect`). The second site is the one the per-op split
    // originally shipped without — it kept incrementing the aggregate
    // counter alone — and nothing could reach it in simulation until
    // SimIo learned to fail a socket option at all.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 71,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    bed.sim_io.failNextSetOption(.out_of_buffers);
    bed.sim_io.failNextSetOption(.out_of_buffers);
    try bed.exchange("GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("kernel_pressure_set_option"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("kernel_pressure_errors"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("kernel_pressure_recv"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("kernel_pressure_send"));
    // TCP_NODELAY is best-effort (§6): failing it costs latency, never
    // correctness, so the exchange is byte-for-byte unaffected.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a 501 keeps the connection, and the next request is served" {
    // CONNECT and Upgrade are non-goals (§1, §7), but they are *method*
    // rejects, not framing ones: the head parsed cleanly and sits on a
    // message boundary, so the connection keeps serving like any other
    // valid-head reject. Nothing was forwarded, so there is no second
    // parser to disagree with about where the message ended.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 70,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /after HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("CONNECT o:443 HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // The 501 keeps, and the request after it is proxied normally — the
    // connection was never lost to a method it happened not to support.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_not_implemented"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("accepted"));
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a reject closes when the client pipelined the next request" {
    // Bytes past the head are a pipelined next request, which §7 does not
    // serve. Keeping the connection here would leave those bytes sitting in
    // the head buffer to be read as the *start* of the next request — the
    // desynchronization a request-smuggler wants (§7). A wide inbox carries
    // both heads in one delivery, so the trailing bytes are provably
    // present when the reject is decided.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin" },
        .actions = &.{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 62,
        .request_filters = &rules,
        .socket_buffer_bytes = 4096,
    });
    defer bed.tearDown();

    try bed.exchange(
        "GET /admin HTTP/1.1\r\nHost: o\r\n\r\n" ++
            "GET /admin/two HTTP/1.1\r\nHost: o\r\n\r\n",
    );

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // One response, and it announces the close: the second head is never
    // answered on this connection.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
    try bed.expectDrained();
}

test "l7: a reject closes when the body has not arrived with the head" {
    // The framing-done condition on its own. Where a short read ends at
    // the head's final byte, nothing is past the head at reject time —
    // `head_len == request_head_len` — and the *only* thing standing
    // between this and a kept connection is the request's own declared
    // body, still unread on the socket.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin" },
        .actions = &.{.{ .reject = 403 }},
    }};
    var seed: u64 = 63;
    while (seed < 67) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .short_transfers = true,
            .request_filters = &rules,
        });
        defer bed.tearDown();

        try bed.exchange("POST /admin HTTP/1.1\r\nHost: o\r\nContent-Length: 4\r\n\r\nbody");

        try std.testing.expectEqualStrings(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try bed.expectDrained();
    }
}

test "l7: a drain closes a reject that would otherwise be kept" {
    // `beginDrain` stops accepting but leaves admitted connections serving,
    // so a reject arriving mid-drain is a connection the drain is waiting
    // on. Keeping it would park an idle connection until `drain_deadline_ms`
    // and turn a clean shutdown into a deadline-forced one — so the drain
    // is a brake on keeping, exactly as it is on the render path (§7, §8).
    //
    // The client connects at once and is admitted, then holds its head back
    // until after the drain has begun.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin" },
        .actions = &.{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 69,
        .request_filters = &rules,
        .send_delay_ms = 100,
    });
    defer bed.tearDown();

    bed.armDrainTimer(50);
    try bed.exchange("GET /admin HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    // The drain finished because the connection left, not because the
    // deadline shot it — the difference a kept connection would erase.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("drained_at_deadline"));
    try bed.expectDrained();
}

test "l7: relay pressure closes a reject that would otherwise be kept" {
    // §8: relay pressure is what suppresses keep-alive on the render path
    // (#57), and a reject must honor the same brake — a proxy short of
    // buffers should not be holding connections open for their next
    // request. `relay_buffers = 1` puts the watermark at one held buffer,
    // so the muted client alone engages pressure.
    //
    // Identical to the kept 403 above in every respect except the pool
    // size, so the `Connection: close` here is attributable to pressure
    // and nothing else.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin" },
        .actions = &.{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 68,
        .relay_buffers = 1,
        .origin_mute = true,
        .request_filters = &rules,
    });
    defer bed.tearDown();

    bed.client.drain_on_finish = false;
    bed.client2.send_delay_ms = 100;
    bed.client2.request = "GET /admin HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.exchange("GET /held HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expect(bed.server.counters.get("relay_pressure_engaged") >= 1);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client2.response(),
    );
    try bed.expectDrained();
}

test "l7: a reject closes when the request carries a body" {
    // A declared body is unread bytes still to come, so the stream is not
    // on a message boundary and the connection cannot resynchronize — the
    // lingering close is what drains it (§7). Robust to delivery timing:
    // if the body arrives coalesced with the head it fails the
    // nothing-past-the-head condition, and if it arrives later it fails the
    // framing-done one. Either way, close.
    //
    // Driven through the filter rung because `respond` is the single exit
    // every reject and shed leaves by, so the persistence decision cannot
    // differ between rungs — only the status does.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin" },
        .actions = &.{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 61, .request_filters = &rules });
    defer bed.tearDown();

    try bed.exchange("POST /admin HTTP/1.1\r\nHost: o\r\nContent-Length: 4\r\n\r\nbody");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
    try bed.expectDrained();
}

test "l7: filter header edits reach the origin, applied once" {
    // set X-Env: prod (client sent dev), add X-Trace, remove Cookie. The
    // origin must see exactly the edited head, and the client the origin's
    // response — the edit is invisible downstream.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/api" },
        .actions = &.{
            .{ .header_set = .{ .name = "X-Env", .value = "prod" } },
            .{ .header_add = .{ .name = "X-Trace", .value = "on" } },
            .{ .header_remove = "Cookie" },
        },
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 29,
        .request_filters = &rules,
        .route_prefix = "/api",
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange(
        "GET /api/v1 HTTP/1.1\r\nHost: o\r\nX-Env: dev\r\nCookie: sid=1\r\nConnection: close\r\n\r\n",
    );

    // The client got the origin's response verbatim (edits are upstream).
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    // The origin saw the edited head: X-Env replaced, X-Trace added, Cookie
    // gone, and exactly one request served.
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    try std.testing.expectEqualStrings("prod", parser.headerValue(forwarded.headers, "x-env").?);
    try std.testing.expectEqualStrings("on", parser.headerValue(forwarded.headers, "x-trace").?);
    try std.testing.expectEqual(@as(?[]const u8, null), parser.headerValue(forwarded.headers, "cookie"));
    try bed.expectDrained();
}

test "l7: an allow rule forwards and stops every rule beneath it" {
    // #331's allowlist, end to end: the first rule admits `/ok` and
    // answers nothing, so the reject beneath it never fires and the edit
    // beside that reject never reaches the origin. A path the allow rule
    // misses still walks into the reject, which is what makes the first
    // half a property of the allow rather than of the table.
    const rules = [_]filter.Rule{
        .{ .match = .{ .path_prefix = "/ok" }, .actions = &.{.allow} },
        .{ .match = .{}, .actions = &.{
            .{ .header_set = .{ .name = "X-Below", .value = "1" } },
            .{ .reject = 403 },
        } },
    };
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 31,
            .request_filters = &rules,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("GET /ok HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_filtered"));
        try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
        var storage: parser.HeaderStorage = undefined;
        const forwarded = try forwardedRequest(&bed, &storage);
        try std.testing.expectEqual(
            @as(?[]const u8, null),
            parser.headerValue(forwarded.headers, "x-below"),
        );
        try bed.expectDrained();
    }
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 32,
            .request_filters = &rules,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("GET /other HTTP/1.1\r\nHost: o\r\n\r\n");

        try std.testing.expectEqualStrings(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n" ++ expected_date ++ "\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
        try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
        try bed.expectDrained();
    }
}

test "l7: a filter rewrite changes only the forwarded path, not the route" {
    // Routing keys off the original path (/old matches the route); the
    // rewrite swaps that prefix for /new on the way out, so the origin sees
    // a path that would NOT have matched the route — proof the rewrite
    // touches only what is forwarded, never re-routes (§7). The query rides
    // along verbatim.
    const rules = [_]filter.Rule{.{
        .match = .{},
        .actions = &.{.{ .rewrite_prefix = .{ .from = "/old", .to = "/new" } }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 30,
        .request_filters = &rules,
        .route_prefix = "/old",
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("GET /old/x?q=1 HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    try std.testing.expectEqualStrings("/new/x?q=1", forwarded.target);
    try bed.expectDrained();
}

test "l7: a header edit reaches the origin exactly once under adversarial delivery" {
    // The §9 "edit reaches the origin exactly once" oracle under short
    // transfers across seeds: no fragmentation may drop, duplicate, or
    // corrupt the injected header.
    const rules = [_]filter.Rule{.{
        .match = .{},
        .actions = &.{.{ .header_set = .{ .name = "X-Env", .value = "prod" } }},
    }};
    var seed: u64 = 50;
    while (seed < 54) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .short_transfers = true,
            .request_filters = &rules,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("GET /x HTTP/1.1\r\nHost: o\r\nX-Env: dev\r\nConnection: close\r\n\r\n");

        try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
        var storage: parser.HeaderStorage = undefined;
        const forwarded = try forwardedRequest(&bed, &storage);
        // The client sent dev; the edit replaced it with exactly one prod.
        try std.testing.expectEqualStrings("prod", parser.headerValue(forwarded.headers, "x-env").?);
        try bed.expectDrained();
    }
}

test "l7: a path rewrite forwards the rewritten path under adversarial delivery" {
    // The §9 "path edit reaches the origin" oracle under short transfers
    // across seeds: the origin sees the canonical rewritten path, whole,
    // however the head was chopped up.
    const rules = [_]filter.Rule{.{
        .match = .{},
        .actions = &.{.{ .rewrite_prefix = .{ .from = "/old", .to = "/new" } }},
    }};
    var seed: u64 = 60;
    while (seed < 64) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .short_transfers = true,
            .request_filters = &rules,
            .route_prefix = "/old",
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("GET /old/x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
        var storage: parser.HeaderStorage = undefined;
        const forwarded = try forwardedRequest(&bed, &storage);
        try std.testing.expectEqualStrings("/new/x", forwarded.target);
        try bed.expectDrained();
    }
}

test "l7: an HTTP/1.0 request with no Host matches only any-host routes" {
    // Any-host route (the default): a Host-less HTTP/1.0 request still
    // routes.
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 25,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();
        try bed.exchange("GET /x HTTP/1.0\r\nConnection: close\r\n\r\n");
        try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
        try bed.expectDrained();
    }
    // Host-scoped route: a Host-less request cannot match it, so 404.
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 26, .route_host = "api.example" });
        defer bed.tearDown();
        try bed.exchange("GET /x HTTP/1.0\r\n\r\n");
        try std.testing.expectEqualStrings(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_no_route"));
        try bed.expectDrained();
    }
}

test "l7: a POST body is forwarded and a sized response returned, byte-exact under the adversary" {
    var seed: u64 = 1;
    while (seed <= 12) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .short_transfers = true,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("POST /submit HTTP/1.1\r\nHost: o\r\nConnection: close\r\nContent-Length: 11\r\n\r\nhello world");

        try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
        try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            bed.client.response(),
        );
        // The origin received the whole 11-byte body after the head.
        try std.testing.expect(bed.origin.conns[0].request_complete);
        var storage: parser.HeaderStorage = undefined;
        const forwarded = try forwardedRequest(&bed, &storage);
        const body = bed.origin.conns[0].request_buffer[forwarded.head_len..bed.origin.conns[0].request_len];
        try std.testing.expectEqualStrings("hello world", body);
        try bed.expectDrained();
    }
}

test "l7: a body coalesced with the head, larger than a relay buffer, forwards intact" {
    // The client sends head + a 6000-byte body in one shot: the excess
    // (~6 KB) exceeds a 4 KiB relay buffer, so it must be forwarded
    // straight from the 8 KiB head buffer, not copied through one.
    const body_len = 6000;
    var request: [7000]u8 = undefined;
    const head = "POST /big HTTP/1.1\r\nHost: o\r\nConnection: close\r\nContent-Length: 6000\r\n\r\n";
    @memcpy(request[0..head.len], head);
    for (request[head.len .. head.len + body_len], 0..) |*byte, index| {
        byte.* = @intCast('A' + (index % 26));
    }
    const request_len = head.len + body_len;

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 40,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange(request[0..request_len]);

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    // The origin received the whole 6000-byte body byte-for-byte.
    try std.testing.expect(bed.origin.conns[0].request_complete);
    var storage: parser.HeaderStorage = undefined;
    const forwarded = try forwardedRequest(&bed, &storage);
    const forwarded_body = bed.origin.conns[0].request_buffer[forwarded.head_len..bed.origin.conns[0].request_len];
    try std.testing.expectEqualStrings(request[head.len..request_len], forwarded_body);
    try bed.expectDrained();
}

test "l7: a coalesced excess too large to ride the rendered head is written separately" {
    // The origin's delivery fills the upstream's head buffer exactly, so
    // the coalesced body sits flush against the 8 KiB bound; the
    // `Connection: close` injection then grows the render past it and the
    // excess cannot ride along — it leaves as a second write straight from
    // the head buffer (§7).
    // Sizes derive from the bound rather than being spelled out, so a change
    // to `head_buffer_bytes_default` fails here loudly instead of quietly sliding the
    // scenario off the branch it exists to cover (#77).
    const injected_len = "Connection: close\r\n".len;
    const body_len = 42;
    const head_len: usize = constants.head_buffer_bytes_default - body_len;
    const prefix = std.fmt.comptimePrint(
        "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nX-Pad: ",
        .{body_len},
    );
    const suffix = "\r\n\r\n";

    var response_bytes: [constants.head_buffer_bytes_default]u8 = undefined;
    @memcpy(response_bytes[0..prefix.len], prefix);
    @memset(response_bytes[prefix.len..][0 .. head_len - prefix.len - suffix.len], 'p');
    @memcpy(response_bytes[head_len - suffix.len ..][0..suffix.len], suffix);
    for (response_bytes[head_len..][0..body_len], 0..) |*byte, index| {
        byte.* = @intCast('a' + (index % 26));
    }

    // Whole deliveries only: under short transfers the head parses long
    // before the excess lands, and the excess rides the head write like
    // every other response — a different path, covered elsewhere. With no
    // faults the seeds vary only zoxy's own draws, not the order of the two
    // head reads this response needs; the sweep keeps the branch from
    // resting on one seed's.
    var seed: u64 = 40;
    while (seed < 44) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .origin_response = &response_bytes,
        });
        defer bed.tearDown();

        try bed.exchange("GET /pad HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
        // The counter is the assertion that matters: the client receives the
        // same bytes whichever way the excess left, so nothing below would
        // fail if the branch stopped being taken.
        try std.testing.expectEqual(
            @as(u64, 1),
            bed.server.counters.get("l7_response_excess_sent"),
        );
        const response = bed.client.response();
        try std.testing.expectEqual(head_len + injected_len + body_len, response.len);
        try std.testing.expectEqualStrings(
            response_bytes[head_len..][0..body_len],
            response[response.len - body_len ..],
        );
        try bed.expectDrained();
    }
}

test "l7: the coalesced excess in the shape production delivers it" {
    // The same branch as the test above, reached the way production reaches
    // it: a 41-byte head with a body large enough that one read fills the
    // upstream's head buffer outright. The test above has to grow the
    // *head* to 8 KiB instead, because the default socket buffer is half a
    // head buffer and can never hand over more than that at once — the
    // branch is common in production and unrepresentable in the simulator
    // until a scenario widens the buffer (#90).
    const body_len = 9000;
    const head = std.fmt.comptimePrint(
        "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n",
        .{body_len},
    );
    const injected_len = "Connection: close\r\n".len;
    var response_bytes: [head.len + body_len]u8 = undefined;
    @memcpy(response_bytes[0..head.len], head);
    for (response_bytes[head.len..], 0..) |*byte, index| {
        byte.* = @intCast('a' + (index % 26));
    }

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 12,
        .socket_buffer_bytes = constants.head_buffer_bytes_default,
        .origin_response = &response_bytes,
    });
    defer bed.tearDown();

    try bed.exchange("GET /big HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("l7_response_excess_sent"),
    );
    // The body crosses the excess write and the pump behind it intact.
    const response = bed.client.response();
    try std.testing.expectEqual(head.len + injected_len + body_len, response.len);
    try std.testing.expectEqualStrings(
        response_bytes[head.len..],
        response[response.len - body_len ..],
    );
    try bed.expectDrained();
}

test "l7: a connection-close (until-close) response body relays to the client's EOF" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 20,
        // No Content-Length and no Transfer-Encoding: the body runs to
        // the origin's close (§6.3 until-close), so the origin must close.
        .origin_response = "HTTP/1.1 200 OK\r\n\r\nstreamed body bytes",
        .origin_closes = true,
    });
    defer bed.tearDown();

    try bed.exchange("GET /stream HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nstreamed body bytes",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "l7: an unreachable origin is answered 502" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 30, .origin_listens = false });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_connect_failed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: kernel pressure on the upstream dial is witnessed and answered 502" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 31 });
    defer bed.tearDown();

    // The origin listens and is healthy; the dial itself fails the way a
    // kernel out of ephemeral ports fails it (§8). Refused is the
    // origin's verdict and had coverage above — this is our own
    // exhaustion, and no seed could reach its witness before the
    // connect-error injector existed (issue #106, kind B).
    bed.sim_io.failNextDial(&.{ .ip = Http1Bed.originAddress() }, .address_unavailable);

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_connect_failed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("kernel_pressure_errors"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("kernel_pressure_connect"));
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("kernel_pressure_address_unavailable"),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: an origin response head the proxy cannot parse is 502" {
    // Both verdicts on the origin's head — malformed, and oversize once the
    // buffer is full — land on the same arm, and both are 502s the dial
    // succeeded into: `accepted_count` is what separates them from the
    // unreachable-origin 502 above (#87).
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 6,
            // A status hparse rejects: three digits are the only shape.
            .origin_response = "HTTP/1.1 2x0 OK\r\n\r\n",
        });
        defer bed.tearDown();

        try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n\r\n");

        try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
        try std.testing.expectEqualStrings(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
        try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
        try bed.expectDrained();
    }
    {
        // A head that never terminates. It accumulates to `head_buffer_bytes_default`
        // over several reads, and the parser turns the last Incomplete into
        // the oversize verdict rather than asking for a read that has
        // nowhere to land.
        const unterminated = "HTTP/1.1 200 OK\r\nX-Pad: ";
        const response = unterminated ++
            repeat("p", constants.head_buffer_bytes_default - unterminated.len);

        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = 8, .origin_response = response });
        defer bed.tearDown();

        try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n\r\n");

        try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
        try std.testing.expectEqualStrings(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
        try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
        try bed.expectDrained();
    }
}

test "l7: an origin head that no longer fits once the close is injected is 502" {
    // The origin's head is legal and exactly fills the upstream's head
    // buffer; the render then has to add `Connection: close` and has
    // nowhere to put it. The proxy cannot forward a head it cannot render,
    // so the exchange fails like any other upstream failure — 502, not a
    // truncated response (#87).
    const prefix = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Pad: ";
    const suffix = "\r\n\r\n";
    var response_bytes: [constants.head_buffer_bytes_default]u8 = undefined;
    @memcpy(response_bytes[0..prefix.len], prefix);
    @memset(
        response_bytes[prefix.len..][0 .. response_bytes.len - prefix.len - suffix.len],
        'p',
    );
    @memcpy(response_bytes[response_bytes.len - suffix.len ..][0..suffix.len], suffix);

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 9, .origin_response = &response_bytes });
    defer bed.tearDown();

    // `Connection: close` is what forces the injection: the head is legal
    // until the proxy has to announce a close the origin did not.
    try bed.exchange("GET /pad HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    try bed.expectDrained();
}

test "l7: a redirect composes Location from the request and keeps serving (#176)" {
    // Scheme-only composed target: the Location is the configured
    // scheme plus the request's own host, canonical path and verbatim
    // query. Keep-alive holds — a redirect is an answer, not a fault —
    // so the same connection's next request reaches the origin.
    const rules = [_]filter.Rule{
        .{ .match = .{ .path_prefix = "/old" }, .actions = &.{
            .{ .redirect = .{ .status = 301, .target = .{ .composed = .{ .scheme = .https } } } },
        } },
    };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 31,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .request_filters = &rules,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /fresh HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /old/path?q=1 HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 301 Moved Permanently\r\n" ++
            "Location: https://o/old/path?q=1\r\n" ++
            "Content-Length: 0\r\n" ++ expected_date ++ "\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_redirected"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    // The redirected request never reached the origin; the second did.
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    try bed.expectDrained();
}

test "l7: a redirect can replace the host, or name a fixed target (#176)" {
    const rules = [_]filter.Rule{
        .{ .match = .{ .path_prefix = "/www" }, .actions = &.{
            .{ .redirect = .{ .status = 308, .target = .{ .composed = .{
                .scheme = .https,
                .host = "example.com",
            } } } },
        } },
        .{ .match = .{ .path_prefix = "/gone" }, .actions = &.{
            .{ .redirect = .{ .status = 302, .target = .{
                .location = "https://status.example.com/",
            } } },
        } },
    };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 32, .request_filters = &rules });
    defer bed.tearDown();

    bed.client.second_request = "GET /gone HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /www?keep=1 HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // The composed host replaces the request's; the literal is sent
    // verbatim, carrying nothing of the request.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 308 Permanent Redirect\r\n" ++
            "Location: https://example.com/www?keep=1\r\n" ++
            "Content-Length: 0\r\n" ++ expected_date ++ "\r\n" ++
            "HTTP/1.1 302 Found\r\n" ++
            "Location: https://status.example.com/\r\n" ++
            "Content-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_redirected"));
    // Neither request touched the origin.
    try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
    try bed.expectDrained();
}

test "l7: a composed redirect with no authority to compose from is 400 (#176)" {
    const rules = [_]filter.Rule{
        .{ .match = .{}, .actions = &.{
            .{ .redirect = .{ .status = 301, .target = .{ .composed = .{ .scheme = .https } } } },
        } },
    };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 33, .request_filters = &rules });
    defer bed.tearDown();

    // HTTP/1.0 without Host: no replacement host on the rule and no
    // authority on the request — nothing to compose the target from.
    try bed.exchange("GET /anything HTTP/1.0\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_redirected"));
    try bed.expectDrained();
}

test "l7: a redirect whose Location cannot be carried is 414 (#176)" {
    // The request's own target is what makes the composed Location too
    // long for the head buffer: the URI's fault, the URI's status.
    const rules = [_]filter.Rule{
        .{ .match = .{}, .actions = &.{
            .{ .redirect = .{ .status = 301, .target = .{ .composed = .{ .scheme = .https } } } },
        } },
    };
    const head_buffer_bytes: u32 = 1024;
    const prefix = "GET /";
    const suffix = " HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    // A path long enough that the response head overflows the buffer,
    // while the request itself still fits it. Announcing close keeps
    // the assertion on the close spelling of the 414 — unlike the
    // parse-time 414 this one arrives on a clean message boundary, so
    // a keep-alive request would legitimately be kept.
    var request: [prefix.len + 960 + suffix.len]u8 = undefined;
    @memcpy(request[0..prefix.len], prefix);
    @memset(request[prefix.len..][0..960], 'p');
    @memcpy(request[prefix.len + 960 ..][0..suffix.len], suffix);
    comptime assert(prefix.len + 960 + suffix.len <= head_buffer_bytes);

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 34,
        .request_filters = &rules,
        .head_buffer_bytes = head_buffer_bytes,
    });
    defer bed.tearDown();

    try bed.exchange(&request);

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 414 URI Too Long\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_uri_too_long"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_redirected"));
    try bed.expectDrained();
}

test "l7: response filters edit the origin's head on the way out (#175)" {
    // An unconditional rule sheds the Server banner and adds HSTS; a
    // 5xx-scoped rule must stay silent on this 200. The whole rendered
    // head is pinned byte-exact: origin order minus the removed header,
    // the appended edit, then the close the request announced — proving
    // the edits land between the origin's headers and the injection.
    const rules = [_]filter.ResponseRule{
        .{ .match = .{}, .edits = &.{
            .{ .kind = .remove, .name = "Server", .value = "" },
            .{ .kind = .add, .name = "Strict-Transport-Security", .value = "max-age=63072000" },
        } },
        .{ .match = .{ .status_class = 5 }, .edits = &.{
            .{ .kind = .set, .name = "Retry-After", .value = "1" },
        } },
    };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 21,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nServer: origin/1\r\n\r\nhi",
        .response_filters = &rules,
    });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" ++
            "Strict-Transport-Security: max-age=63072000\r\n" ++
            "Connection: close\r\n\r\nhi",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "l7: a 5xx-scoped response filter fires on the status that names it (#175)" {
    // The issue's own deciding case: `header_set` on 5xx only. The same
    // rule set as above, against an origin answering 503.
    const rules = [_]filter.ResponseRule{
        .{ .match = .{ .status_class = 5 }, .edits = &.{
            .{ .kind = .set, .name = "Retry-After", .value = "1" },
        } },
    };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 22,
        .origin_response = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++
            origin_date ++ "\r\n",
        .response_filters = &rules,
    });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // The origin's 503 forwards — a response filter edits, never
    // rewrites the verdict — and the edit rides along.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++ origin_date ++
            "Retry-After: 1\r\nConnection: close\r\n\r\n",
        bed.client.response(),
    );
    try bed.expectDrained();
}

test "l7: an origin head that no longer fits after response edits is 502 (#175)" {
    // The origin's head is legal and would render as-is; the configured
    // edit adds bytes the buffer does not have. An origin response the
    // proxy cannot re-render is not the client's fault — 502, the same
    // verdict the close-injection overflow earns (#87).
    const rules = [_]filter.ResponseRule{
        .{ .match = .{}, .edits = &.{
            .{ .kind = .add, .name = "Strict-Transport-Security", .value = "max-age=63072000" },
        } },
    };
    const prefix = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Pad: ";
    const suffix = "\r\n\r\n";
    // Ten bytes of slack: enough for the head itself, nowhere near the
    // ~46 the edit appends.
    var response_bytes: [constants.head_buffer_bytes_default - 10]u8 = undefined;
    @memcpy(response_bytes[0..prefix.len], prefix);
    @memset(
        response_bytes[prefix.len..][0 .. response_bytes.len - prefix.len - suffix.len],
        'p',
    );
    @memcpy(response_bytes[response_bytes.len - suffix.len ..][0..suffix.len], suffix);

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 23,
        .origin_response = &response_bytes,
        .response_filters = &rules,
    });
    defer bed.tearDown();

    // Keep-alive request: no close injection, so the overflow is the
    // edit's alone.
    try bed.exchange("GET /pad HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try bed.expectDrained();
}

/// The #178 tag of the bed's one endpoint, spelled the way the stamp
/// spells it — through the server's own balancer, so mint and
/// expectation cannot drift.
fn bedEndpointTag(bed: *const Http1Bed) [Balancer.endpoint_tag_len]u8 {
    var tag: [Balancer.endpoint_tag_len]u8 = undefined;
    Balancer.formatEndpointTag(bed.server.balancer.endpointIdentity(0, 0), &tag);
    return tag;
}

test "l7: a sticky stamp on a terminated connection carries Secure (#125, #178)" {
    // The attribute used to ride nothing, on the reasoning that a proxy
    // which does not terminate TLS cannot know the client-facing scheme.
    // #125 falsified that. Where zoxy terminates it knows the scheme is
    // https, and a routing cookie without `Secure` is one the browser
    // hands back over plaintext to the same host.
    //
    // Neither the sweep nor any other directed test covers this: the
    // simulator's byte-exact stamp oracle runs on plaintext clients, and
    // its terminating clients only check that a response *is* one. So
    // this is the whole gate on the attribute, both halves of it.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 31,
        .tls = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .pick = .hash,
        .hash_key = .{ .cookie = "zoxy-srv" },
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
        .exchange_end = .http_response,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    // The whole response, not a substring probe: this is the only gate on
    // the attribute, and a substring would pass a reply carrying two
    // stamps — one secure, one not — or the header in the wrong place.
    // The neighbouring plaintext stamp tests compare whole responses for
    // the same reason, and the TLS bed is already used that way.
    var expected_buffer: [512]u8 = undefined;
    const expected = std.fmt.bufPrint(
        &expected_buffer,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" ++
            "Set-Cookie: zoxy-srv={s}; Path=/; HttpOnly; Secure\r\n" ++
            "Connection: close\r\n\r\nhi",
        .{&bedEndpointTag(&bed)},
    ) catch unreachable;
    try std.testing.expectEqualStrings(
        expected,
        client.app_received[0..client.app_received_len],
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_sticky_assigned"));
}

test "l7: a cookieless request on a cookie cluster is assigned and stamped (#178)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 31,
        // The origin sets its own cookie: the stamp is an `add`, so the
        // application's Set-Cookie must ride through beside it.
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: app=1\r\n\r\nhi",
        .pick = .hash,
        .hash_key = .{ .cookie = "zoxy-srv" },
    });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    var expected_buffer: [512]u8 = undefined;
    const expected = std.fmt.bufPrint(
        &expected_buffer,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: app=1\r\n" ++
            "Set-Cookie: zoxy-srv={s}; Path=/; HttpOnly\r\n" ++
            "Connection: close\r\n\r\nhi",
        .{&bedEndpointTag(&bed)},
    ) catch unreachable;
    try std.testing.expectEqualStrings(expected, bed.client.response());
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_sticky_assigned"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_followed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_repicked"));
    try bed.expectDrained();
}

test "l7: a request naming the endpoint it reaches is followed, not re-stamped (#178)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 32,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .pick = .hash,
        .hash_key = .{ .cookie = "zoxy-srv" },
    });
    defer bed.tearDown();

    var request_buffer: [256]u8 = undefined;
    const request = std.fmt.bufPrint(
        &request_buffer,
        "GET / HTTP/1.1\r\nHost: o\r\nCookie: theme=dark; zoxy-srv={s}\r\n" ++
            "Connection: close\r\n\r\n",
        .{&bedEndpointTag(&bed)},
    ) catch unreachable;
    try bed.exchange(request);

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // Idempotent: the client already holds the right tag, so the
    // response must not re-speak it — a stamp on every response would
    // reset session-cookie expiry semantics the operator may layer on.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_sticky_followed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_assigned"));
    try bed.expectDrained();
}

test "l7: a well-formed tag naming no endpoint is repicked and re-stamped (#178)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 33,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .pick = .hash,
        .hash_key = .{ .cookie = "zoxy-srv" },
    });
    defer bed.tearDown();

    // Sixteen lowercase hex — the minted grammar — but no endpoint of
    // this cluster: a config that shrank, or a forgery. Either way the
    // request is served and the response re-announces.
    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n" ++
        "Cookie: zoxy-srv=ffffffffffffffff\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    var expected_buffer: [512]u8 = undefined;
    const expected = std.fmt.bufPrint(
        &expected_buffer,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n" ++
            "Set-Cookie: zoxy-srv={s}; Path=/; HttpOnly\r\n" ++
            "Connection: close\r\n\r\nhi",
        .{&bedEndpointTag(&bed)},
    ) catch unreachable;
    try std.testing.expectEqualStrings(expected, bed.client.response());
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_sticky_repicked"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_assigned"));
    try bed.expectDrained();
}

test "l7: a malformed tag is an absent one — assigned, not repicked (#178)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 34,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .pick = .hash,
        .hash_key = .{ .cookie = "zoxy-srv" },
    });
    defer bed.tearDown();

    // Not the minted grammar (wrong length): it names nothing, so the
    // request is a first request, not a re-homing — the distinction the
    // repicked counter exists to keep clean.
    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n" ++
        "Cookie: zoxy-srv=notatag\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_sticky_assigned"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_repicked"));
    try bed.expectDrained();
}

test "l7: a header-keyed cluster stamps nothing (#178)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 35,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .pick = .hash,
        .hash_key = .{ .header = "x-tenant" },
    });
    defer bed.tearDown();

    // The keyed header present and absent: rendezvous and the load
    // fallback both serve, and neither direction owes the client any
    // announcement — a header key is the client's own statement.
    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nX-Tenant: acme\r\n" ++
        "Connection: close\r\n\r\n");
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_followed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_assigned"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_sticky_repicked"));
    try bed.expectDrained();
}

/// A hand-rendered #159 page for the directed tests: exactly what the
/// loader's `renderStaticPage` produces for a text body, so the serve
/// path's output can be pinned byte-for-byte here without a loader round
/// trip.
///
/// Storage, not a constant, because a rendered page now carries a `Date`
/// slot the serve path stamps in place (#234) — this is the loader's
/// arena in miniature, and a distinct type per page so each owns its own
/// bytes the way two arena allocations would.
fn TestPage(comptime status: u16, comptime reason: []const u8, comptime body: []const u8) type {
    return struct {
        const head_prefix = std.fmt.comptimePrint(
            "HTTP/1.1 {d} {s}\r\nContent-Length: {d}\r\nContent-Type: text/plain\r\nDate: ",
            .{ status, reason, body.len },
        );
        const keep_template = head_prefix ++ shed.date_placeholder ++ "\r\n" ++
            shed.server_line ++ "\r\n" ++ body;
        const close_template = head_prefix ++ shed.date_placeholder ++ "\r\n" ++
            shed.server_line ++ "Connection: close\r\n\r\n" ++ body;

        var keep: [keep_template.len]u8 = keep_template.*;
        var close: [close_template.len]u8 = close_template.*;
        var page: config_module.Config.StaticPage = .{
            .status = status,
            .keep = &keep,
            .close = &close,
            .keep_head_len = keep_template.len - body.len,
            .close_head_len = close_template.len - body.len,
            .keep_date = keep[head_prefix.len..][0..shed.date_bytes],
            .close_date = close[head_prefix.len..][0..shed.date_bytes],
        };
    };
}

const test_page_body = "gone\n";
const TestNotFound = TestPage(404, "Not Found", test_page_body);

test "l7: a configured 404 page serves where the empty static did (#159)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 41,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .route_prefix = "/api",
        .error_pages = &.{&TestNotFound.page},
    });
    defer bed.tearDown();

    // No route for /nope: the 404 rides the ordinary keep rule — the
    // head parsed cleanly and announced close, so the close variant
    // answers, body and all, from immutable memory.
    try bed.exchange("GET /nope HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(TestNotFound.page.close, bed.client.response());
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_no_route"));
    try bed.expectDrained();
}

test "l7: a keep-alive reject serves the page and keeps serving (#159)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 42,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .route_prefix = "/api",
        .error_pages = &.{&TestNotFound.page},
    });
    defer bed.tearDown();

    // First request misses the route and earns the keep-variant page;
    // the connection stays synchronized, so the second — sent only after
    // the first response completes, sequential keep-alive rather than
    // pipelining — is served by the origin: the page rode the same
    // keep-or-close rules the empty static keeps.
    bed.client.second_request = "GET /api HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /nope HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    var expected_buffer: [512]u8 = undefined;
    const expected = std.fmt.bufPrint(
        &expected_buffer,
        "{s}HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        .{TestNotFound.page.keep},
    ) catch unreachable;
    try std.testing.expectEqualStrings(expected, bed.client.response());
    try bed.expectDrained();
}

test "l7: a HEAD request gets a page's head and none of its body (#159)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 43,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .route_prefix = "/api",
        .error_pages = &.{&TestNotFound.page},
    });
    defer bed.tearDown();

    // RFC 9110's HEAD rule on the configured page: the framing headers
    // say what a GET would have carried, and no body follows — the
    // prefix slice of the same rendered buffer.
    try bed.exchange("HEAD /nope HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        TestNotFound.page.close[0..TestNotFound.page.close_head_len],
        bed.client.response(),
    );
    try bed.expectDrained();
}

test "l7: a filter reject wears its configured page too (#159)" {
    // `respondFilter` routes through the same `respond`, so a 403 page
    // fires for policy rejects without any per-feature wiring — the
    // point of pages living behind the one static path.
    const Forbidden = TestPage(403, "Forbidden", "no\n");
    const page = &Forbidden.page;
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/private" },
        .actions = &.{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 44,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .request_filters = &rules,
        .error_pages = &.{page},
    });
    defer bed.tearDown();

    try bed.exchange("GET /private HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(page.close, bed.client.response());
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
    try bed.expectDrained();
}

test "l7: a respond action answers from memory and never dials (#159)" {
    const Robots = TestPage(200, "OK", "User-agent: *\n");
    const robots_page = &Robots.page;
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/robots.txt" },
        .actions = &.{.{ .respond = robots_page }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 45,
        // The origin listens and would answer, so a dial that happened
        // would show up as this body instead of the configured one.
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .request_filters = &rules,
    });
    defer bed.tearDown();

    // Two requests on one connection: the first is answered from the
    // page and the connection keeps serving, the second proves the
    // origin was reachable all along — so the first not reaching it was
    // the verdict, not a broken upstream.
    bed.client.second_request = "GET /api HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /robots.txt HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    var expected_buffer: [512]u8 = undefined;
    const expected = std.fmt.bufPrint(
        &expected_buffer,
        "{s}HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        .{Robots.page.keep},
    ) catch unreachable;
    try std.testing.expectEqualStrings(expected, bed.client.response());
    // Answered as the origin, counted apart from refusals — and only
    // the second request ever reached an upstream.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responded"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_filtered"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "l7: a retry whose deadline rebase is still draining still has a clock (#253)" {
    // The window a million-seed soak found and a 4096-seed sweep never
    // did. A dial re-bases the head-read timer to the tighter connect
    // budget by *cancelling* it (§4's lazy timer never moves earlier on
    // its own), and two completions then race: the timer's own
    // `Canceled`, and the cancel op's. Whichever lands second re-arms at
    // the stored target. Between them the timer is legitimately down —
    // and a `Refused` delivered in that gap brings a retry to a
    // connection whose clock is microseconds from being re-armed.
    //
    // `dialUpstream` used to assert the timer was armed outright, which
    // read that legal state as a bug and aborted the process. Seed 16
    // under partial delivery lands the three completions in exactly that
    // order; before the fix this test panics rather than fails.
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 16,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .refusing_endpoint_first = true,
            .retries = 1,
            .pick = .rr,
            .short_transfers = true,
        });
        defer bed.tearDown();

        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        // The retry ran and reached the origin: the window is survivable,
        // not merely un-asserted.
        try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
        try bed.expectDrained();
    }
    {
        // And the clock the retry carried is a *real* one, which is the
        // half an assert-only fix would leave unproven: relaxing the
        // assert would look identical here if the timer were simply gone.
        // The retried dial goes to a blackholed address, so nothing but
        // the carried budget can end it — the §8 504 arriving is the
        // re-arm, observed from outside.
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 16,
            .refusing_endpoint_first = true,
            .retries = 1,
            .pick = .rr,
            .short_transfers = true,
        });
        defer bed.tearDown();
        bed.sim_io.blackHole(&.{ .ip = Http1Bed.originAddress() });

        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\n\r\n");

        try std.testing.expectEqualStrings(
            "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n" ++
                expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
        try bed.expectDrained();
    }
}

test "l7: a hung dial fires 504 at the connect budget, not the idle timeout" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 74, .origin_listens = false });
    defer bed.tearDown();

    // A blackholed origin: the connect neither succeeds nor refuses, so
    // only the connect deadline can end the dial — the §8 request-
    // deadline verdict (RFC 9110 §15.6.5: no timely response from the
    // upstream), distinct from the refused dial's prompt 502.
    bed.sim_io.blackHole(&.{ .ip = Http1Bed.originAddress() });

    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /unreachable HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n" ++
            expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    // The labeled twin (#230) names *which* endpoint answered nothing.
    // `reconciles` already holds the family's total equal to the counter
    // above on every seed; what it cannot say is that the credit landed
    // on the endpoint the request actually dialled, which is the whole
    // basis a passive verdict would rest on. This is the *dial* budget's
    // 504; the exchange deadline's is covered separately, because "both
    // sites" is the claim the partition identity rests on.
    try std.testing.expectEqual(@as(u64, 1), endpointCounter(&bed.server, .no_response, 0, 0));
    // A timeout is not a dial failure: the counters stay orthogonal.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_connect_failed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_gateway"));
    // Finding #1 (§8): the dial re-bases the head-read/idle timer to the
    // per-try connect budget, so the verdict lands at connect_timeout_ms —
    // never the 20×-looser idle_timeout_ms the head read was armed under.
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms >= Http1Bed.connect_timeout_ms);
    try std.testing.expect(elapsed_ms < Http1Bed.idle_timeout_ms);
    try bed.expectDrained();
}

test "l7: rejects survive short transfers across seeds" {
    var seed: u64 = 1;
    while (seed <= 15) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{ .seed = seed, .short_transfers = true });
        defer bed.tearDown();

        try bed.exchange("GET / HTTP/1.1\nHost: a\r\n\r\n");

        try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
        try std.testing.expectEqualStrings(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
            bed.client.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_request"));
        try bed.expectDrained();
    }
}

test "l7: the head-read deadline reaps a slowloris that never completes" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 7 });
    defer bed.tearDown();

    // A partial head with no terminator: the client sends it and then
    // goes silent, so only the head-read deadline can end the connection.
    try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\n");

    // Answered, not reset (#247). This assertion read `len == 0` until
    // the seam grew a read-half shutdown: the budget's reap could not
    // say anything, because the recv it had to force was on the socket
    // the answer goes out on. §8's rule is that a client reading a reset
    // where a status was due reports an error it cannot attribute.
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // The `Date` is a second past every other scenario's and spelled out
    // rather than shared, for the reason the 504 test gives: the budget
    // this waits out is a virtual second long, so the stamp moving with
    // it is the cheapest proof the slot reads a live clock (#234).
    try std.testing.expectEqualStrings(
        "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n" ++
            "Date: Wed, 01 Jan 2020 00:00:01 GMT\r\nServer: zoxy\r\n" ++
            "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_request_timeout"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_head_budget_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: a mute origin earns the §8 request-deadline 504 verdict" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 70, .origin_mute = true });
    defer bed.tearDown();

    // The origin reads the request and never answers: the request
    // deadline expires with no response byte sent, the armed response
    // recv is forced by the upstream shutdown, and the client is
    // answered the exact 504 static response instead of a silent close.
    try bed.exchange("GET /stalled HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // A second later than every other scenario's, and spelled out rather
    // than shared: the request deadline this test waits out is measured in
    // virtual seconds, so the `Date` moving with it is the cheapest proof
    // that the stamp reads a live clock rather than a pinned one (#234).
    try std.testing.expectEqualStrings(
        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n" ++
            "Date: Wed, 01 Jan 2020 00:00:01 GMT\r\nServer: zoxy\r\nConnection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_gateway"));
    try bed.expectDrained();
}

test "l7: a client stalling its own body is torn down, never answered 504" {
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 71, .origin_response = response });
    defer bed.tearDown();

    // The client announces a 10-byte body but sends only 3: the request
    // leg parks a recv on the CLIENT socket, which no verdict can force
    // without closing the very client it would answer — the stall is the
    // client's own, so expiry stays a teardown (§8).
    try bed.exchange("POST /p HTTP/1.1\r\nHost: o\r\nContent-Length: 10\r\n\r\nabc");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqual(@as(usize, 0), bed.client.response().len);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_gateway_timeout"));
    try bed.expectDrained();
}

test "l7: a response already started forfeits the 504 — teardown only" {
    // The origin sends a complete head but only half its announced body,
    // then stalls: response_started blocks the verdict (a 504 appended
    // to a half-relayed 200 would corrupt the stream), so the expiry
    // tears down and the client sees the truncation.
    const partial = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 72, .origin_response = partial });
    defer bed.tearDown();

    try bed.exchange("GET /truncated HTTP/1.1\r\nHost: o\r\n\r\n");

    // The head and the partial body arrived — and nothing else: no 504
    // bytes were mixed into the condemned stream.
    try std.testing.expect(std.mem.indexOf(u8, bed.client.response(), "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, bed.client.response(), "504") == null);
    try std.testing.expect(std.mem.endsWith(u8, bed.client.response(), "hello"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_gateway_timeout"));
    try bed.expectDrained();
}

test "l7: a dial re-basing an already-expired deadline defers past the cancel" {
    // Issue #65 (§8): the dial's re-base cancel is matching against
    // op_deadline's own completion, so no path may arm a fresh timer on
    // it until that cancel drains — the expiry included. The §6 lifetime
    // cap is what puts expiry on that path: the head lands exactly at the
    // cap, so the dial's storeDeadline clamps to an already-past target
    // and the head-read timer — delivered success in the same batch as
    // the re-base, before the cancel — finds the deadline due with the
    // cancel still in flight. The oracle is expireDeadline's
    // `assert(!conn.armed.deadline_cancel)`: with onDeadline's guard
    // dropped, this seed panics there.
    //
    // The client's head is held back to exactly the cap so the two wake
    // at the same instant (the clock never advances mid-batch, and never
    // at all while a cancel is pending, so a re-based target can only be
    // in the past if the cap already is). Only a minority of schedules
    // then order the batch the way the race needs, so the sweep is the
    // coverage: pinning one seed would let an unrelated shift in the PRNG
    // draws silently stop reaching the path. The retired SimIo's
    // scheduler reached it on seeds 88 and 93; on zev's simulator none of
    // these hundred seeds reaches the guard (measured for 2.1), so what
    // this test still pins is the clamped expiry and the drain after it.
    const cap_ms: u32 = 25;
    var seed: u64 = 1;
    while (seed <= 100) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .max_lifetime_ms = cap_ms,
            .send_delay_ms = cap_ms,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        try bed.exchange("GET /capped HTTP/1.1\r\nHost: o\r\n\r\n");

        // Past the cap every stored deadline clamps into the past, so the
        // deferred expiry lands the moment the cancel drains and the
        // verdict's own grace expires with it: the cap reaps the
        // connection either way. What this pins is the discipline on the
        // way there, not a response — the exchange is condemned before it
        // can be answered, so the close is a FIN or (with the client's
        // head still unread) an RST, and §7 constrains neither: no
        // response byte was ever delivered.
        try std.testing.expect(bed.client.outcome != .pending);
        try std.testing.expect(bed.server.counters.get("deadline_expired") >= 1);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
        try bed.expectDrained();
    }
}

test "l7: passive ejection removes an endpoint real traffic reports dead" {
    // #230's core: an origin that accepts and then answers nothing is the
    // wedged-application case a `tcp` probe is blind to, because the
    // kernel completes the handshake on the application's behalf. Here
    // nothing probes at all — `check` is absent — which is the default
    // deployment the issue was opened about.
    // `fall` is one because a 504 answers `Connection: close`, so one
    // client connection carries one failure — the threshold's *counting*
    // is what the next test covers, on a connection that survives.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 230,
        .origin_mute = true,
        .request_timeout_ms = 20,
        .passive_ejection = .{ .fall = 1, .recovery_ms = 60_000 },
    });
    defer bed.tearDown();

    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(!bed.server.health.healthy[0]);

    // The cause partition, which is the whole reason `reconcile` could
    // keep asserting anything about ejections once the mask grew a second
    // writer: this one was traffic's verdict, and no probe was involved.
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("health_endpoint_down_passive"),
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        bed.server.counters.get("health_endpoint_down_probe"),
    );
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_probes_sent"));
    // Ejectable without being checked — the gap #230 exists to fill, and
    // the reason the gauge capacity could not stay `checked`.
    try std.testing.expectEqual(@as(u32, 0), bed.server.health.checked_count);
    try std.testing.expectEqual(@as(u32, 1), bed.server.health.ejectable_count);
    try std.testing.expectEqual(@as(u32, 1), bed.server.health.unhealthy_count);
    try bed.expectDrained();
}

test "l7: one failure is a blip, and a served response ends the streak" {
    // The other half of the threshold's meaning, on a keep-alive
    // connection so both requests fit one scenario: the origin answers
    // the first and goes mute for the second. That is a flapping backend,
    // not a dead one, and `fall` of two must not be reached — neither by
    // the single failure alone, nor by counting it against a streak the
    // served response should already have cleared.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 231,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .origin_mute_after_served = 1,
        .request_timeout_ms = 20,
        .passive_ejection = .{ .fall = 2, .recovery_ms = 60_000 },
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /mute HTTP/1.1\r\nHost: o\r\n\r\n";
    try bed.exchange("GET /served HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(bed.server.health.healthy[0]);
    try bed.expectDrained();
}

test "l7: a passive ejection ends when its cooldown does, with nothing probing" {
    // #230's recovery half, on the config the feature exists for: no
    // `check` block, so nothing probes and only the cooldown can bring
    // the endpoint back. Passive detection needs traffic and an ejected
    // endpoint gets none — which is exactly why recovery cannot also be
    // passive, and why the health loop runs here despite having nothing
    // to probe. It costs no ring op beyond the rest timer the prober
    // already reserved.
    //
    // The client must not drain on finish, or the scenario would end at
    // the 504 and never reach the cooldown.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 235,
        .origin_mute = true,
        .request_timeout_ms = 20,
        .passive_ejection = .{ .fall = 1, .recovery_ms = 40 },
        .health_interval_ms = 10,
    });
    defer bed.tearDown();

    bed.client.drain_on_finish = false;
    bed.armDrainTimer(200);
    try bed.exchange("GET /mute HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down_passive"));
    // Back exactly once — not once per sweep, which is what `restore`
    // clearing the deadline buys, and the reason the sweep can be a plain
    // scan rather than a queue.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_up"));
    try std.testing.expect(bed.server.health.healthy[0]);
    try std.testing.expectEqual(@as(u32, 0), bed.server.health.unhealthy_count);
    // The recovery was the cooldown's, not a `rise`: nothing probed at all.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_probes_sent"));
    try bed.expectDrained();
}

test "l7: a cluster that did not opt in is never passively ejected" {
    // The opt-in claim, stated as a test rather than trusted: the same
    // scenario that ejects above must leave the mask untouched with no
    // `passive_ejection` block, however many requests answer nothing.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 232,
        .origin_mute = true,
        .request_timeout_ms = 20,
    });
    defer bed.tearDown();

    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(bed.server.health.healthy[0]);
    // Not merely un-ejected: not even a candidate, which is what keeps a
    // deployment that never asked for this paying nothing for it.
    try std.testing.expectEqual(@as(u32, 0), bed.server.health.ejectable_count);
    try bed.expectDrained();
}

test "l7: the request deadline fires 504 ahead of the connect and idle budgets" {
    // §8's request deadline is the rung that answers on *time* rather than
    // on a resource running out. The origin here accepts and then says
    // nothing, so the dial succeeds and only a deadline can end the
    // exchange — and the one that ends it must be this one, which is set
    // tighter than either budget the connection already carries.
    const request_ms: u32 = 20;
    comptime {
        assert(request_ms < Http1Bed.connect_timeout_ms);
        assert(Http1Bed.connect_timeout_ms < Http1Bed.idle_timeout_ms);
    }

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 61,
        .origin_mute = true,
        .request_timeout_ms = request_ms,
    });
    defer bed.tearDown();

    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /slow HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    // The other half of #230's signal: an origin that accepted and then
    // said nothing is attributed to the endpoint that accepted, exactly
    // as a dial that never completed is. Both 504 sites credit an
    // endpoint or the family is a sample rather than a partition.
    try std.testing.expectEqual(@as(u64, 1), endpointCounter(&bed.server, .no_response, 0, 0));
    // The dial *worked*: this is a slow exchange, not a hung or refused
    // one, which is exactly the case no other rung covers.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_connect_failed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_gateway"));
    // The verdict lands at the request budget, well inside the connect
    // budget the dial re-bases to and nowhere near the idle timeout the
    // head read was armed under.
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms >= request_ms);
    try std.testing.expect(elapsed_ms < Http1Bed.connect_timeout_ms);
    try bed.expectDrained();
}

test "l7: the request deadline binds a reused upstream, which no dial re-bases" {
    // The test above cannot pin `armRequestDeadline`'s re-base: a fresh
    // dial re-bases the timer itself, so the cap would be honoured either
    // way. The reuse path is where the re-base is load-bearing — it skips
    // `dialUpstream` entirely, so the only armed timer is the idle one
    // from the keep-alive turnaround, 50× looser than the cap. Serve the
    // first request, stall the second: the second rides the parked
    // upstream and only this exchange's own deadline can end it.
    const request_ms: u32 = 20;
    comptime assert(request_ms < Http1Bed.idle_timeout_ms);

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 62,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .origin_mute_after_served = 1,
        .request_timeout_ms = request_ms,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\n\r\n";
    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");

    // One upstream connection served both tries, so the second never
    // dialed — `accepted_count` is the oracle for that.
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    // Honest limit of this bed, measured rather than assumed: deleting the
    // re-base in `armRequestDeadline` does not move this number. Both
    // exchanges start at ~t=0 here, so the timer request one re-based is
    // already sitting on the exact instant request two's cap wants, and
    // the lazy re-arm covers for the missing call. The case that needs it
    // — a connection idle for minutes, its timer armed a whole idle
    // timeout out, taking a request with a 200 ms cap — needs a gap
    // between the two requests that this bed cannot express (issue #106).
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms >= request_ms);
    try std.testing.expect(elapsed_ms < Http1Bed.idle_timeout_ms);
    try bed.expectDrained();
}

test "l7: an exchange inside the request deadline is untouched by it" {
    // Negative space for the rung above: a deadline that binds a slow
    // exchange must not touch a prompt one, and must not survive its own
    // exchange — the second request on the same connection gets a fresh
    // budget, not the remainder of the first one's.
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 50,
        .origin_response = response,
        .request_timeout_ms = 500,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");
    try bed.expectDrained();

    // Both exchanges completed, the second off the parked upstream — the
    // reuse path, which never reaches the dial and so is the one that
    // depends on `armRequestDeadline` arming the budget itself.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_responses"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_gateway_timeout"));
}

test "l7: the §7 replay inherits the request deadline, it does not restart it" {
    // A replay is the same client request taking its one free retry, so
    // the §8 cap must outlive the failed attempt.
    //
    // Serve request one and close behind it, so the parked upstream is
    // stale; request two checks it out, fails on first use, and replays
    // onto a fresh dial that then stalls. The only budget left is the one
    // installed when request two was routed.
    const request_ms: u32 = 20;
    comptime assert(request_ms < Http1Bed.idle_timeout_ms);

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 63,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .origin_closes = true,
        .origin_mute_after_served = 1,
        .request_timeout_ms = request_ms,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\n\r\n";
    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    // Without the cap the stalled replay waits out the whole idle timeout.
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;
    try std.testing.expect(elapsed_ms >= request_ms);
    try std.testing.expect(elapsed_ms < Http1Bed.idle_timeout_ms);
    try bed.expectDrained();
}

/// §9 zero-alloc gate shared by every "allocates nothing after init" test
/// below: run `Scenario.run` under a counting allocator, confirm no
/// allocation past init, then rerun the identical scenario under an
/// allocator that *fails* past that same count — surviving proves the
/// hot path never asks. `Scenario.verify`, if declared, checks the
/// scenario actually exercised the path it gates; it only runs on the
/// counting pass, since the strict pass only needs to survive.
fn zeroAllocGate(comptime Scenario: type, options: Http1Bed.Options) !void {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var bed: Http1Bed = undefined;
    try bed.setUp(failing.allocator(), options);
    defer bed.tearDown();
    const allocations_after_init = failing.allocations;
    try Scenario.run(&bed);
    try bed.expectDrained();
    if (@hasDecl(Scenario, "verify")) try Scenario.verify(&bed);
    try std.testing.expectEqual(allocations_after_init, failing.allocations);

    var strict = std.testing.FailingAllocator.init(std.testing.allocator, .{
        .fail_index = allocations_after_init,
    });
    var strict_bed: Http1Bed = undefined;
    try strict_bed.setUp(strict.allocator(), options);
    defer strict_bed.tearDown();
    try Scenario.run(&strict_bed);
    try strict_bed.expectDrained();
}

test "l7: the 504 verdict path allocates nothing after init" {
    // §9 zero-alloc gate for the pending-verdict machinery: the forced
    // completion, the settle, and the static 504 answer must all run
    // without an allocation.
    const Scenario = struct {
        fn run(bed: *Http1Bed) !void {
            try bed.exchange("GET /stalled HTTP/1.1\r\nHost: o\r\n\r\n");
        }
        fn verify(bed: *Http1Bed) !void {
            // The verdict must actually have fired, or this gates nothing.
            try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
        }
    };
    try zeroAllocGate(Scenario, .{ .seed = 73, .origin_mute = true });
}

test "l7: a single close-terminated exchange allocates nothing after init" {
    // §9 zero-alloc gate for the L7 upstream leg: a full proxied
    // exchange — dial, request head + body, response, forward, close.
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const Scenario = struct {
        fn run(bed: *Http1Bed) !void {
            try bed.exchange("POST /p HTTP/1.1\r\nHost: o\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc");
        }
    };
    try zeroAllocGate(Scenario, .{ .seed = 9, .short_transfers = true, .origin_response = response });
}

test "l7: the keep-alive reuse turnaround allocates nothing after init" {
    // §9 zero-alloc gate for the §5 park/checkout/reset path: two
    // requests on one client connection reuse the parked upstream — the
    // most allocation-prone L7 lifecycle code, and the one a single
    // close-terminated exchange never touches.
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const Scenario = struct {
        fn run(bed: *Http1Bed) !void {
            bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
            try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");
        }
        fn verify(bed: *Http1Bed) !void {
            // The turnaround must actually have parked and reused the
            // upstream, or this gates nothing.
            try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
        }
    };
    try zeroAllocGate(Scenario, .{ .seed = 50, .origin_response = response });
}

test "l7: an http listener admits without a relay buffer" {
    // The idle L7 connection holds a slot only (§5): a reject never
    // touches the relay pool.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 8 });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\nHost: a\r\n\r\n");
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_relay_buffers"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("admitted"));
    try bed.expectDrained();
}

test "l7: downstream keep-alive serves two requests on one connection" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 50,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // First request asks to keep the connection; the second announces the
    // close, ending the scenario cleanly.
    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");

    // One client connection, two responses: the first without a close
    // announcement, the second with one, then FIN.
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("admitted"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_responses"));
    // The idle turnaround also parked and reused the upstream connection.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
    try std.testing.expectEqual(@as(u32, 2), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a parked upstream connection is reused across client connections" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 51,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // Two separate client connections, each closing downstream — the
    // upstream connection parks after the first and serves the second
    // (the origin accepting only once is asserted in its harness).
    bed.client.next = &bed.client2;
    bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client2.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client2.response(),
    );
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("admitted"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("completed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
    // One origin connection served both requests — the reuse witness.
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    try std.testing.expectEqual(@as(u32, 2), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: the idle sweep reaps a parked upstream past its deadline" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 52,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // The client must not drain (that reaps parked instantly); a timer
    // drains well after the sweep has had time to act on the idle
    // deadline.
    bed.client.drain_on_finish = false;
    bed.armDrainTimer(Http1Bed.idle_timeout_ms * 3);
    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_idle_reaped"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_reused"));
    try bed.expectDrained();
}

test "l7: ejecting an endpoint closes its parked connections" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 55,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .check = .{ .timeout_ms = Http1Bed.connect_timeout_ms },
        .health_interval_ms = 40,
    });
    defer bed.tearDown();

    // The exchange parks its upstream; then the origin stops listening,
    // the probes start missing, and the third miss ejects the endpoint —
    // which must close the parked connection on the spot (§5), long
    // before the idle sweep (interval 500ms here) would have reaped it.
    // The client must not drain (that reaps parked instantly), so a
    // timer drains after the ejection has had time to land.
    bed.client.drain_on_finish = false;
    bed.armOriginStopTimer(25);
    bed.armDrainTimer(220);
    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_parked_closed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_idle_reaped"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_reused"));
    try std.testing.expectEqual(@as(u32, 1), bed.server.health.unhealthy_count);
    try bed.expectDrained();
}

test "l7: a pipelining client gets its first response, then the close" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 53,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // Both requests in one write: the second is pipelined. Pipelining is
    // unsupported — the first exchange completes and the connection
    // closes; the client recovers by retrying per RFC.
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n" ++
        "GET /two HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

test "l7: keep-alive is honored under conn-slot pressure" {
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 90,
        .origin_response = response,
        .conn_slots = 2,
    });
    defer bed.tearDown();

    // The first client exchanges, then idles holding a conn slot but no
    // relay buffer; a timer starts the second client mid-idle, filling
    // both slots — the §8 conn watermark engages with the relay pool
    // never above one of two. Yet both keep-alive asks are honored: a
    // slot-holding connection that serves requests is the capacity
    // doing its job, and closing it would churn the population into
    // reconnect waves (#57). The conn-slot remedy is the shortened idle
    // timeout, which reaps the connections once they go quiet and
    // returns their slots.
    const starter = struct {
        fn onTimer(started: *Http1Bed, result: Io.TimerError!void) void {
            result catch unreachable; // Nothing cancels the start timer.
            started.client2.start(
                &started.sim_io,
                &started.server,
                Http1Bed.bindAddress(),
            );
        }
    };
    var start_completion: SimIo.Completion = .{};
    bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.sim_io.timerStart(
        &start_completion,
        100 * std.time.ns_per_ms,
        Http1Bed,
        &bed,
        starter.onTimer,
    );
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expect(bed.server.counters.get("conn_pressure_engaged") >= 1);
    try std.testing.expectEqual(
        @as(u64, 0),
        bed.server.counters.get("relay_pressure_engaged"),
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        bed.client.response(),
        "Connection: close",
    ) == null);
    try std.testing.expect(std.mem.indexOf(
        u8,
        bed.client2.response(),
        "Connection: close",
    ) == null);
    // The divided idle deadline — not a keep-alive kill — returned the
    // slots.
    try std.testing.expect(bed.server.counters.get("deadline_expired") >= 1);
    try std.testing.expect(!bed.server.conn_pressure); // Cleared on drain.
    try bed.expectDrained();
}

test "l7: keep-alive is not honored under relay pressure" {
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 92,
        .origin_response = response,
        .relay_buffers = 1,
    });
    defer bed.tearDown();

    // A single relay buffer: the exchange's own claim crosses the §8
    // high watermark, so the render sees relay pressure and answers the
    // keep-alive ask with an announced close — the next request on this
    // connection would claim a buffer the pool is out of.
    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expect(bed.server.counters.get("relay_pressure_engaged") >= 1);
    try std.testing.expectEqual(
        @as(u64, 0),
        bed.server.counters.get("conn_pressure_engaged"),
    );
    try std.testing.expect(std.mem.indexOf(
        u8,
        bed.client.response(),
        "Connection: close",
    ) != null);
    try std.testing.expect(!bed.server.relay_pressure); // Cleared on drain.
    try bed.expectDrained();
}

test "l7: parked deadlines shorten under upstream pressure" {
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 91,
        .origin_response = response,
    });
    defer bed.tearDown();

    // Two concurrent exchanges lease both upstream slots — the §8
    // watermark engages — so both connections park under a shortened
    // deadline (idle/4, or idle/16 while relay pressure transiently
    // overlaps) and the sweep reaps them well before the drain timer at
    // the full idle timeout. Without the bias the parked deadline would
    // be the full idle timeout and the reap count zero.
    bed.client.drain_on_finish = false;
    bed.client2.drain_on_finish = false;
    bed.armDrainTimer(Http1Bed.idle_timeout_ms);
    bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expect(bed.server.counters.get("upstream_pressure_engaged") >= 1);
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("upstream_idle_reaped"));
    try std.testing.expect(!bed.server.upstream_pressure); // Cleared by the reaps.
    try bed.expectDrained();
}

test "l7: a stale parked connection is replayed for free on a fresh dial" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 54,
        // The origin's response claims keep-alive, but it closes right
        // after — the §5 stale-parked scenario, detected on first use
        // and absorbed by the §7 free replay.
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .origin_closes = true,
    });
    defer bed.tearDown();

    bed.client.next = &bed.client2;
    bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    // The second client's request hit the stale checkout, replayed onto
    // a fresh dial, and was served — no 502 reaches anyone.
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client2.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client2.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_gateway"));
    // Two origin connections served the two requests: the stale one and
    // the replay's fresh dial.
    try std.testing.expectEqual(@as(u32, 2), bed.origin.accepted_count);
    try std.testing.expectEqual(@as(u32, 2), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a stale replay remembers the endpoint the client's cookie named" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 54,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .origin_closes = true,
        .pick = .hash,
        .hash_key = .{ .cookie = "zoxy-srv" },
    });
    defer bed.tearDown();

    var buffer: [256]u8 = undefined;
    bed.client.next = &bed.client2;
    bed.client2.request = try std.fmt.bufPrint(
        &buffer,
        "GET /b HTTP/1.1\r\nHost: o\r\nCookie: zoxy-srv={s}\r\nConnection: close\r\n\r\n",
        .{&bedEndpointTag(&bed)},
    );
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    // Only the first client needs a stamp. The second already named
    // the endpoint that served it, even though its connection changed.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_sticky_assigned"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_sticky_followed"));
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client2.response(),
    );
    try bed.expectDrained();
}

test "l7: an origin may have applied the request even when reuse yielded no reply" {
    const requests = [_][]const u8{
        "POST /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello",
        "PATCH /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
        "CUSTOM /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
    };
    for (requests, 0..) |request, index| {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 55 + index,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();

        bed.origin.close_on_reuse = true;
        bed.client.next = &bed.client2;
        bed.client2.request = request;
        try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        const origin = &bed.origin.conns[0];
        try std.testing.expect(origin.request_offset > 0);
        try std.testing.expectEqual(origin.request_expected, origin.request_len - origin.request_offset);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_replayed"));
        try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
        try std.testing.expect(std.mem.startsWith(u8, bed.client2.response(), "HTTP/1.1 502 "));
        try bed.expectDrained();
    }
}

test "l7: a replayed PUT re-sends its coalesced body intact" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 55,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .origin_closes = true,
    });
    defer bed.tearDown();

    // The second request carries a body that arrives coalesced with its
    // head: the replay must re-derive the framing from the re-parse and
    // re-feed the excess — double-consuming it would corrupt the body.
    bed.client.next = &bed.client2;
    bed.client2.request = "PUT /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n" ++
        "Content-Length: 5\r\n\r\nhello";
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client2.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
    // The replay's connection received the whole PUT — head and body —
    // byte-intact.
    const replay_conn = &bed.origin.conns[1];
    try std.testing.expect(replay_conn.request_complete);
    const forwarded = replay_conn.request_buffer[0..replay_conn.request_len];
    try std.testing.expect(std.mem.startsWith(u8, forwarded, "PUT /b HTTP/1.1\r\n"));
    try std.testing.expect(std.mem.endsWith(u8, forwarded, "\r\n\r\nhello"));
    try bed.expectDrained();
}

test "l7: the replay budget is one — a second early failure answers 502" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 56,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .origin_closes = true,
        .close_second_at_accept = true,
    });
    defer bed.tearDown();

    // The stale checkout replays onto a fresh dial, which the origin
    // closes at accept: that try fails with no response byte too — but
    // the replay is spent and the fresh dial was never a reuse, so the
    // §7 rule answers 502 rather than looping.
    bed.client.next = &bed.client2;
    bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client2.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try std.testing.expectEqual(@as(u32, 2), bed.origin.accepted_count);
    try bed.expectDrained();
}

test "l7: the stale replay survives short transfers across seeds" {
    var seed: u64 = 80;
    while (seed <= 83) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .short_transfers = true,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .origin_closes = true,
        });
        defer bed.tearDown();

        bed.client.next = &bed.client2;
        bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
        try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expectEqualStrings(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            bed.client2.response(),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
        try bed.expectDrained();
    }
}

test "l7: the replay path allocates nothing after init" {
    // §9 zero-alloc gate for the §7 replay: stale detection, slot
    // disposal, the re-parse, and the fresh dial must all run without an
    // allocation.
    const response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const Scenario = struct {
        fn run(bed: *Http1Bed) !void {
            bed.client.next = &bed.client2;
            bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
            try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
        }
        fn verify(bed: *Http1Bed) !void {
            // The replay must actually have fired, or this gates nothing.
            try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_replayed"));
        }
    };
    try zeroAllocGate(Scenario, .{
        .seed = 57,
        .origin_response = response,
        .origin_closes = true,
    });
}

/// The single line the §8 access log wrote during a scenario. Fails rather
/// than returning null when there is not exactly one: a test asserting on
/// "the" line must not silently read the first of several.
fn onlyAccessLogLine(bed: *Http1Bed) ![]const u8 {
    const sink = bed.sim_io.simProcess().sinkBytes();
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, sink, "\n"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("access_log_lines"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("access_log_dropped"));
    return std.mem.trimEnd(u8, sink, "\n");
}

/// The one access-log line containing `needle`, for scenarios that emit
/// several. Fails when it is not exactly one, so a needle that matched
/// every line — or none — is a test bug rather than a passing assertion.
fn accessLogLineFor(bed: *Http1Bed, needle: []const u8) ![]const u8 {
    var found: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, bed.sim_io.simProcess().sinkBytes(), '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.indexOf(u8, line, needle) == null) continue;
        try std.testing.expect(found == null);
        found = line;
    }
    return found orelse error.NoSuchAccessLogLine;
}

test "l7: a line reports the named headers from both directions (#140)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 46,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Cache: HIT\r\n\r\nhi",
        .access_log = true,
        .access_log_request_headers = &.{ "x-request-id", "user-agent" },
        .access_log_response_headers = &.{"x-cache"},
    });
    defer bed.tearDown();

    // The request carries the correlation header but no User-Agent: the
    // join exists with nothing added to the wire, and the header that
    // did not arrive is simply absent from the line.
    try bed.exchange("GET /path HTTP/1.1\r\nHost: o\r\nX-Request-Id: abc-123\r\n" ++
        "Connection: close\r\n\r\n");
    try bed.expectDrained();

    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(
        std.mem.indexOf(u8, line, "\"request_headers\":{\"x-request-id\":\"abc-123\"}") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, line, "\"response_headers\":{\"x-cache\":\"HIT\"}") != null,
    );
    // Matched case-insensitively (the request wrote `X-Request-Id`) and
    // logged under the one spelling the config resolved to.
    try std.testing.expect(std.mem.indexOf(u8, line, "user-agent") == null);
}

test "l7: named headers are captured beside reserved shared streams (#140, #275)" {
    // The capture table is laid out over both stream pools, the admission
    // streams first: with shared streams reserved it is longer than the
    // admission pool alone, and an exchange on an admission stream must
    // still find its own slice of it.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 64,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .access_log = true,
        .access_log_request_headers = &.{"x-request-id"},
        .h2_connections = 2,
        .stream_slots = 4,
    });
    defer bed.tearDown();

    try bed.exchange("GET /path HTTP/1.1\r\nHost: o\r\nX-Request-Id: abc-123\r\n" ++
        "Connection: close\r\n\r\n");
    try bed.expectDrained();

    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(
        std.mem.indexOf(u8, line, "\"request_headers\":{\"x-request-id\":\"abc-123\"}") != null,
    );
}

test "l7: a keep-alive turnaround does not carry the last request's headers (#140)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 47,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .access_log = true,
        .access_log_request_headers = &.{"x-request-id"},
    });
    defer bed.tearDown();

    // The first request names an ID, the second does not. The capture
    // lives in a side table the turnaround has to clear, so a stale
    // value would show up as the second line reporting the first's ID —
    // the worst possible failure for a correlation field.
    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\nX-Request-Id: first\r\n\r\n");
    try bed.expectDrained();

    const first = try accessLogLineFor(&bed, "\"path\":\"/one\"");
    const second = try accessLogLineFor(&bed, "\"path\":\"/two\"");
    try std.testing.expect(
        std.mem.indexOf(u8, first, "\"request_headers\":{\"x-request-id\":\"first\"}") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, second, "\"request_headers\":{}") != null);
    try std.testing.expect(std.mem.indexOf(u8, second, "first") == null);
}

test "l7: a rejected request still reports its named headers (#140)" {
    // The correlation header earns its keep exactly when something went
    // wrong, so a line that reports a verdict must carry it too — which
    // is why the capture sits with the other request facts, ahead of
    // every rung, rather than on the path that reaches an origin.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 48,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .route_prefix = "/api",
        .access_log = true,
        .access_log_request_headers = &.{"x-request-id"},
    });
    defer bed.tearDown();

    try bed.exchange("GET /nope HTTP/1.1\r\nHost: o\r\nX-Request-Id: traced\r\n" ++
        "Connection: close\r\n\r\n");
    try bed.expectDrained();

    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"rejected\"") != null);
    try std.testing.expect(
        std.mem.indexOf(u8, line, "\"request_headers\":{\"x-request-id\":\"traced\"}") != null,
    );
    // No response reached this request, so its response object is the
    // empty one the config asked for — never the previous exchange's.
    try std.testing.expect(std.mem.indexOf(u8, line, "response_headers") == null);
}

test "l7: a reused conn slot reports no previous connection's headers (#140)" {
    // The capture table is addressed by pool slot, so its bytes outlive
    // the connection that wrote them. This is the shape that makes that
    // dangerous: one connection logs a header, its slot is reused, and
    // the next connection's head never parses — so nothing overwrites
    // the slot and the reject's line would attribute one client's
    // correlation ID to a different client's request.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 50,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .conn_slots = 1,
        .relay_buffers = 1,
        .access_log = true,
        .access_log_request_headers = &.{"x-request-id"},
    });
    defer bed.tearDown();

    // Chained, not concurrent: with one slot the second must arrive
    // after the first released it, or it would be shed rather than
    // reuse the slot. Its head is a bare-LF smuggling shape, so it is
    // rejected 400 before any capture runs and nothing this client sent
    // overwrites what the slot already held.
    bed.client.drain_on_finish = false;
    bed.client2.request = "GET /two HTTP/1.1\nHost: o\r\n\r\n";
    bed.client.next = &bed.client2;
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\nX-Request-Id: leaked\r\n" ++
        "Connection: close\r\n\r\n");
    try bed.expectDrained();

    const rejected = try accessLogLineFor(&bed, "\"outcome\":\"rejected\"");
    try std.testing.expect(std.mem.indexOf(u8, rejected, "leaked") == null);
    try std.testing.expect(std.mem.indexOf(u8, rejected, "\"request_headers\":{}") != null);
    // The first connection's own line still carries what it sent, so
    // the fix is a clear-on-acquire and not a disabled feature.
    const served = try accessLogLineFor(&bed, "\"path\":\"/one\"");
    try std.testing.expect(
        std.mem.indexOf(u8, served, "\"request_headers\":{\"x-request-id\":\"leaked\"}") != null,
    );
}

test "l7: an oversize header value is truncated, not dropped (#140)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 49,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .access_log = true,
        .access_log_request_headers = &.{"x-request-id"},
    });
    defer bed.tearDown();

    var request_buffer: [2048]u8 = undefined;
    var value_buffer: [constants.access_log_header_bytes_max + 64]u8 = undefined;
    @memset(&value_buffer, 'v');
    const request = std.fmt.bufPrint(
        &request_buffer,
        "GET / HTTP/1.1\r\nHost: o\r\nX-Request-Id: {s}\r\nConnection: close\r\n\r\n",
        .{value_buffer},
    ) catch unreachable;
    try bed.exchange(request);
    try bed.expectDrained();

    // The prefix identifies the value, and the ellipsis says the rest
    // was there — `path`'s rule, one field over.
    const line = try onlyAccessLogLine(&bed);
    const marker = "\"x-request-id\":\"";
    const start = std.mem.indexOf(u8, line, marker).? + marker.len;
    const end = std.mem.indexOfScalarPos(u8, line, start, '"').?;
    try std.testing.expectEqual(
        @as(usize, constants.access_log_header_bytes_max),
        end - start,
    );
    try std.testing.expect(std.mem.endsWith(u8, line[start..end], "..."));
}

test "l7: a proxied GET writes one access-log line naming the origin's status" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 6,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
        .access_log = true,
    });
    defer bed.tearDown();

    const request = "GET /path?q=1 HTTP/1.1\r\nHost: Origin.Example:8080\r\nConnection: close\r\n\r\n";
    try bed.exchange(request);
    try bed.expectDrained();

    const line = try onlyAccessLogLine(&bed);
    // The line names what the *client* asked and what the *origin*
    // answered: the canonical routing path (query split off, §7), the
    // canonical host (lowercased and port-stripped, §7), and the origin's
    // own status under outcome `ok`.
    try std.testing.expect(std.mem.indexOf(u8, line, "\"kind\":\"http\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"ok\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"method\":\"GET\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"path\":\"/path\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"host\":\"origin.example\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"status\":200") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"cluster\":\"origin\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"upstream\":\"127.0.0.1:9000\"") != null);
    // Byte counts are what crossed this proxy's client side: the whole
    // request head in, the rendered response head plus its body out.
    var expected: [64]u8 = undefined;
    try std.testing.expect(std.mem.indexOf(
        u8,
        line,
        try std.fmt.bufPrint(&expected, "\"bytes_in\":{d}", .{request.len}),
    ) != null);
    const relayed = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    try std.testing.expect(std.mem.indexOf(
        u8,
        line,
        try std.fmt.bufPrint(&expected, "\"bytes_out\":{d}", .{relayed.len}),
    ) != null);
}

test "l7: a shed and an origin 503 are the same status and different outcomes" {
    // The whole reason `outcome` exists beside `status` (§8): read off the
    // three digits alone, a resource wall and an origin's own answer are
    // indistinguishable, and they call for opposite responses.
    //
    // The single upstream slot goes to a client the origin never answers,
    // so the second client's request meets the wall — the same technique
    // the shed-persistence test uses.
    var shed_bed: Http1Bed = undefined;
    try shed_bed.setUp(std.testing.allocator, .{
        .seed = 11,
        .upstream_slots = 1,
        .origin_mute = true,
        .access_log = true,
    });
    defer shed_bed.tearDown();
    shed_bed.client.drain_on_finish = false;
    shed_bed.client2.send_delay_ms = 100;
    shed_bed.client2.request = "GET /shed HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    shed_bed.client2.start(&shed_bed.sim_io, &shed_bed.server, Http1Bed.bindAddress());
    try shed_bed.exchange("GET /held HTTP/1.1\r\nHost: o\r\n\r\n");
    try shed_bed.expectDrained();

    const shed_line = try accessLogLineFor(&shed_bed, "\"path\":\"/shed\"");
    try std.testing.expect(std.mem.indexOf(u8, shed_line, "\"status\":503") != null);
    try std.testing.expect(std.mem.indexOf(u8, shed_line, "\"outcome\":\"shed\"") != null);
    // No endpoint was ever leased, so the line names none.
    try std.testing.expect(std.mem.indexOf(u8, shed_line, "\"upstream\":null") != null);
    // The held request met the deadline against a mute origin and was
    // answered 504 — a third 5xx that `status` alone cannot tell from
    // either of the two above, and that names the endpoint it was waiting
    // on, which is the one an operator would go and look at.
    const held_line = try accessLogLineFor(&shed_bed, "\"path\":\"/held\"");
    try std.testing.expect(std.mem.indexOf(u8, held_line, "\"status\":504") != null);
    try std.testing.expect(std.mem.indexOf(u8, held_line, "\"outcome\":\"timed_out\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, held_line, "\"upstream\":\"127.0.0.1:9000\"") != null);

    var origin_bed: Http1Bed = undefined;
    try origin_bed.setUp(std.testing.allocator, .{
        .seed = 11,
        .origin_response = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++
            origin_date ++ "\r\n",
        .access_log = true,
    });
    defer origin_bed.tearDown();
    try origin_bed.exchange("GET /path HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    try origin_bed.expectDrained();

    const origin_line = try onlyAccessLogLine(&origin_bed);
    try std.testing.expect(std.mem.indexOf(u8, origin_line, "\"status\":503") != null);
    try std.testing.expect(std.mem.indexOf(u8, origin_line, "\"outcome\":\"ok\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, origin_line, "\"upstream\":\"127.0.0.1:9000\"") != null);
}

test "l7: a response cut off mid-flight logs aborted, not ok" {
    // `ok` is defined as "the whole response reached the client" (§8), so
    // it is earned at `finishExchange` and nowhere earlier. Setting it when
    // the response head is *queued* — which is what the code did until the
    // §9 log oracle became an equality — makes every exchange that dies
    // mid-response log a success that never happened, with the origin's
    // status attached to lend it weight. An operator counting
    // `outcome:"ok"` would have read more successes than
    // `zoxy_l7_responses` reports, with nothing in the line to say which
    // ones were fiction.
    //
    // The origin promises 32 bytes and sends none, so the head reaches the
    // client and the body never does; the request deadline then fires on
    // an exchange that has already started responding, which §8 answers by
    // tearing down rather than by a 504.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 12,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n",
        .request_timeout_ms = 30,
        .access_log = true,
    });
    defer bed.tearDown();

    try bed.exchange("GET /cut HTTP/1.1\r\nHost: a\r\n\r\n");
    try bed.expectDrained();

    // No exchange completed, so nothing may claim to have.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_responses"));
    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"aborted\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"ok\"") == null);
    // The status still reports what the origin said: it is a fact about
    // the origin, and the outcome is the separate fact about the client.
    try std.testing.expect(std.mem.indexOf(u8, line, "\"status\":200") != null);
}

test "l7: a reject logs the target the client actually sent" {
    // A path that will not canonicalize has no §7 spelling to report, and
    // an empty field would tell an operator investigating a 400 nothing at
    // all — so the raw target is what the line carries.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{ .seed = 12, .access_log = true });
    defer bed.tearDown();

    try bed.exchange("GET /a%2Fb HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    try bed.expectDrained();

    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"status\":400") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"rejected\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"path\":\"/a%2Fb\"") != null);
}

test "l7: each request on a kept-alive connection gets its own line" {
    // The turnaround resets the per-request accounting (§8), so two
    // requests over one connection must produce two lines with their own
    // paths and their own byte counts — not one line, and not a running
    // total carried across.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 13,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .access_log = true,
    });
    defer bed.tearDown();

    const second_request = "GET /second HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    bed.client.next = &bed.client2;
    bed.client2.request = second_request;
    try bed.exchange("GET /first HTTP/1.1\r\nHost: a\r\n\r\n");
    try bed.expectDrained();

    const sink = bed.sim_io.simProcess().sinkBytes();
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("access_log_lines"));
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, sink, "\n"));
    var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, sink, "\n"), '\n');
    const first = lines.next().?;
    const second = lines.next().?;
    try std.testing.expect(lines.next() == null);
    try std.testing.expect(std.mem.indexOf(u8, first, "\"path\":\"/first\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, second, "\"path\":\"/second\"") != null);
    // The second request's counts are its own, not the pair's.
    var expected: [64]u8 = undefined;
    try std.testing.expect(std.mem.indexOf(
        u8,
        second,
        try std.fmt.bufPrint(&expected, "\"bytes_in\":{d},", .{second_request.len}),
    ) != null);
}

test "l7: an idle kept-alive connection closing owes no line" {
    // The read that ends an idle kept-alive connection completes in the
    // same callback as the read that starts a request, and for a while
    // this proxy could not tell them apart: every keep-alive client got a
    // second, empty line reading `aborted` with no method, no path and no
    // status — one phantom request per real one. A request begins with a
    // *byte*, and a connection the client simply closed made none.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 14,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        .access_log = true,
    });
    defer bed.tearDown();

    // No `Connection: close`: the proxy keeps the connection, the client
    // reads its response and then closes, and that close must be silent.
    bed.client.close_after_response = true;
    try bed.exchange("GET /kept HTTP/1.1\r\nHost: a\r\n\r\n");
    try bed.expectDrained();

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("access_log_lines"));
    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"path\":\"/kept\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"ok\"") != null);
}

test "health: an http probe passes on the expected status" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 61,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .check = .{
            .kind = .http,
            .timeout_ms = Http1Bed.connect_timeout_ms,
            .http = .{ .path = "/health" },
        },
        .health_interval_ms = 30,
    });
    defer bed.tearDown();

    // No client at all: the prober is the only traffic. Each probe dials,
    // sends its GET, reads the 200 and hangs up, so the endpoint stays
    // healthy and nothing is ever ejected.
    bed.armDrainAfterFirstSweep(110);
    try bed.sim_io.run();

    // The count is the load-bearing assertion, not just "some probes
    // ran": a probe that reaches its verdict and then idles until its
    // budget expires still passes and still reports healthy, so only the
    // *rate* catches it. At a 30ms interval inside a 110ms run a probe
    // that settles immediately gets three sweeps away; one that waits out
    // the 50ms budget manages two. That gap is the regression this pins —
    // it was a real bug, found because this assertion was `>= 2`.
    try std.testing.expect(bed.server.counters.get("health_probes_sent") >= 3);
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_probes_failed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(bed.server.health.healthy[0]);
    // The origin saw real requests — an http probe that never sent one
    // would pass this test on a TCP accept alone.
    try std.testing.expect(bed.origin.accepted_count >= 2);
    try std.testing.expect(std.mem.indexOf(
        u8,
        bed.origin.conns[0].request_buffer[0..bed.origin.conns[0].request_len],
        "GET /health HTTP/1.1\r\n",
    ) != null);
    try bed.expectDrained();
}

test "health: an http probe to a socket endpoint sends Host: localhost" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 61,
        .unix_origin = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .check = .{
            .kind = .http,
            .timeout_ms = Http1Bed.connect_timeout_ms,
            .http = .{ .path = "/health" },
        },
        .health_interval_ms = 30,
    });
    defer bed.tearDown();

    bed.armDrainAfterFirstSweep(110);
    try bed.sim_io.run();

    // With no `host` configured, an IP endpoint's probe names the
    // endpoint. A socket path is no host at all — `unix:/…` would fail
    // RFC 9110's grammar at any strict origin — so the probe says
    // `localhost`, as the gRPC probe already does for the same endpoint.
    try std.testing.expect(bed.origin.accepted_count >= 1);
    const request = bed.origin.conns[0].request_buffer[0..bed.origin.conns[0].request_len];
    try std.testing.expect(std.mem.indexOf(u8, request, "\r\nHost: localhost\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, request, "unix:") == null);
    try std.testing.expect(bed.server.health.healthy[0]);
    try bed.expectDrained();
}

test "health: an http probe fails on a status it was not promised" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 62,
        // The origin is listening and answering — a TCP check would call
        // this endpoint healthy. Only reading the status can tell.
        .origin_response = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n" ++
            origin_date ++ "\r\n",
        .check = .{
            .kind = .http,
            .timeout_ms = Http1Bed.connect_timeout_ms,
            .http = .{ .path = "/health" },
        },
        .health_interval_ms = 30,
    });
    defer bed.tearDown();

    bed.armDrainAfterFirstSweep(130);
    try bed.sim_io.run();

    try std.testing.expect(bed.server.counters.get("health_probes_failed") >= 3);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(!bed.server.health.healthy[0]);
    try std.testing.expectEqual(@as(u32, 1), bed.server.health.unhealthy_count);
    try bed.expectDrained();
}

test "health: an http probe fails when the origin never answers" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 63,
        // Reads the request in full and says nothing: the recv leg is
        // armed with no answer coming, so only the probe's own budget
        // ends it — and a data op is never canceled (§5), so the
        // deadline must shut the socket down to force its completion.
        .origin_mute = true,
        .check = .{
            .kind = .http,
            .timeout_ms = 30,
            .http = .{ .path = "/health" },
        },
        .health_interval_ms = 30,
    });
    defer bed.tearDown();

    bed.armDrainAfterFirstSweep(220);
    try bed.sim_io.run();

    try std.testing.expect(bed.server.counters.get("health_probes_failed") >= 3);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down"));
    try bed.expectDrained();
}

/// A gRPC health answer: the head, one `HealthCheckResponse` message whose
/// `status` is `serving` (1 SERVING, 2 NOT_SERVING), and `grpc-status: 0`.
fn grpcHealthOrigin(bed: *Http1Bed, comptime status: u8) void {
    bed.h2_origin.headers = &.{.{ "content-type", "application/grpc" }};
    bed.h2_origin.body = "\x00\x00\x00\x00\x02\x08" ++ [_]u8{status};
    bed.h2_origin.trailers = &.{.{ "grpc-status", "0" }};
}

fn grpcCheck(timeout_ms: u32, service: []const u8) config_module.Config.Cluster.Check {
    return .{ .kind = .grpc, .timeout_ms = timeout_ms, .grpc_service = service };
}

test "health: a grpc probe passes on SERVING, asked over the cluster's own h2c connection" {
    var options = h2OriginOptions(64);
    options.check = grpcCheck(Http1Bed.connect_timeout_ms, "");
    options.health_interval_ms = 30;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    grpcHealthOrigin(&bed, 1);

    bed.armDrainAfterFirstSweep(110);
    try bed.sim_io.run();

    // As the http probe's: only the rate tells a probe that settles from
    // one that idles out its budget (#130).
    try std.testing.expect(bed.server.counters.get("health_probes_sent") >= 3);
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_probes_failed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_probes_skipped"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(bed.server.health.healthy[0]);
    // The origin heard the standard call, every probe of it: the health
    // service's path, gRPC's content type and `te`, and an empty request
    // message — no service named asks about the server as a whole.
    try std.testing.expect(bed.h2_origin.answered >= 3);
    try std.testing.expectEqualStrings("POST", bed.h2_origin.last_method.slice());
    try std.testing.expectEqualStrings("/grpc.health.v1.Health/Check", bed.h2_origin.last_path.slice());
    try std.testing.expectEqualStrings("application/grpc", bed.h2_origin.last_content_type.slice());
    try std.testing.expectEqualStrings("trailers", bed.h2_origin.last_te.slice());
    try std.testing.expectEqualStrings("\x00\x00\x00\x00\x00", bed.h2_origin.last_body.slice());
    // The endpoint's own literal, as an http probe's `Host` defaults to.
    try std.testing.expectEqualStrings("127.0.0.1:9000", bed.h2_origin.last_authority.slice());
    // One connection carried them all: a probe is a stream, not a dial.
    try std.testing.expectEqual(@as(u32, 1), bed.h2_origin.accepted_count);
    try bed.expectDrained();
}

test "health: a grpc probe fails on NOT_SERVING, though the origin answered" {
    var options = h2OriginOptions(65);
    options.check = grpcCheck(Http1Bed.connect_timeout_ms, "");
    options.health_interval_ms = 30;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    // A 200, a message and `grpc-status: 0` — everything a tcp check, or
    // a check of the status alone, would call healthy.
    grpcHealthOrigin(&bed, 2);

    bed.armDrainAfterFirstSweep(130);
    try bed.sim_io.run();

    try std.testing.expect(bed.server.counters.get("health_probes_failed") >= 3);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(!bed.server.health.healthy[0]);
    try bed.expectDrained();
}

test "health: a grpc probe fails when the origin never answers, its stream reset at the budget" {
    var options = h2OriginOptions(66);
    options.check = grpcCheck(30, "");
    options.health_interval_ms = 30;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    // Reads every call and answers none: only the probe's deadline ends
    // it, by resetting the stream — the connection stays for the next.
    bed.h2_origin.mute = true;

    bed.armDrainAfterFirstSweep(220);
    try bed.sim_io.run();

    try std.testing.expect(bed.server.counters.get("health_probes_failed") >= 3);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(bed.h2_origin.requests >= 3);
    try std.testing.expectEqual(@as(u32, 1), bed.h2_origin.accepted_count);
    try bed.expectDrained();
}

test "health: a grpc probe over TLS names its service and the cluster's server" {
    for ([_]bool{ false, true }) |short_transfers| {
        var options = h2TlsOriginOptions(67 + @as(u64, @intFromBool(short_transfers)));
        options.short_transfers = short_transfers;
        options.check = grpcCheck(Http1Bed.connect_timeout_ms, "zoxy.Echo");
        options.health_interval_ms = 30;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        grpcHealthOrigin(&bed, 1);

        bed.armDrainAfterFirstSweep(110);
        try bed.sim_io.run();

        try std.testing.expect(bed.server.counters.get("health_probes_sent") >= 2);
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("health_probes_failed"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("h2_origin_tls_failed"));
        try std.testing.expect(bed.server.health.healthy[0]);
        // Field 1, nine octets: `HealthCheckRequest{service: "zoxy.Echo"}`.
        try std.testing.expectEqualStrings("\x00\x00\x00\x00\x0b\x0a\x09zoxy.Echo", bed.h2_origin.last_body.slice());
        try std.testing.expectEqualStrings("origin.zoxy.test", bed.h2_origin.last_authority.slice());
        try std.testing.expectEqualStrings("https", bed.h2_origin.last_scheme.slice());
        try bed.expectDrained();
    }
}

test "health: a grpc probe the origin pool has no room for reaches no verdict, and ejects nothing" {
    var options = h2OriginOptions(69);
    // Two endpoints, one connection: the first endpoint's probe dials it
    // (and is refused), so the second's finds no connection to its
    // endpoint and no room for one — every sweep.
    options.refusing_endpoint_first = true;
    options.h2_origin_connections = 1;
    options.check = grpcCheck(Http1Bed.connect_timeout_ms, "");
    options.health_interval_ms = 30;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    grpcHealthOrigin(&bed, 1);

    bed.armDrainAfterFirstSweep(130);
    try bed.sim_io.run();

    try std.testing.expect(bed.server.counters.get("health_probes_skipped") >= 3);
    // The refused endpoint is ejected; the one the pool could not reach is
    // not — that limit is this proxy's.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("health_endpoint_down"));
    try std.testing.expect(!bed.server.health.healthy[0]);
    try std.testing.expect(bed.server.health.healthy[1]);
    try bed.expectDrained();
}

test "l7: a request past the endpoint cap is answered 503, not sent" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 71,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        // One in flight per endpoint, and this bed has exactly one
        // endpoint: the second concurrent request has nowhere under
        // capacity to go.
        .max_inflight = 1,
        // The origin reads the first request and never answers, so that
        // request stays in flight while the second arrives.
        .origin_mute = true,
        .request_timeout_ms = 400,
    });
    defer bed.tearDown();

    bed.client.request = "GET /one HTTP/1.1\r\nHost: o\r\n\r\n";
    bed.client.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    bed.client2.request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    bed.client2.send_delay_ms = 40;
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.sim_io.run();

    // The second client is refused to protect the origin — and the
    // origin must never have seen it: exactly one connection accepted.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_shed_endpoint_inflight"));
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    try std.testing.expect(std.mem.startsWith(u8, bed.client2.response(), "HTTP/1.1 503"));
    // The pool never ran out — that is a different rung with a different
    // fix, and confusing the two is what the separate counter prevents.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_upstream_slots"));
}

/// The `X-Forwarded-For` line the origin received, or null when none
/// reached it. Reads the forwarded head the origin actually parsed, so a
/// header suppressed by the render is genuinely absent rather than merely
/// unasserted.
fn forwardedForSeenByOrigin(bed: *const Http1Bed) !?[]const u8 {
    try std.testing.expect(bed.origin.conns[0].request_complete);
    var storage: parser.HeaderStorage = undefined;
    const head = try forwardedRequest(bed, &storage);
    var seen: ?[]const u8 = null;
    for (head.headers) |header| {
        if (header.tag != .x_forwarded_for) continue;
        // Exactly one must reach the origin: a second would let the
        // backend pick whichever it read first and disagree with the
        // next hop about who the client is.
        try std.testing.expect(seen == null);
        seen = header.value;
    }
    return seen;
}

test "l7: forwarded replace states the observed peer and discards a forged chain" {
    // The edge case, in both senses. An inbound chain is client-controlled
    // here, so honoring any part of it would let the caller choose the
    // address every downstream allowlist and audit log then believes.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 40,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        .forwarded = .replace,
    });
    defer bed.tearDown();

    try bed.exchange(
        "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1.2.3.4, 9.9.9.9\r\n" ++
            "Connection: close\r\n\r\n",
    );
    try bed.expectDrained();

    // The simulator's clients dial from loopback; the port is
    // deliberately absent from the value.
    const seen = (try forwardedForSeenByOrigin(&bed)).?;
    try std.testing.expectEqualStrings("127.0.0.1", seen);
}

test "l7: forwarded append extends the inbound chain in order" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 41,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        .forwarded = .append,
    });
    defer bed.tearDown();

    try bed.exchange(
        "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1.2.3.4, 9.9.9.9\r\n" ++
            "Connection: close\r\n\r\n",
    );
    try bed.expectDrained();

    const seen = (try forwardedForSeenByOrigin(&bed)).?;
    try std.testing.expectEqualStrings("1.2.3.4, 9.9.9.9, 127.0.0.1", seen);
}

test "l7: repeated inbound X-Forwarded-For headers join in order" {
    // RFC 9110 makes repeated field lines equivalent to one comma-joined
    // value. Carrying only the first would silently drop hops, and the
    // origin would read a chain that is short by however many it lost.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 42,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        .forwarded = .append,
    });
    defer bed.tearDown();

    try bed.exchange(
        "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1.1.1.1\r\n" ++
            "X-Forwarded-For: 2.2.2.2\r\nConnection: close\r\n\r\n",
    );
    try bed.expectDrained();

    const seen = (try forwardedForSeenByOrigin(&bed)).?;
    try std.testing.expectEqualStrings("1.1.1.1, 2.2.2.2, 127.0.0.1", seen);
}

test "l7: an oversize inbound chain fails safe to the observed peer, and is counted" {
    // A chain is client-supplied and the protocol bounds it nowhere, so it
    // is a place a caller could otherwise decide how much of this proxy's
    // head buffer their request occupies. Past the bound the chain is
    // dropped whole rather than truncated: a truncated chain looks
    // complete to the origin and is not, which is worse than saying less.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 43,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        .forwarded = .append,
        .socket_buffer_bytes = constants.head_buffer_bytes_default,
    });
    defer bed.tearDown();

    // One address repeated past `forwarded_chain_bytes_max`.
    const hop = "10.0.0.1, ";
    const hops = @divFloor(constants.forwarded_chain_bytes_max, hop.len) + 2;
    var request: [constants.head_buffer_bytes_default]u8 = undefined;
    var writer = std.Io.Writer.fixed(&request);
    try writer.writeAll("GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: ");
    for (0..hops) |_| try writer.writeAll(hop);
    try writer.writeAll("10.0.0.2\r\nConnection: close\r\n\r\n");
    try bed.exchange(writer.buffered());
    try bed.expectDrained();

    const seen = (try forwardedForSeenByOrigin(&bed)).?;
    try std.testing.expectEqualStrings("127.0.0.1", seen);
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("forwarded_chain_dropped"),
    );
}

test "l7: without a forwarded block the header travels untouched" {
    // The default must stay bit-for-bit what it was before this existed:
    // zoxy neither adds nor strips, and a client-supplied value reaches
    // the origin exactly as sent — including a forged one, which is the
    // operator's call to make by configuring a mode.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 44,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    });
    defer bed.tearDown();

    try bed.exchange(
        "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 1.2.3.4\r\n" ++
            "Connection: close\r\n\r\n",
    );
    try bed.expectDrained();

    const seen = (try forwardedForSeenByOrigin(&bed)).?;
    try std.testing.expectEqualStrings("1.2.3.4", seen);
    try std.testing.expectEqual(
        @as(u64, 0),
        bed.server.counters.get("forwarded_chain_dropped"),
    );
}

test "l7: a client that sent no chain gets a line naming only itself" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 45,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        .forwarded = .append,
    });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    try bed.expectDrained();

    // No stray separator: `append` with nothing to append must not emit
    // a leading comma the origin would read as an empty first hop.
    const seen = (try forwardedForSeenByOrigin(&bed)).?;
    try std.testing.expectEqualStrings("127.0.0.1", seen);
}

test "l7: a terminated listener proxies an HTTPS request end to end" {
    // The whole L7-over-TLS promise: a real zssl client sends an HTTP
    // request inside a TLS session, an origin that knows nothing about
    // TLS answers it, and the response comes back encrypted. The head is
    // parsed out of decrypted bytes and the response is encrypted on its
    // way out — both directions cross the transform.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 51,
        .tls = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("tls_handshakes_completed"),
    );
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_relay_failed"));
    // The origin saw a plain HTTP request and its answer reached the
    // client through the record layer, byte for byte.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        client.app_received[0..client.app_received_len],
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try bed.expectDrained();
}

/// Winds a TLS scenario down once its client is done: drains the server
/// and stops the origin, so the loop reaches idle instead of sitting on
/// armed accepts. The plaintext `HttpClient` does this itself; the TLS
/// client is not one of them.
const TlsWindDown = struct {
    bed: *Http1Bed,

    fn onEnd(context: ?*anyopaque) void {
        const self: *TlsWindDown = @ptrCast(@alignCast(context.?));
        self.bed.server.beginDrain();
        self.bed.origin.stopListening();
    }

    /// Attach after `start`: no callback can run before the loop does.
    fn attach(self: *TlsWindDown, client: *TlsClient) void {
        client.on_end = onEnd;
        client.on_end_context = self;
    }
};

test "l7: a completed handshake issues its session tickets" {
    // The ticket flight follows Finished so it can ACK the client's
    // handshake and release a first request held by Nagle (§4).
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 53,
        .tls = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("tls_handshakes_completed"),
    );
    try std.testing.expectEqual(
        @as(u64, constants.tls_tickets_per_handshake),
        bed.server.counters.get("tls_tickets_issued"),
    );
    // Nothing resumed: this client offered no ticket, so a count here
    // would mean the counter fires on something other than resumption.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_resumed"));
    // And the flight cost the exchange nothing — the request still got
    // its answer, which is what says the tickets went out *around* the
    // hand-over rather than in place of it.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        client.app_received[0..client.app_received_len],
    );
    try bed.expectDrained();
}

test "l7: ALPN — a client offering h2 and http/1.1 is answered http/1.1 (#271)" {
    // `h2` first, as browsers and curl order it. The listener speaks
    // HTTP/1.1 alone, so the server's preference has exactly one name to
    // offer and the client's order cannot change the answer.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 56,
        .tls = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
        .alpn = &.{ "h2", "http/1.1" },
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expectEqualStrings("http/1.1", client.alpnSelected().?);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_handshakes_completed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_alpn_refused"));
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        client.app_received[0..client.app_received_len],
    );
    try bed.expectDrained();
}

test "l7: ALPN — a client offering only h2 is refused with the alert, not served HTTP/1.1 (#271)" {
    // The gap #271 closes. Before it, this client was handed an HTTP/1.1
    // session it never asked for and would have spoken h2 into a parser
    // that cannot read it; now it is told no in the handshake, which is
    // RFC 7301 §3.2's MUST and the only answer it can act on.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 57,
        .tls = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n",
        .alpn = &.{"h2"},
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    // The alert itself reached the client — the refusal was said, not
    // merely acted on by a teardown the client would read as a reset.
    try std.testing.expect(client.refusedForAlpn());
    try std.testing.expect(!client.handshake_done);
    try std.testing.expectEqual(@as(u32, 0), client.app_received_len);
    // Counted as what it is. Not a failure: the handshake was refused on
    // the listener's terms, and `tls_handshake_failed` stays the counter
    // an operator reads for clients that could not get through.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_alpn_refused"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_handshake_failed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_handshakes_completed"));
    // And nothing reached the origin: a refused session has no exchange.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

/// Starts a second, resuming connection when the first one ends, and
/// winds the scenario down when *that* one does. Two connections have to
/// share a loop run — see the test — and this is the seam that lets the
/// second begin only once the first has a ticket to hand it.
const TlsResumeAfter = struct {
    bed: *Http1Bed,
    first: *TlsClient,
    second: *TlsClient,
    wind_down: *TlsWindDown,

    const request = "GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";

    fn onFirstEnd(context: ?*anyopaque) void {
        const self: *TlsResumeAfter = @ptrCast(@alignCast(context.?));
        self.second.start(&self.bed.sim_io, Http1Bed.bindAddress(), .{
            .host_name = fixture_host_name,
            .app_data = request,
            // Different seeds: a resumed handshake still runs its own
            // ephemeral key exchange (psk_dhe_ke), so reusing the first
            // session's would prove less than it appears to.
            .key_exchange_seed = @splat(0x71),
            .random = @splat(0x73),
            .resume_with = &self.first.ticket,
        }) catch unreachable; // Seeded keypairs; the inputs are ours.
        self.wind_down.attach(self.second);
    }

    fn attach(self: *TlsResumeAfter, client: *TlsClient) void {
        client.on_end = onFirstEnd;
        client.on_end_context = self;
    }
};

test "l7: a ticket issued by one session resumes the next" {
    // The round trip the whole feature is: a ticket zoxy sealed, handed
    // to a client, offered back on a fresh connection, and opened by the
    // key that sealed it. Nothing short of two handshakes proves it —
    // the seal and open are unit-tested against each other, but only
    // this says the ticket survives the wire, the client's storage, and
    // zssl's pre_shared_key extension in between.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 54,
        .tls = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var first: TlsClient = undefined;
    var second: TlsClient = undefined;
    var wind_down: TlsWindDown = .{ .bed = &bed };
    // Both connections in one loop run: the server reaches idle between
    // them with its accepts armed and nothing inbound, which the
    // simulator calls a deadlock — correctly, since from inside the loop
    // it is one. So the second connection is started by the first one
    // ending, the same seam the wind-down uses.
    var resumer: TlsResumeAfter = .{
        .bed = &bed,
        .first = &first,
        .second = &second,
        .wind_down = &wind_down,
    };
    try first.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = TlsResumeAfter.request,
    });
    resumer.attach(&first);
    try bed.sim_io.run();

    try std.testing.expect(first.ticket_captured);

    // Two sessions, the second resumed — and the response still correct,
    // because a resumption that broke the stream would be worse than no
    // resumption at all.
    try std.testing.expectEqual(
        @as(u64, 2),
        bed.server.counters.get("tls_handshakes_completed"),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_resumed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_handshake_failed"));
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        second.app_received[0..second.app_received_len],
    );
    try bed.expectDrained();
}

test "l7: close_notify between requests writes no access-log line" {
    // A terminated keep-alive connection ends the way TLS says to: the
    // client answers its last response with a close_notify, and the alert
    // arrives on a connection that is idle between requests.
    //
    // The plaintext path has an EOF here too, and writes nothing for it —
    // an access-log line is a claim that a request was *made*, and nobody
    // made one. Getting this wrong is invisible from inside: the phantom
    // line is well-formed, it is merely about nothing, so it shows up as
    // an `aborted` exchange with no method, no path and no bytes. The
    // arithmetic below is the only thing that sees it.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 52,
        .tls = true,
        .access_log = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        // No `Connection: close`: the connection has to still be *open*
        // and waiting for a next request when the alert lands, which is
        // the whole state under test.
        .app_data = "GET /x HTTP/1.1\r\nHost: o\r\n\r\n",
        // The alert waits for the response, and what makes one whole is
        // its framing, not its size. The echo rule happens to fire here —
        // this response is longer than its request — but only by accident
        // of these two literals, and the state under test is precisely
        // the connection being idle *after* a complete exchange.
        .exchange_end = .http_response,
        .close_after_echo = true,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    // One request was made, so one line is owed — and exactly one.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("access_log_lines"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("access_log_dropped"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("completed"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_relay_failed"));
    try bed.expectDrained();
}

test "l7: a terminated head that fits with a body that does not is 413, not 431" {
    // The one L7 state only termination can reach. A plaintext read
    // cannot deliver more than the head buffer holds, but one TLS record
    // decrypts up to 16 KiB at once — so a client that sends its head and
    // a large payload in a single record overruns the buffer with bytes
    // that are *body*, not headers.
    //
    // Which answer is honest depends on what those bytes were, so the
    // parser is asked: telling a client its headers are too large when
    // its body is sends it chasing the wrong thing.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 52,
        .tls = true,
        // The floor. Also the case the head limit had to stop conflating
        // with the engine's own: this is *below* the decrypt floor, so a
        // buffer-length capacity would have admitted 32 KiB of head here.
        .head_buffer_bytes = constants.head_buffer_bytes_min,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // A valid, small head followed by a body that will not fit — one
    // write, so the proxy decrypts both out of the same record.
    const head = "POST /x HTTP/1.1\r\nHost: o\r\nContent-Length: 4000\r\n\r\n";
    var request: [4096]u8 = undefined;
    @memcpy(request[0..head.len], head);
    @memset(request[head.len..], 'a');

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = &request,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_body_too_large"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_headers_too_large"));
    // The client is told in terms it can act on: 413, decrypted.
    try std.testing.expect(std.mem.startsWith(
        u8,
        client.app_received[0..client.app_received_len],
        "HTTP/1.1 413 Content Too Large\r\n",
    ));
    try bed.expectDrained();
}

test "l7: a terminated listener honours the configured head limit" {
    // What the fix above is really about. The engine's plaintext buffer
    // is wider than the configured head so a record's decrypt always
    // lands; before this, that width *was* the limit, so an operator who
    // set 1 KiB to bound what this proxy accepts silently got 32 KiB.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 53,
        .tls = true,
        .head_buffer_bytes = constants.head_buffer_bytes_min,
    });
    defer bed.tearDown();

    // A header section comfortably over the 1 KiB limit and comfortably
    // under the engine's 32 KiB buffer — the window the bug lived in.
    const filler = "X-Pad: " ++ repeat("p", 2000) ++ "\r\n";
    const request = "GET /x HTTP/1.1\r\nHost: o\r\n" ++ filler ++ "\r\n";

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = request,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("l7_headers_too_large"),
    );
    try std.testing.expect(std.mem.startsWith(
        u8,
        client.app_received[0..client.app_received_len],
        "HTTP/1.1 431 ",
    ));
    try bed.expectDrained();
}

test "l7: a refused endpoint is retried onto another and the client sees the origin" {
    // #181's motivating case, end to end: one endpoint of a cluster
    // refuses while another is healthy. Without a retry every request
    // the pick sends to the refusing one is a 502, and with health
    // checks off — the default — that lasts forever rather than for a
    // detection window.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 190,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        // Strict rotation puts the refusing endpoint first, so the retry
        // is the only path to the origin rather than a coin flip.
        .pick = .rr,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    // The origin's own answer, not a gateway error: the client cannot
    // tell that its request took two dials, which is the whole point.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_connect_failed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
    // The recovery must be visible as a recovery. Without the retry
    // counter an operator sees `upstream_connect_failed` climbing while
    // requests succeed, and reads it as an outage.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_gateway"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_retries_exhausted"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "l7: a retry inside its cluster's budget takes a permit and gives it back (#393)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 393,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        .retry_budget = 1,
        .pick = .rr,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_retry_budget_exhausted"));
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    // The permit went back when the retry's dial was delivered, not when
    // the exchange ended — and `expectDrained` holds every one returned.
    try std.testing.expectEqual(@as(u16, 0), bed.server.retry_dials[0]);
    try bed.expectDrained();
}

test "l7: a retry that finds its cluster's budget spent is answered 502 (#393)" {
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 394,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        .retry_budget = 1,
        .pick = .rr,
    });
    defer bed.tearDown();

    // Another request's retry stands in for the budget's one permit,
    // which a single client cannot occupy on its own.
    bed.server.retry_dials[0] = 1;
    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
    bed.server.retry_dials[0] = 0;

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 502 "));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retry_budget_exhausted"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_retried"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a retry runs out of endpoints before its budget and answers 502" {
    // Both endpoints refuse and the budget still has a try left, so it
    // is the *endpoint set* that ends the request, not the count. That
    // is the exhaustion rung, and it answers 502 rather than a shed 503:
    // the origins were reachable enough to say no, which is a different
    // sentence from "all of them are full".
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 191,
        .refusing_endpoint_first = true,
        .origin_listens = false,
        .retries = 2,
        .pick = .rr,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    // Two dials, one retry between them, and no third: the exclusion
    // set emptied the cluster before the budget's second retry was
    // reached, so the request stopped without dialing anything twice.
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("upstream_connect_failed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retries_exhausted"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_endpoint_inflight"));
    try bed.expectDrained();
}

test "l7: our own dial exhaustion is not retried onto another endpoint" {
    // The split that makes the retry safe (#181): a refused or
    // unreachable dial is the *origin's* verdict, while kernel pressure
    // is ours. Another dial would meet the same wall, and §8 says shed
    // rather than spend more of a resource we have already run out of.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 192,
        .refusing_endpoint_first = true,
        .retries = 2,
        .pick = .rr,
    });
    defer bed.tearDown();

    bed.sim_io.failNextDial(&.{ .ip = Http1Bed.refusingEndpointAddress() }, .address_unavailable);

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    // The healthy origin sat there untried, and that is correct: the
    // dial never reached the network to have an opinion about it.
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_connect_failed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("kernel_pressure_connect"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_retried"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try bed.expectDrained();
}

test "l7: a dial that times out does not retry, because it spent the budget" {
    // The retry chain carries one connect deadline rather than arming a
    // fresh one per try, so the worst-case dial wait stays `connect_ms`
    // however many endpoints a request walks. A timed-out dial has
    // therefore already spent the budget a retry would run under, and
    // the §8 answer is the 504 the deadline decided — not a second dial
    // the client would wait through all over again.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 193,
        .refusing_endpoint_first = true,
        .retries = 2,
        .pick = .rr,
    });
    defer bed.tearDown();

    bed.sim_io.blackHole(&.{ .ip = Http1Bed.refusingEndpointAddress() });

    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\n\r\n");
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqualStrings(
        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    // One budget, not one per endpoint: three tries at a fresh deadline
    // each would have kept the client waiting three times as long.
    try std.testing.expect(elapsed_ms < 2 * Http1Bed.connect_timeout_ms);
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_retried"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
    try bed.expectDrained();
}

test "l7: an allowed upgrade becomes a tunnel and relays both ways" {
    // #180 end to end: the handshake reaches the origin, its 101 reaches
    // the client, and the connection then carries opaque bytes in both
    // directions — the L4 relay of §6 entered from an L7 exchange.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 200,
        .origin_response = "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        .upgrades = .{ .websocket = true },
        .tunnels = 2,
    });
    defer bed.tearDown();

    try bed.exchange("GET /ws HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");

    // The client sees the origin's own 101, with the participating pair
    // intact: stripping either would leave it told it succeeded without
    // being told to what.
    try std.testing.expect(std.mem.startsWith(
        u8,
        bed.client.response(),
        "HTTP/1.1 101 Switching Protocols\r\n",
    ));
    try std.testing.expect(std.mem.indexOf(u8, bed.client.response(), "Upgrade: websocket") != null);
    try std.testing.expect(std.mem.indexOf(u8, bed.client.response(), "Connection: upgrade") != null);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tunnels_established"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_tunnels"));
    try bed.expectDrained();
}

test "l7: an upgrade this listener does not allow keeps its 501" {
    // The default, and what every config predating #180 keeps getting.
    // Refused here rather than at an origin that never saw a handshake.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 201,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("GET /ws HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(
        u8,
        bed.client.response(),
        "HTTP/1.1 501 Not Implemented\r\n",
    ));
    // No origin was contacted: the refusal is this proxy's own.
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_not_implemented"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tunnels_established"));
    try bed.expectDrained();
}

test "l7: a token the allowlist does not name is refused by name" {
    // `h2c` is the sharp case: tunnelling it would carry HTTP/2 to an
    // origin this proxy cannot parse, past every rule the config
    // expresses — and after 101 no rule of ours applies to another byte.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 202,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .upgrades = .{ .websocket = true },
        .tunnels = 2,
    });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: h2c\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(
        u8,
        bed.client.response(),
        "HTTP/1.1 501 Not Implemented\r\n",
    ));
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    // The pool is untouched: a token refused at the gate claims nothing.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_tunnels"));
    try bed.expectDrained();
}

test "l7: an upgrade with no tunnel capacity is shed before the handshake" {
    // The §8 rung, and the ordering is the rung: refused up front, so no
    // origin connection is spent to produce a worse answer later.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 203,
        .origin_response = "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        .upgrades = .{ .websocket = true },
        .tunnels = 1,
    });
    defer bed.tearDown();

    // The first upgrade takes the only tunnel and holds it for the rest
    // of the run; the second arrives once it is held and finds the pool
    // empty, which is the whole point — a tunnel does not give its buffer
    // back at the end of an exchange, because it has no end of exchange.
    bed.client.drain_on_finish = false;
    bed.client2.send_delay_ms = 100;
    bed.client2.request = "GET /ws HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n";
    bed.client2.start(&bed.sim_io, &bed.server, Http1Bed.bindAddress());
    try bed.exchange("GET /ws HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tunnels_established"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_shed_tunnels"));
    try std.testing.expect(std.mem.startsWith(
        u8,
        bed.client2.response(),
        "HTTP/1.1 503 Service Unavailable\r\n",
    ));
}

test "l7: an origin that declines an upgrade gives the tunnel back" {
    // Answering an `Upgrade` with an ordinary response is legal and
    // common — an origin that does not speak WebSocket just serves the
    // request. The claim taken at the gate has to come back at that
    // moment, not at teardown: this connection is kept, and a claim left
    // held would pin a pool slot nothing is using for as long as the
    // client stays. `tunnels: 1` is what makes the leak visible — the
    // second upgrade can only be served if the first gave its slot back.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 204,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .upgrades = .{ .websocket = true },
        .tunnels = 1,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /ws HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /ws HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");

    // Both requests were served by the origin, and neither was shed: the
    // second proves the first released its claim, since one tunnel is all
    // the pool has. A leak here would answer the second with a 503.
    try std.testing.expectEqual(@as(u32, 2), bed.origin.requests_served);
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_tunnels"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tunnels_established"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "l7: a drain with no deadline still ends, because tunnels are cut" {
    // The trap #180 had to answer (§8). `drain_deadline_ms: 0` means
    // "wait for the last connection", and a tunnel has no message
    // boundary to be the last thing it does — so without this bound one
    // idle session holds the process open until the supervisor's SIGKILL,
    // turning a millisecond drain into every rolling restart waiting out
    // TimeoutStopSec. Not an invariant breach, which is why it needed
    // stating: a zero deadline always said the supervisor owns the upper
    // bound, and it still does for every other connection.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 205,
        .origin_response = "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        .upgrades = .{ .websocket = true },
        .tunnels = 1,
        .drain_deadline_ms = 0,
    });
    defer bed.tearDown();

    // The tunnel is established and then simply sits there, exactly as an
    // idle WebSocket does; the drain arrives with it live.
    bed.client.drain_on_finish = false;
    bed.armDrainTimer(50);
    try bed.exchange("GET /ws HTTP/1.1\r\nHost: o\r\n" ++
        "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tunnels_established"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tunnels_drained"));
    // The line the drain's own counter cannot say: the loop actually
    // stopped, with every pool given back (§9's leak invariant).
    try std.testing.expect(bed.server.isIdle());
    try bed.expectDrained();
}

test "l7: a 100 Continue reaches the client and the exchange goes on" {
    // The `curl -d @file` case (#232). curl sends `Expect: 100-continue`
    // for any body over 1 KiB and nginx honours it, so before this the
    // client got `100 Continue` followed by a close — the body had not
    // been pumped, so nothing could park and nothing could keep.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 300,
        .origin_response = "HTTP/1.1 100 Continue\r\n\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    try bed.exchange("POST /upload HTTP/1.1\r\nHost: o\r\n" ++
        "Expect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody");

    // Both, in order: the interim the client was waiting for, then the
    // answer. An interim is relayed rather than absorbed because a `100`
    // a client never sees is the whole point of `Expect` withheld.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 100 Continue\r\n\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_interim_forwarded"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_interim_overrun"));
    try bed.expectDrained();
}

test "l7: a 103 does not settle the exchange, so no answer is left unread" {
    // The sharper half of #232. With the body already sent,
    // `request_leg == .done` and the origin's keep-alive verdict is
    // honoured — so the interim was rendered as the answer and the
    // upstream parked with the *real* response still unread in its
    // socket. The next checkout would read it as its own: one client's
    // answer delivered to another.
    //
    // Two requests over one connection is what makes that visible. If
    // the 103 settled the first exchange, the second would be served the
    // first's leftover `200` — here both must get their own.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 301,
        .origin_response = "HTTP/1.1 103 Early Hints\r\n" ++
            "Link: </s.css>; rel=preload\r\n\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /second HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /first HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" ++
            "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    // Two exchanges, two answers, two interims — and the origin served
    // both requests rather than one of them reading the other's reply.
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_responses"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_interim_forwarded"));
    try std.testing.expectEqual(@as(u32, 2), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a deadline that expires while an interim is on its way to the client still answers (#509)" {
    // The request's own deadline can fire while a `100 Continue` is being
    // written to the client: nothing is committed as the response yet, so
    // the exchange is still answerable and the verdict goes pending. The
    // interim's write then completes with it pending, and must settle it
    // rather than carry on as though no verdict were owed — an assertion
    // that failed on zev's simulator, whose delays land a deadline inside
    // a client write (the sweep's seed 5058). Across seeds, so some land
    // the deadline before the interim, some inside its write, some after.
    var interim_first: u32 = 0;
    var seed: u64 = 1;
    while (seed <= 64) : (seed += 1) {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = seed,
            .origin_response = "HTTP/1.1 100 Continue\r\n\r\n",
            .request_timeout_ms = @intCast(2 + seed % 4),
            .delay_ns_max = 4 * std.time.ns_per_ms,
        });
        defer bed.tearDown();

        try bed.exchange("POST /upload HTTP/1.1\r\nHost: o\r\n" ++
            "Expect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody");

        // Whenever the deadline landed, the client's last word is the 504,
        // after the interim when that got out first.
        const response = bed.client.response();
        try std.testing.expect(std.mem.indexOf(u8, response, "HTTP/1.1 504 Gateway Timeout\r\n") != null);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
        if (std.mem.startsWith(u8, response, "HTTP/1.1 100 Continue\r\n\r\n")) interim_first += 1;
        try bed.expectDrained();
    }
    // The race needs the interim out before the verdict: some seeds have it.
    try std.testing.expect(interim_first >= 1);
}

test "h2c: a deadline that expires while an interim waits for room in the session still answers" {
    // On HTTP/1.1 the interim's write is an op of the stream's, so a
    // verdict the deadline forces waits for it (#509). A multiplexed
    // stream's interim waits in its session with no op armed. Here stream
    // 1's 60 KB answer, to a client that reads nothing yet, has filled the
    // outbox when stream 3 opens. Stream 3's origin answers its head with
    // `100 Continue` and reads no more of the body, so the body pump is
    // still armed when the deadline forces the upstream. The 504 must
    // wait for the interim, and follow it once the client reads again.
    var seed: u64 = 1;
    while (seed <= 16) : (seed += 1) {
        var options = h2BedOptions(seed);
        options.origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 60000\r\n\r\n" ++ repeat("x", 60000);
        options.origin_interim_before_body = true;
        options.request_timeout_ms = 20;
        options.delay_ns_max = std.time.ns_per_ms;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();
        bed.client.reads = false;
        bed.client.reads_after_ms = 100;

        var wire: H2Wire = .{};
        // Windows wide enough that stream 1's answer is bounded by the
        // outbox, not by flow control (RFC 9113 §6.9.2).
        wire.preface(&.{.{ 0x4, 0x7fff_ffff }});
        wire.windowUpdate(0, 0x7fff_0000);
        wire.get(1, "GET", "/large");
        var later: H2Wire = .{};
        later.headers(3, &.{
            .{ ":method", "POST" },        .{ ":scheme", "http" },
            .{ ":path", "/upload" },       .{ ":authority", "o" },
            .{ "expect", "100-continue" }, .{ "content-length", "8192" },
        }, false);
        later.data(3, &(@as([8192]u8, @splat('b'))), true);
        bed.client.later_request = later.written();
        bed.client.later_after_ms = 5;
        try bed.exchange(wire.written());

        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_gateway_timeout"));
        var frames: [64]H2Frame = undefined;
        const count = try h2Frames(bed.client.response(), &frames);
        // Stream 3 heard two heads, the interim and then the 504.
        var heads: u32 = 0;
        for (frames[0..count]) |one| {
            if (one.stream == 3 and one.frame_type == 0x1) heads += 1;
        }
        try std.testing.expectEqual(@as(u32, 2), heads);
        var storage: [2]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 2), answers.len);
        try std.testing.expectEqual(@as(u16, 504), answers[1].status);
        try bed.expectDrained();
    }
}

test "l7: an origin that only ever sends interims is cut at the bound" {
    // Neither nginx nor HAProxy bounds this; zoxy must, because an
    // unbounded loop on the one thread is what §1 rules out (#232). The
    // overrun is counted apart from a malformed head: nothing was
    // malformed, the bound is what ran out.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 302,
        .origin_response = repeat("HTTP/1.1 103 Early Hints\r\n\r\n", 12),
    });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(
        @as(u64, constants.interim_responses_max),
        bed.server.counters.get("l7_interim_forwarded"),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_interim_overrun"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_bad_gateway"));
    try bed.expectDrained();
}

test "l7: a 101 nobody asked for fails the exchange" {
    // `101` is a protocol switch, not a continuation, so it cannot be
    // relayed as interim — carrying on to read the next head would meet
    // bytes that are no longer HTTP. An origin sending one to a request
    // that carried no `Upgrade` is doing something it was not invited to
    // (#232, #180).
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 303,
        .origin_response = "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    });
    defer bed.tearDown();

    try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_interim_forwarded"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tunnels_established"));
    try bed.expectDrained();
}

test "l7: an interim spends the free replay — the origin already spoke" {
    // The §7 replay is for a *stale* checkout: a parked connection the
    // origin closed while nobody was looking, where nothing reached an
    // application. An interim proves the opposite — the origin answered,
    // and this proxy already relayed that answer to the client (#232).
    //
    // `replayEligible`'s "a response byte arrived" test reads
    // `upstream.head_len`, which `forwardInterim` compacts back to zero,
    // so without an explicit check the guard is blind exactly here and
    // the request would be re-sent to a second origin after the first had
    // begun processing it.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 304,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        // The first request parks a reusable upstream; the second checks
        // it out, gets an interim, and loses the origin on it.
        .origin_interim_then_close_after_served = 1,
    });
    defer bed.tearDown();

    bed.client.next = &bed.client2;
    bed.client2.request = "GET /b HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    // The reuse happened and the interim reached the second client —
    // and then the exchange failed honestly instead of being replayed.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_reused"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_interim_forwarded"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_replayed"));
    // One origin connection per client: the request was never sent twice.
    try std.testing.expectEqual(@as(u32, 1), bed.origin.accepted_count);
    try bed.expectDrained();
}

test "l7: a partial head is reaped at the head budget, not the idle window" {
    // #235's whole point. One number used to serve both, and the one an
    // operator tunes is the keep-alive window — its cost is the visible
    // one — so the slowloris budget silently inherited it. Here the two
    // are an order of magnitude apart, and the connection that goes quiet
    // *mid-head* must meet the tighter of them.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 310,
        .head_timeout_ms = 100,
    });
    defer bed.tearDown();

    // A head that never finishes: the client sends a request line and a
    // header, then nothing — no blank line, so the parse never completes.
    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /slow HTTP/1.1\r\nHost: o\r\n");
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

    // Reaped on the head budget. The idle window is 1000 ms, so anything
    // near it would mean the split is not in force — which is exactly the
    // state this fix found.
    try std.testing.expect(elapsed_ms >= 100);
    try std.testing.expect(elapsed_ms < 500);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try bed.expectDrained();
}

test "l7: a partial head is reaped at min(head budget, effective idle window)" {
    // #258's second half. The three tests below this one each pin one
    // *shape* of the #235 budget with a hand-written band; this states
    // the rule itself, across the space, and checks the reap instant as
    // an **equality** rather than a bound.
    //
    // The equality is what makes it an oracle rather than a sanity
    // check. `elapsed_ms >= 100 and < 500` — the shape the point tests
    // use — passes just as happily on a budget that fires four times
    // late, and "fires late" is precisely the defect class no counter or
    // transcript can see (§9). Measured rather than hoped for: every
    // case below lands on its predicted millisecond exactly, and does so
    // across four unrelated seed bases, because the deadline is a timer
    // the virtual clock advances *to* rather than past.
    //
    // The rule is `min(head_timeout_ms, idleTimeoutMs())`, and the second
    // term is the awkward one — it divides by `pressure_idle_divisor`
    // under downstream pressure (§8), so which of the pair binds changes
    // with load rather than with config alone. Both orders appear here.
    const Case = struct {
        head_ms: u32,
        pressured: bool,
        /// `min(head_ms, effective idle)`, restated per case rather than
        /// computed: a helper sharing the implementation's arithmetic
        /// would agree with a wrong implementation.
        reaped_at_ms: u64,
    };
    const cases = [_]Case{
        // The budget binds, an order of magnitude under the window.
        .{ .head_ms = 100, .pressured = false, .reaped_at_ms = 100 },
        // Still the budget, but close enough to the window that an
        // off-by-one in which term wins would be invisible at 100.
        .{ .head_ms = 800, .pressured = false, .reaped_at_ms = 800 },
        // Pressure shrinks the window (1000/4) *under* a budget that was
        // legal at rest, so the window binds — the inversion #235 shipped.
        .{ .head_ms = 400, .pressured = true, .reaped_at_ms = 250 },
        // Pressured, but the budget is tighter still: the min must not
        // simply prefer whichever term pressure touched.
        .{ .head_ms = 100, .pressured = true, .reaped_at_ms = 100 },
    };
    comptime assert(Http1Bed.idle_timeout_ms == 1000);
    for (cases, 0..) |case, index| {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = @intCast(320 + index),
            .head_timeout_ms = case.head_ms,
        });
        defer bed.tearDown();
        bed.server.relay_pressure = case.pressured;

        const start_ns = bed.sim_io.nowNs();
        try bed.exchange("GET /slow HTTP/1.1\r\nHost: o\r\n");
        const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

        try std.testing.expectEqual(case.reaped_at_ms, elapsed_ms);
        // *Which* deadline reaped it, which no instant can say on its
        // own: at case 2 the budget and the window are both plausible
        // explanations of 250 ms until this names one (#258).
        try std.testing.expectEqual(
            @as(u64, 1),
            bed.server.counters.get("l7_head_budget_expired"),
        );
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
        try bed.expectDrained();
    }
}

test "l7: silence waits out the idle window, because the budget starts mid-head" {
    // The boundary the whole axis rests on, and the reason it went
    // unreachable for so long (#258). The head budget is installed on the
    // first `Incomplete` — a client *mid-sentence* — not on connect and
    // not on the first byte. A connection that says nothing at all has
    // begun no head, so it is the idle window's to reap, and the sweep's
    // `silent` script therefore never touched the budget however tight
    // the config made it.
    //
    // Stated as a test because it is indistinguishable from a bug: a
    // budget that did start at connect would reap this at 100 ms and
    // look like a tighter, better slowloris defence, while actually
    // capping how long any client may stay connected before speaking.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 324,
        .head_timeout_ms = 100,
    });
    defer bed.tearDown();

    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("");
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

    try std.testing.expectEqual(@as(u64, Http1Bed.idle_timeout_ms), elapsed_ms);
    // And the budget was never installed, so its witness stays silent —
    // the categorical half of the same claim.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_head_budget_expired"));
    // The client's own view, so the claim does not rest on the proxy's
    // account of itself: it was reaped, not answered.
    try std.testing.expectEqual(HttpClient.Outcome.fin, bed.client.outcome);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try bed.expectDrained();
}

test "l7: under pressure the head budget cannot outlive the shrunk idle window" {
    // The head budget is a flat config value; the idle window divides by
    // `pressure_idle_divisor` under downstream pressure (§8). The loader
    // only ever relates the two as *written*, so a budget legal at rest
    // can be the wider of the pair once pressure engages — and narrowing
    // to it would then hand a slowloris a longer window in exactly the
    // load condition the bias exists for. It is a min, not an assignment.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 312,
        // Legal at rest: 400 <= the bed's 1000 ms idle window. Under
        // pressure that window becomes 250 ms, and 400 would widen it.
        .head_timeout_ms = 400,
    });
    defer bed.tearDown();

    bed.server.relay_pressure = true;
    try std.testing.expectEqual(@as(u32, 1000 / 4), bed.server.idleTimeoutMs());

    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /slow HTTP/1.1\r\nHost: o\r\n");
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

    // The pressured window, not the budget. Anything at or past 400 means
    // the first byte widened a deadline it was installed to tighten.
    try std.testing.expect(elapsed_ms >= 250);
    try std.testing.expect(elapsed_ms < 400);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try bed.expectDrained();
}

test "l7: a terminated listener's partial head meets the head budget too" {
    // The budget used to be installed in `onHeadGroupRecv`, which is the
    // plaintext arm alone — a terminated connection reads ciphertext
    // through `armTlsHeadRecv` and reached the parse by another road. So
    // #235 protected exactly the listeners least likely to be facing the
    // internet, and an HTTPS slowloris kept the whole idle window.
    // Installing at the parse rather than at the read covers both arms
    // because both arrive there.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 313,
        .tls = true,
        .head_timeout_ms = 100,
    });
    defer bed.tearDown();

    // A head that never finishes, inside a real TLS session.
    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET /slow HTTP/1.1\r\nHost: o\r\n",
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    const start_ns = bed.sim_io.nowNs();
    try bed.sim_io.run();
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("tls_handshakes_completed"),
    );
    // The head budget, not the 1000 ms idle window. The handshake spends
    // sim time before the first head byte, so the floor is the budget and
    // the ceiling is well short of the window it must not have inherited.
    try std.testing.expect(elapsed_ms >= 100);
    try std.testing.expect(elapsed_ms < 500);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    // And it is *answered*, through the transform, not reset (#247). This
    // arm needed saying separately: a terminated connection reads only
    // through `onTlsHeadRecv`, so the verdict's divert has to be in two
    // places, and the first version of #247 put it in one — which is
    // #235's own defect repeated, the budget wired into the plaintext arm
    // alone. The sweep could not have caught it: `dribbled_head` is drawn
    // on the terminating population by adversary seeds only, and there
    // the lenient oracle reads zero bytes as a legal cut.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_request_timeout"));
    try bed.expectDrained();
}

test "l7: an idle kept connection still gets the whole idle window" {
    // The other half of the split, and the reason it is a split rather
    // than a tightening: between requests a connection is quiet and
    // healthy, and short values there churn the population into
    // reconnects. The head budget must not reach it.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 311,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .head_timeout_ms = 100,
    });
    defer bed.tearDown();

    // One exchange, then the client holds the connection open saying
    // nothing. The turnaround stores the idle window, and no head byte
    // has arrived to replace it with the tighter budget.
    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\n\r\n");
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    // Past the head budget by a wide margin, and bounded above by the
    // idle window it should actually meet: an idle connection is not a
    // slowloris, and treating it as one is the churn the split avoids.
    try std.testing.expect(elapsed_ms > 500);
    try std.testing.expect(elapsed_ms < 2000);
    try bed.expectDrained();
}

test "l7: a declared body over the cap is refused before the origin is dialed" {
    // #236. The length is in the head, so the verdict is knowable before
    // anything is spent on it — the §8 tunnel rung's own reasoning, that
    // admitting first and shedding after would spend an origin connection
    // to produce a worse answer.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 320,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .max_body_bytes = 8,
    });
    defer bed.tearDown();

    try bed.exchange("POST /upload HTTP/1.1\r\nHost: o\r\n" ++
        "Content-Length: 64\r\n\r\n" ++ repeat("x", 64));

    try std.testing.expectEqualStrings(
        "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n" ++ expected_date ++ "Connection: close\r\n\r\n",
        bed.client.response(),
    );
    // No origin was contacted: the refusal is this proxy's own, decided
    // from the head alone.
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_body_over_limit"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_body_cut_mid_stream"));
    try bed.expectDrained();
}

test "l7: a chunked body cannot slip past the cap by announcing no size" {
    // The half that decides whether the cap is protection or theatre: a
    // client that does not want to declare its length simply does not,
    // and any HTTP client can choose chunked. Caught on the scanner's own
    // payload total as it streams — by which point the response leg is
    // armed, so it is a teardown rather than a status (#236).
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 321,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .max_body_bytes = 8,
    });
    defer bed.tearDown();

    // Two 16-byte chunks: the first already passes the 8-byte cap.
    try bed.exchange("POST /upload HTTP/1.1\r\nHost: o\r\n" ++
        "Transfer-Encoding: chunked\r\n\r\n" ++
        "10\r\n" ++ repeat("x", 16) ++ "\r\n" ++
        "10\r\n" ++ repeat("y", 16) ++ "\r\n0\r\n\r\n");

    // Coalesced with its head, so the cap is met before the response leg
    // is armed and the client still earns a status. A body large enough
    // to stream takes the teardown instead — same rung, later verdict.
    try std.testing.expect(std.mem.startsWith(
        u8,
        bed.client.response(),
        "HTTP/1.1 413 Content Too Large\r\n",
    ));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_body_over_limit"));
    // Counted apart from a framing violation: the body was well-formed,
    // it was simply larger than this listener carries.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_request"));
    try bed.expectDrained();
}

test "l7: a body under the cap, and an opted-out listener, are untouched" {
    // The cap must not reach an ordinary request, and `0` must genuinely
    // opt out — a listener fronting an upload endpoint wants its origin's
    // own limit to be the only one.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 322,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .max_body_bytes = 0,
    });
    defer bed.tearDown();

    try bed.exchange("POST /upload HTTP/1.1\r\nHost: o\r\n" ++
        "Content-Length: 64\r\nConnection: close\r\n\r\n" ++ repeat("x", 64));

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_body_over_limit"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_body_cut_mid_stream"));
    try bed.expectDrained();
}

test "l7: a chunked body that outgrows the cap while streaming is cut" {
    // The streaming half of #236, and the one the coalesced test above
    // does *not* reach: a body small enough to arrive with its head is
    // measured before the response leg is armed, so it earns a status. A
    // body larger than the head buffer cannot be — by the time the
    // overrun is visible the response recv is armed, no status can be
    // sent (§7), and the only honest end is a teardown.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 323,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        // Above what arrives coalesced with the head, below the body.
        .max_body_bytes = 10_000,
    });
    defer bed.tearDown();

    // One 24 KiB chunk: far past the 8 KiB head buffer, so most of it
    // reaches the body pump rather than riding in with the head.
    try bed.exchange("POST /upload HTTP/1.1\r\nHost: o\r\n" ++
        "Transfer-Encoding: chunked\r\n\r\n" ++
        "6000\r\n" ++ repeat("z", 24576) ++ "\r\n0\r\n\r\n");

    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_body_cut_mid_stream"));
    // Not the answered rung, and not a framing verdict: the body was
    // well-formed and simply outgrew what this listener carries.
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_body_over_limit"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_bad_request"));
    try bed.expectDrained();
}

test "l7: the request cap announces its close on the last response it serves" {
    // #237. The cap has to bite where the response's persistence is
    // decided, not at the turnaround: §8's rule is that a close is
    // announced rather than silent, so the last request a connection
    // serves must be the one carrying the header that says so. A client
    // that read a reset where a status was due reports an error it cannot
    // attribute.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 330,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .keepalive_requests = 1,
    });
    defer bed.tearDown();

    // The client asks to keep the connection; the cap says this is the
    // one and only request it gets.
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("l7_keepalive_requests_capped"),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "l7: a connection under the cap keeps serving, and 0 is unlimited" {
    // Two requests over one connection with the cap at 2: the first must
    // keep, and the counter must stay still — a cap that fired early
    // would churn the population it exists to bound.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 331,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .keepalive_requests = 2,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /b HTTP/1.1\r\nHost: o\r\n\r\n";
    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\n\r\n");

    // First keeps, second is capped and says so.
    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" ++
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("l7_keepalive_requests_capped"),
    );
    try std.testing.expectEqual(@as(u32, 2), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a client that asked to close is not counted against the cap" {
    // The counter must name the cap's own effect. A connection already
    // closing — because the client asked, or pressure or a drain decided
    // — did not need this rung, and counting it would read as churn the
    // cap caused.
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 332,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .keepalive_requests = 1,
    });
    defer bed.tearDown();

    try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(
        @as(u64, 0),
        bed.server.counters.get("l7_keepalive_requests_capped"),
    );
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_responses"));
    try bed.expectDrained();
}

test "l7: the request cap binds a statically-answered connection too" {
    // The hole review found: the cap first landed only on the proxied
    // response path, so a client whose every request met a filter reject,
    // a 404 or a redirect kept its conn slot indefinitely — the exact
    // population the cap exists to bound, relocated rather than fixed.
    // A static answer holds a slot exactly as firmly as a proxied one.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin" },
        .actions = &[_]filter.Action{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 333,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_filters = &rules,
        .keepalive_requests = 1,
    });
    defer bed.tearDown();

    // A rejected request never reaches an origin, so nothing on the
    // proxied path could have applied the cap to it.
    try bed.exchange("GET /admin HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(
        u8,
        bed.client.response(),
        "HTTP/1.1 403 Forbidden\r\n",
    ));
    // Announced, not silent: the client is told this connection is done.
    try std.testing.expect(std.mem.indexOf(
        u8,
        bed.client.response(),
        "Connection: close",
    ) != null);
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("l7_keepalive_requests_capped"),
    );
    try std.testing.expectEqual(@as(u32, 0), bed.origin.requests_served);
    try bed.expectDrained();
}

test "l7: a static answer to a client that asked to close is not counted either" {
    // The proxied path already held to this — `downstreamKeepAlive` folds
    // the client's ask in before the cap is consulted. The three static
    // sites spelled the four brakes out themselves and put the cap
    // *first*, `and`-ing the rest after, so the counter named the cap for
    // a connection the client had already closed. Same rule, same
    // scenario, the other path.
    const rules = [_]filter.Rule{.{
        .match = .{ .path_prefix = "/admin" },
        .actions = &[_]filter.Action{.{ .reject = 403 }},
    }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 334,
        .request_filters = &rules,
        .keepalive_requests = 1,
    });
    defer bed.tearDown();

    try bed.exchange("GET /admin HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(
        u8,
        bed.client.response(),
        "HTTP/1.1 403 Forbidden\r\n",
    ));
    // The connection still closes — it was always going to. What must not
    // happen is the cap taking credit for it.
    try std.testing.expectEqual(
        @as(u64, 0),
        bed.server.counters.get("l7_keepalive_requests_capped"),
    );
    try bed.expectDrained();
}

test "l7: a redirect discarded for an oversize head counts the cap once" {
    // Two verdicts, one request. `respondRedirect` decides persistence
    // before the render because the close is announced inside it, then the
    // render finds the head does not fit and hands the request to
    // `respond`, which weighs the cap again for the same request. Counted
    // at both, one client's one request read as two capped connections.
    //
    // #234 made the fallback easier to reach, not the bug: a `Location`
    // that fit before now shares the head with a `Date` and a `Server`.
    const rules = [_]filter.Rule{
        .{ .match = .{}, .actions = &.{
            .{ .redirect = .{ .status = 301, .target = .{ .composed = .{ .scheme = .https } } } },
        } },
    };
    const head_buffer_bytes: u32 = 1024;
    const prefix = "GET /";
    // Keep-alive, deliberately: the cap must be the binding reason, which
    // it cannot be for a client that already asked to close.
    const suffix = " HTTP/1.1\r\nHost: o\r\n\r\n";
    var request: [prefix.len + 960 + suffix.len]u8 = undefined;
    @memcpy(request[0..prefix.len], prefix);
    @memset(request[prefix.len..][0..960], 'p');
    @memcpy(request[prefix.len + 960 ..][0..suffix.len], suffix);
    comptime assert(prefix.len + 960 + suffix.len <= head_buffer_bytes);

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 335,
        .request_filters = &rules,
        .head_buffer_bytes = head_buffer_bytes,
        .keepalive_requests = 1,
    });
    defer bed.tearDown();

    try bed.exchange(&request);

    // The 414 is the answer that went out, so the 414 is the answer that
    // counts — exactly once.
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_uri_too_long"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_redirected"));
    try std.testing.expectEqual(
        @as(u64, 1),
        bed.server.counters.get("l7_keepalive_requests_capped"),
    );
    try bed.expectDrained();
}

test "l7: an extension picker reads the request, and a retry asks it again without what it tried (#417)" {
    // The refusing endpoint first, then the origin. The picker's slot 0
    // sends the first dial to the refusal; the retry asks it again, and
    // the endpoint it tried is already out of what it is offered.
    var picker: ScriptedPicker = .{ .choice = .first };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 417,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        .pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) },
    });
    defer bed.tearDown();

    try bed.exchange("GET /tenants/7/reports?x=1 HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqualStrings(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        bed.client.response(),
    );
    try std.testing.expectEqual(@as(u32, 1), picker.binds);
    try std.testing.expectEqual(@as(u32, 2), picker.calls);
    // The second call is the retry's: endpoint 0 refused, so only the
    // origin is left, and the view is the same canonical request.
    try std.testing.expect(picker.retry);
    try std.testing.expectEqualSlices(u16, &.{1}, picker.offered[0..picker.offered_count]);
    try std.testing.expect(picker.had_request);
    try std.testing.expectEqualStrings("/tenants/7/reports", picker.lastPath());
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("upstream_fallback_picks"));
    try bed.expectDrained();
}

test "h2: an HTTP/2 stream's request reaches its cluster's extension picker (#417)" {
    var picker: ScriptedPicker = .{ .choice = .last };
    var options = h2BedOptions(4171);
    options.pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/streams/one");
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(u32, 1), picker.calls);
    try std.testing.expect(picker.had_request);
    try std.testing.expect(!picker.retry);
    try std.testing.expectEqualStrings("/streams/one", picker.lastPath());
    try bed.expectDrained();
}

test "l7: a listener's request policy rejects before any origin attempt, and proceeds into the filters (#417)" {
    var policy: ScriptedPolicy = .{ .reject_prefix = "/tenants/9" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    {
        // A reject is the static page a filter's is, cause and all, and
        // the origin never hears of the request.
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4172,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .request_policies = &selected,
            .proxy_status = true,
        });
        defer bed.tearDown();

        try bed.exchange("POST /tenants/9/reports HTTP/1.1\r\nHost: o\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");

        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 403 "));
        try std.testing.expect(std.mem.indexOf(u8, bed.client.response(), "Proxy-Status: zoxy; error=http_request_denied\r\n") != null);
        try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
        try std.testing.expectEqual(@as(u32, 1), policy.binds);
        try std.testing.expectEqual(@as(u32, 1), policy.rejected);
        // The listener phase runs before routing: no cluster yet.
        try std.testing.expect(!policy.routed);
        try std.testing.expectEqualStrings("/tenants/9/reports", policy.lastPath());
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_rejected"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_filtered"));
        try bed.expectDrained();
    }
    {
        // `proceed` hands the request to the filters as configured: here
        // a filter rejects what the policy let through.
        policy = .{ .reject_prefix = "/tenants/9" };
        const filters = [_]filter.Rule{.{ .match = .{ .path_prefix = "/blocked" }, .actions = &.{.{ .reject = 404 }} }};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4173,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .request_policies = &selected,
            .request_filters = &filters,
        });
        defer bed.tearDown();

        try bed.exchange("GET /blocked HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 404 "));
        try std.testing.expectEqual(@as(u32, 1), policy.evaluated);
        try std.testing.expectEqual(@as(u32, 0), policy.rejected);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_filtered"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_rejected"));
        try bed.expectDrained();
    }
}

test "l7: a retry does not evaluate the listener's request policy again (#417)" {
    var policy: ScriptedPolicy = .{};
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4174,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        .pick = .rr,
        .request_policies = &selected,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
    try std.testing.expectEqual(@as(u32, 1), policy.evaluated);
    try bed.expectDrained();
}

test "h2: a listener's request policy rejects one stream and leaves its sibling (#417)" {
    var policy: ScriptedPolicy = .{ .reject_prefix = "/denied", .status = .too_many_requests };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var options = h2BedOptions(4175);
    options.request_policies = &selected;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/denied/one");
    wire.get(3, "GET", "/allowed");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    try std.testing.expectEqual(@as(u16, 429), (try h2AnswerFor(answers, 1)).status);
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 3)).status);
    try std.testing.expectEqual(@as(u32, 2), policy.evaluated);
    try std.testing.expectEqual(@as(u32, 1), policy.rejected);
    try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_rejected"));
    try bed.expectDrained();
}

test "l7: a route's request policy runs after routing, behind the listener's, and once across a retry (#417)" {
    var outer: ScriptedPolicy = .{};
    var guard: ScriptedPolicy = .{ .reject_prefix = "/api/admin" };
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &outer)};
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &guard)};
    {
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4176,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .route_prefix = "/api",
            .request_policies = &on_listener,
            .route_request_policies = &on_route,
        });
        defer bed.tearDown();

        try bed.exchange("DELETE /api/admin/users HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 403 "));
        try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
        // Both bound once, each at its own site; the listener's ran and
        // proceeded, then the route's — which saw the routed cluster.
        try std.testing.expectEqual(@as(u32, 1), outer.binds);
        try std.testing.expectEqual(@as(u32, 1), guard.binds);
        try std.testing.expectEqual(@as(u32, 1), outer.evaluated);
        try std.testing.expect(!outer.routed);
        try std.testing.expectEqual(@as(u32, 1), guard.rejected);
        try std.testing.expect(guard.routed);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_rejected"));
        try bed.expectDrained();
    }
    {
        guard = .{ .reject_prefix = "/api/admin" };
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4177,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .refusing_endpoint_first = true,
            .retries = 1,
            .pick = .rr,
            .route_request_policies = &on_route,
        });
        defer bed.tearDown();

        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
        try std.testing.expectEqual(@as(u32, 1), guard.evaluated);
        try bed.expectDrained();
    }
}

test "h2: a route policy's reject takes no relay buffer or upstream slot (#417)" {
    // Stream 1 proceeds and takes the one unit of a pool; stream 3 is
    // refused by the route's policy. Were the policy evaluated after the
    // acquire, stream 3 would meet the empty pool and earn its 503 — the
    // 403 is the proof that the refusal comes first.
    const Pool = enum { relay_buffers, upstream_slots };
    inline for (.{ Pool.relay_buffers, Pool.upstream_slots }, 0..) |pool, index| {
        var guard: ScriptedPolicy = .{ .reject_prefix = "/deny" };
        const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &guard)};
        var options = h2BedOptions(4178 + index);
        options.route_request_policies = &on_route;
        switch (pool) {
            .relay_buffers => options.relay_buffers = 1,
            .upstream_slots => options.upstream_slots = 1,
        }
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        wire.get(1, "GET", "/a");
        wire.get(3, "GET", "/deny/b");
        try bed.exchange(wire.written());

        var storage: [4]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 2), answers.len);
        try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 1)).status);
        try std.testing.expectEqual(@as(u16, 403), (try h2AnswerFor(answers, 3)).status);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_rejected"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_relay_buffers"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_upstream_slots"));
        try bed.expectDrained();
    }
}

test "l7: a policy's tag reaches every later view, the later write wins, and a retry keeps it (#433)" {
    // The listener's first policy tags the request and its second reads
    // the tag; the route's policy reads it and overwrites it; the picker
    // reads the overwrite on the first try and again on the retry, which
    // evaluates no policy at all.
    var tagger: ScriptedPolicy = .{ .tag = 7 };
    var reader: ScriptedPolicy = .{};
    var retagger: ScriptedPolicy = .{ .tag = 9 };
    var picker: ScriptedPicker = .{ .choice = .first, .expect_tag = 9 };
    const on_listener = [_]extension.Selection{
        extension.select(runtime.extensions.request_policies, &tagger),
        extension.select(runtime.extensions.request_policies, &reader),
    };
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &retagger)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4330,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        .pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) },
        .route_prefix = "/api",
        .request_policies = &on_listener,
        .route_request_policies = &on_route,
    });
    defer bed.tearDown();

    try bed.exchange("GET /api/reports HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    try std.testing.expectEqual(@as(u64, 0), tagger.seen_tag);
    try std.testing.expectEqual(@as(u64, 7), reader.seen_tag);
    try std.testing.expectEqual(@as(u64, 7), retagger.seen_tag);
    try std.testing.expectEqual(@as(u32, 1), retagger.evaluated);
    // Both picks saw 9 (`expect_tag`); the second was the retry's.
    try std.testing.expectEqual(@as(u32, 2), picker.calls);
    try std.testing.expect(picker.retry);
    try std.testing.expectEqual(@as(u64, 9), picker.tag);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
    try bed.expectDrained();
}

test "l7: the next request on a kept-alive connection arrives untagged (#433)" {
    // The reader runs ahead of the tagger, so it sees each request as it
    // arrived: zero both times, though the first left tagged.
    var reader: ScriptedPolicy = .{ .expect_tag = 0 };
    var tagger: ScriptedPolicy = .{ .tag = 7 };
    var after: ScriptedPolicy = .{ .expect_tag = 7 };
    const on_listener = [_]extension.Selection{
        extension.select(runtime.extensions.request_policies, &reader),
        extension.select(runtime.extensions.request_policies, &tagger),
    };
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &after)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4331,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &on_listener,
        .route_request_policies = &on_route,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /two HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /one HTTP/1.1\r\nHost: o\r\n\r\n");

    try std.testing.expectEqual(@as(u32, 2), reader.evaluated);
    try std.testing.expectEqual(@as(u32, 2), after.evaluated);
    try std.testing.expectEqual(@as(u64, 7), after.seen_tag);
    try std.testing.expectEqual(@as(u32, 2), bed.origin.requests_served);
    try bed.expectDrained();
}

test "h2: each stream's request carries its own tag (#433)" {
    var reader: ScriptedPolicy = .{ .expect_tag = 0 };
    var tagger: ScriptedPolicy = .{ .tag = 7 };
    var picker: ScriptedPicker = .{ .choice = .first, .expect_tag = 7 };
    const on_listener = [_]extension.Selection{
        extension.select(runtime.extensions.request_policies, &reader),
        extension.select(runtime.extensions.request_policies, &tagger),
    };
    var options = h2BedOptions(4332);
    options.request_policies = &on_listener;
    options.pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/one");
    wire.get(3, "GET", "/two");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 1)).status);
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 3)).status);
    try std.testing.expectEqual(@as(u32, 2), reader.evaluated);
    try std.testing.expectEqual(@as(u32, 2), picker.calls);
    try std.testing.expectEqual(@as(u64, 7), picker.tag);
    try bed.expectDrained();
}

test "l7: a request's tag is on its access-log line, and stays on one a later policy rejected (#433)" {
    var tagger: ScriptedPolicy = .{ .tag = 7 };
    var guard: ScriptedPolicy = .{ .reject_prefix = "/deny" };
    const on_listener = [_]extension.Selection{
        extension.select(runtime.extensions.request_policies, &tagger),
        extension.select(runtime.extensions.request_policies, &guard),
    };
    inline for (.{ "/allow", "/deny" }, 0..) |path, index| {
        tagger = .{ .tag = 7 };
        guard = .{ .reject_prefix = "/deny" };
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4333 + index,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .request_policies = &on_listener,
            .access_log = true,
        });
        defer bed.tearDown();

        try bed.exchange("GET " ++ path ++ " HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        const line = try onlyAccessLogLine(&bed);
        try std.testing.expect(std.mem.indexOf(u8, line, ",\"tag\":7,") != null);
        const outcome = if (index == 0) "\"outcome\":\"ok\"" else "\"outcome\":\"rejected\"";
        try std.testing.expect(std.mem.indexOf(u8, line, outcome) != null);
        try bed.expectDrained();
    }
}

test "l7: an untagged request's line has no tag key (#433)" {
    // A policy that proceeds without tagging, so the line is the one a
    // build with no tags — and the stock binary — has always written.
    var policy: ScriptedPolicy = .{};
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4335,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &on_listener,
        .access_log = true,
    });
    defer bed.tearDown();

    try bed.exchange("GET /plain HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"tag\"") == null);
    try std.testing.expectEqual(@as(u32, 1), policy.evaluated);
    try bed.expectDrained();
}

test "l7: a metered policy counts apart at each site it runs at, and a picker at its cluster (#435)" {
    // One instance on the listener and on the route: two sites, two sets
    // of slots. The second request is refused at the listener, so the
    // route never sees it.
    var policy: ScriptedPolicy = .{ .reject_prefix = "/api/deny" };
    var picker: ScriptedPicker = .{ .choice = .first };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4350,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .route_prefix = "/api",
        .request_policies = &selected,
        .route_request_policies = &selected,
        .pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) },
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /api/deny/x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /api/ok HTTP/1.1\r\nHost: o\r\n\r\n");

    const metrics = &bed.server.extension_metrics;
    const on_listener = metrics.listenerPolicies(0)[0];
    try std.testing.expectEqual(@as(u64, 2), on_listener.counter(ScriptedPolicy, .evaluated));
    try std.testing.expectEqual(@as(u64, 1), on_listener.counter(ScriptedPolicy, .rejected));
    try std.testing.expectEqual(@as(u64, "/api/deny/x".len), on_listener.gauge(ScriptedPolicy, .path_bytes));
    const on_route = metrics.routePolicies(0, 0)[0];
    try std.testing.expectEqual(@as(u64, 1), on_route.counter(ScriptedPolicy, .evaluated));
    try std.testing.expectEqual(@as(u64, 0), on_route.counter(ScriptedPolicy, .rejected));
    try std.testing.expectEqual(@as(u64, "/api/ok".len), on_route.gauge(ScriptedPolicy, .path_bytes));
    // The instance's own fields see both sites; the slots keep them apart.
    try std.testing.expectEqual(@as(u32, 3), policy.evaluated);
    const at_cluster = metrics.picker(0);
    try std.testing.expectEqual(@as(u64, 1), at_cluster.counter(ScriptedPicker, .picks));
    try std.testing.expectEqual(@as(u64, 0), at_cluster.counter(ScriptedPicker, .past_end));
    try std.testing.expectEqual(@as(u64, picker.offered_count), at_cluster.gauge(ScriptedPicker, .offered));

    // The scrape's exposition carries each site's series after zoxy's own.
    const buffer = try std.testing.allocator.alloc(u8, bed.server.expositionBytesMax());
    defer std.testing.allocator.free(buffer);
    const text = bed.server.renderExposition(buffer);
    const rows = [_][]const u8{
        "# TYPE zoxy_ext_scripted_policy_evaluated counter\n",
        "\nzoxy_ext_scripted_policy_evaluated{listener=\"127.0.0.1:8080\"} 2\n",
        "\nzoxy_ext_scripted_policy_evaluated{listener=\"127.0.0.1:8080\",route=\"/api\"} 1\n",
        "\nzoxy_ext_scripted_policy_rejected{listener=\"127.0.0.1:8080\"} 1\n",
        "# TYPE zoxy_ext_scripted_policy_path_bytes gauge\n",
        "\nzoxy_ext_scripted_picker_picks{cluster=\"origin\"} 1\n",
    };
    for (rows) |row| try std.testing.expect(std.mem.indexOf(u8, text, row) != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "zoxy_accepted ").? < std.mem.indexOf(u8, text, "zoxy_ext_").?);
    try bed.expectDrained();
}

test "l7: a pick completes with the origin's whole response, its times in order and its tag (#423)" {
    var tagger: ScriptedPolicy = .{ .tag = 7 };
    var picker: ScriptedPicker = .{ .choice = .first };
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &tagger)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4230,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &on_listener,
        .pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) },
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    try std.testing.expectEqual(@as(u32, 1), picker.calls);
    try std.testing.expectEqual(@as(u32, 1), picker.completions);
    const done = picker.last.?;
    try std.testing.expectEqual(extension.Completion.Outcome{ .response = 200 }, done.outcome);
    try std.testing.expectEqual(@as(u16, 0), done.cluster_index);
    try std.testing.expect(!done.retry);
    try std.testing.expectEqual(@as(u64, 7), done.tag);
    try std.testing.expect(done.picked_ns <= done.connected_ns.?);
    try std.testing.expect(done.connected_ns.? <= done.head_ns.?);
    try std.testing.expect(done.head_ns.? <= done.done_ns);
    try bed.expectDrained();
}

test "l7: a failed dial completes before its retry's pick, which completes on its own (#423)" {
    var picker: ScriptedPicker = .{ .choice = .first };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4231,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        .pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) },
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    try std.testing.expectEqual(@as(u32, 2), picker.calls);
    try std.testing.expectEqual(@as(u32, 2), picker.completions);
    const metrics = bed.server.extension_metrics.picker(0);
    try std.testing.expectEqual(@as(u64, 1), metrics.counter(ScriptedPicker, .completed_connect_failed));
    try std.testing.expectEqual(@as(u64, 1), metrics.counter(ScriptedPicker, .completed_response));
    // The last is the retry's: the origin, endpoint 1.
    const done = picker.last.?;
    try std.testing.expect(done.retry);
    try std.testing.expectEqual(@as(u16, 1), done.endpoint_index);
    try bed.expectDrained();
}

test "l7: a mute origin's pick completes as timed out, connected but headless (#423)" {
    var picker: ScriptedPicker = .{ .choice = .first };
    var options: Http1Bed.Options = .{
        .seed = 4232,
        .pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) },
    };
    options.origin_mute = true;
    options.request_timeout_ms = 30;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 504 "));
    try std.testing.expectEqual(@as(u32, 1), picker.completions);
    const done = picker.last.?;
    try std.testing.expectEqual(extension.Completion.Outcome.timed_out, done.outcome);
    try std.testing.expect(done.connected_ns != null);
    try std.testing.expect(done.head_ns == null);
    try bed.expectDrained();
}

test "h2: a pick this proxy cannot dial for completes as shed (#423)" {
    // One upstream slot, two streams: the second picks and finds none.
    var picker: ScriptedPicker = .{ .choice = .first };
    var options = h2BedOptions(4233);
    options.upstream_slots = 1;
    options.pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 1)).status);
    try std.testing.expectEqual(@as(u16, 503), (try h2AnswerFor(answers, 3)).status);
    try std.testing.expectEqual(@as(u32, 2), picker.calls);
    try std.testing.expectEqual(@as(u32, 2), picker.completions);
    // The served stream completed as a response; the other has no series
    // of its own, and every other outcome's stayed at zero.
    const metrics = bed.server.extension_metrics.picker(0);
    try std.testing.expectEqual(@as(u64, 1), metrics.counter(ScriptedPicker, .completed_response));
    try std.testing.expectEqual(@as(u64, 0), metrics.counter(ScriptedPicker, .completed_aborted));
    try std.testing.expectEqual(@as(u64, 0), metrics.counter(ScriptedPicker, .completed_failed));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_shed_upstream_slots"));
    try bed.expectDrained();
}

test "l7: a policy reads the loop clock, the one a picker reads in the same tick (#429)" {
    var policy: ScriptedPolicy = .{};
    var picker: ScriptedPicker = .{ .choice = .first };
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4290,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &on_listener,
        .pick = .{ .extension = extension.select(runtime.extensions.pickers, &picker) },
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    // The policy and the pick run in the one callback the head arrived
    // in, and the loop's clock is per tick.
    try std.testing.expect(policy.seen_now_ns >= 1);
    try std.testing.expectEqual(picker.seen_now_ns, policy.seen_now_ns);
    try bed.expectDrained();
}

test "l7: a policy that proceeded hears a later policy's reject; the rejecting one hears nothing (#429)" {
    var first: ScriptedPolicy = .{ .tag = 5 };
    var guard: ScriptedPolicy = .{ .reject_prefix = "/deny" };
    const on_listener = [_]extension.Selection{
        extension.select(runtime.extensions.request_policies, &first),
        extension.select(runtime.extensions.request_policies, &guard),
    };
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4291,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &on_listener,
    });
    defer bed.tearDown();

    try bed.exchange("GET /deny HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 403 "));
    try std.testing.expectEqual(@as(u32, 1), first.completions);
    try std.testing.expectEqual(@as(u32, 0), guard.completions);
    const done = first.last.?;
    try std.testing.expectEqual(extension.RequestCompletion.Outcome.rejected, done.outcome);
    try std.testing.expectEqual(@as(u16, 403), done.status);
    try std.testing.expectEqual(@as(u64, 5), done.tag);
    try std.testing.expect(done.route_index == null);
    // Refused at the listener phase: routing never ran.
    try std.testing.expect(done.cluster_index == null);
    try bed.expectDrained();
}

test "l7: a served request completes its route's policies and its listener's, routed (#429)" {
    var outer: ScriptedPolicy = .{};
    var inner: ScriptedPolicy = .{};
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &outer)};
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &inner)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4292,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .route_prefix = "/api",
        .request_policies = &on_listener,
        .route_request_policies = &on_route,
    });
    defer bed.tearDown();

    bed.client.second_request = "GET /nowhere HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    try bed.exchange("GET /api/x HTTP/1.1\r\nHost: o\r\n\r\n");

    // The first request was served through both sites; the second found
    // no route, so only the listener's policy had handed it on.
    try std.testing.expectEqual(@as(u32, 2), outer.completions);
    try std.testing.expectEqual(@as(u32, 1), inner.completions);
    const served = inner.last.?;
    try std.testing.expectEqual(extension.RequestCompletion.Outcome.ok, served.outcome);
    try std.testing.expectEqual(@as(u16, 200), served.status);
    try std.testing.expectEqual(@as(?u16, 0), served.route_index);
    try std.testing.expectEqual(@as(?u16, 0), served.cluster_index);
    try std.testing.expect(served.done_ns >= served.started_ns);
    const unrouted = outer.last.?;
    try std.testing.expectEqual(extension.RequestCompletion.Outcome.rejected, unrouted.outcome);
    try std.testing.expectEqual(@as(u16, 404), unrouted.status);
    try std.testing.expect(unrouted.route_index == null);
    try std.testing.expect(unrouted.cluster_index == null);
    const metrics = bed.server.extension_metrics.listenerPolicies(0)[0];
    try std.testing.expectEqual(@as(u64, 2), metrics.counter(ScriptedPolicy, .completed));
    try std.testing.expectEqual(@as(u64, 1), metrics.counter(ScriptedPolicy, .completed_ok));
    try std.testing.expectEqual(@as(u64, 1), metrics.counter(ScriptedPolicy, .completed_refused));
    try bed.expectDrained();
}

test "h2: each stream a policy handed on completes on its own (#429)" {
    var policy: ScriptedPolicy = .{ .reject_prefix = "/denied" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var options = h2BedOptions(4293);
    options.request_policies = &selected;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/denied");
    wire.get(3, "GET", "/a");
    wire.get(5, "GET", "/b");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 3), answers.len);
    try std.testing.expectEqual(@as(u32, 3), policy.evaluated);
    try std.testing.expectEqual(@as(u32, 1), policy.rejected);
    try std.testing.expectEqual(@as(u32, 2), policy.completions);
    try std.testing.expectEqual(extension.RequestCompletion.Outcome.ok, policy.last.?.outcome);
    try bed.expectDrained();
}

test "l7: a policy answers with its own page — its header, its body, a real Date — counted as a reject (#431)" {
    var policy: ScriptedPolicy = .{ .answer_prefix = "/maint", .answer = .maintenance };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4310,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &selected,
        .access_log = true,
    });
    defer bed.tearDown();

    try bed.exchange("GET /maint/x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const response = bed.client.response();
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 503 Service Unavailable\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response, "\r\nRetry-After: 120\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\nback soon\n"));
    // Stamped at startup like zoxy's own pages: never the placeholder.
    try std.testing.expect(std.mem.indexOf(u8, response, "Xxx, 00") == null);
    // The listener sends no Proxy-Status, so the plain variant went out.
    try std.testing.expect(std.mem.indexOf(u8, response, "Proxy-Status") == null);
    try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
    try std.testing.expectEqual(@as(u32, 1), policy.answered);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_rejected"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_responded"));
    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"rejected\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"status\":503") != null);
    try bed.expectDrained();
}

test "l7: a policy's answer carries Proxy-Status where the listener sends it, and a HEAD gets its head alone (#431)" {
    var policy: ScriptedPolicy = .{ .answer_prefix = "/", .answer = .denied };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4311,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &selected,
        .proxy_status = true,
    });
    defer bed.tearDown();

    try bed.exchange("HEAD /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const response = bed.client.response();
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 403 Forbidden\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response, "\r\nX-Scripted-Policy: denied\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "Proxy-Status: zoxy; error=http_request_denied\r\n") != null);
    // The head names the GET's length and sends none of it.
    try std.testing.expect(std.mem.indexOf(u8, response, "Content-Length: 23\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\n"));
    try bed.expectDrained();
}

test "l7: a route's policy redirects to its login page before any resource is taken (#431)" {
    var guard: ScriptedPolicy = .{ .answer_prefix = "/api/admin", .answer = .login };
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &guard)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4312,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .route_prefix = "/api",
        .route_request_policies = &on_route,
        .relay_buffers = 1,
    });
    defer bed.tearDown();

    try bed.exchange("GET /api/admin HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const response = bed.client.response();
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 302 Found\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response, "\r\nLocation: /login\r\n") != null);
    try std.testing.expect(guard.routed);
    try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_shed_relay_buffers"));
    try bed.expectDrained();
}

test "h2: a policy's answer is a stream's, mapped to fields (#431)" {
    var policy: ScriptedPolicy = .{ .answer_prefix = "/maint", .answer = .maintenance };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var options = h2BedOptions(4313);
    options.request_policies = &selected;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/maint");
    wire.get(3, "GET", "/served");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    try std.testing.expectEqual(@as(u16, 503), (try h2AnswerFor(answers, 1)).status);
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 3)).status);
    try std.testing.expectEqual(@as(u32, 1), policy.answered);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_rejected"));
    try bed.expectDrained();
}

test "l7: a route a listener lacks, or one chosen at the route phase, falls back to the table and is counted (#430)" {
    // The bed's one route is index 0: 99 names none.
    var outer: ScriptedPolicy = .{ .route_prefix = "/", .route_raw = 99 };
    var inner: ScriptedPolicy = .{ .route_prefix = "/", .route_raw = 0 };
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &outer)};
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &inner)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4300,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &on_listener,
        .route_request_policies = &on_route,
    });
    defer bed.tearDown();

    try bed.exchange("GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    // Served by the table's own match, the two choices counted apart.
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_policy_route_fallback"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_routed"));
    try std.testing.expectEqual(@as(u32, 1), outer.rerouted);
    try std.testing.expectEqual(@as(u32, 1), inner.rerouted);
    try bed.expectDrained();
}

test "l7: later filter edits win with or without unrelated policy edits (#424)" {
    const requests = [_]filter.Rule{
        .{ .match = .{}, .actions = &.{.{ .header_set = .{ .name = "X-Mode", .value = "first" } }} },
        .{ .match = .{}, .actions = &.{.{ .header_remove = "x-mode" }} },
    };
    const responses = [_]filter.ResponseRule{
        .{ .match = .{}, .edits = &.{.{ .kind = .add, .name = "x-mode", .value = "first" }} },
        .{ .match = .{}, .edits = &.{
            .{ .kind = .set, .name = "X-Mode", .value = "second" },
            .{ .kind = .add, .name = "X-Mode", .value = "third" },
        } },
    };
    const edits = &[_]extension.Edit{.{ .set = .{ .name = "X-Other", .value = "extra" } }};
    for (0..2) |count| {
        var request: ScriptedPolicy = .{ .edits = edits };
        var response: ScriptedResponsePolicy = .{ .edits = edits };
        const before = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &request)};
        const after = [_]extension.Selection{extension.select(runtime.extensions.response_policies, &response)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4246,
            .origin_response = "HTTP/1.1 200 OK\r\nX-Mode: origin\r\nContent-Length: 2\r\n\r\nok",
            .request_filters = &requests,
            .response_filters = &responses,
            .request_policies = before[0..count],
            .response_policies = after[0..count],
        });
        defer bed.tearDown();

        try bed.exchange("GET / HTTP/1.1\r\nHost: o\r\nX-Mode: client\r\nConnection: close\r\n\r\n");
        try std.testing.expectEqual(@as(u32, 1), bed.origin.requests_served);
        const heard = bed.origin.conns[0].request_buffer[0..bed.origin.conns[0].request_len];
        const answer = bed.client.response();
        try std.testing.expect(std.ascii.findIgnoreCase(heard, "X-Mode:") == null);
        try std.testing.expect(std.mem.indexOf(u8, answer, "first") == null);
        try std.testing.expect(std.mem.indexOf(u8, answer, "origin") == null);
        try std.testing.expect(std.mem.indexOf(u8, answer, "\r\nX-Mode: second\r\nX-Mode: third\r\n") != null);
        try std.testing.expectEqual(count, std.mem.count(u8, heard, "X-Other: extra"));
        try std.testing.expectEqual(count, std.mem.count(u8, answer, "X-Other: extra"));
        try bed.expectDrained();
    }
}

test "l7: policies edit the upstream head in decision order with the filters, the last word winning (#424)" {
    // The listener's policy, then the filter, then the route's policy:
    // the route's `set` of X-Tenant overrides the listener's, the filter's
    // header stays, and the listener's `remove` takes the cookie.
    var outer: ScriptedPolicy = .{ .edits = &.{
        .{ .set = .{ .name = "X-Tenant", .value = "listener" } },
        .{ .remove = "Cookie" },
    } };
    var inner: ScriptedPolicy = .{ .edits = &.{.{ .set = .{ .name = "X-Tenant", .value = "route" } }} };
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &outer)};
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &inner)};
    const rules = [_]filter.Rule{.{ .match = .{}, .actions = &.{.{ .header_set = .{ .name = "X-Via", .value = "zoxy" } }} }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4240,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &on_listener,
        .route_request_policies = &on_route,
        .request_filters = &rules,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nCookie: a=1\r\nX-Tenant: client\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    const heard = bed.origin.conns[0].request_buffer[0..bed.origin.conns[0].request_len];
    try std.testing.expect(std.mem.indexOf(u8, heard, "\r\nX-Tenant: route\r\n") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, heard, "X-Tenant"));
    try std.testing.expect(std.mem.indexOf(u8, heard, "\r\nX-Via: zoxy\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, heard, "Cookie") == null);
    try bed.expectDrained();
}

test "l7: a policy edit naming zoxy's own header, or splitting one, refuses the request with a 400 (#424)" {
    const cases = [_][]const extension.Edit{
        &.{.{ .set = .{ .name = "Host", .value = "elsewhere" } }},
        &.{.{ .add = .{ .name = "X-Tenant", .value = "a\r\nX-Admin: 1" } }},
        &.{.{ .remove = "X-Forwarded-For" }},
    };
    for (cases, 0..) |edits, index| {
        var policy: ScriptedPolicy = .{ .edits = edits };
        const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4241 + index,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            .request_policies = &selected,
        });
        defer bed.tearDown();

        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 400 "));
        try std.testing.expectEqual(@as(u32, 0), bed.origin.accepted_count);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_edit_refused"));
        try bed.expectDrained();
    }
}

test "l7: a retry renders the head again with the same policy edits (#424)" {
    var policy: ScriptedPolicy = .{ .edits = &.{.{ .add = .{ .name = "X-Tenant", .value = "acme" } }} };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4244,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .refusing_endpoint_first = true,
        .retries = 1,
        .pick = .rr,
        .request_policies = &selected,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("upstream_retried"));
    const heard = bed.origin.conns[0].request_buffer[0..bed.origin.conns[0].request_len];
    try std.testing.expect(std.mem.indexOf(u8, heard, "\r\nX-Tenant: acme\r\n") != null);
    try std.testing.expectEqual(@as(u32, 1), policy.evaluated);
    try bed.expectDrained();
}

test "l7: response policies edit the head on its way out, the route's before the filters, the listener's last (#424)" {
    // The route's policy sets X-Served; the filter sets X-Served too, and
    // the listener's removes the origin's X-Internal and sets X-Served
    // last: the last word on the way out is the listener's.
    var inner: ScriptedResponsePolicy = .{ .edits = &.{.{ .set = .{ .name = "X-Served", .value = "route" } }} };
    var outer: ScriptedResponsePolicy = .{ .edits = &.{
        .{ .remove = "X-Internal" },
        .{ .set = .{ .name = "X-Served", .value = "listener" } },
    } };
    const on_listener = [_]extension.Selection{extension.select(runtime.extensions.response_policies, &outer)};
    const on_route = [_]extension.Selection{extension.select(runtime.extensions.response_policies, &inner)};
    const rules = [_]filter.ResponseRule{.{ .match = .{}, .edits = &.{.{ .kind = .add, .name = "X-Filter", .value = "1" }} }};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4245,
        .origin_response = "HTTP/1.1 200 OK\r\nX-Internal: secret\r\nContent-Length: 2\r\n\r\nok",
        .response_policies = &on_listener,
        .route_response_policies = &on_route,
        .response_filters = &rules,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const response = bed.client.response();
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 "));
    try std.testing.expect(std.mem.indexOf(u8, response, "\r\nX-Served: listener\r\n") != null);
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, response, "X-Served"));
    try std.testing.expect(std.mem.indexOf(u8, response, "\r\nX-Filter: 1\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, response, "X-Internal") == null);
    try std.testing.expectEqual(@as(u32, 1), inner.evaluated);
    try std.testing.expectEqual(@as(u32, 1), outer.evaluated);
    try std.testing.expectEqual(@as(u16, 200), outer.last_status);
    try bed.expectDrained();
}

test "l7: a response policy's refused edit fails the exchange as a 502 (#424)" {
    var policy: ScriptedResponsePolicy = .{ .edits = &.{.{ .set = .{ .name = "Content-Length", .value = "0" } }} };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.response_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4246,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .response_policies = &selected,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 502 "));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_response_policy_edit_refused"));
    try bed.expectDrained();
}

test "h2: a response policy edits each stream's head (#424)" {
    // `Location`, the one field the test client decodes by name.
    var policy: ScriptedResponsePolicy = .{ .edits = &.{.{ .set = .{ .name = "Location", .value = "/edge" } }} };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.response_policies, &policy)};
    var options = h2BedOptions(4247);
    options.response_policies = &selected;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    try std.testing.expectEqual(@as(u32, 2), policy.evaluated);
    for ([_]u31{ 1, 3 }) |id| {
        const answer = try h2AnswerFor(answers, id);
        try std.testing.expectEqualStrings("/edge", answer.location[0..answer.location_len]);
    }
    try bed.expectDrained();
}

/// One request from a client presenting `cert_pem`, to a TLS listener that
/// requires a certificate from the names CA and runs `policy` (#432).
fn exchangeAsClient(
    policy: *ScriptedPolicy,
    seed: u64,
    cert_pem: []const u8,
    key_pem: []const u8,
) !struct { status: u16, origin_heard: bool } {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const anchors = try trust.parseAnchors(arena, @embedFile("tls/testdata/names-ca.pem"));
    var client_credentials = try Credentials.load(arena, cert_pem, key_pem, .{});
    defer client_credentials.deinit();
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, policy)};

    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = seed,
        .tls = true,
        .tls_client_ca = .{ .anchors = anchors, .verify = .required },
        .request_policies = &selected,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET /reports HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        .exchange_end = .http_response,
        .client_credentials = &client_credentials.inner,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("tls_handshakes_completed"));
    try std.testing.expectEqual(@as(u32, 1), client.responsesReceived());
    const answer = client.app_received[0..client.app_received_len];
    try std.testing.expect(std.mem.startsWith(u8, answer, "HTTP/1.1 "));
    const status = try std.fmt.parseInt(u16, answer["HTTP/1.1 ".len..][0..3], 10);
    const heard = bed.origin.conns[0].request_len != 0;
    try bed.expectDrained();
    return .{ .status = status, .origin_heard = heard };
}

test "tls: a policy admits a client by the URI its certificate names (#432)" {
    var policy: ScriptedPolicy = .{ .require_client_uri = "spiffe://zoxy.test/ns/edge/sa/reports" };
    const outcome = try exchangeAsClient(
        &policy,
        4321,
        @embedFile("tls/testdata/names-client-cert.pem"),
        @embedFile("tls/testdata/names-client-key.pem"),
    );
    try std.testing.expectEqual(@as(u16, 200), outcome.status);
    try std.testing.expect(outcome.origin_heard);
    try std.testing.expectEqual(@as(u32, 1), policy.evaluated);
    // Two URIs and a DNS name; the IP name is not offered.
    try std.testing.expectEqual(@as(u8, 3), policy.seen_client_names);
    try std.testing.expect(!policy.seen_client_names_truncated);
}

test "tls: a policy refuses a verified client its certificate does not name, and is told when names were cut (#432)" {
    // The many-names leaf verifies against the same CA, names ten hosts
    // and no URI: the connection keeps eight, says so, and the policy
    // finds no URI to admit it by.
    var policy: ScriptedPolicy = .{ .require_client_uri = "spiffe://zoxy.test/ns/edge/sa/reports" };
    const outcome = try exchangeAsClient(
        &policy,
        4322,
        @embedFile("tls/testdata/names-many-cert.pem"),
        @embedFile("tls/testdata/names-many-key.pem"),
    );
    try std.testing.expectEqual(@as(u16, 403), outcome.status);
    try std.testing.expect(!outcome.origin_heard);
    try std.testing.expectEqual(@as(u32, 1), policy.rejected);
    try std.testing.expectEqual(@as(u8, constants.client_cert_names_max), policy.seen_client_names);
    try std.testing.expect(policy.seen_client_names_truncated);
}

test "l7: a plaintext request carries no client names (#432)" {
    var policy: ScriptedPolicy = .{};
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4323,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .request_policies = &selected,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(@as(u32, 1), policy.evaluated);
    try std.testing.expectEqual(@as(u8, 0), policy.seen_client_names);
    try std.testing.expect(!policy.seen_client_names_truncated);
    try bed.expectDrained();
}

test "l7: a connection policy refuses an http connection before its first head, and logs it (#425)" {
    var policy: ScriptedConnectionPolicy = .{ .verdict = .reject };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.connection_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4252,
        .access_log = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .connection_policies = &selected,
    });
    defer bed.tearDown();

    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    try std.testing.expectEqual(@as(usize, 0), bed.client.response().len);
    try std.testing.expectEqual(@as(u32, 1), policy.refused);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("conn_policy_rejected"));
    try std.testing.expectEqual(@as(u32, 0), bed.origin.conns[0].request_len);
    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"kind\":\"http\",\"outcome\":\"rejected\"") != null);
    try bed.expectDrained();
}

test "tls: a connection policy's refusal costs no handshake (#425)" {
    var policy: ScriptedConnectionPolicy = .{ .verdict = .reset };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.connection_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4253,
        .tls = true,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        .connection_policies = &selected,
    });
    defer bed.tearDown();

    var client: TlsClient = undefined;
    try client.start(&bed.sim_io, Http1Bed.bindAddress(), .{
        .host_name = fixture_host_name,
        .app_data = "GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        .exchange_end = .http_response,
    });
    var wind_down: TlsWindDown = .{ .bed = &bed };
    wind_down.attach(&client);
    try bed.sim_io.run();

    try std.testing.expectEqual(@as(u32, 0), client.responsesReceived());
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("tls_handshakes_completed"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("conn_policy_reset"));
    try bed.expectDrained();
}

test "h2: every stream on a tagged connection starts with the connection's tag (#425)" {
    // The listener's request policy holds each request to arriving with
    // the connection policy's tag, and keeps it: no tag of its own.
    var connection_policy: ScriptedConnectionPolicy = .{ .tag = 5 };
    var request_policy: ScriptedPolicy = .{ .expect_tag = 5 };
    const on_connections = [_]extension.Selection{extension.select(runtime.extensions.connection_policies, &connection_policy)};
    const on_requests = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &request_policy)};
    var options = h2BedOptions(4257);
    options.connection_policies = &on_connections;
    options.request_policies = &on_requests;
    options.access_log = true;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.get(3, "GET", "/b");
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 2), answers.len);
    try std.testing.expectEqual(@as(u32, 2), request_policy.evaluated);
    try std.testing.expectEqual(@as(u64, 5), request_policy.seen_tag);
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, bed.sim_io.simProcess().sinkBytes(), "\"tag\":5"));
    try bed.expectDrained();
    // Released: the connection completes once, its bytes its lines' (#425).
    try std.testing.expectEqual(@as(u32, 1), connection_policy.completions);
    const done = connection_policy.last.?;
    try std.testing.expectEqual(extension.ConnectionCompletion.Outcome.closed, done.outcome);
    try std.testing.expectEqual(@as(u64, 5), done.tag);
    try std.testing.expectEqual(sumLineField(bed.sim_io.simProcess().sinkBytes(), "\"bytes_in\":"), done.bytes_from_client);
    try std.testing.expectEqual(sumLineField(bed.sim_io.simProcess().sinkBytes(), "\"bytes_out\":"), done.bytes_to_client);
    try std.testing.expect(done.bytes_to_client >= 1);
}

/// A numeric field summed over every access-log line in `sink`.
fn sumLineField(sink: []const u8, comptime key: []const u8) u64 {
    var total: u64 = 0;
    var lines = std.mem.splitScalar(u8, sink, '\n');
    while (lines.next()) |line| {
        const at = std.mem.indexOf(u8, line, key) orelse continue;
        const digits = line[at + key.len ..];
        const end = std.mem.indexOfNone(u8, digits, "0123456789") orelse digits.len;
        total += std.fmt.parseInt(u64, digits[0..end], 10) catch unreachable;
    }
    return total;
}

/// Set `bed` up, in place, with one route that is `handler`'s (#434).
fn setUpHandlerBed(bed: *Http1Bed, handler: *ScriptedHandler, seed: u64, short_transfers: bool) !void {
    try bed.setUp(std.testing.allocator, .{
        .seed = seed,
        .short_transfers = short_transfers,
        .access_log = true,
        .route_handler = handler,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
}

test "l7: a handler route answers from the build's own code, and no origin hears of it (#434)" {
    var handler: ScriptedHandler = .{};
    var bed: Http1Bed = undefined;
    try setUpHandlerBed(&bed, &handler, 4341, false);
    defer bed.tearDown();

    try bed.exchange("GET /status HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const response = bed.client.response();
    try std.testing.expect(std.mem.startsWith(u8, response, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, response, "\r\nX-Handled: scripted\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\n/status flag=false\n"));
    try std.testing.expectEqual(@as(u32, 1), handler.binds);
    try std.testing.expectEqual(@as(u32, 1), handler.handled);
    try std.testing.expectEqual(@as(u32, 0), bed.origin.conns[0].request_len);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_handled"));
    const line = try onlyAccessLogLine(&bed);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"outcome\":\"responded\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, line, "\"cluster\":\"\"") != null);
    try bed.expectDrained();
}

test "l7: a handler reads a POST body whole, however it arrives, and changes its state (#434)" {
    var seed: u64 = 1;
    while (seed <= 8) : (seed += 1) {
        var handler: ScriptedHandler = .{};
        var bed: Http1Bed = undefined;
        try setUpHandlerBed(&bed, &handler, 4342 + seed, true);
        defer bed.tearDown();

        try bed.exchange("POST /toggle HTTP/1.1\r\nHost: o\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world");

        try std.testing.expect(std.mem.endsWith(u8, bed.client.response(), "/toggle flag=true\nhello world"));
        try std.testing.expect(handler.flag);
        try std.testing.expectEqual(@as(u32, 11), handler.last_body_len);
        try bed.expectDrained();
    }
}

test "l7: a handler's HEAD answer says its length and carries no body (#434)" {
    var handler: ScriptedHandler = .{};
    var bed: Http1Bed = undefined;
    try setUpHandlerBed(&bed, &handler, 4351, false);
    defer bed.tearDown();

    try bed.exchange("HEAD /status HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");

    const response = bed.client.response();
    try std.testing.expect(std.mem.indexOf(u8, response, "\r\nContent-Length: 19\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, response, "\r\n\r\n"));
    try bed.expectDrained();
}

test "l7: a handler route refuses a body it cannot hold, and one whose length is unsaid (#434)" {
    {
        var handler: ScriptedHandler = .{};
        var bed: Http1Bed = undefined;
        try setUpHandlerBed(&bed, &handler, 4352, false);
        defer bed.tearDown();
        try bed.exchange("POST /x HTTP/1.1\r\nHost: o\r\nContent-Length: 1000000\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 413 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_handler_body_too_large"));
        try std.testing.expectEqual(@as(u32, 0), handler.handled);
        try bed.expectDrained();
    }
    {
        var handler: ScriptedHandler = .{};
        var bed: Http1Bed = undefined;
        try setUpHandlerBed(&bed, &handler, 4353, false);
        defer bed.tearDown();
        try bed.exchange("POST /x HTTP/1.1\r\nHost: o\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 501 "));
        try std.testing.expectEqual(@as(u32, 0), handler.handled);
        try bed.expectDrained();
    }
}

test "l7: a handler answer zoxy cannot send as written is a 502 in its place (#434)" {
    const misbehaviours = [_]ScriptedHandler{
        .{ .framing_header = true },
        .{ .overflow = true },
        .{ .status = 101 },
    };
    for (misbehaviours, 0..) |template, index| {
        var handler = template;
        var bed: Http1Bed = undefined;
        try setUpHandlerBed(&bed, &handler, 4354 + index, false);
        defer bed.tearDown();
        try bed.exchange("GET /x HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 502 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_handler_answer_refused"));
        try bed.expectDrained();
    }
}

test "l7: a handler route's policies guard it, and a pipelined request closes its answer (#434)" {
    {
        var handler: ScriptedHandler = .{};
        var policy: ScriptedPolicy = .{ .reject_prefix = "/admin" };
        const guard = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4357,
            .route_handler = &handler,
            .route_request_policies = &guard,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();
        try bed.exchange("POST /admin/flag HTTP/1.1\r\nHost: o\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 403 "));
        try std.testing.expectEqual(@as(u32, 0), handler.handled);
        try std.testing.expect(!handler.flag);
        try bed.expectDrained();
    }
    {
        var handler: ScriptedHandler = .{};
        var bed: Http1Bed = undefined;
        try setUpHandlerBed(&bed, &handler, 4358, false);
        defer bed.tearDown();
        try bed.exchange("GET /a HTTP/1.1\r\nHost: o\r\n\r\nGET /b HTTP/1.1\r\nHost: o\r\n\r\n");
        const response = bed.client.response();
        try std.testing.expect(std.mem.indexOf(u8, response, "\r\nConnection: close\r\n") != null);
        try std.testing.expectEqual(@as(u32, 1), handler.handled);
        try bed.expectDrained();
    }
}

test "h2: a handler route answers each HTTP/2 stream, reading its DATA as its body (#434)" {
    var handler: ScriptedHandler = .{};
    var options = h2BedOptions(4359);
    options.route_handler = &handler;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    // A bodiless GET, and a POST whose undeclared body comes in two
    // DATA frames — the second carrying END_STREAM.
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.get(1, "GET", "/a");
    wire.headers(3, &.{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/b" }, .{ ":authority", "a" } }, false);
    wire.data(3, "hello ", false);
    wire.data(3, "world", true);
    // A declared empty body, ended on its HEADERS: no DATA comes.
    wire.headers(5, &.{
        .{ ":method", "POST" }, .{ ":scheme", "http" },     .{ ":path", "/c" },
        .{ ":authority", "a" }, .{ "content-length", "0" },
    }, true);
    try bed.exchange(wire.written());

    var storage: [4]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 3), answers.len);
    try std.testing.expectEqual(@as(u16, 200), (try h2AnswerFor(answers, 5)).status);
    const got = try h2AnswerFor(answers, 1);
    try std.testing.expectEqual(@as(u16, 200), got.status);
    try std.testing.expect(std.mem.startsWith(u8, got.data[0..@min(got.body, got.data.len)], "/a flag=false\n"));
    const posted = try h2AnswerFor(answers, 3);
    try std.testing.expectEqual(@as(u16, 200), posted.status);
    try std.testing.expect(std.mem.startsWith(u8, posted.data[0..@min(posted.body, posted.data.len)], "/b flag=true\n"));
    try std.testing.expectEqual(@as(u32, 3), handler.handled);
    try std.testing.expectEqual(@as(u64, 3), bed.server.counters.get("l7_handled"));
    try bed.expectDrained();
}

test "h2: a handler route's body past its head buffer's room is a 413 on its stream (#434)" {
    var handler: ScriptedHandler = .{};
    var options = h2BedOptions(4370);
    options.route_handler = &handler;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    const wide: [8 * 1024]u8 = @splat('x');
    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.headers(1, &.{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/b" }, .{ ":authority", "a" } }, false);
    wire.data(1, &wide, true);
    try bed.exchange(wire.written());

    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 413), (try h2AnswerFor(answers, 1)).status);
    try std.testing.expectEqual(@as(u32, 0), handler.handled);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_handler_body_too_large"));
    try bed.expectDrained();
}

test "l7: a handler body that stalls is reaped on the head budget, the handler never run (#434)" {
    var handler: ScriptedHandler = .{};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4360,
        .head_timeout_ms = 100,
        .route_handler = &handler,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();

    // The head says twenty body bytes; five come, then nothing.
    const start_ns = bed.sim_io.nowNs();
    try bed.exchange("POST /toggle HTTP/1.1\r\nHost: o\r\nContent-Length: 20\r\n\r\nhello");
    const elapsed_ms = (bed.sim_io.nowNs() - start_ns) / std.time.ns_per_ms;

    try std.testing.expect(elapsed_ms >= 100);
    try std.testing.expect(elapsed_ms < 500);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("deadline_expired"));
    try std.testing.expectEqual(@as(u32, 0), handler.handled);
    try std.testing.expect(!handler.flag);
    // A head that parsed is answered: the client hears why it was cut.
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 408 "));
    try bed.expectDrained();
}

test "h2: a handler route's stream whose body never comes ends on its deadline (#434)" {
    var handler: ScriptedHandler = .{};
    var options = h2BedOptions(4371);
    options.route_handler = &handler;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();

    var wire: H2Wire = .{};
    wire.preface(&.{});
    wire.headers(1, &.{ .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/b" }, .{ ":authority", "a" } }, false);
    try bed.exchange(wire.written());

    try std.testing.expectEqual(@as(u32, 0), handler.handled);
    // The stream's own, then the connection's idle window once it is quiet.
    try std.testing.expect(bed.server.counters.get("deadline_expired") >= 1);
    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(u16, 408), (try h2AnswerFor(answers, 1)).status);
    try bed.expectDrained();
}

test "l7: a policy's consult reply decides its request (#437)" {
    // The origin answers the consult `200`, so the policy hands the request
    // on — to that same origin, on a connection of its own.
    var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4371,
        .request_policies = &selected,
        .consult_slots = 1,
        .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    });
    defer bed.tearDown();
    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
    try std.testing.expectEqual(@as(u32, 1), policy.consults);
    try std.testing.expectEqual(@as(u32, 1), policy.replies);
    try std.testing.expectEqual(@as(u16, 200), policy.last_status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_started"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_replied"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_consult_failed"));
    try std.testing.expectEqual(@as(u32, 0), bed.server.consult_slots.busyCount());
    try bed.expectDrained();
}

test "l7: a consult's reply may refuse the request, at the route too (#437)" {
    // Any answer but `200` refuses: the request is answered `403` and its
    // origin never asked.
    var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4372,
        .route_request_policies = &selected,
        .consult_slots = 1,
        .origin_response = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
    });
    defer bed.tearDown();
    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 403 "));
    try std.testing.expectEqual(@as(u16, 401), policy.last_status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_replied"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_rejected"));
    try bed.expectDrained();
}

test "l7: a consult that cannot be made takes its type's declared failure (#437)" {
    // A question past the type's bound is never sent: a type failing
    // closed answers `503`, and one failing open lets the request on.
    const padding: [300]u8 = @splat('a');
    const long_question = "GET /" ++ padding ++ " HTTP/1.1\r\nHost: authz\r\n\r\n";
    {
        var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin", .question = long_question };
        const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4373,
            .request_policies = &selected,
            .consult_slots = 1,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();
        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 503 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_oversize"));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_failed"));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_refused"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_consult_started"));
        try bed.expectDrained();
    }
    {
        var policy: ScriptedConsultOpenPolicy = .{ .cluster_name = "origin", .question = long_question };
        const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4374,
            .request_policies = &selected,
            .consult_slots = 1,
            .origin_response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        });
        defer bed.tearDown();
        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_failed"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_consult_refused"));
        try bed.expectDrained();
    }
}

test "l7: a consult no one answers times out, inside the request's own deadline (#437)" {
    // A mute origin: the consult's own timeout (100 ms) fails it closed.
    {
        var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
        const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4375,
            .request_policies = &selected,
            .consult_slots = 1,
            .origin_mute = true,
        });
        defer bed.tearDown();
        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 503 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_timed_out"));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_refused"));
        try std.testing.expectEqual(@as(u32, 0), policy.replies);
        try bed.expectDrained();
    }
    // A request deadline tighter than the consult's: the request is out
    // of time, `504`, whatever the type declares.
    {
        var policy: ScriptedConsultOpenPolicy = .{ .cluster_name = "origin" };
        const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4376,
            .request_policies = &selected,
            .consult_slots = 1,
            .origin_mute = true,
            .request_timeout_ms = 40,
        });
        defer bed.tearDown();
        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 504 "));
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_expired"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_gateway_timeout"));
        try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_consult_failed"));
        try bed.expectDrained();
    }
}

test "l7: a consult reads a body framed by its length or its close, not a chunked one (#437)" {
    const padding: [300]u8 = @splat('x');
    const Case = struct { response: []const u8, closes: bool, body_len: u32, truncated: bool };
    const cases = [_]Case{
        // Within the type's 256-byte bound, read whole.
        .{ .response = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nallowed", .closes = false, .body_len = 7, .truncated = false },
        // Past it: cut at the bound.
        .{ .response = "HTTP/1.1 200 OK\r\nContent-Length: 300\r\n\r\n" ++ padding, .closes = false, .body_len = 256, .truncated = true },
        // Framed by the origin's close, read to it.
        .{ .response = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nallowed", .closes = true, .body_len = 7, .truncated = false },
        // Chunked: the head alone, marked cut.
        .{ .response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nallowed\r\n0\r\n\r\n", .closes = false, .body_len = 0, .truncated = true },
    };
    for (cases, 0..) |case, index| {
        var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
        const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, .{
            .seed = 4380 + index,
            .request_policies = &selected,
            .consult_slots = 1,
            .origin_response = case.response,
            .origin_closes = case.closes,
        });
        defer bed.tearDown();
        try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
        try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 200 "));
        try std.testing.expectEqual(@as(u32, 1), policy.replies);
        try std.testing.expectEqual(case.body_len, policy.last_body_len);
        try std.testing.expectEqual(case.truncated, policy.last_truncated);
        try bed.expectDrained();
    }
}

test "l7: a consult finds no slot while another holds the only one (#437)" {
    // The first request's consult holds the one slot on a mute origin until
    // its timeout; the second, arriving meanwhile, finds none. Both fail
    // closed: one timed out, one never made.
    var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4385,
        .request_policies = &selected,
        .consult_slots = 1,
        .origin_mute = true,
    });
    defer bed.tearDown();
    bed.client2.request = "GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n";
    bed.client2.send_delay_ms = 20;
    bed.client2.startAt(&bed.sim_io, &bed.server, bed.listeners[0].bind_address);
    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
    try std.testing.expect(std.mem.startsWith(u8, bed.client.response(), "HTTP/1.1 503 "));
    try std.testing.expect(std.mem.startsWith(u8, bed.client2.response(), "HTTP/1.1 503 "));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_slots_exhausted"));
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_timed_out"));
    try std.testing.expectEqual(@as(u64, 2), bed.server.counters.get("l7_policy_consult_refused"));
    try bed.expectDrained();
}

test "l7: a request torn down while it consults gives its slots back (#437)" {
    // A drain whose deadline ends every connection lands while the consult
    // waits on a mute origin: the consult's leg is forced as an exchange's,
    // and its consult slot and upstream slot go back with the stream.
    var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, .{
        .seed = 4386,
        .request_policies = &selected,
        .consult_slots = 1,
        .origin_mute = true,
        .drain_deadline_ms = 20,
    });
    defer bed.tearDown();
    bed.armDrainTimer(10);
    try bed.exchange("GET /r HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n");
    try std.testing.expectEqual(@as(usize, 0), bed.client.response().len);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_started"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_consult_replied"));
    try std.testing.expectEqual(@as(u64, 0), bed.server.counters.get("l7_policy_consult_failed"));
    try std.testing.expectEqual(@as(u32, 0), bed.server.consult_slots.busyCount());
    try bed.expectDrained();
}

test "h2c: a stream's policy consults, and its answer decides the stream (#437)" {
    var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var options = h2BedOptions(4387);
    options.request_policies = &selected;
    options.consult_slots = 1;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    try bed.exchange(h2_preface ++ h2_settings ++ h2_get);
    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 200), answers[0].status);
    try std.testing.expectEqual(@as(u32, 1), policy.replies);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_replied"));
    try std.testing.expectEqual(@as(u32, 0), bed.server.consult_slots.busyCount());
    try bed.expectDrained();
}

test "h2c: a consult holds the request body and its end until dispatch (#437)" {
    const Frame = enum { payload, empty, trailers };
    for ([_]Frame{ .payload, .empty, .trailers }) |frame| {
        var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
        const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
        var options = h2BedOptions(4387);
        options.request_policies = &selected;
        options.consult_slots = 1;
        var bed: Http1Bed = undefined;
        try bed.setUp(std.testing.allocator, options);
        defer bed.tearDown();

        var wire: H2Wire = .{};
        wire.preface(&.{});
        const fields = [_][2][]const u8{
            .{ ":method", "POST" }, .{ ":scheme", "http" }, .{ ":path", "/upload" }, .{ ":authority", "a" },
        };
        if (frame == .payload) {
            wire.headers(1, &(fields ++ .{.{ "content-length", "5" }}), false);
        } else {
            wire.headers(1, &fields, false);
        }
        switch (frame) {
            .payload => wire.data(1, "hello", true),
            .empty => wire.data(1, "", true),
            .trailers => wire.headers(1, &.{.{ "x-end", "yes" }}, true),
        }
        try bed.exchange(wire.written());

        var storage: [1]H2Answer = undefined;
        const answers = try h2Answers(bed.client.response(), &storage);
        try std.testing.expectEqual(@as(usize, 1), answers.len);
        try std.testing.expectEqual(@as(u16, 200), answers[0].status);
        try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("h2_frames_held"));
        try std.testing.expectEqual(@as(u32, 1), policy.replies);
        // The consult went first, then the admitted POST on its own socket.
        try std.testing.expectEqual(@as(u32, 2), bed.origin.accepted_count);
        const post = &bed.origin.conns[1];
        const raw = post.request_buffer[0..post.request_len];
        const expected = if (frame == .payload) "\r\n\r\nhello" else "\r\n\r\n0\r\n\r\n";
        try std.testing.expect(std.mem.endsWith(u8, raw, expected));
        try bed.expectDrained();
    }
}

test "h2c: a stream's request deadline runs out under its consult (#437)" {
    var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var options = h2BedOptions(4388);
    options.request_policies = &selected;
    options.consult_slots = 1;
    options.origin_mute = true;
    options.request_timeout_ms = 40;
    var bed: Http1Bed = undefined;
    try bed.setUp(std.testing.allocator, options);
    defer bed.tearDown();
    try bed.exchange(h2_preface ++ h2_settings ++ h2_get);
    var storage: [2]H2Answer = undefined;
    const answers = try h2Answers(bed.client.response(), &storage);
    try std.testing.expectEqual(@as(usize, 1), answers.len);
    try std.testing.expectEqual(@as(u16, 504), answers[0].status);
    try std.testing.expectEqual(@as(u64, 1), bed.server.counters.get("l7_policy_consult_expired"));
    try std.testing.expectEqual(@as(u32, 0), bed.server.consult_slots.busyCount());
    try bed.expectDrained();
}

test "l7: a build that consults reserves its slots, or does not start (#437)" {
    var policy: ScriptedConsultPolicy = .{ .cluster_name = "origin" };
    const selected = [_]extension.Selection{extension.select(runtime.extensions.request_policies, &policy)};
    var bed: Http1Bed = undefined;
    try std.testing.expectError(error.ConsultSlotsRequired, bed.setUp(std.testing.allocator, .{
        .seed = 4377,
        .request_policies = &selected,
    }));
}
