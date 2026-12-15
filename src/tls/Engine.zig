//! The TLS engine (DESIGN.md §4): zoxy's seam over zssl's sans-I/O TLS
//! 1.3 server. Static caller-owned buffers, key material injected as
//! plain data (so the simulator's seeded stream drives it, §9), zero
//! allocation in the wrapper — libcrypto's own allocations ride the fixed
//! heap of `libcrypto_heap.zig`.
//!
//! An engine is ~92 KiB — the outbox (two emitted records) dominates,
//! with a record buffer, an out buffer and a ClientHello reassembly of
//! ~16 KiB each and a smaller flight scratch beside it
//! (`constants.tls_engine_bytes_max` states the ceiling) —
//! so the serving path holds these in a
//! shared `Pool` rather than one per conn slot: a listener that
//! terminates TLS pays for concurrent *handshaking and terminated*
//! connections, not for every slot it could ever admit (§5).
//!
//! The drive shape: ciphertext in through `recvBuffer`/`received` (or
//! `feed`, for bytes a caller already holds), plaintext out through
//! `Sink` (synchronous), ciphertext out through `outbound`/`outboundSent`
//! — an engine-owned outbox the transport drains at its own pace, partial
//! writes included. Wire and plaintext travel differently on purpose;
//! see `Sink`.
//!
//! Ownership rules zssl imposes, encoded here so callers inherit them:
//! - `Credentials` (cert chain + signing key) is shared per listener and
//!   borrowed by pointer; the handshake holds that pointer, so it must
//!   outlive every engine referencing it.
//! - Every event hands out bytes borrowed from the scratch buffer, valid
//!   only until the next call. The engine copies ciphertext into its
//!   outbox immediately, so no caller has to know this.

const std = @import("std");

const constants = @import("../constants.zig");
const zssl = @import("zssl");

const Credentials = @import("Credentials.zig");
const Tickets = @import("Tickets.zig");
const alpn = @import("alpn.zig");
const group = @import("group.zig");
const key_exchange = @import("key_exchange.zig");
const trust = @import("trust.zig");
const certificate_set = @import("certificate_set.zig");
const client_hello = @import("../net/client_hello.zig");

const assert = std.debug.assert;

const Engine = @This();

/// `Pool` slot bookkeeping (§5): the intrusive free-list link and the
/// generation counter that catches a stale reference into a recycled
/// engine. Owned by the pool, never touched by the engine itself.
pool_next: u32,
generation: u32,

hs: zssl.ServerHandshake,
record_storage: [zssl.record.wire_record_bytes_max]u8,
records: zssl.record_buffer.RecordBuffer,
/// Where one `handleRecord` writes: a whole flight, or a whole record's
/// decrypted plaintext. Borrowed out and copied before the next call.
out: [zssl.ServerHandshake.out_bytes_min]u8,
/// Where the server flight is assembled before it is sealed.
flight: [flight_scratch_bytes]u8,
/// Storage for reassembling a ClientHello fragmented across records —
/// which a hostile or MTU-shaped peer will produce whether or not an
/// ordinary client does.
reassembly: [reassembly_bytes]u8,
/// Ciphertext produced but not yet handed to the transport, and how much
/// of it the transport has already written. Engine-owned so it stays
/// valid across an async send (see `Sink`).
outbox: [outbox_bytes]u8,
outbox_len: u32,
outbox_sent: u32,
/// Resumption's two halves, both engine-owned because zssl asks this
/// session's own state for them mid-handshake (§4).
///
/// `tickets` is the listener's sealing keys, borrowed and shared — null
/// when the deployment has none, which is what turns resumption off. The
/// PSK a ticket opens to lands in `psk_storage` and is handed back to
/// zssl as a *borrowed* slice, so it has to outlive the lookup call: per
/// session is the only lifetime that works, since the handshake reads it
/// after the callback returns.
tickets: ?*const Tickets,
psk_storage: [Tickets.psk_bytes_max]u8,
/// Wall-clock seconds at this session's start, for sealing and for
/// ageing an offered ticket out. Injected rather than read: the engine
/// has no clock, and the simulator's must be the one that answers (§9).
now_unix: u64,
/// Where decrypted bytes land: the caller's destination for everything
/// this session ever receives in plaintext. Assigned once at pool init
/// from a startup slab, never reassigned — runtime-sized because L7's
/// head may be up to `limits.head_buffer_bytes`, which the operator
/// chooses (§5). `plaintext_bytes_min` is the floor.
///
/// The engine owns the buffer; the caller owns the cursor. What
/// "consumed" means differs by protocol — an L4 direction drains it every
/// step, an L7 head accumulates across reads until the parser is
/// satisfied — and only the caller knows which.
plaintext: []u8,
/// A second destination, for a request *body* (§7). Separate from the
/// one above and not an economy the pool can skip: on the L7 path the
/// head buffer holds the request head until the response head renders
/// over it, and an origin may legally answer before the request body
/// finishes — a 413 mid-upload is §7's own example. So the two legs run
/// concurrently, and a body chunk decrypting into the buffer a response
/// head is still being written out of would clobber it.
///
/// Sized by the same floor and unused on the L4 path, where a relayed
/// direction's plaintext has nothing to share with.
body_plaintext: []u8,
/// How much of `plaintext` an L7 *head* may occupy —
/// `limits.head_buffer_bytes`, and not the buffer's own length.
///
/// The two are different numbers and conflating them was a real hole: the
/// buffer is sized `max(head_bytes, plaintext_bytes_min)` so a record's
/// decrypt always has somewhere to land, and a deployment that set the
/// head limit *below* that floor to bound what it accepts would otherwise
/// have got the floor instead. The limit is operator-visible behaviour —
/// it decides 414 and 431 — so it is carried rather than inferred.
head_bytes: u32,
/// Whether this session's close_notify has been staged. The engine owns
/// it because `sendClose` is its only writer, and because the transport
/// needs the answer *after* the outbox drains — by which time the alert
/// bytes it would otherwise have to recognize are gone.
close_staged: bool,
/// Whether the *peer's* close_notify has arrived. `Sink.closed` reports
/// it to whoever drove the step that saw it, but the fact outlives that
/// call: a caller that only learns "this read yielded no plaintext" has
/// to ask afterwards whether that was a fragment or the end of the
/// stream, and those two answers could not differ more (§6 half-close).
peer_closed: bool,
/// Whether this handshake was refused with an answer owed — RFC 7301's
/// `no_application_protocol`, the one alert this proxy sends a peer it
/// turns away (#271). The transport flushes the outbox and then tears
/// down rather than reading again, so it asks this after the drain, the
/// same way it asks `close_staged`.
refused: bool,
/// #304's mutual TLS, per handshake. The anchors a client's chain must
/// reach (borrowed from the listener's config, empty when it asks no
/// certificate), the verified leaf's fingerprint once one has been, and
/// whether a presented chain was refused — which is how the transport
/// tells a client-certificate failure from every other one.
client_anchors: []const []const u8,
client_fingerprint: ?[trust.fingerprint_bytes]u8,
/// The verified client leaf's URI and DNS names (#432), read beside its
/// fingerprint while the leaf's bytes are live; meaningful only once the
/// fingerprint is set.
client_names: trust.ClientNames,
client_cert_refused: bool,
/// #297: the listener's certificates when it holds more than one (the
/// default first), and the handshake's inputs kept so it can be started
/// again with another certificate once the ClientHello names one. Empty
/// `certificates` is a listener with one certificate: nothing to choose.
certificates: []const certificate_set.Choice,
certificate_chosen: bool,
/// The credentials this handshake reads, pinned until it is over (#538):
/// a renewal frees them once nothing does. Null once connected, since
/// nothing after the handshake reads a certificate or its key.
credentials: ?*const Credentials,
chosen_certificate: usize,
handshake_seed: [key_share_seed_bytes]u8,
handshake_random: [32]u8,
handshake_alpn: []const []const u8,
/// The listener's groups, in its preference order (`Config.groups`).
handshake_groups: []const u16,
/// QUIC mode (#449): this endpoint's transport parameters, copied, for
/// the EncryptedExtensions zssl writes — zero-length when the engine
/// terminates TLS over TCP instead.
quic_transport_parameters: [zssl.quic.transport_parameters_bytes_max]u8,
quic_transport_parameters_len: u16,
handshake_client_auth: ?ClientAuth,

/// What a drive step hands back *synchronously*: plaintext the caller
/// consumes before returning, and the peer's orderly close. Ciphertext
/// does **not** come through here — see `outbound`.
///
/// The asymmetry is deliberate. Decrypted bytes are consumed inside the
/// call (copied into a relay buffer, appended to a head), so borrowing
/// zssl's buffer is safe. Ciphertext must outlive the call: it is handed
/// to an async send that completes long after the step returns, while
/// zssl's own buffers are valid only until the next engine call. So the
/// engine stages ciphertext in its own outbox and the caller drains it at
/// its own pace.
pub const Sink = struct {
    ctx: *anyopaque,
    /// Decrypted application data from the peer. Valid only for the
    /// duration of the callback.
    appData: *const fn (ctx: *anyopaque, bytes: []const u8) void,
    /// The peer closed the TLS session (close_notify).
    closed: *const fn (ctx: *anyopaque) void,
};

/// The largest record zssl can put on the wire — what a *peer* may send.
/// Not what zoxy emits (see `emitted_record_bytes_max`).
pub const record_bytes_max = zssl.record.wire_record_bytes_max;

/// The most plaintext one record may yield. With the read cap, what
/// bounds a single step's output (see `plaintext_bytes_min`).
///
/// RFC 8446 §5.2 caps `TLSInnerPlaintext.content` at 2^14. zssl enforces
/// it in `protect.open` — a record past the cap draws `RecordOverflow`
/// before its plaintext reaches anyone — so unlike the ztls it
/// replaced, the bound is the dependency's as well as ours. `pump`
/// checks it anyway: the number below is what §5 sizes `plaintext`
/// against, and a bound that sizes a buffer is worth restating where the
/// buffer is filled.
pub const plaintext_record_bytes_max = zssl.record.plaintext_bytes_max;

/// Space for reassembling a ClientHello split across records. A real
/// one is ~1.5 KiB; the budget is generous because the alternative to
/// tolerating a split is refusing a peer whose MTU chose it.
const reassembly_bytes: usize = 16 * 1024;

/// What `Config.key_share_seed` carries: the server's secret for the
/// widest group it can settle on, the hybrid's encapsulation randomness
/// and X25519 scalar. A classical group takes a prefix.
pub const key_share_seed_bytes = key_exchange.server_secret_bytes;

comptime {
    // The seed is the whole secret, so no group's prefix runs past it.
    for (std.enums.values(group.Group)) |named| {
        const known = zssl.backend.Group.fromWire(named.wire()).?;
        assert(known.serverPrivateBytes() <= key_share_seed_bytes);
    }
    assert(key_share_seed_bytes == zssl.backend.group_server_private_bytes_max);
}

/// Where zssl assembles the server flight before sealing it: the chain
/// plus EncryptedExtensions, CertificateVerify and Finished around it.
const flight_scratch_bytes: usize = @max(
    @as(usize, constants.tls_cert_chain_bytes_max) + 1024,
    zssl.ServerHandshake.quic_flight_bytes_min,
);

/// A ServerHello record, generously: the fixed fields plus the key
/// share, up to the hybrid's 1120 bytes of ciphertext and X25519 share.
const server_hello_bytes_max: usize = 2 * 1024;

comptime {
    assert(server_hello_bytes_max >= zssl.record.header_bytes + zssl.server_messages.server_hello_bytes_max);
}

/// The server flight: the certificate chain (bounded at startup by
/// `tls_cert_chain_bytes_max`) plus CertificateVerify, Finished, framing.
const flight_bytes_max: usize = @as(usize, constants.tls_cert_chain_bytes_max) + 512;

/// One application record we emit: a capped plaintext chunk plus header
/// and AEAD tag.
const app_record_bytes_max: usize = @as(usize, constants.tls_app_chunk_bytes) + 256;

/// One post-handshake control record we emit: a close_notify alert (two
/// bytes of payload) or a KeyUpdate response (one). Named so the room
/// checks in `sendClose` and `pump` state a ceiling rather than "more
/// than nothing", which is what lets `stage`'s "overflow is impossible by
/// construction" be read off each call site instead of reasoned about
/// across all of them.
const control_record_bytes_max: usize = 256;

/// What one connected `pump` may stage: zssl answers each KeyUpdate the
/// peer sends with one of its own, and a peer may pack a run of them
/// into records this loop drains without pausing to write. zssl's flood
/// guard is what makes the run finite — the 33rd consecutive KeyUpdate
/// ends the connection instead of being answered — so the burst has a
/// closed form, which is the only kind of number `stage`'s "overflow is
/// impossible by construction" can be read off.
const key_update_burst_bytes_max: usize =
    @as(usize, zssl.flood.key_updates_max) * control_record_bytes_max;

/// The largest record zoxy itself emits.
///
/// The distinction from `record_bytes_max` is what keeps the engine a
/// fixed size. Inbound buffers must cover a full record, because a client
/// that does not offer RFC 8449 `record_size_limit` may legally send one.
/// Outbound buffers need cover only what *we* choose to write, and
/// emitting smaller records is always legal.
pub const emitted_record_bytes_max: usize = @max(flight_bytes_max, app_record_bytes_max);

/// Ciphertext staged for the transport. Sized for the largest burst one
/// step can produce — a ServerHello record plus the encrypted server
/// flight — and, in steady state, one staged application record while an
/// earlier one is still draining.
const outbox_bytes: usize = 2 * emitted_record_bytes_max;

/// The floor on the caller's `plaintext` buffer.
///
/// One step carries over at most one incomplete record and drains
/// whatever the fed chunk completes, so its output is bounded by one
/// record's plaintext plus that chunk — not by the record buffer's whole
/// capacity. Sizing the destination by the *read* size alone is the trap:
/// a client that writes 16 KiB in one go overflows it, because the record
/// was reassembled across earlier reads and lands whole.
pub const plaintext_bytes_min: usize =
    @as(usize, plaintext_record_bytes_max) + constants.tls_read_chunk_bytes;

comptime {
    // The handshake burst has to fit alongside a full emitted record:
    // ServerHello and the flight are staged in the same drive step.
    assert(outbox_bytes >= server_hello_bytes_max + flight_bytes_max);
    // Emitting more than a peer must accept would be a protocol error
    // regardless of our own buffering.
    assert(emitted_record_bytes_max <= record_bytes_max);
    // The engine's sizing is a property of the record layer and our own
    // chunk caps, never of the operator's head size — that is what makes
    // an engine's footprint answerable at compile time (§5).
    assert(plaintext_bytes_min > constants.tls_read_chunk_bytes);
    assert(plaintext_record_bytes_max == constants.tls_record_plaintext_bytes_max);
    // What the §5 pool is costed against. Stated in `constants.zig` and
    // checked here, so growing the engine is a decision someone makes
    // rather than a number that quietly moved.
    assert(@sizeOf(Engine) <= constants.tls_engine_bytes_max);
}

pub const Config = struct {
    /// The key-exchange secret, for whichever group the hello settles on
    /// — deterministic in the simulator, from entropy in production.
    /// zssl derives the keypair, or for the hybrid encapsulates under it.
    key_share_seed: [key_share_seed_bytes]u8,
    /// ServerHello random (RFC 8446 §4.1.3) — same injection rule.
    random: [32]u8,
    /// This listener's cert chain and signing key. Borrowed, not owned:
    /// shared across the listener's engines, and must outlive them.
    credentials: *const Credentials,
    /// The sealing keys resumption runs on, or null to offer none. Same
    /// borrowing rule as `credentials`: the server owns them for the
    /// process, an engine only reads them.
    tickets: ?*const Tickets = null,
    /// Wall-clock seconds now. Read when `tickets` is set — the stamp a
    /// sealed ticket carries and the clock an offered one is aged
    /// against — and when `client_auth` is, as the instant a client's
    /// chain must be valid at (#304).
    now_unix: u64 = 0,
    /// The listener's ALPN offer (#271), most preferred first: canonical
    /// `tls/alpn.zig` tokens, or empty to negotiate none. Borrowed like
    /// `credentials` — the listener's for the process.
    alpn_protocols: []const []const u8 = &.{},
    /// The listener's key-exchange groups, most preferred first, as wire
    /// code points (`tls/group.zig`). Borrowed like `credentials`.
    groups: []const u16 = group.default_offer,
    /// The listener's #304 client-certificate policy, or null to ask no
    /// client for one. Its anchors are borrowed like `credentials`.
    client_auth: ?ClientAuth = null,
    /// #297: every certificate the listener holds, `credentials` first,
    /// when it holds more than one; empty otherwise. Borrowed like
    /// `credentials`.
    certificates: []const certificate_set.Choice = &.{},
    /// QUIC mode (#449, RFC 9001 §4), or null for TLS over TCP. The
    /// engine then runs the handshake at the message level — no records,
    /// no record protection — and hands its traffic secrets out to the
    /// QUIC connection, which protects packets itself; `alpn_protocols`
    /// is ignored for `quic_alpn`.
    quic: ?Quic = null,
};

/// What QUIC mode needs beyond TLS over TCP (#449).
pub const Quic = struct {
    /// This endpoint's transport parameters (RFC 9000 §18), encoded:
    /// copied at `init`, so the caller's need not outlive it.
    transport_parameters: []const u8,
};

/// The one protocol a QUIC listener offers (RFC 9114 §3.1).
pub const quic_alpn: []const []const u8 = &.{"h3"};

/// zssl's QUIC vocabulary, re-exported so the QUIC endpoint — outside
/// `src/tls/`, where zssl may not be imported — can name it: the
/// encryption levels CRYPTO bytes and secrets belong to.
pub const QuicLevel = zssl.quic.Level;
/// A traffic secret, borrowed: valid until the engine's next call.
pub const QuicSecret = zssl.quic.Secret;
/// The suite a secret is for, named as h3 names its own.
pub const QuicCipherSuite = zssl.cipher_suite.CipherSuite;
/// The code a failed handshake closes the connection with (RFC 9001
/// §4.8): CRYPTO_ERROR's 0x100 plus the alert, or PROTOCOL_VIOLATION.
pub const quicErrorCode = zssl.quic.errorCode;

/// Where a QUIC handshake's output goes (#449): CRYPTO bytes to frame at a
/// level, a traffic secret to install, the client's transport
/// parameters, and the handshake's confirmation. Every slice is borrowed
/// and valid only for the call. An error from the sink ends the handshake.
pub const QuicSink = struct {
    ctx: *anyopaque,
    crypto: *const fn (ctx: *anyopaque, level: QuicLevel, bytes: []const u8) error{QuicSinkRefused}!void,
    secret: *const fn (ctx: *anyopaque, secret: *const QuicSecret) error{QuicSinkRefused}!void,
    transportParameters: *const fn (ctx: *anyopaque, bytes: []const u8) error{QuicSinkRefused}!void,
    connected: *const fn (ctx: *anyopaque) void,
};

pub const ClientAuth = struct {
    /// DER trust anchors a client's chain must reach, parsed at load.
    anchors: []const []const u8,
    /// Refuse a client that presents no certificate (`certificate_required`)
    /// rather than completing unauthenticated.
    require: bool,
};

/// What one slot's plaintext buffer must be, given the head size the
/// operator chose. The closed form lives here rather than at the pool,
/// because only the engine knows its own floor — and both the startup
/// banner and the allocation itself have to arrive at the same number or
/// §5's printed total is a fiction.
///
/// One pool serves both protocols, so every slot is sized for whichever
/// use is wider: an L7 head, which accumulates until the parser is
/// satisfied and so may need `limits.head_buffer_bytes`, or a decrypt
/// step's own output.
pub fn plaintextBytesFor(head_buffer_bytes: u32) u32 {
    assert(head_buffer_bytes >= constants.head_buffer_bytes_min);
    assert(head_buffer_bytes <= constants.head_buffer_bytes_max);
    // The head destination, then the body's. The first has to cover a
    // whole L7 head as well as a decrypt; the second only ever holds
    // body bytes, so the floor is enough for it.
    const head = @max(head_buffer_bytes, plaintext_bytes_min);
    const bytes = head + plaintext_bytes_min;
    assert(bytes >= 2 * plaintext_bytes_min);
    return @intCast(bytes);
}

/// Bind this slot's plaintext destination. Called once at pool init, not
/// per session: the slab is startup memory and a slot keeps its slice for
/// the process, so `init` below can assume it is already there.
pub fn bindPlaintext(engine: *Engine, buffer: []u8, body: []u8, head_bytes: u32) void {
    assert(buffer.len >= plaintext_bytes_min);
    assert(body.len >= plaintext_bytes_min);
    assert(head_bytes >= constants.head_buffer_bytes_min);
    assert(head_bytes <= buffer.len);
    engine.head_bytes = head_bytes;
    // Distinct regions, which is the whole point of there being two: one
    // slab handing the same slice twice would reintroduce the aliasing
    // the split exists to remove, and silently.
    assert(buffer.ptr != body.ptr);
    engine.plaintext = buffer;
    engine.body_plaintext = body;
}

/// In-place init via out-pointer: `records` borrows `record_storage` and
/// `hs` borrows `reassembly`, so an Engine must never be copied after
/// init (the zoxy pool-slot rule).
pub fn init(engine: *Engine, config: *const Config) !void {
    assert(config.credentials.chain.len >= 1);
    assert(engine.plaintext.len >= plaintext_bytes_min); // bindPlaintext ran.
    assert(engine.body_plaintext.len >= plaintext_bytes_min);
    engine.tickets = config.tickets;
    engine.now_unix = config.now_unix;
    engine.client_anchors = if (config.client_auth) |auth| auth.anchors else &.{};
    engine.client_fingerprint = null;
    engine.client_names = .{};
    engine.client_cert_refused = false;
    assert(config.client_auth == null or engine.client_anchors.len >= 1);
    assert(config.alpn_protocols.len <= alpn.protocols_max);
    for (config.alpn_protocols) |token| assert(alpn.Protocol.fromToken(token) != null);
    assert(config.groups.len >= 1);
    assert(config.groups.len <= group.groups_max);
    for (config.groups) |code| assert(group.Group.fromWire(code) != null);
    engine.handshake_seed = config.key_share_seed;
    engine.handshake_random = config.random;
    engine.handshake_alpn = config.alpn_protocols;
    engine.handshake_groups = config.groups;
    engine.handshake_client_auth = config.client_auth;
    engine.certificates = config.certificates;
    assert(config.certificates.len != 1);
    if (config.certificates.len > 0) assert(config.certificates[0].credentials == config.credentials);
    engine.certificate_chosen = config.certificates.len == 0;
    engine.chosen_certificate = 0;
    engine.quic_transport_parameters_len = 0;
    if (config.quic) |quic| {
        assert(quic.transport_parameters.len >= 1);
        assert(quic.transport_parameters.len <= engine.quic_transport_parameters.len);
        @memcpy(engine.quic_transport_parameters[0..quic.transport_parameters.len], quic.transport_parameters);
        engine.quic_transport_parameters_len = @intCast(quic.transport_parameters.len);
        engine.handshake_alpn = quic_alpn;
    }
    engine.credentials = null;
    // Pins them (#538). Nothing from here on may fail: an `init` that
    // failed is given back without the `deinit` that lets them go.
    engine.startHandshake(config.credentials);
    engine.records = .init(&engine.record_storage);
    engine.outbox_len = 0;
    engine.outbox_sent = 0;
    engine.close_staged = false;
    engine.peer_closed = false;
    engine.refused = false;
    assert(!engine.isConnected());
}

/// Build zssl's handshake for `credentials` from the inputs `init` kept.
/// Called once from `init`, and once more if the ClientHello names a
/// certificate other than the default (#297) — before zssl has read a
/// byte, so the restart discards nothing.
fn startHandshake(engine: *Engine, credentials: *const Credentials) void {
    assert(credentials.chain.len >= 1);
    engine.letGoOfCredentials();
    credentials.pin();
    engine.credentials = credentials;
    // The seed *is* the secret: no keypair to generate ahead of the
    // hello, and no failure to shed — #222's livelock lived in a fallible
    // P-256 keygen this path does not have. zssl takes whichever prefix
    // the settled group needs, and `fitSecret` makes every prefix one it
    // takes as drawn: a P-256 or P-384 scalar never zero, never at or
    // past the order.
    var key_share_private: [key_share_seed_bytes]u8 = engine.handshake_seed;
    key_exchange.fitSecret(&key_share_private);
    defer std.crypto.secureZero(u8, &key_share_private);
    engine.hs = .init(&.{
        .credentials = &credentials.inner,
        .server_random = engine.handshake_random,
        .key_share_private = key_share_private,
        // The listener's `tls.groups`: X25519MLKEM768 first by default,
        // then the classical three (§4). Of the groups a client shared,
        // the first here wins; a client that shared none of them is
        // retried into the first it supports.
        .groups = engine.handshake_groups,
        .alpn_protocols = engine.handshake_alpn,
        .reassembly = &engine.reassembly,
        .flight = &engine.flight,
        .quic = if (engine.isQuic()) .{
            .transport_parameters = engine.quic_transport_parameters[0..engine.quic_transport_parameters_len],
        } else null,
        // Offered only when this deployment can actually open one. A
        // lookup that always answers null would work too, but saying so
        // in the config keeps "resumption is off" a single readable fact
        // rather than a callback that turns out to never succeed.
        .psk_lookup = if (engine.tickets != null) .{
            .context = engine,
            .lookup = openOfferedTicket,
        } else null,
        // zssl runs the protocol — CertificateRequest, the client's
        // CertificateVerify against its leaf — and hands the chain here,
        // where the anchors and the clock are (#304).
        .client_auth = if (engine.handshake_client_auth) |auth| .{
            .require = auth.require,
            .chain_verifier = .{ .context = engine, .verify = verifyClientChain },
        } else null,
    });
}

/// Choose the certificate the ClientHello selects — by its server name
/// (#297), then by what its signature_algorithms can verify (#411) — from
/// the bytes received so far and before zssl reads any of them. A
/// hello not yet whole decides nothing: zssl cannot read a partial record
/// either, so the next delivery asks again. One that will not parse, or
/// spans records, keeps the default — zssl will judge it on its own terms.
///
/// That is also why restarting the handshake is safe: an undecided engine
/// has only ever seen part of one record, which zssl consumed none of, so
/// a later hello (one after a HelloRetryRequest) can never land here.
fn chooseCertificate(engine: *Engine) void {
    assert(!engine.certificate_chosen);
    assert(engine.certificates.len >= 2);
    assert(engine.records.start == 0);
    const pending = engine.records.buffer[engine.records.start..engine.records.used];
    const hello: client_hello.Hello = switch (client_hello.parse(pending)) {
        .need_more => return,
        .invalid => .{ .server_name = null },
        .ok => |hello| hello,
    };
    engine.chooseFor(&hello);
}

/// The choice itself, once a hello is parsed — over TCP or QUIC alike:
/// select by `hello` and, unless the handshake already runs under the
/// certificate chosen, restart it under that one.
fn chooseFor(engine: *Engine, hello: *const client_hello.Hello) void {
    assert(!engine.certificate_chosen);
    assert(engine.chosen_certificate == 0);
    engine.certificate_chosen = true;
    const chosen = certificate_set.select(engine.certificates, hello);
    assert(chosen < engine.certificates.len);
    engine.chosen_certificate = chosen;
    // Compared by the pair and not its place: the default this handshake
    // began with may have been renewed since (#538), and what was chosen,
    // by its names and its key's schemes, is the one there now.
    const credentials = engine.certificates[chosen].credentials;
    if (engine.credentials.? == credentials) return;
    engine.hs.deinit();
    engine.startHandshake(credentials);
}

/// Which of the listener's certificates this handshake presents (#297):
/// 0, the default, unless the ClientHello chose another.
pub fn chosenCertificate(engine: *const Engine) usize {
    if (engine.chosen_certificate > 0) assert(engine.chosen_certificate < engine.certificates.len);
    return engine.chosen_certificate;
}

/// Whether this handshake's CertificateVerify was signed with an RSA key
/// (#411) — what `tls_rsa_signed` counts, the loop's ~0.5–2.4 ms. A
/// resumed handshake signs nothing, whatever its listener holds.
pub fn signedWithRsa(engine: *const Engine) bool {
    assert(engine.isConnected());
    if (engine.isResumed()) return false;
    return engine.hs.signature_scheme.keyKind() == .rsa;
}

pub fn deinit(engine: *Engine) void {
    engine.hs.deinit();
    engine.letGoOfCredentials();
}

/// The handshake is over, or is starting again under another certificate.
fn letGoOfCredentials(engine: *Engine) void {
    const held = engine.credentials orelse return;
    held.unpin();
    engine.credentials = null;
}

pub fn isConnected(engine: *const Engine) bool {
    return engine.hs.state == .connected;
}

/// Whether this engine runs QUIC's handshake (#449) rather than TLS over
/// TCP.
pub fn isQuic(engine: *const Engine) bool {
    assert(engine.quic_transport_parameters_len <= engine.quic_transport_parameters.len);
    return engine.quic_transport_parameters_len > 0;
}

/// Feed QUIC CRYPTO bytes received at `level`, in order (#449): every
/// event they produce goes to `sink` before this returns. Answers how many
/// of `bytes` were taken — all of them, or none while the ClientHello is
/// still arriving on a listener with certificates to choose between,
/// since the choice reads the whole hello before zssl reads a byte. The
/// caller leaves untaken bytes where they are and feeds them again with
/// more. An error, zssl's or the sink's, ends the handshake: the engine
/// takes no more bytes, and the connection closes with `quicErrorCode`.
pub fn quicCrypto(engine: *Engine, level: QuicLevel, bytes: []const u8, sink: *const QuicSink) !usize {
    assert(engine.isQuic());
    assert(bytes.len >= 1);
    if (!engine.certificate_chosen) {
        // Only the Initial level can carry the hello; a peer whose first
        // bytes arrive anywhere else is refused, as zssl refuses them.
        if (level != .initial) return error.UnexpectedMessage;
        const hello = zssl.quic.firstMessage(bytes) orelse return 0;
        engine.chooseQuicCertificate(hello);
    }
    var next_event = try engine.hs.handleCrypto(level, bytes, &engine.out);
    // Bounded: `drainCrypto` answers null once the step's events are
    // out, and a step's are a flight's — a handful, each named below.
    while (next_event) |event| : (next_event = try engine.hs.drainCrypto(&engine.out)) {
        switch (event) {
            .crypto => |crypto| try sink.crypto(sink.ctx, crypto.level, crypto.bytes),
            .secret => |secret| try sink.secret(sink.ctx, &secret),
            .transport_parameters => |parameters| try sink.transportParameters(sink.ctx, parameters),
            .connected => sink.connected(sink.ctx),
        }
    }
    if (engine.isConnected()) engine.letGoOfCredentials();
    return bytes.len;
}

/// `chooseCertificate` for QUIC (#449): the hello is a bare handshake
/// message, whole, rather than the first record's fragment.
fn chooseQuicCertificate(engine: *Engine, hello_message: []const u8) void {
    assert(!engine.certificate_chosen);
    assert(engine.certificates.len >= 2);
    const hello: client_hello.Hello = switch (client_hello.parseMessage(hello_message)) {
        .need_more => unreachable, // A whole message, by `firstMessage`.
        .invalid => .{ .server_name = null },
        .ok => |hello| hello,
    };
    engine.chooseFor(&hello);
}

/// A NewSessionTicket for a QUIC client (#449): the bare message, which
/// the caller frames as CRYPTO at the application level at once — it
/// lives in the engine's `out` buffer, valid only until the engine's next
/// call. Made by `newSessionTicket`, as `sendSessionTicket`'s is over TCP,
/// and never with early data.
pub fn quicSessionTicket(
    engine: *Engine,
    ticket_nonce: []const u8,
    age_add: u32,
    seal_nonce: [Tickets.nonce_bytes]u8,
) ![]const u8 {
    assert(engine.isQuic());
    assert(engine.isConnected());
    assert(ticket_nonce.len >= 1);
    return engine.newSessionTicket(ticket_nonce, age_add, seal_nonce);
}

/// Where the next read's ciphertext goes. Reading straight into the
/// record buffer is what keeps the wire path copy-free — there is no
/// second buffer between the socket and reassembly.
///
/// Capped at `tls_read_chunk_bytes` rather than handing out everything
/// free, because what one read delivers is what bounds one decrypt's
/// output, and `plaintext_bytes_min` is sized against that cap.
///
/// Never empty, and asserted rather than reported: `writable` reclaims
/// what `next` has consumed, so a drained buffer offers all of itself and
/// a partly drained one offers everything past the fragment still
/// arriving. A caller has no useful second move if that were false, and
/// an error return would only push the same dead end one frame up.
pub fn recvBuffer(engine: *Engine) []u8 {
    const writable = engine.records.writable();
    assert(writable.len > 0);
    const take = @min(writable.len, constants.tls_read_chunk_bytes);
    assert(take > 0);
    return writable[0..take];
}

/// Report `n` bytes landed in the buffer `recvBuffer` handed out, and
/// drive whatever they complete. Any error is the connection's: the
/// caller tears down.
pub fn received(engine: *Engine, n: usize, sink: *const Sink) !void {
    assert(n > 0);
    assert(n <= constants.tls_read_chunk_bytes);
    // What `pump` may stage: a handshake burst before the session is up, a
    // bounded run of KeyUpdate answers after. Staging appends, so an
    // in-flight send is undisturbed — its slice sits earlier in the
    // outbox and never moves — but only while the append fits, which is
    // what this demands.
    const room_needed: usize = if (engine.isConnected())
        key_update_burst_bytes_max
    else
        server_hello_bytes_max + flight_bytes_max;
    assert(engine.outboundRoom() >= room_needed);
    engine.records.advance(n);
    if (!engine.certificate_chosen) engine.chooseCertificate();
    try engine.pump(sink);
    if (engine.isConnected()) engine.letGoOfCredentials();
}

/// Feed ciphertext the caller already holds — bytes that arrived before
/// the engine existed, or a test's. Consumes all of `wire`: each
/// iteration stages a chunk and drains every complete record, so the
/// record buffer's free space is reclaimed between chunks.
///
/// The read path uses `recvBuffer`/`received` instead and copies nothing.
pub fn feed(engine: *Engine, wire: []const u8, sink: *const Sink) !void {
    var remaining = wire;
    // Bounded: every iteration moves at least one byte out of `remaining`
    // — `recvBuffer` is never empty — so this runs at most `wire.len`
    // times and normally once.
    while (remaining.len > 0) {
        const destination = engine.recvBuffer();
        const take = @min(destination.len, remaining.len);
        assert(take > 0);
        @memcpy(destination[0..take], remaining[0..take]);
        remaining = remaining[take..];
        try engine.received(take, sink);
    }
}

comptime {
    // Both room requirements `received` states must be things a caller
    // can actually hold: the relay and the L7 path gate a read on
    // `emitted_record_bytes_max` of free outbox, so anything above that
    // would be an assert no caller could satisfy rather than a bound.
    assert(key_update_burst_bytes_max <= emitted_record_bytes_max);
    assert(server_hello_bytes_max + flight_bytes_max <= emitted_record_bytes_max);
}

/// Room left to stage. The relay drives both directions at once, so a
/// step may append while an earlier send is still in flight — safe,
/// because staged bytes never move and `outboundSent` credits off the
/// front, but only while the append fits.
pub fn outboundRoom(engine: *const Engine) usize {
    assert(engine.outbox_len <= engine.outbox.len);
    return engine.outbox.len - engine.outbox_len;
}

/// Ciphertext waiting for the transport; empty when there is nothing to
/// write. A later step may *append* while this slice is in flight —
/// staged bytes never move, so the in-flight region stays valid; only the
/// remainder grows.
pub fn outbound(engine: *const Engine) []const u8 {
    assert(engine.outbox_sent <= engine.outbox_len);
    return engine.outbox[engine.outbox_sent..engine.outbox_len];
}

/// Report `n` bytes written, which a short send makes a partial credit.
/// Once everything staged has gone out, the outbox resets to empty.
pub fn outboundSent(engine: *Engine, n: usize) void {
    assert(n <= engine.outbound().len);
    engine.outbox_sent += @intCast(n);
    assert(engine.outbox_sent <= engine.outbox_len);
    if (engine.outbox_sent == engine.outbox_len) {
        engine.outbox_len = 0;
        engine.outbox_sent = 0;
    }
}

/// Encrypt application data into the outbox. Handshake must be complete.
/// Chunked by the caller: `tls_app_chunk_bytes` is what the outbox is
/// sized against, so a larger plaintext has nowhere to go.
pub fn sendApp(engine: *Engine, bytes: []const u8) !void {
    // A peer's close_notify ends our reads, not our writes (RFC 8446 §6.1).
    assert(engine.hs.writable());
    assert(bytes.len > 0);
    assert(bytes.len <= constants.tls_app_chunk_bytes);
    assert(engine.outboundRoom() >= app_record_bytes_max);
    const wire = try engine.hs.sendApplicationData(bytes, &engine.out);
    assert(wire.len > bytes.len); // Record header + AEAD tag overhead.
    engine.stage(wire);
}

/// What one NewSessionTicket costs the outbox: the encoded message plus
/// a handshake record's header and AEAD tag. The message is dominated by
/// the ticket itself, which is fixed-size, so this is a closed form and
/// not an estimate.
/// The 256 covers the record header and AEAD tag, on
/// `control_record_bytes_max`'s own reasoning.
const session_ticket_record_bytes_max: usize = session_ticket_bytes_max + 256;

/// One NewSessionTicket message, bare, as QUIC carries it (#455): the
/// ticket and the 128 octets of fields around it (lifetime, age add,
/// nonce, extensions).
pub const session_ticket_bytes_max: usize = Tickets.ticket_bytes + 128;

comptime {
    // Both tickets are staged into an outbox the transport has not begun
    // draining, so they must fit beside each other or the second would
    // trip `stage`'s invariant rather than shed.
    assert(outbox_bytes >= constants.tls_tickets_per_handshake *
        session_ticket_record_bytes_max);
}

/// Stage one NewSessionTicket: derive this session's resumption PSK,
/// seal it into a ticket only this server can open, and encrypt the
/// message onto the application stream (RFC 8446 §4.6.1).
///
/// Call after processing the client's Finished. The ticket flight can
/// carry the TCP ACK for Finished, releasing a client's first request
/// if Nagle is holding that write (§4).
///
/// The randomness is passed in rather than drawn: the engine has no I/O,
/// and a seeded simulator must be able to replay a ticket byte for byte
/// (§9). `seal_nonce` must never repeat under one sealing key — it is a
/// GCM nonce, and a repeat there is not a weak ticket but a broken one.
pub fn sendSessionTicket(
    engine: *Engine,
    ticket_nonce: []const u8,
    age_add: u32,
    seal_nonce: [Tickets.nonce_bytes]u8,
) !void {
    assert(engine.isConnected());
    assert(ticket_nonce.len >= 1);
    assert(engine.outboundRoom() >= session_ticket_record_bytes_max);
    const wire = try engine.newSessionTicket(ticket_nonce, age_add, seal_nonce);
    engine.stage(wire);
}

/// One NewSessionTicket, over either transport: this session's
/// resumption PSK derived and sealed into a ticket only this server can
/// open, and the message zssl makes of it — a sealed record over TCP, a
/// bare message for QUIC's CRYPTO — in `out` until the engine's next call.
fn newSessionTicket(
    engine: *Engine,
    ticket_nonce: []const u8,
    age_add: u32,
    seal_nonce: [Tickets.nonce_bytes]u8,
) ![]const u8 {
    assert(engine.isConnected());
    assert(ticket_nonce.len >= 1);
    const tickets = engine.tickets orelse return error.NoTicketKeys;
    var psk_buffer: [Tickets.psk_bytes_max]u8 = undefined;
    const psk = engine.hs.resumptionPsk(ticket_nonce, &psk_buffer);
    var ticket: [Tickets.ticket_bytes]u8 = undefined;
    const sealed = try tickets.seal(&ticket, psk, engine.hs.cipherSuite(), engine.now_unix, seal_nonce);
    const message = try engine.hs.sendNewSessionTicket(&.{
        .lifetime_s = constants.tls_ticket_lifetime_s,
        .age_add = age_add,
        .ticket_nonce = ticket_nonce,
        .ticket = sealed,
    }, &engine.out);
    assert(message.len >= 1);
    return message;
}

/// True when this handshake resumed a previous session rather than
/// running a full one — an offered ticket that opened, and that zssl then
/// selected. The counter this feeds is the only way to tell resumption
/// *working* from resumption merely *configured*.
pub fn isResumed(engine: *const Engine) bool {
    return engine.hs.resumed;
}

/// zssl asking whether an offered ticket is one of ours. Called during
/// the handshake, synchronously, with the identity the client sent.
///
/// Null for every failure — not ours, not intact, expired — because the
/// answer a peer is entitled to is only that resumption did not happen.
/// A full handshake follows either way, so nothing is lost but a round
/// trip's worth of work. Answering with the PSK is *not* the same as
/// accepting: zssl verifies the binder against it next, and a recognised
/// identity whose binder does not check aborts the handshake rather than
/// falling back (§4.2.11) — a replayed identity is refused, not
/// downgraded.
///
/// The obfuscated age goes unread. Ageing a ticket out is this side's
/// job and is done against the sealed stamp, which the client cannot
/// move; the age it reports is the client's own arithmetic and worth
/// nothing as a bound.
fn openOfferedTicket(
    context: *anyopaque,
    identity: []const u8,
    obfuscated_age: u32,
    psk_out: *[zssl.cipher_suite.hash_bytes_max]u8,
) ?zssl.ServerHandshake.Psk {
    _ = obfuscated_age;
    const engine: *Engine = @ptrCast(@alignCast(context));
    const tickets = engine.tickets orelse return null;
    const opened = tickets.open(
        identity,
        &engine.psk_storage,
        engine.now_unix,
        constants.tls_ticket_lifetime_s,
    ) orelse return null;
    assert(opened.psk.ptr == &engine.psk_storage);
    assert(opened.psk.len <= psk_out.len);
    @memcpy(psk_out[0..opened.psk.len], opened.psk);
    // 0-RTT is not offered (§4): a replayed ticket buys a resumed
    // handshake and nothing else, which is what lets these tickets be
    // multi-use without the replay table that would defeat the point.
    // `early_data` is left null for that reason, and `issued` because
    // RFC 8446 §4.6.1's lifetime is enforced above against the sealed
    // stamp — a number the client cannot move — rather than by zssl
    // against a clock this engine does not hand it (`Config.now_ms` is
    // null).
    return .{ .psk_bytes = @intCast(opened.psk.len), .kind = .resumption };
}

/// Stage an orderly TLS close (close_notify) for the transport.
pub fn sendClose(engine: *Engine) !void {
    assert(!engine.close_staged); // Said goodbye twice.
    assert(engine.outboundRoom() >= control_record_bytes_max);
    const wire = try engine.hs.sendClose(&engine.out);
    assert(wire.len > 0);
    engine.stage(wire);
    engine.close_staged = true;
}

/// The application protocol this session negotiated, or null when none
/// was: the client offered no ALPN — served only where the listener offers
/// HTTP/1.1 (`refusesUnnamedClient`) — or the listener advertises none (an
/// `l4` one). Valid from the moment the ClientHello is answered.
pub fn alpnSelected(engine: *const Engine) ?alpn.Protocol {
    // QUIC's one protocol is h3, which no TCP offer may name (#449).
    assert(!engine.isQuic());
    const token = engine.hs.alpnSelected() orelse return null;
    assert(token.len >= 1);
    // Only canonical tokens are ever configured, so a selection — which
    // zssl takes from that list and nowhere else — is always one of them.
    const protocol = alpn.Protocol.fromToken(token);
    assert(protocol != null);
    return protocol;
}

/// Stage RFC 7301 §3.2's `no_application_protocol`: the client offered
/// ALPN and named nothing this listener speaks, and §3.2 makes the alert
/// a MUST. The transport flushes it and tears down.
///
/// Takes no description, deliberately. Every other handshake failure is a
/// bare teardown — telling a peer which step it failed is telling an
/// attacker — and this one is different only because the RFC requires an
/// answer whose content the client already knows: it asked for a protocol
/// and did not get it. One alert is the whole vocabulary.
pub fn refuseApplicationProtocol(engine: *Engine) void {
    assert(!engine.refused);
    assert(!engine.isConnected());
    assert(engine.outboundRoom() >= control_record_bytes_max);
    const wire = engine.hs.sendAlert(.no_application_protocol, &engine.out);
    assert(wire.len >= 1);
    engine.stage(wire);
    engine.refused = true;
}

/// A client that presented no certificate where the listener requires
/// one is owed RFC 8446 §4.4.2.4's `certificate_required` (#304) — it
/// says only what the client already knows, so it is no oracle. A chain
/// that fails verification gets the bare teardown every other failure
/// gets. zssl answers an empty record when the alert cannot be sealed;
/// then there is nothing to stage and the teardown goes alone.
pub fn refuseMissingCertificate(engine: *Engine) void {
    assert(!engine.refused);
    assert(!engine.isConnected());
    assert(engine.outboundRoom() >= control_record_bytes_max);
    const wire = engine.hs.sendAlert(.certificate_required, &engine.out);
    if (wire.len >= 1) engine.stage(wire);
    engine.refused = true;
}

/// Stage RFC 8446 §5.2's `bad_record_mac`: a record from the client
/// failed to decrypt — corrupted, forged or replayed — and the section
/// makes the alert a MUST. It is the one exception §4's bare teardown
/// takes for something the client may not know, and still no oracle: only
/// a record altered on its way fails, so the alert tells its sender
/// nothing it did not do. Answers whether it was staged — there is room
/// for it, and keys to seal it under (zssl answers an empty record past
/// §5.5's sequence space). The transport flushes it ahead of its close.
pub fn stageRecordAlert(engine: *Engine) bool {
    const room = engine.outboundRoom();
    if (room < control_record_bytes_max) return false;
    const wire = engine.hs.sendAlert(.bad_record_mac, &engine.out);
    if (wire.len == 0) return false;
    assert(wire.len <= control_record_bytes_max);
    engine.stage(wire);
    assert(engine.outboundRoom() == room - wire.len);
    return true;
}

/// §5.2's alert in the handshake — a client's Finished that did not
/// decrypt, say — answered as a refusal is: flushed, then the close
/// lingers (`isRefused`). Answers whether it was staged; when it was not,
/// the teardown goes alone, as every other handshake failure's does.
pub fn refuseCorruptRecord(engine: *Engine) bool {
    assert(!engine.refused);
    assert(!engine.isConnected());
    if (!engine.stageRecordAlert()) return false;
    engine.refused = true;
    return true;
}

/// A listener offering `h2` alone speaks nothing a client that named no
/// protocol could use (§4): HTTP/2 over TLS is reached through ALPN alone
/// (RFC 9113 §3.2), and the HTTP/1.1 such a client is assumed to speak is
/// not on its list. Asked at the server's answer to the hello — the real
/// one, not a HelloRetryRequest, after which a second hello is answered
/// afresh — so a refusal stages no ServerHello at all. No alert fits:
/// RFC 7301's `no_application_protocol` is for an offer with no overlap.
fn refusesUnnamedClient(engine: *const Engine) bool {
    if (engine.isConnected()) return false;
    if (engine.hs.state == .awaiting_retry_client_hello) return false;
    if (engine.hs.alpnSelected() != null) return false;
    assert(engine.quic_transport_parameters_len == 0 or !alpn.namesH2(engine.handshake_alpn));
    return alpn.namesH2(engine.handshake_alpn) and alpn.withoutH2(engine.handshake_alpn).len == 0;
}

/// The verified client's names (#432), or null with no verified client.
pub fn clientNames(engine: *const Engine) ?*const trust.ClientNames {
    if (engine.client_fingerprint == null) return null;
    assert(engine.client_names.count <= engine.client_names.entries.len);
    return &engine.client_names;
}

/// The verified client's leaf fingerprint (#304), or null when the
/// listener asked for none or the client was let in without one.
pub fn clientFingerprint(engine: *const Engine) ?*const [trust.fingerprint_bytes]u8 {
    if (engine.client_fingerprint) |*fingerprint| return fingerprint;
    return null;
}

/// The fingerprint's width as lowercase hex: what the origin's header
/// and the access log carry (#304).
pub const client_fingerprint_hex_bytes: u32 = 2 * trust.fingerprint_bytes;

/// The verified client's fingerprint as lowercase hex, written into
/// `out`, or null when there is none. One formatter for the header and
/// the log line, so the two can never spell one client two ways.
pub fn clientFingerprintHex(
    engine: *const Engine,
    out: *[client_fingerprint_hex_bytes]u8,
) ?[]const u8 {
    const fingerprint = engine.clientFingerprint() orelse return null;
    out.* = std.fmt.bytesToHex(fingerprint.*, .lower);
    assert(out.len == client_fingerprint_hex_bytes);
    return out;
}

/// Whether a presented client chain was refused (#304).
pub fn clientCertRefused(engine: *const Engine) bool {
    return engine.client_cert_refused;
}

/// zssl's chain verifier for #304: the client's chain, leaf first, while
/// its bytes are live. The fingerprint is taken here for that reason.
fn verifyClientChain(context: *anyopaque, chain: zssl.certificate_list.CertificateList) bool {
    const engine: *Engine = @ptrCast(@alignCast(context));
    assert(engine.client_anchors.len >= 1);
    assert(engine.client_fingerprint == null);
    var entries: [trust.chain_max][]const u8 = undefined;
    var count: u32 = 0;
    var iterator = chain.iterator();
    // A list that will not iterate, or runs past the longest chain this
    // proxy verifies, is refused whole — never verified on a prefix.
    while (iterator.next() catch return refuseClientChain(engine)) |entry| {
        if (count == trust.chain_max) return refuseClientChain(engine);
        entries[count] = entry;
        count += 1;
    }
    assert(count <= trust.chain_max);
    // An empty list is the client saying it has none (§4.4.2). zssl hands
    // it here too, and decides at the client's Finished whether that is
    // `certificate_required` or an unauthenticated session — `require`'s
    // call, not this verifier's. There is simply no identity to keep.
    if (count == 0) return true;
    const now_sec = std.math.cast(i64, engine.now_unix) orelse return refuseClientChain(engine);
    if (!trust.verifyClientChain(engine.client_anchors, entries[0..count], now_sec)) {
        return refuseClientChain(engine);
    }
    engine.client_fingerprint = trust.leafFingerprint(entries[0]);
    trust.clientNames(entries[0], &engine.client_names);
    return true;
}

fn refuseClientChain(engine: *Engine) bool {
    assert(engine.client_fingerprint == null);
    engine.client_cert_refused = true;
    return false;
}

/// True once a refusal is staged: `refuseApplicationProtocol`,
/// `refuseMissingCertificate` or `refuseCorruptRecord`.
pub fn isRefused(engine: *const Engine) bool {
    return engine.refused;
}

comptime {
    // The refusal is one alert record: it has to fit both the buffer zssl
    // renders it into and the staging room the caller is promised.
    assert(zssl.ServerHandshake.alert_bytes_min <= zssl.ServerHandshake.out_bytes_min);
    assert(zssl.ServerHandshake.alert_bytes_min <= control_record_bytes_max);
    // And the vocabulary has to fit what zssl's server will accept as an
    // offer, or a valid config would trip `ServerHandshake.init`'s assert.
    assert(alpn.protocols_max <= zssl.client_messages.alpn_protocols_max);
    assert(alpn.protocol_bytes_max <= zssl.client_messages.alpn_protocol_bytes_max);
}

/// True once `sendClose` has staged this session's close_notify: the
/// transport's answer to "is this the last thing I will ever send here?",
/// which survives the outbox draining out from under it.
pub fn closeStaged(engine: *const Engine) bool {
    return engine.close_staged;
}

/// True once the peer's close_notify has arrived: an in-band EOF that no
/// socket-level EOF need follow, so a caller seeing an empty decrypt asks
/// this to tell "the record was a fragment" from "the stream ended".
pub fn peerClosed(engine: *const Engine) bool {
    return engine.peer_closed;
}

/// Stage ciphertext for the transport. Overflow is impossible by
/// construction — the outbox covers the largest burst one step can
/// produce, and `outboundRoom` bounds what a caller may add on top of an
/// in-flight send — so it is an invariant violation, not a condition to
/// shed.
fn stage(engine: *Engine, wire: []const u8) void {
    assert(wire.len > 0);
    assert(engine.outbox_len + wire.len <= engine.outbox.len);
    @memcpy(engine.outbox[engine.outbox_len..][0..wire.len], wire);
    engine.outbox_len += @intCast(wire.len);
}

/// Drain every complete record the last chunk made available.
fn pump(engine: *Engine, sink: *const Sink) !void {
    // Bounded: `next()` consumes a record per iteration from a buffer no
    // chunk refills mid-pump, so it runs at most as many times as there
    // are whole records staged.
    while (try engine.records.next()) |wire_record| {
        assert(wire_record.len > 0);
        // One record may carry several post-handshake messages — RFC
        // 8446 §5.1 permits it and both Go and OpenSSL pack them — so
        // zssl hands the first back from `handleRecord` and the rest
        // from `drain`, and a caller that stops early is told
        // `error.EventsPending` on the *next* record rather than losing
        // an event silently.
        //
        // Bounded: `drain` answers null once the assembler holds no
        // further complete message, and zssl's own flood guard caps how
        // many one record may hold.
        var next_event = try engine.hs.handleRecord(wire_record, &engine.out);
        while (next_event) |event| : (next_event = try engine.hs.drain(&engine.out)) {
            switch (event) {
                // One arm where ztls had three. zssl assembles the
                // server flight before it seals it and answers a
                // KeyUpdate from inside the machine, so everything the
                // peer is owed arrives as bytes to put on the wire —
                // there is no borrowed-buffer handshake to complete
                // afterwards.
                .send => |wire| {
                    assert(wire.len > 0);
                    if (engine.refusesUnnamedClient()) return error.ApplicationProtocolUnnamed;
                    engine.stage(wire);
                },
                .application_data => |bytes| {
                    // The one place a peer chooses how many bytes land
                    // in a zoxy buffer, so it is checked rather than
                    // assumed — §5's sizing for `plaintext` is exactly
                    // this bound. zssl enforces it too (`protect.open`
                    // refuses a longer record), so this is the second of
                    // two locks on the same door; an error rather than
                    // an assert, because the input is the peer's and so
                    // should the consequence be.
                    if (bytes.len > plaintext_record_bytes_max) {
                        return error.RecordTooLarge;
                    }
                    sink.appData(sink.ctx, bytes);
                },
                // Unreachable by construction and refused rather than
                // asserted: RFC 8446 §8's three opt-ins are all absent
                // here — no clock is handed to zssl, no strike register,
                // and every ticket this engine issues advertises no early
                // data, so accepted 0-RTT cannot arrive. If a future pin
                // makes it possible, the connection dies rather than the
                // proxy relaying bytes that are neither forward secret
                // nor replay-proof (§4).
                .early_data => return error.UnexpectedEarlyData,
                .closed => {
                    engine.peer_closed = true;
                    sink.closed(sink.ctx);
                },
                // The handshake completing is not news to the transport:
                // it asks `isConnected` when it needs to know, and the
                // bytes that carried it were staged by the `.send`
                // before this.
                .connected => {},
            }
        }
    }
}
