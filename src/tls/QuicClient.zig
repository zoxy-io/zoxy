//! A QUIC handshake's client side (#449): zssl's client in QUIC mode,
//! reporting to the same sink a server's engine reports to
//! (`Engine.QuicSink`), so whatever feeds h3 from one feeds it from the
//! other.
//!
//! zoxy serves QUIC and never dials it, so nothing on the serving path
//! uses this. It is the client the HTTP/3 tests and the simulator's
//! HTTP/3 clients handshake with — the reason it lives here, where zssl
//! may be imported, rather than beside them. It verifies no chain or name:
//! a test's chain is throwaway, and what is under test is the server. The
//! leaf's signature it does verify, and keeps the leaf's key, for a gate
//! asking which certificate a name chose (#297).

const std = @import("std");
const zssl = @import("zssl");

const Engine = @import("Engine.zig");
const group = @import("group.zig");
const key_exchange = @import("key_exchange.zig");

/// A ticket held between two connections, as the TCP test client holds
/// one: the bytes and the PSK, outliving the session that issued them.
pub const SessionTicket = @import("TestClient.zig").SessionTicket;

const assert = std.debug.assert;

const QuicClient = @This();

hs: zssl.ClientHandshake,
out: [zssl.ClientHandshake.out_bytes_min]u8,
reassembly: [reassembly_bytes]u8,
/// The handshake completed: the server's Finished verified, the client's
/// own sent.
connected: bool,
/// NewSessionTickets the server sent (#455).
tickets: u32,
/// The first of them, with the PSK derived while this session was alive:
/// what a later client offers back to resume. Meaningful once
/// `ticket.identity_bytes` is non-zero.
ticket: SessionTicket,
/// The handshake resumed the session the offered ticket named, rather
/// than running a full one: set once it connects, readable after
/// `deinit`.
resumed: bool,
/// The leaf's public key, copied out once the handshake connects (#297):
/// the transport deinits `hs` when it ends, and a gate reads this after.
server_key: [zssl.peer_certificate.public_key_bytes_max]u8,
server_key_bytes: u16,
/// The suite the session keyed under, kept once it connects: readable after
/// `deinit`, as the key is.
suite: ?CipherSuite,
/// The key-exchange group it keyed under, as a wire code point: kept the
/// same way.
key_exchange_group: ?u16,

/// A TLS 1.3 cipher suite (RFC 8446 §B.4), as zssl names them: what the
/// hello offers, and what the session keys under.
pub const CipherSuite = zssl.cipher_suite.CipherSuite;
/// What a hello offers unless told otherwise: all three, AES-128-GCM first.
pub const offer_default: []const CipherSuite = &zssl.cipher_suite.offer_default;
/// The key-exchange offers a gate picks between: the classical groups, a
/// hello that fits one Initial datagram, and zoxy's default, the hybrid
/// first, whose hello takes two.
pub const groups_classical: []const u16 = group.classical_offer;
pub const groups_default: []const u16 = group.default_offer;

/// What a server's flight may need reassembled before the client reads it:
/// a certificate chain of a few kilobytes, with room to spare.
pub const reassembly_bytes: u32 = 16 * 1024;

pub const Config = struct {
    server_name: []const u8,
    /// This client's transport parameters, encoded (RFC 9000 §18).
    transport_parameters: []const u8,
    /// The client random, then what every key-exchange secret is stretched
    /// from: the caller's entropy, so a simulator's seed decides the
    /// handshake.
    seed: [64]u8,
    /// What the hello offers in `supported_groups`, most preferred first.
    /// The hybrid's share does not fit one Initial datagram beside the
    /// rest of the hello, so offering it first is how a gate sends a
    /// ClientHello across two (RFC 9001 §4.3).
    groups: []const u16 = group.classical_offer,
    /// The suites the hello offers, in preference order. The server picks
    /// from these alone, so offering one keys the session under it: what
    /// a gate sweeps ChaCha20-Poly1305 and AES-256-GCM through, which the
    /// server's own preference never picks over AES-128-GCM.
    cipher_suites: []const CipherSuite = &zssl.cipher_suite.offer_default,
    /// Offer this ticket in the hello (#455): the server resumes the
    /// session it names, or ignores it and runs a full handshake. Must
    /// outlive the handshake.
    resume_with: ?*const SessionTicket = null,
};

/// In place — the handshake borrows `reassembly` — and the ClientHello
/// handed to `sink` at once.
pub fn init(client: *QuicClient, config: *const Config, sink: *const Engine.QuicSink) error{QuicSinkRefused}!void {
    assert(config.transport_parameters.len >= 1);
    assert(config.server_name.len >= 1);
    client.connected = false;
    client.tickets = 0;
    client.ticket = .empty;
    client.resumed = false;
    client.server_key_bytes = 0;
    client.suite = null;
    client.key_exchange_group = null;
    const offer = key_exchange.clientOffer(config.groups, config.seed[32..64]);
    client.hs = zssl.ClientHandshake.init(&.{
        .client_random = config.seed[0..32].*,
        .key_share_private = offer.key_share_private,
        .retry_key_share_private = offer.retry_key_share_private,
        .groups = offer.groups,
        .key_shares = offer.key_shares,
        .server_name = config.server_name,
        .alpn_protocols = Engine.quic_alpn,
        .certificate_policy = .leaf_signature,
        .reassembly = &client.reassembly,
        .cipher_suites = config.cipher_suites,
        .resume_session = if (config.resume_with) |ticket| ticket.resumption() else null,
        .quic = .{ .transport_parameters = config.transport_parameters },
    });
    const hello = client.hs.startCrypto();
    assert(hello.level == .initial);
    try sink.crypto(sink.ctx, hello.level, hello.bytes);
}

/// The public key the server's leaf carried (#297), as
/// `std.crypto.Certificate` reads one out of a leaf; null for a handshake
/// that never connected, or resumed without one. Readable after `deinit`.
pub fn serverPublicKey(client: *const QuicClient) ?[]const u8 {
    if (client.server_key_bytes == 0) return null;
    assert(client.connected);
    assert(!client.resumed);
    return client.server_key[0..client.server_key_bytes];
}

fn keepServerKey(client: *QuicClient) void {
    assert(client.connected);
    const peer = &client.hs.peer;
    // `leaf_signature` verified it before the server's Finished could.
    assert(peer.seen and !peer.empty);
    const key = peer.publicKey();
    assert(key.len >= 1);
    assert(key.len <= client.server_key.len);
    @memcpy(client.server_key[0..key.len], key);
    client.server_key_bytes = @intCast(key.len);
}

pub fn deinit(client: *QuicClient) void {
    client.hs.deinit();
}

/// Feed the server's CRYPTO bytes received at `level`, in order: every
/// event they produce goes to `sink` before this returns.
pub fn deliver(client: *QuicClient, level: Engine.QuicLevel, bytes: []const u8, sink: *const Engine.QuicSink) !void {
    assert(bytes.len >= 1);
    var next_event = try client.hs.handleCrypto(level, bytes, &client.out);
    // Bounded: `drainCrypto` answers null once the step's events are out.
    while (next_event) |event| : (next_event = try client.hs.drainCrypto(&client.out)) {
        switch (event) {
            .crypto => |crypto| try sink.crypto(sink.ctx, crypto.level, crypto.bytes),
            .secret => |secret| try sink.secret(sink.ctx, &secret),
            .transport_parameters => |parameters| try sink.transportParameters(sink.ctx, parameters),
            .ticket => |issued| {
                client.tickets += 1;
                // The first only: a server issues several, and they are
                // interchangeable. One too long to keep is skipped, not an
                // error: the next ticket is offered the same room.
                if (client.ticket.identity_bytes == 0) _ = client.ticket.capture(&client.hs, &issued);
            },
            .connected => {
                assert(!client.connected);
                client.connected = true;
                client.resumed = client.hs.resumed;
                if (client.resumed) assert(client.hs.config.resume_session != null);
                // A resumed handshake sends no certificate (RFC 8446 §2.2):
                // there is no leaf's key to keep.
                if (!client.resumed) client.keepServerKey();
                client.suite = std.meta.activeTag(client.hs.ladder.?);
                client.key_exchange_group = client.hs.negotiated().?.group;
                assert(std.mem.indexOfScalar(u16, client.hs.config.groups, client.key_exchange_group.?) != null);
                // zssl refuses a ServerHello naming a suite it did not offer.
                assert(std.mem.indexOfScalar(CipherSuite, client.hs.config.cipher_suites, client.suite.?) != null);
                sink.connected(sink.ctx);
            },
        }
    }
}
