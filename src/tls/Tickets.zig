//! Stateless TLS 1.3 session tickets (DESIGN.md §4).
//!
//! A resumption ticket has to carry the session's PSK back to us. The
//! obvious shape is a server-side table keyed by ticket id — and that is
//! exactly what zoxy cannot have: a table sized for concurrent sessions
//! is memory that grows with traffic, and looking one up on the handshake
//! path is state the §5 budget would have to cover. So the ticket *is*
//! the state: the PSK is sealed into the bytes handed to the client, and
//! the server keeps only the key that seals them.
//!
//! That trade is what makes resumption free of per-session memory, and it
//! moves the security question onto the sealing key: anyone holding it
//! can recover every PSK it ever sealed. Hence two slots and rotation —
//! a key stops sealing before it stops opening, so tickets stay valid
//! across a rotation while the window in which any one key matters stays
//! bounded. Keys live in memory only: a restart invalidates every
//! outstanding ticket, which costs one full handshake per returning
//! client and keeps a stolen disk worthless.
//!
//! Rotation is driven from the seal (`dueForRotation`), not from a timer:
//! the bound that matters is how long one key goes on *sealing*, and a
//! proxy serving no handshakes seals nothing, so a rotation it slept
//! through would buy nothing — while an armed periodic timer would buy an
//! op the drain must cancel and quiescence must count. The interval is
//! `constants.tls_ticket_key_rotation_s` and is asserted to be at least a
//! ticket's lifetime, which is what makes two slots enough: a ticket
//! sealed the instant before a rotation is still openable for every
//! second it is valid.
//!
//! 0-RTT is deliberately not offered (`max_early_data_size` is never
//! set), so a replayed ticket buys an attacker a resumed handshake and
//! nothing else — no replayed application data. That is why these
//! tickets are multi-use: single-use would need the very table this
//! design exists to avoid.

const std = @import("std");

const zssl = @import("zssl");

const assert = std.debug.assert;

const Tickets = @This();

/// AES-256-GCM: a 32-byte key, 12-byte nonce, 16-byte tag. Chosen over
/// ChaCha20-Poly1305 because every target that runs zoxy in production
/// has AES-NI, and this is on the handshake path.
const Aead = std.crypto.aead.aes_gcm.Aes256Gcm;
pub const key_bytes = Aead.key_length;
pub const nonce_bytes = Aead.nonce_length;
const tag_bytes = Aead.tag_length;

/// The largest PSK any supported suite derives (SHA-384).
pub const psk_bytes_max = 48;

/// Sealed plaintext: the PSK and what is needed to use it again.
const payload_bytes = 1 + psk_bytes_max + 2 + 8;

/// A sealed ticket on the wire: which key sealed it, the nonce, the
/// ciphertext, and the tag. Fixed size — the PSK length rides *inside*
/// the sealed payload rather than shortening the ticket, so a ticket's
/// length leaks nothing about the suite negotiated.
pub const ticket_bytes = 1 + nonce_bytes + payload_bytes + tag_bytes;

comptime {
    // The wire format caps an identity at 2^16-1, zssl's client at
    // `psk_identity_bytes_max` (3840), and this tree's test clients'
    // `SessionTicket` at 512. Held to 256, well inside all three: none is
    // close, but a future payload change should fail here rather than at
    // runtime.
    assert(ticket_bytes <= 256);
}

/// One sealing key and the generation that names it. `id` is carried in
/// the clear so opening picks a key instead of trying both.
const Slot = struct {
    id: u8,
    key: [key_bytes]u8,
    /// False before the first `rotate`, so a ticket cannot be opened by
    /// an uninitialised slot.
    live: bool,
};

/// Two slots: the one sealing now, and the one it replaced. Anything
/// older cannot be opened, which is what bounds a key's exposure.
slots: [2]Slot,
current: u1,
/// When the current key became the sealing key, in Unix seconds. What
/// `dueForRotation` measures against — the bound this module claims is
/// on how long one key goes on *sealing*, not on how long it exists.
sealing_since_unix: u64,
/// Monotonic generation counter, so a wrapped `id` never lets a stale
/// ticket match a fresh key.
next_id: u8,

/// Seeded, never drawn from entropy here: the caller supplies key
/// material so the simulator is deterministic and production reads it
/// from the kernel (§9). Both slots start dead; `rotate` installs the
/// first key.
pub fn init(tickets: *Tickets) void {
    tickets.slots = @splat(.{ .id = 0, .key = @splat(0), .live = false });
    tickets.current = 0;
    tickets.next_id = 1;
    tickets.sealing_since_unix = 0;
    // The property `ready` exists to report, pinned where it is
    // established: an uninitialised slot must never seal or open.
    assert(!tickets.ready());
}

/// Install `key` as the sealing key, demoting the previous one to
/// opening-only, and start its sealing clock at `now_unix`. Called at
/// startup and then whenever `dueForRotation` says so.
pub fn rotate(tickets: *Tickets, key: [key_bytes]u8, now_unix: u64) void {
    const next: u1 = if (tickets.current == 0) 1 else 0;
    tickets.slots[next] = .{ .id = tickets.next_id, .key = key, .live = true };
    tickets.current = next;
    tickets.sealing_since_unix = now_unix;
    // Skip 0 on wrap: it is the id of a dead slot.
    tickets.next_id = if (tickets.next_id == 255) 1 else tickets.next_id + 1;
    assert(tickets.slots[tickets.current].live);
}

/// Whether the current key has been sealing for `interval_s` or longer
/// (#202). Asked at the seal, not on a timer: the bound that matters is
/// how long one key goes on sealing, and a proxy with no handshakes is
/// sealing nothing — so a rotation it slept through would buy nothing,
/// while an armed timer would buy a periodic op the drain has to cancel
/// and quiescence has to count.
///
/// Saturating, so a wall clock that steps backwards reads as "not due"
/// rather than as a rotation every seal. A clock that steps *forwards*
/// rotates once and re-bases, which is the right answer to both.
pub fn dueForRotation(tickets: *const Tickets, now_unix: u64, interval_s: u32) bool {
    assert(interval_s >= 1);
    if (!tickets.ready()) return false;
    if (now_unix < tickets.sealing_since_unix) return false;
    const sealing_for = now_unix - tickets.sealing_since_unix;
    assert(sealing_for <= now_unix);
    return sealing_for >= interval_s;
}

/// True once a key has been installed; false means resumption is off.
pub fn ready(tickets: *const Tickets) bool {
    return tickets.slots[tickets.current].live;
}

pub const SealError = error{ NoKey, PskTooLong };

/// Seal `psk` and its suite into `out`, returning the ticket. `now_unix`
/// is stamped in so `open` can age it out.
pub fn seal(
    tickets: *const Tickets,
    out: *[ticket_bytes]u8,
    psk: []const u8,
    suite: zssl.cipher_suite.CipherSuite,
    now_unix: u64,
    nonce: [nonce_bytes]u8,
) SealError![]const u8 {
    if (!tickets.ready()) return error.NoKey;
    if (psk.len > psk_bytes_max) return error.PskTooLong;
    assert(psk.len >= 1);

    var payload: [payload_bytes]u8 = @splat(0);
    payload[0] = @intCast(psk.len);
    @memcpy(payload[1..][0..psk.len], psk);
    std.mem.writeInt(u16, payload[1 + psk_bytes_max ..][0..2], @backingInt(suite), .big);
    std.mem.writeInt(u64, payload[1 + psk_bytes_max + 2 ..][0..8], now_unix, .big);

    const slot = &tickets.slots[tickets.current];
    out[0] = slot.id;
    @memcpy(out[1..][0..nonce_bytes], &nonce);
    var tag: [tag_bytes]u8 = undefined;
    Aead.encrypt(
        out[1 + nonce_bytes ..][0..payload_bytes],
        &tag,
        &payload,
        // The key id is authenticated, so a ticket cannot be replayed
        // against a different generation by editing one byte.
        out[0..1],
        nonce,
        slot.key,
    );
    @memcpy(out[1 + nonce_bytes + payload_bytes ..][0..tag_bytes], &tag);
    return out[0..];
}

/// What a ticket yields when it opens: the PSK (borrowed from the
/// caller's storage) and the suite it belongs to.
pub const Opened = struct {
    psk: []const u8,
    suite: zssl.cipher_suite.CipherSuite,
};

/// Recover a ticket's contents, or null if it is not ours, not intact,
/// or too old. Every failure is null on purpose: a peer learns only that
/// resumption did not happen, never why, and the caller falls back to a
/// full handshake either way.
pub fn open(
    tickets: *const Tickets,
    ticket: []const u8,
    psk_out: *[psk_bytes_max]u8,
    now_unix: u64,
    lifetime_s: u32,
) ?Opened {
    if (ticket.len != ticket_bytes) return null;
    const key_id = ticket[0];
    const slot = tickets.slotFor(key_id) orelse return null;

    var nonce: [nonce_bytes]u8 = undefined;
    @memcpy(&nonce, ticket[1..][0..nonce_bytes]);
    var tag: [tag_bytes]u8 = undefined;
    @memcpy(&tag, ticket[1 + nonce_bytes + payload_bytes ..][0..tag_bytes]);

    var payload: [payload_bytes]u8 = undefined;
    Aead.decrypt(
        &payload,
        ticket[1 + nonce_bytes ..][0..payload_bytes],
        tag,
        ticket[0..1],
        nonce,
        slot.key,
    ) catch return null;

    const psk_len = payload[0];
    if (psk_len == 0 or psk_len > psk_bytes_max) return null;
    const suite_wire = std.mem.readInt(u16, payload[1 + psk_bytes_max ..][0..2], .big);
    const suite = zssl.cipher_suite.CipherSuite.fromWire(suite_wire) orelse return null;
    const issued = std.mem.readInt(u64, payload[1 + psk_bytes_max + 2 ..][0..8], .big);

    // Expired, or issued in the future — a clock that went backwards is
    // not a reason to honour a ticket indefinitely.
    if (now_unix < issued) return null;
    if (now_unix - issued > lifetime_s) return null;

    @memcpy(psk_out[0..psk_len], payload[1..][0..psk_len]);
    return .{ .psk = psk_out[0..psk_len], .suite = suite };
}

fn slotFor(tickets: *const Tickets, id: u8) ?*const Slot {
    for (&tickets.slots) |*slot| {
        if (slot.live and slot.id == id) return slot;
    }
    return null;
}

const testing = std.testing;

fn testKey(fill: u8) [key_bytes]u8 {
    return @splat(fill);
}

test "tickets: a sealed ticket opens to what went into it" {
    var tickets: Tickets = undefined;
    tickets.init();
    tickets.rotate(testKey(0x11), 0);

    const psk: [32]u8 = @splat(0xab);
    var buf: [ticket_bytes]u8 = undefined;
    const ticket = try tickets.seal(&buf, &psk, .aes_128_gcm_sha256, 1000, @splat(7));

    var psk_out: [psk_bytes_max]u8 = undefined;
    const opened = tickets.open(ticket, &psk_out, 1000, 3600) orelse
        return error.TestExpectedOpen;
    try testing.expectEqualSlices(u8, &psk, opened.psk);
    try testing.expectEqual(zssl.cipher_suite.CipherSuite.aes_128_gcm_sha256, opened.suite);
}

test "tickets: sealing needs a key" {
    var tickets: Tickets = undefined;
    tickets.init();
    var buf: [ticket_bytes]u8 = undefined;
    try testing.expectError(
        error.NoKey,
        tickets.seal(&buf, &@as([32]u8, @splat(0x01)), .aes_128_gcm_sha256, 0, @splat(0)),
    );
}

test "tickets: rotation comes due on the interval, and re-bases when taken" {
    const constants = @import("../constants.zig");
    const interval = constants.tls_ticket_key_rotation_s;
    var tickets: Tickets = undefined;
    tickets.init();
    // Before a key exists there is nothing to rotate, so nothing is due —
    // the seal path asks this before it asks whether it can seal at all.
    try testing.expect(!tickets.dueForRotation(1_000_000, interval));

    tickets.rotate(testKey(0x11), 1_000_000);
    try testing.expect(!tickets.dueForRotation(1_000_000, interval));
    try testing.expect(!tickets.dueForRotation(1_000_000 + interval - 1, interval));
    // The boundary belongs to the rotation: a key that has sealed for its
    // whole interval has finished its whole interval.
    try testing.expect(tickets.dueForRotation(1_000_000 + interval, interval));

    // Taking it re-bases the clock, so one overdue key is one rotation
    // and not one per seal for the rest of the interval.
    tickets.rotate(testKey(0x22), 1_000_000 + interval);
    try testing.expect(!tickets.dueForRotation(1_000_000 + interval, interval));
    try testing.expect(tickets.dueForRotation(1_000_000 + 2 * interval, interval));
}

test "tickets: a wall clock that steps backwards does not rotate every seal" {
    // NTP, a VM restore, an operator with a shell. A backwards step must
    // read as "not due" — the alternative is a key replaced on every
    // handshake, which throws away every outstanding ticket each time and
    // turns a clock correction into a resumption outage.
    var tickets: Tickets = undefined;
    tickets.init();
    tickets.rotate(testKey(0x11), 2_000_000);
    try testing.expect(!tickets.dueForRotation(1_000_000, 3600));
    // And the key still seals while the clock is behind: rotation being
    // undue is not the same as the key being unusable.
    var buf: [ticket_bytes]u8 = undefined;
    _ = try tickets.seal(&buf, &@as([32]u8, @splat(0xab)), .aes_128_gcm_sha256, 1_000_000, @splat(2));
}

test "tickets: a ticket outlives one rotation and not two" {
    var tickets: Tickets = undefined;
    tickets.init();
    tickets.rotate(testKey(0x11), 0);

    const psk: [32]u8 = @splat(0xcd);
    var buf: [ticket_bytes]u8 = undefined;
    const sealed = try tickets.seal(&buf, &psk, .aes_128_gcm_sha256, 100, @splat(1));
    var ticket: [ticket_bytes]u8 = undefined;
    @memcpy(&ticket, sealed);

    var psk_out: [psk_bytes_max]u8 = undefined;
    // One rotation: the sealing key becomes the previous key, still able
    // to open. This is the point of two slots — a client holding a
    // ticket issued a moment ago does not lose it to a rotation tick.
    tickets.rotate(testKey(0x22), 0);
    try testing.expect(tickets.open(&ticket, &psk_out, 100, 3600) != null);

    // Two rotations: the key is gone and so is the ticket.
    tickets.rotate(testKey(0x33), 0);
    try testing.expect(tickets.open(&ticket, &psk_out, 100, 3600) == null);
}

test "tickets: an expired ticket does not open" {
    var tickets: Tickets = undefined;
    tickets.init();
    tickets.rotate(testKey(0x44), 0);

    var buf: [ticket_bytes]u8 = undefined;
    const ticket = try tickets.seal(&buf, &@as([32]u8, @splat(0x01)), .aes_128_gcm_sha256, 100, @splat(2));

    var psk_out: [psk_bytes_max]u8 = undefined;
    try testing.expect(tickets.open(ticket, &psk_out, 100 + 3600, 3600) != null);
    try testing.expect(tickets.open(ticket, &psk_out, 100 + 3601, 3600) == null);
    // A clock that ran backwards is not a licence to honour it forever.
    try testing.expect(tickets.open(ticket, &psk_out, 99, 3600) == null);
}

test "tickets: a tampered ticket does not open" {
    var tickets: Tickets = undefined;
    tickets.init();
    tickets.rotate(testKey(0x55), 0);

    var buf: [ticket_bytes]u8 = undefined;
    const sealed = try tickets.seal(&buf, &@as([32]u8, @splat(0x02)), .aes_128_gcm_sha256, 0, @splat(3));
    var psk_out: [psk_bytes_max]u8 = undefined;

    // Every byte matters: the key id is authenticated data, the rest is
    // ciphertext or tag.
    for (0..ticket_bytes) |index| {
        var ticket: [ticket_bytes]u8 = undefined;
        @memcpy(&ticket, sealed);
        ticket[index] ^= 0xff;
        try testing.expect(tickets.open(&ticket, &psk_out, 0, 3600) == null);
    }
}

test "tickets: a ticket from another server does not open" {
    var mine: Tickets = undefined;
    mine.init();
    mine.rotate(testKey(0x66), 0);
    var theirs: Tickets = undefined;
    theirs.init();
    theirs.rotate(testKey(0x77), 0);

    var buf: [ticket_bytes]u8 = undefined;
    const ticket = try theirs.seal(&buf, &@as([32]u8, @splat(0x03)), .aes_128_gcm_sha256, 0, @splat(4));

    var psk_out: [psk_bytes_max]u8 = undefined;
    try testing.expect(mine.open(ticket, &psk_out, 0, 3600) == null);
}

test "tickets: a wrong-sized identity is not a ticket" {
    var tickets: Tickets = undefined;
    tickets.init();
    tickets.rotate(testKey(0x88), 0);
    var psk_out: [psk_bytes_max]u8 = undefined;
    try testing.expect(tickets.open(&.{}, &psk_out, 0, 3600) == null);
    try testing.expect(tickets.open(&@as([8]u8, @splat(0)), &psk_out, 0, 3600) == null);
    try testing.expect(tickets.open(&@as([512]u8, @splat(0)), &psk_out, 0, 3600) == null);
}

test "tickets: a ticket's length says nothing about the suite" {
    var tickets: Tickets = undefined;
    tickets.init();
    tickets.rotate(testKey(0x99), 0);

    var short_buf: [ticket_bytes]u8 = undefined;
    var long_buf: [ticket_bytes]u8 = undefined;
    const short = try tickets.seal(&short_buf, &@as([32]u8, @splat(1)), .aes_128_gcm_sha256, 0, @splat(5));
    const long = try tickets.seal(&long_buf, &@as([48]u8, @splat(2)), .aes_256_gcm_sha384, 0, @splat(6));
    try testing.expectEqual(short.len, long.len);
}
