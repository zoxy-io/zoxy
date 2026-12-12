//! Key exchange for zssl's two machines (§4): how a draw of entropy
//! becomes the secrets zssl takes, and which groups a client's first
//! hello carries a share for. zssl draws no randomness of its own, so
//! every secret a handshake could need arrives here first.
//!
//! The vocabulary is `group.zig`'s; this file is where it meets zssl,
//! and the comptime block below is what holds the two to each other.

const std = @import("std");
const zssl = @import("zssl");

const group = @import("group.zig");

const assert = std.debug.assert;
const backend = zssl.backend;
const client_hello = zssl.client_hello;

comptime {
    // Every name the config accepts is a group zssl completes on both
    // machines, at sizes the secrets below cover.
    for (std.enums.values(group.Group)) |named| {
        const known = backend.Group.fromWire(named.wire()).?;
        assert(client_hello.clientShareBytes(named.wire()) != null);
        assert(known.clientPrivateBytes() <= backend.group_client_private_bytes_max);
        assert(known.serverPrivateBytes() <= backend.group_server_private_bytes_max);
        // `fitSecret` reaches byte 31 of every prefix.
        assert(known.serverPrivateBytes() >= 32);
    }
    assert(group.groups_max <= client_hello.groups_supported.len);
    assert(zssl.ClientHandshake.key_shares_max >= 2);
}

/// One client secret: as wide as the widest group's, the hybrid's ML-KEM
/// seed and X25519 scalar (96 bytes). A narrower group takes a prefix.
pub const ClientSecret = [backend.group_client_private_bytes_max]u8;

/// The server's secret, for whichever group a hello settles on: the
/// hybrid's encapsulation randomness and X25519 scalar (64 bytes), of
/// which a classical group takes a prefix.
pub const server_secret_bytes = backend.group_server_private_bytes_max;

/// A client's secrets per handshake: one for each share the first hello
/// can carry, and one for the share a HelloRetryRequest can ask for.
const client_entropy_bytes: u32 =
    @as(u32, zssl.ClientHandshake.key_shares_max + 1) * backend.group_client_private_bytes_max;

/// The key-exchange half of a `ClientHandshake.Config`, from one offer and
/// one draw.
pub const ClientOffer = struct {
    groups: []const u16,
    key_shares: []const u16,
    key_share_private: [zssl.ClientHandshake.key_shares_max]ClientSecret,
    retry_key_share_private: ClientSecret,
};

/// Build a client's offer from a 32-byte draw: `groups` advertised in
/// that order, a share for the ones `keyShares` picks, and a secret held
/// back so that a server wanting any other group in `groups` can retry
/// the client into it (§4.1.4) instead of failing the handshake.
pub fn clientOffer(groups: []const u16, seed: *const [32]u8) ClientOffer {
    assert(groups.len >= 1);
    assert(groups.len <= group.groups_max);
    for (groups) |code| assert(group.Group.fromWire(code) != null);
    var entropy = expand(seed);
    defer std.crypto.secureZero(u8, &entropy);
    const width = backend.group_client_private_bytes_max;
    var offer: ClientOffer = .{
        .groups = groups,
        .key_shares = keyShares(groups),
        .key_share_private = undefined,
        .retry_key_share_private = entropy[client_entropy_bytes - width ..][0..width].*,
    };
    for (&offer.key_share_private, 0..) |*secret, index| {
        secret.* = entropy[index * width ..][0..width].*;
        fitSecret(secret);
    }
    fitSecret(&offer.retry_key_share_private);
    assert(offer.key_shares.len >= 1);
    assert(offer.key_shares.len <= offer.groups.len);
    return offer;
}

/// Zero an offer's secrets once zssl holds its own copies, which it wipes
/// itself as it is done with them.
pub fn wipe(offer: *ClientOffer) void {
    std.crypto.secureZero(u8, std.mem.asBytes(&offer.key_share_private));
    std.crypto.secureZero(u8, &offer.retry_key_share_private);
    assert(std.mem.allEqual(u8, &offer.retry_key_share_private, 0));
    assert(std.mem.allEqual(u8, &offer.key_share_private[0], 0));
}

/// The groups a client's first hello carries a share for: the most
/// preferred, and when that is the hybrid the next one too, as browsers
/// send it. A server without the hybrid then answers on the second share
/// in one round trip; any other group in the offer costs a retry.
pub fn keyShares(groups: []const u16) []const u16 {
    assert(groups.len >= 1);
    const hybrid_first = groups[0] == group.Group.x25519_mlkem768.wire();
    const count: usize = if (hybrid_first and groups.len >= 2) 2 else 1;
    assert(count <= zssl.ClientHandshake.key_shares_max);
    assert(count <= groups.len);
    return groups[0..count];
}

/// Make drawn bytes a secret every group takes as it is. zssl uses the
/// embedder's bytes unchanged, and a P-256 or P-384 scalar of zero, or at
/// or past the curve's order, fails the handshake that drew it — about
/// one P-256 handshake in 2^32. Clearing the top bit puts every prefix
/// below 2^255, which is under both orders, and setting the low bit of
/// byte 31, inside every group's prefix, keeps it off zero. The cost is
/// one bit of a draw of at least 256: x25519 and ML-KEM lose a bit of a
/// seed far wider than the security either gives.
pub fn fitSecret(secret: []u8) void {
    assert(secret.len >= 32);
    secret[0] &= 0x7f;
    secret[31] |= 0x01;
    assert(secret[0] < 0x80);
    assert(!std.mem.allEqual(u8, secret[0..32], 0));
}

/// Stretch a client's 32-byte draw over every secret it could need, by
/// HKDF-Expand (RFC 5869 §2.3) with the draw as the pseudorandom key.
/// The Io seam serves 256 bytes a call (`Io.random_bytes_max`) and these
/// are 288; a uniformly random key is what HKDF-Expand asks for, so the
/// secrets are as unpredictable as the draw — the same step TLS itself
/// takes from one secret to many. The simulator's seed still decides
/// them (§9).
fn expand(seed: *const [32]u8) [client_entropy_bytes]u8 {
    var entropy: [client_entropy_bytes]u8 = undefined;
    std.crypto.kdf.hkdf.HkdfSha256.expand(&entropy, "zoxy key exchange", seed.*);
    assert(!std.mem.allEqual(u8, &entropy, 0));
    assert(entropy.len == client_entropy_bytes);
    return entropy;
}

test "key exchange: the hybrid first shares the next group too, anything else shares itself" {
    const hybrid = group.Group.x25519_mlkem768.wire();
    const x25519 = group.Group.x25519.wire();
    const p256 = group.Group.secp256r1.wire();
    try std.testing.expectEqualSlices(u16, &.{ hybrid, x25519 }, keyShares(group.default_offer));
    try std.testing.expectEqualSlices(u16, &.{x25519}, keyShares(group.classical_offer));
    try std.testing.expectEqualSlices(u16, &.{ hybrid, p256 }, keyShares(&.{ hybrid, p256 }));
    try std.testing.expectEqualSlices(u16, &.{hybrid}, keyShares(&.{hybrid}));
    try std.testing.expectEqualSlices(u16, &.{p256}, keyShares(&.{ p256, hybrid }));
}

test "key exchange: a fitted secret is below both NIST orders and never zero" {
    var zero: [32]u8 = @splat(0);
    fitSecret(&zero);
    try std.testing.expect(!std.mem.allEqual(u8, &zero, 0));
    var ones: [48]u8 = @splat(0xff);
    fitSecret(&ones);
    // P-256's order begins 0xffffffff00000000, P-384's 0xffffffffffffffff:
    // a scalar under 0x80 in its first byte is under either.
    try std.testing.expect(ones[0] == 0x7f);
    const offer = clientOffer(group.default_offer, &@splat(0x5a));
    for (offer.key_share_private) |secret| try std.testing.expect(secret[0] < 0x80);
    try std.testing.expect(offer.retry_key_share_private[0] < 0x80);
    try std.testing.expect(!std.mem.eql(u8, &offer.key_share_private[0], &offer.key_share_private[1]));
}
