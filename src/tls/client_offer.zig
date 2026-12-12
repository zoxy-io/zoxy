//! The key exchange every zssl client in this tree offers (§4): one
//! x25519 share, with P-256 and P-384 advertised beside it — the
//! ClientHello zssl built by default through e7638e2, byte for byte.
//!
//! zssl's default moved at 3361d4d (zoxy-io/zssl#28) to X25519MLKEM768
//! and x25519, a share each. Taking that is a decision of its own — the
//! hybrid's 96-byte secret beside x25519's 32 where the origin client
//! draws 32, a ClientHello 1.2 KB longer, and ML-KEM's libcrypto
//! allocations on the fixed heap (§5) — not a consequence of a bump, so
//! the origin client and the test clients name this offer rather than
//! inherit the library's.

const std = @import("std");
const zssl = @import("zssl");

const assert = std.debug.assert;
const client_hello = zssl.client_hello;

/// What `supported_groups` advertises, in preference order. A server
/// that wants P-256 or P-384 asks for it with a HelloRetryRequest, and no
/// client here sets `retry_key_share_private`, so that handshake fails as
/// it always did.
pub const groups = [_]u16{
    client_hello.group_x25519,
    client_hello.group_secp256r1,
    client_hello.group_secp384r1,
};

/// The one share the first hello carries.
pub const key_shares = [_]u16{client_hello.group_x25519};

pub const KeySharePrivate =
    [zssl.ClientHandshake.key_shares_max][zssl.backend.group_client_private_bytes_max]u8;

comptime {
    assert(key_shares.len == 1);
    assert(key_shares.len <= zssl.ClientHandshake.key_shares_max);
    assert(key_shares[0] == groups[0]);
    const x25519 = zssl.backend.Group.fromWire(key_shares[0]).?;
    assert(x25519.clientPrivateBytes() == 32);
    assert(x25519.clientPrivateBytes() <= zssl.backend.group_client_private_bytes_max);
}

/// zssl's `key_share_private` for `key_shares`: the x25519 scalar as the
/// first entry's prefix. zssl reads a group's own prefix of each entry it
/// shares and nothing past `key_shares.len`, so the zeros are never read.
pub fn keySharePrivate(x25519_scalar: *const [32]u8) KeySharePrivate {
    // zssl asserts against an all-zero scalar at `init`; asserting here
    // names the caller instead. Production scalars are `fillRandom`'s,
    // with a bit forced so this never fires.
    assert(!std.mem.allEqual(u8, x25519_scalar, 0));
    var private: KeySharePrivate = @splat(@splat(0));
    private[0][0..x25519_scalar.len].* = x25519_scalar.*;
    assert(std.mem.eql(u8, private[0][0..x25519_scalar.len], x25519_scalar));
    assert(std.mem.allEqual(u8, private[0][x25519_scalar.len..], 0));
    return private;
}
