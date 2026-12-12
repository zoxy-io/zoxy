//! The key-exchange vocabulary (RFC 8446 §4.2.7): the groups a listener
//! may accept and a cluster may offer its origins, by their names in
//! IANA's "TLS Supported Groups" registry. Closed, like `alpn.zig`: every name here is a group zssl
//! completes on both machines, which `key_exchange.zig` asserts against
//! zssl's own table at comptime.
//!
//! No zssl import, so the config can validate against this file without
//! linking libcrypto into its tests; `key_exchange.zig` is the bridge.

const std = @import("std");

const assert = std.debug.assert;

pub const Group = enum(u8) {
    /// RFC 10024's hybrid: ML-KEM-768 beside X25519, so the session stays
    /// secret if either one falls. The share Chrome, Firefox and OpenSSL
    /// 3.5 send first.
    x25519_mlkem768,
    x25519,
    secp256r1,
    secp384r1,

    /// The registry's spelling, which is the config's.
    pub fn token(group: Group) []const u8 {
        const bytes = switch (group) {
            .x25519_mlkem768 => "X25519MLKEM768",
            .x25519 => "x25519",
            .secp256r1 => "secp256r1",
            .secp384r1 => "secp384r1",
        };
        assert(bytes.len >= 1);
        assert(bytes.len <= token_bytes_max);
        return bytes;
    }

    /// The group a name spells, or null for one this proxy cannot
    /// complete. Exact bytes: one spelling per group, the registry's.
    pub fn fromToken(bytes: []const u8) ?Group {
        for (std.enums.values(Group)) |group| {
            if (std.mem.eql(u8, bytes, group.token())) return group;
        }
        return null;
    }

    /// The code point on the wire (§4.2.7; RFC 10024 §7.1 for the hybrid).
    pub fn wire(group: Group) u16 {
        return switch (group) {
            .x25519_mlkem768 => 0x11ec,
            .x25519 => 0x001d,
            .secp256r1 => 0x0017,
            .secp384r1 => 0x0018,
        };
    }

    pub fn fromWire(code: u16) ?Group {
        for (std.enums.values(Group)) |group| {
            if (group.wire() == code) return group;
        }
        return null;
    }
};

/// The most groups one list can name: each once.
pub const groups_max: u8 = std.enums.values(Group).len;

/// The longest name, `X25519MLKEM768`.
pub const token_bytes_max: u8 = 14;

/// What a listener accepts and a cluster offers when its `tls` block names
/// no list, most preferred first: the hybrid, then the three classical
/// groups. Wire code points, which is what the config resolves to and
/// what zssl takes. Static, so every listener and cluster can borrow it
/// for the process.
pub const default_offer: []const u16 = &.{
    Group.x25519_mlkem768.wire(),
    Group.x25519.wire(),
    Group.secp256r1.wire(),
    Group.secp384r1.wire(),
};

/// The classical groups alone, x25519 first: the offer every zoxy client
/// made before 2.2.0, which the test clients keep as their default so a
/// gate that is not about key exchange does not start measuring ML-KEM.
pub const classical_offer: []const u16 = &.{
    Group.x25519.wire(),
    Group.secp256r1.wire(),
    Group.secp384r1.wire(),
};

comptime {
    assert(groups_max >= 1);
    assert(default_offer.len == groups_max);
    for (std.enums.values(Group)) |group| {
        assert(Group.fromToken(group.token()) == group);
        assert(Group.fromWire(group.wire()) == group);
    }
    for (classical_offer) |code| assert(code != Group.x25519_mlkem768.wire());
}

test "group: every name round-trips, and a near miss is no group" {
    for (std.enums.values(Group)) |group| {
        try std.testing.expectEqual(group, Group.fromToken(group.token()).?);
        try std.testing.expectEqual(group, Group.fromWire(group.wire()).?);
    }
    try std.testing.expect(Group.fromToken("X25519") == null);
    try std.testing.expect(Group.fromToken("x25519mlkem768") == null);
    try std.testing.expect(Group.fromToken("P-256") == null);
    try std.testing.expect(Group.fromToken("prime256v1") == null);
    try std.testing.expect(Group.fromWire(0x0019) == null); // secp521r1
}
