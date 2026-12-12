//! What a simulated client's TLS hello offers for key exchange (§4, §9).
//! The listeners the sweep builds name no `tls.groups`, so they accept
//! zoxy's default — the hybrid first — and each offer here keys under a
//! group the sweep knows in advance.

const std = @import("std");

const zoxy = @import("zoxy");

const assert = std.debug.assert;
const Group = zoxy.tls.group.Group;

/// The narrowed lists, at file scope so `list` hands out static slices
/// the handshake can keep.
const p256_alone = [_]u16{Group.secp256r1.wire()};
const p384_alone = [_]u16{Group.secp384r1.wire()};

pub const GroupOffer = enum(u8) {
    /// zoxy's default, the hybrid and x25519 shared: what browsers send.
    /// Over QUIC its hello needs two Initial datagrams.
    hybrid,
    /// The classical groups, x25519 shared: every hello before 2.2.0.
    classical,
    /// One NIST curve alone, as a FIPS-configured client offers it: what
    /// a listener refused before 2.2.0.
    p256_only,
    p384_only,

    pub const offers = std.enums.values(GroupOffer);

    /// The hello's list: static, since the handshake keeps the slice.
    pub fn list(offer: GroupOffer) []const u16 {
        const groups = switch (offer) {
            .hybrid => zoxy.tls.group.default_offer,
            .classical => zoxy.tls.group.classical_offer,
            .p256_only => &p256_alone,
            .p384_only => &p384_alone,
        };
        assert(groups.len >= 1);
        assert(groups.len <= zoxy.tls.group.groups_max);
        return groups;
    }

    /// The group a default listener keys this offer under: its first
    /// preference among the groups the hello shared.
    pub fn keyed(offer: GroupOffer) u16 {
        const group: Group = switch (offer) {
            .hybrid => .x25519_mlkem768,
            .classical => .x25519,
            .p256_only => .secp256r1,
            .p384_only => .secp384r1,
        };
        assert(std.mem.indexOfScalar(u16, offer.list(), group.wire()) != null);
        return group.wire();
    }
};
