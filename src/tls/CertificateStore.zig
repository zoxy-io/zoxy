//! Every certificate the listeners hold, and the renewal of each while
//! zoxy serves (DESIGN.md §4, #538).
//!
//! A pair has room for two generations, reserved at startup. One is live:
//! new handshakes are given it. A renewal is loaded into the other, by the
//! same steps a start takes, and only a pair that passes every one of them
//! becomes live; a refused one leaves the live pair as it was. The
//! generation replaced is freed, its key with it, once no handshake holds
//! it (`Credentials.pin`).
//!
//! What a listener presents is this store's to say: its default, and what
//! a server name chooses among (`certificate_set.zig`). The choices are
//! updated in place, so an engine still waiting for its ClientHello
//! chooses among the pairs live when the hello arrives.
//!
//! Pure of I/O: it takes PEM bytes. `CertificateRefresh` reads the files.

const std = @import("std");

const certificate_set = @import("certificate_set.zig");
const config_module = @import("../config.zig");
const constants = @import("../constants.zig");
const Credentials = @import("Credentials.zig");
const trust = @import("trust.zig");

const assert = std.debug.assert;

const CertificateStore = @This();

const Config = config_module.Config;

/// In listener order, each listener's default first and its further pairs
/// in config order.
pairs: []Pair,
listeners: []Listener,
options: Options,

pub const Options = struct {
    /// Sign with ECDSA nonces a seed replays (`Credentials.Options`): the
    /// simulator's. An RSA key draws a salt whatever this says.
    deterministic_nonce: bool = false,
};

const Listener = struct {
    /// The listener's range of `pairs`; none where it is plaintext.
    first: u32,
    count: u32,
    /// What a ClientHello chooses among, `pairs[first..][0..count]` live.
    choices: []certificate_set.Choice,
};

pub const Pair = struct {
    listener_index: u16,
    /// Its place in the listener's choices; 0 is the default.
    choice_index: u16,
    label: []const u8,
    source: ?Config.Listener.CertificateSource,
    /// One where the pair can never be renewed.
    generations: []Generation,
    live: u8,
    /// Of the live pair's PEM, so a file written again with what it held is
    /// no renewal.
    digest: Digest,

    pub fn current(pair: *const Pair) *const Generation {
        assert(pair.live < pair.generations.len);
        const generation = &pair.generations[pair.live];
        assert(generation.loaded);
        return generation;
    }
};

const Generation = struct {
    /// What `credentials` and `names` point into.
    storage: []u8,
    credentials: Credentials,
    names: []const []const u8,
    loaded: bool,

    fn unload(generation: *Generation) void {
        assert(generation.loaded);
        assert(generation.credentials.pinned() == 0);
        generation.credentials.deinit();
        generation.names = &.{};
        generation.loaded = false;
    }
};

const Digest = [std.crypto.hash.sha2.Sha256.digest_length]u8;

pub const LoadError = Credentials.LoadError || error{
    CertificateInvalid,
    NamesTooMany,
    /// A further pair whose leaf names no DNS host: no server name could
    /// choose it.
    CertificateNamesNoHost,
};

/// What became of a renewal.
pub const Renewal = union(enum) {
    /// New handshakes have the new pair.
    renewed,
    /// The bytes are the live pair's own.
    unchanged,
    /// A handshake still holds the generation the new pair would take.
    /// Nothing was judged; offer it again.
    busy,
    /// The pair did not load; the live one stays.
    refused: LoadError,
};

/// Reserve room for every pair `config` names and load each from the
/// bytes the config carries. A pair that will not load stops the start
/// and is named on stderr: found here, it is a wrong config; found on the
/// first handshake, it would read as a failed connection.
pub fn init(store: *CertificateStore, arena: std.mem.Allocator, config: *const Config, options: Options) LoadError!void {
    assert(config.listeners.len >= 1);
    store.options = options;
    store.pairs = try arena.alloc(Pair, config.certificateCount());
    store.listeners = try arena.alloc(Listener, config.listeners.len);
    var count: u32 = 0;
    errdefer for (store.pairs[0..count]) |*pair| pair.generations[pair.live].unload();
    for (config.listeners, store.listeners, 0..) |*listener, *held, index| {
        held.* = .{ .first = count, .count = 0, .choices = &.{} };
        const tls = if (listener.tls) |*tls| tls else continue;
        held.count = @intCast(1 + tls.certificates.len);
        held.choices = try arena.alloc(certificate_set.Choice, held.count);
        const default: Config.Listener.Certificate = .{
            .cert_pem = tls.cert_pem,
            .key_pem = tls.key_pem,
            .label = tls.label,
            .source = tls.source,
        };
        for (0..held.count) |place| {
            const certificate = if (place == 0) &default else &tls.certificates[place - 1];
            const pair = &store.pairs[count];
            try store.initPair(pair, arena, certificate, @intCast(index), @intCast(place));
            count += 1;
            store.publish(pair);
        }
    }
    assert(count == store.pairs.len);
}

fn initPair(
    store: *const CertificateStore,
    pair: *Pair,
    arena: std.mem.Allocator,
    certificate: *const Config.Listener.Certificate,
    listener_index: u16,
    choice_index: u16,
) LoadError!void {
    assert(certificate.label.len >= 1);
    const generations: u32 = if (certificate.source == null) 1 else constants.tls_certificate_generations;
    pair.* = .{
        .listener_index = listener_index,
        .choice_index = choice_index,
        .label = certificate.label,
        .source = certificate.source,
        .generations = try arena.alloc(Generation, generations),
        .live = 0,
        .digest = digestOf(certificate.cert_pem, certificate.key_pem),
    };
    for (pair.generations) |*generation| generation.* = .{
        .storage = try arena.alloc(u8, constants.tls_certificate_generation_bytes),
        .credentials = undefined,
        .names = &.{},
        .loaded = false,
    };
    store.load(pair, 0, certificate.cert_pem, certificate.key_pem) catch |err| {
        std.debug.print("zoxy: listener {d} cannot use {s}: {t}\n", .{ listener_index, certificate.label, err });
        return err;
    };
}

/// Free every key. No handshake may hold one.
pub fn deinit(store: *CertificateStore) void {
    assert(store.pinned() == 0);
    for (store.pairs) |*pair| {
        for (pair.generations) |*generation| {
            if (generation.loaded) generation.unload();
        }
    }
    store.* = undefined;
}

/// Handshakes holding a certificate now: none in an idle server.
pub fn pinned(store: *const CertificateStore) u32 {
    var count: u32 = 0;
    for (store.pairs) |*pair| {
        for (pair.generations) |*generation| {
            if (generation.loaded) count += generation.credentials.pinned();
        }
    }
    assert(count <= constants.tls_engines_max);
    return count;
}

/// What the banner prices (§5): every generation's storage.
pub fn bytesFor(config: *const Config) u64 {
    const generations = config.certificateCount() +
        config.renewableCertificates() * (constants.tls_certificate_generations - 1);
    return @as(u64, generations) * constants.tls_certificate_generation_bytes;
}

/// The pair listener `index` presents by default, or null where it is
/// plaintext.
pub fn credentialsFor(store: *const CertificateStore, index: usize) ?*const Credentials {
    const listener = &store.listeners[index];
    if (listener.count == 0) return null;
    const pair = &store.pairs[listener.first];
    assert(pair.listener_index == index);
    assert(pair.choice_index == 0);
    return &pair.current().credentials;
}

/// What a ClientHello to listener `index` chooses among, the default
/// first; empty where it holds one pair or none. Stable for the process,
/// its entries updated by a renewal.
pub fn choicesFor(store: *const CertificateStore, index: usize) []const certificate_set.Choice {
    const listener = &store.listeners[index];
    if (listener.count <= 1) return &.{};
    assert(listener.choices.len == listener.count);
    assert(listener.choices[0].credentials == store.credentialsFor(index).?);
    return listener.choices;
}

/// Offer pair `index` the PEM its files now hold.
pub fn renew(store: *CertificateStore, index: usize, cert_pem: []const u8, key_pem: []const u8) Renewal {
    const pair = &store.pairs[index];
    assert(pair.source != null);
    assert(pair.generations.len == constants.tls_certificate_generations);
    const digest = digestOf(cert_pem, key_pem);
    if (std.mem.eql(u8, &digest, &pair.digest)) return .unchanged;
    store.retire(index);
    const spare: u8 = 1 - pair.live;
    if (pair.generations[spare].loaded) return .busy;
    store.load(pair, spare, cert_pem, key_pem) catch |err| return .{ .refused = err };
    pair.live = spare;
    pair.digest = digest;
    store.publish(pair);
    // At once when no handshake holds it, which is most of the time.
    store.retire(index);
    return .renewed;
}

/// Free the generation a renewal of pair `index` replaced, once the last
/// handshake that began under it is over.
pub fn retire(store: *CertificateStore, index: usize) void {
    const pair = &store.pairs[index];
    for (pair.generations, 0..) |*generation, place| {
        if (place == pair.live or !generation.loaded) continue;
        if (generation.credentials.pinned() == 0) generation.unload();
    }
    assert(pair.current().loaded);
}

/// Load a pair into one of its generations, by every check a start makes.
/// On any failure the generation is left unloaded.
fn load(store: *const CertificateStore, pair: *Pair, place: u8, cert_pem: []const u8, key_pem: []const u8) LoadError!void {
    const generation = &pair.generations[place];
    assert(!generation.loaded);
    var fixed: std.heap.FixedBufferAllocator = .init(generation.storage);
    const storage = fixed.allocator();
    const nonce: Credentials.Options = .{ .deterministic_nonce = store.options.deterministic_nonce };
    generation.credentials = Credentials.load(storage, cert_pem, key_pem, nonce) catch |err| retried: {
        // An RSA key, which has no nonce to derive.
        if (err != error.DeterministicNonceUnsupported) return err;
        assert(store.options.deterministic_nonce);
        fixed.reset();
        break :retried try Credentials.load(storage, cert_pem, key_pem, .{});
    };
    errdefer generation.credentials.deinit();
    assert(generation.credentials.chain.len >= 1);
    generation.names = try trust.dnsNames(storage, generation.credentials.chain[0]);
    // The default is chosen by no name, so it may have none.
    if (pair.choice_index >= 1 and generation.names.len == 0) return error.CertificateNamesNoHost;
    generation.loaded = true;
}

/// Put a pair's live generation in its listener's choices.
fn publish(store: *CertificateStore, pair: *const Pair) void {
    const listener = &store.listeners[pair.listener_index];
    assert(pair.choice_index < listener.choices.len);
    const live = pair.current();
    listener.choices[pair.choice_index] = .{
        .credentials = &live.credentials,
        .names = live.names,
        .schemes = live.credentials.schemes(),
    };
}

fn digestOf(cert_pem: []const u8, key_pem: []const u8) Digest {
    assert(cert_pem.len <= constants.tls_pem_bytes_max);
    assert(key_pem.len <= constants.tls_pem_bytes_max);
    var hasher: std.crypto.hash.sha2.Sha256 = .init(.{});
    // The length first, so no byte can move from one file to the other
    // and leave the digest as it was.
    var length: [8]u8 = undefined;
    std.mem.writeInt(u64, &length, cert_pem.len, .little);
    hasher.update(&length);
    hasher.update(cert_pem);
    hasher.update(key_pem);
    return hasher.finalResult();
}

const testdata = struct {
    const cert_pem = @embedFile("testdata/cert.pem");
    const key_pem = @embedFile("testdata/key.pem");
    const renewed_cert_pem = @embedFile("testdata/renewed-cert.pem");
    const renewed_key_pem = @embedFile("testdata/renewed-key.pem");
    const rsa_cert_pem = @embedFile("testdata/rsa2048-cert.pem");
    const rsa_key_pem = @embedFile("testdata/rsa2048-key.pem");
    const p384_cert_pem = @embedFile("testdata/p384-cert.pem");
    const p384_key_pem = @embedFile("testdata/p384-key.pem");
    const source: Config.Listener.CertificateSource = .{ .cert_path = "/c", .key_path = "/k" };
};

/// A store over two listeners: a plaintext one, then one holding the
/// fixture as its default and a P-384 pair beside it, both renewable.
const TestStore = struct {
    arena_state: std.heap.ArenaAllocator,
    config: Config,
    store: CertificateStore,

    fn setUp(bed: *TestStore, further: []const Config.Listener.Certificate) !void {
        bed.arena_state = .init(std.testing.allocator);
        errdefer bed.arena_state.deinit();
        const arena = bed.arena_state.allocator();
        const plain = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:8080");
        const secure = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:8443");
        const origin = try std.Io.net.IpAddress.parseLiteral("127.0.0.1:9000");
        const listeners = try arena.alloc(@import("../Options.zig").Listener, 2);
        listeners[0] = .{ .bind = .{ .ip = plain }, .protocol = .{ .l4 = .{ .target = .{ .cluster = "o" } } } };
        listeners[1] = .{
            .bind = .{ .ip = secure },
            .protocol = .{ .l4 = .{ .target = .{ .cluster = "o" } } },
            .tls = .{
                .cert_pem = testdata.cert_pem,
                .key_pem = testdata.key_pem,
                .label = "the fixture",
                .source = testdata.source,
                .certificates = further,
            },
        };
        const options = try arena.create(@import("../Options.zig"));
        options.* = .{
            .listeners = listeners,
            .clusters = &.{.{ .name = "o", .endpoints = &.{.{ .address = .{ .ip = origin } }}, .pick = .p2c }},
            .timeouts = @import("../defaults.zig").timeouts,
            .limits = .{},
        };
        bed.config = try config_module.resolve(arena, options);
        try bed.store.init(arena, &bed.config, .{});
    }

    fn tearDown(bed: *TestStore) void {
        bed.store.deinit();
        bed.arena_state.deinit();
    }

    const p384: Config.Listener.Certificate = .{
        .cert_pem = testdata.p384_cert_pem,
        .key_pem = testdata.p384_key_pem,
        .label = "the P-384 fixture",
        .source = testdata.source,
    };
};

test "store: each listener's pairs, the default first, and what a name chooses among" {
    var bed: TestStore = undefined;
    try bed.setUp(&.{TestStore.p384});
    defer bed.tearDown();
    const store = &bed.store;
    try std.testing.expectEqual(null, store.credentialsFor(0));
    try std.testing.expectEqual(0, store.choicesFor(0).len);
    const choices = store.choicesFor(1);
    try std.testing.expectEqual(2, choices.len);
    try std.testing.expectEqual(store.credentialsFor(1).?, choices[0].credentials);
    try std.testing.expectEqualStrings("spike.zoxy.test", choices[0].names[0]);
    try std.testing.expectEqualStrings("p384.zoxy.test", choices[1].names[0]);
    // Two generations of each, as the banner prices them.
    try std.testing.expectEqual(4 * constants.tls_certificate_generation_bytes, bytesFor(&bed.config));
}

test "store: a renewal takes new handshakes, in place, and frees the old key (#538)" {
    var bed: TestStore = undefined;
    try bed.setUp(&.{TestStore.p384});
    defer bed.tearDown();
    const store = &bed.store;
    const choices = store.choicesFor(1);
    const old = store.credentialsFor(1).?;
    try std.testing.expectEqual(.unchanged, store.renew(0, testdata.cert_pem, testdata.key_pem));
    try std.testing.expectEqual(old, store.credentialsFor(1).?);
    try std.testing.expectEqual(.renewed, store.renew(0, testdata.renewed_cert_pem, testdata.renewed_key_pem));
    const new = store.credentialsFor(1).?;
    try std.testing.expect(new != old);
    // The slice an engine took before the renewal says so too.
    try std.testing.expectEqual(new, choices[0].credentials);
    try std.testing.expectEqualStrings("spike.zoxy.test", choices[0].names[0]);
    for (store.pairs[0].generations, 0..) |*generation, place| {
        try std.testing.expectEqual(place == store.pairs[0].live, generation.loaded);
    }
    // Another kind of key, into the room the first one left.
    try std.testing.expectEqual(.renewed, store.renew(0, testdata.rsa_cert_pem, testdata.rsa_key_pem));
    try std.testing.expectEqual(old, store.credentialsFor(1).?);
    try std.testing.expectEqual(2, choices[0].names.len);
    try std.testing.expectEqual(.rsa, choices[0].schemes[0].keyKind());
}

test "store: a pair a start would refuse leaves the live one serving (#538)" {
    var bed: TestStore = undefined;
    try bed.setUp(&.{TestStore.p384});
    defer bed.tearDown();
    const store = &bed.store;
    const cases = [_]struct { cert: []const u8, key: []const u8, err: LoadError }{
        // The two files of a renewal, written one at a time.
        .{ .cert = testdata.renewed_cert_pem, .key = testdata.key_pem, .err = error.CertificateKeyMismatch },
        .{ .cert = "", .key = testdata.key_pem, .err = error.NoCertificates },
        .{ .cert = testdata.cert_pem, .key = "", .err = error.UnsupportedCertKey },
        .{ .cert = "not a certificate", .key = testdata.key_pem, .err = error.NoCertificates },
        .{ .cert = testdata.cert_pem[0 .. testdata.cert_pem.len / 2], .key = testdata.key_pem, .err = error.MalformedPem },
    };
    const live = store.credentialsFor(1).?;
    for (cases) |case| {
        const renewal = store.renew(0, case.cert, case.key);
        try std.testing.expect(renewal == .refused);
        try std.testing.expectEqual(case.err, renewal.refused);
        try std.testing.expectEqual(live, store.credentialsFor(1).?);
        try std.testing.expectEqual(live, store.choicesFor(1)[0].credentials);
    }
    // Refused or not, the room is free for the pair that is right.
    try std.testing.expectEqual(.renewed, store.renew(0, testdata.renewed_cert_pem, testdata.renewed_key_pem));
}

test "store: a handshake keeps the pair it began with, and the next renewal waits for it (#538)" {
    var bed: TestStore = undefined;
    try bed.setUp(&.{TestStore.p384});
    defer bed.tearDown();
    const store = &bed.store;
    const held = store.credentialsFor(1).?;
    held.pin();
    try std.testing.expectEqual(.renewed, store.renew(0, testdata.renewed_cert_pem, testdata.renewed_key_pem));
    // Still whole under the handshake that holds it.
    try std.testing.expect(held.chain.len >= 1);
    try std.testing.expectEqual(1, held.pinned());
    const second = store.credentialsFor(1).?;
    try std.testing.expectEqual(.busy, store.renew(0, testdata.rsa_cert_pem, testdata.rsa_key_pem));
    try std.testing.expectEqual(second, store.credentialsFor(1).?);
    // The other pair's renewals are its own.
    try std.testing.expectEqual(.renewed, store.renew(1, testdata.rsa_cert_pem, testdata.rsa_key_pem));
    held.unpin();
    try std.testing.expectEqual(.renewed, store.renew(0, testdata.rsa_cert_pem, testdata.rsa_key_pem));
}

test "store: a pair that names no files has no room to be renewed in" {
    var bed: TestStore = undefined;
    var fixed = TestStore.p384;
    fixed.source = null;
    try bed.setUp(&.{fixed});
    defer bed.tearDown();
    try std.testing.expectEqual(2, bed.store.pairs[0].generations.len);
    try std.testing.expectEqual(1, bed.store.pairs[1].generations.len);
    try std.testing.expectEqual(2, bed.config.certificateCount());
    try std.testing.expectEqual(1, bed.config.renewableCertificates());
    try std.testing.expectEqual(3 * constants.tls_certificate_generation_bytes, bytesFor(&bed.config));
}
