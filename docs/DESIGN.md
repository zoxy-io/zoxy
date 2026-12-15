# zoxy — design

zoxy is an L4/L7 proxy written in Zig 0.17. Two constraints shape every
part of it:

- **Nothing allocates after startup.** Every byte zoxy holds is reserved
  when the process starts. The total is a closed-form function of
  `src/constants.zig` and the loaded config, and the startup banner
  prints it.
- **Exhaustion sheds load.** When a resource runs out, the newest work
  gets a defined answer at a defined point. Nothing crashes, queues
  without bound, blocks or allocates.

This document describes the design as it is shipped: what each mechanism
does, and why it has the shape it has. Code and commit messages cite it by
bare section number (`§7`), and a number never changes topic. The coding
rules are in [TIGER_STYLE.md](TIGER_STYLE.md), the operator's manual is
[README.md](README.md), and planned work is tracked in GitHub issues.

**How to read it.** Start with §1 to §3: the goals, the overall shape of
the process, and why it runs on a single thread. §4 and §5 are the
foundations the rest stands on: the I/O seam, TLS, and how memory is
reserved and priced. After that each path has its own section — §6 for
the TCP relay, §7 for HTTP, §8 for what happens when something runs out,
§9 for how all of it is tested, and §13 for building a custom proxy on
the library. §10 to §12 are reference material.

Contents:

1. [Goals and non-goals](#1-goals-and-non-goals)
2. [The shape at a glance](#2-the-shape-at-a-glance)
3. [Topology — one thread, one loop, one ring](#3-topology--one-thread-one-loop-one-ring)
4. [I/O and TLS — the seams](#4-io-and-tls--the-seams)
5. [Memory, budgets and the config](#5-memory-budgets-and-the-config)
6. [L4 data path — TCP relay](#6-l4-data-path--tcp-relay)
7. [L7 data path — HTTP/1.1, HTTP/2 and HTTP/3](#7-l7-data-path--http11-http2-and-http3)
8. [Load shedding and observability](#8-load-shedding-and-observability)
9. [Testing — the gates](#9-testing--the-gates)
10. [Module map](#10-module-map)
11. [References](#11-references)
12. [Conformance — what binds, and the deviations](#12-conformance--what-binds-and-the-deviations)
13. [Embedding — the library seam](#13-embedding--the-library-seam)

## 1. Goals and non-goals

The goals, in priority order:

1. **Bullet-proof.** No crash, no out-of-memory, no unbounded queue.
   Every resource has a static limit, and reaching it sheds load at a
   fixed point with a fixed answer (§8).
2. **Zero allocation after startup.** All memory is reserved at init, and
   the gates enforce that rather than hope for it (§9).
3. **Small memory.** Pools are shared by the whole process and sized for
   concurrent *activity*, not for open connections multiplied by cores
   (§5).
4. **Simplicity.** One thread, one event loop, one ring, and one writer
   per pool (§3). Extension happens at compile time, not through runtime
   hooks (§13).
5. **The serving surface.** An L4 TCP relay (§6); an HTTP/1.1 reverse
   proxy that HTTP/2 and HTTP/3 clients also reach (§7); origins spoken to
   over HTTP/1.1, HTTPS, h2c and h2, with gRPC carried, trailers
   included; and TLS 1.3, both terminated and originated (§4).

The non-goals are written down so that each reads as a decision rather
than as drift:

- **QUIC beyond the edge.** HTTP/3 is served to clients (§7), and that is
  all the QUIC there is. There is no HTTP/3 to origins and no L4 QUIC
  pass-through. There is no 0-RTT (replay protection is a policy question
  for later), no server push, no QPACK dynamic table and no active
  connection migration.
- **Caching, compression and body transformation.** Filters edit headers
  and rewrite path prefixes (§7); bodies pass through untouched.
- **Envoy or nginx parity, or runtime plugins.** That rules out scripting
  and WASM: an interpreter cannot pass the zero-allocation gate.
  Programmability means a Zig function added at compile time (§13).
- **Worker threads and cross-thread queues.** CPU scale-out means more
  processes (§3).
- **Config reload.** The config is parsed once, and changing it means a
  restart. The one exception is what a listener certificate's files hold
  (§4, Renewing a certificate): certificates expire on a schedule of their
  own, and which files, listeners and names there are still never changes.
  SIGHUP takes up those files and the access log's again (§8), and nothing
  else.
- **Registry discovery.** Consul, the Kubernetes API and other registries
  are a build's own code. That code either finds its endpoints before the
  options exist, or replaces a cluster's set while zoxy serves, through
  the `EndpointSet` it took at bind (§7, §13).
- **xDS, multi-process orchestration and hot restart.**
- **Production off Linux.** Production means Linux 6.1 or newer, with
  io_uring; an older kernel is refused at startup (`KernelTooOld`, §4).
  macOS builds ship for development, and correctness claims are made for
  Linux only.

## 2. The shape at a glance

One process, one thread, one io_uring. Everything in the diagram runs on
that thread.

```mermaid
flowchart LR
    C([TCP clients]) --> A
    Q([QUIC clients]) --> QE
    subgraph P ["zoxy process — one thread, one io_uring"]
        A["accept + admission<br/>conn slot, stream"] --> T["TLS engine<br/>(listeners with tls)"]
        QE["QUIC endpoint<br/>an http listener's UDP binding"] --> L7
        T --> L4["L4 relay<br/>PROXY header, SNI peek"]
        T --> L7["L7 exchange<br/>HTTP/1.1 request, or one<br/>HTTP/2 or HTTP/3 stream"]
        L7 --> F["filters + route table"]
        L4 --> B
        F --> B["balancer<br/>health, caps, tiers, policy"]
        B --> U["upstream legs<br/>HTTP/1.1 pool, HTTPS sessions,<br/>HTTP/2 origin connections"]
        H["health prober"] -.-> B
        R["DNS resolver"] -. endpoint sets .-> B
        M["admin: /metrics"]
        G["access log"]
    end
    U --> O([origins])
```

A TCP connection is admitted at accept, where it takes a connection slot
and a stream; §5 explains what each costs and how the pools are sized. On
an `l4` listener the connection becomes a relay (§6); on an `http`
listener it becomes a series of exchanges (§7). HTTP/3 arrives on the
listener's QUIC binding instead, a UDP socket with an endpoint of its
own, and each of its request streams joins the same exchange (§7).

Both paths meet at the balancer, which picks an endpoint from what the
health prober and passive ejection report, the clusters' caps and
standby tiers, and the cluster's pick policy (§7). A cluster that follows
DNS names has its endpoint set replaced by the resolver while it serves.
When any of these runs out of something, §8 says what is refused and
how.

## 3. Topology — one thread, one loop, one ring

One thread owns the single io_uring (through zev), every pool and all of
the work: accepts, socket I/O, timers, TLS handshakes, health probes, DNS
queries, admin scrapes and the access log. There are no other threads,
and no queues between threads.

The rest of the design leans on this decision. Because every pool has
exactly one writer, the data path needs no locks, atomics or padded cache
lines, and counters are plain `u64`s (§8). Because one pool serves the
whole process, memory follows activity: there is no set of per-core
pools, each sized for its own worst case. Every pooled origin connection
is visible to every request without synchronization, which makes
upstream reuse as high as it can be. There is a single admission point,
so every shed decision sees every pool consistently, and no per-worker
budgets add up to surprises. Finally, completions arrive in one order, so
the simulator can replay a seed exactly (§9).

**Scale-out is processes.** To use more cores, run N independent zoxy
processes behind `SO_REUSEPORT`: one per core, or one per NUMA node with
its pools faulted node-local. Upstream reuse is then per process. Hash
and cookie stickiness still agree across processes, because both are
stateless (§7). A `unix:` listener binds its path once, so it does not
spread across processes.

**A QUIC binding belongs to one process.** The kernel hashes each
*datagram* to a `SO_REUSEPORT` socket, not each connection, so a client
whose NAT rebinds its port would land on a sibling process that holds no
state for it. A QUIC binding is therefore bound without `SO_REUSEPORT`,
and a second process asking for the same port is refused at start.
Steering by connection ID is a later step (#452): an eBPF program would
read a process index that minted IDs carry beside the slot index.

**Handshake CPU.** Signing occupies the loop until the signature is
ready, and an RSA signature can take milliseconds. Certificate selection
therefore prefers ECDSA among the compatible keys in the same name tier
(§4), and `tls_rsa_signed` counts the completed handshakes that used RSA.
Session resumption reduces how often a signature is needed at all;
beyond that, more processes give more capacity for full handshakes.

## 4. I/O and TLS — the seams

Two seams separate zoxy's serving code from the world around it. Every
syscall goes through the Io seam, which is what lets the simulator run
the real data path (§9). Every encrypted byte goes through a sans-I/O TLS
engine, which keeps the one C dependency behind a narrow wall. This
section describes both, and the dependencies beneath them.

### Dependencies

Every dependency is a zoxy-io repository: forks of outside projects,
plus zev and zssl, which were written for zoxy. Each is pinned by content
hash in `build.zig.zon` to an audited commit, and a pin moves only after
a re-audit.

| dependency | what it is | where it may be imported |
|---|---|---|
| zev | zero-allocation event loop: io_uring, kqueue for development, and a deterministic simulator | `src/io/` |
| hparse | HTTP/1.1 head syntax: SIMD, zero-copy, no allocation | `src/http/parser.zig` |
| h2 | HTTP/2 frames, HPACK, RFC 9113 §8 field rules; holds no allocator | `src/http/h2/` |
| h3 | QUIC (RFC 9000, 9001, 9002), QPACK's static table, HTTP/3 (RFC 9114); sans-I/O, holds no allocator, its packet protection a comptime backend | `src/http/h3/` |
| zssl | the TLS 1.3 protocol layer, in Zig, over libcrypto primitives, with RFC 9001's QUIC mode | `src/tls/` |
| openssl 3.5 LTS | libcrypto, compiled by Zig from vendored C | inside zssl |

The lint enforces every import boundary in the last column, and forbids
`@cImport` anywhere in zoxy's tree. The only C that zoxy runs is
libcrypto's primitives, and their binding lives inside zssl.

**Why C crypto at all.** Constant-time primitives want the most-watched
assembly there is, and that is libcrypto's. The protocol state machine,
where TLS bugs actually live, stays in auditable Zig.

Using libcrypto comes with two constraints. First, its allocations must
land in a fixed heap (§5), which zoxy installs through
`CRYPTO_set_mem_functions`. The BoringSSL family lacks that hook, which
is why it is not an option. Second, OpenSSL's cast-function-pointer
idioms trap under Zig's C sanitizer, so libcrypto is built with the
sanitizer off in every mode. The ReleaseSafe build that ships is gated
by `smoke-release` instead (§9).

### The Io seam

`Server(runtime)` and everything beneath it are generic over an Io
contract, which `io.assertIoInterface` checks at compile time. There is
one adapter, instantiated twice:

- **`ZevIo`** is the production backend: the contract over zev, which
  runs io_uring on Linux and kqueue for macOS development. zev replaced
  the libxev fork that releases before 2.0 ran on.
- **The simulated instance** (`io/simulated.zig`) is the same adapter
  over zev's deterministic simulator, with the process simulated beside it
  (`io/sim_process.zig`): entropy, the wall clock, signals, the alarm,
  `abort`, the log sink and unix paths. Because the simulator drives the
  adapter that ships, the tests and the sweep exercise production code,
  not a model of it (#509).

One contract suite, `io/contract_test.zig`, holds both to the same
behaviour: `io/zev_contract_test.zig` runs it over a real backend and
over zev's simulator alike. The suite also pins every errno-to-error arm
that only a real kernel reaches, or records a written verdict for it,
together with what the adapter synthesizes over zev. Process utilities
that belong to no loop — fd limits, the log sink, the alarm watchdog,
entropy and the wall clock — live in `io/process.zig`, which `ZevIo`
re-exports.

**No fd or sockaddr reaches the data path.** The serving code sees an
opaque `Io.Socket` and an `Io.Address`, which is either an IP address or
a Unix socket path. Socket controls are seam methods: `setNodelay`,
`setLingerRst`, and `shutdown` of the read side, the write side or both.
Sockets stay blocking, as zev's io_uring backend keeps them, because the
kernel tries every network op non-blocking first and arms poll itself.
The result is that a direct syscall from the data path cannot be
written: the lint confines `std.posix` and `os.linux` to `src/io/`. That
includes the process's own work, so raising the descriptor limit and
installing signal dispositions are seam functions too.

**Completions are caller-owned.** Each op's completion is embedded in
the slot that owns the op: a connection, a stream, an origin connection,
a probe, the admin slot or a listener. No op allocates, and an armed
completion is never resubmitted. The ops themselves are plain:
single-shot accept, recv, send and connect, plus a single-shot
buffer-select recv (`recvGroup`) for request heads (§5).

**Callbacks run to completion.** A callback never suspends and never
runs another callback inline, and completions drain in bounded batches
per tick. Every TCP socket gets `TCP_NODELAY`, with no knob to turn it
off: Nagle's algorithm combined with delayed ACKs stalls a reused
connection by 40 ms.

**The development backend** is zev's kqueue. It emulates completion on
top of readiness and writes files with a blocking `write(2)`. It exists
so zoxy can be developed on macOS; the correctness claims are made for
io_uring only.

### The ring

The submission queue has `ring_entries` (4096) entries. The completion
queue is sized separately, to `completionQueueDepthFor(effective
config)`, and is at most 65536 entries. `ZevIo` hands that depth to zev
as its completion budget, and zev requests it with
`IORING_SETUP_CQSIZE`.

**CQ overflow is unreachable by construction.** The number of ops in
flight is a closed form of the config (§5), and it must fit ⅞ of the
completion queue by default; `limits.cq_fill_eighths` sets the fraction,
from 1 to 7. zev also counts armed ops and cancels against that budget
and asserts it on every submit, so an overcommitted queue is a broken
invariant, and the process panics rather than lose a completion.

**A full submission queue** is flushed inline by a submit-only
`io_uring_enter` that runs no callbacks. If the kernel refuses that
flush (with anything but `EINTR`), or the queue is still full after it,
an invariant is broken and the process panics. There is no overflow
queue to hide the problem in.

**Setup flags** are `SINGLE_ISSUER | COOP_TASKRUN | DEFER_TASKRUN |
SUBMIT_ALL`, with `CQSIZE`. A kernel older than 6.1 refuses them, and
startup then refuses that kernel (`KernelTooOld`) rather than fall back
to a plain ring: on a plain ring, completions arrive through signalled
task work, a configuration no gate measures. Every feature and opcode is
probed at startup, never inferred from the kernel version, and a seccomp
profile or `kernel.io_uring_disabled` is reported as what it is
(`PermissionDenied`).

### Time

zoxy reads two clocks. **`nowNs`** is the precise monotonic clock, read
once per tick after the wait and frozen across the batch of completions
that follows (zev's `Loop.now`). Anything computed from it may therefore
be stale by one completion batch. The deadline logic is written to be
correct under that bound, the simulator makes the staleness adversarial,
and durations are measured across ticks. **`nowWallNs`** is read only
where a calendar time is needed: a log line's timestamp, the `Date`
header, ticket ages and certificate validity.

Each connection has **one deadline timer, holding an absolute time**.
zev keeps its timers in a userspace heap and sleeps once per tick until
the nearest is due, so a timer takes no ring entry. Moving a deadline
later only stores the new value; if the timer then fires early, it
re-arms for the remainder. Moving a deadline earlier cannot be done
lazily, so `rebaseTimer` cancels and re-arms. That happens for the dial
budget, the request deadline, the head budget and an HTTP/2 stream's
deadline. Teardown cancels the timer too. §5's ordering rule on timeouts
exists because of this asymmetry.

### Signals, alarms, entropy

SIGTERM and SIGINT start the drain (§8); SIGHUP takes up the access log
and the certificates again (§4, §8).
A `sigaction` handler sets a mask and writes an eventfd, which the loop
waits on (`signalWait`), so signal handling happens on the loop like
everything else. SIGPIPE and SIGUSR1 are ignored.

`alarm(2)` is the one deadline that does not need the loop to deliver
it, which is exactly why the drain watchdog and the loop watchdog use it
(§8): they exist to catch a loop that has stopped delivering.

`fillRandom` is `getrandom` in production and the seed in the
simulator. Probe jitter and ticket keys draw from it.

### TLS termination

A listener with a `tls` block terminates TLS 1.3. `tls/Engine.zig` is a
sans-I/O wrapper over zssl: records go in, plaintext comes out. Each
connection draws one engine from a pool (§5). An `l4` listener relays
the plaintext through the same transform the pump applies (§6); an
`http` listener parses it.

#### Keys

A key is ECDSA, or RSA of 2048 to 4096 bits signing with RSA-PSS, never
PKCS#1 v1.5. The chain and key are parsed once, at startup, and a key
that does not belong to the leaf is refused there
(`CertificateKeyMismatch`). The check is to sign once and verify the
signature with the leaf's public key. That is what every client does
with a CertificateVerify, so a mismatched pair would otherwise fail
every handshake. The verification uses the same verifiers zssl uses for
a peer: libcrypto for ECDSA and `std.crypto` for RSA-PSS.

`std.crypto` cannot verify RSA moduli of every width. A pair of the
listener's own whose width it cannot verify loads unchecked, because
real clients accept such keys; every 2048-, 3072- and 4096-bit key is
checked. A *peer* with such a key — a client under `client_ca`, or an
HTTPS origin — is refused instead, because zssl verifies a peer's
RSA-PSS signature with `std.crypto` too, and refuses a key it cannot
verify before trying. One width, a modulus of 8k+1 bits such as 3065,
used to reach an assertion there and stop the process
(zoxy-io/zssl#23); now it is a failed handshake like any other.

#### Key exchange

`tls.groups` is the listener's preference order, from the closed
vocabulary in `tls/group.zig`. The default is `X25519MLKEM768`, `x25519`,
`secp256r1`, `secp384r1`. zssl takes the most preferred group the
ClientHello sent a share for. With none shared, it retries the client
into the most preferred group it supports (RFC 8446 §4.1.4). With none
supported, it refuses with `handshake_failure`. The engine closes such
a connection without an alert, as it does every refusal except the few
that send one: ALPN's, mutual TLS's, and a bad record MAC.

Each engine draws 96 bytes through the Io seam: the 32-byte ServerHello
random and a 64-byte secret, which zssl reads whichever prefix of
the settled group needs (the hybrid's encapsulation randomness and X25519
scalar, or one curve's scalar). `key_exchange.fitSecret` makes every
prefix one zssl takes as drawn, so a P-256 or P-384 scalar is never zero
nor at or past the order. There is still no keygen to fail: #222's
livelock lived in one.

ML-KEM runs inside libcrypto, on the fixed heap, and its key objects live
for one call. `tls/heap_proof_test.zig` holds hybrid handshakes to the
same plateau as classical ones, inside `libcrypto_heap_base_bytes`.

#### ALPN

`tls.alpn` is a closed list of the protocols this proxy speaks,
`http/1.1` and `h2`, in order of preference. On an `http` listener an
absent list means `["http/1.1"]`; an `l4` listener refuses the key. A
client with no protocol in common gets `no_application_protocol`,
counted in `tls_alpn_refused`.

A listener that offers `h2` alone also refuses a client that names no
protocol at all. HTTP/2 over TLS is reached only through ALPN (RFC 9113
§3.2), and the HTTP/1.1 such a client is assumed to speak is not on the
list. The refusal happens at the hello: no ServerHello is sent, no alert
fits, and it is counted in `tls_handshake_failed`.

#### Resumption

Resumption keeps no table on the server. The PSK is sealed into the
ticket itself, with AES-256-GCM, under one of two rotating keys, so the
proxy holds 64 bytes of key material whatever the traffic. A key seals
tickets for six hours and a ticket lives one hour. Rotation is driven by
sealing, not by a timer. The keys never reach disk, so a restart costs
each returning client one full handshake.

The server sends up to two tickets after processing the client's
Finished. That ticket flight can carry the TCP ACK for Finished, which
releases a client's first request if Nagle is holding that write.
Resumption is offered only on a listener that asks for no client
certificate (see Mutual TLS below). It works the same way over QUIC: two
tickets once the handshake is confirmed, on the 1-RTT level's CRYPTO
stream (#455).

#### Choosing a certificate

A listener's `cert`/`key` is its default pair, and `certificates` lists
further pairs. A pair's names come from its leaf's subjectAltName DNS
entries, read at startup; the common name is never consulted (RFC 9525).

The choice runs through three tiers: an exact name, then a one-label
wildcard, then the default. A client that sends no name gets the
default. Within a tier, a key counts only if the client's
`signature_algorithms` can verify it; ECDSA beats RSA, because an RSA
signature can hold the loop for milliseconds (§3), and list order breaks
remaining ties. A tier with nothing usable passes to the next. If no tier
has anything usable, the best name match is shown anyway, and the
handshake fails for want of a common scheme.

zssl has no certificate-selection hook, so the engine does the choosing
itself. It parses the first complete ClientHello record
(`net/client_hello.zig`) before zssl reads a byte, then restarts the
handshake with the chosen pair. A process holds at most 256 certificates,
each with at most 128 names, and a listed certificate that names no DNS
host stops startup.

#### Renewing a certificate

A pair whose files are known is renewed while zoxy serves (#538). The JSON
front-end always knows them; a build states them as the pair's `source`,
and a pair without one keeps its bytes for the process's life.

**The store** (`tls/CertificateStore.zig`) owns every pair, with room for
two generations of a renewable one, reserved at startup. One is live. A
renewal is loaded into the other by the same function a start uses, with
every check it makes, and only then becomes live. A refused one leaves
the live pair untouched.

**A handshake keeps the generation it began with.** The engine pins its
credentials when it starts a handshake, moves the pin if the ClientHello
chooses another pair, and lets go once connected: nothing after a
handshake reads a certificate or its key. The choice is made among the
pairs live when the hello arrives, so a listener of several that was
renewed since the connection opened shows the new one. A generation is
freed, its private key with it, when nothing pins it, looked for every
second. So a tunnel that lives for days holds no old key, and a renewal
waits only if a handshake is still open from before the previous one; it is
then offered again every second, and the handshake's own deadline bounds
the wait.

**The refresh** (`tls/certificate_refresh.zig`) is a loop citizen with one
timer. Every `certificate_refresh_ms`, and within a second of a SIGHUP, it
compares each file's identity (device, inode, size and times) with what
it last judged, reads a pair that differs, and offers the store bytes
that differ from the live pair's. Three choices in it:

- **It polls.** A Kubernetes Secret changes by the rename of a link two
  directories above the file, which a watch on the file does not see.
- **It reads on the loop**, synchronously, as a log reopen is made (§8).
  The files are small and local. What costs more is proving the key is the
  certificate's, about what an RSA or ECDSA handshake costs (§3), so a
  tick loads one pair at most.
- **A half written pair is refused, not waited for.** Two files cannot be
  replaced at once by every tool. A new certificate beside the old key
  fails `CertificateKeyMismatch`, and the second write makes the pair a
  changed one again. A refusal of the files' contents is not repeated until
  they change; one that may be this box's doing is, at every look.

**What it leaves alone.** Session tickets stay valid, since they prove a
session and not a certificate, and they expire within the hour. Client CAs and
the CAs an origin's chain must reach are read once, at startup.

#### Mutual TLS

`tls.client_ca: {path, verify}` names a CA bundle, parsed into trust
anchors at load. `verify` defaults to `required`; `optional` exists for
migrating a fleet. A client that presents nothing gets
`certificate_required`, and a chain that fails verification gets a bare
teardown. Both count as `tls_client_cert_refused`.

**A refusal's close lingers.** The alert follows the client's Finished,
and a TLS 1.3 client sends its request straight after Finished. Closing
the socket with that request unread would send a reset, which can
overtake the alert. So the proxy ends its write side, discards whatever
the client sends into the drain sink (§7), and lets the client's own
close, or the deadline the TLS phase runs under, end the connection.

**No resumption.** A listener with `client_ca` issues no tickets and
accepts none. A ticket seals only the PSK, and a resumed handshake asks
for no certificate (RFC 8446 §4.3.2), so a resumed session would reach
the origin with no identity. On a `required` listener, that is exactly
the unauthenticated session the listener exists to refuse.

**Identity.** A verified client is identified by its leaf's SHA-256
fingerprint, which reaches the origin on every request as
`X-Client-Cert-SHA256` and the access log as `client_cert_sha256`. An
inbound copy of that header is stripped on every listener, and no filter
may set or remove it.

**Names** (#432). The verified leaf's URI and DNS subjectAltNames — a
SPIFFE ID, a host — are kept in the TLS engine, in the leaf's order, for
a build's policies, which see them on every request. No header carries
them. DNS names are kept lowercased. A connection keeps at most
`client_cert_names_max` (8) names within `client_cert_names_bytes_max`
(512) bytes; a leaf that names more is kept to what fits, and the
request view says the list was truncated. A policy that authorizes on
the *absence* of a name must refuse a truncated list.

**Not checked:** revocation, which is unbounded work, and extended key
usage. Short-lived certificates from a dedicated CA are the answer to
both.

#### Alerts

The proxy sends only three error alerts: `no_application_protocol`,
`certificate_required` and `bad_record_mac`. An orderly close sends
`close_notify`. Every other handshake failure is a bare teardown,
counted in `tls_handshake_failed`, except a client chain that `client_ca`
refuses, which counts in `tls_client_cert_refused`.

A record that does not decrypt is owed `bad_record_mac` (RFC 8446 §5.2).
The alert is no oracle: only a record altered on its way fails, so the
alert tells the sender nothing but what it did. Where it is sent from
decides how it is counted and flushed:

- **During the handshake** it counts in `tls_handshake_failed`. Before
  the session is up it is answered the way a refusal is, flushed before
  the close lingers; a bad record riding the client's Finished is
  flushed by teardown, as on an established session.
- **On an established session** it counts in `tls_relay_failed`.
  Teardown flushes the alert before closing the write side, under the
  deadline the connection already runs, so a client that stopped reading
  holds its slot no longer than that deadline would have allowed. If a
  send to the client is already on the wire, the alert cannot be
  interleaved with it, and teardown goes ahead without it.

### TLS origination

A cluster with a `tls` block originates TLS. `tls/OriginClient.zig` is
sans-I/O, like the terminating engine. `tls/trust.zig` verifies every
chain, and verification is never skipped. It checks that:

- every entry's DER framing is sound, before std parses it;
- the leaf's subjectAltName DNS-ID matches the cluster's `server_name`,
  with no common-name fallback;
- each certificate is signed by the next and is within its validity;
- every signer is a CA (basicConstraints `cA`);
- the chain ends at an anchor from the cluster's `ca` bundle.

`pathLenConstraint`, keyUsage and extendedKeyUsage are not checked,
because the anchors are the operator's own CAs, not a public store.

An **`h2` cluster** requires the origin to select `h2` in ALPN. An
**HTTPS cluster** is an `http1` cluster with a `tls` block
(`net/upstream_tls.zig`). Each of its TLS sessions rides an upstream
slot, and the handshake rides the first request's send, under
`connect_ms`. A failed handshake answers `502` and counts in
`upstream_tls_failed`; it is never retried, because the dial itself
succeeded. A parked connection is reused without a new handshake.

Reusing origin connections across clients is sound because they carry no
client identity: the pool is keyed by cluster and endpoint, and zoxy
sends no client certificate to origins.

#### Key exchange

The cluster's `tls.groups` is the `supported_groups` offer, from the closed
vocabulary in `tls/group.zig`. The default is `X25519MLKEM768`, `x25519`,
`secp256r1`, `secp384r1`. `tls/key_exchange.zig` decides which groups the
first hello shares: the first, plus the second when the first is the
hybrid, as browsers send. A server that wants another listed group retries
the client into it (RFC 8446 §4.1.4), and the client answers because every
handshake holds a secret back for the retry.

zssl draws no randomness, so every secret arrives from the caller. The
client draws 32 bytes through the Io seam and stretches them by
HKDF-Expand over the 288 bytes the shares and the retry could need. The
seam serves at most 256 bytes a call, and a uniformly random key is what
HKDF-Expand takes. Each secret then has its top bit cleared and a low bit
set (`fitSecret`), so a P-256 or P-384 scalar is never zero nor at or past
the curve's order. zssl uses scalars as given, and without the fitting
about one P-256 handshake in 2^32 would fail.

## 5. Memory, budgets and the config

### The promise

Everything zoxy uses is reserved at startup: the pools come from the
config arena, and libcrypto's heap is a static array in BSS. The startup
banner prints each term of the sum. The buffer slabs become resident
only as traffic touches their pages, and the benchmark checks resident
memory against the banner's total plus a fixed allowance (§9).

The banner excludes three costs: kernel socket buffers, whose size
depends on the kernel's TCP settings, autotuning and traffic; the ring's
kernel memory; and small fixed-size scratch held inline in `Server`.

### Pools

Every pool except the head ring is a `Pool(T)`: allocated once from the
arena, with an intrusive free list, LIFO reuse and a generation per
slot. The head ring is a buffer ring registered with the kernel. **A
pool whose feature no config uses has a count of 0 and costs nothing.**

| pool | held | count: default → ceiling | unit |
|---|---|---|---|
| conn slots | the connection's life | `conn_slots`: 1386 → 14321 | deadline timer and its cancel |
| admission streams | the connection's life | one per conn slot | one exchange's state, its op completions, its log capture |
| relay buffers | L4: the connection's life. L7: one body relay | `relay_buffers`: = conn slots | 2 × `relay_buffer_bytes` (16 KiB; 1–32 KiB) |
| head ring (kernel-provided buffers) | first byte of a request → keep-alive turnaround | `head_buffers`: = conn slots, if any `http` listener | `head_buffer_bytes` (8 KiB; 1 KiB–1 MiB) |
| upstream slots | one exchange or a parked origin connection | `upstream_slots`: 1311 → 14321 | scalars |
| upstream heads | request render → response head parsed | `upstream_head_buffers`: = upstream slots | `head_buffer_bytes` |
| tunnels | an upgraded connection's life | `tunnels`: required with upgrades, ≤ conn slots | as a relay buffer |
| TLS engines | a TLS connection's life | `tls_engines`: min(conn slots, 1024) → 1024, if a listener terminates | ~92 KiB + plaintext |
| HTTP/2 sessions | an HTTP/2 connection's life | `h2_connections`: min(conn slots, 1024) → conn slots, if a listener speaks HTTP/2 | ~100 KiB |
| shared streams + heads | one HTTP/2 or HTTP/3 stream | `h2_streams`: required with HTTP/2 or a QUIC binding | a stream + a head |
| HTTP/3 connections | a QUIC connection's life, until its closing or draining period starts; a record of ~300 B holds the period (#476) | `quic_connections`: min(64, conn slots, TLS engines), if a listener has a QUIC binding | ~835 KiB: the transport and its streams' buffers, and the record |
| QUIC endpoints | the process's life | one per QUIC binding | 8 receives and 32 sends in flight, each send room for `quic_send_segments_max` (16) datagrams cut apart by the kernel (UDP GSO) (~760 KiB) |
| HTTP/2 origin connections | pooled | min(2 × HTTP/2 endpoints, 4096) | a client session + buffers |
| HTTP/2 origin streams | one leg | = upstream slots | staging for one stream |
| HTTPS origin sessions | with their upstream slot | min(16 × HTTPS endpoints, upstream slots, heap room) | a TLS client |
| consult slots | one policy consult (#437) | `consult_slots`, code only: required by a selected consulting policy, ≤ upstream slots | max(widest request, `head_buffer_bytes` + widest reply body) |

The pools are sized for concurrent *activity*, not for open connections,
and their shapes follow from that.

**Idle is cheap.** An idle plaintext HTTP/1.1 keep-alive connection
holds a conn slot and a stream, nothing more: no relay buffer, no head
buffer and no upstream slot. A TLS connection also keeps its engine, and
an HTTP/2 connection its session. The head ring is what makes this
possible: a head recv is armed with *no* buffer, and the kernel binds
one only when the client actually sends something.

**Parked upstreams keep their slots.** A parked HTTP/1.1 origin
connection — one returned to the pool, idle and reusable — releases its
head buffer but keeps its socket and any TLS session. One consequence is
that a request can shed when the upstream pool is full of slots parked
for other endpoints. A single server-wide sweep timer reaps parked
connections, and an endpoint's ejection closes its parked connections
(§7).

**Relay buffers come in pairs.** The slab holds two buffers per relay
slot, one per direction. Larger buffers move a body in fewer recv/send
cycles (§6). A configuration that terminates TLS caps
`relay_buffer_bytes` at 16 KiB, so each relay chunk fits in one TLS
record.

**Tunnels have a pool of their own.** A tunnel pins its buffers for its
whole life, the opposite of every other pool's shape, so tunnels drawn
from the shared pool would starve HTTP. A tunnel is therefore refused up
front when its pool is full (§8). It costs no extra fds or ring ops,
because `tunnels ≤ conn_slots` and the socket pair it holds is already
budgeted.

**A consult adds only its buffer.** A request parked on a policy consult
(§13) runs the consult on its own stream's ops and on an upstream slot
of the consulted cluster, so the ring and fd reservations already cover
it; the stream arms nothing else while it waits. A consult that finds no
slot free takes its type's declared failure.

**An HTTP/3 connection costs about 835 KiB.** h3 sizes a connection at
compile time with every stream's buffers inside it: 15 streams (8
requests, the client's 4 unidirectional, and its own 3), with 16 KiB in
and 32 KiB out apiece (`constants.zig`'s HTTP/3 block), beside the
transport state. Its pool is therefore priced per connection rather than
per activity. A QUIC connection also holds a conn slot, an admission
stream that carries nothing, and a TLS engine for its life. Borrowing
stream buffers from the shared pools is the follow-up that would make an
idle HTTP/3 connection cheap too (#451).

**TLS engines are capped at 1024.** An engine is about ten times the
size of a default head buffer, so one per conn slot at the ceiling would
cost gigabytes. A deployment past the cap sheds instead.

Beside the pools there are four fixed reservations:

- **The libcrypto heap**, a static BSS array of 16 MiB: 2 MiB, plus
  8 KiB × 1024 sessions, plus 12 KiB × 256 certificates × the 2
  generations a renewal holds at once (priced at RSA-4096's cost). Static
  storage keeps the heap alive through
  libcrypto's exit cleanup, which can free blocks after `main` returns.
  Sequential handshakes reuse freed blocks after warmup; concurrent
  sessions hold their own blocks, which is why the reservation grows with
  the number of sessions it must fit. It is priced in full whenever any
  TLS is configured. Its 1024 sessions are shared by listener engines,
  `h2` origin connections and HTTPS sessions, and a config whose sum
  passes 1024 is refused. `zig build tls-heap-proof` checks the
  per-certificate cost, and that sequential handshakes, and renewals,
  reuse the same heap space after warmup.
- **The certificates**: 32 KiB per generation, two for a pair that can be
  renewed, and two buffers of 256 KiB, the most a PEM file may be, to read
  one pair into.
- **The access log**, when a sink is configured: two staging buffers
  (64 KiB together by default), plus a per-stream table that captures
  named headers.
- **Labeled metrics**: per-endpoint tables with prebuilt label strings,
  and the render buffers, sized from the config.
- **The config arena.** It is the one term that is measured rather than
  derived, and the banner says so.

### Ring and fd budgets

Running out of completion-queue entries or file descriptors is never
shed: it is made impossible. Both demands are closed forms of the
config, checked before the server starts.

**Ring ops.** `inFlightOps` is the sum of:

- `conn_ops_max` (2) per conn slot;
- `stream_ops_max` (2) per stream slot;
- two per listener: its accept, and the cancel a drain arms on it;
- fixed reservations for the admin plane, the access log, probes, the
  signal, the drain, the parked-upstream sweep, the watchdog and the
  certificate refresh;
- `h2_origin_ops_max` (4) per HTTP/2 origin connection;
- `quic_endpoint_ops_max` (48) per QUIC binding: its 8 receives with a
  cancel each, and 32 sends; its connections hold none;
- the resolver's ops, `resolverOps` (#481): two per socket, one per
  query, and its timer with the timer's cancel — none unless a cluster
  follows names.

Upstream slots add nothing. A leased slot's socket ops belong to its
exchange and are charged to the stream, and a parked slot holds no op,
since one sweep timer reaps them all. Each admitted connection therefore
costs 4 ops. At a ⅞ fill of 65536 CQ entries, with 59 fixed ops that
include the maximum probe concurrency, that yields
(57344 − 59) / 4 = 14321 conn slots, before charging configured
listeners, shared HTTP/2 streams or HTTP/2 origin connections. The
upstream ceiling matches it, because every admitted L7 connection can be
mid-exchange at once.

On zev the closed form is conservative. zev's timers live in userspace
(§4), so a connection's deadline and its cancel take no completion
entry, yet `conn_ops_max` still charges for them, as it did when timers
were kernel timeouts. That overcharge is safe: `ZevIo` passes the whole
budget to zev, which asserts its own count of armed ops and cancels
against it. The terms stay until the seam's timers become zev's own;
dropping them would halve a connection's cost and roughly double the
connection ceiling.

**File descriptors.** `fdsRequired` is the sum of:

- stdio, the ring and the eventfd;
- the listeners and the admin listener;
- 2 × conn slots, for each client socket and its upstream socket;
- the accept transient and the admin connection;
- the upstream slots;
- health probes;
- each log file held, plus the one file open for a moment: a log's during
  a reopen, or a certificate's while it is read again. Both happen between
  other things on the one thread, so never together;
- HTTP/2 origin connections;
- one UDP socket per QUIC binding;
- the resolver's sockets (#481), one per nameserver family.

The defaults fit under the stock `RLIMIT_NOFILE` of 4096, which is why
the upstream default (1311) sits below the conn default (1386).

**Where each check runs.** A budget that depends on a single constant is
a comptime assert. A budget that depends on what the config chooses —
how many listeners, clusters and endpoints — is checked once the config
is known: at load, `resolveCqFill` raises `LimitConnSlotsOverCqFill`
when `cqFillFits` fails, and at startup `ensureFdBudget` checks the fd
demand against the observed rlimit. That is how `EMFILE` and CQ overflow
become unreachable rather than shed.

**`--check`** runs the same code path without taking a port, prints the
banner and exits with a verdict: `0` if this config would start on this
machine, `1` if the config is wrong, and `2` if the config is right but
this machine cannot fit it. The ring is part of that path: a check builds
the loop a start would and gives it back, so a kernel or a seccomp
profile that refuses io_uring is a `2`, with the reason on stderr (#536).

### Slot lifecycle

A slot is released only when its set of armed ops is empty. That holds
for a conn slot (its deadline and the deadline's cancel), its stream
(the dial and data ops) and any shared stream. Teardown is therefore a
*state*, not an event: it shuts down the sockets so that a pending recv
completes, then cancels the timer and any dial in flight. The last
completion to arrive closes the fds synchronously and releases the slot.
The one exception is an owed `bad_record_mac` (§4): the client's write
side stays open so the alert can flush, and the timer stays armed to
bound that flush.

Every slot carries a generation, asserted on every delivery, and the
simulator asserts that no completion ever reaches a freed or reused
slot. Pool memory always has exactly one owner: the loop thread (§3).

### The config

**Options, then a config.** What a build states is `zoxy.Options`: typed,
carrying bytes rather than file paths, and selecting extensions by
instance (§13). `config.resolve` holds the options to every rule below
and compiles them, in an arena, into the `Config` the server runs. The
`Config` is immutable once built and never freed, and that arena is the
only region that allocates. Resolving reads no file and looks up no
name; both happen before the options exist.

**JSON is the stock binary's front-end, not the library's.** `src/json/`
parses a config file strictly, refusing any unknown field, reads the
files the config names, fills in the stock values where a key is absent,
and hands the library its options. It is a module of its own that the
package does not export, so a custom build cannot be configured with
JSON: it states its options in code, naming the stock values
(`zoxy.defaults`) where it wants them. Errors that only a spelling can
cause — an unknown string, an object naming two of a union's
alternatives (both `file` and `inline`, say) or none, a literal that does
not parse, a file that cannot be read — are refused by the front-end, and
that refusal comes before any rule in `config.resolve`.

**Options state every choice.** No option has a default if it decides
where traffic goes, when work is refused, or what is reserved. Optional
features default to off, and `limits` is stated even when every pool is
left to zoxy's sizing. The JSON front-end is friendlier: a working
config there is one listener and one cluster, and every other block and
field is optional.

**Stock values exist only where zoxy can answer honestly.** zoxy ships
defaults for `connect_ms` (5 s), `idle_ms` (60 s), `health_interval_ms`
(2 s) and `tunnel_ms` (1 h), and for `head_ms` (10 s), which is clamped
between `connect_ms` and `idle_ms`. `request_ms`, `max_lifetime_ms` and
`drain_deadline_ms` are off by default, because each is policy about the
operator's origins or supervisor, which zoxy cannot know. A zero that
would break rather than disable something — a dial timeout, an idle
timeout, a probe interval — is refused.

**Timeouts are ordered.** `config.resolve` refuses any config that does
not satisfy `connect_ms < head_ms ≤ idle_ms`, because the lazy timer
cannot move a deadline earlier for free (§4), and `Server.init` asserts
the ordering again.

**Refuse, never clamp.** A config zoxy cannot honour does not start.
Quietly adjusting a value would leave the operator believing in a limit
that is not the one running.

#### The shape of the config

The config's shape has been frozen since 1.0, and 2.0 left it unchanged:
configs, flags, metrics and the access log carried over as they were. A
few design rules give the shape its form.

Listeners are tagged unions. `bind`, `mode` (a `unix:` socket file's
permissions) and `tls` are shared by every listener; everything else
lives in the listener's `http` or `l4` body, so a field that means
nothing for the other kind cannot be written there.

A block's position decides its direction. `tls` terminates on a listener
and originates on a cluster; `proxy_protocol` receives on a listener and
sends on a cluster.

Addresses are strings. `unix:/path` extends the grammar of both `bind`
and `endpoints`. `endpoints`, `pick` and `retries` each accept a bare
value or an object, read by one shared reader (`parseShortForm`).

`limits` holds reservations only: pool counts, buffer sizes and
`cq_fill_eighths`. Policy caps live where they apply — `max_body_bytes`
and `keepalive_requests` on the `http` listener, `max_inflight` on the
cluster, and deadlines in `timeouts`. Pool keys name their side first:
the client side is bare (`conn_slots`), the origin side is
`upstream_…`, and HTTP/2 adds `h2_`.

An absent key keeps its 1.0 meaning. The 1.x promise was that no release
turns on, by default, a feature that changes where traffic goes or when
work is refused, and 2.0 carried every key over unchanged.

#### The schema

`zig build schema` emits a JSON Schema (draft 2020-12) from the parse
structs and the metadata beside them. It is published as a release asset
and is never committed. A root `$schema` key is accepted and ignored.

A differential gate keeps the schema and the loader honest with each
other. It lives in `src/json/loader.zig`'s tests and uses the
`src/json/validator.zig` validator. The schema must accept everything
the loader accepts, with no exceptions. Whatever the loader refuses, the
schema must refuse too, or `schema_gaps` must name why no schema could:
cross-block references, sums, address grammar and the filesystem are
examples. The gap categories that were debt are pinned at zero.

## 6. L4 data path — TCP relay

An `l4` listener connects a client to one endpoint of a cluster and moves
bytes between them without reading them. Up to three opt-in phases can
run first: TLS termination, a PROXY protocol header, and an SNI peek that
chooses the cluster. Once the relay starts, it is blind to the payload.

```mermaid
flowchart LR
    A["admit<br/>conn slot + relay buffer<br/>(+ TLS engine)"] --> P["PROXY header<br/>(require)"]
    P --> H{"listener"}
    H -- "tls" --> T["TLS handshake"]
    H -- "SNI routes" --> S["peek ClientHello<br/>pick cluster by name"]
    H -- "plain" --> D
    T --> D["pick + dial"]
    S --> D
    D --> R["relay, both directions"]
    R --> X["teardown<br/>both drained, error, or deadline"]
```

### The relay

The relay lives in `net/pump.zig`, which also carries L7 bodies. Each
direction is a strict recv → send → recv loop over one fixed buffer: the
next chunk is never read before the current one has been fully written.
A slow side therefore stalls the fast side through TCP flow control, and
the memory a connection holds stays constant. A FIN, or a TLS
`close_notify`, is propagated as a half-close. The connection ends when
both directions have drained, on an error, or at its one deadline:
`idle_ms`, and `max_lifetime_ms` when that is set.

An L4 connection holds its relay buffer from admission and never binds a
head buffer, so `relay_buffers` bounds how many L4 connections run at
once.

### Before the relay

**TLS termination** (§4) needs nothing special here: the relay carries
the plaintext through the engine's transform.

**Receiving a PROXY header.** On an `l4` listener with
`"proxy_protocol": {"mode": "require"}`, every connection must open with
a v1 or v2 header. There is no sniffing mode, because that would let the
client choose the address everything downstream believes. `UNKNOWN` and
`LOCAL` headers keep the observed peer, which is how a fronting
balancer's own health checks arrive. The header is at most 512 bytes. It
is staged in the relay buffer and read under the connect budget, and each
delivery re-parses it from byte 0, which is safe because the parser's
verdicts are monotonic. The header is stripped and not counted in
`bytes_in`, and an IPv4-mapped IPv6 address is unwrapped to IPv4.

**Routing by SNI.** `routes` on an `l4` listener choose the cluster by
the `server_name` in the client's ClientHello, *without terminating*
TLS: no key, no engine, no libcrypto. Every byte of the hello is
forwarded unchanged, so one `:443` can front backends whose keys this
proxy must never hold. The name is canonicalized and matched exactly; IP
literals are refused in the config. A route without `sni` catches every
other name, and the hellos that send none. With no catch-all route, a
miss closes the connection. The outcomes are counted in `l4_sni_routed`,
`l4_sni_absent`, `l4_sni_no_route` and `l4_sni_invalid`.

The hello must fit in one TLS record, so any listener that routes by SNI
requires `relay_buffer_bytes ≥ 16 KiB`. The peek stages at most
`sni_peek_bytes_max`: 16 KiB, less the room a PROXY header sent to the
cluster would take. The cluster is only known after the peek, so that
room is kept whether or not the chosen cluster sends a header, and a
hello longer than the peek is `l4_sni_invalid`. SNI routes and `tls` on
the same listener are refused, since the handshake would consume the
hello the peek needs to read.

### Sending a PROXY header

A cluster with `"proxy_protocol": {"send": "v1"|"v2"}` announces the
client to its endpoints. The header is written by the same module that
parses one, and round-trip tests pin the writer to the parser. It is
staged as the first bytes owed in the client→upstream direction. Health
probes are sent bare.

Only plaintext, IP-bound `l4` listeners may reach a sending cluster. An
`http` listener's pooled upstream connections are shared across clients,
so they cannot speak for one. On a terminating listener the plaintext
window is the engine's, not the relay buffer's where the header is
staged. And a `unix:` listener has no addresses to announce.

### Caps and failures

An endpoint's or a cluster's in-flight cap closes the connection,
counted in `l4_shed_endpoint_inflight` or `l4_shed_total_inflight`. A
failed dial feeds passive ejection (§7), but L4 never retries: there is
no request to send elsewhere. An HTTPS or HTTP/2 cluster cannot sit
behind an `l4` listener.

## 7. L7 data path — HTTP/1.1, HTTP/2 and HTTP/3

An `http` listener runs one *exchange* per request. The exchange reads
the request head into a buffer from the head ring, judges it at the trust
boundary, runs the request filters and picks a route, picks an endpoint of
the route's cluster, and checks out a pooled origin connection or dials a
new one. It then renders and sends the head and the body, parses the
origin's response head, applies the response filters, and relays the
response body. Finally it *settles*: the origin connection is parked for
reuse, and the client connection is kept or closed.

That exchange speaks HTTP/1.1. HTTP/2 and HTTP/3 clients reach the same
one: each of their streams is downgraded to the HTTP/1.1 head it stands
for and parsed back through the same parser, so all three protocols share
one trust boundary (HTTP/2 to clients and HTTP/3 to clients, below). An
origin may speak HTTP/2 as well; that is a *leg* beneath the exchange, not
a second exchange (HTTP/2 to origins).

```mermaid
flowchart LR
    R["recv head<br/>(head ring)"] --> P["parse<br/>trust boundary"]
    P --> F["request filters<br/>+ route"]
    F --> B["pick endpoint"]
    B --> U["checkout or dial"]
    U --> S["render + send<br/>head, then body"]
    S --> Q["parse response head"]
    Q --> G["response filters<br/>+ render"]
    G --> Y["relay body"]
    Y --> K["settle: park upstream;<br/>keep or close client"]
```

### The trust boundary

Everything a client or an origin says is judged once, in
`src/http/parser.zig`, before any byte of it crosses to the other side.
The work is split in two: hparse supplies the syntax, and zoxy's wrapper
around it decides what a message means — its framing, its canonical
target, and the headers the proxy manages.

**Syntax.** hparse parses a head zero-copy, into a bounded array of
headers that point into the head buffer. Its `HeadCursor` resumes the
search for the end of the head where it left off, so a head that arrives
in many segments is scanned only once. zoxy runs a hardened fork:

- the cursor is bounds-checked;
- HTAB is allowed in field values, and a bare LF is refused;
- field names are held to the `token` grammar;
- the request-target is held to RFC 3986 `pchar`, which refuses `\` and
  raw bytes 0x80–0xff, so UTF-8 in a path draws a `400`;
- overflowing the header array is reported apart from malformed input.

**Framing.** The wrapper owns message framing, and with it the defence
against request smuggling (RFC 9112 §6.3), in both directions. A request
is answered `400` for Transfer-Encoding together with Content-Length, a
duplicate or garbage Content-Length, a duplicate or empty Host, or
Transfer-Encoding on HTTP/1.0. An oversized request line gets `414`, and
an oversized field or head gets `431`.

**The canonical path.** The path a request is routed by is also the path
the origin is sent, so the router and the origin cannot disagree about
which resource a request names. To canonicalize it, the wrapper splits off
the query, which stays opaque; decodes escapes of unreserved characters
and uppercases the escapes that remain; and then collapses dot-segments.
`%2F`, `%00`, a malformed escape, or a path that climbs above the root is
a `400`. Duplicate slashes are kept.

**The canonical host** is the host lowercased, with its port stripped. It
is a routing key only: the `Host` header itself is forwarded verbatim. The
one place zoxy rewrites `Host` is an absolute-form target (`http` or
`https` only), whose authority replaces it.

**Trailers.** A chunked trailer section must consist of field lines and
fit in `chunked_trailer_bytes_max` (1 KiB). A trailer that names a header
the proxy manages is refused, and the answer depends on what has already
gone out. On a request, it is a `400` if the trailer arrived with the
head, and a teardown otherwise. On a response, it is a `502` while
nothing has reached the client, and a truncated response after that.

**Headers the proxy owns.** Hop-by-hop headers are stripped in both
directions, and `Connection: close` is announced whenever the proxy is
going to close. Three headers belong to this hop: `X-Forwarded-For`,
`Max-Forwards` and `X-Client-Cert-SHA256`. The parser tags them as it
reads, and when this hop sets one, the render drops the inbound copies by
tag and writes its own value. No filter may edit them. An inbound
`X-Client-Cert-SHA256` is always stripped, and the header is written only
after a client certificate verifies (§4).

### Routing and filters

Each `http` listener has one route table, resolved and sorted when the
config loads. A request takes the first route whose every stated key
holds. A route can state three keys:

- `host`, an exact match on the canonical host;
- `header`, a header that is `present` or `equals` a value;
- `prefix`, a segment-aware match on the canonical path.

The sort puts the more specific route first: host-scoped routes before
any-host ones, header-keyed routes before bare ones, and then the longest
prefix. Config order breaks the one tie that is left. A listener that
writes `"cluster": …` alone gets one catch-all route, and a request that
matches no route is answered `404`.

Only the route table picks a cluster. No filter action can, so there is a
single precedence rule to reason about. A route sends to a cluster or, in
code, to a build's handler, which answers in the cluster's place (#434,
§13). It names exactly one of the two, or the load is refused
(`RouteTargetInvalid`).

**Filters are data, not code.** Their rules compile at load into arena
tables, and evaluating one is a bounded scan. `request_filters` run before
routing, and `response_filters` run once the origin's response head has
parsed.

A request filter matches on the method, the host, a path prefix, headers
(`present`, `equals` or `contains`), and `client`, a list of CIDR blocks
matched against the observed peer. A `client` prefix is at most /32 for
IPv4 and /64 for IPv6, and a block with host bits set past its prefix is
refused.

Request actions come in two kinds. The terminal ones end the walk:
`reject` answers with a status; `redirect` answers 301, 302, 307 or 308
with a fixed or composed location; `respond` answers with a named body;
and `allow` forwards the request and stops the walk. The non-terminal ones
edit and continue: the header verbs `set`, `add` and `remove`, and
`rewrite_prefix`. The first terminal action wins, and the walk that
decides the verdict and the walk that renders the edits stop at the same
rule. A rewrite changes only what is forwarded; it never changes which
route the request takes.

A response filter matches on statuses, a status class, and headers. Its
actions are the three header verbs. In both directions a later `set` or
`remove` supersedes every earlier edit of the same name (ignoring case),
including across rules; a later `add` appends another value.

Edits are bounded. `header_edits_max` (16) sizes the render's fixed edit
buffer, which has one more slot for the sticky cookie. A head that grows
too big after its edits is answered `431` for a request and `502` for a
response.

### The exchange

An exchange forwards one request and relays one response, and the two
halves overlap. The response leg starts before the request body has
ended, so an origin may answer in the middle of an upload.

**Interim responses.** A `1xx` is interim: zoxy relays it and the exchange
continues, at most `interim_responses_max` (8) times. A `101` is the
exception. It ends the exchange, and only when the proxy forwarded an
upgrade.

**Upgrades become tunnels.** A listener lists the upgrade tokens it
allows; today the only one is `websocket`. When the origin answers `101`,
the exchange turns into the §6 relay. The socket is kept and its upstream
slot released, and the relay's buffer comes from the tunnel pool (§5).
`max_inflight` counts the tunnel the way it counts an L4 connection, and
`tunnel_ms` replaces the idle, request and lifetime deadlines. A tunnel
writes one access-log line, at close. An upgrade the listener does not
allow is answered `501`, and so are `CONNECT` and `TRACE`.

**`Max-Forwards`** is read on `OPTIONS` only. A value of zero is answered
by this hop, with `200` and its own `Allow`; anything higher is forwarded,
decremented. A malformed or duplicated value is a `400`.

**`keepalive_requests`** (1000) caps how many requests one client
connection carries. It is the one bound, on by default, that closes a
*busy* connection gracefully: `idle_ms` reaps only a quiet one, and
`max_lifetime_ms` is off unless set. The last response announces the
close. On HTTP/2 and HTTP/3 the cap counts streams and ends the
connection with `GOAWAY`; streams opened after that are refused (on
HTTP/2 with `REFUSED_STREAM`).

**`max_body_bytes`** (1 MiB; `0` turns it off) protects the origin. A
declared length over the cap is answered `413` before anything is dialed,
and then the connection closes. A chunked body is measured as it arrives:
past the cap it gets a `413` if the response leg has not started, and a
teardown if it has.

**`X-Forwarded-For`** is configured per listener by a `forwarded` block,
which has no default mode: the right one depends on where the listener
sits. `replace` is for the edge, where any inbound chain is under the
client's control. `append` is for a chain of hops the operator owns. The
chain is capped at 512 bytes; past that it is dropped whole rather than
truncated, and counted in `forwarded_chain_dropped`.

### Failure handling

**The head budget.** `head_ms` bounds how long a client may take over a
request head, and it starts once a head has begun. A client that stalls
in the middle of a head is answered `408` and closed. To write that
answer, zoxy shuts down the socket's read half, which completes the recv
still pending on it. A client that has sent nothing is owed nothing.

**A stale pooled connection.** A parked origin connection may turn out to
be dead when a request reuses it. Such a request gets one free replay,
when all of these hold:

- the checkout reused a pooled connection;
- the method is `GET`, `HEAD`, `PUT`, `DELETE` or `OPTIONS`: a lost reply
  does not prove that the origin never acted (RFC 9110 §9.2.2);
- no response byte has arrived, and no interim response was relayed;
- the request never entered the body pump, so it is still whole in the
  head buffer.

The replay resets the two forwarding legs, not the client request. Its
route and absolute request deadline stay in force. The new attempt makes
a fresh pick under its own connect deadline. On HTTP/1.1
it dials a new connection rather than taking another parked one, because
the endpoint's whole idle list may be stale in the same way. On an HTTP/2
cluster it may join another open connection.

**Dial retries.** `retries` (0 to 3) lets a request try another endpoint
when its dial fails. Only `Refused` and `Unreachable` are retried, because
those are the origin's verdict. `Unexpected` is the proxy's own
exhaustion, and a dial that timed out has already spent the budget a retry
would use. All tries share one connect deadline, so retries never multiply
how long a client waits. A retry re-runs the cluster's own pick over the
endpoints not yet tried, and "untried" is applied before health, so
fail-open cannot resurrect the endpoint that just refused.

When the tries run out, the answer is `502`. `upstream_retries_exhausted`
counts only the case where no untried endpoint remains; a request that
spends its `retries` count gets a plain `502`. The long form,
`{count, budget}`, also caps how many retry dials the cluster has in
flight, and a request that finds that budget spent gets the `502` it would
have got with no retries (`upstream_retry_budget_exhausted`). HTTP/2
clusters refuse `retries`, because their connections are dialed by the
pool, not by a request.

### Balancing

Balancing chooses one endpoint of a cluster for each request, each L4
connection, and each retry. The cluster's policy makes the final choice,
but only among the endpoints that survive a fixed sequence of filters.

#### The pick

```mermaid
flowchart LR
    E["endpoints with weight > 0,<br/>not yet tried"] --> Q{"tiered: a healthy<br/>endpoint with room?"}
    Q -- "yes" --> L["lowest tier"]
    Q -- "no, or untiered" --> S{"health steers?<br/>something healthy, at or above<br/>panic_threshold_percent"}
    S -- "yes" --> H["healthy endpoints"]
    S -- "no: fail-open / panic" --> A["all of them"]
    H --> C{"under max_inflight?"}
    A --> C
    C -- "none" --> X["shed: 503 / L4 close"]
    C -- "some" --> L
    L --> P["policy: p2c | rr | hash"]
```

The pick starts from the endpoints that have a weight above zero and that
this request has not yet tried. On a tiered cluster, the lowest tier with
a healthy endpoint that has room wins straight away. Otherwise health
steers the pick to the healthy endpoints, or, when too few are healthy,
fails open to all of them (Health, below). Then capacity applies: only
endpoints under their `max_inflight` remain, narrowed to their lowest
tier, and if none remain the request is shed — a `503` on L7, a close on
L4. Capacity never fails open: healthy endpoints that are all at their
cap shed the request. A retry that has tried every routable endpoint
answers `502` (`upstream_retries_exhausted`).

The policy then chooses among what is left:

- `p2c`, the default, is power of two choices. Two candidates are drawn,
  biased by weight, from a fixed-seed PRNG, and the one with the lower
  in-flight load wins. In-flight load counts HTTP/1.1 leases, HTTP/2
  legs and live L4 connections.
- `rr` is smooth weighted round-robin.
- `hash` is rendezvous hashing on a key the operator names: `source_ip`
  (the whole IPv4 address, or the IPv6 /64), `header` (a named header's
  value), or `cookie` (below). A bare `"hash"` with no key is refused.

#### Weights and capacity

Weights run from 1 to 256. Weight `0` drains an endpoint: it is never
picked, not even on fail-open, but it is still probed. A cluster whose
weights are all zero is refused.

Three settings bound the load an endpoint takes. `max_inflight` caps each
endpoint and fails *closed*, with a `503` or an L4 close.
`max_total_inflight` caps the whole cluster, and is judged on a request's
first try only. `slow_start_ms` ramps a restored endpoint's cap from 1 up
to `max_inflight`.

#### Rendezvous hashing and cookie stickiness

zoxy hashes by rendezvous because it is stateless. Scale-out is N
processes (§3) that must agree on placement with nothing shared between
them, and the kernel spreads one client's connections across those
processes. Rendezvous hashing keeps no table, so there is nothing to
rebuild on an ejection, and only the ejected endpoint's clients move. The
cost is O(sum of weights) per pick, which the config sets. A request that
lacks its key is placed by load.

Cookie stickiness stores the assignment in the client. The cookie's value,
the *tag*, is 16 hex digits of the endpoint's rendezvous identity, so it
is stable across restarts, processes and config order. A request whose
tag names a usable endpoint follows it. Anything else is placed by load
and stamped with `Set-Cookie: <name>=<tag>; Path=/; HttpOnly`, plus
`Secure` on connections zoxy terminated. The tag is not signed, and does
not need to be: by forging one, a client can only choose which *eligible*
backend serves it.

Three counters partition the responses of a cookie-keyed cluster.
`l7_sticky_followed` counts those whose tag named the endpoint that served
them; `l7_sticky_assigned`, those that carried no usable tag and were
stamped with a first one; and `l7_sticky_repicked`, those whose tag named
an endpoint the request could not have — ejected, drained, capped,
removed or forged — and were stamped again. A rising rate of repicks means
endpoints flapping under a sticky population.

#### Endpoint addresses and names

An endpoint is `IP:port` or `unix:/absolute/path`. A `unix:` path is at
most 103 bytes, and the abstract namespace is not supported.

The stock binary's config may also write an endpoint as `name:port`
(#480). The JSON front-end resolves each name once, through the system's
resolver, before the options exist, so `Options` and `config.resolve`
only ever see addresses. Every address the name has in the entry's
`family` (`ipv4` by default, `ipv6`, or `any`) becomes an endpoint with
the entry's weight and tier, in the entry's place. A name's addresses are
ordered IPv4 first and then by address, whatever order the resolver
answered in (`dns/endpoints.zig`). Each resolution is printed on stderr
before the banner.

A cluster that names a host keeps each address once. When two entries
give the same address, the endpoint takes the stronger claim: the lower
tier, and then the higher weight. A cluster written only in addresses
keeps exactly what it states. A name that does not resolve stops the
start (`EndpointNameUnresolved`), and `--check` exits `2` on it, because
that is the machine's verdict, not the config's. A cluster with a `dns`
block leaves its names to zoxy's own resolver instead, at startup and
while it serves (#481; Names while serving, below).

`unix:` extends listeners' `bind` as well. A `unix:` listener has no
client address, so the loader refuses everything that would need one:
`forwarded`, `match.client`, `source_ip` hashing, and reaching a cluster
that sends a PROXY header. At startup, a missing socket path is created
and a stale *socket* at the path is removed; anything else there refuses
the start. The listener's `mode` sets the socket file's permissions, as an
octal string.

#### Endpoint slots and live updates

A cluster's endpoints are normally fixed at startup. A build that changes
them while it serves declares `endpoint_slots` on the cluster, in code
only (#428): room for endpoints it may add later. The cluster's arrays and
every endpoint-keyed table are sized to that capacity at startup and
priced in the banner, so §5's closed form holds for the capacity rather
than for the count the cluster started with.

Each slot is `live`, `draining` or `free`. The stated endpoints start live
in the first slots. The rest start free, at weight 0 with a placeholder
address, which keeps them out of every pick by the same rule that keeps a
drained endpoint out. The prober takes only live slots. The labeled
metrics render only occupied slots, each slot's label written into room
reserved for the widest label, and the checked-endpoints count counts
slots. A picker's `bind` site carries the slots' states, so a picker that
sizes its per-endpoint state to the site's endpoints has sized it for
every endpoint the cluster can come to hold.

An update is a whole new set. A build takes an `EndpointSet` from
`Startup.endpointSet(name)` at bind and calls it on the loop thread alone,
from a handler (#434), a policy or a picker. An update applies all at once
or not at all. It is validated first — IP endpoints with nonzero ports,
weights and tiers in bounds, no duplicates, some weight — and it is
refused whole (`SlotsExhausted`) when its arrivals outnumber the free
slots.

Before anything moves, every draining slot that nothing holds any longer
is freed (`endpoints_reclaimed`). Nothing holds a slot when it has no
lease or L4 connection, no parked connection, no stream whose log line or
owed completion names it, no HTTP/2 origin connection, and no probe still
out. Finding that scans across the pools, which is acceptable because an
update is a control-plane call. A cluster therefore needs room for its new
set plus whatever is still draining, and an update refused for lack of
room may still have freed some. A freed slot keeps its per-endpoint
series for the endpoint that next takes it, which keeps every labeled
family's rows summing to its total.

The update then treats each endpoint by where it stands:

**An endpoint that stays** keeps its slot — its health, in-flight work,
parked connections and sticky placements — and takes its new weight and
tier in place (`endpoints_reweighted`).

**An endpoint that leaves** drains (`endpoints_departed`). Its weight goes
to 0, its health is set aside, and its parked connections are closed
(`endpoints_parked_closed`). Its in-flight work runs to the end, and a
connection that work finishes with is closed rather than parked. A health
verdict that lands on it afterwards changes nothing.

**An endpoint that arrives** takes a free slot, with its own address,
identity and label, or rejoins the draining slot it left
(`endpoints_arrived`). On a checked cluster it stays out until its first
probe passes, counted down from its arrival
(`health_endpoint_down_arrival`) so that the `up` the pass earns
reconciles. On any other cluster it is in at once. Either way, slow start
ramps it.

An update compares each endpoint it names with every slot, so a cluster of
thousands of slots pays that cost on every update.

### Names while serving

A cluster with a `dns` block follows its names while it serves (#481):
zoxy re-resolves them on the loop and replaces the cluster's endpoint set
when the answers change. `Options.Cluster.dns` holds the names, each with
its port, weight, tier and family. The cluster's `endpoints` hold its own
IP addresses, which are part of every set it takes. `Options.resolver`
names the nameservers — one to three, each an IP and port — and the
timeout for one query; the stock binary reads them from
`/etc/resolv.conf` when its config names none. A resolver that no cluster
asks is refused, and so is a cluster that follows names with no resolver
to ask.

**The first answer comes before step zero.** At startup, `App` asks the
nameservers for every followed name that states no addresses
(`dns/startup.zig`). It blocks while it does, and speaks the wire format
the resolver uses once serving, so the set a cluster starts with and
every later set come from one source — never from the system resolver's
hosts file or search domains. A name that no nameserver gives an address
stops the start. An answer past `addresses_max` is cut as the resolver
cuts one (`dns/endpoints.zig`'s `takeFirst`), and the start says so on
stderr. `config.resolve` then sees only addresses, and starts
the cluster from its own and every name's, each address once.

**Room.** zoxy sizes such a cluster's endpoint slots (#428) itself: its
own addresses plus twice every query's room, `addresses_max` per name and
family, so that a whole new set fits while the set it replaces drains.
Because zoxy owns those slots, `endpoint_slots` beside `dns` is refused
and `Startup.endpointSet` answers null for the cluster. A `unix:` endpoint
in it is refused too, since every set the resolver writes names IP
endpoints alone.

**The resolver** (`dns/resolver.zig`) is a loop citizen, shaped like the
health prober. It holds:

- one UDP socket per nameserver family, bound to the unspecified address
  on a port the kernel picks, with a receive always armed on it;
- one query per name and record type (an A query, an AAAA query, or
  both), each holding the addresses its last answer gave;
- one round per cluster, whose queries run together;
- one timer, armed at the earliest query deadline or due round.

When a round's last query settles, the cluster is offered its own
addresses and every query's, each once, through `endpoint_sets.replace`.
That is the same update a build makes (Balancing, above): an address that
leaves drains, one that arrives is probed first on a checked cluster, and
one that stays keeps its slot. A round whose answers changed nothing
offers nothing. The timer is never armed further out than half the
shorter of the query timeout and the refresh floor, so an event it was not
armed for — a round that a reply finished, an attempt that a SERVFAIL
began — waits at most that long. Nothing but the drain cancels the timer.

**An attempt** asks one nameserver, under a fresh random ID drawn from
`fillRandom`. No reply within `timeout_ms`, or a SERVFAIL, REFUSED or any
other error RCODE, moves on to the next nameserver; past the last one,
the query fails for this round and keeps the addresses it had. NXDOMAIN
and a truncated answer fail the query at once. A NOERROR answer replaces
the query's addresses — sorted, each once, the first `addresses_max` kept
(`dns_answers_truncated`) — and an answer with no records empties them.
The reply is read into room for every address one can carry
(`dns_reply_addresses_max`), so the first are chosen from all of them: a
server that shuffles its replies, as CoreDNS does, still gives one set. A
CNAME chain that ends at no record is the server's failure, not an empty
name, and moves on to the next nameserver.

**Which replies are believed.** A reply counts only if it comes from the
nameserver the attempt asked, carries the attempt's ID and echoes its one
question, and then only for addresses owned by the name, or by the end of
a CNAME chain from it, in the answer section (`dns/message.zig`).
Everything else — a late reply, a forged one, one cut at
`dns_message_bytes_max` — is dropped and counted in
`dns_replies_dropped`. All that stands between an off-path forger and a
cluster is the ID's 16 bits and a source port the kernel picks once, for
the process's life. zoxy does no DNSSEC and claims nothing past that: the
documented deployment is a local or cluster resolver.

**The pace.** The next round waits the least TTL the round saw, held
between `refresh_min_ms` and `refresh_max_ms`; after any failure, or a
set the cluster refused, it waits the floor. Up to a tenth more is drawn
from `fillRandom`, so processes started together do not keep asking
together, and each process's first round is the floor, jittered the same
way.

**A refused set** — no room while the last one drains, or no endpoint at
all because every name answered with none — leaves the cluster serving
the set it has (`dns_updates_refused`), and the next round offers again.

**Counters and cost.** Every query begun (`dns_queries_sent`) ends in
exactly one of `dns_answered`, `dns_nxdomain`, `dns_servfail`,
`dns_truncated`, `dns_timed_out` and `dns_canceled`, or is still out, and
`reconcile` holds that sum. `dns_updates_applied` counts the sets taken.
The banner prices the resolver under `dns resolver`: the query table,
each query's room, the rounds and one set's scratch, plus the slots above
in the endpoint tables.

**The drain** stops the resolver along with the prober. Attempts still out
are counted canceled, the timer and each receive are cancelled, the sends
complete, and the sockets close once nothing is armed.

### Health

Each endpoint has one health mask. Two detectors write it, active checks
and passive ejection, and both go through one `eject` path, which also
closes the endpoint's parked connections. Endpoints start healthy:
probing can demote them, but it never gates startup.

Health is opt-in. Passive ejection removes capacity by inference, which is
the operator's call to make, and the banner states how many clusters have
no failure detection.

**Active checks** (`check`) come in four kinds:

- `tcp` dials;
- `http` sends `GET path` and expects a status, judging the answer with
  the data path's own parser;
- `grpc` calls `grpc.health.v1` over the HTTP/2 origin pool;
- `extension`, in code only, is a build's own kind (#436, §13): zoxy
  dials and holds the deadline, and the type speaks the origin's protocol
  in rounds.

An extension check is plaintext, like `http`, so it is refused on a TLS
cluster (`ClusterTlsExtensionCheck`). The JSON vocabulary is the other
three (`Check.Builtin`), as is the schema's enum, so a file that names
`extension` is refused as an unknown type.

`fall` consecutive failed probes eject an endpoint, and `rise`
consecutive passes restore it. One prober
runs every check, with as many probes in flight as there are checked
endpoints, up to 16. Each sweep runs from the last endpoint to the first,
every `health_interval_ms`. The first sweep starts at a random offset
within the first interval, so processes started together do not probe in
lockstep. A gRPC probe that finds no room in the origin pool is skipped,
and neither streak moves.

**Passive ejection** (`passive_ejection`) watches real traffic and ejects
an endpoint after `fall` (default 5) consecutive failures that the
endpoint itself caused. These count:

- a dial refused, unreachable or timed out (`Unexpected` never counts:
  it is the proxy's own exhaustion);
- an exchange that got no response byte, `504`s included;
- L4 dials and HTTP/2 origin connection failures.

An origin's `5xx` does not count: that is the application's bug, not an
unhealthy endpoint. After a cooldown of `recovery_ms` (30 s), traffic is
let back in to judge the endpoint again. `recovery_ms_max` doubles the
cooldown at each ejection, up to that ceiling, and an endpoint that stays
up for a whole ceiling starts over.

The two detectors divide the labour: passive ejection detects failure,
and active checks detect recovery. Both are a consecutive count, not
success-rate outlier detection, because fail-open and panic bound what a
wrong verdict can cost, so the simple detector is enough.

**Fail-open.** With nothing healthy, the pick ignores health.
`panic_threshold_percent` moves that trigger: when the healthy share of
the cluster's routable weight falls below it, the pick ignores health.
Drains, already-tried endpoints and caps still apply in panic. A cluster
with no detector refuses the key.

**Standby tiers** (`priority`, 0 to 7). A pick uses the lowest tier that
has a healthy endpoint with room, so primaries at their `max_inflight`
spill to the next tier. Only when no tier has a healthy endpoint with room
does the ordinary path run — health steering, or panic and fail-open —
and its result is narrowed to the lowest tier too.

**Counters.** `upstream_ejected_picks`, `upstream_panic_picks` and
`upstream_standby_picks` are kept both in total and per cluster.
`upstream_fallback_picks` counts a build's picker answering out of range
(§13).

### HTTP/2 to clients

A client reaches HTTP/2 in one of two ways. Over TLS it negotiates `h2`
through ALPN. In the clear, on an `http` listener with `h2c`, it speaks
HTTP/2 by prior knowledge: a connection that opens with the HTTP/2
preface is HTTP/2, and anything else is HTTP/1.1. `Upgrade: h2c` is
refused, and Extended CONNECT is never offered.

The work is split three ways. The `h2` package owns the syntax: frames
and HPACK. `Session.zig` owns one connection's state — SETTINGS, PING,
GOAWAY, flow control at both the connection and the stream level, and
the stream states — and is sans-I/O, so it never touches a socket.
`Connection.zig` drives a session over plain TCP or TLS, keeping one
recv and one send in flight.

**One trust boundary, reached by downgrade.** zoxy does not judge HTTP/2
requests with separate rules. Each request is written as the HTTP/1.1
head it stands for and parsed back by `parseRequestHead`, so it crosses
the same boundary an HTTP/1.1 request does. A few things only HTTP/2 can
express, so they are settled before that write: `:path` must be
origin-form or `*`, `:authority` replaces any `host`, `:scheme` must be
`http` or `https`, cookie crumbs are rejoined into one field, and a body
with no `content-length` goes upstream chunked.

The response is mirrored the same way. The rendered HTTP/1.1 response
head is parsed back into HTTP/2 fields: `:status` first, names
lowercased, connection-specific fields dropped, and the body framing
undone. An origin's `101` is refused, since HTTP/2 has no upgrade.

**Streams.** Each stream runs its exchange on a shared stream slot. A
failure that belongs to one stream ends it with `RST_STREAM` and leaves
its siblings alone. The server advertises `MAX_CONCURRENT_STREAMS` of
100 and a `MAX_HEADER_LIST_SIZE` equal to `head_buffer_bytes`.

**Flow control.** A stream's window is the room in its relay buffer,
held between one maximum-size frame and 65535 octets. Body octets are
credited back to the client only once they have been sent upstream, so
a client that sends ahead of the origin is held at its window. Streams
waiting on the connection's window take turns, one frame each.

A frame that does not fit, or arrives while the stream is consulting a
policy, waits in the session. This holds up reads on the connection
until a send makes room or the consult settles. Even an empty DATA or
trailing HEADERS can be holding the request's end.

**Trailers.** An origin's chunked trailers go to the client as trailing
HEADERS. A client's request trailers end its half of the stream and go
no further.

**GOAWAY.** Every close is preceded by `GOAWAY(NO_ERROR)`: on a drain,
after the connection idles out, and at `keepalive_requests`. A client
that overruns one of its budgets gets `GOAWAY(ENHANCE_YOUR_CALM)`
instead (§8).

### HTTP/3 to clients

#### Arrival and Alt-Svc

An `http` listener with `tls` may name a QUIC binding (`http.quic`): a
UDP address, usually on the listener's own port. The binding shares the
listener's routes, filters, policies and certificates, and its ALPN is
`h3` alone.

Clients learn about the binding from `Alt-Svc: h3=":<port>"; ma=<age>`
(RFC 7838). Every answer the listener relays from an origin, over TCP
and over HTTP/3 alike, carries that field, set over any the origin sent;
it takes one of the listener's response header edits. The proxy's own
answers, such as a shed `503` or a static page, carry none. The port it
names is the one zoxy bound, which is wrong behind a port mapping. There,
a config sets `alt_svc_max_age_s` to 0 and writes the field itself as a
response filter.

#### The split

QUIC and HTTP/3 are spread over four layers, each with one job.

The `h3` package owns the protocols: packets and frames, loss recovery
(NewReno), flow control, QPACK's static table, and the session's control
and QPACK streams. Its packet protection is a comptime backend. zoxy's
backend is libcrypto (`QuicCrypto.zig`, §4), which keeps nine cipher
contexts and rekeys them on each call. The contexts are made once per
thread: the proxy runs on one thread, so in production that is once per
process, but the simulator sweeps seeds on several threads at once.

zssl runs the TLS handshake in QUIC mode (RFC 9001 §4). CRYPTO octets go
in at each encryption level; the flight, the traffic secrets and the
transport parameters come out.

`Connection.zig` is one connection's slot, and sans-I/O: the transport,
the HTTP/3 session, and the pump between the transport and the TLS
engine. A refusal closes the connection with the code RFC 9000 and 9001
name: `TRANSPORT_PARAMETER_ERROR` for parameters a client may not send,
the alert's `CRYPTO_ERROR` or `PROTOCOL_VIOLATION` for what the engine
refuses, and `INTERNAL_ERROR` for a failure on this side.

`Endpoint.zig` is the binding's UDP socket and every op on it: 8
receives and 32 sends in flight, and a queue of the connections that
have a datagram to send, served in turn.

`driver.zig` gives a connection its place in the server. It runs one
pass per datagram and per timer. A pass carries the handshake forward,
hands transport events to their exchanges, offers cut-short answers
again (h3 raises no writable event, so the driver has to retry them),
and reads into bodies that have room. At the end of the pass it queues
the connection's datagrams and aims its timer.

In the rest of the server, an HTTP/3 connection is a `Conn` in state
`.h3` with no socket of its own. Its admission stream carries nothing,
its exchanges run on shared stream slots as HTTP/2's do, and teardown,
drain and deadlines work as they do everywhere else. A teardown decided
inside a pass waits for the pass to end.

#### Connection IDs and admission

Every connection ID the server mints is eight octets: the slot index,
then four random octets. The destination ID of a short-header packet
therefore names its slot, and routing it is an index and a compare. A
client's Initial packets carry the ID the client chose, or after a
Retry the one the Retry named, until it hears the server's own. Those
are matched against the connections still handshaking, a scan paid only
on Initials.

An Initial that no connection holds may start one, after the listener's
connection policies have run (#425). Once the pool is half full, such an
Initial is sent a Retry first, so the client proves its address before
it costs a slot. The Retry token is a MAC over the client's original ID,
its address and the time, and it is good for ten seconds. A packet in a
version zoxy does not speak gets Version Negotiation. A short-header
packet no connection holds gets a stateless reset, always shorter than
the packet that triggered it. A connection that never opens a packet is
given one idle window from its birth and no more.

#### Requests, streams and flow control

HTTP/3 requests cross the same trust boundary as HTTP/2's. A request's
QPACK field section decodes to the fields HPACK would yield, and
`downgrade` writes the HTTP/1.1 head they stand for and parses it back.
A section that does not decode is QPACK's connection error; a malformed
message is `H3_MESSAGE_ERROR` on its own stream. The answer is mapped
back as HTTP/2's is.

Each request stream runs on a shared stream slot, and a connection opens
at most 8 at once. A stream the pool cannot hold is refused with
`H3_REQUEST_REJECTED`, which the client may retry. A failure that
belongs to one stream cancels it in both directions with
`H3_INTERNAL_ERROR`. When an exchange ends before its request has been
read in full, the stream is told to stop (`STOP_SENDING(H3_NO_ERROR)`)
and its remaining octets are drained at the transport, so they are never
read as a new request.

Flow control is the transport's. A body is read only as far as its
relay buffer has room; the rest stays in the transport, and QUIC's
stream window holds the client to it. The stream is read again when a
send makes room or a policy consult lets the request proceed. Bytes
already in the transport need not raise a second event.

A connection has one timer. Its deadline is the earliest of the
transport's own timers (loss detection, the acknowledgement delay, the
idle timeout), its exchanges' deadlines, and its age cap.

#### Draining and closing

A connection drains by sending GOAWAY naming the next request stream,
finishing the requests below it, and closing with `H3_NO_ERROR` once the
last is done and the client has acknowledged everything. The same close
ends a connection that reaches the request cap.

A request below the GOAWAY may still be arriving: its packets were lost
while a later request's got through. zoxy waits for it and answers it
too (#472), because RFC 9114 §5.2 lets the client treat such a request
as possibly processed, so the client cannot safely send it again. The
wait ends sooner if three probe timeouts in a row go unanswered (#475),
since a client whose last acknowledgement and close were lost is gone.
In any case it lasts at most one idle window from the GOAWAY. The QUIC
endpoint outlives its listener's drain until its last connection is
gone.

After the close comes the closing or draining period RFC 9000 §10.2
requires: three probe timeouts. zoxy never ends that period early, but
it does not hold the connection's slot through it either (#476). Once a
closing connection's CONNECTION_CLOSE is out, or a draining connection
has nothing left to send, the slot, the transport's buffers and the TLS
engine are given back. A small record at the slot's index covers the
rest of the period, as §10.2.1 allows. It holds the connection ID, the
client's address, the deadline and, for a closing connection, the
datagram that carried its close. The record behaves as follows:

- a packet for the record is not taken for a new connection, nor
  answered with a stateless reset;
- a closing connection's record answers it by resending the close
  datagram as it was, on the 1st, 2nd, 4th, … such packet;
- a draining connection's record answers nothing;
- its answers never exceed three times the bytes that triggered them,
  the bound §8.1 sets for an address not yet validated.

A new connection in the same slot replaces the record only when it in
turn closes. Its ID differs, so until then the record still answers for
the old connection. A close held back by the anti-amplification limit
keeps its slot until the close goes out or the period ends.

#### Paths

The server advertises `disable_active_migration` and drops a
connection's datagrams that arrive from any other address (§12).

### HTTP/2 to origins

An `h2c` or `h2` cluster shares its origin connections
(`upstream_h2_connections`) among many exchanges, each on a stream of
its own. The part of an exchange that runs on one of those streams is
called a *leg*. A leg is not a second exchange: the same upstream ops
dispatch either to a socket or to a leg (`origin_pool.zig`).

On the way out, the rendered HTTP/1.1 request head is read back and said
as HTTP/2 fields (`origin.zig`). On the way back, the origin's answer is
written as an HTTP/1.1 head and parsed like any origin's. The declared
length of a bodiless answer binds nothing, but a HEAD's or a 304's is
still written, because it says what a GET would carry (RFC 9110 §8.6).

For a multiplexed client, a length in the head is not a stream end. The
session checks the DATA count against it. The leg keeps the length in
the head but stages an open body in chunks, so only END_STREAM ends it
and trailing HEADERS can travel in the last chunk. This framing is
internal: the client sees the length, DATA and any trailing HEADERS.
An HTTP/1.1 client still gets a fixed-length body when a length was
declared, and can receive trailers only on a chunked body.

**Ring cost.** A leg's ops complete on the exchange's own completions,
through a zero-delay timer, so an exchange costs the same ring ops on an
HTTP/2 cluster as on any other. The origin connection's own ops are a
separate term in the budget (§5).

**Connections.** Pool selection picks the eligible connection carrying
the fewest legs and probes. It dials a new one when no eligible
connection to the endpoint has room under zoxy's own stream limit. When
an origin's advertised `SETTINGS_MAX_CONCURRENT_STREAMS` is reached
instead, the legs attached to that connection wait on it. An idle
connection is told `GOAWAY`, and a draining one closes when its last leg
leaves. Each stream's data is staged in its leg's own buffer, so a slow
client never holds up a connection its siblings share.

**Failures.** An origin reset, a refusal past `GOAWAY` or a lost
connection fails the leg just as a socket error would fail an HTTP/1.1
exchange. A leg on a connection that was already open follows the same
stale-connection replay rules, including the method restriction.

**Loader rules.** HTTP/2 clusters can be reached only from `http`
listeners without upgrades. They are probed by `tcp` or `grpc` checks,
never by `http`.

## 8. Load shedding and observability

zoxy's answer to exhaustion is a single rule: when a resource runs out,
the newest work is refused at a fixed point with a fixed answer.
Admitted work keeps going, and nothing allocates, blocks or dies. Each
place where a resource can run out is a *rung*, and the rungs together
form the *ladder* below, roughly in the order a request meets them.

Every rung is decided on the loop, at one choke point, and has a
counter. The fixed point means a refusal happens before work is spent on
a request that cannot finish. The fixed answer means a client, and an
operator reading a log, can tell what happened. The counter means every
refusal is witnessed: the counters reconcile into identities the gates
check (see Witnesses below).

### The ladder

| rung | detected at | answer | on HTTP/2 |
|---|---|---|---|
| draining | accept | close | connection |
| conn slots | accept | RST (`SO_LINGER 0`); accept stays armed | connection |
| L4 relay buffer | admission | close | — |
| TLS engines / libcrypto heap | TLS admission | close | connection |
| HTTP/2 sessions | h2c preface; TLS admission | h2c: close. TLS: offer `http/1.1` only, or close if `h2` is all the listener offers | connection |
| head ring | a client's first byte | `503`, **always close**: the refused bytes are unread | connection (h2c preface only) |
| shared streams / stream heads | an HTTP/2 request | `REFUSED_STREAM` | stream |
| QUIC pool half full | a client's first Initial | a Retry: its address proven before a slot is spent (RFC 9000 §8.1.2) | — |
| QUIC connections, conn slots, TLS engines | a client's first Initial, or its Retried one | `CONNECTION_REFUSED` in an Initial (RFC 9000 §5.2.2, #454); unanswered only with no send buffer free | connection |
| shared streams / stream heads (HTTP/3) | an HTTP/3 request | `H3_REQUEST_REJECTED` | stream |
| L7 relay buffer | after routing | `503` | stream |
| tunnels (or draining) | the upgrade request, before forwarding | `503` | — |
| cluster total in-flight | pick, first try | `503` / L4 close | stream |
| every endpoint at `max_inflight` (ramped) | pick | `503` / L4 close | stream |
| upstream slots | checkout (L7) | `503` | stream |
| upstream head buffers | checkout or dial | `503` | stream |
| HTTP/2 origin connections / streams | checkout | `503` | stream |
| HTTPS origin sessions | fresh dial | `503` | stream |
| request deadline / gRPC deadline | timer | `504` or grpc-status 4; teardown once answering | stream |
| head budget | timer, head begun | `408`, close | connection |
| HTTP/2 client budgets | the frame that overruns | `GOAWAY(ENHANCE_YOUR_CALM)`, close | connection |
| kernel pressure (ENOBUFS, ENOMEM, ENFILE, …) | any completion | that op's owner is torn down | the owner's scope |
| access-log staging full | a line | the line is dropped | — |
| admin scrape stall | 5 s | the scrape is reaped | — |

The last column says what a rung's answer ends on a multiplexed
connection: the one stream, or the whole connection.

**Keep or close.** After a static answer, zoxy keeps the client
connection only when all five of these hold:

- the stream is on a message boundary;
- the client asked for keep-alive;
- the proxy is not draining;
- relay buffers are not under pressure;
- `keepalive_requests` has not been reached.

Head-framing rejects (`400`, `414`, `431`) and the head-ring rung always
close. In each case, where the next request begins is exactly what zoxy
does not know.

**Stream or connection.** On HTTP/2, a rung answers at the scope where
its resource was acquired. Anything drawn after the stream opened
answers the stream alone. What belongs to the connection — its slot, its
session, its budgets, its socket — answers the connection.

**Refuse before working.** The tunnel rung and the declared-body cap
decide before the dial. Admitting the request first would spend an
origin connection only to produce a worse answer.

**The proxy's capacity and the origin's are counted apart.** Running out
of upstream slots tells the operator to widen the pool; an endpoint at
its cap says the backend is full. Separate rungs and counters keep the
two from being confused.

**Accept never pauses.** Accepting and resetting keeps the kernel's
backlog drained even when no slot is free. A kernel error on accept
itself re-arms the accept after 10 ms, so it cannot spin.

**Watermarks before walls.** A steady keep-alive population can fill the
connection pool on its own, and closing serving connections as the pool
fills can set off synchronized reconnects. So five pools raise a
pressure flag at ¾ full and drop it at ½, and the flags ease the
pressure before the wall is reached. Relay and conn pressure divide the
idle timeout by 4, and relay pressure also stops honouring keep-alive.
Upstream pressure shortens how long a parked origin connection may wait
for reuse. The head and upstream-head flags only report.

File descriptors and ring ops never appear on the ladder: they are
budgeted at startup rather than shed (§5).

#### Deadlines

Two rungs answer on time rather than on a full pool.

`request_ms` (off by default) caps one exchange, from routing to the
last response byte, and activity does not refresh it. While no response
byte has gone out it answers `504`; after that it tears the exchange
down. It is retired as soon as any rung commits to an answer.

A gRPC call (`application/grpc`) carries its own deadline in
`grpc-timeout`. zoxy reads it, clamps it to between 1 ms and 1 h, and
arms the same rung with it whenever it is the earlier deadline. When it
fires, the answer is a Trailers-Only `200` with grpc-status 4
(`l7_grpc_deadline_exceeded`) rather than a `504`, which gRPC clients
may retry. The expiry never counts toward passive ejection, and the
field is forwarded to the origin unchanged.

#### HTTP/2 client budgets

An HTTP/2 client can make a server do work without asking for anything:
resetting streams, pinging, updating windows. Each connection therefore
carries one set of budgets:

| budget | limit |
|---|---|
| Rapid Reset: streams reset before their answer, a debt that completed answers pay down | 100 |
| PING | 32 |
| SETTINGS | 16 |
| WINDOW_UPDATE | 400 |
| ignored frames (PRIORITY, unknown types) | 200 |
| empty DATA | 32 |
| CONTINUATION frames | the field-block assembler's frame cap |
| field-block size | the advertised header list size |

A count starts over whenever the connection does work for the client,
so each budget bounds frames per unit of useful work and needs no clock.
An overrun is counted in an `h2_calm_*` counter, then answered with
`GOAWAY(ENHANCE_YOUR_CALM)` and a close.

### Static answers

Every answer zoxy writes itself comes from a closed set: `400`, `403`,
`404`, `408`, `413`, `414`, `429`, `431`, `501`, `502`, `503` and `504`,
plus two `200`s, the `OPTIONS` hop answer and the gRPC deadline. Each is
rendered at comptime and sent from server memory. None is staged through
the head buffer, which the parsed request head still points into, so a
shed costs one send.

Each static answer carries `Date` and `Server: zoxy`. `Date` is a
29-byte slot patched in place, and only while no static send is in
flight. Under a storm of sheds the date may go stale, but it is never
torn.

**`Proxy-Status`** (RFC 9209) is a per-listener opt-in. Its token is
keyed by the rung that answered, not by the status:

| rung | token |
|---|---|
| no route | `destination_not_found` |
| a filter or request-policy reject | `http_request_denied` |
| any shed | `connection_limit_reached` |
| the request deadline | `http_response_timeout` |

The client's own faults and `502` carry no token, and `next-hop` is
never sent.

**Bodies.** `bodies` maps a name to a file or an inline string with a
`content_type`, at most 1 MiB. `error_pages` and the `respond` action
refer to bodies by name. Each page is rendered at load in both
persistence variants, keep-alive and close, so serving it is one send.
Configuring a page for a status is the whole opt-in, sheds included.

A redirect is rendered per request instead, since its location may be
composed from the request. It is rendered into the head buffer, after
the last read of that buffer.

### Witnesses

zoxy's claims about shedding are checked by what it counts. Three
surfaces carry that evidence: counters, the metrics endpoint that
exposes them, and the access log.

**Counters** are plain `u64`s, written and read only on the loop, and
every rung has one. The simulator reconciles two identities on every
seed. The *gate* identity says every accepted connection was either
admitted or shed: accepted = admitted + Σ `shed_*`, with `witnessShed`
holding the prefix rule at comptime. The *flow* identity says every
admitted connection has either completed or is still active: admitted =
completed + active. Partitions are reconciled too: kernel pressure by op
and by cause, each labeled family against its total, and the duration
histogram's `_count` against the responses it measured.

zev delivers the raw errno beside every result, so an unexpected
completion error keeps it. Such errors count as kernel pressure even
when the errno reflects a network failure, and
`kernel_pressure_last_errno` exposes the most recent raw errno that path
recorded.

**Metrics.** The admin listener serves Prometheus text from one reserved
slot. It never parses the request, and a scrape gets 5 s before it is
reaped. Labeled families are per endpoint (dial failures, responses,
no-response, health transitions, and the healthy and in-flight gauges)
and per cluster (sheds, and panic, ejected and standby picks). The RED
metrics are `cluster_responses{class}` and `cluster_duration_seconds`,
whose 18 compiled buckets run from 25 µs to 10 s and are observed where
the response completes. Label cardinality is bounded by the config
alone: there is never a per-path or per-status label. A build's own
families follow zoxy's, as `zoxy_ext_<prefix>_<name>`, once per site
that selects the type (§13).

**The access log** is opt-in. It writes one JSON line per HTTP exchange
and one per L4 connection. A line holds:

- the client, the method, and the canonical host and path;
- the status and the outcome;
- the duration and the byte counts;
- the cluster and the endpoint;
- `client_cert_sha256`;
- `tag`, a build's request tag (§13), on a line that has one;
- any request or response headers the operator named: copied, truncated
  with a mark, names lowercased, first value only.

`outcome` cannot be derived from `status`: an origin's `503` and a shed
`503` are opposite events, and only the outcome tells them apart. Byte
counts on TLS-terminated HTTP/1.1 mix two measures: the response-head
write counts plaintext in `bytes_out`, while body chunks sent by the
response pump include the TLS record overhead.

The sink is `stdout`, or a `file` opened append-only, so copy-truncate
rotation is safe. SIGHUP reopens the file, opening the new descriptor
before closing the old one, so a failed rotation keeps logging to the
old file.

The log never stalls the loop. One ring write is in flight while a
second buffer fills. A line that does not fit is dropped and counted in
`access_log_dropped`, and a failed write marks the sink broken.
Connections shed at the admission gate get no line, because their socket
never had a slot; the counters witness them instead.

### Drain

```mermaid
flowchart TB
    S["SIGTERM / SIGINT"] --> C["close listeners"]
    C --> G["GOAWAY to HTTP/2 and HTTP/3 clients<br/>Connection: close on HTTP/1.1<br/>reap parked upstreams<br/>stop prober and admin"]
    G --> W{"connections left?"}
    W -- "no" --> E0["exit 0"]
    W -- "yes, drain_deadline_ms passes" --> L1["layer 1: tear down stragglers"]
    L1 -- "5 s, still holding" --> L2["layer 2: name the plane, exit 4"]
    L2 -. "loop stopped delivering" .-> L3["layer 3: alarm(2) fires 5 s later, exit 5"]
```

SIGTERM or SIGINT starts a drain. zoxy closes its listeners, sends
GOAWAY to HTTP/2 and HTTP/3 clients and `Connection: close` on
HTTP/1.1, reaps its parked origin connections, and stops the prober and
the admin plane. Work in flight runs to its end. When no connection is
left, the process exits 0.

`drain_deadline_ms` bounds the wait. It defaults to `0`, which means no
cap: the supervisor's own `SIGKILL` is the bound. Even uncapped,
stragglers are bounded by their own deadlines: `idle_ms` always, plus
`request_ms` and `max_lifetime_ms` when set. When a deadline is set,
three layers of backstop stand behind it:

1. When `drain_deadline_ms` passes, the stragglers are torn down.
2. If something still holds the drain 5 s later, zoxy asks every plane
   the drain waits on — connections, the admin plane, the access log,
   the prober and the resolver, the origin connections (HTTP/2 to
   origins, QUIC endpoints) and the listeners, whose cancelled accepts
   must all be delivered — names each that is still holding, and exits
   4.
3. If the loop has stopped delivering completions altogether, layer 2
   can never run. `alarm(2)`, which needs no loop, fires 5 s later and
   the process exits 5. This layer is armed only when a deadline is
   configured.

**Tunnels** have no message boundary to finish at, so a drain cuts them:
at `drain_deadline_ms`, or at `tunnel_drain_ms` (5 s) when the drain is
uncapped. New upgrades are refused during a drain.

**The loop watchdog** covers the same failure while serving.
`timeouts.loop_watchdog_ms` (at least 2 s; off when absent) arms the
same `alarm(2)`, and a timer the loop must deliver refreshes it every
half-bound. A loop that stops delivering exits **6**. The watchdog
proves the loop delivers, not that it makes progress, and it stands
down when a drain begins.

| exit | meaning |
|---|---|
| 0 | clean exit |
| 1 / 2 | `--check`: the config is wrong / this machine cannot fit it |
| 4 | the drain could not finish; the plane holding it is named |
| 5 | the loop stopped answering during a drain |
| 6 | the loop stopped answering while serving |

## 9. Testing — the gates

A feature without its gate is not done. On every change, one command,
`zig build ci`, runs the unit tests and fuzz corpus, the libcrypto heap
proof, the lint, the simulation sweep and the live gate. CI adds jobs
for what that command cannot run alone: h2spec and h3spec, which need
external binaries and install each suite's release by a pinned digest;
the macOS builds; a dependent's build; and coverage. The gate that
measures speed runs at merge, where its bands are compared across
runs.

The simulator carries most of the weight, because it is the only gate
that runs the real serving path under an adversary. Each of the others
answers a question the simulator cannot: whether a parser survives any
input (fuzzing), whether the shipped binary behaves on a real kernel
(the live gate), whether an independent implementation agrees (h2spec
and h3spec), and how fast the proxy is (the bench).

| gate | command | when | what it proves |
|---|---|---|---|
| unit + fuzz corpus | `zig build test` | every change | every unit test; each fuzz target's corpus |
| libcrypto heap proof | `zig build tls-heap-proof` | every change | fixed-heap hooks, the per-certificate cost and reuse across sequential handshakes and renewals |
| lint | `zig build lint` | every change | the boundaries and Tiger Style rules a reader would miss |
| simulation | `zig build sim` | every change (4096 seeds); nightly (10 shards × 100k, ReleaseSafe) | the real data path under an adversary; every counter and op reached |
| live gate | `zig build smoke`, `smoke-release` | every change | the shipped binary, on a real kernel, judged by equalities |
| a dependent's build | `zig build`, `test`, `smoke` in `examples/edge` | every change (CI's consumer job) | a build on the fetched package runs, its own extensions held to `zoxy.testing`'s gate (§13) |
| HTTP/2 conformance | `zig build h2spec` | every change (CI's conformance job) | an independent RFC 9113 implementation agrees, except §12's deviations |
| HTTP/3 conformance | `zig build h3spec` | every change (CI's conformance job) | an independent QUIC and HTTP/3 implementation agrees, except §12's deviations |
| other backends | `zig build -Dtarget=aarch64-macos`, `-Dtarget=x86_64-macos` | every change (CI's backends job) | the kqueue builds compile; only release.yml's macOS legs run kqueue |
| coverage | `zig build coverage` | every change (CI's coverage job) | the sweep's line reach, and what only unit tests reach |
| benchmark | `zig build bench` | at merge | bands compared across runs, plus hard RSS and drain gates |

### The simulator

The simulator (`sim/`) runs the real `Server` against virtual sockets
and a virtual clock. Its I/O is `ZevIo`, the production adapter, over
zev's deterministic simulator (`io/simulated.zig`, §4), so what the
sweep exercises is what ships. A seed decides everything about a run:
the config, which `sim/Harness.zig` states as options and resolves like
any build's (§13); the clients and what each asks; and the adversary,
drawn partly by zev's fault injection and partly by zoxy's own scenario
draws.

A sweep runs a range of seeds. Every change sweeps 4096, enough for
every L7 script to draw a clean seed. Each night, ten shards of 100,000
seeds sweep a fresh range in a ReleaseSafe build. The nightly ranges are
contiguous and keyed to the run number, so the soak makes a cumulative
claim (every seed up to N has passed), and a shard that hits a failure
keeps going, so a failing night still reports its whole block. Seeds are
independent, so a sweep runs them side by side, one worker thread per
CPU; each seed is still one run of the single-threaded proxy (§3).

Beside the sweep, scripted scenarios end a run at a chosen virtual
instant. They assert *when* something happened, not only *that* it did.

#### The adversary

On every seed that is not clean (below), the adversary may:

- cut reads and writes short, down to one byte;
- refuse a connect, black-hole it, or fail it under kernel pressure;
- reset a connection at any point in an exchange;
- drop, duplicate, delay past a successor or corrupt a datagram (QUIC's
  or the resolver's), the corruption one the AEAD must refuse, and
  rebind a client's source port as a NAT would; on an eighth of these
  seeds, it also sends datagrams from source port 0, which nothing may
  answer;
- make every stream client an IPv6 peer (on a third of seeds), with
  PROXY headers announcing IPv6 clients (v1 `TCP6`, v2 `INET6`);
- narrow a pool, so that its own rung of §8's ladder sheds;
- script origins and nameservers that misbehave, described next.

**Narrowed pools.** On an adversarial seed with at least two upstream
slots, a pool is narrowed below them on a third of the seeds it applies
to. An HTTP/2 cluster's origin streams or an HTTPS cluster's sessions
are held to one, and where nothing else is narrowed, the upstream heads
are narrowed instead. Each then sheds at its own rung, as a `503` that
every script allows at that point. On another third, an HTTP/2
cluster's origin connections are held to one and its origin goes away
once, after its first request, so a refused stream's replay finds the
only connection slot still held.

#### Origins and nameservers

An `http` cluster speaks HTTP/2 to its origin on a quarter of seeds, h2c
or over TLS, and HTTP/1.1 over TLS on an eighth. Every origin is
scripted, and answers in shapes the client populations already know how
to judge. The HTTPS origin answers the canonical sized `200`. The HTTP/2
origin draws each answer, on clean seeds too, from four shapes: the
sized `200`; a chunked one sent with no length, which the proxy frames
as chunked again for an HTTP/1.1 client; the same with a trailer
section; and the sized `200` behind an interim `100`. On a seed whose
HTTP/1.1 origin would prefix an interim `100`, every answer is the
interim one. Off clean seeds the HTTP/2 origin also misbehaves within
RFC 9113: it refuses a stream unprocessed (`REFUSED_STREAM`), breaks off
half way through the sized or the chunked body (`INTERNAL_ERROR`), or
answers and then drains its connection (`GOAWAY`), refusing the streams
after.

On an eighth of the adversarial seeds whose origin speaks TLS, the
cluster names the origin under a name its leaf does not cover. Every
handshake then fails verification, each request is answered `502` (or
shed), and the origin, which could not prove whose it was, receives no
request.

Where an HTTP/2 cluster is checked by request, the check is gRPC's
health call over the origin pool. The origin answers `SERVING`, or
`NOT_SERVING` on the quarter of seeds drawn to fail.

On a quarter of seeds an L4 cluster follows a name (§7), asked of two
scripted nameservers under the datagram adversary. Each nameserver
answers by a drawn behaviour: the addresses, an error, a truncated
reply, silence, or a reply under the wrong ID first.

#### Who connects

**L4 echo clients.** On a listener that routes by SNI (§6), each opens
with a ClientHello naming the route, another name, or none, or with
bytes that are no hello at all.

**HTTP/1.1 clients** run L7 request scripts, each with an exact golden
outcome on a clean seed.

**h2c clients** include flooders and violators. A fifth of the exchange
clients break RFC 9113 once: a first frame that is not SETTINGS, DATA on
an idle stream, a frame size under the floor, a field block that does
not decode, DATA after END_STREAM, a window past 2^31−1, or a body
shorter than its `content-length`. Other exchanges ask the route the
build's handler serves (§13), split their cookie into crumbs, or send
their own GOAWAY once their requests are out. On a seed whose cluster
speaks HTTP/2, some make gRPC calls the origin never answers, left to
their `grpc-timeout`. A third throttle their streams to a five-octet
window, granting credit only once the first DATA is back, and a third
lower their HPACK table, to nothing or below the default.

**TLS clients**, resumers across key rotation among them, each name one
of the listener's certificates, exactly or under a wildcard and in any
letter case; or a name the wildcard does not cover, an unknown name, or
none. They offer every signature scheme, or only ECDSA, P-256 or
RSA-PSS. Where the listener asks for a client certificate, they present
the client CA's leaf, another CA's, or nothing. On half of seeds the
default certificate's files are renewed while they handshake: the key
first, then the certificate, then bytes that are neither (#538).

ALPN gets its own draws. On half the seeds whose TLS terminator is an
`http` listener speaking HTTP/2, the terminator offers `h2` after
HTTP/1.1, and a client offering `h2` alone runs an HTTP/2 exchange over
its session, refused only when no session is free. On half of those, the
terminator offers `h2` alone instead: a client offering `h2` first is
served it, one offering HTTP/1.1 alone is refused, one offering nothing
is refused at its hello, and an admission with no session free sheds
before its handshake.

A sixteenth of the TLS clients owed no refusal send the flight carrying
their Finished with its last tag octet flipped, and another sixteenth
corrupt their first application record the same way. Each is owed
`bad_record_mac` and nothing else. The one exception is an HTTP/2 client
whose bad record lands while the server's own preface is still on the
wire: §4 leaves that unanswered, so the client hears nothing at all.

**HTTP/3 clients.** A seed whose TLS listener speaks HTTP draws a QUIC
binding half the time, with one or two HTTP/3 clients built on zoxy's
own test client. They ask what the HTTP/2 population asks, are judged by
its oracle, and name a certificate as TLS clients do. A fifth break the
rules once, on their first stream: an uppercase field name (RFC 9114
§4.2), a field section that cannot decode (RFC 9204 §2.2), or DATA
before HEADERS (RFC 9114 §4.1). A third offer ChaCha20-Poly1305 alone
and a third AES-256-GCM alone, the suites the server's own preference
never picks. On half the seeds that speak HTTP/3, a probe sends one
datagram in a version the server does not speak. `h3_protocol_errors`
is an alarm: a conforming client that causes one is the server
misreading a stream.

**Admin scrapers**, on a third of seeds, read the exposition up to the
admin plane's FIN, and some hold their half open for the drain to tear
down.

#### Clean seeds and replay

A quarter of seeds are clean: no adversary runs, and every script must
reach its exact golden outcome. Every seed, clean or not, is also held
to the invariants below.

Every seed runs twice, and the two runs' trace hashes must match. A
failure, or a panic, prints its seed, and `zig build sim -- <seed> 1`
replays that exact schedule (a seed alone starts a sweep of 4096 there).

The trace folds in op kinds, lengths and errors, never payload octets,
and that is what lets TLS replay. An RSA-PSS signature's salt is the one
randomness no seed chooses, but the signature is always the modulus's
length, so the trace never sees the salt. ECDSA is different: the length
of its DER encoding moves with the nonce, and with what it signs. So
ECDSA signs under RFC 6979's deterministic nonces, and the RSA-PSS salt
is kept out of everything that later signs or seals over a transcript
containing it: no client-CA seed shows an RSA leaf, and no RSA session
issues the ticket a resumer offers.

#### Hangs

Neither the deadlock check nor the virtual-time alarm sees a seed that
never ends: a spin inside one callback, or ops forever ready while the
virtual clock stands still. A wall-clock watchdog does. If no seed
finishes for 60 s, it names the running seed and ends the sweep. A long
sweep also prints its progress every 50,000 seeds, with the rate, so a
soak shard shows whether it is moving.

#### What every seed must satisfy

Each seed must end in a drain, or, when the adversary withheld a
completion on purpose, at the backstop that expects it (below). After a
normal drain the simulator checks the following.

**Pools, counters and the log**

- Every pool drains to zero.
- The counters reconcile (§8).
- No completion reaches a freed slot.
- The access log equals the counted outcomes.
- A scrape is the admin head and a prefix of a well-formed exposition,
  each counter in order and at no more than its final value.

**HTTP, on every client protocol**

- No origin receives a malformed byte.
- An `X-Forwarded-For` chain holds only the hops a script claimed and,
  last, the observed client, written bare in either address family.
- A request's trailer section reaches its origin if and only if its head
  owes one: an HTTP/1.1 client's is relayed, while a managed field's, or
  an HTTP/2 or HTTP/3 client's, never is.
- A whole answer carries an origin's trailer section if and only if its
  head owes one, as HTTP/1.1's relay or as trailing HEADERS.
- A chunked `200` is judged by what it carries, not how it is framed.
  The proxy chunks an HTTP/2 origin's answer one DATA run at a time, so
  an HTTP/1.1 client decodes the sizes, and the payload must be a prefix
  of the canonical body: whole once the last chunk says the end, with
  exactly the trailer section its head owed, or none where it owed none.
- On a seed whose origin prefixes an interim `100` to every answer, each
  `200` it gave reaches its client behind one, over HTTP/1.1, HTTP/2 and
  HTTP/3 alike. §7 relays a `1xx`, and an interim precedes the final
  head on the wire, so no cut excuses its absence.
- Every origin that answers a parsed request answers three bodiless
  paths its own way. Each answer reaches its client with no body, over
  all three protocols, stamped as every forwarded answer is:
  - `/sim/no-content`: a `204` with neither `Content-Length` nor
    `Transfer-Encoding` (RFC 9110 §8.6, §6.4.1);
  - a HEAD of `/sim/head`: the sized `200`'s head, whose length every
    client still reads as what a GET would carry (RFC 9110 §9.3.2);
  - `/sim/not-modified`, asked with its validator: a `304` with no
    transfer coding and no length but the GET's (RFC 9110 §15.4.5,
    §8.6).

**Routing, filters and gRPC**

- A route or filter rule takes a request only when every predicate
  holds. A decoy rule pairs the root prefix with one predicate no
  request meets (a client prefix, a method, a host, a header value or
  substring, a response status or header) and must never fire. The
  rules the scripts aim at carry each kind of predicate too, and each
  must hold.
- A gRPC call hears a `200` only as its deadline's Trailers-Only answer:
  `grpc-status: 4` and no body.
- A gRPC health probe passes only on `SERVING`. On a `NOT_SERVING` seed
  every call the origin answered failed its probe, but for one per
  endpoint that the drain cut; on a clean `SERVING` seed none failed.

**HTTP/2**

- A violator hears only the answer RFC 9113 owes it, the connection's
  GOAWAY with its code or stream 1's reset with its code while the
  connection stays; on a clean seed it does hear it.
- An exchange over a terminating TLS listener is judged as an h2c one
  is, frame by frame and stream by stream, and ALPN chose `h2` for it.
- A stream carries no more DATA before its client grants credit than
  the window the client advertised.
- A client that lowered its HPACK table hears a first field block that
  opens with the resize.
- A split cookie reaches an HTTP/1.1 origin as one line, the crumbs
  joined by `; ` and an empty crumb left out.

**HTTP/3**

- A violator's first stream is never answered as a request. The
  malformed request is reset with `H3_MESSAGE_ERROR` while the rest are
  answered; the undecodable field section closes the connection with
  `QPACK_DECOMPRESSION_FAILED`, and DATA before HEADERS with
  `H3_FRAME_UNEXPECTED`. A clean seed hears the owed answer itself, and
  no seed counts more protocol errors than it has DATA-first violators.
- A client that offered one cipher suite keys its session under it, and
  on a clean seed keys one.
- A version probe hears a Version Negotiation that echoes its connection
  IDs swapped, offers version 1 and not the probe's own, and is no
  longer than the probe (RFC 9000 §6, §17.2.1, §8). On a clean seed the
  probe must hear it.

**TLS**

- A handshake shown a certificate was shown the one its name and its
  offer choose (exact before wildcard before the default, ECDSA before
  RSA), and the server proved it holds that certificate's key. An offer
  that no certificate the name reaches can sign under is refused,
  unless it resumes.
- A client the client CA must refuse hears nothing but the refusal, a
  client it admits is never refused, and none resumes past it.
- An origin reads a client's fingerprint once, and only the verified
  one.

**L4 and DNS**

- The SNI peek counts each hello as exactly what it named: routed,
  absent, unrouted or invalid. This is checked on a clean seed that
  reads no PROXY header.
- A cluster that follows a name serves no address its nameservers'
  answers could not have given it, with `addresses_max` applied and a
  reply under the wrong ID refused.

#### Missing completions

The adversary can also withhold a completion: an armed op's, or one
submitted during teardown. Such a seed cannot drain normally, so it may
exit through the drain's diagnostic or its watchdog backstop (§8). The
simulator then checks that every socket a pending op still references
is live at that exit.

#### The census

The invariants prove that nothing went wrong; the census proves that
the sweep went somewhere. A sweep of at least 4096 seeds must fire every
counter and every seam op kind, and reach these scenarios:

- each client population (HTTP/1.1, HTTP/2, HTTP/3) hears an origin's
  trailer section, has a request that ended with one answered, hears an
  interim its seed owed it, and hears a whole bodiless answer;
- each bodiless path is answered whole somewhere;
- an IPv6 client is announced to an origin and forwarded to one;
- every certificate of a listener that holds several is chosen by name;
- a renewed certificate is shown both as it was and renewed;
- some HTTP/2 send stops at a client's window, and some HPACK resize is
  heard;
- some stream is answered over HTTP/2 on a TLS listener;
- every kind of HTTP/2 violation, and every kind of HTTP/3 violation,
  hears its owed answer;
- the HTTP/2 origin answers in each of its shapes;
- the handler answers an HTTP/2 GET and POST;
- some split cookie arrives joined;
- some probe hears a Version Negotiation;
- some QUIC session keys under ChaCha20-Poly1305, and some under
  AES-256-GCM.

What a sweep cannot reach is exempted by name, each exemption with its
reason. An exemption that *does* fire fails the census too, so widening
a scenario deletes its excuse. Each nightly shard runs the census over
its own slice.

#### Reach in lines

Counters and op kinds are points in the code; the lines between them
need a coverage measurement. `zig build coverage` reports the sweep's
own line coverage, and `scripts/sim_gap.zig` lists the serving-path code
that only unit tests reach: a branch no seed takes, or a feature no seed
turns on. Every such gap is either swept or set apart with its reason
(#487), in one of three ways: a loader line that refuses a config (the
sweep builds only configs zoxy accepts), a function only startup code
names, or an entry in `scripts/sim_gap_exemptions.zig`, which names a
function, the most lines it may excuse, and a reason. As with a census
exemption, the reason says what keeps the sweep away and what reaches
the lines instead.

The gate is drawn at functions. It fails on a serving-path function the
sweep never enters that nothing explains, which is a feature no seed
turns on, and on an unexplained branch of eight lines or more, a block
no seed takes. A function counts as entered only by a line of its own
span, so a same-named function cannot stand in for it.

A single line is too unstable to gate on. kcov attributes a Debug
binary's hits to lines by address, so a hit can land on a neighbouring
line of the same function, and the attribution moves whenever the
program compiles differently: another architecture, another toolchain,
or a change elsewhere in the code. One harness change for HTTP/2 over
TLS moved about a hundred one-line gaps in files it never touched. So a
shorter unexplained branch inside a function the sweep runs, an
exemption whose gap outgrew its count, and an exemption that excuses
nothing are reported for the next judgement, and none fails. The
exemptions' counts are ceilings: the larger of arm64's and CI's
x86_64's.

### Fuzzing

The fuzz targets (`std.testing.fuzz`) cover every parser edge:

- the HTTP/1.1 head parser with its canonical target and host, chunk
  framing, and the render;
- the config;
- `grpc-timeout`;
- the HTTP/2 session in both roles, the downgrade, and origin and
  response mapping;
- the ClientHello and PROXY parsers;
- DNS replies, an endpoint's DNS name, and the merge of a cluster's
  addresses (#480, #481);
- the `Date` stamp;
- credentials and the trust chain.

The oracle is the same for each: never panic, never overrun, and either
parse or reject, with no third outcome. Every change runs each target's
corpus as part of `zig build test`.

### Zero allocation

A failing allocator runs the L4 path with the access log and a drain,
plus directed L7 gates, so any allocation after startup fails the test.
The libcrypto heap proof runs in a process of its own, so that it can
install the fixed-heap hooks before libcrypto's first allocation (§5).
A build on the library gets the same gate over its own scenario,
`expectNoAllocationAfterStartup` (§13).

### The live gate

The live gate (`smoke/`) runs the shipped binary on a real kernel,
against an origin and a client written in Zig. It exists because a
virtual clock cannot catch a bug whose only symptom is a wrong rate.
Every verdict is an equality on real output, which a shared runner's
timing cannot move:

- N requests write N access-log lines;
- the counters scraped live from `/metrics` reconcile, and agree with
  the log;
- upstream connections are reused;
- resident memory grows by at most 64 KiB across two identical passes
  (checked where procfs exists).

Its legs cover:

- TLS through `std.crypto.tls`, an implementation that shares no code
  with zoxy's, including SNI selection and an RSA-PSS handshake;
- the ALPN refusal, through a hand-written ClientHello;
- h2c, and h2 and HTTPS origins;
- HTTP/3 over the TLS listener's QUIC binding: three requests on one
  connection, from zoxy's own test client over the real backend, run as
  a process of its own (`smoke/h3_probe.zig`). This proves the shipped
  build serves HTTP/3 on a real kernel; agreeing with an independent
  implementation is h3spec's job;
- sticky cookies, bodies, an allowlist, gRPC probes, and a sticky
  cluster whose endpoint is `localhost` (#480);
- `--check`, with an unresolvable name and a denied io_uring each exiting
  `2`. `smoke/deny_io_uring.zig` denies it with a seccomp filter, under
  which a start must also fail, with the reason the check gave (#536);
- the loop watchdog;
- a cluster that follows a name the harness's own nameserver answers
  over real UDP: the start resolves it, keeping the first in address
  order of an answer past `addresses_max`, a request reaches the origin,
  the name moves, and the proxy takes one new set and drains (#481);
- a certificate reached through a link, as a Kubernetes Secret's is: the
  link is swapped, and a client that trusts only the new certificate's CA
  goes from refused to served by the same process (#538).

The gate runs twice: against the default build, and against the
ReleaseSafe build that release.yml ships (`zig build smoke-release`),
which has failure modes a Debug build cannot reproduce (#283). A failing
run prints the proxy's own output from `.zig-cache/zoxy-smoke/`.

### On Kubernetes

`scripts/kubernetes-smoke.sh` runs `examples/kubernetes` on a kind cluster
of its own, with the image built from release.yml's `Dockerfile` (#537).
CI's `kubernetes` job runs it on x86_64 and arm64; it is outside `zig build
ci` because it needs Docker. It is the one gate where zoxy runs under a
container runtime's seccomp filter, behind a Service and against CoreDNS.

While a client makes a connection per request, the origins roll, zoxy
rolls, and a config zoxy refuses is applied. No request may fail, every
origin pod must have answered, and each zoxy must have followed the
origins by DNS. The same pod under `RuntimeDefault` must be refused the
ring, so the profile in the example is shown to be needed as well as
sufficient.

### h2spec and h3spec

**h2spec** runs over h2c and over TLS against the ReleaseSafe build. Its
failing cases must equal the list in `smoke/h2spec.zig` exactly, and
that list is the one §12 deviation h2spec can observe. So a deviation
that gets fixed fails the gate as loudly as a regression does. Every
case must report: the count is what the binary's own dry run lists, 146
for h2spec 2.6.0.

The harness's origin reads each request to its end before it answers.
An answer sent earlier would race the stream error a case provokes after
its request: case 8.1/1 sends DATA and then a malformed trailer section,
and reads the answer where it waits for the RST_STREAM.

**h3spec** (0.1.15, 86 cases) runs over QUIC against the ReleaseSafe
build, on a listener whose pool holds every case's connection. Its
failures must equal `smoke/h3spec.zig`'s list, which is empty, and its
one pending case must be the one §12 records. The case lines are held to
h3spec's own summary.

### The bench

The bench (`bench/`) is the one gate that measures speed, so it runs at
merge rather than on every change. **zrk** is an open-loop load
generator that corrects for coordinated omission. It drives direct and
proxied paths: L4, L7 with and without keep-alive, and HTTP/2. An nginx
origin answers, and HAProxy runs the same scenarios beside zoxy. The
harness dedicates one core to the process under test and pins the load
generator and origin to the other cores of its type
(`bench/affinity.zig`), so the bands measure the proxy rather than
contention, or which kind of core the generator landed on.

Bands from repeated runs under the same conditions are compared, never
single numbers. Beside them, hard gates must hold:

- resident memory under the banner total plus slack;
- at least 90% of the offered rate across the ordinary paths, including
  the direct and HAProxy references;
- at most 1% socket errors on the ordinary zoxy paths;
- under overload, both 2xx and 5xx responses, under 1% timeouts, and at
  most 1 MiB of RSS growth;
- a clean drain.

For hot-path A/B comparisons, `bench/micro` uses poop on hardware
counters. `zig build profile` samples userspace cycles by default;
`--kernel` adds kernel samples, and only runs collected with the same
setting are compared.

The multi-host comparison lives in
[zoxy-io/benchmark](https://github.com/zoxy-io/benchmark), which runs
nightly against HAProxy, Nginx, Pingora and Envoy.

### The lint and coverage

The lint (`scripts/lint.zig`) enforces what a reviewer would miss:

- syscall surfaces (`std.posix`, `std.os`, `os.linux`) only under
  `src/io/`, with no exception;
- the import boundaries: `zev` under `src/io/`, `hparse` only in
  `src/http/parser.zig`, `h2` under `src/http/h2/`, `h3` under
  `src/http/h3/`, and `zssl` under `src/tls/`;
- no `@cImport`;
- bounded loops;
- functions of at most 70 lines;
- no file paths that collide by case.

Coverage (kcov) runs as its own CI job and reports three views: the unit
tests and the sweep merged, the sweep alone, and the gap between them,
which is what the reach-in-lines gate above judges.

## 10. Module map

The tree follows the boundaries the lint enforces (§9). Raw syscalls and
the `zev` import live only under `src/io/`. hparse is imported only by
`http/parser.zig`, `h2` only under `http/h2/`, `h3` only under
`http/h3/`, and `zssl` only under `tls/`. The JSON front-end is a module
of its own (`src/json/`) that the `zoxy` package does not export. Unit
tests sit in the file they test or in a `*_test.zig` beside it, mostly
over zev's simulator. The simulator, the live gate, the bench and the
build's scripts live outside `src/`.

```
src/
  main.zig              the stock binary: argv, reading the JSON config into options, then zoxy.App
  app.zig               zoxy as a process: resolve, banner, fd budget, log sink, certificates, signals, run
  root.zig              the `zoxy` module's exports (§13)
  Options.zig           what a build states: the library's one input (§5)
  defaults.zig          zoxy's stock values, named for a build that wants them
  config.zig            Options → arena-owned immutable Config; every rule a config is held to
  constants.zig         every static limit and the comptime asserts relating them
  budget.zig            §5's closed form: pool sizes, fd and ring demands, the banner
  Server.zig            composition root: pools, listeners, admission, teardown; generic over the runtime (Io, extensions)
  extension.zig         the extension seam: Runtime, Extensions, selections, the contracts (§13)
  extension_answers.zig a build's policy answers, rendered at startup in their four variants
  extension_metrics.zig the slots behind a build's own counters and gauges
  pickers.zig           the stock pick policies (rr, p2c, hash) on the picker contract
  policy_edits.zig      request policies' header edits, copied into each stream's scratch
  endpoint_sets.zig     a cluster's endpoint set, replaced while serving
  balancer.zig          the pick: drain, tried, health, caps, tiers, then the picker; cookies
  shed.zig              static answers: the closed set, Date stamping, Proxy-Status, pages
  counters.zig          counters, gauges, labeled families, reconcile
  admin.zig             admin listener: one reserved scrape slot
  access_log.zig        JSON lines: double-buffered sink, drop rung, named headers
  json/                 the stock binary's front-end, a module the package does not export
    root.zig            the module's exports: loader, schema, validator
    loader.zig          strict JSON → Options: DTOs, schema metadata, spellings, file reads, names
    schema.zig          the schema emitter (zig build schema)
    validator.zig       the dialect validator behind the schema/loader differential gate
  dns/
    host.zig            an endpoint's DNS name: what spelling is one, its canonical form, its family
    endpoints.zig       a name's answers as endpoints: their order, an address kept once
    message.zig         DNS queries and replies, as the resolver reads and test servers write them
    resolver.zig        the clusters that follow names, re-resolved on the loop
    startup.zig         the first answer for every followed name, before step zero
  io/
    io.zig              the seam contract
    zev_io.zig          ZevIoOver(backend): the seam over zev, over any of zev's backends
    production.zig      the shipped instance: ZevIoOver(zev.Platform)
    process.zig         what only a process may do: fd limits, log sink, watchdog, entropy
    simulated.zig       the tests' and the sim's instance: ZevIoOver(zev.Simulator)
    sim_process.zig     its simulated process: wall clock, alarm, signals, entropy, sink
  mem/Pool.zig          Pool(T): startup allocation, intrusive free list, generations
  net/
    Conn.zig            connection slot: deadline and its cancel
    Stream.zig          one exchange's slot: an HTTP/1.1 request, or an HTTP/2 or HTTP/3 stream
    pump.zig            strict recv → send → recv, with an optional TLS transform
    relay.zig           relay buffers and the L4 relay policy over the pump (tunnels too)
    upstream.zig        upstream slots, per-endpoint idle lists, upstream heads
    upstream_tls.zig    an HTTPS cluster's TLS session on its upstream slot
    health.zig          the prober and passive ejection: one mask, one eject
    proxy_protocol.zig  PROXY v1/v2 parse and write, pinned by round trip
    client_hello.zig    ClientHello parse: server_name, signature_algorithms
    sni_router.zig      an l4 listener's name → cluster table
  http/
    parser.zig          the trust boundary: hparse wrapper, framing, canonical target
    render.zig          head rendering: hop-by-hop strip, owned headers, edits
    router.zig          the route table: host, header, prefix
    filter.zig          request and response filter tables
    grpc.zig            grpc-timeout and gRPC response shapes
    proxy.zig           the L7 exchange state machine
    consult.zig         a policy's consult, on the parked request's own upstream leg
    h2/
      Session.zig       one HTTP/2 connection, sans-I/O, either role
      Connection.zig    its driver: one recv + one send, plain or TLS
      StreamTable.zig   one connection's open streams
      exchange.zig      a stream's §7 exchange on a shared stream slot
      downgrade.zig     HTTP/2 request → HTTP/1.1 head, parsed back
      response.zig      HTTP/1.1 response head → HTTP/2 fields
      origin_pool.zig   HTTP/2 origin connections and their legs
      origin.zig        h1 ↔ h2 at the origin: fields, answer, trailers
      ResponseReader.zig  test support: reads HTTP/2 responses outside h2/
      TestOrigin.zig    test support: an h2c origin
    h3/
      Connection.zig    one QUIC connection: transport, session, the handshake carried, sans-I/O
      driver.zig        its place in the server: a pass per datagram and per timer
      Endpoint.zig      a QUIC binding's UDP socket: routing, admission, Retry, resets
      exchange.zig      a request stream's half of the shared exchange
      crypto.zig        libcrypto as h3's packet-protection backend
      TestClient.zig    test support: an HTTP/3 client over the Io seam
  tls/
    Engine.zig          the terminating engine over zssl, sans-I/O, pooled
    OriginClient.zig    TLS client to h2 and HTTPS origins, sans-I/O
    QuicCrypto.zig      packet protection from libcrypto: nine contexts, made once per thread
    trust.zig           chain verification; certificate DNS names
    Credentials.zig     a PEM chain and key, parsed once
    certificate_set.zig choosing a certificate by SNI and signature scheme
    CertificateStore.zig  every listener's pairs, in two generations
    certificate_refresh.zig  looks at the pairs' files, and offers a renewal
    alpn.zig            the ALPN list a listener offers
    Tickets.zig         stateless resumption: two rotating sealing keys
    libcrypto_heap.zig  libcrypto's allocations into one fixed buffer
    QuicClient.zig      test support: zssl's QUIC client
    TestClient.zig, TestTlsServer.zig   test support
  tls_heap_proof.zig    the libcrypto heap measurements (zig build tls-heap-proof)
  testing/              shared test helpers: fuzz seeds, origins, a nameserver, the scripted
                        extensions, and the embedder's bed and zero-allocation gate (zoxy.testing, §13)
  *_test.zig            directed suites, beside the code they test; mostly over zev's simulator
sim/                    the simulator: Harness, L4 and L7 populations, admin scrapers, oracles
smoke/                  the live gate, its origin and nameserver, the HTTP/3 probe, the launcher
                        that denies io_uring, and the h2spec and h3spec harnesses
bench/                  zrk loopback harness, CPU affinity, profile, micro benches
scripts/lint.zig        the build-time lint
scripts/sim_gap.zig     what only unit tests reach (zig build coverage), and its exemptions file
scripts/release-tls-check.sh  release.yml's check of a built artifact's TLS listener
tools/schema.zig        the schema emitter's entry point
```

## 11. References

- [zev](https://github.com/zoxy-io/zev): the event loop, written for
  zoxy. It replaced a fork of [libxev](https://github.com/mitchellh/libxev)
  in 2.0.
- [hparse](https://github.com/nikneym/hparse): the SIMD HTTP/1.1 head
  parser. zoxy runs a hardened fork.
- [zoxy-io/h2](https://github.com/zoxy-io/h2) and
  [zoxy-io/h3](https://github.com/zoxy-io/h3): the HTTP/2 codec, and QUIC
  with HTTP/3.
- [zoxy-io/zssl](https://github.com/zoxy-io/zssl) and
  [zoxy-io/openssl](https://github.com/zoxy-io/openssl): the TLS 1.3
  layer, and the vendored libcrypto beneath it.
- Cloudflare, [How we built Pingora](https://blog.cloudflare.com/how-we-built-pingora-the-proxy-that-connects-cloudflare-to-the-internet/):
  upstream reuse as the main performance lever.
- TigerBeetle, [TIGER_STYLE](https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md)
  and [A Database Without Dynamic Memory](https://tigerbeetle.com/blog/a-database-without-dynamic-memory):
  static allocation and deterministic simulation.
- [zrk](https://github.com/zoxy-io/zrk), [poop](https://github.com/andrewrk/poop),
  [h2spec](https://github.com/summerwind/h2spec) and
  [h3spec](https://github.com/kazu-yamamoto/h3spec): the benchmark and
  conformance tools.

The specifications are listed in §12.

## 12. Conformance — what binds, and the deviations

No conformance class exists for a reverse proxy. RFC 9110 §3.7 calls one
a *gateway*, and the rules that bind it are scattered through the core
specifications. This register is therefore assembled rather than cited.
A MUST that zoxy does not meet is a decision if it is listed here, and an
accident if it is not.

| spec | what binds | where |
|---|---|---|
| **9110** semantics | §3.7 roles; §4.2.3 host comparison; §5.6.7 dates; §6.5.1 trailers; §6.6.1 `Date`; §7.6.1 hop-by-hop; §7.6.2 `Max-Forwards`; §7.6.3 `Via`; §10.2.1 `Allow`; §15.2.1 `100 Continue` | §7, §8 |
| **9112** HTTP/1.1 | §3.2 target forms; §6.3 body length; §7 transfer codings and trailers; §9 connection management | §7, §8 |
| **9113** HTTP/2 | §3.4 preface; §4.2 frame size; §5.1 stream states; §6 frames, SETTINGS, GOAWAY, flow control; §8.2–§8.3 fields, in both roles | §7 |
| **7541** HPACK | the codec; §4.1 list-size accounting | the `h2` package |
| **9000**, **9001**, **9002** QUIC | the transport, its TLS and its recovery; §8.1 address validation, §10.3 stateless reset, §6 version negotiation at the endpoint | the `h3` package; §7 |
| **9114** HTTP/3, **9204** QPACK | the session, §4.1.1 rejection, §5.2 GOAWAY; QPACK's static table, capacity zero | the `h3` package; §7 |
| **7838** `Alt-Svc` | the field, on the answers a listener with a QUIC binding relays | §7 |
| **6585**, **8297** | `429` and `431`; `103` | §8's static set; §7's interim relay |
| **9209** `Proxy-Status` | the field and its cause tokens | §8 |
| **3986** URI | §2.3 unreserved characters; §5.2.4 dot-segments | §7's canonical path |
| **8446** TLS 1.3 | the protocol; §4.4.3 RSA-PSS; §4.6.1 tickets; §9.1 mandatory schemes | §4 |
| **6066** §3, **7301** | SNI; ALPN | §4, §6 |
| **9525** | service identity; DNS-ID only, no CN | §4 |
| **9325**, **8996** | secure TLS use; no TLS 1.0/1.1 | §4 |
| **6455** §4, **6265** | the WebSocket handshake recognised; the sticky cookie | §7 |

RFC 9111 (caching) binds only a cache, which zoxy is not. Two
conventions zoxy speaks have no RFC behind them: `X-Forwarded-For` (RFC
7239's `Forwarded` was not adopted) and the PROXY protocol, which is
defined by HAProxy's document. That is why the PROXY writers are pinned
to their parser by round trip.

### The deviations

Each deviation below is settled, and each records why it was chosen.

**`Via` is not sent,** although RFC 9110 §7.6.3 makes it a MUST for
intermediaries. A request that loops through this proxy has nothing to
detect the loop with. But neither nginx nor HAProxy sends `Via` by
default, so the chains zoxy sits in carry none, and a `Via` from zoxy
alone would be read by no one.

**`destination_not_found` comes with `404`,** not the `500` that RFC
9209 recommends. "No route matched" is an answer about the client's
request, not an internal failure. The recommendation is advisory, and
the token itself is used exactly as registered.

**An h2c listener answers an invalid preface in HTTP/1.1.** RFC 9113
§3.4 says to close the connection, and h2spec's `http2/3.5` checks that.
But on a listener that serves both protocols by prior knowledge, bytes
that are not the HTTP/2 preface *are* an HTTP/1.1 request, so they get a
`400`. Over TLS, where ALPN has already chosen `h2`, the connection is
closed and every h2spec case passes. This is the one case
`smoke/h2spec.zig` expects to fail.

**A header list past `SETTINGS_MAX_HEADER_LIST_SIZE` ends the
connection** with `ENHANCE_YOUR_CALM`, where RFC 9113 §10.5.1 would allow
a `431` on the stream alone. The decoder stops at the bound, which is
the defence against HPACK bombs, and a block decoded only part of the way
leaves the connection's table out of step with the client's. The h2spec
gate keeps field values inside the advertised size
(`--max-header-length 3000`), so this bound is never what it tests.

**0-RTT is not offered** (RFC 9001 §4.6). A QUIC client is issued session
tickets once its handshake is confirmed, as a TCP client is, and can
resume with one (#455). But no ticket allows early data, and the engine
is configured for none, so no client ever holds an early-data key.
Replay protection is a policy question this release does not answer.
h3spec's one 0-RTT case is therefore pending rather than run, and
`smoke/h3spec.zig` records it as its one pending case.

**A QUIC connection is not migrated** (RFC 9000 §9). The server
advertises `disable_active_migration` and drops a connection's datagrams
from any other address (`h3_migration_dropped`), which §9 allows. A NAT
rebinding therefore ends the connection; validating the rebound path
instead is tracked in #453.

### Checked from outside

§9's gates are internal. The fuzzer proves that *this* parser never
panics, which is a different claim from agreeing with everyone else, and
no conformance suite exists for a proxy as a whole. Three outside checks
fill part of that gap:

- [HTTP Garden](https://github.com/narfindustries/http-garden), a
  differential fuzzer across servers and proxies, tests exactly the
  strictness §7 claims. Its one finding against zoxy produced the
  trailer rule.
- h2spec answers the same question for HTTP/2, and h3spec for QUIC and
  HTTP/3; both run on every change (§9).
- curl over ngtcp2 and nghttp3 was run against the binary by hand:
  downloads, uploads, and multiplexed and parallel connections.

## 13. Embedding — the library seam

zoxy is a Zig module before it is a binary. `build.zig` publishes the
`zoxy` package, and the stock `zoxy` binary is one build on top of it. A
custom build, an embedder's own proxy, is another (#417). Both run the
same startup sequence and the same serving path. They differ only in
where their options come from and in which extensions they list. This
section describes that seam: how a build configures zoxy, the entry
points it calls, and the contracts its own code must meet when zoxy calls
back into it.

### Configured in code

A build states its configuration as a `zoxy.Options` value (§5). The JSON
loader is the stock binary's private front-end, and the package does not
export it, so a custom build has no config file: it writes its listeners,
routes and clusters in Zig. Where it wants zoxy's stock values, it names
them from `zoxy.defaults` rather than restating them.

The simulator is a build in this sense too. `sim/Harness.zig` states
every seed's config as options and resolves it, so the configs the sweep
runs are held to every rule a config file is.

What stays in a binary is only what that binary knows: its command line,
and where its options come from. For the stock binary that is argv and
the JSON front-end, which reads the files a config names and resolves its
endpoints' DNS names (#480).

### Entry points

| entry point | what it does |
|---|---|
| `zoxy.App(extensions)` | the application half of a build, specialised to the extension types the build lists |
| `App.serve(init, *const Options, *const App.Startup)` | runs the whole startup sequence below, then serves until a drain completes. Call it once per process: the loop owns the process's signals |
| `App.check` | runs step zero, prints the banner and asks the machine for every resource a start would, then gives everything back without binding a port. It returns `--check`'s verdict (§5, §8) |
| `App.picker(&instance)`, `App.policy`, `App.responsePolicy`, `App.connectionPolicy`, `App.handler`, `App.probe` | make selections, the values `Options` uses to name an extension instance. Selecting a type the build does not list is a compile error |
| `config.resolve(arena, *const Options)` | step zero on its own, for a build that wants the verdict on its options and nothing else |
| `zoxy.pickers` | the stock policies the balancer runs for `rr`, `p2c` and `hash`, written on the picker contract, for a build to select or to call from a picker of its own |
| `zoxy.testing` | the test bed and the zero-allocation gate (below) |

`App.Startup` carries what `App` cannot know by itself: the build stamp
the banner prints, the name messages give the options' source, and what
building the options took from the startup arena.

`App` is assembled from `Server(runtime)`, `Budget(runtime)` and the Io
seam (§4). A build may compose those itself, but it then takes on what
`App` installs for it: the libcrypto heap, the credentials and the signal
dispositions. The many other `pub` declarations in the package exist so
that zoxy's own files can see each other. They are not supported surface.

### The startup sequence

`app.zig` writes the sequence once, and every build runs it:

0. **Resolve.** Ask the nameservers for every name a cluster follows that
   states no addresses (#481). Then resolve the options (§5), and check
   what only a build's extensions make necessary (below). `App.check`
   runs this step too, so `--check` refuses exactly what a start would.
1. **Price.** Compute the budgets and print the banner (§5).
2. **Acquire.** Take the fd budget, open the access-log sink, load every
   certificate and build the loop over its ring. `App.check` ends here.
3. **Assemble.** Build the server, bind the extensions, hand over the
   credentials and install the signal dispositions.
4. **Serve.** Start, run until a drain completes, and print the final
   tally.

Beyond the rules every config meets, step zero refuses a build whose
options and extensions disagree:

- `ExtensionUnserved`: a selection names a type the build does not list;
- `AnswerHeadOverBuffer`: the head buffer is smaller than the widest
  answer a selected policy declares;
- `HandlerResponseOverBuffer`: the same, for a handler's widest answer;
- `PolicyEditsOverLimit`: a list of policies could make more header edits
  than the render's edit buffer holds;
- `ConsultSlotsRequired`: a consulting policy is selected, but no consult
  slot is reserved.

Endpoint discovery has no hook, because it does not need one. It is
ordinary code in the build: either it runs before step zero, so the
options already carry the endpoints, or it replaces a cluster's endpoint
set while the proxy serves, through the endpoint slots of §7.

### Extensions

A build lists its extension types by kind:
`Extensions{ .pickers, .request_policies, .response_policies,
.connection_policies, .probes, .handlers }`. Dispatch is a comptime
`switch` over those lists, not a function pointer. With empty lists,
every extension call compiles out, and that is how the stock binary is
built.

Three terms recur below. An *instance* is a value of a listed type; it
carries its parameters and its state. A *selection* names an instance
for one place in the options: a cluster's picker, a listener's policy
list, a route's handler. It is the type's index in the build's lists plus
a type-erased pointer to the instance, which keeps `Options` non-generic.
A *site* is the place a selection sits: a cluster, a listener, a route or
an SNI route.

Several sites may select one instance, and they then share its state.
The `App` selection helpers are the supported way to make a selection:
the pointer's type cannot be checked at runtime, so they check it at
compile time. A selection built by hand whose index the build's lists do
not reach is refused at step zero (`ExtensionUnserved`).

| kind | selected per | runs | call | may decide |
|---|---|---|---|---|
| picker | cluster | on every pick of an endpoint | `pick` | which candidate endpoint |
| request policy | http listener; route | once the head is canonical (listener), or once routed (route) | `evaluate` | proceed, tag, edit headers, choose a route, reject, answer, consult a service |
| response policy | http listener; route | on the origin's final response head | `evaluate` | header edits |
| connection policy | listener; SNI route | once the client's address is known, or once the hello chose the route | `evaluate` | proceed, tag, close with a FIN or an RST |
| handler | route | once the request body is whole | `handle` | the answer, in place of an origin's |
| probe | a cluster's check | on every health probe | `request`, `judge` | pass, fail, read more, next round |

### Pickers

A picker chooses the endpoint for one attempt. A cluster selects at most
one; without one, the balancer runs the stock policy the cluster names
(§7). zoxy still owns dialing, pooling, retries and the accounting: a
picker only chooses.

The call is `pick(*P, *const Candidates, *const PickInput) u16`. It
returns a slot in `0..count` of the candidate set, which is never empty.
The candidates are what remains of the cluster after drain, retry
exclusion, health and panic, ramped caps and standby tiers (§7), so a
slot indexes that set, not the cluster's endpoints. Each slot exposes its
endpoint index, a stable identity, its weight, its in-flight count, its
capacity and its address.

The input carries the cluster; the client address, null on a `unix:`
listener; the request view on L7, null on L4; whether this pick is a
retry; whether health is steering; the loop's `now_ns`; and zoxy's
seeded random generator. A slot out of range is not trusted: the pick
falls back to p2c over the same set, and counts `upstream_fallback_picks`
and, per cluster, `cluster_upstream_fallback_picks`.

Three calls are optional. `bind(*P, *const extension.ClusterSite,
*const extension.Startup) !void` runs at startup, once per cluster that
selects the instance, and may refuse the start.

`endpointsChanged(*P, *const ClusterSite) void` runs on the loop after
every update to the cluster's endpoints (#428), never after a refused
one, with the slots as they now stand. It lets per-endpoint state a
picker sized at `bind` follow a slot that changed hands: a picker resets
a slot's state when the slot becomes live. A freed slot is not live, so a
reclaim alone is not reported. Updating the endpoints from inside this
call would recurse, and is asserted against.

`complete(*P, *const extension.Completion) void` (#423) hears how each
pick turned out, exactly once, when its outcome is final. The outcome is
one of: the origin's whole response and its status, a failed dial, a
timeout, a failure on the origin's side, a stale parked connection, a
shed, an exchange aborted on this side, or an L4 relay closed. A retry
or a replay is a pick of its own, and completes on its own. The
completion carries the endpoint and its identity, whether the pick was a
retry, the request's tag, an L4 relay's bytes in each direction, the
picker's own metrics, and four loop-clock times: the pick, the moment the
attempt had a connection to send on, the response head, and the outcome.

### Request policies

A request policy decides whether a request goes on, and how. Policies
come in ordered lists, at two places called phases:

- the **listener phase**: an http listener's list runs after the request
  head is parsed and canonicalized, before filters and routing;
- the **route phase**: a route's list runs once the route is chosen,
  before any resource is taken for it.

The request view a policy reads holds the method; the canonical host,
path and query; the parsed headers; the client address; the listener;
the tag so far; and the loop's `now_ns` (#429), the clock a picker reads,
for a policy that times a window or refills a bucket. When the client
presented a verified certificate, the view also holds its fingerprint and
its URI and DNS names (§4). At the route phase it holds the chosen
cluster too.

An optional `bind(*P, *const extension.PolicySite,
*const extension.Startup) !void` runs once per site. The site carries the
listener's route table, and `routeNamed` finds a route by the `name` a
route may carry in code (#430), unique on its listener. A policy
resolves that index once, in `bind`, rather than on every request. The
index is into the table as routing sorted it, not in the order the
options stated the routes.

#### Verdicts

`evaluate(*P, *const Request) Verdict` returns one of:

- `proceed`;
- `proceed_with`, which proceeds and may also set the request's tag, edit
  its headers and, at the listener phase only, choose its route;
- `reject`, with a status from the static reject set: `400`, `403`,
  `404` or `429`;
- `respond`, with one of the type's own answers;
- `consult`, which asks a service before deciding (below).

The first reject or answer wins. zoxy sends it from server memory before
any resource is taken. Its line logs outcome `rejected`, it carries
`Proxy-Status` `http_request_denied` where the listener sends that field
(§8), and it counts `l7_policy_rejected`. A retry or a replay does not
run the policies again.

#### Answers

A type's own answers (#431) are its `pub const answers`: a struct literal
of `extension.Answer` values by name, each a status from 300 to 599,
headers, and a body with its content type. `extension.respond(Self,
.name)` gives the verdict for one. Every answer is static: zoxy renders
it at startup in four variants, with the connection kept or closed and
with or without the listener's `Proxy-Status`, and prices them in the
banner as `policy answers`. The declaration is checked at compile time.
A redirect that needs a `Location` must carry one, and the headers that
frame a response or say who sent it stay zoxy's to write; a declaration
that breaks either rule does not compile.

#### Choosing a route

A listener-phase policy may choose the request's route (#430), as an
index into the listener's table resolved by name in `bind`. The
listener's filters still run first. The chosen route then stands in for
the table's match, its own route-phase policies and all, and the request
counts `l7_policy_routed`. The route's host, header and prefix are not
checked against the request, so a policy that routes past a host-scoped
route answers for that itself. When several policies choose, the later
choice wins.

An index the listener has no route at, or a choice made at the route
phase, is ignored: the table's match stands, and the request counts
`l7_policy_route_fallback`, the way an out-of-range pick falls back to
p2c.

#### Header edits

A verdict may carry header edits (#424) with the request filters' three
verbs, `set`, `add` and `remove`: at most `edits_per_verdict_max` per
verdict, with names and values within the type's declared
`edit_bytes_max`. zoxy copies them when it reads the verdict, into
scratch that every stream slot reserves for the config's costliest
listener and route. The scratch is priced in the banner as `policy
edits`, and step zero refuses lists that could overrun the render's
buffer (`PolicyEditsOverLimit`).

The edits apply in the order their deciders ran: the listener's
policies, then the filters, then the route's policies. A later `set` or
`remove` of a name drops every earlier edit of it. A retry or a replay
renders them again. Because a value may come from the request itself, an
edit naming a header zoxy writes itself, or carrying a value that is not
a valid field value, is refused with a `400` and counts
`l7_policy_edit_refused`.

#### Consulting a service

Some decisions need another service's opinion, such as an auth server's.
A policy may ask one before it decides (#437), without blocking the loop
and without stepping outside zoxy's budgets.

A type that consults declares three things:

- `consulted(*P, *const Request, *const ConsultReply) Verdict`, which
  decides from the reply's status, head and bounded body;
- its bounds: `consult_request_bytes_max`, `consult_reply_bytes_max` and
  `consult_timeout_ms`;
- `consult_failure`, `open` or `closed`: what a consult that cannot be
  made or answered decides. `open` proceeds as if the policy had;
  `closed` answers `503`.

The cluster a policy asks is resolved in `bind` by
`PolicySite.clusterNamed`, which finds only a cluster whose origins speak
HTTP/1.1 in the clear. The buffers come from the consult slots (§5),
which a selected consulting policy requires.

When `evaluate` returns `consult`, it names that cluster and an HTTP/1.1
request the type rendered, which zoxy copies before the call returns.
The request being decided is then parked:

1. The policy walk stops at the policy that asked, and the request's
   stream moves to `.consulting`.
2. The stream runs the consult on its own ops (dial, send, recv, and the
   dial's cancel), over a fresh upstream slot of the consulted cluster,
   picked by that cluster's own policy and health mask.
3. The consult's request goes out of a consult slot's buffer, and its
   reply comes back into the same buffer: a head within
   `head_buffer_bytes`, and a body within the type's bound, framed by its
   length or by the origin's close. A chunked body is not read; the
   reply then carries its head alone, marked `body_truncated`.
4. The connection closes once the reply is in. Reusing it would need
   §7's stale-connection replay.
5. If the consulted cluster's picker hears completions (#423), it hears
   how its pick went (the reply's status, a failure, a timeout, or
   `aborted`) before the parked request's own pick is made.
6. The parked request resumes where its policies stopped. Its head is
   parsed again from the bytes that held it, and `consulted` decides at
   the asking policy's position in the walk.

The consult's timeout narrows the request's deadline and never extends
it. Each policy consults at most once: a `consulted` that asks again
takes the failure. A type may cache what it learned in its own memory,
and decide without a consult when it can.

A consult fails when it cannot be made: its request is past its bound
(`l7_policy_consult_oversize`), no consult slot is free
(`l7_policy_consult_slots_exhausted`), or the pick or the pool sheds
(`l7_policy_consult_shed`). It also fails when it is not answered in
time (`l7_policy_consult_timed_out`). Each failure counts
`l7_policy_consult_failed` and decides by the type's `consult_failure`;
a `closed` failure's `503` also counts `l7_policy_consult_refused`. The
request's own deadline overrides all of this: if it runs out during the
consult, the request is answered `504` and counts
`l7_policy_consult_expired`, whatever the type declared. A teardown
forces a consult's leg as it forces an exchange's, and its slots go back
with the stream.

#### The tag

The tag (#433) is one `u64` per request, a number of the build's own
that the rest of the request carries. It is zero until a policy sets it.
The later write wins, and a tag set before a later reject stays. Every
later view of the request carries it: the next policy's, the route
phase's, and the picker's on every try. The access log records a
non-zero tag as the number `tag`. Each keep-alive request and each
HTTP/2 stream starts at zero, or at the connection's tag when a
connection policy set one (below).

#### Completion

An optional `complete(*P, *const extension.RequestCompletion) void`
(#429) hears how a request the policy passed on ended. It is called
exactly once, at the moment the request's access-log line is written,
whatever ended it, a later policy's reject included. An upgrade
completes at its `101`. A policy that rejected the request itself hears
nothing. The route's policies complete before the listener's.

The completion carries the site, the routed cluster when there is one,
the tag, the status and the line's outcome, the loop-clock times the
request began and ended, and the policy's own metrics. It is what a rate
or concurrency limit counts back down by.

### Handlers

A handler answers a route itself, in place of a cluster (#434): a status
page, or the control plane a build serves for itself. A route selects
one with `App.handler` as its `handler`, and has either a cluster or a
handler, never both (`RouteTargetInvalid`, §7).

`handle(*H, *const Request, body, *HandlerResponse) void` runs once the
request's body is whole in the head buffer, after the route's request
policies, which guard it. It answers with a status from 200 to 599,
headers of its own, and then a body, written into a scratch bounded by
the type's `response_bytes_max`. One scratch, as wide as the widest
handler declared, serves every handler and is priced in the head
scratch; one is enough because a handler runs to completion on the loop.
A handler may change its own state, or that of instances it was handed
at startup.

**The request body** must fit the head buffer beside the head, or the
request gets `413` (`l7_handler_body_too_large`). On HTTP/1.1 its length
must be declared, and a chunked body gets `501`. On an HTTP/2 stream the
body is the DATA frames up to END_STREAM, copied beside the head as they
arrive and their window credited at once, declared or not. Either way
the body arrives under the head budget, so a body still arriving at
`head_ms` gets `408` and counts as that budget's reap. That includes a
body held back for an `Expect: 100-continue`, which this proxy does not
answer. On HTTP/1.1, anything pipelined behind the request closes the
connection, because the answer is rendered over it.

**The answer** is rendered into the head buffer with zoxy's own
`Content-Length`, `Date` and `Server`, and sent the way a redirect is
(§8), keeping the connection alive on the static answers' terms. A
`HEAD` gets the length without the body. Startup refuses a head buffer
narrower than the widest answer with those lines
(`HandlerResponseOverBuffer`). An answer that overflows its declared
bound, carries a header zoxy writes itself or one that is not a single
field, or gives a `204` or `304` a body is replaced by a `502`
(`l7_handler_answer_refused`). A handled request is logged `responded`,
with no cluster, and counts `l7_handled`. On an HTTP/2 stream the answer
is mapped as a redirect's is, and ends the stream.

As with zoxy's own pages, neither response filters nor response
policies touch a handler's answer. Handlers declare no metrics yet.

### Probes

A probe type adds a health-check kind for a protocol zoxy does not speak
itself (#436). A cluster's check selects it with `App.probe` as the
check's `kind`. Like the `http` kind it is plaintext, so a TLS cluster
refuses it (`ClusterTlsExtensionCheck`), and the JSON front-end does not
know it (§7).

A probe talks to the origin in rounds. The type declares
`reply_bytes_max` (1 to 64 KiB) and two calls:

- `request(*P, round) []const u8` gives the bytes to send for a round:
  empty for a protocol whose server speaks first;
- `judge(*P, round, reply) ProbeJudgement` reads the round's reply so
  far.

A probe starts at round 0. zoxy sends the round's request, then asks
`judge` about the reply each time more of it arrives. `pass` and `fail`
decide the probe; `read_more` waits for more bytes; `next` sends the
next round's request and judges its reply from empty.

Rounds are bounded by `health_check_rounds_max` (4). That is enough for
a greeting and its answer, which matters for MySQL: it counts a client
that hangs up after the greeting against the prober's host. A judge
that keeps asking for rounds fails the probe and counts
`health_probe_rounds_exhausted`. A reply that fills `reply_bytes_max`
while still undecided fails, as an oversized head does. A round's
request longer than the http probe's own bound fails the probe and
counts `health_probe_request_oversize`; the build cannot promise that
length alone, because a later round's request may be built from what
the origin sent.

zoxy owns the dial, the deadline, the bytes on the wire, and `fall` and
`rise`. One instance serves every probe of its cluster, and those probes
run concurrently, so tracking a probe's round is zoxy's job: the
instance holds configuration and whatever its probes share. An optional
`bind(*P, *const ClusterSite, *const Startup) !void` runs per cluster.
Each probe slot is the wider of the head buffer and the widest declared
reply, priced in the head scratch. Probes declare no metrics yet.

### Connection policies

A connection policy judges a connection before any protocol work is
spent on it (#425). It runs once the client's address is known (after
the PROXY header, on a listener that takes one) and before anything is
read for the protocol: no handshake, no peeked hello, no request head.
So a refused client costs no handshake. Request policies cannot do this
on an http listener, because they meet a connection only once a head
arrives.

Policies form ordered lists per listener, `http` or `l4`, and per SNI
route, selected with `App.connectionPolicy`. On a QUIC binding, the
listener's list runs before an Initial starts a new connection (§7).
The call is `evaluate(*P, *const Connection) ConnectionVerdict`, and the
view holds the client address, the listener and the loop's `now_ns`. The
optional `bind` is a request policy's, its site the listener or, for a
policy on an SNI route, that route.

An SNI route's list runs later: once the hello is read and has chosen
the route, before the dial and before any of the connection's bytes
count as sent, so a refused connection logs `bytes_in: 0`. Its view adds
the route's index in the SNI table, the route's cluster, and the
canonical name the hello asked for. Its `bind` site carries the same
index.

The verdicts are:

- `proceed`;
- `proceed_with`, which proceeds and may tag the connection;
- `reject`, which closes the connection with a FIN, without writing a
  byte;
- `reset`, which closes it with an RST (`SO_LINGER` 0, no FIN first).

The connection's tag is #433's tag, a number of the build's own. An
`l4` connection's log line, its pick and the pick's completion carry it.
On an http listener, every request on the connection, every HTTP/2
stream included, starts with it, for request policies to keep or
replace. A later policy's tag, the route phase's included, replaces an
earlier one's, and the view holds the tag so far.

The first refusal wins. Either refusal counts `conn_policy_rejected`,
and an RST counts `conn_policy_reset` too. The connection's line is
logged `rejected`, of kind `l4`, or `http` with no request.

An optional `complete(*P, *const ConnectionCompletion) void` is called
once for each connection the policy proceeded on, at the connection's
release, even when a later policy refused it. The route's policies
complete first, then the listener's. The completion carries the client,
the site, the tag, and an outcome: `closed`, `rejected`, or `aborted`
for an `l4` relay that never drained, as its line says (an http
connection's requests have outcomes of their own). It also carries the
loop clock at admission and at release, and the bytes the connection's
lines count, summed once per exchange whether or not an access log is
configured. With it a policy can count what it let in and still holds,
which is what a per-client cap on concurrent connections needs.

A connection policy may declare metrics, with a series per listener and
per SNI route it sits on.

### Response policies

A response policy edits the headers of an origin's answer on its way
back (#424). Policies form ordered lists per http listener and per
route, selected with `App.responsePolicy`. The call is
`evaluate(*P, *const Response) ResponseVerdict`. It reads the origin's
final response head (its status and headers), the listener, route and
cluster the request took, its tag and the loop clock, and returns header
edits under a request edit's rules and bounds. The optional `bind` is a
request policy's.

The edits apply in the order their deciders run on the way out: the
route's policies, then the response filters, then the listener's
policies. One scratch for the whole server holds them, since a
response's policies run and its head renders in one callback. A refused
edit fails the exchange the way an unrenderable origin head does: a
`502`, counted in `l7_response_policy_edit_refused`, and a passive
failure against the endpoint.

Response policies see only an origin's final response. Interim and
upgrade responses divert before they run, and zoxy's own pages (a
refusal, a shed, a `502`) are never shown to them. Response policies
declare no metrics yet.

### Metrics

A listed type may declare counters and gauges of its own (#435):
`metrics_prefix`, then `counters` and `gauges`, each a struct literal of
names and help text. The prefix and names match `[a-z][a-z0-9_]*`, the
help is one line, both are checked at compile time, and a prefix is
unique within the build.

Each name becomes the series `zoxy_ext_<prefix>_<name>`, rendered after
zoxy's own with its `# HELP` and `# TYPE`, once per site that selects
the type. A family that no site selects renders nothing. The site's
labels say where a series sits:

| site | labels |
|---|---|
| a picker's cluster | `cluster` |
| a listener whose request or connection policies run there | `listener`, its bind address |
| a route | `listener` and `route`, named by what the route matches: `api.example.com/v1 x-canary=1` |
| an SNI route (#425) | `listener` and `sni`, the name the route claims, or `*` for the any-name route |

zoxy reserves the slots at startup and resolves the site for every
serving call. `PickInput.metrics`, `Request.metrics` and
`Connection.metrics` belong to the call, and a completion carries the
same; a type bumps them with `add` and `set` by a name it declared.
Every instance of one type at one site shares that site's slots, and one
instance at two sites counts apart at each. The tables and their render
bound are priced in the banner's labeled metrics, so a build that meters
nothing pays nothing.

### Obligations on every serving call

zoxy calls a build's code on its one loop thread, inside its budgets, so
that code must keep zoxy's promises. The obligations are stated here and
asserted at the seam wherever zoxy can see them:

- synchronous and run to completion, with bounded loops;
- no allocation after startup: a serving call never receives an
  allocator, though `bind` may use the startup arena;
- deterministic, given its inputs and the instance's own state: no wall
  clock and no private randomness. `PickInput.random` is zoxy's seeded
  generator, the one the stock policies draw from too;
- no syscalls and no I/O;
- views are valid only during the call, so copy what must outlive it.

### Testing a build

`zoxy.testing.Bed(extensions)` runs a build's options and extensions
over the simulator (§9). It puts an origin on every endpoint, each
answering with its own address, drives HTTP clients, and ends with a
drained, reconciled server. `Bed.counter(Type, .name)` reads one of the
build's own counters as the run left it, summed over the sites that
select the type.

`expectNoAllocationAfterStartup` is §9's zero-allocation gate over the
build's own scenario. It runs the scenario twice: first counting
allocations, then with every allocation and resize past startup failing.
The second run must also replay the first's delivery trace, so a wall
clock or private randomness in the build's code fails it.

zoxy's own simulator runs a scripted type of every kind:
`ScriptedPicker`, `ScriptedPolicy` and a consulting variant,
`ScriptedResponsePolicy`, `ScriptedConnectionPolicy`, `ScriptedHandler`
and `ScriptedProbe`. So every dispatch arm, the picker fallback and both
policy phases are in the census (§9), and every counter the scripted
types declare must fire across the sweep. An embedder's own functions
are the embedder's to cover, with the bed.

`examples/edge` is a working build, which CI builds, tests and smokes
against a fetched package. Its README maps every hook to where it is
shown:

- two picker types, one instance selected by two clusters, one hearing
  its picks' completions;
- both policy phases: a listener policy that answers with its own `401`,
  tags, edits and completes, and route policies, one of which consults;
- a response policy, a connection policy, a check kind, and a handler
  serving a control plane that replaces two clusters' endpoints live;
- series of its own, counters and gauges for a picker and for listener,
  route and connection policies, scraped from its metrics listener;
- its own bed tests and a live smoke.

### What the seam does not promise

Regex is not offered in stock filters and routes yet.

The seam is published, not frozen. It follows the exchange's internal
shape, and moves when that shape does.
