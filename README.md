# zoxy

[![CI](https://github.com/zoxy-io/zoxy/actions/workflows/ci.yml/badge.svg)](https://github.com/zoxy-io/zoxy/actions/workflows/ci.yml)
[![Coverage Status](https://coveralls.io/repos/github/zoxy-io/zoxy/badge.svg?branch=main)](https://coveralls.io/github/zoxy-io/zoxy?branch=main)
[![Discord](https://img.shields.io/discord/1530882611159760956)](https://discord.gg/BGbb7VtYA)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

zoxy is an L4/L7 reverse proxy written in Zig. It is built on the
[TigerBeetle](https://tigerbeetle.com) I/O model — completion-based with
caller-owned completions — and follows [TigerStyle](docs/TIGER_STYLE.md):
**all memory is reserved at startup, and the request-serving path allocates nothing.**

One thread owns one `io_uring` and every pool. Scale-out is N independent
processes behind `SO_REUSEPORT`, never threads sharing memory.

- **L4** — TCP relay, with PROXY protocol and routing by SNI
- **L7** — HTTP/1.1, HTTP/2 and HTTP/3 to clients; routing by host, path
  and header; request and response filters
- **Origins** — HTTP/1.1, HTTPS, h2c and h2 over pooled connections, gRPC
  included; addressed by IP, `unix:` socket or DNS name, which a cluster
  may follow while it serves
- **TLS 1.3** — terminated and originated, mutual TLS included; a renewed
  certificate is taken without a restart
- **Balancing** — power-of-two-choices, round-robin or rendezvous hashing,
  with weights and standby tiers
- **Health** — active TCP, HTTP and gRPC checks, and passive ejection
- **Observability** — Prometheus metrics and a JSON access log
- **Bounded** — memory, file descriptors and ring depth are reserved at
  startup and printed in the banner; running out sheds load
- **A library** — build your own proxy on the `zoxy` package, with your own
  pickers, policies, handlers and checks ([`examples/edge`](examples/edge),
  [DESIGN.md §13](docs/DESIGN.md#13-embedding--the-library-seam))

## Install

```sh
brew install zoxy-io/tap/zoxy   # macOS and Linux
```

Each [release](https://github.com/zoxy-io/zoxy/releases) also carries a
tarball per platform (`x86_64` and `aarch64`, Linux and macOS) holding the
one binary, and there is a container image, `ghcr.io/zoxy-io/zoxy`, with
[manifests for Kubernetes](examples/kubernetes). Production means **Linux 6.1 or newer**, where zoxy runs on
`io_uring`; an older kernel is refused at startup. The macOS build is for
development.

## Quick start

The binary takes one argument, the path to a JSON config:

```sh
zoxy config.json           # start the proxy
zoxy --check config.json   # validate and price it, without binding a port
```

A minimal config — one L4 listener forwarding to one origin:

```json
{
    "listeners": [
        { "bind": "127.0.0.1:8080", "l4": { "cluster": "origin" } }
    ],
    "clusters": {
        "origin": { "endpoints": ["127.0.0.1:9000"] }
    }
}
```

That is the whole file: every other block — `timeouts`, `limits`,
`access_log` — has defaults, so tuning is what you opt into rather than
what you start with. [`config/example.json`](config/example.json) is the
same listener with health checks and the access log turned on, and
[docs/README.md](docs/README.md) documents every block.

## Documentation

- [**docs/README.md**](docs/README.md) — the manual: running the binary,
  every config block, what zoxy exposes while it runs, and how it behaves
  when a resource runs out.
- [docs/DESIGN.md](docs/DESIGN.md) — the settled design: what is shipped and
  how it works. The bare `§` references in the source and in commit messages
  point here.
- [docs/TIGER_STYLE.md](docs/TIGER_STYLE.md) — the coding rules the tree is
  held to.
- [zoxy.io/config](https://zoxy.io/config/) — every configuration field,
  bound and default, rendered from the JSON Schema of the latest release.

## Benchmarks

[**zoxy-io/benchmark**](https://github.com/zoxy-io/benchmark) runs unattended
every night and publishes to
[zoxy-io.github.io/benchmark](https://zoxy-io.github.io/benchmark/). It
compares zoxy against **HAProxy**, **Nginx**, **Pingora** and **Envoy** as HTTP/1.1
reverse proxies doing the identical job — parse each request, forward it over
a pooled keep-alive upstream, stream the response back — currently under the
`c1k` profile. That repository documents the fairness rules and the fleet
topology; read the nightly report rather than any number quoted here.

## Development

### Requirements

- **Zig 0.17.1** (pinned by [devenv](devenv.nix): `zig_0_17` + `zls`). CI
  installs the same release without Nix, from `minimum_zig_version` in
  [build.zig.zon](build.zig.zon); any other way of getting exactly that
  version works too.

With [devenv](https://devenv.sh), `.envrc` activates the same shell
automatically on `cd`:

```sh
devenv shell                    # zig 0.17, zls, kcov
zig build                       # build zig-out/bin/zoxy
zig build ci                    # the per-change gate: tests + lint + simulation + smoke
zig build test                  # unit tests
zig build sim -- 1 500          # deterministic simulator: [seed ≥ 1] [iterations]
zig build smoke                 # live gate: the real binary against a real origin
zig build schema                # emit zig-out/config.schema.json
zig build run -- config/example.json
zig build bench                 # loopback bands: direct vs zoxy vs haproxy
```

Correctness rests on a deterministic simulator: the serving path is written
against an I/O seam, so a seeded adversarial backend runs the *real* code
against virtual sockets and a virtual clock — partial reads down to one byte,
resets at every point in every exchange, delayed and black-holed connects. A
failing seed prints itself and replays exactly.

Beside it, a live gate runs the actual binary against an actual origin on every
change, in seconds, and asserts equalities on what it wrote: N requests
produce exactly N access-log lines, the counters scraped off `/metrics` reconcile
with each other and with the log, memory does not move across two identical load
passes, and SIGTERM drains cleanly. It is there because a virtual clock cannot
catch a bug whose only symptom is a wrong *rate*.

> [!NOTE]
> `zig build bench` measures its own ReleaseSafe build of zoxy, the
> configuration releases ship, whatever `-Doptimize` says, so it needs no
> release build first. The harness and zrk are built ReleaseFast: they
> generate the load and are not what is measured.

## License

[MIT](LICENSE) © 2026 Vsevolod Strukchinsky
