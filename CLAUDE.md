# zoxy

Bullet-proof L4/L7 proxy in Zig 0.17 (toolchain pinned via devenv/Nix;
direnv activates the shell). Read before writing code:

- [docs/DESIGN.md](docs/DESIGN.md) — the settled design: what's shipped
  and how it works. Bare § references in code and commits point here.
  Planned features are tracked as GitHub issues, not here.
- [docs/TIGER_STYLE.md](docs/TIGER_STYLE.md) — enforced coding rules:
  static allocation only, ≤ 70-line functions, assertion density ≥ 2,
  bounded loops, explicitly-sized integers, naming conventions.

## Gates — run before every commit

- `zig build ci` — unit tests + fuzz corpus, boundary lint, deterministic
  simulation, and the Tier-0.5 live gate. A sim failure prints its seed;
  `zig build sim -- <seed> 1` replays the exact schedule. The live gate
  (`zig build smoke` alone) runs the real binary against a real origin
  and asserts equalities on what it wrote; a failing one prints the
  proxy's own output from `.zig-cache/zoxy-smoke/`. It runs twice — once
  against the default build and once against the ReleaseSafe twin
  (`zig build smoke-release`), because the configuration release.yml
  ships has failure modes a Debug build cannot reproduce (#283).
- `zig fmt --check src scripts smoke tools sim bench examples/edge/src
  examples/edge/smoke examples/edge/build.zig examples/edge/build.zig.zon
  build.zig build.zig.zon` — the format gate (a PostToolUse hook
  auto-formats files as they are edited).
- `zig build h2spec` (h2spec against the shipped build, over h2c and TLS;
  its failures must equal DESIGN.md §12's recorded deviations) and
  `zig build h3spec` (h3spec 0.1.15 against the shipped build, over QUIC;
  its failures must equal §12's recorded deviations — none — and its one
  pending case the 0-RTT one §12 records) run in CI's `conformance` job on
  every PR. Locally they need the binaries: the dev shell's h2spec, and
  h3spec from its release (`-- --h3spec <path>`).
- CI's `backends` job compiles the builds `ci` never runs:
  `zig build -Dtarget=aarch64-macos` and `-Dtarget=x86_64-macos`
  (zev's kqueue backend).
- CI's `kubernetes` job runs `scripts/kubernetes-smoke.sh` on x86_64 and
  arm64: the container image and `examples/kubernetes` on a kind cluster.
  Locally it needs docker, kind, kubectl and jq.
- `zig build bench` (Tier 1: zrk against an nginx origin) runs at merge,
  not per change — compare bands across runs, never single numbers.

## Policies

- Dependencies are zoxy-io repositories pinned by content hash in
  build.zig.zon: audited forks (hparse, and openssl, which builds the
  libcrypto zssl binds) and zoxy-io's own zev, zssl, h2 and h3. A pin
  moves only after re-audit. zev, hparse, h2 and h3 are pure Zig; zssl is the one C surface — a Zig TLS 1.3 protocol layer over
  libcrypto primitives (DESIGN.md §4's scoped exception), and the C
  binding lives inside it, so `@cImport` stays lint-forbidden here. zrk
  and zio are pinned too: they build the bench and profile harnesses
  (which `ci` compiles), never the zoxy binary.
- Boundaries (lint-enforced): raw syscalls and the `zev` import live only
  under `src/io/`; `hparse` is imported only by `src/http/parser.zig`;
  `h2` only under `src/http/h2/`; `h3` only under `src/http/h3/`; `zssl`
  only under `src/tls/`.
- Zero allocation after startup. The memory, fd, and ring budgets are
  closed-form functions of `src/constants.zig` and the loaded config.
  Where a budget is a property of one constant it is comptime-asserted;
  where it is a property of a combination the config chooses — listener
  count, cluster and endpoint counts — it is rejected at startup instead
  (`cqFillFits`, `ensureFdBudget`). Config shape is the operator's to
  size; see DESIGN.md §5.
- Workflow: small slices, one commit per slice, descriptive commit
  messages (§ references welcome). Push and open PRs only when asked.
- Before committing a slice, run the `tiger-style-reviewer` agent on the
  diff.
