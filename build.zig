const std = @import("std");

/// Refuse to build the vendored C against a libc Zig could not find.
///
/// Everything here links libcrypto, and libcrypto is C: for a native target
/// Zig locates the host's libc headers and CRT objects by running the system
/// C compiler (`cc -E -Wp,-v -xc /dev/null`). With no `cc` on PATH that
/// detection fails — and the build DOES NOT. It reports its steps as
/// succeeding and emits binaries that die in `_start`, before `main`, on a
/// call through a null pointer. Every test in the suite "fails" as one
/// SIGSEGV with no output, which reads exactly like a bug in the code.
///
/// That cost a day of chasing a phantom, so the condition gets a message
/// instead of a mystery. Attached to libcrypto rather than to a top-level
/// step because that is the choke point every artifact goes through, and
/// because failing here leaves `zig build --help` and the steps that touch
/// no C still working.
fn guardNativeLibc(b: *std.Build, target: std.Build.ResolvedTarget, libcrypto: *std.Build.Step.Compile) void {
    // Only native builds probe the host. A cross target uses the libc Zig
    // ships for it and needs nothing from this machine.
    if (!target.query.isNative()) return;
    // Both checks below read the environment, and Zig's configuration
    // cache keys on neither it nor PATH. Left pure, a configuration made
    // with ZIG_LIBC set would be replayed after it was unset — guard and
    // all missing. `findProgram` poisons on its own, but only if reached.
    b.graph.poisonCache();
    // An explicit libc description answers the same question `cc` would.
    if (b.graph.environ_map.get("ZIG_LIBC") != null) return;
    if (b.findProgram(.{ .names = &.{ "cc", "gcc", "clang" } }) != null) return;

    libcrypto.step.dependOn(&b.addFail(
        \\no C compiler on PATH, so Zig cannot detect this machine's libc.
        \\
        \\Everything here links a libcrypto built from vendored C, and without
        \\a detected libc that link silently produces binaries which segfault
        \\in _start before main — a whole test suite dying as one SIGSEGV with
        \\no output.
        \\
        \\Build inside the pinned toolchain: `devenv shell`, or `direnv allow`
        \\once and let it load. Cross-compiling (-Dtarget=...) needs none of
        \\this, and ZIG_LIBC overrides the check if you know better.
    ).step);
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // The version string is single-sourced from build.zig.zon and handed to
    // the binary through a build-options module, so `zoxy --version` and the
    // package metadata can never drift apart.
    const zoxy_version = @import("build.zig.zon").version;
    const build_options = b.addOptions();
    build_options.addOption([]const u8, "version", zoxy_version);
    build_options.addOption([]const u8, "build_id", resolveBuildId(b));

    // Which libxev backend `XevIo` builds against, for reproducing
    // readiness-model behaviour on a box that has io_uring (#203).
    //
    // Linux picks io_uring and macOS picks kqueue, and those are two
    // different models: io_uring *completes* operations, kqueue reports
    // *readiness* and the backend performs a synchronous syscall. Every
    // assumption zoxy makes about when an op is delivered is therefore
    // exercised on one model per platform — and the defects that live in
    // the other one surface only on a shared macOS runner, twice in
    // thirteen runs, with no way to reproduce them locally.
    //
    // epoll is the readiness model on Linux. It is not kqueue, so a green
    // run here does not clear macOS; what it buys is that a *failure*
    // here is reproducible in seconds instead of by pushing and waiting.
    const io_backend = b.option(
        IoBackend,
        "io-backend",
        "libxev backend: platform default, epoll to exercise the readiness model on Linux, or zev",
    ) orelse .default;
    // Its own options module rather than a field on `build_options`: that
    // one is imported by `src/main.zig`, and a module reached from two
    // import paths at once is an error ("file exists in modules ... and
    // ...0"). This is the only thing the library module needs from the
    // build, so it travels alone.
    const io_options = b.addOptions();
    io_options.addOption(IoBackend, "backend", io_backend);

    // Release builds link libcrypto statically; everything else links the
    // shared one its shell provides. See `static_link` for why the
    // distinction is not cosmetic, and for why the *choice of libcrypto*
    // is made through pkg-config rather than here.
    static_link = b.option(
        bool,
        "static",
        "link the executable statically, libcrypto included (release artifacts)",
    ) orelse false;

    // libxev is pinned by content hash to the zoxy-io fork's
    // zoxy-zig-0.17 branch: upstream's Zig 0.17 port plus the six audited
    // commits (DESIGN.md §4); see build.zig.zon. The pin moves only after
    // re-audit.
    const xev_dependency = b.dependency("libxev", .{
        .target = target,
        .optimize = optimize,
    });
    const xev_module = xev_dependency.module("xev");
    // zev, for `-Dio-backend=zev` (src/io/ZevIo.zig) and only then: a lazy
    // dependency, so no other build needs it. Imported only under src/io/,
    // the same boundary as xev (scripts/lint.zig).
    const zev_module = zevModule(b, io_backend, target, optimize);
    const zev_fast_module = zevModule(b, io_backend, target, std.lang.Optimize.safe);

    // hparse — the hardened head-parser fork — is pinned by content hash
    // to an audited zoxy-io/hparse commit (DESIGN.md §7); the pin moves
    // only after re-audit. Only src/http/parser.zig may import it (lint-
    // enforced): that wrapper owns every strictness and framing decision.
    const hparse_dependency = b.dependency("hparse", .{
        .target = target,
        .optimize = optimize,
    });
    const hparse_module = hparse_dependency.module("hparse");

    // h2 — HTTP/2's frame codec and HPACK (#275) — is pinned by content
    // hash like hparse, and confined like it: only `src/http/h2/` may
    // import it (lint-enforced), because the session there owns every
    // framing decision the codec leaves to its consumer. Assertions are
    // stated rather than defaulted: on, as everywhere in this tree.
    const h2_dependency = b.dependency("h2", .{
        .target = target,
        .optimize = optimize,
        .assertions = true,
    });
    const h2_module = h2_dependency.module("h2");

    // h3 — QUIC, QPACK and HTTP/3 (#449) — on h2's terms: pinned, confined
    // to `src/http/h3/` by the lint, assertions on.
    const h3_dependency = b.dependency("h3", .{
        .target = target,
        .optimize = optimize,
        .assertions = true,
    });
    const h3_module = h3_dependency.module("h3");

    // zssl — the TLS 1.3 engine (DESIGN.md §4) — is pinned by content
    // hash; see build.zig.zon for why it replaced the ztls fork. Only
    // src/tls/ may import it (lint-enforced). It is a Zig protocol layer
    // over libcrypto primitives, which is why every build below links
    // libcrypto: the §4 crypto-primitives exception, and the codebase's one
    // C surface.
    // libcrypto, built by Zig for the *target* rather than resolved out of the
    // build machine's nix store. See build.zig.zon for why it is OpenSSL and
    // why this fork; the short version is that BoringSSL has no
    // `CRYPTO_set_mem_functions` and `tls/libcrypto_heap.zig` cannot start
    // without it.
    //
    // Two of them, because the ReleaseSafe twin below builds its own zssl at a
    // different optimize mode and the archive has to match.
    const openssl_dependency = b.dependency("openssl", .{
        .target = target,
        .optimize = optimize,
    });
    const libcrypto = openssl_dependency.artifact("crypto");
    guardNativeLibc(b, target, libcrypto);
    // Zig's C sanitizers off for the vendored C, in every mode — #283, and
    // not a preference. `sanitize_c` defaults to `.full` in Debug and
    // `.trap` in ReleaseSafe, and only the `.full` arm passes
    // `-fno-sanitize=function` (Zig's src/Compilation.zig), whose comment
    // there calls the pattern it flags "very common, and well-defined" and
    // whose handler `lib/zig/ubsan_rt.zig` leaves commented out for the same
    // reason. So the one check Zig deliberately disables is armed *only* in
    // the mode release.yml ships, as a `ud1` trap: 17242 of them in the
    // archive, 3499 of those the function check, and the first one a `tls`
    // listener reaches is `OPENSSL_sk_pop_free` calling its `free_func`
    // through a cast pointer — the idiom the check exists to flag and
    // OpenSSL has always used. v0.6.0 SIGILLs there at key load, before
    // serving anything, on every target it ships.
    //
    // `.off` rather than `.full`, and rather than dropping the one check:
    // libcrypto is built without UBSan everywhere else (0.5.1 shipped
    // nixpkgs' gcc-built one), the other 13743 traps are a crash surface on
    // attacker-reachable paths rather than a diagnostic anyone acts on, and
    // one setting for every mode is what stops the shipped artifact from
    // differing from the tested one again — which is what this bug *was*,
    // not a detail of it. Costs no Zig safety: the package gives this module
    // no root source file, so it is C and nothing else. `smoke-release`
    // below is the gate for the class.
    libcrypto.root_module.sanitize_c = .off;
    const openssl_fast_dependency = b.dependency("openssl", .{
        .target = target,
        .optimize = std.lang.Optimize.safe,
    });
    const libcrypto_fast = openssl_fast_dependency.artifact("crypto");
    // Same reason, and this is the archive that matters most: the twin
    // linking it is the one built the way the release is.
    libcrypto_fast.root_module.sanitize_c = .off;

    // The alias copies that used to live here are gone with the openssl
    // package's crypto/ssl split: its `crypto` artifact emits
    // `libcrypto.a` under that name, so a `-lcrypto` resolves without a
    // renamed copy and a search path pointed at it.
    const zssl_dependency = b.dependency("zssl", .{
        .target = target,
        .optimize = optimize,
    });
    const zssl_module = zssl_dependency.module("zssl");
    zssl_module.linkLibrary(libcrypto);

    const zoxy_module = b.addModule("zoxy", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "xev", .module = xev_module },
            .{ .name = "hparse", .module = hparse_module },
            .{ .name = "h2", .module = h2_module },
            .{ .name = "h3", .module = h3_module },
            .{ .name = "zssl", .module = zssl_module },
        },
    });
    linkLibcrypto(zoxy_module, libcrypto);
    if (zev_module) |module| zoxy_module.addImport("zev", module);
    // `src/io/XevIo.zig` reads the backend choice from here.
    zoxy_module.addOptions("io_options", io_options);
    // The stock binary's JSON front-end (#417): the config file's DTOs,
    // their translation into options, the schema emitter and validator.
    // Created rather than added, so a package depending on zoxy cannot
    // import it — a custom build is configured in code.
    const json_module = jsonModule(b, zoxy_module, target, optimize);

    const exe = b.addExecutable(.{
        .name = "zoxy",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zoxy", .module = zoxy_module },
                .{ .name = "zoxy_json", .module = json_module },
            },
        }),
        // A release binary is handed to strangers, so it needs nothing on
        // the box it lands on. Without this the musl target still asks
        // for a musl loader, which stock Linux does not have — the
        // artifact links correctly and then refuses to start, which is
        // exactly what the 0.2.0 tag produced.
        .linkage = if (static_link) .static else null,
    });
    // src/main.zig reads its version from this module (also added to the
    // ReleaseSafe `release_zoxy` below, the other build of that same source).
    exe.root_module.addOptions("build_options", build_options);
    b.installArtifact(exe);

    const run_command = b.addRunArtifact(exe);
    run_command.step.dependOn(b.getInstallStep());
    run_command.addPassthruArgs();
    const run_step = b.step("run", "Run zoxy");
    run_step.dependOn(&run_command.step);

    // The four test gates of DESIGN.md §9 exist as steps from the first
    // commit; a step whose harness has not landed yet is inert and says so
    // in its description. A feature without its gate is not done.
    const lint_exe = b.addExecutable(.{
        .name = "zoxy-lint",
        .root_module = b.createModule(.{
            .root_source_file = b.path("scripts/lint.zig"),
            .target = b.graph.host,
            // ReleaseSafe whatever -Doptimize says: the lint walks every
            // byte of src/ several times, and Zig 0.17's self-hosted Debug
            // backend runs that walk in 109 s against 1.6 s here (6.4 s
            // even as LLVM Debug), which made it the slowest gate in `ci`.
            // Safe rather than Fast because its asserts are the point.
            .optimize = .safe,
        }),
    });

    // The `coverage` step's sim gap report (§9). Built for the host and
    // ReleaseSafe for the lint's reason: it scans every line of src/ and
    // megabytes of kcov XML, and its asserts are the point.
    const sim_gap_exe = b.addExecutable(.{
        .name = "zoxy-sim-gap",
        .root_module = b.createModule(.{
            .root_source_file = b.path("scripts/sim_gap.zig"),
            .target = b.graph.host,
            .optimize = .safe,
        }),
    });

    const module_tests = b.addRunArtifact(b.addTest(.{ .root_module = zoxy_module }));
    const json_tests = b.addRunArtifact(b.addTest(.{ .root_module = json_module }));
    const exe_tests = b.addRunArtifact(b.addTest(.{ .root_module = exe.root_module }));
    const lint_tests = b.addRunArtifact(b.addTest(.{ .root_module = lint_exe.root_module }));
    const sim_gap_tests = b.addRunArtifact(b.addTest(.{ .root_module = sim_gap_exe.root_module }));
    const test_step = b.step("test", "Run unit tests (--fuzz adds the fuzz gate)");
    test_step.dependOn(&module_tests.step);
    test_step.dependOn(&json_tests.step);
    test_step.dependOn(&exe_tests.step);
    test_step.dependOn(&lint_tests.step);
    test_step.dependOn(&sim_gap_tests.step);

    // The fixed libcrypto heap (§4, §5): its own step, and the one TLS
    // test that cannot ride the main test binary. The allocation hooks
    // must be installed before libcrypto's *first* allocation, which only
    // a fresh process whose first libcrypto touch is the install can
    // promise — the test binary loads credentials long before it. Every
    // other TLS test runs under `zig build test`.
    const tls_heap_proof_module = b.createModule(.{
        .root_source_file = b.path("src/tls_heap_proof.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zssl", .module = zssl_module },
        },
    });
    linkLibcrypto(tls_heap_proof_module, libcrypto);
    const tls_heap_proof_tests = b.addRunArtifact(b.addTest(.{
        .root_module = tls_heap_proof_module,
    }));
    const tls_heap_proof_step = b.step(
        "tls-heap-proof",
        "Prove a TLS handshake runs on the fixed libcrypto heap (§4)",
    );
    tls_heap_proof_step.dependOn(&tls_heap_proof_tests.step);

    const sim_exe = b.addExecutable(.{
        .name = "zoxy-sim",
        .root_module = b.createModule(.{
            .root_source_file = b.path("sim/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zoxy", .module = zoxy_module },
            },
        }),
    });
    const sim_run = b.addRunArtifact(sim_exe);
    sim_run.addPassthruArgs();
    const sim_step = b.step("sim", "Deterministic simulation: -- [seed] [iterations] | fuzz");
    sim_step.dependOn(&sim_run.step);

    // §5 config schema: a standalone tool renders the JSON Schema derived
    // from the config definitions (constants + the source enums), and
    // `zig build schema` installs it as zig-out/config.schema.json for the
    // release workflow to ship as an asset. Deliberately not wired into
    // `ci`: the emitter's own tests run under `test`; the file itself is a
    // release-only artifact, so nothing here needs to gate every change.
    const schema_exe = b.addExecutable(.{
        .name = "zoxy-schema",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/schema.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zoxy_json", .module = json_module },
            },
        }),
    });
    const schema_run = b.addRunArtifact(schema_exe);
    const schema_output = schema_run.captureStdOut(.{ .basename = "config.schema.json" });
    const schema_install = b.addInstallFile(schema_output, "config.schema.json");
    const schema_step = b.step("schema", "Emit the config JSON Schema to zig-out/config.schema.json");
    schema_step.dependOn(&schema_install.step);

    // §9 Tier 0.5: the live gate — the shipped binary, on a real kernel,
    // against a real origin, on every change. It drives the *default*
    // build (the one `zig build` installs) rather than the ReleaseSafe
    // one the bench uses: its verdicts are correctness equalities on real
    // output, so what a Debug build's extra checks add is worth more here
    // than the shipped binary's code generation, which Tier 1 is the gate
    // for. That reasoning holds for what this leg *tests* and did not
    // survive #283 as a reason to test only this one — the shipped build
    // has failure modes a Debug build cannot reproduce, so `smoke-release`
    // below runs the same harness against the ReleaseSafe twin. The origin
    // and the load generator both live inside the harness (smoke/), so the
    // step needs nothing from the dev shell.
    const smoke_exe = b.addExecutable(.{
        .name = "zoxy-smoke",
        .root_module = b.createModule(.{
            .root_source_file = b.path("smoke/main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    // The TLS fixture, handed in rather than embedded: `@embedFile` cannot
    // escape its module root and the harness is its own module — the
    // shape `jsonModule`'s `example_config` import has too. It stays a
    // *config* input — the harness writes both files into its work
    // directory and points the proxy at them, exactly as an operator
    // would — so nothing here links zssl or libcrypto (§4, §9).
    // The HTTP/2 leg reads the binary's field sections with the `h2`
    // package's HPACK decoder — the harness judging what was sent, not a
    // second implementation of the codec. The confinement the lint keeps
    // is the server's own source tree; this is its test client.
    smoke_exe.root_module.addImport("h2", h2_module);
    smoke_exe.root_module.addAnonymousImport("tls_cert_pem", .{
        .root_source_file = b.path("src/tls/testdata/cert.pem"),
    });
    smoke_exe.root_module.addAnonymousImport("tls_key_pem", .{
        .root_source_file = b.path("src/tls/testdata/key.pem"),
    });
    // #297: a second certificate on the terminating listener, chosen by
    // the server name, and the CA a client verifies that choice against.
    smoke_exe.root_module.addAnonymousImport("tls_sni_cert_pem", .{
        .root_source_file = b.path("src/tls/testdata/origin-cert.pem"),
    });
    smoke_exe.root_module.addAnonymousImport("tls_sni_key_pem", .{
        .root_source_file = b.path("src/tls/testdata/origin-key.pem"),
    });
    smoke_exe.root_module.addAnonymousImport("tls_sni_ca_pem", .{
        .root_source_file = b.path("src/tls/testdata/origin-ca.pem"),
    });
    // #411: an RSA certificate in the same set, chosen for its own name.
    smoke_exe.root_module.addAnonymousImport("tls_rsa_cert_pem", .{
        .root_source_file = b.path("src/tls/testdata/rsa2048-cert.pem"),
    });
    smoke_exe.root_module.addAnonymousImport("tls_rsa_key_pem", .{
        .root_source_file = b.path("src/tls/testdata/rsa2048-key.pem"),
    });
    // The HTTP/3 leg's client (#449): zoxy's own test client over the real
    // io_uring backend, a process of its own, so the harness above still
    // links nothing of zssl or libcrypto — it spawns this as it spawns the
    // proxy, and judges the line it prints.
    const h3_probe_exe = b.addExecutable(.{
        .name = "zoxy-smoke-h3",
        .root_module = b.createModule(.{
            .root_source_file = b.path("smoke/h3_probe.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zoxy", .module = zoxy_module },
            },
        }),
    });
    const smoke_run = b.addRunArtifact(smoke_exe);
    smoke_run.addArg("--zoxy");
    smoke_run.addArtifactArg(exe);
    smoke_run.addArg("--h3-probe");
    smoke_run.addArtifactArg(h3_probe_exe);
    smoke_run.addPassthruArgs();
    const smoke_step = b.step("smoke", "Tier-0.5 live gate: the real binary against a live origin");
    smoke_step.dependOn(&smoke_run.step);

    // The zoxy under test is ReleaseSafe — matching the shipped binary
    // (release.yml) — whatever -Doptimize says for the default install.
    // ReleaseSafe still selects the LLVM backend (Zig 0.17's default for
    // every release mode, not just ReleaseFast), so hparse's SIMD paths
    // are emitted; only a Debug/self-hosted zoxy scalarizes them and
    // would benchmark the wrong code. hparse_fast_dependency keeps its
    // name (distinguishing it from the module-tests' Debug hparse) even
    // though it's no longer the *fastest* build mode.
    const hparse_fast_dependency = b.dependency("hparse", .{
        .target = target,
        .optimize = std.lang.Optimize.safe,
    });
    const h2_fast_dependency = b.dependency("h2", .{
        .target = target,
        .optimize = std.lang.Optimize.safe,
        .assertions = true,
    });
    const h3_fast_dependency = b.dependency("h3", .{
        .target = target,
        .optimize = std.lang.Optimize.safe,
        .assertions = true,
    });
    const zssl_fast_dependency = b.dependency("zssl", .{
        .target = target,
        .optimize = std.lang.Optimize.safe,
    });
    zssl_fast_dependency.module("zssl").linkLibrary(libcrypto_fast);
    const zoxy_fast_module = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .safe,
        .imports = &.{
            .{ .name = "xev", .module = xev_module },
            .{ .name = "hparse", .module = hparse_fast_dependency.module("hparse") },
            .{ .name = "h2", .module = h2_fast_dependency.module("h2") },
            .{ .name = "h3", .module = h3_fast_dependency.module("h3") },
            .{ .name = "zssl", .module = zssl_fast_dependency.module("zssl") },
        },
    });
    if (zev_fast_module) |module| zoxy_fast_module.addImport("zev", module);
    linkLibcrypto(zoxy_fast_module, libcrypto_fast);
    // The ReleaseSafe twin of the library module needs the same backend
    // choice: it is the same `src/root.zig`, so `XevIo` asks it the same
    // question.
    zoxy_fast_module.addOptions("io_options", io_options);
    const release_zoxy = b.addExecutable(.{
        .name = "zoxy-release",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = .safe,
            .imports = &.{
                .{ .name = "zoxy", .module = zoxy_fast_module },
                .{ .name = "zoxy_json", .module = jsonModule(b, zoxy_fast_module, target, .safe) },
            },
        }),
    });
    release_zoxy.root_module.addOptions("build_options", build_options);

    // The same Tier-0.5 harness against the ReleaseSafe twin: the gate #283
    // needed and did not have. `smoke` above drives the *default* build,
    // which is Debug for every developer and every CI run, and the
    // `sanitize_c` comment on `libcrypto` above is one worked example of
    // what that leaves unwatched — a defect visible only in the mode the
    // artifact is built in, which no amount of *scenario* coverage on the
    // Debug leg could reach. So this leg runs the same requests, TLS
    // included, and what it adds is the build configuration release.yml
    // ships. Cheap: the micro binaries already make `ci` compile the
    // ReleaseSafe libcrypto, so this is a link and a run on top.
    //
    // Ordered after the Debug leg rather than beside it: both harness runs
    // are the same program and it keeps its work directory at a fixed path
    // (`.zig-cache/zoxy-smoke`), so left free to run in parallel they would
    // write each other's config and logs.
    const smoke_release_run = b.addRunArtifact(smoke_exe);
    smoke_release_run.addArg("--zoxy");
    smoke_release_run.addArtifactArg(release_zoxy);
    smoke_release_run.addArg("--h3-probe");
    smoke_release_run.addArtifactArg(h3_probe_exe);
    smoke_release_run.addPassthruArgs();
    smoke_release_run.step.dependOn(&smoke_run.step);
    const smoke_release_step = b.step(
        "smoke-release",
        "Tier-0.5 live gate against the ReleaseSafe twin (the shipped build's configuration)",
    );
    smoke_release_step.dependOn(&smoke_release_run.step);

    // The HTTP/2 conformance gate (#277, DESIGN.md §9, §12): h2spec
    // against the shipped build, over h2c and TLS, its failures held equal
    // to the deviations §12 records. Not in `ci`, which adds no
    // dependency: h2spec is a Go binary, which the dev shell provides and
    // CI's `conformance` job installs from its release, pinned by digest.
    // Same TLS fixture as smoke, and smoke's own origin; nothing here
    // links the proxy.
    const h2spec_exe = b.addExecutable(.{
        .name = "zoxy-h2spec",
        .root_module = b.createModule(.{
            .root_source_file = b.path("smoke/h2spec.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    h2spec_exe.root_module.addAnonymousImport("tls_cert_pem", .{
        .root_source_file = b.path("src/tls/testdata/cert.pem"),
    });
    h2spec_exe.root_module.addAnonymousImport("tls_key_pem", .{
        .root_source_file = b.path("src/tls/testdata/key.pem"),
    });
    const h2spec_run = b.addRunArtifact(h2spec_exe);
    h2spec_run.addArg("--zoxy");
    h2spec_run.addArtifactArg(release_zoxy);
    h2spec_run.addPassthruArgs();
    h2spec_run.has_side_effects = true;
    const h2spec_step = b.step(
        "h2spec",
        "HTTP/2 conformance: h2spec against the ReleaseSafe twin, failures equal to §12's deviations",
    );
    h2spec_step.dependOn(&h2spec_run.step);

    // The HTTP/3 conformance gate (#449, DESIGN.md §9, §12): h3spec 0.1.15
    // against the shipped build, over QUIC, its failures held equal to the
    // deviations §12 records and its pending case to the one it records.
    // Outside `ci`, as h2spec is, and in CI's `conformance` job beside it:
    // a Haskell binary, run from PATH or from where `--h3spec` points.
    // Same fixture, smoke's own origin.
    const h3spec_exe = b.addExecutable(.{
        .name = "zoxy-h3spec",
        .root_module = b.createModule(.{
            .root_source_file = b.path("smoke/h3spec.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    h3spec_exe.root_module.addAnonymousImport("tls_cert_pem", .{
        .root_source_file = b.path("src/tls/testdata/cert.pem"),
    });
    h3spec_exe.root_module.addAnonymousImport("tls_key_pem", .{
        .root_source_file = b.path("src/tls/testdata/key.pem"),
    });
    const h3spec_run = b.addRunArtifact(h3spec_exe);
    h3spec_run.addArg("--zoxy");
    h3spec_run.addArtifactArg(release_zoxy);
    h3spec_run.addPassthruArgs();
    h3spec_run.has_side_effects = true;
    const h3spec_step = b.step(
        "h3spec",
        "HTTP/3 conformance: h3spec 0.1.15 against the ReleaseSafe twin, failures equal to §12's deviations",
    );
    h3spec_step.dependOn(&h3spec_run.step);

    // §9 Tier 1 and the Tier-0 profile: the two harnesses that drive zrk.
    // Registered whatever `-Dbench` says, so `zig build -l` lists them
    // either way; see `addLoadGenerator` for what the option gates.
    const load_generator = addLoadGenerator(b, target, release_zoxy);
    const bench_step = b.step(
        "bench",
        "Tier-1 loopback bands: -- [--rate N] [--seconds N] [--origin host:port]",
    );
    bench_step.dependOn(load_generator.bench_run);
    const profile_step = b.step(
        "profile",
        "Pinned perf + flamegraph of zoxy under load (Linux; needs the dev shell)",
    );
    profile_step.dependOn(load_generator.profile_run);

    // §9 Tier 0: micro binaries for manual poop A/B; installed, never run
    // in CI (counter deltas on shared runners are noise). They reuse the
    // ReleaseSafe `zoxy_fast_module` defined above so what gets measured
    // (SIMD parser included) matches the shipped binary, checks and all.
    const micro_step = b.step("bench-micro", "Build Tier-0 micro binaries for poop A/B");
    for ([_][]const u8{ "pool_acquire_release", "relay_chunking", "l7_head_pipeline", "conn_touch_scaling" }) |micro_name| {
        const micro_exe = b.addExecutable(.{
            .name = b.fmt("zoxy-bench-{s}", .{micro_name}),
            .root_module = b.createModule(.{
                .root_source_file = b.path(b.fmt("bench/micro/{s}.zig", .{micro_name})),
                .target = target,
                .optimize = .safe,
                .imports = &.{
                    .{ .name = "zoxy", .module = zoxy_fast_module },
                },
            }),
        });
        micro_step.dependOn(&b.addInstallArtifact(micro_exe, .{}).step);
    }

    const lint_run = b.addRunArtifact(lint_exe);
    lint_run.addDirectoryArg(b.path("src"));
    const lint_step = b.step("lint", "Mechanical TIGER_STYLE rules over src/: import boundaries, loop bounds, function length");
    lint_step.dependOn(&lint_run.step);

    // The per-change gates. The Tier-1 `bench` step is deliberately
    // excluded (DESIGN.md §9): its verdict is a band comparison across
    // runs, run at merge against a real origin, not a blind shared-runner
    // pass. Tier 0.5 is not excluded on those grounds and belongs here
    // for the opposite reason — its verdicts are equalities on real
    // output, which a shared runner cannot move, and it is the only gate
    // in this list that runs the binary at all.
    const ci_step = b.step("ci", "Per-change gates: test + lint + sim + smoke (bench runs at merge)");
    ci_step.dependOn(test_step);
    // A separate binary, but not a separate decision: the zero-allocation
    // promise (§5) is unbacked with a C library underneath unless this
    // passes, so it gates every change like the rest.
    ci_step.dependOn(tls_heap_proof_step);
    ci_step.dependOn(lint_step);
    ci_step.dependOn(sim_step);
    // Every platform. On its first CI run the gate found that the macOS
    // leg answered *nothing* to its first L7 request — accepted, then
    // closed with no response and no diagnostic (#184). The cause was
    // `nowWallNs` reading CLOCK_REALTIME through the Linux-kernel ABI on a
    // libc-linked build, so a garbage timespec tripped an assert on the
    // first logged request; the read now goes through `posix.system` like
    // every other syscall here. This unconditional line is that fix's
    // acceptance test — kqueue's failure modes only surface at runtime.
    ci_step.dependOn(smoke_step);
    // And once more against the configuration that ships. This list ran
    // green on the change that gave zoxy a Zig-built libcrypto (#279) and
    // on every change after it, while the release those changes produced
    // had no working TLS at all (#283) — because every gate above builds
    // at `-Doptimize`'s default and the artifact does not.
    ci_step.dependOn(smoke_release_step);
    // Compile — never run — every measurement binary. Their verdicts are
    // human-read A/Bs and profiles, so running them here would buy nothing
    // and cost minutes; but they call the same internal APIs the proxy
    // does, and nothing else in the gate does. Left ungated,
    // `l7_head_pipeline` silently stopped compiling when
    // `renderRequestHead` grew two parameters and stayed broken across four
    // merged slices — discovered only when someone next reached for it,
    // which is the worst time to find out a measurement tool is dead. A
    // build is enough to catch that, and it is the cheapest thing that is.
    ci_step.dependOn(micro_step);
    ci_step.dependOn(load_generator.bench_exe);
    ci_step.dependOn(load_generator.profile_harness);
    // The h2spec and h3spec harnesses, on the same terms: run by CI's
    // `conformance` job, compiled here.
    ci_step.dependOn(&h2spec_exe.step);
    ci_step.dependOn(&h3spec_exe.step);
    // And the sim gap report's, which only `coverage` runs, on Linux:
    // compiled here so a Mac-only change cannot break it unseen.
    ci_step.dependOn(&sim_gap_exe.step);

    // Line coverage via kcov (Linux-only, in the dev shell): the unit-test
    // binary plus a simulator sweep, merged — the simulator reaches error
    // paths and race interleavings unit tests cannot.
    //
    // Gotcha: kcov 43 cannot read the DWARF line tables the self-hosted
    // x86_64 Debug backend emits (0 lines found), so both binaries are built
    // through the LLVM backend (use_llvm = true). The build graph wires the
    // module imports (xev, example_config) that a hand-rolled `zig test`
    // could not resolve.
    const cov_tests = b.addTest(.{
        .name = "coverage-tests",
        .root_module = zoxy_module,
        .use_llvm = true,
    });
    const cov_json_tests = b.addTest(.{
        .name = "coverage-json-tests",
        .root_module = json_module,
        .use_llvm = true,
    });
    const cov_sim = b.addExecutable(.{
        .name = "coverage-sim",
        .use_llvm = true,
        .root_module = b.createModule(.{
            .root_source_file = b.path("sim/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "zoxy", .module = zoxy_module },
            },
        }),
    });

    // Absolute src root: kcov filters recorded files by this prefix, and the
    // cobertura patch below rewrites it back to the repo-relative "src".
    // Resolved by the Run step at make time rather than here: configure
    // sees the build root only as the cwd, and an absolute path baked into
    // the cached configuration would go stale the moment the checkout moved.
    const src_root = b.path("src");
    const include_arg: std.Build.Step.Run.PathArgOptions = .{
        .prefix = "--include-path=",
        .make_absolute = true,
    };

    const kcov_tests = b.addSystemCommand(&.{"kcov"});
    kcov_tests.addDirectoryArg2(src_root, include_arg);
    const tests_cov = kcov_tests.addOutputDirectoryArg("cov-tests");
    kcov_tests.addArtifactArg(cov_tests);

    const kcov_json_tests = b.addSystemCommand(&.{"kcov"});
    kcov_json_tests.addDirectoryArg2(src_root, include_arg);
    const json_tests_cov = kcov_json_tests.addOutputDirectoryArg("cov-json-tests");
    kcov_json_tests.addArtifactArg(cov_json_tests);

    // No arguments: the sweep `zig build sim` runs, census included, so
    // the lines it reports are the reach `ci` gates on. kcov drops each
    // breakpoint at its first hit, so a seed past the first few costs
    // little more than it does uninstrumented, and a shorter sweep would
    // save seconds while reporting less reach than `ci` actually has.
    const kcov_sim = b.addSystemCommand(&.{"kcov"});
    kcov_sim.addDirectoryArg2(src_root, include_arg);
    const sim_cov = kcov_sim.addOutputDirectoryArg("cov-sim");
    kcov_sim.addArtifactArg(cov_sim);

    const kcov_merge = b.addSystemCommand(&.{ "kcov", "--merge" });
    const merged_cov = kcov_merge.addOutputDirectoryArg("cov-merged");
    kcov_merge.addDirectoryArg(tests_cov);
    kcov_merge.addDirectoryArg(json_tests_cov);
    kcov_merge.addDirectoryArg(sim_cov);

    // kcov writes an absolute <source> root; Coveralls resolves each file by
    // joining source + filename before fetching from GitHub, so the root must
    // be repo-relative or every file reads "source not available".
    const patch_cov = b.addSystemCommand(&.{ "sed", "-i" });
    // kcov appends a trailing slash to the source root; `/*` absorbs it.
    patch_cov.addDirectoryArg2(src_root, .{
        .prefix = "s|<source>",
        .suffix = "/*</source>|<source>src</source>|",
        .make_absolute = true,
    });
    patch_cov.addFileArg(merged_cov.path(b, "kcov-merged/cobertura.xml"));

    const install_cov = b.addInstallDirectory(.{
        .source_dir = merged_cov,
        .install_dir = .{ .custom = "coverage" },
        .install_subdir = "",
    });
    install_cov.step.dependOn(&patch_cov.step);

    // The sweep's own report beside the merged one, and the gap between
    // them (§9). The merged report reads a line one unit test runs as
    // covered whichever binary ran it, so only the two apart say what the
    // sweep reaches. The install skips kcov's per-binary symlink; the
    // index links the hashed directory it keeps.
    const install_sim_cov = b.addInstallDirectory(.{
        .source_dir = sim_cov,
        .install_dir = .{ .custom = "coverage" },
        .install_subdir = "sim",
    });
    const sim_gap_run = b.addRunArtifact(sim_gap_exe);
    sim_gap_run.addDirectoryArg(src_root);
    sim_gap_run.addFileArg(sim_cov.path(b, "coverage-sim/cobertura.xml"));
    sim_gap_run.addFileArg(tests_cov.path(b, "coverage-tests/cobertura.xml"));
    sim_gap_run.addFileArg(json_tests_cov.path(b, "coverage-json-tests/cobertura.xml"));
    const sim_gap_report = sim_gap_run.captureStdOut(.{ .basename = "sim-gap.txt" });
    const install_sim_gap = b.addInstallFile(sim_gap_report, "coverage/sim-gap.txt");

    const cov_step = b.step(
        "coverage",
        "Line coverage via kcov (Linux): unit tests + sim, merged to zig-out/coverage; " ++
            "the sim alone in coverage/sim, what only the tests reach in coverage/sim-gap.txt",
    );
    cov_step.dependOn(&install_cov.step);
    cov_step.dependOn(&install_sim_cov.step);
    cov_step.dependOn(&install_sim_gap.step);
}

/// Which build this binary is, beyond its release version.
///
/// A release binary's version already names one commit — the tag points at
/// exactly one — so this is empty there and `zoxy --version` stays the bare
/// `zoxy 0.0.7`. What it exists for is every *other* build: one made from
/// `main` five commits later reports the same version string as the release
/// unless something says otherwise, which turns a bug report's "0.0.7" into
/// a claim that is not true. `git describe` answers exactly that question —
/// `0.0.7-5-gabc1234`, and `-dirty` when the tree carries uncommitted
/// changes, which is otherwise unanswerable from a binary.
///
/// `-Dbuild-id=...` overrides, for a builder that has the answer but no
/// `.git` — a source tarball, or a CI checkout too shallow to describe.
/// Absent both, empty: an unknown build says nothing rather than guessing.
///
/// This is the one place the build shells out *unconditionally*. The
/// `coverage` step runs `kcov` and `sed`, but through `addSystemCommand`,
/// so those fire only when that step is asked for; this runs during
/// `build()` itself and so on every `zig build`, `test`, `sim` and `ci`.
/// That is a `git` invocation's worth of cost per invocation, and it makes
/// the *identifier* non-hermetic — deliberately, because a local build
/// that cannot say what it is is the problem being solved. Nothing about
/// the produced code depends on it, and a failure is not one: no git, no
/// repository, or a killed process all land in the `catch` below and
/// report nothing rather than breaking the build.
fn resolveBuildId(b: *std.Build) []const u8 {
    if (b.option([]const u8, "build-id", "Build identifier, e.g. git describe output")) |given| {
        return given;
    }
    // A dependency builds no zoxy binary of its own (#417), and its
    // package directory has no `.git` to describe — while the shell-out
    // would still poison the dependent's configuration cache on every
    // `zig build` it runs.
    if (!b.isRoot()) return "";
    // Zig's configuration cache keys on the command line, not on what a
    // spawned program answers, and `runAllowFail` does not poison it the
    // way `findProgram` does. Left pure, a build after a commit — or after
    // the tree went clean — would replay the old description. Only this
    // branch pays: `-Dbuild-id`, which release.yml passes, keeps the cache.
    b.graph.poisonCache();
    // `runAllowFail` reports a non-zero exit as an error and only then
    // writes `exit_code`, so the catch is the whole failure path — reading
    // the code on success would read whatever the variable held. It is
    // initialized anyway rather than left `undefined`, because a future
    // reader tempted to check it should find a number rather than garbage.
    var exit_code: u8 = 0;
    const described = b.runAllowFail(
        &.{ "git", "describe", "--tags", "--always", "--dirty" },
        &exit_code,
        .ignore,
    ) catch return "";
    return std.mem.trim(u8, described, " \t\r\n");
}

/// The steps that need zrk: the two load-driving harnesses, which `ci`
/// compiles and `bench` and `profile` run. When zrk is not wired, all four
/// are one shared fail step.
const LoadGenerator = struct {
    bench_exe: *std.Build.Step,
    bench_run: *std.Build.Step,
    profile_harness: *std.Build.Step,
    profile_run: *std.Build.Step,
};

/// zrk and zio are lazy in build.zig.zon, and in Zig 0.17 a lazy
/// dependency is fetched whenever configure *asks* for one — whichever
/// step was requested, since `build()` cannot see which. So laziness
/// alone saves nothing; `-Dbench=false` is what stops the ask. The
/// nightly soak passes it: it runs only `sim`, and before this its shard
/// builds cloned zrk from GitHub every night — one of them failed on a
/// DNS error doing it, and swept nothing.
///
/// The default stays true so a developer's `zig build bench` and CI's
/// `zig build ci` work as they did. Off, the three steps that need zrk
/// fail with a reason rather than quietly doing less: a green `ci` that
/// skipped compiling the harnesses would be claiming more than it checked.
fn addLoadGenerator(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    release_zoxy: *std.Build.Step.Compile,
) LoadGenerator {
    // On by default only where zoxy is the build being run. As a
    // dependent's dependency (#417) its bench steps are unreachable, yet
    // asking for zrk and zio would still make every dependent fetch them.
    const enabled = b.option(
        bool,
        "bench",
        "wire zrk and zio for bench, profile and ci (false: skip fetching them)",
    ) orelse b.isRoot();
    if (enabled) {
        // Both harnesses embed zrk (pinned by hash) as their load
        // generator — that role stays ReleaseFast regardless of what
        // zoxy itself ships as; it isn't the thing under test, it just needs
        // to generate load fast enough not to be the bottleneck.
        const zrk_dependency = b.lazyDependency("zrk", .{
            .target = target,
            .optimize = std.lang.Optimize.fast,
        });
        // zrk embeds its load off a zio (io_uring) runtime rather than the
        // default std.Io.Threaded backend, so the harness must build its own
        // zio.Runtime to drive zrk's runner (bench/run.zig, bench/profile.zig).
        const zio_dependency = b.lazyDependency("zio", .{
            .target = target,
            .optimize = std.lang.Optimize.fast,
        });
        // Both asked for before either is checked, so one configure pass
        // names both and the runner fetches them together. Either null
        // means that fetch is pending: the runner re-runs configure once
        // it lands, so the fail step below is never what gets built.
        if (zrk_dependency != null and zio_dependency != null) {
            const bench_exe = addBenchHarness(b, target, zrk_dependency.?, zio_dependency.?);
            const bench_run = b.addRunArtifact(bench_exe);
            // Drive the ReleaseSafe zoxy, not the default-optimize install
            // artifact — a Debug zoxy scalarizes hparse and benchmarks the wrong
            // binary (§9). bench/run.zig takes it via --zoxy.
            bench_run.addArg("--zoxy");
            bench_run.addArtifactArg(release_zoxy);
            bench_run.addPassthruArgs();

            const profile_harness = addProfileHarness(b, target, zrk_dependency.?, zio_dependency.?);
            const profile_run = b.addRunArtifact(profile_harness);
            profile_run.addArtifactArg(release_zoxy);
            profile_run.addPassthruArgs();
            return .{
                .bench_exe = &bench_exe.step,
                .bench_run = &bench_run.step,
                .profile_harness = &profile_harness.step,
                .profile_run = &profile_run.step,
            };
        }
    }
    const fail = b.addFail("needs -Dbench=true: zrk and zio are not wired into this build");
    return .{
        .bench_exe = &fail.step,
        .bench_run = &fail.step,
        .profile_harness = &fail.step,
        .profile_run = &fail.step,
    };
}

/// §9 Tier 1: the loopback band harness. It drives zrk against the
/// ReleaseSafe zoxy over the wire, and stays ReleaseFast for the same
/// reason zrk and zio do (see `addLoadGenerator`).
fn addBenchHarness(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    zrk_dependency: *std.Build.Dependency,
    zio_dependency: *std.Build.Dependency,
) *std.Build.Step.Compile {
    return b.addExecutable(.{
        .name = "zoxy-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/run.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{
                .{ .name = "zrk", .module = zrk_dependency.module("zrk") },
                .{ .name = "zio", .module = zio_dependency.module("zio") },
            },
        }),
    });
}

/// §9 Tier 0: pinned perf + flamegraph of zoxy under load. The zoxy
/// under test is ReleaseSafe (shipped-binary fidelity); the harness
/// (bench/profile.zig) — which spawns nginx + zoxy, pins zoxy to one
/// core so the PMU and LBR call-graph stay on a single core type,
/// drives zrk load, and folds perf into a flamegraph — stays
/// ReleaseFast, same reasoning as `addBenchHarness`. Linux-only —
/// perf/flamegraph/nginx live in the dev shell. Tooling in Zig, not
/// bash (TIGER_STYLE §Tooling).
fn addProfileHarness(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    zrk_dependency: *std.Build.Dependency,
    zio_dependency: *std.Build.Dependency,
) *std.Build.Step.Compile {
    return b.addExecutable(.{
        .name = "zoxy-profile-harness",
        .root_module = b.createModule(.{
            .root_source_file = b.path("bench/profile.zig"),
            .target = target,
            .optimize = .fast,
            .imports = &.{
                .{ .name = "zrk", .module = zrk_dependency.module("zrk") },
                .{ .name = "zio", .module = zio_dependency.module("zio") },
                // For `constants` alone: the harness sizes the conn-slot
                // limit it writes into zoxy's config against the compiled
                // ceiling. Duplicating that number here would track a
                // *lowered* ceiling loudly (the config is rejected at
                // startup) but a *raised* one silently — a profile aimed at
                // the new maximum would cap below it and say nothing.
                //
                // `src/constants.zig` directly rather than the whole
                // `zoxy` module, which imports zssl. Two reasons, and the
                // second is newer than the first.
                //
                // One: this executable also imports zrk, and the two
                // instantiations differ in optimize mode — ReleaseSafe for
                // the zoxy under test, ReleaseFast for the load generator.
                // Where both sides reach one TLS package, Zig treats that
                // as two modules rooted at one file and refuses to
                // compile:
                //
                //     error: file exists in modules 'zssl' and 'zssl0'
                //     note: files must belong to only one module
                //
                // That reason is live again now that zrk pins the same
                // zssl this file does: one TLS package reached from both
                // sides at two optimize modes is exactly the collision
                // above. It briefly had a second reason — while zrk still
                // linked ztls over the pre-split openssl, the harness
                // would have carried two pins of the same C library — and
                // that is closed, but the first reason alone is enough.
                //
                // Importing a leaf that depends on nothing but `std` keeps
                // both optimize choices, which are deliberate, and takes
                // the whole question out of the link. It only became
                // possible to hit once libcrypto stopped being one
                // system-wide shared object and became a per-configuration
                // artifact (#279).
                .{ .name = "zoxy_constants", .module = b.createModule(.{
                    .root_source_file = b.path("src/constants.zig"),
                    .target = target,
                    .optimize = .fast,
                }) },
            },
        }),
    });
}

/// zssl's C surface: the protocol layer is Zig, the primitives are
/// libcrypto's (DESIGN.md §4's crypto-primitives exception). Every module
/// that reaches `src/tls/` needs the archive, so it is linked in one
/// place rather than repeated per module. The search path that used to
/// travel with it is gone: the openssl package's `crypto` artifact emits
/// `libcrypto.a` under that name.
///
/// Statically, always, and built for the target rather than found on the
/// build machine. This used to be `linkSystemLibrary("crypto")` with
/// pkg-config deciding which libcrypto that meant, which cost twice over.
/// A *release* binary handed to strangers must not want a musl-ABI
/// `libcrypto.so.3` at runtime — that shipped unnoticed the moment TLS
/// termination (#125) gave zoxy a C dependency. And pkg-config answers only
/// for the host, so every other target failed to link, which is why
/// release.yml builds natively on one runner per target and why
/// x86_64-macos has been absent since 0.2.0.
fn linkLibcrypto(module: *std.Build.Module, lib: *std.Build.Step.Compile) void {
    module.link_libc = true;
    module.linkLibrary(lib);
}

/// Set from `-Dstatic` in `build`, read where the executable is declared.
/// A file global because that is the only other place it is needed and a
/// parameter would have to travel through code that does not care.
///
/// This no longer decides anything about libcrypto. It used to matter that
/// `-Dstatic` and pkg-config agreed, because pkg-config was the only lever
/// that reached **ztls's** own `linkSystemLibrary("crypto")` inside a
/// pinned dependency. `linkLibcrypto` now hands both halves the same
/// Zig-built archive, so libcrypto is static on every build and
/// `PKG_CONFIG_PATH` reaches nothing.
var static_link: bool = false;

/// The `-Dio-backend` choice. `default` is what the platform picks
/// (io_uring on Linux, kqueue on macOS); `epoll` overrides it to the
/// readiness model on Linux — see the option's own comment for why that
/// is worth being able to ask for.
/// `zev` runs the data path on zev (src/io/ZevIo.zig) instead of libxev:
/// io_uring on Linux, kqueue on macOS — the A/B the report's first step
/// measures.
const IoBackend = enum { default, epoll, zev };

/// zev's module when the build asked for that backend, fetched lazily.
fn zevModule(
    b: *std.Build,
    io_backend: IoBackend,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) ?*std.Build.Module {
    if (io_backend != .zev) return null;
    const dependency = b.lazyDependency("zev", .{ .target = target, .optimize = optimize }) orelse return null;
    return dependency.module("zev");
}

/// The JSON front-end module over one build of the library (#417). One
/// per library build, because the ReleaseSafe twin's front-end must reach
/// the ReleaseSafe library rather than the default one. The shipped
/// example config is embedded so the front-end's tests and the fuzz
/// corpus stay in sync with the file users actually copy.
fn jsonModule(
    b: *std.Build,
    zoxy_module: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.lang.Optimize,
) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path("src/json/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "zoxy", .module = zoxy_module },
        },
    });
    // Lazy, which is what lets a dependent's build carry this call: the
    // package ships no `config/`, and only this module's tests read it.
    module.addAnonymousImport("example_config", .{
        .root_source_file = b.path("config/example.json"),
    });
    return module;
}
