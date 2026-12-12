# The container image: the static Linux binary and nothing else.
#
# It compiles nothing. The context is a directory holding the binaries
# already built, one per architecture, as release.yml stages the ones it
# has just published:
#
#   amd64/zoxy
#   arm64/zoxy
#
# One architecture, from a source tree:
#
#   zig build -Dtarget=x86_64-linux-musl -Dstatic -Doptimize=safe --prefix out
#   mkdir -p image/amd64 && cp out/bin/zoxy image/amd64/
#   docker build -f Dockerfile -t zoxy image
#
# Docker's and Kubernetes' default seccomp profiles block io_uring, which
# zoxy needs (docs/README.md, "Checking a config without running it"). One
# that allows it is examples/kubernetes/node/zoxy-seccomp.json:
#
#   docker run --security-opt seccomp=zoxy-seccomp.json ...
FROM scratch

# Set by BuildKit to the platform being built.
ARG TARGETARCH

# No CA bundle: a cluster that speaks TLS names its own (`tls.ca`). No
# resolv.conf or hosts file: the container runtime mounts both.
COPY ${TARGETARCH}/zoxy /zoxy

# Numeric, so `runAsNonRoot` can be checked without an /etc/passwd.
USER 65532:65532

ENTRYPOINT ["/zoxy"]
CMD ["/etc/zoxy/config.json"]
