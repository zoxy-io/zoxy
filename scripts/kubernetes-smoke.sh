#!/usr/bin/env bash
#
# Run examples/kubernetes on a kind cluster, as its README says to, and hold
# it to what the manual promises (#537). With requests running throughout:
#
#   1. under the runtime's default seccomp profile `--check` is refused, so
#      the profile in node/ is what makes the rest possible;
#   2. zoxy serves, and balances over every origin pod;
#   3. the origins roll, and zoxy follows them by DNS;
#   4. zoxy rolls;
#   5. a config zoxy refuses never takes over, and the pod says why.
#
# No request may fail, at any step.
#
# The cluster is this script's own, created and deleted here. Needs docker,
# kind, kubectl and jq.
#
# Usage: kubernetes-smoke.sh <image>
#   <image> is in the local Docker daemon, as `name:tag`, the tag not
#   `latest` (Kubernetes always pulls that one).
set -euo pipefail

readonly image="${1:?usage: kubernetes-smoke.sh <image>}"
readonly root="$(cd "$(dirname "$0")/.." && pwd)"
readonly cluster="zoxy-smoke"
readonly ns="zoxy-example"
# The client runs the image the origin does, so nothing else is pulled.
readonly client_image="$(sed -n 's/^ *image: \(.*agnhost.*\)$/\1/p' "$root/examples/kubernetes/origin/origin.yaml")"

work="$(mktemp -d)"
export KUBECONFIG="$work/kubeconfig"

cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then diagnose || true; fi
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

diagnose() {
    echo "--- pods"
    kubectl get pods -A -o wide
    echo "--- events in $ns"
    kubectl -n "$ns" get events --sort-by=.lastTimestamp | tail -40
    for pod in $(kubectl -n "$ns" get pods -o name -l app.kubernetes.io/name=zoxy); do
        echo "--- $pod"
        kubectl -n "$ns" logs "$pod" --tail=40 2>&1 | grep -v '"status":200' || true
        kubectl -n "$ns" logs "$pod" --previous --tail=40 2>/dev/null || true
    done
    echo "--- client"
    kubectl -n "$ns" logs client --tail=40
}

say() { echo "== $*"; }
fail() { echo "::error::$*"; exit 1; }

# A request's verdicts so far: "<total> <failed>".
tally() { kubectl -n "$ns" exec client -- cat /tmp/tally; }

# No request has failed, and some were made since the last call: a client
# that stopped would otherwise pass every step.
last_total=0
expect_no_failures() {
    local total failed
    sleep 2
    read -r total failed <<< "$(tally)"
    [ "$failed" -eq 0 ] || fail "$1: $failed of $total requests failed"
    [ "$total" -gt "$last_total" ] || fail "$1: the client made no request"
    echo "   $((total - last_total)) requests, none failed"
    last_total=$total
}

pods() { kubectl -n "$ns" get pods -l "app.kubernetes.io/name=$1" -o name; }

# Roll a Deployment and wait until every pod it had is gone, not only
# replaced: the pods that are leaving are the ones that can drop requests.
roll() {
    local before
    before=$(pods "$1")
    kubectl -n "$ns" rollout restart "deployment/$1" >/dev/null
    kubectl -n "$ns" rollout status "deployment/$1" --timeout=300s >/dev/null
    # shellcheck disable=SC2086 # one argument per pod
    kubectl -n "$ns" wait --for=delete $before --timeout=180s >/dev/null
}

# The stock manifests, with the image under test in place of a release.
cp -r "$root/examples/kubernetes" "$work/manifests"
sed -i -e "s|newTag: .*|newTag: \"${image##*:}\"|" "$work/manifests/proxy/kustomization.yaml"
sed -i -e "/newTag:/i\\    newName: ${image%:*}" "$work/manifests/proxy/kustomization.yaml"

say "cluster"
kind create cluster --name "$cluster" ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --wait 180s
kind load docker-image "$image" --name "$cluster"
kubectl get nodes -o custom-columns='VERSION:.status.nodeInfo.kubeletVersion,KERNEL:.status.nodeInfo.kernelVersion,RUNTIME:.status.nodeInfo.containerRuntimeVersion,ARCH:.status.nodeInfo.architecture'

say "the profile, on every node"
kubectl apply -k "$work/manifests/node"
kubectl -n zoxy-node rollout status daemonset/zoxy-seccomp --timeout=180s

say "zoxy and an origin"
kubectl apply -k "$work/manifests/proxy"
kubectl apply -k "$work/manifests/origin"
kubectl -n "$ns" rollout status deployment/origin --timeout=180s
kubectl -n "$ns" rollout status deployment/zoxy --timeout=300s

say "1. the runtime's default profile refuses the ring"
# The running pod's own spec, with only the profile changed.
kubectl -n "$ns" get deployment zoxy -o json | jq '{
    apiVersion: "v1", kind: "Pod", metadata: { name: "default-profile" },
    spec: (.spec.template.spec
        | .restartPolicy = "Never"
        | .securityContext.seccompProfile = { type: "RuntimeDefault" }
        | .containers[0].args = ["--check", "/etc/zoxy/config.json"]
        | .containers[0] |= del(.lifecycle, .readinessProbe, .livenessProbe))
}' | kubectl -n "$ns" apply -f - >/dev/null
kubectl -n "$ns" wait --for=jsonpath='{.status.phase}'=Failed pod/default-profile --timeout=60s >/dev/null
code=$(kubectl -n "$ns" get pod default-profile \
    -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}')
kubectl -n "$ns" logs default-profile > "$work/check.log"
[ "$code" -eq 2 ] || { cat "$work/check.log"; fail "--check under RuntimeDefault exited $code, not 2"; }
grep -q 'cannot build the event loop: PermissionDenied' "$work/check.log" \
    || { cat "$work/check.log"; fail "--check under RuntimeDefault was refused for another reason"; }
kubectl -n "$ns" delete pod default-profile >/dev/null
echo "   --check exits 2 and names io_uring"

say "2. serving"
# A connection per request: what a Service balances, and what a pod that
# stops listening too early refuses.
kubectl -n "$ns" apply -f - >/dev/null <<POD
apiVersion: v1
kind: Pod
metadata: { name: client }
spec:
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: client
      image: $client_image
      command:
        - bash
        - -c
        - |
          total=0 failed=0
          while true; do
            code=\$(curl -s -o /tmp/body -w '%{http_code}' --max-time 10 http://zoxy/hostname)
            total=\$((total + 1))
            if [ "\$code" = 200 ]; then cat /tmp/body >> /tmp/hosts; echo >> /tmp/hosts
            else failed=\$((failed + 1)); echo "\$(date -u +%T) \$code"; fi
            echo "\$total \$failed" > /tmp/next && mv /tmp/next /tmp/tally
            sleep 0.02
          done
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: { drop: ["ALL"] }
POD
kubectl -n "$ns" wait --for=condition=Ready pod/client --timeout=120s >/dev/null
sleep 8
expect_no_failures "serving"
answered=$(kubectl -n "$ns" exec client -- sort -u /tmp/hosts | grep -c .)
[ "$answered" -eq 3 ] || fail "$answered of 3 origin pods answered"
echo "   all 3 origin pods answered"

say "3. the origins roll"
roll origin
expect_no_failures "rolling the origins"
for pod in $(pods zoxy); do
    applied=$(kubectl get --raw "/api/v1/namespaces/$ns/pods/${pod#pod/}:9100/proxy/metrics" \
        | sed -n 's/^zoxy_dns_updates_applied //p')
    [ "${applied:-0}" -ge 1 ] || fail "$pod never followed the origins"
    echo "   $pod took $applied new sets from DNS"
done

say "4. zoxy rolls"
roll zoxy
expect_no_failures "rolling zoxy"

say "5. a config zoxy refuses"
before=$(pods zoxy | sort)
cp -r "$work/manifests/proxy" "$work/manifests/broken"
jq '.listeners[0].http.routes[0].cluster = "nowhere"' "$work/manifests/proxy/config.json" \
    > "$work/manifests/broken/config.json"
kubectl apply -k "$work/manifests/broken" >/dev/null
refused=""
for _ in $(seq 60); do
    refused=$(kubectl -n "$ns" get pods -l app.kubernetes.io/name=zoxy -o json | jq -r '
        [.items[].status.containerStatuses[]? | (.state.terminated, .lastState.terminated)
         | select(. != null and .exitCode == 1) | .message][0] // ""')
    [ -z "$refused" ] || break
    sleep 1
done
grep -q 'invalid config' <<< "$refused" || fail "the refused pod did not say why: '$refused'"
echo "   $(grep 'invalid config' <<< "$refused" | head -1)"
sleep 10
for pod in $before; do
    ready=$(kubectl -n "$ns" get "$pod" -o jsonpath='{.status.containerStatuses[0].ready}')
    [ "$ready" = true ] || fail "$pod stopped serving for a config that was refused"
done
expect_no_failures "a refused config"
kubectl apply -k "$work/manifests/proxy" >/dev/null
kubectl -n "$ns" rollout status deployment/zoxy --timeout=180s >/dev/null
expect_no_failures "going back"

read -r total failed <<< "$(tally)"
echo "kubernetes smoke passed: $total requests, $failed failed"
