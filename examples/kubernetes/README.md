# zoxy on Kubernetes

The stock binary in a Deployment, its config in a ConfigMap, in front of a
headless Service whose pods it follows by DNS. No sidecar, no controller,
and no access to the Kubernetes API.

| Directory | What it holds |
|---|---|
| [`node/`](node) | The seccomp profile zoxy needs, and a DaemonSet that puts it on every node |
| [`origin/`](origin) | A stand-in for your application: three pods behind a headless Service |
| [`proxy/`](proxy) | zoxy: its config, Deployment, Service and disruption budget, and the namespace |

## What it needs

- **Linux 6.1 or newer** on the nodes, with `kernel.io_uring_disabled` at
  `0` where that setting exists.
- **Kubernetes 1.30 or newer**, for `preStop.sleep`.
- **The seccomp profile on the node**, at
  `/var/lib/kubelet/seccomp/zoxy/zoxy-seccomp.json`. The runtime's default
  profile denies io_uring, and zoxy has no other event loop on Linux. The
  kubelet does not distribute profiles; the DaemonSet in [`node/`](node)
  does. It writes to the node, so its namespace is privileged. If you
  would rather not run it, put the file there as you put any other file on
  a node. GKE Autopilot refuses custom profiles.

## Running it

The profile goes first, once per cluster. The example's namespace comes
with the proxy, and zoxy refuses to start until the origin's name
resolves, so its pods restart until the origin is up:

```sh
kubectl apply -k node
kubectl -n zoxy-node rollout status daemonset/zoxy-seccomp
kubectl apply -k proxy
kubectl apply -k origin
kubectl -n zoxy-example rollout status deployment/zoxy
kubectl -n zoxy-example port-forward service/zoxy 8080:80
curl http://127.0.0.1:8080/hostname   # an origin pod's name
```

## What to change

- **The origin.** In [`proxy/config.json`](proxy/config.json), name your own
  headless Service in full, `<service>.<namespace>.svc.cluster.local`: zoxy
  asks for names as written, with no search domains.
- **The config.** Edit `config.json` and apply again. kustomize puts a hash
  of it in the ConfigMap's name, so the Deployment rolls. A config zoxy
  refuses never becomes ready: the old pods keep serving, and
  `kubectl describe pod` shows the reason.
- **The size.** `zoxy --check config.json` prints the memory a config
  reserves. Keep the memory limit above it, with room for socket buffers.
- **The deadlines, together.** `terminationGracePeriodSeconds` must cover the
  `preStop` sleep and `drain_deadline_ms`. Your origin's own `preStop` sleep
  must outlast `refresh_max_ms` and whatever your cluster's DNS caches.
- **More than 64 pods.** zoxy takes at most 64 addresses of one name. Past
  that, name a ClusterIP Service without the `dns` block, and Kubernetes
  balances connections instead.

## Testing it

[`scripts/kubernetes-smoke.sh`](../../scripts/kubernetes-smoke.sh) runs all
of this on a [kind](https://kind.sigs.k8s.io) cluster of its own. With
requests running throughout, it rolls the origin, rolls zoxy and applies a
config zoxy refuses, and fails if any request did. CI runs it on x86_64 and
arm64.
