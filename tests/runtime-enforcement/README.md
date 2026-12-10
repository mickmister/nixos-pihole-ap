# Runtime enforcement correction tests

Never run these on the host network. `tools/runtime-enforcement/test-isolated`
refuses the initial network namespace; Python suites additionally demand an empty
namespace. All nft/iptables/TAP/upstream/DNS mutations are disposable.

## CI / Nix path

`build-foundation.yml` executes `checks.x86_64-linux.enforcement-state` and builds
`runtime-test-tools`, `runtime-native-firewall`, `fireactions-pool-fixture`, then
runs both `packets` and `daemon` suites using `sudo unshare --net --mount`.
`runtime-native-firewall` is copied directly from the evaluated production NixOS
firewall ExecStart (native iptables including rpfilter, ESTABLISHED acceptance,
interface-scoped listener ports, and native NAT cleanup commands). It is not a
handwritten firewall model. Host native NAT is disabled in this composition;
there is no blanket guest masquerade path.

```sh
nix build .#runtime-test-tools -o result-runtime-tools
nix build .#runtime-native-firewall -o result-native-firewall
nix build .#fireactions-pool-fixture -o result-pool-fixture
PATH="$(readlink -e result-runtime-tools/bin):$PATH"
export PATH
for suite in packets daemon; do
  sudo -n env PATH="$PATH" RUNTIME_TEST="$suite" \
    RUNTIME_SQUID="$(readlink -e result-runtime-tools/bin/squid)" \
    RUNTIME_CONNTRACK="$(readlink -e result-runtime-tools/bin/conntrack)" \
    RUNTIME_NATIVE_FIREWALL="$(readlink -e result-native-firewall)" \
    RUNTIME_FA_FIXTURE="$(readlink -e result-pool-fixture/bin/fa-pool-fixture)" \
    PYTHONDONTWRITEBYTECODE=1 unshare --net --mount \
    bash tools/runtime-enforcement/test-isolated --isolated
done
```

Resolve the build-result links before privilege/cwd transitions: a checkout can
have private (`0700`) ancestry that the proxy UID must not traverse. The isolated
harness also canonicalizes these four inputs after any optional closure mount,
before production `Network` drops proxy privileges. No checkout permissions or
proxy isolation are relaxed.

The Go fixture is compiled **into the same pinned/patched production source**
through `fireactions.overrideAttrs`, not a rewritten client. It calls the actual
`Pool.createMachine` and private production `unixAttachmentClient`; registration,
container image/lease/snapshot resources are injected through upstream shared
`machineResources`. No GitHub credentials or sibling source writes. Without Nix,
`bash tools/runtime-enforcement/build-fa-fixture /tmp/fa-pool-fixture` compiles a
DISPOSABLE copy of `FA_SOURCE` (default sibling `../fireactions`).

Every daemon case starts actual `server.main` and `supervisor.main` processes,
with exact PIDs/start identities, actual config validation, required evidence
adapter, Git fetch/compiler and both Squid listeners. The fixed Git executable
remaps exactly one approved URL to an isolated local Git repository; LVM preflight
is an executable external-capacity fixture. Nothing replaces controller/network
logic. The Go VMM boundary opens the persistent TAP with pinned Firecracker 1.18
single-queue flags and 12-byte VNET header size. A test-only SCM_RIGHTS duplicate
of that SAME queue lets synthetic guest packets drive both concurrent CONNECT
sessions; no second competing queue is created. Production controller retains
no TAP FD. Tests include TAP admission, helper retry, actual evidence denials and
bypass counters, all four SIGKILL/SIGSTOP cases, manager loss, terminal/late retry,
busy-queue restart quarantine, confirmed reaping, simultaneous immutable A/B
snapshots through two real Go clients and emergency fence.

The old `tunnels.py` / `squid_tunnels.prove` publisher tests remain narrow
kernel-regression tests, NOT the daemon proof. Both previous SYN positive controls
remain asserted. Peer now handles neighbor-cache ARP refresh and bounded SYN
retransmission, and preserves packets for the other simultaneous tunnel. Daemon
cases use distinct source ports to avoid synthetic TCP tuple/TIME_WAIT reuse.

## Optional real VMM boundary (separate hardware acceptance)

The same compiled Go test can launch actual SDK/VMM when `FA_RUNTIME_KERNEL`,
`FA_RUNTIME_ROOTFS`, and `FA_RUNTIME_FIRECRACKER` absolute paths are supplied,
along with `FA_RUNTIME_SOCKET` for a running controller, `FA_RUNTIME_DIR` for the
private socket/log directory, and `/dev/kvm`. Run only inside the same disposable
network/mount namespace as that controller. This uses a supplied writable rootfs
snapshot, 1 vCPU/512 MiB and no real registration. Create `$FA_RUNTIME_DIR/stop`
to end the bounded test. Do not set `FA_RUNTIME_FD_SOCKET` for real VMM. Actual
containerd devmapper, built images and Actions runner/hook boot remain T16; they
are NOT claimed by the injected VMM-boundary fixture. Current review container
has neither `/dev/kvm` nor `/dev/mapper/control`, so no real VMM boot was attempted.

## Focused checks

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/runtime-enforcement -p 'test_*.py' -v
sudo -n env PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/runtime-enforcement -p test_server.py -v
```

`test_kernel_install.py` executes the precise empty/nonempty certificate-prune
commands without compiling a kernel. The evaluated postInstall is retained in
correction evidence. No local full-image rebuild is necessary or authorized.
