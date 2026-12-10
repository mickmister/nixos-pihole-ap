# Isolated FireActions attachment spike

`probe.py` uses Python stdlib plus Linux `ip`, `nft`, `/dev/net/tun` and
`unshare`. No guest image, KVM, Squid, packages, external network or secrets.
Contract and source evidence: [trusted-guest-attachment.md](../../docs/trusted-guest-attachment.md).

## Safety and invocation

Inspect the source first. From repository root, prefer:

```sh
timeout 35s unshare -Urn python3 tests/fireactions-network-spike/probe.py --isolated
```

If user namespaces lack required device/netfilter permission, and passwordless
sudo is already permitted, use:

```sh
timeout 35s sudo -n unshare --net python3 tests/fireactions-network-spike/probe.py --isolated
```

Never invoke in the host namespace. The program requires `--isolated`, rejects
PID1's network namespace, and checks that only lo exists with no routes or nft
tables. It uses namespace-aware `ip` instead of inherited `/sys/class/net`.
All network mutations occur after these checks; no persistent `ip netns add`,
mount, external peer or host cleanup. The forwarding sysctl is modified **only in
the disposable netns**. The nonpersistent TAP disappears on FD close; all
remaining namespace-local devices/rules disappear on process/namespace exit.
Listeners have finite socket timeouts and are joined on cleanup. Internal 30s
alarm plus external timeout bounds runtime. Do not install tools or prompt for
sudo passwords if unavailable: record BLOCKED, never PASS. Nonzero exit or timeout
is failure; each required packet check must print PASS and final exit must be 0.

## What is actually tested

Real `IFF_TAP|IFF_NO_PI` device `spike0`, down while netdev L2 and inet INPUT /
FORWARD deny rules are installed. A stdlib driver writes Ethernet frames to its
FD and reads kernel responses, including TCP SYN/ACK, ACK, request and response.
One /30, expected guest MAC/IP, ARP restricted to host peer. Kernel deny counters
must increase for each negative test (not just socket timeout). IPv6 EtherType is
injected and checked via counter. Wrong-port listener is proven locally reachable
before its guest-denial check. An earlier permissive forward base chain cannot
override later deny. A valid request traverses TAP TCP to actual host proxy
listener and receives bytes relayed from a real loopback upstream socket.
A denied CONNECT returns 403. The only accepted request is exactly
`CONNECT fixture.example:443 HTTP/1.1\r\n\r\n`; no caller-selected destination is
ever dialed. No TLS or general proxy functionality is claimed.

A controlled `SimulatedStartFailure` is explicitly raised after preparation and
packet checks. Its handler invokes the **same factored full cleanup operation
twice**, verifying resource absence after each invocation. Cleanup fences a
present TAP down first, closes every retained listener object (also on retry),
closes an owned TAP FD, verifies device absence before removing named fixture
tables, and removes the dummy device. Verification checks TAP/FD absence, every
listener thread stopped and socket closed, and no tables/dummy remaining.
Already-absent resources are allowed; other command/close/listener errors fail
the probe, not hidden as successful cleanup. The same operation runs in finally
on unexpected errors (and once more after success). Rules are never globally
flushed; namespace exit is the final containment boundary. The original run only
performed teardown once and repeated absence/table checks; the corrected probe
supersedes that narrower proof, not a real SDK/VMM startup or crash test.

The contract also explicitly specifies bounded dedup saturation: previously
stored request-ID bindings still conflict on changed bodies; unbound saturation
revokes may fence different generations under the same ID, with an explicit
response marker. Future RPC conformance cases are listed in the attachment doc;
this packet harness does not implement or test that RPC contract.

This is not a controller or mirrored fake filter test: kernel nft verdicts,
packet replies and socket bytes are assertions. It is also **not** SDK/Firecracker
boot, production NixOS/nft integration, controller RPC conformance, two-guest
isolation, conntrack/tunnel destruction or watchdog-bound proof. The dummy route
uses synthetic public IPv4 but reaches no internet; upstream itself is loopback.
See the contract's explicit remaining gates.

## Offline checks

Without writing bytecode into the repository:

```sh
python3 -c "import ast,pathlib; ast.parse(pathlib.Path('tests/fireactions-network-spike/probe.py').read_text()); print('syntax PASS')"
git diff --check
```

The packet-path probe must be run separately; syntax success is not runtime PASS.
