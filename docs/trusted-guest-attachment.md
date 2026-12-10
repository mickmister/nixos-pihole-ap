# Trusted guest attachment: T01 bounded contract

## Decision and evidence

Select **one manager-owned, unbridged routed TAP and unique IPv4 /30 per
generation**, using SDK `StaticNetworkConfiguration`, not shared CNI/bridge.
This is source-backed feasibility plus an executed synthetic kernel packet-path
spike, **not implemented FireActions attachment**. No FireActions code changed.
T06/T07/T08 implement the contract below; T10/T16 must prove actual guest boot,
MMDS, production guards and revocation. No permissive bridge fallback is allowed.

Source baseline: this repository `b7100f69e809eb15acc86b08876c142583ccb8ce`;
sibling FireActions local commit
`c311f1e4ebf9d5d3a3221a4d1e7c61129b22ee73` (not asserted published upstream).
References below are revision-relative paths, not fabricated upstream URLs.
Dependency: `github.com/firecracker-microvm/firecracker-go-sdk@v1.0.0`, pinned by
FireActions `go.mod` and `go.sum` module hash
`h1:HTnxnX9pvQkQOHjv+TppzUyi2BNFL/7aegSlqIK/usY=`. Inspected local retained
module source, no download. Exact source anchors:

| Source | Finding / consequence |
| --- | --- |
| FA `server/pool.go:487–515,544–559` | Hardcodes `fireactions` CNI; enables MMDS v2 at 169.254.169.254, appends metadata handler then calls Start. JIT registration is unconditional before boot. Adapter must replace CNI, not just add static config. |
| FA `server/config.go:42–63` | Network YAML exposes rate limiters only, not attachment identity. Guest/job must never choose attachment or pool authority. |
| FA `server/machine.go:GetAddr,ConnectToGuestAgent` | GetAddr dereferences static IP (CNI fills it during Start today); agent gRPC is host-to-guest VSOCK/9001, not admission. Store generation independently; never infer it from guest IP or stdout. |
| FA `server/pool.go:createMachine` failure defers and exit goroutine | Cleans leases/files/registration; no allocation revoke exists. Every return after allocation, Start error (including partial start), exit, delete/lifetime/drain needs terminal revoke. SDK cleanup does not own external static TAP. |
| FA `server/image.go:getLocalImage,pullImage` | Never/GetImage does not unpack; pull path does. Fixture adapter must share real devmapper/start orchestration, inject registration only; no production bypass flag. |
| SDK `network.go:NetworkInterfaces.validate,setupNetwork` | CNI and static are mutually exclusive. Static-IP path supports one interface; rejects existing `ip=`. Without CNI, setupNetwork returns immediately: does not allocate or clean a TAP. |
| SDK `network.go:StaticNetworkConfiguration,IPConfiguration` | HostDevName, guest MacAddress and IPv4 address/gateway/nameservers/IfName are explicit. SDK validation is insufficient as a security boundary (mostly IPv4, name nonempty, DNS count); controller/adapter must validate. |
| SDK `machine.go:setupKernelArgs`, `cni/vmconf/vmconf.go:IPBootParam` | Inserts `ip=client::gateway:netmask::device:off:dns1:dns2:`. Example here: `ip=10.231.0.2::10.231.0.1:255.255.255.252::eth0:off:::`. MAC is set by Firecracker NIC API, not kernel `ip=`. DNS only populates `/proc/net/pnp`; no automatic resolv.conf promise. Prefer empty DNS and explicit proxy names. |
| SDK `handlers.go:defaultFcInitHandlerList`, `machine.go:Start` | Validation, SetupNetwork, SetupKernelArgs, StartVMM, boot-source/drives/NICs/vsock/MMDS; appended FA metadata follows; only after handlers does Start call `startInstance`. StartVMM launches VMM process, not guest execution. Install deny before calling Start at all, not between handlers. |
| SDK `machine.go:createNetworkInterfaces,createNetworkInterface,setMmdsConfig` | NIC IDs are decimal `id+1`: one NIC is **`"1"`**, not eth0. API receives static HostDevName and GuestMac. MMDS interface allowlist is generated from AllowMMDS independent of CNI; retain AllowMMDS=true, address/version and metadata handler. |
| FA `agent/mmds/client.go`, `cmd/fireactions/agent.go`, `agent/agent.go` | Client PUT `/latest/api/token`, TTL 21600, then token-authenticated GET `/latest/meta-data/...`; agent consumes fireactions metadata. MMDS is Firecracker-local, not a host metadata listener to open through INPUT. |
| FA `docs/user-guide/kernels.md` | Kernel example includes CONFIG_IP_PNP. Actual selected kernel needs built-in IPv4 IP autoconfig, virtio-net and correct eth0 naming; guest userspace must not overwrite address/routes. Boot and link-local MMDS reachability still need actual guest proof. |

Trusted adapter uses returned HostDevName/MAC/IP/gateway with
`CNIConfiguration=nil`, `AllowMMDS=true`, one static interface, no preexisting
`ip=`. Retain rate limits. Controller owns host address/up/route/filter setup;
SDK only passes the existing TAP name to Firecracker. TAP must be in VMM's actual
network namespace (initial production candidate: host namespace), not a CNI-created
namespace. Do not set NetNS or add a jailer namespace without explicitly moving
and proving attachment. The deny guard binds actual ingress device **before NAT**,
then expected MAC/IP and host destination/port; /30 or claimed source alone is not
identity. No shared guest L2; ARP only the allocated peer, no DHCP/IPv6/other
EtherTypes. Controller's host socket is never accessible to guests.

## Frozen allocation/revoke interface v1 (design, not a running daemon)

This is a small T06/T07/T08 boundary, not a controller implementation. Normative
bounds below are initial hard ceilings; deployment may tighten, not silently widen.
Changes require explicit version review. Controller has a fixed root-owned host
configuration mapping trusted FA pools to categories and address slots; labels,
guest requests, MMDS strings and audit text never select authority.

### Transport, trust and bounds

* AF_UNIX SOCK_STREAM `/run/fireactions-attachment/control.sock`; parent mode
  0700 root:root, socket 0600 root:root. Host manager and controller run in a
  trusted root service boundary. Verify Linux SO_PEERCRED **UID 0** for each
  accepted connection (and manager verifies root peer plus protected socket
  ancestry). Group membership alone is not authorization. UID 0 is trusted host
  root, not userns-mapped guest root. Do not expose a mount, FD, TCP relay or
  VSOCK proxy for this socket. Root compromise is outside the threat model.
* One UTF-8 JSON object plus LF per connection, one response plus LF then close;
  maximum 4096 bytes including LF each direction, receive/operation deadline
  2 seconds, duplicate keys/unknown fields/trailing bytes/non-object rejected.
  No recursive user data. No shell, paths, commands, raw nft/CNI/proxy config,
  URLs, guest MAC/IP choices or arbitrary metadata. Max 8 in-flight requests,
  64 live or quarantined allocations; overload fails closed. Network work is
  bounded and internal, never delegated via a caller-supplied executable.
* `v` exactly integer 1. `request_id`: 32 lowercase hex chars, random 128 bits;
  same ID/body means retry, same ID/different canonical fields is CONFLICT,
  except explicitly unbound saturation revokes defined in ordering item 3.
  Pool `[a-z][a-z0-9-]{0,31}` must be configured; `instance` is bounded ASCII
  `[A-Za-z0-9_-]{1,64}`, generated by trusted manager, advisory correlation only.
  `host_epoch`: 32 random hex chars newly persisted on each controller startup;
  controller responds with current epoch to an authenticated `hello` request.
  Restart quarantines/kills all old generations; never resumes their permits.
* Generation: controller CSPRNG 128-bit lowercase hex, globally paired with
  epoch; tap name `fa` + 12 lowercase hex chars (14 chars, collision checked).
  Allocate fresh non-overlapping /30 from fixed host-configured private range,
  host .1 / guest .2, unique locally administered unicast MAC, never reuse while
  live/quarantined. Response is data, not authority for manager to construct
  commands. Validate exact keys, types, ranges and internal consistency on both
  sides; manager refuses wrong epoch or duplicate/current identity.

### Operations and examples

`hello` has only v/op/request_id. Success returns v/request_id/ok=true/host_epoch.
All other requests require the current host_epoch. Example allocation:

```json
{"v":1,"op":"allocate","request_id":"11111111111111111111111111111111","host_epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","pool":"development","instance":"fixture-1"}
```

```json
{"v":1,"request_id":"11111111111111111111111111111111","ok":true,"host_epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","attachment":{"tap":"fa0123456789ab","host_ipv4":"10.231.0.1","guest_ipv4":"10.231.0.2","prefix":30,"guest_mac":"02:00:00:00:00:02","ifname":"eth0","mmds_ipv4":"169.254.169.254","mmds_version":"V2","mmds_iface_id":"1","proxy_port":3128,"admission_port":3127},"limits":{"boot_remaining_ms":60000,"bootstrap_remaining_ms":900000,"active_max_ms":3600000}}
```

These are protocol examples, not production settings. The synthetic probe opens
3128 only; it does not implement guest admission on 3127. Production host binds
per-generation listeners to host_ipv4; a separate guest HTTP admission protocol
will be owned by T08/T09, selected by ingress generation, not this Unix API.
No token in this response should be treated as guest authority.

`allocate` transitions from absent to prepared: persist identity and rollback
intent; create TAP **down**, install independent netdev L2 deny and inet INPUT /
FORWARD deny, set peer addressing, prepare generation listener restrictions and
supervisor deadlines, verify readiness, then permit only fixed bootstrap paths
and bring TAP up. Return only after this succeeds. No guest can run earlier:
manager may not invoke SDK Start before successful response. Partial allocation
error fences/quarantines and rolls back; timeout/lost reply is uncertain, so retry
same request_id, never invent a second allocation. No permissive interval.

`started` adds `generation` to common fields, no other data. Manager sends it
only after SDK Start succeeds. It is an observation, not an authorization or
lease extension. Boot deadline starts at allocation and is not renewed by retries;
missing started by 60s is terminal. A late started cannot revive a generation.

`revoke` adds `generation` and `reason`, a fixed enum:
`start_failed`, `exit`, `delete`, `lifetime`, `drain`, `manager_shutdown`,
`fixture_failure`. Example:

```json
{"v":1,"op":"revoke","request_id":"22222222222222222222222222222222","host_epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","generation":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","reason":"start_failed"}
```

Success has common response keys plus `generation` and `state` equal to
`terminal` or `reaped`. Terminal means durable fence/ingress withdrawal confirmed,
**not** that tunnels or VMM are gone; reaped requires verified kill/listener/
conntrack/TAP cleanup. `started` success returns `state:"started"`; terminal
always wins concurrent work. Revoke success/retry cannot restart anything.
Errors have common v/request_id/ok=false plus `error` (fixed code) and current
host_epoch when authenticated; no raw exception/config/credential echo.

### Ordering, expiry, retry and failure semantics

1. Authorize peer before parsing or consulting state (unauthorized close, no
   state disclosure). Then enforce size/time/framing; validate JSON and version,
   exact operation schema and lexical bounds. Codes: MALFORMED, VERSION,
   INVALID. Never mutate on these errors.
2. Compare epoch (STALE_EPOCH), then request-id binding (CONFLICT), configured
   pool (UNKNOWN_POOL) or generation existence (NOT_FOUND), terminal/expiry
   (TERMINAL), then capacity/readiness (BUSY / UNAVAILABLE). Unknown-generation
   revoke is NOT_FOUND, not invented cleanup success. Exact duplicate successful
   revoke returns current terminal/reaped state; it is idempotent with a new ID
   too. A matching allocate retry returns same allocation only if nonterminal and
   unexpired, with recomputed remaining times; otherwise TERMINAL, never stale
   success. A matching started retry cannot replay success after termination.
3. Persist at most 4096 dedup records/tombstones per epoch; retain for that epoch
   (not time-based eviction enabling request-ID reuse). Reaped generations retain
   compact tombstones. Allocation must reserve its eventual generation tombstone
   within this bound before success; no allocation at exhausted capacity. Existing
   bindings are always checked first: even at saturation, changed canonical fields
   under a stored ID are CONFLICT, including cross-operation reuse.

   **Saturation exception:** when storage is full and a well-formed revoke's ID
   has no stored binding, process revoke without storing its request ID/body.
   Its success response adds `request_binding:"unbound_saturation"`; ordinary
   bound revoke success adds `request_binding:"bound"`. This explicit exception
   applies only to such revokes, not allocate/started. The epoch remains full
   until restart (no eviction), so an unbound ID cannot later become bound in
   that epoch. No separate unbounded unbound-ID log is permitted. Same-ID retry
   against the same generation returns current terminal/reaped state; a different
   reason does not replace the first persisted terminal reason. Same unbound ID
   against a different known generation fences that generation too, **not
   CONFLICT**; unknown generation is NOT_FOUND. Unbound revoke ID reused for a
   non-revoke operation at saturation is BUSY if it passes earlier schema,
   epoch, pool/generation and terminal checks, never allocation success. Callers
   should still use unique IDs; identity/authority is epoch+generation, not ID.
   Response loss means binding mode may be unknown: retry the same body; never
   rely on cross-generation conflict for an unacknowledged saturation revoke.

   Essential terminal fencing updates the generation's already-reserved record
   and withdraws ingress even with dedup capacity exhausted; saturation must not
   block it. Persistence/withdrawal failure returns UNAVAILABLE, never a false
   terminal success, and leaves allocation/admission closed and resources
   quarantined. Restart changes epoch, fencing all old requests. Outside the
   explicit exception, request IDs bind globally across operations; they are not
   guest-generated capabilities.
4. All deadlines are host CLOCK_BOOTTIME-based (includes suspend), not guest or
   wall time; never compare across host boots. Controller startup creates new
   epoch and quarantines old durable entries. Boot 60s, idle bootstrap 15min,
   active max 60min are fixed upper bounds from allocation/admission respectively;
   the allocate response reports relative remaining ms, not a client clock lease.
   started does not reset bootstrap expiry. No renew operation in this API.
   T08 guest admission may select one immutable run snapshot but cannot extend
   these limits. Lost ACKs and delayed completion recheck terminal/deadline.
5. Revoke first fences all future work durably and withdraws ingress, then closes
   baseline/run listeners and established tunnels, purges relevant conntrack,
   kills VMM/process groups, deletes TAP and verifies absence before address/MAC
   reuse. Cleanup failure means quarantined, not reusable. All returns after
   allocation in FA need deferred revoke, plus normal exit/delete/lifetime paths.
   Keep revoke retry/cleanup responsibility outside the canceled VMM context.
6. Manager crash is handled independently by host supervisor and controller
   reconciliation, not manager defer alone. T08 must implement/test at most 5s
   detection + 5s loss of usable egress, including established flows, with
   expiring kernel permits and terminal supervisor state. **This spike does not
   establish that bound**, implement watchdogs, durable recovery or full cleanup.
   RPC timeout is not cleanup success; caller retries and supervisor must fence.

### Fixture seam

T07 should inject a registration provider into shared production start/cleanup
orchestration: fixture returns synthetic runner/JIT metadata and records deletion,
never initializes GitHub/App HTTP. Production always uses current real provider;
no YAML "disable registration". Test driver allocates, verifies static config,
simulates failure before Start and after partially starting, calls revoke twice,
and verifies terminal fencing/resources. The maintained Python probe below tests
only the TAP/filter/proxy/cleanup mechanics, **not this Unix protocol**, SDK calls,
registration seam or durable controller state. Future fixture protocol tests must
cover unauthorized peers, bounds/error ordering, allocation lost replies, stale
epochs, retry after terminal, failed persistence and quarantine before reuse.
Saturation conformance must fill the 4096-record bound, then check: stored-ID
changed-body revoke remains CONFLICT; fresh unbound revoke fences a known
generation and reports unbound_saturation; lost-response/same-body retry returns
current terminal/reaped state; changed reason preserves first terminal reason;
same unbound ID/different known generation fences that generation; unknown
generation returns NOT_FOUND; same unbound ID/valid allocate or live-generation started returns BUSY;
new epoch returns STALE_EPOCH for old requests; terminal persistence failure
returns UNAVAILABLE, not success. Check bound revoke responses report bound and
that capacity never grows or evicts existing bindings to admit new allocation.

## Executed synthetic packet-path proof

Maintained harness: [`../tests/fireactions-network-spike/README.md`](../tests/fireactions-network-spike/README.md).
Run from repository root:

```sh
timeout 35s sudo -n unshare --net python3 tests/fireactions-network-spike/probe.py --isolated
```

Executed successfully in this environment. User+net unshare itself worked, but
running ip/nft from that user namespace failed with PermissionError; passwordless
sudo with a fresh network namespace worked. All mutations were inside that
namespace; no persistent netns, host interface, host route/firewall/sysctl or
service changes. TAP is nonpersistent and held by a stdlib TUN/TAP FD. A small
Ethernet/IPv4/TCP peer injects actual frames through it; **no veth substitution**.
The script refuses PID1's network namespace or any nonempty network namespace
and requires `--isolated`. Interface checks use `ip -j link` because inherited
sysfs can describe the parent netns even after unshare.

Observed PASS: first injected wrong-port frame denied after preinstalled rules;
valid ARP reply; wrong ARP target/sender, MAC/IP spoof, IPv6 EtherType denied with
kernel counter increments; direct-forward denied despite earlier accept chain;
wrong host address and live wrong proxy listener denied; valid TAP TCP handshake
and CONNECT reaches a real fixed fixture relay and receives upstream marker;
unapproved CONNECT gets 403. A controlled `SimulatedStartFailure` exception after
preparation drives the same factored full cleanup operation twice: each invocation
fences a present TAP down, closes all retained listener objects idempotently,
closes an owned TAP FD, verifies TAP absent before removing named fixture tables,
and removes the fixture dummy device. After **each** invocation, verify TAP/FD
absence, every listener thread stopped/socket closed, and tables/dummy absence.
Already-absent resources are allowed; subprocess/close/listener errors propagate.
The same operation runs in finally for unexpected failures. Historical first-run
claims were narrower: teardown once plus repeated checks/table removal, not full
cleanup retry proof. Corrected execution supersedes that claim, not that history.
See implementation evidence for exact outputs/counters and command statuses.

Limits: fixture relay is NOT Squid, public DNS, TLS or general CONNECT tunneling;
it accepts one exact synthetic request and relays a fixed loopback fixture's
bytes. Synthetic public address on dummy interface only exercises routing to a
nonlocal destination; there is no internet or remote upstream. No NAT/native
NixOS firewall test, simultaneous guests, fragment/adversarial matrix, policy
compiler, production timed permits, established-flow revocation, real VMM/KVM,
kernel `ip=`, MMDS packet handling or crash supervision was proven. Generic
EtherType deny covers IPv6 synthetically, not an exhaustive IPv6 test. Reaping
is a cooperative simulated failure, not process-kill/power-loss durability.
Selection is feasible; these limits remain hard T06–T10/T16 acceptance gates.
