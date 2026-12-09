# FireActions full implementation plan

## 1. Goal and scope

Deliver one trusted x86_64 NixOS FireActions VM on Proxmox, running disposable, root-capable untrusted Firecracker job guests. Provide development and assistant categories, host-enforced Git-backed snapshots acquired at job-start before workflow steps, advisory CargoWall capture, private S3 evidence, and a small management-only review UI proposing policy changes through protected Git review for future jobs.

Prepare buildable/installable host and guest artifacts **before** configuring Proxmox. First prove networking with secret-free synthetic guests, without GitHub registration or S3. GitHub App configuration and representative workloads follow as deployment work. No Pi dependency, separate policy VM, AWF deployment, workload broker, live pending-request approval, fleet stack, database/queue or unattended OTA is required. Preserve existing Pi work. This design explicitly supersedes the FireActions architecture in `docs/fireactions-integration.md` and `docs/next-steps.md` (separate hosts/Pi enforcement and deferral of per-job policy); it does not supersede their Pi research. The separate-host advice in `modules/fireactions/README.md` is also historical; T04 will align that README during implementation.

## 2. Current state and inspected source

`nixos-pi-ap/flake.nix` exports modules only, with no inputs, lock, configurations or image packages. `modules/common/default.nix` enables the firewall by default and disables SSH/auto-upgrade. `targets/fireactions-proxmox/default.nix` imports common and `hardware/proxmox`, whose only integration is QEMU guest profile/agent. The FireActions role is a README, not a service. `images/README.md` proposes independent QCOW2/system outputs. No controller, policy schema, UI or enforceable networking exists.

Sibling FireActions HEAD is `c311f1e4ebf9d5d3a3221a4d1e7c61129b22ee73`. Repository-scoped registration is already implemented: `server/runner_target.go` selects organization XOR repository, installation/JIT/deletion APIs, tolerates deletion 404, and `pool.go` cleans registration after failed startup. Do not reimplement it. This local revision may not be published; authorized, hash-verified source distribution is still needed.

`server/pool.go:Pool.Run/createMachine` prewarms replicas, prepares devmapper snapshots, allocates VSOCK IDs, creates JIT config and starts a VMM. Its CNI selector is hardcoded to `fireactions` and global paths; `NetworkInterface` config exposes rate limits, not trusted identity. Cleanup waits for VMM exit/max lifetime then removes files, runner registration and containerd lease. `Machine.ConnectToGuestAgent` is host-to-guest gRPC on port 9001, not guest-to-host admission. `agent/runner/runner.go:Run` supplies explicit PATH/user environment; setting agent systemd environment alone will not propagate hooks/proxy settings. State inferred from runner stdout is not trusted job identity. `agent/agent.go` launches the runner then invokes reboot on exit; actual shutdown/one-job behavior needs testing.

SDK v1.0.0 `network.go` (existing local dependency cache) supports `StaticNetworkConfiguration{HostDevName,MacAddress,IPConfiguration}` and IPv4 kernel boot parameters, independently of CNI. This makes a manager-owned routed tap a concrete minimal candidate, **not a verified network implementation**. Upstream image docs require OCI rootfs with systemd and FireActions agent; kernels require virtio block/net/vsock, serial console and compatible boot support. Some documentation examples have stale YAML shape; actual config types govern. `go.mod` requires Go 1.26.0; upstream Dockerfile is a manager container, not a ready job microVM image.

Actual `gh-agentic-workflows` checkout at `de1e89a97880183d10c09fc616c8b6bb38a80abe` contains `.github/actions/observability/action.yml`, `.github/scripts/private-observability.py` and `project-cache.py`. The wrapper pins CargoWall action `a561148bc2fde00ab8667080ed54d2ef717e44b1`, selecting runtime v2.0.0-rc.13 / `0ff2bc26ee247802e4a2f6239d50d76eae11b0f0`; defaults are pre-phase, audit, offline, hidden audit summary and fail-on-unsupported. Private capture relocates the daemon log and snapshots audit JSON with OTel. Publisher uses guest environment IDs, ordinary PUT plus HEAD/GET readback, archive/member hashes and `verified:true`. These prove stored bytes, not event authenticity, complete capture or immutable storage. No real credentials or payloads were inspected.

## 3. Decisions, assumptions and requirements

Provisional deployment is x86_64, one concurrent guest per category (two total), strict explicit-proxy-compatible HTTPS workloads, manual host updates, UI via loopback SSH tunnel. These are sizing/reachability assumptions, not claims about available hardware. Both categories must be acceptable to the same repository/workflow trust boundary: a workflow writer can select another exposed pool. Labels route; host-selected pool fixes network identity but does not prove entitlement. Separate GitHub access controls are required before exposing a more privileged category to less trusted workflows.

Required invariants: no guest inherits host management permissions; host owns generation/pool/tap/proxy association before boot and before NAT; one admission/snapshot per generation; immutable combined baseline/run manifest; no global proxy reload affecting active jobs; terminal generation fences all late work; revocation destroys baseline and run sessions before identity reuse. Fresh fetch failures deny admission; no silent last-known-good fallback. Policy is data, not executable configuration. Required durable state failure closes admission. Reporting failure creates explicit missingness, never additional authorization.

No custom CA is selected. CONNECT host filtering is **not** inner TLS identity, payload, URL or service containment. Approved cloud/GitHub endpoints remain relay/exfiltration surfaces. The fixed GitHub bootstrap exception remains available through the run and is included in effective policy. Job-start freshness means before workflow steps, not before assignment, secrets delivery or action preparation. No trusted independent GitHub cancellation feed is included; cancellation-to-revocation is bounded only by host deadlines, lease or observed VMM termination.

## 4. Design and lifecycle

```mermaid
flowchart TD
  P[Proxmox: nested KVM] --> H
  GH[GitHub: repository JIT runners] --> FA
  AUTH[Fixed protected policy Git ref] --> C
  subgraph H[One trusted NixOS VM]
    FA[FireActions lifecycle integration] --> C[Admission / generation controller]
    FA --> G[Disposable development and assistant guests]
    C --> T[Unique routed taps and independent deny rules]
    G --> T
    T --> B[Generation bootstrap proxy]
    T --> R[Immutable generation run proxy]
    C --> M[Host manifests / lifecycle ledger / bounded spool]
    B --> M
    R --> M
    U[Management-only review UI] --> M
  end
  B --> NET[Approved public HTTPS]
  R --> NET
  M --> S[Private S3 host namespace]
  G --> E[Advisory redacted guest capture]
  E --> S2[Isolated guest evidence slots]
  S --> U
  S2 --> U
  U --> PR[Constrained Git proposal]
  PR --> REVIEW[Human policy-owner approval]
  REVIEW --> AUTH
```

```mermaid
stateDiagram-v2
  [*] --> Allocated
  Allocated --> Bootstrap: persist generation / isolate before boot
  Bootstrap --> Fetching: first bounded hook request
  Fetching --> Staged: one approved SHA / validate / proxy ready
  Staged --> Active: persist manifest / atomic terminal+lease check / ACK
  Active --> Revoking: lease expiry or host termination or emergency stop
  Bootstrap --> Revoking: deadline / failure / drain
  Fetching --> Revoking: deadline / failure / terminal observation
  Staged --> Revoking: terminal wins over activation
  Revoking --> Tombstoned: revoke listeners+tunnels+conntrack / reap
  Tombstoned --> [*]: identity reusable only after cleanup proof
```

Controller restart puts all discovered generations into quarantine, denies their ingress, kills their proxies/VMMs, then reconciles resources and registrations before allowing new allocations. Recovery does not replay an old ACK or resume an uncertain lease.

An independent, minimal host supervisor—not the admission controller—owns generation service/cgroups, monotonic expiration timers and fail-closed ingress authorization. Controller heartbeats, emitted only after a bounded control-loop progress check (not an independent always-alive heartbeat thread), may renew only the supervisor's short liveness permit, never fixed generation/bootstrap/job expiration. Once that permit lapses, supervisor terminal state rejects recovered renewals until teardown; recovered controller work cannot revive it. A systemd watchdog failure/stop relationship explicitly stops the generation target; `After=` or parent process death alone is insufficient. Each generation's VMM, both proxies and upload endpoint are explicitly attached to that target with kill-all control groups. Kernel timed ingress/egress permits expire unless the supervisor renews them within the fixed hard deadline, so a wedged supervisor cannot indefinitely preserve established forwarding. Independent proxy-side egress guards must cover established connections, not merely new CONNECT requests. Controller death, hang or simultaneous manager/controller death causes permit withdrawal and generation stop: at most 5 seconds detection plus 5 seconds loss of usable egress, including existing baseline/run tunnels, even if controller restart is disabled. This ten-second safety bound is distinct from resource reaping; unconfirmed kills keep ingress denied and identities quarantined. T06/T08 must prove this contract rather than infer it from systemd ordering. Host/kernel failure is outside this software liveness guarantee.

## 5. Component contracts

### 5.1 Artifacts and host integration

Add pinned nixpkgs and lock, FireActions source/package and kernel packages, NixOS role modules and explicitly separate outputs: `nixosConfigurations.fireactions-proxmox`, host QCOW2, host system closure, guest OCI development/assistant images, kernel, fixture guest, release manifest and checks. No Pi image build dependency. Host factory image uses a documented boot/disk layout and no operator secrets; initial service stays disabled/unprovisioned until runtime settings/data storage exist. A disposable-QEMU boot test must verify installation independently of Proxmox.

Use a hash-pinned compatible Ubuntu/systemd OCI base as the initial guest candidate to preserve runner/tooling/CargoWall ergonomics, with deterministic pinned recipes in `images/guests/`; do not assume a Docker layer is bootable. Include matched FireActions agent, pinned runner (initial candidate 2.331.0), fixed bounded hook/helper, proxy defaults, useful development or assistant tooling and guest kernel BPF requirements. Package dependencies must be locked or content-addressed; source, dependency and helper content identities must be reproducible and pinned. Compare rebuilds; unexplained executable/rootfs content drift blocks release. QCOW2/archive metadata-only differences may be documented with normalized content comparison and per-artifact checksums, but forbid a byte-identical-image claim. Compatibility task selects actual Firecracker/containerd/devmapper/toolchain versions rather than copying docs blindly.

Release manifest records source revisions, dependency locks, system closure, disk/kernel/OCI digests, runner/hook/compiler versions, architecture and validation level. Host verifies artifacts and uses OCI digest references, not mutable tags. Initially distribute through local OCI export/import or an operator-authorized registry; import into the configured containerd namespace, unpack into the **devmapper** snapshotter and digest-reference resolution with `Never` must be demonstrated. `server/image.go:getLocalImage` only calls GetImage; unlike pullImage it does not unpack. A local image record alone is insufficient. Missing parent snapshots must fail closed with diagnostics, never fetch a mutable tag. T15 owns refreshing the initial source pin to final reviewed adapter/agent revisions, rebuilding host and guest artifacts with the final helper, and checking their recorded content—not merely releasing the initial c311 build. Do not push unpublished FireActions code without permission; an approved local source archive with fixed hash is a valid initial input. Images can be built with fixture policy/settings while production repository, App and S3 remain unset.

### 5.2 Lifecycle and trusted datapath

Implement a small lifecycle adapter in FireActions `server/pool.go`, `machine.go`, `config.go` plus a local host controller socket protocol. Before VMM start request allocation from the root-owned controller over a host-only Unix socket; controller returns generation and validated static tap/IP/MAC config, never values supplied by a job. Store generation in `Machine`; wire all failed-start, lifetime, deletion and exit paths to idempotent revocation. Controller and VMM lifetime monitoring must survive manager crash. Protect socket/files from guest access. The adapter is not an arbitrary command hook.

Production `createMachine` requires App configuration and unconditionally obtains installation/JIT data before boot; a fixture image alone cannot bypass that. T07 factors the shared allocation, devmapper preparation, VMM start and cleanup orchestration behind an injected registration interface in a test-only harness. Production always injects the existing GitHub implementation; no YAML registration-disable flag is added. The harness injects synthetic registration metadata and no-op synthetic deletion, exercising that same lifecycle without an App or HTTP client. T03 supplies a fixture agent that invokes the real admission helper and controlled network probes instead of starting Runner.Listener. This simulates registration/job assignment only, not an authentic Actions job. T09 offline checks helper timeout/environment-file generation; real runner hook ordering and `always()` execution are T17 gates.

Preferred smallest path: one unbridged routed tap and /30 per guest using the SDK static interface path, no guest-to-guest L2 bridge. T01 selects the source/synthetic-tap contract; T06 proves filtering, and T10/T16 must prove actual Firecracker kernel IP configuration, MMDS, proxy attachment and cleanup ordering. If this path fails, the same spike may select a tightly scoped manager-generated per-guest CNI configuration/handler with isolation installed before boot; simply making NetworkName configurable is insufficient. If neither is proven, stop multi-profile deployment, keep fixture/image work and request architectural correction—no permissive shared bridge fallback.

Ingress identity is the actual allocated tap, not submitted pool/IP/password. Bind each generation's controller admission listener and proxies to its unique host-side address; independently restrict INPUT by tap, source MAC/IP, address and port. No arbitrary host services, private LAN, other listeners, DHCP identity theft or lateral path. ARP is only for the host peer. Deny guest IPv6/EtherTypes not required, external DNS/DoT/QUIC and all direct forwarding. Use a dedicated nftables base-chain deny guard for guest ingress forwarding that remains effective despite Nix native NAT/firewall early accepts; test established flows and native NAT enabled. Synthetic DNS/HTTPS live on an isolated test-only upstream network using simulated public addresses; retain production nonpublic-address ceilings unchanged, with no route to real public peers. Cap per-generation CONNECT sessions (initially 32), new requests (10/second with bounded burst), proxy CPU/memory/file descriptors and aggregate host capacity; overload denies rather than exhausting shared services. Avoid NAT on guest ingress entirely. Any proxy namespace egress NAT occurs only after trusted proxy selection. Proxy namespace/UID egress permits scoped resolver plus public TCP/443, denies nonpublic IPv4/IPv6 after DNS resolution and rebinding; host manager infrastructure egress is separate.

### 5.3 Policy and admission

Host configuration fixes policy repo URL, protected authority ref (provisionally `refs/heads/approved`), blob path, schema version, allowed pool/profile names and hard ceilings. Protected Git data maps development/assistant pools to profiles; runtime host config fixes which pool a generation belongs to and which profiles are permissible. Fetch one fixed ref into an isolated destination, resolve exactly one commit, read all data at that SHA. Disable hooks, submodules and executable evaluation; bounded fetch, object/blob size, parse depth and rule counts. Reject duplicate JSON keys, unknown fields and invalid normalization.

Schema v1: default deny; exact ASCII canonical DNS host plus explicit optional `subdomains-only` (never implicit suffix), CONNECT TCP/443 only; deny-before-allow rules, optional additional deny CIDRs, no allow CIDRs or IP-literal CONNECT. Reject public-suffix wildcards, arbitrary glob/port/protocol, ambiguous trailing dots/Unicode and policy attempts to override host private-address ceilings. Initially accept canonical ASCII/punycode only, not ad-hoc Unicode conversion. Policy contains no secret values, shell, Nix or raw proxy directives; pool-bound credential broker references are not needed in v1.

The fresh guest runner `.env` loads fixed hook and bootstrap proxy settings; test this against the exact runner because launcher environment is explicit. Hook requests admission through its generation's restricted host listener, with protocol/nonce and bounded optional audit strings; socket binding selects generation. It blocks with an explicit timeout. An attacker can invoke the same one-time transition, not choose authority or acquire another pool. Use immutable per-guest baseline proxy and a dedicated run proxy compiled with baseline plus selected run rules. Hook exports run proxy for subsequent steps through supported runner facilities; ignoring proxy settings cannot bypass host deny rules.

Persist manifest with generation, trusted pool/tap, source SHA, canonical effective policy digest, baseline digest/rules, compiler/image/kernel identities, fetch times, lease and listener IDs. Stage proxy closed, parse/health check, then serialize activation and ACK with termination: recheck generation, nonce, deadline and lease; persist manifest and publish effective mapping before ACK. Duplicate/lost-ACK retries return the same result only while active and lease-valid, never refetch or replay success after revocation. A and B concurrent guests retain A/B policies when the Git branch advances.

Provisional admission deadline 60 seconds, idle bootstrap limit 15 minutes, active lease 60 minutes, loss-of-usable-egress bound 10 seconds (reaping may take longer under quarantine); all host-configured and tested under overload. No guest lease extension. All expiration and outage clocks use monotonic/boot-time accounting; wall-clock rollback cannot extend access. The independent supervisor enforces these hard expirations while controller code is dead or wedged. A terminal tombstone wins over delayed Git fetch/proxy start/ACK. Failure/expiry immediately closes both listeners, kills all baseline/run CONNECT sessions, removes relevant conntrack, stops VMM and reaps tap/namespace before reusing addresses. If cleanup cannot be verified, quarantine allocation instead of reusing it. Existing baseline tunnels may survive admission cutover and must be recorded as baseline, but may not survive termination. Guest completion strings are advisory. Cancellation can still precede admission: disclose that no immediate GitHub-cancel guarantee exists.

### 5.4 Runtime secrets, storage and recovery

Provision management-bound key-only SSH/admin authentication after operator input (common defaults SSH off; no factory private keys), host App key, policy read credential, registry credential if needed, S3 host writer, UI read credential and proposal credential from runtime root-owned files/systemd credentials, never the Nix store, images, command arguments or MMDS. FireActions currently accepts App key in YAML: render a mode-0600 runtime config in `/run`, avoid diagnostic dumps, verify logs. MMDS gets only required JIT metadata, not host App credentials. Ordinary workload secrets remain GitHub repo/org/environment secrets with explicit caller redaction and protected environments where appropriate; those are not pool-scoped and may reach the guest before admission. Strong pool-bound workload issuance is optional, not a required broker task.

Separate persistent OS, containerd thinpool and bounded controller/evidence volumes. Installer initializes only an explicitly named blank data device after operator confirmation; no generic destructive startup provisioning. Monitor thinpool data **and metadata**, leave reserve, cap replicas/guest disks/logs and stop allocations before exhaustion. Persist root-only manifests, tombstones, lifecycle ledger and spool atomically with fsync; runtime listeners/sockets belong in `/run`. Startup ordering installs deny/quarantine before FireActions. Back up approved config/manifests, not live guest disks; recover by killing uncertain guests and rebuilding disposables. Test abrupt reboot, orphan VMM, partial config, disk-full and stale registration cleanup. Unavailable durable authority state prevents new admission.

### 5.5 Evidence, S3 and UI

Keep existing CargoWall action/capture and audit/offline defaults. Audit mutates DNS, is not passive, and may interfere; guest root can forge/omit logs. Proxy-aware traffic may show only proxy IP in CargoWall. Host requested CONNECT name/verdict, generation-bound lifecycle and bounded firewall bypass counters complement process/step context without manufacturing a hostname for direct IPs. No full packet capture or payload recording by default.

Add host evidence writer in its own namespace (`host/<host-id>/<generation>/...`), never guest-writable. Bind guest upload slots to host generation at receipt, label all guest IDs/claims and contents advisory. Hash/readback means byte fidelity only. Provider capability gate uses documentation and synthetic adapter tests now, operator verification later: determine prefix grants, same-prefix reads, expiry/issuance, versioning/conditional writes/retention and actual isolation. Do not assume AWS IAM/OIDC/Object Lock. Prefer scoped temporary PUT+HEAD/GET slots preserving current readback; if unavailable use a narrowly bounded host-assisted upload endpoint for fixed slot bytes and host verification. This is evidence transport only, not a general secret broker. For scoped temporary credentials propagate the session token through private action, wrapper and adapter; deliver only that generation's fixed-prefix PUT+HEAD/GET capability over its host-bound channel. In host-upload mode the guest receives no S3 credentials: collector chooses fixed generation keys/member types, never accepts a guest-selected URL/key, and verifies bytes within quotas. Without either safely constrained path, disable guest uploads for deployed untrusted workloads; host evidence remains usable, but full private guest-evidence acceptance stays blocked. Never fall back to broad shared guest bucket credentials.

Existing `prepare()` also writes/readbacks the shared parent `trace-context.json`; that is incompatible with generation-only slots. T11/T13 retain deterministic local traceparent derivation but persist its context copy **inside each generation slot** and update receipt references. Guest-claimed same-run joins remain advisory, not host-authenticated job correlation. No guest parent-prefix permission. Two guests claiming identical repo/run/job values still get disjoint host-selected slots. The remote composite pins private transport at `a05bdc5bac211041aebf6e5b511cdc30c7cc7545`: T13 prepares reviewed changes and authorized publication/pin updates; T17 must consume the released nested private-action and wrapper/workflow pins before testing. Local script edits alone do not activate the new path. Preserve the CargoWall pin absent separate reviewed justification.

Provisional bounds: 32 MiB compressed/128 MiB expanded per guest bundle, 256 members, 64 KiB line, 2,000 candidates/run; host logs 8 MiB/generation, total spool 2 GiB, seven-day local retention and 30-day S3 retention. Truncate/overflow/drop/readback failures become explicit coverage fields. Bound receiver request bytes/concurrency/time and package memory/disk; validate archive members without extracting symlinks, paths or executable content. Redact before publication; guest redaction cannot guarantee hostile secret non-disclosure. Keep payloads/private hostnames out of public Actions artifacts/logs. Collection pressure does not widen network; spool-full pauses new jobs if required manifest durability cannot be maintained.

Implement a small filesystem/S3-backed UI service in `nixos-pi-ap` under an unprivileged user on management loopback, with read-only evidence credential and no controller socket. Stream bounded parsing, escaped text, no rendered executable HTML/Markdown, external artifact fetches or guest URLs. Show SHA/digests, provenance, missingness, denial versus requested/allowed versus successful-unknown, and uncertain guest process/step joins. IP/PTR/CNAME/shared edge never become invented approvals. Candidate selection defaults to exact hostname/443; subtree requires explicit operator choice and displayed expansion.

Separate proposal helper has only fixed-policy-repository branch/PR rights, no protected-branch merge/bypass or general command execution. Revalidate strict data, compare base SHA, produce bounded structured diff, CSRF/origin protection and operator confirmation. Human policy-owner approval/merge alone changes authority; only future admissions see the change. No live approval queue. Provider evidence strings never become shell, templates, authority URLs or raw config.

## 6. Ordered implementation and acceptance

All engineering tasks include delegated implementation and independent source/diff/test review. Epic `task-2z5` contains the 18 tasks below, with acceptance criteria, repository ownership and blocking dependencies; evidence `tasks.json` preserves the reviewed definitions.

**NOW, foundation (T01–T04):** source/synthetic-tap contracts/fixtures and bounded compatibility/network spike (actual Firecracker attachment is a later runtime gate); pinned packages and images; host module/storage. Acceptance: evaluated outputs, secret-free bootable QCOW2 and OCI/kernel artifacts, release identities and reproducible-source availability. These do not wait for real Proxmox settings, GitHub App or policy location. Spike failure stops unsafe datapath work, not image construction.

**NOW, enforcement (T05–T10):** schema/compiler, host isolation, FireActions lifecycle adapter, fenced admission/recovery, guest hook and proxy integration, destructive revocation/snapshot tests. Ownership: FireActions modifies manager/agent boundaries; nixos-pi-ap owns controller, policy/proxy/firewall modules and tests. Acceptance: unit tests for parser/state races; NixOS VM tests with synthetic taps/proxies and native NAT; T10 prepares the runnable fixture suite and records any available nested-KVM lab results for actual Firecracker lifecycle, simultaneous A/B SHA isolation, failed fetch, lost ACK and deadline teardown. Fixture probes after helper failure are not runner `always()` proof. T10 readiness can complete without an external KVM lab; target runtime PASS is mandatory in T16. Controller SIGKILL and hang tests keep baseline/run tunnels open with restart disabled and prove the outage bound. T10 does **not** depend on UI, S3 or real GitHub.

**NOW, evidence/review (T11–T14):** S3 capability/transport decision and adapter fixtures, host capture/spool, workflow bounded publisher integration, UI/proposals. gh-agentic-workflows changes its actual private publisher/wrapper/docs/tests, retaining CargoWall pins/ergonomics while repinning the changed private transport; nixos-pi-ap owns host/UI services. Synthetic transport tests verify cross-prefix denial/readback failure/bounds and malicious evidence, not actual provider grants. UI test proves PR-only authority and future-snapshot behavior; reporting does not gate T10.

**Artifact readiness and operations (T15):** refresh cross-repository pins after T07/T09, rebuild final host/guest/helper outputs and publish exact integrated revisions/digests, fixture readiness/runtime status and installation/update runbook before Proxmox configuration. On a clean offline host import into the configured containerd namespace and unpack into devmapper; verify the exact `Never` digest boots when KVM is available (otherwise T16 must execute that boot). Include offline import path, startup-disabled provisioning, storage/recovery and manual drain.

**OPERATOR/deployment (T16–T18):** after artifacts are ready, operator supplies capacity/storage/admin data and confirms nested KVM on disposable Proxmox VM; run fixture proof first. No separate KVM lab is prerequisite to installing a disabled, secret-free host: T16 consumes ready artifacts/suite and supplies the target KVM environment, then must pass fixture enforcement before T17. Then register GitHub App/install only intended repo(s), provision protected policy authority, runtime credentials, verify actual S3 isolation/retention and execute secret-free GitHub bootstrap workload. UI deployment/proposal verification can wait for T18 and must not gate minimal T17 bootstrap. Finally development/assistant representative E2E, review→PR→merge→next job, observed telemetry missingness and failure recovery. Record concrete versions, performance and concurrency headroom. No build or synthetic test is substituted for nested KVM or provider access-control evidence.

Manual updates: a controller maintenance lock prevents new allocation/admission, terminate prewarmed idle guests and revoke baseline so they cannot continue polling; verify zero admissible idle guests. Wait finite leases for active guests or explicitly terminate at the drain deadline. Assignment racing maintenance may fail admission; do not claim lossless graceful draining. `Pool.Pause` only stops scaling and `Stop` kills VMs, so neither alone satisfies this contract. Apply reviewed system generation, reboot if needed, quarantine/reconcile and rerun network/KVM smoke before unpausing. Guest image changes affect new guests only. Emergency revocation terminates affected generations. Rehearse console recovery and previous generation with compatible persistent-state migration/backup; Proxmox snapshots alone are not proven rollback.

## 7. Questions, unknowns and stop conditions

At most three user question batches, with provisional defaults allowing engineering now:

1. Where should approved policy live (repository and protected branch/ref), and who owns required review? Default fixed `policies.json` on protected `approved`; answer gates production authority/proposal credentials, not fixtures/images.
2. Which first development and assistant workloads should be exercised, and expected initial concurrency/capacity? Default two total guests, strict proxy-compatible workloads; answer gates final sizing/tool preinstalls and production endpoint policy, not initial artifacts.
3. Is loopback UI through an SSH management tunnel acceptable, or what existing management-only admin reachability is required? Default no public listener; answer gates deployment binding/auth setup, not local UI implementation.

Engineering resolutions are tasks, not user library choices: toolchain/runtime/image/source pin compatibility T02–T04; static tap versus scoped CNI and trusted ingress T01/T06; runner hook/proxy/BPF/bootstrap compatibility T09/T17; lifecycle cleanup/recovery/drain T08/T10/T15; provider least privilege T11/T17; parsing/UI authority T05/T14; real nested KVM/resources T16/T18. Failed proxy compatibility stays closed—no direct internet fallback. Missing nested KVM stops installation workload tests, not completed builds. Missing branch protection blocks production authority. Missing provider scoping blocks guest evidence deployment, not secret-free host enforcement. No optional broker/TLS interception/cancellation-feed expansion is silently assumed complete.

## 8. Next steps and limitations

The plan was established on 2026-12-09 after Sol drafting, `gpt-6-astra` review, correction, final Astra **PASS**, and parent source/diff/native-final review. Review evidence is in workspace `.workflow-evidence/full-implementation-plan-1/{review.md,resolution.md,final-review.md}`. The reviewed design is unchanged by this post-review backlog index.

Astra's five required corrections addressed the test-only secret-free registration seam, controller-outage revocation, generation-scoped trace context/transport/pins, feasible target-KVM sequencing, and final artifact repinning/devmapper unpack. These corrections are reflected in the component contracts and task acceptance criteria.

### Created implementation backlog

Epic: **`task-2z5` — single-VM FireActions platform**. Run `bd` from the workspace root, not repository subdirectories. Use `bd show <id>` for full scope/acceptance and `bd ready --parent task-2z5` for available work.

| Plan task | Bead | Deliverable | Blocking plan tasks |
| --- | --- | --- | --- |
| T01 | `task-2z5.1` | Trusted guest attachment and lifecycle contract spike | — |
| T02 | `task-2z5.2` | Pinned build inputs and existing FireActions package | — |
| T03 | `task-2z5.3` | Fixture, development and assistant guest artifacts | T02 |
| T04 | `task-2z5.4` | Host module, storage and installable disk | T02 |
| T05 | `task-2z5.5` | Strict Git schema, immutable fetch and compiler | T02 |
| T06 | `task-2z5.6` | Host datapath and isolated generation proxies | T01, T04, T05 |
| T07 | `task-2z5.7` | FireActions allocation/revocation lifecycle integration | T01, T02 |
| T08 | `task-2z5.8` | Fenced admission, teardown and restart quarantine | T05, T06, T07 |
| T09 | `task-2z5.9` | Bounded guest admission hook and proxy propagation | T03, T07, T08 |
| T10 | `task-2z5.10` | Secret-free enforcement fixture suite | T03, T04, T06, T07, T08, T09 |
| T11 | `task-2z5.11` | S3 capability decision and narrow evidence transport | — |
| T12 | `task-2z5.12` | Host manifests, proxy decisions and bypass evidence | T08, T11 |
| T13 | `task-2z5.13` | Bounded private CargoWall capture/upload integration | T09, T11 |
| T14 | `task-2z5.14` | Management-only evidence UI and Git proposals | T05, T11, T12, T13 |
| T15 | `task-2z5.15` | Integrated artifacts and install/update/recovery runbook | T03, T04, T07, T08, T09, T10 |
| T16 | `task-2z5.16` | Proxmox installation and target nested-KVM fixture proof | T10, T15 |
| T17 | `task-2z5.17` | Protected authority, runtime integrations and real bootstrap | T11, T12, T13, T16 |
| T18 | `task-2z5.18` | Representative E2E, reviewed changes and operational recovery | T14, T17 |

Start T01 and T02; T11 can proceed independently with synthetic provider adapters. Answer the three §7 deployment questions while image/enforcement work advances. Proxmox installation follows prepared artifacts, and actual target fixture PASS precedes real GitHub integration. No implementation task has been claimed or completed by this planning session.

This is source-grounded planning, not implemented or validated infrastructure. Prior research reports matcher and Git object-pinning probes twice passing, plus publisher fixtures: 10 discovered, 8 passed, 2 skipped (native nugs/OTLP decoder unavailable). Those prior tests establish narrow source/transport behavior only; they were not rerun here. No new builds/tests/downloads, infrastructure mutations, private S3 access or credential inspection occurred. The highest-risk unresolved proof is trusted preboot tap mapping with complete revocation/restart behavior; isolate and settle that early, rather than letting a UI or optimistic CNI diagram conceal it.
