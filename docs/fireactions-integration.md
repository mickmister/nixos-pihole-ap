# FireActions on NixOS: integration research

> **2026-12-09:** The FireActions architecture below is superseded by the
> [full implementation plan](fireactions-implementation-plan.md). Retained as
> historical integration research; Pi scope and prior evidence are preserved.

## Recommendation and status

**Start with B: a minimal local package/systemd integration for a deliberately
selected upstream FireActions release, one restricted trusted pool on one NixOS
runner-host VM.** Add another isolated runner-host instance only when a second
profile is required. This avoids porting a larger community stack before proving
nested KVM and strict egress. It is a recommendation, **not a dependency selection
or pin**. This change contains documentation only; no build, boot, runtime or
hardware validation has occurred (Nix is absent).

Strict explicit-proxy-compatible agents remain the first workload. Whitelist-only
is a proposed default; unsupported strict behavior stays closed. No custom CA/TLS
interception or automatic lab-passthrough fallback is selected. Pi hardware is
confirmed as **Raspberry Pi 4 Model B**; RAM and USB Ethernet adapter remain unknown.

## Inspected primary evidence

Immutable source references below are research baselines, not project inputs:

- **U:** `hostinger/fireactions` main at
  `c275dc49d283bd4c322f967ddd87e86c21bf0a28`; GitHub's latest-release response
  identifies [v2.2.2][release] at this commit and its [release manifest][manifest]
  also says 2.2.2. Prefer actual code over stale installation examples.
- **C:** `thpham/nixos-fireactions` main at
  `5a021dd187e6f7fb7ded023e85a50a8fa8fd8dce`. Its actual [package][cpkg]
  fetches upstream **v0.4.0**, resolved to
  `732b24515a44b51519664b4b7578dd09e15452a6` ([old config][oldconfig],
  [old pool][oldpool]). This is not a v2 package.
- **N:** nixpkgs `nixos-25.11` resolved for inspection to
  `b6018f87da91d19d0ab4cf979885689b469cdd41`; [github-runners module][nmodule],
  [options][noptions] and [service][nservice]. This establishes a native GitHub
  runner module, not native FireActions orchestration.
- GitHub's living [runner routing documentation][routing] and
  [security guidance][security] are service documentation, not versioned APIs.
  Exact fetched copies and source files are retained beside the research assignment.

## Alternatives

| Option | Benefits | Costs / selection gates | Assessment |
| --- | --- | --- | --- |
| **A. Pin/reuse community NixOS FireActions** | Package, systemd, kernel, CNI, bridge, containerd/devmapper and runtime secret injection already described in Nix | Targets v0.4.0; patch/schema/network audit and supported nixpkgs build required. Shared infrastructure and cache option references increase integration surface | Useful reference, not a drop-in current-upstream solution |
| **B. Minimal local package + module** | Explicit version/schema, small target-only interface; no caches, Gitea/GitLab or fleet tooling | Own packaging, hashes, toolchain, service privileges, storage lifecycle, CNI, secret handling, tests and updates | Recommended first candidate, conditional on gates below |
| **C. nixpkgs github-runners + custom microVM lifecycle** | Maintained NixOS runner service, labels/groups and ephemeral registration options | Must design VM scheduling, guest provisioning, teardown and trusted networking; running Runner.Listener on host is not FireActions | Materially different architecture; consider only if abandoning FireActions is acceptable |

### Why not simply override A's package?

The [community package][cpkg] disables tests, has an empty package-maintainer list,
and applies exact substitutions to `server/pool.go`: MMDS v2 to v1 and cloud-init
metadata layout changes. Rebase and threat-review those patches rather than carry
them forward blindly. Upstream's [license][ulicense] is Apache-2.0; the community
[README][creadme] declares MIT, but its inspected tree has no standalone LICENSE.
Confirm reuse/attribution terms before copying module code; the package's Apache
metadata describes upstream, not all surrounding Nix code.

Community [options][coptions] expose `maxRunners`/`minRunners`; its [service][cservice]
generates `max_runners`/`min_runners`, metadata and `cni_conf_dir`/`cni_bin_dirs`.
At U, [PoolConfig][upool] instead uses `replicas` (plus lifecycle/log limits), and
[FirecrackerConfig][uconfig] has no configurable CNI path/name fields. Even at
v0.4.0 those path fields are absent and [old pool code][oldpool] hardcodes paths.
The decoder uses ordinary YAML `Decode`, not strict unknown-field rejection:
syntactically accepted configuration is not proof that fields take effect.
A package override alone can silently lose intended scaling/network settings.

The community service registers a bridge with `microvm-base`, references
`services.registry-cache` options and shared kernel/plugin internals. Caching is
optional, not inherently required, but those module interfaces must be present or
refactored. Its [bridge module][cbridge] trusts every registered bridge in the
NixOS firewall. [CNI][cservice] sets `ipMasq = true`, default IPv4 route, host-local
IPAM, firewall and tc-redirect-tap plugins. [Shared base][cbase] additionally enables
NAT for bridge interfaces/subnets, using the first bridge's external interface.
The service's nftables forward chain has policy accept and explicitly permits
VM-to-external traffic after selected lateral/link-local/rate-limit drops. It is
**not proxy-only/default-deny egress**. Comments about isolation are not runtime
proof; audit host access (including other private host addresses), IPv6, rule
ordering/conntrack and bridge filtering. No custom CA/cache features are needed.

B still needs real infrastructure: Firecracker, a compatible kernel and guest
agent/image, containerd with devmapper thin provisioning, CNI bridge/IPAM/firewall
plugins and tc-redirect-tap. U's [go.mod][gomod] specifies Go **1.26.0**, containerd
client **1.7.36** and Firecracker Go SDK **1.0.0**. These are source dependencies,
not a proven daemon/binary compatibility matrix. Upstream [installation][install]
examples mention Firecracker 1.9.1, containerd 1.7.24 and CNI plugins 1.6.1 (and
an older FireActions example); do not treat them as tested latest versions.
Before selection, prove toolchain availability in chosen pinned nixpkgs, package
hashes/tests, binary/daemon/plugin/kernel compatibility and reproducible guest
images. Do not choose old upstream solely to fit a convenient package.

N's service runs `Runner.Listener`, registers labels/group, and optionally uses
`--ephemeral` with service restart. That does not itself create/destroy isolated
microVMs or implement FireActions' image/pool/JIT lifecycle.

## Pool identity and architecture

At U, [runner config][uconfig] requires organization, numeric `group_id`, labels,
image and pull policy. [Pool creation][upool] passes group ID and labels to
`GenerateOrgJITConfig`. Pool names are local orchestration identifiers, not
GitHub runner-group names.

The same code constructs CNI with **`NetworkName: "fireactions"`,
`ConfDir: "/etc/cni/net.d"`, `BinPath: ["/opt/cni/bin"]`** for every pool.
Per-pool interface options are rate limiters, not network selectors. Thus two
pools in one instance do **not** establish independent enforcement paths.
Changing labels or adding two conflists does not bind a pool to a different
network. Separate processes alone on the same host still see the same global
paths/network unless deliberately isolated.

Smallest multi-profile approach: one NixOS runner-host VM/FireActions instance per
trusted profile, each with its own CNI and trusted egress segment/proxy ingress.
The same `fireactions` network name can exist independently in those VMs.
Alternative designs need isolated mount/network namespaces and custom CNI policy
with proven lifecycle binding, or an upstream change exposing per-pool network
selection. A custom plugin cannot assume the current call supplies trusted pool
identity. Defer per-job identities and dynamic grants until pool boundaries work.

```mermaid
flowchart TD
  GH[GitHub organization: repository and runner-group access] -->|group + labels schedule only| FA
  P[Proxmox hypervisor: nested KVM and VM isolation] --> H
  subgraph H[NixOS runner-host VM: restricted profile]
    FA[FireActions manager: App secret and image management] --> G[Ephemeral job microVMs: separate versioned image]
    G --> C[Host-controlled CNI and anti-spoofing: default-deny]
    FA --> M[Separate host management and infrastructure egress]
  end
  C -->|dedicated trusted ingress or proxy identity| PI[Pi 4 Model B gateway: firewall, DNS, explicit proxy]
  PI -->|profile allowlist| NET[Approved destinations]
  H2[Optional second NixOS host instance and pool] -->|distinct trusted enforcement path| PI
```

This is a proposed architecture, not existing wiring. Keep Proxmox hypervisor,
NixOS runner-host image, ephemeral guest image, and Pi gateway distinct. Host
GitHub App credentials, containerd socket, management API/metrics and image-fetch
traffic must not become guest privileges. Restrict management listeners and keep
secrets out of the Nix store, guest images and logs.

### Illustrative selection (U / v2.2.2 schema)

An organization administrator first creates runner group `restricted-egress`,
records its numeric ID (example **42** below), and authorizes only intended
repositories/workflows where supported by the GitHub plan. Configure this host's
restricted pool to register into that group. This is a **pool fragment**, not a
complete deployable server config; supply a verified digest-pinned image,
compatible kernel/Firecracker settings, credentials, storage and CNI separately.
Angle-bracket values are placeholders, not working image references.

```yaml
# Fragment of upstream FireActions server YAML at U (not community Nix options)
pools:
  - name: restricted
    replicas: 1
    runner:
      name: restricted
      organization: example-org
      group_id: 42
      labels: [self-hosted, linux, x64, net-restricted]
      image: "<verified-runner-image>@sha256:<digest>"
      image_pull_policy: IfNotPresent
    # firecracker: ... required compatible binary/kernel/machine config omitted
```

Matching valid GitHub workflow/job syntax, assuming a compatible guest with `sh`:

```yaml
name: Restricted smoke test
on: workflow_dispatch
permissions:
  contents: read
jobs:
  smoke:
    runs-on:
      group: restricted-egress
      labels: net-restricted
    steps:
      - name: Run on restricted pool
        run: printf '%s\n' 'restricted pool scheduling smoke test'
```

GitHub requires **both** group membership and matching labels ([routing][routing]).
This smoke test demonstrates selection only, not egress enforcement. Workflow
configuration chooses among preauthorized pools; it must not mint network grants.
A writer able to edit a workflow can change `runs-on`. Do not expose broader pools
to the same untrusted repositories and expect labels or a profile input to protect
them. Use runner-group repository/workflow access restrictions, protected review
and least-privilege App/token permissions. Avoid privileged execution of untrusted
PR/fork code, especially workflows combining `pull_request_target` secrets with
untrusted checkout. Ephemeral guests do not remove that risk ([security][security]).

## Enforcement gaps and risk gates

- Bind profile policy **server-side** to trusted host/pool ingress or proxy
  identity. Root in a guest can alter IP/MAC, routes, DNS and proxy environment;
  guest-held claims/credentials alone are not trustworthy profile identity.
- NAT can hide all guests behind the manager's address. Preserve a distinct
  enforcement path before NAT or use a trusted proxy attachment; do not grant
  guest traffic the host's broader policy. Two pools alone prove nothing here.
- Test default deny of direct TCP/UDP, IPv6, QUIC, alternate DNS/DoH paths,
  private/management addresses, cross-guest/profile traffic and source spoofing.
  Allow only required bootstrap/DNS/proxy paths; proxy failure must fail closed.
- Without selected custom CA/TLS interception, CONNECT authority filtering does
  not inspect encrypted requests or guarantee perfect domain containment:
  allowed services can tunnel/relay traffic; shared hosting, redirects, DNS and
  authority/TLS mismatches need an explicit policy and adversarial tests.
- GitHub runner/control/artifact connectivity may require extra destinations and
  may not fully honor a proxy. Measure a representative agent + Actions workload;
  do not silently broaden policy when unsupported. Separate job and infrastructure
  allowlists; pin/verify guest artifacts independently of host generations.

## Ordered first implementation slice and acceptance

1. **Select inputs only after compatibility review:** choose pinned nixpkgs,
   upstream release, kernel, Firecracker/containerd/CNI/plugin versions and verified
   guest image; resolve Go 1.26 availability and licenses. Build/evaluate a minimal
   target-only module with runtime secrets, service ordering, storage lifecycle
   and restricted API. Gate: reproducible builds/config validation and no secrets
   in store/logs; ignored YAML fields cannot count as working configuration.
2. **Disposable Proxmox lab host, one restricted pool:** prove `/dev/kvm`, nested
   Firecracker launch, devmapper capacity/recovery, image-to-agent compatibility,
   JIT registration, single job execution and guest deregistration/cleanup.
   Gate: record actual versions and runtime evidence; no production/untrusted PRs.
3. **Enforce before expanding workloads:** establish trusted restricted ingress
   distinct from management, default-deny host/guest rules and explicit proxy.
   Gate: permitted agent request succeeds; bypass/spoofing/cross-guest tests fail,
   including reboot, proxy outage, stale connections and policy revocation.
4. **Add a second profile only if needed:** use a second isolated host instance
   initially. Gate: group+label jobs hit intended instances; changing workflow
   labels or spoofing guest claims cannot acquire another profile's grants.
   Test inter-profile denial with packet captures/counters at the enforcement point.
5. **Manual host-generation update/reboot rehearsal:** establish no-new-jobs
   before stopping, wait for active jobs or explicitly cancel them under an
   agreed timeout, update and reboot, then verify KVM, runner lifecycle, network
   isolation, policy and cleanup. U's pool `pause` only prevents scaling; existing
   idle runners can still accept jobs. Its `Stop` stops VMs, so pause/service stop
   is **not** proven graceful draining. Gate: demonstrate admission control and
   active-job handling, plus console recovery and a tested previous generation.

Only later consider a shared release mechanism or optional Proxmox runner-host
OTA; neither is prerequisite for the gateway/runners. Proxmox hypervisor updates
are a separate operator responsibility. Snapshots/NixOS generations alone do not
prove unattended rollback. Guest image replacement applies to new guests; decide
explicitly what happens to active ones rather than changing them in place.

Remaining practical inputs: Proxmox CPU/nested-KVM support, host storage/capacity
and architecture; GitHub organization/plan, authorized repositories and available
group/workflow restrictions; first real agent workload and destination set; actual
Pi RAM, USB NIC chipset, VLAN/physical wiring and trustworthy ingress; tolerated
job interruption and recovery window. These are deployment constraints, not a
request to choose libraries. No runtime compatibility, containment or rollback
claim is established by this source review.

[release]: https://github.com/hostinger/fireactions/releases/tag/v2.2.2
[manifest]: https://github.com/hostinger/fireactions/blob/c275dc49d283bd4c322f967ddd87e86c21bf0a28/.release-please-manifest.json
[uconfig]: https://github.com/hostinger/fireactions/blob/c275dc49d283bd4c322f967ddd87e86c21bf0a28/server/config.go
[upool]: https://github.com/hostinger/fireactions/blob/c275dc49d283bd4c322f967ddd87e86c21bf0a28/server/pool.go
[gomod]: https://github.com/hostinger/fireactions/blob/c275dc49d283bd4c322f967ddd87e86c21bf0a28/go.mod
[install]: https://github.com/hostinger/fireactions/blob/c275dc49d283bd4c322f967ddd87e86c21bf0a28/docs/user-guide/installation.md
[ulicense]: https://github.com/hostinger/fireactions/blob/c275dc49d283bd4c322f967ddd87e86c21bf0a28/LICENSE
[oldconfig]: https://github.com/hostinger/fireactions/blob/732b24515a44b51519664b4b7578dd09e15452a6/server/config.go
[oldpool]: https://github.com/hostinger/fireactions/blob/732b24515a44b51519664b4b7578dd09e15452a6/server/pool.go
[cpkg]: https://github.com/thpham/nixos-fireactions/blob/5a021dd187e6f7fb7ded023e85a50a8fa8fd8dce/pkgs/fireactions.nix
[coptions]: https://github.com/thpham/nixos-fireactions/blob/5a021dd187e6f7fb7ded023e85a50a8fa8fd8dce/modules/fireactions/default.nix
[cservice]: https://github.com/thpham/nixos-fireactions/blob/5a021dd187e6f7fb7ded023e85a50a8fa8fd8dce/modules/fireactions/services.nix
[cbridge]: https://github.com/thpham/nixos-fireactions/blob/5a021dd187e6f7fb7ded023e85a50a8fa8fd8dce/modules/microvm-base/bridge.nix
[cbase]: https://github.com/thpham/nixos-fireactions/blob/5a021dd187e6f7fb7ded023e85a50a8fa8fd8dce/modules/microvm-base/default.nix
[creadme]: https://github.com/thpham/nixos-fireactions/blob/5a021dd187e6f7fb7ded023e85a50a8fa8fd8dce/README.md
[nmodule]: https://github.com/NixOS/nixpkgs/blob/b6018f87da91d19d0ab4cf979885689b469cdd41/nixos/modules/services/continuous-integration/github-runners.nix
[noptions]: https://github.com/NixOS/nixpkgs/blob/b6018f87da91d19d0ab4cf979885689b469cdd41/nixos/modules/services/continuous-integration/github-runner/options.nix
[nservice]: https://github.com/NixOS/nixpkgs/blob/b6018f87da91d19d0ab4cf979885689b469cdd41/nixos/modules/services/continuous-integration/github-runner/service.nix
[routing]: https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/use-in-a-workflow
[security]: https://docs.github.com/en/actions/reference/security/secure-use
