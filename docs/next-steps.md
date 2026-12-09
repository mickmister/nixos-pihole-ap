# Multi-image foundation and first milestones

> **2026-12-09:** FireActions architecture and implementation ordering below are
> superseded by the [full implementation plan](fireactions-implementation-plan.md).
> Pi scope and prior research remain unchanged.

## Goal

Build reusable NixOS targets in one repository: a Pi security gateway and a
Proxmox FireActions host, sharing small common modules but independent image,
service and update choices.

## Decisions and assumptions

The initial form response authorizes implementation and selects both
foundation/risk experiments and a routing-first lab image. Strict
proxy-compatible agents are the first client class. An ordinary-client profile,
non-HTTPS exceptions and custom CA support were not selected. The follow-up
adds FireActions and requests a multi-purpose repository.

Proposed defaults, open to correction: whitelist-only gateway; optional explicit
lab passthrough later; one policy profile per trusted client/segment; one
restricted FireActions runner group initially; x86_64 Proxmox host VM; manual
runner-host updates initially. Raspberry Pi 4 Model B is confirmed; RAM and USB
Ethernet adapter remain unknown. Actual deployment, trusted runner networking and
representative agent workloads still need validation. See the
[FireActions integration research](fireactions-integration.md) for exact source
versions, alternatives and acceptance gates; no dependencies are selected yet.

## Design

```mermaid
flowchart TD
  common[Small shared NixOS defaults] --> pi[Pi gateway target]
  common --> runner[FireActions host target]
  pihw[Verified Pi 4 boot and Ethernet] --> pi
  qemu[Proxmox QEMU guest platform] --> runner
  gateway[Gateway DNS, firewall, proxy and dashboard] --> pi
  fireactions[FireActions service and isolated guest egress] --> runner
  pi --> sd[SD factory image and Pi system closure]
  runner --> disk[Proxmox factory disk and runner host closure]
  runner --> guests[Separately versioned ephemeral job microVM images]
```

Each target owns its boot configuration, persistent state and update policy.
Share build/release machinery once a concrete need exists; do not make a shared
updater mandatory. The diagram includes future modules, not completed services.

### Whitelist versus initial passthrough

Use whitelist-only from the start to exercise the real failure behavior. Bring
up management, DHCP and local DNS first, then one explicitly allowed proxy
destination and a representative agent request. Infrastructure bootstrap traffic
has separate host policy; it does not require unrestricted client forwarding.

For diagnosing basic WAN/adapter/NAT problems, an explicit **lab passthrough**
mode can be useful. This would allow routed public-internet egress only on a
selected lab ingress while retaining private/upstream-network denial, input
filtering, management separation and isolation. It is not transparent L2
bridging or strict domain containment. Never use passthrough as an automatic
fallback when policy, provisioning, DNS or proxy startup fails. Switching back
must revoke existing broad flows. This mode is proposed, not implemented.

### FireActions identity

The simplest useful separation is trusted host infrastructure versus restricted
job guests. NAT hides identities from an external Pi, so the guest group must
reach enforcement through a separate trusted segment or trusted proxy identity.
Proxmox isolation, host CNI rules and the proxy path must prevent guest spoofing
and bypass. A root-capable hostile guest cannot be identified by an unverified
source IP or guest-held claim alone.

Separate per-job profiles are possible design work, not an existing FireActions
guarantee. They require binding job lifecycle to trusted interfaces or proxy
identity and cleaning up policy on teardown. Start with one trusted restricted pool; when jobs need different grants, select
among preauthorized pools using GitHub runner group plus labels. Labels are
scheduling metadata, not network authorization. At the inspected upstream version,
all pools use the same hardcoded CNI network and paths; begin with separate
runner-host instances for independent profiles, not two pools sharing one NAT. Ephemeral microVMs isolate job execution but still
need network restrictions if containment is the goal.

### Updates per target

| Target | First approach | Automatic update gate |
| --- | --- | --- |
| Pi gateway | Build factory image and system closure; controlled lab updates | Authenticated/fresh releases, health checks, quarantine and verified physical boot fallback/watchdog |
| FireActions host VM | Explicit generation update and planned restart | Job draining, reboot/recovery policy, nested KVM and guest-network health; Proxmox console/recovery path |
| Job microVMs | Pin guest image per pool and replace disposable guests | Verify/pin new image, then use for newly scheduled jobs; handle active guests deliberately |

A Proxmox snapshot can aid operator recovery but is not an unattended rollback
mechanism by itself. Reusing NixOS generation updates is reasonable; automatic
rollout is not necessarily easy just because both hosts run NixOS.

## Build plan

1. Preserve the completed module-only composition foundation; record Pi Model B
   RAM/adapter details, initial trusted profiles and first real agent task. Use the
   FireActions research recommendation (minimal local package/module candidate)
   subject to toolchain, schema, licensing and runtime compatibility gates.
2. Add stable pinned nixpkgs/hardware inputs and `flake.lock`, Pi hardware
   composition, independent system/image outputs and evaluation checks. Build
   the first single-client Ethernet lab image. Keep management provisioning and
   gateway-originated connectivity distinct from client grants.
3. In parallel with the lab work, investigate strict explicit-proxy behavior
   without assumed TLS interception, and physical Pi boot fallback/watchdog.
   Record failures and architectural consequences before dashboard/OTA work.
4. Implement ingress identity and default-deny routing with meaningful VM tests;
   add DNS/policy persistence, approvals and proxy enforcement with revocation
   and bypass tests. Bring up one representative agent workflow.
5. Add the Proxmox disk builder and selected FireActions integration only after
   compatibility review; prove nested KVM and a disposable job in the lab. Establish
   separate host and restricted-pool enforcement before real workloads, then test
   bypass/spoofing and optionally a second isolated profile. Follow the ordered
   [implementation gates](fireactions-integration.md#ordered-first-implementation-slice-and-acceptance).
   Pool pause only prevents scaling, not job admission: prove no-new-jobs and an
   explicit active-job policy before manual generation updates/reboots.
6. Add target-specific CI/release artifacts and provisioning, then Pi OTA after
   physical recovery evidence. Revisit optional FireActions host auto-updates
   after manual updates and job draining are understood.

## Concerns and expansions

Per-job grants add orchestration and teardown complexity; implement only if a
shared restricted runner profile is insufficient. RAUC A/B adds storage/layout
and recovery integration; evaluate only if native Pi recovery cannot meet the
specified unattended requirement. Wi-Fi, additional client classes, registry
caches and a fleet deployment framework are not needed for this first slice.
