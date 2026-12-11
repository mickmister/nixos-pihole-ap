# NixOS images

A shared repository for purpose-built NixOS systems. Initial targets are an
Ethernet-first Raspberry Pi 4 security gateway and a Proxmox VM hosting
FireActions/Firecracker runners.

## Bootstrap and deployment

See [manual pull-based host updates](docs/bootstrap-updates.md) for the one-time
bootstrap, runtime-injected administrator key, isolated management commissioning,
and pending target acceptance gates. [Swamp deployment](docs/swamp-deployment.md)
maintains the original commissioning definitions and explicitly old image pins.

## Structure

```text
flake.nix / flake.lock           Pinned packages/checks and exported NixOS modules
modules/
  common/default.nix             Shared host defaults, without appliance roles
  gateway/README.md              Gateway role scope and enforcement gates
  fireactions/README.md          Runner-host role scope and integration checks
hardware/
  raspberry-pi-4/README.md        Pi boot/adapter validation requirements
  proxmox/default.nix            QEMU guest integration, independent of role
targets/
  pi-gateway/default.nix         Pi gateway composition entry point
  fireactions-proxmox/default.nix Runner VM composition entry point
images/README.md                 Image formats and future build-output contract
hosts/README.md                  Future machine-specific configuration
tests/README.md                  Integration and physical acceptance plan
docs/next-steps.md               Decisions, assumptions, and staged build plan
```

**Current status:** real x86_64 host QCOW2/system-closure and fixture/development/
assistant OCI-compatible image derivations, a host service/storage/supervisor
foundation, and artifact-publishing CI are implemented. Nix evaluation passes;
actual final image/kernel builds and boot acceptance are **pendingCI**, not PASS.
Controller/proxy/lifecycle/helper and local evidence/proposal integration are
implemented with isolated local fixture checks; target KVM/systemd/runner gates
are not passed. Host-only offline storage export/reader and exclusive-owner
retention are implemented; real storage IAM/retention remain T17 gates. Existing
agent/provider command installation and selection are deployment inputs under the
approved plan; actual development/assistant Hello World remains T18.
See the [complete delivery/operations runbook](docs/delivery-runbook.md),
[host/guest build and install contracts](docs/host-guest-images.md) and
[build foundation](docs/build-foundation.md). The flake preserves module exports
`common`, `proxmoxGuest`, `piGateway`, `fireactionsProxmox`, and adds
`nixosConfigurations.fireactions-proxmox`. Factory SSH and manager startup are off;
no credentials ship. No gateway implementation or production acceptance is claimed.

The flake locks nixpkgs 26.11 at an exact revision and content hash. Package
outputs target x86_64-linux only; existing Pi modules remain exported without a
Pi build dependency. SHA-pinned Actions builds the host, guests and ELF kernel,
checks actual formats, and uploads checksummed artifacts with honest pending
integration/boot gates; it does not publish a production release.

## Composition rules

Shared modules contain only settings genuinely common to both targets.
Hardware modules handle platform/boot integration; role modules handle services;
target entry points compose them. `hosts/` will contain individual deployments,
while `images/` will describe factory media. A running host update is distinct
from replacing its factory image.

Gateway forwarding, Pi-hole, proxy policy, Tailscale provisioning and OTA must
not become implicit dependencies of every image. FireActions host settings must
not leak into the Pi target. Each target opts into its own update mechanism.

## Next discussion

See [the plan](docs/next-steps.md) for whitelist versus lab passthrough,
FireActions guest profiles, target-specific updates, and the next build gates.
The [FireActions integration options](docs/fireactions-integration.md) compare
community reuse with a minimal local NixOS integration, including trusted-pool
selection, source compatibility and network acceptance gates. This is research,
not a dependency pin or implemented runner service.
The gateway's full requirements are in
[issue #1](https://github.com/mickmister/nixos-pihole-ap/issues/1).
