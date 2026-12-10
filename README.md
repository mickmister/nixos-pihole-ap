# NixOS images

A shared repository for purpose-built NixOS systems. Initial targets are an
Ethernet-first Raspberry Pi 4 security gateway and a Proxmox VM hosting
FireActions/Firecracker runners.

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

**Current status:** pinned x86_64 build/package foundation, not a bootable image
or an implemented gateway/runner service. FireActions builds locally under Nix
with its full upstream unit suite; runtime binary contracts also pass. Kernel
build/boot and full image acceptance remain separate gates. See
[build foundation](docs/build-foundation.md) for pins, commands and limitations. The flake exports `nixosModules.common`,
`proxmoxGuest`, `piGateway`, and `fireactionsProxmox`. There are no image packages
or `nixosConfigurations` yet. Target modules deliberately do not choose disks,
credentials, interface names, or an installation `system.stateVersion`.

The flake locks nixpkgs 26.11 at an exact revision and content hash. Package
outputs target x86_64-linux only; existing Pi modules remain exported without a
Pi build dependency. The minimal SHA-pinned Actions workflow builds packages
and the guest kernel; it does not publish a release or claim a deployable image.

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
