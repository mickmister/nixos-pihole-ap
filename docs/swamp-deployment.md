# Swamp appliance extension and site migration

Reusable package: [`extensions/behaviors/fireactions`](../extensions/behaviors/fireactions/README.md).
It now implements a narrow existing-isolated-SDN commissioning path; it is still
pre-alpha, unreviewed and NOT target accepted. Manifest: `extensions/fireactions.yaml`.
Read supported-version commands, external approval contracts and publication gates before use.
V1 scope remains updateable appliance only: no runner registration/jobs, authority
credentials, runtime storage integration, monitoring or drain.

## Preserve existing Mac/site workspace (no reinitialization or secret copy)

This checkout retains the existing tracked `.swamp.yaml`, `models/`, `vaults/`
and `proxmox-ca.pem` in place. They are now ignored for **future untracked** files;
ignore rules do not untrack existing files. Parent must explicitly authorize and
stage `git rm --cached` for those paths before the reusable-source migration is
complete. This leaves the Mac's local files, definition IDs, vault configuration
and data references intact; do not run `swamp init --force`, regenerate IDs or copy
vault keys. No real vault state was read. Values were never tracked here.

The four original local commissioning/research TypeScript files are restored
byte-for-byte at ORIGINAL `extensions/models/` paths, with explicit per-file
ignores and deliverySource/source-manifest exclusions. The additional ignored
`site-local/commissioning/extensions/models/` archive remains only a backup.
Original relative private imports remain runnable with the existing Mac pulled
upstream installation; no moved-relative-import migration is required. Preserve
newer Mac edits, definition IDs and historical artifact pins. Do not reuse old
commissioning disks as if they contained new bootstrap changes.

Exact parent-only index migration (NOT executed by this worker):
```
git rm --cached -- .swamp.yaml proxmox-ca.pem
git rm -r --cached -- models vaults
git rm --cached -- extensions/models/github_delivery.ts extensions/models/github_research.ts extensions/models/proxmox_commissioning.ts extensions/models/proxmox_image_upload.ts
```
Each planned tracked deletion preserves the SAME local path; no secret copying,
state deletion, reinitialization, staging by this worker or history rewrite.

`extensions/models/upstream_extensions.json` is a public dependency pin record,
not site state. Do not change pins without reviewing upstream. The public installer
removed its unused upstream dependency: it uses scoped secure REST adapters, not
private pulled-cache imports or unverified upstream connection definitions.

## Source isolation

`site-local`, site definitions, workspace marker, vaults and CA are excluded from
`deliverySource` and source-manifest traversal. Package manifest is an explicit
allowlist with no site imports. Previously published Git history still contains
metadata; there is no history rewrite. The existing explicit
`fireactions-proxmox` output retains its agreed Mick deploy branch; the reusable
bootstrap module does not prescribe it.

**Nix initial flake import precedes inner cleanSource filtering.** Never use a
`path:` flake pointing at a live Swamp/site workspace. Parent must finalize the
untracking/move migration and commit generic files, then create a clean Git
checkout of the exact reviewed revision in a new empty directory for evaluation,
source archives and image builds. Do not copy ignored site state there; verify
`git ls-files` contains no site/CA/vault/workspace-marker paths. `git archive`
from the reviewed generic revision is also safe only after inspecting its tracked
contents. An old commit or dirty tracked site files defeats this guarantee.

## Generic NixOS output

`nixosConfigurations.appliance` evaluates without any private file. It has no
FireActions runtime, manual update source selected or SSH ingress opening. Its
single outer virtio net0 contract uses QEMU i440fx PCI `0000:00:12.0`, renamed
`management0`, with IPv4 DHCP. The installer must verify that path/model/machine
and exactly one NIC on a revision-approved isolated SDN network; source checks
are implemented, while actual PCI/link/packet behavior remains target acceptance. DHCP
service, DNS, egress and operator route are deployment inputs, not provided by a
bridge. A reviewed public site/release wrapper must set both
`services.fireactionsBootstrap.updateFlake` and approved
`managementInterfaces = [ "management0" ]` in the bootstrap **and** pull output.
`modules/prepared-appliance` requires an explicit update source; public
`templates/appliance/flake.nix` selects one host for both disk and pull generation
and checks management0/update consistency. No private/impure local reads.
Unresolved inputs mean not deployment-ready.

Root disk remains legacy BIOS/virtio with partition/filesystem grow-on-boot;
virtual capacity is not evidence root grew. Keep independent recovery access and
verify space before update. See [bootstrap-updates.md](bootstrap-updates.md) for
runtime public-key ownership/PAM/sudo and manual boot-update procedures. The
existing site output is preserved, not silently migrated to the generic output.
