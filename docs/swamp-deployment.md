# Swamp appliance extension and site migration

Reusable package: [`extensions/behaviors/fireactions`](../extensions/behaviors/fireactions/README.md).
It is pre-alpha planning code and deliberately **does not provision an appliance**.
Read its supported-version commands, capability gaps and publication gates before use.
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

The four original local commissioning/research TypeScript files have been moved
byte-for-byte into ignored `site-local/commissioning/extensions/models/`. Their
source identities and historical artifact pins are unchanged. They are legacy
site code, not public installer architecture. To restore existing Mac behavior,
keep those original files at their original local ignored paths or add the local
commissioning source with `swamp extension source add` after reviewing paths.
Their original relative private dependency imports assume their original
`extensions/models/` location; the retained archive is **not runnable in place**.
Do not overwrite a Mac's newer local edits with the archive. Parent may elect to
keep original paths and untrack rather than accept the proposed move. Do not
reuse the old disk as if it included bootstrap changes.

`extensions/models/upstream_extensions.json` is a public dependency pin record,
not site state. Do not change pins without reviewing upstream. The extension uses
supported cross-behavior calls rather than importing another user's cache files.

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
and exactly one NIC on a proven isolated network; it does not do so yet. DHCP
service, DNS, egress and operator route are deployment inputs, not provided by a
bridge. A reviewed public site/release wrapper must set both
`services.fireactionsBootstrap.updateFlake` and approved
`managementInterfaces = [ "management0" ]` in the bootstrap **and** pull output.
No private/impure local reads. Unresolved inputs mean not deployment-ready.

Root disk remains legacy BIOS/virtio with partition/filesystem grow-on-boot;
virtual capacity is not evidence root grew. Keep independent recovery access and
verify space before update. See [bootstrap-updates.md](bootstrap-updates.md) for
runtime public-key ownership/PAM/sudo and manual boot-update procedures. The
existing site output is preserved, not silently migrated to the generic output.
