# Factory images

Add builders here when each target can evaluate and boot. Keep image-format
modules separate from the target role so a host system closure can be updated
without reflashing its factory media.

Planned output contract (not exported yet):

| Target | System | Factory artifact | Installed system |
| --- | --- | --- | --- |
| `pi-gateway` | `aarch64-linux` | Pi-compatible compressed SD image | `nixosConfigurations.pi-gateway` |
| `fireactions-proxmox` | `x86_64-linux` (assumed) | Proxmox-importable disk, initially evaluate QCOW2 | `nixosConfigurations.fireactions-proxmox` |

Expose factory artifacts as explicitly named flake packages once builders are
implemented. Confirm whether Proxmox disk import or a backup-style appliance
template is the desired distribution format before choosing its builder.
Provide checksums and release metadata per target; building one image must not
require building all targets. Host OTA and FireActions guest-image distribution
are separate concerns.
