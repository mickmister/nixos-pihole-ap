# Bootstrap once, update the same VM

Appliance configuration and Swamp deployment definitions live in
`mickmister/nixos-pihole-ap`; `fireactions-policies` contains policy data only.
The bootstrap disk must be built from accepted source **including this module**.
The old `20212cc` commissioning disk does not contain this access/update setup;
these changes do not retrofit a disk already uploaded. Import an accepted new
bootstrap once (or explicitly recover/reconfigure an existing installation).
Subsequent host updates need no QCOW2 upload.

## Publication gate and native update

The operator/maintainer must first create/publish `deploy/fireactions` containing
accepted source and its committed `flake.lock`. No publication is performed by
this change. The public pull reference is:

```
github:mickmister/nixos-pihole-ap/deploy/fireactions#fireactions-proxmox
```

On the appliance, with no jobs running (operator responsibility):

```sh
sudo systemctl start nixos-upgrade.service
systemctl status nixos-upgrade.service --no-pager
journalctl -u nixos-upgrade.service --no-pager
readlink /run/current-system
readlink /nix/var/nix/profiles/system
# Inspect the successful build/profile and boot entries before proceeding.
sudo systemctl reboot
# After reconnecting, verify the running generation and application health.
readlink /run/current-system
nixos-version
systemctl --failed
```

Native `system.autoUpgrade` builds with `operation = "boot"`, `upgrade = false`,
`--refresh`, and `--no-write-lock-file`. It uses the branch's committed lockfile,
not an update of nixpkgs inputs. `nixos-upgrade.timer` is disabled, not merely
unlinked. No automatic reboot, GC, monitoring, draining, or unattended schedule
is added. The service start waits for the build; investigate a failure instead
of rebooting blindly. The live generation remains unchanged until explicit
reboot. Keep the prior boot generation for console/offline rollback.

## Management network is a commissioning input

SSH is enabled but **no port is opened by default**. No ready connectivity is
claimed. Provide an intentionally isolated management NIC/network and route,
verify its real guest interface name, then commit site configuration such as:

```nix
services.fireactionsBootstrap.managementInterfaces = [ "management0" ];
```

This opens TCP 22 only on the named interface. Use an upstream management ACL
restricting operator sources, or add a reviewed source-restricted guest rule
instead of using this interface-wide option. Do not attach an unrestricted home
LAN bridge, use `fa+`/job interfaces, enable `openssh.openFirewall`, or globally
open port 22. Validate both permitted management access and denied job/home-LAN
access on the target; the option is not itself a network isolation boundary.
Job ingress enforcement and its 3127–3129 ports are unchanged.

Host-side DNS, accurate time, and HTTPS egress are required for GitHub source/API
and archive retrieval, locked upstream sources, and Nix binary caches (including
cache.nixos.org). Source builds can need additional upstream domains and space.
Plan host management egress separately; do not relax job proxy/firewall rules.
This initial repository path is public and embeds no GitHub token.

## First administrator key injection (not yet proven on target)

Fixed account: `fireactions-admin`, locked password (`!`), key-only SSH, root SSH
and forwarding disabled. No authorized private key is generated or shipped.
Keep the operator's private key on the operator machine. The only accepted key
file is `/var/lib/fireactions-admin/authorized_keys`, containing public keys.
Empty/missing key means no password/default login. Home-directory keys and
Nix-store `authorizedKeys.keyFiles` are deliberately not used.

The QEMU guest agent is enabled. Before depending on it, the operator must prove
Proxmox/QEMU guest-agent **file-write** support and authorization in this VM;
agent presence or a ping alone is insufficient. Using the operator's approved
API tooling, write only an operator public key plus newline to this file via
guest-file-open/write/close, then verify ownership/permissions via an approved
guest-agent execution/recovery path. Do not put private keys in API payloads,
Git, Nix expressions, images, telemetry or maintained runbooks. If file-write is
unavailable, use offline recovery: shut down, mount the OS filesystem and create
or repair the file as root. A virtual console is not a password backdoor.

Required state (also check `/`, `/var`, `/var/lib` are root-owned and not
 group/other writable, and that no path component is a symlink):

```sh
install -d -o root -g root -m 0755 /var/lib/fireactions-admin
# Write the operator PUBLIC authorized-key line using the approved injection path.
chown root:root /var/lib/fireactions-admin/authorized_keys
chmod 0644 /var/lib/fireactions-admin/authorized_keys
namei -l /var/lib/fireactions-admin/authorized_keys
stat -c '%U:%G %a %n' /var/lib/fireactions-admin{,/authorized_keys}
```

The public file must be readable by the account: root:root 0600 under a 0700
root directory breaks sshd's user-context authorized-key read. Root ownership
and 0755/0644 protect writes while permitting this public-data read. Activation
creates an empty file only if absent, repairs ownership/mode, preserves existing
bytes, and rejects symlinks. The normal persistent root filesystem preserves it
and `/etc/ssh/ssh_host_*` across activation/reboot. Do not reset host keys; verify
the initial host fingerprint through the trusted operator recovery/agent path.
`UsePAM=true` is intentional: OpenSSH's non-PAM locked-account rejection would
otherwise block public-key login. NixOS disables PAM Unix password auth when
`PasswordAuthentication=false`; PAM account checks remain enabled.

Commissioning must verify: valid key login, wrong key rejection, root/password
rejection, sudo upgrade/reboot authorization, fingerprint/key preservation over
activation and reboot, timer absence, and management-vs-job reachability. Sudo is
limited to the exact service start and reboot commands above. A published system
configuration is privileged code; review branch changes accordingly.

## Scope and verification limits

`python3 tests/bootstrap-update.py` evaluates the actual host against the pinned
nixpkgs already present in Docker `t02-nix` and runs its rendered activation
shell against disposable paths. It tests empty bootstrap, repeated activation,
public-key bytes/modes/ownership, symlink rejection, firewall defaults and site
opt-in, disabled timer, lock-preserving boot command, and source exclusions.
It is **not** a booted NixOS VM, SSH/PAM login test, reboot test, or A→B update.
A bounded VM integration test and real GitHub→Proxmox A→B proof remain pending;
no image build or target access is performed here. Actual deployed generation,
branch availability, guest-agent writes and SSH reachability are acceptance gates.

Host/runtime packages are source-built Nix derivations, not references to an
operator's downloaded old delivery path. Host updates can rebuild runtime code.
Existing runtime JSON/secrets and preloaded containerd guest/base images are
persistent operational state: updating the host does not automatically republish,
import, or select updated guest images or migrate schemas. Qualify that lifecycle
separately before claiming guest rollout. The runner target stays disabled;
six-hour lifetime plus bootstrap/cleanup, 128-GiB job storage and 3–5 concurrent
builds are separate accepted follow-up work, not implemented here.

## Source hygiene

Swamp `.swamp/` (vault keys, caches, pulled extensions, downloaded bundles),
local dependency/agent caches and disk/archive outputs are excluded from both
`deliverySource` and its source-manifest traversal. Maintained definitions,
extension checksums and the public CA remain bundled. Use a Git-tracked checkout
for flake evaluation: Nix's initial `path:` flake import happens *before* the
inner cleanSource filter, so never point it at a directory containing secret or
multi-GB runtime state. No filter can make arbitrary secret placement safe.
