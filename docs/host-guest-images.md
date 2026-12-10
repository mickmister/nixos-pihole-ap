# Host and guest image build contract (T03/T04)

## Status and reproducibility

These are real Nix derivations, not placeholder archives: `host-qcow2`,
`host-system`, `host-closure`, `guest-fixture`, `guest-development`,
`guest-assistant`, `fireactions-kernel`, `image-manifest`. All source/dependency
pins originate in `flake.lock` and hashed package expressions. Guest images use
NixOS instead of Ubuntu, avoiding another mutable distribution base. Docker
image archives are OCI-compatible import media (Docker archive serialization,
not OCI-layout directories). Containerd imports them directly. The three image
identities are distinct; development and assistant currently contain the same
baseline tools, not a provider-specific coding agent. No provider is selected.

**Acceptance is partial.** Local evaluation and kernel configuration generation
are observed; final ELF, rootfs build, ordinary VM boot and Firecracker/MMDS/
VSOCK boot remain pendingCI. The fixture runs the real packaged FA agent and
real pinned GitHub runner, not an echo runner. It does NOT yet invoke the T09
helper; fixture acceptance is pendingT09. The full T06/T08 controller, policy
proxies, lifecycle integration and crash proof are missing, not merely disabled.

Build with `nix build .#host-qcow2` etc. CI builds required outputs without
continue-on-error, inspects actual ELF and image layers, checks the QCOW2, and
publishes SHA256SUMS plus a manifest with actual file hashes, source SHA, locked
inputs and explicit pending validation levels. A successful build is not a boot
PASS. The required `ordinary-boot.py` CI gate uses bounded QEMU TCG boots of
an ext4 root assembled from the actual fixture archive and the exact factory
QCOW2 (direct host kernel/initrd). Serial markers require first-activation FHS
executability, sparse-environment real runner `--version`, packaged agent binary
and unit contracts, static eth0 IP preservation, and factory manager/SSH-off
checks. It does not claim MMDS/VSOCK connectivity or nested-KVM acceptance. Artifact retention is 14 days, not a release/registry publication.

## Guest boot contract

FA creates a writable ext4 devmapper root from the imported image. Use kernel
args `console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init net.ifnames=0`.
The image's `/sbin/init` points into its included NixOS system closure. Stage 2
supports direct boot without an initrd and mounts proc/sys/dev/run before
activation and systemd. The kernel uses the vendored official Firecracker v1.10.1 minimal x86_64 6.1
configuration (commit `1fcdaec088da9e30c2c111f9feb2649118488361`, upstream config
SHA256 `391d8d498f89e56b391be5ea4a7501ebc44e6d094331ecaabdefed1da6b28a96`).
The additive config patch retains required built-in virtio block/net/vsock,
ext4/devtmpfs/IP_PNP and BPF/TC/trace/BTF. Linux 6.1 BPF_JIT and KPROBES depend
on CONFIG_MODULES, so module capability is enabled, but **zero =m drivers**
are selected. This preserves requirements rather than silently dropping JIT or
kprobes to claim a no-modules kernel. A local const-correctness patch repairs
libbpf's remaining C23 strchr qualifier build error; warnings are not disabled.
The bounded local 12-minute attempt did not finish ELF compilation; this is
pendingCI, not a kernel-build PASS or proven CI speedup.
The installed kernel output must contain an actual x86_64 ELF `vmlinux`.
The SDK alone supplies `ip=` for eth0; DHCP/networkd do not overwrite it.
Actual IP autoconfig/MMDS reachability is not yet proven.

The systemd agent uses the **same package** as the host manager. The real runner
is at `/opt/runner/run.sh`, owned state is `/opt/runner`, and RUNNER_ROOT is set
explicitly despite FA's deliberately sparse process environment. Agent gRPC
uses VSOCK 9001. T09 owns `/opt/fireactions/hooks/job-started` and must atomically
insert `ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/fireactions/hooks/job-started` in
`/opt/runner/.env` **before run.sh starts**; the image does not ship a fake hook
or claim this ordering is already integrated. No keys or JIT credentials ship.

## Factory import and persistent boundaries

QCOW2 uses BIOS/GRUB, virtio disk `/dev/vda`, root label `nixos`, growable ext4.
Import into a newly created disposable Proxmox VM with nested virtualization
and virtio networking (site VM/storage IDs are operator inputs):

```
sha256sum -c SHA256SUMS
qm disk import VMID host.qcow2 STORAGE --format qcow2
# Attach imported disk as virtio0, set boot order; choose site bridge explicitly.
```

There is no factory password/private key and SSH is OFF. Before boot, mount the
factory root offline via trusted recovery media and install a site-specific
NixOS configuration enabling SSH with operator **public** keys, or use the
Proxmox console/recovery ISO. Do not enable password SSH. Build/update that site
configuration using the same locked source. No automatic OTA or remote update
service is installed. The full closure export is `system-closure.tar.gz`, containing
`nix/store/*`, `nix-path-registration` and `system-path`. In trusted recovery,
extract into the mounted root, load registration using `nix-store --load-db <
nix-path-registration` against that root's store, then select the site system
using `nixos-rebuild boot`; reboot
under console access, verify, and only then provision/start services. Drain,
stop `fireactions.target`, preserve runtime/controller/evidence volumes, and
retain the previous NixOS generation for manual rollback. Never overwrite an
active data pool with a factory disk. Rollback does not resurrect old permits.

Persistent OS lives on factory root; `/var/lib/fireactions/runtime` holds external
configuration and credentials, `controller` holds durable fencing/generation
state, `evidence` holds bounded evidence. These are distinct directories on OS
root by default, **not falsely claimed to be separate partitions**. Sites may
mount dedicated volumes there. `/run/fireactions-*` is ephemeral and never
resumes permits after reboot. Thinpool is an additional dedicated blank device.

## Explicit storage provisioning and allocation stop

`tools/host-install/provision-thinpool /dev/disk/by-id/DATA
I_CONFIRM_THIS_BLANK_DEVICE_IS_DISPOSABLE` requires root, a whole >=32GiB blank
unmounted signature-free device, no holders/partitions and no existing VG.
It never runs at boot and never wipes signatures to make a disk look blank.
It creates VG `fireactions`, thinpool mapper `fireactions-thinpool`, 75% VG data,
1GiB metadata plus spare, retaining free extents for emergency growth. Stop
allocation at data >=80%, metadata >=70%, or VG reserve <10%; startup preflight
actually checks these. **T08 must call the same check before every allocation**;
startup alone does not implement ongoing capacity admission. Operator must
monitor/extend while drained, never run an automatic 100%FREE allocation.

Runtime containerd 1.7 configures devmapper for FA use; other built-in
snapshotters are not disabled (CRI is disabled), root `/var/lib/fireactions/containerd`, socket
`/run/fireactions-containerd/containerd.sock`, namespace `fireactions`, pool
`fireactions-thinpool`, 8GB writable base snapshots. Import archives with:

```
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions images import guest-fixture.tar.gz
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions images ls
# Select the imported exact sha256 digest, never a mutable remote tag.
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions images unpack --snapshotter devmapper IMAGE@sha256:DIGEST
```

Confirm `ctr images unpack --help` against packaged 1.7: if unavailable use
`ctr images mount --snapshotter devmapper IMAGE@sha256:DIGEST /mnt/inspect`,
inspect, then `ctr images unmount /mnt/inspect`. FA's Never/GetImage path does
not unpack, so explicit unpack via actual containerd API is mandatory before
using that policy. Real devmapper import/unpack remains a runtime acceptance
gate, not inferred from archive inspection.

Supply root0600 `config-input.json` and external `github-app.pem` under root0700
`/var/lib/fireactions/runtime/`. `modules/fireactions/runtime-config.py INPUT
OUTPUT` runs in preflight and atomically renders root0600 `config.yaml` using
JSON's YAML-compatible serialization. No credential value is accepted on argv
or read into Nix options. The input references external PEM; the renderer reads
its protected bytes at runtime and embeds them only in generated root0600 YAML,
as actual packaged NewAppsTransport expects PEM bytes, **not a filename**. The strict deployment subset uses
actual packaged server.Config/PoolConfig/RunnerConfig field names: local manager
bind, exact containerd socket/namespace, external PEM path, positive app ID,
unique pools, exactly one repository/organization target, digest-pinned image,
fixed kernel contract and bounded resources. Unknown/duplicate/nested fields,
wrong types, inline PEM, insecure PEM/input/output ancestry, wrong sockets and
mutable image tags fail closed. Optional upstream fields outside this reviewed
subset (metadata/rate limiters/basic-auth user maps) are intentionally rejected,
not silently forwarded. Upstream YAML decoding remains permissive, but manager
preflight no longer relies on that parser for the deployment boundary.

## Independent supervisor seam

`fireactions.target` is not auto-started. Manager requires containerd and the
independent supervisor; preflight also requires KVM, healthy storage, protected
runtime files and controller socket. A missing controller cannot be relabeled a
ready disabled appliance. The supervisor consumes bounded root0600 atomic JSON
progress at `/run/fireactions-supervisor/progress.json`, validates manager PID
and proc start ticks, monotonic progress and immutable CLOCK_BOOTTIME hard
deadline <=1h. T08 must advance sequence only after real reconciliation. A
stale progress interval >=4s, process loss, epoch/deadline mutation, invalid file
or expiry installs an independent nft input/forward deny on `fa*` then stops the
manager. Every nft/systemctl call has a one-second timeout. A dedicated table is
atomically replaced to reconcile empty/partial state without a visible permissive
interval, then exact hook/priority/drop rules are verified. Manager stop is
attempted even if nft fails/times out; failure propagates, never false success.
The emergency fence is terminal, not a grant/renew path. On supervisor
SIGKILL, only **kernel timed permits <=5s** can guarantee revocation: T08 must
supply and test them. This is not an After= crash-revocation claim, nor the full
5s detection + 5s established-flow termination proof. Controller startup must
reconcile/reap old generations before operator removal of emergency fence.
