# Implementation results — host ordinary-boot health

## Disposition

**Source/evaluation/offline regressions PASS; corrected actual image boot NOT RUN.**
The existing artifact at commit `6d4d74697470ee09b4df4d10c9158c4cd1112199`
(run `48509547235`, artifact `16388050535`) retains its independently verified
byte/source/closure proof. It is old evidence, not a healthy-host certification.
No prior verification report, artifact or runtime/evidence implementation changed.

## Concrete findings from actual evidence and locked source

Read actual `final-artifact-verification-2/{host,guest}-serial.log`, ordinary
boot code, host/modules/flake/lock and prior image/final artifact reviews.
Streamed only selected service/kernel-parameter files from the verified ZIP's
actual host closure; no full archive/rootfs/disk extraction.

1. **Established boot invocation defect:** the actual delivered system's
   `kernel-params` is `console=ttyS0 root=fstab loglevel=4 lsm=landlock,yama,bpf`.
   The old harness instead passes `root=LABEL=nixos`, omitting all generated
   parameters other than console. Pinned Nixpkgs
   `nixos/modules/system/boot/systemd/initrd.nix` defaults to `root=fstab`;
   `tasks/filesystems.nix` generates the root fstab from the configured filesystem.
   The actual configuration has one root entry, not two. Kernel `root=LABEL=...`
   independently generates sysroot.mount and conflicts with the fstab-generated
   mount, explaining the two generator errors. This is not fixed by deleting
   the NixOS root filesystem. Pinned `system/boot/kexec.nix` uses the built
   `kernel-params` plus `init=<system>/init`; the corrected harness follows it.
2. Actual serial additionally reports **missing /etc/machine-id with read-only
   /etc** at stage-2 startup, after the conflicting root mounted read-only;
   it remounts rw only later. The correct fstab root has normal writable default
   mount semantics. The new gate requires valid nonzero machine ID and rw root.
3. Actual broker failures are real, not intentional guest-registration failures.
   Inspected the delivered dbus-broker 37 service, socket, aliases and overrides,
   plus pinned `services/system/dbus.nix`. Broker is the pinned default and has
   real exec/socket wiring. The read-only/missing-machine-ID startup is a
   plausible causal link, **not established broker root cause**: the old serial
   has no broker stderr/journal. No speculative broker replacement/disable was
   made. Fresh corrected boot and its journals must establish recovery or the
   remaining cause. Failure markers alone do not prove that cause.
4. Old PASS is emitted before multi-user boot completion and checks neither
   system state nor failed/core services. `-nodefaults` also gives the DHCP host
   no NIC; the strengthened whole-system check must not mask that test topology.

## Narrow implementation changes

- `tools/host-install/ordinary-boot.py`: uses exact built `kernel-params`, kernel,
  initrd and init path; exact `artifacts/host.qcow2` remains snapshot-on. No
  alternate image/test-driver. Records disk/kernel/initrd hashes, paths, sizes,
  command line and explicit direct-boot mode in `host-boot-provenance.json` before
  boot. Restricted QEMU user NIC supplies local DHCP with no TAP/host mutation.
  Host runs before expensive guest extraction. Removes stale acceptance JSON.
  Rejects host fstab/machine-ID/D-Bus startup errors even if PASS appears;
  unsigned-module taint alone is accepted. Preserves serial and waits for
  in-VM diagnostics completion before terminating on a failure marker.
- `modules/fireactions/boot-check.nix`, new `boot-health.sh`: Type=exec avoids
  making the observer itself block multi-user.target/system-running. Bounded
  150-second observation requires two healthy samples, `running`, zero failed
  units, active multi-user/local-fs/journald/udevd/logind/D-Bus socket and service/
  firewall individually, and a real bounded D-Bus ListNames request. Requires
  writable ext4 factory-label UUID root, consistent booted/current system,
  valid nonzero machine ID, writable state, SSH inactive/not enabled and factory
  target inactive/not enabled; original executable/config checks preserved.
  No reset-failed, retries of broker, service disabling or failure allowlist.
  Runtime cap 240 seconds. ExecStopPost emits status, failed units, jobs, state,
  mounts, last 400 boot journal entries and 200 focused broker/login entries
  under individual 10-second bounds, including on timeout/signal. Successful
  host output also includes state/mount/bus and focused service journal.
- Guest first activation assertions remain: real runner version under runner
  UID, FireActions version, actual agent invocation timestamp, command links,
  init and address. No absent MMDS/vsock/provider registration assertion added.
- `.github/workflows/build-foundation.yml`: runs new offline regressions and
  uploads provenance alongside existing failure serial logs. Required actual
  image/format/boot gates and pending target scopes remain unchanged.
- `tests/ordinary-boot.py`: executable command-line, serial rejection/scope,
  production shell health-function fault injection for **each** core unit,
  degraded/starting/failed-unit/unresponsive-bus rejection, and bounded outer
  timeout/serial retention tests. These are offline contracts, not VM proof.

## Executed checks and evidence

Evidence: `../.workflow-evidence/host-boot-health-1/`.

- `local-tests.log`: new ordinary boot tests **6 PASS**, existing foundation
  **6 PASS**; `bash -n modules/fireactions/boot-health.sh` PASS.
- `old-log-regression.log`: actual old host serial rejected despite PASS;
  actual guest serial accepted at its explicitly narrow scope.
- Existing owned `t02-nix`: offline locked
  `nix flake check path:/work --offline --no-build --no-update-lock-file` PASS
  (`eval-final.log`). No lock change. Host/root/service evaluations preserved;
  evaluated boot script and postStop both pass `bash -n`.
- `pinned/`: inspected pinned NixOS source snapshots. `actual-closure/`: only
  streamed small actual delivered service/kernel-parameter text, not rebuilt
  stand-ins. No archive or previous proof mutated.

No Git commands/commit/push, beads, provider calls, credentials/settings,
subagents, host service/network mutation, broad deletion/pruning, full builds or
local VM boot. Approximately 2 GiB disk free; full image/extraction cannot fit.
No new globally healthy artifact or D-Bus recovery is claimed.

## Required next CI / review

1. Parent publishes reviewed source and runs the complete required CI. Inspect
   new host provenance: disk digest must match its newly published artifact,
   kernel/initrd must come from the same built host system; command line must
   preserve `root=fstab` and generated LSM parameters. This is direct kernel /
   initrd boot, **not firmware/GRUB acceptance**.
2. New host must reach healthy state, zero failures, functional bus, valid
   machine ID and rw factory root; serial must have no generator or broker
   startup errors. Inspect included focused journal even on success. If broker
   still fails, retain uploaded serial/status/journals and diagnose that actual
   error before claiming delivery-ready. Do not waive the new gate.
3. Guest must still demonstrate actual first activation. Independently verify
   the new archive/source/hashes/logs; old artifact proof must not be relabeled
   with new health results. KVM/Firecracker/MMDS/vsock, firmware boot and external
   provider/deployment acceptance remain separate pending gates.
