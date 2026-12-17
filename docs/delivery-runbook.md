# T15 delivery bundle and manual operations

This runbook accompanies the **exact source revision named in `manifest.json`**.
It does not certify that a CI run has passed: the parent must independently check
run/head SHA, artifact availability, downloaded checksums and validation results.
Do not deploy a kernel-only artifact as the integrated appliance. No instructions
below were executed against Proxmox, KVM, provider storage or GitHub permissions
in this source finalization lane.

## Contents, identity and activation

The required `fireactions-x86_64-<SHA>` Actions artifact (14-day retention) contains:

* `host.qcow2`: factory BIOS/GRUB virtio disk, no SSH/password/key, target disabled.
* `system-closure.tar.gz`: exact host system closure, registration and `system-path`.
* `runtime-closure.tar.gz`: independently usable runtime/CLI closure, registration
  and `runtime-path`. Host closure also includes these installed tools.
* `guest-{fixture,development,assistant}.tar.gz`: Docker archive import media,
  not OCI-layout directories. Fixture uses the helper-controlled fixture agent;
  other profiles use the same patched FA agent. Development/assistant currently
  share baseline development tools. The existing agent/provider command is an
  approved deployment input (plan §3), not a new tool stack to select in T15.
  Runtime workflows can install/invoke that existing command after admission using
  the selected profile's allowlist and scoped runtime credentials. Actual Hello
  World in each category remains T18; no mock/echo substitutes.
* `vmlinux`, `guest-kernel.config`, actual `kernel-derivation.json`, ELF/disk/rootfs
  inspections and required ordinary-boot serial logs.
* `source.tar.gz`: clean complete source, locks, runtime/evidence libraries,
  guest helper, proposal/report/uploader, reviewed publisher fixture and patch,
  tests and this runbook. No `.git`, bytecode or result/artifact recursion.
* `source-manifest.json`: SHA256 and size of every bundled source file, including
  publisher provenance, upstream-relative patch, package patches, helpers and
  lock. `build-inputs.json` adds locked nixpkgs and actual package derivations.
* `manifest.json`: source SHA, artifact hashes/sizes, actual validation levels.
  `SHA256SUMS` covers the manifest and every other published file (not itself).

Installed commands are `fireactions-controller`, `fireactions-runtime-supervisor`,
`fireactions-control`, `fireactions-policy-propose`, `fireactions-evidence-report`,
`fireactions-evidence-upload`, `fireactions-guest-admit`, `fireactions-evidence-storage`
and `fireactions-evidence-prune`. `gh`, `aws`, the CA bundle, the restricted
`fireactions-policy-credential` helper and `fireactions-observability-python` also
belong to the standalone runtime closure. The mandatory collector
is `fireactions_evidence.runtime` plus `tools/evidence_transport.py` in the runtime
package, not a separate HTTP service. The controller owns generation-bound
`/evidence` routing. Guest hook/startup/helper sources are in each guest closure;
`/opt/fireactions/hooks/job-started` and `/opt/runner/run.sh` use exact store paths.

Reviewed publisher/action/wrapper bytes are bundled under
`tests/fixtures/reviewed-publisher`, **not activated in a remote action**. Follow
`docs/evidence-proposals.md` for publication and exact consumer/nested-action repins.
Never deliver S3 inputs to a guest action, even if its child environment strips them.
Locked `protobuf` and `opentelemetry-proto` are packaged in guest `python3` and
runtime `fireactions-observability-python`. CI executes the **exact reviewed**
normalizer for traces/metrics/logs and protobuf-to-JSON conversion; invalid bytes
fail. The action chooses `/opt/opentelemetry_shell/venv/bin/python` if its SDK
created it, otherwise packaged `python3`; dependencies in an externally installed
SDK environment remain that runtime installer's responsibility. This is decoding,
not installation/activation of a capture SDK or proof of complete telemetry.
Unknown/unsupported capture still reports missingness. Reviewed `finish()` calls
nugs only in the non-FireActions hosted branch, so no nugs binary is required in
FireActions guest mode. Old hosted publication stays external, not silently enabled.

Host-only explicit offline terminal-report S3 export/readback and separately
scoped retrieval are bundled with locked AWS CLI; local guest collector ACKs
remain local, **not remote durability**. Daily exclusive-owner local pruning is
wired; a live spool owner makes it refuse safely, so actual reclamation requires
a drained offline maintenance window. See [provider storage](provider-storage.md).
Remote publisher/consumer activation, KVM/VMM/systemd/runner, actual existing-agent
Hello World, real storage permissions/retention and fork-protection checks remain
T16–T18; none is promoted to PASS by dependency/fixture counts.

## Packaged proposal dependency (no authentication calls)

After closure registration, `R=$(cat runtime-path)` is the runtime package.
Use `--gh "$R/bin/gh"` (or `/run/current-system/sw/bin/gh` on the installed host),
not an undeclared download/PATH executable. `$R/bin/gh --version` and
`$R/bin/fireactions-policy-propose --gh "$R/bin/gh" --help` make no provider calls.
The proposal wrapper fixes `SSL_CERT_FILE` to the actual locked CA bundle,
available at `$R/etc/ssl/certs/ca-bundle.crt`. This trust path is exercised by CI.
Example **operator-only**, not executed by dependency checks:

```sh
"$R/bin/fireactions-policy-propose" --gh "$R/bin/gh" \
  --config /protected/proposal.json --evidence /protected/report.json \
  --profile development --host approved.example.org
```

Normal dry-run still reads GitHub state through `gh`; it is **not offline**.
Authentication must be provisioned externally under a scoped host identity, never
in Nix/store, source bundles, guest policy or public logs. `--submit` is separately
explicit. No real auth/API/PR is exercised by package tests.

## Protected private policy fetch

Keep `enforcement-input.json` root0600 with protected root-owned ancestry. Public
policy needs no credential. For a private policy add **only** this optional trusted
host field inside `authority`:

```json
{"repository":"https://github.com/OWNER/POLICY.git","ref":"refs/heads/approved","blob":"policies.json","credential_file":"/var/lib/fireactions/runtime/policy-read.json"}
```

Provision that external file via the site's protected runtime secret mechanism
with exactly `repository`, `username`, `password` (the latter a scoped read token).
Do not paste real values into shell argv/history, Nix, workflow policy or logs.
Repository must equal the exact fixed HTTPS URL above. File must be regular,
root-owned **0600**, at most8192bytes; every ancestor root-owned and non-writable
by group/other, no symlinks or Nix-store secret. A missing, unsafe, mismatched or
invalid credential denies fresh admission, with no last-known-good fallback.

Provision merges only the four approved deployment fields and immutable package
paths into protected `/run` config. The packaged Git helper handles only exact
HTTPS host **and repository path** with private Git/helper stdin/stdout. Credential
bytes never enter argv, inherited environment, store or public diagnostics. Git
has an empty inherited configuration, no external helpers/hooks, no redirect,
no terminal prompt and fixed CA verification. Fetch still resolves one branch SHA
then reads size/blob from that one SHA under the existing ten-second/resource
bounds. No GitHub proposal credential or guest auth can override this authority.
Rotation is external atomic root0600 replacement, taking effect on a subsequent
fresh fetch. Actual private-remote read permission remains deployment verification.

## Offline storage and local retention

`fireactions-evidence-storage export/report` and `fireactions-evidence-prune` use
the storage owner's [exact contract](provider-storage.md). Supply the locked AWS
path `$R/bin/aws` in protected external provider config; use a separate read-only
reader identity. No S3 credentials go to guests. Export is explicit after drain,
revocation and controller/collector shutdown; local admission ACKs never imply S3.
The daily `fireactions-evidence-prune.timer` invokes only offline maintenance in a
private network namespace. A busy lifetime owner lock fails with no row changes;
it never stops production to reclaim disk. For effective reclaim, arrange a drained
offline window and invoke `systemctl start fireactions-evidence-prune.service`.
Only terminal records older than seven days are eligible; provider30day retention,
IAM/immutability and remote readback acceptance remain T17. Timer execution under
installed systemd remains target verification, not a local test claim.

## Verify before importing

Download only from the reviewed exact-head Actions run, then in a private staging
directory with enough disk space:

```sh
sha256sum -c SHA256SUMS
python3 - <<'PY'
import hashlib, json, pathlib
r = pathlib.Path('.')
m = json.loads((r/'manifest.json').read_text())
print('source:', m['source'], 'validation:', m['validation'])
for name, v in m['artifacts'].items():
    p = r/name
    assert p.stat().st_size == v['bytes']
    with p.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == v['sha256']
PY
mkdir source
# Trusted reviewed archive only, not a general untrusted archive extractor.
tar -xzf source.tar.gz -C source
python3 - <<'PY'
import hashlib, json, pathlib
for name, v in json.load(open('source-manifest.json'))['files'].items():
    p = pathlib.Path('source')/name
    assert p.stat().st_size == v['bytes']
    assert hashlib.sha256(p.read_bytes()).hexdigest() == v['sha256'], name
PY
readelf -h vmlinux
readelf -S vmlinux | grep -F .BTF
python3 source/packages/guests/check-kernel-config.py guest-kernel.config
python3 source/tools/host-install/check-images.py guest-*.tar.gz
qemu-img check host.qcow2
```

Archive SHA256, Docker config/image ID and containerd manifest digest are different
identities. The manifest records archive bytes; choose imported containerd digest
references only after inspecting actual imported content. No mutable registry tags
are authorized by a matching archive checksum.

## Install host or restore closures (operator only)

Use a **new disposable VM**, site-selected VMID/storage/bridge and nested KVM.
`qm disk import VMID host.qcow2 STORAGE --format qcow2`, attach as `virtio0`, select
boot order, and use console access. Never replace an active thinpool with a factory
disk. The ordinary CI host test boots this QCOW2 with direct kernel/initrd; it does
not prove firmware/GRUB or Proxmox import. Verify those independently.

Factory SSH is off. Use trusted recovery media/console to install site public-key
SSH configuration from the same locked source; no password SSH or credentials in
Nix expressions. Keep the target disabled until storage, authority and runtime
checks pass. Set `services.fireactionsHost.autoStart = false` explicitly in site
configuration during acceptance.

On a **trusted offline NixOS recovery environment**, mount the destination root as
`/mnt`, with `/mnt/nix` on its intended persistent store. Extract the host closure
there (archive paths include `nix/store`):

```sh
tar -xzf system-closure.tar.gz -C /mnt
# Use the destination store and DB, not the recovery environment's store DB.
nix-store --store /mnt --load-db < /mnt/nix-path-registration
system=$(cat /mnt/system-path)
# In nixos-enter --root /mnt (with required /dev,/proc,/sys mounts), select
# the restored system only after inspecting its path/activation contract:
# nix-env -p /nix/var/nix/profiles/system --set "$system"
# "$system/bin/switch-to-configuration" boot
```

A restored factory generation is not a replacement for site configuration. Build
and select the site's locked NixOS generation with `nixos-rebuild boot`, keep the
previous generation and console recovery. For CLI-only use on an existing trusted
Nix host, extract `runtime-closure.tar.gz` into `/`, load its registration with
`nix-store --load-db < nix-path-registration`, then invoke
`$(cat runtime-path)/bin/fireactions-policy-propose --help` and
`$(cat runtime-path)/bin/fireactions-evidence-report --help`. Do not extract either
archive into an untrusted live root. Restoring closures has not been tested here.

## Provision protected inputs and devmapper content

See `docs/host-guest-images.md` and `modules/fireactions/README.md`. All site inputs
and App PEM live **outside the Nix store** in root0700
`/var/lib/fireactions/runtime`, root0600 files. No secrets on argv, in source,
image builds, CI environment or public diagnostics. `config-input.json` is strictly
validated by `runtime-config.py`; `enforcement-input.json` contains exactly
`authority`, `pools`, `network`, `resolver`, validated by the actual controller.
Use the protected upstream repository/ref/blob, never the proposal fork, for
policy authority. Pool/profile mappings must match the protected compiled policy.
Examples/contracts live with their validators; unknown fields fail closed.

Provision **only** an operator-confirmed blank >=32GiB whole device:

```sh
bash source/tools/host-install/provision-thinpool /dev/disk/by-id/DATA \
  I_CONFIRM_THIS_BLANK_DEVICE_IS_DISPOSABLE
```

This creates the dedicated fireactions VG/thinpool; it does not wipe signatures.
Do not work around failures with `wipefs`, `pvcreate --force` or broad pruning.
Retain VG reserve >=10%, data <80%, metadata <70%. Configure monitoring/extension
while drained; the same storage check gates controller allocation.

Install the verified ELF at `/var/lib/fireactions/kernels/<content-id>` with
root-owned protected ancestry and reference that exact path in the runtime input.
Set pool kernel args exactly as the validator requires. Configure digest-pinned
images with `Never` only after explicit devmapper unpack. Start controller and
containerd while keeping **manager stopped** for import; do not start the target
until runtime inputs and the explicit acceptance plan are ready:

```sh
systemctl start fireactions-controller.service
systemctl start fireactions-containerd.service
ctr --address /run/fireactions-containerd/containerd.sock plugins ls
# Require devmapper status OK, not just presence in compiled plugin list.
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions \
  images import --no-unpack --digests guest-fixture.tar.gz
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions images ls
# Select the exact IMAGE@sha256:DIGEST record from this import (not :nix).
mkdir -p /mnt/fireactions-inspect
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions \
  images mount --snapshotter devmapper IMAGE@sha256:DIGEST /mnt/fireactions-inspect
test -e /mnt/fireactions-inspect/sbin/init
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions \
  images unmount /mnt/fireactions-inspect
ctr --address /run/fireactions-containerd/containerd.sock --namespace fireactions images check
```

Repeat import/mount/unmount/check for all profiles, recording digest mappings in
private deployment evidence. The packaged 1.7.36 CLI has no `images unpack` verb;
`images mount` invokes actual containerd API unpack then mounts the rootfs. No
successful devmapper operation is claimed here. Missing parents/content must fail
closed, never be repaired by mutable remote pulls. Check `Never` boot and reuse on
T16 target. Start `fireactions.target` only for authorized target acceptance after
KVM, policy, external credentials, plugin health and protected inputs are ready.
Verify service logs privately and ensure manager remains local-only.

## Reproduce validation without pretending it is deployment

From unpacked source on a capable builder:

```sh
nix flake check path:$PWD --no-build --no-update-lock-file
python3 tests/build-foundation.py
sudo -n unshare --net --mount bash tools/host-install/test-source-isolated --isolated
nix build --no-update-lock-file .#fireactions-runtime .#delivery-source
nix derivation show .#fireactions-kernel > kernel-derivation.json
python3 tools/host-install/check-kernel-derivation.py kernel-derivation.json
```

The source runner refuses initial/nonempty network namespaces and enables only
isolated loopback; evidence HTTP and root Unix-socket tests are included. Nix
state tests run in a build sandbox with no networking; root socket cases run in
the checked namespace. For native packets/actual Go Pool fixture, build
`runtime-test-tools`, `runtime-native-firewall`, `fireactions-pool-fixture`; use the
exact environment and `unshare --net --mount ... test-isolated --isolated` commands
in `.github/workflows/build-foundation.yml`. Do not run packet tests on host links.
No full local images are required: Actions owns the bounded full build and TCG
ordinary boot gates. Reproduce `ordinary-boot.py artifacts result-host-system`
with the exact host-system closure and QEMU tools, never a different disk/kernel.

## Manual drain, update, rollback and recovery

1. `sudo fireactions-control maintenance-on` durably stops future allocation.
   Inventory active/quarantined generations through protected controller state
   and private diagnostics; maintenance does not terminate existing work. Let
   authorized work finish within fixed leases. Do not edit the ledger or extend
   deadlines to force a drain.
2. If immediate cessation is required, use `sudo fireactions-control emergency`.
   Terminal fences/maintenance are durable. A CLI timeout is **not** evidence of
   failure or successful completion: it may have committed before losing its ACK.
   Inspect protected ledger/fences/services; never toggle maintenance off blindly.
   Emergency intentionally retains quarantined resources until reconciliation.
3. Stop `fireactions.target`; independently verify manager/VMM/proxy cgroups are
   gone and timed permits expired/terminal fences remain. Busy external TAP owners
   must be stopped through their owning service. Never clear nft terminal sets
   or delete state to make startup succeed.
4. Back up root-only runtime configuration, controller ledger, evidence SQLite
   and objects consistently while their writers are stopped, plus containerd
   metadata/thinpool using the site's storage backup procedure. Never copy a live
   SQLite DB alone and call that a consistent evidence backup. Preserve old
   kernel/image digests and closure before importing a new bundle.
5. Verify new artifact/source hashes. Install the new locked site generation
   using `nixos-rebuild boot`, import/unpack new exact digests while drained and
   select the corresponding kernel/config. Reboot with console access. Controller
   startup must reconcile/reap every old generation; a busy owner blocks readiness.
   Old disk terminal intent is not restored authorization. Inspect readiness,
   storage reserve, local-only manager and bounded evidence capacity before
   `maintenance-off` / new admissions; run T16 acceptance first.
6. Roll back manually using the retained NixOS generation/console
   (`nixos-rebuild switch --rollback` only while drained), restore matching
   kernel/digest/config and restart through normal reconciliation. **Do not roll
   back ledger/evidence to resurrect permits or reuse old generation bindings.**
   A schema-incompatible downgrade needs offline migration/recovery, not deletion.
7. After crash, keep allocation disabled, retain diagnostics privately, stop old
   owners and restart controller for reconciliation. Do not erase emergency fences
   until old resources are independently gone. Disk/evidence full denies admission:
   extend capacity or arrange reviewed exclusive-owner terminal pruning; no blanket
   `rm`, containerd prune, Nix GC or deletion of retained evidence to hide failures.

Read-only reports must run under an independently read-only UID/mount; package
availability does not establish that separation. Proposal dry-runs use explicit
sanitized evidence and protected config; `--submit` is an operator action only,
never automatic, approval or merge. Follow `docs/evidence-proposals.md` for the
minimum fork authority and merge-time protected-base verification requirements.
