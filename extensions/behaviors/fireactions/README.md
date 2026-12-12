# @mickmister/fireactions — pre-alpha, NOT an installer yet

Source-only package candidate for an updateable NixOS appliance. Supported CLI:
`20261210.210135.0-sha.bdec7a12` (workspace pin). Namespace selection is not
registry ownership or publication. No license has been assigned by this change;
maintainer licensing approval is a publication gate.

## Implemented

Strict nonsecret explicit planning schema, ordered read-only upstream inspection,
streamed local disk SHA256 verification and a deliberate stop before remote writes.
Source revision + immutable asset identity + digest must come from an independently
reviewed release record. A checksum does not attest that an asset came from the
claimed source. No mutable latest selection or cache-filename trust. Examples are
syntactic fixtures, not approved sizing, network, release or operator inputs.

`inspect-appliance.yaml` uses explicit succeeded job dependencies. It **always
fails at capability-gate**; it must not be marketed as successful commissioning.
It does not interpret inventory or permissions as proof of effective readiness.
No private keys, API credentials or connection settings are accepted here. Existing
upstream node/vm definitions keep secrets in `${{ vault.get(...) }}` expressions
and must use `skipTlsVerify: false` plus the site's CA where needed. Never pass
credentials as method arguments or disable TLS/hostname verification.

Calls use supported `context.runModel`, not private package imports or subprocess
Swamp invocations. `@dmc/proxmox@2026.12.06.1` archive SHA256 is
`e5d71638e764837dd8dab060a98879793735bfbffe06608bacb7c5b2f5cc4735`.
Restore through the supported dependency installer and review the resulting lock.
Workflow/behavior separation follows Swamp `design/primitives/workflows.md` and
`design/primitives/extensions.md` at the supported tag.

## Commands (maintainer/operator, not executed against a target)

Use the exact supported `swamp`, not the older CLI on this host's default PATH.
In a **fresh empty development workspace** (do not reinitialize an existing Mac):

```sh
swamp repo init --tool none --no-vault
swamp extension pull @dmc/proxmox@2026.12.06.1
swamp extension source add /absolute/path/to/this/repository
swamp behavior type describe @mickmister/fireactions/appliance --json
swamp behavior create @mickmister/fireactions/appliance my-appliance
# Edit generated definition with explicit reviewed config; do not copy fixture IDs.
swamp workflow validate fireactions-inspect-appliance --json
swamp workflow run fireactions-inspect-appliance --input appliance=my-appliance --json
```

The last command is read-only planning/local verification and intentionally stops.
From a clean source checkout initialized for Swamp, quality/package commands are:

```sh
swamp extension fmt extensions/behaviors/fireactions/manifest.yaml --check --json
swamp extension quality extensions/behaviors/fireactions/manifest.yaml --json
swamp extension push extensions/behaviors/fireactions/manifest.yaml --dry-run --json
# No publish command is authorized by this work.
```

Quality and dry-run build/cache the archive; there is no separate `package`
subcommand in this version. Auth gate currently blocks all these commands here
with `auth_gate_blocked`, `no_credential`; clean install, archive construction and
quality are **not passed**. Do not bypass the account gate. After authorized login,
run these commands and inspect the archive allowlist before any beta publication.

Independent bounded TypeScript checks (Deno 2.8.3 used here):

```sh
deno check extensions/behaviors/fireactions/appliance.ts
deno lint extensions/behaviors/fireactions
deno test --allow-read --allow-write extensions/behaviors/fireactions/appliance_test.ts
```

Manifest paths are explicit, manifest-relative. Only appliance.ts and its static
imports, the workflow, README and the two example files are allowed. Tests, site
files, CA, vault definitions/keys, workspace markers, local state and disks are
not entries. There are no imports outside this package.

## Concrete missing extension strategy / ordered completion gates

1. Add reviewed read-only narrow APIs upstream for SDN zone/vnet/subnet/DHCP,
   network pending/running config, effective privileges, storage and exact VMID
   inventory/config. Validate existing isolated SDN with reviewed operator route,
   restricted egress and DHCP lease proof first. A bridge alone supplies neither
   DHCP nor NAT/isolation. No vmbr0 fallback. Do not touch global firewall policy.
2. For managed network creation, add Swamp API behaviors for owned SDN resources,
   digest-guarded changes and bounded apply tasks. Preflight Proxmox version and
   DHCP backend (e.g. supported dnsmasq package), pools/IPAM and permissions.
   **Host prerequisite installation is not automated**: stop before it; do not
   embed root shell/SSH in API hooks. No subnet has been approved.
3. Extend upstream storage with exact content matching and provenance/checksum
   proof on rerun; fail on ambiguity/concurrent existing content. Current
   `downloadImage` trusts a filename match and treats an override refusal as
   success, so is not called. Stage exact immutable asset only after validation.
4. Extend upstream VM creation with exact VMID, atomic owner/source/config marker,
   no cloud-init dependency, explicit host CPU, fixed memory/balloon=0, SeaBIOS,
   virtio root, agent, onboot=0 and one net0. Current `createFromImage` deletes on
   partial failure and uses name lookup, so is not called. Rerun must compare
   exact owner/release/config/disks; partial or conflicting state is a hard error,
   never delete/recreate. Data disks are separate from growable OS root and are
   outside this v1. Input sizing is required, examples are not recommendations.
5. Reuse upstream start/readHostKey only behind exact identity guards. Add bounded
   agent-file injection and narrow guest exec readiness methods upstream. Reject
   symlink/untrusted parents; preserve root:root 0755/0644 key path; verify bytes,
   operator and host fingerprints. Input is a public key, never a private key.
6. Prove timer disabled, exact manual upgrade reference, boot-only operation,
   restricted sudo, no runner/job ports and actual root free space/growth. SSH
   positive/negative tests and isolated reachability require target acceptance.
   A separate explicit update/reboot proof workflow is still missing; never
   unconditionally reboot. No monitoring or drain is planned.

No create/rerun/task-timeout/agent-trust tests are claimed: those paths are not
implemented. Fake tests only cover this planning surface and fail-closed blocker.
Beta requires auth-enabled clean install/package, real adapter contract tests,
independent review and license/namespace approval. RC requires disposable target
network/agent/SSH and A→B boot-update/reboot/recovery proof. Stable requires
repeatability, mismatch/partial failure recovery and supported-version evidence.
No mocks constitute proof of real Proxmox, isolation, SSH or updates.
