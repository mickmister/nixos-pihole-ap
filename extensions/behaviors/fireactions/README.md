# @mickmister/fireactions — existing isolated SDN appliance path

Pre-alpha, unreviewed, NOT publication/target accepted. License unspecified: parent
must choose it and prove namespace ownership before distribution. V1 stops at an
updateable NixOS appliance; no runners/jobs/provider/policy setup. No automatic
reboot, deletion or image replacement during later native pull updates.

## Public layout and tools

Manifest: `extensions/fireactions.yaml` (typed-directory resolution). Behavior and
its relative transport import: `extensions/behaviors/fireactions/`. Workflow:
`extensions/workflows/fireactions-install-appliance.yaml`. Explicit allowlist only;
no personal models, CA, vaults, workspace marker, old commissioning sources, tests
or archives are included. The pinned CLI file resolver and discovery API were
executed offline; see implementation evidence for the bounded regex graph caveat.
Do NOT mount this personal checkout as a source before parent finishes untracking.
Use a clean generic checkout, or direct-content source registration restricted to
the public behavior directory plus a separate workflow source:

```
swamp extension source add /ABS/CHECKOUT/extensions/behaviors/fireactions --only behaviors
swamp extension source add /ABS/CHECKOUT/extensions/workflows --only workflows
```

CLI pin: `20261210.210135.0-sha.bdec7a12` (official `/tmp/fa-pinned/swamp` in this
worker only). Install/check the official pinned release for reusable workspaces,
not the default PATH August binary. Deno is Swamp-managed: this worker executable
was located at `../.workflow-evidence/swamp-appliance-extension-1/.swamp/deno/deno`
(2.9.8), cache sibling `deno-cache`. Reusable equivalent is the initialized
workspace's `.swamp/deno/deno` and explicit `DENO_DIR` to its managed cache, or an
operator-installed Deno 2 executable. No private package imports depend on these
worker paths. Requires local curl and OS public roots, or supplied PEM CA.

```
DENO=/ABS/WORKSPACE/.swamp/deno/deno
export DENO_DIR=/ABS/WORKSPACE/.swamp/deno-cache
$DENO check extensions/behaviors/fireactions/appliance.ts
$DENO test --allow-read --allow-write extensions/behaviors/fireactions/appliance_test.ts
$DENO lint extensions/behaviors/fireactions/*.ts
swamp extension fmt extensions/fireactions.yaml --check --json
swamp extension quality extensions/fireactions.yaml --json
swamp extension push extensions/fireactions.yaml --dry-run --json
```

Last three actually stop at `auth_gate_blocked/no_credential`. Human
`swamp auth login` or legitimately provisioned `SWAMP_API_KEY` +
`SWAMP_SIGNIN_TOKEN` required. No bypass or publication performed. After auth,
create the local definition with `swamp behavior create @mickmister/fireactions/appliance my-appliance`,
then `swamp behavior edit my-appliance` and copy the example's reviewed local
`globalArguments` (vault expression, never literal secret). Validate with
`swamp behavior validate my-appliance` and `swamp workflow validate fireactions-install-appliance`.
Run only after approval: `swamp workflow run fireactions-install-appliance --input appliance=my-appliance`. Example definition uses schema version 1 and preserved
public example ID. Customize it locally, not in the public source package.

## Connection and upstream reuse decision

Dependency installation is not a configured connection. The earlier nodeBehavior
calls were removed: upstream defaults TLS verification off, does not provide safe
inspection of the caller definition here, skips existing disk filenames and may
delete uncertain created VMs. There is no remaining live upstream method use;
therefore its dead public dependency was removed rather than implying integration.
Existing personal upstream definitions/pins remain untouched for the legacy Mac.
No pulled-cache import exists in the public package. The narrow internal REST
transport is not exposed as an arbitrary request or shell behavior.

Configure `connection` in this package's definition, not an unrelated upstream
node definition. `skipTlsVerify: false` is REQUIRED (missing/default true fails
before any network operation). HTTPS URL has no credentials/query; public roots
or syntactically validated supplied CA, plus curl hostname verification. Keep CA
and token ID local; tokenSecret MUST use runtime vault resolution, e.g.
`${{ vault.get(infra, PROXMOX_TOKEN_SECRET) }}`. Never pass credentials as method
arguments. Transport uses a private temp directory and 0600 curl config; token
never appears in curl argv, new data resources, returned errors or journal. Raw
stderr/server error payloads are suppressed. Swamp's secured vault-run machinery
must also be configured not to expose resolved globals in its own diagnostic logs.

## Existing-network contract (not packet proof)

No managed network creation is implemented. Existing simple SDN zone with dnsmasq
DHCP, explicit subnet gateway/SNAT/ranges, active node bridge, available node SDN
status and existing vnet firewall forward DROP plus operator-source ACCEPT are
required. No arbitrary bridge or vmbr0 fallback, host hooks, global PVE firewall
rewrite, SSH or hidden dnsmasq install. Read APIs check effective ACLs and reject
pending SDN/VM changes. DHCP service installation/actual lease availability and
operator reachability still require external acceptance; API config is not a live
packet test.

Compute `network.revision` using exported canonical `digest()` of the exact
snapshot `{vnet, zone, subnet, backend: zone.dhcp, pending: [], policy,
policyOptions}` from the read APIs in `Installer.network()`. External reviewer
approval includes that revision, reviewer identity, operator-route and isolation
policy records; `policyRulesSha256` hashes actual rules. This approval is an
explicit human trust input, NOT cryptographic proof that the reviewer ran tests.
Any snapshot change stops before writes and needs renewed approval. Nothing in
example/config.json approves a real subnet. Operator-selected network and public
release identities are explicit parameters.

## Release, lifecycle and guest contract

Only independently reviewed prepared images are supported. Required digest-bound
`release.buildRecord` must agree with immutable source revision/disk digest,
update output, management0 and `fireactions-management0-v1`. A caller assertion
cannot prove arbitrary bytes contain settings: build/review/signature verification
is an external release acceptance responsibility. After boot the fixed-purpose
helper independently reports its embedded update source/contract and checks NIC,
service and disabled timer before key injection. Mismatches never install a key.

Use `templates/appliance/flake.nix` via public template `appliance`; replace obvious
placeholders and lock inputs. Both initial disk and remote `nixosConfigurations`
use the SAME evaluated `host`; `preparedAppliance` requires explicit updateFlake
(no default personal upstream), opens only management0 SSH. Generic `appliance`
base stays closed/null. Publish reviewed disk SHA256, source revision and QCOW2
virtual size with the wrapper evidence; request strictly larger OS disk. No image
was built here. Existing site host retains its agreed prior update source.

Installer reads network/ACL/owned-state first, hashes local bytes on EVERY call,
uploads `content=import` with server SHA256, waits bounded task, creates exact VMID
with owner/release/config marker in SAME POST. Existing staged artifacts always
refused because this API cannot hash existing content; operator must investigate,
not delete automatically. Partial create/resize failures are retained and STOP on
rerun; only exact complete owned VMs resume. Never silently adopt by name.
SeaBIOS, explicit pc-i440fx-9.2, net0 virtio (PCI slot18), host CPU/fixed RAM,
balloon0/agent/onboot0/virtio root; imported and expanded storage sizes checked as
separate byte-size observations. Guest root filesystem growth is a target gate.

Bounded start/agent readiness, then fixed helper inspect/install, no arbitrary
command inputs. Ed25519 public key wire format only, no options/comment/shell
interpolation. Helper checks parents/file symlinks, root owner, modes; refuses
replacing a different existing key. Readback fingerprint and SSH host key hash are
checked. Guest-agent TLS path is the initial host-key trust channel, NOT an SSH
connection proof. Sanitized result contains public fingerprints, owned marker,
size evidence and pending target acceptance; never cert/token/raw exec output.
Concurrent administrator mutation is not fully transactional: checks immediately
precede writes, digest guards resize, PVE VMID allocation guards creation; human
exclusive commissioning window is required.

API contract checked against public Proxmox API viewer downloaded to
`/tmp/fa-api.js`: import upload checksum, SDN vnet firewall, dnsmasq zone fields,
repeated form `command` argv for agent exec, exec-status and UPID tasks. Intended
PVE 9.x supporting i440fx-9.2/import upload/vnet forward firewall; older/absent
endpoints fail closed. Real PVE version matrix, backend firewall effectiveness,
DHCP, slot18, SSH negative tests, symlink/injection helper execution, root growth,
A→B same-VM native boot update/manual reboot/key persistence remain target gates.
