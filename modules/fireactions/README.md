# FireActions host runtime

This module implements the x86_64 FireActions host role, not the Proxmox
hypervisor or Raspberry Pi gateway. `services.fireactionsHost.enable` installs
the packaged manager, controller, independent supervisor, Squid and storage
checks. `autoStart` defaults false. Do not enable production jobs before the
hardware/image and real Actions acceptance gates below.

## Provisioning / start

Externally provision a healthy `fireactions/thinpool`, nested `/dev/kvm`, guest
images/kernel, and protected root-owned `/var/lib/fireactions/runtime` inputs.
No module/script formats devices, provisions secrets, or changes GitHub settings.

- `config-input.json` and `github-app.pem`: manager schema and secret reference
  validated by `runtime-config.py`; see that file for strict fields.
- `enforcement-input.json` root0600 (all ancestors protected): exactly
  `authority`, `pools`, `network`, `resolver`. For example:

  ```json
  {"authority":{"repository":"https://github.com/OWNER/POLICY.git","ref":"refs/heads/approved","blob":"policies.json"},"pools":{"development":["development"]},"network":"10.231.0.0/16","resolver":"1.1.1.1"}
  ```

Executable/Git/CA paths are injected from the immutable Nix closure, not the
Unix protocol or guest. The authority/profile ceilings are host-only. For private
HTTPS Git add `authority.credential_file` referencing an external root0600 JSON
file with exactly `repository`, `username`, `password`; repository must equal the
fixed HTTPS authority including path. All ancestors must be root-owned, non-writable
by group/other; no symlinks or Nix-store credentials. The packaged helper returns
credentials only for Git's exact HTTPS host/path request, via private helper pipe;
no token in argv/store/public errors, no redirects, caches or inherited helpers.
Missing/unsafe/mismatched credentials deny fresh admission. See the
[delivery runbook](../../docs/delivery-runbook.md#protected-private-policy-fetch).
Start `fireactions.target` only on a disposable accepted deployment. Controller
startup reconciles old resources, creates a fresh epoch, and never resumes old
leases. A supervisor restart requires a fresh controller epoch.

`fireactions-control --help` exposes root-only maintenance and emergency
operations over `/run/fireactions-attachment/control.sock`. Maintenance stops new
allocations/admissions; emergency also terminally revokes all generations.

## Enforcement

Unique unbridged `/30` TAPs, netdev MAC/IP/ARP/TCP-listener filters, independent
INPUT/FORWARD drops, and separate per-listener proxy UIDs prevent guest direct
WAN/DNS/IPv6/lateral traffic. UIDs identify sandbox processes, not guests: the
actual ingress TAP provides guest identity. Baseline 3128 and run 3129 Squid
processes have immutable configs, public IPv4 HTTPS-only output ceilings and a
scoped resolver. No MITM/TLS/SNI/payload containment is claimed. Squid normalizes
some raw authority spellings before canonical ACL evaluation.

Admission 3127 fetches one fixed policy SHA, starts the run proxy closed,
persists the effective manifest and required evidence binding before ACK.
Same-nonce active retry does not refetch; every terminal failure wins a delayed
fetch. Evidence uses `fireactions_runtime.evidence.Adapter` to the separately
owned `EvidenceHost`; no guest can select a binding. Advisory job context is
explicitly uncorrelated. Lifecycle events use a bounded queue; proxy verdict
logging and durable drop-only bypass counter collection are implemented through
the mandatory adapter. Bounded per-generation ingress losses/unknown capture
reach reports; this is not exhaustive observation or HTTP payload capture.

Supervisor renewal follows completed reconciliation, not an independent
controller heartbeat thread. Three-second nft ingress, proxy-output and reply
permits cover established TCP sessions. Permanent terminal set membership
beats stale renewal. Fixed allocation-based boot/bootstrap/active ceilings,
manager PID/start identity and systemd stop coupling supplement kernel expiry;
SIGKILL is not handled by pretending `finally` executes. Uncertain reaping is
quarantined; no identity reuse in an epoch.

## Validation and limitations

`python3 -m unittest discover -s tests/runtime-enforcement -v` and flake check
`enforcement-state` cover state/fault/helper/supervisor tests. Root-only Unix
peer tests can be run separately. `tools/runtime-enforcement/test-isolated`
requires a fresh empty disposable net+mount namespace; never run host firewall
experiments. See runtime lane `implementation-results.md` for exact commands,
real TAP/Squid established-tunnel timing and package evaluation/build evidence.

The runnable integration fixture uses the real controller, Unix server, fixed
local Git fixture, actual Squid, HTTP admission, evidence adapter, and SAME guest
helper. The required daemon suite additionally executes the exact Nix-built real
FireActions Pool/client fixture (registration, image/storage and VMM are injected
boundaries). These are **not** Firecracker/devmapper/KVM or Actions acceptance. Production guest images
install the fixed startup wrapper/hook; actual pinned runner hook timing,
bootstrap `.env` behavior, VMM reaping and agent provider commands still need
hardware/Actions acceptance. See [delivery runbook](../../docs/delivery-runbook.md)
for bundled binaries/source hashes, import/unpack, manual drain/update/rollback and
explicit missing provider implementations. Hooks run before steps, not before secrets or action
preparation, and cannot authenticate GitHub cancellation. No external publisher
activation/credentials or real agent completion is claimed.
