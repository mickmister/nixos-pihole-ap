# Swamp deployment workspace

These maintained deployment artifacts were incorporated from commissioning commit
`a941d7e` without its agent guidance or `.opencode` plugin activation. Those peer
agent integrations remain deferred on their original branch; deployment does not
require installing them. All definitions belong in `mickmister/nixos-pihole-ap`,
not the policy-data repository. See [bootstrap updates](bootstrap-updates.md) for
the new bootstrap and manual pull-update path and its pending acceptance gates.

This repository includes the Swamp definitions and local extensions used to
inspect `tp-pm-1`, verify the exact FireActions delivery bundle, and stage its
factory disk through the Proxmox API.

## Restore the workspace

Install the repository's Swamp version and authenticate, then restore the pinned
extensions:

```sh
swamp extension install
swamp behavior list --json
```

The custom Proxmox methods import helpers from the pulled `@dmc/proxmox` package,
so extension restoration must precede loading/type-checking them. GitHub methods
use the authenticated `gh` CLI. Local tools also include Python 3.12+ and curl;
the upload method requires curl's `--fail-with-body` option.

The `default` vault definition is tracked, but encryption keys and secret values
are local runtime state. Provision the existing Proxmox token secret interactively
on each authorized machine:

```sh
swamp vault put default proxmox-token-secret
```

The behavior definitions use vault expressions, pinned Proxmox CA trust and token
ID `swamp@pve!inventory`. `proxmox-ca.pem` is the public CA certificate, not a
private key. The target node and trust configuration are site-specific.

## Inspect the target

```sh
swamp behavior run proxmox-node clusterHealth --json
swamp behavior run proxmox-node listGuests --json
swamp behavior run proxmox-node commissioningPreflight --json
swamp behavior run proxmox-node permissions --input path=/vms/100 --json
```

These methods inspect state. The `fireactions-commissioning` definition configures
an API connection; its presence does not mean that a VM has been created.

## Verify and stage the delivery

`github_delivery.ts` deliberately pins source
`20212cccf80acb95f0636018c5737fd42568dd1a`, Actions run `48523302995` and artifact
`16398241225`. The observed artifact expiration is December 24, 2026. An expired
artifact needs an explicitly reviewed replacement; the extension does not select
a newer build automatically. **These pins identify the old disk only**, not a
bootstrap containing the pull-update/admin module. For the next accepted artifact,
review and replace SHA/run/artifact constants together in `github_delivery.ts`,
verify its checksum/manifest identities, and change the upload filename in
`fireactions-image-storage.yaml` to that source's distinct identity. Recreate
local verification records; never relabel `20212cc` or reuse its upload record as
proof for new source. Preserve upstream extension pins/checksums unless explicitly
reviewing an extension upgrade.

```sh
swamp behavior run @webframp/github inspectDeliveryArtifact fireactions-build --json
swamp behavior run fireactions-build downloadDelivery \
  --input "destination=$PWD/.swamp/commissioning/20212cc" --json
```

The first command creates a local auto-definition named `fireactions-build`.
The second records `verified-delivery` after checking the ZIP digest,
`SHA256SUMS`, artifact manifest and bundled source hashes. Neither its data nor the
downloaded multi-gigabyte bundle is committed. A fresh checkout must recreate
these records before the image-storage definition's CEL references resolve.

To upload the verified factory disk to Proxmox:

```sh
swamp behavior run fireactions-image-storage uploadImage --json
```

This is a remote write. It checks the local SHA-256, requests server-side checksum
validation, waits for the upload task, and refuses an existing destination
`local:import/fireactions-20212cc-host.qcow2`. The disk was already staged during
the original commissioning preparation; inspect current storage before deciding
whether another upload is needed. Paths containing spaces are not currently
supported by this upload method.

## Historical research and handoff

The following records the original commissioning context, not current target
state or proof of deployment. No target API calls were made while incorporating
these files.

`github_research.ts` adds commit-pinned source inspection and bounded Actions
workflow/job-history reads to `@webframp/github`. Direct execution creates local
research definitions as needed. Their snapshots are not part of Git history.

The developer continuation is in the attached nugs workspace
`9d3a-nixos-raspberry` (`ws-bab8567bfe449d5f9ece41d384dbae89`):

```sh
npx @mickmister/nugs documents read \
  --name handoffs/fireactions-deployment-next-steps.md
```

At handoff, the factory disk was verified and staged, but no Proxmox VM or isolated
network had been created. Machine sizing remained proposed. The user requires no
job access to the home LAN and operator-run shell instructions rather than agent
SSH. The existing home bridge `vmbr0` is not an isolation boundary.

The appliance's delivered one-hour generation ceiling and 8-GB containerd
base-image setting need qualification/changes for the existing multi-hour,
build-heavy Spec Kit workloads. See the handoff and pinned
[delivery runbook](delivery-runbook.md) before provisioning or activation.
