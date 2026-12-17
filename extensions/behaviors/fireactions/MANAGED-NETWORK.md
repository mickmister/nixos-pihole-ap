# Managed SDN configuration — overall commissioning BLOCKED

PUBLIC `provision` IS DISABLED at source/runtime level, unconditionally before any
API call, receipt read/write, lock, config creation or apply. No boolean, approval,
source revision or API response can enable it. `plan` returns unresolved-capability
status; `inspect` is read-only partial diagnostics, not namespace certification.
The workflow now runs only read-only diagnostics. Staged protocol code is retained
as protected internal work, exercised only by an excluded test subclass injecting
FUTURE runtime evidence. It is not a public auto-run path or usable provisioner.
This safe partial draft awaits owner capability/design decisions. Task19.1 remains
BLOCKED, NOT complete. No VM is created or started. No live acceptance claimed.

## Explicit site inputs

Use verified HTTPS runtime vault `connection` as in README. `plan` requires:

- `owner`: stable UUID; `node`: single online node; new `zone`, `vnet`: 2–8
  alphanumeric characters, first alphabetic. No preexisting interface takeover.
- Canonical RFC1918 `subnet` (/16–/29), usable `gateway`, `dhcpStart` and `dhcpEnd`
  equal to the one reserved guest address, distinct from gateway.
- `operatorCidr`: /24 or narrower; `managementCidrs`: complete nonempty management
  destination inventory. Subnet cannot overlap either.
- `route`: `{reference, source, destination, approvedBy}` records an independently
  approved source-restricted site route: source=operatorCidr, destination=subnet.
  This is NOT route creation or live route evidence.
- Public IPv4 `dns`, nonempty unique public IPv4 `updateAddresses` (TCP443 only).
  No private, host, link-local, metadata, multicast or broad internet allowance.
  Redirects, CDN address changes, caches and alternate ports need new review;
  these static addresses alone do not promise functional NixOS updates.
- `services`: `{reference, approvedBy, dnsmasqReady: true}` records service preflight,
  not lease proof. `exclusiveCommissioning: true` requires privileged exclusivity.
- `compatibility`: `{review, pveVersion, dnsmasq, network, firewall, networkSource,
  firewallSource}`. Supply the exact independently reviewed installed versions,
  not example versions. `networkSource` must be
  `85b2918990327e92d1ced1933e04c595b2de4800`; `firewallSource` must be
  `2afc3160e853f92e369b58bc4af668ab4c9cdb5c`. These name inspected API source,
  NOT released package minima or proof that arbitrary binaries contain it.

No released PVE9 compatibility matrix has been established. Installed versions are
exactly compared with the reviewed plan; source provenance remains an external
operator prerequisite. Supported *minimum capability* is the inspected SDN lock
allow-pending=0, pending/running schemas and firewall CAS behavior. Older packages
without these capabilities are unsupported. Tests' package values are synthetic,
not a claim of released compatibility. Production package validation remains open.
Requires installed dnsmasq/libpve-network-perl/proxmox-firewall, exclusively running
proxmox-firewall, existing enabled cluster/host nftables backend. No installation,
backend migration, global firewall rewrite, shell, SSH or post-up API is offered.

## Preservation, ownership and concurrency

Effective `/sdn` SDN.Audit and `/vms` VM.Audit must propagate to all descendants for
unfiltered listings; zero is valid for exact-path grants but does NOT prove full
listing access. SDN.Allocate and node Sys.Audit must be present at required paths.
Server authorization still applies to each operation. Root SDN no-pending lock
is independently authoritative across all SDN classes, including future ones.

The main `/network` endpoint parses the main interfaces file only, does not recurse
source directives, and augments physical links only. It misses kernel-only virtual
bridge/dummy/OVS names and generated sourced SDN stanzas. `include_sdn` overwrites
rows with synthetic metadata; neither view is complete physical evidence. No
synthetic desired bridge row is required or accepted as runtime ownership proof.

Investigated documented `/nodes/{node}/sdn/zones/localnetwork/bridges` and
`/nodes/{node}/sdn/zones/{zone}/bridges` (viewer ~72508), immutable pve-network
`85b2918990327e92d1ced1933e04c595b2de4800`, API2/Network/SDN/Nodes/Zone.pm
128–299. Protected node-proxied GET requires zone SDN.Audit and filters each bridge
by descendant SDN.Audit/SDN.Allocate. localnetwork candidate names still come from
the main interfaces parser; named-zone candidates come from running VNet config.
It enriches those candidates with ip_link_details and kernel bridge member/VLAN
information. This is useful kernel bridge-port evidence, NOT exhaustive kernel
interface/dummy/OVS namespace or live address/MAC evidence. Candidate enumeration
and ACL filtering matter. These endpoints therefore do not close the capability
gap and are not used as an automatic provisioning authorization.

Read-only diagnostics normalize returned address/cidr/netmask into connected IPv4
prefixes (including contiguous dotted masks), rejecting contradictions/incomplete
metadata and overlaps even when absent from caller managementCidrs. Both QEMU and
LXC configs are read current=1 AND default pending-applied, plus pending arrays;
current, pending and deleted/replaced net values are checked, malformed/duplicate
property strings rejected. Actual LXC Config.pm explicitly supports current=1;
LXC.pm pending uses config_with_pending_array, not guessed QEMU semantics. These
checks repeat in staged pre-apply and completed inspection, but cannot establish
complete namespace visibility. `/network` response changes metadata still stops.
A supported complete pre-mutation namespace-preservation capability (or explicit
owner-approved redesign of that requirement) is needed before enabling mutation.
No shell, API console, SSH, helper installation or external attestation substituted.

MAC is explicit and owner-derived with local-unicast prefix. API-visible alias
`fireactions-managed:<owner>` is exact-bound and prevents the installer from
silently falling back to existing mode when managed binding is omitted. It is
not adoption authority or protection against a malicious privileged administrator.

In the DISABLED staged protocol only, durable strict intent is written/read before
lock or config mutations. No adoption,
delete, rollback, cleanup or force-unlock exists. Root SDN lock held through apply
and exact active checks. Firewall options use their GET digest; each insertion
uses a fresh rules-list digest and prefix readback. Empty list has no row digest:
SHA1 of zero bytes (`da39a3ee5e6b4b0d3255bfef95601890afd80709`) follows inspected
`copy_list_with_digest`, not the options digest. Computed ipversion and positions
are validated. Every write has readback; options/rules are reread immediately
before apply under the SDN lock. SDN lock does NOT lock firewall. There is no
atomic firewall-verification+SDN-apply API; exclusive administrator window is still
mandatory. A malicious edit in that last inter-request gap cannot be prevented by
these endpoints. Detected drift/conflict retains intent/resources/lock, never applies.

In that internal protocol, parent apply UPID success is not child reload completion. Bounded active polling
checks running config/zone/bridge, not actual compiler/lease/packet success.
Completion is persisted after lock release: late storage failure retains intent
and resources but **not** lock. Retry refuses without writes. Protect/back up the
trusted receipt store; receipts are not signed attestations. Recovery is manual,
reviewed, outside this behavior. Never synthesize a receipt from names or aliases.

## R1: precise unresolved contract, not universal API impossibility

Inspected immutable proxmox-firewall source:
`a69a9b8902d9ea1cbb28dfb898508adbb87b665c` (`firewall.rs`, nft skeleton,
`rule.rs`) and pve-firewall revision above.

- Guest bridge prerouting/postrouting allow ICMP errors and automatic DHCP before
  user VM rules. However ACCEPT is NOT final across base hooks. Enabled VNet maps
  also run in host INPUT at filter-1 and OUTPUT at filter+1. Later DROP there can
  constrain host-bound IPv6 errors and DHCP. Lane1's blanket explanation was wrong.
- Same-bridge VNet FORWARD is mapped too. ARP and established/related are accepted
  earlier; empty initial guest/attachment/conntrack state matters. Source labels
  alone are spoofable and do not authenticate a port or ARP neighbor.
- Routed host inet FORWARD uses host/cluster-forward, not the VNet map. Early
  DHCPv6 / IPv6 error accepts can still bypass guest user-rule denial on that path.
- Narrow additive host FORWARD source/destination rules via documented node rules
  API could restrict legitimate IPv4 traffic. BOTH Perl parser and Rust generator
  reject `iface` on FORWARD: do not submit it. Address-only rules cannot identify
  arbitrary spoofed IPv6/early-accepted packets as originating at this VNet.
  Blanket host IPv6 DROP would change unrelated traffic and is unacceptable.

Owner decision needed: authorize a supported per-attachment enforcement layer
before those automatic accepts (or a backend feature exposing equivalent priority
and interface binding), covering arbitrary EtherType/IPv6, ARP/IP/MAC spoofing and
routed traffic. No such supported REST mechanism is established in these inspected
sources. Alternative is explicit owner-approved *narrow relaxation* of routed
IPv6/DHCP error-path denial plus proven attachment/empty conntrack constraints;
that relaxation has NOT been approved and would not meet the present contract.
A second gateway VM/external router is an architecture change, not silently used.
No claim that all PVE API isolation is universally impossible.

After that decision, implement bounded DHCP discover/request/broadcast replies and
renewal, public DNS TCP/UDP, destination-bound HTTPS and established return traffic,
operator-source SSH only, host/private/metadata/IPv6 denial and spoof/hairpin guards
BEFORE first VM start. Current forward policy is configuration only, lacks usable
DHCP commissioning exceptions and must not be described as isolated usability.
Installer refuses managed binding before staging/create/start/guest and refuses
managed marker in existing mode. Approval strings cannot waive this gate.
T16 real allowed/negative packet, lease, service, update and first-boot tests remain
separate. Task19.1 remains incomplete; overall outcome BLOCKED.

## API/distribution evidence

Viewer SHA256 `172b34839ab65da9e57df6f7738f6cb0aae44f4ebaff683cd987348708304ea2`.
Subnet request CIDR/property strings differ from new pending top-level type AND
vnet plus derived identity/empty parsed range, overlay strings WITHOUT vnet, and
running parsed objects.
All id/zone/network/mask/cidr are exact-validated; unknowns fail. Snapshot hashing
uses actual API objects; existing reviewer approval must be renewed after DHCP
representation correction. Test fixtures are source-derived files, not serializers
under test, and excluded from manifest. MIT/GitHub-only distribution; no store gate.
Parent separately ran the actual pinned Swamp `bundleExtension()` library on both
entrypoints, loaded both shared-Zod output modules, and parsed manifest and both
workflows successfully (lane2/parent-bundle-validation.md). This is genuine
production-bundler library validation, NOT authenticated CLI registration, discovery
or fresh installation. Actual fresh CLI attempt remains auth_gate_blocked/no_credential;
no bypass. Fresh CLI/package install awaits an authenticated operator workspace.
No real target compatibility is inferred from bundling or Deno mocks.
