# FireActions host role

Integrate the chosen FireActions version here without importing gateway or Pi
boot modules. The initial assumption is an x86_64 Proxmox guest; confirm the
actual architecture and expose nested virtualization so `/dev/kvm` works inside
that guest. Validate Firecracker startup before enabling real runner jobs.

Distinguish three systems: Proxmox hypervisor, NixOS FireActions host VM, and
ephemeral job microVMs. The host needs its own infrastructure connectivity for
GitHub registration and fetching guest images. Guest job traffic gets separate
restricted policy and must not inherit host privileges or GitHub App secrets.

Start with one trusted restricted pool/runner-group profile, separate from the
host profile. GitHub `runs-on` group plus labels selects preauthorized runners;
workflow inputs and labels must not authorize network policy. NAT can hide all microVM identities behind the host. A guest profile
needs a host-controlled isolated egress interface/VLAN, or trusted identity at
the enforcing proxy. Per-job profiles would additionally require lifecycle
binding and cleanup of job identity, policy and established flows. A bridge or
guest-supplied source address by itself is not an isolation boundary.

See [integration options and primary evidence](../../docs/fireactions-integration.md).
The inspected upstream v2.2.2 commit hardcodes CNI network `fireactions` and global
config/plugin paths for every pool. Two pools do not create independent network
identities. Begin distinct profiles with separate NixOS runner-host instances and
trusted egress paths; same-host namespace/custom-CNI or upstream changes need
additional proof.

The community package actually targets patched v0.4.0, with older scaling options
and broad bridge/NAT egress rather than proxy-only policy. The recommendation is
a minimal local package/systemd module candidate, conditional on toolchain,
license, schema and runtime gates—not a selected dependency. No service is
implemented here. Do not import cache, CA, Gitea/GitLab or fleet tooling merely to
obtain runner integration.

Use manual host-generation updates first. Optional automatic updates must
drain runners, prevent new jobs (upstream pool pause only stops scaling), wait for
or deliberately handle active jobs,
and verify service health, nested KVM and guest network policy after reboot.
Ephemeral guest images are separately pinned/replaced; they are not updated
by the host updater. MicroVM isolation complements egress policy rather than
replacing it.

The linked research includes immutable upstream/community/nixpkgs references,
a group+label workflow example, network risk analysis and ordered acceptance
criteria. Source inspection is not build/runtime evidence; Nix is unavailable in
this research environment.
