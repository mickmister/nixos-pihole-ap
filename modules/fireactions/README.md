# FireActions host role

Integrate the chosen FireActions version here without importing gateway or Pi
boot modules. The initial assumption is an x86_64 Proxmox guest; confirm the
actual architecture and expose nested virtualization so `/dev/kvm` works inside
that guest. Validate Firecracker startup before enabling real runner jobs.

Distinguish three systems: Proxmox hypervisor, NixOS FireActions host VM, and
ephemeral job microVMs. The host needs its own infrastructure connectivity for
GitHub registration and fetching guest images. Guest job traffic gets separate
restricted policy and must not inherit host privileges or GitHub App secrets.

Start by evaluating one restricted runner-group profile, separate from the host
profile. NAT can hide all microVM identities behind the host. A guest profile
needs a host-controlled isolated egress interface/VLAN, or trusted identity at
the enforcing proxy. Per-job profiles would additionally require lifecycle
binding and cleanup of job identity, policy and established flows. A bridge or
guest-supplied source address by itself is not an isolation boundary.

Preliminary source review: upstream `hostinger/fireactions` `main` uses CNI
network `fireactions` in `server/pool.go`. The community
`thpham/nixos-fireactions` module describes bridge/CNI support, but its README
lists a different packaged version than upstream's current stable v2. These
are candidates, not selected or pinned dependencies. Check the chosen version's
actual CNI, NAT, guest isolation and pool configuration before promising
per-pool or per-job networking.

Use manual host-generation updates first. Optional automatic updates must
drain runners, prevent new jobs, wait for or deliberately handle active jobs,
and verify service health, nested KVM and guest network policy after reboot.
Ephemeral guest images are separately pinned/replaced; they are not updated
by the host updater. MicroVM isolation complements egress policy rather than
replacing it.

Sources: [upstream](https://github.com/hostinger/fireactions),
[network creation](https://github.com/hostinger/fireactions/blob/main/server/pool.go),
[community NixOS integration](https://github.com/thpham/nixos-fireactions).
