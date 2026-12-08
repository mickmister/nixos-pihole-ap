# Verification gates

Add meaningful NixOS VM integration tests alongside the features they verify.
The current foundation has no routing/proxy/update implementation to test.

| Gate | Evidence required |
| --- | --- |
| Target composition | Both targets evaluate against pinned stable inputs; image and system outputs resolve independently |
| Closed gateway baseline | Unknown client denied; DHCP/local DNS available as designed; admin restricted; external DNS/DoT, private/upstream networks and IPv6 bypass denied |
| Strict profile | Proxy-compatible representative agent works only for approved destinations; direct WAN/QUIC, literal CONNECT and unapproved proxy use denied; residual risks documented |
| Profile identity | One profile's grant cannot benefit another; source spoofing/lateral access denied; host and runner policy separated |
| Policy lifecycle | Revocation kills relevant existing flows; TTL/CNAME/cache/rebinding handling; atomic updates; restart/power-loss/failure remain closed |
| Optional lab passthrough | Only selected lab ingress gains public egress; no management/private-network access; unknown profiles still denied; disabling removes existing broad flows |
| Proxmox FireActions | Nested KVM and a disposable job work; actual CNI/NAT paths and anti-spoofing tested; guest cannot use host infrastructure permissions |
| Pi physical recovery | Failed boot, lost management, bad network/firewall, watchdog, power interruption and reboot loops recover; WAN outages do not cause spurious rollback |
| Optional runner auto-update | Drain and reboot policy preserves expected jobs; failed host update recoverable; nested KVM and enforced guest networking remain healthy |

Physical Pi boot tests and nested-virtualization checks cannot be inferred from
ordinary VM policy tests. Do not enable unattended Pi production OTA before its
physical recovery gate passes.
