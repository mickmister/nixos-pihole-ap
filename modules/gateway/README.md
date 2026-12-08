# Gateway role

Future modules here will implement WAN/LAN routing, DHCP/local DNS, Pi-hole,
trusted-ingress profile assignment, nftables enforcement, an explicit strict
HTTP(S) proxy, and the tailnet-only approval dashboard.

The proposed default is whitelist-only: unknown or unsupported strict clients
remain denied. One profile per trusted device/segment is the initial model.
Profile identity must not rely on client-supplied MAC/IP alone.

An optional **lab passthrough** policy is a proposed development aid, not an
implemented setting. It means routed public-internet egress for an explicitly
selected lab segment, not transparent bridging and not a global firewall-off
switch. Preserve default-drop gateway input, management separation, blocked
upstream/private destinations, IPv6 controls and client isolation. Do not grant
this policy automatically during bootstrap or failure. It offers no domain
containment; unknown profiles still get no WAN access. Define explicit enable,
disable and established-flow cleanup before implementing it.

Strict agent clients use the proxy with direct WAN/QUIC blocked. DNS-derived
IP permissions alone do not supply equivalent domain guarantees. No custom CA
support was selected in the initial form; first evaluate explicit-proxy tools
without TLS interception and state their shared-service/tunneling limitations.
If the required guarantee cannot be met, leave that behavior unsupported/closed.
