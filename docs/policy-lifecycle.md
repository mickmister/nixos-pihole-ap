# Policy compiler and FireActions lifecycle adapter (T05/T07)

## Implemented boundaries

`lib/fireactions_policy` is a stdlib Python library. Trusted host configuration
constructs an `Authority(repository, ref, blob)` and fixes allowed pools and the
profiles each pool may select. No guest input is accepted for these fields.
Production transport is credential-free HTTPS only; absolute local repositories
require the explicit **test-fixture** authority option. No deployment repository,
branch protection or production grants are asserted by this implementation.

`fetch_snapshot(..., git_executable=...)` requires an absolute executable supplied
by trusted host packaging, e.g. `${pkgs.git}/bin/git` on NixOS. There is **no**
`/usr/bin/git` or inherited PATH fallback. The Git package supplies its own helpers
and TLS runtime; child PATH is only that executable's directory. This keyword is
not part of policy JSON or guest admission and must never come from either. The
consumer selects its fixed Git package; this lane does not change image/host files.
Tests supply the test host Git and exercise a non-FHS package-style executable.

A fresh fetch into an ephemeral bare Git database resolves `FETCH_HEAD^{commit}`
exactly once. One JSON blob at that SHA contains both pool mapping and profiles;
there is no checkout, hook, submodule, policy-code evaluation or stale fallback.
Git runs with a minimal environment (no inherited Git config/credentials), fixed
arguments, disabled hooks/ext/redirects, no prompts, a 10-second total deadline,
process-group kill on timeout, CPU/address-space/FD/file ceilings. Pack files and
output are bounded; blob is capped at 64KiB before reading. Git itself remains a
trusted host dependency and this is not a general hostile-Git sandbox.

### Data schema v1

All fields below are mandatory; unknown/duplicate fields fail validation:

```json
{
  "version": 1,
  "pools": {"development": "development"},
  "profiles": {
    "development": {
      "allow": [{"host": "example.com", "match": "exact"}],
      "deny": [],
      "deny_cidrs": []
    }
  }
}
```

This example is **fixture data, not a production grant**. Rules have exactly
`host` and `match`; match is `exact` or `subdomains-only` (the apex is excluded).
No implicit suffixes, Unicode normalization, trailing dots, IP literals, allow
CIDRs, methods/ports, arbitrary directives or executable values are supported.
Canonical ASCII/punycode is required. Subdomain grants are deliberately restricted
to a host-owned small suffix set in the compiler, rather than pretending to ship
an up-to-date public-suffix database. Extending that set is a host code review.
At most 32 pools/profiles and 256 aggregate rules/CIDRs, depth 8, strict integers.

The minimal GitHub control-plane baseline is included in every effective profile
and hash; domain denies overlapping it fail. A CIDR union denying all IPv4 also
fails. Specific IP denies remain restrictions and may make upstream unavailable;
there is deliberately no live DNS resolution at compile time. This baseline is
not a claim that arbitrary GitHub Actions, artifacts or downloads need no further
approved domains. Missing domains fail closed.

Output `Snapshot` is frozen and contains canonical ASCII JSON bytes, source SHA
and SHA256 digest. It is **safe proxy data**, not executable Squid configuration.
It explicitly specifies CONNECT/443, deny-first, baseline, and public-IPv4-only
hard ceiling. `public_address` rejects private/special-use/non-global and all IPv6.
The later controller/proxy MUST apply denies first and recheck **every resolved
connection address**, including DNS rebinding and existing tunnel revocation.
A hostname allow never overrides that ceiling. No global mutable proxy reload is
implemented. A/B snapshots remain independent when the authority branch moves.

## Mandatory preboot adapter

FireActions source is in sibling `fireactions/server/{attachment.go,
attached_lifecycle.go,pool.go,machine.go}`; maintained distribution is
`packages/fireactions/lifecycle.patch` over exact registration base c311f1e.
The manager creates ONE controller client and passes it explicitly to every pool
constructor, including recreated pools. Identity reservations are mutex-atomic
across pools and the eight-in-flight limit is aggregate, not per pool.
Registration and bounded-MMDS patches remain unchanged; no dependencies changed.

Production always uses `/run/fireactions-attachment/control.sock`. No YAML bypass,
legacy CNI fallback, arbitrary path, command hook or fake registrar option exists.
The original YAML schema still parses deliberately; **runtime behavior changes**:
starting a machine without an authenticated controller fails closed. Deployment
must provide the T01 controller before enabling replicas. Kernel `ip=` overrides
are rejected. Allocation precedes any SDK Start, then only the returned validated
static TAP/MAC/private IPv4 /30 is passed to the SDK, retaining rate limits,
MMDSv2/AllowMMDS and SDK kernel IP propagation. No CNI/network namespace is inherited.

The client verifies root-owned non-writable ancestry, exact 0700 parent and 0600
socket, no symlinks, and Linux SO_PEERCRED UID 0. JSON is UTF-8, exact-schema,
duplicate/unknown/null-field rejecting, depth/frame bounded (4096 with LF), with
2-second operation deadlines and max 8 in flight. Transport failures retry at most
twice using the **identical body/request ID**; allocation never retries with a new
identity. Wrong epochs, duplicate attachment identity and invalid static/MMDS/
limit data fail closed. Identities are retained conservatively for the manager
lifetime (4096 allocations); no uncertain resources are locally reused.

Exact nested attachment/limits key sets are checked before Go typed decoding;
case-insensitive aliases are not accepted. Separately parsed exact identity fields
from authenticated well-framed replies may authorize **cleanup only**, never boot.
Malformed allocation replies retaining a matching version/request/current epoch
and one unambiguous generation trigger bounded revoke. Conflicting generations
across retries or wholly absent replies require reconciliation, not an invented
target. Unconfirmed cleanup errors are returned to the create caller (or explicitly
logged for asynchronous teardown), including malformed/static/duplicate failures.

Revoke retains one ID/reason/body per lease across failed acknowledgements. Both
`bound` and `unbound_saturation` terminal/reaped replies are supported without
assuming cross-generation conflict for unbound IDs. Timeout/error/NOT_FOUND is
never cleanup success. Revocation runs in an independent bounded background
context on partial failure, exit, delete, lifetime and shutdown; failures are
logged as unconfirmed/quarantine required, and the VMM is still stopped. A partial
Start or failed started-ACK fences before stopping the process; the outer defer
retries. A successful terminal ACK is idempotent locally. The later controller is
responsible for durable fencing, terminal ordering, quarantine and reaping.

A private Go registration interface permits tests to inject JIT metadata without
GitHub credentials. Nil injection always selects the real App/JIT provider.
The seam is in the actual devmapper/SDK start/cleanup path, not a parallel fake
production runner; no config/API can select it. Existing registration tests remain.

## Checks and remaining gates

```sh
python3 -m unittest discover -s tests/policy -v
(cd ../fireactions && go test -race -timeout 90s ./server)
```

Unix positive peer tests need root, and unprivileged tests verify actual non-root
peer rejection. See implementation evidence for root binary invocation and the
full package suite in an isolated source copy with the existing MMDS timeout patch.

The production `Pool.createMachine` is exercised directly by a secret-free
fault-injection harness. Private resource adapters replace only external image,
containerd lease/snapshot, filesystem-open and SDK process operations; ordering,
SDK config assembly, registration, defers, asynchronous cleanup and file removal
are the **same production code**. Tests cover every acquisition failure,
registration failure, invalid authenticated allocation (zero Start), partial Start,
failed started-ACK, unconfirmed revoke, exit/delete/lifetime/shutdown and canceled
contexts. Real temporary files are checked closed/removed; leases and registration
are checked removed exactly once. Root Unix regression tests exercise cross-pool
concurrent duplicate reservations and aggregate eight-exchange limits.

Not implemented/proven here: the actual host controller, durable uncertain-
allocation recovery, real TAP/devmapper/Firecracker boots through injected registrar,
actual kernel IP/MMDS packets, runner
startup, proxy ACL rendering/enforcement, epoch restart supervision, saturation
controller state machine, established-flow revocation or KVM/target integration.
Those are T06/T08/T10/T16 gates, not passes inferred from client unit tests. If
both allocation replies are lost, the manager has no generation to revoke;
controller boot expiry/supervisor must fence it. Manager death likewise requires
independent reconciliation. Client defers cannot establish crash-safety bounds.
