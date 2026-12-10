# T12/T13/T14: local implementation and integration contract

## Scope and trust

`lib/fireactions_evidence` is a Linux host-only stdlib package. It imports the
reviewed T11 collector from `tools/evidence_transport.py`; package **both paths**
in their current relative layout. It is not a separately listening daemon or a
controller replacement. No changes to the parallel runtime/controller/module lane
are made here. No packet/payload capture, network allowance or DNS inference is
introduced. Host proxy requested CONNECT name/verdict is primary; guest process,
step, run/job identity, coverage and events are advisory, forgeable and omittable.
An allowed CONNECT is not proof of successful workload/TLS/service containment.

### Current controller adapter (required production entry)

```python
from fireactions_evidence.runtime import create
controller.evidence = create(config, event_source=controller)  # errors abort startup
controller.evidence.admit(context)  # durable manifest before ACK; errors deny
status, response_bytes = controller.evidence.handle(context, body_bytes, content_type)
controller.evidence.revoke(context)  # after independent ingress/route withdrawal
```

`context` is the actual controller's host-only `{epoch,generation,pool,attachment,
manifest}` snapshot, checked against current controller data under its RLock. The
adapter retains actual opaque Bindings; HTTP body never chooses context. Root is
`Path(config['state_directory']).parent / 'evidence'`. Required missing imports,
invalid/private-storage initialization or full manifest reservation must abort
startup/admission; never degrade to optional evidence. Adapter subscribes one
bounded queue (256 entries) to actual controller events: `kind='proxy'` carries
requested_host/port/verdict, `kind='bypass'` bounded counters, other events lifecycle.
Queued late proxy/bypass/lifecycle callbacks reject terminal/expiry. Explicit final
`source='lifecycle', final_lifecycle='terminal'|'reaped'` only is allowed after the
fence, once per fixed kind, with no other fields. Overflow source counts remain a
runtime integration responsibility. Adapter cannot withdraw ingress itself.

### Lower-level collector API

```python
# PYTHONPATH=<source>/lib; trusted host only
from fireactions_evidence import EvidenceHost
from fireactions_evidence.host import _t11
host = EvidenceHost('/var/lib/fireactions/evidence')
binding = host.admit(
    controller_generation, trusted_pool, protected_policy_sha,
    _t11.Context('owner/repo', '123', '1', 'job'),  # advisory correlation only
    {'tap': trusted_tap, 'effective_digest': digest,
     'baseline_digest': baseline_digest, 'kernel': kernel_digest,
     'image': image_digest, 'listener_ids': listener_ids, 'lease': host_lease},
    ttl=min(300, remaining_lease_seconds))
# Persist/retain binding in controller memory only; never serialize it to guest.
# On controller-owned per-generation port 3127 router:
receipt = host.handle(binding, 'application/json', bounded_body_bytes)
# Or standalone synchronous HTTPServer on controller's existing unique host IP:
Handler = host.http_handler(binding)
# HTTPServer((host_ipv4, 3127), Handler); NOT a wildcard/shared/unbounded listener.
# On terminal/lease/supervisor event, independently withdraw route/ingress AND:
host.revoke(binding)
```

Use the controller's existing HTTP router if it already owns `/admit` on 3127;
do not start two listeners on the same address. Route `/evidence` through the
trusted in-memory Binding captured at admission. Never build Binding/Context from
body/headers, guest IP claims, environment IDs, URL path or submitted generation.
`EvidenceHost.admit` must finish **before** admission ACK; manifest/full-state
failure denies new admission. Required metadata originates with host controller,
compiler and image packaging, not guest environment. Call `event(binding,
source='proxy', requested_host=<actual CONNECT name>, port=443,
verdict='allowed'|'denied'|'unknown')` from the actual host proxy callback. Bypass
callbacks use source `bypass` and bounded integer aggregate `counters`; there is
no PTR/CNAME enrichment. Lifecycle callbacks accept no arbitrary log strings.

Transport body is UTF-8 JSON exactly `{"v":1,"members":{"logs":"{}"}}`.
Members are text strings keyed only `traces`, `metrics`, `logs`, `firewall`;
traces/metrics are JSON objects, logs JSON objects per line, firewall text. No
base64/archive, content encoding, chunking, filenames, keys, URLs or identities.
Duplicate/unknown fields, >4 members, >1 MiB/member, >4 MiB decoded or
>4 MiB+4096 wire bytes fail. Supplied Handler additionally caps headers at 8 KiB/
32 lines with total 5-second header and body deadlines. Existing router users
must enforce the same stream bounds **before** allocating bytes and callback.
HTTPServer is synchronous/bounded; controller must impose total listener count
and service/cgroup limits. Do not use unbounded ThreadingHTTPServer.

The worker is one cancellable Linux `fork` process per active collect, aggregate
max four, 256 MiB address-space, 5 CPU seconds, 64 FDs, 5 MiB file ceiling,
10-second wall default (maximum 15), capped again by remaining slot expiry.
No unbounded threads. SQLite transaction changes `open -> collecting -> accepted`
or failed; revoke persists independently of T11's mutex then SIGKILLs registered
worker. Worker registration rechecks the durable fence. Final accepted receipt
transaction rechecks terminal and lease **after** all T11 readback and commits
with synchronous FULL **before** success return. Route removal and independent
supervisor kill remain mandatory: this API cannot withdraw another component's
listener or prevent a controller from ignoring terminal state. ACK linearizes at
accepted transaction commit; later revocation does not erase historical acceptance.
SQLite failure returns no accepted ACK. Corrupt/expired/failed receipt objects
may remain as orphans, never acceptance. Registry is sole acceptance authority.

Each trusted controller generation gets a distinct T11 UUID slot. Manifest and
accepted registry explicitly join both; guest run/job IDs never establish this
join. T11 generation-local trace context derives only advisory metadata supplied
by trusted host (which may itself have received advisory guest correlation).
The registry's manifest, host event tables and tokens are never guest writable;
guest worker can only use T11's fixed `guest-evidence/<slot>/...` keys. Worker is
trusted code, not a general sandbox for hostile executables. Root/parent paths
must be protected host-owned, nonsymlink directories. No guest mount/access.

## Spool, retention and reporter

Default local DirectoryStore plus root-only SQLite registry; create-only objects,
exact readback, file + parent fsync. The narrow T11 fix adds fsync and prevents
read-only `get` from creating directories. SQLite FULL commits required host
manifest/join/receipt state. Single EvidenceHost process owns one spool; opening
it again fences open/collecting entries (restart fail closed). Controller restart
must revoke all old routes and quarantine generations; never resume old bindings.

Default 8 MiB/2,000 events per generation host-event ring (whichever first), 2 GiB steady-state spool, 128 retained
generation records maximum. Five MiB object reservation per retained slot plus
manifest allowance; page-count-limited SQLite bounds actual DB pages/freelist
as well as logical ring bytes. DB or reservation full denies required admission.
Ring evicts oldest host events and increments durable dropped count. Filesystem
quota/reserve must cover SQLite rollback journal/transient writes and directory
metadata beyond this steady-state budget. A disk-full failure never widens egress.
The hard slot count can close admission before byte capacity; no unsafe eviction
of live/tombstoned state. Live `EvidenceHost.prune()` refuses; the packaged
`fireactions-evidence-prune` uses exclusive offline lifetime ownership and only
known terminal records older than seven days. No arbitrary orphan traversal.
The daily timer safely fails while a live controller/collector owns the spool;
effective reclamation requires a drained offline window. SQLite freelist remains
bounded/reused. Seven days are wall-time retention, **not** a lease clock; leases
use Linux CLOCK_BOOTTIME (including suspend) and are restart-fenced.

The fixed-prefix timeout-bounded host-only S3-compatible adapter is callable via
`fireactions-evidence-storage export/report`, using locked AWS CLI, conditional
creation and byte readback. It exports terminal canonical reports offline; local
guest acceptance is still local, not synchronous remote durability. Separate
read-only identity and thirty-day provider lifecycle/IAM/immutability remain T17.
See [provider storage](provider-storage.md) and [delivery runbook](delivery-runbook.md).
No guest S3 credentials exist.

`tools/guest-evidence/report.py --root ... --generation <32hex>` opens SQLite in
`mode=ro`/query_only, verifies exact accepted member hashes, exports canonical
PRIVATE JSON; never initializes EvidenceHost or changes acceptance. Grant separate
read-only filesystem identity/mount, not writer credentials. Redirect output to
protected private files, never public CI logs. This is a local reporting path,
not proof of cloud IAM. `EvidenceHost.report()` is a host-authorized convenience
for tests/controller; it uses the writer's DB connection, not a read-only grant.
Coverage explicitly records empty host logs, drops, guest missing/failure and
unknown success; no manufactured clean capture. Reporter cap is 2,000 host events
and 8 MiB; larger generations must be narrowed in a future windowed reader rather
than silently truncated. CLI fixture input caps 1 MiB, so large reports need an
operator-produced canonical sanitized bounded subset (with missingness retained).

## Actual private publisher change and activation gate

Dedicated checkout: `../gh-agentic-workflows`, detached base
`de1e89a97880183d10c09fc616c8b6bb38a80abe`. Never peer worktree `46e5`.
Actual `.github/scripts/private-observability.py`, private action wrapper and
shared action metadata changed; CargoWall pin, pre/audit/offline/hidden-summary,
Thoth pin, log relocation and ordinary hosted S3 path remain unchanged.

The host guest hook must export **both** `FIREACTIONS_GUEST=1` and
`FIREACTIONS_EVIDENCE_URL=http://<unique-host-/30-.1>:3127/evidence` via supported
runner environment propagation before the private action pre hook. URL has no
credentials, query, fragment or guest-supplied key. Uploader accepts only private
IPv4 /30 .1, HTTP/3127 `/evidence`, no redirects or workload proxy use, 15-second
request timeout, 64 KiB response. Guest can forge env but cannot select collector
Binding/network ingress. Guest marker missing from a deployment is a **packaging
failure**, not safe autodetection: never provide S3 credentials to FireActions
jobs, regardless of environment configuration.

Wrapper in guest mode removes S3/AWS/private-workspace transport credential env
namespaces instead of mapping S3 inputs; Python does not instantiate S3 or write
shared trace prefix. Missing collector fails closed; no legacy AWS fallback.
Do not supply S3 action inputs at all in guest workflows: stripping child env
cannot undo credentials already delivered to an action's guest process.
`tools/guest-evidence/upload.py` and root checkout's sourced uploader are identical
and integration-tested against actual handler, not string/mock-only matching.

Capture receiver: synchronous, 1 MiB request, 32 MiB aggregate staging, 256 candidate files,
8 KiB/32-line aggregate request-line/header bound and total five-second header
deadline installed before BaseHTTPRequestHandler reads; unique Content-Length/Type,
no Transfer-Encoding, five-second total body deadline and SIGTERM interrupting the
active socket without a shutdown-thread wait; incomplete/rejected/drop counts are
bounded and included in advisory coverage. Partial files consume staging quota;
 normalized kind totals <=1 MiB, wire <=4 MiB+4096, 64 KiB lines,
gzip expansion <=1 MiB/member. JSON normalized structurally; protobuf uses actual
OTLP decoder + JSON conversion when installed. Decoder missing/unknown media
records explicit coverage and uploads no opaque bytes. Supported parse/redaction
failure refuses upload. Coverage logs survive empty/missing captures. Known
secret values are explicitly supplied (never discovered by inspecting masked
values); strings AND JSON keys redacted, booleans/numeric/ID data preserved,
credential patterns redacted, residual private-key/credential markers refused.
Explicit sensitive JSON fields (api_key/password/authorization/token and related
fixed credential names) and OTLP `{key:<sensitive>, value:<AnyValue>}` attributes
redact string/bytes representations recursively; numeric/boolean credentials are
refused instead of changing their types. Non-sensitive numeric/boolean data stays
unchanged. This applies independently in publisher and host sanitizer.
This is not a universal hostile-secret DLP guarantee. Unknown strings/encoded
secrets can evade redaction; no raw args/env/exception bodies printed. Private
receipt is not sent into the old workspace/S3 pointer path in guest mode.

**Remote activation PENDING:** shared composite still pins published private
action `a05bdc5bac211041aebf6e5b511cdc30c7cc7545`; no unpublished SHA is substituted.
Parent must package/review these source changes and authorize publication, update
nested private-action pin and wrapper/workflow pins to actual published revisions,
then T17 verifies nested pre/post ordering, runner env propagation, no delivered
S3 credentials and real workload capture. Merely editing this checkout does NOT
activate published workflows. Parent may package these source files as a reviewed
artifact while that gate is pending. No source image/flake wiring is claimed here.

## Capture missingness in proposal summaries

Transport members (coverage logs and trace context) never count as captured work.
Publisher reports bounded per-kind capture counts, accepted/candidates/unsupported/empty,
receiver dropped/rejected/incomplete, receiver coverage status, and fixed
`audit_json='omitted-not-collected'`: CargoWall audit JSON is intentionally not sent
through the fixed T11 slots. CLI carries only this finite validated count/status
schema, never arbitrary guest strings. Absent coverage is `status='missing'`;
`guest_missing` remains true when accepted captures + nonempty firewall is zero.
All of this remains guest-advisory and `success='unknown'`, not completeness proof.

## Native on-demand fork proposal CLI

```sh
python3 tools/policy-proposals/propose.py --config /protected/operator.json \
  --evidence /private/sanitized-report.json --gh /absolute/path/to/gh \
  --profile development --host example.com                 # dry-run reads only
# Add --submit to open PR, --public-policy only for explicitly publishable policy
# names. Add --subtree example.com for bounded subdomains-only (apex excluded).
```

Operator config (fixture values, not production grants):
```json
{"upstream":"authority/policies","fork":"operator/policies","base":"approved","path":"policies.json","allowed_pools":{"development":["development"]},"allowed_profiles":["development"]}
```

Config/gh absolute executable are trusted operator arguments, never artifacts.
Private read-only reports or explicit `sanitized-local-fixture` reports are
consumed; no evidence writes, controller socket, provider/agent credential, remote
artifact URL, policy execution, shell, Nix, hooks, checkout or fork programs.
Explicit hosts <=20, host observations <=2,000; exact host CONNECT/443 default,
explicit subtree only through T05 host-owned suffix ceiling. Actual trusted T05
compiler validates protected baseline and addition-only result; denies, mappings,
other profiles unchanged. Host requested/allowed/denied, advisory guest-only /
disagreement, empty/missing/drop counts and unknown success are distinct. No
PTR/IP/CNAME host invention or autoapproval from observation.

`gh api --hostname github.com` verifies repository identities, visibility and
actual fork-network source IDs. It reads fixed protected branch SHA and exact
blob with Git object hash check; refreshes/revalidates base advance <=3 attempts.
Submit creates one random `proposal/<uuid>` fork branch at protected base, writes
only fixed JSON path, checks one-commit/one-file modified diff, reads back proposed
bytes, checks protected SHA again, then opens native upstream PR. No approval,
merge, branch protection/settings or deletion API. No automatic queue/spam/retry.
Unknown mutation outcomes require manual inspection. Base advancement after fork
writes leaves an orphan branch and opens no PR; rerun explicitly revalidates new
baseline. A final race after last base check is unavoidable with ordinary GitHub
PR API: protected upstream checks/reviews must bind current base and revalidate
at merge. This tool is not a replacement for protected T05 checks.

API calls: 15-second process-group timeout, 1 MiB file/output limits, CPU/FD/file
resource limits, argv arrays/no shell, fixed API hostname. Minimal credentials
are runtime host gh auth, never evidence/provider tokens. Submit rejects absent
or true upstream admin/maintain/push permissions and requires fork push. Those
API booleans **do not prove** token effective scopes, no bypass, protected branch
rules or PR-only authority: T18 must audit actual separate fork-contents-write
and minimum upstream-PR grants, no merge/bypass identity, visibility/fork eligibility.
Public policy requires `--public-policy`; sanitized PR body contains ONLY explicit
policy diff, base SHA, bounded provenance counts, fixed missingness fields and
hashed opaque generation ID. No logs, private S3 locators, process details or
credential strings. User GitHub review/merge is the ONLY approval; no extra
pre-PR approve gate. Only future admissions consume merged protected policy.

## Focused checks (no real S3/GitHub mutations)

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/evidence-transport -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/evidence-integration -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/policy-proposals -v
PYTHONDONTWRITEBYTECODE=1 python3 ../gh-agentic-workflows/.github/scripts/test_private_observability.py
```

Tests use synthetic private markers, actual local HTTP collector/uploader/publisher,
cancellable blocked workers, corruption/orphans/deadlines/ring/restart/quotas,
local fake gh command and adversarial API fixtures. Not hardware, IAM, branch
protection, published action activation or real agent evidence. Optional native
nugs/OTLP tests remain explicitly skipped without their runtime dependencies.
