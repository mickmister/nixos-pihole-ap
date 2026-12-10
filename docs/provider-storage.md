# Host-only provider export and exclusive local retention

## Source contract (not provider certification)

The root-only local spool and canonical reports remain acceptance authority.
`EvidenceHost` persists the manifest before admission, verifies collector receipt
readback, and terminal-fences the worker/ACK. No guest receives provider
credentials, a provider URL, bucket, prefix, arbitrary object key or broker API.
This implementation adds a **production callable offline host report export**;
it does not change guest upload acceptance into remote durability.

`lib/fireactions_evidence/provider.py:S3Store` implements the existing
`put(key, bytes)` / `get(key, limit)` Store protocol for a deliberately smaller
host report namespace. Each instance accepts exactly:

```
<configured-prefix>/host-reports/<trusted-controller-generation>/report.json
<configured-prefix>/host-reports/<trusted-controller-generation>/receipt.json
```

Generation must be 32 lowercase hexadecimal characters. Export obtains the
actual generation/slot join, accepted receipt and hash-verified members from the
protected local registry using the canonical local reporter; guest body fields
cannot select it. Export requires a revoked/failed stable snapshot. Reader
selection is separately authorized by the host operator, never guest routing.
There is no list/delete/general-key operation or network listener. Host events
remain distinct from advisory guest evidence in the report.

### Runtime configuration and dependencies

Package the pinned nixpkgs **awscli2** executable, Python stdlib, `lib/` and
`tools/guest-evidence/` in their existing relative layout (as with the existing
reporter). AWS CLI v2 must implement `s3api put-object --if-none-match '*'`.
Unsupported conditional-create providers/CLI versions fail, with no mutable PUT
fallback. Requests never use shell expansion or PATH executable discovery.

Create an external host runtime config file, owner-only 0600, outside images and
the Nix store. This example contains **paths/fixture metadata, not credentials**:

```json
{"aws":"/nix/store/DEPLOYMENT-awscli2/bin/aws","endpoint":"https://storage.example.invalid","bucket":"private-evidence","prefix":"fireactions/site-one","credentials_file":"/run/credentials/fireactions-provider/aws","timeout":10}
```

All six fields are required and unknown fields are refused. Endpoint must be
HTTPS without userinfo, query, fragment or path. Prefix has 1–4 static bounded
segments. Bucket is bounded. Timeout is 1–15 seconds **per CLI call**. CLI argv
contains only host-selected paths/keys/metadata, never credential values. Adapter
checks credential file type/ownership/mode using metadata, **never reads or
inspects credential contents**. The file is consumed only by AWS CLI at runtime.
Use a dedicated shared-credentials file with a `[default]` profile; no ambient
AWS environment/profile, web identity, container credentials, proxy or metadata
fallback is passed. TLS verification is never disabled. Private CA/alternate
auth/region integration is intentionally unsupported until reviewed; do not
broaden environment inheritance to work around deployment incompatibility.

The controller adapter accepts absent `evidence_storage` or exactly
`{"mode":"local"}`. Any required/provider/unknown mode **aborts startup**, rather
than silently calling local acceptance remote durability. Export is explicit and
separate, not an automatic unbounded retry queue.

### Production entry points

After the controller/ingress/collectors have been drained and stopped:

```sh
python3 tools/guest-evidence/storage.py export \
  --root /var/lib/fireactions/evidence --generation <trusted-32hex> \
  --config /run/credentials/evidence-provider.json
```

Exporter takes the spool's exclusive owner lock before reading or calling the
provider. A live controller/worker causes nonzero failure without fencing any
bindings. Report (<=16 MiB) is canonical JSON. Each report and receipt is created
conditionally and then HEAD/ranged GET read back exactly. The receipt records
length, SHA256, generation and explicit unknown/unverified status; it is written
**last**. Export success means `verified-readback`, `durability=unknown`,
`provider_retention=unverified`. No claim about future availability/immutability.
A second export cannot overwrite. A timeout, unsupported conditional write,
conflict, failed/mismatched readback or uncertain status returns nonzero with a
fixed private diagnostic; it can leave an orphan report or receipt and is **not**
acceptance. There is no blind retry/overwrite. Operator resolves uncertain
outcomes out of band. No provider diagnostic/secret is printed.

Separately provision a read-only report credential/config with provider GET/HEAD
only, scoped to authorized generations. Invoke under that identity:

```sh
umask 077
python3 tools/guest-evidence/storage.py report --generation <authorized-32hex> \
  --config /run/credentials/evidence-report-reader.json > /private/report.json
```

**Output is PRIVATE**, including hostnames and sanitized advisory evidence. Never
publish raw reports in CI logs/artifacts. Reader has no local spool/writer path,
PUT/list/delete or guest route; it checks fixed receipt schema, length, SHA256,
canonical bytes and generation on every retrieval. Source read-only mode is not
proof that supplied provider credentials have read-only IAM permissions. Missing,
corrupt or unavailable report returns nonzero (unknown/incomplete), never a
manufactured empty/clean report. Existing coverage and local provenance stay
unchanged, including dropped/unknown/guest-missing and success=unknown.

Bounds: maximum 10 CLI calls/instance, 16 MiB report + 4 KiB receipt uploads,
range-limited downloads checked against HEAD and response length, bounded temp
files/output, fixed CPU/FD/file/core process limits, no CLI retries, process-group
kill/reap after total call timeout. Export uses six calls (<=6 times configured
timeout); retrieval uses four. Temporary disk is bounded to a small number of
report-sized files; all fixtures are small. The host service must additionally
apply MemoryMax/TasksMax/RuntimeMaxSec and filesystem quota, as for the collector.

## Exclusive seven-day LOCAL retention

`lib/fireactions_evidence/maintenance.py:SpoolOwner` holds a lifetime Linux flock
on protected `.owner.lock`. Every `EvidenceHost` acquires it **before** SQLite
initialization/restart fencing. A second owner fails instead of silently revoking
a live first owner's records. Fork collector children inherit the lock; killing
the controller alone cannot authorize pruning while a worker survives. Never
unlink the lock file. It is intentionally not forcibly reclaimed as a stale PID.

`EvidenceHost.prune()` refuses live in-process pruning. Use:

```sh
python3 tools/guest-evidence/prune.py --root /var/lib/fireactions/evidence
```

This opens no writer/controller, never performs restart fencing, and first takes
the same exclusive lock. This is an **explicit offline maintenance** contract:
withdraw routes, drain/revoke, stop controller and ensure workers have exited.
Prune never stops services or touches network state. If busy, leave all rows and
objects alone, report failure and retry in a later authorized offline window.
Admission pressure may deny jobs; it cannot authorize deleting live evidence.

Eligible records are only revoked/failed with persisted `terminal_at` older than
seven days. Retention starts at terminal fence, **not admission creation**. Failed
collect sets it; revoke preserves the first fence; restart fences open/collecting
records at restart time. Migration gives legacy terminal rows a fresh seven-day
interval rather than inferring an old safe date. Unknown timestamps, accepted but
not revoked, open/collecting, and expired leases without a terminal fence remain
retained. No lease/boot-clock comparison is used for wall-time retention.

Prune validates fixed generation and slot, traverses protected ancestry with
O_NOFOLLOW directory descriptors, permits only six fixed regular single-link
member names, deletes/fsyncs objects first then terminal events/loss/registry rows
in one SQLite transaction. Unknown names/symlinks fail conservatively. Missing
terminal objects can be reclaimed; active missingness is never used as eligibility.
Failures retain DB rows (possibly with missing terminal files after a partial
filesystem failure), not false evidence completeness. No recursive traversal of
arbitrary trees, orphan enumeration, VACUUM or quota-expanding cleanup. SQLite
freelist remains bounded and reused.

### Runnable daily timer contract (image lane owns installation)

Example unit, to be installed with actual packaged absolute executable paths by
the image/module lane; these units are **not enabled by this source change**:

```ini
# fireactions-evidence-prune.service
[Unit]
Description=Offline exclusive local evidence retention
[Service]
Type=oneshot
User=root
UMask=0077
ExecStart=/PACKAGED/python3 /PACKAGED/tools/guest-evidence/prune.py --root /var/lib/fireactions/evidence
TimeoutStartSec=120
MemoryMax=256M
TasksMax=16
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/fireactions/evidence

# fireactions-evidence-prune.timer
[Unit]
Description=Attempt offline local evidence retention daily
[Timer]
OnCalendar=daily
RandomizedDelaySec=30m
Persistent=true
[Install]
WantedBy=timers.target
```

An enabled continuous controller will intentionally keep this timer busy: plan
regular explicit drained offline maintenance windows (including controller stop),
or admission eventually denies on quota. Do not add a timer that kills live jobs
or starts another EvidenceHost. Daily attempts do not replace the offline window.
Source offers the real runnable contract; module/service/timer packaging is owned
and verified separately by the image lane.

## Tests and remaining gates

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/provider-storage -v
```

Tests execute the real adapter subprocess protocol against a local fake AWS CLI,
not provider access. They cover production CLI export/retrieval, fixed prefix and
cross-generation denial, byte fidelity, create-only semantics, corrupt/missing/
oversize/timeout responses, suppressed private error output, environment isolation,
quotas, live-owner denial, inherited-worker ownership and terminal-time retention.
No socket or host network/storage/service changes occur. Any socket suites must
run only in a checked disposable `sudo unshare --net` namespace.

T17 operator gate remains mandatory: prove real endpoint/API/TLS compatibility,
conditional creates cannot overwrite, exclusive writer/reader prefix policies,
provider denial outside scope, report read-only IAM, credential placement/rotation,
immutability/Object Lock/versioning if required, actual 30-day retention/lifecycle,
crash/uncertain outcomes, billing/quota and no guest metadata/provider access.
Local seven-day cleanup **does not implement or replace provider 30-day retention**.
Do not enable a required remote-durability mode before a separately reviewed
verified implementation/configuration satisfies those requirements.
