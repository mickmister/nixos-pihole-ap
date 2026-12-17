# T11: bounded host-assisted evidence collection

## Decision and trust boundary

`tools/evidence_transport.py` is a stdlib-only host library, not a production
HTTP service, credential issuer, controller, or claim of telemetry truth. Guests
have **zero S3 credential, bucket, prefix, key, or URL authority**. A trusted
admission/controller creates a slot and binds the guest's endpoint/channel to
that exact host handle. Repository/run/job values supplied by a request body or
headers must never select a slot or create a `Context`. Python objects are not
sandbox capabilities: all library objects, attributes, store adapters, and
sanitizer functions remain inside the trusted host process.

Two admissions with identical identity metadata get independently generated
UUID4 generation slots. Identity metadata is advisory correlation only, not
storage authorization. There is no public prefix, path, URL, archive, arbitrary
file, or guest lease-renewal API. No broad fallback is permitted: if the bounded
endpoint or sanitization cannot be supplied safely, full guest evidence remains
blocked.

### Source inspection (read-only)

Inspected the actual `gh-agentic-workflows/.github/scripts/private-observability.py`,
`project-cache.py`, and `.github/actions/private-observability/{run.cjs,action.yml}`:

* Wrapper maps S3 inputs to environment and invokes Python pre/main/post; guest
  placement of that wrapper would expose broad credentials.
* `prepare()` writes and reads back
  `observability/github/<repo>/<run>-<attempt>/trace-context.json`, shared across
  jobs. `publish()` writes a job payload tarball and receipt and reads both back.
* `project-cache.S3.put(key, bytes)` invokes `aws s3api put-object`; `get(key,
  limit)` uses `head-object` then ranged `get-object`. Credentials are in the
  host process environment, not CLI argv. It does not promise conditional create
  or immutable storage. Provider ability to issue narrower credentials is
  **unverified**; this implementation does not depend on such issuance.
* Existing receiver and gzip/tar packaging are not adopted: this path admits
  finite text/JSON members only, never decompresses or extracts guest archives.

No changes were made to that repository. T13 must relocate the old shared
trace-context write into each host generation, and remove the guest's S3 setup
rather than layering the new endpoint over the broad credential path.

## API and integration contract (T12/T13)

```python
# Trusted host admission, not request deserialization:
collector = Collector(host_store, sanitize=deployment_sanitizer)
slot = collector.admit(Context('owner/repo', '123', '1', 'job'), ttl=300)
# Controller binds one authenticated channel to slot. Guest selects kind + bytes only.
receipt = collector.collect(slot, (Artifact('logs', b'{"message":"example"}\n'),))
# Separately authorized host reporter; never handed to the uploading guest:
scope = collector.reporter(slot, ttl=60)
logs = collector.read(scope, 'logs.jsonl')
```

* Supported request kinds: `traces` and `metrics` (UTF-8 JSON objects), `logs`
  (JSON object per line), `firewall` (UTF-8 text). These are not OTLP protobuf
  decoders or semantic OTLP validators. NUL/binary and invalid JSON are denied.
  T13 must normalize/sanitize existing protobuf captures before submission or
  keep them blocked; `payload.tgz` cannot be passed through.
* Fixed names: `guest-evidence/<host-generation>/{traces.json,metrics.json,
  logs.jsonl,firewall.log,trace-context.json,receipt.json}`. Only submitted member
  types exist. Caller cannot supply trace context or receipt bytes.
* Request is an actual tuple of 1–4 `Artifact`s, no duplicates. Each member is
  1–1,048,576 bytes; total input and sanitized output each at most 4,194,304 bytes.
  No recursive archive parsing, archive extraction, filesystem paths, links, or
  guest-chosen filenames are accepted. Bounds include type checks before policy.
* **Before materializing the tuple**, endpoint integration must cap request body
  bytes, member count, decoded bytes and headers, reject compression/archives,
  impose connection/read/decode timeouts, and authenticate admission binding.
  It must reject unknown fields, not copy request `key`, `url`, or identities into
  host arguments. JSON parsing, sanitization and provider operations also need
  host-level CPU/memory/time limits. This library is not an ingress parser.
* Required trusted `sanitize(kind, bytes)->bytes` runs before any writes. Output
  is revalidated and bounded. Deployment must configure bounded redaction and
  deny residual credentials; identity policy is **synthetic-test-only**. Generic
  UTF-8/JSON validation does not establish absence of secrets. Sanitizer errors
  fail closed; do not log exception/provider payloads to public logs.
* One synchronous operation per collector (nonblocking busy denial); maximum
  128 admissions including terminal tombstones, 128 reporter grants, TTL 1–3600
  monotonic seconds. Default TTL 300. Batch/rotate collectors only through a
  controller recovery protocol with all old channels irrevocably revoked, not
  by recreating a slot from repo/run/job. No durable recovery is implemented.
* Open -> collecting -> finalized, or failed/expired/revoked. A failed attempted
  submission burns the slot, even if no bytes were written. Busy denial does not
  start a submission. Every write has exact readback; receipt is written last
  and read back, then finalization occurs. All later submissions are denied.
  Expiry is checked between storage operations and after receipt readback;
  operations cannot be cancelled mid-call by this library.
* Failed writes may leave **orphans**, including a receipt object if its own
  readback fails or expiry occurs during it. No successful return, finalized
  handle, or reporter scope is issued. Object presence alone is not acceptance;
  controller must record the successful finalized outcome separately. Garbage
  collection/retention is a host task. There is no blind retry into a burned slot.
* Runtime controller must independently revoke endpoint/channel capability on
  terminal lifecycle, timeout, teardown and crash, fence in-flight operations,
  and stop the worker if necessary. `revoke()` is an in-process fence only and
  may report busy during an operation. Adapter flags are not lifecycle authority.

## Storage and reporter separation

The production host currently uses local collection; explicit offline terminal
report export/readback now has a bounded S3-compatible AWS CLI implementation,
packaged as `fireactions-evidence-storage`. See [provider storage](provider-storage.md)
for its exact restricted keys, separate reader, conditional create and unknown
remote-durability semantics. This does not substitute a remote store into guest ACK
or automatically activate remote publication. T17 remains required.

`Store` is the narrow actual public adapter contract: `put(key, data: bytes)` and
`get(key, limit: int)->bytes`, raising on failure. Trusted host can pass an existing
`project-cache.S3` instance without introducing an AWS integration framework.
Import/configuration and credentials stay in the host; no secrets go in source,
argv, guest environment, Nix store, or receipts. S3 adapter must honor bounded
reads/timeouts. The module itself never invokes subprocesses or network calls.

Collector store access is dedicated to a host-controlled prefix, with no other
writer and no generation reuse across restarts. Library immutability is enforced
by terminal state. `DirectoryStore` additionally creates files exclusively and
rejects symlink traversal using directory descriptors and `O_NOFOLLOW` (Linux).
The pre-existing root and its ancestors must be host-owned, not guest writable.
An ordinary mutable S3 adapter does **not** become provider-immutable just because
the collector refuses a second request; T17 must separately verify policy and
retention. Hashes prove matching bytes at readback, not future durability.

`HostEvidenceWriter` writes a disjoint `host-evidence/<host-uuid>/event.json`
namespace from trusted host events only. It is never a guest route and is not
exposed through `Collector`. Deployment should use separately scoped credentials
or stores for host evidence and guest collection. Guest evidence is always
classified `untrusted-guest-evidence`, never promoted to host enforcement truth.

`ReadScope` is separately granted by host authorization after finalization. It
can read only named members in that slot's receipt, verifying length and SHA256
on every read. It has no write/list/prefix/URL/raw-key API; even `receipt.json`
and host evidence are not readable through it. Its TTL cannot exceed the slot's
expiry and controller revocation invalidates it. This is an in-process reporter
contract, **not proof of provider read-only permissions**. Reporter HTTP routes
and independent read-only provider credentials remain integration work.

## Local acceptance

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests/evidence-transport -v
```

Fixtures use temporary directories, identity sanitization of synthetic data,
corrupt store doubles and a synthetic clock. No network, secrets, live S3,
container, or host configuration mutation is involved. They prove byte checks,
fixed keys, denials, bounds and local state only.

## T17 provider/deployment verification checklist (pending)

1. With operator-owned disposable test targets, identify exact endpoint, bucket,
   prefix, TLS, API compatibility and host credential placement without exposing
   secret values in logs. Confirm zero credential/endpoint/key authority in guest.
2. Verify host PUT + HEAD/GET readback on generation-local member/context/receipt
   keys. Confirm non-silent denial outside collector prefix and separate host
   namespace. Verify length/range bounds, timeouts and provider error sanitization.
3. Verify guest cannot reach S3 credentials, instance metadata, arbitrary host
   paths, or host evidence writer; test admitted channel theft/cross-generation
   replay, terminal/expired/restarted endpoint revocation and in-flight fencing.
4. Verify separate reporter credential/capability grants only authorized
   generation reads; deny PUT/DELETE/list/cross-prefix/host-evidence reads, with
   policy audit evidence. Do not infer this from local scope tests.
5. Verify provider versioning/retention/object-lock or exclusive-writer policy,
   overwrite/delete denial where required, crash/orphan cleanup, durable receipt
   acceptance and restart recovery. Confirm lifecycle/storage quotas and billing.
6. Test deployment sanitizer with representative synthetic secret markers and
   bounded malformed OTLP normalization; fail closed if unsupported. Check no
   broad legacy publisher/shared trace-context fallback remains.

All actual provider access/retention checks and production controller/endpoint
integration remain pending; local doubles are not IAM proof.
