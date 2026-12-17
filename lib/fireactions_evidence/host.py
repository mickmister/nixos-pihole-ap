"""Linux host-only spool and bounded T11 worker integration (stdlib).

The controller owns routing/authentication and must revoke on terminal lifecycle.
No guest data can construct Binding or select host generation, pool or policy SHA.
"""
from dataclasses import dataclass
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import multiprocessing as mp
import os
from pathlib import Path
import re
import resource
import sqlite3
import threading
import time
import uuid

_spec = importlib.util.spec_from_file_location('fireactions_t11', Path(__file__).resolve().parents[2] / 'tools/evidence_transport.py')
# dataclasses requires the import to be registered.
import sys
_t11 = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _t11
_spec.loader.exec_module(_t11)

MAX_BODY = 4 * 1024 * 1024 + 4096
RESERVATION = 5 * 1024 * 1024
LOCAL_RETENTION = 7 * 86400
PROPOSED_S3_RETENTION = 30 * 86400


def lease_clock():
    # Linux includes suspend; restart never resumes these persisted deadlines.
    return time.clock_gettime(time.CLOCK_BOOTTIME)

class EvidenceError(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise EvidenceError('duplicate field')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(EvidenceError('nonfinite')))


PATTERN = re.compile(r'gh[pousr]_[A-Za-z0-9_.-]{20,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[A-Z0-9]{16}|(?i:Bearer)\s+[A-Za-z0-9._~+/-]{8,}')
RESIDUAL = re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?i:(?:password|secret_access_key|api_key)\s*[=:]\s*[^\s*]{4,})')


def sensitive_key(key):
    # Explicit field names, not a claim to detect arbitrary encoded credentials.
    key = re.sub('[^a-z0-9]', '', key.lower())
    return key in {'password', 'passwd', 'pwd', 'secret', 'apikey', 'accesstoken',
                   'refreshtoken', 'authorization', 'proxyauthorization', 'cookie',
                   'setcookie', 'clientsecret', 'secretaccesskey', 'awssecretaccesskey',
                   'privatekey', 'token', 'httpauthorization', 'httprequestheaderauthorization'}


def redact_sensitive(value):
    """Keep JSON/OTLP primitive types, remove credential-bearing string values.

    Numeric/bool credentials are refused instead of retaining or changing type.
    OTLP AnyValue stringValue/string_value and bytesValue are recursively scrubbed.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return '***'
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_sensitive(item) for key, item in value.items()}
    raise EvidenceError('non-string sensitive credential refused')


def sanitize(kind, data, secrets=()):
    """Known-value + credential-pattern redaction, residual refusal, not DLP proof.

    Host must supply known values from runtime credentials; never enumerate or log
    environment values. Unknown credentials cannot generically be identified.
    """
    text = data.decode('utf-8', errors='strict')
    if any(len(line.encode()) > 65536 for line in text.splitlines()):
        raise EvidenceError('line bound')
    def scrub_string(value):
        for secret in sorted(set(secrets), key=len, reverse=True):
            if secret:
                value = value.replace(secret, '***')
        value = PATTERN.sub('***', value)
        if RESIDUAL.search(value):
            raise EvidenceError('residual credential marker')
        return value
    def walk(value):
        if isinstance(value, str):
            return scrub_string(value)
        if isinstance(value, list):
            return [walk(item) for item in value]
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                key = scrub_string(key)
                if key in result:
                    raise EvidenceError('redacted key collision')
                if sensitive_key(key):
                    result[key] = redact_sensitive(item)
                elif key == 'value' and isinstance(value.get('key'), str) and sensitive_key(value['key']):
                    result[key] = redact_sensitive(item)
                else:
                    result[key] = walk(item)
            return result
        return value
    if kind in ('traces', 'metrics'):
        text = canonical(walk(strict(text))).decode()
    elif kind == 'logs':
        text = '\n'.join(canonical(walk(strict(line))).decode() for line in text.splitlines())
    else:
        text = scrub_string(text)
    return text.encode()


@dataclass(frozen=True)
class Binding:
    generation: str
    pool: str
    policy_sha: str
    token: str


def _collect_child(root, slot, raw, secrets, connection):
    try:
        resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
        resource.setrlimit(resource.RLIMIT_FSIZE, (RESERVATION,) * 2)
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        obj = strict(raw)
        if type(obj) is not dict or set(obj) != {'v', 'members'} or type(obj['v']) is not int or obj['v'] != 1:
            raise EvidenceError('request schema')
        members = obj['members']
        if type(members) is not dict or not 1 <= len(members) <= 4:
            raise EvidenceError('member count')
        artifacts = []
        for kind, text in members.items():
            if type(text) is not str:
                raise EvidenceError('text members only')
            artifacts.append(_t11.Artifact(kind, text.encode()))
        collector = _t11.Collector(_t11.DirectoryStore(root), sanitize=lambda k, b: sanitize(k, b, secrets), clock=lease_clock)
        collector._slots.add(slot)  # inherited trusted T11 slot, not deserialized guest data
        receipt = collector.collect(slot, tuple(artifacts))
        connection.send_bytes(canonical(receipt))
    except BaseException:
        connection.send_bytes(b'{}')
    finally:
        connection.close()


class EvidenceHost:
    """Durable local spool; restart fences all old upload bindings.

    root/ancestors must be protected host-owned directories. Use separate UID and
    read-only DB/store access for reporters, not this writer object. One host
    instance owns a spool. No background thread, upload queue or network fallback.
    """
    def __init__(self, root, *, total_bytes=2 * 1024**3, generation_bytes=8 * 1024**2,
                 slots=128, worker_timeout=10, secrets=()):
        self.root = Path(root).absolute()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        # DirectoryStore checks protected, non-symlink ancestry on every operation.
        self.store = _t11.DirectoryStore(self.root)
        if (self.root.is_symlink() or self.root.stat().st_mode & 0o077 or
            self.root.stat().st_uid != os.geteuid()):
            raise EvidenceError('private spool required')
        parent, _ = self.store._parent('registry.sqlite')
        os.close(parent)  # Validate no symlink ancestry before SQLite opens.
        if (self.root / 'registry.sqlite').is_symlink():
            raise EvidenceError('registry symlink refused')
        if (type(total_bytes) is not int or total_bytes < 65536 or type(slots) is not int or
            not 1 <= slots <= 128 or type(generation_bytes) is not int or not 256 <= generation_bytes <= 8 * 1024**2 or
            not 0 < worker_timeout <= 15):
            raise EvidenceError('host quota bounds')
        from .maintenance import SpoolOwner
        self._owner = SpoolOwner(self.root)
        self.total_bytes, self.generation_bytes = total_bytes, generation_bytes
        self.slots = min(slots, total_bytes // (RESERVATION + 65536 + 4096))
        # Reserve all admitted-slot object bytes before allocating SQLite pages.
        # max_page_count bounds actual DB pages (including freelist), not only
        # event payload lengths. SQLite journal transient space needs filesystem
        # reserve/quota outside this steady-state budget.
        self._db_pages = (total_bytes - self.slots * RESERVATION) // 4096
        self.worker_timeout, self.secrets = worker_timeout, tuple(secrets)
        self._workers = {}
        self._mutex = threading.Lock()
        self._capacity = threading.BoundedSemaphore(4)
        with self.db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS generations (
              generation TEXT PRIMARY KEY, token TEXT NOT NULL, pool TEXT NOT NULL,
              policy_sha TEXT NOT NULL, slot TEXT NOT NULL, expires REAL NOT NULL,
              created REAL NOT NULL, state TEXT NOT NULL, manifest BLOB NOT NULL,
              receipt BLOB, dropped INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS events (
              id INTEGER PRIMARY KEY, generation TEXT NOT NULL, data BLOB NOT NULL);
            CREATE INDEX IF NOT EXISTS event_generation ON events(generation,id);
            CREATE TABLE IF NOT EXISTS ingress_loss (
              generation TEXT PRIMARY KEY, epoch TEXT NOT NULL, dropped INTEGER NOT NULL,
              unknown INTEGER NOT NULL);
            ''')
            if 'terminal_at' not in {r[1] for r in db.execute('PRAGMA table_info(generations)')}:
                db.execute('ALTER TABLE generations ADD COLUMN terminal_at REAL')
            # Legacy terminal rows get a fresh conservative seven-day fence.
            db.execute("UPDATE generations SET terminal_at=? WHERE terminal_at IS NULL AND state IN ('revoked','failed')", (time.time(),))
            db.execute("UPDATE generations SET state='revoked',terminal_at=? WHERE state IN ('open','collecting')", (time.time(),))
        os.chmod(self.root / 'registry.sqlite', 0o600)
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.root / 'registry.sqlite', timeout=0.2)
        try:
            db.execute('PRAGMA journal_mode=DELETE')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA max_page_count=' + str(self._db_pages))
            with db:
                yield db
        finally:
            db.close()

    def _row(self, db, binding):
        if type(binding) is not Binding:
            raise EvidenceError('trusted binding required')
        row = db.execute('SELECT token,pool,policy_sha,slot,expires,state,manifest FROM generations WHERE generation=?', (binding.generation,)).fetchone()
        if not row or row[:3] != (binding.token, binding.pool, binding.policy_sha):
            raise EvidenceError('unknown binding')
        return row

    def admit(self, generation, pool, policy_sha, context, manifest, *, ttl=300):
        """Called by trusted controller before ACK; raises on full required state.

        manifest is host-source metadata: tap, effective digest, image/kernel,
        baseline/lease/listener IDs etc. Guest IDs must never be copied here.
        """
        if (not re.fullmatch('[0-9a-f]{32}', generation) or
            not re.fullmatch('[a-z][a-z0-9-]{0,31}', pool) or
            not re.fullmatch('[0-9a-f]{40}', policy_sha) or
            type(ttl) is not int or not 1 <= ttl <= 3600 or type(manifest) is not dict):
            raise EvidenceError('trusted context invalid')
        collector = _t11.Collector(self.store, sanitize=sanitize, clock=lease_clock)
        slot = collector.admit(context, ttl=ttl)
        token = uuid.uuid4().hex
        record = canonical({'v': 1, 'generation': generation, 'pool': pool, 'policy_sha': policy_sha,
                            'slot': slot.generation, 'source': 'trusted-host-controller',
                            'advisory_context': {'repository': context.repository, 'run': context.run,
                                                 'attempt': context.attempt, 'job': context.job},
                            'metadata': manifest, 'local_retention_days': 7,
                            's3_retention_days_proposed': 30})
        if len(record) > 65536:
            raise EvidenceError('manifest bound')
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            count = db.execute('SELECT count(*) FROM generations').fetchone()[0]
            event_bytes = db.execute('SELECT coalesce(sum(length(data)),0) FROM events').fetchone()[0]
            if count >= self.slots or (count + 1) * (RESERVATION + 65536) + event_bytes > self.total_bytes:
                raise EvidenceError('required manifest capacity full; deny admission')
            db.execute('INSERT INTO generations(generation,token,pool,policy_sha,slot,expires,created,state,manifest) VALUES(?,?,?,?,?,?,?,?,?)',
                       (generation, token, pool, policy_sha, slot.generation, slot.expires, time.time(), 'open', record))
        return Binding(generation, pool, policy_sha, token)

    def event(self, binding, *, source, requested_host=None, port=None, verdict=None, counters=None,
              final_lifecycle=None):
        """Host proxy requested name/verdict or aggregate bypass counters, no payloads.

        No DNS/PTR/CNAME/IP-to-name inference. Process/step fields are not accepted.
        """
        if source not in ('proxy', 'bypass', 'lifecycle'):
            raise EvidenceError('host source')
        if requested_host is not None and (not isinstance(requested_host, str) or len(requested_host) > 253 or not re.fullmatch('[a-z0-9.-]+', requested_host)):
            raise EvidenceError('requested name bound')
        if port not in (None, 443) or verdict not in (None, 'allowed', 'denied', 'unknown'):
            raise EvidenceError('event schema')
        if counters is not None and (type(counters) is not dict or len(counters) > 16 or any(not re.fullmatch('[a-z_]{1,32}', k) or type(v) is not int or not 0 <= v <= 2**63-1 for k,v in counters.items())):
            raise EvidenceError('counter bound')
        if final_lifecycle is not None and (source != 'lifecycle' or final_lifecycle not in ('terminal', 'reaped') or
                any(value is not None for value in (requested_host, port, verdict, counters))):
            raise EvidenceError('final lifecycle schema')
        data = canonical(dict(source=source, requested_host=requested_host, port=port,
                              verdict=verdict, counters=counters, final_lifecycle=final_lifecycle, unix=time.time()))
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = self._row(db, binding)
            terminal = row[5] in ('revoked', 'failed') or lease_clock() >= row[4]
            if terminal and final_lifecycle is None:
                raise EvidenceError('late callback fenced')
            if final_lifecycle is not None:
                if not terminal:
                    raise EvidenceError('final lifecycle requires terminal fence')
                # At most one observation per fixed final lifecycle kind.
                for (previous,) in db.execute('SELECT data FROM events WHERE generation=?', (binding.generation,)):
                    if strict(previous).get('final_lifecycle') == final_lifecycle:
                        return
            db.execute('INSERT INTO events(generation,data) VALUES(?,?)', (binding.generation, data))
            while True:
                own, event_count = db.execute('SELECT coalesce(sum(length(data)),0),count(*) FROM events WHERE generation=?', (binding.generation,)).fetchone()
                used = db.execute('SELECT coalesce(sum(length(data)),0) FROM events').fetchone()[0]
                count = db.execute('SELECT count(*) FROM generations').fetchone()[0]
                if event_count <= 2000 and own <= self.generation_bytes and used + count * (RESERVATION + 65536) <= self.total_bytes:
                    break
                db.execute('DELETE FROM events WHERE id=(SELECT min(id) FROM events WHERE generation=?)', (binding.generation,))
                db.execute('UPDATE generations SET dropped=dropped+1 WHERE generation=?', (binding.generation,))

    def revoke(self, binding):
        """Independent durable fence, not the T11 library mutex.

        Controller must ALSO withdraw its HTTP route/ingress. Does not wait for a
        blocked sanitizer/store worker. Worker can leave orphans, never acceptance.
        """
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            self._row(db, binding)
            db.execute("UPDATE generations SET state='revoked',terminal_at=coalesce(terminal_at,?) WHERE generation=?", (time.time(), binding.generation))
        with self._mutex:
            worker = self._workers.get(binding.generation)
            if worker and worker.is_alive():
                worker.kill()
            if worker:
                worker.join(1)
                if worker.is_alive():
                    raise EvidenceError('worker termination unconfirmed; quarantine generation')

    def handle(self, binding, content_type, body):
        """Controller callback: bounded bytes after HTTP ingress read, returns receipt.

        Only v/members text envelope. No archive, keys, URL, context or generation.
        Durable accepted registry transaction commits BEFORE returning final ACK.
        """
        if content_type != 'application/json' or type(body) is not bytes or not 0 < len(body) <= MAX_BODY:
            raise EvidenceError('request bound/type')
        if not self._capacity.acquire(blocking=False):
            raise EvidenceError('worker capacity')
        worker = None
        parent = child = None
        owns_transition = False
        registered_worker = None
        try:
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE')
                row = self._row(db, binding)
                if row[5] != 'open' or lease_clock() >= row[4]:
                    raise EvidenceError('terminal or expired')
                db.execute("UPDATE generations SET state='collecting' WHERE generation=?", (binding.generation,))
            owns_transition = True
            ctx_metadata = strict(row[6])['advisory_context']
            slot = _t11.UploadSlot(_t11.Context(**ctx_metadata), row[4])
            slot.generation = row[3]  # explicit trusted join, never body metadata
            ctx = mp.get_context('fork')
            parent, child = ctx.Pipe(duplex=False)
            worker = ctx.Process(target=_collect_child, args=(self.root, slot, body, self.secrets, child), daemon=True)
            with self._mutex:
                # Recheck under worker-registration lock. Revoke persists first,
                # then takes this lock to kill any registered child. A revoke
                # racing this read either denies start or kills the new worker.
                with self.db() as db:
                    live = self._row(db, binding)
                    if live[5] != 'collecting' or lease_clock() >= live[4]:
                        worker = None
                        parent.close(); child.close()
                        raise EvidenceError('terminal before worker start')
                worker.start()
                self._workers[binding.generation] = worker
                registered_worker = worker
            child.close()
            if not parent.poll(max(0, min(self.worker_timeout, row[4] - lease_clock()))):
                raise EvidenceError('bounded worker deadline')
            receipt = parent.recv_bytes(65536)
            parent.close()
            worker.join(0.1)
            obj = strict(receipt)
            if not obj.get('members') or obj.get('generation') != row[3]:
                raise EvidenceError('collection failed')
            accepted = canonical({'v': 1, 'generation': binding.generation, 'slot': row[3],
                                  'classification': 'untrusted-guest-evidence', 'receipt': obj})
            with self.db() as db:
                db.execute('BEGIN IMMEDIATE')
                current = self._row(db, binding)
                if current[5] != 'collecting' or lease_clock() >= current[4]:
                    raise EvidenceError('terminal wins')
                db.execute("UPDATE generations SET state='accepted',receipt=? WHERE generation=?", (accepted, binding.generation))
            return strict(accepted)
        except BaseException:
            if owns_transition:
                with self.db() as db:
                    db.execute("UPDATE generations SET state='failed',terminal_at=? WHERE generation=? AND token=? AND state='collecting'",
                               (time.time(), binding.generation, binding.token))
            raise EvidenceError('evidence not accepted') from None
        finally:
            if worker and worker.pid is not None:
                if worker.is_alive():
                    worker.kill()
                worker.join(1)
            if parent is not None:
                parent.close()
            if child is not None:
                child.close()
            with self._mutex:
                if registered_worker is not None and self._workers.get(binding.generation) is registered_worker:
                    del self._workers[binding.generation]
            self._capacity.release()

    def loss_state(self, binding, epoch, dropped, unknown):
        """Host-only monotone ingress accounting; permitted after revoke.

        Caller supplies trusted opaque binding. Persistent unknown marks an
        unclean collector exit, never falsely zero-complete after a crash.
        """
        with self.db() as db:
            self._row(db, binding)
            old = db.execute('SELECT epoch,dropped FROM ingress_loss WHERE generation=?', (binding.generation,)).fetchone()
            if old and old[0] != epoch:
                raise EvidenceError('loss epoch mismatch')
            db.execute('INSERT OR REPLACE INTO ingress_loss VALUES(?,?,?,?)',
                       (binding.generation, epoch, max(dropped, old[1] if old else 0), int(unknown)))

    def report(self, generation):
        """Host-authorized read API; NOT exposed on guest HTTP handler.

        Storage hashes checked on every read; no orphan receipt counts as accepted.
        A separate read-only process may implement this same SQL + fixed-key view.
        """
        with self.db() as db:
            row = db.execute('SELECT manifest,receipt,dropped,state,slot FROM generations WHERE generation=?', (generation,)).fetchone()
            if not row:
                raise EvidenceError('unknown generation')
            events = [strict(x[0]) for x in db.execute('SELECT data FROM events WHERE generation=? ORDER BY id', (generation,))]
            loss = db.execute('SELECT dropped,unknown FROM ingress_loss WHERE generation=?', (generation,)).fetchone()
        ingress_dropped, loss_unknown = loss if loss else (0, False)
        if hasattr(self, 'loss_provider'):
            live_loss = self.loss_provider(generation)
            if live_loss is not None:
                ingress_dropped, loss_unknown = live_loss
        dropped = min(2**63-1, row[2] + ingress_dropped)
        members = {}
        if row[1]:
            accepted = strict(row[1])
            for name, meta in accepted['receipt']['members'].items():
                if name not in (*_t11.MEMBERS.values(), 'trace-context.json'):
                    raise EvidenceError('invalid receipt')
                data = self.store.get(f'guest-evidence/{row[4]}/{name}', meta['bytes'])
                if len(data) != meta['bytes'] or hashlib.sha256(data).hexdigest() != meta['sha256']:
                    raise EvidenceError('corrupt evidence')
                members[name] = data.decode()
        return dict(manifest=strict(row[0]), host_events=events, guest_members=members,
                    coverage={'host_dropped': dropped, 'host_ingress_dropped': ingress_dropped,
                              'host_loss_unknown': bool(loss_unknown),
                              'host_incomplete': bool(dropped or loss_unknown), 'host_empty': not events,
                              'guest': 'accepted-advisory' if row[1] else 'missing-or-failed',
                              'success': 'unknown', 'state': row[3]})

    def prune(self, *, now=None):
        """Seven-day local retention; terminal only. No S3 retention claim.

        Child directories are fixed T11 slot names, not artifact-supplied paths.
        """
        raise EvidenceError('pruning requires offline exclusive maintenance; use prune.py')

    def http_handler(self, binding):
        """Per-generation HTTPServer handler. Use bounded/synchronous server, not
        unbounded ThreadingHTTPServer. Controller owns bind address/3127/ingress.
        The overall body deadline is 5 seconds; no chunking/compression accepted.
        """
        import http.server
        host = self
        class HeaderReader:
            def __init__(self, stream, connection):
                self.stream, self.connection = stream, connection
                self.deadline = time.monotonic() + 5
                self.count, self.lines = 0, 0
            def readline(self, limit=-1):
                self.lines += 1
                if self.lines > 32:
                    raise EvidenceError('header count bound')
                result = bytearray()
                while len(result) < min(limit if limit >= 0 else 8192, 8192):
                    remaining = self.deadline - time.monotonic()
                    if remaining <= 0 or self.count >= 8192:
                        raise EvidenceError('header byte/deadline bound')
                    self.connection.settimeout(remaining)
                    byte = self.stream.read1(1)
                    if not byte:
                        break
                    result.extend(byte)
                    self.count += 1
                    if byte == b'\n':
                        break
                return bytes(result)
            def __getattr__(self, name):
                return getattr(self.stream, name)
        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = 5
            def setup(self):
                super().setup()
                self.rfile = HeaderReader(self.rfile, self.connection)
            def handle(self):
                try:
                    super().handle()
                except (EvidenceError, TimeoutError, OSError):
                    self.close_connection = True
            def log_message(self, *_):
                pass
            def do_POST(self):
                try:
                    if self.path != '/evidence' or self.headers.get('Transfer-Encoding') or self.headers.get('Content-Encoding'):
                        raise EvidenceError('route/encoding')
                    if len(self.headers.get_all('Content-Length', [])) != 1 or len(self.headers.get_all('Content-Type', [])) != 1:
                        raise EvidenceError('ambiguous framing')
                    size = int(self.headers['Content-Length'])
                    if not 0 < size <= MAX_BODY:
                        raise EvidenceError('body bound')
                    deadline = time.monotonic() + 5
                    body = bytearray()
                    while len(body) < size:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise EvidenceError('body deadline')
                        self.connection.settimeout(remaining)
                        chunk = self.rfile.read1(min(65536, size - len(body)))
                        if not chunk:
                            raise EvidenceError('short body')
                        body.extend(chunk)
                    result = canonical(host.handle(binding, self.headers['Content-Type'], bytes(body)))
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(result)))
                    self.end_headers()
                    self.wfile.write(result)
                except Exception:
                    self.send_error(403, 'evidence not accepted')
                self.close_connection = True
        return Handler
