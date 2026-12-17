"""Host-only fixed-slot evidence collection. No HTTP authentication or S3 authority.

All objects/capabilities in this module stay in the trusted host process. An
admission/controller binds a guest endpoint to one UploadSlot; never deserialize
slots, contexts, stores, or read capabilities from guest input.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
import uuid
from typing import Protocol


class Denied(ValueError):
    """Invalid, terminal, busy, or out-of-scope request."""


class Store(Protocol):
    """Host-only adapter, compatible with project-cache.py S3.put/get.

    get must bound downloaded bytes by limit; put must not expose credentials.
    Caller dedicates this prefix exclusively to this collector, including across
    restarts. No guest receives this adapter. Provider immutability is separate.
    """
    def put(self, key: str, data: bytes): ...
    def get(self, key: str, limit: int) -> bytes: ...


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


MEMBERS = {'traces': 'traces.json', 'metrics': 'metrics.json',
           'logs': 'logs.jsonl', 'firewall': 'firewall.log'}
MAX_MEMBER = 1024 * 1024
MAX_TOTAL = 4 * MAX_MEMBER
MAX_SLOTS = 128
MAX_TTL = 3600


@dataclass(frozen=True)
class Context:
    """Trusted admission metadata, NOT an authentication assertion from a guest."""
    repository: str
    run: str
    attempt: str
    job: str

    def __post_init__(self):
        if (not isinstance(self.repository, str) or
                not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}', self.repository)):
            raise Denied('invalid admission context')
        for value in (self.run, self.attempt, self.job):
            if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', value):
                raise Denied('invalid admission context')


@dataclass(frozen=True)
class Artifact:
    kind: str
    data: bytes


class UploadSlot:
    """Opaque host handle; deliberately no guest lease-renewal method."""
    def __init__(self, context, expires):
        self.context = context
        self.generation = uuid.uuid4().hex
        self.expires = expires
        self.state = 'open'
        self.receipt = None


class ReadScope:
    """Opaque host-issued reporter handle. No write, list, URL, or arbitrary key API."""
    def __init__(self, slot, expires):
        self.slot = slot
        self.expires = expires


class Collector:
    def __init__(self, store: Store, *, sanitize, clock=time.monotonic):
        """sanitize(kind, bytes)->bytes is required trusted deployment policy.

        It must be bounded and fail closed. Identity is suitable ONLY for synthetic
        fixtures; this library cannot establish absence of secrets or truth of logs.
        """
        self._store, self._sanitize, self._clock = store, sanitize, clock
        self._slots = set()
        self._readers = set()
        self._lock = threading.Lock()

    def _enter(self):
        if not self._lock.acquire(blocking=False):
            raise Denied('collector busy')

    def admit(self, context: Context, *, ttl=300):
        self._enter()
        try:
            if type(context) is not Context or type(ttl) is not int or not 0 < ttl <= MAX_TTL:
                raise Denied('invalid admission')
            # Terminal handles remain tombstoned; recreate collector only under a
            # controller recovery protocol, never to reopen an old endpoint.
            if len(self._slots) >= MAX_SLOTS:
                raise Denied('slot capacity')
            slot = UploadSlot(context, self._clock() + ttl)
            self._slots.add(slot)
            return slot
        finally:
            self._lock.release()

    def _check(self, slot, state):
        if slot not in self._slots or slot.state != state:
            raise Denied('unknown or terminal slot')
        if self._clock() >= slot.expires:
            slot.state = 'expired'
            raise Denied('expired slot')

    def revoke(self, slot):
        """Host controller fence; endpoint/capability revocation is ALSO required."""
        self._enter()
        try:
            if slot not in self._slots:
                raise Denied('unknown slot')
            slot.state = 'revoked'
        finally:
            self._lock.release()

    @staticmethod
    def _validate(kind, data):
        if type(kind) is not str or kind not in MEMBERS or type(data) is not bytes:
            raise Denied('unsupported member')
        if not 0 < len(data) <= MAX_MEMBER or b'\x00' in data:
            raise Denied('member bound or binary/archive content')
        try:
            text = data.decode('utf-8')
            if kind in ('traces', 'metrics'):
                if type(json.loads(text)) is not dict:
                    raise ValueError()
            elif kind == 'logs':
                for line in text.splitlines():
                    if type(json.loads(line)) is not dict:
                        raise ValueError()
        except (ValueError, RecursionError):
            raise Denied('invalid text/JSON member') from None

    def _verified_put(self, key, data):
        self._store.put(key, data)
        if self._store.get(key, len(data)) != data:
            raise Denied('readback mismatch')

    def collect(self, slot, artifacts):
        """One bounded submission then finalize. No keys/URLs/paths/claims accepted.

        HTTP integration must cap Content-Length and streaming bytes BEFORE
        allocating this tuple. Any attempted submission burns the slot on failure.
        """
        self._enter()
        try:
            self._check(slot, 'open')
            slot.state = 'collecting'
            try:
                if type(artifacts) is not tuple or not 0 < len(artifacts) <= len(MEMBERS):
                    raise Denied('request member count')
                seen, prepared, total = set(), [], 0
                for item in artifacts:
                    if type(item) is not Artifact:
                        raise Denied('invalid member')
                    self._validate(item.kind, item.data)
                    if item.kind in seen:
                        raise Denied('duplicate member')
                    seen.add(item.kind)
                    total += len(item.data)
                    if total > MAX_TOTAL:
                        raise Denied('request byte bound')
                    data = self._sanitize(item.kind, item.data)
                    self._validate(item.kind, data)
                    prepared.append((MEMBERS[item.kind], data))
                if sum(len(data) for _, data in prepared) > MAX_TOTAL:
                    raise Denied('sanitized byte bound')
                # Advisory deterministic correlation matches the old publisher;
                # storage identity NEVER derives from these claimed identities.
                ctx = slot.context
                identity = f'{ctx.repository}/{ctx.run}-{ctx.attempt}'
                trace = sha(('github-actions-trace-v1:' + identity).encode())[:32]
                parent = sha(('github-actions-parent-v1:' + identity).encode())[:16]
                context = canonical({'schema_version': 1, 'traceparent': f'00-{trace}-{parent}-01',
                                     'generation': slot.generation, 'advisory': True})
                prepared.append(('trace-context.json', context))
                prefix = f'guest-evidence/{slot.generation}/'
                members = {}
                for name, data in prepared:
                    self._check(slot, 'collecting')
                    self._verified_put(prefix + name, data)
                    members[name] = {'bytes': len(data), 'sha256': sha(data)}
                self._check(slot, 'collecting')
                receipt = canonical({'schema': 1, 'generation': slot.generation,
                                     'classification': 'untrusted-guest-evidence', 'members': members})
                self._verified_put(prefix + 'receipt.json', receipt)
                self._check(slot, 'collecting')
                slot.receipt = receipt
                slot.state = 'finalized'
                return json.loads(receipt)
            except Exception:
                slot.state = 'failed'
                raise
        finally:
            self._lock.release()

    def reporter(self, slot, *, ttl=300):
        """Trusted host authorizes a separate reporter; never called by guest routing."""
        self._enter()
        try:
            self._check(slot, 'finalized')
            if type(ttl) is not int or not 0 < ttl <= MAX_TTL or len(self._readers) >= MAX_SLOTS:
                raise Denied('read scope bound')
            scope = ReadScope(slot, min(slot.expires, self._clock() + ttl))
            self._readers.add(scope)
            return scope
        finally:
            self._lock.release()

    def read(self, scope, member):
        self._enter()
        try:
            if scope not in self._readers or self._clock() >= scope.expires:
                raise Denied('invalid read scope')
            slot = scope.slot
            self._check(slot, 'finalized')
            receipt = json.loads(slot.receipt)
            if type(member) is not str or member not in receipt['members']:
                raise Denied('out of read scope')
            meta = receipt['members'][member]
            data = self._store.get(f'guest-evidence/{slot.generation}/{member}', meta['bytes'])
            if len(data) != meta['bytes'] or sha(data) != meta['sha256']:
                raise Denied('readback mismatch')
            return data
        finally:
            self._lock.release()


class HostEvidenceWriter:
    """Separate host-only writer; not reachable through Collector or ReadScope."""
    def __init__(self, store: Store):
        self._store = store

    def write(self, data: bytes):
        if type(data) is not bytes or not 0 < len(data) <= MAX_MEMBER:
            raise Denied('host evidence bound')
        key = 'host-evidence/' + uuid.uuid4().hex + '/event.json'
        self._store.put(key, data)
        if self._store.get(key, len(data)) != data:
            raise Denied('host readback mismatch')
        return key


class DirectoryStore:
    """Local immutable create-only double, not proof of IAM/provider permissions.

    No symlink traversal, including root ancestors. Root must already exist and
    be host-owned. Directory fds also prevent symlink-swap traversal races.
    """
    def __init__(self, root):
        self.root = Path(root).absolute()

    def _parent(self, key, *, create=True):
        if (type(key) is not str or len(key) > 512 or
                not re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*', key) or
                any(p in ('.', '..') for p in key.split('/'))):
            raise Denied('invalid store key')
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open('/', flags)
        try:
            for part in self.root.parts[1:]:
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            for part in key.split('/')[:-1]:
                if create:
                    try:
                        os.mkdir(part, mode=0o700, dir_fd=fd)
                        os.fsync(fd)
                    except FileExistsError:
                        pass
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd, key.split('/')[-1]
        except BaseException:
            os.close(fd)
            raise

    def put(self, key, data):
        parent, name = self._parent(key)
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=parent)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(parent)
        finally:
            os.close(parent)

    def get(self, key, limit):
        parent, name = self._parent(key, create=False)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                    raise Denied('store size/type bound')
                data = stream.read(limit + 1)
                if len(data) > limit:
                    raise Denied('store size bound')
                return data
        finally:
            os.close(parent)
