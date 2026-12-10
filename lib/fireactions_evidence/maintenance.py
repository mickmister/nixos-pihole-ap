"""Exclusive offline maintenance. Never opens EvidenceHost or fences live bindings."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from .host import EvidenceError, LOCAL_RETENTION, _t11


class SpoolOwner:
    """Lifetime flock, inherited by collector children across controller death.

    Never unlink the lock inode. Offline tools use exactly this lock too.
    """
    def __init__(self, root):
        root = Path(root).absolute()
        store = _t11.DirectoryStore(root)
        parent, name = store._parent('.owner.lock', create=False)
        try:
            info = os.fstat(parent)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise EvidenceError('private spool required')
            self.fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            info = os.fstat(self.fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise EvidenceError('invalid owner lock')
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise EvidenceError('spool busy or invalid owner lock') from None

    def close(self):
        if self.fd is not None:
            # Do not LOCK_UN: inherited worker descriptors must retain ownership.
            os.close(self.fd)
            self.fd = None

    def __del__(self):
        if getattr(self, 'fd', None) is not None:
            self.close()


@contextmanager
def offline(root):
    root = Path(root).absolute()
    owner = SpoolOwner(root)
    try:
        store = _t11.DirectoryStore(root)
        parent, name = store._parent('registry.sqlite', create=False)
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise EvidenceError('invalid registry')
        finally:
            os.close(parent)
        yield root
    finally:
        owner.close()


def prune(root, *, now=None):
    """Only terminal rows retained seven days since the fence, never lease expiry.

    Unknown legacy terminal timestamps retain indefinitely until owner migration.
    Failures leave rows/missingness intact; no orphan traversal/listing cleanup.
    """
    cutoff = (time.time() if now is None else now) - LOCAL_RETENTION
    with offline(root) as root:
        db = sqlite3.connect(root / 'registry.sqlite', timeout=.2)
        try:
            db.execute('PRAGMA synchronous=FULL')
            with db:
                db.execute('BEGIN IMMEDIATE')
                if 'terminal_at' not in {r[1] for r in db.execute('PRAGMA table_info(generations)')}:
                    return 0
                rows = db.execute("SELECT generation,slot FROM generations WHERE state IN ('revoked','failed') AND terminal_at IS NOT NULL AND terminal_at<?", (cutoff,)).fetchall()
                if len(rows) > 128:
                    raise EvidenceError('registry quota')
                store = _t11.DirectoryStore(root)
                for generation, slot in rows:
                    if not re.fullmatch('[0-9a-f]{32}', generation) or not re.fullmatch('[0-9a-f]{32}', slot):
                        raise EvidenceError('invalid durable identity')
                    if db.execute('SELECT count(*) FROM generations WHERE slot=?', (slot,)).fetchone()[0] != 1:
                        raise EvidenceError('ambiguous durable slot; retain evidence')
                    try:
                        parent, name = store._parent('guest-evidence/' + slot, create=False)
                    except FileNotFoundError:
                        parent = None
                    if parent is not None:
                        try:
                            try:
                                directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                            except FileNotFoundError:
                                directory = None
                            if directory is not None:
                                try:
                                    names = os.listdir(directory)
                                    allowed = {*_t11.MEMBERS.values(), 'trace-context.json', 'receipt.json'}
                                    if len(names) > 6 or not set(names) <= allowed:
                                        raise EvidenceError('unexpected slot content')
                                    for member in names:
                                        info = os.stat(member, dir_fd=directory, follow_symlinks=False)
                                        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                                            raise EvidenceError('unsafe retained object')
                                    for member in names:
                                        os.unlink(member, dir_fd=directory)
                                    os.fsync(directory)
                                finally:
                                    os.close(directory)
                                os.rmdir(name, dir_fd=parent)
                                os.fsync(parent)
                        finally:
                            os.close(parent)
                    db.execute('DELETE FROM events WHERE generation=?', (generation,))
                    db.execute('DELETE FROM ingress_loss WHERE generation=?', (generation,))
                    db.execute('DELETE FROM generations WHERE generation=?', (generation,))
                return len(rows)
        finally:
            db.close()
