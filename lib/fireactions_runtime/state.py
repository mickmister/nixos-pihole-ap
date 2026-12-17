"""Fsynced, bounded host ledger. No ACK may precede durable state."""
import copy
import json
import os
import pathlib
import secrets
import stat
import tempfile
import time


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate key')
        result[key] = value
    return result


def decode(raw):
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError('ledger bound')
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('number')))


def protected_directory(path):
    path = pathlib.Path(path)
    if not path.is_absolute():
        raise ValueError('absolute directory required')
    for p in (path, *path.parents):
        st = p.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('unprotected directory ancestry')
    if stat.S_IMODE(path.stat().st_mode) != 0o700:
        raise ValueError('root0700 directory required')


def atomic(path, value):
    path = pathlib.Path(path)
    data = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    if len(data) > 8 * 1024 * 1024:
        raise ValueError('ledger bound')
    fd, tmp = tempfile.mkstemp(prefix='.state-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


class Ledger:
    def __init__(self, directory):
        self.path = pathlib.Path(directory) / 'ledger.json'
        self.failed = False
        if self.path.exists():
            st = self.path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
                raise ValueError('unprotected ledger')
            self.data = decode(self.path.read_bytes())
            if set(self.data) != {'epoch', 'generations', 'requests', 'maintenance', 'next_slot'}:
                raise ValueError('ledger schema')
        else:
            self.data = dict(epoch=secrets.token_hex(16), generations={}, requests={}, maintenance=False, next_slot=0)
        # Old resources remain in ledger until independently fenced and reaped.
        self.old = copy.deepcopy(self.data['generations'])

    def save(self):
        try:
            atomic(self.path, self.data)
        except Exception:
            self.failed = True
            raise

    def new_epoch(self):
        self.data['epoch'] = secrets.token_hex(16)
        self.data['requests'] = {}
        self.data['maintenance'] = False
        self.save()
