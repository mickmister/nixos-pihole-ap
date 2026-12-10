#!/usr/bin/env python3
"""Read-only private local evidence report export. Never starts writer/recovery.

Run under an independently read-only service/UID with read access only to the
selected spool. This does not confer IAM or filesystem isolation by itself.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lib'))
from fireactions_evidence.host import EvidenceError, strict, canonical, _t11


def report(root, generation):
    if not re.fullmatch('[0-9a-f]{32}', generation):
        raise EvidenceError('generation bound')
    root = Path(root).absolute()
    store = _t11.DirectoryStore(root)
    parent, _ = store._parent('registry.sqlite', create=False)
    os.close(parent)
    if (root / 'registry.sqlite').is_symlink():
        raise EvidenceError('registry symlink')
    uri = 'file:' + urllib.parse.quote(str(root / 'registry.sqlite')) + '?mode=ro'
    db = sqlite3.connect(uri, uri=True, timeout=.2)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        row = db.execute('SELECT manifest,receipt,dropped,state,slot FROM generations WHERE generation=?', (generation,)).fetchone()
        if not row:
            raise EvidenceError('unknown generation')
        loss = db.execute('SELECT dropped,unknown FROM ingress_loss WHERE generation=?', (generation,)).fetchone()
        ingress_dropped, loss_unknown = loss if loss else (0, False)
        dropped = min(2**63-1, row[2] + ingress_dropped)
        events = []
        size = 0
        for item in db.execute('SELECT data FROM events WHERE generation=? ORDER BY id', (generation,)):
            size += len(item[0])
            if size > 8 * 1024**2 or len(events) >= 2000:
                raise EvidenceError('report bound; narrow generation event window required')
            events.append(strict(item[0]))
        members = {}
        if row[1]:
            if len(row[1]) > 65536 or not re.fullmatch('[0-9a-f]{32}', row[4]):
                raise EvidenceError('registry bound')
            accepted = strict(row[1])
            if accepted.get('generation') != generation or accepted.get('slot') != row[4]:
                raise EvidenceError('receipt join')
            for name, meta in accepted['receipt']['members'].items():
                if name not in (*_t11.MEMBERS.values(), 'trace-context.json') or not 0 < meta['bytes'] <= 1024**2:
                    raise EvidenceError('receipt member bound')
                data = store.get(f'guest-evidence/{row[4]}/{name}', meta['bytes'])
                if len(data) != meta['bytes'] or hashlib.sha256(data).hexdigest() != meta['sha256']:
                    raise EvidenceError('readback mismatch')
                members[name] = data.decode()
        return dict(manifest=strict(row[0]), host_events=events, guest_members=members,
                    coverage={'host_dropped': dropped, 'host_ingress_dropped': ingress_dropped,
                              'host_loss_unknown': bool(loss_unknown),
                              'host_incomplete': bool(dropped or loss_unknown), 'host_empty': not events,
                              'guest': 'accepted-advisory' if row[1] else 'missing-or-failed',
                              'success': 'unknown', 'state': row[3]})
    finally:
        db.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True)
    parser.add_argument('--generation', required=True)
    args = parser.parse_args()
    try:
        # This output is PRIVATE. Redirect to a protected local file, not CI logs.
        sys.stdout.buffer.write(canonical(report(args.root, args.generation)) + b'\n')
    except Exception:
        print('Private report unavailable; details withheld.', file=sys.stderr)
        sys.exit(1)
