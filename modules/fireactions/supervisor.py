#!/usr/bin/env python3
"""T08 integration foundation, not full controller/crash acceptance.

Root controller atomically writes progress.json with epoch, sequence,
boottime_deadline, manager_pid and manager_start_ticks. It may advance sequence
ONLY after a completed reconciliation of generation state and timed nft permits.
Permits must have kernel timeout <=5s; this supervisor never renews them.
The immutable host CLOCK_BOOTTIME deadline cannot exceed one hour. Missing,
stale or malformed progress terminally installs an independent ingress fence.
A root operator must reconcile/reap before removing this fence/restarting.
"""
import json
import os
import pathlib
import re
import subprocess
import time

PROGRESS = pathlib.Path('/run/fireactions-supervisor/progress.json')


def now():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def read_progress():
    st = PROGRESS.stat()
    if st.st_uid != 0 or st.st_mode & 0o077 or st.st_size > 4096:
        raise ValueError('unprotected or oversized progress')
    p = json.loads(PROGRESS.read_text())
    if set(p) != {'epoch', 'sequence', 'boottime_deadline', 'manager_pid', 'manager_start_ticks'}:
        raise ValueError('invalid progress schema')
    if not isinstance(p['epoch'], str) or not re.fullmatch('[0-9a-f]{32}', p['epoch']):
        raise ValueError('invalid epoch')
    for key in ('sequence', 'manager_pid', 'manager_start_ticks'):
        if type(p[key]) is not int or p[key] <= 0:
            raise ValueError('invalid integer')
    if type(p['boottime_deadline']) not in (int, float):
        raise ValueError('invalid deadline')
    # /proc stat comm may contain spaces/parentheses: split after last ')'.
    fields = pathlib.Path(f"/proc/{p['manager_pid']}/stat").read_text().rsplit(')', 1)[1].split()
    if int(fields[19]) != p['manager_start_ticks'] or fields[0] == 'Z':
        raise ValueError('manager identity lost')
    return p


def fence():
    # Own this dedicated table exclusively. Atomic delete/recreate repairs empty
    # or partial state without a packet-visible permissive interval. No query
    # result is mistaken for an effective deny; every subprocess is bounded.
    try:
        query = subprocess.run(['nft', '-j', 'list', 'tables'], capture_output=True,
                               text=True, check=True, timeout=1)
        tables = json.loads(query.stdout)['nftables']
        exists = any(x.get('table', {}).get('family') == 'inet' and
                     x.get('table', {}).get('name') == 'fireactions_emergency' for x in tables)
        rules = ('delete table inet fireactions_emergency\n' if exists else '') + '''add table inet fireactions_emergency
add chain inet fireactions_emergency input { type filter hook input priority -310; policy accept; }
add chain inet fireactions_emergency forward { type filter hook forward priority -310; policy accept; }
add rule inet fireactions_emergency input iifname "fa*" drop
add rule inet fireactions_emergency forward iifname "fa*" drop
'''
        subprocess.run(['nft', '-f', '-'], input=rules, text=True, check=True, timeout=1)
        result = subprocess.run(['nft', '-j', 'list', 'table', 'inet', 'fireactions_emergency'],
                                capture_output=True, text=True, check=True, timeout=1)
        state = json.loads(result.stdout)['nftables']
        for name in ('input', 'forward'):
            assert any(x.get('chain', {}).get('name') == name and
                       x['chain'].get('type') == 'filter' and x['chain'].get('hook') == name and
                       x['chain'].get('prio') == -310 for x in state), 'missing fence chain'
            assert any(x.get('rule', {}).get('chain') == name and x['rule'].get('expr') == [
                {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'fa*'}},
                {'drop': None}] for x in state), 'missing effective drop rule'
    finally:
        # nft failure/timeout must never suppress the independent manager stop.
        subprocess.run(['systemctl', '--no-block', 'stop', 'fireactions-manager.service'],
                       check=True, timeout=1)


def supervise():
    first = read_progress()
    deadline = first['boottime_deadline']
    if not now() < deadline <= now() + 3600:
        raise ValueError('unbounded deadline')
    last_seq, last_progress = first['sequence'], now()
    while True:
        p = read_progress()
        if any(p[k] != first[k] for k in ('epoch', 'boottime_deadline', 'manager_pid', 'manager_start_ticks')):
            raise ValueError('identity/deadline changed')
        if p['sequence'] < last_seq:
            raise ValueError('progress regressed')
        if p['sequence'] > last_seq:
            last_seq, last_progress = p['sequence'], now()
        if now() >= deadline or now() - last_progress >= 4:
            raise ValueError('progress/deadline expired')
        time.sleep(0.2)


if __name__ == '__main__':
    try:
        supervise()
    finally:
        fence()
