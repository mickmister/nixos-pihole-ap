#!/usr/bin/env python3
"""Actual production supervisor withdraws timed grants in a fresh netns.

Full TAP reachability/established-flow and terminal dominance live in the required
runtime packet/daemon suites. This checks real nft set withdrawal, not obsolete
emergency-table APIs. No systemctl or host firewall mutation.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

if sys.argv[1:] != ['--isolated'] or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
    raise SystemExit('fresh isolated netns required')
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lib'))
from fireactions_runtime.supervisor import Supervisor


def nft(*args, **kwargs):
    return subprocess.check_output(['nft', *args], timeout=2, **kwargs)


class Backend:
    def nft(self, rules): nft('-f', '-', input=rules.encode())


nft('-f', '-', input=b'''table inet fireactions_runtime {
 set ingress { type ifname . inet_service; flags timeout; }
 set egress { type uid; flags timeout; }
 set replies { type uid; flags timeout; }
}
add element inet fireactions_runtime ingress { "fa-test" . 3128 timeout 3s }
add element inet fireactions_runtime egress { 40000 timeout 3s }
add element inet fireactions_runtime replies { 40000 timeout 3s }
''')
for name in ('ingress', 'egress', 'replies'):
    state = json.loads(nft('-j', 'list', 'set', 'inet', 'fireactions_runtime', name))
    assert any(x.get('set', {}).get('elem') for x in state['nftables'])
s = Supervisor({}, Backend())
s.known = {'a': {'generation': 'a'}}
s.fence()
for name in ('ingress', 'egress', 'replies'):
    state = json.loads(nft('-j', 'list', 'set', 'inet', 'fireactions_runtime', name))
    assert all(not x.get('set', {}).get('elem') for x in state['nftables'])
assert s.failed and s.terminal == {'a'}
print('PASS actual generation supervisor atomic ingress/egress/reply grant withdrawal')
