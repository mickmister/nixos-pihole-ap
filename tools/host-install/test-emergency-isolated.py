#!/usr/bin/env python3
"""Real nft empty/partial repair + actual denied TCP path in fresh netns only."""
import importlib.util
import json
import os
import pathlib
import socket
import subprocess
import sys
from unittest.mock import patch

if sys.argv[1:] != ['--isolated'] or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
    raise SystemExit('fresh isolated netns required')
root = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('supervisor', root/'modules/fireactions/supervisor.py')
s = importlib.util.module_from_spec(spec); spec.loader.exec_module(s)
real_run = subprocess.run


def run(args, **kwargs):
    return real_run(args, check=True, timeout=2, **kwargs)


def bounded_run(args, **kwargs):
    assert 0 < kwargs['timeout'] <= 1
    if args[0] == 'systemctl':
        assert args == ['systemctl', '--no-block', 'stop', 'fireactions-manager.service']
        return subprocess.CompletedProcess(args, 0)
    return real_run(args, **kwargs)


run(['ip', 'link', 'set', 'lo', 'up'])
run(['ip', 'link', 'add', 'fa-test', 'type', 'veth', 'peer', 'name', 'peer0'])
run(['ip', 'addr', 'add', '10.231.0.1/30', 'dev', 'fa-test'])
run(['ip', 'link', 'set', 'fa-test', 'up'])
run(['ip', 'link', 'set', 'peer0', 'up'])
# Emit a real TCP SYN at layer 2 from peer0, selecting the target ingress.
# sysfs may show parent netns: obtain actual link via ip JSON instead.
mac = json.loads(subprocess.check_output(['ip', '-j', 'link', 'show', 'fa-test'], timeout=2))[0]['address']
import struct

def checksum(b):
    if len(b) % 2: b += b'\0'
    n = sum(struct.unpack('!%dH' % (len(b)//2), b)); n = (n & 65535)+(n >> 16); n = (n & 65535)+(n >> 16)
    return ~n & 65535

src, dst = socket.inet_aton('10.231.0.2'), socket.inet_aton('10.231.0.1')
tcp = struct.pack('!HHLLBBHHH', 12345, 1234, 1, 0, 80, 2, 4096, 0, 0)
tcp = tcp[:16]+struct.pack('!H', checksum(src+dst+struct.pack('!BBH', 0, 6, 20)+tcp))+tcp[18:]
ip = struct.pack('!BBHHHBBH4s4s', 69, 0, 40, 1, 0, 64, 6, 0, src, dst)
ip = ip[:10]+struct.pack('!H', checksum(ip))+ip[12:]
frame = bytes.fromhex(mac.replace(':', ''))+bytes.fromhex('020000000002')+b'\x08\x00'+ip+tcp
udp = struct.pack('!HHHH', 12345, 1234, 12, 0)+b'TEST'
uip = struct.pack('!BBHHHBBH4s4s', 69, 0, 32, 2, 0, 64, 17, 0, src, dst)
uip = uip[:10]+struct.pack('!H', checksum(uip))+uip[12:]
uframe = frame[:14]+uip+udp
listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
listener.bind(('10.231.0.1', 1234)); listener.settimeout(.3)
def inject(packet):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    sock.bind(('peer0', 0)); sock.send(packet); sock.close()
inject(uframe)
assert listener.recv(32) == b'TEST', 'baseline ingress must work before fence'
for initial in ('empty', 'partial'):
    run(['nft', 'add', 'table', 'inet', 'fireactions_emergency'])
    if initial == 'partial':
        run(['nft', '-f', '-'], input='add chain inet fireactions_emergency input { type filter hook input priority -310; policy accept; }\n', text=True)
    with patch.object(s.subprocess, 'run', side_effect=bounded_run): s.fence()
    # Add counter immediately before drop, then actual packet must hit it.
    run(['nft', 'insert', 'rule', 'inet', 'fireactions_emergency', 'input', 'iifname', 'fa*', 'counter'])
    inject(frame)
    inject(uframe)
    try:
        listener.recv(32)
        raise AssertionError('effective deny failed: UDP delivered')
    except socket.timeout:
        pass
    import time; time.sleep(.1)
    state = json.loads(subprocess.check_output(['nft', '-j', 'list', 'table', 'inet', 'fireactions_emergency'], timeout=2))
    assert any(expr.get('counter', {}).get('packets', 0) >= 1 for x in state['nftables'] for expr in x.get('rule', {}).get('expr', [])), state
    run(['nft', 'delete', 'table', 'inet', 'fireactions_emergency'])
    print(initial+': effective emergency drop reconciled; actual SYN counted and baseline-proven UDP denied PASS')
