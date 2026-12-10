#!/usr/bin/env python3
"""Fixed bounded Actions job-start hook. Gateway is reachability, not authority.

A hostile guest can invoke this hook itself; host TAP/listener selects identity.
No repository, policy, pool, lease or generation can be selected here.
"""
import http.client
import ipaddress
import json
import os
import pathlib
import secrets
import signal
import socket
import struct
import sys
import tempfile


def gateway(route='/proc/net/route'):
    # SDK kernel default gateway, never environment or caller argv.
    candidates = []
    for line in pathlib.Path(route).read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 8 and fields[0] == 'eth0' and fields[1] == '00000000' and int(fields[3], 16) & 2:
            value = socket.inet_ntoa(struct.pack('<I', int(fields[2], 16)))
            address = ipaddress.IPv4Address(value)
            if not address.is_private or int(address) & 3 != 1:
                raise ValueError('invalid SDK gateway')
            candidates.append(value)
    if len(candidates) != 1:
        raise ValueError('one SDK gateway required')
    return candidates[0]


def admit(host, nonce):
    body = json.dumps({'v': 1, 'nonce': nonce}, separators=(',', ':')).encode()
    # No inherited proxy/DNS settings, no redirects, fixed destination and path.
    connection = http.client.HTTPConnection(host, 3127, timeout=12)
    try:
        connection.request('POST', '/admit', body, {'Content-Type': 'application/json'})
        response = connection.getresponse()
        raw = response.read(2049)
        if response.status != 200 or len(raw) > 2048:
            raise ValueError('host denied admission')
        data = json.loads(raw)
        if set(data) != {'v', 'ok', 'nonce', 'proxy', 'policy_digest', 'source_sha'} or type(data['v']) is not int or data['v'] != 1 or data['ok'] is not True or data['nonce'] != nonce or data['proxy'] != f'http://{host}:3129':
            raise ValueError('invalid admission ACK')
        if len(data['policy_digest']) != 64 or len(data['source_sha']) != 40 or any(c not in '0123456789abcdef' for c in data['policy_digest'] + data['source_sha']):
            raise ValueError('invalid policy identity')
        return data
    finally:
        connection.close()


def export(data):
    # Official runner environment-file facility, not shell stdout evaluation.
    path = os.environ.get('GITHUB_ENV')
    if not path or not os.path.isabs(path):
        raise ValueError('runner GITHUB_ENV facility absent')
    values = {'HTTP_PROXY': data['proxy'], 'HTTPS_PROXY': data['proxy'],
              'http_proxy': data['proxy'], 'https_proxy': data['proxy'],
              'NO_PROXY': '', 'no_proxy': '',
              'FIREACTIONS_POLICY_SHA': data['source_sha'],
              'FIREACTIONS_POLICY_DIGEST': data['policy_digest'],
              'FIREACTIONS_EVIDENCE_ENDPOINT': data['proxy'].rsplit(':', 1)[0] + ':3127/evidence',
              'FIREACTIONS_EVIDENCE_URL': data['proxy'].rsplit(':', 1)[0] + ':3127/evidence',
              'FIREACTIONS_GUEST': '1'}
    with open(path, 'a') as out:
        for key, value in values.items():
            out.write(f'{key}={value}\n')
        out.flush()
        os.fsync(out.fileno())


def main():
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('admission timeout')))
    signal.alarm(25)
    host, nonce = gateway(), secrets.token_hex(16)
    # Same nonce on uncertain network outcome; no refetch or renewed lease.
    for attempt in range(2):
        try:
            data = admit(host, nonce)
            export(data)
            print('FireActions host admission accepted; CONNECT filtering is not TLS payload containment.', file=sys.stderr)
            return 0
        except (OSError, http.client.HTTPException):
            if attempt:
                raise
    return 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        print('FireActions admission failed closed; workflow steps must not run. Host lease/fence remains authoritative.', file=sys.stderr)
        raise SystemExit(1)
