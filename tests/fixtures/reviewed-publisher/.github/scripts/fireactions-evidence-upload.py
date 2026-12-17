#!/usr/bin/env python3
"""Credential-free fixed host collector uploader. No S3 dependency/fallback."""
import ipaddress
import json
import os
import sys
import urllib.parse
import urllib.request

MAX_BODY = 4 * 1024 * 1024 + 4096


def collector_url(env):
    if env.get('FIREACTIONS_GUEST') != '1':
        raise ValueError('explicit FireActions guest mode required')
    value = env.get('FIREACTIONS_EVIDENCE_URL', '')
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != 'http' or parsed.username or parsed.password or
        parsed.port != 3127 or parsed.path != '/evidence' or parsed.query or parsed.fragment):
        raise ValueError('fixed collector unavailable')
    address = ipaddress.IPv4Address(parsed.hostname)
    if not address.is_private or address.is_loopback or address.is_link_local or int(address) % 4 != 1:
        raise ValueError('generation host /30 collector required')
    return value


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        raise ValueError('collector redirect refused')


def upload(env, members):
    url = collector_url(env)
    body = json.dumps({'v': 1, 'members': members}, separators=(',', ':'), allow_nan=False).encode()
    if not 0 < len(body) <= MAX_BODY:
        raise ValueError('request bound')
    request = urllib.request.Request(url, body, {'Content-Type': 'application/json'}, method='POST')
    # Never send guest proxy credentials or route this through workload HTTP_PROXY.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=15) as response:
        raw = response.read(65537)
        if len(raw) > 65536 or response.status != 200:
            raise ValueError('collector receipt bound/status')
    receipt = json.loads(raw)
    if receipt.get('classification') != 'untrusted-guest-evidence' or not receipt.get('receipt', {}).get('members'):
        raise ValueError('collector did not accept')
    return receipt


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError('input bound')
        upload(os.environ, json.loads(raw))
        print('Private advisory evidence accepted by host collector.')
    except Exception:
        print('Private evidence not accepted; details withheld.', file=sys.stderr)
        sys.exit(1)
