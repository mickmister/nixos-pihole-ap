"""Strict host provisioning; protocol callers cannot provide paths or authority."""
import ipaddress
import os
import pathlib
import re
from fireactions_policy.compiler import Authority
from .state import decode

REQUIRED = {'authority', 'pools', 'network', 'resolver', 'git', 'ca_file', 'squid',
            'ip', 'nft', 'conntrack', 'setpriv', 'storage_check', 'python',
            'state_directory', 'run_directory'}


def validate(c):
    if type(c) is not dict or not REQUIRED <= set(c) or set(c) - REQUIRED - {'credential_helper'}:
        raise ValueError('runtime config fields')
    if (type(c['authority']) is not dict or not {'repository', 'ref', 'blob'} <= set(c['authority'])
            or set(c['authority']) - {'repository', 'ref', 'blob', 'credential_file'}):
        raise ValueError('authority fields')
    Authority(**c['authority']).validate()
    if 'credential_helper' in c:
        helper = c['credential_helper']
        if (type(helper) is not str or not helper.startswith('/nix/store/')
                or not os.access(helper, os.X_OK) or any(x.isspace() for x in helper)):
            raise ValueError('packaged credential helper required')
    if c['authority'].get('credential_file') is not None and 'credential_helper' not in c:
        raise ValueError('protected authority needs packaged credential helper')
    if type(c['pools']) is not dict or not 1 <= len(c['pools']) <= 32:
        raise ValueError('pool bound')
    for pool, profiles in c['pools'].items():
        if not re.fullmatch('[a-z][a-z0-9-]{0,31}', pool) or type(profiles) is not list or not 1 <= len(profiles) <= 32:
            raise ValueError('pool configuration')
        if len(set(profiles)) != len(profiles) or any(not re.fullmatch('[a-z][a-z0-9-]{0,31}', p) for p in profiles):
            raise ValueError('profile ceiling')
    net = ipaddress.ip_network(c['network'], strict=True)
    if net.version != 4 or not net.is_private or not 16 <= net.prefixlen <= 24:
        raise ValueError('private allocation network /16 through /24 required')
    if str(ipaddress.IPv4Address(c['resolver'])) != c['resolver']:
        raise ValueError('fixed IPv4 resolver required')
    for key in REQUIRED - {'authority', 'pools', 'network', 'resolver'}:
        value = c[key]
        if type(value) is not str or not pathlib.Path(value).is_absolute() or str(pathlib.Path(value)) != value or '\n' in value or ' ' in value:
            raise ValueError('fixed absolute host path required')
    for key in ('git', 'squid', 'ip', 'nft', 'conntrack', 'setpriv', 'python'):
        if not os.access(c[key], os.X_OK):
            raise ValueError('packaged executable unavailable: ' + key)
    if not pathlib.Path(c['ca_file']).is_file():
        raise ValueError('packaged CA unavailable')
    return c


def load(path):
    p = pathlib.Path(path)
    if p.is_symlink() or p.stat().st_uid != 0 or p.stat().st_mode & 0o077:
        raise ValueError('root0600 configuration required')
    raw = p.read_bytes()
    if len(raw) > 65536:
        raise ValueError('configuration bound')
    return validate(decode(raw))
