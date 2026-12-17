#!/usr/bin/env python3
"""Strict deployment subset of packaged server/config.go, pool.go, runner_target.go.

JSON input is YAML-compatible. No secret values accepted on argv; PEM stays an
external protected file. Unknown fields (including nested fields) fail closed.
"""
import json
import os
import pathlib
import re
import stat
import sys
import tempfile

SOCKET = '/run/fireactions-containerd/containerd.sock'
PEM = '/var/lib/fireactions/runtime/github-app.pem'


def strict_object(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate key')
        result[k] = v
    return result


def obj(value, required, optional=()):
    if type(value) is not dict or not set(required) <= value.keys() or value.keys() - set(required) - set(optional):
        raise ValueError('unknown/missing schema fields')


def integer(value, low=1, high=2**31-1):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('invalid integer')


def text(value, pattern):
    if type(value) is not str or not re.fullmatch(pattern, value):
        raise ValueError('invalid string')


def protected(path):
    path = pathlib.Path(path).absolute()
    if path.resolve() != path: raise ValueError('symlink runtime ancestry')
    parent = path.parent.stat()
    if parent.st_uid != 0 or parent.st_mode & 0o077: raise ValueError('unprotected runtime directory')
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600:
        raise ValueError('runtime file must be root0600 regular file')


def validate(c, check_pem=True):
    obj(c, ['bind_address', 'containerd', 'github', 'pools', 'log_level'], ['metrics', 'basic_auth_enabled'])
    if c['bind_address'] != '127.0.0.1:8080' or c.get('basic_auth_enabled', False) is not False:
        raise ValueError('manager must remain local')
    obj(c['containerd'], ['address', 'namespace'])
    if c['containerd'] != {'address': SOCKET, 'namespace': 'fireactions'}:
        raise ValueError('containerd contract mismatch')
    obj(c['github'], ['app_id', 'app_private_key'])
    integer(c['github']['app_id'])
    if c['github']['app_private_key'] != PEM:
        raise ValueError('PEM must be external fixed runtime path')
    if check_pem:
        protected(PEM)
        pem = pathlib.Path(PEM).read_bytes()
        if len(pem) > 32768 or not pem.startswith(b'-----BEGIN ') or b'PRIVATE KEY-----' not in pem:
            raise ValueError('invalid external PEM')
    if c['log_level'] not in ('info', 'warn', 'error'):
        raise ValueError('invalid log level')
    if 'metrics' in c:
        obj(c['metrics'], ['enabled', 'address'])
        if type(c['metrics']['enabled']) is not bool or c['metrics']['address'] != '127.0.0.1:8081':
            raise ValueError('invalid metrics')
    if type(c['pools']) is not list or not 1 <= len(c['pools']) <= 64:
        raise ValueError('invalid pools')
    names = set()
    for p in c['pools']:
        obj(p, ['name', 'replicas', 'runner', 'firecracker'], ['shutdown_on_exit', 'max_lifetime', 'max_log_size_mib'])
        text(p['name'], r'[a-z][a-z0-9-]{0,31}')
        if p['name'] in names: raise ValueError('duplicate pool')
        names.add(p['name'])
        integer(p['replicas'], 0, 64)
        if 'shutdown_on_exit' in p and type(p['shutdown_on_exit']) is not bool: raise ValueError('invalid boolean')
        if 'max_lifetime' in p: text(p['max_lifetime'], r'[1-9][0-9]*(s|m|h)')
        if 'max_log_size_mib' in p: integer(p['max_log_size_mib'], 0, 1024)
        r = p['runner']
        obj(r, ['name', 'image_pull_policy', 'image', 'group_id', 'labels'], ['organization', 'repository'])
        text(r['name'], r'[A-Za-z0-9_-]{1,64}')
        if r['image_pull_policy'] not in ('Always', 'Never', 'IfNotPresent'): raise ValueError('invalid image policy')
        text(r['image'], r'[^\s]+@sha256:[0-9a-f]{64}')
        integer(r['group_id'])
        if type(r['labels']) is not list or not 1 <= len(r['labels']) <= 32: raise ValueError('invalid labels')
        for label in r['labels']: text(label, r'[A-Za-z0-9_.-]{1,64}')
        if bool(r.get('organization')) == bool(r.get('repository')): raise ValueError('exactly one runner target')
        if r.get('organization'): text(r['organization'], r'[A-Za-z0-9-]{1,39}')
        if r.get('repository'): text(r['repository'], r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
        f = p['firecracker']
        obj(f, ['binary_path', 'kernel_image_path', 'kernel_args', 'machine_config'])
        if f['binary_path'] != '/run/current-system/sw/bin/firecracker': raise ValueError('invalid VMM path')
        text(f['kernel_image_path'], r'/var/lib/fireactions/kernels/[A-Za-z0-9_.-]+')
        if f['kernel_args'] != 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init net.ifnames=0':
            raise ValueError('invalid boot contract; controller owns ip=')
        obj(f['machine_config'], ['vcpu_count', 'mem_size_mib'])
        integer(f['machine_config']['vcpu_count'], 1, 32)
        integer(f['machine_config']['mem_size_mib'], 256, 65536)
    return c


def render(source, destination):
    protected(source)
    raw = pathlib.Path(source).read_bytes()
    if len(raw) > 65536: raise ValueError('config too large')
    c = validate(json.loads(raw, object_pairs_hook=strict_object))
    # Actual upstream NewAppsTransport consumes PEM bytes, NOT a filename.
    # Resolve the protected external reference only at runtime, never in store
    # or argv. The generated root0600 YAML therefore contains credential bytes.
    c['github']['app_private_key'] = pathlib.Path(PEM).read_text()
    dest = pathlib.Path(destination)
    st = dest.parent.stat()
    if st.st_uid != 0 or st.st_mode & 0o077: raise ValueError('unprotected output directory')
    fd, tmp = tempfile.mkstemp(prefix='.config-', dir=dest.parent)
    try:
        with os.fdopen(fd, 'w') as out:
            os.fchmod(out.fileno(), 0o600)
            json.dump(c, out, sort_keys=True, indent=2)
            out.write('\n')
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


if __name__ == '__main__':
    if len(sys.argv) != 3: raise SystemExit('usage: runtime-config INPUT_JSON OUTPUT_YAML')
    render(*sys.argv[1:])
