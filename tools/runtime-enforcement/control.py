#!/usr/bin/env python3
"""Root-only maintenance/emergency CLI. No arbitrary commands or paths."""
import argparse
import json
import secrets
import socket
import struct


def call(request):
    from fireactions_runtime.state import protected_directory
    import pathlib
    path = pathlib.Path('/run/fireactions-attachment/control.sock')
    protected_directory(path.parent)
    st = path.lstat()
    if path.is_symlink() or st.st_uid != 0 or st.st_mode & 0o777 != 0o600:
        raise ValueError('unprotected socket')
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(2)
        c.connect(str(path))
        if struct.unpack('3i', c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] != 0:
            raise ValueError('nonroot controller')
        c.sendall(json.dumps(request).encode()+b'\n')
        raw = bytearray()
        while len(raw) <= 4096:
            b = c.recv(4097-len(raw))
            if not b:
                break
            raw.extend(b)
        if len(raw) > 4096 or not raw.endswith(b'\n') or raw.count(b'\n') != 1:
            raise ValueError('response framing')
        result = json.loads(raw)
        if not result.get('ok'):
            raise RuntimeError(result.get('error'))
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('operation', choices=['maintenance-on', 'maintenance-off', 'emergency'])
    args = parser.parse_args()
    def request(op, **fields):
        return dict(v=1, op=op, request_id=secrets.token_hex(16), **fields)
    epoch = call(request('hello'))['host_epoch']
    if args.operation == 'emergency':
        r = request('emergency', host_epoch=epoch)
    else:
        r = request('maintenance', host_epoch=epoch, enabled=args.operation == 'maintenance-on')
    print(json.dumps(call(r), sort_keys=True))


if __name__ == '__main__':
    main()
