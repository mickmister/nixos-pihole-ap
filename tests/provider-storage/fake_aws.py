#!/usr/bin/python3
"""Subprocess-only synthetic S3 API. No sockets, AWS or credentials are read."""
import json
import os
from pathlib import Path
import sys
import time

# This fake executable is copied next to small protected fixtures by tests.
root = Path(__file__).resolve().parent
args = sys.argv[1:]
command = args[args.index('s3api') + 1]
def value(name):
    return args[args.index(name) + 1]

# Verify CLI environment isolation without looking at external credentials.
assert 'AWS_SECRET_ACCESS_KEY' not in os.environ
assert 'HTTP_PROXY' not in os.environ
assert os.environ['AWS_EC2_METADATA_DISABLED'] == 'true'
mode = (root / 'mode').read_text() if (root / 'mode').exists() else ''
if mode == 'timeout':
    time.sleep(30)
if mode == 'error':
    print('SYNTHETIC-PRIVATE-PROVIDER-ERROR', file=sys.stderr)
    sys.exit(2)
key = value('--key')
assert key.startswith('fixture/host-reports/')
path = root / 'objects' / key
if command == 'put-object':
    assert value('--if-none-match') == '*'
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open('xb') as stream:
            stream.write(Path(value('--body')).read_bytes())
    except FileExistsError:
        sys.exit(3)
    print('{}')
elif command == 'head-object':
    if mode == 'oversize':
        print(json.dumps({'ContentLength': 999999999}))
    else:
        print(json.dumps({'ContentLength': path.stat().st_size}))
elif command == 'get-object':
    data = path.read_bytes()
    if mode == 'corrupt':
        data = bytes([data[0] ^ 1]) + data[1:]
    Path(args[-1]).write_bytes(data)
    print(json.dumps({'ContentLength': len(data)}))
else:
    sys.exit(4)
