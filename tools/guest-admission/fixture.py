#!/usr/bin/env python3
"""Secret-free fixture uses SAME hook helper, not Runner.Listener or fake ACK.

This deliberately simulates job assignment only. Real Actions hook timing is a
separate T17 gate. No fixture command claims to be an existing AI agent.
"""
import http.client
import os
import pathlib
import subprocess
import tempfile
from helper import gateway


def main():
    host = gateway()
    with tempfile.TemporaryDirectory() as directory:
        path = pathlib.Path(directory) / 'env'
        path.touch()
        env = dict(os.environ, GITHUB_ENV=str(path))
        result = subprocess.run(['/opt/fireactions/hooks/job-started'], env=env, timeout=28)
        if result.returncode:
            raise RuntimeError('real helper failed')
        values = dict(line.split('=', 1) for line in path.read_text().splitlines())
        assert values['HTTPS_PROXY'] == f'http://{host}:3129'
        # Deliberately disallowed authority exercises real proxy denial. This is
        # not public internet/agent acceptance and does not widen policy.
        c = http.client.HTTPConnection(host, 3129, timeout=5)
        c.request('CONNECT', '127.0.0.1:443')
        r = c.getresponse()
        assert r.status == 403, r.status
        c.close()
        print('FIREACTIONS_FIXTURE_HELPER_AND_DENIAL_PASS', flush=True)


if __name__ == '__main__':
    main()
