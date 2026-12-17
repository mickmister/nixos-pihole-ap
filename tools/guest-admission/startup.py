#!/usr/bin/env python3
"""Runner wrapper startup: install fixed .env before FA explicit launcher run.sh."""
import os
import pathlib
import sys
from helper import gateway


def prepare(root='/opt/runner'):
    host = gateway()
    env = pathlib.Path(root) / '.env'
    # Dedicated per-disposable runner directory; never preserve guest-provided
    # policy/hook overrides. Official runner .env contract is KEY=value lines.
    content = ('ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/fireactions/hooks/job-started\n'
               f'HTTP_PROXY=http://{host}:3128\nHTTPS_PROXY=http://{host}:3128\n'
               f'http_proxy=http://{host}:3128\nhttps_proxy=http://{host}:3128\n'
               'NO_PROXY=\nno_proxy=\n')
    tmp = env.with_name('.env.fireactions')
    with open(tmp, 'w') as out:
        out.write(content)
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp, env)
    # Loader shell also exports bootstrap vars because runner network startup
    # precedes job hooks. No guest DNS is required for explicit numeric proxy.
    return host


if __name__ == '__main__':
    print(prepare())
