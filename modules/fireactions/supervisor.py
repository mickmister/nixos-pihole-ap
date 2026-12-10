#!/usr/bin/env python3
"""Compatibility entry point; production packaging uses the same runtime class.

Kernel-timed ingress, output and reply permits are implemented in
lib/fireactions_runtime/supervisor.py, not a systemd-ordering/finally claim.
"""
from fireactions_runtime.supervisor import main

if __name__ == '__main__':
    main()
