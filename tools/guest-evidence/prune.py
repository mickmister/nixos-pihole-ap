#!/usr/bin/env python3
"""Offline seven-day terminal local retention; busy owner means safe nonzero exit."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lib'))
from fireactions_evidence.maintenance import prune


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True)
    args = parser.parse_args()
    try:
        count = prune(args.root)
        print('Local retained records reclaimed:', count)
        return 0
    except Exception:
        print('Local maintenance unavailable or busy; no completion claimed.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
