#!/usr/bin/env python3
"""PRIVATE host-only offline report export / separately scoped report retrieval."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lib'))
from fireactions_evidence.host import EvidenceError, canonical
from fireactions_evidence.maintenance import offline
from fireactions_evidence.provider import S3Store, config, export_report, retrieve_report
from report import report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('export', 'report'))
    parser.add_argument('--root')
    parser.add_argument('--generation', required=True)
    parser.add_argument('--config', required=True)
    args = parser.parse_args()
    try:
        store = S3Store(config(args.config), args.generation, read_only=args.operation == 'report')
        if args.operation == 'export':
            if not args.root:
                raise EvidenceError('offline spool required')
            with offline(args.root):
                snapshot = report(args.root, args.generation)
                # Active/accepted-but-not-revoked records are not stable snapshots.
                if snapshot['coverage']['state'] not in ('revoked', 'failed'):
                    raise EvidenceError('terminal export required')
                result = export_report(store, snapshot)
        else:
            if args.root:
                raise EvidenceError('remote reader does not open writer spool')
            result = retrieve_report(store)
        sys.stdout.buffer.write(canonical(result) + b'\n')
        return 0
    except Exception:
        print('Private provider operation incomplete; durability unknown; details withheld.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
