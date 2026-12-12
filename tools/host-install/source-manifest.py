#!/usr/bin/env python3
"""Content identity for the complete source bundle; no inferred runtime PASS."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXCLUDED = {'.git', '__pycache__', '.pytest_cache', 'artifacts', '.swamp',
            '.swamp.yaml', '.swamp-sources.yaml', 'site-local', 'vaults',
            'proxmox-ca.pem', 'node_modules', '.direnv', '.opencode', '.claude'}
EXCLUDED_SUFFIXES = ('.pyc', '.qcow2', '.vma', '.zip', '.tar.gz', '.pem.key')


def source_files(root=ROOT):
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root)
        legacy = {'github_delivery.ts', 'github_research.ts', 'proxmox_commissioning.ts', 'proxmox_image_upload.ts'}
        if (relative.parts[:2] == ('extensions', 'models') and path.name in legacy) or relative.parts[0] == 'models' or any(part in EXCLUDED or part.startswith('result') for part in relative.parts):
            continue
        if path.is_file() and not path.name.endswith(EXCLUDED_SUFFIXES):
            yield relative.as_posix(), path


def manifest():
    files = {name: {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                    'bytes': path.stat().st_size} for name, path in source_files()}
    return {
        'schema': 1,
        'files': files,
        'publisher': json.loads((ROOT / 'tests/fixtures/reviewed-publisher/source.json').read_text()),
        'activation': {
            'hostRuntime': 'installed; factory target disabled pending provisioning and target verification',
            'guestHelper': 'installed hook and pre-run .env startup; target runner ordering unverified',
            'collector': 'mandatory local host adapter bundled; no separate collector daemon',
            'proposalCLI': 'installed; on-demand only; no real fork PR or permission verification',
            'publisher': 'reviewed source bundled; remote publication and consumer repins pending',
            'nativeOTLP': 'locked protobuf/opentelemetry-proto packaged in host runtime and guest python; exact reviewed normalizer checked; no capture or remote-action activation claimed',
            'durableProviderStorage': 'host-only explicit offline terminal report export and separate reader; local guest ACK is not remote durability; T17 IAM/retention pending',
            'providerAgent': 'existing agent/provider command installation and selection is approved deployment input; workflow may install it in development/assistant; actual HelloWorld pending T18',
            'scheduledPruning': 'daily exclusive-owner offline terminal seven-day prune attempt; busy live controller safely refuses; effective reclaim requires drained offline window',
            'policyCredentials': 'optional protected runtime-only HTTPS Git read credential bound to exact authority repository; deployment credential/protection pending',
            'proposalDependencies': 'locked gh and CA bundle installed in runtime closure and host; no authenticated/provider calls in dependency check',
        },
    }


if __name__ == '__main__':
    print(json.dumps(manifest(), sort_keys=True, indent=2))
