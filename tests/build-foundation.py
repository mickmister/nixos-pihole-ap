#!/usr/bin/env python3
"""Offline pin/shape regression checks; not a substitute for Nix builds."""
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Foundation(unittest.TestCase):
    def test_lock(self):
        lock = json.loads((ROOT / 'flake.lock').read_text())
        pin = lock['nodes']['nixpkgs']['locked']
        self.assertEqual(pin['rev'], '4d32be5ef474bfdd57d7074c70e61e1f029b62af')
        self.assertTrue(pin['narHash'].startswith('sha256-'))
        self.assertEqual(lock['nodes']['root']['inputs'], {'nixpkgs': 'nixpkgs'})

    def test_no_placeholder_hashes(self):
        for path in (ROOT / 'packages').rglob('*.nix'):
            self.assertNotIn('fakeHash', path.read_text(), str(path))

    def test_modules_preserved(self):
        source = (ROOT / 'flake.nix').read_text()
        for name in ('common', 'proxmoxGuest', 'piGateway', 'fireactionsProxmox'):
            self.assertRegex(source, rf'\b{name} = import ')
        self.assertIn('nixosConfigurations.fireactions-proxmox', source)

    def test_actions_pinned_and_fail_closed(self):
        workflow = (ROOT / '.github/workflows/build-foundation.yml').read_text()
        refs = re.findall(r'uses: (\S+)', workflow)
        self.assertEqual(len(refs), 4)
        for ref in refs:
            self.assertRegex(ref, r'^[\w/-]+@[0-9a-f]{40}$')
        self.assertNotIn('continue-on-error', workflow)
        self.assertNotIn('pull_request_target', workflow)
        self.assertIn('persist-credentials: false', workflow)
        self.assertIn('timeout-minutes: 90', workflow)
        self.assertIn('ordinary-boot.py', workflow)
        self.assertIn('test-emergency-isolated.py', workflow)
        self.assertIn('sha256sum', workflow)


if __name__ == '__main__':
    unittest.main()
