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

    def test_delivery_source_identity(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('source_manifest', ROOT / 'tools/host-install/source-manifest.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        data = module.manifest()
        for name in ('flake.lock', 'packages/runtime.nix',
                     'tools/guest-admission/helper.py', 'tools/guest-admission/startup.py',
                     'lib/fireactions_evidence/runtime.py', 'tools/evidence_transport.py',
                     'tools/policy-proposals/propose.py', 'docs/delivery-runbook.md',
                     'tests/fixtures/reviewed-publisher/reviewed.patch'):
            self.assertEqual(len(data['files'][name]['sha256']), 64)
        self.assertTrue(all('.git' not in name.split('/') and '__pycache__' not in name.split('/')
                            for name in data['files']))
        self.assertIn('offline terminal report export', data['activation']['durableProviderStorage'])
        self.assertIn('not remote durability', data['activation']['durableProviderStorage'])
        self.assertIn('deployment input', data['activation']['providerAgent'])

    def test_packaged_tools_and_isolated_source_gate(self):
        package = (ROOT / 'modules/fireactions/runtime-package.nix').read_text()
        for name in ('fireactions-policy-propose', 'fireactions-evidence-report',
                     'fireactions-evidence-upload', 'fireactions-guest-admit',
                     'fireactions-evidence-storage', 'fireactions-evidence-prune',
                     'fireactions-policy-credential', 'pkgs.gh', 'pkgs.cacert', 'pkgs.awscli2'):
            self.assertIn(name, package)
        workflow = (ROOT / '.github/workflows/build-foundation.yml').read_text()
        self.assertIn('unshare --net --mount bash tools/host-install/test-source-isolated --isolated', workflow)
        self.assertIn("'sourceBundle': json.loads", workflow)
        self.assertNotIn('python3 -m unittest discover -s tests/evidence-integration', workflow)
        for output in ('delivery-source', 'runtime-closure', 'source-manifest.json'):
            self.assertIn(output, workflow)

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
        self.assertIn('test-source-isolated', workflow)
        self.assertIn('test-emergency-isolated.py', (ROOT / 'tools/host-install/test-source-isolated').read_text())
        self.assertIn('sha256sum', workflow)


if __name__ == '__main__':
    unittest.main()
