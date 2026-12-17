"""Secret-free root runtime credential seam; no sockets or remote calls."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from fireactions_policy.compiler import Authority, PolicyError, fetch_snapshot
from fireactions_policy.credential import CredentialError, load, respond

REPO = 'https://example.invalid/team/policy.git'
REQUEST = 'protocol=https\nhost=example.invalid\npath=team/policy.git\n\n'
POLICY = {'version': 1, 'pools': {'development': 'development'}, 'profiles': {
    'development': {'allow': [], 'deny': [], 'deny_cidrs': []}}}


class CredentialTests(unittest.TestCase):
    def test_denied_origins_operations_paths(self):
        for request in [REQUEST.replace('https', 'http'), REQUEST.replace('example.invalid', 'evil.invalid'),
                        REQUEST.replace('team/policy.git', 'team/other.git'),
                        'protocol=https\nhost=example.invalid\n\n', REQUEST.replace('\n\n', '\nurl=x\n\n'),
                        REQUEST.replace('protocol=https', 'protocol=https\nprotocol=https')]:
            with self.assertRaises(CredentialError):
                respond('get', request, '/no/credential', REPO)
        for operation in ['run', 'get extra']:
            with self.assertRaises(CredentialError): respond(operation, REQUEST, '', REPO)
        self.assertEqual(respond('store', 'password=do-not-store', '', REPO), '')
        for path in ['/missing/file', '/nix/store/no-credentials', 'relative']:
            with self.assertRaises(CredentialError): load(path, REPO)

    @unittest.skipUnless(os.geteuid() == 0, 'positive protected file tests require root namespace runner')
    def test_real_git_helper_and_snapshot_interface(self):
        # /tmp ancestry is intentionally rejected; use an owned disposable /root
        # directory (/run can be noexec). Content is synthetic, never a credential.
        with tempfile.TemporaryDirectory(prefix='fa-auth-', dir='/root') as directory:
            root = Path(directory)
            secret = root / 'credential.json'
            secret.write_text(json.dumps(dict(repository=REPO, username='fixture-user', password='synthetic-password')))
            secret.chmod(0o600)
            self.assertEqual(load(str(secret), REPO)['username'], 'fixture-user')
            helper = root / 'helper'
            helper.write_text('#!' + sys.executable + '\nimport sys\nsys.path.insert(0, ' + repr(str(Path(__file__).resolve().parents[2] / 'lib')) + ')\nfrom fireactions_policy.credential import main\nmain()\n')
            helper.chmod(0o700)
            env = dict(PATH=str(Path(shutil.which('git')).parent), HOME=directory,
                       GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null', GIT_TERMINAL_PROMPT='0',
                       FA_POLICY_CREDENTIAL_FILE=str(secret), FA_POLICY_REPOSITORY=REPO)
            git = shutil.which('git')
            args = [git, '-c', 'credential.helper=', '-c', 'credential.helper=' + str(helper),
                    '-c', 'credential.useHttpPath=true', 'credential', 'fill']
            result = subprocess.run(args, input=REQUEST.encode(), env=env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn(b'password=synthetic-password', result.stdout)
            self.assertEqual(result.stderr, b'')
            denied = subprocess.run(args, input=REQUEST.replace('team/policy.git', 'other.git').encode(),
                                    env=env, capture_output=True, timeout=5)
            self.assertNotEqual(denied.returncode, 0)
            self.assertNotIn(b'synthetic-password', denied.stdout + denied.stderr)
            # Exercise exact production subprocess/env/options and one-SHA read
            # sequence. Fake Git is a local fixed implementation, not a network
            # emulator. For credential exchange it invokes the REAL Git helper API.
            marker = root / 'commands.jsonl'
            fake = root / 'git'
            fake.write_text('#!' + sys.executable + '\n' +
                'import os,sys,json,subprocess\n' +
                'a=sys.argv[1:]\n' +
                'assert "GH_TOKEN" not in os.environ and "GIT_TRACE" not in os.environ\n' +
                'assert "credential.helper=" in a and "http.followRedirects=false" in a and "core.hooksPath=/dev/null" in a\n' +
                'with open(' + repr(str(marker)) + ',"a") as f: f.write(json.dumps(a)+"\\n")\n' +
                'if "fetch" in a:\n' +
                ' p=subprocess.run([' + repr(git) + ']+a[:a.index("fetch")]+["credential","fill"],input=' + repr(REQUEST.encode()) + ',capture_output=True,timeout=3)\n' +
                ' assert p.returncode==0 and b"password=synthetic-password" in p.stdout\n' +
                'elif "rev-parse" in a: print("a"*40)\n' +
                'elif "cat-file" in a:\n' +
                ' assert a[-1]=="a"*40+":policies.json"\n' +
                ' raw=' + repr(json.dumps(POLICY)) + '\n' +
                ' print(len(raw)) if "-s" in a else print(raw)\n')
            fake.chmod(0o700)
            os.environ['GIT_TRACE'] = 'unsafe-inherited-value'
            os.environ['GH_TOKEN'] = 'synthetic-not-inherited'
            try:
                result = fetch_snapshot(Authority(REPO, credential_file=str(secret)),
                                        {'development': ['development']}, {'development'},
                                        git_executable=str(fake), credential_helper=str(helper))
            finally:
                os.environ.pop('GIT_TRACE', None); os.environ.pop('GH_TOKEN', None)
            self.assertEqual(result.sha, 'a' * 40)
            commands = marker.read_text()
            self.assertNotIn('synthetic-password', commands)
            self.assertEqual(len(commands.splitlines()), 5)
            for mode in [0o644, 0o400]:
                secret.chmod(mode)
                with self.assertRaises(PolicyError):
                    fetch_snapshot(Authority(REPO, credential_file=str(secret)), {}, set(),
                                   git_executable=str(fake), credential_helper=str(helper))
            secret.chmod(0o600)
            # Existing protected provisioning preserves only this host authority
            # seam and injects the immutable helper path, never a caller override.
            import importlib.util
            spec = importlib.util.spec_from_file_location('runtime_provision',
                Path(__file__).resolve().parents[2] / 'modules/fireactions/runtime-provision.py')
            provision = importlib.util.module_from_spec(spec); spec.loader.exec_module(provision)
            source, paths, destination = (root / n for n in ('input.json', 'paths.json', 'config.json'))
            deployment = dict(authority=dict(repository=REPO, ref='refs/heads/approved',
                blob='policies.json', credential_file=str(secret)), pools={'development': ['development']},
                network='10.231.0.0/16', resolver='1.1.1.1')
            source.write_text(json.dumps(deployment)); source.chmod(0o600)
            paths.write_text(json.dumps({'credential_helper': '/nix/store/fixed/bin/helper'}))
            provision.main(str(source), str(paths), str(destination))
            rendered = json.loads(destination.read_text())
            self.assertEqual(rendered['authority'], deployment['authority'])
            self.assertEqual(rendered['credential_helper'], '/nix/store/fixed/bin/helper')
            self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
            source.write_text(json.dumps(dict(deployment, credential_helper='/untrusted/helper')))
            with self.assertRaises(ValueError): provision.main(str(source), str(paths), str(destination))
            root.chmod(0o777)
            with self.assertRaises(CredentialError): load(str(secret), REPO)
            root.chmod(0o700)
            hardlink = root / 'hardlink'; os.link(secret, hardlink)
            with self.assertRaises(CredentialError): load(str(secret), REPO)
            hardlink.unlink()
            alias = root / 'alias'; alias.symlink_to(secret)
            with self.assertRaises(CredentialError): load(str(alias), REPO)
            for content in [dict(repository='different', username='x', password='y'),
                            dict(repository=REPO, username='x', password='line\nbreak'),
                            dict(repository=REPO, username='x', password=''),
                            dict(repository=REPO, username='x', password='y', extra=True)]:
                secret.write_text(json.dumps(content))
                with self.assertRaises(CredentialError): load(str(secret), REPO)
            secret.write_text('{"repository":"x","repository":"y","username":"x","password":"y"}')
            with self.assertRaises(CredentialError): load(str(secret), REPO)
            secret.write_bytes(b'x' * 8193)
            with self.assertRaises(CredentialError): load(str(secret), REPO)
            secret.unlink()
            with self.assertRaises(CredentialError): load(str(secret), REPO)


if __name__ == '__main__': unittest.main()
