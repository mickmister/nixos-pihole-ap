import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('proposal', ROOT / 'tools/policy-proposals/propose.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

CFG = {'upstream': 'authority/policies', 'fork': 'operator/policies', 'base': 'approved',
       'path': 'policies.json', 'allowed_pools': {'development': ['development']},
       'allowed_profiles': ['development']}
BASE = {'version': 1, 'pools': {'development': 'development'}, 'profiles': {
    'development': {'allow': [], 'deny': [], 'deny_cidrs': []}}}
REPORT = {'manifest': {'source': 'sanitized-local-fixture', 'generation': 'a' * 32},
          'host_events': [{'source': 'proxy', 'requested_host': 'example.com', 'verdict': 'denied'}],
          'guest_members': {'logs.jsonl': '{"requested_host":"example.com","verdict":"allowed","process":"private-hidden-process"}'},
          'coverage': {'host_dropped': 2, 'private_url': 's3://private-never-publish'}}


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


class FakeGitHub:
    def __init__(self):
        self.calls = []
        self.base = 'b' * 40
        self.commit = 'c' * 40
        self.raw = p.canonical(BASE)
        self.private = True
        self.fork_network = True
        self.broad_permissions = False
        self.advance = False
        self.outside = False
        self.corrupt = False
        self.base_reads = 0

    def api(self, method, endpoint, payload=None):
        self.calls.append((method, endpoint, payload))
        if method == 'GET' and endpoint in ('repos/authority/policies', 'repos/operator/policies'):
            upstream = endpoint == 'repos/authority/policies'
            return {'id': 1 if upstream else 2,
                    'full_name': CFG['upstream'] if upstream else CFG['fork'],
                    'private': self.private, 'fork': not upstream,
                    'parent': {'id': 1}, 'source': {'id': 1 if upstream or self.fork_network else 999},
                    'permissions': {'push': (self.broad_permissions if upstream else True), 'admin': False, 'maintain': False}}
        if '/git/ref/heads/' in endpoint:
            self.base_reads += 1
            return {'object': {'sha': 'd' * 40 if self.advance and self.base_reads >= 3 else self.base}}
        if '/contents/' in endpoint and method == 'GET':
            raw = (b'{}' if self.corrupt else self.proposed) if endpoint.endswith(self.commit) else self.raw
            return {'type': 'file', 'encoding': 'base64', 'size': len(raw), 'sha': blob(raw),
                    'content': base64.b64encode(raw).decode()}
        if method == 'POST' and endpoint.endswith('/git/refs'):
            return {}
        if method == 'PUT':
            self.proposed = base64.b64decode(payload['content'])
            return {'commit': {'sha': self.commit}}
        if '/compare/' in endpoint:
            return {'total_commits': 1, 'files': [{'filename': '.github/workflows/evil.yml' if self.outside else 'policies.json', 'status': 'modified'}]}
        if endpoint.endswith('/pulls'):
            return {'number': 12, 'html_url': 'https://evil.invalid/ignored'}
        raise AssertionError((method, endpoint))


class ProposalTests(unittest.TestCase):
    def run_proposal(self, api, **kwargs):
        return p.run(api, CFG, p.evidence(p.canonical(REPORT)), 'development', ['example.com'], **kwargs)

    def test_dry_run_no_writes_and_sanitized_counts(self):
        api = FakeGitHub()
        result = self.run_proposal(api)
        self.assertTrue(result['dry_run'])
        self.assertTrue(all(call[0] == 'GET' for call in api.calls))
        raw = json.dumps(result)
        self.assertNotIn('s3://', raw)
        self.assertNotIn('private-hidden-process', raw)
        self.assertNotIn('a' * 32, raw)
        self.assertEqual(result['provenance']['counts']['disagreements'], 1)
        self.assertEqual(result['changes'][0]['match'], 'exact')
        self.assertEqual(result['changes'][0]['port'], 443)

    def test_real_submission_sequence_proposal_only(self):
        api = FakeGitHub()
        result = self.run_proposal(api, submit=True)
        self.assertEqual(result['pr'], 'https://github.com/authority/policies/pull/12')
        mutations = [call for call in api.calls if call[0] != 'GET']
        self.assertEqual([call[0] for call in mutations], ['POST', 'PUT', 'POST'])
        self.assertTrue(mutations[0][1].startswith('repos/operator/policies/'))
        self.assertTrue(mutations[1][1].startswith('repos/operator/policies/contents/policies.json'))
        self.assertTrue(mutations[0][2]['ref'].startswith('refs/heads/proposal/'))
        body = mutations[-1][2]['body']
        self.assertNotIn('private-hidden-process', body)
        self.assertNotIn('s3://', body)
        self.assertFalse(any('/merge' in call[1] for call in api.calls))

    def test_unrelated_fork_no_writes(self):
        api = FakeGitHub(); api.fork_network = False
        with self.assertRaises(p.ProposalError): self.run_proposal(api, submit=True)
        self.assertTrue(all(c[0] == 'GET' for c in api.calls))

    def test_public_requires_explicit_policy_publishability(self):
        api = FakeGitHub(); api.private = False
        with self.assertRaises(p.ProposalError): self.run_proposal(api, submit=True)
        self.assertTrue(all(c[0] == 'GET' for c in api.calls))
        self.assertIn('pr', self.run_proposal(api, submit=True, public_policy=True))

    def test_broad_upstream_write_identity_denied(self):
        api = FakeGitHub(); api.broad_permissions = True
        with self.assertRaises(p.ProposalError): self.run_proposal(api, submit=True)
        self.assertTrue(all(c[0] == 'GET' for c in api.calls))

    def test_base_advance_or_wrong_diff_or_corruption_no_pr(self):
        for field in ('advance', 'outside', 'corrupt'):
            api = FakeGitHub(); setattr(api, field, True)
            with self.subTest(field=field), self.assertRaises(p.ProposalError):
                self.run_proposal(api, submit=True)
            self.assertFalse(any(c[1].endswith('/pulls') for c in api.calls))

    def test_compiler_rejects_ip_wildcards_injection_and_implicit_subtree(self):
        for host in ('127.0.0.1', '*.example.com', 'example.com;touch /tmp/evil', 'EXAMPLE.COM', 'example.com.'):
            with self.subTest(host=host), self.assertRaises(Exception):
                p.propose(p.canonical(BASE), 'b' * 40, CFG, 'development', [host])
        proposed, diff = p.propose(p.canonical(BASE), 'b' * 40, CFG, 'development', ['example.com'], ['example.com'])
        self.assertEqual(diff[0]['match'], 'subdomains-only')
        self.assertEqual(json.loads(proposed)['profiles']['development']['deny'], [])

    def test_artifacts_cannot_choose_authority_or_execute(self):
        bad = dict(REPORT, upstream='evil/authority')
        with self.assertRaises(p.ProposalError): p.evidence(p.canonical(bad))
        with self.assertRaises(p.ProposalError): p.config(p.canonical(dict(CFG, path='../evil.json')))
        with self.assertRaises(Exception): p.config(b'{"upstream":"a/b","upstream":"c/d"}')
        report = json.loads(p.canonical(REPORT))
        report['host_events'].append({'source': 'bypass', 'ip': '1.2.3.4', 'ptr': 'invented.example'})
        result = p.evidence(p.canonical(report))
        self.assertNotIn('invented.example', json.dumps(result))

    def test_actual_gh_command_fake_executable_bounded_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / 'gh'
            executable.write_text('#!/usr/bin/env python3\nimport json,sys\nassert sys.argv[1:4] == ["api","--hostname","github.com"]\nprint(json.dumps({"id":42}))\n')
            executable.chmod(0o700)
            self.assertEqual(p.GitHub(str(executable)).api('GET', 'repos/o/r'), {'id': 42})
            executable.write_text('#!/usr/bin/env python3\nimport sys\nprint("private-token-value",file=sys.stderr)\nsys.exit(1)\n')
            with self.assertRaisesRegex(p.ProposalError, 'details withheld'):
                p.GitHub(str(executable)).api('GET', 'repos/o/r')
            executable.write_text('#!/usr/bin/env python3\nprint("x" * (2*1024*1024))\n')
            with self.assertRaises(p.ProposalError): p.GitHub(str(executable)).api('GET', 'repos/o/r')


if __name__ == '__main__': unittest.main()
