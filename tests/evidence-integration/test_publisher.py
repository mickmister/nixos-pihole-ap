"""Reviewed publisher snapshot -> actual controller handler integration."""
import gzip
import http.server
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
from fireactions_evidence import EvidenceHost
from fireactions_evidence.host import _t11

PUBLISHER = ROOT / 'tests/fixtures/reviewed-publisher/.github/scripts/private-observability.py'


def load_publisher():
    import hashlib
    source = ROOT / 'tests/fixtures/reviewed-publisher'
    manifest = json.loads((source / 'source.json').read_text())
    for name, record in manifest['files'].items():
        if hashlib.sha256((source / name).read_bytes()).hexdigest() != record['sha256']:
            raise AssertionError('reviewed publisher source hash mismatch: ' + name)
    if hashlib.sha256((source / 'reviewed.patch').read_bytes()).hexdigest() != manifest['patch_sha256']:
        raise AssertionError('reviewed publisher patch hash mismatch')
    spec = importlib.util.spec_from_file_location('actual_publisher', PUBLISHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PublisherIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.capture = self.root / 'capture'; self.capture.mkdir()
        self.spool = self.root / 'spool'; self.spool.mkdir(mode=0o700)
        self.host = EvidenceHost(self.spool)
        self.binding = self.host.admit('a' * 32, 'development', 'b' * 40,
            _t11.Context('trusted/repo', '1', '1', 'job'), {'tap': 'fa0123456789ab'})
        self.server = http.server.HTTPServer(('127.0.0.1', 0), self.host.http_handler(self.binding))
        self.thread = threading.Thread(target=self.server.serve_forever); self.thread.start()
        self.addCleanup(self.stop)
        self.publisher = load_publisher()
        self.client = self.publisher.uploader()
        self.env = {'FIREACTIONS_GUEST': '1', 'FIREACTIONS_EVIDENCE_URL': 'http://10.231.0.1:3127/evidence',
                    'GITHUB_REPOSITORY': 'guest/forged', 'GITHUB_RUN_ID': '999', 'GITHUB_RUN_ATTEMPT': '1',
                    'GITHUB_JOB': 'forged', 'INPUT_SECRETS-TO-REDACT': '{"token":"synthetic-secret","flag":"true"}'}

    def stop(self):
        self.server.shutdown(); self.thread.join(); self.server.server_close()

    def publish(self):
        with patch.object(self.publisher, 'uploader', return_value=self.client), patch.object(
            self.client, 'collector_url', return_value=f'http://127.0.0.1:{self.server.server_port}/evidence'), patch.object(
            self.publisher.cache, 'S3', side_effect=AssertionError('must not instantiate S3')):
            return self.publisher.publish(self.capture, self.env)

    def test_actual_publisher_redaction_coverage_and_host_join(self):
        data = b'{"resourceSpans":[{"secret":"synthetic-secret","flag":true,"token":"ghp_aaaaaaaaaaaaaaaaaaaaaaaaa"}]}'
        (self.capture / 'one.traces').write_bytes(b'application/json\ngzip\n' + gzip.compress(data))
        (self.capture / 'opaque.metrics').write_bytes(b'application/unknown\n\nunsupported synthetic')
        (self.capture / 'firewall').mkdir()
        (self.capture / 'firewall/cargowall.log').write_text('synthetic-secret requested example.com\n')
        receipt = self.publish()
        self.assertEqual(receipt['generation'], self.binding.generation)
        report = self.host.report(self.binding.generation)
        self.assertNotIn('synthetic-secret', json.dumps(report))
        self.assertNotIn('ghp_', json.dumps(report))
        trace = json.loads(report['guest_members']['traces.json'])
        self.assertIs(trace['captures'][0]['resourceSpans'][0]['flag'], True)
        coverage = json.loads(report['guest_members']['logs.jsonl'])['capture_coverage']
        self.assertEqual(coverage['unsupported'], 1)
        self.assertEqual(coverage['success'], 'unknown')
        self.assertEqual(report['manifest']['pool'], 'development')
        self.assertNotIn('guest/forged', json.dumps(report['manifest']))

    def test_empty_capture_is_explicit_missingness_not_trace_success(self):
        self.publish()
        report = self.host.report(self.binding.generation)
        self.assertNotIn('traces.json', report['guest_members'])
        coverage = json.loads(report['guest_members']['logs.jsonl'])['capture_coverage']
        self.assertEqual(coverage['candidates'], 0)
        self.assertEqual(coverage['accepted'], 0)

    def test_expansion_and_residual_refused_no_accepted_receipt(self):
        for raw in (b'x' * (1024 * 1024 + 1), b'{"key":"-----BEGIN PRIVATE KEY-----"}'):
            path = self.capture / 'one.traces'
            path.write_bytes(b'application/json\ngzip\n' + gzip.compress(raw))
            with self.assertRaises(RuntimeError): self.publish()
            self.assertEqual(self.host.report(self.binding.generation)['coverage']['guest'], 'missing-or-failed')

    def test_missing_collector_never_legacy_s3(self):
        env = dict(self.env); del env['FIREACTIONS_EVIDENCE_URL']
        with patch.object(self.publisher.cache, 'S3', side_effect=AssertionError('S3 fallback')):
            with self.assertRaises(ValueError): self.publisher.prepare(env)
            with self.assertRaises(ValueError): self.publisher.publish(self.capture, env)

    def test_pre_trace_context_local_only(self):
        env = dict(self.env, RUNNER_TEMP=str(self.root), GITHUB_STATE=str(self.root / 'state'),
                   GITHUB_ENV=str(self.root / 'env'))
        with patch.object(self.publisher.cache, 'S3', side_effect=AssertionError('S3 fallback')):
            child = self.publisher.prepare(env)
        try:
            exported = (self.root / 'env').read_text()
            self.assertIn('PRIVATE_OBSERVABILITY_TRACE_CONTEXT_KEY=\n', exported)
            self.assertNotIn('observability/github/', exported)
        finally:
            child.terminate(); child.wait(5)

    def test_sourced_uploader_contract_identical(self):
        self.assertEqual((ROOT / 'tools/guest-evidence/upload.py').read_bytes(),
                         PUBLISHER.with_name('fireactions-evidence-upload.py').read_bytes())

    def test_wrapper_removes_credential_inputs_before_python(self):
        wrapper = PUBLISHER.parent.parent / 'actions/private-observability/run.cjs'
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / 'python3'
            fake.write_text('#!/usr/bin/env node\nfor(const k of Object.keys(process.env)) { if (/^(INPUT_S3-|S3_CACHE_|AWS_|GC_OBSERVABILITY_)/.test(k)) process.exit(42); }\n')
            fake.chmod(0o700)
            env = dict(os.environ, PATH=directory + ':' + os.environ['PATH'], FIREACTIONS_GUEST='1',
                       FIREACTIONS_EVIDENCE_URL='http://10.231.0.1:3127/evidence',
                       AWS_SECRET_ACCESS_KEY='synthetic', S3_CACHE_SECRET_ACCESS_KEY='synthetic',
                       GC_OBSERVABILITY_TOKEN='synthetic')
            env['INPUT_S3-SECRET-ACCESS-KEY'] = 'synthetic'
            result = subprocess.run(['node', '-e', 'require(process.argv[1])("pre")', str(wrapper)],
                                    env=env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__': unittest.main()
