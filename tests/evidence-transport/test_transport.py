"""Local synthetic acceptance: no network, credentials, or provider calls."""
import concurrent.futures
import gzip
import importlib.util
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import threading
import unittest

SOURCE = Path(__file__).resolve().parents[2] / 'tools/evidence_transport.py'
spec = importlib.util.spec_from_file_location('evidence_transport', SOURCE)
et = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = et
spec.loader.exec_module(et)


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = et.DirectoryStore(self.root)
        self.now = 10
        self.collector = et.Collector(self.store, sanitize=lambda kind, data: data,
                                      clock=lambda: self.now)
        self.context = et.Context('owner/repo', '123', '1', 'job')

    def slot(self, **kwargs):
        return self.collector.admit(self.context, **kwargs)

    def artifacts(self):
        return (et.Artifact('traces', b'{"resourceSpans":[]}'),
                et.Artifact('logs', b'{"message":"synthetic"}\n'),
                et.Artifact('firewall', b'synthetic drop\n'))

    def files(self):
        return {p.relative_to(self.root).as_posix() for p in self.root.rglob('*') if p.is_file()}

    def test_directory_read_does_not_create_and_write_fsyncs(self):
        from unittest.mock import patch
        import os
        with self.assertRaises(FileNotFoundError):
            self.store.get('missing/child/member.json', 1024)
        self.assertFalse((self.root / 'missing').exists())
        original = os.fsync
        with patch.object(et.os, 'fsync', wraps=original) as fsync:
            self.store.put('new/member.json', b'{}')
            # Parent directory creation + member data + member parent directory.
            self.assertGreaterEqual(fsync.call_count, 3)
        self.assertEqual(self.store.get('new/member.json', 2), b'{}')

    def test_fixed_keys_trace_context_and_exact_readback(self):
        slot = self.slot()
        receipt = self.collector.collect(slot, self.artifacts())
        prefix = f'guest-evidence/{slot.generation}/'
        self.assertEqual(self.files(), {prefix + name for name in (
            'traces.json', 'logs.jsonl', 'firewall.log', 'trace-context.json', 'receipt.json')})
        scope = self.collector.reporter(slot)
        for artifact in self.artifacts():
            name = et.MEMBERS[artifact.kind]
            self.assertEqual(self.collector.read(scope, name), artifact.data)
            self.assertEqual(receipt['members'][name]['sha256'], et.sha(artifact.data))
        self.assertTrue(json.loads(self.collector.read(scope, 'trace-context.json'))['advisory'])
        with self.assertRaises(et.Denied):
            self.collector.collect(slot, self.artifacts())

    def test_identical_claims_disjoint_slots(self):
        a, b = self.slot(), self.slot()
        self.assertNotEqual(a.generation, b.generation)
        self.collector.collect(a, self.artifacts())
        self.collector.collect(b, self.artifacts())
        sa, sb = self.collector.reporter(a), self.collector.reporter(b)
        ca = json.loads(self.collector.read(sa, 'trace-context.json'))
        cb = json.loads(self.collector.read(sb, 'trace-context.json'))
        self.assertEqual(ca['traceparent'], cb['traceparent'])
        self.assertNotEqual(ca['generation'], cb['generation'])
        with self.assertRaises(et.Denied):
            self.collector.read(sa, f'guest-evidence/{b.generation}/logs.jsonl')

    def test_no_key_url_path_namespace_or_claim_authority(self):
        for kind in ('../host-evidence/event.json', '/etc/passwd', 'https://example.invalid/a',
                     'guest-evidence/other/logs.jsonl', 'trace-context.json', 'payload.tgz',
                     'host-evidence', 'logs/../traces', 'logs\\x'):
            with self.subTest(kind=kind), self.assertRaises(et.Denied):
                self.collector.collect(self.slot(), (et.Artifact(kind, b'{}'),))
        with self.assertRaises(TypeError):
            self.collector.collect(self.slot(), self.artifacts(), key='anything')
        other = et.Collector(self.store, sanitize=lambda k, d: d)
        with self.assertRaises(et.Denied):
            other.collect(self.slot(), self.artifacts())
        self.assertEqual(self.files(), set())

    def test_bounds_formats_duplicates_and_no_iteration(self):
        cases = [(), self.artifacts() * 2, list(self.artifacts()),
                 (et.Artifact('traces', b'[]'),), (et.Artifact('logs', b'not json'),),
                 (et.Artifact('firewall', b'x' * (et.MAX_MEMBER + 1)),),
                 (et.Artifact('firewall', b''),), (et.Artifact('firewall', b'\xff'),),
                 (et.Artifact('logs', b'{}'), et.Artifact('logs', b'{}')),
                 (et.Artifact('traces', b'[' * 2000),)]
        for artifacts in cases:
            slot = self.slot()
            with self.subTest(artifacts_type=type(artifacts)), self.assertRaises(et.Denied):
                self.collector.collect(slot, artifacts)
            self.assertEqual(slot.state, 'failed')
            with self.assertRaises(et.Denied):
                self.collector.collect(slot, self.artifacts())
        self.assertEqual(self.files(), set())

    def test_archives_links_and_expansion_never_extracted(self):
        for name, kind in (('../../escape', tarfile.REGTYPE), ('logs.jsonl', tarfile.SYMTYPE),
                           ('logs.jsonl', tarfile.LNKTYPE)):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode='w') as tar:
                info = tarfile.TarInfo(name)
                info.type = kind
                info.linkname = '/etc/passwd' if kind != tarfile.REGTYPE else ''
                tar.addfile(info)
            for data in (buffer.getvalue(), gzip.compress(buffer.getvalue()),
                         gzip.compress(b'x' * (8 * et.MAX_MEMBER))):
                with self.assertRaises(et.Denied):
                    self.collector.collect(self.slot(), (et.Artifact('firewall', data),))
        self.assertEqual(self.files(), set())

    def test_expired_revoked_no_renewal(self):
        expired = self.slot(ttl=1)
        self.now += 1
        with self.assertRaises(et.Denied):
            self.collector.collect(expired, self.artifacts())
        self.assertEqual(expired.state, 'expired')
        revoked = self.slot()
        self.collector.revoke(revoked)
        with self.assertRaises(et.Denied):
            self.collector.collect(revoked, self.artifacts())
        self.assertFalse(hasattr(self.collector, 'renew'))
        for ttl in (0, -1, 3601, True):
            with self.assertRaises(et.Denied):
                self.slot(ttl=ttl)

    def test_corrupt_payload_no_success_receipt_and_no_retry(self):
        parent = self.store
        class Corrupt:
            def put(self, key, data):
                parent.put(key, data)
            def get(self, key, limit):
                return b'corrupt'
        collector = et.Collector(Corrupt(), sanitize=lambda k, d: d)
        slot = collector.admit(self.context)
        with self.assertRaises(et.Denied):
            collector.collect(slot, self.artifacts())
        self.assertIsNone(slot.receipt)
        self.assertFalse(any(name.endswith('receipt.json') for name in self.files()))
        with self.assertRaises(et.Denied):
            collector.collect(slot, self.artifacts())
        with self.assertRaises(et.Denied):
            collector.reporter(slot)

    def test_receipt_corruption_never_returns_success(self):
        parent = self.store
        class CorruptReceipt:
            def put(self, key, data):
                parent.put(key, data)
            def get(self, key, limit):
                return b'corrupt' if key.endswith('receipt.json') else parent.get(key, limit)
        collector = et.Collector(CorruptReceipt(), sanitize=lambda k, d: d)
        slot = collector.admit(self.context)
        with self.assertRaises(et.Denied):
            collector.collect(slot, self.artifacts())
        self.assertIsNone(slot.receipt)
        self.assertEqual(slot.state, 'failed')

    def test_separate_host_writer_and_scoped_reporter(self):
        key = et.HostEvidenceWriter(self.store).write(b'{"host":"synthetic"}')
        slot = self.slot()
        self.collector.collect(slot, self.artifacts())
        scope = self.collector.reporter(slot, ttl=1)
        for member in (key, '../' + key, 'receipt.json', 'metrics.json',
                       'https://example.invalid', 'logs.jsonl/../firewall.log'):
            with self.assertRaises(et.Denied):
                self.collector.read(scope, member)
        with self.assertRaises(et.Denied):
            self.collector.read(slot, 'logs.jsonl')
        self.now += 1
        with self.assertRaises(et.Denied):
            self.collector.read(scope, 'logs.jsonl')
        scope = self.collector.reporter(slot)
        self.collector.revoke(slot)
        with self.assertRaises(et.Denied):
            self.collector.read(scope, 'logs.jsonl')

    def test_reporter_detects_post_finalize_disk_corruption(self):
        slot = self.slot()
        self.collector.collect(slot, self.artifacts())
        scope = self.collector.reporter(slot)
        (self.root / 'guest-evidence' / slot.generation / 'logs.jsonl').write_bytes(b'{}')
        with self.assertRaises(et.Denied):
            self.collector.read(scope, 'logs.jsonl')

    def test_sanitizer_required_fail_closed_and_bounds(self):
        for sanitizer in (lambda k, d: b'x' * (et.MAX_MEMBER + 1),
                          lambda k, d: None):
            collector = et.Collector(self.store, sanitize=sanitizer)
            slot = collector.admit(self.context)
            with self.assertRaises(et.Denied):
                collector.collect(slot, self.artifacts())
            self.assertEqual(slot.state, 'failed')
        collector = et.Collector(self.store, sanitize=lambda k, d: d.replace(b'synthetic', b'redacted'))
        slot = collector.admit(self.context)
        collector.collect(slot, self.artifacts())
        self.assertIn(b'redacted', collector.read(collector.reporter(slot), 'logs.jsonl'))

    def test_concurrency_bound(self):
        entered, release = threading.Event(), threading.Event()
        def slow(kind, data):
            entered.set()
            if not release.wait(3):
                raise RuntimeError('test timeout')
            return data
        collector = et.Collector(self.store, sanitize=slow)
        a, b = collector.admit(self.context), collector.admit(self.context)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(collector.collect, a, self.artifacts())
            try:
                self.assertTrue(entered.wait(3))
                with self.assertRaises(et.Denied):
                    collector.collect(b, self.artifacts())
            finally:
                release.set()
            future.result(timeout=3)
        self.assertEqual(b.state, 'open')

    def test_expiry_during_storage_burns_slot(self):
        parent = self.store
        owner = self
        class SlowStore:
            def put(self, key, data):
                parent.put(key, data)
                owner.now += 2
            def get(self, key, limit):
                return parent.get(key, limit)
        collector = et.Collector(SlowStore(), sanitize=lambda k, d: d,
                                 clock=lambda: self.now)
        slot = collector.admit(self.context, ttl=1)
        with self.assertRaises(et.Denied):
            collector.collect(slot, self.artifacts())
        self.assertEqual(slot.state, 'failed')
        self.assertIsNone(slot.receipt)
        self.assertFalse(any(name.endswith('receipt.json') for name in self.files()))

    def test_capacity_tombstones(self):
        for _ in range(et.MAX_SLOTS):
            self.collector.revoke(self.slot())
        with self.assertRaises(et.Denied):
            self.slot()

    def test_directory_path_symlink_and_immutable_denial(self):
        for key in ('../escape', '/absolute', 'a/../../escape', 'a//b', 'https://x/y', 'a\\b'):
            with self.assertRaises(et.Denied):
                self.store.put(key, b'x')
        (self.root / 'link').symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.store.put('link/escape', b'x')
        self.store.put('safe/data', b'original')
        with self.assertRaises(FileExistsError):
            self.store.put('safe/data', b'replaced')
        with self.assertRaises(et.Denied):
            self.store.get('safe/data', 1)
        (self.root / 'safe' / 'symlink').symlink_to(self.root / 'safe/data')
        with self.assertRaises(OSError):
            self.store.get('safe/symlink', 100)
        symlink_root = self.root / 'rootlink'
        symlink_root.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            et.DirectoryStore(symlink_root).put('escape', b'x')
        self.assertEqual(self.store.get('safe/data', 100), b'original')


if __name__ == '__main__':
    unittest.main()
