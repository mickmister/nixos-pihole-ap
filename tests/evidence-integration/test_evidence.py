import hashlib
import http.server
import importlib.util
import json
import multiprocessing
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
from fireactions_evidence import EvidenceHost, EvidenceError, Binding, sanitize
from fireactions_evidence.host import _t11, RESERVATION


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


upload = load('upload', ROOT / 'tools/guest-evidence/upload.py')


def blocked_worker(root, slot, raw, secrets, connection):
    time.sleep(30)


class HostTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.host = EvidenceHost(self.root, generation_bytes=500)
        self.binding = self.admit('a' * 32)

    def tearDown(self):
        self.temp.cleanup()

    def admit(self, generation):
        return self.host.admit(generation, 'development', 'b' * 40,
                               _t11.Context('owner/repo', '1', '1', 'job'),
                               {'tap': 'fa0123456789ab', 'effective_digest': 'c' * 64})

    def body(self, text='{"message":"empty synthetic"}'):
        return json.dumps({'v': 1, 'members': {'logs': text}}).encode()

    def test_trusted_join_durable_receipt_and_host_namespace(self):
        self.host.event(self.binding, source='proxy', requested_host='example.com', port=443, verdict='denied')
        receipt = self.host.handle(self.binding, 'application/json', self.body())
        self.assertNotEqual(receipt['slot'], self.binding.generation)
        self.assertEqual(receipt['generation'], self.binding.generation)
        with sqlite3.connect(self.root / 'registry.sqlite') as db:
            state, raw = db.execute('SELECT state,receipt FROM generations').fetchone()
            self.assertEqual(state, 'accepted')
            self.assertEqual(json.loads(raw), receipt)
        report = self.host.report(self.binding.generation)
        self.assertEqual(report['manifest']['metadata']['tap'], 'fa0123456789ab')
        self.assertEqual(report['coverage']['success'], 'unknown')
        self.assertEqual(report['host_events'][0]['requested_host'], 'example.com')
        with self.assertRaises(EvidenceError):
            self.host.handle(self.binding, 'application/json', self.body())

    def test_forged_generation_or_extra_body_rejected(self):
        fake = Binding('d' * 32, self.binding.pool, self.binding.policy_sha, self.binding.token)
        with self.assertRaises(EvidenceError):
            self.host.handle(fake, 'application/json', self.body())
        bad = json.loads(self.body())
        bad['generation'] = 'e' * 32
        with self.assertRaises(EvidenceError):
            self.host.handle(self.binding, 'application/json', json.dumps(bad).encode())
        self.assertEqual(self.host.report(self.binding.generation)['coverage']['guest'], 'missing-or-failed')

    def test_revoke_cancels_blocked_worker_without_mutex(self):
        errors = []
        def run():
            try:
                self.host.handle(self.binding, 'application/json', self.body())
            except EvidenceError:
                errors.append(True)
        with patch('fireactions_evidence.host._collect_child', blocked_worker):
            thread = threading.Thread(target=run)
            thread.start()
            for _ in range(200):
                with self.host._mutex:
                    ready = bool(self.host._workers)
                if ready:
                    break
                time.sleep(.005)
            before = time.monotonic()
            self.host.revoke(self.binding)
            self.assertLess(time.monotonic() - before, 1)
            thread.join(2)
            self.assertFalse(thread.is_alive())
        self.assertTrue(errors)
        with sqlite3.connect(self.root / 'registry.sqlite') as db:
            self.assertEqual(db.execute('SELECT state,receipt FROM generations').fetchone(), ('revoked', None))

    def test_deadline_and_no_worker_leak(self):
        self.host.worker_timeout = .05
        with patch('fireactions_evidence.host._collect_child', blocked_worker):
            with self.assertRaises(EvidenceError):
                self.host.handle(self.binding, 'application/json', self.body())
        self.assertFalse(self.host._workers)
        self.assertFalse(multiprocessing.active_children())

    def test_capacity_ring_restart_retention(self):
        for _ in range(20):
            self.host.event(self.binding, source='proxy', requested_host='example.com', verdict='denied')
        report = self.host.report(self.binding.generation)
        self.assertGreater(report['coverage']['host_dropped'], 0)
        self.assertLess(sum(len(json.dumps(x)) for x in report['host_events']), 1000)
        with self.assertRaises(EvidenceError):
            EvidenceHost(self.root)  # live owner must never be restart-fenced
        self.host._owner.close()  # simulate old process exit; no workers exist
        restarted = EvidenceHost(self.root)
        with self.assertRaises(EvidenceError):
            restarted.handle(self.binding, 'application/json', self.body())
        with self.assertRaises(EvidenceError):
            restarted.prune(now=time.time() + 8 * 86400)
        restarted._owner.close()
        from fireactions_evidence.maintenance import prune
        self.assertEqual(prune(self.root, now=time.time() + 8 * 86400), 1)
        with tempfile.TemporaryDirectory() as directory:
            full = EvidenceHost(directory, total_bytes=RESERVATION)
            with self.assertRaises(EvidenceError):
                full.admit('e' * 32, 'development', 'f' * 40, _t11.Context('o/r', '1', '1', 'j'), {})

    def test_corrupt_orphan_expiry_no_acceptance(self):
        original = _t11.DirectoryStore.get
        def corrupt(store, key, limit):
            data = original(store, key, limit)
            return data + b'x' if key.endswith('receipt.json') else data
        with patch.object(_t11.DirectoryStore, 'get', corrupt):
            with self.assertRaises(EvidenceError):
                self.host.handle(self.binding, 'application/json', self.body())
        self.assertTrue(list(self.root.glob('guest-evidence/*/receipt.json')))
        with sqlite3.connect(self.root / 'registry.sqlite') as db:
            self.assertIsNone(db.execute('SELECT receipt FROM generations').fetchone()[0])
        other = self.admit('f' * 32)
        with sqlite3.connect(self.root / 'registry.sqlite') as db:
            db.execute('UPDATE generations SET expires=0 WHERE generation=?', (other.generation,))
        with self.assertRaises(EvidenceError):
            self.host.handle(other, 'application/json', self.body())

    def test_report_readback_corruption(self):
        self.host.handle(self.binding, 'application/json', self.body())
        path = next(self.root.glob('guest-evidence/*/logs.jsonl'))
        path.write_bytes(b'{}')
        with self.assertRaises(Exception):
            self.host.report(self.binding.generation)

    def test_redaction_not_identity(self):
        secret = 'synthetic-private-value'
        raw = b'{"synthetic-private-value":"ghp_aaaaaaaaaaaaaaaaaaaaaaaaa"}'
        clean = sanitize('logs', raw, [secret])
        self.assertNotIn(secret.encode(), clean)
        self.assertNotIn(b'ghp_', clean)
        with self.assertRaises(EvidenceError):
            sanitize('firewall', b'-----BEGIN PRIVATE KEY-----')
        with self.assertRaises(EvidenceError):
            sanitize('logs', b'{"x":1,"x":2}')

    def test_real_http_handler_and_sourced_client(self):
        server = http.server.HTTPServer(('127.0.0.1', 0), self.host.http_handler(self.binding))
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            # Test transport redirects only URL resolution, not handler/client bytes.
            url = f'http://127.0.0.1:{server.server_port}/evidence'
            with patch.object(upload, 'collector_url', return_value=url):
                receipt = upload.upload({'FIREACTIONS_GUEST': '1'}, {'logs': '{"message":"synthetic"}'})
            self.assertEqual(receipt['generation'], self.binding.generation)
        finally:
            server.shutdown(); thread.join(); server.server_close()

    def test_readonly_reporter_no_registry_mutation(self):
        self.host.handle(self.binding, 'application/json', self.body())
        module = load('private_report', ROOT / 'tools/guest-evidence/report.py')
        before = (self.root / 'registry.sqlite').read_bytes()
        result = module.report(self.root, self.binding.generation)
        self.assertEqual(result, self.host.report(self.binding.generation))
        self.assertEqual(before, (self.root / 'registry.sqlite').read_bytes())
        self.assertFalse((self.root / 'registry.sqlite-journal').exists())
        with self.assertRaises(EvidenceError):
            module.report(self.root, '../escape')

    def test_http_duplicate_framing_unknown_route_and_header_bound(self):
        import socket
        server = http.server.HTTPServer(('127.0.0.1', 0), self.host.http_handler(self.binding))
        thread = threading.Thread(target=server.serve_forever); thread.start()
        try:
            requests = [
                b'POST /evidence HTTP/1.0\r\nContent-Length: 1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\nx',
                b'POST /evidence HTTP/1.0\r\nContent-Length: 1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nx',
                b'POST /other HTTP/1.0\r\nContent-Length: 1\r\nContent-Type: application/json\r\n\r\nx',
                b'POST /evidence HTTP/1.0\r\nX-Long: ' + b'x' * 9000 + b'\r\n\r\n',
            ]
            for request in requests:
                with socket.create_connection(server.server_address, timeout=2) as sock:
                    sock.sendall(request)
                    try:
                        response = sock.recv(1024)
                    except ConnectionResetError:
                        response = b''
                    self.assertNotIn(b' 200 ', response)
            self.assertEqual(self.host.report(self.binding.generation)['coverage']['guest'], 'missing-or-failed')
        finally:
            server.shutdown(); thread.join(); server.server_close()

    def test_guest_url_fixed_authority_and_no_fallback(self):
        valid = {'FIREACTIONS_GUEST': '1', 'FIREACTIONS_EVIDENCE_URL': 'http://10.231.0.1:3127/evidence'}
        self.assertEqual(upload.collector_url(valid), valid['FIREACTIONS_EVIDENCE_URL'])
        for value in ('http://127.0.0.1:3127/evidence', 'https://10.231.0.1:3127/evidence',
                      'http://10.231.0.1:3127/evidence?key=x', 'http://10.231.0.2:3127/evidence',
                      'http://user:secret@10.231.0.1:3127/evidence', ''):
            with self.subTest(value=value), self.assertRaises(ValueError):
                upload.collector_url(dict(valid, FIREACTIONS_EVIDENCE_URL=value))


if __name__ == '__main__':
    unittest.main()
