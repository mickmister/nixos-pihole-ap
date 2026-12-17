import multiprocessing as mp
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lib'))
from fireactions_evidence.host import EvidenceHost, EvidenceError, _t11, canonical
from fireactions_evidence.maintenance import prune
from fireactions_evidence.provider import S3Store, ProviderError, export_report, retrieve_report, config


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.aws = self.root / 'aws'
        shutil.copyfile(Path(__file__).with_name('fake_aws.py'), self.aws)
        self.aws.chmod(0o700)
        self.credential = self.root / 'external-credentials'
        self.credential.write_bytes(b'not-real-credentials-not-parsed')
        self.credential.chmod(0o600)
        self.opts = dict(aws=str(self.aws), endpoint='https://fixture.invalid', bucket='fixture-bucket',
                         prefix='fixture', credentials_file=str(self.credential), timeout=1)
        self.generation = 'a' * 32
        self.report = {'manifest': {'generation': self.generation}, 'host_events': [], 'guest_members': {},
                       'coverage': {'success': 'unknown', 'host_incomplete': True, 'state': 'revoked'}}

    def tearDown(self):
        self.temp.cleanup()

    def store(self, **kwargs):
        return S3Store(self.opts, self.generation, **kwargs)

    def mode(self, mode):
        (self.root / 'mode').write_text(mode)

    def test_real_subprocess_fixed_export_readonly_fidelity_create_only(self):
        with patch.dict(os.environ, {'AWS_SECRET_ACCESS_KEY': 'SYNTHETIC-NEVER-PASS', 'HTTP_PROXY': 'http://invalid'}):
            result = export_report(self.store(), self.report)
            self.assertEqual(result['status'], 'verified-readback')
            self.assertEqual(result['durability'], 'unknown')
            self.assertEqual(retrieve_report(self.store(read_only=True)), self.report)
        with self.assertRaises(ProviderError):
            export_report(self.store(), self.report)
        with self.assertRaises(ProviderError):
            self.store(read_only=True).put('host-reports/' + self.generation + '/report.json', b'{}')
        self.assertEqual(len(list((self.root / 'objects').rglob('*.json'))), 2)

    def test_scope_before_subprocess(self):
        store = self.store()
        for key in ('host-reports/' + 'b'*32 + '/report.json', 'guest-evidence/' + self.generation + '/logs.jsonl',
                    '../report.json', 'host-reports/' + self.generation + '/arbitrary.json'):
            with self.assertRaises(ProviderError):
                store.get(key, 50)
        self.assertEqual(store.operations, 0)
        with self.assertRaises(ProviderError):
            export_report(store, {'manifest': {'generation': 'b'*32}})

    def test_corrupt_missing_oversize_and_timeout_unknown(self):
        for mode in ('corrupt', 'error', 'timeout'):
            self.mode(mode)
            start = time.monotonic()
            with self.assertRaises(ProviderError) as error:
                export_report(self.store(), self.report)
            self.assertLess(time.monotonic() - start, 3)
            self.assertNotIn('SYNTHETIC', str(error.exception))
            self.assertFalse((self.root / 'objects/fixture/host-reports' / self.generation / 'receipt.json').exists())
            shutil.rmtree(self.root / 'objects', ignore_errors=True)
        self.mode('')
        export_report(self.store(), self.report)
        self.mode('oversize')
        with self.assertRaises(ProviderError):
            retrieve_report(self.store(read_only=True))
        self.mode('corrupt')
        with self.assertRaises(Exception):
            retrieve_report(self.store(read_only=True))
        self.mode('')
        (self.root / 'objects/fixture/host-reports' / self.generation / 'report.json').unlink()
        with self.assertRaises(ProviderError):
            retrieve_report(self.store(read_only=True))

    def test_configuration_and_budget(self):
        for replacement in ({'endpoint': 'http://fixture.invalid'}, {'prefix': '../escape'}, {'bucket': 'x'}, {'timeout': 100}):
            with self.assertRaises(ProviderError):
                S3Store({**self.opts, **replacement}, self.generation)
        store = self.store()
        store.operations = 10
        with self.assertRaises(ProviderError):
            store.get(store.prefix + 'receipt.json', 4096)
        path = self.root / 'config'
        path.write_bytes(canonical(self.opts)); path.chmod(0o600)
        self.assertEqual(config(path), self.opts)
        path.chmod(0o644)
        with self.assertRaises(ProviderError):
            config(path)

    def test_actual_production_cli_export_and_reader(self):
        spool = self.root / 'spool'
        host = EvidenceHost(spool)
        binding = host.admit(self.generation, 'development', 'b'*40, _t11.Context('fixture/repo', '1', '1', 'job'), {})
        host.handle(binding, 'application/json', b'{"v":1,"members":{"logs":"{}"}}')
        host.revoke(binding)
        host._owner.close()
        cfg = self.root / 'config'
        cfg.write_bytes(canonical(self.opts)); cfg.chmod(0o600)
        command = [sys.executable, str(ROOT / 'tools/guest-evidence/storage.py')]
        output = subprocess.run(command + ['export', '--root', str(spool), '--generation', self.generation, '--config', str(cfg)], capture_output=True, timeout=10)
        self.assertEqual(output.returncode, 0, output.stderr)
        output = subprocess.run(command + ['report', '--generation', self.generation, '--config', str(cfg)], capture_output=True, timeout=10)
        self.assertEqual(output.returncode, 0, output.stderr)
        self.assertIn(b'accepted-advisory', output.stdout)


def blocked_collect(root, slot, raw, secrets, connection):
    time.sleep(30)


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / 'spool'
        self.host = EvidenceHost(self.root)
        self.binding = self.host.admit('a'*32, 'development', 'b'*40, _t11.Context('fixture/repo', '1', '1', 'job'), {})

    def tearDown(self):
        self.host._owner.close()
        self.temp.cleanup()

    def test_busy_second_owner_never_fences_or_prunes(self):
        with self.assertRaises(EvidenceError):
            EvidenceHost(self.root)
        with self.assertRaises(EvidenceError):
            prune(self.root, now=time.time() + 20*86400)
        with self.host.db() as db:
            self.assertEqual(db.execute('SELECT state FROM generations').fetchone()[0], 'open')
        self.host.handle(self.binding, 'application/json', b'{"v":1,"members":{"logs":"{}"}}')
        with self.assertRaises(EvidenceError):
            self.host.prune()

    def test_actual_active_worker_and_prune_cli_busy(self):
        errors = []
        def collect():
            try:
                self.host.handle(self.binding, 'application/json', b'{"v":1,"members":{"logs":"{}"}}')
            except EvidenceError:
                errors.append(True)
        with patch('fireactions_evidence.host._collect_child', blocked_collect):
            thread = threading.Thread(target=collect)
            thread.start()
            try:
                for _ in range(200):
                    with self.host._mutex:
                        ready = bool(self.host._workers)
                    if ready:
                        break
                    time.sleep(.005)
                self.assertTrue(ready)
                result = subprocess.run([sys.executable, str(ROOT / 'tools/guest-evidence/prune.py'), '--root', str(self.root)], capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                with self.host.db() as db:
                    self.assertEqual(db.execute('SELECT state FROM generations').fetchone()[0], 'collecting')
            finally:
                self.host.revoke(self.binding)
                thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertTrue(errors)
        self.assertEqual(len(self.host._workers), 0)

    def test_concurrent_worker_inherits_owner_after_parent_close(self):
        ctx = mp.get_context('fork')
        ready, done = ctx.Event(), ctx.Event()
        def inherited():
            ready.set()
            done.wait(10)
        process = ctx.Process(target=inherited)
        process.start(); self.assertTrue(ready.wait(2))
        self.host._owner.close()
        try:
            with self.assertRaises(EvidenceError):
                prune(self.root, now=time.time() + 20*86400)
        finally:
            done.set(); process.join(3)
        self.assertEqual(process.exitcode, 0)
        # Still-open row cannot be reclaimed even after lease/wall expiry.
        self.assertEqual(prune(self.root, now=time.time() + 20*86400), 0)

    def test_terminal_fence_time_not_admission_age(self):
        self.host.handle(self.binding, 'application/json', b'{"v":1,"members":{"logs":"{}"}}')
        with self.host.db() as db:
            db.execute('UPDATE generations SET created=?', (time.time() - 20*86400,))
        self.host._owner.close()
        self.assertEqual(prune(self.root), 0)  # accepted is not controller terminal
        self.host = EvidenceHost(self.root)
        self.host.revoke(self.binding)
        self.host._owner.close()
        self.assertEqual(prune(self.root), 0)  # new fence, not created timestamp
        self.assertEqual(prune(self.root, now=time.time() + 8*86400), 1)
        self.assertEqual(prune(self.root, now=time.time() + 8*86400), 0)

    def test_ambiguous_slot_and_unknown_timestamp_conservatively_retained(self):
        other = self.host.admit('c'*32, 'development', 'b'*40, _t11.Context('fixture/repo', '1', '1', 'job'), {})
        self.host.revoke(self.binding)
        with self.host.db() as db:
            db.execute('UPDATE generations SET terminal_at=NULL WHERE generation=?', (self.binding.generation,))
        self.host._owner.close()
        self.assertEqual(prune(self.root, now=time.time() + 20*86400), 0)
        with self.host.db() as db:
            db.execute('UPDATE generations SET terminal_at=? WHERE generation=?', (time.time() - 10*86400, self.binding.generation))
            db.execute('UPDATE generations SET slot=(SELECT slot FROM generations WHERE generation=?) WHERE generation=?', (self.binding.generation, other.generation))
        with self.assertRaises(EvidenceError):
            prune(self.root)
        with self.host.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM generations').fetchone()[0], 2)

    def test_required_remote_runtime_mode_refused_before_owner_acquisition(self):
        from fireactions_evidence.runtime import create
        for mode in ({'mode': 's3-required'}, {'mode': 'local', 'required': True}, None):
            with self.assertRaises(EvidenceError):
                create({'state_directory': str(self.root.parent / 'state'), 'evidence_storage': mode}, event_source=object())

    def test_symlink_ancestry_refused_and_rows_retained(self):
        self.host.revoke(self.binding)
        with self.host.db() as db:
            slot = db.execute('SELECT slot FROM generations').fetchone()[0]
        guest = self.root / 'guest-evidence'
        external = Path(self.temp.name) / 'outside'; external.mkdir()
        (external / 'sentinel').write_text('keep')
        guest.symlink_to(external, target_is_directory=True)
        self.host._owner.close()
        with self.assertRaises(OSError):
            prune(self.root, now=time.time() + 8*86400)
        self.assertEqual((external / 'sentinel').read_text(), 'keep')


if __name__ == '__main__':
    unittest.main()
