#!/usr/bin/env python3
"""Focused executable supervisor and archive-validation negative contracts."""
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('supervisor', ROOT/'modules/fireactions/supervisor.py')
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


class Supervisor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = pathlib.Path(self.tmp.name)/'progress.json'
        self.proc = pathlib.Path(f'/proc/{os.getpid()}/stat').read_text().rsplit(')', 1)[1].split()
        self.p = dict(epoch='a'*32, sequence=1, boottime_deadline=supervisor.now()+30,
                      manager_pid=os.getpid(), manager_start_ticks=int(self.proc[19]))
        self.path.write_text(json.dumps(self.p))
        self.path.chmod(0o600)
        self.mock = patch.object(supervisor, 'PROGRESS', self.path)
        self.mock.start()
        self.addCleanup(self.mock.stop)

    def write(self):
        self.path.write_text(json.dumps(self.p))

    def test_real_proc_identity(self):
        self.assertEqual(supervisor.read_progress(), self.p)
        self.p['manager_start_ticks'] += 1
        self.write()
        with self.assertRaises(ValueError): supervisor.read_progress()

    def test_file_protection_and_schema(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError): supervisor.read_progress()
        self.path.chmod(0o600)
        self.p['unexpected'] = True
        self.write()
        with self.assertRaises(ValueError): supervisor.read_progress()

    def test_unbounded_deadline(self):
        self.p['boottime_deadline'] = supervisor.now()+3601
        self.write()
        with self.assertRaisesRegex(ValueError, 'unbounded'): supervisor.supervise()

    def test_no_progress_expires_not_heartbeat(self):
        base = supervisor.now()
        self.p['boottime_deadline'] = base+30
        self.write()
        with patch.object(supervisor, 'now', side_effect=[base, base, base, base+5, base+5]), \
             patch.object(supervisor.time, 'sleep'):
            with self.assertRaisesRegex(ValueError, 'progress/deadline'): supervisor.supervise()

    def test_fence_command_failure_is_not_success(self):
        import subprocess
        with patch.object(supervisor.subprocess, 'run', side_effect=[
                subprocess.CalledProcessError(1, 'nft'), subprocess.CompletedProcess([], 0)]):
            with self.assertRaises(subprocess.CalledProcessError): supervisor.fence()

    def test_query_timeout_still_stops_manager(self):
        import subprocess
        with patch.object(supervisor.subprocess, 'run', side_effect=[
                subprocess.TimeoutExpired('nft', 1), subprocess.CompletedProcess([], 0)]) as calls:
            with self.assertRaises(subprocess.TimeoutExpired): supervisor.fence()
            self.assertEqual(calls.call_args_list[-1].args[0][0], 'systemctl')
            self.assertTrue(all(c.kwargs['timeout'] == 1 for c in calls.call_args_list))


if __name__ == '__main__':
    unittest.main()
