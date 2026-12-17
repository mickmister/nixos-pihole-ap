import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('fa_helper', ROOT/'tools/guest-admission/helper.py')
h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)


class HelperTests(unittest.TestCase):
    def test_gateway_only_sdk_route(self):
        with tempfile.NamedTemporaryFile(mode='w') as out:
            out.write('Iface Destination Gateway Flags RefCnt Use Metric Mask\neth0 00000000 0100E70A 0003 0 0 0 00000000\n');out.flush()
            self.assertEqual(h.gateway(out.name),'10.231.0.1')
        with tempfile.NamedTemporaryFile(mode='w') as out:
            out.write('Iface Destination Gateway Flags\neth1 00000000 0100E70A 0003\n');out.flush()
            with self.assertRaises(ValueError):h.gateway(out.name)
    def test_official_env_file(self):
        with tempfile.NamedTemporaryFile() as out, patch.dict(os.environ,{'GITHUB_ENV':out.name}):
            h.export({'proxy':'http://10.231.0.1:3129','source_sha':'a'*40,'policy_digest':'b'*64})
            text=pathlib.Path(out.name).read_text()
            self.assertIn('HTTPS_PROXY=http://10.231.0.1:3129\n',text)
            self.assertIn('FIREACTIONS_EVIDENCE_ENDPOINT=http://10.231.0.1:3127/evidence\n',text)
    def test_missing_runner_facility_fails(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(ValueError):h.export({'proxy':'http://10.231.0.1:3129'})
    def test_host_denial_nonzero(self):
        with patch.object(h,'gateway',return_value='10.231.0.1'),patch.object(h,'admit',side_effect=ValueError('denied')):
            with self.assertRaises(ValueError):h.main()
            import signal;signal.alarm(0)

if __name__=='__main__':unittest.main()
