#!/usr/bin/env python3
import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('runtime_config', ROOT/'modules/fireactions/runtime-config.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


def example():
    return {'bind_address': '127.0.0.1:8080', 'containerd': {'address': m.SOCKET, 'namespace': 'fireactions'},
      'github': {'app_id': 1, 'app_private_key': m.PEM}, 'log_level': 'info',
      'pools': [{'name': 'fixture', 'replicas': 0,
        'runner': {'name': 'fixture', 'image_pull_policy': 'Never', 'image': 'local/fixture@sha256:'+'a'*64,
                   'group_id': 1, 'labels': ['fixture'], 'repository': 'example/fixture'},
        'firecracker': {'binary_path': '/run/current-system/sw/bin/firecracker',
          'kernel_image_path': '/var/lib/fireactions/kernels/vmlinux',
          'kernel_args': 'console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init net.ifnames=0',
          'machine_config': {'vcpu_count': 1, 'mem_size_mib': 512}}}]}


class Runtime(unittest.TestCase):
    def test_contract(self):
        self.assertEqual(m.validate(example(), False), example())

    def test_unknown_nested_and_types(self):
        for route in ([], ['containerd'], ['github'], ['pools', 0], ['pools', 0, 'runner'],
                      ['pools', 0, 'firecracker'], ['pools', 0, 'firecracker', 'machine_config']):
            c = example(); target = c
            for key in route: target = target[key]
            target['unexpected'] = True
            with self.assertRaises(ValueError): m.validate(c, False)
        c = example(); c['github']['app_id'] = True
        with self.assertRaises(ValueError): m.validate(c, False)

    def test_socket_namespace_external_pem(self):
        for key, value in [('address', '/tmp/containerd.sock'), ('namespace', 'default')]:
            c = example(); c['containerd'][key] = value
            with self.assertRaises(ValueError): m.validate(c, False)
        c = example(); c['github']['app_private_key'] = 'inline-secret'
        with self.assertRaises(ValueError): m.validate(c, False)

    def test_actual_render_root0600_external_pem_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp); d.chmod(0o700)
            pem = d/'external.pem'; pem.write_text('-----BEGIN PRIVATE KEY-----\nTEST-ONLY\n-----END PRIVATE KEY-----\n'); pem.chmod(0o600)
            source = d/'input.json'; output = d/'config.yaml'
            with patch.object(m, 'PEM', str(pem)):
                source.write_text(json.dumps(example())); source.chmod(0o600)
                m.render(source, output)
                self.assertEqual(output.stat().st_uid, 0)
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(output.read_text())['github']['app_private_key'], pem.read_text())
                self.assertNotIn('TEST-ONLY', source.read_text())
                pem.chmod(0o644)
                with self.assertRaises(ValueError): m.render(source, output)
                source.chmod(0o644)
                with self.assertRaises(ValueError): m.render(source, output)

    def test_duplicate_rejected(self):
        with self.assertRaises(ValueError): json.loads('{"a":1,"a":2}', object_pairs_hook=m.strict_object)


if __name__ == '__main__': unittest.main()
