#!/usr/bin/env python3
"""Offline acceptance regressions: no VM, host service or networking mutation."""
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ordinary_boot', ROOT/'tools/host-install/ordinary-boot.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


class OrdinaryBoot(unittest.TestCase):
    def test_exact_built_kernel_params(self):
        with tempfile.TemporaryDirectory() as tmp:
            system = pathlib.Path(tmp)
            params = 'console=ttyS0 root=fstab loglevel=4 lsm=landlock,yama,bpf'
            (system/'kernel-params').write_text(params)
            self.assertEqual(boot.host_command_line(system),
                             f'{params} init={system}/init fireactions.bootcheck=1')
            self.assertNotIn('root=LABEL=', boot.host_command_line(system))
            for invalid in ('', 'root=fstab\nrw', 'root=fstab\rrw'):
                (system/'kernel-params').write_text(invalid)
                with self.assertRaises(ValueError):
                    boot.host_command_line(system)

    def test_old_false_pass_is_rejected(self):
        failures = [
            'systemd-fstab-generator[63]: Failed to create unit file sysroot.mount, as it already exists.',
            'System cannot boot: Missing /etc/machine-id and /etc/ is read-only.',
            '\x1b[0;1;31mFAILED\x1b[0m Failed to start \x1b[0;1;39mD-Bus System Message Bus',
            'dbus-broker.service: Main process exited, code=exited, status=1/FAILURE',
            'dbus-broker.service: Failed with result exit-code',
        ]
        for failure in failures:
            with self.subTest(failure=failure), self.assertRaises(RuntimeError):
                boot.check_serial('host', failure+'\n'+boot.PASS)

    def test_scopes_and_taint(self):
        self.assertTrue(boot.check_serial('host', 'module verification failed: tainting kernel\n'+boot.PASS))
        self.assertTrue(boot.check_serial('guest', 'fireactions-agent.service: Failed with result exit-code\n'+boot.PASS))
        self.assertFalse(boot.check_serial('host', 'still booting'))
        with self.assertRaises(RuntimeError):
            boot.check_serial('guest', boot.FAIL+'\n'+boot.PASS)

    def health_probe(self, failed='', state='running', nfailed='0', bus='0'):
        # Execute the production healthy function, not a Python reimplementation.
        source = (ROOT/'modules/fireactions/boot-health.sh').read_text().split('# Two healthy observations')[0]
        mocks = f'''
        systemctl() {{
          case "$1" in
            is-system-running) echo {state} ;;
            is-active) test "$3" != "{failed}" ;;
            show) echo {nfailed} ;;
            *) return 99 ;;
          esac
        }}
        timeout() {{ return {bus}; }}
        '''
        return subprocess.run(['bash', '-c', mocks+source+'\nhealthy'], capture_output=True).returncode

    def test_each_core_service_is_required(self):
        self.assertEqual(self.health_probe(), 0)
        for unit in ('multi-user.target', 'local-fs.target', 'systemd-journald.service',
                     'systemd-udevd.service', 'systemd-logind.service', 'dbus.service',
                     'dbus.socket', 'firewall.service'):
            with self.subTest(unit=unit):
                self.assertNotEqual(self.health_probe(failed=unit), 0)

    def test_unhealthy_state_failed_units_and_unreachable_bus(self):
        for state in ('starting', 'degraded', 'maintenance', 'stopping'):
            self.assertNotEqual(self.health_probe(state=state), 0)
        self.assertNotEqual(self.health_probe(nfailed='1'), 0)
        self.assertNotEqual(self.health_probe(bus='1'), 0)

    def test_bounded_vm_timeout_retains_serial(self):
        class Process:
            terminated = False
            def poll(self): return None
            def terminate(self): self.terminated = True
            def wait(self, timeout): return 0
        from unittest.mock import patch
        process = Process()
        with tempfile.TemporaryDirectory() as tmp, patch.object(boot.subprocess, 'Popen', return_value=process):
            with self.assertRaisesRegex(RuntimeError, 'did not pass'):
                boot.boot(pathlib.Path(tmp), 'host', [], timeout=0)
            self.assertTrue(process.terminated)
            self.assertTrue((pathlib.Path(tmp)/'host-serial.log').exists())


if __name__ == '__main__':
    unittest.main()
