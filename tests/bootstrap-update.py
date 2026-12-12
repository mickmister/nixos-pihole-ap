#!/usr/bin/env python3
"""Bounded configuration/activation checks, NOT VM login or remote-update proof.
Uses the existing t02-nix store; never builds an image or invokes SSH.
"""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NIXPKGS = '/nix/store/qqkr0nk9ljjsybbw0nw3kiigrhpdqpkc-source'


def evaluate(extra='', host='fireactions-proxmox'):
    expr = f'''let
      c = (import ({NIXPKGS} + "/nixos/lib/eval-config.nix") {{
        system = "x86_64-linux";
        modules = [ /work/hosts/{host}.nix {extra} ];
      }}).config;
    in {{
      updateEnabled = c.system.autoUpgrade.enable;
      updateFlake = c.system.autoUpgrade.flake;
      operation = c.system.autoUpgrade.operation;
      reboot = c.system.autoUpgrade.allowReboot;
      fireactionsEnabled = c.services.fireactionsHost.enable or false;
      upgrade = c.systemd.services.nixos-upgrade.script or "";
      timer = c.systemd.timers.nixos-upgrade.enable;
      timerUnit = builtins.hasAttr "nixos-upgrade.timer" c.systemd.units && c.systemd.units."nixos-upgrade.timer".enable;
      serviceUnit = c.systemd.units."nixos-upgrade.service".text or "";
      ssh = c.services.openssh.settings;
      keys = c.services.openssh.authorizedKeysFiles;
      pam = c.security.pam.services.sshd.unixAuth;
      firewall = c.networking.firewall.allowedTCPPorts;
      interfaces = c.networking.firewall.interfaces;
      flakes = c.nix.settings.experimental-features;
      activation = c.system.activationScripts.fireactionsAdminKeys.text;
      password = c.users.users.fireactions-admin.hashedPassword;
      autoStart = c.services.fireactionsHost.autoStart or false;
      assertions = map (a: a.message) (builtins.filter (a: !a.assertion) c.assertions);
    }}'''
    return json.loads(subprocess.check_output([
        'docker', 'exec', 't02-nix', 'nix-instantiate', '--eval', '--strict', '--json', '-E', expr
    ]))


class Bootstrap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = evaluate()

    def test_native_update(self):
        c = self.config
        self.assertFalse(c['timer'])
        self.assertFalse(c['timerUnit'])
        self.assertIn('Type=oneshot', c['serviceUnit'])
        self.assertNotIn('WantedBy=multi-user.target', c['serviceUnit'])
        self.assertFalse(c['autoStart'])
        self.assertEqual(c['assertions'], [])
        self.assertIn(' boot --no-write-lock-file --refresh --flake github:mickmister/nixos-pihole-ap/deploy/fireactions#fireactions-proxmox', c['upgrade'])
        self.assertNotIn('--upgrade', c['upgrade'])
        self.assertNotIn('shutdown', c['upgrade'])
        self.assertIn('flakes', c['flakes'])

    def test_generic_appliance(self):
        c = evaluate(host='appliance')
        self.assertFalse(c['updateEnabled'])
        self.assertIsNone(c['updateFlake'])
        self.assertFalse(c['fireactionsEnabled'])
        self.assertEqual(c['firewall'], [])
        self.assertEqual(c['assertions'], [])
        selected = evaluate('{ services.fireactionsBootstrap.updateFlake = "github:example/appliance/accepted#appliance"; services.fireactionsBootstrap.managementInterfaces = [ "management0" ]; }', host='appliance')
        self.assertTrue(selected['updateEnabled'])
        self.assertEqual(selected['operation'], 'boot')
        self.assertFalse(selected['reboot'])
        self.assertFalse(selected['timer'])
        self.assertEqual(selected['assertions'], [])

    def test_prepared_wrapper(self):
        selected = evaluate('{ imports = [ /work/modules/prepared-appliance ]; fireactionsPrepared.updateFlake = "github:example/appliance/accepted#appliance"; }', host='appliance')
        self.assertEqual(selected['updateFlake'], 'github:example/appliance/accepted#appliance')
        self.assertEqual(selected['interfaces']['management0']['allowedTCPPorts'], [22])
        self.assertEqual(selected['operation'], 'boot')
        self.assertFalse(selected['reboot'])
        self.assertFalse(selected['timer'])
        self.assertEqual(selected['assertions'], [])
        expr = f'''let c = (import ({NIXPKGS} + "/nixos/lib/eval-config.nix") {{ system = "x86_64-linux"; modules = [ /work/modules/prepared-appliance ]; }}).config; in c.services.fireactionsBootstrap.updateFlake'''
        missing = subprocess.run(['docker', 'exec', 't02-nix', 'nix-instantiate', '--eval', '--strict', '-E', expr], capture_output=True, text=True)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('has no value', missing.stderr)

    def test_auth_and_firewall(self):
        c = self.config
        self.assertEqual(c['password'], '!')
        self.assertTrue(c['ssh']['UsePAM'])
        self.assertFalse(c['pam'])
        self.assertTrue(c['ssh']['StrictModes'])
        self.assertFalse(c['ssh']['PasswordAuthentication'])
        self.assertFalse(c['ssh']['KbdInteractiveAuthentication'])
        self.assertEqual(c['ssh']['AllowUsers'], ['fireactions-admin'])
        self.assertEqual(c['keys'], ['/var/lib/fireactions-admin/authorized_keys'])
        self.assertNotIn(22, c['firewall'])
        self.assertNotIn(22, c['interfaces']['fa+']['allowedTCPPorts'])
        site = evaluate('{ services.fireactionsBootstrap.managementInterfaces = [ "mgmt0" ]; }')
        self.assertEqual(site['interfaces']['mgmt0']['allowedTCPPorts'], [22])
        bad = evaluate('{ services.fireactionsBootstrap.managementInterfaces = [ "fa0" ]; }')
        self.assertTrue(bad['assertions'])

    def test_activation_persistence_and_permissions(self):
        # Execute the actual rendered shell as root in the container, changing
        # only destination and coreutils executable paths to avoid a build.
        script = self.config['activation']
        import re
        script = re.sub(r'/nix/store/[^/]+/bin/', '', script)
        shell = '''set -eu
        d=$(mktemp -d)
        trap 'rm -rf "$d"' EXIT
        export d
        mkdir -p "$d/var/lib"
        chmod 0755 "$d" "$d/var" "$d/var/lib"
        run_activation() {
        ''' + script.replace('for parent in / /var /var/lib;', 'for parent in "$d" "$d/var" "$d/var/lib";').replace('dir=/var/lib/fireactions-admin', 'dir=$d/admin') + '''
        }
        run_activation
        test ! -s "$d/admin/authorized_keys"
        printf '%s\\n' 'public-key-test-marker-not-a-real-key' > "$d/admin/authorized_keys"
        chmod 0666 "$d/admin/authorized_keys"
        run_activation
        run_activation
        test "$(cat "$d/admin/authorized_keys")" = public-key-test-marker-not-a-real-key
        test "$(stat -c '%u:%g:%a' "$d/admin")" = 0:0:755
        test "$(stat -c '%u:%g:%a' "$d/admin/authorized_keys")" = 0:0:644
        rm "$d/admin/authorized_keys"
        ln -s "$d/elsewhere" "$d/admin/authorized_keys"
        if (run_activation); then exit 1; fi
        test ! -e "$d/elsewhere"
        '''
        subprocess.run(['docker', 'exec', '-i', 't02-nix', 'sh'], input=shell, text=True, check=True)

    def test_commission_helper_key_safety(self):
        expr = f'''let c = (import ({NIXPKGS} + "/nixos/lib/eval-config.nix") {{ system = "x86_64-linux"; modules = [ /work/modules/prepared-appliance {{ fireactionsPrepared.updateFlake = "github:example/appliance/accepted#appliance"; }} ]; }}).config; p = builtins.head (builtins.filter (p: (p.name or "") == "fireactions-commission") c.environment.systemPackages); in p.text'''
        rendered = json.loads(subprocess.check_output(['docker', 'exec', 't02-nix', 'nix-instantiate', '--eval', '--strict', '--json', '-E', expr]))
        subprocess.run(['bash', '-n'], input=rendered, text=True, check=True)
        # Exercise actual trust/key-install shell, not JSON-output or real service/NIC/lock.
        body = rendered[rendered.index('test "$(id -u)"'):rendered.index('keyFingerprint=""')]
        body = body.replace('exec 9>/run/fireactions-commission.lock\nflock -x 9', ': # fixture: locking not tested')
        body = body.replace('dir=/var/lib/fireactions-admin', 'dir=$d/admin')
        body = body.replace('for p in / /var /var/lib "$dir" "$file" /etc /etc/ssh /etc/ssh/ssh_host_ed25519_key.pub;', 'for p in "$d" "$dir" "$file";')
        body = body.replace('test -d /sys/class/net/management0', ': # fixture NIC')
        body = body.replace('test "$(systemctl show nixos-upgrade.service -p LoadState --value)" = loaded', ': # fixture service')
        body = body.replace('if systemctl is-enabled nixos-upgrade.timer >/dev/null 2>&1; then exit 1; fi', ': # fixture timer')
        setup = '''set -eu
        export PATH=/nix/store/rlpaxkb57njfnb6kx2i5janj4p8jbjv0-diffutils-3.12/bin:$PATH
        d=$(mktemp -d)
        trap 'rm -rf "$d"' EXIT
        chmod 0755 "$d"
        mkdir "$d/admin"
        chmod 0755 "$d/admin"
        : > "$d/admin/authorized_keys"
        chmod 0644 "$d/admin/authorized_keys"
        ssh-keygen -q -t ed25519 -N '' -f "$d/key"
        key=$(cut -d ' ' -f 1,2 "$d/key.pub")
        cat > "$d/helper" <<'HELPER'
''' + 'set -eu\n' + body + '''
HELPER
        export d
        bash "$d/helper" install "$key"
        test "$(cat "$d/admin/authorized_keys")" = "$key"
        bash "$d/helper" install "$key"
        if bash "$d/helper" install "$key; touch $d/owned"; then exit 1; fi
        test ! -e "$d/owned"
        chmod 0666 "$d/admin/authorized_keys"
        if bash "$d/helper" install "$key"; then exit 1; fi
        chmod 0644 "$d/admin/authorized_keys"
        mv "$d/admin/authorized_keys" "$d/real"
        ln -s "$d/real" "$d/admin/authorized_keys"
        if bash "$d/helper" install "$key"; then exit 1; fi
        test "$(cat "$d/real")" = "$key"
        '''
        subprocess.run(['docker', 'exec', '-i', 't02-nix', 'bash'], input=setup, text=True, check=True)

    def test_source_filters(self):
        spec = importlib.util.spec_from_file_location('manifest', ROOT / 'tools/host-install/source-manifest.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ['.swamp/vault/key', '.swamp/commissioning/disk.qcow2',
                         'node_modules/cache', 'artifacts/disk', 'result/file',
                         'x.zip', 'x.tar.gz', 'proxmox-ca.pem', 'vaults/local_encryption/definition.yaml',
                         '.swamp.yaml', 'site-local/commissioning/identity.json',
                         'extensions/models/github_delivery.ts', 'extensions/models/github_research.ts',
                         'extensions/models/proxmox_commissioning.ts', 'extensions/models/proxmox_image_upload.ts',
                         'extensions/models/upstream_extensions.json']:
                p = root / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('fixture')
            self.assertEqual({n for n, _ in module.source_files(root)}, {
                'extensions/models/upstream_extensions.json'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
