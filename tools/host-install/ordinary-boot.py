#!/usr/bin/env python3
"""Bounded TCG boot of actual factory disk and freshly extracted OCI rootfs.

No TAP/KVM/host network mutation. Serial marker comes only after in-guest
first-activation assertions. Agent MMDS/vsock and helper/provider are separate.
"""
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import time

PASS = 'FIREACTIONS_ORDINARY_BOOT_PASS'
FAIL = 'FIREACTIONS_ORDINARY_BOOT_FAIL'
# Host-only: guest registration is deliberately absent in this secret-free boot.
HOST_ERRORS = re.compile(
    r'systemd-fstab-generator.*(?:Failed|Duplicate)|'
    r'System cannot boot:|'
    r'Failed to start .*D-Bus System Message Bus|'
    r'dbus(?:-broker)?\.service: (?:Failed|Main process exited)')


def host_command_line(system):
    params = (system / 'kernel-params').read_text().strip()
    if not params or '\n' in params or '\r' in params:
        raise ValueError('invalid built system kernel-params')
    # Same convention as pinned NixOS kexec.nix: do not synthesize root=.
    return f'{params} init={system}/init fireactions.bootcheck=1'


def check_serial(name, text):
    if FAIL in text:
        raise RuntimeError(name + ' in-VM boot health failed')
    # Terminal status can contain ANSI color codes between the words.
    clean = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
    if name == 'host' and HOST_ERRORS.search(clean):
        raise RuntimeError('host startup errors; inspect serial journal diagnostics')
    return PASS in text


def run(args):
    subprocess.run(args, check=True, timeout=120)


def boot(artifacts, name, args, timeout=360):
    log = artifacts / (name+'-serial.log')
    with log.open('w') as out:
        p = subprocess.Popen(['qemu-system-x86_64', '-machine', 'pc,accel=tcg',
            '-cpu', 'max', '-m', '1536', '-smp', '2', '-nodefaults', '-no-reboot',
            '-display', 'none', '-serial', 'stdio', *args], stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                text = log.read_text(errors='replace')
                # Let in-VM ExecStopPost finish dumping journals before failing.
                # Host errors are checked at PASS/end, not at the first marker.
                if 'FIREACTIONS_ORDINARY_BOOT_DIAGNOSTICS_END' in text:
                    raise RuntimeError(name+' boot failed; inspect '+str(log))
                if PASS in text:
                    check_serial(name, text)
                    print(name+': ordinary boot PASS')
                    return
                if p.poll() is not None: break
                time.sleep(1)
            raise RuntimeError(name+' boot did not pass; inspect '+str(log))
        finally:
            p.terminate()
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill(); p.wait(timeout=5)


def main():
    artifacts = pathlib.Path(sys.argv[1]).resolve()
    # Never leave an earlier acceptance result behind on a failed rerun.
    (artifacts/'ordinary-boot.json').unlink(missing_ok=True)
    host_system = pathlib.Path(sys.argv[2]).resolve()
    command_line = host_command_line(host_system)
    provenance = {'system': str(host_system), 'commandLine': command_line,
                  'bootMode': 'direct-kernel-initrd-exact-factory-qcow2-snapshot', 'files': {}}
    for name, path in [('disk', artifacts/'host.qcow2'), ('kernel', host_system/'kernel'),
                       ('initrd', host_system/'initrd')]:
        with path.open('rb') as f:
            digest = hashlib.file_digest(f, 'sha256').hexdigest()
        provenance['files'][name] = {'path': str(path.resolve()), 'sha256': digest,
                                     'bytes': path.stat().st_size}
    (artifacts/'host-boot-provenance.json').write_text(json.dumps(provenance, indent=2)+'\n')
    # No alternate disk, copied rootfs or NixOS test-driver VM on the host path.
    boot(artifacts, 'host', ['-kernel', str(host_system/'kernel'), '-initrd', str(host_system/'initrd'),
        '-append', command_line,
        '-drive', f'file={artifacts}/host.qcow2,format=qcow2,if=virtio,snapshot=on',
        # -nodefaults otherwise leaves a DHCP-configured host with no NIC.
        # User networking is private QEMU plumbing: no host TAP/service changes.
        '-netdev', 'user,id=hostnet0,restrict=on',
        '-device', 'virtio-net-pci,netdev=hostnet0'])
    with tempfile.TemporaryDirectory(prefix='fa-boot-') as tmp:
        root = pathlib.Path(tmp)/'root'
        root.mkdir()
        with tarfile.open(artifacts/'guest-fixture.tar.gz') as image:
            manifest = json.load(image.extractfile('manifest.json'))[0]
            for layer in manifest['Layers']:
                # Trusted locally built archive, but still reject traversal.
                with tarfile.open(fileobj=image.extractfile(layer)) as fs:
                    for m in fs:
                        if '..' in pathlib.PurePosixPath(m.name).parts or m.name.startswith('/'):
                            raise ValueError('unsafe layer')
                    fs.extractall(root, filter='fully_trusted')
        disk = pathlib.Path(tmp)/'guest.ext4'
        run(['truncate', '-s', '6G', str(disk)])
        run(['mkfs.ext4', '-q', '-F', '-d', str(root), str(disk)])
        boot(artifacts, 'guest', ['-kernel', str(artifacts/'vmlinux'), '-append',
            'console=ttyS0 reboot=k panic=1 root=/dev/vda rw init=/sbin/init net.ifnames=0 '
            'ip=10.231.0.2::10.231.0.1:255.255.255.252::eth0:off::: fireactions.bootcheck=1',
            '-drive', f'file={disk},format=raw,if=none,id=root', '-device', 'virtio-blk-pci,drive=root',
            '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0'])
    (artifacts/'ordinary-boot.json').write_text(json.dumps({'host': 'PASS',
        'hostContract': 'bounded-core-services-system-running-rw-root-machine-id-system-bus-no-startup-errors',
        'guestFirstActivation': 'PASS', 'FirecrackerMMDSVSOCK': 'pendingTarget',
        'T09Helper': 'pendingIntegration'})+'\n')


if __name__ == '__main__':
    main()
