#!/usr/bin/env python3
"""Bounded TCG boot of actual factory disk and freshly extracted OCI rootfs.

No TAP/KVM/host network mutation. Serial marker comes only after in-guest
first-activation assertions. Agent MMDS/vsock and helper/provider are separate.
"""
import json
import pathlib
import subprocess
import sys
import tarfile
import tempfile

artifacts = pathlib.Path(sys.argv[1]).resolve()


def run(args):
    subprocess.run(args, check=True, timeout=120)


def boot(name, args):
    log = artifacts / (name+'-serial.log')
    with log.open('w') as out:
        p = subprocess.Popen(['qemu-system-x86_64', '-machine', 'pc,accel=tcg',
            '-cpu', 'max', '-m', '1536', '-smp', '2', '-nodefaults', '-no-reboot',
            '-display', 'none', '-serial', 'stdio', *args], stdout=out, stderr=subprocess.STDOUT)
        import time
        try:
            for _ in range(360):
                if 'FIREACTIONS_ORDINARY_BOOT_PASS' in log.read_text(errors='replace'):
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
    boot('guest', ['-kernel', str(artifacts/'vmlinux'), '-append',
        'console=ttyS0 reboot=k panic=1 root=/dev/vda rw init=/sbin/init net.ifnames=0 '
        'ip=10.231.0.2::10.231.0.1:255.255.255.252::eth0:off::: fireactions.bootcheck=1',
        '-drive', f'file={disk},format=raw,if=none,id=root', '-device', 'virtio-blk-pci,drive=root',
        '-netdev', 'user,id=net0', '-device', 'virtio-net-pci,netdev=net0'])
    # Host uses ordinary PC/PCI and direct distro kernel+initrd boot, but its
    # filesystem is the exact factory QCOW2, not a NixOS test-driver substitute.
    # Boot check flag appended without modifying the published factory artifact.
    host_kernel = pathlib.Path(sys.argv[2]).resolve()
    boot('host', ['-kernel', str(host_kernel/'kernel'), '-initrd', str(host_kernel/'initrd'),
        '-append', f'console=ttyS0 root=LABEL=nixos init={host_kernel}/init fireactions.bootcheck=1',
        '-drive', f'file={artifacts}/host.qcow2,format=qcow2,if=virtio,snapshot=on'])
(artifacts/'ordinary-boot.json').write_text(json.dumps({'host': 'PASS', 'guestFirstActivation': 'PASS',
    'FirecrackerMMDSVSOCK': 'pendingTarget', 'T09Helper': 'pendingIntegration'})+'\n')
