#!/usr/bin/env python3
"""Check actual generated .config, never the input fragment alone."""
import pathlib
import sys
s = pathlib.Path(sys.argv[1]).read_text()
required = '''VIRTIO_PCI VIRTIO_MMIO VIRTIO_BLK VIRTIO_NET VSOCKETS VIRTIO_VSOCKETS
SERIAL_8250_CONSOLE IP_PNP DEVTMPFS DEVTMPFS_MOUNT EXT4_FS BPF BPF_SYSCALL
BPF_JIT BPF_EVENTS CGROUPS CGROUP_BPF NET INET NET_SCHED NET_CLS_ACT
NET_CLS_BPF NET_ACT_BPF NET_SCH_INGRESS FTRACE KPROBE_EVENTS KPROBES
TRACEPOINTS DEBUG_INFO DEBUG_INFO_BTF'''.split()
for key in required:
    assert f'CONFIG_{key}=y\n' in s, key+' must be built in'
assert not any(line.endswith('=m') for line in s.splitlines()), 'module driver selected'
print(f'PASS: {len(required)} required built-in features; zero module drivers')
