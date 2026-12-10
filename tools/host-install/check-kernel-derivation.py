#!/usr/bin/env python3
"""Check actual `nix derivation show .#fireactions-kernel` structured commands.

No kernel build is performed. Optional --elf checks a realized main output.
"""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('derivation', type=Path)
p.add_argument('--elf', type=Path)
a = p.parse_args()
drv, = json.loads(a.derivation.read_text()).values()
s = drv['structuredAttrs']
hook = s['postInstall']
assert s['installTargets'] == ['install', 'modules_install']
assert s['buildFlags'] == ['bzImage', 'scripts_gdb', 'modules']
assert 'ln -s "$buildRoot/vmlinux" "$dev/"' in hook
publication = 'install -m644 "$buildRoot/vmlinux" "$out/vmlinux"'
assert hook.count(publication) == 1
assert hook.index(publication) > hook.index('buildRoot="$dev/lib/modules/')
assert hook.index(publication) > hook.index('modules.cer')
assert "readelf -S \"$out/vmlinux\" | grep -F '.BTF'" in hook
assert s['stripExclude'] == ['lib/modules/6.1.194/build/vmlinux']
lines = [x.strip() for x in hook.splitlines() if 'modules.order | xargs' in x]
assert len(lines) == 2 and all('xargs -r ' in x for x in lines)
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for populated in (False, True):
        (root / 'modules.order').write_text('a.ko\nb.ko\n' if populated else '')
        if populated:
            (root / 'a.ko.cer').write_bytes(b'A')
            (root / 'b.ko.cer').write_bytes(b'B')
        subprocess.run(['bash', '-euo', 'pipefail', '-c', '\n'.join(lines)], cwd=root, check=True)
        assert (root / 'modules.cer').read_bytes() == (b'AB' if populated else b'')
        assert not list(root.glob('*.ko.cer'))
print('PASS actual structured install targets, flags, relocated ELF publication and empty/nonempty certificate pipelines')
print('main output:', drv['outputs']['out']['path'])
if a.elf:
    assert a.elf.is_file() and not a.elf.is_symlink(), 'main ELF must be a real file'
    header = subprocess.check_output(['readelf', '-h', a.elf], text=True)
    assert 'Advanced Micro Devices X86-64' in header
    assert '.BTF' in subprocess.check_output(['readelf', '-S', a.elf], text=True)
    print('PASS realized main-output ELF64 x86_64 and .BTF')
else:
    print('NOT RUN: realized main-output ELF; requires kernel build on Actions')
