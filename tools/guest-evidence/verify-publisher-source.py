#!/usr/bin/env python3
"""Offline hash check; optional exact pinned Git base -> patch reconstruction.

Usage: python3 tools/guest-evidence/verify-publisher-source.py [UPSTREAM_GIT_DIR]
No network, publication, or source checkout mutation.
"""
import hashlib,json,pathlib,subprocess,sys,tempfile
root=pathlib.Path(__file__).resolve().parents[2]/'tests/fixtures/reviewed-publisher'
m=json.loads((root/'source.json').read_text())
def digest(data):return hashlib.sha256(data).hexdigest()
for name,meta in m['files'].items():
 assert digest((root/name).read_bytes())==meta['sha256'],name
assert digest((root/'reviewed.patch').read_bytes())==m['patch_sha256']
if len(sys.argv)>1:
 upstream=str(pathlib.Path(sys.argv[1]).resolve())
 with tempfile.TemporaryDirectory() as tmp:
  target=pathlib.Path(tmp)
  subprocess.run(['git','init','-q',tmp],check=True)
  for name,meta in m['files'].items():
   data=subprocess.check_output(['git','-C',upstream,'show',m['base_commit']+':'+name]) if meta['base_present'] else b''
   assert digest(data)==meta['base_sha256'],name
   if meta['base_present']:
    path=target/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
  subprocess.run(['git','-C',tmp,'apply',str(root/'reviewed.patch')],check=True)
  for name,meta in m['files'].items():assert digest((target/name).read_bytes())==meta['sha256'],name
print('PASS reviewed publisher hashes'+(' and pinned-base patch reconstruction' if len(sys.argv)>1 else ''))
