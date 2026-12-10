#!/usr/bin/env python3
"""Merge strict external non-secret authority config with immutable package paths."""
import json
import os
import pathlib
import stat
import sys
import tempfile


def main(source, paths, destination):
    p = pathlib.Path(source)
    for parent in (p.parent, *p.parent.parents):
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('unprotected config ancestry')
    st = p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 65536:
        raise ValueError('root0600 input required')
    def pairs(items):
        obj = {}
        for key, value in items:
            if key in obj: raise ValueError('duplicate key')
            obj[key] = value
        return obj
    c = json.loads(p.read_bytes(), object_pairs_hook=pairs)
    if type(c) is not dict or set(c) != {'authority','pools','network','resolver'}:
        raise ValueError('deployment fields: authority,pools,network,resolver only')
    c.update(json.loads(pathlib.Path(paths).read_bytes()))
    dest = pathlib.Path(destination)
    fd, tmp = tempfile.mkstemp(dir=dest.parent)
    try:
        with os.fdopen(fd,'w') as out:
            os.fchmod(out.fileno(),0o600)
            json.dump(c,out); out.flush(); os.fsync(out.fileno())
        os.replace(tmp,dest)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


if __name__=='__main__': main(*sys.argv[1:])
