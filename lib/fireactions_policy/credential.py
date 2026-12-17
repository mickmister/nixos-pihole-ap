"""Root-only runtime Git credential helper; never an authority supplied by policy.

Git invokes this packaged helper directly. Only a credential `get` for the exact
trusted HTTPS repository can return bytes, on the private Git/helper pipe.
"""
import json
import os
from pathlib import Path
import stat
import sys


class CredentialError(ValueError):
    pass


def load(path, repository):
    try:
        p = Path(path)
        if not p.is_absolute() or str(p) != path or str(p).startswith('/nix/store/'):
            raise CredentialError()
        for parent in (p.parent, *p.parent.parents):
            st = parent.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise CredentialError()
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            st = os.fstat(source.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != 0
                    or stat.S_IMODE(st.st_mode) != 0o600):
                raise CredentialError()
            raw = source.read(8193)
        if len(raw) > 8192:
            raise CredentialError()
        def pairs(items):
            result = {}
            for k, v in items:
                if k in result:
                    raise CredentialError()
                result[k] = v
            return result
        value = json.loads(raw, object_pairs_hook=pairs)
        if type(value) is not dict or set(value) != {'repository', 'username', 'password'} or value['repository'] != repository:
            raise CredentialError()
        for key in ('username', 'password'):
            text = value[key]
            if type(text) is not str or not 1 <= len(text) <= 4096 or any(ord(c) < 33 or ord(c) > 126 for c in text):
                raise CredentialError()
        return value
    except (OSError, ValueError, TypeError) as exc:
        raise CredentialError('protected policy credential unavailable') from None


def respond(operation, raw, path, repository):
    # Git may call store/erase after authentication. Never persist or echo those
    # inputs, and never offer an external helper/cache capability.
    if operation in ('store', 'erase'):
        return ''
    if operation != 'get' or len(raw) > 8192:
        raise CredentialError('credential operation denied')
    fields = {}
    for line in raw.splitlines():
        if not line:
            break
        key, sep, value = line.partition('=')
        if not sep or key in fields or key not in ('protocol', 'host', 'path', 'username'):
            raise CredentialError('credential origin denied')
        fields[key] = value
    from urllib.parse import urlsplit
    origin = urlsplit(repository)
    if (origin.scheme != 'https' or origin.username or origin.password or origin.query or origin.fragment
            or fields.get('protocol') != 'https' or fields.get('host') != origin.netloc
            or fields.get('path') != origin.path.lstrip('/')):
        raise CredentialError('credential origin denied')
    value = load(path, repository)
    if 'username' in fields and fields['username'] != value['username']:
        raise CredentialError('credential username denied')
    return 'username=' + value['username'] + '\npassword=' + value['password'] + '\n\n'


def main():
    try:
        if len(sys.argv) != 2:
            raise CredentialError()
        result = respond(sys.argv[1], sys.stdin.read(8193),
                         os.environ.get('FA_POLICY_CREDENTIAL_FILE', ''),
                         os.environ.get('FA_POLICY_REPOSITORY', ''))
        sys.stdout.write(result)
    except (CredentialError, UnicodeError):
        # No supplied path, credential, Git stderr or origin in diagnostics.
        print('protected policy credential denied', file=sys.stderr)
        raise SystemExit(1)


if __name__ == '__main__':
    main()
