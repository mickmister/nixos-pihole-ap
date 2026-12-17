"""Host-only bounded S3-compatible AWS CLI v2 Store.

No provider access during build/tests. Conditional-create API support is required;
this is NOT a claim of IAM, Object Lock, versioning or future durability.
"""
import hashlib
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import tempfile
import urllib.parse

from .host import EvidenceError, canonical, strict

MAX_REPORT = 16 * 1024**2
MAX_RECEIPT = 4096


class ProviderError(EvidenceError):
    """Fixed diagnostic only; never propagate CLI/provider output or credentials."""


def config(path):
    """Protected host config, not guest input; credential contents never inspected."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > 8192:
            raise ProviderError('invalid private provider configuration')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            result = strict(stream.read(8193))
    finally:
        os.close(fd)
    return result


class S3Store:
    """One trusted generation, two fixed report keys, finite operation/byte budget.

    Caller supplies host config and trusted generation from local registry/export
    authorization, never a guest request. Reader creates read_only=True with a
    SEPARATE externally provisioned read-only identity (T17 policy audit).
    """
    def __init__(self, options, generation, *, read_only=False):
        try:
            if type(options) is not dict or set(options) != {'aws', 'endpoint', 'bucket', 'prefix', 'credentials_file', 'timeout'}:
                raise ValueError()
            if not re.fullmatch('[0-9a-f]{32}', generation):
                raise ValueError()
            if type(read_only) is not bool or type(options['timeout']) not in (float, int) or not 1 <= options['timeout'] <= 15:
                raise ValueError()
            for name in ('aws', 'credentials_file'):
                if type(options[name]) is not str or not Path(options[name]).is_absolute():
                    raise ValueError()
            executable = Path(options['aws'])
            if not executable.is_file() or not os.access(executable, os.X_OK):
                raise ValueError()
            # Stat metadata only, never discover/read credentials. An external
            # runtime file must be accessible solely to the invoking host UID.
            credential = os.stat(options['credentials_file'], follow_symlinks=False)
            if not stat.S_ISREG(credential.st_mode) or credential.st_uid != os.geteuid() or credential.st_mode & 0o077:
                raise ValueError()
            endpoint = urllib.parse.urlsplit(options['endpoint'])
            if (endpoint.scheme != 'https' or not endpoint.hostname or endpoint.username or endpoint.password or
                    endpoint.path not in ('', '/') or endpoint.query or endpoint.fragment):
                raise ValueError()
            if not re.fullmatch('[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]', options['bucket']):
                raise ValueError()
            if not re.fullmatch('[A-Za-z0-9_-]{1,64}(?:/[A-Za-z0-9_-]{1,64}){0,3}', options['prefix']):
                raise ValueError()
        except Exception:
            raise ProviderError('invalid host provider configuration') from None
        self.options = dict(options)
        self.generation = generation
        self.read_only = read_only
        self.prefix = f'host-reports/{generation}/'
        self.allowed = {self.prefix + 'report.json': MAX_REPORT, self.prefix + 'receipt.json': MAX_RECEIPT}
        self.operations = 0
        self.uploaded = 0
        # Explicit allowlist: no ambient AWS, proxy, endpoint, profile, config,
        # web-identity or container credential environment can affect this call.
        self.environment = {'AWS_SHARED_CREDENTIALS_FILE': options['credentials_file'],
                            'AWS_CONFIG_FILE': '/dev/null', 'AWS_DEFAULT_REGION': 'us-east-1',
                            'AWS_EC2_METADATA_DISABLED': 'true', 'AWS_MAX_ATTEMPTS': '1',
                            'AWS_PAGER': '', 'AWS_CLI_AUTO_PROMPT': 'off', 'LC_ALL': 'C',
                            'PATH': '/nonexistent'}

    def _key(self, key, limit):
        if type(key) is not str or key not in self.allowed or type(limit) is not int or not 0 < limit <= self.allowed[key]:
            raise ProviderError('provider scope or quota denied')
        return self.options['prefix'] + '/' + key

    def _run(self, command, *, file_limit=MAX_REPORT):
        self.operations += 1
        if self.operations > 10:
            raise ProviderError('provider operation quota denied')
        def bounds():
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
            resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with tempfile.TemporaryFile() as output:
            process = None
            try:
                process = subprocess.Popen([self.options['aws'], '--no-cli-pager', '--no-cli-auto-prompt',
                    '--endpoint-url', self.options['endpoint'], '--cli-connect-timeout', '3',
                    '--cli-read-timeout', '3', '--output', 'json', 's3api', *command],
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                    env=self.environment, start_new_session=True, preexec_fn=bounds)
                process.wait(timeout=self.options['timeout'])
                if process.returncode != 0 or os.fstat(output.fileno()).st_size > 65536:
                    raise ValueError()
                output.seek(0)
                return strict(output.read(65537))
            except BaseException:
                raise ProviderError('provider operation incomplete; durability unknown') from None
            finally:
                if process is not None:
                    # Kill even after leader exit, so a misbehaving CLI cannot
                    # leave descendants operating beyond the wall deadline.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()

    def put(self, key, data):
        if self.read_only or type(data) is not bytes:
            raise ProviderError('provider write denied')
        full = self._key(key, len(data))
        if self.uploaded + len(data) > MAX_REPORT + MAX_RECEIPT:
            raise ProviderError('provider upload quota denied')
        self.uploaded += len(data)
        with tempfile.TemporaryDirectory(prefix='fireactions-s3-') as temporary:
            body = Path(temporary) / 'body'
            fd = os.open(body, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
            self._run(['put-object', '--bucket', self.options['bucket'], '--key', full,
                       '--body', str(body), '--content-length', str(len(data)), '--if-none-match', '*'], file_limit=65536)

    def get(self, key, limit):
        full = self._key(key, limit)
        head = self._run(['head-object', '--bucket', self.options['bucket'], '--key', full], file_limit=65536)
        if type(head) is not dict or type(head.get('ContentLength')) is not int or not 0 < head['ContentLength'] <= limit:
            raise ProviderError('provider read size unknown or out of bounds')
        size = head['ContentLength']
        with tempfile.TemporaryDirectory(prefix='fireactions-s3-') as temporary:
            target = Path(temporary) / 'readback'
            result = self._run(['get-object', '--bucket', self.options['bucket'], '--key', full,
                               '--range', f'bytes=0-{size-1}', str(target)], file_limit=max(limit, 65536))
            if type(result) is not dict or result.get('ContentLength') != size:
                raise ProviderError('provider read incomplete')
            try:
                fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as stream:
                    info = os.fstat(stream.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_size != size:
                        raise ProviderError('provider read incomplete')
                    data = stream.read(size + 1)
            except OSError:
                raise ProviderError('provider read incomplete') from None
            if len(data) != size:
                raise ProviderError('provider read incomplete')
            return data


def export_report(store, report):
    """Report must be host-authorized snapshot under offline spool ownership."""
    if report.get('manifest', {}).get('generation') != store.generation:
        raise ProviderError('report generation mismatch')
    data = canonical(report)
    if not 0 < len(data) <= MAX_REPORT:
        raise ProviderError('report export quota denied')
    key = store.prefix + 'report.json'
    store.put(key, data)
    if store.get(key, len(data)) != data:
        raise ProviderError('report readback mismatch; durability unknown')
    receipt = canonical({'v': 1, 'generation': store.generation, 'bytes': len(data),
                         'sha256': hashlib.sha256(data).hexdigest(), 'classification': 'private-host-report',
                         'provider_retention': 'unverified', 'success': 'unknown'})
    key = store.prefix + 'receipt.json'
    store.put(key, receipt)
    if store.get(key, len(receipt)) != receipt:
        raise ProviderError('receipt readback mismatch; durability unknown')
    return {'status': 'verified-readback', 'durability': 'unknown', 'provider_retention': 'unverified',
            'generation': store.generation}


def _private_json(data):
    try:
        return strict(data)
    except Exception:
        raise ProviderError('invalid private provider bytes; details withheld') from None


def retrieve_report(store):
    """Read-only fixed scope with receipt fidelity; no list/key/URL interface."""
    if not store.read_only:
        raise ProviderError('separate read-only report configuration required')
    receipt = _private_json(store.get(store.prefix + 'receipt.json', MAX_RECEIPT))
    if (type(receipt) is not dict or set(receipt) != {'v', 'generation', 'bytes', 'sha256', 'classification', 'provider_retention', 'success'} or
        type(receipt['v']) is not int or receipt['v'] != 1 or receipt['generation'] != store.generation or
        type(receipt['bytes']) is not int or not 0 < receipt['bytes'] <= MAX_REPORT or
        type(receipt['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', receipt['sha256']) or
        receipt['classification'] != 'private-host-report' or receipt['provider_retention'] != 'unverified' or receipt['success'] != 'unknown'):
        raise ProviderError('invalid private report receipt')
    data = store.get(store.prefix + 'report.json', receipt['bytes'])
    if len(data) != receipt['bytes'] or hashlib.sha256(data).hexdigest() != receipt['sha256']:
        raise ProviderError('private report fidelity failure')
    report = _private_json(data)
    if (type(report) is not dict or type(report.get('manifest')) is not dict or
            report['manifest'].get('generation') != store.generation or canonical(report) != data):
        raise ProviderError('private report generation or canonicalization mismatch')
    return report
