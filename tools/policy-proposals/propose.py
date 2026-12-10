#!/usr/bin/env python3
"""On-demand policy-only fork PR. No merge, approval, shell, hooks or agent keys."""
import argparse
import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lib'))
from fireactions_policy import compile_policy
from fireactions_evidence.host import strict, canonical

MAX_BYTES = 1024 * 1024
MAX_CANDIDATES = 2000


class ProposalError(ValueError):
    pass


def bounded_file(path, limit=MAX_BYTES):
    with open(path, 'rb') as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ProposalError('input bound')
    return data


class GitHub:
    """Actual gh interface; absolute host executable, no shell/interpolated command.

    gh authentication is host-only, distinct from evidence/provider credentials.
    stdout/stderr go to bounded temporary files, not public logs. No API redirects
    or artifact-supplied hosts/endpoints. No live calls are made by fixture tests.
    """
    def __init__(self, executable):
        if not Path(executable).is_absolute():
            raise ProposalError('absolute host gh executable required')
        self.executable = executable

    def api(self, method, endpoint, payload=None):
        if method not in ('GET', 'POST', 'PUT') or not endpoint.startswith('repos/'):
            raise ProposalError('API operation denied')
        import resource
        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_BYTES + 1,) * 2)
            resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        env = {k: v for k, v in os.environ.items() if k in ('PATH', 'HOME', 'XDG_CONFIG_HOME', 'GH_CONFIG_DIR', 'GH_TOKEN', 'GITHUB_TOKEN', 'SSL_CERT_FILE', 'SSL_CERT_DIR')}
        env.update(GH_HOST='github.com', GH_PROMPT_DISABLED='1', GIT_TERMINAL_PROMPT='0', NO_COLOR='1')
        args = [self.executable, 'api', '--hostname', 'github.com', '--method', method,
                '-H', 'Accept: application/vnd.github+json', endpoint]
        data = None
        if payload is not None:
            data = canonical(payload)
            if len(data) > MAX_BYTES:
                raise ProposalError('API input bound')
            args += ['--input', '-']
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            child = subprocess.Popen(args, stdin=subprocess.PIPE if data else subprocess.DEVNULL,
                                     stdout=output, stderr=errors, env=env,
                                     start_new_session=True, preexec_fn=limits)
            try:
                child.communicate(data, timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
                raise ProposalError('GitHub deadline') from None
            if child.returncode:
                raise ProposalError('GitHub API denied; details withheld')
            output.seek(0)
            raw = output.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ProposalError('API response bound')
        return strict(raw)


def config(raw):
    obj = strict(raw)
    if type(obj) is not dict or set(obj) != {'upstream', 'fork', 'base', 'path', 'allowed_pools', 'allowed_profiles'}:
        raise ProposalError('fixed operator config schema')
    for name in ('upstream', 'fork'):
        if not isinstance(obj[name], str) or not re.fullmatch('[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}', obj[name]):
            raise ProposalError('repository authority')
    if obj['upstream'].lower() == obj['fork'].lower():
        raise ProposalError('fork must be separate')
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,100}', obj['base']):
        raise ProposalError('fixed base branch')
    if not re.fullmatch('[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\\.json', obj['path']):
        raise ProposalError('fixed JSON policy path')
    return obj


def sha(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{40}', value):
        raise ProposalError('Git SHA required')
    return value


def evidence(raw):
    """Read-only canonical host report or explicitly sanitized local fixture.

    Never follow evidence URLs, infer names from IP/PTR, or treat guest events as
    requirements. The operator supplies explicit candidate names independently.
    """
    obj = strict(raw)
    if type(obj) is not dict or set(obj) != {'manifest', 'host_events', 'guest_members', 'coverage'}:
        raise ProposalError('canonical evidence report required')
    manifest = obj['manifest']
    if type(manifest) is not dict or manifest.get('source') not in ('trusted-host-controller', 'sanitized-local-fixture'):
        raise ProposalError('evidence provenance required')
    generation = manifest.get('generation')
    if not isinstance(generation, str) or not re.fullmatch('[0-9a-f]{32}', generation):
        raise ProposalError('opaque generation required')
    events = obj['host_events']
    if type(events) is not list or len(events) > MAX_CANDIDATES or type(obj['guest_members']) is not dict or type(obj['coverage']) is not dict:
        raise ProposalError('evidence bounds/schema')
    counts = {'host_requested': 0, 'host_denied': 0, 'host_allowed': 0,
              'guest_members': len(obj['guest_members']), 'host_dropped': 0,
              'disagreements': 0, 'guest_only': 0}
    requested = {}
    for event in events:
        if type(event) is not dict:
            raise ProposalError('event schema')
        host = event.get('requested_host')
        if event.get('source') == 'proxy' and host is not None:
            # Compiler validates explicit proposals; malformed observations do
            # not become candidates. No raw event fields enter the public body.
            if not isinstance(host, str) or not re.fullmatch('[a-z0-9.-]{1,253}', host):
                continue
            counts['host_requested'] += 1
            verdict = event.get('verdict')
            if verdict in ('allowed', 'denied'):
                counts['host_' + verdict] += 1
            requested.setdefault(host, set()).add(verdict)
    dropped = obj['coverage'].get('host_dropped', 0)
    if type(dropped) is not int or not 0 <= dropped <= 2**63-1:
        raise ProposalError('coverage count')
    counts['host_dropped'] = dropped
    loss_unknown = obj['coverage'].get('host_loss_unknown', False)
    if type(loss_unknown) is not bool:
        raise ProposalError('coverage loss status')
    # Guest observations are advisory; parse only canonical JSON-lines logs.
    # Unsupported formats preserve missingness rather than generating hostnames.
    logs = obj['guest_members'].get('logs.jsonl', '')
    if not isinstance(logs, str) or len(logs.encode()) > 1024 * 1024:
        raise ProposalError('guest log bound')
    capture = None
    for index, line in enumerate(logs.splitlines()):
        if index >= MAX_CANDIDATES or len(line.encode()) > 65536:
            raise ProposalError('guest candidate bound')
        item = strict(line)
        if type(item) is not dict:
            raise ProposalError('guest advisory record')
        if 'capture_coverage' in item:
            if capture is not None:
                raise ProposalError('duplicate capture coverage')
            capture = capture_summary(item['capture_coverage'])
        host = item.get('requested_host')
        if isinstance(host, str):
            if host not in requested:
                counts['guest_only'] += 1
            elif item.get('verdict') not in requested[host]:
                counts['disagreements'] += 1
    return {'opaque_id': hashlib.sha256(generation.encode()).hexdigest()[:24],
            'counts': counts, 'host_empty': not events,
            'host_loss_unknown': loss_unknown, 'host_incomplete': bool(dropped or loss_unknown),
            'guest_missing': capture is None or capture['accepted'] + capture['firewall'] == 0,
            'capture': capture or capture_summary(None), 'success': 'unknown',
            'source': manifest['source']}


def capture_summary(value):
    # Finite schema only; no guest-controlled coverage strings in a public PR.
    names = ('candidates', 'accepted', 'unsupported', 'empty', 'traces', 'metrics', 'logs',
             'firewall', 'dropped', 'rejected', 'incomplete')
    if value is None:
        return dict.fromkeys(names, 0) | {'status': 'missing', 'audit_json': 'unknown',
                                       'receiver_status': 'missing', 'success': 'unknown'}
    if type(value) is not dict:
        raise ProposalError('capture coverage schema')
    result = {}
    for name in names:
        count = value.get(name, 0)
        if type(count) is not int or not 0 <= count <= 2**31-1:
            raise ProposalError('capture coverage count')
        result[name] = count
    if result['accepted'] != sum(result[name] for name in ('traces', 'metrics', 'logs')) or result['accepted'] + result['unsupported'] + result['empty'] > result['candidates']:
        raise ProposalError('inconsistent capture counts')
    result['audit_json'] = value.get('audit_json', 'unknown')
    result['receiver_status'] = value.get('receiver_status', 'missing')
    if result['audit_json'] not in ('omitted-not-collected', 'unknown') or result['receiver_status'] not in ('missing', 'recorded', 'no-errors-recorded'):
        raise ProposalError('capture coverage status')
    result['status'] = 'reported'
    result['success'] = 'unknown'
    return result


def propose(baseline, base_sha, cfg, profile, hosts, subtree=()):
    """Addition-only structured diff, validated by the trusted T05 compiler.

    Ports/methods are not policy fields: always CONNECT TCP/443. Subtree explicit
    per host, compiler's host-owned suffix ceiling still applies, apex excluded.
    """
    sha(base_sha)
    compile_policy(baseline, base_sha, cfg['allowed_pools'], cfg['allowed_profiles'])
    if not 1 <= len(hosts) <= 20 or len(hosts) != len(set(hosts)) or not set(subtree) <= set(hosts):
        raise ProposalError('explicit candidate bound')
    obj = strict(baseline)
    if profile not in obj['profiles']:
        raise ProposalError('unknown profile')
    result = deepcopy(obj)
    changes = []
    for host in sorted(hosts):
        rule = {'host': host, 'match': 'subdomains-only' if host in subtree else 'exact'}
        if rule in result['profiles'][profile]['allow']:
            raise ProposalError('no-op candidate')
        result['profiles'][profile]['allow'].append(rule)
        changes.append({'profile': profile, **rule, 'port': 443})
    raw = canonical(result)
    compile_policy(raw, base_sha, cfg['allowed_pools'], cfg['allowed_profiles'])
    # The result is built solely from baseline plus explicit rules. Neither
    # evidence nor fork content may change mappings/denies/other profiles.
    return raw, changes


def protected_base(api, cfg):
    repo = cfg['upstream']
    ref = api.api('GET', f'repos/{repo}/git/ref/heads/{cfg["base"]}')
    return sha(ref['object']['sha'])


def baseline_at(api, cfg, base):
    value = api.api('GET', f'repos/{cfg["upstream"]}/contents/{cfg["path"]}?ref={base}')
    if value.get('type') != 'file' or value.get('encoding') != 'base64' or value.get('size', MAX_BYTES) > 65536:
        raise ProposalError('baseline blob bound/type')
    raw = base64.b64decode(value['content'].replace('\n', ''), validate=True)
    if len(raw) > 65536:
        raise ProposalError('baseline size')
    blob = sha(value['sha'])
    if hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() != blob:
        raise ProposalError('baseline hash mismatch')
    return raw, blob


def network(api, cfg):
    upstream = api.api('GET', f'repos/{cfg["upstream"]}')
    fork = api.api('GET', f'repos/{cfg["fork"]}')
    for value, expected in ((upstream, cfg['upstream']), (fork, cfg['fork'])):
        if value.get('full_name', '').lower() != expected.lower() or type(value.get('id')) is not int:
            raise ProposalError('repository identity mismatch')
    root = upstream.get('source', {}).get('id', upstream['id'])
    if (fork.get('fork') is not True or fork.get('source', {}).get('id') != root or
        fork.get('parent', {}).get('id') is None or fork.get('archived') or upstream.get('archived')):
        raise ProposalError('actual GitHub fork network required')
    if type(upstream.get('private')) is not bool or type(fork.get('private')) is not bool:
        raise ProposalError('repository visibility unknown')
    if upstream['private'] and not fork['private']:
        raise ProposalError('private upstream cannot publish to public fork')
    return upstream, fork


def run(api, cfg, report, profile, hosts, subtree=(), *, submit=False, public_policy=False):
    # Even importable API callers cannot inject arbitrary report strings into a
    # public PR body. Reconstruct the finite, sanitized provenance schema here.
    if type(report) is not dict or not re.fullmatch('[0-9a-f]{24}', str(report.get('opaque_id', ''))):
        raise ProposalError('sanitized provenance required')
    names = ('host_requested', 'host_denied', 'host_allowed', 'guest_members',
             'host_dropped', 'disagreements', 'guest_only')
    counts = report.get('counts', {})
    if any(type(counts.get(name)) is not int or not 0 <= counts[name] <= 2**63-1 for name in names):
        raise ProposalError('bounded provenance counts required')
    if report.get('source') not in ('trusted-host-controller', 'sanitized-local-fixture') or any(type(report.get(name)) is not bool for name in ('host_empty', 'guest_missing')):
        raise ProposalError('provenance schema')
    loss_unknown = report.get('host_loss_unknown', True)
    if type(loss_unknown) is not bool:
        raise ProposalError('bounded host loss provenance required')
    capture = report.get('capture')
    capture = capture_summary(None if capture is None or capture.get('status') == 'missing' else capture)
    report = {'opaque_id': report['opaque_id'], 'counts': {name: counts[name] for name in names},
              'capture': capture, 'host_loss_unknown': loss_unknown,
              'host_incomplete': bool(counts['host_dropped'] or loss_unknown),
              'source': report['source'], 'host_empty': report['host_empty'],
              'guest_missing': capture['status'] == 'missing' or capture['accepted'] + capture['firewall'] == 0, 'success': 'unknown'}
    upstream, fork = network(api, cfg)
    # Retry refresh/revalidation on base advance at most twice, before any writes.
    for _ in range(3):
        base = protected_base(api, cfg)
        raw, blob = baseline_at(api, cfg, base)
        proposed, changes = propose(raw, base, cfg, profile, hosts, subtree)
        if protected_base(api, cfg) == base:
            break
    else:
        raise ProposalError('upstream unstable; retry on demand')
    summary = {'base_sha': base, 'changes': changes, 'provenance': report,
               'limits': 'Guest evidence advisory; missing capture/success unknown. User review/merge only.'}
    if not submit:
        return {'dry_run': True, **summary}
    if (not upstream['private'] or not fork['private']) and not public_policy:
        raise ProposalError('explicit publishable policy host/port diff required')
    # Permissions are a T18 deployment gate. These checks detect obvious broad
    # upstream grants, but cannot prove token scopes, branch rules or no bypass.
    permissions = upstream.get('permissions', {})
    if any(permissions.get(key) is not False for key in ('admin', 'maintain', 'push')):
        raise ProposalError('upstream permissions unknown or write/bypass-capable identity refused')
    if fork.get('permissions', {}).get('push') is not True:
        raise ProposalError('fork contents write permission required')
    branch = 'proposal/' + uuid.uuid4().hex
    api.api('POST', f'repos/{cfg["fork"]}/git/refs', {'ref': 'refs/heads/' + branch, 'sha': base})
    update = api.api('PUT', f'repos/{cfg["fork"]}/contents/{cfg["path"]}',
                     {'message': 'Propose bounded policy additions', 'content': base64.b64encode(proposed).decode(),
                      'sha': blob, 'branch': branch})
    commit = sha(update['commit']['sha'])
    # Read back the exact new commit and ensure only the fixed policy file changed.
    compare = api.api('GET', f'repos/{cfg["fork"]}/compare/{base}...{commit}')
    files = compare.get('files', [])
    if (compare.get('total_commits') != 1 or len(files) != 1 or files[0].get('filename') != cfg['path'] or
        files[0].get('status') != 'modified'):
        raise ProposalError('fork diff outside proposal contract; no PR opened')
    check_cfg = dict(cfg, upstream=cfg['fork'])
    recovered, _ = baseline_at(api, check_cfg, commit)
    if recovered != proposed:
        raise ProposalError('fork readback mismatch; no PR opened')
    # Never open a PR against a newly advanced, unvalidated protected baseline.
    if protected_base(api, cfg) != base:
        raise ProposalError('base advanced; orphan proposal branch, rerun to refresh/revalidate')
    # Only explicitly selected policy names + counts and hashed opaque IDs. No
    # arbitrary log/coverage strings, private URLs, process or credentials.
    body = 'Policy-only proposal; user GitHub review and merge are the only approval.\n\n```json\n' + canonical(summary).decode() + '\n```\n'
    head = cfg['fork'].split('/')[0] + ':' + branch
    result = api.api('POST', f'repos/{cfg["upstream"]}/pulls',
                     {'title': 'Propose bounded network policy additions', 'head': head,
                      'base': cfg['base'], 'body': body, 'maintainer_can_modify': False})
    number = result.get('number')
    if type(number) is not int or number <= 0:
        raise ProposalError('PR result unknown; inspect manually, do not auto-retry')
    # Construct fixed-authority URL, never trust a response URL as authority.
    return {'pr': f'https://github.com/{cfg["upstream"]}/pull/{number}', 'base_sha': base, 'commit': commit}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, help='trusted host operator JSON, never an artifact')
    parser.add_argument('--evidence', required=True, help='sanitized read-only canonical report JSON')
    parser.add_argument('--gh', required=True, help='absolute host-packaged gh executable')
    parser.add_argument('--profile', required=True)
    parser.add_argument('--host', action='append', required=True)
    parser.add_argument('--subtree', action='append', default=[], help='explicit subdomains-only expansion, apex excluded')
    parser.add_argument('--submit', action='store_true', help='open proposal; never approves or merges')
    parser.add_argument('--public-policy', action='store_true', help='explicitly declare selected policy diff publishable')
    args = parser.parse_args()
    try:
        result = run(GitHub(args.gh), config(bounded_file(args.config, 65536)),
                     evidence(bounded_file(args.evidence)), args.profile, args.host, args.subtree,
                     submit=args.submit, public_policy=args.public_policy)
        print(canonical(result).decode())
    except Exception:
        print('Proposal not completed; details withheld. Inspect private host diagnostics/state before retry.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
