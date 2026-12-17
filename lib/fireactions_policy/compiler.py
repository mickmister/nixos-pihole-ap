"""Host-owned policy v1. No checkout, policy imports, hooks or executable templates.

Compiled output is immutable proxy *data*. Consumers MUST apply deny-first DNS
and per-connection resolved-address checks (including rebinding), never just ACL
strings. It is not a global proxy reload or an authorization service.
"""
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import signal
import subprocess
import tempfile
import time

MAX_BYTES = 65536
MAX_RULES = 256
MAX_PROFILES = 32
MAX_DEPTH = 8
# Minimal runner control-plane baseline; changing it changes every effective hash.
BASELINE = (("github.com", "exact"), ("api.github.com", "exact"),
            ("actions.githubusercontent.com", "subdomains-only"))
NAME = re.compile(r"[a-z][a-z0-9-]{0,31}\Z", re.ASCII)
# This deliberately narrower-than-PSL grammar disallows suffix wildcard grants.
# subdomains-only is accepted only beneath these host-owned registrable suffixes.
WILDCARD_SUFFIXES = frozenset({"github.com", "githubusercontent.com", "example.com", "example.org", "example.net"})
# Include special-use public-looking ranges as well as RFC1918/link-local/etc.
NONPUBLIC = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4"))


class PolicyError(ValueError):
    pass


def public_address(value):
    """IPv4-only hard ceiling; all IPv6 (including mapped IPv4) fails closed."""
    if not isinstance(value, str):
        return False
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.version == 4 and addr.is_global and not any(addr in n for n in NONPUBLIC)


def _domain(value):
    if not isinstance(value, str) or not 1 < len(value) <= 253 or not value.isascii() or value != value.lower():
        raise PolicyError("noncanonical domain")
    labels = value.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        raise PolicyError("domain required, not an IP literal")
    for label in labels:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
            raise PolicyError("invalid DNS label")
        if label.startswith("xn--"):
            try:
                if label.encode("ascii").decode("idna").encode("idna").decode("ascii") != label:
                    raise ValueError()
            except (UnicodeError, ValueError):
                raise PolicyError("invalid punycode") from None
    return value


def _keys(obj, expected):
    if type(obj) is not dict or set(obj) != set(expected):
        raise PolicyError("wrong object fields")


def _pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise PolicyError("duplicate JSON key")
        result[k] = v
    return result


def _parse(raw):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise PolicyError("policy byte bound")
    # Bound nesting before invoking the JSON parser, respecting quoted escapes.
    depth = 0
    quoted = escaped = False
    for ch in raw:
        if quoted:
            if escaped:
                escaped = False
            elif ch == 92:
                escaped = True
            elif ch == 34:
                quoted = False
        elif ch == 34:
            quoted = True
        elif ch in (91, 123):
            depth += 1
            if depth > MAX_DEPTH:
                raise PolicyError("policy depth bound")
        elif ch in (93, 125):
            depth -= 1
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(PolicyError("invalid number")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise PolicyError("invalid policy JSON") from exc


def _rules(values):
    if type(values) is not list or len(values) > MAX_RULES:
        raise PolicyError("rule count bound")
    result = []
    for rule in values:
        _keys(rule, ("host", "match"))
        host = _domain(rule["host"])
        mode = rule["match"]
        if mode not in ("exact", "subdomains-only"):
            raise PolicyError("invalid match")
        if mode == "subdomains-only" and not any(host == s or host.endswith("." + s) for s in WILDCARD_SUFFIXES):
            raise PolicyError("subdomain suffix not approved by host")
        result.append((host, mode))
    if len(set(result)) != len(result):
        raise PolicyError("duplicate rule")
    return tuple(sorted(result))


def _matches(rule, host):
    return host == rule[0] if rule[1] == "exact" else host.endswith("." + rule[0])


def _overlap(a, b):
    if a[1] == "exact":
        return _matches(b, a[0])
    if b[1] == "exact":
        return _matches(a, b[0])
    return a[0] == b[0] or a[0].endswith("." + b[0]) or b[0].endswith("." + a[0])


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


@dataclass(frozen=True)
class Snapshot:
    sha: str
    # Canonical JSON bytes rather than mutable dicts: safe to retain for A/B runs.
    data: bytes
    digest: str


def compile_policy(raw, sha, allowed_pools, allowed_profiles):
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise PolicyError("commit SHA required")
    obj = _parse(raw)
    _keys(obj, ("version", "pools", "profiles"))
    if type(obj["version"]) is not int or obj["version"] != 1:
        raise PolicyError("unsupported version")
    pools, profiles = obj["pools"], obj["profiles"]
    if type(pools) is not dict or type(profiles) is not dict or not 1 <= len(profiles) <= MAX_PROFILES or not 1 <= len(pools) <= 32:
        raise PolicyError("pool/profile bounds")
    if set(pools) != set(allowed_pools) or not set(profiles) <= set(allowed_profiles):
        raise PolicyError("host pool/profile ceiling")
    for name in list(pools) + list(profiles):
        if not NAME.fullmatch(name):
            raise PolicyError("invalid name")
    for pool, profile in pools.items():
        if not isinstance(profile, str) or profile not in profiles or profile not in allowed_pools[pool]:
            raise PolicyError("invalid pool profile mapping")
    compiled = {}
    total = 0
    for name, profile in profiles.items():
        _keys(profile, ("allow", "deny", "deny_cidrs"))
        allow, deny = _rules(profile["allow"]), _rules(profile["deny"])
        total += len(allow) + len(deny)
        cidrs = profile["deny_cidrs"]
        if type(cidrs) is not list or len(cidrs) > MAX_RULES:
            raise PolicyError("CIDR bound")
        total += len(cidrs)
        networks = []
        for cidr in cidrs:
            try:
                if not isinstance(cidr, str):
                    raise ValueError()
                net = ipaddress.ip_network(cidr, strict=True)
                if str(net) != cidr:
                    raise ValueError()
                networks.append(str(net))
            except ValueError:
                raise PolicyError("noncanonical deny CIDR") from None
        if len(set(networks)) != len(networks) or total > MAX_RULES:
            raise PolicyError("aggregate rule bound")
        if any(_overlap(a, b) for a in BASELINE for b in deny):
            raise PolicyError("deny contradicts required GitHub baseline")
        ipv4_denies = [ipaddress.ip_network(n) for n in networks if ipaddress.ip_network(n).version == 4]
        if any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(ipv4_denies)):
            raise PolicyError("deny-all contradicts required baseline")
        compiled[name] = {"allow": sorted(set(BASELINE + allow)), "deny": deny,
                          "deny_cidrs": sorted(networks)}
    effective = {"version": 1, "source_sha": sha, "pools": pools, "profiles": compiled,
                 "baseline": BASELINE, "method": "CONNECT", "port": 443,
                 "deny_first": True, "address_family": "public-ipv4-only",
                 "nonpublic": [str(n) for n in NONPUBLIC]}
    data = _canonical(effective)
    return Snapshot(sha, data, hashlib.sha256(data).hexdigest())


@dataclass(frozen=True)
class Authority:
    """Trusted host config only; never construct from a guest admission request."""
    repository: str
    ref: str = "refs/heads/approved"
    blob: str = "policies.json"
    local_fixture: bool = False
    credential_file: str | None = None

    def validate(self):
        if not re.fullmatch(r"refs/heads/[A-Za-z0-9][A-Za-z0-9_/-]{0,127}", self.ref) or "//" in self.ref:
            raise PolicyError("fixed branch ref required")
        if not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\.json", self.blob):
            raise PolicyError("fixed JSON blob path required")
        if self.local_fixture:
            if not Path(self.repository).is_absolute():
                raise PolicyError("absolute fixture path required")
        elif not re.fullmatch(r"https://[a-z0-9.-]+/[A-Za-z0-9_/-]+(?:\.git)?", self.repository):
            raise PolicyError("credential-free fixed HTTPS authority required")
        if self.credential_file is not None:
            if (self.local_fixture or type(self.credential_file) is not str
                    or not self.credential_file.startswith('/')
                    or str(Path(self.credential_file)) != self.credential_file
                    or self.credential_file.startswith('/nix/store/')
                    or any(c.isspace() for c in self.credential_file)):
                raise PolicyError("fixed external credential path required")


def fetch_snapshot(authority, allowed_pools, allowed_profiles, *, git_executable, ca_file=None,
                   credential_helper=None):
    """git_executable is an absolute host-packaged executable, NEVER policy/guest data.

    NixOS consumer passes e.g. ${pkgs.git}/bin/git. There is no FHS/PATH fallback.
    Git's package must carry its own helpers/TLS runtime; inherited PATH is unused.
    """
    if (not isinstance(git_executable, str) or not Path(git_executable).is_absolute()
            or str(Path(git_executable)) != git_executable
            or not Path(git_executable).is_file() or not os.access(git_executable, os.X_OK)):
        raise PolicyError("fixed absolute packaged Git executable required")
    authority.validate()
    if ca_file is not None and (not isinstance(ca_file, str) or not Path(ca_file).is_absolute() or not Path(ca_file).is_file()):
        raise PolicyError("fixed packaged CA file required")
    auth_options = []
    if authority.credential_file is not None:
        from .credential import load, CredentialError
        if (type(credential_helper) is not str or not credential_helper.startswith('/')
                or str(Path(credential_helper)) != credential_helper
                or not re.fullmatch(r'/[A-Za-z0-9_./+-]+', credential_helper)
                or not os.access(credential_helper, os.X_OK)):
            raise PolicyError('fixed packaged credential helper required')
        try:
            load(authority.credential_file, authority.repository)
        except CredentialError:
            raise PolicyError('protected policy credential unavailable') from None
        auth_options = ['-c', 'credential.helper=' + credential_helper]
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="fa-policy-") as directory:
        env = {"PATH": str(Path(git_executable).parent), "HOME": directory, "XDG_CONFIG_HOME": directory,
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
               "GIT_ALLOW_PROTOCOL": "file" if authority.local_fixture else "https",
               "GIT_LFS_SKIP_SMUDGE": "1", "LC_ALL": "C"}
        if ca_file is not None:
            env['GIT_SSL_CAINFO'] = ca_file
        if auth_options:
            env['FA_POLICY_CREDENTIAL_FILE'] = authority.credential_file
            env['FA_POLICY_REPOSITORY'] = authority.repository
        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
            resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        def git(*args, bound=MAX_BYTES):
            remaining = 10 - (time.monotonic() - started)
            if remaining <= 0:
                raise PolicyError("fetch deadline")
            with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
                try:
                    proc = subprocess.Popen([git_executable, "-c", "core.hooksPath=/dev/null",
                        "-c", "protocol.ext.allow=never", "-c", "http.followRedirects=false",
                        "-c", "credential.helper=", "-c", "credential.useHttpPath=true",
                        "-c", "http.sslVerify=true", *auth_options,
                        "-c", "fetch.unpackLimit=1", "-c", "transfer.unpackLimit=1",
                        "-c", "http.lowSpeedLimit=1024", "-c", "http.lowSpeedTime=5",
                        *args], cwd=directory, env=env, stdin=subprocess.DEVNULL,
                        stdout=output, stderr=errors, preexec_fn=limits, start_new_session=True)
                    try:
                        proc.wait(timeout=remaining)
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait()
                        raise
                    if proc.returncode:
                        raise PolicyError("Git fetch/read failed")
                    output.seek(0)
                    data = output.read(bound + 1)
                    if len(data) > bound:
                        raise PolicyError("Git output bound")
                    return data
                except (subprocess.TimeoutExpired, OSError) as exc:
                    raise PolicyError("Git fetch unavailable") from exc
        git("init", "--bare", ".")
        git("fetch", "--depth=1", "--no-tags", "--no-recurse-submodules", "--",
            authority.repository, authority.ref)
        sha = git("rev-parse", "--verify", "FETCH_HEAD^{commit}", bound=41).decode("ascii").strip()
        # All reads, including pool mapping and profiles, are from this ONE commit.
        size = git("cat-file", "-s", sha + ":" + authority.blob, bound=20)
        if not size.strip().isdigit() or int(size) > MAX_BYTES:
            raise PolicyError("blob size bound")
        raw = git("cat-file", "blob", sha + ":" + authority.blob)
        return compile_policy(raw, sha, allowed_pools, allowed_profiles)
