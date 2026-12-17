import copy
import json
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
from fireactions_policy import Authority, PolicyError, compile_policy, fetch_snapshot, public_address

GIT = shutil.which("git")  # explicit test host runtime
POOLS = {"development": ["development"]}
PROFILES = {"development"}
POLICY = {"version": 1, "pools": {"development": "development"}, "profiles": {
    "development": {"allow": [{"host": "example.com", "match": "exact"}], "deny": [], "deny_cidrs": []}}}


def compile(obj):
    return compile_policy(json.dumps(obj).encode(), "a" * 40, POOLS, PROFILES)


class PolicyTests(unittest.TestCase):
    def test_determinism_baseline_and_immutable_data(self):
        a = compile(POLICY)
        b = compile_policy(json.dumps(POLICY, sort_keys=True).encode(), "a" * 40, POOLS, PROFILES)
        self.assertEqual(a, b)
        result = json.loads(a.data)
        self.assertTrue(result["deny_first"])
        self.assertEqual(result["port"], 443)
        self.assertIn(["api.github.com", "exact"], result["profiles"]["development"]["allow"])
        with self.assertRaises(Exception):
            a.data = b"changed"
        changed = copy.deepcopy(POLICY)
        changed["profiles"]["development"]["allow"][0]["host"] = "example.org"
        self.assertNotEqual(a.digest, compile(changed).digest)

    def test_reject_domains_and_injection(self):
        for host in ["EXAMPLE.com", "example.com.", "*.example.com", "127.0.0.1", "::1",
                     "foo;include", "foo\nbar.com", "éxample.com", "a..com", "a.-b.com",
                     "xn--.com", "https://example.com", "example.com:443", "localhost", "1.2.3.4"]:
            obj = copy.deepcopy(POLICY)
            obj["profiles"]["development"]["allow"][0]["host"] = host
            with self.subTest(host=host), self.assertRaises(PolicyError):
                compile(obj)
        obj = copy.deepcopy(POLICY)
        obj["profiles"]["development"]["allow"][0]["host"] = "xn--bcher-kva.example.com"
        compile(obj)

    def test_suffix_baseline_and_address_ceiling(self):
        obj = copy.deepcopy(POLICY)
        rule = obj["profiles"]["development"]["allow"][0]
        rule.update(host="com", match="subdomains-only")
        with self.assertRaises(PolicyError):
            compile(obj)
        rule.update(host="example.com")
        compile(obj)
        for deny in [{"host": "api.github.com", "match": "exact"},
                     {"host": "github.com", "match": "subdomains-only"},
                     {"host": "x.actions.githubusercontent.com", "match": "exact"}]:
            obj["profiles"]["development"]["deny"] = [deny]
            with self.assertRaises(PolicyError):
                compile(obj)
        for ip in ["127.0.0.1", "169.254.169.254", "10.1.2.3", "100.64.1.1", "192.0.0.1",
                   "198.18.0.1", "224.0.0.1", "::ffff:8.8.8.8", "2606:4700::1111", "192.0.2.1"]:
            self.assertFalse(public_address(ip), ip)
        self.assertTrue(public_address("8.8.8.8"))

    def test_schema_resource_bounds(self):
        for raw in [b'{"version":1,"version":1}', b'[]', b'{} trailing', b'\xff',
                    b'[' * 1000, b' ' * 65537, b'{"version":NaN}', b'{"version":true}']:
            with self.subTest(raw=raw[:30]), self.assertRaises(PolicyError):
                compile_policy(raw, "a" * 40, POOLS, PROFILES)
        for mutate in [lambda p: p.update(command="shell"),
                       lambda p: p.update(version=True),
                       lambda p: p["profiles"]["development"].update(allow_cidrs=["0.0.0.0/0"]),
                       lambda p: p["profiles"]["development"].update(allow=[{"host": "x.example.com", "match": "exact"}] * 257),
                       lambda p: p["profiles"]["development"].update(deny_cidrs=["0.0.0.0/0"]),
                       lambda p: p["pools"].update(development="unknown")]:
            obj = copy.deepcopy(POLICY)
            mutate(obj)
            with self.assertRaises(PolicyError):
                compile(obj)

    def test_git_fresh_snapshot_movement_failure_no_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL).decode().strip()
            git("init", "-b", "approved")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "fixture")
            (repo / "policies.json").write_text(json.dumps(POLICY))
            git("add", "policies.json")
            git("commit", "-m", "A")
            a_sha = git("rev-parse", "HEAD")
            marker = Path(tmp) / "executed"
            hook = repo / ".git/hooks/post-checkout"
            hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
            hook.chmod(0o755)
            authority = Authority(str(repo), local_fixture=True)
            a = fetch_snapshot(authority, POOLS, PROFILES, git_executable=GIT)
            changed = copy.deepcopy(POLICY)
            changed["profiles"]["development"]["allow"][0]["host"] = "example.org"
            (repo / "policies.json").write_text(json.dumps(changed))
            git("add", "policies.json")
            git("commit", "-m", "B")
            b = fetch_snapshot(authority, POOLS, PROFILES, git_executable=GIT)
            self.assertEqual(a.sha, a_sha)
            self.assertNotEqual(a.sha, b.sha)
            self.assertNotEqual(a.digest, b.digest)
            self.assertIn(b'example.com', a.data)
            self.assertIn(b'example.org', b.data)
            self.assertFalse(marker.exists())
            git("branch", "-m", "removed")
            with self.assertRaises(PolicyError):
                fetch_snapshot(authority, POOLS, PROFILES, git_executable=GIT)
            # Failed fetch never falls back to previously compiled A or B.
            self.assertEqual(a.sha, a_sha)

    def test_explicit_packaged_git_contract(self):
        authority = Authority("/nonexistent/fixture", local_fixture=True)
        for executable in [None, "git", "./git", "/does/not/exist/git"]:
            with self.subTest(executable=executable), self.assertRaises(PolicyError):
                fetch_snapshot(authority, POOLS, PROFILES, git_executable=executable)
        with self.assertRaises(TypeError):
            fetch_snapshot(authority, POOLS, PROFILES)
        # A host-package-style non-FHS entry point is actually invoked. Never
        # construct this parameter from policy or admission request bytes.
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "package" / "bin" / "git"
            executable.parent.mkdir(parents=True)
            marker = Path(tmp) / "invoked"
            executable.write_text(f"#!/bin/sh\necho called > {marker}\nexit 1\n")
            executable.chmod(0o755)
            with self.assertRaises(PolicyError):
                fetch_snapshot(authority, POOLS, PROFILES, git_executable=str(executable))
            self.assertTrue(marker.exists())

    def test_fixed_authority_validation(self):
        for authority in [Authority("ext::touch /tmp/no"), Authority("https://u:p@example.com/x"),
                          Authority("https://example.com/x", ref="--upload-pack=evil"),
                          Authority("https://example.com/x", blob="../evil.json"),
                          Authority("https://example.com/x", blob="x.json:evil")]:
            with self.assertRaises(PolicyError):
                authority.validate()


if __name__ == "__main__":
    unittest.main()
