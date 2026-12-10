#!/usr/bin/env python3
"""Inspect built OCI archive layers (not source string mirrors)."""
import json
import pathlib
import sys
import tarfile

for filename in sys.argv[1:]:
    with tarfile.open(filename) as image:
        manifests = json.load(image.extractfile('manifest.json'))
        assert len(manifests) == 1
        manifest = manifests[0]
        config = json.load(image.extractfile(manifest['Config']))
        assert config['architecture'] == 'amd64'
        assert config['config']['Entrypoint'] == ['/sbin/init']
        names, links = set(), {}
        for layer in manifest['Layers']:
            with tarfile.open(fileobj=image.extractfile(layer)) as root:
                for member in root:
                    name = member.name.removeprefix('./').rstrip('/')
                    names.add(name)
                    if member.issym():
                        links[name] = member.linkname
        assert links['sbin/init'].startswith('/nix/store/')
        assert links['sbin/init'].endswith('/init')
        init = links['sbin/init'].lstrip('/')
        assert init in names, 'init closure missing from OCI'
        assert any(n.endswith('/bin/fireactions') for n in names)
        assert any(n.endswith('/bin/Runner.Listener') for n in names)
        assert any(n.endswith('/fireactions-agent.service') for n in names)
        # These must be closure members, not merely strings in the flake.
        for helper in ('helper.py', 'startup.py', 'fixture.py'):
            assert any(n.endswith('/' + helper) for n in names), helper + ' missing'
        assert any(n.endswith('-fireactions-job-started') for n in names)
        assert any(n.endswith('-fireactions-runner-start') for n in names)
        print(json.dumps({'artifact': pathlib.Path(filename).name,
                          'rootfsClosureContract': 'PASS',
                          'boot': 'notTestedByArchiveInspection',
                          'fixtureHelper': 'closurePresent; targetHookOrderingPending'}))
