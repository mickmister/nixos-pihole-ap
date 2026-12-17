#!/usr/bin/env python3
"""Fail closed before manager startup; T08 must call before EACH allocation."""
import json
import subprocess


def report(command):
    return json.loads(subprocess.check_output(command, text=True))['report'][0]


pool = report(['lvs', '--reportformat', 'json', '--units', 'b', '--nosuffix',
               '-o', 'data_percent,metadata_percent,lv_attr', 'fireactions/thinpool'])['lv'][0]
vg = report(['vgs', '--reportformat', 'json', '--units', 'b', '--nosuffix',
             '-o', 'vg_size,vg_free', 'fireactions'])['vg'][0]
assert pool['lv_attr'].startswith('twi-a'), 'thinpool not active/healthy'
assert float(pool['data_percent']) < 80, 'data allocation stop'
assert float(pool['metadata_percent']) < 70, 'metadata allocation stop'
assert float(vg['vg_free']) / float(vg['vg_size']) >= .10, 'reserve allocation stop'
