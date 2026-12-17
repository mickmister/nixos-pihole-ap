#!/usr/bin/env python3
"""Installed closure dependencies, no authentication/provider/network calls."""
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess
import sys

runtime = Path(sys.argv[1]).resolve()
publisher = Path(sys.argv[2]).resolve()
gh = runtime / 'bin/gh'
assert gh.resolve().is_file() and str(gh.resolve()).startswith('/nix/store/')
version = subprocess.check_output([str(gh), '--version'], timeout=5).decode().splitlines()[0]
assert version.startswith('gh version ')
trust = runtime / 'etc/ssl/certs/ca-bundle.crt'
assert str(trust.resolve()).startswith('/nix/store/')
context = ssl.create_default_context(cafile=str(trust))
assert context.cert_store_stats()['x509_ca'] > 0
wrapper = (runtime / 'bin/fireactions-policy-propose').read_text()
assert str(trust.resolve()) in wrapper and 'SSL_CERT_FILE' in wrapper
subprocess.run([str(runtime / 'bin/fireactions-policy-propose'), '--gh', str(gh), '--help'],
               stdout=subprocess.DEVNULL, check=True, timeout=5)
print('PASS actual packaged gh:', version, gh.resolve())
print('PASS actual proposal trust:', trust.resolve(), context.cert_store_stats())
aws = runtime / 'bin/aws'
assert str(aws.resolve()).startswith('/nix/store/') and aws.resolve().is_file()
# --version has no credentials/provider requests, including under the adapter's
# scrubbed environment. This exercises its actual installed launcher, not PATH.
aws_version = subprocess.check_output([str(aws), '--version'], timeout=10,
    env={'PATH': '/nonexistent', 'LC_ALL': 'C', 'AWS_CONFIG_FILE': '/dev/null',
         'AWS_EC2_METADATA_DISABLED': 'true'}).decode().strip()
assert aws_version.startswith('aws-cli/2.')
print('PASS actual packaged provider dependency:', aws_version)
helper = subprocess.run([str(runtime / 'bin/fireactions-policy-credential'), 'get'],
    input=b'protocol=https\nhost=untrusted.invalid\npath=other.git\n\n',
    capture_output=True, timeout=5, env={'PATH': '/nonexistent'})
assert helper.returncode == 1 and helper.stdout == b''
assert helper.stderr == b'protected policy credential denied\n'
print('PASS installed credential helper missing/untrusted origin fails closed')
# Run reviewed exact normalizer under actual delivered decoder Python. Nothing
# invokes publish, finish, provider APIs, a socket, or an external action.
code = r'''
import importlib.util, sys
from google.protobuf.json_format import MessageToDict
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from opentelemetry.proto.collector.metrics.v1.metrics_service_pb2 import ExportMetricsServiceRequest
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
spec=importlib.util.spec_from_file_location('reviewed_publisher', sys.argv[1])
p=importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
for kind, cls, group in [('traces',ExportTraceServiceRequest,'resource_spans'),
                          ('metrics',ExportMetricsServiceRequest,'resource_metrics'),
                          ('logs',ExportLogsServiceRequest,'resource_logs')]:
 m=cls(); resource=getattr(m,group).add().resource
 a=resource.attributes.add(); a.key='synthetic'; a.value.string_value='synthetic-secret-fragment'
 raw=m.SerializeToString()
 result=p.normalize_otlp(raw,kind,['synthetic-secret-fragment'],'fixture failure')
 assert b'synthetic-secret-fragment' not in result
 decoded=cls.FromString(result); assert MessageToDict(decoded)
 try: p.normalize_otlp(b'\xff',kind,[],'fixture failure')
 except RuntimeError: pass
 else: raise AssertionError('invalid protobuf was accepted')
print('PASS exact reviewed OTLP normalizer: traces/metrics/logs + protobuf JSON; malformed rejected')
'''
subprocess.run([str(runtime / 'bin/fireactions-observability-python'), '-c', code, str(publisher)],
               check=True, timeout=10)
