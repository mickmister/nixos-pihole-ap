"""Correction regressions: real process/socket and actual controller interfaces."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import test_evidence as host_tests
import test_publisher as publisher_tests
ROOT, Binding, EvidenceError = host_tests.ROOT, host_tests.Binding, host_tests.EvidenceError
PUBLISHER = publisher_tests.PUBLISHER
from fireactions_evidence.runtime import create
from fireactions_evidence.host import lease_clock


def writing_worker(root, slot, raw, secrets, connection):
    # Real child, observable side effect proving no continued writes after revoke.
    with (Path(root) / 'worker-progress').open('ab', buffering=0) as output:
        while True:
            output.write(b'x')
            time.sleep(.005)


class OwnershipCorrections(host_tests.HostTests):
    def test_duplicate_and_forged_cannot_detach_real_writer(self):
        errors = []
        def run():
            try:
                self.host.handle(self.binding, 'application/json', self.body())
            except EvidenceError:
                errors.append(True)
        with patch('fireactions_evidence.host._collect_child', writing_worker):
            thread = threading.Thread(target=run); thread.start()
            progress = self.root / 'worker-progress'
            for _ in range(400):
                if progress.exists() and progress.stat().st_size:
                    break
                time.sleep(.005)
            self.assertTrue(progress.exists())
            worker = self.host._workers[self.binding.generation]
            fake = Binding(self.binding.generation, self.binding.pool, self.binding.policy_sha, 'f' * 32)
            for binding in (self.binding, fake):
                with self.assertRaises(EvidenceError):
                    self.host.handle(binding, 'application/json', self.body())
                self.assertIs(self.host._workers[self.binding.generation], worker)
                with self.host.db() as db:
                    self.assertEqual(db.execute('SELECT state FROM generations').fetchone()[0], 'collecting')
            before = time.monotonic(); self.host.revoke(self.binding)
            self.assertLess(time.monotonic() - before, 1)
            self.assertFalse(worker.is_alive())
            size = progress.stat().st_size
            time.sleep(.1)
            self.assertEqual(size, progress.stat().st_size)
            thread.join(2); self.assertFalse(thread.is_alive()); self.assertTrue(errors)
            self.assertEqual(self.host.report(self.binding.generation)['guest_members'], {})

    def test_host_sensitive_fields_independent_of_publisher(self):
        value = {'api_key':'synthetic-unlisted', 'flag':False, 'count':12,
                 'attributes':[{'key':'authorization','value':{'stringValue':'synthetic-otlp'}}]}
        self.host.handle(self.binding,'application/json',self.body(json.dumps(value)))
        report = self.host.report(self.binding.generation)
        raw = report['guest_members']['logs.jsonl']
        self.assertNotIn('synthetic-unlisted',raw); self.assertNotIn('synthetic-otlp',raw)
        result = json.loads(raw)
        self.assertIs(result['flag'],False); self.assertEqual(result['count'],12)
        binding = self.admit('d'*32)
        with self.assertRaises(EvidenceError):
            self.host.handle(binding,'application/json',self.body('{"password":1234}'))
        self.assertFalse(self.host.report(binding.generation)['guest_members'])

    def test_late_callbacks_fenced_and_final_exception_bounded(self):
        for expire in (False, True):
            binding = self.binding if not expire else self.admit('c' * 32)
            if expire:
                with self.host.db() as db:
                    db.execute('UPDATE generations SET expires=0 WHERE generation=?', (binding.generation,))
            else:
                self.host.revoke(binding)
            for source in ('proxy', 'bypass', 'lifecycle'):
                with self.assertRaises(EvidenceError):
                    self.host.event(binding, source=source)
            for _ in range(2):
                self.host.event(binding, source='lifecycle', final_lifecycle='terminal')
            events = self.host.report(binding.generation)['host_events']
            self.assertEqual(len(events), 1)
            with self.assertRaises(EvidenceError):
                self.host.event(binding, source='proxy', final_lifecycle='terminal')


class PublisherCorrections(publisher_tests.PublisherIntegration):
    def proposal(self, report):
        # Actual CLI main + actual bounded subprocess gh interface, all local.
        config = {'upstream':'authority/policies','fork':'operator/policies','base':'approved',
                  'path':'policies.json','allowed_pools':{'development':['development']},
                  'allowed_profiles':['development']}
        cfg = self.root/'config.json'; cfg.write_text(json.dumps(config))
        evidence = self.root/'report.json'; evidence.write_text(json.dumps(report))
        executable = self.root/'gh'
        executable.write_text('''#!/usr/bin/env python3
import base64,hashlib,json,sys
assert sys.argv[1:4]==['api','--hostname','github.com']
assert sys.argv[sys.argv.index('--method')+1]=='GET'
e=sys.argv[-1]
if e in ('repos/authority/policies','repos/operator/policies'):
 up=e=='repos/authority/policies'
 value={'id':1 if up else 2,'full_name':e[6:],'private':True,'fork':not up,'source':{'id':1},'parent':{'id':1}}
elif '/git/ref/' in e: value={'object':{'sha':'b'*40}}
elif '/contents/' in e:
 raw=json.dumps({'version':1,'pools':{'development':'development'},'profiles':{'development':{'allow':[],'deny':[],'deny_cidrs':[]}}}).encode()
 value={'type':'file','encoding':'base64','size':len(raw),'sha':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\\0'+raw).hexdigest(),'content':base64.b64encode(raw).decode()}
else: raise AssertionError(e)
print(json.dumps(value))
''')
        executable.chmod(0o700)
        result = subprocess.run([sys.executable,'-B',str(ROOT/'tools/policy-proposals/propose.py'),
            '--config',str(cfg),'--evidence',str(evidence),'--gh',str(executable),
            '--profile','development','--host','example.com'],capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr.decode())
        return json.loads(result.stdout)['provenance']

    def test_structured_and_otlp_sensitive_values_actual_readback(self):
        data = {'api_key': 'synthetic-unlisted-credential', 'flag': True, 'count': 7,
                'attributes': [{'key': 'http.request.header.authorization',
                                'value': {'stringValue': 'synthetic-other-credential'}},
                               {'key': 'count', 'value': {'intValue': '12'}}]}
        (self.capture / 'one.traces').write_bytes(b'application/json\n\n' + json.dumps(data).encode())
        self.publish()
        raw = self.host.report(self.binding.generation)['guest_members']['traces.json']
        self.assertNotIn('synthetic-unlisted', raw); self.assertNotIn('synthetic-other', raw)
        value = json.loads(raw)['captures'][0]
        self.assertIs(value['flag'], True); self.assertEqual(value['count'], 7)
        self.assertEqual(value['attributes'][1]['value']['intValue'], '12')
        self.assertEqual(value['api_key'], '***')
        self.assertEqual(value['attributes'][0]['value']['stringValue'], '***')

    def test_numeric_sensitive_refused_non_sensitive_types_preserved(self):
        (self.capture / 'one.logs').write_bytes(b'application/json\n\n{"password":1234,"flag":false}')
        with self.assertRaises(RuntimeError): self.publish()
        self.assertFalse(self.host.report(self.binding.generation)['guest_members'])

    def test_actual_empty_publisher_report_proposal_missing(self):
        self.publish()
        summary = self.proposal(self.host.report(self.binding.generation))
        self.assertTrue(summary['guest_missing'])
        self.assertGreater(summary['counts']['guest_members'], 0)
        self.assertEqual(summary['capture']['accepted'], 0)
        self.assertEqual(summary['capture']['audit_json'], 'omitted-not-collected')

    def test_empty_capture_object_not_actual_capture(self):
        (self.capture/'empty.traces').write_bytes(b'application/json\n\n{"resourceSpans":[]}')
        self.publish()
        summary = self.proposal(self.host.report(self.binding.generation))
        self.assertTrue(summary['guest_missing'])
        self.assertEqual(summary['capture']['accepted'],0)
        self.assertEqual(summary['capture']['empty'],1)
        self.assertEqual(summary['capture']['traces'],0)

    def test_actual_unsupported_and_drop_report_proposal(self):
        (self.capture / 'opaque.metrics').write_bytes(b'application/unknown\n\nopaque')
        (self.capture / 'receiver-coverage.json').write_text('{"dropped":3,"rejected":2,"incomplete":1}')
        self.publish()
        summary = self.proposal(self.host.report(self.binding.generation))
        self.assertTrue(summary['guest_missing'])
        self.assertEqual(summary['capture']['unsupported'], 1)
        self.assertEqual(summary['capture']['dropped'], 3)
        self.assertEqual(summary['capture']['incomplete'], 1)


class ReadinessCorrections(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.publisher = publisher_tests.load_publisher()

    def test_partial_write_never_publishes_or_truncates_ready(self):
        # Pause INSIDE the real write after flushing a JSON prefix. This would
        # deterministically expose empty/partial ready.json with write_text.
        target = self.root / 'ready.json'
        old, new = {'pid': 123, 'port': 1234}, {'pid': 456, 'port': 5678}
        original = self.publisher.os.fdopen
        for existing in (False, True):
            if existing:
                self.publisher.write_json(target, old)
            paused, release = threading.Event(), threading.Event()
            errors = []
            class PartialWriter:
                def __init__(self, *args): self.stream = original(*args)
                def __enter__(self): return self
                def __exit__(self, *args): self.stream.close()
                def flush(self): self.stream.flush()
                def write(self, data):
                    self.stream.write(data[:1]); self.stream.flush(); paused.set()
                    if not release.wait(2): raise AssertionError('writer not released')
                    self.stream.write(data[1:])
            def publish():
                try: self.publisher.write_json(target, new)
                except BaseException as error: errors.append(error)
            with patch.object(self.publisher.os, 'fdopen', PartialWriter):
                writer = threading.Thread(target=publish); writer.start()
                try:
                    self.assertTrue(paused.wait(2))
                    if existing:
                        self.assertEqual(self.publisher.read_ready(target, 123), old)
                    else:
                        self.assertFalse(target.exists())
                        with self.assertRaises(FileNotFoundError): self.publisher.read_ready(target)
                    staged = list(self.root.glob('.ready.json-*'))
                    self.assertEqual(len(staged), 1)
                    self.assertEqual(staged[0].read_text(), '{')
                    self.assertEqual(staged[0].stat().st_mode & 0o777, 0o600)
                finally:
                    release.set(); writer.join(2)
            self.assertFalse(writer.is_alive()); self.assertEqual(errors, [])
            self.assertEqual(self.publisher.read_ready(target, 456), new)
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertFalse(list(self.root.glob('.ready.json-*')))

    def test_invalid_readiness_is_not_accepted(self):
        target = self.root / 'ready.json'
        for value in ({}, {'pid': True, 'port': 1234}, {'pid': 123, 'port': False},
                      {'pid': 123, 'port': 0}, {'pid': 123, 'port': 65536},
                      {'pid': 124, 'port': 1234}, {'pid': 123, 'port': '1234'},
                      {'pid': 123, 'port': 1234, 'extra': 1}):
            self.publisher.write_json(target, value)
            with self.assertRaises(ValueError): self.publisher.read_ready(target, 123)
        target.write_text('')
        with self.assertRaises(ValueError): self.publisher.read_ready(target, 123)

    def test_prepare_rejects_wrong_child_without_exporting_endpoint(self):
        env = {'FIREACTIONS_GUEST': '1', 'FIREACTIONS_EVIDENCE_URL': 'http://10.231.0.1:3127/evidence',
               'GITHUB_REPOSITORY': 'fixture/repo', 'GITHUB_RUN_ID': '1', 'GITHUB_RUN_ATTEMPT': '1',
               'RUNNER_TEMP': str(self.root), 'GITHUB_STATE': str(self.root / 'state'),
               'GITHUB_ENV': str(self.root / 'env')}
        from unittest.mock import Mock
        child = Mock(pid=123); child.poll.return_value = None
        def spawn(*args, **kwargs):
            capture = Path(args[0][-1])
            self.publisher.write_json(capture / 'ready.json', {'pid': 124, 'port': 1234})
            return child
        with patch.object(self.publisher.subprocess, 'Popen', side_effect=spawn):
            with self.assertRaises(ValueError): self.publisher.prepare(env)
        child.terminate.assert_called_once_with()
        self.assertFalse((self.root / 'state').exists())
        self.assertFalse((self.root / 'env').exists())

    def test_failed_replace_preserves_record_and_cleans_temporary(self):
        target = self.root / 'ready.json'
        old = {'pid': 123, 'port': 1234}
        self.publisher.write_json(target, old)
        with patch.object(self.publisher.os, 'replace', side_effect=OSError('injected')):
            with self.assertRaises(OSError): self.publisher.write_json(target, {'pid': 456, 'port': 5678})
        self.assertEqual(self.publisher.read_ready(target), old)
        self.assertFalse(list(self.root.glob('.ready.json-*')))


class ReceiverCorrections(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        code = ('import importlib.util,pathlib; s=importlib.util.spec_from_file_location("publisher",' + repr(str(PUBLISHER)) + '); '
                'm=importlib.util.module_from_spec(s); s.loader.exec_module(m); m.serve(pathlib.Path(' + repr(str(self.root)) + '))')
        self.process = subprocess.Popen([sys.executable, '-B', '-c', code], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(self.stop)
        publisher = publisher_tests.load_publisher()
        for _ in range(400):
            if self.process.poll() is not None:
                self.fail(self.process.stderr.read().decode())
            try:
                self.port = publisher.read_ready(self.root / 'ready.json', self.process.pid)['port']
                break
            except FileNotFoundError:
                time.sleep(.01)
        else: self.fail('receiver did not start')

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
            try: self.process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self.process.kill(); self.process.wait(); self.fail('shutdown exceeded 1s')
        self.process.stderr.close()

    def connect(self):
        client = socket.create_connection(('127.0.0.1', self.port), timeout=1)
        client.settimeout(7); self.addCleanup(client.close)
        return client

    def good(self):
        client = self.connect()
        client.sendall(b'POST /v1/logs HTTP/1.0\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}')
        self.assertIn(b'200', client.recv(1024))

    def test_slow_header_total_deadline_and_recovery(self):
        client = self.connect(); client.sendall(b'POST /v1/logs HTTP/1.0\r\nX: ')
        start = time.monotonic()
        self.assertEqual(client.recv(1024), b'')
        self.assertLess(time.monotonic() - start, 6)
        self.good()

    def test_slow_body_total_deadline_and_recovery(self):
        client = self.connect()
        client.sendall(b'POST /v1/logs HTTP/1.0\r\nContent-Length: 50\r\nContent-Type: application/json\r\n\r\n{')
        start = time.monotonic(); self.assertEqual(client.recv(1024), b'')
        self.assertLess(time.monotonic() - start, 6)
        self.good()
        self.assertFalse(list(self.root.glob('*.logs')) == [])
        self.assertEqual(json.loads((self.root / 'receiver-coverage.json').read_text())['incomplete'], 1)

    def test_duplicate_framing_and_oversized_headers(self):
        for headers in (b'Content-Length: 2\r\nContent-Length: 2\r\n',
                        b'Content-Length: 2\r\nTransfer-Encoding: chunked\r\n',
                        b'Content-Length: 1048577\r\n',
                        b'X: ' + b'x'*9000 + b'\r\n',
                        b'X: x\r\n'*33):
            client = self.connect()
            client.sendall(b'POST /v1/logs HTTP/1.0\r\nContent-Type: application/json\r\n' + headers + b'\r\n{}')
            try: response = client.recv(1024)
            except ConnectionResetError: response = b''
            self.assertNotIn(b'200 OK', response)
        self.good()

    def test_slow_request_line_and_shutdown_body(self):
        client = self.connect(); client.sendall(b'POST /v1/')
        start = time.monotonic(); self.assertEqual(client.recv(1024),b'')
        self.assertLess(time.monotonic()-start,6)
        client = self.connect()
        client.sendall(b'POST /v1/logs HTTP/1.0\r\nContent-Length: 50\r\nContent-Type: application/json\r\n\r\n{')
        time.sleep(.05); self.stop()

    def test_shutdown_during_incomplete_header(self):
        self.connect().sendall(b'POST /v1/logs HTTP/1.0\r\nX: ')
        time.sleep(.05)
        start = time.monotonic(); self.stop()
        self.assertLess(time.monotonic() - start, 1)


class ActualControllerCorrections(unittest.TestCase):
    def test_actual_controller_terminal_kills_real_collection(self):
        sys.path.insert(0,str(ROOT/'tests/runtime-enforcement'))
        from test_controller import StateTests
        fixture = StateTests(); fixture.setUp()
        self.addCleanup(fixture.tearDown)
        with tempfile.TemporaryDirectory() as spool:
            adapter = create(dict(fixture.c,state_directory=str(Path(spool)/'state')),event_source=fixture.controller)
            fixture.controller.evidence = adapter
            _, allocation = fixture.alloc(); generation = allocation['generation']
            fixture.controller.admit(generation,{'v':1,'nonce':'c'*32})
            context = fixture.controller.context(fixture.controller.data['generations'][generation])
            result = []
            with patch('fireactions_evidence.host._collect_child',writing_worker):
                caller = threading.Thread(target=lambda: result.append(adapter.handle(context,b'{"v":1,"members":{"logs":"{}"}}','application/json')))
                caller.start()
                progress = Path(spool)/'evidence/worker-progress'
                for _ in range(400):
                    if progress.exists() and progress.stat().st_size: break
                    time.sleep(.005)
                self.assertTrue(progress.exists())
                worker = adapter.host._workers[generation]
                start = time.monotonic()
                fixture.controller.terminal(fixture.controller.data['generations'][generation],'exit')
                self.assertLess(time.monotonic()-start,1)
                self.assertFalse(worker.is_alive())
                size = progress.stat().st_size; time.sleep(.1)
                self.assertEqual(size,progress.stat().st_size)
                caller.join(2); self.assertFalse(caller.is_alive())
                self.assertEqual(result[0][0],403)
                adapter.events.join()
                self.assertEqual(fixture.backend.operations[-2:],['fence','reap'])
                self.assertFalse(adapter.host.report(generation)['guest_members'])
                with self.assertRaises(EvidenceError): adapter.event(context,source='proxy',requested_host='late.example',port=443,verdict='denied')

    def test_actual_controller_admission_terminal_and_full_denial(self):
        sys.path.insert(0, str(ROOT/'tests/runtime-enforcement'))
        from test_controller import StateTests
        for full in (False, True):
            fixture = StateTests(); fixture.setUp()
            try:
                with tempfile.TemporaryDirectory() as spool:
                    cfg = dict(fixture.c, state_directory=str(Path(spool)/'state'))
                    if full: cfg['evidence_limits'] = {'total_bytes':65536}
                    adapter = create(cfg,event_source=fixture.controller)
                    fixture.controller.evidence = adapter
                    _, allocation = fixture.alloc()
                    generation = allocation['generation']
                    if full:
                        from fireactions_runtime.controller import Denied
                        with self.assertRaises(Denied):
                            fixture.controller.admit(generation,{'v':1,'nonce':'c'*32})
                        self.assertEqual(fixture.controller.data['generations'][generation]['state'],'reaped')
                        self.assertIn('fence',fixture.backend.operations)
                    else:
                        ack = fixture.controller.admit(generation,{'v':1,'nonce':'c'*32})
                        self.assertTrue(ack['ok'])
                        ctx = fixture.controller.context(fixture.controller.data['generations'][generation])
                        self.assertEqual(adapter.handle(ctx,b'{"v":1,"members":{"logs":"{}"}}','application/json')[0],200)
                        fixture.controller.terminal(fixture.controller.data['generations'][generation],'exit')
                        adapter.events.join()
                        self.assertEqual(adapter.handle(ctx,b'{}','application/json')[0],403)
                        self.assertIn('reap',fixture.backend.operations)
            finally: fixture.tearDown()


class CurrentController:
    def __init__(self):
        self.lock = threading.RLock()
        generation = 'a'*32
        manifest = {'generation': generation, 'pool': 'development', 'source_sha': 'b'*40,
                    'attachment': {'tap': 'fa0123456789ab'}, 'deadline': lease_clock()+60}
        self.data = {'epoch': 'e'*32, 'generations': {generation: {'generation': generation,
            'pool': 'development', 'attachment': manifest['attachment'], 'manifest': manifest,
            'state': 'active', 'hard_deadline': manifest['deadline']}}}
    def subscribe(self, queue):
        self.events = queue
    def context(self, g):
        return copy.deepcopy({k: g[k] for k in ('generation','pool','attachment','manifest')}) | {'epoch': self.data['epoch']}


class RuntimeCorrections(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.controller = CurrentController()
        self.g = self.controller.data['generations']['a'*32]
        self.context = self.controller.context(self.g)
        self.config = {'state_directory': str(self.root/'state')}
        self.adapter = create(self.config, self.controller)
        self.body = b'{"v":1,"members":{"logs":"{}"}}'

    def test_actual_api_retained_registry_terminal_and_forgery(self):
        self.adapter.admit(self.context)
        fake = copy.deepcopy(self.context); fake['manifest']['source_sha'] = 'c'*40
        self.assertEqual(self.adapter.handle(fake,self.body,'application/json')[0],403)
        status, response = self.adapter.handle(self.context,self.body,'application/json')
        self.assertEqual(status,200); self.assertEqual(json.loads(response)['generation'],'a'*32)
        self.g['state'] = 'terminal'; self.adapter.revoke(self.context)
        self.assertEqual(self.adapter.handle(self.context,self.body,'application/json')[0],403)
        with self.assertRaises(EvidenceError): self.adapter.event(self.context,source='bypass',counters={'denied':1})
        self.adapter.event(self.context,source='lifecycle',final_lifecycle='terminal')

    def test_manifest_full_restart_and_expiry_fail_closed(self):
        with self.assertRaises(EvidenceError): self.adapter.admit(dict(self.context,manifest={}))
        self.adapter.admit(self.context)
        with self.assertRaises(EvidenceError):
            create(self.config,self.controller)  # cannot fence a live owner
        self.g['hard_deadline'] = self.g['manifest']['deadline'] = lease_clock()-1
        self.assertEqual(self.adapter.handle(self.context,self.body,'application/json')[0],403)
        with self.assertRaises(EvidenceError): self.adapter.admit(self.controller.context(self.g))
        full = create({'state_directory':str(self.root/'full/state'), 'evidence_limits':{'total_bytes':65536}},self.controller)
        self.g['hard_deadline'] = self.g['manifest']['deadline'] = lease_clock()+60
        with self.assertRaises(EvidenceError): full.admit(self.controller.context(self.g))

    def test_startup_storage_failure_not_optional_success(self):
        invalid = self.root/'broken/evidence'
        invalid.mkdir(parents=True,mode=0o755); invalid.chmod(0o755)
        with self.assertRaises(EvidenceError):
            create({'state_directory':str(self.root/'broken/state')},event_source=self.controller)

    def test_installed_relative_layout_real_api(self):
        installed = self.root/'installed'
        shutil.copytree(ROOT/'lib/fireactions_evidence', installed/'lib/fireactions_evidence')
        shutil.copytree(ROOT/'lib/fireactions_runtime', installed/'lib/fireactions_runtime')
        shutil.copytree(ROOT/'lib/fireactions_policy', installed/'lib/fireactions_policy')
        (installed/'tools').mkdir()
        shutil.copy2(ROOT/'tools/evidence_transport.py', installed/'tools/evidence_transport.py')
        # Fresh interpreter: imports solely installed library, not source checkout.
        # Actual installed Controller/manifest source, not a test model. Only its
        # privileged backend and trusted policy fetch use local synthetic fixtures.
        sys.path.insert(0,str(ROOT/'tests/runtime-enforcement'))
        from test_controller import Backend
        backend_source = __import__('inspect').getsource(Backend)
        raw = json.dumps({'version':1,'pools':{'development':'development'},'profiles':{
            'development':{'allow':[],'deny':[],'deny_cidrs':[]}}})
        setup = ('from fireactions_runtime.controller import Controller; '
                 'from fireactions_policy.compiler import compile_policy; '
                 'snapshot=compile_policy(' + repr(raw.encode()) + ',"b"*40,{"development":["development"]},{"development"}); '
                 'cfg={"state_directory":' + repr(str(self.root/'installed-controller')) + ',"network":"10.231.0.0/16",'
                 '"pools":{"development":["development"]},"authority":{"repository":"https://example.com/policy","ref":"refs/heads/approved","blob":"policies.json"},"git":"/usr/bin/git"}; '
                 'pathlib.Path(cfg["state_directory"]).mkdir(mode=0o700); '
                 'c=Controller(cfg,Backend(),fetch=lambda *a,**k:snapshot); '
                 'allocation=c.request({"v":1,"op":"allocate","request_id":"1"*32,"host_epoch":c.data["epoch"],"pool":"development","instance":"fixture"}); '
                 'generation=allocation["generation"]; '
                 'a=create({"state_directory":' + repr(str(self.root/'installed-evidence/state')) + '},event_source=c); c.evidence=a; '
                 'assert c.admit(generation,{"v":1,"nonce":"2"*32})["ok"]; '
                 'ctx=c.context(c.data["generations"][generation]); '
                 'status,response=a.handle(ctx,b\'{"v":1,"members":{"logs":"{}"}}\',"application/json"); '
                 'assert status==200; assert json.loads(response)["generation"]==generation; '
                 'c.terminal(c.data["generations"][generation],"exit"); '
                 'assert a.handle(ctx,b"{}","application/json")[0]==403')
        code = ('import json,pathlib\n' + backend_source + '\nfrom fireactions_evidence.runtime import create; '
                'assert str(pathlib.Path(create.__code__.co_filename)).startswith(' + repr(str(installed)) + '); ' + setup)
        result = subprocess.run([sys.executable,'-B','-c',code],cwd=self.root,
            env=dict(os.environ,PYTHONPATH=str(installed/'lib')),capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr.decode())
