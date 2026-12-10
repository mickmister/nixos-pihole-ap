import copy
import json
import pathlib
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / 'lib'))
from fireactions_runtime.controller import Controller, Denied
from fireactions_runtime.server import ControlServer
from fireactions_runtime.state import Ledger, now
from fireactions_runtime.proxy import render
from fireactions_policy.compiler import compile_policy


class Backend:
    def __init__(self):
        self.operations = []
        self.fail = None
    def op(self, name, g=None):
        self.operations.append(name)
        if self.fail == name:
            raise OSError('fault')
    def initialize(self): self.op('initialize')
    def capacity(self): self.op('capacity')
    def prepare(self, g): self.op('prepare', g)
    def fence(self, g): self.op('fence', g)
    def reap(self, g): self.op('reap', g)
    def start_proxy(self, g, port, profile): self.op('proxy', g)
    def healthy(self, g): return True


def snapshot(host='a.example.com', sha='a'*40):
    raw = json.dumps({'version': 1, 'pools': {'development': 'development'},
                      'profiles': {'development': {'allow': [{'host': host, 'match': 'exact'}], 'deny': [], 'deny_cidrs': []}}}).encode()
    return compile_policy(raw, sha, {'development': ['development']}, {'development'})


class StateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.c = {'state_directory': self.tmp.name, 'run_directory': self.tmp.name,
                  'network': '10.231.0.0/16', 'pools': {'development': ['development']},
                  'authority': {'repository': 'https://example.com/policy', 'ref': 'refs/heads/approved', 'blob': 'policies.json'}, 'git': '/usr/bin/git'}
        self.backend = Backend()
        self.fetches = 0
        self.current = snapshot()
        def fetch(*a, **kw):
            self.fetches += 1
            return self.current
        self.controller = Controller(self.c, self.backend, fetch=fetch)
        self.count = 0
    def tearDown(self): self.tmp.cleanup()
    def req(self, op, **fields):
        self.count += 1
        r = dict(v=1, op=op, request_id=f'{self.count:032x}', **fields)
        if op != 'hello': r['host_epoch'] = self.controller.data['epoch']
        return r
    def alloc(self):
        r = self.req('allocate', pool='development', instance='fixture')
        result = self.controller.request(r)
        self.assertTrue(result['ok'], result)
        return r, result
    def test_exact_protocol_retry_terminal(self):
        r, a = self.alloc()
        self.assertEqual(set(a), {'v','ok','request_id','host_epoch','generation','attachment','limits'})
        self.assertEqual(a['generation'], self.controller.request(r)['generation'])
        g = a['generation']
        started = self.req('started', generation=g)
        self.assertEqual(self.controller.request(started)['state'], 'started')
        revoke = self.req('revoke', generation=g, reason='exit')
        result = self.controller.request(revoke)
        self.assertEqual(result['state'], 'reaped')
        self.assertEqual(result['request_binding'], 'bound')
        self.assertEqual(self.controller.request(r)['error'], 'TERMINAL')
        self.assertEqual(self.controller.request(started)['error'], 'TERMINAL')
        self.assertTrue(self.controller.request(revoke)['ok'])
    def test_conflict_epoch_schema(self):
        r, a = self.alloc()
        self.assertEqual(self.controller.request(r | {'instance':'other'})['error'], 'CONFLICT')
        self.assertEqual(self.controller.request(r | {'host_epoch':'0'*32})['error'], 'STALE_EPOCH')
        self.assertEqual(self.controller.request(r | {'path':'/etc/passwd'})['error'], 'INVALID')
        self.assertEqual(self.controller.request(r | {'v':True})['error'], 'VERSION')
    def test_saturation_reserved_revoke(self):
        r, a = self.alloc()
        _, b = self.alloc()
        self.controller.data['requests'].update({f'x{i}': {'body':'reserved'} for i in range(4092)})
        self.assertEqual(len(self.controller.data['requests'])+len(self.controller.data['generations']),4096)
        self.assertEqual(self.controller.request(r | {'op':'revoke', 'generation':a['generation'], 'reason':'exit'})['error'],'INVALID')
        changed = self.req('revoke', generation=a['generation'], reason='exit')
        changed['request_id'] = r['request_id']
        self.assertEqual(self.controller.request(changed)['error'], 'CONFLICT')
        revoke = self.req('revoke', generation=a['generation'], reason='exit')
        self.assertEqual(self.controller.request(revoke)['request_binding'],'unbound_saturation')
        self.assertTrue(self.controller.request(revoke | {'reason':'delete'})['ok'])
        self.assertEqual(self.controller.data['generations'][a['generation']]['reason'],'exit')
        self.assertTrue(self.controller.request(revoke | {'generation':b['generation']})['ok'])
        self.assertEqual(self.controller.request(revoke | {'generation':'f'*32})['error'],'NOT_FOUND')
        self.assertEqual(len(self.controller.data['requests'])+len(self.controller.data['generations']),4096)
    def test_two_immutable_snapshots_lost_ack(self):
        _, a = self.alloc()
        req = {'v':1, 'nonce':'1'*32}
        ack = self.controller.admit(a['generation'], req)
        self.current = snapshot('b.example.com', 'b'*40)
        self.assertEqual(self.controller.admit(a['generation'], req),ack)
        self.assertEqual(self.fetches,1)
        _, b = self.alloc()
        other = self.controller.admit(b['generation'], {'v':1,'nonce':'2'*32})
        self.assertNotEqual(ack['source_sha'],other['source_sha'])
        self.assertEqual(self.controller.manifest(a['generation'])['source_sha'],'a'*40)
    def test_terminal_wins_delayed_fetch(self):
        _, a = self.alloc()
        entered, release = threading.Event(), threading.Event()
        def fetch(*args, **kwargs):
            entered.set(); release.wait(2); return self.current
        self.controller.fetch = fetch
        results = []
        def admit():
            try: self.controller.admit(a['generation'], {'v':1,'nonce':'1'*32})
            except Denied: results.append('denied')
        worker = threading.Thread(target=admit); worker.start(); self.assertTrue(entered.wait(1))
        self.assertTrue(self.controller.request(self.req('revoke',generation=a['generation'],reason='exit'))['ok'])
        release.set(); worker.join(2)
        self.assertEqual(results,['denied'])
        self.assertNotIn('proxy',self.backend.operations)
    def test_emergency_busy_generations_lost_deadline_ack(self):
        # Two live immutable manifests, both external queues remain owned.
        # Deterministic logical slow effects exhaust the server's real deadline
        # branch; no timeout/retry tuning or timing-dependent sleeps.
        generations = []
        for nonce in ('1', '2'):
            _, allocation = self.alloc()
            self.controller.admit(allocation['generation'], {'v': 1, 'nonce': nonce*32})
            generations.append(self.controller.data['generations'][allocation['generation']])
        clock = [0.0]
        revoked = []
        class Evidence:
            def revoke(_, context):
                revoked.append(context['generation'])
                clock[0] += .6
        self.controller.evidence = Evidence()
        def slow_fence(g):
            self.backend.op('fence', g)
            clock[0] += .6
        self.backend.fence = slow_fence
        # Reaping would be arbitrarily slow/busy. It must not be entered at all.
        def busy_reap(g):
            self.fail('emergency entered slow/busy resource reaping')
        self.backend.reap = busy_reap
        server = ControlServer.__new__(ControlServer)
        server.controller = self.controller
        server.slots = threading.BoundedSemaphore(8)
        request = self.req('emergency')
        def exchange(r):
            client, peer = socket.socketpair()
            client.settimeout(1)
            server.slots.acquire()
            client.sendall(json.dumps(r).encode()+b'\n')
            with patch('fireactions_runtime.server.now', side_effect=lambda: clock[0]):
                server.handle(peer, None)
            with client:
                return client.recv(4096)
        self.assertEqual(exchange(request), b'')  # first ACK exceeds 2s deadline
        self.assertTrue(self.controller.data['maintenance'])
        durable = json.loads(self.controller.ledger.path.read_text())
        self.assertTrue(durable['requests'][request['request_id']]['completed'])
        self.assertTrue(all(g['state'] == 'terminal' for g in durable['generations'].values()))
        self.assertEqual(self.backend.operations.count('fence'), 2)
        self.assertEqual(set(revoked), {g['generation'] for g in generations})
        with patch.object(self.controller.ledger, 'save', side_effect=AssertionError('retry wrote ledger')):
            for _ in range(4):
                self.assertTrue(json.loads(exchange(request))['ok'])
        self.assertEqual(self.backend.operations.count('fence'), 2)
        self.assertEqual(len(revoked), 2)
        conflict = request | {'op': 'maintenance', 'enabled': False}
        self.assertEqual(self.controller.request(conflict)['error'], 'CONFLICT')
        for g in generations:
            with self.assertRaises(Denied):
                self.controller.admit(g['generation'], {'v': 1, 'nonce': g['nonce']})
        # Busy owners still abort restart; terminal completion is not reap proof.
        self.backend.reap = lambda g: (_ for _ in ()).throw(OSError('EBUSY'))
        with self.assertRaises(OSError):
            Controller(self.c, self.backend, ledger=self.controller.ledger)
        self.assertTrue(all(g['state'] == 'terminal' for g in self.controller.data['generations'].values()))

    def test_emergency_wins_delayed_fetch_and_new_revoke_binding(self):
        _, a = self.alloc()
        entered, release = threading.Event(), threading.Event()
        def fetch(*args, **kwargs):
            entered.set()
            release.wait(2)
            return self.current
        self.controller.fetch = fetch
        results = []
        def admit():
            try:
                self.controller.admit(a['generation'], {'v': 1, 'nonce': '1'*32})
                results.append('late ACK')
            except Denied:
                results.append('denied')
        worker = threading.Thread(target=admit)
        worker.start()
        self.assertTrue(entered.wait(1))
        try:
            self.assertTrue(self.controller.request(self.req('emergency'))['ok'])
        finally:
            release.set()
            worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(results, ['denied'])
        self.assertNotIn('proxy', self.backend.operations)
        self.assertNotIn('reap', self.backend.operations)
        revoke = self.req('revoke', generation=a['generation'], reason='exit')
        self.assertTrue(self.controller.request(revoke)['ok'])
        durable = json.loads(self.controller.ledger.path.read_text())
        self.assertIn(revoke['request_id'], durable['requests'])
        self.assertEqual(self.controller.request(revoke | {'reason': 'delete'})['error'], 'CONFLICT')
        self.assertEqual(self.backend.operations.count('fence'), 1)

    def test_emergency_partial_failure_and_storage_failure(self):
        _, a = self.alloc()
        _, b = self.alloc()
        request = self.req('emergency')
        calls = []
        def fence(g):
            calls.append(g['generation'])
            if g['generation'] == b['generation'] and calls.count(b['generation']) == 1:
                raise OSError('fence unconfirmed')
        self.backend.fence = fence
        self.assertEqual(self.controller.request(request)['error'], 'UNAVAILABLE')
        self.assertNotIn('completed', self.controller.data['requests'][request['request_id']])
        self.assertTrue(self.controller.request(request)['ok'])
        self.assertEqual(calls.count(a['generation']), 1)
        self.assertEqual(calls.count(b['generation']), 2)
        # Even a previously confirmed operation cannot ACK after sticky failure.
        self.controller.ledger.failed = True
        self.assertEqual(self.controller.request(request)['error'], 'UNAVAILABLE')

    def test_emergency_completion_fsync_failure_no_ack(self):
        _, a = self.alloc()
        request = self.req('emergency')
        save = self.controller.ledger.save
        def fail_completion():
            if self.controller.data['requests'].get(request['request_id'], {}).get('completed'):
                self.controller.ledger.failed = True
                raise OSError('ENOSPC')
            save()
        with patch.object(self.controller.ledger, 'save', side_effect=fail_completion):
            self.assertEqual(self.controller.request(request)['error'], 'UNAVAILABLE')
        self.assertEqual(self.controller.request(request)['error'], 'UNAVAILABLE')
        self.assertEqual(json.loads(self.controller.ledger.path.read_text())['generations'][a['generation']]['state'], 'terminal')

    def test_diskfull_fences_no_ack(self):
        _, a = self.alloc()
        with patch('fireactions_runtime.state.atomic', side_effect=OSError('ENOSPC')):
            result = self.controller.request(self.req('revoke',generation=a['generation'],reason='exit'))
        self.assertFalse(result['ok'])
        self.assertEqual(result['error'],'UNAVAILABLE')
        self.assertIn('fence',self.backend.operations)
        self.assertTrue(self.controller.ledger.failed)
    def test_prepare_rollback_quarantine(self):
        self.backend.fail='prepare'
        result=self.controller.request(self.req('allocate',pool='development',instance='fixture'))
        self.assertEqual(result['error'],'UNAVAILABLE')
        self.assertIn('fence',self.backend.operations)
        self.assertIn('reap',self.backend.operations)
    def test_restart_no_ack_replay(self):
        _, a=self.alloc()
        old=self.controller.data['epoch']
        # Production ledger requires root ownership; use the already validated
        # in-memory ledger for an unprivileged state-machine restart test.
        c=Controller(self.c,self.backend,ledger=self.controller.ledger)
        self.assertNotEqual(c.data['epoch'],old)
        self.assertIn('reap',self.backend.operations)
        self.assertEqual(c.data['generations'],{})
    def test_maintenance_and_deadlines(self):
        r,a=self.alloc()
        self.assertTrue(self.controller.request(self.req('maintenance',enabled=True))['ok'])
        self.assertEqual(self.controller.request(self.req('allocate',pool='development',instance='two'))['error'],'UNAVAILABLE')
        with self.assertRaises(Denied): self.controller.admit(a['generation'],{'v':1,'nonce':'1'*32})
        self.assertEqual(self.controller.data['generations'][a['generation']]['state'],'reaped')
    def test_boot_deadline_not_renewed(self):
        r,a=self.alloc(); g=self.controller.data['generations'][a['generation']]
        g['boot_deadline']=now()-1
        self.assertEqual(self.controller.request(self.req('started',generation=a['generation']))['error'],'TERMINAL')
    def test_proxy_data_not_executable(self):
        p={'allow':[['api.github.com','exact']], 'deny':[], 'deny_cidrs':[]}
        text=render('10.231.0.1',3128,p,'1.1.1.1','/tmp/fixed')
        self.assertIn('http_access deny !canonical',text)
        self.assertIn('http_access deny private',text)
        p['allow']=[['x\nhttp_access allow all','exact']]
        with self.assertRaises(ValueError): render('10.231.0.1',3128,p,'1.1.1.1','/tmp/fixed')

if __name__=='__main__': unittest.main()
