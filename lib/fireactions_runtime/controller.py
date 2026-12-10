"""Terminal-first serialized controller; slow Git never holds lifecycle lock."""
import copy
import hashlib
import ipaddress
import json
import pathlib
import re
import secrets
import threading
from fireactions_policy.compiler import Authority, BASELINE, fetch_snapshot
from .state import Ledger, atomic, decode, now

HEX = re.compile('[0-9a-f]{32}\\Z')
REASONS = {'start_failed', 'exit', 'delete', 'lifetime', 'drain', 'manager_shutdown', 'fixture_failure'}


class Denied(Exception):
    def __init__(self, code):
        self.code = code


class Controller:
    def __init__(self, config, backend, *, fetch=fetch_snapshot, ledger=None):
        self.c, self.backend, self.fetch = config, backend, fetch
        self.lock = threading.RLock()
        self.ledger = ledger or Ledger(config['state_directory'])
        self.listeners = {}
        # Epoch-local proof of completed terminal effects, never reconstructed
        # from a terminal intent on disk. Startup still reconciles every owner.
        self.terminal_completed = set()
        self.callbacks = []
        self.event_drops = 0
        self.event_losses = {}
        self.event_loss_lock = threading.Lock()
        self.sequence = 0
        self.evidence = None
        self.backend.persist_child = self.persist
        self.backend.emit = self.event
        self.backend.event_loss = self.record_event_loss
        self.counter_cycle = 0
        self.backend.initialize()
        # Never replay an old ACK. Reconcile all generations before new epoch.
        for g in self.ledger.data['generations'].values():
            if g['state'] != 'reaped':
                g['state'], g['reason'] = 'terminal', 'restart'
                self.ledger.save()
                # Reap failure aborts startup closed, preserving quarantine.
                self.backend.reap(g)
                g['state'] = 'reaped'
                self.ledger.save()
        # Retain old terminal records on disk for audit but new epoch has fresh
        # bounded ledger/identities. Old IDs are rejected by epoch first.
        old = self.ledger.data
        atomic(pathlib.Path(config['state_directory']) / 'previous-epoch.json', old)
        self.ledger.data = dict(epoch=secrets.token_hex(16), generations={}, requests={}, maintenance=False, next_slot=0)
        self.ledger.save()

    @property
    def data(self):
        return self.ledger.data

    def subscribe(self, callback):
        if not hasattr(callback, 'put_nowait') or not 0 < getattr(callback, 'maxsize', 0) <= 4096:
            raise ValueError('bounded nonblocking event queue required')
        if len(self.callbacks) >= 8:
            raise ValueError('subscriber bound')
        self.callbacks.append(callback)

    def record_event_loss(self, g, count=1, *, unknown=False):
        # Fixed controller ledger bounds identities (4096), never one record per
        # observation. Independent short lock: no IO, controller lock or terminal
        # wait. Epoch key prevents leakage into another controller lifetime.
        key = (self.data['epoch'], g['generation'])
        with self.event_loss_lock:
            count_old, unknown_old = self.event_losses.get(key, (0, False))
            if key not in self.event_losses and len(self.event_losses) >= 4096:
                raise RuntimeError('event loss identity capacity')
            self.event_losses[key] = (min(2**63-1, count_old + count), unknown_old or unknown)
            self.event_drops = min(2**63-1, self.event_drops + count)

    def event_loss_snapshot(self, epoch, generation):
        with self.event_loss_lock:
            return self.event_losses.get((epoch, generation), (0, False))

    def event(self, kind, g, **fields):
        # Callbacks are host integrations, not guest-supplied. Keep lifecycle
        # progress independent: bounded queue is supplied by the evidence lane.
        if kind not in ('terminal', 'reaped') and (g['state'] in ('terminal', 'reaped') or now() >= g['hard_deadline']):
            return  # intentional terminal/expiry rejection, not ingestion loss
        event = {'kind': kind, 'epoch': self.data['epoch'], 'generation': g['generation'],
                 'pool': g['pool'], 'state': g['state'], 'boottime': now()}
        event.update(fields)
        for callback in self.callbacks:
            try:
                # Integrations must expose nonblocking enqueue, not synchronous
                # remote IO. Reject arbitrary callable workers at registration.
                callback.put_nowait(copy.deepcopy(event))
            except Exception:
                self.record_event_loss(g)

    def manifest(self, generation):
        with self.lock:
            return copy.deepcopy(self.data['generations'][generation].get('manifest'))

    def context(self, g):
        return copy.deepcopy({k: g[k] for k in ('generation', 'pool', 'attachment', 'manifest')}) | {'epoch': self.data['epoch']}

    def persist(self):
        try:
            self.ledger.save()
        except Exception:
            # Disk errors are global admission failures; try immediate fencing
            # for all generations, with independent timed expiry as backstop.
            for g in self.data['generations'].values():
                try:
                    self.backend.fence(g)
                except Exception:
                    pass
            raise Denied('UNAVAILABLE') from None

    def terminal(self, g, reason, *, reap=True):
        if g['state'] == 'reaped' or g['generation'] in self.terminal_completed:
            return
        if g['state'] != 'terminal':
            g['state'], g['reason'] = 'terminal', reason
        # Durable terminal record is reserved at allocation, even at saturation.
        # Always attempt withdrawal even when disk fails; never ACK failure.
        failed = False
        try:
            self.persist()
        except Denied:
            failed = True
        self.backend.fence(g)
        if g['generation'] in self.listeners:
            self.listeners.pop(g['generation']).close()
        if self.evidence and g.get('manifest'):
            self.evidence.revoke(self.context(g))
        self.event('terminal', g)
        if failed:
            raise Denied('UNAVAILABLE')
        # Fence + listener closure + evidence revocation are the terminal
        # operation. Reaping is resource reclamation, not an ACK prerequisite.
        # Emergency deliberately leaves owners quarantined for restart cleanup:
        # /proc scans, child waits and a busy external TAP queue must not delay
        # completion or run again on each identical control retry.
        if not reap:
            self.terminal_completed.add(g['generation'])
            return
        try:
            self.backend.reap(g)
            g['state'] = 'reaped'
            self.persist()
            self.event('reaped', g)
        except Exception:
            g['state'] = 'terminal'
            # Terminal is a valid ACK only after durable fence + ingress loss;
            # uncertain resource reaping remains quarantined and retryable.
            self.persist()
        self.terminal_completed.add(g['generation'])

    def expired(self, g):
        t = now()
        return (g['state'] in ('terminal', 'reaped') or t >= g['hard_deadline'] or
                (not g['started'] and t >= g['boot_deadline']))

    def live(self, g):
        if self.expired(g):
            if g['state'] not in ('terminal', 'reaped'):
                self.terminal(g, 'deadline')
            raise Denied('TERMINAL')

    def request(self, req, *, manager_identity=None):
        response = {'v': 1, 'request_id': req.get('request_id', '') if type(req) is dict else '',
                    'ok': False, 'host_epoch': self.data['epoch']}
        try:
            with self.lock:
                result = self._request(req, manager_identity=manager_identity)
            response.update(ok=True, **result)
        except Denied as exc:
            response['error'] = exc.code
        except Exception:
            response['error'] = 'UNAVAILABLE'
        return response

    def _request(self, r, *, manager_identity=None):
        if type(r) is not dict:
            raise Denied('MALFORMED')
        if type(r.get('v')) is not int or r['v'] != 1:
            raise Denied('VERSION')
        op = r.get('op')
        schemas = {'hello': set(), 'allocate': {'pool', 'instance'},
                   'started': {'generation'}, 'revoke': {'generation', 'reason'},
                   'maintenance': {'enabled'}, 'emergency': set()}
        if op not in schemas:
            raise Denied('INVALID')
        keys = {'v', 'op', 'request_id'} | schemas[op] | (set() if op == 'hello' else {'host_epoch'})
        if set(r) != keys or type(r['request_id']) is not str or not HEX.fullmatch(r['request_id']):
            raise Denied('INVALID')
        for field in ('host_epoch', 'generation'):
            if field in r and (type(r[field]) is not str or not HEX.fullmatch(r[field])):
                raise Denied('INVALID')
        if op == 'allocate' and (type(r['pool']) is not str or not re.fullmatch('[a-z][a-z0-9-]{0,31}', r['pool']) or
                                 type(r['instance']) is not str or not re.fullmatch('[A-Za-z0-9_-]{1,64}', r['instance'])):
            raise Denied('INVALID')
        if op == 'revoke' and r['reason'] not in REASONS:
            raise Denied('INVALID')
        if op == 'maintenance' and type(r['enabled']) is not bool:
            raise Denied('INVALID')
        if op == 'hello':
            body = json.dumps(r, sort_keys=True, separators=(',', ':'))
            prior = self.data['requests'].get(r['request_id'])
            if prior and prior['body'] != body:
                raise Denied('CONFLICT')
            if not prior:
                if len(self.data['requests']) + len(self.data['generations']) >= 4096:
                    raise Denied('BUSY')
                self.data['requests'][r['request_id']] = {'body': body}
                self.persist()
            return {}
        if r['host_epoch'] != self.data['epoch']:
            raise Denied('STALE_EPOCH')
        rid = r['request_id']
        canonical = json.dumps(r, sort_keys=True, separators=(',', ':'))
        existing = self.data['requests'].get(rid)
        if existing and existing['body'] != canonical:
            raise Denied('CONFLICT')
        if op == 'allocate' and r['pool'] not in self.c['pools']:
            raise Denied('UNKNOWN_POOL')
        g = None
        if 'generation' in r:
            g = self.data['generations'].get(r['generation'])
            if g is None:
                raise Denied('NOT_FOUND')
        if existing and op == 'allocate':
            g = self.data['generations'][existing['generation']]
        if g is not None and op != 'revoke':
            self.live(g)
        # Count generation reservations plus request bindings: one bounded pool,
        # no eviction. Allocation atomically reserves both records.
        count = len(self.data['requests']) + len(self.data['generations'])
        full = count >= 4096
        if not existing and op != 'revoke' and (full or (op == 'allocate' and count > 4094)):
            raise Denied('BUSY')
        if self.ledger.failed:
            raise Denied('UNAVAILABLE')
        if op == 'revoke':
            binding = 'bound' if existing or not full else 'unbound_saturation'
            if binding == 'bound' and not existing:
                self.data['requests'][rid] = {'body': canonical, 'generation': g['generation']}
                self.persist()  # terminal effects may already be complete
            self.terminal(g, r['reason'])
            return {'generation': g['generation'], 'state': g['state'], 'request_binding': binding}
        if op == 'maintenance':
            self.data['maintenance'] = r['enabled']
            self.data['requests'][rid] = {'body': canonical}
            self.persist()
            return {}
        if op == 'emergency':
            if existing and existing.get('completed'):
                return {}  # confirmed result, not another terminal operation
            self.data['maintenance'] = True
            # Bind identity before slow effects, including partial failures.
            self.data['requests'][rid] = {'body': canonical}
            self.persist()
            for item in self.data['generations'].values():
                self.terminal(item, 'emergency', reap=False)
            self.data['requests'][rid]['completed'] = True
            self.persist()  # no successful result until completion is durable
            return {}
        if op == 'started':
            g['started'] = True
            self.data['requests'][rid] = {'body': canonical, 'generation': g['generation']}
            self.persist()
            return {'generation': g['generation'], 'state': 'started'}
        if self.data['maintenance']:
            raise Denied('UNAVAILABLE')
        if existing:
            return self.allocated(g)
        if sum(x['state'] != 'reaped' for x in self.data['generations'].values()) >= 64:
            raise Denied('BUSY')
        self.backend.capacity()
        slot = self.data['next_slot']
        net = ipaddress.ip_network(self.c['network'])
        if slot >= min(net.num_addresses // 4, 4096):
            raise Denied('BUSY')
        self.data['next_slot'] += 1
        generation = secrets.token_hex(16)
        tap = 'fa' + generation[:12]
        if any(x['attachment']['tap'] == tap for x in self.data['generations'].values()):
            raise Denied('BUSY')
        base = int(net.network_address) + slot * 4
        a = dict(tap=tap, host_ipv4=str(ipaddress.IPv4Address(base+1)),
                 guest_ipv4=str(ipaddress.IPv4Address(base+2)), prefix=30,
                 guest_mac='02:' + ':'.join(f'{x:02x}' for x in bytes.fromhex(generation[:10])),
                 ifname='eth0', mmds_ipv4='169.254.169.254', mmds_version='V2', mmds_iface_id='1',
                 proxy_port=3128, admission_port=3127)
        t = now()
        g = dict(generation=generation, pool=r['pool'], instance=r['instance'], attachment=a,
                 uids=[40000+slot*2, 40001+slot*2], state='bootstrap', started=False,
                 boot_deadline=t+60, hard_deadline=t+900, allocated_at=t,
                 baseline=BASELINE, nonce=None, manifest=None, manager_identity=manager_identity)
        self.data['generations'][generation] = g
        self.data['requests'][rid] = {'body': canonical, 'generation': generation}
        self.persist()  # rollback intent before creating any resource
        try:
            self.backend.prepare(g)
            if hasattr(self, 'listener_factory'):
                self.listeners[generation] = self.listener_factory(self, generation)
            self.persist()
            self.event('allocated', g)
            return self.allocated(g)
        except Exception:
            self.terminal(g, 'prepare_failed')
            raise Denied('UNAVAILABLE') from None

    def allocated(self, g):
        self.live(g)
        # A lost allocate ACK cannot license another boot after boot window.
        if now() >= g['boot_deadline']:
            raise Denied('TERMINAL')
        return {'generation': g['generation'], 'attachment': copy.deepcopy(g['attachment']),
                'limits': {'boot_remaining_ms': max(1, int((g['boot_deadline']-now())*1000)),
                           'bootstrap_remaining_ms': max(1, min(900000, int((g['allocated_at']+900-now())*1000))),
                           'active_max_ms': 3600000}}

    def admit(self, generation, request):
        if type(request) is not dict or set(request) != {'v', 'nonce'} or type(request['v']) is not int or request['v'] != 1 or type(request['nonce']) is not str or not HEX.fullmatch(request['nonce']):
            raise Denied('INVALID')
        nonce = request['nonce']
        with self.lock:
            g = self.data['generations'][generation]
            self.live(g)
            if self.data['maintenance'] or self.ledger.failed:
                self.terminal(g, 'maintenance')
                raise Denied('UNAVAILABLE')
            if g['nonce'] is not None:
                if g['nonce'] != nonce:
                    raise Denied('CONFLICT')
                if g['state'] == 'active':
                    return self.admission_ack(g)
                raise Denied('BUSY')
            g['nonce'], g['state'] = nonce, 'fetching'
            g['admission_deadline'] = min(now()+20, g['hard_deadline'])
            self.persist()
        # Fixed authority, no lock during bounded fetch. Terminal always wins.
        try:
            snapshot = self.fetch(Authority(**self.c['authority']), self.c['pools'],
                                  set(p for ps in self.c['pools'].values() for p in ps),
                                  git_executable=self.c['git'], ca_file=self.c.get('ca_file'),
                                  **({'credential_helper': self.c['credential_helper']}
                                     if 'credential_helper' in self.c else {}))
            effective = decode(snapshot.data)
            with self.lock:
                self.live(g)
                if now() >= g['admission_deadline'] or self.data['maintenance']:
                    raise Denied('TERMINAL')
                profile = effective['profiles'][effective['pools'][g['pool']]]
                self.backend.start_proxy(g, 3129, profile)
                self.persist()  # durable child identity before activation
                self.live(g)
                if now() >= g['admission_deadline'] or self.data['maintenance']:
                    raise Denied('TERMINAL')
                # Active lease never extends the generation's fixed one-hour
                # ceiling measured from allocation. Supervisor sees immutable
                # allocation ceiling plus one bounded admission transition.
                g['hard_deadline'] = min(g['allocated_at']+3600, now()+3600)
                g['manifest'] = {'version': 1, 'generation': generation, 'pool': g['pool'],
                                 'attachment': g['attachment'], 'source_sha': snapshot.sha,
                                 'policy_digest': snapshot.digest, 'effective': effective,
                                 'activated_boottime': now(), 'deadline': g['hard_deadline'],
                                 'baseline_digest': hashlib.sha256(json.dumps(BASELINE).encode()).hexdigest()}
                g['state'] = 'active'
                self.persist()  # durable immutable manifest BEFORE permit + ACK
                if self.evidence:
                    self.evidence.admit(self.context(g))
                self.event('active', g)
                return self.admission_ack(g)
        except Exception:
            with self.lock:
                self.terminal(g, 'admission_failed')
            raise Denied('UNAVAILABLE') from None

    def admission_ack(self, g):
        self.live(g)
        return {'v': 1, 'ok': True, 'nonce': g['nonce'], 'proxy': f'http://{g["attachment"]["host_ipv4"]}:3129',
                'policy_digest': g['manifest']['policy_digest'], 'source_sha': g['manifest']['source_sha']}

    def tick(self):
        with self.lock:
            for g in self.data['generations'].values():
                if g['state'] not in ('terminal', 'reaped'):
                    if self.expired(g) or not self.backend.healthy(g) or (g['state'] == 'fetching' and now() >= g['admission_deadline']):
                        self.terminal(g, 'deadline_or_proxy_loss')
            self.counter_cycle += 1
            if self.counter_cycle % 10 == 0 and hasattr(self.backend, 'counters'):
                for g in self.data['generations'].values():
                    if g['state'] not in ('terminal', 'reaped'):
                        self.event('bypass', g, counters=self.backend.counters(g))
            self.sequence += 1
            # Emitted only after full reconciliation; no heartbeat thread that
            # can mask a stalled controller loop. Supervisor has fixed ceilings.
            progress = {'epoch': self.data['epoch'], 'sequence': self.sequence,
                        'controller_pid': __import__('os').getpid(), 'generations': []}
            for g in self.data['generations'].values():
                if g['state'] not in ('terminal', 'reaped'):
                    progress['generations'].append({k: copy.deepcopy(g[k]) for k in
                        ('generation', 'attachment', 'uids', 'allocated_at', 'boot_deadline', 'hard_deadline', 'started', 'state', 'manager_identity')})
            atomic(pathlib.Path(self.c['run_directory']) / 'progress.json', progress)
