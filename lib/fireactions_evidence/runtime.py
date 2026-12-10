"""Current FireActions controller adapter. Trusted context only, never HTTP JSON.

Runtime lane calls create(config, controller) unconditionally (startup errors must
abort startup), admit(context) before admission ACK, revoke(context) after ingress
withdrawal, handle(context, body, content_type) on its fixed /evidence route.
No ImportError/None fallback is safe for required manifest admission.
"""
from dataclasses import dataclass
import hashlib
import math
import queue
from pathlib import Path
import threading

from .host import EvidenceHost, EvidenceError, _t11, canonical, lease_clock


@dataclass(frozen=True)
class Entry:
    binding: object
    fingerprint: str
    epoch: str
    deadline: float


class Adapter:
    def __init__(self, config, controller):
        storage = config.get('evidence_storage', {'mode': 'local'})
        if storage != {'mode': 'local'}:
            raise EvidenceError('required remote durability unproved; explicit offline export only')
        self.controller = controller
        root = Path(config['state_directory']).parent / 'evidence'
        options = config.get('evidence_limits', {})
        if type(options) is not dict or not set(options) <= {'total_bytes', 'generation_bytes', 'slots', 'worker_timeout'}:
            raise EvidenceError('trusted evidence limit config')
        self.host = EvidenceHost(root, **options)
        self.bindings = {}
        self.local_losses = {}
        self.loss_unknown = set()
        self.host.loss_provider = self._loss_view
        self.lock = threading.Lock()
        self.events = queue.Queue(maxsize=256)
        controller.subscribe(self.events)
        self.thread = threading.Thread(target=self._drain, name='evidence-events', daemon=True)
        self.thread.start()

    def _loss_view(self, generation):
        with self.lock:
            entry = self.bindings.get(generation)
            if entry is None:
                return None
            local = self.local_losses.get(generation, 0)
            unknown = generation in self.loss_unknown
        count, source_unknown = (self.controller.event_loss_snapshot(entry.epoch, generation)
                                 if hasattr(self.controller, 'event_loss_snapshot') else (0, True))
        return min(2**63-1, local + count), unknown or source_unknown

    def _save_loss(self, generation, *, closed=False):
        with self.lock:
            entry = self.bindings.get(generation)
        if entry is None:
            return
        count, unknown = self._loss_view(generation)
        # A separate/crash reader cannot prove source pipes/queues drained.
        # Keep durable unknown even after terminal; the live report can supply
        # exact current counts. Never certify completeness across process loss.
        self.host.loss_state(entry.binding, entry.epoch, count, True)

    def _drain(self):
        while True:
            event = self.events.get()
            intentional = False
            generation = event.get('generation')
            try:
                generation = event.get('generation')
                with self.controller.lock:
                    current = self.controller.data['generations'].get(generation)
                    if current is None or event.get('epoch') != self.controller.data['epoch']:
                        continue
                    context = self.controller.context(current)
                kind = event.get('kind')
                if kind == 'allocated':
                    intentional = True
                    continue  # no evidence lease exists during bootstrap
                with self.controller.lock:
                    intentional = (current.get('state') in ('terminal', 'reaped') or
                                   lease_clock() >= current['hard_deadline']) and kind not in ('terminal', 'reaped')
                if intentional:
                    continue  # deliberately rejected late callback, not overload
                if kind in ('terminal', 'reaped'):
                    self.event(context, source='lifecycle', final_lifecycle=kind)
                elif kind == 'proxy':
                    self.event(context, source='proxy', requested_host=event.get('requested_host'),
                               port=event.get('port'), verdict=event.get('verdict'))
                elif kind == 'bypass':
                    self.event(context, source='bypass', counters=event.get('counters'))
                else:
                    self.event(context, source='lifecycle')
            except Exception:
                if not intentional:
                    with self.lock:
                        if generation in self.bindings:
                            self.local_losses[generation] = min(2**63-1, self.local_losses.get(generation, 0) + 1)
            finally:
                try:
                    self._save_loss(generation, closed=(intentional and event.get('kind') != 'allocated') or event.get('kind') in ('terminal', 'reaped'))
                except Exception:
                    with self.lock:
                        if generation in self.bindings:
                            self.loss_unknown.add(generation)
                self.events.task_done()

    def _current(self, context, *, active):
        """Check exact current controller source while caller is in host process.

        HTTP body never reaches this function as context. Controller RLock is
        shared with admission/terminal state; it is never held during collection.
        """
        if type(context) is not dict:
            raise EvidenceError('trusted controller context required')
        controller = self.controller
        with controller.lock:
            generation = context.get('generation')
            current = controller.data['generations'].get(generation)
            if current is None or controller.context(current) != context:
                raise EvidenceError('stale or unrelated controller context')
            manifest = context.get('manifest')
            if (type(manifest) is not dict or manifest.get('generation') != generation or
                manifest.get('pool') != context.get('pool') or manifest.get('attachment') != context.get('attachment') or
                manifest.get('deadline') != current.get('hard_deadline')):
                raise EvidenceError('actual trusted manifest required')
            if active and (current.get('state') != 'active' or lease_clock() >= manifest['deadline']):
                raise EvidenceError('controller terminal or expired')
            fingerprint = hashlib.sha256(canonical(context)).hexdigest()
            return fingerprint, context['epoch'], manifest

    def admit(self, context):
        fingerprint, epoch, manifest = self._current(context, active=True)
        generation = context['generation']
        remaining = manifest['deadline'] - lease_clock()
        if not math.isfinite(remaining) or remaining < 1:
            raise EvidenceError('insufficient evidence lease')
        with self.lock:
            if generation in self.bindings:
                raise EvidenceError('duplicate evidence admission')
            # Unknown guest identity is explicitly advisory, never manifest source.
            binding = self.host.admit(generation, context['pool'], manifest['source_sha'],
                _t11.Context('unknown/unknown', '0', '1', 'uncorrelated'), manifest,
                ttl=min(3600, int(remaining)))
            self.bindings[generation] = Entry(binding, fingerprint, epoch, manifest['deadline'])
        self._save_loss(generation)  # required before ACK; crash => unknown
        return binding

    def _entry(self, context, *, active):
        fingerprint, epoch, _ = self._current(context, active=active)
        with self.lock:
            entry = self.bindings.get(context['generation'])
            if entry is None or entry.fingerprint != fingerprint or entry.epoch != epoch:
                raise EvidenceError('no trusted generation binding')
            return entry

    def handle(self, context, body, content_type):
        try:
            entry = self._entry(context, active=True)
            receipt = self.host.handle(entry.binding, content_type, body)
            return 200, canonical(receipt)
        except Exception:
            return 403, b'{"error":"evidence not accepted"}'

    def revoke(self, context):
        # Controller already persisted terminal and withdrew ingress. Context is
        # unchanged across terminal transitions; no lock across worker collection.
        fingerprint, epoch, _ = self._current(context, active=False)
        with self.lock:
            entry = self.bindings.get(context['generation'])
            if entry is None:
                # Required manifest admission may have failed before a Binding
                # existed. Controller must still complete ingress/reap fencing.
                return
            if entry.fingerprint != fingerprint or entry.epoch != epoch:
                raise EvidenceError('stale revocation context')
        self.host.revoke(entry.binding)

    def event(self, context, **fields):
        final = fields.get('final_lifecycle') is not None
        entry = self._entry(context, active=not final)
        self.host.event(entry.binding, **fields)


def create(config, controller=None, *, event_source=None):
    """Required startup API. Never catches import/storage/quota errors as success.

    event_source is the actual current controller (runtime lane keyword contract).
    """
    if controller is not None and event_source is not None:
        raise EvidenceError('ambiguous controller source')
    source = event_source if event_source is not None else controller
    if source is None:
        raise EvidenceError('actual controller required')
    return Adapter(config, source)
