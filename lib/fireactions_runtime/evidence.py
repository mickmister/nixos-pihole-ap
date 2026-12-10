"""Runtime-owned adapter for the independently owned EvidenceHost API.

No guest-supplied context is used. Unknown GitHub IDs are explicitly advisory
placeholders until a separately trusted correlation feed exists.
"""
import json
import queue
import threading
from pathlib import Path
from .state import now


class Adapter:
    def __init__(self, config, controller):
        from fireactions_evidence.host import EvidenceHost, _t11
        self.Context = _t11.Context
        self.host = EvidenceHost(str(Path(config['state_directory']).parent / 'evidence'), worker_timeout=5)
        self.bindings = {}
        self.events = queue.Queue(maxsize=256)
        controller.subscribe(self.events)
        self.worker = threading.Thread(target=self.drain, daemon=True)
        self.worker.start()

    def admit(self, context):
        generation = context['generation']
        m = context['manifest']
        binding = self.host.admit(generation, context['pool'], m['source_sha'],
            self.Context('unknown/unknown', '0', '1', 'uncorrelated'), m,
            ttl=max(1, min(300, int(m['deadline']-now()))))
        self.bindings[generation] = binding

    def handle(self, context, body, content_type):
        receipt = self.host.handle(self.bindings[context['generation']], content_type, body)
        return 200, json.dumps(receipt, sort_keys=True, separators=(',', ':')).encode()

    def revoke(self, context):
        binding = self.bindings.get(context['generation'])
        if binding:
            self.host.revoke(binding)

    def drain(self):
        while True:
            event = self.events.get()
            try:
                binding = self.bindings.get(event['generation'])
                if binding:
                    self.host.event(binding, source='lifecycle')
            except Exception:
                pass  # reporting missingness cannot grant network authority
            finally:
                self.events.task_done()
