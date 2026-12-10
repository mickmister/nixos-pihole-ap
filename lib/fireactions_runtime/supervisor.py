"""Independent, terminal liveness authority. Kernel grants expire in THREE seconds.

The supervisor never extends the immutable allocation+3600 ceiling. Controller
progress stalls >=3s or supervisor scheduling gaps >=2s terminally fence all
known generations. Kernel input AND proxy output permits expire even if BOTH
processes are SIGKILLed or wedged. No ESTABLISHED exception exists.
"""
import argparse
import json
import os
import pathlib
import signal
import subprocess
import time
from .config import load
from .network import Network
from .state import atomic, decode, now


class Supervisor:
    def __init__(self, config, backend=None):
        self.c = config
        self.net = backend or Network(config)
        self.epoch = None
        self.sequence = 0
        self.last_progress = now()
        self.last_cycle = now()
        self.known = {}
        self.terminal = set()
        self.failed = False

    def tick(self):
        t = now()
        if self.failed or t - self.last_cycle >= 2:
            raise ValueError('supervisor scheduling permit expired')
        self.last_cycle = t
        path = pathlib.Path(self.c['run_directory']) / 'progress.json'
        st = path.lstat()
        if st.st_uid != 0 or st.st_mode & 0o077 or st.st_size > 65536 or path.is_symlink():
            raise ValueError('invalid progress protection')
        p = decode(path.read_bytes())
        if set(p) != {'epoch', 'sequence', 'controller_pid', 'generations'} or type(p['sequence']) is not int or type(p['generations']) is not list or len(p['generations']) > 64:
            raise ValueError('invalid progress')
        if self.epoch is None:
            marker = pathlib.Path(self.c['run_directory']) / 'supervisor-epoch.json'
            if marker.exists() and decode(marker.read_bytes()).get('epoch') == p['epoch']:
                raise ValueError('supervisor restart cannot revive same epoch')
            # Exclusive service plus durable run marker: manual restart requires
            # a fresh reconciled controller epoch, never old ACK/permit replay.
            atomic(marker, {'epoch': p['epoch']})
            self.epoch = p['epoch']
        if p['epoch'] != self.epoch or p['sequence'] < self.sequence:
            raise ValueError('epoch/progress regression')
        os.kill(p['controller_pid'], 0)
        if p['sequence'] > self.sequence:
            self.sequence, self.last_progress = p['sequence'], t
        if t - self.last_progress >= 3:
            raise ValueError('controller stalled')
        current = set()
        rules = []
        for g in p['generations']:
            generation = g['generation']
            current.add(generation)
            if generation in self.terminal:
                raise ValueError('terminal generation revival')
            if not t < g['hard_deadline'] <= g['allocated_at'] + 3600 or not g['allocated_at'] <= t:
                raise ValueError('hard ceiling')
            if not g['started'] and t >= g['boot_deadline']:
                raise ValueError('boot deadline')
            manager = g.get('manager_identity')
            if manager:
                fields = pathlib.Path(f'/proc/{manager["pid"]}/stat').read_text().rsplit(')', 1)[1].split()
                if fields[19] != manager['start_ticks'] or fields[0] == 'Z':
                    raise ValueError('manager identity lost')
            old = self.known.get(generation)
            if old:
                for key in ('attachment', 'uids', 'allocated_at', 'boot_deadline', 'manager_identity'):
                    if old.get(key) != g.get(key):
                        raise ValueError('identity mutation')
                if old['state'] == 'active' and old['hard_deadline'] != g['hard_deadline']:
                    raise ValueError('active lease mutation')
                if old['hard_deadline'] != g['hard_deadline'] and not (old['state'] != 'active' and g['state'] == 'active'):
                    raise ValueError('deadline extension')
            self.known[generation] = g
            milliseconds = max(1, min(3000, int((g['hard_deadline'] - t)*1000)))
            ports = [3127, 3128] + ([3129] if g['state'] == 'active' else [])
            for port in ports:
                rules.append(f'update element inet fireactions_runtime ingress {{ "{g["attachment"]["tap"]}" . {port} timeout {milliseconds}ms }}')
            for uid in g['uids'][:2 if g['state'] == 'active' else 1]:
                rules.append(f'update element inet fireactions_runtime egress {{ {uid} timeout {milliseconds}ms }}')
                rules.append(f'update element inet fireactions_runtime replies {{ {uid} timeout {milliseconds}ms }}')
        for generation in self.known.keys() - current:
            self.net.fence(self.known[generation])
            self.terminal.add(generation)
        if rules:
            # nft userspace has no 'update element' command. Atomic flush+add
            # has no packet-visible empty interval; the new elements still have
            # independent kernel timers. No controller thread renews them.
            self.net.nft('flush set inet fireactions_runtime ingress\nflush set inet fireactions_runtime egress\nflush set inet fireactions_runtime replies\n' + '\n'.join(rules).replace('update element ', 'add element ') + '\n')

    def fence(self):
        self.failed = True
        # Stop renewal first, then withdraw all permits in one atomic batch.
        # Even if this command wedges/fails, existing kernel timers expire.
        try:
            self.net.nft('flush set inet fireactions_runtime ingress\nflush set inet fireactions_runtime egress\nflush set inet fireactions_runtime replies\n')
        finally:
            for g in self.known.values():
                self.terminal.add(g['generation'])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    parser.add_argument('--no-systemd', action='store_true', help='isolated tests only; never host namespace')
    args = parser.parse_args()
    if args.no_systemd and os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net'):
        raise SystemExit('REFUSED host namespace')
    supervisor = Supervisor(load(args.config))
    # Controller writes first progress before supervisor service starts.
    try:
        while True:
            supervisor.tick()
            time.sleep(.2)
    finally:
        try:
            supervisor.fence()
        finally:
            if not args.no_systemd:
                subprocess.run(['systemctl', '--no-block', 'stop', 'fireactions-manager.service',
                                'fireactions-controller.service'], check=True, timeout=1)


if __name__ == '__main__':
    main()
