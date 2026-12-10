"""Root Unix control and generation-bound HTTP ingress with fixed quotas."""
import argparse
import concurrent.futures
import json
import os
import pathlib
import select
import signal
import socket
import struct
import threading
import time
from .config import load
from .controller import Controller, Denied
from .network import Network
from .state import decode, protected_directory, now


class AdmissionListener:
    def __init__(self, controller, generation):
        self.controller, self.generation = controller, generation
        g = controller.data['generations'][generation]
        self.socket = socket.socket()
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind((g['attachment']['host_ipv4'], 3127))
        self.socket.listen(8)
        self.socket.settimeout(.2)
        self.closed = False
        self.connections = set()
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(2)
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def close(self):
        self.closed = True
        self.socket.close()
        with self.lock:
            for c in self.connections:
                try:
                    c.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                c.close()
        # Do not join workers under lifecycle lock: late workers are terminal
        # fenced, and no ACK can authorize after generation teardown.

    def loop(self):
        while not self.closed:
            try:
                c, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if not self.slots.acquire(blocking=False):
                c.close()
                continue
            with self.lock:
                self.connections.add(c)
            threading.Thread(target=self.handle, args=(c,), daemon=True).start()

    def handle(self, c):
        evidence = False
        try:
            deadline = now()+5
            c.settimeout(2)
            raw = bytearray()
            while b'\r\n\r\n' not in raw:
                if len(raw) >= 8192 or now() >= deadline:
                    raise ValueError('header bound')
                b = c.recv(min(1024, 8192-len(raw)))
                if not b:
                    raise ValueError('EOF')
                raw.extend(b)
            header, body = bytes(raw).split(b'\r\n\r\n', 1)
            lines = header.decode('ascii').split('\r\n')
            if lines[0] not in ('POST /admit HTTP/1.1', 'POST /evidence HTTP/1.1'):
                raise ValueError('fixed endpoint')
            headers = {}
            for line in lines[1:]:
                key, value = line.split(':', 1)
                key = key.lower()
                if key in headers or key not in {'host', 'content-type', 'content-length', 'connection', 'accept-encoding', 'user-agent', 'accept'}:
                    raise ValueError('header schema')
                headers[key] = value.strip()
            if headers.get('accept-encoding', 'identity') != 'identity':
                raise ValueError('compression forbidden')
            if not {'host', 'content-type', 'content-length'} <= headers.keys() or headers['content-type'] != 'application/json':
                raise ValueError('headers')
            if not headers['content-length'].isdigit():
                raise ValueError('length')
            length = int(headers['content-length'])
            evidence = lines[0].startswith('POST /evidence ')
            if not 1 <= length <= (4*1024*1024+4096 if evidence else 256) or len(body) > length:
                raise ValueError('body bound')
            body_deadline = now()+5
            if len(lines) > 33:
                raise ValueError('header count')
            while len(body) < length:
                if now() >= body_deadline:
                    raise ValueError('body deadline')
                part = c.recv(min(65536, length-len(body)))
                if not part:
                    raise ValueError('EOF')
                body += part
            controller = self.controller
            if evidence:
                with controller.lock:
                    g = controller.data['generations'][self.generation]
                    controller.live(g)
                    if g['state'] != 'active' or controller.evidence is None:
                        raise Denied('UNAVAILABLE')
                    context = controller.context(g)
                # Adapter owns bounded provider execution; no guest-selected
                # generation/pool/context is copied into trusted arguments.
                status, response = controller.evidence.handle(context, body, headers['content-type'])
                with controller.lock:
                    controller.live(g)
            else:
                response = controller.admit(self.generation, decode(body))
                status = 200
                response = json.dumps(response).encode()
            if type(status) is not int or status not in (200, 400, 403, 409, 413, 429, 503) or type(response) is not bytes or len(response) > 65536:
                raise ValueError('adapter response')
            c.sendall(f'HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {len(response)}\r\nConnection: close\r\n\r\n'.encode()+response)
        except (ValueError, Denied, OSError, KeyError):
            if not evidence:
                try:
                    with self.controller.lock:
                        self.controller.terminal(self.controller.data['generations'][self.generation], 'hook_failure')
                except Exception:
                    pass  # kernel expiry independently closes unconfirmed fence
            try:
                c.sendall(b'HTTP/1.1 503 Denied\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            except OSError:
                pass
        finally:
            with self.lock:
                self.connections.discard(c)
            c.close()
            self.slots.release()


class ControlServer:
    def __init__(self, controller, path):
        self.controller = controller
        self.path = pathlib.Path(path)
        protected_directory(self.path.parent)
        if self.path.exists():
            if not self.path.is_socket() or self.path.lstat().st_uid != 0:
                raise ValueError('unexpected socket path')
            self.path.unlink()
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.bind(str(path))
        self.path.chmod(0o600)
        self.socket.listen(8)
        self.slots = threading.BoundedSemaphore(8)
        self.socket.setblocking(False)

    def accept(self):
        c, _ = self.socket.accept()
        # Peer auth precedes framing, parsing and all state disclosure.
        pid, uid, _ = struct.unpack('3i', c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0 or not self.slots.acquire(blocking=False):
            c.close()
            return
        try:
            ticks = pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        except OSError:
            c.close()
            self.slots.release()
            return
        threading.Thread(target=self.handle, args=(c, {'pid': pid, 'start_ticks': ticks}), daemon=True).start()

    def handle(self, c, manager_identity):
        try:
            c.settimeout(2)
            end = now()+2
            raw = bytearray()
            while b'\n' not in raw:
                if now() >= end or len(raw) >= 4096:
                    raise ValueError('frame bound')
                chunk = c.recv(4097-len(raw))
                if not chunk:
                    raise ValueError('EOF')
                raw.extend(chunk)
            if not raw.endswith(b'\n') or raw.count(b'\n') != 1 or len(raw) > 4096:
                raise ValueError('framing')
            # Refuse arrays/deep protocol data before JSON recursion. Values
            # are only strings/integers/boolean, no nested objects permitted.
            req = decode(raw)
            if type(req) is not dict or any(type(v) not in (str, int, bool) for v in req.values()):
                raise ValueError('schema')
            result = self.controller.request(req, manager_identity=manager_identity)
            if now() >= end:
                return  # uncertain outcome: identical request-ID retry required
            data = json.dumps(result, separators=(',', ':')).encode()+b'\n'
            if len(data) > 4096:
                raise ValueError('response bound')
            c.sendall(data)
        except (ValueError, OSError, RecursionError):
            pass  # malformed/unauthorized peers get no disclosure
        finally:
            c.close()
            self.slots.release()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('root required')
    config = load(args.config)
    for key in ('state_directory', 'run_directory'):
        protected_directory(config[key])
    # Singleton protects shared ledger and backend against competing daemons.
    import fcntl
    lock = open(pathlib.Path(config['state_directory'])/'controller.lock', 'a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    progress_path = pathlib.Path(config['run_directory'])/'progress.json'
    if progress_path.exists():
        progress_path.unlink()  # no stale ready marker across epoch reconciliation
    controller = Controller(config, Network(config))
    controller.listener_factory = AdmissionListener
    # Required evidence adapter: import/storage failure aborts before readiness.
    from fireactions_evidence.runtime import create
    # Required manifest collector: import/storage/quota/adapter failure aborts
    # startup before control socket/ready, never an accepted unrecorded lease.
    controller.evidence = create(config, event_source=controller)
    server = ControlServer(controller, pathlib.Path(config['run_directory'])/'control.sock')
    controller.tick()
    running = True
    def stop(*_):
        nonlocal running
        running = False
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        while running:
            if select.select([server.socket], [], [], .1)[0]:
                server.accept()
            controller.tick()
    finally:
        # Cooperative stop helps cleanup; crash safety comes from timed kernel
        # permits and independent supervisor, NOT this finally.
        with controller.lock:
            controller.data['maintenance'] = True
            for g in controller.data['generations'].values():
                controller.terminal(g, 'shutdown')


if __name__ == '__main__':
    main()
