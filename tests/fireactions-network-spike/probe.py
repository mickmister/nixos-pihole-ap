#!/usr/bin/env python3
"""Isolated real-TAP packet-path spike. No third-party Python dependencies."""
import argparse
import fcntl
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

TAP = 'spike0'
HOST, GUEST = '10.231.0.1', '10.231.0.2'
GMAC = bytes.fromhex('020000000002')
HM = bytes.fromhex('020000000001')


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, check=True,
                          capture_output=True, timeout=4).stdout


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def ipv4(dst, payload, proto=6, src=GUEST):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    h = struct.pack('!BBHHHBBH4s4s', 69, 0, 20 + len(payload), 1, 0, 64, proto, 0, a, b)
    return h[:10] + struct.pack('!H', checksum(h)) + h[12:] + payload


def tcp(dst, port, sport, seq, ack, flags, payload=b'', src=GUEST):
    h = struct.pack('!HHIIBBHHH', sport, port, seq, ack, 80, flags, 65535, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, 6, len(h + payload))
    h = h[:16] + struct.pack('!H', checksum(pseudo + h + payload)) + h[18:]
    return ipv4(dst, h + payload, src=src)


class Peer:
    def __init__(self, fd):
        self.fd = fd
        self.port = 40000

    def send(self, packet, mac=GMAC, kind=0x0800, dst=HM):
        os.write(self.fd, dst + mac + struct.pack('!H', kind) + packet)

    def receive(self, match, seconds=0.35):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if select.select([self.fd], [], [], max(0, end - time.monotonic()))[0]:
                p = os.read(self.fd, 65535)
                if match(p):
                    return p
        return None

    def arp(self, target=HOST, sender=GUEST, mac=GMAC):
        p = struct.pack('!HHBBH', 1, 0x0800, 6, 4, 1) + mac + socket.inet_aton(sender) + b'\0'*6 + socket.inet_aton(target)
        self.send(p, mac, 0x0806, b'\xff'*6)
        return self.receive(lambda p: len(p) >= 42 and p[12:14] == b'\x08\x06' and p[20:22] == b'\0\2')

    def request(self, dst=HOST, port=3128, src=GUEST, mac=GMAC, body=None):
        self.port += 1
        sport = self.port
        self.send(tcp(dst, port, sport, 100, 0, 2, src=src), mac)
        def match(p):
            return (len(p) >= 54 and p[12:14] == b'\x08\0' and p[23] == 6
                    and struct.unpack('!HH', p[34:38]) == (port, sport))
        reply = self.receive(match)
        if reply is None or reply[47] & 18 != 18:
            return None
        seq = struct.unpack('!I', reply[38:42])[0] + 1
        self.send(tcp(dst, port, sport, 101, seq, 16, src=src), mac)
        if body is None:
            return b'connected'
        self.send(tcp(dst, port, sport, 101, seq, 24, body, src), mac)
        result = bytearray()
        end = time.monotonic() + 2
        while time.monotonic() < end:
            p = self.receive(match, 0.2)
            if p is None:
                continue
            offset = 34 + ((p[46] >> 4) * 4)
            data = p[offset:]
            if data:
                result.extend(data)
                seq = struct.unpack('!I', p[38:42])[0] + len(data)
                self.send(tcp(dst, port, sport, 101 + len(body), seq, 16, src=src), mac)
            if b'fixture-upstream-ok' in result or b'403 Forbidden' in result:
                break
        return bytes(result)


class Listener:
    def __init__(self, address, handler):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(address)
        self.sock.listen(8)
        self.sock.settimeout(0.1)
        self.stop = threading.Event()
        self.errors = []
        self.handler = handler
        self.thread = threading.Thread(target=self.loop)
        self.thread.start()

    def loop(self):
        while not self.stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            with c:
                c.settimeout(2)
                try:
                    self.handler(c)
                except (OSError, AssertionError) as e:
                    self.errors.append(str(e))

    def close(self):
        self.stop.set()
        self.thread.join(3)
        self.sock.close()
        assert not self.thread.is_alive(), 'listener did not terminate'
        assert not self.errors, self.errors


class SimulatedStartFailure(Exception):
    """Controlled failure after fixture preparation, not an SDK/VMM failure."""


class FixtureResources:
    def __init__(self):
        self.fd = None
        self.listeners = []

    def cleanup(self):
        # Fence before releasing any listener/device. Absence is allowed, but
        # command/close errors are not swallowed or converted into success.
        names = [x['ifname'] for x in json.loads(run('ip', '-j', 'link'))]
        if TAP in names:
            run('ip', 'link', 'set', TAP, 'down')
        for listener in reversed(self.listeners):
            listener.close()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        assert TAP not in [x['ifname'] for x in json.loads(run('ip', '-j', 'link'))]
        # Guard removal only after device absence. Never globally flush rules.
        for family, table in [('netdev', 'spike_l2'), ('inet', 'spike_guard')]:
            if f'table {family} {table}' in run('nft', 'list', 'tables'):
                run('nft', 'delete', 'table', family, table)
        if 'up0' in [x['ifname'] for x in json.loads(run('ip', '-j', 'link'))]:
            run('ip', 'link', 'delete', 'up0')

    def verify_absent(self):
        assert self.fd is None, 'TAP FD still owned'
        assert all(not x.thread.is_alive() and x.sock.fileno() == -1
                   and x.stop.is_set() and not x.errors for x in self.listeners), 'listener not cleanly closed'
        assert sorted(x['ifname'] for x in json.loads(run('ip', '-j', 'link'))) == ['lo']
        assert not run('nft', 'list', 'tables').strip(), 'fixture tables remain'


def guard():
    return '''table netdev spike_l2 {
 counter badmac { }
 counter badarp { }
 counter badip { }
 counter badether { }
 chain ingress { type filter hook ingress device "spike0" priority -500; policy accept;
 ether saddr != 02:00:00:00:00:02 counter name badmac drop
 ether type arp arp saddr ether 02:00:00:00:00:02 arp saddr ip 10.231.0.2 arp daddr ip 10.231.0.1 arp operation { request, reply } accept
 ether type arp counter name badarp drop
 ether type ip ip saddr != 10.231.0.2 counter name badip drop
 ether type ip accept
 counter name badether drop
 }
}
table inet spike_guard {
 counter hostdeny { }
 counter forwarddeny { }
 counter proxyallow { }
 chain input { type filter hook input priority -100; policy accept;
 iifname "spike0" ip daddr 10.231.0.1 tcp dport 3128 counter name proxyallow accept
 iifname "spike0" counter name hostdeny drop
 }
 chain native_accept { type filter hook forward priority -200; policy accept; accept; }
 chain forward { type filter hook forward priority -100; policy accept;
 iifname "spike0" counter name forwarddeny drop
 }
}
'''


def counters():
    items = json.loads(run('nft', '-j', 'list', 'ruleset'))['nftables']
    return {x['counter']['name']: x['counter']['packets'] for x in items if 'counter' in x}


def check_denied(name, action, counter):
    before = counters()[counter]
    assert not action(), name + ': unexpectedly reachable'
    assert counters()[counter] > before, name + ': did not hit kernel deny counter'
    print('PASS', name, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--isolated', action='store_true')
    args = parser.parse_args()
    # PID 1 comparison alone is insufficient in containers. Also require an empty
    # disposable namespace: no interfaces other than lo, no routes, no nft tables.
    if (not args.isolated or os.readlink('/proc/self/ns/net') == os.readlink('/proc/1/ns/net')
            or sorted(x['ifname'] for x in json.loads(run('ip', '-j', 'link'))) != ['lo']
            or json.loads(run('ip', '-j', 'route', 'show', 'table', 'all'))
            or any('table' in x for x in json.loads(run('nft', '-j', 'list', 'ruleset'))['nftables'])):
        raise SystemExit('REFUSED: require deliberate fresh non-initial network namespace')
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('30s probe deadline')))
    signal.alarm(30)
    print('ISOLATED', os.readlink('/proc/self/ns/net'), flush=True)
    resources = FixtureResources()
    listeners = resources.listeners
    try:
        fd = resources.fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH', TAP.encode(), 0x0002 | 0x1000))
        run('ip', 'link', 'set', TAP, 'address', '02:00:00:00:00:01')
        run('ip', 'addr', 'add', HOST + '/30', 'dev', TAP)
        # Install deny boundary while TAP is DOWN, before first injected frame.
        run('nft', '-f', '-', data=guard())
        assert 'spike_l2' in run('nft', 'list', 'tables')
        run('ip', 'link', 'set', 'lo', 'up')
        run('ip', 'link', 'set', TAP, 'up')
        run('ip', 'link', 'add', 'up0', 'type', 'dummy')
        run('ip', 'addr', 'add', '93.184.216.33/24', 'dev', 'up0')
        run('ip', 'link', 'set', 'up0', 'up')
        # Only this namespace's forwarding switch, never host sysctls.
        with open('/proc/sys/net/ipv4/ip_forward', 'w') as f:
            f.write('1\n')
        peer = Peer(fd)
        check_denied('first frame wrong host port before listeners', lambda: peer.request(port=22), 'hostdeny')
        assert peer.arp(), 'valid ARP missing'
        print('PASS valid peer ARP', flush=True)
        check_denied('ARP wrong target', lambda: peer.arp(target='10.231.0.9'), 'badarp')
        check_denied('ARP forged sender', lambda: peer.arp(sender='10.231.0.6'), 'badarp')
        check_denied('MAC spoof', lambda: peer.request(mac=bytes.fromhex('020000000099')), 'badmac')
        check_denied('IPv4 spoof', lambda: peer.request(src='10.231.0.6'), 'badip')
        before = counters()['badether']
        peer.send(b'\x60' + b'\0'*59, kind=0x86dd)
        time.sleep(0.05)
        assert counters()['badether'] > before
        print('PASS IPv6 EtherType denied', flush=True)
        check_denied('direct forwarding despite earlier accept', lambda: peer.request(dst='93.184.216.34', port=443), 'forwarddeny')
        upstream = Listener(('127.0.0.1', 0), lambda c: c.sendall(b'fixture-upstream-ok'))
        listeners.append(upstream)
        def proxy(c):
            request = c.recv(1025)
            if request != b'CONNECT fixture.example:443 HTTP/1.1\r\n\r\n':
                c.sendall(b'HTTP/1.1 403 Forbidden\r\n\r\n')
                return
            with socket.create_connection(upstream.sock.getsockname(), timeout=1) as u:
                c.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n' + u.recv(128))
        listeners.append(Listener((HOST, 3128), proxy))
        # Real reachable disallowed listener: denial is not just lack of service.
        listeners.append(Listener((HOST, 3129), lambda c: c.sendall(b'wrong-listener')))
        with socket.create_connection((HOST, 3129), timeout=1) as control:
            assert control.recv(128) == b'wrong-listener'
        print('PASS wrong-listener positive control from trusted local socket', flush=True)
        check_denied('wrong host address', lambda: peer.request(dst='93.184.216.33'), 'hostdeny')
        check_denied('wrong live proxy listener', lambda: peer.request(port=3129), 'hostdeny')
        result = peer.request(body=b'CONNECT fixture.example:443 HTTP/1.1\r\n\r\n')
        assert result and b'200 Connection Established' in result and b'fixture-upstream-ok' in result, result
        print('PASS real TAP TCP CONNECT fixture relay', flush=True)
        result = peer.request(body=b'CONNECT denied.example:443 HTTP/1.1\r\n\r\n')
        assert result and b'403 Forbidden' in result, result
        print('PASS proxy authority negative control', flush=True)
        print('COUNTERS', json.dumps(counters(), sort_keys=True), flush=True)
        try:
            # Deliberately fail the synthetic start after TAP/listener preparation
            # and packet controls; only this exact failure enters the retry proof.
            raise SimulatedStartFailure('controlled post-preparation start failure')
        except SimulatedStartFailure as e:
            print('EXPECTED', str(e), flush=True)
            for attempt in (1, 2):
                resources.cleanup()
                resources.verify_absent()
                print(f'PASS full failed-start cleanup invocation {attempt}: TAP/FD absent, all listeners stopped/closed, tables/dummy absent', flush=True)
        print('PASS synthetic packet-path spike (NOT Firecracker/production acceptance)', flush=True)
    finally:
        resources.cleanup()
        # The same cleanup also handles unexpected failures; real errors propagate.
        # Namespace-local sysctls and lo state disappear with the namespace.


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, OSError, subprocess.SubprocessError) as e:
        print('FAIL', repr(e), file=sys.stderr, flush=True)
        sys.exit(1)
