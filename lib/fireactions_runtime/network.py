"""Owned TAP + nftables + immutable unprivileged Squid processes.

Only called with host-generated validated ledger entries. Each subprocess has a
one-second bound. Never flush host rulesets or touch unrelated devices/tables.
"""
import fcntl
import ipaddress
import json
import os
import pathlib
import resource
import signal
import socket
import struct
import subprocess
import time
import threading
from fireactions_policy.compiler import NONPUBLIC
from .proxy import render
from .state import now


class Network:
    def __init__(self, config):
        self.c = config
        self.resources = {}

    def run(self, key, *args, data=None, timeout=1):
        return subprocess.run([self.c[key], *args], input=data, text=True,
                              capture_output=True, check=True, timeout=timeout).stdout

    def nft(self, rules):
        return self.run('nft', '-f', '-', data=rules)

    def initialize(self):
        # Startup deny before inspecting/reaping old resources. Atomically
        # replace ONLY the exclusively owned table; old UID egress remains
        # denied by this table until old children have been killed.
        tables = json.loads(self.run('nft', '-j', 'list', 'tables'))['nftables']
        exists = any(x.get('table', {}).get('family') == 'inet' and
                     x['table'].get('name') == 'fireactions_runtime' for x in tables)
        rules = ('delete table inet fireactions_runtime\n' if exists else '') + '''add table inet fireactions_runtime
add set inet fireactions_runtime ingress { type ifname . inet_service; flags timeout; timeout 3s; }
add set inet fireactions_runtime egress { type uid; flags timeout; timeout 3s; }
add set inet fireactions_runtime replies { type mark; flags timeout; timeout 3s; }
add set inet fireactions_runtime terminal_taps { type ifname; }
add set inet fireactions_runtime terminal_uids { type uid; }
add chain inet fireactions_runtime input { type filter hook input priority -50; policy accept; }
add chain inet fireactions_runtime forward { type filter hook forward priority -50; policy accept; }
add chain inet fireactions_runtime output { type filter hook output priority -50; policy accept; }
add chain inet fireactions_runtime proxy { }
add rule inet fireactions_runtime input iifname @terminal_taps counter drop
add rule inet fireactions_runtime input ct mark 40000-49999 ct mark != @replies counter drop
add rule inet fireactions_runtime input iifname "fa*" meta iifname . tcp dport @ingress accept
add rule inet fireactions_runtime input iifname "fa*" counter drop
add rule inet fireactions_runtime forward iifname "fa*" counter drop
add rule inet fireactions_runtime forward oifname "fa*" counter drop
add rule inet fireactions_runtime output meta skuid @terminal_uids counter drop
add rule inet fireactions_runtime output meta skuid 40000-49999 jump proxy
add rule inet fireactions_runtime proxy meta skuid @egress return
add rule inet fireactions_runtime proxy counter drop
'''
        self.nft(rules)

    def capacity(self):
        self.run('python', self.c['storage_check'])

    def prepare(self, g):
        a = g['attachment']
        name = a['tap']
        resource_entry = self.resources[g['generation']] = {'fd': None, 'children': []}
        fd = os.open('/dev/net/tun', os.O_RDWR | os.O_CLOEXEC)
        resource_entry['fd'] = fd
        # Pinned Firecracker 1.18.0 tap.rs opens IFF_TAP|NO_PI|VNET_HDR
        # (single queue). Persist device, then RELEASE allocation queue: the
        # external VMM is the sole opener/reader; never retain a competing FD.
        try:
            fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH', name.encode(), 0x0002 | 0x1000 | 0x4000))
            fcntl.ioctl(fd, 0x400454cb, 1)  # TUNSETPERSIST
        finally:
            os.close(fd)
            resource_entry['fd'] = None
        self.run('ip', 'link', 'set', name, 'address', '02:00:00:00:00:01')
        self.run('ip', 'addr', 'add', a['host_ipv4'] + '/30', 'dev', name)
        t = 'fa_' + g['generation']
        # All packets must match L2 identity, correct peer address and fixed
        # listeners, before any native INPUT or conntrack early accepts.
        self.nft(f'''add table netdev {t}
add chain netdev {t} ingress {{ type filter hook ingress device "{name}" priority -500; policy accept; }}
add rule netdev {t} ingress ether saddr != {a['guest_mac']} counter drop
add rule netdev {t} ingress ether type arp arp saddr ether {a['guest_mac']} arp saddr ip {a['guest_ipv4']} arp daddr ip {a['host_ipv4']} arp operation {{ request, reply }} accept
add rule netdev {t} ingress ether type arp counter drop
add rule netdev {t} ingress ether type ip ip protocol tcp tcp flags & (syn | ack) == syn limit rate over 10/second burst 20 packets counter drop
add rule netdev {t} ingress ether type ip ip saddr {a['guest_ipv4']} ip daddr {a['host_ipv4']} ip protocol tcp tcp dport {{ 3127, 3128, 3129 }} accept
add rule netdev {t} ingress counter drop
''')
        directory = pathlib.Path(self.c['run_directory']) / g['generation']
        directory.mkdir(mode=0o755)
        # Root owns immutable config directory; child PID files use /tmp.
        # Children cannot replace another listener's policy configuration.
        g['proxy_directory'] = str(directory)
        self.start_proxy(g, 3128, {'allow': g['baseline'], 'deny': [], 'deny_cidrs': []})
        self.run('ip', 'link', 'set', name, 'up')

    def guard_proxy(self, g, uid, profile):
        a = g['attachment']
        chain = 'u' + str(uid)
        nonpublic = ', '.join(str(n) for n in NONPUBLIC)
        # Guard evaluated for every output packet, including established
        # CONNECT tunnels. Resolver is scoped, IPv6 always denied.
        self.nft(f'''add chain inet fireactions_runtime {chain}
insert rule inet fireactions_runtime output meta skuid {uid} jump {chain}
add rule inet fireactions_runtime {chain} meta skuid @terminal_uids counter drop
add rule inet fireactions_runtime {chain} ct mark set {uid}
add rule inet fireactions_runtime {chain} meta skuid != @egress counter drop
add rule inet fireactions_runtime {chain} ip daddr {a['guest_ipv4']} tcp sport {{ 3128, 3129 }} accept
add rule inet fireactions_runtime {chain} ip daddr {self.c['resolver']} udp dport 53 accept
add rule inet fireactions_runtime {chain} ip daddr {self.c['resolver']} tcp dport 53 accept
add rule inet fireactions_runtime {chain} ip daddr {{ {nonpublic} }} counter drop
''')
        for cidr in profile['deny_cidrs']:
            net = ipaddress.ip_network(cidr)
            self.nft(f'add rule inet fireactions_runtime {chain} {"ip" if net.version == 4 else "ip6"} daddr {cidr} counter drop\n')
        self.nft(f'''add rule inet fireactions_runtime {chain} meta nfproto ipv4 tcp dport 443 accept
add rule inet fireactions_runtime {chain} counter drop
''')

    def start_proxy(self, g, port, profile):
        uid = g['uids'][0 if port == 3128 else 1]
        self.guard_proxy(g, uid, profile)
        directory = pathlib.Path(g['proxy_directory'])
        path = directory / f'{port}.conf'
        # Directory is readable by child but config remains immutable root data.
        read_fd, log_fd = os.pipe2(os.O_CLOEXEC)
        os.fchown(log_fd, uid, uid)  # Squid reopens inherited /proc/self/fd path
        # Bounded pipe, no disk/log retention; root drains canonical requested
        # CONNECT names/verdicts only into a bounded callback queue.
        os.set_blocking(read_fd, False)
        path.write_text(render(g['attachment']['host_ipv4'], port, profile,
                               self.c['resolver'], str(directory), log_fd))
        path.chmod(0o444)
        # Protected root0700 runtime ancestry must remain inaccessible to proxy
        # UID. Open immutable config as root and pass only this FD, not directory
        # traversal permission or the controller socket.
        config_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        def limits():
            resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
            resource.setrlimit(resource.RLIMIT_AS, (256*1024*1024, 256*1024*1024))
            resource.setrlimit(resource.RLIMIT_CPU, (3600, 3600))
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
        # Squid master/worker remain in one process group, owned and reaped.
        proc = subprocess.Popen([self.c['squid'], '-N', '-n', 'fa' + g['generation'][:24] + str(port), '-f', f'/proc/self/fd/{config_fd}'],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=(None if os.environ.get('FIREACTIONS_TEST_PROXY_STDERR') == '1' else subprocess.DEVNULL), start_new_session=True,
                                preexec_fn=limits, pass_fds=(config_fd, log_fd), env={'PATH': '/nonexistent', 'LANG': 'C'})
        os.close(config_fd)
        os.close(log_fd)
        threading.Thread(target=self._proxy_logs, args=(g, proc, read_fd), daemon=True).start()
        self.resources[g['generation']]['children'].append(proc)
        ticks = pathlib.Path(f'/proc/{proc.pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
        g.setdefault('proxy_processes', []).append({'pid': proc.pid, 'start_ticks': ticks})
        if hasattr(self, 'persist_child'):
            self.persist_child()
        # Readiness is TCP-listener existence, not an authorization grant.
        end = now() + 0.7
        while now() < end:
            if proc.poll() is not None:
                raise RuntimeError('proxy failed closed')
            # Inspect LISTEN state without granting staging egress. A TCP
            # health handshake would require an unauthorized output permit.
            address = socket.inet_aton(g['attachment']['host_ipv4'])[::-1].hex().upper()
            needle = f'{address}:{port:04X}'
            if any(line.split()[1] == needle and line.split()[3] == '0A'
                   for line in pathlib.Path('/proc/net/tcp').read_text().splitlines()[1:]):
                return
            time.sleep(.02)
        raise TimeoutError('proxy readiness')

    def _proxy_logs(self, g, proc, fd):
        pending = b''
        try:
            while proc.poll() is None:
                try:
                    data = os.read(fd, 4096)
                except BlockingIOError:
                    time.sleep(.02)
                    continue
                if not data:
                    break
                pending += data
                if len(pending) > 8192:
                    if hasattr(self, 'event_loss'):
                        self.event_loss(g, pending.count(b'\n'), unknown=True)
                    pending = b''
                while b'\n' in pending:
                    line, pending = pending.split(b'\n', 1)
                    parts = line.decode('ascii', 'ignore').split()
                    if len(parts) != 4 or parts[0] != 'CONNECT':
                        continue
                    authority = parts[1]
                    if not authority.endswith(':443'):
                        continue
                    host = authority[:-4].lower()
                    if not __import__('re').fullmatch(r'[a-z0-9.-]{1,253}', host):
                        continue
                    verdict = 'allowed' if parts[3] == '200' else 'denied'
                    if hasattr(self, 'emit'):
                        self.emit('proxy', g, requested_host=host, port=443, verdict=verdict)
        except Exception:
            if hasattr(self, 'event_loss'):
                self.event_loss(g, unknown=True)
            raise
        finally:
            if pending and hasattr(self, 'event_loss'):
                self.event_loss(g, unknown=True)
            os.close(fd)

    def counters(self, g):
        table = 'fa_' + g['generation']
        data = json.loads(self.run('nft', '-j', 'list', 'table', 'netdev', table))
        packets = bytes_ = 0
        for item in data['nftables']:
            rule = item.get('rule', {})
            if not any(x.get('drop') is None and 'drop' in x for x in rule.get('expr', [])):
                continue
            for expr in rule.get('expr', []):
                if 'counter' in expr:
                    packets += expr['counter']['packets']; bytes_ += expr['counter']['bytes']
        return {'dropped_packets': min(packets, 2**63-1), 'dropped_bytes': min(bytes_, 2**63-1)}

    def fence(self, g):
        a = g['attachment']
        # Permanent set membership dominates stale supervisor renewal. Sets
        # make terminal retries idempotent without unbounded rule accumulation.
        self.nft(f'''add element inet fireactions_runtime terminal_taps {{ "{a['tap']}" }}
add element inet fireactions_runtime terminal_uids {{ {g['uids'][0]}, {g['uids'][1]} }}
''')
        # Removing timed permits is first; no conntrack accept bypasses it.
        for port in (3127, 3128, 3129):
            self._delete_element('ingress', f'"{a["tap"]}" . {port}')
        for uid in g['uids']:
            self._delete_element('egress', str(uid))
        names = json.loads(self.run('ip', '-j', 'link'))
        if any(x['ifname'] == a['tap'] for x in names):
            self.run('ip', 'link', 'set', a['tap'], 'down')

    def _delete_element(self, name, element):
        # Query before deleting: absence is valid; malformed/failed queries are
        # not treated as proof. Atomic full-set replacement is NOT used.
        state = self.run('nft', 'list', 'set', 'inet', 'fireactions_runtime', name)
        try:
            self.nft(f'delete element inet fireactions_runtime {name} {{ {element} }}\n')
        except subprocess.CalledProcessError:
            # Expiry races are acceptable only when kernel confirms absence.
            result = subprocess.run([self.c['nft'], 'get', 'element', 'inet', 'fireactions_runtime', name,
                                     '{', element, '}'], capture_output=True, text=True, timeout=1)
            if result.returncode == 0 or 'No such file or directory' not in result.stderr:
                raise

    def reap(self, g):
        self.fence(g)
        r = self.resources.get(g['generation'], {'fd': None, 'children': []})
        for child in r['children']:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=.5)
        # Restart cleanup uses durable PID+start identity, never bare PID reuse.
        for owned in g.get('proxy_processes', []):
            path = pathlib.Path(f'/proc/{owned["pid"]}/stat')
            try:
                fields = path.read_text().rsplit(')', 1)[1].split()
                if fields[19] == owned['start_ticks'] and fields[0] != 'Z':
                    if os.getpgid(owned['pid']) != owned['pid']:
                        raise RuntimeError('proxy process group identity uncertain')
                    os.killpg(owned['pid'], signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
        # Cover crash between spawn and fsync of child PID: discover only
        # Squid with exact fixed service name AND immutable config path, never
        # caller-supplied command/path. Root-owned config + UID range is owned.
        services = {'fa' + g['generation'][:24] + str(port): str(pathlib.Path(self.c['run_directory']) / g['generation'] / f'{port}.conf') for port in (3128, 3129)}
        for p in pathlib.Path('/proc').iterdir():
            if not p.name.isdigit():
                continue
            try:
                args = [x.decode() for x in (p/'cmdline').read_bytes().split(b'\0') if x]
                if '-n' in args and '-f' in args:
                    service = args[args.index('-n')+1]
                    if service in services and (args[args.index('-f')+1] == services[service] or args[args.index('-f')+1].startswith('/proc/self/fd/')):
                        status = (p/'status').read_text()
                        uid = int(next(line for line in status.splitlines() if line.startswith('Uid:')).split()[1])
                        if uid not in g['uids'] or os.getpgid(int(p.name)) != int(p.name):
                            raise RuntimeError('orphan proxy identity uncertain')
                        os.killpg(int(p.name), signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
        # Discover only actual firecracker processes with the exact trusted
        # socket path passed by FA; never match arbitrary command substrings.
        expected = f'/var/lib/fireactions/pools/{g["pool"]}/{g["instance"]}.sock'
        for p in pathlib.Path('/proc').iterdir():
            if not p.name.isdigit():
                continue
            try:
                args = (p/'cmdline').read_bytes().split(b'\0')
                if b'--api-sock' in args and args[args.index(b'--api-sock')+1].decode() == expected:
                    fd = os.pidfd_open(int(p.name))
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    finally:
                        os.close(fd)
            except (FileNotFoundError, ProcessLookupError):
                pass
        for owned in g.get('proxy_processes', []):
            try:
                fields = pathlib.Path(f'/proc/{owned["pid"]}/stat').read_text().rsplit(')', 1)[1].split()
                if fields[19] == owned['start_ticks'] and fields[0] != 'Z':
                    raise RuntimeError('proxy reaping unconfirmed')
            except FileNotFoundError:
                pass
        if r['fd'] is not None:
            os.close(r['fd'])
            r['fd'] = None
        a = g['attachment']
        if any(x['ifname'] == a['tap'] for x in json.loads(self.run('ip', '-j', 'link'))):
            # A second single-queue opener fails EBUSY if VMM still owns it.
            fd = os.open('/dev/net/tun', os.O_RDWR | os.O_CLOEXEC)
            try:
                fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH', a['tap'].encode(), 0x5002))
                fcntl.ioctl(fd, 0x400454cb, 0)
            finally:
                os.close(fd)
            if any(x['ifname'] == a['tap'] for x in json.loads(self.run('ip', '-j', 'link'))):
                raise RuntimeError('TAP still owned')
        for ip in (a['guest_ipv4'], a['host_ipv4']):
            result = subprocess.run([self.c['conntrack'], '-D', '-s', ip], capture_output=True, timeout=1)
            if result.returncode not in (0, 1):
                raise RuntimeError('conntrack cleanup unconfirmed')
        tables = self.run('nft', 'list', 'tables')
        table = 'fa_' + g['generation']
        if f'table netdev {table}' in tables:
            self.run('nft', 'delete', 'table', 'netdev', table)
        # UID chains remain closed until next epoch; UIDs/slots never reused in
        # an epoch. This bounded retention avoids dangling-rule deletion races.

    def healthy(self, g):
        return all(p.poll() is None for p in self.resources[g['generation']]['children'])
