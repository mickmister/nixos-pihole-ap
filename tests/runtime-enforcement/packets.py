#!/usr/bin/env python3
"""Real TAP + actual pinned Squid + timed kernel permits. Isolated namespace only."""
import argparse
import importlib.util
import json
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time
ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'lib'))
from fireactions_runtime.network import Network
from fireactions_runtime.state import now
from fireactions_runtime.supervisor import Supervisor
from fireactions_policy.compiler import BASELINE
spec=importlib.util.spec_from_file_location('spike',ROOT/'tests/fireactions-network-spike/probe.py')
spike=importlib.util.module_from_spec(spec); spec.loader.exec_module(spike)


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--isolated',action='store_true'); args=parser.parse_args()
    if not args.isolated or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or [x['ifname'] for x in json.loads(spike.run('ip','-j','link'))]!=['lo'] or json.loads(spike.run('ip','-j','route','show','table','all')) or any('table' in x for x in json.loads(spike.run('nft','-j','list','ruleset'))['nftables']):
        raise SystemExit('REFUSED require fresh empty disposable netns')
    signal.signal(signal.SIGALRM,lambda *_: (_ for _ in ()).throw(TimeoutError('120s test bound'))); signal.alarm(120)
    with tempfile.TemporaryDirectory(prefix='fa-packet-') as tmp:
        os.chmod(tmp,0o700)
        c={'nft':'/usr/sbin/nft','ip':'/usr/sbin/ip','conntrack':os.environ.get('RUNTIME_CONNTRACK','/usr/sbin/conntrack'),
           'squid':os.environ['RUNTIME_SQUID'], 'run_directory':tmp,'resolver':'93.184.216.53'}
        net=Network(c)
        net.initialize()
        if os.environ.get('RUNTIME_NATIVE_FIREWALL'):
            subprocess.run(['bash','-e',os.environ['RUNTIME_NATIVE_FIREWALL']],check=True,timeout=15)
            print('PASS loaded actual evaluated NixOS host firewall script (including ESTABLISHED early accept)',flush=True)
        spike.run('ip','link','set','lo','up')
        spike.run('ip','link','add','up0','type','dummy')
        spike.run('ip','addr','add','93.184.216.34/24','dev','up0')
        spike.run('ip','addr','add','93.184.216.53/24','dev','up0')
        spike.run('ip','link','set','up0','up')
        # Static public DNS answers supplied ONLY in isolated namespace. No
        # production ceiling relaxation or real internet route exists.
        import threading, struct
        dns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); dns.bind(('93.184.216.53',53)); dns.settimeout(.2)
        stopped=threading.Event()
        dns_address=['93.184.216.34']
        def dns_loop():
            while not stopped.is_set():
                try: data, addr=dns.recvfrom(1024)
                except socket.timeout: continue
                except OSError: return
                end=data.find(b'\0',12)+5
                # Return A record for A queries; IPv6 queries get empty response.
                qtype=struct.unpack('!H',data[end-4:end-2])[0]
                answer=(b'\xc0\x0c'+struct.pack('!HHIH',1,1,0,4)+socket.inet_aton(dns_address[0])) if qtype==1 else b''
                response=data[:2]+b'\x81\x80'+struct.pack('!HHHH',1,1 if answer else 0,0,0)+data[12:end]+answer
                dns.sendto(response,addr)
        thread=threading.Thread(target=dns_loop); thread.start()
        g={'generation':'a'*32,'pool':'development','instance':'fixture','uids':[40000,40001],
           'attachment':dict(tap='fa0123456789ab',host_ipv4=spike.HOST,guest_ipv4=spike.GUEST,guest_mac='02:00:00:00:00:02'),
           'baseline':BASELINE,'allocated_at':now(),'boot_deadline':now()+60,'hard_deadline':now()+900,'started':True,'state':'bootstrap'}
        try:
            net.prepare(g)
            # Fixture TAP peer expects fixed host MAC; production owns its MAC.
            spike.HM=bytes.fromhex('020000000001')
            from tap_peer import open_tap,peer_class
            assert net.resources[g['generation']]['fd'] is None
            peer_fd=open_tap(g['attachment']['tap'])
            peer=peer_class(spike.Peer)(peer_fd)
            print('PASS independent Firecracker 1.18 flags opener, allocation queue closed',flush=True)
            assert peer.arp()
            assert not peer.request(), 'closed staging listener accessible'
            print('PASS no listener ingress before kernel grant',flush=True)
            # Mature proxy denies IP literal without contacting any upstream.
            def permits(port=3128):
                net.nft('flush set inet fireactions_runtime ingress\nflush set inet fireactions_runtime egress\n'+
                        f'add element inet fireactions_runtime ingress {{ "{g["attachment"]["tap"]}" . {port} timeout 3s }}\n'+
                        'add element inet fireactions_runtime egress { 40000 timeout 3s, 40001 timeout 3s }\n'+
                        'flush set inet fireactions_runtime replies\nadd element inet fireactions_runtime replies { 40000 timeout 3s, 40001 timeout 3s }\n')
            permits()
            result=peer.request(body=b'CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n')
            assert result and b'403' in result,result
            print('PASS actual Squid IP literal denied over actual TAP',flush=True)
            for authority in (b'github.com:80', b'user@github.com:443', b'example.invalid:443'):
                permits()
                denied=peer.request(body=b'CONNECT '+authority+b' HTTP/1.1\r\nHost: '+authority+b'\r\n\r\n')
                assert denied and denied.startswith((b'HTTP/1.1 403 ', b'HTTP/1.1 400 ')),(authority,denied)
            print('PASS actual Squid wrong-port/userinfo/nonallow authority denial',flush=True)
            permits()
            assert not peer.request(mac=bytes.fromhex('020000000099'))
            permits()
            assert not peer.request(src='10.231.0.6')
            print('PASS actual TAP source MAC/IP spoof denied',flush=True)
            permits()
            assert not peer.request(port=22),'host management reachable'
            permits()
            assert not peer.request(dst='10.231.0.5'),'cross-listener/lateral reachable'
            permits()
            assert not peer.request(dst='93.184.216.34',port=443),'direct WAN reachable'
            print('PASS forbidden management/lateral/direct-WAN despite native early accepts',flush=True)
            # Real allowed CONNECT reaches synthetic public upstream through DNS.
            upstream=spike.Listener(('93.184.216.34',443), lambda c:c.sendall(b'fixture-upstream-ok'))
            try:
                permits()
                result=peer.request(body=b'CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n')
                assert result and b'200 Connection established' in result and b'fixture-upstream-ok' in result,result
                print('PASS real Squid CONNECT/TAP/public synthetic DNS+upstream',flush=True)
            finally: upstream.close()
            # Same permitted domain now resolves private: mature proxy and
            # independent UID output ceiling must reject; no rebinding escape.
            dns_address[0]='127.0.0.1';time.sleep(5.2);permits()
            denied=peer.request(body=b'CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n')
            assert denied and b'403' in denied,denied
            print('PASS allowlisted name rebound to loopback denied by actual Squid',flush=True)
            dns_address[0]='93.184.216.34';time.sleep(5.2)
            permits(); start=now(); time.sleep(3.2)
            assert not peer.request(), 'expired ingress still accessible'
            assert now()-start<5
            print('PASS timed kernel ingress expiry with no renewer',flush=True)
            from tunnels import prove
            prove(net, c, g)
            from squid_tunnels import prove as prove_squid
            prove_squid(net, c, g, peer, spike)
            net.fence(g)
            permits()  # stale supervisor grant must not override terminal deny
            # Bring link up in this adversarial test to prove permanent deny,
            # not merely link-down protection.
            spike.run('ip','link','set',g['attachment']['tap'],'up')
            assert not peer.request()
            print('PASS terminal deny dominates stale supervisor renewal',flush=True)
            os.close(peer_fd)
            peer_fd=None
            net.reap(g)
            assert g['attachment']['tap'] not in [x['ifname'] for x in json.loads(spike.run('ip','-j','link'))]
            print('PASS proxy process-group and TAP reaped',flush=True)
        finally:
            if 'peer_fd' in locals() and peer_fd is not None:os.close(peer_fd)
            stopped.set(); dns.close(); thread.join(1)
            if g['generation'] in net.resources:
                try: net.reap(g)
                except Exception: pass

if __name__=='__main__': main()
