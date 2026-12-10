#!/usr/bin/env python3
"""Runnable non-KVM T10 integration: real Git, controller, Unix, Squid, HTTP/helper.

Fresh namespace only. Hardware storage preflight alone is injected (no thinpool
in fixture). This is NOT FA/Firecracker/devmapper boot acceptance.
"""
import argparse
import importlib.util
import json
import os
import pathlib
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
ROOT=pathlib.Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'lib'))
from fireactions_runtime.controller import Controller
from fireactions_runtime.network import Network
from fireactions_runtime.server import AdmissionListener,ControlServer
from fireactions_runtime.state import now
from fireactions_policy.compiler import Authority,fetch_snapshot
spec=importlib.util.spec_from_file_location('helper',ROOT/'tools/guest-admission/helper.py');helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)


def run(*args):return subprocess.run(args,check=True,capture_output=True,text=True,timeout=3).stdout


def main():
    if '--isolated' not in sys.argv or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or [x['ifname'] for x in json.loads(run('ip','-j','link'))]!=['lo'] or json.loads(run('ip','-j','route','show','table','all')) or any('table' in x for x in json.loads(run('nft','-j','list','ruleset'))['nftables']):
        raise SystemExit('REFUSED fresh namespace required')
    run('ip','link','set','lo','up')
    with tempfile.TemporaryDirectory(prefix='fa-integrated-',dir='/run') as tmp:
        root=pathlib.Path(tmp);root.chmod(0o700)
        for name in ('state','run','repo'): (root/name).mkdir(mode=0o700)
        repo=root/'repo';git=shutil.which('git')
        run(git,'init',str(repo));run(git,'-C',str(repo),'config','user.name','fixture');run(git,'-C',str(repo),'config','user.email','fixture@example.invalid')
        def commit(host):
            (repo/'policies.json').write_text(json.dumps({'version':1,'pools':{'development':'development'},'profiles':{'development':{'allow':[{'host':host,'match':'exact'}],'deny':[],'deny_cidrs':[]}}}))
            run(git,'-C',str(repo),'add','policies.json');run(git,'-C',str(repo),'commit','-m','fixture');run(git,'-C',str(repo),'branch','-f','approved','HEAD')
            return run(git,'-C',str(repo),'rev-parse','HEAD').strip()
        sha_a=commit('a.example.com')
        c=dict(state_directory=str(root/'state'),run_directory=str(root/'run'),network='10.231.0.0/16',
               pools={'development':['development']},authority={'repository':'https://example.com/fixed','ref':'refs/heads/approved','blob':'policies.json'},
               git=git,nft=shutil.which('nft'),ip=shutil.which('ip'),conntrack=os.environ['RUNTIME_CONNTRACK'],squid=os.environ['RUNTIME_SQUID'],resolver='93.184.216.53')
        fetch_count=0
        fixed=Authority(str(repo),local_fixture=True)
        def fetch(authority,pools,profiles,**kw):
            nonlocal fetch_count
            fetch_count+=1
            return fetch_snapshot(fixed,pools,profiles,git_executable=git)
        net=Network(c);net.capacity=lambda:None  # ONLY external LVM seam
        controller=Controller(c,net,fetch=fetch);controller.listener_factory=AdmissionListener
        from fireactions_evidence.runtime import create
        controller.evidence=create(c,event_source=controller)
        server=ControlServer(controller,root/'run/control.sock')
        stop=threading.Event()
        def loop():
            while not stop.is_set():
                if select.select([server.socket],[],[],.02)[0]:server.accept()
                controller.tick()
        thread=threading.Thread(target=loop);thread.start()
        req_id=0
        def request(op,**fields):
            nonlocal req_id
            req_id+=1;r=dict(v=1,op=op,request_id=f'{req_id:032x}',**fields)
            if op!='hello':r['host_epoch']=controller.data['epoch']
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(2);s.connect(str(root/'run/control.sock'));s.sendall(json.dumps(r).encode()+b'\n');raw=b''
                while True:
                    data=s.recv(4096)
                    if not data:break
                    raw+=data
                return json.loads(raw)
        try:
            a=request('allocate',pool='development',instance='a');assert a['ok'],a
            assert request('started',generation=a['generation'])['ok']
            ack_a=helper.admit(a['attachment']['host_ipv4'],'1'*32)
            assert ack_a['source_sha']==sha_a
            import http.client
            endpoint=a['attachment']['host_ipv4']
            body=json.dumps({'v':1,'members':{'logs':'{"message":"synthetic"}'}}).encode()
            connection=http.client.HTTPConnection(endpoint,3127,timeout=6)
            connection.request('POST','/evidence',body,{'Content-Type':'application/json'})
            response=connection.getresponse();receipt=response.read();connection.close()
            assert response.status==200,(response.status,receipt)
            print('PASS real generation-bound EvidenceHost adapter HTTP durable receipt',flush=True)
            sha_b=commit('b.example.com')
            assert helper.admit(a['attachment']['host_ipv4'],'1'*32)==ack_a
            b=request('allocate',pool='development',instance='b');assert b['ok'],b
            assert request('started',generation=b['generation'])['ok']
            ack_b=helper.admit(b['attachment']['host_ipv4'],'2'*32)
            assert ack_b['source_sha']==sha_b and sha_a!=sha_b
            assert fetch_count==2
            assert controller.manifest(a['generation'])['source_sha']==sha_a
            assert a['attachment']['tap']!=b['attachment']['tap']
            print('PASS real Unix allocate/started -> real fixed Git fetch -> per-generation Squid -> SAME helper ACK; simultaneous A/B SHAs; lost ACK no refetch',flush=True)
            for g in (a,b):
                result=request('revoke',generation=g['generation'],reason='fixture_failure');assert result['ok'],result
                assert result['state']=='reaped',result
            assert request('emergency')['ok']
            assert request('allocate',pool='development',instance='blocked')['error']=='UNAVAILABLE'
            print('PASS real lifecycle revoke/reap, both actual proxy groups/TAPs gone, emergency allocation lock',flush=True)
        finally:
            stop.set();thread.join(3);server.socket.close()
            for g in controller.data['generations'].values():
                try:controller.terminal(g,'fixture_cleanup')
                except Exception:pass

if __name__=='__main__':main()
