"""Established TCP proxy-egress outage proof with independent renewal process.

Called only by isolated packets.py after its empty-namespace safety gate. Real
kernel sockets stream marker bytes on simulated public IPv4, no internet route.
"""
import json
import os
import pathlib
import select
import signal
import socket
import subprocess
import sys
import threading
import time
from fireactions_runtime.state import atomic, now


def prove(net, config, g):
    # A minimal socket process stands in for Squid's already-authorized outbound
    # TCP half, isolating the kernel egress/reply guard proof from proxy parsing.
    # Earlier packets.py proves actual Squid ingress and CONNECT separately.
    script = '''import os,socket,time,sys
os.setgroups([]);os.setgid(40000);os.setuid(40000)
while True:
 s=socket.socket();s.settimeout(.5)
 try:s.connect(('93.184.216.34',443));break
 except OSError:s.close();time.sleep(.02)
print('CONNECTED',flush=True)
while True:
 try:
  s.sendall(b'x'); b=s.recv(4096)
  if b: print('DATA',flush=True)
 except TimeoutError: pass
 time.sleep(.03)
'''
    config_path = pathlib.Path(config['run_directory'])/'supervisor-test.json'
    # CLI config validation is packaging-specific; call the SAME Supervisor
    # class directly so the packet proof uses actual production renewal code.
    supervisor_script = '''import json,time,sys
from fireactions_runtime.supervisor import Supervisor
s=Supervisor(json.load(open(sys.argv[1])))
try:
 while True:s.tick();time.sleep(.1)
finally:s.fence()
'''
    config_path.write_text(json.dumps(config)); config_path.chmod(0o600)
    root = str(pathlib.Path(__file__).resolve().parents[2]/'lib')
    env = dict(os.environ, PYTHONPATH=root, PYTHONDONTWRITEBYTECODE='1')
    for fault in ('controller-SIGKILL', 'controller-SIGSTOP', 'supervisor-SIGKILL', 'supervisor-SIGSTOP'):
        # Simulate controller's actual atomic progress publication in separate
        # process; kill/hang it while supervisor independently keeps running.
        progress_script = '''import json,time,sys,os
from fireactions_runtime.state import atomic
p=json.load(open(sys.argv[1])); path=sys.argv[2]
while True:
 p['sequence']+=1;atomic(path,p);time.sleep(.1)
'''
        g2 = {k:g[k] for k in ('generation','attachment','uids','allocated_at','boot_deadline','hard_deadline','started','state')}
        payload={'epoch':__import__('secrets').token_hex(16),'sequence':1,'controller_pid':os.getpid(),'generations':[g2]}
        payload_path=pathlib.Path(config['run_directory'])/'payload.json'; payload_path.write_text(json.dumps(payload))
        progress_path=pathlib.Path(config['run_directory'])/'progress.json'
        atomic(progress_path,payload)
        controller=subprocess.Popen([sys.executable,'-c',progress_script,str(payload_path),str(progress_path)],env=env)
        supervisor=subprocess.Popen([sys.executable,'-c',supervisor_script,str(config_path)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        upstream=socket.socket();upstream.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);upstream.bind(('93.184.216.34',443));upstream.listen();upstream.settimeout(5)
        client=None; connection=None
        stop=threading.Event()
        def echo():
            try:
                connection.settimeout(.2)
                while not stop.is_set():
                    try:
                        b=connection.recv(4096)
                        if not b:return
                        connection.sendall(b)
                    except socket.timeout:continue
            except OSError:pass
        try:
            time.sleep(.3)
            client=subprocess.Popen([sys.executable,'-u','-c',script],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
            connection,_=upstream.accept()
            thread=threading.Thread(target=echo);thread.start()
            assert select.select([client.stdout],[],[],3)[0], 'no established stream'
            assert client.stdout.readline().strip()=='CONNECTED'
            assert select.select([client.stdout],[],[],3)[0], 'no tunnel data positive control'
            client.stdout.readline()
            target=controller if fault.startswith('controller') else supervisor
            os.kill(target.pid,signal.SIGKILL if fault.endswith('SIGKILL') else signal.SIGSTOP)
            start=now();last=start
            while now()-start<7:
                if select.select([client.stdout],[],[],.1)[0]:
                    line=client.stdout.readline()
                    if line.strip()=='DATA':last=now()
            assert last-start<6.5,(fault,last-start)
            # No egress/reply traffic remains usable, even established sockets.
            assert now()-last>0.5,(fault,'still flowing')
            print(f'PASS established stream {fault}: last usable data {last-start:.3f}s; observed 7s, restart disabled',flush=True)
        finally:
            stop.set()
            if connection:connection.close()
            upstream.close()
            for p in (client,controller,supervisor):
                if p and p.poll() is None:
                    p.kill()
                if p:p.wait(timeout=2)
            if 'thread' in locals():thread.join(1)
        # No stale supervisor state persists between independent fault cases.
