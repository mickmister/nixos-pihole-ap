"""Fault proof through actual TAP, Squid CONNECT and retained TCP sessions."""
import json
import os
import pathlib
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from fireactions_runtime.state import atomic, now


class Tunnel:
    def __init__(self, peer, spike, port):
        self.peer,self.spike,self.port=peer,spike,port
        peer.port+=1;self.sport=peer.port;self.seq=100;self.ack=0
        p=None
        for _ in range(4):
            self.send(2)
            p=self.receive(.5)
            if p is not None and p[47]&18==18:break
        assert p is not None and p[47]&18==18,'SYN-ACK missing'
        self.seq+=1;self.ack=struct.unpack('!I',p[38:42])[0]+1;self.send(16)
        body=b'CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n'
        self.send(24,body);self.seq+=len(body)
        self.marker=False
    def send(self,flags,body=b''):
        self.peer.send(self.spike.tcp(self.spike.HOST,self.port,self.sport,self.seq,self.ack,flags,body))
    def receive(self,seconds):
        return self.peer.receive(lambda p:len(p)>=54 and p[12:14]==b'\x08\0' and p[23]==6 and struct.unpack('!HH',p[34:38])==(self.port,self.sport),seconds)
    def pump(self,seconds):
        p=self.receive(seconds)
        if p is None:return False
        offset=34+((p[46]>>4)*4);body=p[offset:]
        if body:
            self.ack=struct.unpack('!I',p[38:42])[0]+len(body)
            try:self.send(16)
            except OSError as exc:
                # Terminal fencing administratively downs TAP. Buffered
                # pre-fence frames are not a usable acknowledged session.
                if exc.errno not in (5,19):raise
                return False
            if b'fixture-stream' in body:
                self.marker=True;return True
        return False


def prove(net,c,g,peer,spike):
    directory=pathlib.Path(c['run_directory']);config=directory/'supervisor.json'
    config.write_text(json.dumps(c));config.chmod(0o600)
    env=dict(os.environ,PYTHONPATH=str(pathlib.Path(__file__).resolve().parents[2]/'lib'),PYTHONDONTWRITEBYTECODE='1')
    progress_script='''import json,time,sys
from fireactions_runtime.state import atomic
p=json.load(open(sys.argv[1]))
while True:p['sequence']+=1;atomic(sys.argv[2],p);time.sleep(.1)
'''
    supervisor_script='''import json,time,sys
from fireactions_runtime.supervisor import Supervisor
s=Supervisor(json.load(open(sys.argv[1])))
try:
 while True:s.tick();time.sleep(.1)
finally:s.fence()
'''
    # Reuse same immutable baseline+run proxy children; no global reload.
    net.start_proxy(g,3129,{'allow':[['github.com','exact']], 'deny':[],'deny_cidrs':[]})
    g['state']='active';g['hard_deadline']=g['allocated_at']+3600
    for fault,port in [('controller-SIGKILL',3128),('controller-SIGSTOP',3129),('supervisor-SIGKILL',3128),('supervisor-SIGSTOP',3129)]:
        payload={'epoch':__import__('secrets').token_hex(16),'sequence':1,'controller_pid':os.getpid(),'generations':[{k:g[k] for k in ('generation','attachment','uids','allocated_at','boot_deadline','hard_deadline','started','state')}]}
        source=directory/'payload-squid.json';source.write_text(json.dumps(payload))
        progress=directory/'progress.json';atomic(progress,payload)
        controller=subprocess.Popen([sys.executable,'-c',progress_script,str(source),str(progress)],env=env)
        supervisor=subprocess.Popen([sys.executable,'-c',supervisor_script,str(config)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        upstream=socket.socket();upstream.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);upstream.bind(('93.184.216.34',443));upstream.listen();upstream.settimeout(4)
        stop=threading.Event();accepted=[]
        def stream():
            try:
                connection,_=upstream.accept();accepted.append(connection)
                while not stop.is_set():
                    connection.sendall(b'fixture-stream\n');time.sleep(.03)
            except OSError:pass
        thread=threading.Thread(target=stream);thread.start()
        try:
            time.sleep(.3)
            tunnel=Tunnel(peer,spike,port)
            end=now()+3
            while now()<end and not tunnel.marker:tunnel.pump(.1)
            assert tunnel.marker,('Squid tunnel positive control failed',fault)
            target=controller if fault.startswith('controller') else supervisor
            os.kill(target.pid,signal.SIGKILL if fault.endswith('SIGKILL') else signal.SIGSTOP)
            start=last=now()
            while now()-start<7:
                if tunnel.pump(.1):last=now()
            assert last-start<6.5 and now()-last>.5,(fault,last-start)
            print(f'PASS actual Squid established CONNECT port {port} {fault}: last usable packet {last-start:.3f}s (<10s), restart disabled',flush=True)
        finally:
            stop.set();upstream.close()
            for s in accepted:s.close()
            for p in (controller,supervisor):
                if p.poll() is None:p.kill()
                p.wait(timeout=2)
            thread.join(2)
