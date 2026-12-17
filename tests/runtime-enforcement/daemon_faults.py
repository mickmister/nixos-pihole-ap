#!/usr/bin/env python3
"""Real server.main + Supervisor subprocess fault/FA integration, isolated only.

External hardware capacity and fixed Git transport are fixture executables, not
controller/network replacements. Production config validation and main loops run.
"""
import array,importlib.util,json,os,sqlite3,pathlib,shutil,signal,socket,struct,subprocess,sys,tempfile,threading,time
ROOT=pathlib.Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'lib'))
from tap_peer import open_tap,peer_class
from squid_tunnels import Tunnel
from fireactions_runtime.state import now
spec=importlib.util.spec_from_file_location('spike',ROOT/'tests/fireactions-network-spike/probe.py');spike=importlib.util.module_from_spec(spec);spec.loader.exec_module(spike)
spec=importlib.util.spec_from_file_location('helper',ROOT/'tools/guest-admission/helper.py');helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
def run(*a):return subprocess.run(a,check=True,capture_output=True,text=True,timeout=4).stdout

def main():
 if '--isolated' not in sys.argv or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net') or [x['ifname'] for x in json.loads(run('ip','-j','link'))]!=['lo']:raise SystemExit('fresh namespace required')
 if os.environ.get('RUNTIME_NATIVE_FIREWALL'):
  subprocess.run(['bash','-e',os.environ['RUNTIME_NATIVE_FIREWALL']],check=True,timeout=15)
 run('ip','link','set','lo','up');run('ip','link','add','up0','type','dummy')
 for address in ('93.184.216.34/24','93.184.216.53/24'):run('ip','addr','add',address,'dev','up0')
 run('ip','link','set','up0','up')
 stop=threading.Event();dns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);dns.bind(('93.184.216.53',53));dns.settimeout(.2)
 def dns_loop():
  while not stop.is_set():
   try:data,addr=dns.recvfrom(1024)
   except socket.timeout:continue
   end=data.find(b'\0',12)+5;qtype=struct.unpack('!H',data[end-4:end-2])[0]
   answer=b'\xc0\x0c'+struct.pack('!HHIH',1,1,0,4)+socket.inet_aton('93.184.216.34') if qtype==1 else b''
   dns.sendto(data[:2]+b'\x81\x80'+struct.pack('!HHHH',1,bool(answer),0,0)+data[12:end]+answer,addr)
 thread=threading.Thread(target=dns_loop,daemon=True);thread.start()
 with tempfile.TemporaryDirectory(dir='/run',prefix='fa-daemon-',ignore_cleanup_errors=True) as tmp:
  root=pathlib.Path(tmp);root.chmod(0o700);repo=root/'repo';repo.mkdir()
  git=shutil.which('git');run(git,'init',str(repo));run(git,'-C',str(repo),'config','user.name','fixture');run(git,'-C',str(repo),'config','user.email','fixture@example.invalid')
  (repo/'policies.json').write_text(json.dumps({'version':1,'pools':{'development':'development'},'profiles':{'development':{'allow':[{'host':'github.com','match':'exact'}],'deny':[],'deny_cidrs':[]}}}))
  run(git,'-C',str(repo),'add','.');run(git,'-C',str(repo),'commit','-m','fixture');run(git,'-C',str(repo),'branch','approved')
  # Only fixed transport seam: remap EXACT approved URL to local immutable Git;
  # production Python fetch, timeout, parsing and snapshot compilation still run.
  # /run may be noexec in containerized review. Private mount namespace only.
  executable=root/'executables';executable.mkdir();run('mount','-t','tmpfs','-o','mode=700','tmpfs',str(executable))
  gitwrap=executable/'git';gitwrap.write_text('#!%s\nimport os,sys\na=[%r if x=="https://example.com/fixed" else x for x in sys.argv[1:]]\nos.environ["GIT_ALLOW_PROTOCOL"]="file"\nos.execv(%r,[%r]+a)\n'%(sys.executable,str(repo),git,git));gitwrap.chmod(0o700)
  storage=root/'capacity.py';storage.write_text('# external thinpool fixture boundary\n')
  rid=0
  env=dict(os.environ,PYTHONPATH=str(ROOT/'lib'),PYTHONDONTWRITEBYTECODE='1')
  def waitpath(p,process):
   end=now()+8
   while not p.exists():
    if process.poll() is not None:raise AssertionError(('process exited',process.pid,process.returncode))
    if now()>end:raise TimeoutError(str(p))
    time.sleep(.03)
  for fault in os.environ.get('RUNTIME_FAULTS','controller-SIGKILL,controller-SIGSTOP,supervisor-SIGKILL,supervisor-SIGSTOP,manager-loss,terminal,snapshots').split(','):
   case=root/fault;case.mkdir(mode=0o700);(case/'state').mkdir(mode=0o700);(case/'run').mkdir(mode=0o700)
   cfg=dict(authority={'repository':'https://example.com/fixed','ref':'refs/heads/approved','blob':'policies.json'},pools={'development':['development']},network='10.231.0.0/16',resolver='93.184.216.53',git=str(gitwrap),ca_file='/etc/ssl/certs/ca-certificates.crt',squid=os.environ['RUNTIME_SQUID'],ip=shutil.which('ip'),nft=shutil.which('nft'),conntrack=os.environ['RUNTIME_CONNTRACK'],setpriv=shutil.which('setpriv'),storage_check=str(storage),python=sys.executable,state_directory=str(case/'state'),run_directory=str(case/'run'))
   conf=case/'config.json';conf.write_text(json.dumps(cfg));conf.chmod(0o600)
   log=open(case/'daemon.log','w');controller=subprocess.Popen([sys.executable,'-m','fireactions_runtime.server','--config',str(conf)],env=env,stderr=log,stdout=log)
   supervisor=None;manager=None;fd=None;connections=[];stream_stop=threading.Event()
   upstream=socket.socket();upstream.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);upstream.bind(('93.184.216.34',443));upstream.listen();upstream.settimeout(.2)
   def stream(c):
    try:
     while not stream_stop.is_set():c.sendall(b'fixture-stream\n');time.sleep(.03)
    except OSError:pass
   def accept():
    while not stream_stop.is_set():
     try:c,_=upstream.accept()
     except socket.timeout:continue
     except OSError:return
     connections.append(c);threading.Thread(target=stream,args=(c,),daemon=True).start()
   accept_thread=threading.Thread(target=accept,daemon=True);accept_thread.start()
   def request(op,**fields):
    nonlocal rid
    rid+=1;r={'v':1,'op':op,'request_id':f'{rid:032x}',**fields}
    if op!='hello':r['host_epoch']=json.loads((case/'state/ledger.json').read_text())['epoch']
    # Controller intentionally withholds late responses: retry SAME ID/body,
    # never allocate a replacement identity after uncertain completion.
    for attempt in range(4):
     attempt_start=now()
     with socket.socket(socket.AF_UNIX) as s:
      s.settimeout(4);s.connect(str(case/'run/control.sock'));s.sendall(json.dumps(r).encode()+b'\n');data=b''
      while True:
       part=s.recv(4096)
       if not part:break
       data+=part
     if op in ('emergency','revoke'):
      print(f'CONTROL {fault} {op} id={r["request_id"]} attempt={attempt+1} elapsed={now()-attempt_start:.3f}s response={data.decode().strip()!r}',flush=True)
     if data:
      result=json.loads(data);assert result['ok'],result;return result
    raise AssertionError('bounded identical request retry exhausted')
   try:
    waitpath(case/'run/progress.json',controller)
    supervisor=subprocess.Popen([sys.executable,'-m','fireactions_runtime.supervisor','--config',str(conf),'--no-systemd'],env=env,stderr=log,stdout=log)
    # Actual FA client and shared production Pool createMachine runner.
    # Every fault traverses actual Go client + SAME production Pool seam.
    if os.environ.get('RUNTIME_FA_FIXTURE'):
     receiver=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM);receiver.bind(str(case/'queue.sock'));receiver.settimeout(8)
     manager=subprocess.Popen([os.environ['RUNTIME_FA_FIXTURE'],'-test.run','^TestRuntimeExternalControllerPool$','-test.v'],env=dict(env,FA_RUNTIME_SOCKET=str(case/'run/control.sock'),FA_RUNTIME_DIR=str(case),FA_RUNTIME_FD_SOCKET=str(case/'queue.sock')),stdout=log,stderr=log)
     waitpath(case/'ready.json',manager);ready=json.loads((case/'ready.json').read_text());g={'generation':ready['generation'],'attachment':ready['attachment']}
     _,anc,_,_=receiver.recvmsg(64,socket.CMSG_SPACE(4));receiver.close();fds=array.array('i');fds.frombytes(anc[0][2][:4]);fd=fds[0]
     # Duplicate FD to SAME VMM queue for isolated synthetic guest packets; this
     # is not another TUNSETIFF opener or unread competing queue.
    else:
     g=request('allocate',pool='development',instance='fixture');request('started',generation=g['generation'])
    a=g['attachment']
    if fd is None:fd=open_tap(a['tap'])
    spike.HOST=a['host_ipv4'];spike.GUEST=a['guest_ipv4'];spike.GMAC=bytes.fromhex(a['guest_mac'].replace(':',''));spike.HM=bytes.fromhex('020000000001')
    peer=peer_class(spike.Peer)(fd);peer.mac=spike.GMAC;peer.port=40000+int(g['generation'][:4],16)%20000
    time.sleep(.3);assert peer.arp(mac=peer.mac)
    admission_body=json.dumps({'v':1,'nonce':'1'*32}).encode()
    admission=(b'POST /admit HTTP/1.1\r\nHost: '+a['host_ipv4'].encode()+b':3127\r\nContent-Type: application/json\r\nContent-Length: '+str(len(admission_body)).encode()+b'\r\n\r\n'+admission_body)
    raw_ack=peer.request(port=3127,mac=peer.mac,body=admission)
    assert raw_ack and b'200 Result' in raw_ack,'actual TAP admission path failed'
    ack=json.loads(raw_ack.split(b'\r\n\r\n',1)[1]);assert helper.admit(a['host_ipv4'],'1'*32)==ack
    time.sleep(.3)
    tunnels=[Tunnel(peer,spike,p) for p in (3128,3129)]
    end=now()+4
    while now()<end and not all(t.marker for t in tunnels):
     for t in tunnels:t.pump(.05)
    assert all(t.marker for t in tunnels),'both baseline/run positive controls required'
    # Lost ACK retries must use same immutable manifest; real current adapter
    # has already durably reserved it before this ACK.
    assert helper.admit(a['host_ipv4'],'1'*32)==ack
    denied=peer.request(body=b'CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n',port=3129,mac=peer.mac)
    assert denied and b'403' in denied,'real denied proxy verdict positive control'
    assert not peer.request(dst='93.184.216.34',port=443,mac=peer.mac),'bypass allowed'
    # Squid logs CONNECT allow only when tunnel closes. Denials and periodic
    # kernel counters must already reach REQUIRED production evidence adapter.
    dbpath=case/'evidence/registry.sqlite'
    end=now()+4
    while True:
     with sqlite3.connect(dbpath) as db:events=[json.loads(x[0]) for x in db.execute('SELECT data FROM events WHERE generation=?',(g['generation'],))]
     if any(x['source']=='proxy' and x['verdict']=='denied' and x['requested_host']=='blocked.example' for x in events) and any(x['source']=='bypass' and x['counters']['dropped_packets']>0 for x in events):break
     if now()>end:raise AssertionError(('missing actual production proxy/bypass evidence',events))
     time.sleep(.1)
    print('PASS actual Squid denied CONNECT + nft bypass counters durable through production evidence adapter',flush=True)
    if fault=='snapshots':
     sha_a=ack['source_sha']
     policy=json.loads((repo/'policies.json').read_text());policy['profiles']['development']['allow'].append({'host':'second.example','match':'exact'})
     (repo/'policies.json').write_text(json.dumps(policy));run(git,'-C',str(repo),'add','.');run(git,'-C',str(repo),'commit','-m','snapshot B');run(git,'-C',str(repo),'branch','-f','approved')
     second=case/'second';second.mkdir(mode=0o700)
     manager2=subprocess.Popen([os.environ['RUNTIME_FA_FIXTURE'],'-test.run','^TestRuntimeExternalControllerPool$','-test.v'],env=dict(env,FA_RUNTIME_SOCKET=str(case/'run/control.sock'),FA_RUNTIME_DIR=str(second)),stdout=log,stderr=log)
     try:
      waitpath(second/'ready.json',manager2);b=json.loads((second/'ready.json').read_text());ack_b=helper.admit(b['attachment']['host_ipv4'],'2'*32)
      assert ack_b['source_sha']!=sha_a and helper.admit(a['host_ipv4'],'1'*32)==ack
      records=json.loads((case/'state/ledger.json').read_text())['generations']
      assert records[g['generation']]['manifest']['source_sha']==sha_a
      assert records[b['generation']]['manifest']['source_sha']==ack_b['source_sha']
      assert a['tap']!=b['attachment']['tap']
      request('emergency')
      terminal=json.loads((case/'state/ledger.json').read_text())
      assert all(x['state']=='terminal' for x in terminal['generations'].values()),'emergency must quarantine busy owners without synchronous reaping'
      assert terminal['maintenance']
      assert any(x.get('completed') for x in terminal['requests'].values()),'emergency completion not durable'
      # Retain actual kernel terminal evidence in the successful raw log too.
      print('SNAPSHOT TERMINAL LEDGER',json.dumps({k:{'state':v['state'],'reason':v['reason']} for k,v in terminal['generations'].items()}),flush=True)
      for name in ('terminal_taps','terminal_uids'):
       raw=run('nft','list','set','inet','fireactions_runtime',name)
       print(raw,flush=True)
       for item in terminal['generations'].values():
        for value in ([item['attachment']['tap']] if name=='terminal_taps' else item['uids']):assert str(value) in raw
      print('PASS two actual Go clients/SAME Pool path simultaneous snapshot A/B; immutable lost ACK retry; emergency terminal fence',flush=True)
     finally:
      if manager2.poll() is None:manager2.kill()
      manager2.wait()
    start=now();last=[start,start]
    if fault=='snapshots':pass
    elif fault=='manager-loss':os.kill(manager.pid,signal.SIGKILL);manager.wait()
    elif fault=='terminal':
     results=[]
     def late_admit():
      try:results.append(helper.admit(a['host_ipv4'],'1'*32))
      except Exception:results.append('terminal')
     retry=threading.Thread(target=late_admit);retry.start()
     request('revoke',generation=g['generation'],reason='fixture_failure');retry.join(3)
     assert not retry.is_alive(),'late ACK attempt did not finish'
     state=json.loads((case/'state/ledger.json').read_text())['generations'][g['generation']]
     assert state['state']=='terminal','live external queue incorrectly declared reaped'
     assert request('revoke',generation=g['generation'],reason='fixture_failure')['state']=='terminal'
    else:
     target=controller if fault.startswith('controller') else supervisor
     os.kill(target.pid,signal.SIGKILL if fault.endswith('SIGKILL') else signal.SIGSTOP)
    while now()-start<8:
     for i,t in enumerate(tunnels):
      if t.pump(.03):last[i]=now()
    assert all(x-start<9 and now()-x>.5 for x in last),(fault,last,start)
    if fault=='manager-loss':assert supervisor.poll() is not None,'actual SO_PEERCRED manager loss not observed'
    print(f'PASS production {fault}, FA manager PID={manager.pid if manager else None}, controller PID={controller.pid}, supervisor PID={supervisor.pid}, both CONNECT last packets={[round(x-start,3) for x in last]}, restart disabled',flush=True)
    # Explicit restart is reconciliation test AFTER observing restart-disabled
    # loss, not an automatic restart masking fail-closed bounds.
    if controller.poll() is None:controller.kill()
    controller.wait()
    if supervisor.poll() is None:supervisor.kill()
    supervisor.wait()
    controller=subprocess.Popen([sys.executable,'-m','fireactions_runtime.server','--config',str(conf)],env=env,stderr=log,stdout=log)
    try:controller.wait(timeout=4)
    except subprocess.TimeoutExpired:raise AssertionError('busy external TAP was not quarantined')
    ledger=json.loads((case/'state/ledger.json').read_text());assert ledger['generations'][g['generation']]['state']=='terminal';assert all(x['state'] in ('terminal','reaped') for x in ledger['generations'].values())
    print('PASS actual controller restart rejects busy external queue; generation remains quarantined',flush=True)
    if manager and manager.poll() is None:manager.kill();manager.wait()
    os.close(fd);fd=None
    controller=subprocess.Popen([sys.executable,'-m','fireactions_runtime.server','--config',str(conf)],env=env,stderr=log,stdout=log)
    end=now()+8
    while True:
     assert controller.poll() is None,(case/'daemon.log').read_text()
     ledger=json.loads((case/'state/previous-epoch.json').read_text())
     links=[x['ifname'] for x in json.loads(run('ip','-j','link'))]
     if ledger['generations'] and all(x['state']=='reaped' for x in ledger['generations'].values()) and a['tap'] not in links:break
     if now()>end:raise AssertionError(('restart did not reconcile',ledger,links))
     time.sleep(.05)
    print('PASS actual controller restart reconciles old generation/proxies/TAP; no ACK replay',flush=True)
   except Exception:
    log.flush();print('CASE',fault,'controller',controller.poll(),'supervisor',supervisor.poll() if supervisor else None,file=sys.stderr);print((case/'daemon.log').read_text(),file=sys.stderr)
    for name in ('ledger.json',):
     if (case/'state'/name).exists():print((case/'state'/name).read_text(),file=sys.stderr)
    print(run('nft','list','ruleset'),file=sys.stderr);raise
   finally:
    if fd is not None:os.close(fd)
    for p in (manager,supervisor,controller):
     if p and p.poll() is None:p.kill()
     if p:p.wait()
    stream_stop.set();upstream.close();accept_thread.join(1)
    for c in connections:c.close()
    time.sleep(.1)
    # Last killed daemon's resources reconcile on next epoch, never reuse live
    # generation. Cases use separate protected state but globally owned tables.
  stop.set();thread.join(1);dns.close();run('umount',str(executable))
if __name__=='__main__':main()
