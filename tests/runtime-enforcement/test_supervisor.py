import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/'lib'))
from fireactions_runtime.supervisor import Supervisor
from fireactions_runtime.state import atomic,now


class Net:
    def __init__(self):self.rules=[]
    def nft(self,r):self.rules.append(r)
    def fence(self,g):pass


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.net=Net();self.c={'run_directory':self.tmp.name}
        t=now();self.g=dict(generation='a'*32,attachment={'tap':'fa0123456789ab'},uids=[40000,40001],allocated_at=t,boot_deadline=t+60,hard_deadline=t+900,started=True,state='bootstrap')
        self.p=dict(epoch='b'*32,sequence=1,controller_pid=os.getpid(),generations=[self.g])
        atomic(pathlib.Path(self.tmp.name)/'progress.json',self.p)
        self.s=Supervisor(self.c,self.net)
    def tearDown(self):self.tmp.cleanup()
    def tick(self):
        # Pure tests don't relax production owner auth; emulate fstat UID only.
        original=pathlib.Path.lstat
        def st(path,*a,**kw):
            value=original(path,*a,**kw)
            if str(path).endswith('progress.json'):
                class V:st_uid=0;st_mode=value.st_mode;st_size=value.st_size
                return V()
            return value
        with patch.object(pathlib.Path,'lstat',st):self.s.tick()
    def test_timed_grants_and_stale_terminal(self):
        self.tick();self.assertIn('timeout 3000ms',self.net.rules[-1]);self.assertIn('replies',self.net.rules[-1])
        self.s.last_progress=now()-4
        with self.assertRaises(ValueError):self.tick()
        self.s.fence()
        with self.assertRaises(ValueError):self.tick()
    def test_supervisor_restart_cannot_revive_epoch(self):
        self.tick();self.s=Supervisor(self.c,self.net)
        with self.assertRaises(ValueError):self.tick()
    def test_fixed_ceiling_and_gap(self):
        self.g['hard_deadline']=self.g['allocated_at']+3601;atomic(pathlib.Path(self.tmp.name)/'progress.json',self.p)
        with self.assertRaises(ValueError):self.tick()
        self.s.last_cycle=now()-3
        with self.assertRaises(ValueError):self.tick()

if __name__=='__main__':unittest.main()
