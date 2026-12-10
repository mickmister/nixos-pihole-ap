import json
import os
import pathlib
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/'lib'))
from fireactions_runtime.server import ControlServer,AdmissionListener
from fireactions_runtime.state import now


class C:
    def __init__(self):self.calls=[]
    def request(self,r,**kw):
        self.calls.append((r,kw));return dict(v=1,ok=True,request_id=r['request_id'],host_epoch='a'*32)


@unittest.skipUnless(os.geteuid()==0,'real root socket peer/ancestry test requires root')
class UnixTests(unittest.TestCase):
    def setUp(self):
        # Protected /run ancestry, no relaxed production ancestry seam.
        self.path=pathlib.Path(tempfile.mkdtemp(prefix='fa-test-',dir='/run'));self.path.chmod(0o700)
        self.controller=C();self.server=ControlServer(self.controller,self.path/'control.sock')
    def tearDown(self):
        self.server.socket.close();(self.path/'control.sock').unlink();self.path.rmdir()
    def exchange(self,raw):
        c=socket.socket(socket.AF_UNIX);c.settimeout(3);c.connect(str(self.path/'control.sock'));self.server.accept();c.sendall(raw)
        result=b''
        try:
            while True:
                b=c.recv(4096)
                if not b:break
                result+=b
        finally:c.close()
        return result
    def test_real_root_peer(self):
        r={'v':1,'op':'hello','request_id':'1'*32}
        result=json.loads(self.exchange(json.dumps(r).encode()+b'\n'))
        self.assertTrue(result['ok']);self.assertEqual(self.controller.calls[0][1]['manager_identity']['pid'],os.getpid())
    def test_actual_nonroot_peer_rejected_before_parse(self):
        # Deliberately relax filesystem ONLY in disposable test directory to
        # isolate SO_PEERCRED enforcement from ancestry enforcement.
        self.path.chmod(0o755);(self.path/'control.sock').chmod(0o666)
        pid=os.fork()
        if pid==0:
            try:
                os.setgroups([]);os.setgid(65534);os.setuid(65534)
                c=socket.socket(socket.AF_UNIX);c.connect(str(self.path/'control.sock'))
                c.sendall(b'{"v":1,"op":"hello","request_id":"11111111111111111111111111111111"}\\n')
                try: result=c.recv(4096)
                except ConnectionResetError:result=b''
                os._exit(0 if result==b'' else 2)
            except Exception:os._exit(3)
        time.sleep(.05);self.server.accept()
        _,status=os.waitpid(pid,0)
        self.assertEqual(os.waitstatus_to_exitcode(status),0)
        self.assertFalse(self.controller.calls)
    def test_duplicate_oversize_trailing(self):
        for raw in (b'{"v":1,"v":1}\n',b'{}\n{}\n',b'x'*4097):
            self.assertEqual(self.exchange(raw),b'')
        self.assertFalse(self.controller.calls)

if __name__=='__main__':unittest.main()
