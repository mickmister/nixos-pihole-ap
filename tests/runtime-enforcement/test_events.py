import pathlib,queue,sys,tempfile,unittest
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[2]/'lib'))
from fireactions_runtime.network import Network
from fireactions_runtime.controller import Controller
class Events(unittest.TestCase):
 def test_bounded_subscribers_and_overflow(self):
  c=Controller.__new__(Controller);c.callbacks=[];c.event_drops=0;c.event_losses={};c.event_loss_lock=__import__('threading').Lock()
  c.ledger=type('Ledger',(),{'data':{'epoch':'e'}})()
  with self.assertRaises(ValueError):c.subscribe(queue.Queue())
  q=queue.Queue(maxsize=1);c.subscribe(q)
  g={'generation':'g','pool':'p','state':'active','hard_deadline':float('inf')}
  c.event('proxy',g,requested_host='github.com',port=443,verdict='allowed')
  c.event('bypass',g,counters={'dropped_packets':2})
  self.assertEqual(c.event_drops,1);self.assertEqual(q.get()['requested_host'],'github.com')
 def test_kernel_drop_counter_only(self):
  n=Network({});n.run=lambda *args:'{"nftables":[{"rule":{"expr":[{"counter":{"packets":5,"bytes":20}},{"drop":null}]}},{"rule":{"expr":[{"counter":{"packets":100,"bytes":200}},{"accept":null}]}}]}'
  self.assertEqual(n.counters({'generation':'a'}),{'dropped_packets':5,'dropped_bytes':20})
 def test_oversize_pipe_marks_unknown(self):
  import os,threading
  n=Network({});loss=[];n.event_loss=lambda g,count=1,**kw:loss.append((count,kw));n.emit=lambda *a,**kw:None
  class Proc:
   def poll(self):return None
  r,w=os.pipe();worker=threading.Thread(target=n._proxy_logs,args=({'generation':'g'},Proc(),r));worker.start()
  os.write(w,b'X'*10000);os.close(w);worker.join(2)
  self.assertFalse(worker.is_alive());self.assertTrue(any(x[1].get('unknown') for x in loss))

 def test_canonical_verdict_callback_no_headers(self):
  import os
  n=Network({});events=[];n.emit=lambda *args,**kw:events.append((args,kw))
  r,w=os.pipe();os.write(w,b'CONNECT github.com:443 TCP_TUNNEL 200\nCONNECT blocked.example:443 TCP_DENIED 403\nGET https://secret.example/path?token=value TCP_DENIED 403\n');os.close(w)
  class Proc:
   def poll(self):return None
  n._proxy_logs({'generation':'g'},Proc(),r)
  self.assertEqual([x[1]['verdict'] for x in events],['allowed','denied'])
  self.assertEqual(events[0][1],{'requested_host':'github.com','port':443,'verdict':'allowed'})
