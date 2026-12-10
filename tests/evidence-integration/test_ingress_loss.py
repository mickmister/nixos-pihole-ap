"""Actual Controller -> bounded adapter -> canonical report -> actual CLI."""
import json,pathlib,sys,tempfile,threading,unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'lib'),str(ROOT/'tests/runtime-enforcement'),str(ROOT/'tests/evidence-integration')]
import test_controller
import test_corrections
from fireactions_evidence.runtime import create
class IngressLoss(unittest.TestCase):
 def test_burst_report_cli_and_epoch_isolation(self):
  fixture=test_controller.StateTests();fixture.setUp();self.addCleanup(fixture.tearDown)
  with tempfile.TemporaryDirectory() as tmp:
   root=pathlib.Path(tmp)
   adapter=create(dict(fixture.c,state_directory=str(root/'state')),event_source=fixture.controller);fixture.controller.evidence=adapter
   _,a=fixture.alloc();generation=a['generation'];fixture.controller.admit(generation,{'v':1,'nonce':'a'*32});adapter.events.join()
   g=fixture.controller.data['generations'][generation]
   with fixture.controller.lock:
    for _ in range(300):fixture.controller.event('proxy',g,requested_host='github.com',port=443,verdict='allowed')
   adapter.events.join();report=adapter.host.report(generation)
   stored=sum(x['source']=='proxy' for x in report['host_events'])
   self.assertEqual(stored+report['coverage']['host_dropped'],300)
   self.assertGreaterEqual(report['coverage']['host_dropped'],43)
   self.assertTrue(report['coverage']['host_incomplete'])
   cli=test_corrections.PublisherCorrections()
   cli.root=root
   provenance=cli.proposal(report)
   self.assertEqual(provenance['counts']['host_dropped'],300-stored)
   self.assertTrue(provenance['host_incomplete']);self.assertFalse(provenance['host_loss_unknown'])
   _,b=fixture.alloc();fixture.controller.admit(b['generation'],{'v':1,'nonce':'b'*32});adapter.events.join()
   self.assertEqual(adapter.host.report(b['generation'])['coverage']['host_dropped'],0)
   self.assertEqual(fixture.controller.event_loss_snapshot('different-epoch',generation),(0,False))
   # Processing/storage failure is loss, not a late-callback rejection.
   with patch.object(adapter.host,'event',side_effect=OSError('synthetic disk failure')):
    fixture.controller.event('proxy',g,requested_host='github.com',port=443,verdict='denied');adapter.events.join()
   self.assertEqual(adapter.host.report(generation)['coverage']['host_dropped'],301-stored)
   fixture.controller.terminal(g,'exit');adapter.events.join()
   before=adapter.host.report(generation)['coverage']['host_dropped']
   fixture.controller.event('proxy',g,requested_host='late.example',port=443,verdict='denied');adapter.events.join()
   self.assertEqual(adapter.host.report(generation)['coverage']['host_dropped'],before)
   # Persistent standalone report (without live controller) retains exact count.
   del adapter.host.loss_provider
   persisted=adapter.host.report(generation)
   self.assertEqual(persisted['coverage']['host_dropped'],before)
   self.assertTrue(persisted['coverage']['host_loss_unknown'])
   self.assertTrue(cli.proposal(persisted)['host_loss_unknown'])
