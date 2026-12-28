"""Recovery checks for the non-authoritative Sandbox event spool."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from maple.worker_event_spool import WorkerEventSpool


class WorkerEventSpoolTest(unittest.TestCase):
    def setUp(self):
        self.tmp=self.enterContext(tempfile.TemporaryDirectory())
        self.root=Path(self.tmp)/'spool'

    def test_pending_and_last_ack_survive_reopen(self):
        event={'id':'event-1','event':{'type':'progress','text':'fixture Ω','turn_id':'turn-1'}}
        spool=WorkerEventSpool(self.root)
        spool.save(event,'event-0'); spool.close()
        spool=WorkerEventSpool(self.root)
        try:
            self.assertEqual((spool.pending,spool.last_ack),(event,'event-0'))
            spool.save(None,'event-1')
        finally: spool.close()
        spool=WorkerEventSpool(self.root)
        try: self.assertEqual((spool.pending,spool.last_ack),(None,'event-1'))
        finally: spool.close()

    def test_invalid_or_symlinked_state_fails_closed(self):
        spool=WorkerEventSpool(self.root); spool.close()
        state=self.root/'pending.json'; state.write_text('{"pending":[],"last_ack":null}')
        state.chmod(0o600)
        with self.assertRaises(ValueError): WorkerEventSpool(self.root)
        state.unlink(); target=Path(self.tmp)/'target'; target.write_text('untouched')
        state.symlink_to(target)
        with self.assertRaises(OSError): WorkerEventSpool(self.root)
        self.assertEqual(target.read_text(),'untouched')
        state.unlink(); (self.root/'.pending-next').symlink_to(target)
        spool=WorkerEventSpool(self.root)
        try:
            with self.assertRaises(OSError): spool.save(None,'one')
        finally: spool.close()
        self.assertEqual(target.read_text(),'untouched')

    def test_oversized_event_does_not_replace_previous_state(self):
        spool=WorkerEventSpool(self.root)
        try:
            spool.save(None,'last')
            with self.assertRaises(ValueError):
                spool.save({'id':'large','event':{'text':'x'*(1024*1024)}},'last')
        finally: spool.close()
        spool=WorkerEventSpool(self.root)
        try: self.assertEqual((spool.pending,spool.last_ack),(None,'last'))
        finally: spool.close()

    def test_interrupted_writes_reuse_one_bounded_scratch_file(self):
        original={'id':'original','event':{'type':'progress','text':'retained'}}
        spool=WorkerEventSpool(self.root); spool.save(original,None); spool.close()
        program='''
import os,sys
from maple.worker_event_spool import WorkerEventSpool
spool=WorkerEventSpool(sys.argv[1])
os.replace=lambda *args,**kwargs: os._exit(91)
spool.save({'id':'new','event':{'text':'x'*500000}},None)
'''
        for _ in range(2):
            result=subprocess.run([sys.executable,'-c',program,str(self.root)],check=False,timeout=5)
            self.assertEqual(result.returncode,91)
            self.assertEqual({p.name for p in self.root.iterdir()},{'pending.json','.pending-next'})
            self.assertLessEqual((self.root/'.pending-next').stat().st_size,1024*1024+512)
            spool=WorkerEventSpool(self.root)
            try: self.assertEqual(spool.pending,original)
            finally: spool.close()
        spool=WorkerEventSpool(self.root)
        try: spool.save(None,'original')
        finally: spool.close()
        self.assertEqual({p.name for p in self.root.iterdir()},{'pending.json'})


if __name__=='__main__': unittest.main()
