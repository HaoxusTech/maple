"""First-party durability and retry checks for trusted Slack receipts."""

from followup_fixture import confirm_followup

import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from maple.slack_receipts import ReceiptConflict, SlackReceipts, StaleAttempt


def frame(text, envelope_id="E1"):
    return json.dumps({"type": "events_api", "envelope_id": envelope_id, "payload": {
        "team_id": "T1", "event_id": "Ev1", "event": {"type": "message", "channel_type": "im",
        "user": "U1", "channel": "D1", "ts": "123.45", "text": text}}}, ensure_ascii=False).encode()


class SlackReceiptsTest(unittest.TestCase):
    def test_internal_followup_binds_same_message_to_a_new_turn_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/'receipts'; receipts=SlackReceipts(root)
            request=receipts.ingest(frame('original'),team_id='T1',bot_id='B1')
            with self.assertRaises(StaleAttempt):
                confirm_followup(receipts,request.event_id,principal='owner@example.org',result={'turnId':'later'})
            attempt=receipts.begin(request.event_id)
            receipts.confirm_bound(request.event_id,attempt,principal='owner@example.org',
                                   correlation='original',result={'turnId':'first'})
            self.assertIsNone(receipts.followup_bound(request.event_id,principal='owner@example.org'))
            self.assertEqual(confirm_followup(receipts,request.event_id,principal='owner@example.org',
                                                       result={'turnId':'later'}),'later')
            self.assertEqual(confirm_followup(receipts,request.event_id,principal='owner@example.org',
                                                       result={'turnId':'later'}),'later')
            with self.assertRaises(ReceiptConflict):
                confirm_followup(receipts,request.event_id,principal='owner@example.org',result={'turnId':'different'})
            receipts.close(); receipts=SlackReceipts(root)
            try:
                self.assertEqual(receipts.followup_bound(request.event_id,principal='owner@example.org'),'later')
                self.assertEqual(receipts.followup_origin(request.event_id,principal='owner@example.org',turn_id='later'),
                                 'first')
                self.assertIsNone(receipts.followup_origin(request.event_id,principal='owner@example.org',turn_id='first'))
                self.assertIsNone(receipts.followup_origin(request.event_id,principal='other@example.org',turn_id='later'))
                self.assertEqual([row[0] for row in receipts.bindings('later',principal='owner@example.org')],
                                 [request.event_id])
                self.assertIsNone(receipts.followup_bound(request.event_id,principal='other@example.org'))
            finally: receipts.close()

    def test_control_confirmation_and_result_commit_together(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/'inkbox'; receipts=SlackReceipts(root)
            raw=frame('control source'); request=receipts.ingest(raw,team_id='T1',bot_id='B1')
            attempt=receipts.begin(request.event_id)
            receipts.db.execute("CREATE TRIGGER fail_control BEFORE INSERT ON control_outcomes "
                                "BEGIN SELECT RAISE(ABORT, 'fixture'); END")
            options={'principal':'owner@example.org','operation':'stop','correlation':'fixture',
                     'status':'completed','result':'exact \ud800 result'}
            with self.assertRaises(sqlite3.IntegrityError): receipts.confirm_control(request.event_id,attempt,**options)
            self.assertEqual(receipts.db.execute('SELECT state FROM requests').fetchone()[0],'inflight')
            self.assertEqual(receipts.control_outcomes(),[])
            receipts.db.execute('DROP TRIGGER fail_control')
            receipts.confirm_control(request.event_id,attempt,**options)
            with self.assertRaises(StaleAttempt): receipts.confirm_control(request.event_id,attempt,**options)
            with self.assertRaises(sqlite3.IntegrityError): receipts.db.execute('DELETE FROM control_outcomes')
            receipts.close(); receipts=SlackReceipts(root)
            try:
                outcome=receipts.control_outcomes()[0]
                self.assertEqual(outcome['result_raw'],'exact \ud800 result'.encode('utf-8','surrogatepass'))
                self.assertEqual(outcome['raw_frame'],raw)
                self.assertEqual(receipts.pending(),[])
            finally: receipts.close()

    def test_control_outcome_pagination_follows_confirmation_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts=SlackReceipts(Path(temporary)/'inkbox')
            try:
                first=receipts.ingest(frame('first'),team_id='T1',bot_id='B1')
                other=json.loads(frame('second')); other['envelope_id']='E2'; other['payload']['event_id']='Ev2'
                second=receipts.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
                one=receipts.begin(first.event_id); two=receipts.begin(second.event_id)
                options={'principal':'owner@example.org','operation':'stop','correlation':'fixture',
                         'status':'completed','result':'done'}
                receipts.confirm_control(second.event_id,two,**options)
                first_page=receipts.control_outcomes(limit=1)
                receipts.confirm_control(first.event_id,one,**options)
                later=receipts.control_outcomes(after=first_page[0]['sequence'])
                self.assertEqual([row['event_id'] for row in first_page+later],[second.event_id,first.event_id])
            finally: receipts.close()

    def test_message_ids_are_per_user_and_grow_after_four_digits(self):
        from maple.receipt_storage import message_identifier
        with tempfile.TemporaryDirectory() as temporary:
            receipts=SlackReceipts(Path(temporary)/'inkbox')
            try:
                first=receipts.ingest(frame('first'),team_id='T1',bot_id='B1')
                other=json.loads(frame('other')); other['envelope_id']='E2'; other['payload']['event_id']='Ev2'
                other['payload']['event']['user']='U2'
                second=receipts.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
                self.assertEqual(receipts.message_id(first.event_id),'u-0001')
                self.assertEqual(receipts.message_id(second.event_id),'u-0001')
                self.assertEqual(message_identifier(9999),'u-9999')
                self.assertEqual(message_identifier(10000),'u-10000')
            finally: receipts.close()

    def test_legacy_message_id_is_preserved_after_migration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/'inkbox'; receipts=SlackReceipts(root)
            request=receipts.ingest(frame('existing'),team_id='T1',bot_id='B1')
            receipts.db.execute('DROP TABLE message_ids'); receipts.close()
            receipts=SlackReceipts(root)
            try:
                self.assertEqual(receipts.message_id(request.event_id),'u-00001')
                other=json.loads(frame('next')); other['envelope_id']='E2'; other['payload']['event_id']='Ev2'
                second=receipts.ingest(json.dumps(other).encode(),team_id='T1',bot_id='B1')
                self.assertEqual(receipts.message_id(second.event_id),'u-0002')
            finally: receipts.close()

    def test_unconfirmed_attempt_survives_restart_and_stale_confirmation_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "inkbox"
            raw = frame("sensitive-looking test value Ω\nline two")
            receipts = SlackReceipts(root)
            request = receipts.ingest(raw, team_id="T1", bot_id="B1")
            self.assertEqual(receipts.message_id(request.event_id),'u-0001')
            first = receipts.begin(request.event_id)
            self.assertEqual(receipts.pending(), [])
            with self.assertRaises(StaleAttempt):
                receipts.begin(request.event_id)
            with self.assertRaises(BlockingIOError):
                SlackReceipts(root)
            receipts.close()
            receipts = SlackReceipts(root)
            try:
                self.assertEqual(receipts.message_id(request.event_id),'u-0001')
                self.assertEqual(receipts.pending(), [(request.event_id, raw)])
                second = receipts.begin(request.event_id)
                with self.assertRaises(StaleAttempt):
                    receipts.confirm(request.event_id, first)
                receipts.confirm(request.event_id, second)
                self.assertEqual(receipts.pending(), [])
                receipts.ingest(frame("sensitive-looking test value Ω\nline two", "E2"),
                                team_id="T1", bot_id="B1")
                self.assertEqual(receipts.pending(), [])
                self.assertEqual(receipts.db.execute("SELECT count(*) FROM observations").fetchone()[0], 2)
                self.assertEqual(receipts.message_id(request.event_id),'u-0001')
            finally:
                receipts.close()

    def test_timed_out_attempt_becomes_retryable_without_restart(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            try:
                request = receipts.ingest(frame("first"), team_id="T1", bot_id="B1")
                attempt = receipts.begin(request.event_id)
                receipts.uncertain(request.event_id, attempt)
                self.assertEqual(receipts.pending()[0][0], request.event_id)
                next_attempt = receipts.begin(request.event_id)
                with self.assertRaises(StaleAttempt):
                    receipts.confirm(request.event_id, attempt)
                receipts.confirm(request.event_id, next_attempt)
            finally:
                receipts.close()

    def test_killed_owner_leaves_an_unconfirmed_request_for_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "inkbox"
            raw = frame("crash fixture")
            code = ("import sys,time; from maple.slack_receipts import SlackReceipts; "
                    "store=SlackReceipts(sys.argv[1]); raw=sys.stdin.buffer.read(); "
                    "item=store.ingest(raw,team_id='T1',bot_id='B1'); store.begin(item.event_id); "
                    "print('ready',flush=True); time.sleep(60)")
            process = subprocess.Popen([sys.executable, "-c", code, str(root)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                process.stdin.write(raw)
                process.stdin.close()
                if not select.select([process.stdout], [], [], 10)[0]:
                    self.fail("Receipt owner did not become ready")
                self.assertEqual(process.stdout.readline(), b"ready\n")
            finally:
                process.kill()
                process.wait(timeout=5)
                process.stdout.close()
                process.stderr.close()
            receipts = SlackReceipts(root)
            try:
                self.assertEqual(receipts.pending(), [("event:Ev1", raw)])
                self.assertEqual(receipts.begin("event:Ev1"), 2)
            finally:
                receipts.close()

    def test_conflicting_duplicate_is_retained_and_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            receipts = SlackReceipts(Path(temporary) / "inkbox")
            first, changed = frame("first"), frame("changed", "E2")
            try:
                receipts.ingest(first, team_id="T1", bot_id="B1")
                with self.assertRaises(ReceiptConflict):
                    receipts.ingest(changed, team_id="T1", bot_id="B1")
                stored = receipts.db.execute("SELECT raw_frame FROM observations ORDER BY sequence").fetchall()
                self.assertEqual([bytes(row[0]) for row in stored], [first, changed])
                self.assertEqual(receipts.pending(), [("event:Ev1", first)])
                with self.assertRaises(sqlite3.IntegrityError):
                    receipts.db.execute("DELETE FROM observations")
                with self.assertRaises(sqlite3.IntegrityError):
                    receipts.db.execute("UPDATE observations SET raw_frame = ?", (b"changed",))
            finally:
                receipts.close()

    def test_shared_directory_and_symlink_database_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "inkbox"
            root.mkdir(mode=0o700)
            os.chmod(root, 0o755)
            with self.assertRaises(ValueError):
                SlackReceipts(root)
            os.chmod(root, 0o700)
            (root / "slack-receipts.sqlite3").symlink_to(Path(temporary) / "elsewhere")
            with self.assertRaises(OSError):
                SlackReceipts(root)
