"""Exercise the note relay against the disposable CheckBox PostgreSQL audit."""

import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_postgres import CheckBoxPostgresAudit, _dsn
from maple.decision_notes import DecisionNoteClient, DecisionNoteRelay
from test_decision_notes import note
from test_mediation import CheckBox, Loader


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_WRITER') and os.environ.get('MAPLE_TEST_PG_ADMIN'),
                     'Set disposable loopback PostgreSQL fixture URIs')
class PostgresDecisionNoteTest(unittest.IsolatedAsyncioTestCase):
    async def test_confirmed_note_is_present_in_checkbox_postgresql(self):
        import asyncpg
        writer,admin = os.environ['MAPLE_TEST_PG_WRITER'],os.environ['MAPLE_TEST_PG_ADMIN']
        urls=[urlsplit(value) for value in (writer,admin)]
        for value in (writer,admin): _dsn(value,allow_insecure_loopback_fixture=True)
        if (any(url.hostname!='127.0.0.1' or url.path!='/maple_audit_fixture' or url.query!='sslmode=disable'
                for url in urls) or urls[0].port!=urls[1].port
                or urls[0].username!='maple_audit_writer' or urls[1].username!='postgres'):
            raise ValueError('A dedicated loopback fixture database and roles are required')
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); secret=root/'dsn'; secret.write_text(writer,encoding='ascii'); secret.chmod(0o600)
            database=await asyncpg.connect(admin)
            journal=await CheckBoxPostgresAudit.open(secret,allow_insecure_loopback_fixture=True)
            trusted_audit=AuditLatch(journal)
            audit_path=root/'audit.sock'
            audit_server=await CheckBoxAuditServer(trusted_audit,peer_uid=os.getuid()).listen(audit_path)
            audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
            gate=CheckBox(); gate.raw=b'{"decision":true,"explaination":"","mutating":true}'
            relay=DecisionNoteRelay(audit,Loader(audit),gate,principal='owner@example.org',
                                    session_id='fixture-session',peer_uid=os.getuid())
            path=root/'note.sock'; server=await relay.listen(path)
            try:
                raw=note()
                result=await DecisionNoteClient(path,peer_uid=os.getuid()).record('a'*32,raw)
                row=await database.fetchrow('SELECT kind,raw FROM maple_checkbox_audit.observations WHERE sequence=$1',
                                            result['audit_sequence'])
                self.assertEqual(row['kind'],'checkbox_observation')
                observation=json.loads(bytes(row['raw']))
                self.assertEqual(observation['kind'],'agent_session_note')
                stored=json.loads(base64.b64decode(observation['raw_base64']))
                self.assertEqual((stored['session_id'],stored['principal']),('fixture-session','owner@example.org'))
                self.assertEqual(base64.b64decode(stored['note_base64']),raw)
            finally:
                server.close(); await server.wait_closed()
                audit_server.close(); await audit_server.wait_closed()
                await journal.close(); await database.close()


if __name__ == '__main__': unittest.main()
