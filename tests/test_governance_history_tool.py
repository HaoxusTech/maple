"""Exercise the scoped, read-only governance history socket and command."""

import asyncio
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.governance_history_tool import GovernanceHistoryClient, GovernanceHistoryServer
from maple.model_relay import _encode, _parse, _read, _write
from maple.session_audit_history import SessionAuditSnapshot
from test_session_audit_history import Audit, event


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class GovernanceHistoryToolTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.writer=Audit(); self.audit=AuditLatch(self.writer)
        snapshot=SessionAuditSnapshot(principal='owner@example.org',session_id='session-1',watermark=3,
            events=(event(1,'start','start'),event(2,'chat','message',b'private chat','user'),
                    event(3,'tool','tool-1',b'read file')),audit=self.audit)
        self.service=GovernanceHistoryServer(snapshot,peer_uid=os.getuid(),request_id='review-123')
        self.path=self.root/'history.sock'; self.server=await self.service.listen(self.path)
        self.client=GovernanceHistoryClient(self.path,peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.server.close(); await self.server.wait_closed()

    async def test_scoped_query_and_record_read_are_audited(self):
        result=await self.client.call({'operation':'query','categories':['chat','tool'],'before':None,'limit':10})
        self.assertEqual([item['sequence'] for item in result['records']],[3,2])
        record=await self.client.call({'operation':'read','sequence':2,'offset':0,'length':32})
        self.assertEqual(base64.b64decode(record['data_base64']),b'private chat')
        kinds=[kind for kind,_ in self.writer.rows]
        self.assertIn('governance_history_query',kinds)
        self.assertIn('governance_history_read',kinds)
        self.assertEqual(kinds.count('governance_history_tool_send_intent'),2)
        requests=[value for kind,value in self.writer.rows if kind=='governance_history_tool_request']
        sends=[value for kind,value in self.writer.rows if kind=='governance_history_tool_send_intent']
        sent=[value for kind,value in self.writer.rows if kind=='governance_history_tool_sent']
        self.assertEqual(len(sent),2)
        self.assertEqual({row['request_id'] for row in requests+sends+sent},{'review-123'})
        self.assertEqual(len({row['operation_id'] for row in requests}),2)
        self.assertEqual({row['operation_id'] for row in requests},{row['operation_id'] for row in sends})
        self.assertEqual({row['operation_id'] for row in sends},{row['operation_id'] for row in sent})
        self.assertEqual(json.loads(base64.b64decode(sends[0]['raw_base64']))['result'],result)
        self.assertEqual(json.loads(base64.b64decode(sends[1]['raw_base64']))['result'],record)

    async def test_audit_failure_before_send_does_not_disclose_response(self):
        record=self.writer.record
        async def fail(kind,raw):
            if kind=='governance_history_tool_send_intent': raise OSError('audit unavailable')
            return await record(kind,raw)
        self.writer.record=fail
        with self.assertRaises(OSError):
            await self.client.call({'operation':'read','sequence':2,'offset':0,'length':32})
        self.assertNotIn('governance_history_tool_sent',[kind for kind,_ in self.writer.rows])

    async def test_agent_cannot_change_scope_or_read_an_unknown_record(self):
        reader,writer=await asyncio.open_unix_connection(self.path)
        try:
            await _write(writer,_encode({'operation':'query','categories':['chat'],'before':None,'limit':10,
                                         'principal':'other@example.org'}))
            self.assertEqual(_parse(await _read(reader))['type'],'error')
        finally:
            writer.close(); await writer.wait_closed()
        with self.assertRaises(OSError):
            await self.client.call({'operation':'read','sequence':99,'offset':0,'length':32})
        self.assertIn('governance_history_refused',[kind for kind,_ in self.writer.rows])

    async def test_wrong_peer_and_failed_audit_do_not_release_history(self):
        self.service.peer_uid=os.getuid()+1
        with self.assertRaises(OSError):
            await self.client.call({'operation':'query','categories':['chat'],'before':None,'limit':10})
        self.assertIn('governance_history_peer_refused',[kind for kind,_ in self.writer.rows])
        self.service.peer_uid=os.getuid()
        self.audit.failed=True
        with self.assertRaises(OSError):
            await self.client.call({'operation':'query','categories':['chat'],'before':None,'limit':10})

    async def test_command_reads_the_bound_snapshot(self):
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
            '--socket',str(self.path),'--peer-uid',str(os.getuid()),'query','--category','tool','--limit','1',
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),5)
        self.assertEqual(process.returncode,0,error.decode())
        self.assertEqual(json.loads(output)['records'][0]['event_id'],'tool-1')

    async def test_read_length_boundaries_and_help(self):
        for length,expected in ((1,b'p'),(32768,b'private chat')):
            with self.subTest(length=length):
                process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
                    '--socket',str(self.path),'--peer-uid',str(os.getuid()),'read','--sequence','2',
                    '--length',str(length),stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                output,error=await asyncio.wait_for(process.communicate(),5)
                self.assertEqual(process.returncode,0,error.decode())
                self.assertEqual(base64.b64decode(json.loads(output)['data_base64']),expected)
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
            'read','--help',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),5)
        self.assertEqual(process.returncode,0,error.decode())
        self.assertIn(b'32768',output)

    async def test_invalid_read_length_is_explained_without_contacting_service(self):
        for length in ('0','32769','50000'):
            with self.subTest(length=length):
                process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
                    '--socket',str(self.path),'--peer-uid',str(os.getuid()),'read','--sequence','2',
                    '--length',length,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                output,error=await asyncio.wait_for(process.communicate(),5)
                self.assertEqual((process.returncode,output),(2,b''))
                self.assertIn(b'between 1 and 32768',error)
                self.assertNotIn(b'unavailable',error)
        self.assertNotIn('governance_history_tool_request',[kind for kind,_ in self.writer.rows])

    async def test_command_reports_unconfigured_history_without_guessing_a_socket(self):
        environment={key:value for key,value in os.environ.items()
                     if key not in ('MAPLE_HISTORY_SOCKET','MAPLE_NOTE_SOCKET','MAPLE_INKBOX_UID')}
        environment.update(MAPLE_NOTE_SOCKET=str(self.path))
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
            'query','--category','tool',env=environment,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),5)
        self.assertEqual((process.returncode,output),(2,b''))
        self.assertIn(b'MAPLE_HISTORY_SOCKET',error)
        self.assertIn(b'not configured',error)
        self.assertNotIn('governance_history_tool_request',[kind for kind,_ in self.writer.rows])

    async def test_command_refuses_the_configured_decision_note_socket(self):
        environment={key:value for key,value in os.environ.items()
                     if key not in ('MAPLE_HISTORY_SOCKET','MAPLE_NOTE_SOCKET','MAPLE_INKBOX_UID')}
        environment.update(MAPLE_NOTE_SOCKET=str(self.path),MAPLE_INKBOX_UID=str(os.getuid()))
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
            '--socket',str(self.path),'query','--category','tool',env=environment,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),5)
        self.assertEqual((process.returncode,output),(2,b''))
        self.assertIn(b'decision-note socket',error)
        self.assertNotIn('governance_history_tool_request',[kind for kind,_ in self.writer.rows])

    async def test_explicit_history_socket_works_with_a_separate_note_socket(self):
        environment={key:value for key,value in os.environ.items()
                     if key not in ('MAPLE_HISTORY_SOCKET','MAPLE_NOTE_SOCKET','MAPLE_INKBOX_UID')}
        environment.update(MAPLE_NOTE_SOCKET=str(self.path.parent/'notes.sock'))
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
            '--socket',str(self.path),'--peer-uid',str(os.getuid()),'query','--category','tool',
            env=environment,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),5)
        self.assertEqual(process.returncode,0,error.decode())
        self.assertEqual(json.loads(output)['records'][0]['event_id'],'tool-1')

    async def test_command_refuses_a_link_to_the_decision_note_socket(self):
        alias=self.path.parent/'note-alias.sock'
        alias.symlink_to(self.path)
        environment={key:value for key,value in os.environ.items()
                     if key not in ('MAPLE_HISTORY_SOCKET','MAPLE_NOTE_SOCKET','MAPLE_INKBOX_UID')}
        environment.update(MAPLE_NOTE_SOCKET=str(self.path),MAPLE_INKBOX_UID=str(os.getuid()))
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
            '--socket',str(alias),'query','--category','tool',env=environment,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),5)
        self.assertEqual((process.returncode,output),(2,b''))
        self.assertIn(b'decision-note socket',error)
        self.assertNotIn('governance_history_tool_request',[kind for kind,_ in self.writer.rows])

    async def test_command_reports_missing_history_peer_uid(self):
        environment={key:value for key,value in os.environ.items()
                     if key not in ('MAPLE_HISTORY_SOCKET','MAPLE_NOTE_SOCKET','MAPLE_INKBOX_UID')}
        process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.governance_history',
            '--socket',str(self.path),'query','--category','tool',env=environment,
            stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        output,error=await asyncio.wait_for(process.communicate(),5)
        self.assertEqual((process.returncode,output),(2,b''))
        self.assertIn(b'peer UID is not configured',error)
        self.assertNotIn('governance_history_tool_request',[kind for kind,_ in self.writer.rows])


if __name__=='__main__': unittest.main()
