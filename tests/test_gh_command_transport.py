"""Exercise audited gh command framing, peer checks and failure handling."""

import asyncio
import base64
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from maple.audit_latch import AuditLatch
from maple.gh_api import GhApiRunner
from maple.gh_command_transport import (GhCommandClient, GhCommandGateway, GhCommandUncertain,
                                        GhExecutorClient, GhExecutorServer)
from maple.model_relay import _encode, _parse, _read, _write


class Audit:
    def __init__(self): self.rows=[]; self.fail=None
    async def record(self,kind,raw):
        if kind==self.fail: raise OSError('fixture audit failure')
        self.rows.append((kind,json.loads(raw)))
        return len(self.rows)


@unittest.skipUnless(hasattr(asyncio,'start_unix_server'),'Unix sockets required')
class GhCommandTransportTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.raw=Audit(); self.audit=AuditLatch(self.raw); self.received=[]; self.bad_output=False; self.bad_error=False
        self.executor_entered=asyncio.Event(); self.executor_release=asyncio.Event(); self.executor_release.set()
        async def executor(reader,writer):
            try:
                raw=await _read(reader); self.received.append(_parse(raw))
                self.executor_entered.set(); await self.executor_release.wait()
                self.assertTrue(any(kind=='gh_command_ingress' for kind,_ in self.raw.rows))
                request_id=self.received[-1]['request_id']; data=b'fixture result'
                if self.bad_error:
                    await _write(writer,_encode({'type':'error','request_id':request_id,
                                                'request_submitted':False,'outcome_observed':True}))
                    return
                await _write(writer,_encode({'type':'start','request_id':request_id,'exit_code':0,
                    'request_submitted':True,'outcome_observed':True,'unconfirmed':False,
                    'stdout_size':len(data),'stderr_size':0}))
                await _write(writer,_encode({'type':'chunk','stream':'stdout','offset':1 if self.bad_output else 0,
                                            'data_base64':base64.b64encode(data).decode()}))
                await _write(writer,_encode({'type':'done','request_id':request_id}))
            except (EOFError,ConnectionResetError,BrokenPipeError):
                pass
            finally:
                writer.close(); await writer.wait_closed()
        self.executor=await asyncio.start_unix_server(executor,path=str(self.root/'executor.sock'))
        client=GhExecutorClient(self.root/'executor.sock',owner='owner',repository='workspace',peer_uid=os.getuid())
        self.gateway=GhCommandGateway(client,self.audit,principal='fixture@example.org',owner='owner',
                                      repository='workspace',sandbox_uid=os.getuid())
        self.server=await self.gateway.listen(self.root/'command.sock')
        self.client=GhCommandClient(self.root/'command.sock',peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.server.close(); self.executor.close()
        await self.server.wait_closed(); await self.executor.wait_closed()

    async def events(self,argv,body=b''):
        return [event async for event in self.client.stream(argv,body,'fixture-1')]

    async def test_exact_input_and_result_are_audited_before_delivery(self):
        body=b'x'*700000
        events=await self.events(['api','repos/owner/workspace/pulls','--input','-'],body)
        self.assertEqual([event['type'] for event in events],['start','chunk','done'])
        self.assertEqual(base64.b64decode(events[1]['data_base64']),b'fixture result')
        chunks=[row for kind,row in self.raw.rows if kind=='gh_command_ingress']
        self.assertGreater(len(chunks),1)
        self.assertTrue(all(row['complete'] and row['total']==chunks[0]['total'] for row in chunks))
        observed=b''.join(base64.b64decode(row['raw_base64']) for row in chunks)
        self.assertEqual(struct.unpack('!I',observed[:4])[0],len(observed)-4)
        self.assertEqual(base64.b64decode(json.loads(observed[4:])['stdin_base64']),body)
        recorded=[json.loads(base64.b64decode(row['event_base64'])) for kind,row in self.raw.rows
                  if kind=='gh_command_executor_event']
        self.assertEqual(recorded,events)

    async def test_invalid_repository_is_audited_without_executor_delivery(self):
        events=await self.events(['api','repos/other/workspace/pulls'])
        self.assertEqual(events,[{'type':'refused','request_id':'fixture-1',
                                 'reason':'Unsupported gh command or repository.'}])
        self.assertEqual(self.received,[])
        self.assertIn('gh_command_ingress',[kind for kind,_ in self.raw.rows])
        self.assertIn('gh_command_refused',[kind for kind,_ in self.raw.rows])

    async def test_issue_creation_routes_and_audits_the_original_command(self):
        argv=['issue','create','--repo','owner/workspace','--title','Fixture','--body','Details']
        events=await self.events(argv)
        self.assertEqual([event['type'] for event in events],['start','chunk','done'])
        self.assertEqual(self.received[0]['argv'],argv)
        ingress=next(row for kind,row in self.raw.rows if kind=='gh_command_ingress')
        raw=base64.b64decode(ingress['raw_base64'])
        self.assertEqual(json.loads(raw[4:])['argv'],argv)
        self.assertIn('gh_command_route',[kind for kind,_ in self.raw.rows])

        events=await self.events(['issue','create','--repo','other/workspace','--title','T','--body','B'])
        self.assertEqual(events[0]['type'],'refused')
        self.assertEqual(len(self.received),1)

    async def test_commands_route_to_the_configured_repository_and_default_to_workspace(self):
        rules_received=[]
        async def rules_executor(reader,writer):
            try:
                value=_parse(await _read(reader)); rules_received.append(value)
                await _write(writer,_encode({'type':'start','request_id':value['request_id'],'exit_code':0,
                    'request_submitted':True,'outcome_observed':True,'unconfirmed':False,
                    'stdout_size':0,'stderr_size':0}))
                await _write(writer,_encode({'type':'done','request_id':value['request_id']}))
            finally:
                writer.close(); await writer.wait_closed()
        rules_server=await asyncio.start_unix_server(rules_executor,path=str(self.root/'rules-executor.sock'))
        rules_client=GhExecutorClient(self.root/'rules-executor.sock',owner='owner',repository='rules',
                                      peer_uid=os.getuid())
        starts=[]
        async def start(*, executor_path):
            self.assertEqual(self.raw.rows[-1][0],'gh_command_route')
            starts.append(executor_path)
        gateway=GhCommandGateway(self.gateway.executor,self.audit,principal='fixture@example.org',
            owner='owner',repository='workspace',sandbox_uid=os.getuid(),additional_executors=(rules_client,),
            start_executor=start)
        server=await gateway.listen(self.root/'multi-command.sock')
        client=GhCommandClient(self.root/'multi-command.sock',peer_uid=os.getuid())
        async def send(argv,request_id,publication_id=None):
            return [event async for event in client.stream(argv,b'',request_id,publication_id)]
        try:
            default=['pr','create','--head','feature','--base','main','--title','Title','--body','Details']
            self.assertEqual((await send(default,'default','a'*32))[-1]['type'],'done')
            self.assertEqual(len(self.received),1); self.assertEqual(rules_received,[])
            explicit=default+['--repo','owner/rules']
            self.assertEqual((await send(explicit,'rules','b'*32))[-1]['type'],'done')
            self.assertEqual(rules_received[-1]['argv'],explicit)
            self.assertEqual((await send(['api','repos/owner/rules/pulls'],'rules-api'))[-1]['type'],'done')
            self.assertEqual(len(rules_received),2)
            for argv in (default+['--repo','owner/unknown'],default+['--repo','owner/rules','-R','owner/workspace']):
                self.assertEqual((await send(argv,'refused','c'*32))[0]['type'],'refused')
            self.assertEqual(len(self.received),1); self.assertEqual(len(rules_received),2)
            self.assertEqual(starts,[self.gateway.executor.path,rules_client.path,rules_client.path])
            routes=[(row['request_id'],row['owner'],row['repository']) for kind,row in self.raw.rows
                    if kind=='gh_command_route']
            self.assertEqual(routes,[('default','owner','workspace'),('rules','owner','rules'),
                                     ('rules-api','owner','rules')])
        finally:
            server.close(); rules_server.close()
            await server.wait_closed(); await rules_server.wait_closed()

    async def test_duplicate_repository_or_executor_socket_is_rejected(self):
        duplicate=GhExecutorClient(self.root/'other.sock',owner='OWNER',repository='WORKSPACE',peer_uid=os.getuid())
        same_socket=GhExecutorClient(self.root/'executor.sock',owner='owner',repository='rules',peer_uid=os.getuid())
        for item in (duplicate,same_socket):
            with self.assertRaises(ValueError):
                GhCommandGateway(self.gateway.executor,self.audit,principal='fixture@example.org',owner='owner',
                    repository='workspace',sandbox_uid=os.getuid(),additional_executors=(item,))

    async def test_executor_can_outlast_command_input_deadline(self):
        self.executor_release.clear()
        with patch('maple.gh_command_transport._INPUT_TIMEOUT',.05):
            task=asyncio.create_task(self.events(['api','repos/owner/workspace/pulls']))
            try:
                await asyncio.wait_for(self.executor_entered.wait(),3)
                await asyncio.sleep(.12)
                self.assertFalse(task.done())
                self.executor_release.set()
                events=await asyncio.wait_for(task,3)
                self.assertEqual([event['type'] for event in events],['start','chunk','done'])
            finally:
                self.executor_release.set()
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)

    async def test_other_sandbox_identity_is_rejected_before_receiving_input(self):
        self.gateway.sandbox_uid=os.getuid()+1
        with self.assertRaises(GhCommandUncertain): await self.events(['api','repos/owner/workspace/pulls'])
        self.assertEqual(self.received,[])
        self.assertIn('gh_command_peer_refused',[kind for kind,_ in self.raw.rows])
        self.assertNotIn('gh_command_ingress',[kind for kind,_ in self.raw.rows])

    async def test_other_executor_identity_is_not_sent_the_command(self):
        self.gateway.executor.peer_uid=os.getuid()+1
        events=await self.events(['api','repos/owner/workspace/pulls'])
        self.assertEqual(events,[{'type':'error','request_id':'fixture-1'}])
        self.assertEqual(self.received,[])
        self.assertIn('gh_command_failure',[kind for kind,_ in self.raw.rows])

    async def test_executor_requires_a_distinct_inkbox_uid(self):
        runner=object.__new__(GhApiRunner)
        with self.assertRaises(ValueError):
            GhExecutorServer(runner,owner='owner',repository='workspace',inkbox_uid=os.getuid())

    async def test_impossible_executor_error_is_not_forwarded_as_evidence(self):
        self.bad_error=True
        events=await self.events(['api','repos/owner/workspace/pulls'])
        self.assertEqual(events,[{'type':'error','request_id':'fixture-1'}])
        self.assertIn('gh_command_failure',[kind for kind,_ in self.raw.rows])
        self.assertNotIn('gh_command_executor_event',[kind for kind,_ in self.raw.rows])

    async def test_audit_failure_prevents_execution(self):
        self.raw.fail='gh_command_ingress'
        with self.assertRaises(GhCommandUncertain): await self.events(['api','repos/owner/workspace/pulls'])
        self.assertEqual(self.received,[]); self.assertTrue(self.audit.failed)

    async def test_output_audit_failure_prevents_delivery(self):
        self.raw.fail='gh_command_executor_event'
        with self.assertRaises(GhCommandUncertain): await self.events(['api','repos/owner/workspace/pulls'])
        self.assertEqual(len(self.received),1); self.assertTrue(self.audit.failed)

    async def test_malformed_executor_output_cannot_report_success(self):
        self.bad_output=True
        with self.assertRaises(GhCommandUncertain): await self.events(['api','repos/owner/workspace/pulls'])
        self.assertIn('gh_command_failure',[kind for kind,_ in self.raw.rows])

    async def test_partial_ingress_is_recorded_without_execution(self):
        reader,writer=await asyncio.open_unix_connection(self.root/'command.sock')
        writer.write(struct.pack('!I',100)+b'partial'); await writer.drain()
        writer.close(); await writer.wait_closed()
        async with asyncio.timeout(5):
            while not any(kind=='gh_command_failure' for kind,_ in self.raw.rows): await asyncio.sleep(.01)
        chunks=[row for kind,row in self.raw.rows if kind=='gh_command_ingress']
        self.assertEqual(len(chunks),1); self.assertFalse(chunks[0]['complete'])
        self.assertEqual(base64.b64decode(chunks[0]['raw_base64']),struct.pack('!I',100)+b'partial')
        self.assertEqual(self.received,[])


if __name__=='__main__': unittest.main()
