"""Qualify a native retrospective against an explicitly configured model relay."""

import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import re
import tempfile
from unittest.mock import patch
from urllib.parse import urlsplit

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.decision_notes import DecisionNoteRelay, validate_note
from maple.live import NativeSession
from maple.session_preservation_supervisor import SessionPreservationSupervisor
from maple.slack_delivery import SlackDelivery
from maple.slack_receipts import SlackReceipts
from maple.worker_transport import WorkerClient, WorkerServer
from scripts.qualify_decision_notes_roles import CheckBox, Loader
from scripts.qualify_session_preservation import frame


async def qualify(binary, base_url, model):
    url=urlsplit(base_url)
    if (url.scheme!='http' or url.hostname!='127.0.0.1' or url.port is None
            or url.path!='/v1' or url.query or url.fragment or url.username is not None):
        raise ValueError('A credential-free loopback fixture model relay is required')
    with tempfile.TemporaryDirectory(prefix='maple-autonomous-retro-') as temporary:
        root=Path(temporary); home=root/'home'; work=root/'work'; home.mkdir(mode=0o700); work.mkdir()
        (home/'config.toml').write_text('model_provider = "maple"\n'
            +f'model = {json.dumps(model)}\nmodel_reasoning_effort = "low"\n'
            '[model_providers.maple]\nname = "Maple"\n'+f'base_url = {json.dumps(base_url)}\n'
            'wire_api = "responses"\nrequires_openai_auth = false\n'
            +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
        fake_now=[1_000_000_000_000]
        with patch('maple.slack_receipts.time.monotonic_ns',side_effect=lambda:fake_now[0]):
            receipts=SlackReceipts(root/'receipts'); journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
            session=NativeSession(binary,work,root/'state',home,environment={
                'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8',
                'MAPLE_NOTE_SOCKET':str(root/'notes.sock'),'MAPLE_INKBOX_UID':str(os.getuid())})
            worker_server=note_server=None
            try:
                await session.start()
                gate=CheckBox()
                note_server=await DecisionNoteRelay(audit,Loader(audit),gate,principal='fixture@example.org',
                    session_id=session.thread,peer_uid=os.getuid()).listen(root/'notes.sock')
                worker_server=await WorkerServer(session).listen(root/'worker.sock')
                client=WorkerClient(root/'worker.sock',audit)
                async def verify(_): return 'fixture@example.org'
                delivery=SlackDelivery(receipts,audit,verify,client,team_id='T1',bot_id='B1',
                                       principal='fixture@example.org')
                supervisor=SessionPreservationSupervisor(receipts,client,audit)
                receipts.ingest(frame('What is 2 + 2? Answer briefly.'),team_id='T1',bot_id='B1')
                if not await delivery.deliver_next(): raise RuntimeError('Fixture message was not delivered')
                answers=[]
                async with asyncio.timeout(120):
                    while True:
                        method,params=await session.events.get()
                        if method=='item/completed' and params.get('item',{}).get('type')=='agentMessage':
                            answers.append(params['item'].get('text',''))
                        if method=='turn/completed':
                            if params.get('turn',{}).get('status')!='completed':
                                raise RuntimeError('The initial native turn did not complete')
                            break
                        if method=='maple/error': raise RuntimeError('Native worker failed')
                if not any(re.search(r'\b4\b',answer) for answer in answers):
                    raise RuntimeError('The native worker did not answer the fixture question')
                await asyncio.sleep(.5); fake_now[0]+=6*60*60*1_000_000_000+1
                if not await supervisor.tick(): raise RuntimeError('Inactive goal was not scheduled')
                candidate=receipts.current_inactive_preservation(); goal_id=candidate['goal_id']
                found=None
                async with asyncio.timeout(240):
                    while found is None:
                        rows=journal.db.execute("SELECT raw FROM observations WHERE kind='agent_session_note'").fetchall()
                        for row in rows:
                            observed=json.loads(row[0]); raw=base64.b64decode(observed['note_base64'])
                            note=validate_note(raw)
                            if note.get('goal_id')==goal_id and note.get('status')=='complete':
                                if observed['principal']!='fixture@example.org' or observed['session_id']!=session.thread:
                                    raise RuntimeError('Retrospective session binding is incorrect')
                                found=note
                                break
                        if found is None: await asyncio.sleep(.5)
                print('Configured model independently submitted a complete goal-bound retrospective through the note relay.',flush=True)
                async with asyncio.timeout(120):
                    while True:
                        status=await session.inspect_preservation(goal_id)
                        if status['goal_status']=='complete' and status['thread_status']=='idle': break
                        await asyncio.sleep(1)
                print('The native preservation goal also reported completion.')
                print('This verifies recording of the agent claim, not its factual completeness or session closure.')
            finally:
                if note_server is not None: note_server.close(); await note_server.wait_closed()
                if worker_server is not None: worker_server.close(); await worker_server.wait_closed()
                await session.close(); receipts.close(); await journal.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',required=True); parser.add_argument('--base-url',required=True)
    parser.add_argument('--model',required=True); args=parser.parse_args()
    asyncio.run(qualify(str(Path(args.binary).resolve(strict=True)),args.base_url,args.model))


if __name__=='__main__': main()
