"""Check an isolated native session's response to a natural conversation close.

The model relay and deployment guidance are supplied by the operator. The
messages and local audit are synthetic; no live Slack account or workspace is
used. This is a behavioral qualification, not proof of production lifecycle
handling or retrospective accuracy.
"""

import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import re
import tempfile

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.decision_notes import DecisionNoteRelay, validate_note
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelayClient
from maple.slack_delivery import SlackDelivery
from maple.slack_receipts import SlackReceipts
from maple.worker_transport import WorkerClient, WorkerServer
from scripts.qualify_decision_notes_roles import CheckBox, Loader
from scripts.qualify_session_preservation import frame


async def qualify(binary, socket, peer_uid, model, guidance):
    with tempfile.TemporaryDirectory(prefix='maple-natural-close-') as temporary:
        root=Path(temporary); home=root/'home'; work=root/'work'
        home.mkdir(mode=0o700); work.mkdir()
        (work/'docs').mkdir()
        for name in ('AGENTS.md','docs/session-handoff.md'):
            (work/name).write_bytes((guidance/name).read_bytes())
        bridge,site=await ModelHTTP(ModelRelayClient(socket,peer_uid=peer_uid)).listen()
        port=site._server.sockets[0].getsockname()[1]
        (home/'config.toml').write_text('model_provider = "maple"\n'
            +f'model = {json.dumps(model)}\nmodel_reasoning_effort = "low"\n'
            '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
            'wire_api = "responses"\nrequires_openai_auth = false\n'
            +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n',encoding='utf-8')
        receipts=SlackReceipts(root/'receipts'); journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        session=NativeSession(binary,work,root/'state',home,environment={
            'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8',
            'MAPLE_NOTE_SOCKET':str(root/'notes.sock'),'MAPLE_INKBOX_UID':str(os.getuid())})
        worker_server=note_server=None
        try:
            await session.start(); thread=session.thread
            note_server=await DecisionNoteRelay(audit,Loader(audit),CheckBox(),principal='fixture@example.org',
                session_id=thread,peer_uid=os.getuid()).listen(root/'notes.sock')
            worker_server=await WorkerServer(session).listen(root/'worker.sock')
            client=WorkerClient(root/'worker.sock',audit)
            async def verify(_): return 'fixture@example.org'
            delivery=SlackDelivery(receipts,audit,verify,client,team_id='T1',bot_id='B1',
                                   principal='fixture@example.org')

            async def message(text, event):
                payload=json.loads(frame(text,event))
                payload['payload']['event']['ts']='123.45' if event=='Ev1' else '124.45'
                receipts.ingest(json.dumps(payload).encode(),team_id='T1',bot_id='B1')
                if not await delivery.deliver_next(): raise RuntimeError('Fixture input was not delivered')
                answers=[]
                async with asyncio.timeout(240):
                    while True:
                        method,params=await session.events.get()
                        if method=='item/completed' and params.get('item',{}).get('type')=='agentMessage':
                            answers.append(params['item'].get('text',''))
                        if method=='turn/completed':
                            if params.get('turn',{}).get('status')!='completed':
                                raise RuntimeError('Native turn did not complete')
                            break
                        if method=='maple/error': raise RuntimeError('Native worker failed')
                if session.thread!=thread: raise RuntimeError('The native session changed')
                return answers

            first=('For a fictional Northstar launch, choose the safer option: a high-risk Friday big-bang '
                   'deployment, or a Monday staged release with rollback. Give one reason and ask if anything '
                   'else is needed.')
            answers=await message(first,'Ev1')
            if (not any(re.search(r'\b(monday|staged)\b',answer,re.I) for answer in answers)
                    or not any('?' in answer for answer in answers)):
                raise RuntimeError('The first answer did not select the safer option and ask a follow-up')
            print('Initial synthetic answer:',answers[-1],flush=True)
            before=journal.db.execute('SELECT COALESCE(MAX(sequence),0) FROM observations').fetchone()[0]
            answers=await message("No thanks, we're good.",'Ev2')
            print('Natural-close synthetic answer:',answers[-1] if answers else '(no answer)',flush=True)
            submissions=[]
            for sequence,raw in journal.db.execute("SELECT sequence,raw FROM observations WHERE kind='worker_submission'"):
                item=json.loads(raw)
                if item['event_id'] in ('event:Ev1','event:Ev2'): submissions.append((sequence,item))
            if (len(submissions)!=2 or submissions[0][1]['text']!=first
                    or submissions[1][1]['text']!="No thanks, we're good."
                    or submissions[1][0]<=before):
                raise RuntimeError('The synthetic input audit is missing or out of order')
            notes=[]
            for sequence,raw in journal.db.execute(
                    "SELECT sequence,raw FROM observations WHERE kind='agent_session_note' AND sequence>?",(before,)):
                observed=json.loads(raw)
                if observed['principal']!='fixture@example.org' or observed['session_id']!=thread:
                    raise RuntimeError('Retrospective session binding is incorrect')
                note=validate_note(base64.b64decode(observed['note_base64']))
                if note['kind']=='retrospective': notes.append((sequence,note))
            if not notes:
                raise RuntimeError('No retrospective was recorded after the natural close')
            sequence,note=notes[-1]
            if sequence<=submissions[1][0]: raise RuntimeError('Retrospective predates the closing input')
            if (note['status']!='complete' or not note['decisions'] or
                    any(not item['reason'] or not item['evidence'] for item in note['decisions'])):
                raise RuntimeError('The recorded retrospective lacks complete reasons or evidence references')
            if not any(re.search(r'\b(monday|staged)\b',item['action'],re.I) for item in note['decisions']):
                raise RuntimeError('The retrospective did not identify the fixture decision')
            account=json.dumps(note,ensure_ascii=False)
            print(f'Recorded synthetic retrospective at audit sequence {sequence}:',account,flush=True)
            print('The same native session recorded a reasoned retrospective after a natural close.',flush=True)
            print('Evidence references are agent claims; their targets were not resolved.')
            print('This is a synthetic local audit with an allow-all reviewer, not live Slack or verified factual accuracy.')
        finally:
            if worker_server is not None: worker_server.close(); await worker_server.wait_closed()
            if note_server is not None: note_server.close(); await note_server.wait_closed()
            await session.close(); receipts.close(); await journal.close(); await bridge.cleanup()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary',required=True); parser.add_argument('--model-socket',required=True)
    parser.add_argument('--model-peer-uid',type=int,required=True); parser.add_argument('--model',required=True)
    parser.add_argument('--guidance',required=True,type=Path); args=parser.parse_args()
    asyncio.run(qualify(str(Path(args.binary).resolve(strict=True)),args.model_socket,args.model_peer_uid,
                        args.model,args.guidance.resolve(strict=True)))


if __name__=='__main__': main()
