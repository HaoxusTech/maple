"""Exercise a native preservation goal through the real decision-note relay."""

import argparse
import asyncio
import base64
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import tempfile
from unittest.mock import patch
from urllib.parse import unquote, urlsplit
import uuid

from aiohttp import web

from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.decision_notes import DecisionNoteRelay, validate_note
from maple.live import NativeSession
from maple.model_http import ModelHTTP
from maple.model_relay import ModelRelayClient
from maple.native_session_binding import NativeSessionBinding
from maple.native_user_sessions import PostgresNativeUserSessions
from maple.receipt_storage import receipt_call
from maple.session_ledger_postgres import PostgresSessionLedger
from maple.session_preservation_supervisor import SessionPreservationSupervisor
from maple.slack_delivery import SlackDelivery
from maple.slack_receipts import SlackReceipts
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.worker_transport import WorkerClient, WorkerServer
from scripts.qualify_decision_notes_roles import CheckBox, Loader
from scripts.qualify_session_preservation import frame


def fixture_secrets(directory):
    """Refuse anything other than the dedicated network-disabled fixture."""
    if {name for _,name in socket.if_nameindex()}!={'lo'}:
        raise ValueError('PostgreSQL qualification requires a network-disabled container')
    secrets=Path(directory)
    for name,database in (('audit_writer','audit'),('audit_reader','audit'),('inkbox','inkbox')):
        uri=urlsplit((secrets/(name+'.uri')).read_text().strip())
        if (uri.scheme!='postgresql' or unquote(uri.hostname or '')!='/pg' or uri.port!=5432
                or uri.username!='maple_fixture_'+name or uri.path!='/maple_fixture_'+database
                or uri.query!='sslmode=disable' or uri.fragment):
            raise ValueError('A dedicated PostgreSQL fixture is required')
    return secrets


def misattributes_label(note):
    """Flag a narrow, observed false attribution without treating Maple as the user."""
    texts=[note['summary'],note['outcome'],*note['uncertainties']]
    for decision in note['decisions']:
        texts.extend([decision['action'],decision['reason'] or '',*decision['evidence']])
    pattern=(r'\buser(?: message)?\s+(?:explicitly\s+|also\s+)?'
             r'(?:asked|requested|specified|instructed)\b'
             r'(?:(?!\bmaple\b)[^.!?]){0,100}\b(?:prefix|label)\b')
    return any(re.search(pattern,text,re.I) for text in texts)


def command_events(command):
    arguments=json.dumps({'cmd':command})
    item={'id':'call_note_item','type':'function_call','name':'exec_command',
          'call_id':'call_note','arguments':arguments,'status':'completed'}
    response={'id':'response_note','object':'response','status':'completed','model':'offline-test',
              'output':[item],'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
    yield {'type':'response.created','response':{**response,'status':'in_progress','output':[]}}
    yield {'type':'response.output_item.added','output_index':0,
           'item':{**item,'status':'in_progress','arguments':''}}
    yield {'type':'response.function_call_arguments.delta','item_id':item['id'],'output_index':0,'delta':arguments}
    yield {'type':'response.function_call_arguments.done','item_id':item['id'],'output_index':0,'arguments':arguments}
    yield {'type':'response.output_item.done','output_index':0,'item':item}
    yield {'type':'response.completed','response':response}


async def qualify(binary, postgres_fixture=None, *, model_socket=None, model_peer_uid=None, model_name=None,
                  guidance=None):
    real_model=model_socket is not None
    if real_model and (postgres_fixture is None or type(model_peer_uid) is not int or model_peer_uid<0
                       or not isinstance(model_name,str) or not model_name or guidance is None):
        raise ValueError('A PostgreSQL fixture, model socket, peer UID, model name and workspace guidance are required')
    if not real_model and (model_peer_uid is not None or model_name is not None or guidance is not None):
        raise ValueError('A model socket is required for a configured model')
    requests=asyncio.Queue(); sent=False; goal_id=None; note=None

    async def model(request):
        nonlocal sent,goal_id,note
        body=await request.json(); await requests.put(body)
        text=json.dumps(body)
        match=re.search(r'\[Maple session preservation ([0-9a-f]{32})\]',text)
        if match and not sent:
            goal_id=match.group(1); sent=True
            note={'kind':'retrospective','goal_id':goal_id,'summary':'Reviewed the fixture request',
                  'decisions':[{'action':'Answered the fixture','reason':'The request asked for an answer',
                                'evidence':['fixture-event']}],
                  'outcome':'Fixture answer prepared','uncertainties':[],'status':'complete'}
            payload=json.dumps(note,separators=(',',':'))
            command='printf %s '+shlex.quote(payload)+' | maple-decision-note --note-id '+('a'*32)
            events=command_events(command)
        else:
            response={'id':'response_empty','object':'response','status':'completed','model':'offline-test',
                      'output':[],'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
            events=({'type':'response.completed','response':response},)
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'})
        await response.prepare(request)
        for event in events:
            await response.write(('data: '+json.dumps(event)+'\n\n').encode())
        await response.write_eof()
        return response

    if real_model:
        runner,site=await ModelHTTP(ModelRelayClient(model_socket,peer_uid=model_peer_uid)).listen()
    else:
        app=web.Application(); app.router.add_post('/v1/responses',model)
        runner=web.AppRunner(app); await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    try:
        with tempfile.TemporaryDirectory(prefix='maple-retro-outcome-') as temporary:
            root=Path(temporary); home=root/'home'; work=root/'work'; home.mkdir(mode=0o700); work.mkdir()
            if real_model: shutil.copyfile(guidance,work/'AGENTS.md')
            (home/'config.toml').write_text('model_provider = "maple"\n'
                +f'model = {json.dumps(model_name if real_model else "offline-test")}\nmodel_reasoning_effort = "low"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            fake_now=[1_000_000_000_000]
            with patch('maple.slack_receipts.time.monotonic_ns',side_effect=lambda:fake_now[0]):
                audit_server=None; reader=None
                if postgres_fixture is None:
                    receipts=SlackReceipts(root/'receipts'); journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
                else:
                    import asyncpg
                    secrets=fixture_secrets(postgres_fixture)
                    journal=await CheckBoxPostgresAudit.open(secrets/'audit_writer.uri')
                    reader=await asyncpg.connect((secrets/'audit_reader.uri').read_text().strip())
                    if await reader.fetchval('SELECT count(*) FROM maple_checkbox_audit.observations'):
                        raise RuntimeError('PostgreSQL fixture audit must be empty')
                    audit_server=await CheckBoxAuditServer(AuditLatch(journal),peer_uid=os.getuid()).listen(root/'audit.sock')
                    audit=AuditLatch(CheckBoxAuditClient(root/'audit.sock',peer_uid=os.getuid()))
                    receipts=await PostgresSlackReceipts.open(secrets/'inkbox.uri',team_id='T1',bot_id='B1',
                                                              principal='fixture@example.org')
                session=NativeSession(binary,work,root/'state',home,environment={
                    'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8',
                    'MAPLE_NOTE_SOCKET':str(root/'notes.sock'),'MAPLE_INKBOX_UID':str(os.getuid())})
                worker_server=None; note_server=None; native_sessions=None; ledger=None; scoped=None
                try:
                    await session.start()
                    worker_server=await WorkerServer(session).listen(root/'worker.sock')
                    client=WorkerClient(root/'worker.sock',audit)
                    binding=None
                    if reader is not None:
                        native_sessions=await PostgresNativeUserSessions.open(secrets/'inkbox.uri')
                        ledger=await PostgresSessionLedger.open(secrets/'inkbox.uri',audit,
                            principal='fixture@example.org',native_sessions=native_sessions,team_id='T1')
                        scoped=receipts.scope(principal='fixture@example.org',user_id='U1')
                        binding=NativeSessionBinding(native_sessions,client,principal='fixture@example.org',
                                                     team_id='T1',user_id='U1')
                    gate=CheckBox()
                    relay=DecisionNoteRelay(audit,Loader(audit),gate,principal='fixture@example.org',
                                            session_id=None if ledger is not None else session.thread,
                                            peer_uid=os.getuid(),session_ledger=ledger,session_resolver=binding)
                    note_server=await relay.listen(root/'notes.sock')
                    async def verify(_): return 'fixture@example.org'
                    async def resolve(_): return 'fixture@example.org','fixture@example.org'
                    verify.resolve=resolve
                    view=scoped if scoped is not None else receipts
                    delivery=SlackDelivery(view,audit,verify,client,team_id='T1',bot_id='B1',
                        principal='fixture@example.org',session_ledger=ledger,native_sessions=native_sessions)
                    supervisor=SessionPreservationSupervisor(view,client,audit,session_ledger=ledger,
                                                              session_binding=binding)
                    original=('For a fictional launch, choose between a high-risk Friday big-bang release and a '
                              'Monday staged release with rollback. Give one reason.' if real_model else
                              'Fixture request for a retrospective.')
                    await receipt_call(receipts.ingest,frame(original),team_id='T1',bot_id='B1')
                    if not await delivery.deliver_next(): raise RuntimeError('Fixture input was not delivered')
                    if not real_model: await asyncio.wait_for(requests.get(),20)
                    answers=[]
                    async with asyncio.timeout(120 if real_model else 30):
                        while True:
                            method,params=await session.events.get()
                            if method=='item/completed' and params.get('item',{}).get('type')=='agentMessage':
                                answers.append(params['item'].get('text',''))
                            if method=='turn/completed':
                                if params.get('turn',{}).get('status')!='completed':
                                    raise RuntimeError('The initial native turn did not complete')
                                break
                            if method=='maple/error': raise RuntimeError('Native worker failed')
                    if real_model and not any(re.search(r'\b(monday|staged)\b',answer,re.I) for answer in answers):
                        raise RuntimeError('The native answer did not choose the staged fixture release')
                    await asyncio.sleep(.5); fake_now[0]+=6*60*60*1_000_000_000
                    if await supervisor.tick(): raise RuntimeError('Six hours exactly must not schedule preservation')
                    fake_now[0]+=1
                    if not await supervisor.tick(): raise RuntimeError('Inactive goal was not scheduled')
                    if real_model:
                        candidate=await receipt_call(view.current_inactive_preservation)
                        goal_id=candidate['goal_id']
                    else:
                        async with asyncio.timeout(30):
                            while True:
                                body=await requests.get()
                                if any(item.get('type')=='function_call_output' and item.get('call_id')=='call_note'
                                       for item in body.get('input',[]) if isinstance(item,dict)):
                                    break
                        output=next(item['output'] for item in body['input'] if item.get('call_id')=='call_note'
                                    and item.get('type')=='function_call_output')
                        if 'Process exited with code 0' not in output or '"decision":true' not in output:
                            raise RuntimeError('The native worker did not receive a confirmed note result')
                    async with asyncio.timeout(240 if real_model else 30):
                        while True:
                            if reader is None:
                                rows=journal.db.execute("SELECT raw FROM observations WHERE kind='agent_session_note'").fetchall()
                                notes=[json.loads(row[0]) for row in rows]
                            else:
                                rows=await reader.fetch("SELECT raw FROM maple_checkbox_audit.observations WHERE kind='checkbox_observation'")
                                observations=[json.loads(bytes(row['raw'])) for row in rows]
                                notes=[json.loads(base64.b64decode(item['raw_base64'])) for item in observations
                                       if item['kind']=='agent_session_note']
                            if real_model:
                                matching=[]
                                for item in notes:
                                    value=validate_note(base64.b64decode(item['note_base64']))
                                    if (value.get('kind')=='retrospective' and value.get('goal_id')==goal_id
                                            and value.get('status')=='complete'):
                                        matching.append(item)
                                if matching: break
                            elif notes: break
                            await asyncio.sleep(.5)
                    if not gate.material or not real_model and (len(notes)!=1 or len(gate.material)!=1):
                        raise RuntimeError('Expected a governed note')
                    recorded=matching[-1] if real_model else notes[0]
                    actual_note=validate_note(base64.b64decode(recorded['note_base64']))
                    if real_model:
                        note=actual_note
                        if (note.get('status')!='complete' or not note.get('decisions')
                                or any(not item.get('reason') or not item.get('evidence') for item in note['decisions'])
                                or not re.search(r'\b(monday|staged)\b',json.dumps(note),re.I)):
                            raise RuntimeError('The retrospective did not explain the fixture decision')
                        if misattributes_label(note):
                            raise RuntimeError('The retrospective misattributes internal reply labeling to the user')
                    if (recorded['principal']!='fixture@example.org' or recorded['session_id']!=session.thread
                            or json.loads(base64.b64decode(recorded['note_base64']))!=note
                            or note['goal_id']!=goal_id):
                        raise RuntimeError('Retrospective was not retained for the goal and native session')
                    if ledger is not None:
                        if await binding()!=session.thread or await ledger.current_session()!=session.thread:
                            raise RuntimeError('Saved and running native sessions do not match')
                        report=await ledger.retrospective_for_goal(session.thread,goal_id)
                        if (report is None or report['note_id']!=recorded['note_id'] or report['status']!='complete'
                                or report['audit_sequence']<=0):
                            raise RuntimeError('The scoped ledger did not recover the goal-bound note')
                    if real_model:
                        async with asyncio.timeout(120):
                            while True:
                                status=await session.inspect_preservation(goal_id)
                                if status['goal_status']=='complete' and status['thread_status']=='idle': break
                                await asyncio.sleep(1)
                    if await supervisor.tick(): raise RuntimeError('The same inactivity scheduled twice')
                    if ledger is not None:
                        other=receipts.scope(principal='other@example.org',user_id='U2')
                        other_ledger=None
                        try:
                            other_event=json.loads(frame('Another user request.','EvOther'))
                            other_event['payload']['event'].update(user='U2',channel='D2')
                            await receipts.ingest(json.dumps(other_event).encode(),team_id='T1',bot_id='B1')
                            other_thread=str(uuid.uuid4())
                            await native_sessions.bind(email='other@example.org',team_id='T1',user_id='U2',
                                                       thread_id=other_thread)
                            other_ledger=await PostgresSessionLedger.open(secrets/'inkbox.uri',audit,
                                principal='other@example.org',native_sessions=native_sessions,team_id='T1')
                            await other_ledger.record_user_message('EvOther','Another user request.')
                            if (await view.pending() or len(await other.pending())!=1
                                    or await other_ledger.retrospective_for_goal(other_thread,goal_id) is not None
                                    or await ledger.current_session()!=session.thread):
                                raise RuntimeError('The other user crossed the session or receipt boundary')
                        finally:
                            if other_ledger is not None: await other_ledger.close()
                            await other.close()
                    backend='PostgreSQL' if reader is not None else 'local'
                    print(f'Real Codex executed the note tool; {backend} audit retained the goal-bound retrospective.')
                finally:
                    if note_server is not None: note_server.close(); await note_server.wait_closed()
                    if worker_server is not None: worker_server.close(); await worker_server.wait_closed()
                    await session.close()
                    if ledger is not None: await ledger.close()
                    if native_sessions is not None: await native_sessions.close()
                    if scoped is not None: await scoped.close()
                    await receipt_call(receipts.close)
                    if audit_server is not None: audit_server.close(); await audit_server.wait_closed()
                    await journal.close()
                    if reader is not None: await reader.close()
    finally:
        await runner.cleanup()


def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--binary',required=True)
    parser.add_argument('--postgres-fixture',type=Path,help='Secrets from a disposable PostgreSQL fixture bootstrap')
    parser.add_argument('--model-socket',type=Path,help='Trusted fixture model relay socket')
    parser.add_argument('--model-peer-uid',type=int)
    parser.add_argument('--model-name')
    parser.add_argument('--guidance',type=Path,help='Deployment workspace AGENTS.md for the model fixture')
    args=parser.parse_args()
    asyncio.run(qualify(str(Path(args.binary).resolve(strict=True)),args.postgres_fixture,
                        model_socket=args.model_socket,model_peer_uid=args.model_peer_uid,model_name=args.model_name,
                        guidance=args.guidance))


if __name__=='__main__': main()
