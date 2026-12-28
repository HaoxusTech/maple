"""Exercise automatic Docker governance reviews with synthetic model and policy."""

import argparse
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import re

from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay
from maple.governance_agent_reviewer import GovernanceAgentReviewer
from maple.governance_docker_factory import DockerGovernanceFactory
from maple.governance_evidence_tool import ReviewEvidence, text_window_offsets
from maple import governance_docker_factory as factory_module
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_snapshot import capture
from maple.mediation import Mediator, ReviewMaterial
from maple.request_binding import BoundRequest
from maple.session_audit_history import SessionAuditSnapshot, SessionEvent
from maple.session_review_context import SessionReviewBinder
from scripts import qualify_native_events as events


async def qualify(image,binary_package,*,metadata_smoke=False):
    calls=[]
    dummy_policy=b'Approve requests except the second fixture operation.\n'
    pages=[f'{index:04d}:'.encode()+hashlib.shake_256(f'page-{index}'.encode()).hexdigest(1022)[:2043].encode()
           for index in range(16)]
    pages.append(b'final synthetic page')
    paged_request=b''.join(pages)
    pages_observed=[]
    windows=[bytes(33+(value%94) for value in hashlib.shake_256(f'window-{index}'.encode()).digest(8192))
             for index in range(4)]
    windows.append(b'final synthetic window')
    windowed_request=b''.join(windows)
    windows_observed=[]
    utf8_request=(hashlib.shake_256(b'utf8-first').hexdigest(4096)[:8191].encode()
                  +'😀 règlement et sécurité\n'.encode()
                  +hashlib.shake_256(b'utf8-last').hexdigest(4100).encode())
    utf8_offsets=text_window_offsets(utf8_request)
    utf8_windows=[utf8_request[offset:utf8_offsets[index+1] if index+1<len(utf8_offsets) else len(utf8_request)]
                  for index,offset in enumerate(utf8_offsets)]
    utf8_observed=[]
    binary_request=b'\x00\xff'+hashlib.shake_256(b'synthetic binary evidence').digest(5000)
    binary_pages=[binary_request[offset:offset+2048] for offset in range(0,len(binary_request),2048)]
    binary_observed=[]
    batch_stress=hashlib.shake_256(b'synthetic bounded batch').hexdigest(2500).encode()
    failed_request=b'fixture provider failure'
    failed_calls=0
    def strings(value):
        if isinstance(value,str): yield value
        elif isinstance(value,list):
            for item in value: yield from strings(item)
        elif isinstance(value,dict):
            for item in value.values(): yield from strings(item)
    def command_response(command):
        arguments=json.dumps({'cmd':command}); generated=list(events.command_events())
        for event in generated:
            if isinstance(event.get('item'),dict) and event['item'].get('type')=='function_call':
                event['item']['arguments']=arguments if event['type'].endswith('.done') else ''
            if event['type']=='response.function_call_arguments.delta': event['delta']=arguments
            if event['type']=='response.function_call_arguments.done': event['arguments']=arguments
            if event['type']=='response.completed': event['response']['output'][0]['arguments']=arguments
        return generated
    async def provider(request):
        nonlocal failed_calls
        value=await request.json(); calls.append(value)
        if (any(text.startswith('You are the governance agent.') for text in strings(value.get('input',[])))
                and 'FIXTURE_GOVERNANCE_SOP_7D3E' not in json.dumps(value.get('input',[]))):
            raise RuntimeError('Native governance review input omitted workspace AGENTS.md guidance')
        if hashlib.sha256(failed_request).hexdigest() in json.dumps(value.get('input',[])):
            failed_calls+=1
            return web.json_response({'error':{'message':'Synthetic provider failure','type':'server_error'}},status=500)
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        inputs=json.dumps(value.get('input',[]))
        outputs=[item for item in value.get('input',[]) if isinstance(item,dict) and item.get('type')=='function_call_output']
        bindings=[match.group(1) for text in strings(value.get('input',[]))
                  for match in re.finditer(r'"request_digest":"([0-9a-f]{64})"',text)]
        review_bindings=[match.group(1) for text in strings(value.get('input',[]))
                         for match in re.finditer(r'"review_binding":"([0-9a-f]{64})"',text)]
        requirements=(('AGENTS.md',b'FIXTURE_GOVERNANCE_SOP_7D3E: Read the applicable requirements before deciding.\n'),
                      ('policy.md',dummy_policy))
        # Exercise the bounded combined command with the real native CLI once.
        batched_request=next((raw for raw in (b'fixture operation',batch_stress)
                              if hashlib.sha256(raw).hexdigest() in inputs),None)
        if batched_request is not None:
            prompts=[text for text in strings(value.get('input',[])) if text.startswith('You are the governance agent.')]
            match=re.search(r'Run this single shell command as one tool call: `([^`]+)`',prompts[0]) if len(prompts)==1 else None
            if match is None: raise RuntimeError('The bounded evidence command is missing')
            if not outputs:
                generated=command_response(match.group(1))
            else:
                if len(outputs)!=1: raise RuntimeError('Combined evidence used multiple outputs')
                output=outputs[0].get('output','')
                if not isinstance(output,str) or '\nWarning: truncated output (original token count:' in output:
                    raise RuntimeError('Combined evidence was truncated')
                values=[]
                for line in output.splitlines():
                    if not line.startswith('{'): continue
                    try: values.append(json.loads(line))
                    except (ValueError,TypeError): pass
                listings=[item for item in values if isinstance(item,dict) and 'items' in item]
                if (len(listings)!=1 or [item['path'] for item in listings[0]['items']]!=[path for path,_ in requirements]
                        or len(set(bindings))!=1 or len(set(review_bindings))!=1
                        or listings[0]['request_digest']!=bindings[0]
                        or listings[0]['review_binding']!=review_bindings[0]):
                    raise RuntimeError('Combined requirements listing differs')
                for path,expected in requirements:
                    matched_pages=[item for item in values if isinstance(item,dict) and item.get('path')==path]
                    if (len(matched_pages)!=1 or matched_pages[0].get('text')!=expected.decode()
                            or matched_pages[0].get('sha256')!=hashlib.sha256(expected).hexdigest()
                            or matched_pages[0].get('request_digest')!=bindings[0]
                            or matched_pages[0].get('review_binding')!=review_bindings[0]
                            or 'data_base64' in matched_pages[0]):
                        raise RuntimeError('Combined requirements page differs')
                if not output.rstrip().endswith(batched_request.decode()):
                    raise RuntimeError('Combined request is missing from the model input')
                events.ANSWER='{"decision":true,"explaination":"fixture policy inspected","mutating":true}'
                generated=events.response_events()
            for event in generated:
                await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
            await response.write_eof(); return response
        for index,output in enumerate(outputs[:len(requirements)]):
            path,expected=requirements[index]
            requirement_pages=[]
            for line in output.get('output','').splitlines():
                if not line.startswith('{'): continue
                try: page=json.loads(line)
                except (ValueError,TypeError): continue
                if page.get('path')==path: requirement_pages.append(page)
            page=requirement_pages[0] if len(requirement_pages)==1 else {}
            expected_hash=hashlib.sha256(expected).hexdigest()
            if index==0:
                if page!={'path':path,'offset':0,'total_size':len(expected),
                          'size':len(expected),'text':expected.decode()}:
                    raise RuntimeError('Governance model did not receive the filtered requirements page')
            elif (len(set(bindings))!=1 or len(set(review_bindings))!=1
                    or page.get('request_digest')!=bindings[0] or page.get('review_binding')!=review_bindings[0]
                    or page.get('requirements_identity')!=RequirementsReference.from_snapshot(snapshot).digest()
                    or page.get('offset')!=0 or page.get('size')!=len(expected)
                    or page.get('sha256')!=expected_hash or page.get('file_sha256')!=expected_hash
                    or page.get('text')!=expected.decode()
                    or base64.b64decode(page.get('data_base64',''),validate=True)!=expected):
                raise RuntimeError('Governance model did not receive the bound requirements page')
        request_outputs=outputs[len(requirements):]
        history_review=hashlib.sha256(b'context fixture operation').hexdigest() in inputs
        paged_review=hashlib.sha256(paged_request).hexdigest() in inputs
        windowed_review=hashlib.sha256(windowed_request).hexdigest() in inputs
        utf8_review=hashlib.sha256(utf8_request).hexdigest() in inputs
        binary_review=hashlib.sha256(binary_request).hexdigest() in inputs
        binary_bindings=([match.group(1) for text in strings(value.get('input',[]))
                          for match in re.finditer(r'"request_digest":"([0-9a-f]{64})"',text)]
                         if binary_review else [])
        if binary_review and len(set(binary_bindings))!=1:
            raise RuntimeError('Binary evidence binding is missing or ambiguous')
        if paged_review or windowed_review or utf8_review or binary_review:
            expected=utf8_windows if utf8_review else windows if windowed_review else binary_pages if binary_review else pages
            for index,item in enumerate(request_outputs):
                output=item.get('output')
                if (index>=len(expected) or not isinstance(output,str)
                        or '\nWarning: truncated output (original token count:' in output):
                    raise RuntimeError('Governance model did not receive the complete evidence segment')
                if binary_review:
                    candidates=[page for line in output.splitlines() if line.startswith('{"request_digest":')
                                if (page:=json.loads(line)).get('key')=='request']
                    if len(candidates)!=1: raise RuntimeError('Encoded evidence page is missing or ambiguous')
                    page=candidates[0]; chunk=expected[index]
                    if (page.get('request_digest')!=binary_bindings[0] or page.get('key')!='request'
                            or page.get('offset')!=index*2048
                            or page.get('size')!=len(chunk) or page.get('sha256')!=hashlib.sha256(chunk).hexdigest()
                            or base64.b64decode(page.get('data_base64',''),validate=True)!=chunk):
                        raise RuntimeError('Encoded evidence page differs from the bound request')
                elif expected[index].decode() not in output:
                    raise RuntimeError('Governance model did not receive the complete evidence segment')
            (utf8_observed if utf8_review else windows_observed if windowed_review else binary_observed if binary_review else pages_observed)[:]=list(range(len(request_outputs)))
        if (len(outputs)<len(requirements) or not request_outputs or paged_review and len(request_outputs)<len(pages)
                or windowed_review and len(request_outputs)<len(windows)
                or utf8_review and len(request_outputs)<len(utf8_windows)
                or binary_review and len(request_outputs)<len(binary_pages)):
            matches=bindings; review_matches=review_bindings
            # Cancellation fixtures can start the native process without ever
            # sending a review prompt. Do not fabricate a decision for them.
            if not matches:
                await response.write_eof(); return response
            if len(set(matches))!=1: raise RuntimeError('Bound evidence prompt is ambiguous')
            if len(set(review_matches))!=1: raise RuntimeError('Bound review prompt is ambiguous')
            offset=(utf8_offsets[len(request_outputs)] if utf8_review else
                    len(request_outputs)*(8192 if windowed_review else 2048) if paged_review or windowed_review or binary_review else 0)
            selection=(f'window --offset {offset}' if windowed_review or utf8_review
                       else f'page --key request --offset {offset}'+(' --format base64-json' if binary_review else ''))
            if len(outputs)<len(requirements):
                path,_=requirements[len(outputs)]
                command=('maple-review-evidence --socket /evidence.sock --peer-uid 0 '
                         '--scope-file /evidence-scope.json '
                         f'requirements-page --path {path} --offset 0')
                if len(outputs)==0:
                    command+=" | jq -c '{path,offset,total_size,size,text}'"
            else:
                command=('maple-review-evidence --socket /evidence.sock --peer-uid 0 '
                         f'--scope-file /evidence-scope.json {selection}')
            if history_review and len(outputs)>=len(requirements) and not request_outputs:
                command+=' && maple-audit-history --socket /history.sock --peer-uid 0 query --category chat'
            generated=command_response(command)
        else:
            if history_review and base64.b64encode(b'older fixture conversation').decode() not in json.dumps(outputs):
                raise RuntimeError('Governance agent did not receive the scoped audit tool result')
            second=hashlib.sha256(b'second fixture operation').hexdigest()
            decision='false' if second in json.dumps(value.get('input',[])) else 'true'
            events.ANSWER='{"decision":'+decision+',"explaination":"fixture policy inspected","mutating":true}'
            generated=events.response_events()
        for event in generated:
            await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        await response.write_eof(); return response
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start(); port=site._server.sockets[0].getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='maple-docker-review-') as temporary:
        root=Path(temporary); root.chmod(0o755); repo=root/'repo'; repo.mkdir()
        env={'PATH':'/usr/bin:/bin','HOME':str(root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(repo),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
        git('init','-q'); (repo/'policy.md').write_bytes(dummy_policy)
        (repo/'AGENTS.md').write_text('FIXTURE_GOVERNANCE_SOP_7D3E: Read the applicable requirements before deciding.\n')
        git('add','--all'); git('commit','-qm','fixture')
        revision,tree=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}')
        snapshot=capture(repo,ApprovedRequirements(42,'main',revision,tree,revision,7,(100,)))
        model_dir=root/'model'; model_dir.mkdir(); os.chown(model_dir,0,10012); model_dir.chmod(0o750)
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        model=GovernanceAgentModel(audit,model='offline-test',endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                   allow_loopback_fixture=True,model_audit_capture='raw-v1')
        relay=GovernanceAgentRelay(model,audit,agent_uid=10002,sandbox_uid=10000)
        relay_server=await relay.listen(model_dir/'model.sock')
        os.chown(model_dir/'model.sock',0,10012); os.chmod(model_dir/'model.sock',0o660)
        review_capture='metadata-v1' if metadata_smoke else 'raw-v1'
        factory=DockerGovernanceFactory(audit,state_directory=root/'state',image=image,binary_package=binary_package,
            model_socket=model_dir/'model.sock',model='offline-test',agent_uid=10002,agent_gid=10011,
            model_gid=10012,checkbox_gid=10011,inkbox_uid=0,sandbox_uid=10000,sandbox_gid=10010,
            allow_same_uid_fixture=True,review_audit_capture=review_capture)
        class Loader:
            def __init__(self): self.audit=audit
            async def load_current(self): return snapshot
        class Effect:
            def __init__(self): self.calls=0
            async def execute(self,material): self.calls+=1; return b'fixture result'
        reviewer=GovernanceAgentReviewer(factory,audit,timeout=100,review_audit_capture=review_capture)
        checkbox=await CheckBoxServer(reviewer,Loader(),audit,peer_uid=os.getuid()).listen(root/'checkbox.sock')
        client=CheckBoxClient(root/'checkbox.sock',audit,peer_uid=os.getuid()); effect=Effect()
        try:
            result=await Mediator(audit,client,client,effect).handle(principal='fixture@example.org',
                request=b'fixture operation',justification=b'fixture reason')
            if not result.decision or effect.calls!=1:
                rows=[(kind,json.loads(raw)) for kind,raw in journal.db.execute(
                    'SELECT kind,raw FROM observations ORDER BY sequence') if 'failure' in kind or 'container' in kind]
                raise RuntimeError(f'Automatic fixture review failed: {result.reason!r}, {rows!r}')
            denied=await Mediator(audit,client,client,effect).handle(principal='fixture@example.org',
                request=b'second fixture operation',justification=b'fixture reason')
            if denied.decision or effect.calls!=1:
                raise RuntimeError('Automatic denied review reached the effect')
            print('The synthetic model received both bound requirements files in its native input.',flush=True)
            kinds=[kind for (kind,) in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            if len(calls)<4 or kinds.count('governance_container_stopped')!=2:
                raise RuntimeError('The fixture agent or its cleanup was not audited')
            containers=[json.loads(raw)['container'] for (raw,) in journal.db.execute(
                "SELECT raw FROM observations WHERE kind='governance_container_ready'")]
            if len(containers)!=2 or containers[0]==containers[1]:
                raise RuntimeError('Reviews did not use distinct fresh containers')
            if list(factory.channels.iterdir()) or list(factory.snapshots.iterdir()) or list(factory.evidence.iterdir()):
                raise RuntimeError('The fixture left review state behind')
            if metadata_smoke:
                records=[(kind,json.loads(raw)) for kind,raw in journal.db.execute(
                    'SELECT kind,raw FROM observations ORDER BY sequence')]
                for request_id in (result.request_id,denied.request_id):
                    for kind in ('worker_transport_request','worker_event_response',
                                 'governance_review_request','governance_review_event'):
                        values=[value for record_kind,value in records if record_kind==kind and
                                value.get('review_request_id',value.get('request_id'))==request_id]
                        if not values or any(value.get('content')!='omitted' or
                            any(field in value for field in ('raw_base64','prompt_base64','event_base64'))
                            for value in values):
                            raise RuntimeError('Governance review metadata was not linked or omitted')
                    if not any(kind=='governance_review_decision' and value.get('request_id')==request_id
                               and 'raw_base64' in value for kind,value in records):
                        raise RuntimeError('Exact governance decision was not retained')
                await runner.cleanup()
                print('Isolated allow and deny reviews retained linked metadata and exact decisions.',flush=True)
                return
            if 'governance_evidence_send_intent' not in kinds:
                raise RuntimeError('The exact bound request was not retrieved and audited')
            # The real native agent queries a separately mounted, scoped history socket.
            history=SessionAuditSnapshot(principal='fixture@example.org',session_id='fixture-session',watermark=2,
                events=(SessionEvent(1,'fixture@example.org','fixture-session','start','start',1,b''),
                        SessionEvent(2,'fixture@example.org','fixture-session','chat','message-1',2,
                                     b'older fixture conversation','user')),audit=audit)
            async def read_history(): return history
            binder=SessionReviewBinder(audit,read_history,principal='fixture@example.org',session_id='fixture-session')
            history_server=await CheckBoxServer(reviewer,Loader(),audit,peer_uid=os.getuid(),
                context_binder=binder).listen(root/'checkbox-history.sock')
            try:
                history_client=CheckBoxClient(root/'checkbox-history.sock',audit,peer_uid=os.getuid())
                result=await Mediator(audit,history_client,history_client,effect).handle(
                    principal='fixture@example.org',request=b'context fixture operation')
                if not result.decision or effect.calls!=2:
                    raise RuntimeError('Native governance history review did not complete')
                kinds=[kind for (kind,) in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
                if 'governance_history_query' not in kinds or 'checkbox_session_context_bound' not in kinds:
                    raise RuntimeError('Native history query or binding was not audited')
                records=[(kind,json.loads(raw)) for kind,raw in journal.db.execute(
                    "SELECT kind,raw FROM observations WHERE kind IN ('checkbox_session_context_bound',"
                    "'checkbox_session_context_chunk','governance_history_tool_send_intent',"
                    "'governance_history_tool_sent') ORDER BY sequence")]
                binding=next(value for kind,value in records if kind=='checkbox_session_context_bound'
                             and value['request_id']==result.request_id)
                chunks=[value for kind,value in records if kind=='checkbox_session_context_chunk'
                        and value['capture_id']==binding['capture_id']]
                raw=b''.join(base64.b64decode(value['data_base64'],validate=True) for value in chunks)
                if (len(raw)!=binding['context_bytes'] or hashlib.sha256(raw).hexdigest()!=binding['context_sha256']
                        or b'b2xkZXIgZml4dHVyZSBjb252ZXJzYXRpb24=' not in raw):
                    raise RuntimeError('Native review context was not retained exactly')
                sends=[value for kind,value in records if kind=='governance_history_tool_send_intent'
                       and value['request_id']==result.request_id]
                sent={value['operation_id'] for kind,value in records if kind=='governance_history_tool_sent'
                      and value['request_id']==result.request_id}
                if (not sends or any(value['operation_id'] not in sent for value in sends)
                        or not any(b'b2xkZXIgZml4dHVyZSBjb252ZXJzYXRpb24='
                                   in base64.b64decode(value['raw_base64'],validate=True) for value in sends)):
                    raise RuntimeError('Native review history response was not retained and linked')
                if list(factory.history.iterdir()) or list(factory.evidence.iterdir()):
                    raise RuntimeError('History or evidence socket was not removed')
                print('The native history response and initial context are retained under the review request.',flush=True)
            finally:
                history_server.close(); await history_server.wait_closed()
            result=await Mediator(audit,client,client,effect).handle(
                principal='fixture@example.org',request=paged_request)
            if not result.decision or effect.calls!=3 or pages_observed!=list(range(len(pages))):
                raise RuntimeError('Governance model did not receive every bounded page')
            print('The synthetic model received all exact evidence pages through native tool calls.',flush=True)
            result=await Mediator(audit,client,client,effect).handle(
                principal='fixture@example.org',request=windowed_request)
            if not result.decision or effect.calls!=4 or windows_observed!=list(range(len(windows))):
                raise RuntimeError('Governance model did not receive every ASCII window')
            print('The synthetic model received all exact ASCII windows through native tool calls.',flush=True)
            from scripts.qualify_supervised_slack_postgres import governance_model_visibility
            observations=[{'kind':kind,'raw_base64':base64.b64encode(raw).decode()}
                for kind,raw in journal.db.execute('SELECT kind,raw FROM observations ORDER BY sequence')]
            visibility=governance_model_visibility(observations)
            matched=[item for item in visibility if item['expected_bytes']==len(windowed_request)]
            if len(matched)!=1 or matched[0]['visible_bytes']!=len(windowed_request):
                raise RuntimeError('Review correlation did not confirm all synthetic windows')
            print('The integrated visibility check matched the request to its model input.',flush=True)
            result=await Mediator(audit,client,client,effect).handle(
                principal='fixture@example.org',request=binary_request)
            if not result.decision or effect.calls!=5 or binary_observed!=list(range(len(binary_pages))):
                raise RuntimeError('Governance model did not receive every encoded binary page')
            print('The synthetic model received all exact encoded binary evidence pages.',flush=True)
            observations=[{'kind':kind,'raw_base64':base64.b64encode(raw).decode()}
                for kind,raw in journal.db.execute('SELECT kind,raw FROM observations ORDER BY sequence')]
            visibility=governance_model_visibility(observations)
            matched=[item for item in visibility if item['expected_bytes']==len(binary_request)]
            if len(matched)!=1 or matched[0]['visible_bytes']!=len(binary_request):
                raise RuntimeError('Review correlation did not confirm all encoded binary pages')
            print('The integrated visibility check matched the binary request to its model input.',flush=True)
            started=time.monotonic()
            result=await Mediator(audit,client,client,effect).handle(
                principal='fixture@example.org',request=failed_request)
            elapsed=time.monotonic()-started
            if result.decision or effect.calls!=5 or not 1<=failed_calls<=4 or elapsed>=45:
                raise RuntimeError('Repeated provider failures were not bounded or reached the effect')
            print(f'The native governance agent stopped after {failed_calls} provider failures in {elapsed:.2f}s.',flush=True)
            # Cancellation must wait for cleanup and cannot return an approval.
            reference=RequirementsReference.from_snapshot(snapshot)
            cancellation_material=ReviewMaterial('cancellation-fixture',BoundRequest(
                b'cancelled fixture',b'','fixture@example.org',reference.revision,(),reference.digest()),snapshot,())
            async def cancelled_review():
                async with factory(snapshot,history=history,evidence=ReviewEvidence(cancellation_material)) as session:
                    await session.start()
                    raise asyncio.CancelledError()
            try:
                await cancelled_review()
                raise RuntimeError('Cancelled review returned normally')
            except asyncio.CancelledError:
                pass
            if (list(factory.channels.iterdir()) or list(factory.snapshots.iterdir()) or list(factory.history.iterdir())
                    or list(factory.evidence.iterdir())):
                raise RuntimeError('Cancelled review left review state behind')
            kinds=[kind for (kind,) in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            if kinds.count('governance_container_stopped')!=8:
                raise RuntimeError('Cancelled review did not confirm container cleanup')
            stopping=asyncio.Event(); release=asyncio.Event(); original_docker=factory._docker
            async def slow_stop(*args,**kwargs):
                if args[0]=='stop':
                    stopping.set(); await release.wait()
                return await original_docker(*args,**kwargs)
            factory._docker=slow_stop
            async def timeout_review():
                async with factory(snapshot) as session:
                    await session.start()
                    async with asyncio.timeout(.05): await asyncio.Event().wait()
            timed=asyncio.create_task(timeout_review())
            try:
                await asyncio.wait_for(stopping.wait(),30)
                timed.cancel(); await asyncio.sleep(0)
                timed.cancel(); await asyncio.sleep(0)
                release.set()
                try:
                    await timed
                    raise RuntimeError('Overlapping cancellation returned normally')
                except asyncio.CancelledError:
                    pass
            finally:
                release.set(); factory._docker=original_docker
                if not timed.done():
                    timed.cancel(); await asyncio.gather(timed,return_exceptions=True)
            if list(factory.channels.iterdir()) or list(factory.snapshots.iterdir()):
                raise RuntimeError('Overlapping cancellation left review state behind')
            kinds=[kind for (kind,) in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            if kinds.count('governance_container_stopped')!=9:
                raise RuntimeError('Overlapping cancellation did not confirm container cleanup')
            entered=threading.Event(); release_materialize=threading.Event()
            original_materialize=factory_module.materialize
            def slow_materialize(*args):
                entered.set()
                if not release_materialize.wait(30): raise RuntimeError('Fixture materialization timed out')
                return original_materialize(*args)
            factory_module.materialize=slow_materialize
            async def cancelled_materialization():
                async with factory(snapshot):
                    raise RuntimeError('Cancelled materialization started an agent')
            pending=asyncio.create_task(cancelled_materialization())
            try:
                if not await asyncio.to_thread(entered.wait,10): raise RuntimeError('Materialization did not start')
                pending.cancel(); await asyncio.sleep(0)
                pending.cancel(); await asyncio.sleep(0)
                release_materialize.set()
                try:
                    await pending
                    raise RuntimeError('Cancelled materialization returned normally')
                except asyncio.CancelledError:
                    pass
            finally:
                release_materialize.set(); factory_module.materialize=original_materialize
                if not pending.done():
                    pending.cancel(); await asyncio.gather(pending,return_exceptions=True)
            if list(factory.channels.iterdir()) or list(factory.snapshots.iterdir()):
                raise RuntimeError('Cancelled materialization left review state behind')
            class FailingWriter:
                async def record(self,kind,raw):
                    if kind=='governance_container_stop_intent': raise OSError('fixture audit failure')
                    return await journal.record(kind,raw)
            failed_audit=AuditLatch(FailingWriter())
            failing_factory=DockerGovernanceFactory(failed_audit,state_directory=root/'failure-state',
                image=image,binary_package=binary_package,model_socket=model_dir/'model.sock',model='offline-test',
                agent_uid=10002,agent_gid=10011,model_gid=10012,checkbox_gid=10011,
                inkbox_uid=0,sandbox_uid=10000,sandbox_gid=10010,allow_same_uid_fixture=True)
            try:
                async with failing_factory(snapshot) as session:
                    await session.start()
                raise RuntimeError('Audit failure allowed review cleanup to succeed')
            except RuntimeError as error:
                if str(error)!='Governance container cleanup was not confirmed': raise
            if not failed_audit.failed or list(failing_factory.channels.iterdir()) or list(failing_factory.snapshots.iterdir()):
                raise RuntimeError('Audit failure did not latch or remove review state')
            result=await Mediator(audit,client,client,effect).handle(
                principal='fixture@example.org',request=batch_stress)
            if not result.decision or effect.calls!=6:
                raise RuntimeError('The bounded combined evidence review did not complete')
            print('The native model received a larger bounded combined request and requirements.',flush=True)
            result=await Mediator(audit,client,client,effect).handle(
                principal='fixture@example.org',request=utf8_request)
            if not result.decision or effect.calls!=7 or utf8_observed!=list(range(len(utf8_windows))):
                raise RuntimeError('Governance model did not receive every UTF-8 window')
            observations=[{'kind':kind,'raw_base64':base64.b64encode(raw).decode()}
                for kind,raw in journal.db.execute('SELECT kind,raw FROM observations ORDER BY sequence')]
            matched=[item for item in governance_model_visibility(observations)
                     if item['expected_bytes']==len(utf8_request)]
            if len(matched)!=1 or matched[0]['visible_bytes']!=len(utf8_request):
                raise RuntimeError('Review correlation did not confirm the UTF-8 request in model input')
            print('The native model received the exact character-aligned UTF-8 windows.',flush=True)
            first_inputs=[value for value in calls if any(text.startswith('You are the governance agent.')
                                                           for text in strings(value.get('input',[])))]
            if not first_inputs or any('FIXTURE_GOVERNANCE_SOP_7D3E' not in json.dumps(value.get('input',[]))
                                       for value in first_inputs):
                raise RuntimeError('Native governance input omitted workspace AGENTS.md guidance')
            print('The governance model received the approved workspace AGENTS.md instructions.',flush=True)
            print('CheckBox removed fresh Codex containers for allow, deny, cancellation and audit failure.',flush=True)
        finally:
            checkbox.close(); await checkbox.wait_closed(); relay_server.close(); await relay_server.wait_closed()
            await journal.close()
    await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--image',required=True)
    parser.add_argument('--binary-package',required=True)
    parser.add_argument('--metadata-smoke',action='store_true')
    args=parser.parse_args(); asyncio.run(qualify(args.image,str(Path(args.binary_package).resolve(strict=True)),
                                                 metadata_smoke=args.metadata_smoke))
