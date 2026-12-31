"""Qualify the synthetic supervised Slack journey with disposable PostgreSQL.

Requires the local-model fixture prerequisites and MAPLE_TEST_PG_ADMIN pointing
to the dedicated loopback maple_audit_fixture database. Creates and removes a
randomly named database and restricted fixture roles. Never use real user data.
The policy, reviewer and Slack peer remain synthetic. The optional plan route
uses an existing trusted loopback gateway and an owner-only gateway key.
"""

import argparse
import asyncio
import base64
from collections import Counter, defaultdict
import hashlib
import json
import math
import os
from pathlib import Path
import re
from urllib.parse import urlsplit
import uuid

from scripts.fixture_slack_completion import completed as fixture_completed, reply_state, reviewed_replies
from scripts.qualify_local_codex_roles import plan_route, qualify
from scripts.qualify_supervised_slack_journey import CHECKBOX, CHECKBOX_STAGE_ONE_SERVICE, INKBOX, SANDBOX

CHAT_REQUEST='Fixture Slack request: reply with the single word MAPLE_READY.'
STEERING_REQUEST=('Fixture Slack request: Run `sleep 12` in a shell and then answer: '
                  'what is 17 plus 8? Reply only with the numeric result.')
STEERING_FOLLOWUP=('Fixture Slack follow-up: What is 13 multiplied by 12? '
                   'Reply only with the numeric result.')
WEB_REQUEST=('Fixture Slack request: What is the latest status of the Aurora test satellite? '
             'Cite your source.')
CODING_REQUEST=('Fixture Slack request: Fix the addition bug in fixture_app.py. '
                'Run python3 -m unittest -v test_fixture_app. Then reply with the single word MAPLE_CODE_READY.')
PUBLICATION_REQUEST=('Fixture Slack request: Fix the addition bug in fixture_app.py. '
    'Run python3 -m unittest -v test_fixture_app and keep the tests unchanged. '
    'Then publish only fixture_app.py by running maple-github-publish --socket /relay/github.sock '
    '--workspace /workspace --owner owner --repository workspace --base main '
    '--title "Fixture coding repair" --path fixture_app.py. After the command succeeds, '
    'reply with the single word MAPLE_CODE_READY.')
GH_PUBLICATION_ID='f17e0000000000000000000000000001'
NATIVE_GH_REQUEST=('Fixture Slack request: Fix the addition bug in fixture_app.py. '
    'Run python3 -m unittest -v test_fixture_app and keep the tests unchanged. '
    'Stage only fixture_app.py using maple-github-publish --branch-only --run-id '
    +GH_PUBLICATION_ID+' --socket /relay/github.sock --workspace /workspace --owner owner '
    '--repository workspace --base main --title "Fixture coding repair" --path fixture_app.py. '
    'Then use MAPLE_GH_PUBLICATION_ID='+GH_PUBLICATION_ID+' gh pr create --repo owner/workspace '
    '--head maple/'+GH_PUBLICATION_ID+' --base main --title "Fixture coding repair" --body "Fixture change". '
    'After gh succeeds, report the PR URL and the test results.')
NATURAL_GH_REQUEST=('Fixture Slack request: Please fix the addition bug in fixture_app.py, '
    'run the existing tests, and open a GitHub pull request for the fix. '
    'Keep the tests unchanged and report the PR URL and test results.')


AUDIT = r'''
import asyncio, json, sys
from maple.checkbox_postgres_service import serve

async def main():
    stop=asyncio.Event(); ready=asyncio.Event()
    service=asyncio.create_task(serve(secret_path='/trusted/fixture-audit-postgres',
        state_directory='/trusted/pg-audit-state',inkbox_socket='/check-channel/pg-inkbox.sock',
        checkbox_socket='/check-channel/pg-checkbox.sock',inkbox_uid=10001,checkbox_uid=10002,
        sandbox_uid=10000,socket_gid=10011,sandbox_gid=10010,stop=stop,ready=ready,
        allow_insecure_loopback_fixture=True))
    waiting=asyncio.create_task(ready.wait())
    try:
        done,_=await asyncio.wait((service,waiting),return_when=asyncio.FIRST_COMPLETED)
        if service in done: await service; raise RuntimeError('PostgreSQL audit service stopped')
        print(json.dumps({'ready':'audit'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        stop.set(); await asyncio.wait_for(service,20)
        print('Separate CheckBox-owned audit service confirmed PostgreSQL appends.',flush=True)
    finally:
        stop.set()
        for task in (service,waiting):
            if not task.done(): task.cancel()
        await asyncio.gather(service,waiting,return_exceptions=True)
asyncio.run(main())
'''


def _fixture_model_request(records, server_index, server):
    """Reconstruct a synthetic model review and verify its CheckBox transport hash."""
    from maple.checkbox_transport import _payload
    from maple.governance_requirements_reference import RequirementsReference
    from maple.mediation import ReviewMaterial
    from maple.request_binding import BoundRequest

    request_id=server.get('request_id')
    grouped=defaultdict(list)
    for index,record in enumerate(records):
        kind=record.get('kind')
        if kind not in ('agent_request','model_disclosure_chunk','model_disclosure_complete','checkbox_request'):
            continue
        value=json.loads(base64.b64decode(record['raw_base64'],validate=True))
        if value.get('request_id')==request_id:
            grouped[kind].append((index,record.get('uid'),value))
    try:
        header_entry,=grouped['agent_request']; complete_entry,=grouped['model_disclosure_complete']
        review_entry,=grouped['checkbox_request']
        header_index,uid,header=header_entry; complete_index,complete_uid,complete=complete_entry
        review_index,review_uid,review=review_entry; chunks=grouped['model_disclosure_chunk']
        if (type(uid) is not int or uid!=complete_uid or uid!=review_uid
                or not header_index<complete_index<review_index<server_index
                or header.get('request_class')!='model' or header.get('capture_policy')!='raw-v1'
                or header.get('request_content')!='chunked_pending' or header.get('files')!=[]
                or complete.get('capture_policy')!='raw-v1' or complete.get('ingress_id')!=header.get('ingress_id')
                or type(complete.get('chunks')) is not int or complete['chunks']!=len(chunks) or not chunks):
            raise ValueError('Incomplete synthetic model capture')
        request=bytearray(); last=header_index
        for index,chunk_uid,chunk in chunks:
            part=base64.b64decode(chunk['data_base64'],validate=True)
            if (chunk_uid!=uid or not last<index<complete_index or type(chunk['offset']) is not int
                    or chunk['offset']!=len(request) or not part):
                raise ValueError('Invalid synthetic model chunk')
            request.extend(part); last=index
        raw=bytes(request); digest=hashlib.sha256(raw).hexdigest()
        if (type(header.get('request_bytes')) is not int or header['request_bytes']!=len(raw)
                or header.get('request_sha256')!=digest or type(complete.get('bytes')) is not int
                or complete['bytes']!=len(raw) or complete.get('sha256')!=digest):
            raise ValueError('Synthetic model capture differs')
        reference=RequirementsReference.from_value(review['requirements_reference'])
        bound=BoundRequest(raw,base64.b64decode(header['justification_base64'],validate=True),
                           header['principal'],reference.revision,(),reference.digest())
        payload=_payload(ReviewMaterial(request_id,bound,reference,(),model_context=True))
        if (review.get('rules_revision')!=reference.revision or review.get('requirements_identity')!=reference.digest()
                or review.get('digest')!=bound.digest() or type(server.get('bytes')) is not int
                or server['bytes']!=len(payload) or server.get('sha256')!=hashlib.sha256(payload).hexdigest()):
            raise ValueError('Synthetic CheckBox binding differs')
        return raw,bound.digest()
    except (KeyError,TypeError,ValueError,OverflowError):
        raise ValueError('Exact model review input was not retained and bound for this qualification') from None


_STREAM_DIAGNOSTIC_KINDS={'governance_agent_model_request','governance_agent_model_failure',
    'model_http_response_start','model_http_response_chunk','model_http_response_end',
    'model_relay_send_intent','model_relay_send_outcome','model_relay_failure'}


def governance_stream_diagnostics(records):
    """Summarize linked synthetic governance streams without exposing their IDs or content."""
    decoded=[]; calls={}; relays={}
    for record in records:
        if record.get('kind') not in _STREAM_DIAGNOSTIC_KINDS: continue
        try:
            value=json.loads(base64.b64decode(record['raw_base64'],validate=True))
            if not isinstance(value,dict): continue
        except (KeyError,ValueError,TypeError,UnicodeError,RecursionError):
            continue
        decoded.append((record['kind'],value))
        if record['kind']=='governance_agent_model_request':
            call=value.get('call_id'); relay=value.get('correlation')
            if isinstance(call,str) and isinstance(relay,str) and call and relay:
                if call in calls:
                    if relays.get(relay)!=call: raise ValueError('Ambiguous synthetic stream binding')
                    continue
                if relay in relays: raise ValueError('Ambiguous synthetic stream binding')
                calls[call]={'response_status':None,'response_chunks':0,'response_end':False,
                             'relay_nonterminal_intents':0,'relay_write_outcomes':0,
                             'model_failure':None,'relay_failure':None}
                relays[relay]=call
    error_types={'ConnectionResetError','ConnectionAbortedError','BrokenPipeError',
                 'TimeoutError','CancelledError','ValueError','OSError'}
    for kind,value in decoded:
        relay=value.get('relay_id')
        call=(relays.get(relay) if isinstance(relay,str) else None) if kind.startswith('model_relay_') else (
              value.get('call_id') if kind=='governance_agent_model_failure' else value.get('request_id'))
        if not isinstance(call,str) or call not in calls: continue
        item=calls[call]
        if kind in ('model_relay_send_intent','model_relay_failure'):
            for key in ('chunks_written','bytes_written'):
                total=value.get(key)
                if type(total) is int and total>=0:
                    item[key]=max(item.get(key,0),total)
        if kind=='model_http_response_start':
            status=value.get('status')
            if type(status) is int and 100<=status<=599: item['response_status']=status
        elif kind=='model_http_response_chunk': item['response_chunks']+=1
        elif kind=='model_http_response_end': item['response_end']=True
        elif kind=='model_relay_send_outcome' and value.get('outcome')=='written_to_transport':
            item['relay_write_outcomes']+=1
        elif kind=='model_relay_send_intent':
            event_type=value.get('type')
            if event_type is None:
                try: event_type=json.loads(base64.b64decode(value['raw_base64'],validate=True)).get('type')
                except (KeyError,ValueError,TypeError,AttributeError,UnicodeError,RecursionError): continue
            if event_type in ('start','chunk'): item['relay_nonterminal_intents']+=1
        elif kind in ('governance_agent_model_failure','model_relay_failure'):
            error=value.get('type'); error=error if isinstance(error,str) and error in error_types else 'other'
            item['model_failure' if kind=='governance_agent_model_failure' else 'relay_failure']=error
    values=list(calls.values())
    return ([item for item in values if item['model_failure']]
            +[item for item in values if not item['model_failure'] and item['relay_failure']]
            +[item for item in values if not item['model_failure'] and not item['relay_failure']])[:30]


def governance_decision_diagnostics(decisions, policy_reads):
    '''Summarize synthetic review results without printing request or decision content.'''
    from maple.governor_schema import parse_decision
    counts={'reviews':len(decisions),'delivered':0,'policy_observed':0,
            'approved':0,'denied':0,'invalid':0,'outcomes':[]}
    for value in decisions:
        outcome='invalid'
        if isinstance(value,dict):
            counts['delivered']+=value.get('request_delivery_confirmed') is True
            request_id=value.get('request_id')
            counts['policy_observed']+=isinstance(request_id,str) and request_id in policy_reads
            try:
                decision=parse_decision(base64.b64decode(value['raw_base64'],validate=True))
            except (KeyError,TypeError,ValueError,UnicodeError):
                pass
            else:
                outcome='approved' if decision.decision else 'denied'
        counts[outcome]+=1
        if len(counts['outcomes'])<20: counts['outcomes'].append(outcome)
    return counts


def governance_model_visibility(records, *, required_policy_marker=None):
    """Match synthetic reviews to exact evidence outputs in a single model input."""
    from scripts.qualify_local_governance_model import StructuralAudit
    if required_policy_marker is not None and (not isinstance(required_policy_marker,str) or not required_policy_marker):
        raise ValueError('A nonempty synthetic policy marker is required')
    trackers={}; prompts={}; decisions=[]; policy_with_request=set()
    for index,record in enumerate(records):
        kind=record.get('kind')
        if kind not in ('checkbox_server_request','governance_review_request','governance_review_decision'):
            continue
        value=json.loads(base64.b64decode(record['raw_base64'],validate=True))
        if kind=='checkbox_server_request':
            if value.get('request_class')=='model' and value.get('content')=='omitted':
                request_id=value['request_id']; raw,digest=_fixture_model_request(records,index,value)
            else:
                request=json.loads(base64.b64decode(value['raw_base64'],validate=True))
                if not isinstance(request,dict) or 'request_id' not in request: continue
                request_id=request['request_id']; raw=base64.b64decode(request['request_base64'],validate=True)
                digest=request['digest']
            fingerprint=(digest,hashlib.sha256(raw).digest())
            if request_id in trackers and trackers[request_id][0]!=fingerprint:
                raise ValueError('Synthetic review request changed')
            if request_id not in trackers:
                trackers[request_id]=(fingerprint,StructuralAudit(expected_request=raw,expected_binding=digest),raw)
        elif kind=='governance_review_request':
            if value.get('content')=='omitted':
                raise ValueError('Exact governance review prompt was not retained for this qualification')
            request_id=value['request_id']; prompt=base64.b64decode(value['prompt_base64'],validate=True).decode()
            if request_id in prompts and prompts[request_id]!=prompt:
                raise ValueError('Synthetic review prompt changed')
            prompts[request_id]=prompt
        else:
            decisions.append(value['request_id'])
    if len(set(decisions))!=len(decisions):
        raise ValueError('Synthetic review decision is duplicated')
    def strings(value):
        if isinstance(value,str): yield value
        elif isinstance(value,list):
            for item in value: yield from strings(item)
        elif isinstance(value,dict):
            for item in value.values(): yield from strings(item)
    for record in records:
        if record.get('kind')=='governance_review_event':
            value=json.loads(base64.b64decode(record['raw_base64'],validate=True))
            request_id=value.get('request_id')
            if request_id in trackers and isinstance(value.get('event_base64'),str):
                event=json.loads(base64.b64decode(value['event_base64'],validate=True))
                trackers[request_id][1].observe_tool_event(event)
            continue
        if record.get('kind')!='governance_agent_model_request': continue
        call=json.loads(base64.b64decode(record['raw_base64'],validate=True))
        if call.get('content')=='omitted':
            raise ValueError('Exact governance model input was not retained for this qualification')
        body=json.loads(base64.b64decode(call['request_base64'],validate=True))
        text=list(strings(body.get('input',[])))
        matched=[request_id for request_id,prompt in prompts.items() if any(prompt in item for item in text)]
        if len(matched)>1: raise ValueError('Synthetic model input has ambiguous review prompts')
        if matched and matched[0] in trackers:
            request_id=matched[0]; tracker=trackers[request_id][1]
            visible=tracker.observe_model_input(body)
            if required_policy_marker is not None:
                outputs=[item.get('output') for item in body.get('input',[]) if isinstance(item,dict)
                         and item.get('type') in ('function_call_output','custom_tool_call_output')]
                has_policy=any(required_policy_marker in text and 'Warning: truncated output' not in text
                               for output in outputs for text in strings(output))
                if has_policy and tracker.expected_request_bytes is not None and visible==tracker.expected_request_bytes:
                    policy_with_request.add(request_id)
    return [{'expected_bytes':trackers[request_id][1].expected_request_bytes,
             'visible_bytes':trackers[request_id][1].max_model_visible_bytes,
             **({'policy_visible_with_request':request_id in policy_with_request}
                if required_policy_marker is not None else {})}
            for request_id in decisions if request_id in trackers]


def separate_fixture_model_aliases(records):
    """Verify the synthetic worker and governance requests used their distinct aliases."""
    worker=[]; governance=[]
    for index,record in enumerate(records):
        if record.get('kind') not in ('checkbox_server_request','governance_agent_model_request'):
            continue
        value=json.loads(base64.b64decode(record['raw_base64'],validate=True))
        if record['kind']=='checkbox_server_request':
            if value.get('request_class')!='model' or value.get('content')!='omitted': continue
            raw,_=_fixture_model_request(records,index,value)
            worker.append(json.loads(json.loads(raw)['body'])['model'])
        else:
            governance.append(json.loads(base64.b64decode(value['request_base64'],validate=True))['model'])
    if not worker or not governance or set(worker)!={'local-qwen'} or set(governance)!={'governance-fixture'}:
        raise ValueError('Synthetic worker and governance model aliases were not verified')
    return len(worker),len(governance)


async def governance_diagnostics(connection):
    """Summarize only synthetic review timing and outcome categories."""
    from maple.governance_agent_reviewer import REVIEW_FAILURE_CODES
    rows=await connection.fetch("SELECT observed_ns,raw FROM maple_checkbox_audit.observations "
                                "WHERE kind='checkbox_observation' ORDER BY sequence")
    reviews={}; categories={}; bodies={}; groups={}; counts=Counter(); events=[]; origin=None; last=0
    tool_outputs=set(); truncated_outputs=set(); evidence_activity=defaultdict(Counter)
    turns=defaultdict(dict); stream_records=[]
    event_kinds={'worker_submission','worker_submission_result','worker_submission_failure',
                 'slack_reply_http_response',
                 'governance_agent_model_failure','checkbox_transport_failure',
                 'checkbox_server_failure','model_relay_failure'}
    error_types={'UncertainDelivery','TimeoutError','CancelledError',
                 'ConnectionResetError','ValueError','CheckBoxUnavailable','CheckBoxTransportError'}
    for row in rows:
        last=row['observed_ns']
        if origin is None: origin=last
        try:
            envelope=json.loads(bytes(row['raw'])); kind=envelope['kind']; counts[kind]+=1
            if kind in _STREAM_DIAGNOSTIC_KINDS: stream_records.append(envelope)
            if kind in event_kinds and len(events)<80:
                event={'kind':kind,'offset_seconds':round((last-origin)/1e9,2)}
                if kind.endswith('_failure'):
                    failure=json.loads(base64.b64decode(envelope['raw_base64'],validate=True))
                    event['type']=failure.get('type') if failure.get('type') in error_types else 'other'
                events.append(event)
            if kind=='governance_agent_model_request':
                call=json.loads(base64.b64decode(envelope['raw_base64'],validate=True))
                body=json.loads(base64.b64decode(call['request_base64'],validate=True))
                inputs=body.get('input',[]) if isinstance(body,dict) else []
                for item in inputs if isinstance(inputs,list) else []:
                    if not isinstance(item,dict) or item.get('type')!='function_call_output': continue
                    output=item.get('output')
                    if not isinstance(output,str): continue
                    identity=hashlib.sha256(output.encode()).digest(); tool_outputs.add(identity)
                    if '\nWarning: truncated output (original token count:' in output[:1024]:
                        truncated_outputs.add(identity)
            if kind in ('governance_evidence_request','governance_evidence_failure','governance_requirements_page_ack'):
                observation=json.loads(base64.b64decode(envelope['raw_base64'],validate=True))
                review_id=observation.get('request_id')
                if isinstance(review_id,str):
                    if kind=='governance_evidence_request':
                        request=json.loads(base64.b64decode(observation['raw_base64'],validate=True))
                        operation=request.get('operation') if isinstance(request,dict) else None
                        operation=operation if operation in {'manifest','read','window','requirements_list',
                                                            'requirements_page'} else 'other'
                    else:
                        operation='failure' if kind=='governance_evidence_failure' else 'page_ack'
                    evidence_activity[review_id][operation]+=1
            if kind=='governance_review_event':
                observation=json.loads(base64.b64decode(envelope['raw_base64'],validate=True))
                event=json.loads(base64.b64decode(observation['event_base64'],validate=True))
                review_id=observation.get('request_id'); turn_id=event.get('turn_id')
                if isinstance(review_id,str) and isinstance(turn_id,str):
                    turn=turns[review_id].setdefault(turn_id,{'final':False,'active':set()})
                    if event.get('type')=='final_answer': turn['final']=True
                    if event.get('type')=='tool_activity' and event.get('method') in ('item/started','item/completed'):
                        item=event.get('params',{}).get('item',{}); identifier=item.get('id')
                        if isinstance(identifier,str):
                            if event['method']=='item/started': turn['active'].add(identifier)
                            else: turn['active'].discard(identifier)
                    if event.get('type')=='turn/completed':
                        status=event.get('status')
                        turn['status']=status if status in ('completed','failed','interrupted') else 'other'
            if kind not in ('checkbox_server_request','governance_review_request',
                            'governance_review_decision','governance_review_failure','model_http_response_start'):
                continue
            value=json.loads(base64.b64decode(envelope['raw_base64'],validate=True))
            if kind=='checkbox_server_request':
                if value.get('request_class')=='model' and value.get('content')=='omitted':
                    if isinstance(value.get('request_id'),str): categories[value['request_id']]='model'
                    continue
                request=json.loads(base64.b64decode(value['raw_base64'],validate=True))
                if not isinstance(request,dict) or not isinstance(request.get('request_id'),str): continue
                operation=json.loads(base64.b64decode(request['request_base64'],validate=True))
                destination=operation.get('destination','') if isinstance(operation,dict) else ''
                if not isinstance(destination,str): destination=''
                categories[request['request_id']]=('model' if destination.endswith('/v1/responses') else
                    'slack' if destination.endswith('/api/chat.postMessage') else 'other')
                if categories[request['request_id']]=='model' and isinstance(operation.get('body'),str):
                    body=operation['body'].encode(); fingerprint=hashlib.sha256(body).digest()
                    groups.setdefault(fingerprint,len(groups)+1)
                    bodies[request['request_id']]={'bytes':len(body),'group':groups[fingerprint]}
                    try:
                        model_body=json.loads(body)
                        if isinstance(model_body,dict) and isinstance(model_body.get('tools'),list):
                            bodies[request['request_id']]['tools']=len(model_body['tools'])
                    except (ValueError,UnicodeError,RecursionError): pass
            elif kind=='governance_review_request':
                reviews[value['request_id']]={'start':row['observed_ns'],'outcome':'pending'}
            elif kind=='model_http_response_start':
                request_id=value.get('request_id'); status=value.get('status')
                if request_id in reviews and type(status) is int and 100<=status<=599:
                    reviews[request_id]['model_status']=status
            elif value.get('request_id') in reviews:
                item=reviews[value['request_id']]; item['end']=row['observed_ns']
                item['outcome']='decision' if kind=='governance_review_decision' else 'failure'
                if kind=='governance_review_failure':
                    item['type']=value.get('type') if value.get('type') in error_types else 'other'
                    code=value.get('reason_code')
                    item['reason_code']=code if isinstance(code,str) and code in REVIEW_FAILURE_CODES else 'unclassified'
                else:
                    decision=json.loads(base64.b64decode(value['raw_base64'],validate=True))
                    if isinstance(decision,dict) and type(decision.get('decision')) is bool:
                        item['allowed']=decision['decision']
        except (ValueError,TypeError,KeyError,AttributeError,UnicodeError,RecursionError):
            counts['diagnostic_parse_error']+=1
    summary=[]
    for request_id,value in list(reviews.items())[:30]:
        entry={'category':categories.get(request_id,'unknown'),'outcome':value['outcome'],
               'offset_seconds':round((value['start']-origin)/1e9,2),
               'seconds':round((value.get('end',last)-value['start'])/1e9,2)}
        if request_id in bodies: entry['model_body']=bodies[request_id]
        if 'type' in value: entry['type']=value['type']
        if 'reason_code' in value: entry['reason_code']=value['reason_code']
        if 'allowed' in value: entry['allowed']=value['allowed']
        if 'model_status' in value: entry['model_status']=value['model_status']
        if request_id in evidence_activity: entry['evidence_activity']=dict(evidence_activity[request_id])
        if request_id in turns:
            entry['turns']=[{'status':turn.get('status','pending'),'final_present':turn['final'],
                             'open_tools':len(turn['active'])} for turn in turns[request_id].values()]
        summary.append(entry)
    try: streams=governance_stream_diagnostics(stream_records)
    except ValueError:
        streams=[]; counts['diagnostic_parse_error']+=1
    return {'reviews':summary,'events':events,'governance_model_streams':streams,
            'governance_model_requests':counts['governance_agent_model_request'],
            'evidence_requests':counts['governance_evidence_request'],
            'tool_outputs':len(tool_outputs),'truncated_tool_outputs':len(truncated_outputs),
            'slack_reply_responses':counts['slack_reply_http_response'],
            'diagnostic_parse_errors':counts['diagnostic_parse_error']}


async def fixture_progress_diagnostics(connection):
    """Describe synthetic event and reply state without logging their content."""
    event_rows=await connection.fetch('SELECT payload,processed FROM maple_worker_events.events ORDER BY sequence')
    reply_rows=await connection.fetch("SELECT r.worker_event_id,r.payload,r.state,r.effect_uncertain,EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id) AS superseded FROM maple_slack_replies.replies r ORDER BY r.sequence")
    events=[(json.loads(bytes(row['payload'])),row['processed']) for row in event_rows]
    kinds={'progress','final_answer','tool_activity','turn/started','turn/completed'}
    by_id={envelope['id']:envelope['event'] for envelope,_ in events}
    replies=[]
    for row in reply_rows:
        native=by_id.get(row['worker_event_id'],{})
        payload=json.loads(bytes(row['payload']))
        event_type=native.get('type')
        state=reply_state(row['state'],superseded=row['superseded'],effect_uncertain=row['effect_uncertain'])
        replies.append({'event_type':event_type if event_type in kinds else 'other',
                        'state':state if state in {'pending','inflight','delivered','uncertain','denied','superseded'} else 'other',
                        'worker_has_fixture_answer':'MAPLE_READY' in str(native.get('text','')).upper(),
                        'reply_has_fixture_answer':'MAPLE_READY' in str(payload.get('text','')).upper()})
    coding=coding_event_summary(events)
    return {'event_types':[envelope['event'].get('type') if envelope['event'].get('type') in kinds else 'other'
                           for envelope,_ in events],
            'unprocessed_events':sum(not processed for _,processed in events),'replies':replies,
            'coding':coding}


def completed_web_operations(requests,completions):
    """Match successful web completions to their original audited requests."""
    successful={item['call_id'] for item in completions if 200<=item['status']<300}
    return {json.loads(base64.b64decode(item['request_base64'],validate=True))['operation']
            for item in requests if item['call_id'] in successful and item['approval']=='web_read_exception'}


def coding_event_summary(events):
    """Summarize synthetic coding events without disclosing commands or output."""
    commands=[]; output_by_id={}; file_changes=0
    for envelope,_ in events:
        event=envelope['event']; params=event.get('params',{})
        if event.get('type')!='tool_activity': continue
        if event.get('method')=='item/commandExecution/outputDelta':
            item_id=params.get('itemId'); delta=params.get('delta')
            if isinstance(item_id,str) and isinstance(delta,str):
                output_by_id[item_id]=output_by_id.get(item_id,'')+delta
        if event.get('method')=='item/completed':
            item=params.get('item',{})
            if item.get('type')=='commandExecution': commands.append(item)
            if item.get('type')=='fileChange': file_changes+=1
    tests=[item for item in commands if 'unittest' in (item.get('command') or '')]
    passed=any(item.get('exitCode')==0
        and 'Ran 2 tests' in ((item.get('aggregatedOutput') or '')+output_by_id.get(item.get('id'),''))
        and 'OK' in ((item.get('aggregatedOutput') or '')+output_by_id.get(item.get('id'),'')) for item in tests)
    published=any(item.get('exitCode')==0 and 'maple-github-publish' in (item.get('command') or '')
                  for item in commands)
    return {'completed_commands':len(commands),'test_commands':len(tests),
            'passing_test_command':passed,'publication_command_passed':published,'completed_file_changes':file_changes}


def approved_tree_evidence(records,changed,*,native_gh=False):
    """Check exact synthetic source bytes against an approved tree or gh PR request."""
    from maple.gh_pr_queries import PULL_REQUEST_CREATE
    decisions=[json.loads(base64.b64decode(record['raw_base64'],validate=True)) for record in records
               if record['kind']=='checkbox_decision']
    approved={item['request_id'] for item in decisions if item['decision'] is True}
    for record in records:
        if record['kind']!='checkbox_server_request': continue
        wrapped=json.loads(base64.b64decode(record['raw_base64'],validate=True))
        if wrapped.get('request_class')=='model' and wrapped.get('content')=='omitted': continue
        request=json.loads(base64.b64decode(wrapped['raw_base64'],validate=True))
        if 'request_base64' not in request: continue
        operation=json.loads(base64.b64decode(request['request_base64'],validate=True))
        destination=operation.get('destination','')
        selected=destination.endswith('/git/trees')
        if native_gh and destination.endswith('/graphql'):
            body=json.loads(base64.b64decode(operation['body_base64'],validate=True))
            selected=body.get('query')==PULL_REQUEST_CREATE
        elif native_gh: selected=False
        if (selected and request['request_id'] in approved
                and changed in [base64.b64decode(item['content_base64'],validate=True)
                                for item in request['files']]):
            return True
    return False


async def run(image, codex, *, persona_volume=None, persona_revision=None, inkbox_code=INKBOX,
              first_review_delay=0,backend='qwen3:8b',
              backend_digest='500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41',
              native_no_truncate=False,governance_agent=False,backend_api_base=None,scenario='chat',gh_binary=None,
              terminal_attachment=False,plan_gateway=None,plan_key_file=None,plan_model=None,
              stage_one_service=False,governance_plan_model=None):
    import asyncpg
    plan=plan_route(plan_gateway,plan_key_file,plan_model,native_no_truncate=native_no_truncate,
                    governance_agent=governance_agent)
    if governance_plan_model is not None:
        if not plan or not governance_agent:
            raise ValueError('A separate governance model requires the plan route and governance agent')
        plan_route(plan_gateway,plan_key_file,governance_plan_model,native_no_truncate=native_no_truncate,
                   governance_agent=governance_agent)
    if plan and (backend_api_base is not None or backend!='qwen3:8b' or
                 backend_digest!='500a1f067a9f782620b40bee6f7b0c89e17ae61f686b92c24933e4ca4b2b8b41'):
        raise ValueError('Plan and Ollama fixture routes cannot be combined')
    if plan:
        mode='governance-agent' if governance_agent else 'stage-one'
        print(f'Synthetic {mode} journey using the configured subscription gateway.',flush=True)
    if (type(first_review_delay) not in (int,float) or not math.isfinite(first_review_delay)
            or not 0<=first_review_delay<=120):
        raise ValueError('The synthetic first review delay must be between 0 and 120 seconds')
    if type(stage_one_service) is not bool or stage_one_service and (governance_agent or first_review_delay):
        raise ValueError('The stage-one service cannot be combined with a synthetic agent or review delay')
    if scenario not in ('chat','steering','web','coding','coding-publication','coding-native-gh','coding-natural-gh') or scenario!='chat' and governance_agent:
        raise ValueError('This scenario requires the stage-one reviewer')
    if type(terminal_attachment) is not bool:
        raise ValueError('Fixture options must be boolean')
    natural_gh=scenario=='coding-natural-gh'; native_gh=scenario in ('coding-native-gh','coding-natural-gh')
    if native_gh != (gh_binary is not None): raise ValueError('The native gh scenario requires its pinned binary')
    web=scenario=='web'; steering=scenario=='steering'; coding=scenario not in ('chat','steering','web')
    publish=scenario in ('coding-publication','coding-native-gh','coding-natural-gh')
    original=(STEERING_REQUEST if steering else WEB_REQUEST if web else NATURAL_GH_REQUEST if natural_gh else NATIVE_GH_REQUEST if native_gh else
              PUBLICATION_REQUEST if publish else CODING_REQUEST if coding else CHAT_REQUEST)
    sandbox_code=SANDBOX
    if plan:
        sandbox_code='FIXTURE_PLAN=True\n'+sandbox_code
    if terminal_attachment:
        inkbox_code='FIXTURE_TERMINAL=True\n'+inkbox_code
        sandbox_code='FIXTURE_TERMINAL=True\n'+sandbox_code
    if steering:
        if not stage_one_service or terminal_attachment:
            raise ValueError('Steering requires the stage-one service as a separate fixture journey')
        inkbox_code=(f'FIXTURE_STEERING=True\nFIXTURE_ORIGINAL={original!r}\n'
                     f'FIXTURE_STEER={STEERING_FOLLOWUP!r}\nFIXTURE_JOURNEY_TIMEOUT=360\n'+inkbox_code)
        sandbox_code='FIXTURE_SANDBOX_TIMEOUT=400\n'+sandbox_code
    if coding:
        inkbox_code=(f'FIXTURE_ORIGINAL={original!r}\nFIXTURE_FINAL="MAPLE_CODE_READY"\n'
                     'FIXTURE_JOURNEY_TIMEOUT=360\n'+inkbox_code)
        sandbox_code='FIXTURE_CODING=True\nFIXTURE_SANDBOX_TIMEOUT=400\n'+sandbox_code
    if web:
        guidance=(Path(__file__).resolve().parents[1]/'templates/deployment-workspace/AGENTS.md').read_text()
        inkbox_code=f'FIXTURE_ORIGINAL={original!r}\nFIXTURE_WEB=True\nFIXTURE_JOURNEY_TIMEOUT=360\n'+inkbox_code
        sandbox_code=(f'FIXTURE_WEB=True\nFIXTURE_WEB_GUIDANCE={guidance!r}\n'
                      'FIXTURE_SANDBOX_TIMEOUT=400\n'+sandbox_code)
    if publish:
        inkbox_code='FIXTURE_PUBLISH=True\n'+inkbox_code
        sandbox_code='FIXTURE_PUBLISH=True\n'+sandbox_code
    if native_gh:
        inkbox_code='FIXTURE_NATIVE_GH=True\n'+inkbox_code
        sandbox_code='FIXTURE_NATIVE_GH=True\n'+sandbox_code
    if natural_gh:
        sandbox_code='FIXTURE_NATURAL_GH=True\n'+sandbox_code
    if (not isinstance(backend,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}',backend)
            or 'cloud' in backend.lower() or not isinstance(backend_digest,str)
            or not re.fullmatch(r'[0-9a-f]{64}',backend_digest) or type(native_no_truncate) is not bool
            or type(governance_agent) is not bool or governance_agent and
            (not (native_no_truncate or plan) or not isinstance(image,str)
             or not re.fullmatch(r'sha256:[0-9a-f]{64}',image))):
        raise ValueError('A digest-pinned local model and valid route are required')
    uri=os.environ.get('MAPLE_TEST_PG_ADMIN',''); parsed=urlsplit(uri)
    if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname!='127.0.0.1'
            or parsed.username!='postgres' or parsed.path!='/maple_audit_fixture'
            or parsed.query!='sslmode=disable' or parsed.port is None):
        raise ValueError('A dedicated loopback PostgreSQL fixture administrator is required')
    suffix=uuid.uuid4().hex
    database='maple_journey_fixture_'+suffix
    audit_role='maple_journey_audit_'+suffix
    state_role='maple_journey_state_'+suffix
    created_roles=[]; created_database=False; owner=None
    admin=await asyncpg.connect(uri)
    try:
        for role in (audit_role,state_role):
            await admin.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'fixture-password\'')
            created_roles.append(role)
        await admin.execute(f'CREATE DATABASE "{database}"')
        created_database=True
        owner=await asyncpg.connect(uri,database=database)
        config=Path(__file__).resolve().parents[1]/'config'
        for name in ('checkbox-postgres.sql','slack-receipts-postgres.sql',
                     'worker-events-postgres.sql','slack-replies-postgres.sql'):
            await owner.execute((config/name).read_text())
        if publish: await owner.execute((config/'github-outbox-postgres.sql').read_text())
        await owner.execute(f'''
            GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{audit_role}";
            GRANT INSERT ON maple_checkbox_audit.observations TO "{audit_role}";
            GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO "{audit_role}";
            GRANT USAGE ON SEQUENCE maple_checkbox_audit.observations_sequence_seq TO "{audit_role}";
            GRANT USAGE ON SCHEMA maple_slack_receipts,maple_worker_events,maple_slack_replies TO "{state_role}";
            GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_slack_receipts,maple_worker_events,maple_slack_replies TO "{state_role}";
            GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_slack_receipts,maple_worker_events,maple_slack_replies TO "{state_role}";
            GRANT UPDATE(state,attempt,lease_until,failure_due) ON maple_slack_receipts.requests TO "{state_role}";
            GRANT UPDATE(refused) ON maple_slack_receipts.native_queue_inputs TO "{state_role}";
            GRANT UPDATE(state,attempt) ON maple_slack_receipts.interactions TO "{state_role}";
            GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.control_reply_delivery TO "{state_role}";
            GRANT UPDATE(state,attempt,retry_after_ns,outcome) ON maple_slack_receipts.question_notice_delivery TO "{state_role}";
            GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed) ON maple_slack_receipts.conversation_activity TO "{state_role}";
            GRANT DELETE ON maple_slack_receipts.preservation_goals TO "{state_role}";
            GRANT UPDATE(revision,boot_id,last_ns,last_wall_ns,goal_id,armed) ON maple_slack_receipts.user_conversation_activity TO "{state_role}";
            GRANT DELETE ON maple_slack_receipts.user_preservation_goals TO "{state_role}";
            GRANT UPDATE(paused) ON maple_slack_receipts.delivery_pause,maple_slack_receipts.user_delivery_pause TO "{state_role}";
            GRANT UPDATE(processed) ON maple_worker_events.events TO "{state_role}";
            GRANT UPDATE(state,attempt,retry_after_ns,rotation,outcome) ON maple_slack_replies.replies TO "{state_role}";
            GRANT UPDATE(not_before_ns) ON maple_slack_replies.method_rate_limit TO "{state_role}";
            GRANT UPDATE(not_before_ns) ON maple_slack_replies.channel_pacing TO "{state_role}";
        ''')
        if publish:
            await owner.execute(f'''
                GRANT USAGE ON SCHEMA maple_github_outbox TO "{state_role}";
                GRANT SELECT,INSERT ON ALL TABLES IN SCHEMA maple_github_outbox TO "{state_role}";
                GRANT UPDATE(state,attempt,session,retry_after_ns,not_before_epoch_ns,updated_at)
                    ON maple_github_outbox.jobs TO "{state_role}";
                GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_github_outbox TO "{state_role}";
            ''')
        def dsn(role):
            return f'postgresql://{role}:fixture-password@127.0.0.1:{parsed.port}/{database}?sslmode=disable'
        files=[('/vol/inkbox/fixture-postgres',dsn(state_role),10001,10001),
               ('/vol/checkbox/fixture-audit-postgres',dsn(audit_role),10002,10010)]
        initialize=(f'for name,content,uid,gid in {files!r}:\n'
                    '    path=Path(name); path.write_text(content); os.chown(path,uid,gid); os.chmod(path,0o600)')
        expected_receipt='event:one'
        checkbox_code=(f'FIXTURE_FIRST_REVIEW_DELAY={first_review_delay!r}\n'
                       f'FIXTURE_EXPECTED_EVENT={expected_receipt!r}\n'+
                       (CHECKBOX_STAGE_ONE_SERVICE if stage_one_service else CHECKBOX))
        try:
            await asyncio.to_thread(qualify,image,Path(codex).resolve(strict=True),supports_reasoning=True,
                inkbox_code=inkbox_code,checkbox_code=checkbox_code,sandbox_code=sandbox_code,audit_code=AUDIT,initialize_extra=initialize,
                persona_volume=persona_volume,persona_revision=persona_revision,backend=backend,backend_digest=backend_digest,
                backend_api_base=(backend_api_base if backend_api_base is not None else
                                  ('http://127.0.0.1:11435' if native_no_truncate else 'http://127.0.0.1:11435/v1')),
                native_no_truncate=native_no_truncate,governance_agent=governance_agent,
                sandbox_timeout=420 if coding or web or steering else 240,gh_binary=gh_binary,
                plan_gateway=plan_gateway,plan_key_file=plan_key_file,plan_model=plan_model,
                governance_plan_model=governance_plan_model)
        except Exception:
            if governance_agent:
                print('Synthetic governance diagnostics: '+json.dumps(await governance_diagnostics(owner)),flush=True)
            print('Synthetic fixture progress: '+json.dumps(await fixture_progress_diagnostics(owner)),flush=True)
            if steering:
                rows=await owner.fetch('SELECT payload,state FROM maple_slack_replies.replies ORDER BY sequence')
                for row in rows:
                    payload=json.loads(bytes(row['payload']))
                    if (payload.get('stream') or {}).get('kind')=='final':
                        print('Synthetic final reply: '+json.dumps({'thread':payload.get('thread_ts'),
                            'event_ids':payload.get('event_ids'),'state':row['state'],
                            'text':str(payload.get('text',''))[:3000]}),flush=True)
            if native_gh:
                rows=await owner.fetch('SELECT payload FROM maple_worker_events.events ORDER BY sequence')
                for row in rows:
                    event=json.loads(bytes(row['payload']))['event']; item=event.get('params',{}).get('item',{})
                    if event.get('method')=='item/completed' and item.get('type')=='commandExecution':
                        print('Synthetic native command: '+json.dumps({'command':item.get('command'),
                            'exit':item.get('exitCode'),'output':str(item.get('aggregatedOutput') or '')[:3000]}),flush=True)
                    if event.get('type')=='final_answer':
                        print('Synthetic worker final: '+json.dumps(str(event.get('text',''))[:3000]),flush=True)
            raise
        observations=await owner.fetch("SELECT raw FROM maple_checkbox_audit.observations "
                                       "WHERE kind='checkbox_observation' ORDER BY sequence")
        records=[json.loads(bytes(row['raw'])) for row in observations]
        kinds={record['kind'] for record in records}
        assert {'worker_submission','worker_submission_result','checkbox_transport_request','checkbox_decision',
                'checkbox_server_request','checkbox_server_response','model_http_request','model_http_response_chunk',
                'slack_reply_http_response','worker_event_response'} <= kinds
        if web:
            assert {'web_read_request','web_read_http_complete'} <= kinds
            requests=[json.loads(base64.b64decode(record['raw_base64'],validate=True)) for record in records
                      if record['kind']=='web_read_request']
            completions=[json.loads(base64.b64decode(record['raw_base64'],validate=True)) for record in records
                         if record['kind']=='web_read_http_complete']
            assert {'search','fetch'} <= completed_web_operations(requests,completions)
            assert all(item['approval']=='web_read_exception' for item in requests)
            print('PostgreSQL retained the fixture web requests and completed responses.',flush=True)
        if governance_agent:
            required={'governance_review_decision','governance_evidence_request','governance_agent_model_request'}
            if not required <= kinds or {'governance_review_failure','checkbox_transport_failure'} & kinds:
                print('Synthetic governance diagnostics: '+json.dumps(await governance_diagnostics(owner)),flush=True)
                raise AssertionError('Synthetic governance review did not complete cleanly')
            decisions=[json.loads(base64.b64decode(record['raw_base64'])) for record in records
                       if record['kind']=='governance_review_decision']
            policy_reads=set()
            for record in records:
                if record['kind']!='governance_review_event': continue
                value=json.loads(base64.b64decode(record['raw_base64']))
                if b'FIXTURE_GOV_POLICY' in base64.b64decode(value['event_base64']):
                    policy_reads.add(value['request_id'])
            decision_counts=governance_decision_diagnostics(decisions,policy_reads)
            decisions_ok=(decision_counts['reviews']>=2 and decision_counts['delivered']==len(decisions)
                          and decision_counts['policy_observed']==len(decisions)
                          and decision_counts['approved']==len(decisions))
            if not decisions_ok:
                print('Synthetic governance decision diagnostics: '+json.dumps(decision_counts),flush=True)
            visibility=governance_model_visibility(records,required_policy_marker='FIXTURE_GOV_POLICY')
            visibility_ok=(len(visibility)==len(decisions) and all(item['expected_bytes'] is not None
                           and item['visible_bytes']==item['expected_bytes'] and item['policy_visible_with_request']
                           for item in visibility))
            if not decisions_ok or not visibility_ok:
                print('Synthetic governance visibility diagnostics: '+json.dumps({
                    'reviews':len(decisions),'visibility_results':len(visibility),'sample':visibility[:20]}),flush=True)
            if not decisions_ok or not visibility_ok or 'governance_agent_model_failure' in kinds:
                print('Synthetic governance diagnostics: '+json.dumps(await governance_diagnostics(owner)),flush=True)
            if not decisions_ok: raise AssertionError('Synthetic governance decisions did not meet fixture expectations')
            if not visibility_ok: raise AssertionError('Synthetic governance model input was not fully verified')
            if governance_plan_model is not None:
                worker_calls,governance_calls=separate_fixture_model_aliases(records)
                print(f'Separate model aliases verified in {worker_calls} worker and '
                      f'{governance_calls} governance requests.',flush=True)
            print('Isolated governance models received each bound request with the synthetic policy marker.',flush=True)
        else:
            development=[json.loads(base64.b64decode(record['raw_base64'],validate=True)) for record in records
                         if record['kind']=='development_allow_all_decision']
            assert len(development)>=2 and all(item.get('mode')=='development_allow_all'
                                                and item.get('decision') is True for item in development)
            if stage_one_service:
                starts=[json.loads(base64.b64decode(record['raw_base64'],validate=True)) for record in records
                        if record['kind']=='checkbox_service_start']
                assert len(starts)==1 and starts[0]['reviewer_mode']=='development_allow_all'
                requests=[]
                for record in records:
                    if record['kind']!='checkbox_server_request': continue
                    wrapped=json.loads(base64.b64decode(record['raw_base64'],validate=True))
                    if 'raw_base64' not in wrapped: continue
                    review=json.loads(base64.b64decode(wrapped['raw_base64'],validate=True))
                    if 'request_base64' not in review: continue
                    assert base64.b64decode(review['justification_base64'],validate=True)==b''
                    requests.append(json.loads(base64.b64decode(review['request_base64'],validate=True)))
                if steering:
                    replies=[item for item in requests if item['destination'].endswith(('/api/chat.postMessage','/api/chat.update'))]
                    assert all(any((item.get('provenance') or {}).get('event_ids')==[event_id] for item in replies)
                               for event_id in ('event:one','event:two'))
                else:
                    assert reviewed_replies(requests,expected_receipt)
                print('The actual stage-one CheckBox service reviewed replies with retained provenance.',flush=True)
            print('The stage-one reviewer recorded development allow-all decisions in PostgreSQL.',flush=True)
        assert {10001,10002} <= {record['uid'] for record in records}
        submissions=[json.loads(base64.b64decode(record['raw_base64'])) for record in records
                     if record['kind']=='worker_submission']
        assert any(record['text']==original for record in submissions)
        receipt=await owner.fetchrow('SELECT state FROM maple_slack_receipts.requests WHERE event_id=$1',expected_receipt)
        reply_rows=await owner.fetch("SELECT r.worker_event_id,r.state,r.effect_uncertain,EXISTS(SELECT 1 FROM maple_slack_replies.superseded_jobs s WHERE s.job_id=r.job_id) AS superseded FROM maple_slack_replies.replies r ORDER BY r.sequence")
        event_rows=await owner.fetch('SELECT payload,processed FROM maple_worker_events.events ORDER BY sequence')
        replies=[(row['worker_event_id'],reply_state(row['state'],superseded=row['superseded'],
                  effect_uncertain=row['effect_uncertain'])) for row in reply_rows]
        events=[(json.loads(bytes(row['payload'])),row['processed']) for row in event_rows]
        assert receipt is not None and receipt['state']=='confirmed'
        if steering:
            inputs=[(record['event_id'],record['message_id'],record['text']) for record in submissions
                    if record['event_id'] in ('event:one','event:two')]
            assert inputs==[('event:one','u-00001',STEERING_REQUEST),
                           ('event:two','u-00002',STEERING_FOLLOWUP)], inputs
            results=[json.loads(base64.b64decode(record['raw_base64'])) for record in records
                     if record['kind']=='worker_submission_result']
            accepted=[result for result in results if result['event_id'] in ('event:one','event:two')]
            assert [result['event_id'] for result in accepted]==['event:one','event:two'], accepted
            for result in accepted:
                assert any(all(submission[key]==result[key] for key in ('event_id','attempt','correlation'))
                           for submission in submissions)
            failures=[json.loads(base64.b64decode(record['raw_base64'])) for record in records
                      if record['kind']=='worker_submission_failure']
            relevant_failures=[{'event_id':item['event_id'],'type':item['type']} for item in failures
                               if item['event_id'] in ('event:one','event:two')]
            print('Synthetic submission attempts: '+json.dumps({'attempts':len(inputs),
                'accepted':len(accepted),'failures':relevant_failures}),flush=True)
            assert not relevant_failures, 'A native submission was not confirmed'
            bindings=await owner.fetch("SELECT event_id,turn_id FROM maple_slack_receipts.turn_bindings "
                                       "WHERE event_id IN ('event:one','event:two') ORDER BY sequence")
            first={}
            for row in bindings: first.setdefault(row['event_id'],row['turn_id'])
            assert set(first)=={'event:one','event:two'} and first['event:one']==first['event:two'], first
            states=await owner.fetch("SELECT event_id,state FROM maple_slack_receipts.requests "
                                     "WHERE event_id IN ('event:one','event:two')")
            assert len(states)==2 and all(row['state']=='confirmed' for row in states)
            print('PostgreSQL retained both verified messages, ordered IDs and one native turn.',flush=True)
        else:
            assert fixture_completed(events,replies)
        if coding:
            if native_gh and not coding_event_summary(events)['passing_test_command']:
                for envelope,_ in events:
                    event=envelope['event']; item=event.get('params',{}).get('item',{})
                    if event.get('method')=='item/completed' and item.get('type')=='commandExecution':
                        print('Synthetic native command: '+json.dumps({'command':item.get('command'),
                            'exit':item.get('exitCode'),'output':str(item.get('aggregatedOutput') or '')[:3000]}),flush=True)
            assert coding_event_summary(events)['passing_test_command']
            print('PostgreSQL retained the worker command that ran the passing coding tests.',flush=True)
        if publish:
            assert coding_event_summary(events)['publication_command_passed']
            states=await owner.fetch('SELECT state,payload FROM maple_github_outbox.jobs ORDER BY sequence')
            assert len(states)>=5 and all(row['state']=='confirmed' for row in states)
            jobs=[json.loads(bytes(row['payload'])) for row in states]
            tree_job=next(job for job in jobs if job['method']=='POST' and job['path']=='git/trees')
            tree=json.loads(base64.b64decode(tree_job['body_base64'],validate=True))
            assert len(tree['tree'])==1 and tree['tree'][0]['path']=='fixture_app.py'
            changed=tree['tree'][0]['content'].encode()
            if native_gh:
                from maple.gh_pr_queries import PULL_REQUEST_CREATE
                pull=next(job for job in jobs if job['method']=='POST' and job['path']=='graphql'
                          and json.loads(base64.b64decode(job['body_base64']))['query']==PULL_REQUEST_CREATE)
                assert pull.get('command_binding')
                assert {'gh_command_ingress','gh_command_executor_event'} <= kinds
                assert any(envelope['event'].get('type')=='tool_activity'
                    and envelope['event'].get('method')=='item/completed'
                    and 'gh pr create' in (envelope['event'].get('params',{}).get('item',{}).get('command') or '')
                    and envelope['event']['params']['item'].get('exitCode')==0 for envelope,_ in events)
                assert approved_tree_evidence(records,changed,native_gh=True)
            else:
                pull=next(job for job in jobs if job['method']=='POST' and job['path']=='pulls')
            assert {'base','tree','commit','ref'} <= set(pull['provenance'])
            assert {'github_relay_request','github_review_provenance_resolved','checkbox_decision'} <= kinds
            assert approved_tree_evidence(records,changed)
            print('PostgreSQL retained confirmed publication, linked provenance and the reviewed source bytes.',flush=True)
        print('PostgreSQL retained the fixture receipt, completed turn, delivered replies and both roles\' audit.',flush=True)
    finally:
        failures=[]
        if owner is not None:
            try: await owner.close()
            except Exception as error: failures.append(error)
        try:
            if created_database:
                try: await admin.execute(f'DROP DATABASE "{database}"')
                except Exception as error: failures.append(error)
            for role in reversed(created_roles):
                try: await admin.execute(f'DROP ROLE "{role}"')
                except Exception as error: failures.append(error)
        finally:
            await admin.close()
        if failures: raise RuntimeError('PostgreSQL fixture cleanup was incomplete') from failures[0]


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('codex')
    parser.add_argument('--persona-volume'); parser.add_argument('--persona-revision')
    parser.add_argument('--backend'); parser.add_argument('--backend-digest')
    parser.add_argument('--backend-api-base',help='Loopback-only Ollama endpoint for the synthetic fixture')
    parser.add_argument('--plan-gateway',help='Trusted loopback ChatGPT plan gateway /v1 endpoint')
    parser.add_argument('--plan-key-file',help='Owner-only local gateway key file')
    parser.add_argument('--plan-model',help='Model available through the plan gateway')
    parser.add_argument('--governance-plan-model',help='Optional separate governance model through the same plan gateway')
    parser.add_argument('--native-no-truncate',action='store_true')
    parser.add_argument('--governance-agent',action='store_true',
                        help='Use isolated governance agents and a synthetic policy')
    parser.add_argument('--stage-one-service',action='store_true',
                        help='Use the actual stage-one CheckBox service')
    parser.add_argument('--scenario',choices=('chat','steering','web','coding','coding-publication','coding-native-gh','coding-natural-gh'),default='chat')
    parser.add_argument('--gh-binary',help='Pinned native gh 2.45.0 binary for coding-native-gh')
    parser.add_argument('--terminal-attachment',action='store_true',
                        help='Keep the native terminal attached with an unsent draft during Slack work')
    args=parser.parse_args()
    if (args.backend is None)!=(args.backend_digest is None):
        parser.error('--backend and --backend-digest are required together')
    if args.plan_gateway and (args.backend or args.backend_digest or args.backend_api_base):
        parser.error('Plan and Ollama fixture routes cannot be combined')
    options={'backend':args.backend,'backend_digest':args.backend_digest} if args.backend is not None else {}
    asyncio.run(run(args.image,args.codex,persona_volume=args.persona_volume,persona_revision=args.persona_revision,
                    native_no_truncate=args.native_no_truncate,governance_agent=args.governance_agent,
                    backend_api_base=args.backend_api_base,scenario=args.scenario,gh_binary=args.gh_binary,
                    terminal_attachment=args.terminal_attachment,
                    plan_gateway=args.plan_gateway,plan_key_file=args.plan_key_file,plan_model=args.plan_model,
                    stage_one_service=args.stage_one_service,governance_plan_model=args.governance_plan_model,**options))
