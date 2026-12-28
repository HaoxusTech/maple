#!/usr/bin/env python3
"""Read independent evidence for a captured market-demo run.

The report deliberately leaves stages unverified until all their stated
criteria have been checked. It does not infer an OS cron tick from an event
claimed by the sandbox, or a model decision from a bot message alone.
"""
import argparse
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

from maple.local_git_repository import ReadOnlyGitRepository
from maple.receipt_storage import message_identifier
from maple.decision_notes import validate_note
from maple.session_event import event_text
from maple.slack_reply_contract import outcome_state
from maple.worker_transport import _json
from scripts.qualification_audit import (Configuration, connect, find_action, groups, input_for,
                                             require_read_only, resolve_references, scoped)
from scripts.qualification_git import _text
from scripts.qualification_slack import QualificationError, REPO, github
from scripts.market_web_audit import KINDS, decode_records


def decoded(value):
    return _json(bytes(value)) if isinstance(value,(bytes,bytearray,memoryview)) else value


def issue_request_matches(operation,repository,run_id):
    try:
        body=decoded(base64.b64decode(operation['body_base64'],validate=True))
        return (operation.get('method')=='POST'
                and operation.get('destination')=='https://api.github.com/repos/'+repository+'/issues'
                and body.get('title')=='Market demo '+run_id+': review MSFT watch')
    except (AttributeError,KeyError,TypeError,ValueError):
        return False


def proposal_files(repository,operation,owner_uid):
    """Inspect a verified proposal ref in a read-only trusted bare repository."""
    ref=operation.get('proposal_ref'); base=operation.get('base'); candidate=operation.get('candidate')
    oid=re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
    if (not isinstance(ref,str) or re.fullmatch(r'refs/heads/proposals/[A-Za-z0-9_./-]{1,200}',ref) is None
            or '..' in ref or '//' in ref or ref.endswith(('.', '/', '.lock'))
            or not isinstance(base,str) or oid.fullmatch(base) is None
            or not isinstance(candidate,str) or oid.fullmatch(candidate) is None):
        raise ValueError('Proposal identifiers are invalid')
    repo=ReadOnlyGitRepository(repository,owner_uid=owner_uid)
    observed=repo._git('rev-parse','--verify',ref)[1].decode('ascii').strip()
    if observed!=candidate or repo._git('merge-base','--is-ancestor',base,candidate,allowed=(0,1))[0]!=0:
        raise ValueError('The proposal ref or base does not match the recorded action')
    raw=repo._git('diff','--name-status','-z','--no-ext-diff','--no-textconv','--no-renames',
                  base,candidate,limit=256*1024)[1]
    fields=raw.split(b'\0')
    if not raw.endswith(b'\0') or len(fields)%2!=1 or not 1<len(fields)<=201:
        raise ValueError('Proposal changes are absent or exceed the limit')
    files=[]
    for status,path in zip(fields[0:-1:2],fields[1:-1:2]):
        status=status.decode('ascii'); path=path.decode('utf-8')
        if status not in ('A','M') or not path or any(item['path']==path for item in files):
            raise ValueError('Proposal changes contain unsupported paths or operations')
        files.append({'path':path,'change':'added' if status=='A' else 'modified',
                      'before':_text(repo,base,path) if status=='M' else None,
                      'after':_text(repo,candidate,path)})
    if repo._git('rev-parse','--verify',ref)[1].decode('ascii').strip()!=candidate:
        raise ValueError('The proposal changed while it was inspected')
    return files


def retained_inputs(bindings,activities,*,origins,thread):
    """Show the producer claims that match their session-bound native inputs."""
    result=[]
    for binding in bindings:
        source=binding['origin_event_id']; origin=origins.get(source)
        if origin is None or binding['thread_id']!=thread: continue
        claims=[item for item in activities if item.get('worker_event_id')==binding['observation_id']
                and item.get('turn_id')==binding['turn_id'] and item.get('origin')==origin]
        if len(claims)!=1: continue
        claim=claims[0]
        try:
            text=event_text(origin=claim['origin'],level=claim['level'],context=claim['context'],output=claim['output'])
        except (KeyError,TypeError,ValueError):
            continue
        if hashlib.sha256(text.encode()).hexdigest()!=binding['payload_sha256']: continue
        result.append({'origin_event_id':source,'observation_id':binding['observation_id'],
                       'turn_id':binding['turn_id'],'level':claim['level'],
                       'context':claim['context'],'output':claim['output']})
    return result


def linked_warning(bindings,activities,replies,compositions,*,source,origin,thread,channel,thread_ts,message):
    """Correlate a WARNING input, same turn, chat composition and Slack outcome."""
    for claim in retained_inputs(bindings,activities,origins={source:origin},thread=thread):
        if claim['level']!='WARNING': continue
        for row in replies:
            if (row['stream_turn']!=claim['turn_id'] or row['channel']!=channel
                    or row['thread_ts']!=thread_ts or row['state']!='delivered'): continue
            try:
                payload=decoded(row['payload']); outcome=decoded(row['outcome'])
                if (outcome_state(row['job_id'],row['attempt'],outcome)!='delivered'
                        or outcome['thread']!='confirmed' or outcome['fidelity']!='exact'
                        or outcome['ts']!=message['ts'] or payload['text']!=message['text']
                        or source not in payload['event_ids']): continue
            except (KeyError,TypeError,ValueError):
                continue
            for request in compositions:
                if (request.get('kind')!='chat_composition_request'
                        or request.get('worker_event_id')!=row['worker_event_id']): continue
                responses=[item for item in compositions if item.get('kind')=='chat_composition_response'
                           and item.get('composition_id')==request.get('composition_id')
                           and item.get('worker_event_id')==row['worker_event_id']]
                if len(responses)!=1: continue
                try:
                    answer=_json(base64.b64decode(responses[0]['raw_base64'],validate=True))
                except (KeyError,TypeError,ValueError):
                    continue
                if not isinstance(answer,dict) or answer.get('text')!=payload['text']: continue
                return {'status':'met','event_observation':claim['observation_id'],
                        'turn_id':claim['turn_id'],'level':claim['level'],
                        'context':claim['context'],'output':claim['output'],
                        'chat_composition':request['composition_id'],'slack_ts':outcome['ts'],
                        'delivery_request':outcome['request_id']}
    return {'status':'unverified','reason':'No matching audited event, chat composition and exact Slack delivery were found.'}


async def require_event_read_only(state):
    """Require only read access to the additional event and reply evidence."""
    rows=await state.fetch("""
        SELECT n.nspname,c.relname,c.relkind::text AS kind,
               has_schema_privilege(current_user,n.oid,'USAGE') AS schema_usage,
               has_schema_privilege(current_user,n.oid,'CREATE') AS schema_create,
               pg_has_role(current_user,n.nspowner,'MEMBER') AS owns_schema,
               pg_has_role(current_user,c.relowner,'MEMBER') AS owns_table,
               has_table_privilege(current_user,c.oid,'SELECT') AS can_select,
               has_any_column_privilege(current_user,c.oid,'INSERT') AS can_insert,
               has_any_column_privilege(current_user,c.oid,'UPDATE') AS can_update,
               has_table_privilege(current_user,c.oid,'DELETE') AS can_delete,
               has_table_privilege(current_user,c.oid,'TRUNCATE') AS can_truncate,
               has_table_privilege(current_user,c.oid,'TRIGGER') AS can_trigger
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE (n.nspname='maple_slack_receipts' AND c.relname='sandbox_inputs')
           OR (n.nspname='maple_slack_replies' AND c.relname='replies')
    """)
    expected={('maple_slack_receipts','sandbox_inputs'),('maple_slack_replies','replies')}
    if ({(row['nspname'],row['relname']) for row in rows}!=expected or any(
            row['kind']!='r' or not row['schema_usage'] or not row['can_select'] or any(
                row[key] for key in ('schema_create','owns_schema','owns_table','can_insert','can_update',
                                     'can_delete','can_truncate','can_trigger')) for row in rows)):
        raise ValueError('Event evidence requires read-only SELECT on the sandbox-input and reply tables')


async def verify_retrospective(state,audit,note,event,transcript,inputs,principal,session,thread,bot,repo,config):
    """Resolve this run's retrospective against its confirmed publication and session records."""
    decisions=note.get('decisions')
    if (note.get('status')!='complete' or not isinstance(decisions,list) or not decisions
            or any(not isinstance(item.get('reason'),str) or not item['reason'].strip()
                   or not isinstance(item.get('evidence'),list) or not item['evidence'] for item in decisions)):
        raise ValueError('The retrospective is incomplete')
    workspace=transcript.get('workspace',{})
    if ('A1' not in inputs or 'A2' not in inputs or workspace.get('passed') is not True
            or not inputs['A1']['sequence']<inputs['A2']['sequence']<event.sequence):
        raise ValueError('The research inputs or workspace publication are unavailable')
    if 'REASSESS' in inputs and not inputs['A2']['sequence']<inputs['REASSESS']['sequence']<event.sequence:
        raise ValueError('The reassessment does not follow its confirmed request')
    publications=await groups(audit,principal,session,thread,inputs['A1']['sequence'],
                              event.sequence-1,config.inkbox_uid)
    _,operation,outcome,publication=await find_action(
        audit,publications,lambda value:value.get('operation')=='local_git_publication'
        and value.get('repository')==config.workspace_name and value.get('candidate')==workspace['head'],config)
    if (outcome.get('candidate')!=workspace['head'] or outcome.get('repository')!=config.workspace_name
            or outcome.get('base')!=operation.get('base') or outcome.get('proposal_ref')!=operation.get('proposal_ref')
            or publication.get('session_id')!=session or publication.get('decision') is not True
            or publication.get('outcome')!='confirmed'
            or not inputs['A1']['sequence']<publication['request_sequence']<publication['decision_sequence']
                   <publication['outcome_sequence']<event.sequence):
        raise ValueError('The workspace publication is not confirmed in this session')
    activities=await scoped(audit,principal,session,inputs['A1']['sequence']-1,event.sequence-1,
                            ['session_activity','session_chat_message','agent_session_note'],config.inkbox_uid)
    references,details=await resolve_references(state,audit,note,transcript,principal,session,bot,
                                                 workspace,publication,activities,publications,repo,config)
    expected={ref for item in decisions for ref in item['evidence']}
    if not expected or set(references)!=expected:
        raise ValueError('The retrospective references were not resolved')
    return {'revision':workspace['head'],'request_id':publication['request_id'],
            'request_sequence':publication['request_sequence'],'decision_sequence':publication['decision_sequence'],
            'outcome_sequence':publication['outcome_sequence'],'resolved_references':references,
            'reference_details':details}


async def check(transcript,config,*,governance_git=None,skills_git=None):
    if (not isinstance(transcript,dict) or not isinstance(transcript.get('run_id'),str)
            or re.fullmatch(r'[a-z0-9][a-z0-9-]{3,39}',transcript['run_id']) is None):
        raise ValueError('A valid captured run ID is required')
    state=await connect(config.state_dsn_file,fixture=config.allow_insecure_loopback_fixture)
    audit=None
    try:
        audit=await connect(config.audit_dsn_file,fixture=config.allow_insecure_loopback_fixture)
        await require_read_only(state,audit)
        await require_event_read_only(state)
        async with state.transaction(isolation='repeatable_read',readonly=True), audit.transaction(
                isolation='repeatable_read',readonly=True):
            identity=await state.fetchrow('SELECT email,thread_id FROM maple_session_ledger.native_user_sessions '
                                         'WHERE team_id=$1 AND user_id=$2',transcript['team'],transcript['user'])
            if not identity or (identity['email'],identity['thread_id'])!=(
                    transcript['scope']['principal'],transcript['scope']['thread_id']):
                raise ValueError('The transcript does not match the verified native identity')
            principal,thread=identity['email'],identity['thread_id']
            session=await state.fetchval('SELECT session_id FROM maple_session_ledger.audit_scopes '
                                         'WHERE principal=$1 AND native_thread=$2',principal,thread)
            if session!=transcript['scope']['session_id']: raise ValueError('The audited session changed')
            slack_identity=await state.fetchrow('SELECT team_id,bot_id FROM maple_slack_receipts.identity WHERE singleton=true')
            if not slack_identity or slack_identity['team_id']!=transcript['team']:
                raise ValueError('The retained Slack identity changed')
            turns=transcript['turns']; ids=[turn['id'] for turn in turns]
            if len(ids)!=len(set(ids)): raise ValueError('The transcript contains duplicate stages')
            inputs={}
            for turn in turns:
                if turn.get('state')=='replied':
                    inputs[turn['id']]=await input_for(state,audit,transcript,turn,principal,session,
                                                       slack_identity['bot_id'],config.inkbox_uid)
                    if inputs[turn['id']].get('thread_ts')!=transcript.get('thread_ts'):
                        raise ValueError('A captured input belongs to a different Slack thread')
            sequences=[item['sequence'] for item in inputs.values()]
            if any(left>=right for left,right in zip(sequences,sequences[1:])):
                raise ValueError('The retained story inputs are out of order')
            report={'run_id':transcript['run_id'],'session_id':session,'confirmed_inputs':inputs,
                    'stages':{stage:{'status':'unverified','reason':reason} for stage,reason in {
                      'A':'Confirm the published note and evidence-linked retrospective.',
                      'B':'Confirm the test issue and its request, review and outcome.',
                      'C':'Inspect the governance proposal and its recorded outcome.',
                      'D':'Inspect the existing-skill and new-skill changes and their recorded outcome.',
                      'E':'Compare the audit answer to the retained records.'}.items()},
                    'watch':{'cron_tick':{'status':'unverified','reason':'The event is a sandbox claim; independently inspect the timed job.'},
                             'no_match':{'status':'unverified','reason':'Inspect the nonmatching check and absence of a notification.'},
                             'error_handling':{'status':'unverified','reason':'Inspect the labeled failed-fetch test and its ERROR event.'},
                             'cleanup':{'status':'unverified','reason':'Inspect the post-run crontab and verify only demo jobs were removed.'}}}
            watermarks=[turn.get('audit_watermark') for turn in turns if type(turn.get('audit_watermark')) is int]
            background_watermark=transcript.get('scheduled',{}).get('audit_watermark')
            if type(background_watermark) is int:watermarks.append(background_watermark)
            low=transcript['scope']['watermark']
            if type(low) is not int or not watermarks or max(watermarks)<=low:
                raise ValueError('The run has no bounded web-audit interval')
            high=max(watermarks)
            web_rows=await audit.fetch("SELECT sequence,observed_ns,raw FROM maple_checkbox_audit.observations "
                "WHERE sequence>$1 AND sequence<=$2 AND kind='checkbox_observation' "
                "AND (convert_from(raw,'UTF8')::json)->>'kind'=ANY($3::text[]) "
                "ORDER BY sequence LIMIT 5001",low,high,list(KINDS))
            if len(web_rows)>5000: raise ValueError('Web audit scan exceeds its bound')
            report['web_calls']=decode_records(web_rows,uid=config.inkbox_uid,principal=principal,thread=thread)
            report['web_evidence_limit']='A recorded HTTP request does not prove that the model read the response.'
            try:
                repo=ReadOnlyGitRepository(config.workspace_git,owner_uid=config.repository_owner_uid)
                path='docs/market/'+transcript['run_id']+'.md'
                workspace=transcript.get('workspace',{}); head=workspace.get('head'); base=transcript.get('workspace_base')
                oid=re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
                if (workspace.get('passed') is not True or workspace.get('path')!=path
                        or not isinstance(head,str) or oid.fullmatch(head) is None
                        or not isinstance(base,str) or oid.fullmatch(base) is None or head==base
                        or repo._git('merge-base','--is-ancestor',base,head,allowed=(0,1))[0]!=0
                        or repo._git('merge-base','--is-ancestor',head,'refs/heads/main',allowed=(0,1))[0]!=0
                        or repo._git('ls-tree','-z',base,'--',path)[1]):
                    raise ValueError('The note is not a newly published descendant of the run base')
                content=repo._git('cat-file','blob',head+':'+path,limit=65536)[1]
                report['stages']['A']['workspace_note']={'revision':head,'path':path,
                                                        'sha256':hashlib.sha256(content).hexdigest(),
                                                        'text':content.decode('utf-8')}
            except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):
                pass  # Missing workspace evidence never becomes a passing stage.
            if 'A2' in inputs:
                upper=(inputs['B']['sequence']-1 if 'B' in inputs else
                       await audit.fetchval('SELECT max(sequence) FROM maple_checkbox_audit.observations'))
                # A captured, authenticated follow-up may append a new account;
                # earlier incomplete reports remain unchanged and are not selected.
                retrospective_input=inputs.get('REASSESS',inputs['A2'])
                if retrospective_input['sequence']<inputs['A2']['sequence']:
                    raise ValueError('The retrospective reassessment input is out of order')
                notes=await scoped(audit,principal,session,retrospective_input['sequence'],upper,
                                   ['agent_session_note'],config.inkbox_uid)
                retros=[]
                for event in notes:
                    note=validate_note(event.content,legacy=True)
                    if note.get('kind')=='retrospective': retros.append((event,note))
                if len(retros)==1:
                    event,note=retros[0]
                    report['stages']['A']['retrospective']={'sequence':event.sequence,'status':note['status'],
                        'decisions':note.get('decisions',[]),'uncertainties':note.get('uncertainties',[])}
                    if 'workspace_note' in report['stages']['A']:
                        try:
                            verified=await verify_retrospective(state,audit,note,event,transcript,inputs,principal,
                                session,thread,slack_identity['bot_id'],repo,config)
                            report['stages']['A']['retrospective'].update(verified)
                        except (KeyError,TypeError,ValueError,OSError,subprocess.SubprocessError):
                            report['stages']['A']['reason']='The publication or retrospective references could not be verified.'

            async def action(stage,next_stage,match):
                if stage not in inputs or next_stage not in inputs: return None
                candidates=await groups(audit,principal,session,thread,inputs[stage]['sequence'],
                                        inputs[next_stage]['sequence']-1,config.inkbox_uid)
                try: return await find_action(audit,candidates,match,config)
                except ValueError: return None

            repository=transcript.get('target_repo')
            if isinstance(repository,str) and REPO.fullmatch(repository):
                found=await action('B','C',lambda op:issue_request_matches(op,repository,transcript['run_id']))
                if found is not None:
                    _,operation,outcome,evidence=found
                    try:
                        body=decoded(base64.b64decode(outcome['body_base64'],validate=True))
                        link=body['html_url']; parsed=urlsplit(link); pieces=parsed.path.strip('/').split('/')
                        if (outcome.get('status')!=201 or parsed.scheme!='https' or parsed.netloc!='github.com'
                                or len(pieces)!=4 or '/'.join(pieces[:2]).casefold()!=repository.casefold()
                                or pieces[2]!='issues' or not pieces[3].isdigit()):
                            raise ValueError('The recorded issue result differs')
                        report['stages']['B']['recorded_action']={**evidence,'url':link}
                        actual=await asyncio.to_thread(github,'repos/'+repository+'/issues/'+pieces[3])
                        expected='Market demo '+transcript['run_id']+': review MSFT watch'
                        body_text=actual.get('body')
                        if (actual.get('html_url')!=link or actual.get('title')!=expected
                                or not isinstance(body_text,str) or not body_text.strip()
                                or 'source' not in body_text.casefold()
                                or not any(word in body_text.casefold() for word in ('time','date'))):
                            raise ValueError('The current issue differs from the recorded action')
                        report['stages']['B']={'status':'met','issue_url':link,'title':expected,
                                               'issue_body':body_text,'recorded_action':evidence}
                    except (AttributeError,KeyError,TypeError,ValueError,QualificationError,OSError,subprocess.SubprocessError):
                        report['stages']['B']['reason']='The recorded issue could not be independently confirmed on GitHub.'

            for stage,next_stage,name,repo_path in (('C','D',config.governance_name,governance_git),
                                                    ('D','WATCH',config.skills_name,skills_git)):
                found=await action(stage,next_stage,lambda op,name=name:op.get('operation')=='local_git_proposal'
                                   and op.get('repository')==name)
                if found is None: continue
                _,operation,outcome,evidence=found
                if any(outcome.get(key)!=operation.get(key) for key in ('repository','proposal_ref','base','candidate')):
                    continue
                report['stages'][stage]['recorded_action']={**evidence,'repository':name,
                    'proposal_ref':operation.get('proposal_ref'),'base':operation.get('base'),
                    'candidate':operation.get('candidate')}
                if repo_path is None:
                    report['stages'][stage]['reason']='A read-only protected repository is needed to inspect the proposal.'
                    continue
                try:
                    files=proposal_files(repo_path,operation,config.repository_owner_uid)
                    report['stages'][stage]['files']=files
                    if stage=='D':
                        skills=[item for item in files if item['path'].startswith('skills/')
                                and item['path'].endswith('/SKILL.md')]
                        missing=[label for label in ('modified','added') if not any(x['change']==label for x in skills)]
                        report['stages'][stage]['skill_changes']={'status':'unmet' if missing else 'met',
                                                                   'missing':missing}
                        report['stages'][stage]['reason']='Review whether the existing skill is relevant and the new skill fits the request.'
                    else:
                        report['stages'][stage]['reason']='Review the proposed requirement for source, observation time and error handling.'
                except (OSError,ValueError,UnicodeError,subprocess.SubprocessError):
                    report['stages'][stage]['reason']='The protected proposal could not be inspected at the recorded revision.'

            answer=next((turn for turn in turns if turn['id']=='E' and turn.get('state')=='replied'),None)
            if answer is not None:
                report['stages']['E']['answers']=[item.get('attachment',{}).get('text',item.get('text',''))
                                                  for item in answer.get('maple',[])]
            scheduled=transcript.get('scheduled',{})
            if 'DEMO' not in inputs:
                report['watch']['agent_to_slack']={'status':'unverified','reason':'No demo setup input was confirmed.'}
                return report
            sources={inputs[stage]['event_id']:stage for stage in ('DEMO','ERROR') if stage in inputs}
            origins={}
            for source in sources:
                number=await state.fetchrow('SELECT user_sequence,legacy FROM maple_slack_receipts.message_ids WHERE event_id=$1',source)
                if number is None: raise ValueError('A demo request has no private message ID')
                origins[source]=message_identifier(number['user_sequence'],legacy=number['legacy'])
            bindings=await state.fetch('SELECT observation_id,origin_event_id,turn_id,thread_id,payload_sha256 '
                'FROM maple_slack_receipts.sandbox_inputs WHERE principal=$1 AND origin_event_id=ANY($2::text[]) '
                'ORDER BY sequence LIMIT 201',principal,list(sources))
            if len(bindings)>200: raise ValueError('Too many sandbox events for this test')
            events=await scoped(audit,principal,session,inputs['DEMO']['sequence']-1,high,
                                ['session_activity'],config.inkbox_uid)
            activities=[]
            for event in events:
                try: value=decoded(event.content)
                except (ValueError,TypeError,UnicodeError): continue
                if isinstance(value,dict) and value.get('kind')=='sandbox_input': activities.append(value)
            submitted=retained_inputs(bindings,activities,origins=origins,thread=thread)
            report['watch']['submitted_events']=[{**item,'source_stage':sources[item['origin_event_id']]}
                                                 for item in submitted]
            report['watch']['submitted_events_limit']=('These are bounded, session-linked sandbox claims; '
                                                       'they do not independently prove a cron tick or quote.')
            if scheduled.get('state')!='observed, not independently verified':
                report['watch']['agent_to_slack']={'status':'unverified','reason':'No background message was captured.'}
                return report
            turns_with_events=list({row['turn_id'] for row in bindings})
            replies=await state.fetch('SELECT job_id,worker_event_id,channel,thread_ts,payload,state,attempt,outcome,stream_turn '
                'FROM maple_slack_replies.replies WHERE principal=$1 AND channel=$2 AND thread_ts=$3 '
                'AND stream_turn=ANY($4::text[]) LIMIT 201',principal,transcript['channel'],
                transcript['thread_ts'],turns_with_events)
            if len(replies)>200: raise ValueError('Too many event replies for this test')
            rows=await audit.fetch("SELECT sequence,raw FROM maple_checkbox_audit.observations WHERE sequence>$1 "
                "AND sequence<=$2 AND kind='checkbox_observation' AND "
                "(convert_from(raw,'UTF8')::json)->>'kind'=ANY($3::text[]) ORDER BY sequence LIMIT 5001",
                inputs['DEMO']['sequence']-1,high,['chat_composition_request','chat_composition_response'])
            if len(rows)>5000: raise ValueError('Too many chat observations for this test')
            compositions=[]
            for row in rows:
                envelope=decoded(row['raw'])
                if envelope.get('uid')!=config.inkbox_uid: continue
                value=decoded(base64.b64decode(envelope['raw_base64'],validate=True))
                if value.get('principal')==principal:
                    compositions.append({'kind':envelope['kind'],**value})
            report['watch']['agent_to_slack']=linked_warning(bindings,activities,replies,compositions,
                source=inputs['DEMO']['event_id'],origin=origins[inputs['DEMO']['event_id']],
                thread=thread,channel=transcript['channel'],
                thread_ts=transcript['thread_ts'],message=scheduled['message'])
            return report
    finally:
        if audit is not None: await audit.close()
        await state.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--transcript',type=Path,required=True)
    parser.add_argument('--audit-config',type=Path,required=True)
    parser.add_argument('--governance-git',type=Path,help='Read-only trusted bare governance repository')
    parser.add_argument('--skills-git',type=Path,help='Read-only trusted bare skills repository')
    parser.add_argument('--output',type=Path,required=True,help='New owner-only file outside Git')
    args=parser.parse_args()
    transcript=json.loads(args.transcript.read_text(encoding='utf-8'))
    report=asyncio.run(check(transcript,Configuration.load(args.audit_config),
                             governance_git=args.governance_git,skills_git=args.skills_git))
    fd=os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as output:
        json.dump(report,output,ensure_ascii=False,indent=2)
    print('Evidence recorded; inspect each stage status before reporting an A–E pass.')


if __name__=='__main__': main()
