"""Check an approved requirements revision with isolated synthetic effects.

Uses the shared GitHub requirements service, CheckBox service, isolated Codex
reviewer and PostgreSQL audit. It does not exercise live Slack, a real effect,
or the deployed role and mount boundaries. Use a disposable PostgreSQL setup.
"""

import argparse
import asyncio
import base64
from contextlib import AsyncExitStack
from dataclasses import replace
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
import uuid

import asyncpg
from aiohttp import ClientSession

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_postgres import CheckBoxPostgresAudit
from maple.checkbox_service import serve
from maple.checkbox_transport import CheckBoxClient, CheckBoxTransportError, _payload
from maple.github_rules_gateway import GitHubRulesClient
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentRelay
from maple.governance_agent_reviewer import REVIEW_FAILURE_CODES
from maple.governance_docker_factory import DockerGovernanceFactory, _DOCKER, _ENV
from maple.governance_requirements_evidence import DelegatedBootstrap, DELEGATED_REVIEW
from maple.governance_requirements_reference import RequirementsReference
from maple.mediation import Mediator, ReviewMaterial
from maple.native_user_sessions import PostgresNativeUserSessions
from maple.postgres_bootstrap import names
from maple.private_storage import private_directory
from maple.request_binding import BoundRequest, FileIdentity
from maple.session_audit_history import _READER_CHECK, _event
from maple.session_ledger_postgres import PostgresSessionLedger
from maple.shared_rules_service import SharedRulesService
from maple.trusted_secret import read_secret
from maple.worker_transport import _json
from scripts.qualify_local_governance_model import read_fixture_token


REQUEST = b'{"operation":"create","resource":"synthetic-canary","content":"fixture"}'
RESULT = b'{"status":"synthetic-effect-confirmed"}'
PRINCIPAL = 'fixture@example.org'
NATIVE_SESSION = '00000000-0000-4000-8000-000000000001'
SECOND_PRINCIPAL = 'other@example.org'
SECOND_SESSION = '00000000-0000-4000-8000-000000000002'
FIXTURES = ((PRINCIPAL,'U1',NATIVE_SESSION), (SECOND_PRINCIPAL,'U2',SECOND_SESSION))


class SyntheticEffect:
    def __init__(self, principal=PRINCIPAL):
        self.principal,self.calls = principal,0

    async def execute(self, material):
        if material.bound.principal != self.principal or material.bound.request != REQUEST:
            raise ValueError('Synthetic effect did not match the reviewed request')
        self.calls += 1
        return RESULT


async def seed_session_context(secret, audit):
    """Create two synthetic session histories using the real ledger and audit."""
    native=await PostgresNativeUserSessions.open(secret,allow_insecure_loopback_fixture=True)
    ledgers=[]; contexts={}
    try:
        for principal,user,thread in FIXTURES:
            await native.bind(email=principal,team_id='T1',user_id=user,thread_id=thread)
            ledger=await PostgresSessionLedger.open(secret,audit,principal=principal,native_sessions=native,
                                                   team_id='T1',allow_insecure_loopback_fixture=True)
            ledgers.append(ledger)
            chats=[f'Synthetic {principal} message {index}'.encode() for index in range(2)]
            await ledger.record_user_message('fixture-message-0',chats[0].decode())
            notes=[]
            for index in range(6):
                note=json.dumps({'kind':'decision_note','action':'inspect synthetic request',
                    'reason':f'Synthetic {principal} note {index}','evidence':[]},
                    ensure_ascii=True,separators=(',',':')).encode()
                await ledger.record_note(thread,f'{index:032x}',note,'fixture-note-review')
                notes.append(note)
            await ledger.record_user_message('fixture-message-1',chats[1].decode())
            contexts[principal]={'thread':thread,'notes':notes[-5:],'chat':chats}
        return native,ledgers,contexts
    except BaseException:
        for ledger in reversed(ledgers): await ledger.close()
        await native.close()
        raise


def records(rows):
    """Decode local synthetic observations, retaining their audit sequence."""
    result = []
    for row in rows:
        kind, raw = row['kind'], bytes(row['raw'])
        if kind == 'checkbox_observation':
            envelope = _json(raw)
            if (not isinstance(envelope, dict) or set(envelope) != {'id','uid','kind','raw_base64'}
                    or type(envelope['uid']) is not int or envelope['uid'] != os.getuid()):
                raise ValueError('Unexpected audit producer')
            kind = envelope['kind']
            raw = base64.b64decode(envelope['raw_base64'], validate=True)
        try:
            value = _json(raw)
        except (ValueError, UnicodeError):
            continue
        if isinstance(value, dict):
            result.append((row['sequence'], kind, value))
    return result


def one(events, kind, request_id):
    matches = [(sequence, value) for sequence, name, value in events
               if name == kind and value.get('request_id') == request_id]
    if len(matches) != 1:
        raise ValueError('Synthetic audit evidence is missing or ambiguous')
    return matches[0]


def verify_session_context(events, request_id, principal, session, notes, chats, original_digest):
    """Reconstruct a synthetic review's exact audited context and scope."""
    sequence,binding=one(events,'checkbox_session_context_bound',request_id)
    if (binding.get('principal')!=principal or binding.get('session_id')!=session
            or binding.get('original_digest')!=original_digest
            or not isinstance(binding.get('capture_id'),str)
            or not re.fullmatch(r'[0-9a-f]{64}',str(binding.get('review_digest','')))):
        raise ValueError('Synthetic session binding differs')
    capture=binding['capture_id']; raw=bytearray(); sequences=[]
    chunks=sorted((seq,value) for seq,kind,value in events if kind=='checkbox_session_context_chunk'
                  and value.get('request_id')==request_id and value.get('capture_id')==capture)
    for seq,value in chunks:
        if (seq>=sequence or value.get('principal')!=principal or value.get('session_id')!=session
                or value.get('watermark')!=binding.get('watermark')
                or value.get('context_sha256')!=binding.get('context_sha256')
                or value.get('total_bytes')!=binding.get('context_bytes') or value.get('offset')!=len(raw)):
            raise ValueError('Synthetic session context chunks differ')
        part=base64.b64decode(value['data_base64'],validate=True)
        if not part: raise ValueError('Synthetic session context chunk is empty')
        raw.extend(part); sequences.append(seq)
    if (not chunks or len(raw)!=binding.get('context_bytes')
            or hashlib.sha256(raw).hexdigest()!=binding.get('context_sha256')):
        raise ValueError('Synthetic session context is incomplete')
    context=json.loads(raw)
    if (not isinstance(context,dict) or context.get('principal')!=principal or context.get('session_id')!=session
            or context.get('watermark')!=binding.get('watermark')):
        raise ValueError('Synthetic context scope differs')
    for name,expected in (('notes',notes),('chat',chats)):
        entries=context.get(name)
        if not isinstance(entries,list) or len(entries)!=len(expected):
            raise ValueError('Synthetic context entries differ')
        for entry,content in zip(entries,expected):
            if (not isinstance(entry,dict) or entry.get('bytes')!=len(content)
                    or entry.get('sha256')!=hashlib.sha256(content).hexdigest()
                    or base64.b64decode(entry.get('content_base64',''),validate=True)!=content):
                raise ValueError('Synthetic context content differs')
    return context,sequence,set(sequences)


def verify_session_sources(events, context, principal, session, notes, chats):
    """Check each included synthetic note and chat against authoritative rows."""
    rows={seq:(kind,value) for seq,kind,value in events}
    if len(rows)!=len(events): raise ValueError('Synthetic audit sequences are ambiguous')
    sequences=set()
    for key,category,expected in (('notes','note',notes),('chat','chat',chats)):
        entries=context.get(key)
        if not isinstance(entries,list) or len(entries)!=len(expected):
            raise ValueError('Synthetic source references differ')
        for entry,content in zip(entries,expected):
            sequence=entry.get('sequence') if isinstance(entry,dict) else None
            if type(sequence) is not int or sequence<=0 or sequence in sequences or sequence not in rows:
                raise ValueError('Synthetic source sequence is unavailable')
            kind,value=rows[sequence]
            raw=json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
            event=_event(sequence,kind,raw,principal=principal,session_id=session)
            if (event is None or event.category!=category or event.content!=content
                    or event.event_id!=entry.get('event_id') or event.sha256!=entry.get('sha256')):
                raise ValueError('Synthetic source content differs')
            sequences.add(sequence)
    return sequences


def verify_model_context(events, request_id, principal, session, notes, chats):
    """Confirm synthetic session text reached one captured model input."""
    _,review=one(events,'governance_review_request',request_id)
    prompt=base64.b64decode(review['prompt_base64'],validate=True).decode('utf-8')
    evidence=json.loads(prompt.split('Evidence JSON:\n',1)[1])
    context=evidence.get('session_context')
    if not isinstance(context,dict) or (context.get('principal'),context.get('session_id'))!=(principal,session):
        raise ValueError('Synthetic model context scope differs')
    for name,expected in (('notes',notes),('chat',chats)):
        entries=context.get(name)
        if not isinstance(entries,list) or [entry.get('content_text') for entry in entries]!=[
                item.decode('utf-8') for item in expected]:
            raise ValueError('Synthetic model context text differs')
    def strings(value):
        if isinstance(value,str): yield value
        elif isinstance(value,list):
            for item in value: yield from strings(item)
        elif isinstance(value,dict):
            for item in value.values(): yield from strings(item)
    for sequence,kind,value in events:
        if kind!='governance_agent_model_request' or value.get('content')!='raw': continue
        body=json.loads(base64.b64decode(value['request_base64'],validate=True))
        if any(prompt in text for text in strings(body.get('input',[]))): return sequence
    raise ValueError('Synthetic context did not reach a model input')


def verify_prepared_decision(events, request_id, principal, session, binding, revision, identity, response):
    """Verify the scoped prepared decision and its retained response bytes."""
    matches=[]
    for sequence,kind,value in events:
        if kind!='session_activity' or value.get('principal')!=principal or value.get('session_id')!=session:
            continue
        try: detail=json.loads(base64.b64decode(value['raw_base64'],validate=True))
        except (KeyError,ValueError,TypeError): continue
        if detail.get('type')=='checkbox_prepared_decision' and detail.get('request_id')==request_id:
            matches.append((sequence,value,detail))
    if len(matches)!=1: raise ValueError('Synthetic prepared decision is unavailable or ambiguous')
    sequence,event,detail=matches[0]
    if (event.get('source')!='trusted_observer' or event.get('category')!='governance'
            or detail.get('reviewer_mode')!='governance_agent' or detail.get('delivery')!='unconfirmed'
            or detail.get('review_digest')!=binding['review_digest']
            or detail.get('context_sha256')!=binding['context_sha256']
            or detail.get('context_watermark')!=binding['watermark']
            or detail.get('rules_revision')!=revision or detail.get('requirements_identity')!=identity
            or detail.get('decision') is not True or detail.get('mutating') is not True
            or detail.get('response_bytes')!=len(response)
            or detail.get('response_sha256')!=hashlib.sha256(response).hexdigest()):
        raise ValueError('Synthetic prepared decision differs')
    response_sequence=detail.get('response_sequence')
    matches=[value for seq,kind,value in events if seq==response_sequence and kind=='checkbox_server_response']
    if (type(response_sequence) is not int or len(matches)!=1 or response_sequence>=sequence
            or base64.b64decode(matches[0]['raw_base64'],validate=True)!=response):
        raise ValueError('Synthetic prepared response is unavailable')
    return sequence,response_sequence


def rejected_mismatch(events, request_id, payload):
    """Verify the synthetic mismatched request reached CheckBox and was refused."""
    request_seq, request = one(events, 'checkbox_transport_request', request_id)
    response_seq, response = one(events, 'checkbox_transport_response', request_id)
    failure_seq, failure = one(events, 'checkbox_transport_failure', request_id)
    server_requests = [(seq, value) for seq, kind, value in events
                       if kind == 'checkbox_server_request'
                       and base64.b64decode(value['raw_base64'], validate=True) == payload]
    if len(server_requests) != 1:
        raise ValueError('The mismatched request was not received by CheckBox')
    server_seq = server_requests[0][0]
    errors = [seq for seq, kind, value in events if kind == 'checkbox_server_failure'
              and value.get('type') == 'ValueError' and server_seq < seq < response_seq]
    if (request.get('sha256') != hashlib.sha256(payload).hexdigest()
            or request.get('bytes') != len(payload)
            or base64.b64decode(response['raw_base64'], validate=True) != b'\x00'
            or failure.get('type') != 'CheckBoxTransportError'
            or len(errors) != 1 or not request_seq < server_seq < errors[0] < response_seq < failure_seq
            or any(kind == 'governance_review_request' and value.get('request_id') == request_id
                   for _, kind, value in events)):
        raise ValueError('The mismatched request did not produce a confirmed refusal')
    return {request_seq, server_seq, errors[0], response_seq, failure_seq}


def rejected_history(events, principal, thread, query):
    """Require the mismatched history request to reach CheckBox and be refused."""
    matches=[]
    for sequence,kind,value in events:
        if kind!='checkbox_history_request': continue
        payload=base64.b64decode(value['raw_base64'],validate=True)
        request=_json(payload)
        if (request.get('operation')=='session_history' and request.get('principal')==principal
                and request.get('native_thread')==thread and request.get('query')==query
                and request.get('request_id')==value.get('request_id')):
            matches.append((sequence,value['request_id'],payload))
    if len(matches)!=1: raise ValueError('Mismatched history request is missing or ambiguous')
    request_seq,request_id,payload=matches[0]
    server=[seq for seq,kind,value in events if kind=='checkbox_server_request'
            and base64.b64decode(value['raw_base64'],validate=True)==payload]
    response_seq,response=one(events,'checkbox_history_response',request_id)
    if len(server)!=1: raise ValueError('Mismatched history request did not reach CheckBox')
    server_seq=server[0]
    errors=[seq for seq,kind,value in events if kind=='checkbox_server_failure'
            and value.get('type')=='ValueError' and server_seq<seq<response_seq]
    if (base64.b64decode(response['raw_base64'],validate=True)!=b'\x00'
            or len(errors)!=1 or not request_seq<server_seq<errors[0]<response_seq
            or any(kind in ('checkbox_server_request','checkbox_server_history_response')
                   and server_seq<seq<response_seq for seq,kind,_ in events)):
        raise ValueError('Mismatched history did not produce a confirmed refusal')
    return {request_seq,server_seq,errors[0],response_seq}


def validate_fixture(name, connections):
    """Only accept bootstrap's dedicated loopback fixture roles and databases."""
    layout = names(name); ports = set()
    for secret, role, database in connections:
        parsed = urlsplit(read_secret(secret))
        if (parsed.scheme not in ('postgres','postgresql') or parsed.hostname != '127.0.0.1'
                or parsed.username != layout['roles'][role] or parsed.path != '/'+layout['databases'][database]
                or parsed.query != 'sslmode=disable' or parsed.port is None):
            raise ValueError('A separately bootstrapped loopback fixture is required')
        ports.add(parsed.port)
    if len(ports) != 1:
        raise ValueError('Fixture roles must share one PostgreSQL instance')


def docker_output(*args):
    """Use the same local daemon and sanitized environment as the review factory."""
    return subprocess.check_output([*_DOCKER, *args], env=_ENV, text=True, timeout=20).strip()


def require_unused_image(image):
    """Do not share a runtime image with a live or retained container."""
    if not isinstance(image, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', image) is None:
        raise ValueError('A dedicated image digest is required')
    current = docker_output('image','inspect',image,'--format','{{.Id}}')
    containers = docker_output('ps','-a','--filter','ancestor='+image,'--quiet')
    if current != image or containers:
        raise ValueError('A dedicated unused image is required')


def cleanup_fixture(root, image):
    if docker_output('ps','-a','--filter','ancestor='+image,'--quiet'):
        raise RuntimeError('Candidate image still has containers')
    shutil.rmtree(root)


async def require_read_only(reader):
    role = await reader.fetchrow(_READER_CHECK)
    extra = await reader.fetchrow('''
        SELECT has_any_column_privilege(current_user,c.oid,'INSERT') AS insert_column,
               pg_has_role(current_user,n.nspowner,'MEMBER') AS owns_schema,
               pg_has_role(current_user,d.datdba,'MEMBER') AS owns_database,
               has_database_privilege(current_user,d.oid,'CREATE') AS database_create,
               r.rolcreaterole,r.rolcreatedb,r.rolreplication
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_catalog.pg_roles r ON r.rolname=current_user
        JOIN pg_catalog.pg_database d ON d.datname=current_database()
        WHERE n.nspname='maple_checkbox_audit' AND c.relname='observations' AND c.relkind='r'
    ''')
    if (role is None or not role['schema_usage'] or not role['can_select']
            or any(role[key] for key in ('schema_create','can_insert','can_update','can_update_column',
                'can_delete','can_truncate','can_trigger','owns_table','superuser','bypass_rls'))
            or extra is None or any(extra[key] for key in ('insert_column','owns_schema','owns_database',
                'database_create','rolcreaterole','rolcreatedb','rolreplication'))):
        raise ValueError('A read-only audit role is required')


async def failure_diagnostics(reader):
    """Return bounded structural failure details, never raw model or tool text."""
    rows = await reader.fetch("SELECT sequence,kind,raw FROM maple_checkbox_audit.observations "
                              "WHERE kind IN ('checkbox_observation','governance_agent_model_failure',"
                              "'checkbox_failure','mediation_denial') ORDER BY sequence")
    result = []
    for sequence, kind, value in records(rows):
        if kind == 'governance_review_failure' and value.get('reason_code') in REVIEW_FAILURE_CODES:
            result.append({'sequence':sequence,'kind':kind,'reason_code':value['reason_code']})
        elif kind == 'governance_review_event' and value.get('tool_status') in ('failed','declined'):
            item = {'sequence':sequence,'kind':kind,'tool_status':value['tool_status']}
            if type(value.get('exit_code')) is int: item['exit_code'] = value['exit_code']
            result.append(item)
        elif kind in ('governance_agent_model_failure','checkbox_failure'):
            error_type = value.get('type')
            if isinstance(error_type,str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,79}',error_type):
                result.append({'sequence':sequence,'kind':kind,'type':error_type})
    return result[-10:]


async def qualify(args, root, progress):
    os.environ['SSL_CERT_FILE'] = str(args.ca_file)
    github_token = read_fixture_token(args.github_token_file, args.github_token_owner)
    model_token = read_fixture_token(args.model_token_file, args.model_token_owner)
    writer = await CheckBoxPostgresAudit.open(args.audit_writer_secret, allow_insecure_loopback_fixture=True)
    audit = AuditLatch(writer)
    servers = []
    service = native = None
    stack=AsyncExitStack()
    ledgers=[]
    stop, ready = asyncio.Event(), asyncio.Event()
    reader = None
    started = time.monotonic()
    try:
        servers.append(await CheckBoxAuditServer(audit, peer_uid=os.getuid()).listen(root/'audit.sock'))
        session_audit=AuditLatch(CheckBoxAuditClient(root/'audit.sock',peer_uid=os.getuid()))
        native,ledgers,contexts=await seed_session_context(args.inkbox_secret,session_audit)
        rules_dir=root/'rules'; rules_dir.mkdir(mode=0o750); rules_dir.chmod(0o750)
        webhook_secret=os.urandom(32)
        shared_rules=SharedRulesService(audit,owner=args.owner,repository=args.repository,
            repository_id=args.repository_id,branch=args.branch,token=github_token,webhook_secret=webhook_secret,
            peer_uid=os.getuid(),socket_directory=rules_dir,socket_gid=os.getgid(),
            cache_directory=root/'cache',webhook_port=0,allow_loopback_fixture=True)
        _,_,(webhook,_)=await stack.enter_async_context(shared_rules.listen())
        model_dir = root/'model'; model_dir.mkdir(); os.chown(model_dir, -1, 10012); model_dir.chmod(0o750)
        capture = 'raw-v1' if args.capture_synthetic_trace else 'metadata-v1'
        model = GovernanceAgentModel(audit, model=args.model, endpoint=args.endpoint, token=model_token,
                                     model_audit_capture=capture)
        relay = GovernanceAgentRelay(model, audit, agent_uid=10002, sandbox_uid=10000)
        model_path = model_dir/'model.sock'
        servers.append(await relay.listen(model_path))
        os.chown(model_path, -1, 10012); os.chmod(model_path, 0o660)
        pin = DelegatedBootstrap(args.repository_id, args.branch, args.bootstrap_pull,
                                 args.bootstrap_head, args.bootstrap_tree, args.bootstrap_reviewer)

        def factory(review_audit):
            return DockerGovernanceFactory(review_audit, state_directory=root/'agent', image=args.image,
                binary_package=args.binary_package, model_socket=model_path, model=args.model,
                agent_uid=10002, agent_gid=10011, model_gid=10012, checkbox_gid=10011,
                inkbox_uid=os.getuid(), sandbox_uid=10000, sandbox_gid=10010, allow_same_uid_fixture=True,
                review_audit_capture=capture)

        service = asyncio.create_task(serve(state_directory=root/'checkbox', review_socket=root/'check.sock',
            audit_socket=root/'audit.sock', repository_id=args.repository_id, branch=args.branch,
            human_reviewers=frozenset({args.bootstrap_reviewer}), inkbox_uid=os.getuid(), stop=stop, ready=ready,
            github_rules_socket=rules_dir/'rules.sock', requirements_git_socket=rules_dir/'git.sock',
            requirements_repository=shared_rules.repository_path, governance_factory_builder=factory, delegated_bootstrap=pin,
            audit_outbox_postgres_secret_file=args.review_outbox_secret, allow_insecure_loopback_fixture=True,
            session_scope_secret_file=args.scope_reader_secret, session_history_secret_file=args.audit_reader_secret,
            session_scope_team_id='T1',
            rules_refresh_interval=600, rules_notification_interval=2, review_audit_capture=capture))
        waiting = asyncio.create_task(ready.wait())
        try:
            async with asyncio.timeout(120):
                done, _ = await asyncio.wait((service, waiting), return_when=asyncio.FIRST_COMPLETED)
                if service in done:
                    await service
                    raise RuntimeError('CheckBox stopped before it was ready')
        finally:
            waiting.cancel(); await asyncio.gather(waiting, return_exceptions=True)
        client = CheckBoxClient(root/'check.sock', audit, peer_uid=os.getuid())
        reference = await client.load_current()
        if (not isinstance(reference, RequirementsReference) or reference.revision != args.revision
                or reference.approval.tree != args.bootstrap_tree
                or reference.approval.review_provenance != DELEGATED_REVIEW):
            raise ValueError('The selected bootstrap revision differs from the pin')
        progress['stage']='webhook'
        gateway=GitHubRulesClient(rules_dir/'rules.sock',peer_uid=os.getuid())
        generation=await gateway.generation()
        raw=json.dumps({'repository':{'id':args.repository_id},'ref':'refs/heads/'+args.branch}).encode()
        signature='sha256='+hmac.new(webhook_secret,raw,hashlib.sha256).hexdigest()
        port=webhook.sockets[0].getsockname()[1]
        async with ClientSession() as http:
            async with http.post(f'http://127.0.0.1:{port}/github/rules',data=raw,
                    headers={'X-GitHub-Event':'push','X-Hub-Signature-256':signature}) as response:
                if response.status!=202: raise ValueError('Signed fixture webhook was refused')
        if await gateway.generation()!=generation+1:
            raise ValueError('The signed fixture webhook did not wake the shared gateway')
        async with asyncio.timeout(120):
            while True:
                try: refreshed=await client.load_current()
                except CheckBoxTransportError:
                    await asyncio.sleep(.2)
                    continue
                if refreshed!=reference: raise ValueError('The refreshed approved revision changed')
                break
        progress['stage'] = 'audit_reader'
        reader = await asyncpg.connect(read_secret(args.audit_reader_secret), timeout=10, command_timeout=20)
        await require_read_only(reader)
        progress['stage'] = 'review'
        print('CheckBox selected the verified bootstrap revision.', flush=True)

        effects=[]; results=[]
        try:
            for principal,_,thread in FIXTURES:
                effect=SyntheticEffect(principal); effects.append(effect)
                result=await Mediator(audit,client,client,effect,native_session_id=thread).handle(
                    principal=principal,request=REQUEST)
                if not result.decision or result.output!=RESULT or effect.calls!=1:
                    raise RuntimeError('The approved synthetic effect was not confirmed')
                results.append(result)
        except Exception:
            try: progress['diagnostics'] = await failure_diagnostics(reader)
            except Exception: progress['diagnostics_unavailable'] = True
            raise

        progress['stage'] = 'audit'
        rows = await reader.fetch('SELECT sequence,kind,raw FROM maple_checkbox_audit.observations '
                                  'WHERE kind=ANY($1::text[]) ORDER BY sequence',
                                  ['agent_request','checkbox_request','checkbox_decision','effect_result',
                                   'checkbox_observation','governance_agent_model_request'])
        events = records(rows)
        selected=set(); summaries=[]
        for (principal,_,thread),result in zip(FIXTURES,results):
            request_seq,request=one(events,'agent_request',result.request_id)
            policy_seq,policy=one(events,'checkbox_request',result.request_id)
            review_request_seq,review_request=one(events,'governance_review_request',result.request_id)
            review_seq,review=one(events,'governance_review_decision',result.request_id)
            decision_seq,decision=one(events,'checkbox_decision',result.request_id)
            outcome_seq,outcome=one(events,'effect_result',result.request_id)
            expected_digest=BoundRequest(REQUEST,b'',principal,reference.revision,(),reference.digest()).digest()
            expected=contexts[principal]
            context,context_seq,chunks=verify_session_context(events,result.request_id,principal,thread,
                                                               expected['notes'],expected['chat'],expected_digest)
            source_sequences=verify_session_sources(events,context,principal,thread,expected['notes'],expected['chat'])
            _,binding=one(events,'checkbox_session_context_bound',result.request_id)
            context_file=FileIdentity('/governance/session-context.json',binding['context_sha256'],binding['context_bytes'])
            review_digest=BoundRequest(REQUEST,b'',principal,reference.revision,(context_file,),reference.digest()).digest()
            if (base64.b64decode(request['request_base64'],validate=True)!=REQUEST
                    or request.get('principal')!=principal or request.get('native_session_id')!=thread
                    or policy.get('rules_revision')!=args.revision
                    or policy.get('requirements_reference')!=reference.value()
                    or policy.get('requirements_identity')!=reference.digest()
                    or policy.get('digest')!=expected_digest or decision.get('digest')!=expected_digest
                    or binding.get('review_digest')!=review_digest or review_request.get('digest')!=review_digest
                    or review_request.get('requirements')!=reference.value()
                    or decision.get('decision') is not True or decision.get('mutating') is not True
                    or decision.get('rules_revision')!=args.revision
                    or decision.get('requirements_identity')!=reference.digest()
                    or decision.get('native_session_id')!=thread
                    or review.get('requirements_identity')!=reference.digest() or review.get('digest')!=review_digest
                    or review.get('request_delivery_confirmed') is not True
                    or review.get('requirements_delivery_confirmed') is not True
                    or json.loads(base64.b64decode(review['raw_base64'],validate=True))!={
                        'decision':True,'explaination':decision['explaination'],'mutating':True}
                    or base64.b64decode(outcome['raw_base64'],validate=True)!=RESULT
                    or outcome.get('native_session_id')!=thread
                    or not request_seq<policy_seq<context_seq<review_request_seq<review_seq<decision_seq<outcome_seq):
                raise ValueError('Synthetic session, decision and outcome were not independently linked')
            response=base64.b64decode(review['raw_base64'],validate=True)
            prepared_seq,response_seq=verify_prepared_decision(events,result.request_id,principal,thread,binding,
                                                                args.revision,reference.digest(),response)
            if not review_seq<response_seq<prepared_seq<decision_seq:
                raise ValueError('Synthetic prepared decision order differs')
            model_sequence=None
            if args.capture_synthetic_trace:
                model_sequence=verify_model_context(events,result.request_id,principal,thread,
                                                    expected['notes'],expected['chat'])
                if not review_request_seq<model_sequence<review_seq:
                    raise ValueError('Synthetic model context was not observed during this review')
                selected.add(model_sequence)
            selected.update({request_seq,policy_seq,context_seq,review_request_seq,review_seq,response_seq,
                             prepared_seq,decision_seq,outcome_seq})
            selected.update(chunks); selected.update(source_sequences)
            summaries.append({'principal':principal,'native_session_id':thread,'request_id':result.request_id,
                'request_sequence':request_seq,'context_sequence':context_seq,'review_sequence':review_seq,
                'decision_sequence':decision_seq,'outcome_sequence':outcome_seq,
                'notes':len(expected['notes']),'chat_messages':len(expected['chat']),
                'model_context_visible':model_sequence is not None})
        starts = [(sequence, value) for sequence, kind, value in events if kind == 'checkbox_service_start']
        if (len(starts) != 1 or starts[0][0] >= summaries[0]['request_sequence']
                or starts[0][1].get('reviewer_mode') != 'governance_agent'):
            raise ValueError('The requirements-aware service was not confirmed')

        progress['stage']='session_isolation'
        query={'operation':'query','categories':['note','chat'],'before':None,'limit':20}
        for principal,_,thread in FIXTURES:
            history=await client.history(principal=principal,native_thread=thread,query=query)
            contents=[base64.b64decode(item['content_base64'],validate=True)
                      for item in history['result']['records']]
            if (history['session_id']!=thread or not all(item in contents for item in contexts[principal]['chat'])
                    or not all(item in contents for item in contexts[principal]['notes'])):
                raise ValueError('Scoped synthetic history is incomplete')
            other=SECOND_PRINCIPAL if principal==PRINCIPAL else PRINCIPAL
            if any(item in contents for item in contexts[other]['chat']+contexts[other]['notes']):
                raise ValueError('Synthetic history crossed principals')
        try:
            await client.history(principal=PRINCIPAL,native_thread=SECOND_SESSION,query=query)
        except CheckBoxTransportError:
            pass
        else:
            raise ValueError('A different user\'s session was accepted')

        progress['stage'] = 'mismatched_revision'
        bad_reference = replace(reference, approval=replace(reference.approval, revision='0'*40))
        bad_bound = BoundRequest(REQUEST, b'', PRINCIPAL, bad_reference.revision, (), bad_reference.digest())
        bad_material = ReviewMaterial(str(uuid.uuid4()), bad_bound, bad_reference, ())
        before = await reader.fetchval("SELECT count(*) FROM maple_checkbox_audit.observations "
                                       "WHERE kind='governance_agent_model_request'")
        try:
            await client.review(bad_material)
        except CheckBoxTransportError:
            pass
        else:
            raise ValueError('A mismatched requirements revision was accepted')
        if await client.load_current() != reference:
            raise ValueError('CheckBox did not retain its verified requirements after refusal')
        after = await reader.fetchval("SELECT count(*) FROM maple_checkbox_audit.observations "
                                      "WHERE kind='governance_agent_model_request'")
        if before < 1 or before != after or any(effect.calls!=1 for effect in effects):
            raise ValueError('A mismatched revision reached the reviewer or effect')
        rejected_rows = await reader.fetch('SELECT sequence,kind,raw FROM maple_checkbox_audit.observations '
                                           'WHERE sequence > $1 AND kind=ANY($2::text[]) ORDER BY sequence',
                                           summaries[-1]['outcome_sequence'], ['checkbox_observation','checkbox_transport_request',
                                           'checkbox_transport_response','checkbox_transport_failure',
                                           'checkbox_history_request','checkbox_history_response'])
        rejected_events=records(rejected_rows)
        rejected = rejected_mismatch(rejected_events, bad_material.request_id, _payload(bad_material))
        rejected.update(rejected_history(rejected_events,PRINCIPAL,SECOND_SESSION,query))
        selected.add(starts[0][0])
        selected.update(rejected)
        observations = [{'sequence':row['sequence'],'kind':row['kind'],
                         'sha256':hashlib.sha256(bytes(row['raw'])).hexdigest(),
                         'raw_base64':base64.b64encode(bytes(row['raw'])).decode('ascii')}
                        for row in [*rows,*rejected_rows] if row['sequence'] in selected]
        if len(observations) != len(selected):
            raise ValueError('Exact synthetic audit records are unavailable')
        return {'status':'passed', 'image':args.image, 'revision':reference.revision, 'tree':reference.approval.tree,
                'review_provenance':reference.approval.review_provenance,
                'sessions':summaries, 'observations':observations,
                'decision':True, 'mutating':True, 'mismatched_revision_refused':True,
                'cross_session_history_refused':True, 'shared_gateway_webhook_wakeup':True,
                'request_sha256':hashlib.sha256(REQUEST).hexdigest(),
                'result_sha256':hashlib.sha256(RESULT).hexdigest(),
                'model_requests':before, 'elapsed_seconds':round(time.monotonic()-started,2)}
    finally:
        if reader is not None: await reader.close()
        stop.set()
        shutdown_error = None
        if service is not None:
            try: await asyncio.wait_for(service, 30)
            except asyncio.CancelledError: raise
            except Exception as error:
                shutdown_error = error
                service.cancel(); await asyncio.gather(service, return_exceptions=True)
        for ledger in reversed(ledgers): await ledger.close()
        if native is not None: await native.close()
        for server in reversed(servers): server.close()
        await asyncio.gather(*(server.wait_closed() for server in reversed(servers)), return_exceptions=True)
        await stack.aclose()
        await writer.close()
        if shutdown_error is not None:
            raise RuntimeError('CheckBox service shutdown was not confirmed') from shutdown_error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image','binary-package','endpoint','model','model-token-file','ca-file',
                 'github-token-file','audit-writer-secret','audit-reader-secret','review-outbox-secret',
                 'inkbox-secret','scope-reader-secret',
                 'owner','repository','branch','revision','bootstrap-head','bootstrap-tree','fixture-name','output'):
        parser.add_argument('--'+name, required=True)
    for name in ('model-token-owner','github-token-owner','repository-id','bootstrap-pull','bootstrap-reviewer'):
        parser.add_argument('--'+name, type=int, required=True)
    parser.add_argument('--capture-synthetic-trace', action='store_true',
                        help='Retain raw synthetic review events in the disposable fixture for diagnosis')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError('A trusted local Docker operator is required')
    connections = ((args.audit_writer_secret,'audit_writer','audit'),
                   (args.audit_reader_secret,'audit_reader','audit'),
                   (args.review_outbox_secret,'review','review'),
                   (args.inkbox_secret,'inkbox','inkbox'),
                   (args.scope_reader_secret,'scope_reader','inkbox'))
    validate_fixture(args.fixture_name, connections)
    require_unused_image(args.image)
    output = Path(args.output)
    private_directory(output.parent, require_absolute=True)
    descriptor = os.open(output, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    root = Path(tempfile.mkdtemp(prefix='mgc-', dir='/tmp')); root.chmod(0o755)
    report = {'status':'incomplete'}; progress = {'stage':'startup'}; exit_code = 1
    try:
        report = asyncio.run(qualify(args, root, progress))
        exit_code = 0
    except Exception as error:
        report = {'status':'incomplete', 'stage':progress['stage'], 'error_type':type(error).__name__}
        if 'diagnostics' in progress: report['diagnostics'] = progress['diagnostics']
        if progress.get('diagnostics_unavailable'): report['diagnostics_unavailable'] = True
    finally:
        # The factory removes its own review containers before returning. Preserve
        # any state if a candidate-image container remains for reconciliation.
        try:
            cleanup_fixture(root, args.image)
        except Exception as error:
            report.update({'status':'incomplete', 'cleanup_error':type(error).__name__, 'state_directory':str(root)})
            exit_code = 1
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(report, stream, sort_keys=True); stream.flush(); os.fsync(stream.fileno())
        print(json.dumps({key:value for key,value in report.items() if key!='observations'}, sort_keys=True), flush=True)
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
