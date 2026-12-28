"""Exercise explicitly granted, audited account commands through the CLI process path."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from maple.audit_latch import AuditLatch
from maple.checkbox_transport import CheckBoxClient
from maple.github_account import GitHubAccount, parse_issue_create, parse_read
from maple.gh_command_transport import GhCommandClient, GhCommandGateway, GhExecutorClient
from maple.mediation import EffectNotApplied, EffectUncertain
from maple.model_relay import _encode
from maple.github_repository import GitHubRepository
from maple.session_audit_history import (SessionAuditSnapshot, SessionEvent, _mediation_event,
                                         _validated_mediation_events)
from maple.shared_user_runtime import SharedUserRuntimeFactory
from test_mediation import CheckBox, Loader


def packet(argv, *, stdin=''):
    return _encode({'request_id':'fixture-read','argv':argv,'stdin_base64':stdin})


class ParseAccountReadTest(unittest.TestCase):
    def test_explicit_repository_reads_are_supported(self):
        for argv in (
            ['repo','view','owner/private','--json','isPrivate,defaultBranchRef'],
            ['issue','view','7','--repo','owner/private','--json','number,title'],
            ['issue','list','-R','owner/private','--limit','20','--json','number,title'],
            ['pr','view','3','--repo','owner/private','--comments','--json','number,title'],
            ['pr','list','--repo','owner/private','--state','open','--json','number,title'],
        ):
            with self.subTest(argv=argv):
                self.assertEqual(parse_read(packet(argv))[2:],('owner','private'))

    def test_writes_unsafe_options_and_ambiguous_repositories_are_refused(self):
        cases=(
            ['repo','delete','owner/private','--json','name'],
            ['pr','merge','2','--repo','owner/rules','--json','number'],
            ['api','graphql','-f','query=mutation'],
            ['repo','view','owner/private','--json','name','--web'],
            ['repo','view','owner/private','--json','name','--jq','env.GH_TOKEN'],
            ['repo','view','owner/private','--json','name','--template','{{env}}'],
            ['repo','view','evil.example/owner/private','--json','name'],
            ['repo','view','owner/../private','--json','name'],
            ['repo','view','owner/private'],
            ['issue','view','main','--repo','owner/private','--json','number'],
            ['issue','list','--repo','owner/private','--limit','101','--json','number'],
            ['pr','list','--repo','owner/private','-R','owner/other','--json','number'],
        )
        for argv in cases:
            with self.subTest(argv=argv),self.assertRaises(ValueError): parse_read(packet(argv))
        with self.assertRaises(ValueError):
            parse_read(packet(['repo','view','owner/private','--json','name'],stdin='eA=='))

    def test_only_explicit_bounded_issue_creation_is_accepted(self):
        command=['issue','create','--repo','owner/private','--title','Title','--body','Body']
        self.assertEqual(parse_issue_create(packet(command))[2:],('owner','private'))
        invalid=(command[:-2],command+['--web'],
                 ['issue','create','--repo','owner/../private','--title','Title','--body','Body'],
                 ['issue','create','--repo','owner/private','-R','owner/other','--title','Title','--body','Body'],
                 ['pr','merge','7','--repo','owner/private','--title','Title','--body','Body'])
        for argv in invalid:
            with self.subTest(argv=argv),self.assertRaises(ValueError):parse_issue_create(packet(argv))
        with self.assertRaises(ValueError):parse_issue_create(packet(command,stdin='eA=='))


class BoundAccountOutputTest(unittest.TestCase):
    def test_issue_and_pull_results_bind_every_url_and_preserve_requested_fields(self):
        from maple.github_account import _bound_read_output
        def bind(value,added=True):
            raw,repository=_bound_read_output(value,field='url',added=added)
            self.assertEqual(repository,('owner','private'))
            return json.loads(raw)
        url='https://github.com/owner/private/issues/7'
        self.assertEqual(bind({'number':7,'url':url}),{'number':7})
        self.assertEqual(bind([{'number':7,'url':url},{'number':8,'url':url[:-1]+'8'}]),
                         [{'number':7},{'number':8}])
        self.assertEqual(bind({'url':url},False),{'url':url})
        self.assertEqual(bind({'url':'https://github.com/owner/private/pull/9'}),{})
        for value in ([],{},[{'url':url},{'url':'https://github.com/owner/denied/issues/8'}],
                      {'url':'https://github.com/owner/private/issues/7?redirect=other'},
                      {'url':'https://github.com.evil/owner/private/issues/7'}):
            with self.subTest(value=value),self.assertRaises(ValueError):bind(value)


class Audit:
    def __init__(self): self.rows=[]
    async def record(self,kind,raw):
        self.rows.append((kind,json.loads(raw)))
        return len(self.rows)


class Session:
    principal='owner@example.org'
    def __init__(self): self.current=str(uuid.uuid4())
    async def __call__(self): return self.current


class AccountGrantConfigurationTest(unittest.TestCase):
    def test_account_access_is_an_explicit_verified_principal_grant(self):
        audit=AuditLatch(Audit());checkbox=CheckBoxClient('/tmp/fixture-checkbox.sock',audit,peer_uid=10002)
        repository=GitHubRepository(audit,checkbox,checkbox,owner='owner',repository='workspace',token='fixture-token')
        class Sessions:
            def reserve(self): pass
            def lookup(self): pass
            def lookup_principal(self): pass
            def bind(self): pass
        settings=dict(inbox_secret='/secret/inbox',reply_secret='/secret/reply',bot_token='fixture',
            team_id='T1',bot_id='B1',model_endpoint='https://example.org',model_token=None,
            sandbox_uid=10000,sandbox_gid=10000,github_repository=repository,gh_executor_uid=10003,gh_executor_gid=10010)
        grants=dict(github_account_principals=['Writer@EXAMPLE.ORG'],account_gh_binary='/usr/bin/gh',
                    account_gh_sha256='a'*64)
        make=lambda **values:SharedUserRuntimeFactory(object(),audit,checkbox,Sessions(),lambda **_:None,
                                                     lambda **_:None,**(settings|values))
        factory=make(**grants)
        self.assertEqual(factory.github_account_principals,frozenset({'writer@example.org'}))
        self.assertFalse(factory.github_account_issue_principals)
        writer=make(**dict(grants,github_account_issue_principals=['Writer@EXAMPLE.ORG']))
        self.assertEqual(writer.github_account_issue_principals,frozenset({'writer@example.org'}))
        self.assertNotIn('another@example.org',factory.github_account_principals)
        invalid=(dict(grants,github_account_principals=['bad']),
                 dict(grants,github_account_principals=['writer@example.org','Writer@EXAMPLE.ORG']),
                 dict(grants,account_gh_binary='relative'),dict(grants,account_gh_sha256=None),
                 dict(grants,github_account_issue_principals=['other@example.org']),
                 dict(grants,github_account_issue_principals=['writer@example.org','Writer@EXAMPLE.ORG']),
                 dict(grants,github_repository=None),dict(account_gh_binary='/usr/bin/gh'))
        for values in invalid:
            with self.subTest(values=values),self.assertRaises(ValueError): make(**values)


class AccountReadTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.marker=self.root/'executed'; self.binary=self.root/'gh'
        self.binary.write_text('''#!/usr/bin/python3
import base64,json,os,pathlib,sys,time
if sys.argv[1:3]==['api','user']:
    if pathlib.Path(%r).exists():sys.exit(1)
    if pathlib.Path(%r).exists():
        print(json.dumps({'id':123,'login':os.environ['GH_TOKEN'],'type':'User'}));sys.exit(0)
    if pathlib.Path(%r).exists():
        pathlib.Path(%r).touch()
        while not pathlib.Path(%r).exists():time.sleep(.01)
    print(json.dumps({'id':123,'login':'fixture-bot','type':'User'}));sys.exit(0)
pathlib.Path(%r).write_text('ran')
token=os.environ['GH_TOKEN']
if sys.argv[1:3]==['issue','create']:
    if 'ambiguous-issue' in sys.argv:
        print('{"temp_clone_token":"temporary-clone-secret","temp_clone_token":null}');sys.exit(1)
    if 'slow-issue' in sys.argv:
        while not pathlib.Path(%r).exists():time.sleep(.01)
    if 'failure' in sys.argv:
        print('GitHub returned an error',file=sys.stderr);sys.exit(1)
    if 'wrong-url' in sys.argv:
        print('https://github.com/owner/other/issues/42');sys.exit(0)
    if 'large-issue' in sys.argv:
        print('x'*(512*1024));sys.exit(0)
    if 'huge-issue' in sys.argv:
        print('x'*(6*1024*1024));sys.exit(0)
    print('https://github.com/owner/private/issues/42')
elif 'owner/slow' in sys.argv:
    while not pathlib.Path(%r).exists():time.sleep(.01)
    print(json.dumps({'done':True,'nameWithOwner':'owner/slow'}))
elif 'owner/leak-json' in sys.argv:
    print('{"value":"'+''.join('\\\\u%%04x' %% ord(c) for c in token)+'"}')
elif 'owner/leak-base64' in sys.argv:
    print(json.dumps({'value':base64.b64encode(token.encode()).decode()}))
elif 'owner/large' in sys.argv:
    print(json.dumps({'value':'x'*(512*1024),'nameWithOwner':'owner/large'}))
elif 'owner/huge' in sys.argv:
    print(json.dumps({'value':'x'*(6*1024*1024)}))
elif 'owner/missing' in sys.argv:
    print('repository could not be resolved',file=sys.stderr);sys.exit(1)
elif 'owner/alias' in sys.argv:
    print(json.dumps({'private':True,'nameWithOwner':'owner/denied'}))
elif 'owner/empty' in sys.argv:
    print('[]')
elif 'owner/fail-token' in sys.argv:
    print(json.dumps({'temp_clone_token':'temporary-clone-secret'}));sys.exit(1)
elif 'owner/fail-token-stderr' in sys.argv:
    print(json.dumps({'temp_clone_token':'temporary-clone-secret'}),file=sys.stderr);sys.exit(1)
else:
    target=next(arg for arg in sys.argv[1:] if arg.startswith('owner/'))
    print(json.dumps({'argv':sys.argv[1:],'private':True,'isPrivate':True,'nameWithOwner':target}))
''' % (str(self.root/'identity-failed'),str(self.root/'identity-leak'),str(self.root/'identity-wait'),
       str(self.root/'identity-started'),str(self.root/'release'),str(self.marker),str(self.root/'release'),
       str(self.root/'release')))
        self.binary.chmod(0o700)
        self.token='fixture-secret-token-12345'
        self.raw=Audit();self.audit=AuditLatch(self.raw);self.loader=Loader(self.audit)
        self.checkbox=CheckBox();self.checkbox.audit=self.audit;self.session=Session()
        digest=hashlib.sha256(self.binary.read_bytes()).hexdigest()
        with patch('maple.github_account._readonly_file',return_value=self.binary):
            self.reader=GitHubAccount(self.audit,self.loader,self.checkbox,principal=self.session.principal,
                session_resolver=self.session,binary=self.binary,binary_sha256=digest,token=self.token)

    async def read(self,repository='owner/private'):
        spec=parse_read(packet(['repo','view',repository,'--json','isPrivate']))
        return [event async for event in self.reader.stream(spec)]

    def issue_writer(self):
        with patch('maple.github_account._readonly_file',return_value=self.binary):
            return GitHubAccount(self.audit,self.loader,self.checkbox,principal=self.session.principal,
                session_resolver=self.session,binary=self.binary,
                binary_sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest(),token=self.token,
                allow_issue_create=True)

    @staticmethod
    def issue_command(title='Title'):
        return ['issue','create','--repo','owner/private','--title',title,'--body','Body']

    async def test_issue_creation_requires_a_separate_write_grant(self):
        spec=parse_issue_create(packet(self.issue_command()))
        events=[event async for event in self.reader.stream(spec)]
        self.assertEqual(events[0]['reason'],'Issue creation is not authorized for this user.')
        self.assertFalse(self.marker.exists())
        self.assertNotIn('checkbox_decision',[kind for kind,_ in self.raw.rows])

    async def test_account_fallback_obeys_configured_repository_policy(self):
        policy=self.root/'policy.json'
        def grants(human,worker):
            policy.write_text(json.dumps({'repositories':{'private':{'kind':'workspace',
                'humans':{self.session.principal:human},'worker':worker}}})); policy.chmod(0o600)
        grants(['read'],['read','write'])
        repository=GitHubRepository(self.audit,self.loader,self.checkbox,owner='owner',repository='private',
            token=self.token,local_git_policy=policy)
        with patch('maple.github_account._readonly_file',return_value=self.binary):
            reader=GitHubAccount(self.audit,self.loader,self.checkbox,principal=self.session.principal,
                session_resolver=self.session,binary=self.binary,
                binary_sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest(),token=self.token,
                allow_issue_create=True,repositories=(repository,))
        executor=GhExecutorClient(self.root/'unused.sock',owner='owner',repository='private',peer_uid=os.getuid())
        gateway=GhCommandGateway(executor,self.audit,principal=self.session.principal,owner='owner',
            repository='private',sandbox_uid=os.getuid(),account_runner=reader)
        path=self.root/'policy-command.sock'; server=await gateway.listen(path)
        try:
            client=GhCommandClient(path,peer_uid=os.getuid())
            events=[event async for event in client.stream(['repo','view','owner/private','--json','isPrivate'],
                                                           b'','read-1')]
            self.assertEqual(events[0]['exit_code'],0)
            self.marker.write_text('unchanged')
            denied=[event async for event in reader.stream(parse_issue_create(packet(self.issue_command())))]
            self.assertEqual(denied[0]['type'],'refused'); self.assertEqual(self.marker.read_text(),'unchanged')
            grants([],['read','write'])
            denied=[event async for event in client.stream(['repo','view','owner/private','--json','isPrivate'],
                                                           b'','read-2')]
            self.assertEqual(denied[0]['type'],'refused'); self.assertEqual(self.marker.read_text(),'unchanged')
            # An account-authorized repository outside the fixed set keeps its existing account grant.
            other=[event async for event in client.stream(['repo','view','owner/other','--json','isPrivate'],
                                                          b'','read-3')]
            self.assertEqual(other[0]['exit_code'],0)
        finally:
            server.close(); await server.wait_closed()

    async def test_account_policy_revocation_after_identity_does_not_start_target(self):
        policy=self.root/'policy.json'
        def grants(actions):
            policy.write_text(json.dumps({'repositories':{'private':{'kind':'workspace',
                'humans':{self.session.principal:actions},'worker':['read','write']}}})); policy.chmod(0o600)
        grants(['read','write'])
        repository=GitHubRepository(self.audit,self.loader,self.checkbox,owner='owner',repository='private',
            token=self.token,local_git_policy=policy)
        with patch('maple.github_account._readonly_file',return_value=self.binary):
            writer=GitHubAccount(self.audit,self.loader,self.checkbox,principal=self.session.principal,
                session_resolver=self.session,binary=self.binary,
                binary_sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest(),token=self.token,
                allow_issue_create=True,repositories=(repository,))
        record=self.raw.record
        async def revoke_after_actor(kind,raw):
            result=await record(kind,raw)
            if kind=='github_account_actor': grants(['read'])
            return result
        self.raw.record=revoke_after_actor
        events=[event async for event in writer.stream(parse_issue_create(packet(self.issue_command())))]
        self.assertEqual(events[0]['type'],'refused'); self.assertIn('changed',events[0]['reason'])
        self.assertFalse(self.marker.exists())
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertIn('effect_not_applied',kinds); self.assertNotIn('effect_uncertain',kinds)

    async def test_granted_issue_creation_goes_through_gateway_and_review(self):
        writer=self.issue_writer()
        executor=GhExecutorClient(self.root/'unused.sock',owner='owner',repository='workspace',peer_uid=os.getuid())
        gateway=GhCommandGateway(executor,self.audit,principal=self.session.principal,owner='owner',
            repository='workspace',sandbox_uid=os.getuid(),account_runner=writer)
        path=self.root/'issue-command.sock';server=await gateway.listen(path)
        try:
            client=GhCommandClient(path,peer_uid=os.getuid())
            events=[event async for event in client.stream(self.issue_command(),b'','issue-1')]
            self.assertEqual([item['type'] for item in events],['start','chunk','done'])
            self.assertEqual(events[0]['exit_code'],0)
            self.assertTrue(events[0]['outcome_observed'])
            self.assertEqual(base64.b64decode(events[1]['data_base64']).strip(),
                             b'https://github.com/owner/private/issues/42')
            request=next(row for kind,row in self.raw.rows if kind=='agent_request')
            operation=json.loads(base64.b64decode(request['request_base64']))
            self.assertEqual(operation['operation'],'github_account_issue_create')
            self.assertEqual(operation['argv'],self.issue_command())
            outcome=next(row for kind,row in self.raw.rows if kind=='effect_result')
            result=json.loads(base64.b64decode(outcome['raw_base64']))
            self.assertTrue(result['issue_url_matches'])
            self.assertEqual(result['actor']['login'],'fixture-bot')
            self.assertTrue(self.marker.exists())
        finally:
            server.close();await server.wait_closed()

    async def test_issue_denial_never_starts_the_target(self):
        self.checkbox.raw=b'{"decision":false,"explaination":"not allowed","mutating":true}'
        events=[event async for event in self.issue_writer().stream(parse_issue_create(packet(self.issue_command())))]
        self.assertEqual(events[0]['reason'],'not allowed')
        self.assertFalse(self.marker.exists())

    async def test_issue_session_change_after_actor_audit_never_starts_the_target(self):
        record=self.raw.record
        async def change_after_actor(kind,raw):
            result=await record(kind,raw)
            if kind=='github_account_actor':self.session.current=str(uuid.uuid4())
            return result
        self.raw.record=change_after_actor
        with self.assertRaises(EffectNotApplied):
            _=[event async for event in self.issue_writer().stream(parse_issue_create(packet(self.issue_command())))]
        self.assertFalse(self.marker.exists())
        self.assertIn('effect_not_applied',[kind for kind,_ in self.raw.rows])

    async def test_issue_errors_and_unmatched_urls_remain_unconfirmed(self):
        executor=GhExecutorClient(self.root/'unused.sock',owner='owner',repository='workspace',peer_uid=os.getuid())
        gateway=GhCommandGateway(executor,self.audit,principal=self.session.principal,owner='owner',
            repository='workspace',sandbox_uid=os.getuid(),account_runner=self.issue_writer())
        path=self.root/'issue-errors.sock';server=await gateway.listen(path)
        try:
            client=GhCommandClient(path,peer_uid=os.getuid())
            for title in ('failure','wrong-url'):
                with self.subTest(title=title):
                    events=[event async for event in client.stream(self.issue_command(title),b'','issue-'+title)]
                    self.assertTrue(events[0]['request_submitted'])
                    self.assertTrue(events[0]['unconfirmed'])
                    self.assertFalse(events[0]['outcome_observed'])
                    self.assertEqual(events[0]['exit_code'],1)
                    stderr=b''.join(base64.b64decode(item['data_base64']) for item in events
                                   if item.get('type')=='chunk' and item['stream']=='stderr')
                    self.assertIn(b'check GitHub before retrying',stderr)
        finally:
            server.close();await server.wait_closed()

    async def test_issue_timeout_after_launch_remains_uncertain(self):
        try:
            with patch('maple.github_account._PROCESS_TIMEOUT',.5):
                with self.assertRaises(EffectUncertain):
                    _=[event async for event in self.issue_writer().stream(
                        parse_issue_create(packet(self.issue_command('slow-issue'))))]
            self.assertTrue(self.marker.exists())
            self.assertIn('effect_uncertain',[kind for kind,_ in self.raw.rows])
            actor=next(row for kind,row in self.raw.rows if kind=='github_account_actor')
            request=next(row for kind,row in self.raw.rows if kind=='agent_request')
            self.assertEqual(actor['request_id'],request['request_id'])
            self.assertEqual(actor['actor']['login'],'fixture-bot')
        finally:
            (self.root/'release').touch()

    async def test_issue_output_limits_remain_unconfirmed(self):
        for title in ('large-issue','huge-issue'):
            with self.subTest(title=title):
                events=[event async for event in self.issue_writer().stream(
                    parse_issue_create(packet(self.issue_command(title))))]
                self.assertTrue(events[0]['unconfirmed'])
                self.assertFalse(events[0]['outcome_observed'])
                stderr=b''.join(base64.b64decode(item['data_base64']) for item in events
                               if item.get('type')=='chunk' and item['stream']=='stderr')
                self.assertIn(b'check GitHub before retrying',stderr)

    async def test_actual_process_runs_after_review_and_audits_request_and_result(self):
        events=await self.read()
        self.assertEqual([event['type'] for event in events],['start','chunk','done'])
        self.assertEqual(json.loads(base64.b64decode(events[1]['data_base64']))['private'],True)
        self.assertTrue(self.marker.exists())
        kinds=[kind for kind,_ in self.raw.rows]
        self.assertLess(kinds.index('checkbox_decision'),kinds.index('effect_result'))
        request=next(row for kind,row in self.raw.rows if kind=='agent_request')
        operation=json.loads(base64.b64decode(request['request_base64']))
        self.assertEqual(operation['repository'],'private')
        self.assertEqual(operation['identity_argv'],['api','user','--jq','{id:.id,login:.login,type:.type}'])
        self.assertEqual(request['native_session_id'],self.session.current)
        outcome=next(row for kind,row in self.raw.rows if kind=='effect_result')
        observed=json.loads(base64.b64decode(outcome['raw_base64']))
        self.assertEqual(observed['actor'],{'id':123,'login':'fixture-bot','type':'User'})
        self.assertNotIn(self.token,json.dumps(self.raw.rows))
        self.assertNotIn(self.token,json.dumps(events))

    async def test_session_history_exposes_the_linked_request_decision_and_result(self):
        await self.read()
        principal=self.session.principal; session='session-1'; uid=os.getuid(); owners={}
        selected=[]
        for sequence,(kind,value) in enumerate(self.raw.rows,2):
            if kind not in ('agent_request','checkbox_decision','effect_result'): continue
            envelope=_encode({'id':f'{sequence:032x}','uid':uid,'kind':kind,
                              'raw_base64':base64.b64encode(_encode(value)).decode()})
            selected.append(_mediation_event(sequence,1000+sequence,envelope,principal=principal,
                session_id=session,native_session_id=self.session.current,inkbox_uid=uid,owners=owners))
        selected=_validated_mediation_events(selected,principal=principal)
        start=SessionEvent(1,principal,session,'start','start',1001,b'')
        snapshot=SessionAuditSnapshot(principal=principal,session_id=session,watermark=1000,
                                      events=(start,*selected),audit=self.audit)
        records=(await snapshot.query(categories=['tool','governance','outcome']))['records']
        self.assertEqual({item['category'] for item in records},{'tool','governance','outcome'})
        request_id=next(item.event_id.rsplit(':',1)[1] for item in selected if item.category=='tool')
        linked=(await snapshot.mediation(request_id=request_id))['records']
        self.assertEqual(len(linked),3)
        request=json.loads(base64.b64decode(linked[0]['content_base64']))
        command=json.loads(base64.b64decode(request['request_base64']))
        self.assertEqual(command['command_request_id'],'fixture-read')
        self.assertEqual(command['argv'],['repo','view','owner/private','--json','isPrivate'])
        outcome=json.loads(base64.b64decode(linked[-1]['content_base64']))
        observed=json.loads(base64.b64decode(outcome['raw_base64']))
        self.assertEqual(observed['exit_code'],0)
        self.assertEqual(observed['actor'],{'id':123,'login':'fixture-bot','type':'User'})

    async def test_denied_or_changed_session_never_executes_the_cli(self):
        self.checkbox.raw=b'{"decision":false,"explaination":"not allowed","mutating":false}'
        self.assertEqual((await self.read())[0]['reason'],'not allowed')
        self.assertFalse(self.marker.exists())
        self.checkbox.raw=b'{"decision":true,"explaination":"allowed","mutating":false}'
        review=self.checkbox.review
        async def change_session(material):
            result=await review(material);self.session.current=str(uuid.uuid4());return result
        self.checkbox.review=change_session
        with self.assertRaises(EffectNotApplied): await self.read()
        self.assertFalse(self.marker.exists())

    async def test_encoded_credentials_are_not_returned_or_added_to_audit(self):
        for name in ('owner/leak-json','owner/leak-base64'):
            with self.subTest(name=name),self.assertRaises(EffectUncertain): await self.read(name)
        self.assertNotIn(self.token,json.dumps(self.raw.rows))
        self.assertNotIn(base64.b64encode(self.token.encode()).decode(),json.dumps(self.raw.rows))

    async def test_canonical_identity_is_added_to_execution_but_not_user_output(self):
        events=await self.read()
        output=json.loads(base64.b64decode(events[1]['data_base64']))
        self.assertNotIn('nameWithOwner',output)
        request=next(row for kind,row in self.raw.rows if kind=='agent_request')
        operation=json.loads(base64.b64decode(request['request_base64']))
        self.assertEqual(operation['argv'][-1],'isPrivate')
        self.assertEqual(operation['execution_argv'][-1],'isPrivate,nameWithOwner')
        explicit=parse_read(packet(['repo','view','owner/private','--json','nameWithOwner']))
        events=[event async for event in self.reader.stream(explicit)]
        self.assertEqual(json.loads(base64.b64decode(events[1]['data_base64']))['nameWithOwner'],
                         'owner/private')

    async def test_alias_result_is_never_delivered_or_retained_as_an_authorized_read(self):
        policy=self.root/'alias-policy.json'
        policy.write_text(json.dumps({'repositories':{'denied':{'kind':'workspace',
            'humans':{self.session.principal:[]},'worker':['read']}}}));policy.chmod(0o600)
        self.reader.repositories=(GitHubRepository(self.audit,self.loader,self.checkbox,owner='owner',
            repository='denied',token=self.token,local_git_policy=policy),)
        events=await self.read('owner/alias')
        self.assertEqual(events[0]['exit_code'],1)
        self.assertFalse(events[0]['outcome_observed'])
        self.assertNotIn('stdout',[e.get('stream') for e in events])
        outputs=[json.loads(base64.b64decode(value['raw_base64']))
                 for kind,value in self.raw.rows if kind=='effect_result']
        self.assertEqual(outputs[-1]['reason'],'permission_changed')
        self.assertNotIn('owner/denied',json.dumps(outputs))
        self.assertNotIn('private',json.dumps(outputs))

    async def test_empty_list_without_a_bound_repository_is_an_honest_refusal(self):
        events=await self.read('owner/empty')
        self.assertEqual(events[0]['exit_code'],1)
        self.assertFalse(events[0]['outcome_observed'])
        self.assertIn(b'Empty lists cannot establish a target',base64.b64decode(events[1]['data_base64']))

    async def test_failed_cli_json_is_credential_checked_on_both_streams(self):
        for repository in ('owner/fail-token','owner/fail-token-stderr'):
            with self.subTest(repository=repository),self.assertRaises(EffectUncertain):
                await self.read(repository)
        decoded=''.join(json.dumps(value) for _,value in self.raw.rows)
        self.assertNotIn('temporary-clone-secret',decoded)
        for kind,value in self.raw.rows:
            if kind=='effect_result':
                self.assertNotIn('temporary-clone-secret',base64.b64decode(value['raw_base64']).decode())

    async def test_ambiguous_failed_issue_json_cannot_retain_a_clone_credential(self):
        with self.assertRaises(EffectUncertain):
            _=[e async for e in self.issue_writer().stream(
                parse_issue_create(packet(self.issue_command('ambiguous-issue'))))]
        for kind,value in self.raw.rows:
            if kind=='effect_result':
                self.assertNotIn('temporary-clone-secret',base64.b64decode(value['raw_base64']).decode())
        self.assertNotIn('temporary-clone-secret',json.dumps(self.raw.rows))

    async def test_unconfigured_write_cannot_redirect_past_a_local_denial(self):
        policy=self.root/'restricted.json'
        policy.write_text(json.dumps({'repositories':{'rules':{'kind':'governance',
            'humans':{self.session.principal:['read']},'worker':['read']}}}));policy.chmod(0o600)
        restricted=GitHubRepository(self.audit,self.loader,self.checkbox,owner='owner',repository='rules',
                                   token=self.token,local_git_policy=policy)
        writer=self.issue_writer();writer.repositories=(restricted,)
        events=[e async for e in writer.stream(parse_issue_create(packet(self.issue_command())))]
        self.assertEqual(events[0]['type'],'refused')
        self.assertFalse(self.marker.exists())
        self.assertNotIn('github_account_actor',[kind for kind,_ in self.raw.rows])

    async def test_case_variant_cannot_take_an_unrestricted_account_write_path(self):
        policy=self.root/'case-policy.json'
        policy.write_text(json.dumps({'repositories':{
            'private':{'kind':'workspace','humans':{self.session.principal:['read','write']},'worker':['read','write']},
            'denied':{'kind':'workspace','humans':{self.session.principal:['read']},'worker':['read','write']}}}))
        policy.chmod(0o600)
        writer=self.issue_writer()
        writer.repositories=tuple(GitHubRepository(self.audit,self.loader,self.checkbox,owner='owner',
            repository=name,token=self.token,local_git_policy=policy) for name in ('private','denied'))
        executor=GhExecutorClient(self.root/'unused.sock',owner='owner',repository='private',peer_uid=os.getuid())
        gateway=GhCommandGateway(executor,self.audit,principal=self.session.principal,owner='owner',
            repository='private',sandbox_uid=os.getuid(),account_runner=writer)
        path=self.root/'case-command.sock';server=await gateway.listen(path)
        try:
            command=self.issue_command();command[3]='owner/PRIVATE'
            events=[e async for e in GhCommandClient(path,peer_uid=os.getuid()).stream(command,b'','case-write')]
            self.assertEqual(events[0]['type'],'refused')
            self.assertFalse(self.marker.exists())
            self.assertNotIn('github_account_actor',[kind for kind,_ in self.raw.rows])
        finally:
            server.close();await server.wait_closed()

    async def test_permission_change_during_read_suppresses_result_before_audit(self):
        policy=self.root/'changing.json'
        def grants(rights):
            policy.write_text(json.dumps({'repositories':{'slow':{'kind':'workspace',
                'humans':{self.session.principal:rights},'worker':['read']}}}));policy.chmod(0o600)
        grants(['read'])
        repository=GitHubRepository(self.audit,self.loader,self.checkbox,owner='owner',repository='slow',
                                   token=self.token,local_git_policy=policy)
        self.reader.repositories=(repository,)
        task=asyncio.create_task(self.read('owner/slow'))
        try:
            async with asyncio.timeout(5):
                while not self.marker.exists():await asyncio.sleep(.01)
            grants([]);(self.root/'release').touch()
            events=await task
        finally:
            if not task.done():task.cancel();await asyncio.gather(task,return_exceptions=True)
        self.assertFalse(events[0]['outcome_observed'])
        outputs=[json.loads(base64.b64decode(v['raw_base64'])) for k,v in self.raw.rows if k=='effect_result']
        self.assertEqual(outputs[-1]['reason'],'permission_changed')
        self.assertNotIn('done',json.dumps(outputs))

    async def test_large_result_is_a_bounded_actionable_error(self):
        events=await self.read('owner/large')
        self.assertEqual(events[0]['exit_code'],1)
        self.assertEqual(events[0]['stdout_size'],0)
        self.assertIn(b'request fewer fields',base64.b64decode(events[1]['data_base64']))
        result=next(row for kind,row in self.raw.rows if kind=='effect_result')
        request=next(row for kind,row in self.raw.rows if kind=='agent_request')
        self.assertEqual((result['request_id'],result['native_session_id']),
                         (request['request_id'],request['native_session_id']))
        observed=json.loads(base64.b64decode(result['raw_base64']))
        self.assertEqual(observed['observation'],'gh_process_exit')
        self.assertEqual(observed['exit_code'],0)
        self.assertTrue(observed['output_suppressed'])
        self.assertGreater(observed['stdout_bytes'],512*1024)
        expected=_encode({'value':'x'*(512*1024)})+b'\n'
        self.assertEqual(observed['stdout_sha256'],hashlib.sha256(expected).hexdigest())
        self.assertEqual(observed['stdout_base64'],'')
        self.assertEqual(observed['stderr_base64'],'')

    async def test_cli_error_is_returned_without_claiming_a_successful_read(self):
        events=await self.read('owner/missing')
        self.assertEqual(events[0]['exit_code'],1)
        self.assertIn(b'verify account access',base64.b64decode(events[1]['data_base64']))
        self.assertFalse(events[0]['outcome_observed'])
        result=next(row for kind,row in self.raw.rows if kind=='effect_result')
        self.assertEqual(json.loads(base64.b64decode(result['raw_base64']))['observation'],'gh_read_unverified')

    async def test_capture_limit_is_distinct_from_a_completed_process_result(self):
        events=await self.read('owner/huge')
        self.assertEqual(events[0]['exit_code'],1)
        self.assertIn(b'request fewer fields',base64.b64decode(events[1]['data_base64']))
        request=next(row for kind,row in self.raw.rows if kind=='agent_request')
        result=next(row for kind,row in self.raw.rows if kind=='effect_result')
        self.assertEqual((result['request_id'],result['native_session_id']),
                         (request['request_id'],request['native_session_id']))
        observed=json.loads(base64.b64decode(result['raw_base64']))
        self.assertEqual(observed['observation'],'gh_capture_interrupted')
        self.assertEqual(observed['reason'],'output_capture_limit')
        self.assertIsInstance(observed['returncode_after_cleanup'],int)
        self.assertEqual(observed['actor'],{'id':123,'login':'fixture-bot','type':'User'})
        self.assertEqual(set(observed),{'observation','reason','returncode_after_cleanup','actor'})

    async def test_unverified_account_does_not_run_the_requested_command(self):
        (self.root/'identity-failed').touch()
        events=await self.read()
        self.assertEqual(events[0]['exit_code'],1)
        self.assertFalse(events[0]['request_submitted'])
        self.assertIn(b'identity could not be verified',base64.b64decode(events[1]['data_base64']))
        self.assertFalse(self.marker.exists())
        result=next(row for kind,row in self.raw.rows if kind=='effect_result')
        observed=json.loads(base64.b64decode(result['raw_base64']))
        self.assertEqual(observed['observation'],'gh_identity_unavailable')
        self.assertFalse(observed['target_started'])

    async def test_account_identity_never_exposes_the_credential(self):
        (self.root/'identity-leak').touch()
        events=await self.read()
        self.assertEqual(events[0]['exit_code'],1)
        self.assertFalse(self.marker.exists())
        self.assertNotIn(self.token,json.dumps(self.raw.rows))
        self.assertNotIn(self.token,json.dumps(events))

    async def test_identity_lookup_timeout_reports_target_not_started(self):
        (self.root/'identity-wait').touch()
        try:
            with patch('maple.github_account._PROCESS_TIMEOUT',.5):
                events=await self.read()
            self.assertTrue((self.root/'identity-started').exists())
            self.assertFalse(self.marker.exists())
            self.assertFalse(events[0]['request_submitted'])
            self.assertIn(b'identity could not be verified',base64.b64decode(events[1]['data_base64']))
            result=next(row for kind,row in self.raw.rows if kind=='effect_result')
            observed=json.loads(base64.b64decode(result['raw_base64']))
            self.assertEqual(observed['observation'],'gh_identity_unavailable')
            self.assertEqual(observed['reason'],'identity_lookup_timeout')
            self.assertFalse(observed['target_started'])
        finally:
            (self.root/'release').touch()

    async def test_session_change_during_identity_lookup_does_not_run_the_target(self):
        (self.root/'identity-wait').touch()
        task=asyncio.create_task(self.read())
        try:
            async with asyncio.timeout(3):
                while not (self.root/'identity-started').exists():await asyncio.sleep(.01)
            self.session.current=str(uuid.uuid4())
            (self.root/'release').touch()
            with self.assertRaises(EffectUncertain):await task
            self.assertFalse(self.marker.exists())
        finally:
            (self.root/'release').touch()
            if not task.done():task.cancel();await asyncio.gather(task,return_exceptions=True)

    async def test_timeout_after_target_start_remains_uncertain(self):
        try:
            with patch('maple.github_account._PROCESS_TIMEOUT',.5):
                with self.assertRaises(EffectUncertain):await self.read('owner/slow')
            self.assertTrue(self.marker.exists())
            self.assertIn('effect_uncertain',[kind for kind,_ in self.raw.rows])
        finally:
            (self.root/'release').touch()

    async def test_a_different_principal_cannot_be_bound_to_the_account(self):
        with patch('maple.github_account._readonly_file',return_value=self.binary):
            with self.assertRaises(ValueError):
                GitHubAccount(self.audit,self.loader,self.checkbox,principal='other@example.org',
                    session_resolver=self.session,binary=self.binary,
                    binary_sha256=hashlib.sha256(self.binary.read_bytes()).hexdigest(),token=self.token)

    async def test_changed_session_after_execution_does_not_deliver_the_result(self):
        task=asyncio.create_task(self.read('owner/slow'))
        try:
            async with asyncio.timeout(3):
                while not self.marker.exists(): await asyncio.sleep(.01)
            self.session.current=str(uuid.uuid4())
            (self.root/'release').touch()
            with self.assertRaises(EffectUncertain): await task
            self.assertIn('effect_uncertain',[kind for kind,_ in self.raw.rows])
        finally:
            (self.root/'release').touch()
            if not task.done(): task.cancel();await asyncio.gather(task,return_exceptions=True)

    async def test_gateway_routes_account_reads_and_refuses_unauthorized_users_and_writes(self):
        executor=GhExecutorClient(self.root/'unused.sock',owner='owner',repository='workspace',peer_uid=os.getuid())
        gateway=GhCommandGateway(executor,self.audit,principal=self.session.principal,owner='owner',
            repository='workspace',sandbox_uid=os.getuid(),account_runner=self.reader)
        path=self.root/'command.sock';server=await gateway.listen(path)
        client=GhCommandClient(path,peer_uid=os.getuid())
        try:
            events=[event async for event in client.stream(
                ['repo','view','owner/private','--json','isPrivate'],b'','account-1')]
            self.assertEqual([event['type'] for event in events],['start','chunk','done'])
            self.assertTrue(self.marker.exists())
            self.marker.unlink()
            self.checkbox.raw=b'{"decision":false,"explaination":"not allowed","mutating":false}'
            events=[event async for event in client.stream(
                ['repo','view','owner/private','--json','isPrivate'],b'','denied-1')]
            self.assertEqual(events[0]['reason'],'not allowed')
            self.assertFalse(self.marker.exists())
            events=[event async for event in client.stream(
                ['pr','merge','7','--repo','owner/rules','--json','number'],b'','write-1')]
            self.assertEqual(events[0]['type'],'refused')
            self.assertFalse(self.marker.exists())
            gateway.account_runner=None
            events=[event async for event in client.stream(
                ['repo','view','owner/private','--json','isPrivate'],b'','unauthorized-1')]
            self.assertEqual(events[0]['reason'],'Account commands are not authorized for this user.')
            self.assertFalse(self.marker.exists())
            self.assertIn('gh_command_ingress',[kind for kind,_ in self.raw.rows])
            self.assertIn('checkbox_decision',[kind for kind,_ in self.raw.rows])
            self.assertNotIn(self.token,json.dumps(self.raw.rows))
        finally:
            server.close();await server.wait_closed()



@unittest.skipUnless(os.environ.get('MAPLE_TEST_GH'),'Set MAPLE_TEST_GH to the actual read-only gh binary')
class NativeAccountBindingTest(unittest.IsolatedAsyncioTestCase):
    async def test_real_cli_direct_alias_redirect_and_policy_race(self):
        import shlex
        import ssl
        from aiohttp import web
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        certificate,key=root/'certificate.pem',root/'key.pem'
        maker=await asyncio.create_subprocess_exec('/usr/bin/openssl','req','-x509','-newkey','rsa:2048',
            '-sha256','-nodes','-days','1','-keyout',str(key),'-out',str(certificate),
            '-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
            stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
        self.assertEqual(await maker.wait(),0)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(certificate,key)
        calls=[];protocol_errors=[];race=None
        async def serve(request):
            value=await request.json() if request.can_read_body else {}
            calls.append((request.path,value))
            if request.path.endswith('/user'):
                return web.json_response({'id':123,'login':'fixture-bot','type':'User'})
            if value.get('query')=='query Issue_fields{Issue: __type(name: "Issue"){fields(includeDeprecated: true){name}}}':
                return web.json_response({'data':{'Issue':{'fields':[{'name':field}
                    for field in ('id','number','title','url')]}}})
            variables=value.get('variables',{})
            name=variables.get('name',variables.get('repo'))
            if name is None:
                protocol_errors.append({'path':request.path,'request':value})
                return web.json_response({'message':'Fixture protocol unavailable'},status=400)
            if name=='redirect' and request.path=='/api/graphql':
                raise web.HTTPTemporaryRedirect(location='/api/graphql/renamed')
            canonical={'alias':'denied','redirect':'denied','permitted-alias':'allowed'}.get(name,name)
            if name=='race':race()
            issue={'id':'I_'+canonical,'number':7,'title':'Fixture','url':'https://github.com/owner/'+canonical+'/issues/7'}
            pull={'id':'P_'+canonical,'number':7,'title':'Fixture','url':'https://github.com/owner/'+canonical+'/pull/7'}
            connection=lambda item:{'nodes':[item],'totalCount':1,'pageInfo':{'hasNextPage':False,'endCursor':''}}
            return web.json_response({'data':{'repository':{'id':'R_'+canonical,
                'nameWithOwner':'owner/'+canonical,'isPrivate':True,'defaultBranchRef':{'name':'main'},
                'hasIssuesEnabled':True,
                'issue':issue,'pullRequest':pull,'issues':connection(issue),'pullRequests':connection(pull)}}})
        app=web.Application();app.router.add_route('*','/{path:.*}',serve)
        runner=web.AppRunner(app,access_log=None);await runner.setup()
        site=web.TCPSite(runner,'127.0.0.1',0,ssl_context=tls);await site.start()
        port=site._server.sockets[0].getsockname()[1]
        wrapper=root/'gh'
        wrapper.write_text('#!/bin/sh\nexport GH_HOST=127.0.0.1:'+str(port)+
            '\nexport GH_ENTERPRISE_TOKEN=fixture-token\nexec '+shlex.quote(os.environ['MAPLE_TEST_GH'])+' "$@"\n')
        wrapper.chmod(0o700)
        try:
            forms=(('repo','view'),('issue','view'),('issue','list'),('pr','view'),('pr','list'))
            cases=[(form,name,expected) for form in forms for name,expected in
                (('direct',True),('alias',False),('redirect',False),('permitted-alias',True),
                 ('allowed',True),('race',False))]
            for form,name,expected in cases:
                with self.subTest(form=form,name=name):
                    raw=Audit();audit=AuditLatch(raw);loader=Loader(audit)
                    checkbox=CheckBox();checkbox.audit=audit;session=Session()
                    policy=root/(name+'.json')
                    def grants(rights):
                        policy.write_text(json.dumps({'repositories':{
                            'denied':{'kind':'workspace','humans':{session.principal:[]},'worker':['read']},
                            'race':{'kind':'workspace','humans':{session.principal:rights},'worker':['read']}}}))
                        policy.chmod(0o600)
                    grants(['read']);race=lambda:grants([])
                    repos=tuple(GitHubRepository(audit,loader,checkbox,owner='owner',repository=repository,
                        token='fixture-token',local_git_policy=policy) for repository in ('denied','race'))
                    from maple.gh_api import _communicate as communicate
                    process_outputs=[]
                    async def observe(process,stdin):
                        output=await communicate(process,stdin)
                        process_outputs.append(tuple(part.decode('utf-8','replace') for part in output))
                        return output
                    with patch('maple.github_account._readonly_file',return_value=wrapper),\
                            patch('maple.github_account._communicate',side_effect=observe),\
                            patch.dict(os.environ,{'SSL_CERT_FILE':str(certificate)}):
                        reader=GitHubAccount(audit,loader,checkbox,principal=session.principal,
                            session_resolver=session,binary=wrapper,
                            binary_sha256=hashlib.sha256(wrapper.read_bytes()).hexdigest(),
                            token='fixture-token',repositories=repos)
                        command=(['repo','view','owner/'+name,'--json','isPrivate,defaultBranchRef']
                            if form==('repo','view') else [form[0],form[1],
                                *(['7'] if form[1]=='view' else []),'--repo','owner/'+name,'--json','number,title'])
                        events=[e async for e in reader.stream(parse_read(packet(command)))]
                    self.assertEqual(events[0]['exit_code'],0 if expected else 1,{'process':process_outputs,'calls':calls[-4:]})
                    self.assertEqual(events[0]['outcome_observed'],expected)
                    outputs=[json.loads(base64.b64decode(v['raw_base64']))
                             for k,v in raw.rows if k=='effect_result']
                    if expected:
                        data=b''.join(base64.b64decode(e['data_base64']) for e in events if e.get('stream')=='stdout')
                        wanted=({'isPrivate':True,'defaultBranchRef':{'name':'main'}} if form==('repo','view')
                            else {'number':7,'title':'Fixture'})
                        self.assertEqual(json.loads(data),[wanted] if form[1]=='list' else wanted)
                        self.assertEqual(outputs[-1]['actual_repository'],
                            {'owner':'owner','repository':'allowed' if name=='permitted-alias' else name})
                    else:
                        self.assertNotIn('stdout',[e.get('stream') for e in events])
                        self.assertEqual(outputs[-1]['observation'],'gh_read_unverified')
                        self.assertEqual(outputs[-1]['reason'],'permission_changed')
                        self.assertNotIn('owner/denied',json.dumps(outputs))
                        self.assertNotIn('stdout_base64',outputs[-1])
            self.assertEqual(protocol_errors,[])
            self.assertTrue(any(path=='/api/graphql/renamed' for path,_ in calls))
        finally:
            await runner.cleanup()


if __name__=='__main__': unittest.main()
