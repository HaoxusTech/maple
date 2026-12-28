"""Exercise two session-bound governance proposals through the shared assembly."""

import asyncio
import hashlib
import base64
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditClient, CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient, CheckBoxServer
from maple.gh_api import GhApiRunner, GhPrCreateSpec
from maple.gh_command_transport import GhCommandClient, GhExecutorServer
from maple.gh_pr_queries import PULL_REQUEST_CREATE, PULL_REQUEST_FOR_BRANCH, REPOSITORY_INFO
from maple.github_relay import GitHubRelayClient, GitHubRelayUncertain
from maple.github_repository import GitHubRepository
from maple.github_rules_proposals import GitHubRulesProposals
from maple.native_user_sessions import PostgresNativeUserSessions, SlackConversation
from maple.shared_user_runtime import SharedUserRuntimeFactory, SkillRoutePaths, UserRuntimePaths
from maple.slack_receipts_postgres import PostgresSlackReceipts
from maple.worker_transport import WorkerServer
from test_mediation import CheckBox, Loader
import test_postgres_bootstrap as bootstrap_tests
from test_slack_coordination import Client
from test_slack_receipts_postgres import Audit


@unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN') and Path('/usr/bin/gh').is_file()
                     and Path('/usr/bin/openssl').is_file(), 'Disposable PostgreSQL and native gh required')
class SharedProposalJourneyTest(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = bootstrap_tests.PostgresBootstrapTest.asyncSetUp
    cleanup_postgres = bootstrap_tests.PostgresBootstrapTest.cleanup_postgres
    provision = bootstrap_tests.PostgresBootstrapTest.provision
    secret = bootstrap_tests.PostgresBootstrapTest.secret

    async def test_two_users_stage_and_open_proposals_then_replay_after_restart(self):
        async with asyncio.timeout(240):
            await self.exercise_two_users()

    async def exercise_two_users(self):
        await self.provision()
        sessions=await PostgresNativeUserSessions.open(self.secret('inkbox'),thread_scoped=True,allow_insecure_loopback_fixture=True)
        receipts=await PostgresSlackReceipts.open(self.secret('inkbox'),team_id='T1',bot_id='B1',
            principal='alice@example.org',allow_insecure_loopback_fixture=True)
        raw=Audit(); audit_path=self.root/'audit.sock'
        audit_server=await CheckBoxAuditServer(AuditLatch(raw),peer_uid=os.getuid()).listen(audit_path)
        audit=AuditLatch(CheckBoxAuditClient(audit_path,peer_uid=os.getuid()))
        policy=Loader(audit); reviewer=CheckBox(); checkbox_path=self.root/'checkbox.sock'
        checkbox_server=await CheckBoxServer(reviewer,policy,audit,peer_uid=os.getuid()).listen(checkbox_path)
        checkbox=CheckBoxClient(checkbox_path,audit,peer_uid=os.getuid())
        base='a'*40; base_tree='b'*40; calls=[]; refs={}; trees={}
        async def github(request):
            body=await request.read()
            self.assertEqual(request.headers.get('Authorization'),'Bearer fixture-secret')
            calls.append((request.method,request.path,body))
            parts=request.path.split('/')
            repo=parts[3] if len(parts)>3 and parts[1:3]==['repos','owner'] else 'maple-governance'
            prefix='/repos/owner/'+repo+'/'
            path=request.path.removeprefix(prefix)
            value=json.loads(body) if body else None
            if request.method=='GET' and request.path=='/repos/owner/maple-governance':
                return web.json_response({'default_branch':'main'})
            if request.path=='/graphql':
                query=value['query']
                if query==REPOSITORY_INFO:
                    repo=value['variables']['name']
                    return web.json_response({'data':{'repository':{'id':'R_'+repo,'name':repo,
                        'owner':{'login':'owner'},'hasIssuesEnabled':True,'description':'','hasWikiEnabled':True,
                        'viewerPermission':'WRITE','defaultBranchRef':{'name':'main'},'parent':None,
                        'mergeCommitAllowed':True,'rebaseMergeAllowed':True,'squashMergeAllowed':True}}})
                if query==PULL_REQUEST_FOR_BRANCH:
                    return web.json_response({'data':{'repository':{'pullRequests':{'nodes':[]},
                                                                     'defaultBranchRef':{'name':'main'}}}})
                if query==PULL_REQUEST_CREATE:
                    head=value['variables']['input']['headRefName']
                    repo=value['variables']['input']['repositoryId'].removeprefix('R_')
                    return web.json_response({'data':{'createPullRequest':{'pullRequest':{'id':'PR_'+head,
                        'url':'https://github.com/owner/'+repo+'/pull/'+('1' if head=='alice' else '2')}}}})
                raise AssertionError('Unexpected GraphQL operation')
            if request.method=='GET' and path=='git/commits/'+base:
                return web.json_response({'sha':base,'tree':{'sha':base_tree}})
            if request.method=='POST' and path=='git/trees':
                sha={'alice.txt':'c','bob.txt':'d','skill-alice.txt':'1','private-alice.txt':'3'}[value['tree'][0]['path']]*40; trees[sha]=value
                return web.json_response({'sha':sha},status=201)
            if request.method=='POST' and path=='git/commits':
                sha={'c':'e','d':'f','1':'2','3':'4'}[value['tree'][0]]*40
                return web.json_response({'sha':sha,'tree':{'sha':value['tree']},
                                          'parents':[{'sha':base}]},status=201)
            if request.method=='POST' and path=='git/refs':
                refs[value['ref'].removeprefix('refs/heads/')]=value['sha']
                return web.json_response({'ref':value['ref']},status=201)
            if request.method=='GET' and path.startswith('git/ref/heads/'):
                name=path.removeprefix('git/ref/heads/')
                return web.json_response({'ref':'refs/heads/'+name,
                    'url':'https://api.github.com/repos/owner/'+repo+'/git/refs/heads/'+name,
                    'object':{'type':'commit','sha':base if name=='main' else refs[name]}})
            raise AssertionError('Unexpected GitHub request: '+request.method+' '+request.path)
        app=web.Application(); app.router.add_route('*','/{path:.*}',github)
        provider=web.AppRunner(app); await provider.setup()
        site=web.TCPSite(provider,'127.0.0.1',0); await site.start()
        origin='http://127.0.0.1:'+str(site._server.sockets[0].getsockname()[1])
        common=dict(owner='owner',token='fixture-secret',origin=origin,allow_loopback_fixture=True)
        workspace=GitHubRepository(audit,checkbox,checkbox,repository='workspace',**common)
        rules=GitHubRulesProposals(audit,checkbox,checkbox,repository='maple-governance',**common)
        skills=GitHubRulesProposals(audit,checkbox,checkbox,repository='maple-shared-skills',**common)
        private=GitHubRulesProposals(audit,checkbox,checkbox,repository='private-skills',**common)
        conversation=SlackConversation('D1','123.45')
        def paths_for(*,principal,user_id,conversation=None):
            def p(name): return self.root/(user_id+'-'+name)
            return UserRuntimePaths(worker=p('worker'),events=p('events'),composer=p('composer'),model=p('worker-mount')/'model',chat_model=p('chat-mount')/'model',
                web=p('web'),health=p('health'),state=p('state'),health_state=p('health-state'),github=p('github'),
                gh_command=p('command'),gh_executor=p('executor'),gh_relay=p('relay'),rules_proposal=p('rules'),
                gh_rules_executor=p('rules-executor'),gh_rules_relay=p('rules-relay'),skills_proposal=p('skills'),
                gh_skills_executor=p('skills-executor'),gh_skills_relay=p('skills-relay'),
                extra_skills=(SkillRoutePaths('owner','private-skills',p('private'),p('private-executor'),
                                              p('private-relay')),))
        @asynccontextmanager
        async def provision(*,paths,**kwargs):
            # Use real gh with the fixture relay. Docker isolation is checked separately.
            extra=paths.extra_skills[0]
            routes={str(paths.gh_rules_executor):('maple-governance',paths.gh_rules_relay),
                    str(paths.gh_skills_executor):('maple-shared-skills',paths.gh_skills_relay),
                    str(extra.executor):('private-skills',extra.relay)}
            async def start(*,executor_path):
                repo,relay=routes[executor_path]
                if Path(executor_path).exists(): return
                runner=object.__new__(GhApiRunner); runner.binary=Path('/usr/bin/gh')
                runner.relay=GitHubRelayClient(relay)
                executor=GhExecutorServer(runner,owner='owner',repository=repo,inkbox_uid=os.getuid()+10003)
                servers.append(await executor.listen(Path(executor_path)))
            yield start
        factory_settings=dict(
            inbox_secret=self.secret('inkbox'),reply_secret=self.secret('inkbox'),bot_token='xoxb-fixture',
            team_id='T1',bot_id='B1',model_endpoint=origin+'/v1/responses',model_token=None,
            reply_endpoint=origin+'/api/chat.postMessage',identity_endpoint=origin+'/api/users.info',
            sandbox_uid=os.getuid(),sandbox_gid=os.getgid(),allow_loopback_fixture=True,allow_same_uid_fixture=True,
            github_repository=workspace,gh_executor_uid=os.getuid()+10003,gh_executor_gid=os.getgid()+10012)
        with self.assertRaisesRegex(ValueError,'separate trusted protected repository'):
            SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
                **factory_settings,rules_repository=rules,skills_repository=rules)
        other_actor=GitHubRulesProposals(audit,checkbox,checkbox,owner='owner',repository='maple-shared-skills',
            token='other-actor',origin=origin,allow_loopback_fixture=True)
        with self.assertRaisesRegex(ValueError,'same shared GitHub service identity'):
            SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
                **factory_settings,rules_repository=rules,skills_repository=other_actor)
        factory=SharedUserRuntimeFactory(Client(),audit,checkbox,sessions,paths_for,provision,
            **factory_settings,rules_repository=rules,skills_repository=skills,
            additional_skills_repositories=(private,))
        users=[('U1','alice@example.org','00000000-0000-4000-8000-000000000001','alice','1'*32),
               ('U2','bob@example.org','00000000-0000-4000-8000-000000000002','bob','2'*32)]
        scopes=[]; servers=[]; worker_servers=[]; supervisors=[]; workers={}; runtimes={}; patcher=None
        class Worker:
            def __init__(self,thread): self.thread=thread
            async def session_identity(self): return self.thread
            async def send(self,*args,**kwargs): raise AssertionError('No fixture message expected')
        # The fixture shares a process; these substituted peer identities do not prove OS isolation.
        def fixture_peer(writer):
            sock=writer.get_extra_info('socket')
            names=(str(sock.getsockname()),str(sock.getpeername()))
            return os.getuid()+10003 if any(name.endswith(('rules-executor','skills-executor','private-executor')) for name in names) else os.getuid()
        async def start_runtime(user,email,thread):
            scope=receipts.scope(principal=email,user_id=user,conversation=conversation); scopes.append(scope)
            runtime=await factory(scope=scope,principal=email,user_id=user,native_thread=thread,defer_worker=True)
            paths=paths_for(principal=email,user_id=user)
            servers.append(await runtime.rules_proposal_relay.listen(paths.rules_proposal))
            servers.append(await runtime.gh_rules_executor_relay.listen(paths.gh_rules_relay))
            supervisors.append(asyncio.create_task(runtime.rules_proposal_supervisor.run()))
            skill_route=runtime.additional_proposals[0]
            servers.append(await skill_route.relay.listen(paths.skills_proposal))
            servers.append(await skill_route.executor_relay.listen(paths.gh_skills_relay))
            supervisors.append(asyncio.create_task(skill_route.supervisor.run()))
            extra=paths.extra_skills[0]; private_route=runtime.additional_proposals[1]
            servers.append(await private_route.relay.listen(extra.proposal))
            servers.append(await private_route.executor_relay.listen(extra.relay))
            supervisors.append(asyncio.create_task(private_route.supervisor.run()))
            servers.append(await runtime.gh_command_gateway.listen(paths.gh_command))
            runtimes[user]=runtime
            return paths
        async def stage_and_open(user,email,thread,branch,pub,repo='maple-governance'):
            paths=paths_for(principal=email,user_id=user)
            relay=GitHubRelayClient(paths.skills_proposal if repo=='maple-shared-skills' else
                                    paths.extra_skills[0].proposal if repo=='private-skills' else paths.rules_proposal)
            spec=GhPrCreateSpec('owner',repo,'create-'+branch,branch,'main',
                                'Proposal '+branch,'Details',publication_id=pub)
            async def submit(name,method,path,value=None,**kwargs):
                result=await relay.request(request_id=pub+':'+name,method=method,path=path,
                    body=b'' if value is None else json.dumps(value).encode(),**kwargs)
                self.assertTrue(result['decision'],result)
            await submit('base-commit','GET','git/commits/'+base)
            await submit('tree','POST','git/trees',{'base_tree':base_tree,'tree':[
                {'path':branch+'.txt','mode':'100644','type':'blob','content':'proposal '+branch+'\n'}]})
            tree={'alice':'c','bob':'d','skill-alice':'1','private-alice':'3'}[branch]*40
            commit={'alice':'e','bob':'f','skill-alice':'2','private-alice':'4'}[branch]*40
            await submit('commit','POST','git/commits',{'message':'Fixture','tree':tree,'parents':[base]},
                         provenance={'base':pub+':base-commit','tree':pub+':tree'})
            await submit('branch','POST','git/refs',{'ref':'refs/heads/'+branch,'sha':commit},
                         provenance={'base':pub+':base-commit','tree':pub+':tree','commit':pub+':commit'})
            await submit('head','GET','git/ref/heads/'+branch,command_binding=spec.binding())
            await submit('base','GET','git/ref/heads/main',command_binding=spec.binding())
            command=GhCommandClient(paths.gh_command,peer_uid=os.getuid())
            argv=['pr','create','--repo','owner/'+repo,'--head',branch,'--base','main',
                  '--title','Proposal '+branch,'--body','Details']
            events=[event async for event in command.stream(argv,b'','create-'+branch,pub)]
            self.assertEqual(events[0]['exit_code'],0,events)
            output=b''.join(base64.b64decode(event['data_base64']) for event in events
                            if event['type']=='chunk' and event['stream']=='stdout')
            self.assertIn(('https://github.com/owner/'+repo+'/pull/'+('1' if branch=='alice' else '2')).encode(),output)
            return argv
        try:
            patcher=patch('maple.gh_command_transport._peer',side_effect=fixture_peer); patcher.start()
            for user,email,thread,branch,pub in users:
                bound=sessions.for_conversation(email=email,team_id='T1',user_id=user,conversation=conversation)
                await bound.bind(email=email,team_id='T1',user_id=user,thread_id=thread)
                workers[user]=Worker(thread)
                worker_servers.append(await WorkerServer(workers[user]).listen(paths_for(principal=email,user_id=user).worker))
                await start_runtime(user,email,thread)
            db=await __import__('asyncpg').connect(self.secret('inkbox').read_text().strip())
            try:
                suffix='-'+hashlib.sha256(conversation.storage_key.encode('ascii')).hexdigest()[:32]
                routes={'workspace':'workspace','requirements':'maple-governance',
                        'shared-skills':'maple-shared-skills',
                        paths_for(principal=users[0][1],user_id='U1').extra_skills[0].name:'private-skills'}
                rows=await db.fetch('SELECT queue,principal,value FROM maple_github_outbox.principal_bindings')
                self.assertEqual({(row['queue'],row['principal']):json.loads(bytes(row['value']))['repository']
                                  for row in rows},
                                 {(name+suffix,email):repo for name,repo in routes.items() for _,email,*_ in users})
                self.assertFalse(await db.fetchval('SELECT EXISTS(SELECT 1 FROM maple_github_outbox.jobs)'))
            finally: await db.close()
            completed=await asyncio.gather(*(stage_and_open(*item) for item in users))
            skills_argv=await stage_and_open(*users[0][:3],'skill-alice','3'*32,'maple-shared-skills')
            private_argv=await stage_and_open(*users[0][:3],'private-alice','4'*32,'private-skills')
            for user,email,_,_,_ in users:
                command=GhCommandClient(paths_for(principal=email,user_id=user).gh_command,peer_uid=os.getuid())
                events=[event async for event in command.stream(
                    ['api','repos/owner/maple-governance','--jq','.default_branch'],b'','metadata-'+user)]
                self.assertEqual(events[0]['exit_code'],0,events)
                output=b''.join(base64.b64decode(event['data_base64']) for event in events
                                if event['type']=='chunk' and event['stream']=='stdout')
                self.assertEqual(output,b'main\n')
            self.assertEqual(set(refs),{'alice','bob','skill-alice','private-alice'})
            self.assertEqual({entry['tree'][0]['content'] for entry in trees.values()},
                             {'proposal alice\n','proposal bob\n','proposal skill-alice\n','proposal private-alice\n'})
            # Inspect the observations after the CheckBox audit transport, not
            # just the outbox payload or the agent's claim.
            audit_records=[]
            for kind,raw_event in raw.events:
                if kind!='checkbox_observation': continue
                envelope=json.loads(raw_event)
                if envelope['kind'] in ('agent_request','checkbox_decision','effect_result'):
                    audit_records.append((envelope['kind'],json.loads(base64.b64decode(envelope['raw_base64']))))
            requests={row['request_id']:row for kind,row in audit_records if kind=='agent_request'}
            decisions={row['request_id']:row for kind,row in audit_records if kind=='checkbox_decision'}
            outcomes={row['request_id']:row for kind,row in audit_records if kind=='effect_result'}
            matched=set(requests)&set(decisions)&set(outcomes)
            self.assertTrue(matched)
            observed_scopes=set()
            for request_id in matched:
                request,decision,outcome=requests[request_id],decisions[request_id],outcomes[request_id]
                scope=(request['principal'],request['native_session_id'])
                self.assertEqual(decision['native_session_id'],scope[1])
                self.assertEqual(outcome['native_session_id'],scope[1])
                observed_scopes.add(scope)
            self.assertEqual(observed_scopes,{(item[1],item[2]) for item in users})
            for _,email,_,branch,_ in users:
                observed=[item.content for material in reviewer.material if material.bound.principal==email
                          for item in material.files]
                self.assertIn(('proposal '+branch+'\n').encode(),observed)
                self.assertNotIn(('proposal '+('bob' if branch=='alice' else 'alice')+'\n').encode(),observed)
            before=len(calls)
            for user,email,thread,branch,pub in users:
                relay=GitHubRelayClient(paths_for(principal=email,user_id=user).rules_proposal)
                for operation,method,path,body in (
                    ('main','PATCH','git/refs/heads/main',{'sha':base,'force':False}),
                    ('merge','PUT','pulls/1/merge',{}),('review','POST','pulls/1/reviews',{'event':'APPROVE'})):
                    denied=await relay.request(request_id='deny-'+branch+'-'+operation,method=method,path=path,
                                               body=json.dumps(body).encode())
                    self.assertFalse(denied['decision'])
                skill_relay=GitHubRelayClient(paths_for(principal=email,user_id=user).skills_proposal)
                for operation,method,path,body in (
                    ('main','PATCH','git/refs/heads/main',{'sha':base,'force':False}),
                    ('merge','PUT','pulls/1/merge',{}),('review','POST','pulls/1/reviews',{'event':'APPROVE'})):
                    denied=await skill_relay.request(request_id='skills-deny-'+branch+'-'+operation,
                        method=method,path=path,body=json.dumps(body).encode())
                    self.assertFalse(denied['decision'])
                private_relay=GitHubRelayClient(paths_for(principal=email,user_id=user).extra_skills[0].proposal)
                for operation,method,path,body in (
                    ('main','PATCH','git/refs/heads/main',{'sha':base,'force':False}),
                    ('merge','PUT','pulls/1/merge',{}),('review','POST','pulls/1/reviews',{'event':'APPROVE'})):
                    denied=await private_relay.request(request_id='private-deny-'+branch+'-'+operation,
                        method=method,path=path,body=json.dumps(body).encode())
                    self.assertFalse(denied['decision'])
            bob=GitHubRelayClient(paths_for(principal='bob@example.org',user_id='U2').rules_proposal)
            foreign=await bob.request(request_id='foreign-provenance',method='POST',path='git/commits',
                body=json.dumps({'message':'Foreign','tree':'c'*40,'parents':[base]}).encode(),
                provenance={'base':'1'*32+':base-commit','tree':'1'*32+':tree'})
            self.assertFalse(foreign['decision'])
            alice_skills=GitHubRelayClient(paths_for(principal='alice@example.org',user_id='U1').skills_proposal)
            cross_repo=await alice_skills.request(request_id='foreign-repository-provenance',method='POST',
                path='git/commits',body=json.dumps({'message':'Foreign','tree':'c'*40,'parents':[base]}).encode(),
                provenance={'base':'1'*32+':base-commit','tree':'1'*32+':tree'})
            self.assertFalse(cross_repo['decision'])
            binary=await alice_skills.request(request_id='binary-skill',method='POST',path='git/blobs',
                body=json.dumps({'encoding':'base64','content':base64.b64encode(b'\x89PNG\x00').decode()}).encode())
            self.assertFalse(binary['decision'])
            command=GhCommandClient(paths_for(principal='bob@example.org',user_id='U2').gh_command,
                                    peer_uid=os.getuid())
            refused=[event async for event in command.stream(
                ['api','repos/other/unknown/branches/main'],b'','wrong-repository')]
            self.assertEqual(refused[0]['type'],'refused')
            reviewer.raw=b'{"decision":false,"explaination":"Fixture denial","mutating":false}'
            denied=await bob.request(request_id='policy-denied',method='GET',path='git/commits/'+base,body=b'')
            self.assertFalse(denied['decision'])
            bob_skills=GitHubRelayClient(paths_for(principal='bob@example.org',user_id='U2').skills_proposal)
            denied=await bob_skills.request(request_id='skills-policy-denied',method='GET',path='git/commits/'+base,body=b'')
            self.assertFalse(denied['decision'])
            reviewer.raw=b'{"decision":true,"explaination":"Allowed for fixture","mutating":true}'
            workers['U1'].thread=users[1][2]
            alice=GitHubRelayClient(paths_for(principal='alice@example.org',user_id='U1').rules_proposal)
            with self.assertRaises(GitHubRelayUncertain):
                await alice.request(request_id='changed-session',method='GET',path='git/commits/'+base,body=b'')
            workers['U1'].thread=users[0][2]
            self.assertEqual(len(calls),before)
            db=await __import__('asyncpg').connect(self.secret('inkbox').read_text().strip())
            try:
                rows=await db.fetch("SELECT principal,payload FROM maple_github_outbox.jobs WHERE queue=$1",'requirements'+suffix)
                self.assertEqual({(row['principal'],json.loads(bytes(row['payload']))['native_session_id']) for row in rows},
                                 {(item[1],item[2]) for item in users})
                skills_rows=await db.fetch("SELECT principal,payload FROM maple_github_outbox.jobs WHERE queue=$1",'shared-skills'+suffix)
                self.assertIn((users[0][1],users[0][2]),{(row['principal'],json.loads(bytes(row['payload']))['native_session_id'])
                                                          for row in skills_rows})
                private_rows=await db.fetch('SELECT principal,payload FROM maple_github_outbox.jobs WHERE queue=$1',
                                            paths_for(principal=users[0][1],user_id='U1').extra_skills[0].name+suffix)
                self.assertIn((users[0][1],users[0][2]),{(row['principal'],json.loads(bytes(row['payload']))['native_session_id'])
                                                         for row in private_rows})
            finally: await db.close()
            for task in supervisors: task.cancel()
            await asyncio.gather(*supervisors,return_exceptions=True); supervisors.clear()
            await runtimes['U1'].rules_proposal_relay.outbox.enqueue(request_id='restart-pending',
                method='GET',path='git/commits/'+base,body=b'')
            for server in servers: server.close(); await server.wait_closed()
            servers.clear()
            for user,email,_,_,_ in users:
                paths=paths_for(principal=email,user_id=user)
                for path in (paths.rules_proposal,paths.gh_rules_relay,paths.gh_rules_executor,
                             paths.skills_proposal,paths.gh_skills_relay,paths.gh_skills_executor,paths.gh_command,
                             paths.extra_skills[0].proposal,paths.extra_skills[0].relay,paths.extra_skills[0].executor):
                    path.unlink(missing_ok=True)
            for item in users: await factory.release(item[0],conversation=conversation)
            # Recreate both owners, then replay the same command IDs without a second PR effect.
            for item in users: await start_runtime(*item[:3])
            resumed=await GitHubRelayClient(paths_for(principal=users[0][1],user_id='U1').rules_proposal).request(
                request_id='restart-pending',method='GET',path='git/commits/'+base,body=b'')
            self.assertTrue(resumed['decision'])
            self.assertEqual(len(calls),before+1)
            for argv,(_,email,_,branch,pub) in zip(completed,users):
                command=GhCommandClient(paths_for(principal=email,user_id='U1' if branch=='alice' else 'U2').gh_command,
                                        peer_uid=os.getuid())
                events=[event async for event in command.stream(argv,b'','create-'+branch,pub)]
                self.assertEqual(events[0]['exit_code'],0,events)
            command=GhCommandClient(paths_for(principal=users[0][1],user_id='U1').gh_command,peer_uid=os.getuid())
            replay=[event async for event in command.stream(skills_argv,b'','create-skill-alice','3'*32)]
            self.assertEqual(replay[0]['exit_code'],0,replay)
            replay=[event async for event in command.stream(private_argv,b'','create-private-alice','4'*32)]
            self.assertEqual(replay[0]['exit_code'],0,replay)
            self.assertEqual(len(calls),before+1)
        finally:
            if patcher is not None: patcher.stop()
            for server in servers: server.close()
            for server in servers: await server.wait_closed()
            for server in worker_servers: server.close()
            for server in worker_servers: await server.wait_closed()
            for task in supervisors: task.cancel()
            await asyncio.gather(*supervisors,return_exceptions=True)
            for item in users: await factory.release(item[0],conversation=conversation)
            for scope in scopes: await scope.close()
            await provider.cleanup(); checkbox_server.close(); audit_server.close()
            await checkbox_server.wait_closed(); await audit_server.wait_closed()
            await receipts.close(); await sessions.close()
