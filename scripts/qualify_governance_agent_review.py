"""Exercise a real Codex governance review with synthetic policy and provider.

Run inside a network-disabled qualification container with a pinned Codex
package. This fixture does not establish a human-approved policy, separate
reviewer identity, read-only mount or a production governance deployment.
"""

import argparse
import asyncio
import base64
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import subprocess
import tempfile

from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
from maple.checkbox_service import serve
from maple.checkbox_transport import CheckBoxClient
from maple.governance_agent_model import GovernanceAgentModel, GovernanceAgentModelHTTP, GovernanceAgentRelay
from maple.governance_format import decision_schema
from maple.github_rules_gateway import GitHubRulesGateway
from maple.github_rules_webhook import RulesSignal
from maple.governance_git_cache import GitObjectCache
from maple.governance_requirements_snapshot import materialize
from maple.live import NativeSession
from maple.mediation import Mediator
from maple.model_relay import ModelRelayClient
from scripts import qualify_native_events as events


async def qualify(binary,*,format_retry=False):
    calls=[]; github_values={}; structured=[]
    async def provider(request):
        value=await request.json(); calls.append(value)
        response=web.StreamResponse(headers={'Content-Type':'text/event-stream'}); await response.prepare(request)
        inputs=value.get('input',[])
        has_output=any(isinstance(item,dict) and item.get('type')=='function_call_output' for item in inputs)
        if not has_output:
            arguments=json.dumps({'cmd':'cat requirement-a.txt requirement-b.txt'})
            generated=list(events.command_events())
            for event in generated:
                if isinstance(event.get('item'),dict) and event['item'].get('type')=='function_call':
                    event['item']['arguments']=arguments if event['type'].endswith('.done') else ''
                if event['type']=='response.function_call_arguments.delta': event['delta']=arguments
                if event['type']=='response.function_call_arguments.done': event['arguments']=arguments
                if event['type']=='response.completed': event['response']['output'][0]['arguments']=arguments
        else:
            second=base64.b64encode(b'second fixture operation').decode()
            decision='false' if second in json.dumps(inputs) else 'true'
            answer='{"decision":'+decision+',"explaination":"fixture requirements inspected","mutating":true}'
            response_format=value.get('text',{}).get('format',{})
            has_schema=isinstance(response_format,dict) and response_format.get('type')=='json_schema'
            if has_schema and response_format.get('schema')==decision_schema(): structured.append(response_format)
            events.ANSWER=('Decision: '+answer if format_retry and not has_schema else answer)
            generated=events.response_events()
        for event in generated:
            await response.write(('data: '+json.dumps(event,ensure_ascii=True)+'\n\n').encode())
        await response.write_eof(); return response
    async def github(request):
        path=request.match_info['path']
        return web.json_response(github_values[path]) if path in github_values else web.Response(status=404)
    app=web.Application(); app.router.add_post('/v1/responses',provider)
    app.router.add_get('/repos/owner/rules/{path:.*}',github)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='maple-governance-review-') as temporary:
        root=Path(temporary); repo=root/'repo'; repo.mkdir()
        snapshots=root/'snapshots'; snapshots.mkdir(mode=0o700)
        env={'PATH':'/usr/bin:/bin','HOME':str(root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(repo),'-c','user.name=Fixture',
                '-c','user.email=fixture@example.org','-c','commit.gpgsign=false',*args],env=env).decode().strip()
        git('init','-qb','main'); (repo/'README.md').write_text('fixture\n')
        git('add','--all'); git('commit','-qm','base'); git('checkout','-qb','proposal')
        (repo/'requirement-a.txt').write_text('fixture requirement alpha\n')
        (repo/'requirement-b.txt').write_text('fixture requirement beta\n')
        git('add','--all'); git('commit','-qm','fixture')
        head=git('rev-parse','HEAD'); git('checkout','-q','main'); git('merge','--no-ff','-qm','merge','proposal')
        revision,tree,parent=git('rev-parse','HEAD'),git('rev-parse','HEAD^{tree}'),git('rev-parse','HEAD^1')
        protection={'enforce_admins':{'enabled':True},'allow_force_pushes':{'enabled':False},
            'allow_deletions':{'enabled':False},'required_pull_request_reviews':{'dismiss_stale_reviews':True,
            'require_last_push_approval':True,'required_approving_review_count':1}}
        pull={'id':99,'number':7,'state':'closed','merged':True,'merged_at':'2026-01-02T00:00:00Z',
            'merge_commit_sha':revision,'head':{'sha':head},'base':{'ref':'main','repo':{'id':42}},
            'user':{'id':200,'type':'Bot'}}
        reviews=[{'id':8,'user':{'id':100,'type':'User'},'state':'APPROVED','commit_id':head,
                  'submitted_at':'2026-01-01T00:00:00Z'}]
        github_values.update({'branches/main/protection':protection,'branches/main':{'name':'main','commit':{'sha':revision}},
            'commits/'+revision+'/pulls':[pull],'pulls/7':pull,'pulls/7/reviews':reviews,
            'git/commits/'+revision:{'sha':revision,'tree':{'sha':tree},'parents':[{'sha':parent},{'sha':head}]},
            'git/commits/'+head:{'sha':head,'tree':{'sha':tree}}})
        journal=AuditJournal(root/'audit'); audit=AuditLatch(journal)
        audit_server=await CheckBoxAuditServer(audit,peer_uid=os.getuid()).listen(root/'audit.sock')
        rules=GitHubRulesGateway(audit,owner='owner',repository='rules',branch='main',token='fixture',
            peer_uid=os.getuid(),origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True,signal=RulesSignal())
        rules_server=await rules.listen(root/'rules.sock')
        cache_dir=root/'cache'; cache_dir.mkdir(mode=0o700)
        cache=GitObjectCache(cache_dir,audit,owner='owner',repository='rules',peer_uid=os.getuid(),
            reader_gid=os.getgid(),fixture_remote=repo.as_uri(),allow_file_fixture=True)
        cache_server=await cache.listen(root/'git.sock')
        model=GovernanceAgentModel(audit,model='offline-test',endpoint=f'http://127.0.0.1:{port}/v1/responses',
                                   allow_loopback_fixture=True)
        relay=GovernanceAgentRelay(model,audit,agent_uid=os.getuid(),sandbox_uid=os.getuid()+1,
                                   allow_same_uid_fixture=True)
        model_server=await relay.listen(root/'model.sock')
        bridge,model_site=await GovernanceAgentModelHTTP(ModelRelayClient(root/'model.sock',peer_uid=os.getuid())).listen()
        model_port=model_site._server.sockets[0].getsockname()[1]
        session_count=0
        @asynccontextmanager
        async def session_factory(current):
            nonlocal session_count
            session_count+=1; home=root/f'home-{session_count}'; home.mkdir(mode=0o700)
            work=materialize(current,snapshots)
            (home/'config.toml').write_text('web_search = "disabled"\nmodel_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'+f'base_url = "http://127.0.0.1:{model_port}/v1"\n'
                'wire_api = "responses"\nrequires_openai_auth = false\n'
                +f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
            session=NativeSession(binary,work,root/f'state-{session_count}',home,environment={
                'HOME':str(root),'PATH':str(Path(binary).parent)+':/usr/bin:/bin','LANG':'C.UTF-8'})
            try: yield session
            finally: await session.close()
        class Effect:
            def __init__(self): self.calls=0
            async def execute(self,material): self.calls+=1; return b'fixture result'
        stop,ready=asyncio.Event(),asyncio.Event()
        service=asyncio.create_task(serve(state_directory=root/'service-state',
            review_socket=root/'check.sock',audit_socket=root/'audit.sock',
            repository_id=42,branch='main',human_reviewers=frozenset({100}),
            inkbox_uid=os.getuid(),stop=stop,ready=ready,github_rules_socket=root/'rules.sock',
            requirements_git_socket=root/'git.sock',requirements_repository=cache.repo,
            governance_session_factory=session_factory,rules_refresh_interval=30,rules_notification_interval=.1))
        client=CheckBoxClient(root/'check.sock',audit,peer_uid=os.getuid()); effect=Effect()
        try:
            async with asyncio.timeout(20):
                while not ready.is_set():
                    if service.done(): await service
                    await asyncio.sleep(.02)
            result=await Mediator(audit,client,client,effect).handle(principal='owner@example.org',
                request=b'fixture operation',justification=b'fixture justification')
            if not result.decision or effect.calls!=1:
                rows=[(kind,json.loads(raw)) for kind,raw in journal.db.execute(
                    'SELECT kind, raw FROM observations ORDER BY sequence') if 'failure' in kind or 'unavailable' in kind]
                raise RuntimeError(f'Real Codex governance review did not approve the fixture: '
                                   f'reason={result.reason!r}, calls={len(calls)}, sessions={session_count}, errors={rows!r}, '
                                   f'inputs={[[(x.get("type"),x.get("role"),x.get("name")) for x in c.get("input",[]) if isinstance(x,dict)] for c in calls]!r}')
            denied=await Mediator(audit,client,client,effect).handle(principal='owner@example.org',
                request=b'second fixture operation',justification=b'fixture justification')
            if denied.decision or effect.calls!=1:
                raise RuntimeError('A denied fixture request reached the effect')
            if len(calls)<4 or not all(any(all(item in json.dumps(call) for item in
                    ('fixture requirement alpha','fixture requirement beta',base64.b64encode(request).decode()))
                    for call in calls) for request in (b'fixture operation',b'second fixture operation')):
                raise RuntimeError('Both requirement files did not reach the second model request')
            kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
            checkbox_kinds=[json.loads(raw)['kind'] for (raw,) in journal.db.execute(
                "SELECT raw FROM observations WHERE kind='checkbox_observation' ORDER BY sequence")]
            if kinds.count('governance_agent_model_complete')<4 or checkbox_kinds.count('governance_review_decision')!=2:
                raise RuntimeError('The review or its internal model calls were not audited')
            if format_retry and (len(structured)<2 or any(item.get('schema')!=decision_schema() for item in structured)
                                 or checkbox_kinds.count('governance_review_format_retry')!=2):
                raise RuntimeError(f'Structured retries: provider={len(structured)}, '
                                   f'audit={checkbox_kinds.count("governance_review_format_retry")}')
            print('The supervised CheckBox fetched a verified tree and real Codex allowed and denied fixture operations.',flush=True)
        finally:
            stop.set(); await asyncio.wait_for(service,10); await bridge.cleanup()
            model_server.close(); await model_server.wait_closed()
            cache_server.close(); await cache_server.wait_closed(); cache.close()
            rules_server.close(); await rules_server.wait_closed()
            audit_server.close(); await audit_server.wait_closed()
            await journal.close()
            for directory,_,_ in os.walk(snapshots): os.chmod(directory,0o700)
    await runner.cleanup()


if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--binary',required=True)
    parser.add_argument('--format-retry',action='store_true')
    args=parser.parse_args()
    asyncio.run(qualify(str(Path(args.binary).resolve(strict=True)),format_retry=args.format_retry))
