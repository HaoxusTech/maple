"""Exercise the assembled InkBox gh sockets with synthetic external peers.

The Sandbox, InkBox and real gh executor use separate network-disabled roles.
Slack, GitHub, policy, review and credentials are fixtures, not live services.
"""

import argparse

from scripts.qualify_gh_command_roles import EXECUTOR, SANDBOX
from scripts.qualify_native_gh_roles import qualify


INKBOX = r'''
import asyncio, hashlib, json, os, sys
from aiohttp import web
from maple.audit_journal import AuditJournal
from maple.audit_latch import AuditLatch
from maple.checkbox_audit import CheckBoxAuditServer
from maple.checkbox_transport import CheckBoxClient
from maple.gh_command_transport import GhCommandGateway, GhExecutorClient
from maple.github_outbox import GitHubOutbox
from maple.github_outbox_supervision import GitHubOutboxSupervisor
from maple.github_relay import GitHubRelay
from maple.github_repository import GitHubRepository
from maple.governed_model import GovernedModel
from maple.inkbox_runtime import InkBoxRuntime
from maple.model_relay import ModelRelay
from maple.rules_publish import RulesPublisher
from maple.rules_reader import GiteaRulesReader
from maple.rules_snapshot import RulesSnapshot
from maple.slack_receipts import SlackReceipts
from maple.slack_reply_outbox import SlackReplyOutbox
from maple.slack_reply_service import build_reply_service
from maple.worker_event_inbox import WorkerEventInbox

async def main():
    calls=[]
    async def endpoint(request):
        calls.append((request.method,request.raw_path,await request.read(),request.headers.get('Authorization')))
        return web.json_response({'number':7,'html_url':'https://example.org/pull/7'},status=201)
    app=web.Application(); app.router.add_route('*','/{path:.*}',endpoint)
    web_runner=web.AppRunner(app); await web_runner.setup()
    site=web.TCPSite(web_runner,'127.0.0.1',0); await site.start(); port=site._server.sockets[0].getsockname()[1]
    journal=AuditJournal('/trusted/audit'); audit=AuditLatch(journal)
    principal='fixture@example.org'
    rules=GiteaRulesReader('http://127.0.0.1:1','fixture',audit,owner='owner',repository='rules',branch='main',
        repository_id=1,human_reviewers=frozenset({1}),cache='/trusted',allow_local_http=True)
    async def load():
        content=b'fixture rules'; return RulesSnapshot('a'*40,'b'*40,hashlib.sha256(content).hexdigest(),content)
    rules.load_current=load
    publisher=object.__new__(RulesPublisher); publisher.audit=audit; publisher.reader=rules
    async def publish(): pass
    publisher.publish=publish
    checkbox=CheckBoxClient('/check-channel/check.sock',audit,peer_uid=10002)
    reviews=[]
    async def review(material):
        reviews.append(material); assert material.bound.justification==b''
        allowed=json.loads(material.bound.request)['destination'].endswith('/pulls')
        return json.dumps({'decision':allowed,'explaination':'' if allowed else 'fixture denial','mutating':True}).encode()
    checkbox.review=review
    audit_server=CheckBoxAuditServer(audit,peer_uid=10002)
    model=GovernedModel(audit,rules,checkbox,endpoint='http://127.0.0.1:1/v1/responses',allow_loopback_fixture=True)
    model_relay=ModelRelay(model,audit,principal=principal)
    class SlackClient:
        def __init__(self):
            self.on_message_listeners=[]; self.message_listeners=[]; self.socket_mode_request_listeners=[]
    receipts=SlackReceipts('/trusted/receipts')
    inbox=WorkerEventInbox('/trusted/inbox',audit,principal=principal)
    replies=SlackReplyOutbox('/trusted/replies',audit,principal=principal,team_id='T1',bot_id='B1')
    slack=build_reply_service(SlackClient(),receipts,inbox,replies,audit,rules,checkbox,
        bot_token='xoxb-fixture',team_id='T1',bot_id='B1',principal=principal,
        worker_socket='/worker/input.sock',event_socket='/worker/events.sock',composer_socket='/worker/chat.sock',
        worker_peer_uid=10000)
    async def idle(): await asyncio.Event().wait()
    slack.run=idle
    repo=GitHubRepository(audit,rules,checkbox,owner='owner',repository='workspace',token='fixture-secret',
                          origin=f'http://127.0.0.1:{port}',allow_loopback_fixture=True)
    outbox=GitHubOutbox('/trusted/github-outbox',repo,audit,principal=principal,retry_delay=0)
    supervisor=GitHubOutboxSupervisor(outbox,audit,idle_delay=.01)
    github=GitHubRelay(repo,audit,principal=principal,outbox=outbox)
    executor_relay=GitHubRelay(repo,audit,principal=principal,outbox=outbox)
    executor=GhExecutorClient('/check-channel/gh.sock',owner='owner',repository='workspace',peer_uid=10003)
    command=GhCommandGateway(executor,audit,principal=principal,owner='owner',repository='workspace',sandbox_uid=10000)
    runtime=InkBoxRuntime(publisher,checkbox,audit_server,model_relay,slack,audit,
        state_directory='/trusted/socket-state',audit_socket='/governor-gateway/audit.sock',
        model_socket='/relay/model.sock',
        github_relay=github,github_socket='/relay/workspace.sock',github_supervisor=supervisor,
        health_socket='/relay/health.sock',health_state_directory='/trusted/health-state',
        sandbox_uid=10000,sandbox_gid=10010,gh_command_gateway=command,gh_command_socket='/relay/gh.sock',
        gh_executor_relay=executor_relay,gh_executor_relay_socket='/relay/github.sock',gh_executor_gid=10012)
    stop=asyncio.Event(); ready=asyncio.Event(); task=asyncio.create_task(runtime.run(stop,ready=ready))
    try:
        waiting=asyncio.create_task(ready.wait())
        done,_=await asyncio.wait((task,waiting),timeout=25,return_when=asyncio.FIRST_COMPLETED)
        if task in done: await task
        if not ready.is_set(): raise RuntimeError('InkBox runtime did not become ready')
        await waiting
        print(json.dumps({'ready':'inkbox'}),flush=True)
        assert (await asyncio.to_thread(sys.stdin.readline)).strip()=='finish'
        assert len(calls)==1
        method,path,body,authorization=calls[0]
        assert (method,path,authorization)==('POST','/repos/owner/workspace/pulls','Bearer fixture-secret')
        assert json.loads(body)=={'title':'Fixture PR','head':'feature','base':'main'}
        assert len(reviews)==2 and all(item.bound.principal==principal for item in reviews)
        assert outbox.db.execute("SELECT COUNT(*) FROM jobs WHERE state='confirmed'").fetchone()[0]==2
        kinds=[row[0] for row in journal.db.execute('SELECT kind FROM observations ORDER BY sequence')]
        assert {'inkbox_socket_bound','gh_command_ingress','gh_command_executor_event','gh_command_refused',
                'inkbox_socket_peer_refused','github_relay_request','checkbox_decision','github_http_response'} <= set(kinds)
        assert kinds.index('gh_command_ingress')<kinds.index('github_relay_request')<kinds.index('github_http_request')
        print('Assembled InkBox supervised the command and executor relay and audited fixture GitHub work.',flush=True)
    finally:
        stop.set(); await asyncio.wait_for(task,15)
        outbox.close(); replies.close(); inbox.close(); receipts.close()
        await journal.close(); await web_runner.cleanup()
asyncio.run(main())
'''


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image'); parser.add_argument('gh_binary')
    args=parser.parse_args()
    qualify(args.image,args.gh_binary,inkbox_code=INKBOX,executor_code=EXECUTOR,sandbox_code=SANDBOX)
