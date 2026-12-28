"""Review and open one Slack-native question modal within a caller's deadline."""

import asyncio
import base64
import json
import math
import re
import time
import uuid
from urllib.parse import urlsplit

import aiohttp

from .audit_latch import AuditLatch
from .mediation import EffectUncertain, Mediator, ReviewUnavailable
from .slack_question_action import QuestionAction
from .slack_question import matches_question_view, question_view_digest
from .worker_transport import _json


_LIMIT=1024*1024


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


class _ModalExecutor:
    def __init__(self,audit,endpoint,token,operation,fence):
        self.audit,self.endpoint,self.token,self.operation,self.fence=audit,endpoint,token,operation,fence

    async def execute(self,material):
        operation=_json(material.bound.request)
        if operation!=self.operation: raise ValueError('Reviewed modal differs from trusted context')
        body=_encode({'trigger_id':operation['trigger_id'],'view':operation['view']})
        await self.audit.record('slack_modal_http_request',_encode({'request_id':material.request_id,
            'destination':self.endpoint,'raw_base64':base64.b64encode(body).decode()}))
        if not self.fence['active'] or time.monotonic()>=self.fence['deadline'] or self.audit.failed:
            raise ValueError('Slack modal trigger deadline has elapsed')
        async with aiohttp.ClientSession(trust_env=False,auto_decompress=False) as session:
            if not self.fence['active'] or time.monotonic()>=self.fence['deadline'] or self.audit.failed:
                raise ValueError('Slack modal trigger deadline has elapsed')
            async with session.post(self.endpoint,data=body,headers={'Authorization':'Bearer '+self.token,
                    'Content-Type':'application/json','Accept-Encoding':'identity'},allow_redirects=False) as response:
                chunks=[]; size=0
                try:
                    async for chunk in response.content.iter_chunked(65536):
                        chunks.append(chunk); size+=len(chunk)
                        if size>=_LIMIT: raise ValueError('Slack modal response exceeded limit')
                except BaseException:
                    await self.audit.record('slack_modal_http_response_partial',_encode({'request_id':material.request_id,
                        'status':response.status,'raw_base64':base64.b64encode(b''.join(chunks)).decode()}))
                    raise
                raw=b''.join(chunks)
                await self.audit.record('slack_modal_http_response',_encode({'request_id':material.request_id,
                    'status':response.status,'raw_base64':base64.b64encode(raw).decode()}))
                if response.status!=200: raise ValueError('Slack modal response was not confirmed')
        result=_json(raw)
        if (not isinstance(result,dict) or result.get('ok') is not True
                or not matches_question_view(result.get('view'),operation['view'],operation['worker_event_id'],operation['team_id'])):
            raise ValueError('Slack modal content was not confirmed')
        return raw


class SlackQuestionModal:
    """Fixed Slack views.open sender; caller owns source verification and timing."""

    def __init__(self,audit,rules_loader,checkbox,*,team_id,token,
                 endpoint='https://slack.com/api/views.open',allow_loopback_fixture=False):
        url=urlsplit(endpoint); fixture=url.scheme=='http' and url.hostname in ('127.0.0.1','::1')
        if (not isinstance(audit,AuditLatch) or getattr(rules_loader,'audit',None) is not audit
                or not callable(getattr(rules_loader,'load_current',None))
                or not callable(getattr(checkbox,'review',None)) or getattr(checkbox,'audit',audit) is not audit
                or not isinstance(team_id,str) or not re.fullmatch(r'T[A-Z0-9]{1,31}',team_id)
                or not isinstance(token,str) or not re.fullmatch(r'xoxb-[A-Za-z0-9-]+',token)
                or url.username is not None or url.password is not None or url.query or url.fragment
                or not (endpoint=='https://slack.com/api/views.open' or
                        allow_loopback_fixture and fixture and url.path=='/api/views.open')):
            raise ValueError('Invalid trusted Slack modal configuration')
        self.audit,self.rules_loader,self.checkbox=audit,rules_loader,checkbox
        self.team_id,self.token,self.endpoint=team_id,token,endpoint
        self.pending={}

    async def close(self,*,timeout=1.0):
        """Bound cleanup of cancelled operations; report any task still running."""
        if type(timeout) not in (int,float) or not math.isfinite(timeout) or not 0<timeout<=5:
            raise ValueError('A bounded cleanup timeout is required')
        tasks=set(self.pending)
        if not tasks: return
        self.audit.failed=True
        for task in tasks:
            self.pending[task]['active']=False
            task.cancel()
        _,pending=await asyncio.wait(tasks,timeout=timeout)
        if pending: raise RuntimeError('Slack modal cleanup remains unconfirmed')

    async def open(self,action,*,deadline):
        """Review one resolved action before its monotonic deadline; never retry it."""
        now=time.monotonic()
        if (not isinstance(action,QuestionAction) or type(deadline) not in (int,float) or not math.isfinite(deadline)
                or not now<deadline<=now+3 or not isinstance(action.view,dict)
                or action.view.get('type')!='modal' or action.view.get('callback_id')!='native_answers'
                or action.view.get('private_metadata')!=action.worker_event_id):
            raise ValueError('A resolved question and short monotonic deadline are required')
        view=_json(_encode(action.view))
        view_sha256=question_view_digest(view)
        operation={'method':'POST','destination':self.endpoint,'team_id':self.team_id,
                   'interaction_id':action.interaction_id,'worker_event_id':action.worker_event_id,
                   'principal':action.principal,'user_id':action.user_id,'channel':action.channel,
                   'thread_ts':action.thread_ts,'message_ts':action.message_ts,'trigger_id':action.trigger_id,
                   'view':view,'ingress_id':str(uuid.uuid4())}
        fence={'active':True,'deadline':deadline}
        executor=_ModalExecutor(self.audit,self.endpoint,self.token,operation,fence)
        async def run():
            await self.audit.record('slack_modal_ingress',_encode(operation))
            result=await Mediator(self.audit,self.rules_loader,self.checkbox,executor).handle(
                principal=action.principal,request=_encode(operation),justification=b'')
            if not result.decision:
                if result.retryable: raise ReviewUnavailable(result.reason)
                return {'decision':False,'reason':result.reason}
            outcome=_json(result.output)
            try:
                await self.audit.record('slack_modal_outcome',_encode({'request_id':result.request_id,
                    'interaction_id':action.interaction_id,'view_id':outcome['view']['id'],
                    'view_sha256':view_sha256}))
            except Exception:
                raise EffectUncertain('Slack modal outcome could not be audited') from None
            return {'decision':True,'view_id':outcome['view']['id'],'request_id':result.request_id,
                    'view_sha256':view_sha256}
        task=asyncio.create_task(run()); self.pending[task]=fence
        def observe(done):
            self.pending.pop(done,None)
            if not done.cancelled(): done.exception()
        task.add_done_callback(observe)
        try:
            done,_=await asyncio.wait({task},timeout=max(0,deadline-time.monotonic()))
            if done and time.monotonic()<deadline: return task.result()
        except asyncio.CancelledError:
            fence['active']=False; self.audit.failed=True; task.cancel()
            raise
        fence['active']=False; self.audit.failed=True; task.cancel()
        raise EffectUncertain('Slack modal deadline expired; the trigger must not be replayed')
