"""Governed, host-scoped audit-history access for one Sandbox worker."""

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import uuid

from .audit_latch import AuditLatch
from .checkbox_transport import _history_request, _peer
from .decision_notes import _read_note_frame
from .github_outbox_contract import _ID, _attempt_mediation_id
from .mediation import Mediator, _native_session_id
from .model_relay import _encode, _parse, _write
from .worker_transport import _close


_TIMEOUT=120


def _github_match(link, request_id, result, records, *, principal, thread):
    """Match the scoped original request and any retained result, without inventing an outcome."""
    found={}
    for item in records:
        if not isinstance(item,dict) or not isinstance(item.get('event_id'),str):
            raise ValueError('Invalid scoped GitHub evidence')
        parts=item['event_id'].split(':',2)
        if len(parts)!=3 or parts[0]!='mediation' or parts[2]!=request_id or parts[1] in found:
            raise ValueError('Invalid scoped GitHub evidence')
        found[parts[1]]=item
    required=['agent_request']
    if result is not None:
        required+=['checkbox_decision','effect_result'] if result['decision'] else ['mediation_denial']
    if any(kind not in found or 'content_base64' not in found[kind] for kind in required):
        return False
    try:
        request=json.loads(base64.b64decode(found['agent_request']['content_base64'],validate=True))
        operation=json.loads(base64.b64decode(request['request_base64'],validate=True))
        payload=link['payload']
        if (request['request_id']!=request_id or request['principal']!=principal
                or request['native_session_id']!=thread or request['justification_base64']!=payload['justification_base64']
                or operation['method']!=payload['method'] or operation['destination']!=link['destination']
                or operation['body_base64']!=payload['body_base64']): raise ValueError
        if result is not None and result['decision']:
            decision,outcome=(json.loads(base64.b64decode(found[kind]['content_base64'],validate=True))
                              for kind in ('checkbox_decision','effect_result'))
            response=json.loads(base64.b64decode(outcome['raw_base64'],validate=True))
            if (decision['request_id']!=request_id or decision['decision'] is not True
                    or outcome['request_id']!=request_id or response!=result['response']): raise ValueError
        elif result is not None:
            denial=json.loads(base64.b64decode(found['mediation_denial']['content_base64'],validate=True))
            if denial['request_id']!=request_id or denial['reason']!=result['reason']: raise ValueError
    except (KeyError,TypeError,ValueError,UnicodeError):
        raise ValueError('GitHub evidence does not match the retained result') from None
    return True


class _HistoryExecutor:
    def __init__(self, checkbox, session, *, principal, thread, query, operation, github_outboxes):
        self.checkbox,self.session,self.principal,self.thread,self.query,self.operation,self.github_outboxes=(
            checkbox,session,principal,thread,query,operation,github_outboxes)

    async def _github(self):
        if not self.github_outboxes: raise ValueError('GitHub history is unavailable')
        matches=[]
        for outbox in self.github_outboxes:
            link=await outbox.audit_link(self.query['request_id'],self.thread)
            if link is not None: matches.append(link)
        if len(matches)>1: raise ValueError('GitHub request ID is ambiguous')
        if not matches:
            return {'history':{'request_id':self.query['request_id'],'status':'not_found','attempts':[]}}
        link=matches[0]; attempts=[]
        retained={item['attempt']:item['result'] for item in link['attempts']}
        for number in range(1,link['attempt_count']+1):
            result=retained.get(number)
            identifier=(result['request_id'] if result is not None and result['decision'] else
                _attempt_mediation_id(self.principal,link['queue'],self.thread,link['request_id'],number))
            response=await self.checkbox.history(principal=self.principal,native_thread=self.thread,
                query={'operation':'mediation','request_id':identifier})
            if (not isinstance(response,dict) or response.get('native_thread')!=self.thread
                    or not isinstance(response.get('session_id'),str) or not response['session_id']
                    or type(response.get('watermark')) is not int or response['watermark']<0
                    or not isinstance(response.get('result'),dict)
                    or not isinstance(response['result'].get('records'),list)):
                raise ValueError('Scoped GitHub evidence is unavailable')
            records=response['result']['records']
            verified=_github_match(link,identifier,result,records,principal=self.principal,thread=self.thread)
            references=[]
            for item in records:
                reference={key:value for key,value in item.items() if key!='content_base64'}
                if 'content_base64' in item: reference['content_omitted']='read_by_sequence'
                references.append(reference)
            item={'attempt':number,'status':'linked' if verified else 'unverified',
                  'session_id':response['session_id'],'watermark':response['watermark'],'records':references}
            if records: item['mediation_request_id']=identifier
            if result is not None: item['outbox_decision']=result['decision']
            attempts.append(item)
        result={'request_id':link['request_id'],'state':link['state'],'attempt_count':link['attempt_count'],
                'attempts_without_retained_result':link['attempt_count']-len(link['attempts']),'attempts':attempts}
        if len(_encode(result))>256*1024: raise ValueError('GitHub audit references exceed the limit')
        return {'history':result}

    async def execute(self, material):
        if (material.bound.principal!=self.principal or material.bound.request!=self.operation
                or material.files):
            raise ValueError('Reviewed history request changed')
        if await self.session()!=self.thread: raise ValueError('Native session changed')
        if self.query['operation']=='github':
            result=await self._github()
            if await self.session()!=self.thread: raise ValueError('Native session changed')
            return _encode(result)
        response=await self.checkbox.history(principal=self.principal,native_thread=self.thread,query=self.query)
        if (not isinstance(response,dict) or response.get('native_thread')!=self.thread
                or not isinstance(response.get('result'),dict) or not isinstance(response.get('session_id'),str)
                or type(response.get('watermark')) is not int or response['watermark']<0
                or await self.session()!=self.thread):
            raise ValueError('History scope changed or was not confirmed')
        return _encode({'session_id':response['session_id'],'watermark':response['watermark'],
                        'history':response['result']})


class WorkerAuditHistoryRelay:
    """Use host-selected principal and native session; reject caller-supplied scope."""

    def __init__(self,audit,rules_loader,checkbox,*,principal,session_resolver,peer_uid,github_outboxes=()):
        if (not isinstance(audit,AuditLatch) or getattr(rules_loader,'audit',None) is not audit
                or not callable(getattr(rules_loader,'load_current',None))
                or getattr(checkbox,'audit',None) is not audit or not callable(getattr(checkbox,'review',None))
                or not callable(getattr(checkbox,'history',None)) or not isinstance(principal,str) or not principal
                or not callable(session_resolver) or type(peer_uid) is not int or peer_uid<0
                or not isinstance(github_outboxes,tuple)
                or any(getattr(item,'audit',None) is not audit or getattr(item,'principal',None)!=principal
                       or not callable(getattr(item,'audit_link',None)) for item in github_outboxes)):
            raise ValueError('Trusted audit, review, history, session and worker peer are required')
        self.audit,self.rules_loader,self.checkbox=audit,rules_loader,checkbox
        self.principal,self.session_resolver,self.peer_uid=principal,session_resolver,peer_uid
        self.github_outboxes=github_outboxes

    async def _reviewed_read(self, raw):
        value=_parse(raw)
        thread=_native_session_id(await self.session_resolver())
        if isinstance(value,dict) and value.get('operation')=='github':
            if (set(value)!={'operation','request_id'} or not isinstance(value['request_id'],str)
                    or not _ID.fullmatch(value['request_id'])):
                raise ValueError('Invalid GitHub history query')
        elif isinstance(value,dict) and value.get('operation')=='git_approval':
            raise ValueError('Git approval recovery is restricted to InkBox')
        else:
            _history_request({'operation':'session_history','request_id':uuid.uuid4().hex,
                              'principal':self.principal,'native_thread':thread,'query':value})
        await self.audit.record('worker_history_request',_encode({'principal':self.principal,
            'native_session_id':thread,'raw_base64':base64.b64encode(raw).decode()}))
        operation=_encode({'operation':'read_session_history','principal':self.principal,
                           'native_session_id':thread,'query':value})
        executor=_HistoryExecutor(self.checkbox,self.session_resolver,principal=self.principal,
                                  thread=thread,query=value,operation=operation,github_outboxes=self.github_outboxes)
        # Keep raw history out of the scoped mediation scan: otherwise a
        # history result would recursively include earlier history results.
        result=await Mediator(self.audit,self.rules_loader,self.checkbox,executor,
                              review_native_session_id=thread).handle(
            principal=self.principal,request=operation)
        if await self.session_resolver()!=thread: raise ValueError('Native session changed')
        response=({'type':'result','result':_parse(result.output)} if result.decision else
                  {'type':'error','reason':'Audit history review is unavailable'} if result.retryable else
                  {'type':'denied','reason':result.reason})
        return response,thread,result

    async def handle(self,reader,writer):
        observed=bytearray(); complete=False
        try:
            if self.audit.failed: raise OSError('Audit unavailable')
            uid=_peer(writer)
            if uid!=self.peer_uid:
                await self.audit.record('worker_history_peer_refused',_encode({'peer_uid':uid}))
                return
            async with asyncio.timeout(_TIMEOUT): raw=await _read_note_frame(reader,observed)
            complete=True
            await self.audit.record('worker_history_ingress',_encode({'principal':self.principal,
                'raw_base64':base64.b64encode(raw).decode()}))
            response,thread,result=await self._reviewed_read(raw)
            raw_response=_encode(response)
            await self.audit.record('worker_history_send_intent',_encode({'principal':self.principal,
                'native_session_id':thread,'request_id':result.request_id,
                'bytes':len(raw_response),'sha256':hashlib.sha256(raw_response).hexdigest()}))
            async with asyncio.timeout(_TIMEOUT): await _write(writer,raw_response)
            await self.audit.record('worker_history_sent',_encode({'principal':self.principal,
                'native_session_id':thread,'request_id':result.request_id}))
        except asyncio.CancelledError:
            if observed and not complete and not self.audit.failed:
                await self.audit.record('worker_history_partial',_encode({'raw_base64':base64.b64encode(observed).decode()}))
            if not self.audit.failed:
                await self.audit.record('worker_history_cancelled',_encode({'principal':self.principal,'complete':complete}))
            raise
        except Exception as error:
            try:
                if not self.audit.failed:
                    if observed and not complete:
                        await self.audit.record('worker_history_partial',_encode({'raw_base64':base64.b64encode(observed).decode()}))
                    await self.audit.record('worker_history_failure',_encode({'principal':self.principal,
                        'type':type(error).__name__}))
                async with asyncio.timeout(1): await _write(writer,_encode({'type':'error','reason':'Audit history is unavailable'}))
            except Exception: pass
        finally:
            await _close(writer)

    async def listen(self,path):
        path=Path(path)
        if not path.is_absolute() or '..' in path.parts or os.path.lexists(path):
            raise ValueError('A fresh absolute history socket is required')
        server=await asyncio.start_unix_server(self.handle,path=str(path))
        try:
            os.chmod(path,0o600)
            return server
        except BaseException:
            server.close(); await server.wait_closed()
            raise
