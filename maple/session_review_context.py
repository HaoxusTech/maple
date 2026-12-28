"""Bind one trusted session-audit snapshot to one CheckBox review."""

from dataclasses import replace
import base64
import hashlib
import json
import re
import time
import uuid
from urllib.parse import urlsplit

from .audit_latch import AuditLatch
from .mediation import CapturedFile, ReviewMaterial
from .session_audit_history import SessionAuditSnapshot, _scope
from .governor_schema import parse_decision
from .slack_ingress import valid_chat_source
from .slack_reaction import REPLIED_REACTION


_PATH='/governance/session-context.json'
_AUDIT_CHUNK=48*1024
_INLINE_DECISION=32*1024


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


async def record_prepared_decision(audit,material,response,response_sequence,*,reviewer):
    """Link a validated CheckBox result to its scoped session before delivery.

    This is a prepared result, not proof that InkBox received it or that any
    requested effect happened. The exact response is always retained at the
    supplied audit sequence; large responses are referenced rather than copied.
    """
    if (not isinstance(audit,AuditLatch) or not isinstance(material,ReviewMaterial)
            or not isinstance(response,bytes) or type(response_sequence) is not int or response_sequence<=0):
        raise ValueError('A confirmed audit sequence and bound decision are required')
    history=material.session_history
    if (not isinstance(history,SessionAuditSnapshot) or history.audit is not audit
            or history.principal!=material.bound.principal):
        raise ValueError('Review history is not bound to this principal')
    contexts=[item for item in material.files if item.path==_PATH]
    if len(contexts)!=1 or tuple(item.identity() for item in material.files)!=material.bound.files:
        raise ValueError('The review context is missing or inconsistent')
    decision=parse_decision(response)
    from .development_reviewer import DevelopmentReviewer, SNAPSHOT
    from .governance_agent_reviewer import GovernanceAgentReviewer
    from .governance_requirements_snapshot import RequirementsSnapshot
    development=type(reviewer) is DevelopmentReviewer and material.rules==SNAPSHOT
    agent=type(reviewer) is GovernanceAgentReviewer
    detail={'type':'checkbox_prepared_decision','request_id':material.request_id,
            'review_digest':material.bound.digest(),'rules_revision':material.bound.rules_revision,
            'rules_revision_kind':('development_synthetic' if development else
                'git_commit' if isinstance(material.rules,RequirementsSnapshot) else 'snapshot_identifier'),
            'requirements_identity':material.bound.rules_identity,'context_sha256':hashlib.sha256(contexts[0].content).hexdigest(),
            'context_watermark':history.watermark,'response_sequence':response_sequence,
            'response_sha256':hashlib.sha256(response).hexdigest(),'response_bytes':len(response),
            'decision':decision.decision,'mutating':decision.mutating,
            'classification_provenance':'reviewer_output',
            'reviewer_mode':'development_allow_all' if development else 'governance_agent' if agent else 'unspecified',
            'mutation_classification':'conservative_unknown' if development else 'reviewer_reported' if agent else 'unspecified',
            'delivery':'unconfirmed'}
    if len(response)<=_INLINE_DECISION:
        detail['response_base64']=base64.b64encode(response).decode('ascii')
    else:
        detail['response_omitted']='size_limit'
    raw=_encode(detail)
    event={'version':1,'source':'trusted_observer','principal':history.principal,'session_id':history.session_id,
           'event_id':'checkbox-review:'+uuid.uuid4().hex,'category':'governance',
           'recorded_ns':time.time_ns(),'raw_base64':base64.b64encode(raw).decode('ascii')}
    await audit.record('session_activity',_encode(event))


class SessionReviewBinder:
    """A host-configured reader for one principal and session, never agent-selected."""

    def __init__(self,audit,reader,*,principal,session_id,chat_limit=24,max_bytes=256*1024):
        _scope(principal,session_id)
        if (not isinstance(audit,AuditLatch) or not callable(reader)
                or type(chat_limit) is not int or not 1<=chat_limit<=1000
                or type(max_bytes) is not int or not 8192<=max_bytes<=2*1024*1024):
            raise ValueError('A scoped reader, audit and bounded context are required')
        self.audit,self.reader,self.principal,self.session_id=audit,reader,principal,session_id
        self.chat_limit,self.max_bytes=chat_limit,max_bytes

    async def bind(self,material):
        if (not isinstance(material,ReviewMaterial) or material.session_history is not None
                or not isinstance(material.files,tuple) or len(material.files)>=1024
                or any(not isinstance(item,CapturedFile) for item in material.files)
                or tuple(item.identity() for item in material.files)!=material.bound.files
                or material.bound.principal!=self.principal or any(item.path==_PATH for item in material.files)):
            raise ValueError('Review is not bound to the configured session')
        snapshot=await self.reader()
        if (not isinstance(snapshot,SessionAuditSnapshot) or snapshot.audit is not self.audit
                or snapshot.principal!=self.principal or snapshot.session_id!=self.session_id):
            raise ValueError('Session audit snapshot does not match the review')
        context=await snapshot.initial_context(chat_limit=self.chat_limit,max_bytes=self.max_bytes)
        raw=_encode(context)
        files=material.files+(CapturedFile(_PATH,raw),)
        bound=replace(material.bound,files=tuple(item.identity() for item in files))
        digest=hashlib.sha256(raw).hexdigest()
        capture_id=uuid.uuid4().hex
        for offset in range(0,len(raw),_AUDIT_CHUNK):
            await self.audit.record('checkbox_session_context_chunk',_encode({'request_id':material.request_id,
                'capture_id':capture_id,
                'principal':self.principal,'session_id':self.session_id,'watermark':snapshot.watermark,
                'context_sha256':digest,'total_bytes':len(raw),'offset':offset,
                'data_base64':base64.b64encode(raw[offset:offset+_AUDIT_CHUNK]).decode('ascii')}))
        await self.audit.record('checkbox_session_context_bound',_encode({'request_id':material.request_id,
            'capture_id':capture_id,
            'principal':self.principal,'session_id':self.session_id,'watermark':snapshot.watermark,
            'original_digest':material.bound.digest(),'review_digest':bound.digest(),
            'context_sha256':digest,'context_bytes':len(raw)}))
        return ReviewMaterial(material.request_id,bound,material.rules,files,session_history=snapshot,
                              model_context=material.model_context,native_session_id=material.native_session_id)


class SharedSessionReviewBinder:
    """Resolve each trusted principal through the existing InkBox session ledger."""

    def __init__(self, audit, resolver, history_secret, *, checkbox_uid, inkbox_uid=None,
                 allow_insecure_loopback_fixture=False, chat_limit=24, max_bytes=256*1024):
        from .review_scope_postgres import PostgresReviewScopeResolver
        if (not isinstance(audit,AuditLatch) or not isinstance(resolver,PostgresReviewScopeResolver)
                or type(checkbox_uid) is not int or checkbox_uid<0
                or inkbox_uid is not None and (type(inkbox_uid) is not int or inkbox_uid<0)
                or type(allow_insecure_loopback_fixture) is not bool):
            raise ValueError('A trusted audit, scope resolver and history reader are required')
        self.audit,self.resolver,self.history_secret=audit,resolver,history_secret
        self.checkbox_uid,self.inkbox_uid=checkbox_uid,inkbox_uid
        self.allow_insecure_loopback_fixture=allow_insecure_loopback_fixture
        self.chat_limit,self.max_bytes=chat_limit,max_bytes

    async def bind(self, material):
        if not isinstance(material,ReviewMaterial) or material.review_scope is not None:
            raise ValueError('Review must not supply its own scope')
        if material.native_session_id is None:
            try:
                operation=json.loads(material.bound.request)
            except (ValueError,UnicodeError):
                operation=None
            if isinstance(operation,dict):
                event_id=None
                if material.model_context:
                    # The trusted model relay already matched this receipt to
                    # the original message. A native coding session is optional.
                    event_id = operation.get("chat_source_event_id")
                elif operation.get("source") == "slack_chat_reply":
                    event_id = self._reply_reaction_source(operation)
                elif operation.get("method") == "slack_file_share" and "chat_source_event_id" in operation:
                    event_id = self._reply_source(operation, operation["chat_source_event_id"])
                    if (len(material.files) != 1 or operation.get("sha256") !=
                            hashlib.sha256(material.files[0].content).hexdigest()):
                        raise ValueError("Chat file does not match the reviewed content")
                elif isinstance(operation.get("provenance"), dict) and "chat_source_event_id" in operation["provenance"]:
                    event_id = self._reply_source(operation, operation["provenance"]["chat_source_event_id"])
                    endpoint = urlsplit(operation["destination"])
                    if (operation["method"] != "POST" or "anchor" in operation or material.files
                            or not self._slack_endpoint(endpoint, "/api/chat.postMessage")):
                        raise ValueError("Invalid chat destination")
                if event_id is not None:
                    if not valid_chat_source(event_id):
                        raise ValueError('Invalid Slack chat review scope')
                    # These attestations come from authenticated InkBox and bind
                    # the reviewed operation to an independently checked receipt.
                    await self.audit.record('checkbox_chat_review_scope',_encode({
                        'request_id':material.request_id,'principal':material.bound.principal,
                        'source_event_id':event_id,'review_digest':material.bound.digest()}))
                    return material
        scope,snapshot=await self.capture(material.bound.principal,native_thread=material.native_session_id)
        async def read(): return snapshot
        bound=await SessionReviewBinder(self.audit,read,principal=scope.principal,session_id=scope.session,
            chat_limit=self.chat_limit,max_bytes=self.max_bytes).bind(material)
        return replace(bound,review_scope=scope)

    def _reply_source(self, operation, source):
        if (not valid_chat_source(source) or source != operation.get("event_id")
                or operation.get("team_id") != self.resolver.team_id
                or not re.fullmatch(r"D[A-Z0-9]{1,31}", operation["channel"])
                or not re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", operation["thread_ts"])):
            raise ValueError("Invalid chat reply receipt")
        return source

    def _slack_endpoint(self, endpoint, path):
        trusted = (endpoint.scheme, endpoint.netloc) == ("https", "slack.com")
        fixture = (self.allow_insecure_loopback_fixture and endpoint.scheme == "http"
                   and endpoint.hostname in ("127.0.0.1", "::1"))
        return ((trusted or fixture) and not endpoint.username and not endpoint.password
                and not endpoint.query and not endpoint.fragment and endpoint.path == path)

    def _reply_reaction_source(self, operation):
        # A directly delivered chat reply has a verified Slack source and outbox
        # job in InkBox. No native session exists to attach to its reaction.
        if set(operation)!={'source','method','destination','action','name','team_id',
                            'event_id','channel','timestamp','reply_job_id'}:
            raise ValueError('Invalid Slack reply reaction scope')
        action=operation['action']
        endpoint=urlsplit(operation['destination'])
        job_id=operation['reply_job_id']
        if (operation['method']!='POST' or operation['team_id']!=self.resolver.team_id
                or (action,operation['name']) not in (('add',REPLIED_REACTION),('remove','eyes'))
                or not self._slack_endpoint(endpoint, '/api/reactions.'+action)
                or not re.fullmatch(r'D[A-Z0-9]{1,31}',operation['channel'])
                or not re.fullmatch(r'[0-9]{1,20}\.[0-9]{1,20}',operation['timestamp'])
                or not isinstance(job_id,str) or str(uuid.UUID(job_id))!=job_id):
            raise ValueError('Invalid Slack reply reaction scope')
        if not valid_chat_source(operation['event_id']):
            raise ValueError('Invalid Slack reply reaction source')
        return operation['event_id']

    async def capture(self, principal, *, native_thread=None):
        """Capture only the host-resolved current session for a trusted caller."""
        from .session_audit_history import PostgresSessionAuditReader
        scope=await self.resolver.resolve(principal,native_thread=native_thread)
        if native_thread is not None and scope.thread!=native_thread:
            raise ValueError('Native session does not match the resolved scope')
        snapshot=await PostgresSessionAuditReader.capture(self.history_secret,self.audit,
            principal=scope.principal,session_id=scope.session,checkbox_uid=self.checkbox_uid,
            **({'native_session_id':scope.thread,'inkbox_uid':self.inkbox_uid} if self.inkbox_uid is not None else {}),
            allow_insecure_loopback_fixture=self.allow_insecure_loopback_fixture)
        scope.verify(snapshot)
        if await self.resolver.resolve(scope.principal,native_thread=scope.thread)!=scope:
            raise ValueError('Session scope changed during context capture')
        return scope,snapshot

    async def query_page(self, principal, query, *, native_thread=None):
        """Read one bounded page using the host-resolved current session."""
        from .session_audit_paging import query_page
        scope=await self.resolver.resolve(principal,native_thread=native_thread)
        if native_thread is not None and scope.thread!=native_thread:
            raise ValueError('Native session does not match the resolved scope')
        watermark,result=await query_page(self.history_secret,self.audit,scope,query,
            checkbox_uid=self.checkbox_uid,inkbox_uid=self.inkbox_uid,
            allow_insecure_loopback_fixture=self.allow_insecure_loopback_fixture)
        await self.confirm_scope(scope)
        return scope,watermark,result

    async def confirm_scope(self, scope):
        from .review_scope_postgres import ReviewScope
        if not isinstance(scope,ReviewScope) or scope!=await self.resolver.resolve(scope.principal,native_thread=scope.thread):
            raise ValueError('Session scope changed during operation')

    async def confirm(self, material):
        from .review_scope_postgres import ReviewScope
        scope=material.review_scope
        if not isinstance(scope,ReviewScope) or scope.principal!=material.bound.principal:
            raise ValueError('Session scope changed during review')
        await self.confirm_scope(scope)
