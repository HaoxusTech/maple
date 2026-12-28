"""Read bounded pages from the host-resolved PostgreSQL audit scope."""

import asyncio
import base64
import hashlib
import re
import uuid

from .audit_latch import AuditLatch
from .postgres_config import postgres_dsn
from .session_audit_history import (
    MAX_GIT_APPROVAL_READ_BYTES, MAX_HISTORY_READ_BYTES, SessionAuditSnapshot, SessionEvent, SessionHistoryUnavailable,
    _CONTEXT_BOUND, _MAX_CONTEXT, _MAX_QUERY, _MAX_RECORD, _MAX_ROWS, _MAX_SCAN_BYTES,
    _MEDIATION_GROUP_SCAN, _MEDIATION_PAGE_SCAN, _MEDIATION_TYPES, _READER_CHECK,
    _SCOPED_GROUP_SCAN, _SCOPED_PAGE, _SCOPED_RESPONSE_SCAN, _TYPES, _bound_context, _descriptor, _encode,
    _event, _json, _mediation_event, _mediation_request_id, _prepared_reference, _response_observation,
    _scope, _trusted_uid, _unwrap, _validated_mediation_events,
)
from .governor_schema import parse_decision
from .trusted_secret import read_secret


_FETCH = 8
_SCAN_STEPS = 64
_PAGE_BYTES = 16 * 1024 * 1024
# A listed record has already fit within this same evidence-validation budget.
_MAX_ENVELOPE_BYTES = _MAX_SCAN_BYTES
_CATEGORIES = frozenset(('note','chat','tool','governance','outcome'))
_MEDIATION_CATEGORIES = {
    'tool': {'agent_request'},
    'governance': {'checkbox_decision'},
    'outcome': {'effect_result','effect_uncertain','effect_not_applied','mediation_denial'},
}


def _validate_query(query, watermark):
    if not isinstance(query,dict): raise ValueError('Invalid scoped audit query')
    if query.get('operation')=='query' and set(query)=={'operation','categories','before','limit'}:
        categories,before,limit=query['categories'],query['before'],query['limit']
        if (not isinstance(categories,(tuple,list)) or not 1<=len(categories)<=5
                or any(not isinstance(item,str) or item not in _CATEGORIES for item in categories)
                or len(set(categories))!=len(categories)
                or before is not None and (type(before) is not int or not 1<=before<=watermark+1)
                or type(limit) is not int or not 1<=limit<=_MAX_QUERY):
            raise ValueError('Invalid scoped audit query')
        return
    if query.get('operation')=='read' and set(query)=={'operation','sequence','offset','length'}:
        if (type(query['sequence']) is not int or not 1<=query['sequence']<=watermark
                or type(query['offset']) is not int or query['offset']<0
                or type(query['length']) is not int or not 1<=query['length']<=MAX_HISTORY_READ_BYTES):
            raise ValueError('Invalid audit record range')
        return
    if query.get('operation')=='mediation' and set(query)=={'operation','request_id'}:
        _mediation_request_id(query['request_id'])
        return
    if (query.get('operation')=='git_approval'
            and set(query)=={'operation','approval_sequence','record_sequence','offset','length'}):
        if (any(type(query[key]) is not int or not 1<=query[key]<=watermark
                for key in ('approval_sequence','record_sequence'))
                or type(query['offset']) is not int or query['offset']<0
                or type(query['length']) is not int or not 1<=query['length']<=MAX_GIT_APPROVAL_READ_BYTES):
            raise ValueError('Invalid Git approval evidence range')
        return
    raise ValueError('Invalid scoped audit query')


def _scope_group(event):
    if event.category=='start': return 'start'
    if event.category=='chat': return 'chat:'+event.event_id
    if event.category=='note': return 'note:'+event.event_id
    if event.category=='tool' and event.event_id.startswith('worker-tool:'):
        return 'activity:'+event.event_id.rsplit(':',1)[0]
    if (event.category=='governance' and event.event_id.startswith('checkbox-review:')
            or event.category=='outcome' and event.event_id.startswith('slack-reply-gap:')):
        return 'activity:'+event.event_id
    return None


def _mediation_id(raw, *, thread, inkbox_uid):
    if _trusted_uid('checkbox_observation',raw)!=inkbox_uid:
        raise ValueError('Untrusted mediation source')
    envelope=_json(raw)
    if envelope['kind'] not in _MEDIATION_TYPES: raise ValueError('Invalid mediation observation')
    value=_json(base64.b64decode(envelope['raw_base64'],validate=True))
    if not isinstance(value,dict) or value.get('native_session_id')!=thread:
        raise ValueError('Invalid mediation scope')
    request_id=value.get('request_id')
    if not isinstance(request_id,str) or str(uuid.UUID(request_id))!=request_id:
        raise ValueError('Invalid mediation request ID')
    return request_id


class _Page:
    def __init__(self,connection,audit,scope,watermark,*,checkbox_uid,inkbox_uid):
        self.connection,self.audit,self.scope,self.watermark=connection,audit,scope,watermark
        self.checkbox_uid,self.inkbox_uid=checkbox_uid,inkbox_uid
        self.events={}; self.bindings={}; self.sources={}; self.responses=[]; self.provenance={}
        self.seen=set(); self.total=0; self.count=0

    def charge(self,row):
        sequence=row['sequence']
        if sequence not in self.seen:
            self.seen.add(sequence); self.count+=1; self.total+=len(row['raw'])
            if self.count>_MAX_ROWS or self.total>_MAX_SCAN_BYTES:
                raise SessionHistoryUnavailable('The selected audit evidence exceeds its limit')

    def scoped(self,row):
        self.charge(row)
        if row.get('invalid',False): raise ValueError('Invalid trusted audit envelope')
        raw=bytes(row['raw']); kind,content=_unwrap(row['kind'],raw)
        if kind==_CONTEXT_BOUND:
            binding=_bound_context(row['sequence'],content,principal=self.scope.principal,session_id=self.scope.session)
            if binding is not None:
                if _trusted_uid(row['kind'],raw)!=self.checkbox_uid:
                    raise ValueError('Untrusted session context binding')
                key=(binding['request_id'],binding['review_digest'],binding['context_sha256'],binding['watermark'])
                self.bindings[key]=min(self.bindings.get(key,row['sequence']),row['sequence'])
            return None
        event=_event(row['sequence'],kind,content,principal=self.scope.principal,session_id=self.scope.session)
        if event is not None:
            self.events[event.sequence]=event
            if event.category=='governance' and event.event_id.startswith('checkbox-review:'):
                self.sources[event.sequence]=_trusted_uid(row['kind'],raw)
        return event

    async def anchors(self):
        sequences=[self.scope.start_sequence]
        if self.scope.link_sequence is not None: sequences.append(self.scope.link_sequence)
        sizes=await self.connection.fetch('SELECT sequence,octet_length(raw) AS size '
            'FROM maple_checkbox_audit.observations WHERE sequence=ANY($1::bigint[]) AND sequence<=$2',
            sequences,self.watermark)
        if len(sizes)!=len(sequences) or any(row['size']>2*_MAX_RECORD for row in sizes):
            raise ValueError('Session evidence is unavailable or too large')
        rows=await self.connection.fetch('SELECT sequence,kind,raw FROM maple_checkbox_audit.observations '
            'WHERE sequence=ANY($1::bigint[]) AND sequence<=$2 ORDER BY sequence',sequences,self.watermark)
        if len(rows)!=len(sequences): raise ValueError('Session evidence is unavailable')
        for row in rows: self.scoped(row)

    async def git_approval(self, query):
        """Return one bounded record chunk from this session's exact approval."""
        from .local_requirements_evidence import PostgresApprovalLookup, _observation
        if self.inkbox_uid is None:
            raise ValueError('Git approval evidence is unavailable')
        lookup=PostgresApprovalLookup(self.connection)
        sequence=query['approval_sequence']
        rows=await lookup.read((sequence,))
        approval=_observation(rows.get(sequence),sequence=sequence,kind='local_git_approval',uid=self.inkbox_uid)
        fields={'repository','principal','interaction_id','proposal_ref','base','candidate',
                'governance_request_id','native_session_id','interaction_sequence','request_sequence','decision_sequence'}
        if (set(approval)!=fields or approval['principal']!=self.scope.principal
                or approval['native_session_id']!=self.scope.thread):
            raise ValueError('Git approval is outside this session')
        linked=tuple(approval[key] for key in ('interaction_sequence','request_sequence','decision_sequence'))
        anchor=max(self.scope.start_sequence,self.scope.link_sequence or 0)
        if (any(type(item) is not int for item in linked)
                or not 0<anchor<linked[0]<linked[1]<linked[2]<sequence):
            raise ValueError('Git approval evidence is not ordered')
        rows.update(await lookup.read(linked))
        interaction=_observation(rows.get(linked[0]),sequence=linked[0],
                                 kind='slack_question_submission_resolved',uid=self.inkbox_uid)
        request=_observation(rows.get(linked[1]),sequence=linked[1],kind='agent_request',uid=self.inkbox_uid)
        decision=_observation(rows.get(linked[2]),sequence=linked[2],kind='checkbox_decision',uid=self.inkbox_uid)
        if (interaction.get('principal')!=self.scope.principal
                or interaction.get('native_thread')!=self.scope.thread
                or interaction.get('interaction_id')!=approval['interaction_id']
                or any(item.get('principal')!=self.scope.principal
                       or item.get('native_session_id')!=self.scope.thread
                       or item.get('request_id')!=approval['governance_request_id']
                       for item in (request,decision))):
            raise ValueError('Linked Git approval evidence is outside this session')
        record_sequence=query['record_sequence']
        if record_sequence not in (sequence,*linked):
            raise ValueError('The requested record is not part of this Git approval')
        raw=rows[record_sequence][2]
        offset=query['offset']
        if offset>len(raw): raise ValueError('Git approval evidence offset is outside the record')
        data=raw[offset:offset+query['length']]
        return {'sequence':record_sequence,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),
                'offset':offset,'data_base64':base64.b64encode(data).decode('ascii')}

    async def scope_groups(self, keys):
        if not keys: return
        types=set()
        if 'start' in keys: types.add('session_context_started')
        if any(key.startswith('chat:') for key in keys): types.add('session_chat_message')
        if any(key.startswith('note:') for key in keys): types.add('agent_session_note')
        if any(key.startswith('activity:') for key in keys): types.add('session_activity')
        if self.checkbox_uid is not None and any(key.startswith('binding:') for key in keys):
            types.add(_CONTEXT_BOUND)
        cursor=0
        while True:
            rows=await self.connection.fetch(_SCOPED_GROUP_SCAN,cursor,self.watermark,sorted(types),_FETCH,
                self.scope.principal,self.scope.session,sorted(keys))
            if not rows: return
            for row in rows:
                cursor=row['sequence']; self.scoped(row)

    async def mediation_groups(self,request_ids):
        if not request_ids: return
        cursor=0; owners={}; values=[]
        while True:
            rows=await self.connection.fetch(_MEDIATION_GROUP_SCAN,cursor,self.watermark,sorted(_MEDIATION_TYPES),
                str(self.inkbox_uid),self.scope.thread,_FETCH,sorted(request_ids))
            if not rows: break
            for row in rows:
                cursor=row['sequence']; self.charge(row)
                values.append(_mediation_event(cursor,row['observed_ns'],bytes(row['raw']),
                    principal=self.scope.principal,session_id=self.scope.session,native_session_id=self.scope.thread,
                    inkbox_uid=self.inkbox_uid,owners=owners))
        validated=_validated_mediation_events(values,principal=self.scope.principal)
        groups={}
        for event in validated:
            self.events[event.sequence]=event
            _,kind,request_id=event.event_id.split(':',2)
            groups.setdefault(request_id,{})[kind]=event
        for request_id,group in groups.items():
            if 'agent_request' in group and 'checkbox_decision' in group:
                await self.reviewer_provenance(group['agent_request'],group['checkbox_decision'],request_id)

    async def reviewer_provenance(self,request,decision,request_id):
        """Expose only a trusted mode record bound to this exact decision."""
        rows=await self.connection.fetch('SELECT sequence,observed_ns,raw '
            'FROM maple_checkbox_audit.observations WHERE sequence>$1 AND sequence<$2 '
            "AND kind='checkbox_observation' AND (convert_from(raw,'UTF8')::json)->>'kind'="
            "'development_allow_all_decision' ORDER BY sequence LIMIT 257",request.sequence,decision.sequence)
        if len(rows)>256: return
        decision_value=_json(decision.content); digest=decision_value['digest']; matches=[]; ambiguous=False
        for row in rows:
            try:
                raw=bytes(row['raw'])
                if _trusted_uid('checkbox_observation',raw)!=self.checkbox_uid: continue
                envelope=_json(raw); content=base64.b64decode(envelope['raw_base64'],validate=True)
                value=_json(content)
                if not isinstance(value,dict) or value.get('request_id')!=request_id: continue
                self.charge(row)
                if (set(value)!={'request_id','digest','mode','decision','mutating','mutation_classification'}
                        or value['digest']!=digest or value['mode']!='development_allow_all'
                        or value['decision'] is not True or value['mutating'] is not True
                        or (value['decision'],value['mutating'])!=(decision_value['decision'],decision_value['mutating'])
                        or value['mutation_classification']!='conservative_unknown'
                        or type(row['observed_ns']) is not int or row['observed_ns']<=0):
                    ambiguous=True
                    continue
                matches.append(SessionEvent(row['sequence'],self.scope.principal,self.scope.session,'governance',
                    'reviewer-mode:'+request_id,row['observed_ns'],content))
            except (ValueError,KeyError,TypeError):
                ambiguous=True
        if ambiguous or len(matches)!=1: return
        event=matches[0]; self.events[event.sequence]=event
        self.provenance[decision.sequence]={'mode':'development_allow_all','sequence':event.sequence,
            'sha256':event.sha256,'mutation_classification':'conservative_unknown'}

    def describe(self,event,*,include_content):
        result=_descriptor(event,include_content=include_content)
        if event.event_id.startswith('mediation:checkbox_decision:'):
            result['reviewer_provenance']=self.provenance.get(event.sequence)
        return result

    async def response_groups(self,sequence):
        """Find scoped prepared decisions that link to an exact response."""
        cursor=sequence; groups=set()
        while True:
            rows=await self.connection.fetch(_SCOPED_RESPONSE_SCAN,cursor,self.watermark,
                ['session_activity'],_FETCH,self.scope.principal,self.scope.session,sequence)
            if not rows: return groups
            for row in rows:
                cursor=row['sequence']; event=self.scoped(row)
                if event is not None:
                    group=_scope_group(event)
                    if group is not None: groups.add(group)

    async def expand(self, groups, requests):
        pending=set(groups)|{'start'}; done=set()
        while pending:
            current=pending-done
            if not current: break
            done.update(current); await self.scope_groups(current)
            for event in tuple(self.events.values()):
                if event.category=='tool' and event.event_id.startswith('worker-tool:'):
                    chunk=_json(event.content)
                    if isinstance(chunk,dict) and isinstance(chunk.get('source_message_ids'),list):
                        pending.update('chat:'+item for item in chunk['source_message_ids'] if isinstance(item,str))
                reference=_prepared_reference(event)
                if reference is not None: pending.add('binding:'+reference['request_id'])
        await self.mediation_groups(requests)
        await self.prepared_responses()

    async def prepared_responses(self):
        from .session_audit_history import ScopedDecisionResponse
        starts=[item for item in self.events.values() if item.category=='start']
        if not starts: raise ValueError('Session coverage is unavailable')
        first=min(item.sequence for item in starts); references={}
        for event in self.events.values():
            reference=_prepared_reference(event)
            if reference is None: continue
            if self.sources.get(event.sequence)!=self.checkbox_uid or reference['context_watermark']<first:
                raise ValueError('Untrusted prepared decision')
            key=(reference['request_id'],reference['review_digest'],reference['context_sha256'],
                 reference['context_watermark'])
            if key not in self.bindings or self.bindings[key]>=reference['response_sequence']:
                raise ValueError('Prepared decision has no matching context binding')
            previous=references.get(reference['response_sequence'])
            if previous is not None and (previous[0].event_id!=event.event_id or previous[1]!=reference):
                raise ValueError('Decision response reference is ambiguous')
            references.setdefault(reference['response_sequence'],(event,reference))
        if not references: return
        sizes=await self.connection.fetch('SELECT sequence,octet_length(raw) AS size '
            'FROM maple_checkbox_audit.observations WHERE sequence=ANY($1::bigint[]) AND sequence<=$2',
            list(references),self.watermark)
        if len(sizes)!=len(references) or any(row['size']>2*_MAX_RECORD for row in sizes):
            raise ValueError('Referenced decision response is unavailable or too large')
        rows=await self.connection.fetch('SELECT sequence,kind,raw FROM maple_checkbox_audit.observations '
            'WHERE sequence=ANY($1::bigint[]) AND sequence<=$2',list(references),self.watermark)
        if len(rows)!=len(references): raise ValueError('Referenced decision response is unavailable')
        for row in rows:
            self.charge(row); event,reference=references[row['sequence']]
            response=_response_observation(row['kind'],bytes(row['raw']),checkbox_uid=self.checkbox_uid)
            decision=parse_decision(response)
            if (len(response)!=reference['response_bytes']
                    or hashlib.sha256(response).hexdigest()!=reference['response_sha256']
                    or (decision.decision,decision.mutating)!=(reference['decision'],reference['mutating'])):
                raise ValueError('Decision response does not match its scoped reference')
            self.responses.append(ScopedDecisionResponse(row['sequence'],event.sequence,response))

    def snapshot(self):
        snapshot=SessionAuditSnapshot(principal=self.scope.principal,session_id=self.scope.session,
            watermark=self.watermark,events=tuple(sorted(self.events.values(),key=lambda item:item.sequence)),
            decision_responses=tuple(self.responses),audit=self.audit)
        self.scope.verify(snapshot)
        return snapshot

    async def query(self, query):
        categories=set(query['categories'])
        types=set()
        if 'note' in categories: types.add('agent_session_note')
        if 'chat' in categories: types.add('session_chat_message')
        if categories & {'tool','governance','outcome'}: types.add('session_activity')
        mediation_types=set().union(*(_MEDIATION_CATEGORIES.get(item,set()) for item in categories))
        cursor=query['before'] or self.watermark+1
        before=cursor
        selected=[]; groups=set(); requests=set(); scanned=0; size=0; exhausted=False
        while scanned<_SCAN_STEPS and len(selected)<query['limit']:
            scoped=await self.connection.fetch(_SCOPED_PAGE,cursor,self.watermark,sorted(types),_FETCH,
                self.scope.principal,self.scope.session)
            mediated=[]
            if self.inkbox_uid is not None and mediation_types:
                mediated=await self.connection.fetch(_MEDIATION_PAGE_SCAN,cursor,self.watermark,
                    sorted(mediation_types),str(self.inkbox_uid),self.scope.thread,_FETCH)
            candidates=sorted([(row,'scoped') for row in scoped]+[(row,'mediated') for row in mediated],
                              key=lambda item:item[0]['sequence'],reverse=True)[:_FETCH]
            if not candidates:
                exhausted=True
                break
            for row,source in candidates:
                if scanned>=_SCAN_STEPS or len(selected)>=query['limit']: break
                if size and size+len(row['raw'])>_PAGE_BYTES: break
                scanned+=1; size+=len(row['raw']); cursor=row['sequence']
                if source=='scoped':
                    event=self.scoped(row)
                    if event is None or event.category not in categories:
                        if event is not None and event.category!='start': self.events.pop(event.sequence,None)
                        continue
                    group=_scope_group(event)
                    if group is not None: groups.add(group)
                else:
                    self.charge(row)
                    requests.add(_mediation_id(bytes(row['raw']),thread=self.scope.thread,inkbox_uid=self.inkbox_uid))
                selected.append(cursor)
            else:
                continue
            break
        await self.expand(groups,requests)
        snapshot=self.snapshot()
        # Related records validate a page but are not included unless they were
        # themselves selected. Replayed tool chunks and reviews use the first
        # authoritative observation, matching the existing history interface.
        first={}
        for event in snapshot.events:
            if (event.category=='tool' and event.event_id.startswith('worker-tool:')
                    or event.category=='governance' and event.event_id.startswith('checkbox-review:')):
                first.setdefault((event.category,event.event_id),event.sequence)
        by_sequence={event.sequence:event for event in snapshot.events}
        chosen=[by_sequence[sequence] for sequence in selected if sequence in by_sequence
                and first.get((by_sequence[sequence].category,by_sequence[sequence].event_id),sequence)==sequence]
        result={'records':[self.describe(event,include_content=False) for event in chosen],
                'next_before':None if exhausted else cursor}
        if len(_encode(result))>256*1024: raise SessionHistoryUnavailable('Audit query references exceed the limit')
        for index,event in enumerate(chosen):
            old=result['records'][index]; result['records'][index]=self.describe(event,include_content=True)
            if len(_encode(result))>256*1024: result['records'][index]=old
        await self.audit.record('governance_history_query',_encode({'principal':self.scope.principal,
            'session_id':self.scope.session,'watermark':self.watermark,'categories':query['categories'],
            'before':before,'limit':query['limit'],'sequences':[item.sequence for item in chosen],
            'result_sha256':hashlib.sha256(_encode(result)).hexdigest()}))
        return result

    async def read(self, query):
        sequence=query['sequence']
        sizes=await self.connection.fetchrow('SELECT kind,octet_length(raw) AS size '
            'FROM maple_checkbox_audit.observations WHERE sequence=$1 AND sequence<=$2',sequence,self.watermark)
        if sizes is None or sizes['size']>_MAX_ENVELOPE_BYTES:
            return await self.snapshot().read_record(**{key:query[key] for key in ('sequence','offset','length')})
        row=await self.connection.fetchrow('SELECT sequence,kind,observed_ns,raw '
            'FROM maple_checkbox_audit.observations WHERE sequence=$1 AND sequence<=$2',sequence,self.watermark)
        kind,_=_unwrap(row['kind'],bytes(row['raw']))
        groups=set(); requests=set()
        if kind in _TYPES:
            event=self.scoped(row)
            if event is not None:
                group=_scope_group(event)
                if group is not None: groups.add(group)
        elif kind in _MEDIATION_TYPES and self.inkbox_uid is not None:
            self.charge(row)
            requests.add(_mediation_id(bytes(row['raw']),thread=self.scope.thread,inkbox_uid=self.inkbox_uid))
        elif kind=='development_allow_all_decision' and self.inkbox_uid is not None:
            raw=bytes(row['raw'])
            if _trusted_uid(row['kind'],raw)==self.checkbox_uid:
                envelope=_json(raw); value=_json(base64.b64decode(envelope['raw_base64'],validate=True))
                request_id=value.get('request_id') if isinstance(value,dict) else None
                if isinstance(request_id,str) and str(uuid.UUID(request_id))==request_id:
                    requests.add(request_id)
        elif kind=='checkbox_server_response':
            groups.update(await self.response_groups(sequence))
        await self.expand(groups,requests)
        snapshot=self.snapshot()
        result=await snapshot.read_record(**{key:query[key] for key in ('sequence','offset','length')})
        event=next((item for item in snapshot.events if item.sequence==sequence),None)
        if event is not None and event.event_id.startswith('mediation:checkbox_decision:'):
            result['reviewer_provenance']=self.provenance.get(sequence)
        return result


async def query_page(secret_path,audit,scope,query,*,checkbox_uid,inkbox_uid,
                     allow_insecure_loopback_fixture=False):
    """Read a bounded page in one repeatable-read transaction for the resolved session."""
    import asyncpg
    from .review_scope_postgres import ReviewScope
    if (not isinstance(scope,ReviewScope) or not isinstance(audit,AuditLatch)
            or type(checkbox_uid) is not int or checkbox_uid<0
            or inkbox_uid is not None and (type(inkbox_uid) is not int or inkbox_uid<0)
            or type(allow_insecure_loopback_fixture) is not bool):
        raise ValueError('A trusted scope, audit and producer identity are required')
    _scope(scope.principal,scope.session)
    connection=transaction=None
    try:
        dsn=postgres_dsn(read_secret(secret_path),allow_insecure_loopback_fixture=allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-session-audit-page'})
        role=await connection.fetchrow(_READER_CHECK)
        if (role is None or not role['schema_usage'] or not role['can_select']
                or any(role[key] for key in ('schema_create','can_insert','can_update','can_update_column',
                    'can_delete','can_truncate','can_trigger','owns_table','superuser','bypass_rls'))):
            raise ValueError('Session audit role must be read-only')
        transaction=connection.transaction(isolation='repeatable_read',readonly=True)
        await transaction.start()
        watermark=await connection.fetchval('SELECT COALESCE(MAX(sequence),0) FROM maple_checkbox_audit.observations')
        _validate_query(query,watermark)
        await audit.record('governance_history_snapshot_open',_encode({'principal':scope.principal,
            'session_id':scope.session,'watermark':watermark}))
        page=_Page(connection,audit,scope,watermark,checkbox_uid=checkbox_uid,inkbox_uid=inkbox_uid)
        await page.anchors()
        if query['operation']=='query':
            result=await page.query(query)
        elif query['operation']=='read':
            result=await page.read(query)
        elif query['operation']=='mediation':
            if inkbox_uid is None: raise ValueError('Mediation history is unavailable')
            await page.expand(set(),{query['request_id']})
            result=await page.snapshot().mediation(request_id=query['request_id'],provenance=page.provenance)
        else:
            page.snapshot()  # Authenticate the saved session anchors before releasing evidence.
            result=await page.git_approval(query)
        await transaction.commit(); transaction=None
        await audit.record('governance_history_snapshot_ready',_encode({'principal':scope.principal,
            'session_id':scope.session,'watermark':watermark,'events':len(page.events),
            'decision_responses':len(page.responses)}))
        return watermark,result
    except asyncio.CancelledError:
        raise
    except Exception as error:
        if not audit.failed:
            try:
                await audit.record('governance_history_snapshot_failure',_encode({'principal':scope.principal,
                    'session_id':scope.session,'type':type(error).__name__}))
            except Exception: pass
        raise SessionHistoryUnavailable('Scoped audit page is unavailable') from None
    finally:
        if transaction is not None:
            try: await transaction.rollback()
            except Exception: pass
        if connection is not None: await connection.close()
