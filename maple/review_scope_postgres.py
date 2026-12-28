"""Read the existing InkBox session association without acquiring its owner lock.

The mapping and delivery markers remain owned by the session ledger. The
CheckBox reader can only select them; the authoritative audit snapshot must
independently contain the delivered records before the scope can be used.
"""

from dataclasses import dataclass, field
import json

from .native_user_sessions import _thread
from .postgres_config import postgres_dsn
from .session_audit_history import _event, _scope
from .slack_ingress import canonical_principal, slack_principal
from .trusted_secret import read_secret

_IMMUTABLE_BODY = ("BEGIN IF OLD.thread_id IS NOT NULL AND NEW.thread_id IS DISTINCT FROM OLD.thread_id "
                   "THEN RAISE EXCEPTION 'A bound native session cannot be changed'; "
                   "END IF; RETURN NEW; END")


@dataclass(frozen=True)
class ReviewScope:
    principal: str = field(repr=False)
    thread: str = field(repr=False)
    session: str = field(repr=False)
    start_sequence: int
    start_raw: bytes = field(repr=False)
    link_sequence: int | None = None
    link_raw: bytes | None = field(default=None,repr=False)

    def verify(self, snapshot):
        if (snapshot.principal,snapshot.session_id)!=(self.principal,self.session):
            raise ValueError('History does not match the resolved session')
        expected=[_event(self.start_sequence,'session_context_started',self.start_raw,
                         principal=self.principal,session_id=self.session)]
        if self.link_sequence is not None:
            expected.append(_event(self.link_sequence,'session_activity',self.link_raw,
                                   principal=self.principal,session_id=self.session))
        if any(event is None or event not in snapshot.events for event in expected):
            raise ValueError('Delivered session evidence is missing from the authoritative audit')


class PostgresReviewScopeResolver:
    """Resolve scope from trusted, delivered InkBox state using a read-only role."""

    def __init__(self, secret_path, *, team_id, allow_insecure_loopback_fixture=False,
                 require_immutable_sessions=False):
        slack_principal(team_id,'U0')
        if type(allow_insecure_loopback_fixture) is not bool or type(require_immutable_sessions) is not bool:
            raise ValueError('Invalid fixture setting')
        self.secret_path,self.team_id=secret_path,team_id
        self.allow_insecure_loopback_fixture=allow_insecure_loopback_fixture
        self.require_immutable_sessions=require_immutable_sessions

    async def resolve(self, principal, *, native_thread=None):
        import asyncpg
        principal=canonical_principal(principal)
        requested=_thread(native_thread) if native_thread is not None else None
        if principal.startswith('slack:') and principal.split(':')[1]!=self.team_id:
            raise ValueError('Slack workspace does not match')
        dsn=postgres_dsn(read_secret(self.secret_path),
            allow_insecure_loopback_fixture=self.allow_insecure_loopback_fixture)
        connection=await asyncpg.connect(dsn,timeout=10,command_timeout=15,
            server_settings={'application_name':'maple-review-scope-reader'})
        try:
            role=await connection.fetchrow('''
                SELECT has_schema_privilege(current_user,n.oid,'USAGE') AS usage,
                       has_schema_privilege(current_user,n.oid,'CREATE') AS create_schema,
                       pg_has_role(current_user,n.nspowner,'MEMBER') AS owns_schema,
                       has_database_privilege(current_user,d.oid,'CREATE') AS database_create,
                       pg_has_role(current_user,d.datdba,'MEMBER') AS owns_database,
                       r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolreplication
                FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.rolname=current_user
                JOIN pg_catalog.pg_database d ON d.datname=current_database()
                WHERE n.nspname='maple_session_ledger'
            ''')
            rows=await connection.fetch('''
                SELECT c.relname,c.relkind::text AS kind,
                       pg_has_role(current_user,c.relowner,'MEMBER') AS owns,
                       has_table_privilege(current_user,c.oid,'SELECT') AS can_select,
                       has_any_column_privilege(current_user,c.oid,'INSERT') AS can_insert,
                       has_any_column_privilege(current_user,c.oid,'UPDATE') AS can_update,
                       has_table_privilege(current_user,c.oid,'DELETE') AS can_delete,
                       has_table_privilege(current_user,c.oid,'TRUNCATE') AS can_truncate,
                       has_table_privilege(current_user,c.oid,'TRIGGER') AS can_trigger
                FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='maple_session_ledger' AND c.relname=ANY($1::text[])
            ''',['native_user_sessions','audit_scopes','events'])
            if (role is None or not role['usage'] or any(role[key] for key in
                    ('create_schema','owns_schema','database_create','owns_database','rolsuper','rolbypassrls',
                     'rolcreaterole','rolcreatedb','rolreplication'))
                    or {row['relname'] for row in rows}!={'native_user_sessions','audit_scopes','events'}
                    or any(row['kind']!='r' or not row['can_select'] or any(row[key] for key in
                        ('owns','can_insert','can_update','can_delete','can_truncate','can_trigger')) for row in rows)):
                raise ValueError('A read-only session scope role is required')
            async def require_immutable(table, trigger):
                immutable=await connection.fetchval('''
                    SELECT EXISTS(
                        SELECT 1 FROM pg_catalog.pg_trigger t
                        JOIN pg_catalog.pg_proc p ON p.oid=t.tgfoid
                        JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                        WHERE t.tgrelid=$2::text::regclass AND t.tgname=$3
                          AND NOT t.tgisinternal AND t.tgenabled IN ('O','A') AND t.tgtype=19
                          AND t.tgqual IS NULL AND cardinality(t.tgattr)=1
                          AND t.tgattr[0]=(SELECT attnum FROM pg_catalog.pg_attribute
                              WHERE attrelid=t.tgrelid AND attname='thread_id' AND NOT attisdropped)
                          AND p.proname='prevent_native_session_rebind' AND n.nspname='maple_session_ledger'
                          AND btrim(regexp_replace(p.prosrc,'[[:space:]]+',' ','g'))=$1
                    )
                ''',_IMMUTABLE_BODY,table,trigger)
                if immutable is not True: raise ValueError('Immutable native sessions are required')
            if self.require_immutable_sessions:
                await require_immutable('maple_session_ledger.native_user_sessions','prevent_native_session_rebind')
            async with connection.transaction(isolation='repeatable_read',readonly=True):
                if principal.startswith('slack:'):
                    _,team,user=principal.split(':')
                    native=await connection.fetchrow('SELECT email,team_id,thread_id FROM '
                        'maple_session_ledger.native_user_sessions WHERE team_id=$1 AND user_id=$2',team,user)
                else:
                    native=await connection.fetchrow('SELECT email,team_id,thread_id FROM '
                        'maple_session_ledger.native_user_sessions WHERE email=$1',principal.casefold())
                if native is None or native['team_id']!=self.team_id:
                    raise ValueError('No verified session scope is available')
                thread=_thread(native['thread_id']) if native['thread_id'] is not None else None
                if requested is not None and requested!=thread:
                    table='maple_session_ledger.native_slack_thread_sessions'
                    if await connection.fetchval('SELECT to_regclass($1::text)',table) is None:
                        raise ValueError('Native session does not match the resolved scope')
                    privileges=await connection.fetchrow('''
                        SELECT has_table_privilege(current_user,$1::text,'SELECT') AS can_read,
                               has_any_column_privilege(current_user,$1::text,'INSERT,UPDATE') AS can_write_columns,
                               has_table_privilege(current_user,$1::text,'DELETE,TRUNCATE,TRIGGER') AS can_write_table,
                               pg_has_role(current_user,c.relowner,'MEMBER') AS owns
                        FROM pg_catalog.pg_class c WHERE c.oid=$1::text::regclass
                    ''',table)
                    if (privileges is None or not privileges['can_read'] or privileges['can_write_columns']
                            or privileges['can_write_table'] or privileges['owns']):
                        raise ValueError('A read-only Slack thread scope role is required')
                    if self.require_immutable_sessions:
                        await require_immutable(table,'prevent_native_slack_thread_rebind')
                    thread=await connection.fetchval('SELECT thread_id FROM maple_session_ledger.native_slack_thread_sessions '
                                                     'WHERE email=$1 AND thread_id=$2',native['email'],requested)
                    if thread is None:
                        raise ValueError('Native session does not match the resolved scope')
                scope=await connection.fetchrow('SELECT native_thread,session_id,legacy_evidence FROM '
                    'maple_session_ledger.audit_scopes WHERE principal=$1 AND native_thread=$2',principal,thread)
                if thread is None or scope is None:
                    raise ValueError('No verified session scope is available')
                session=scope['session_id']
                _scope(principal,session)
                if scope['native_thread']!=thread: raise ValueError('Native session scope changed')
                async def delivered(key,kind,category):
                    row=await connection.fetchrow('SELECT session_id,kind,raw,state,audit_sequence FROM '
                        'maple_session_ledger.events WHERE principal=$1 AND event_key=$2',principal,key)
                    if (row is None or row['session_id']!=session or row['kind']!=kind or row['state']!='delivered'
                            or type(row['audit_sequence']) is not int or row['audit_sequence']<=0):
                        raise ValueError('Session evidence is not delivered')
                    raw=bytes(row['raw']); event=_event(row['audit_sequence'],kind,raw,principal=principal,session_id=session)
                    if event is None or event.category!=category: raise ValueError('Invalid session evidence')
                    return row['audit_sequence'],raw,event
                start_seq,start_raw,_=await delivered('start:'+session,'session_context_started','start')
                link_seq=link_raw=None
                if session!=thread:
                    evidence=scope['legacy_evidence']
                    if not isinstance(evidence,str) or not evidence.strip(): raise ValueError('Legacy evidence missing')
                    link_seq,link_raw,event=await delivered('native-session:'+thread,'session_activity','outcome')
                    expected=json.dumps({'type':'native_session_binding','native_thread':thread,
                        'evidence_reference':evidence},ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
                    if event.event_id!='native-session:'+thread or event.content!=expected:
                        raise ValueError('Legacy session evidence conflicts')
                elif scope['legacy_evidence'] is not None:
                    raise ValueError('Unexpected legacy evidence')
                return ReviewScope(principal,thread,session,start_seq,start_raw,link_seq,link_raw)
        finally:
            await connection.close()
