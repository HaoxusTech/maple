"""Bounded local transport for delivering trusted ingress to a native worker.

The Sandbox owns the server and can impersonate it. An acknowledgement is an
observation from that untrusted boundary, not proof of a completed task or an
external effect. The deployment must isolate the socket and select the correct
principal; this module does not establish either property.
"""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
import os
import re
import socket
import struct

from .agent import ControlRefused, InputDeferred, UncertainDelivery
from .slack_presentation import MAX_RESPONSE_BYTES
from .slack_workspace_attachment import valid_attachment_path, valid_generated_file_id
from .workspace_sync import MAX_BUNDLE_BYTES
from .workspace_file_request import valid_workspace_path

_LIMIT = 1024 * 1024
_TIMEOUT = 60
_CLOSE_TIMEOUT = 1
_AUDIT_UNAVAILABLE = 'Worker audit collection is unavailable; input was not attempted.'
_PROFILE_SWITCH = 'Plugin change in progress; input was not attempted.'
_NATIVE_BUSY = 'Native work is active; scheduled input was not attempted.'
_BUNDLE_CHUNK = 128 * 1024
_BUNDLE_TIMEOUT = 300


def _check_uploads(items):
    from .slack_attachments import MAX_BYTES, MAX_FILES
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_FILES:
        raise ValueError("Invalid worker upload count")
    remaining = MAX_BYTES
    seen = set()
    for item in items:
        if (not isinstance(item, dict) or set(item) != {"name", "size", "sha256"}
                or not isinstance(item["name"], str) or not re.fullmatch(r"attachment-[1-9]\d*\.(pdf|jpg|png)", item["name"])
                or item["name"] in seen or type(item["size"]) is not int or not 0 < item["size"] <= remaining
                or not isinstance(item["sha256"], str) or not re.fullmatch("[0-9a-f]{64}", item["sha256"])):
            raise ValueError("Invalid worker upload")
        seen.add(item["name"])
        remaining -= item["size"]


def _valid_session_id(value):
    return (isinstance(value,str) and 0<len(value)<=256
            and not any(ord(char)<33 or ord(char)==127 for char in value))


def _valid_answer(token, result):
    """Bound a native question answer before sending it across the socket."""
    if (not isinstance(token,str) or re.fullmatch(r'[0-9a-f]{32}',token) is None
            or not isinstance(result,dict) or set(result)!={'answers'}
            or not isinstance(result['answers'],dict) or not 1<=len(result['answers'])<=10):
        return False
    return all(isinstance(key,str) and 0<len(key)<=256 and isinstance(value,dict)
               and set(value)=={'answers'} and isinstance(value['answers'],list)
               and 1<=len(value['answers'])<=10
               and all(isinstance(answer,str) and 0<len(answer)<=3000 for answer in value['answers'])
               for key,value in result['answers'].items())


def _peer_uid(writer):
    sock=writer.get_extra_info('socket')
    if sock is None: raise ValueError('Peer socket is unavailable')
    return struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))[1]


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _constant(_):
    raise ValueError('invalid JSON constant')


def _json(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_constant)


async def _read(reader, *, limit=_LIMIT):
    size = struct.unpack('!I', await reader.readexactly(4))[0]
    if not 0 < size <= limit: raise ValueError('invalid worker frame size')
    return await reader.readexactly(size)


async def _write(writer, raw, *, limit=_LIMIT):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= limit: raise ValueError('invalid worker frame size')
    writer.write(struct.pack('!I', len(raw)) + raw)
    await writer.drain()


async def _close(writer):
    writer.close()
    try:
        async with asyncio.timeout(_CLOSE_TIMEOUT):
            await writer.wait_closed()
    except asyncio.CancelledError:
        writer.transport.abort()
        raise
    except (TimeoutError, OSError):
        writer.transport.abort()


async def _read_observed(reader, audit_partial, *, limit=_LIMIT):
    observed = bytearray()

    async def take(count):
        value = bytearray()
        while len(value) < count:
            chunk = await reader.read(count - len(value))
            if not chunk: raise EOFError('worker response ended early')
            value.extend(chunk); observed.extend(chunk)
        return bytes(value)

    try:
        size = struct.unpack('!I', await take(4))[0]
        if not 0 < size <= limit: raise ValueError('invalid worker frame size')
        return await take(size)
    except BaseException:
        if observed: await audit_partial(bytes(observed))
        raise


class WorkerClient:
    """Trusted ingress side of one configured Sandbox worker socket."""

    def __init__(self, path, audit, *, peer_uid=None, audit_capture=None, review_request_id=None):
        if (not callable(getattr(audit, 'record', None)) or
                (peer_uid is not None and (type(peer_uid) is not int or peer_uid<0))
                or audit_capture not in (None,'metadata-v1','raw-v1')
                or review_request_id is not None and (not isinstance(review_request_id,str)
                    or not review_request_id or len(review_request_id)>128)):
            raise ValueError('audit writer and valid peer UID are required')
        self.path, self.audit, self.peer_uid = os.fspath(path), audit, peer_uid
        self.audit_capture,self.review_request_id=audit_capture,review_request_id

    async def _record(self, kind, correlation, raw, *, audit_policy=None):
        from .audit_capture import capture
        await self.audit.record(kind, json.dumps({'correlation':correlation,
            **({'review_request_id':self.review_request_id} if self.review_request_id is not None else {}),
            **capture(raw,audit_policy or self.audit_capture,'raw_base64')}, ensure_ascii=True).encode())

    async def send(self, text, correlation, *, expected_session=None, idle_only=False, queue_only=False,
                   workspace_file=None, effort=None, save_destination=None, uploads=(), worker_model=None):
        if not isinstance(text, str) or not isinstance(correlation, str) or not correlation:
            raise ValueError('message and correlation are required')
        value = {'text':text, 'correlation':correlation}
        if expected_session is not None:
            if not _valid_session_id(expected_session):
                raise ValueError('A native session ID is required')
            value['session_id'] = expected_session
        if idle_only:
            if idle_only is not True or expected_session is None:
                raise ValueError('Idle-only input requires a native session ID')
            value['idle_only']=True
        if queue_only:
            if (queue_only is not True or expected_session is None or idle_only
                    or re.fullmatch(r'queued:[0-9a-f]{32}',correlation) is None):
                raise ValueError('Native queue input requires the retained client ID and native session ID')
            value['queue_only']=True
        if workspace_file is not None:
            if expected_session is None or queue_only or not valid_workspace_path(workspace_file):
                raise ValueError('Current workspace evidence requires a relative path and bound session')
            value['workspace_file']=workspace_file
        if uploads:
            if expected_session is None or queue_only:
                raise ValueError("Files require a bound native session")
            value["uploads"] = [{"name": name, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                                for name, raw in uploads]
            _check_uploads(value["uploads"])
        if effort is not None:
            if expected_session is None or queue_only or effort not in ('low', 'medium', 'high'):
                raise ValueError('Turn effort requires a bound session and a supported effort')
            value['effort']=effort
        if worker_model is not None:
            if effort is None or not isinstance(worker_model, str):
                raise ValueError("Model selection requires a bound worker turn")
            value['worker_model'] = worker_model
        if save_destination is not None:
            if expected_session is None or save_destination not in ('private','shared','workspace'):
                raise ValueError('A save destination requires a bound session and a supported scope')
            value['save_destination']=save_destination
        return await self._submit(value, correlation, uploads=uploads)

    async def worker_snapshot(self, correlation):
        result = await self._submit({'operation':'worker_snapshot', 'correlation':correlation}, correlation)
        if (not isinstance(result, dict) or result.keys() != {'thread', 'turn', 'status'}
                or not _valid_session_id(result['thread'])
                or result['turn'] is not None and not _valid_session_id(result['turn'])
                or result['status'] not in ('idle', 'active', 'systemError', 'notLoaded')):
            raise UncertainDelivery('Invalid worker snapshot')
        return result

    async def direct_turn(self, correlation, *, thread, turn, text=None):
        if not _valid_session_id(thread) or not _valid_session_id(turn):
            raise ValueError('An active turn is required')
        data = {'operation':'stop' if text is None else 'steer', 'correlation':correlation,
                'session_id':thread, 'turn_id':turn}
        if text is not None:
            data['text'] = text
        result = await self._submit(data, correlation)
        if text is None:
            if not isinstance(result, str) or not result:
                raise UncertainDelivery('Missing cancellation response')
        elif not isinstance(result, dict) or result.get('turnId') != turn:
            raise UncertainDelivery('Unconfirmed steering target')
        return result

    async def session_identity(self, correlation):
        if not isinstance(correlation,str) or not correlation:
            raise ValueError('Correlation is required')
        result = await self._submit({'operation':'session_identity','correlation':correlation}, correlation)
        if not _valid_session_id(result):
            raise UncertainDelivery('Native session identity was not confirmed')
        return result

    async def workspace_attachment(self, path, correlation, *, expected_session, generated=False):
        validate = valid_generated_file_id if generated else valid_attachment_path
        if (not validate(path) or not _valid_session_id(expected_session)
                or not isinstance(correlation,str) or not correlation):
            raise ValueError('An attachment source and bound session are required')
        field = 'message_id' if generated else 'path'
        result = await self._submit({'operation':'workspace_attachment', field:path,
            'correlation':correlation,'session_id':expected_session}, correlation)
        if result is None:
            return None
        try:
            if generated:
                if not isinstance(result,dict) or set(result)!={'filename','content'}:
                    raise ValueError('Invalid generated attachment response')
                filename, result = result['filename'], result['content']
                if not valid_attachment_path(filename) or '/' in filename:
                    raise ValueError('Invalid generated attachment filename')
            if not isinstance(result,str) or len(result)>4*((MAX_RESPONSE_BYTES+2)//3):
                raise ValueError('Invalid attachment response')
            data = base64.b64decode(result, validate=True)
            if not 0<len(data)<=MAX_RESPONSE_BYTES:
                raise ValueError('Invalid attachment size')
        except ValueError:
            raise UncertainDelivery('Workspace attachment was not confirmed') from None
        return (filename,data) if generated else data

    async def control(self, operation, correlation):
        """Request a native local control; an unconfirmed effect is uncertain."""
        if operation not in ('clear', 'stop') or not isinstance(correlation, str) or not correlation:
            raise ValueError('A supported native control and correlation are required')
        result = await self._submit({'operation':operation, 'correlation':correlation}, correlation)
        if not isinstance(result, str) or not result:
            raise UncertainDelivery('Worker control was not confirmed')
        return result

    async def answer(self,token,result,correlation):
        """Submit a bounded native answer once; uncertain answers are not replayed here."""
        if not _valid_answer(token,result) or not isinstance(correlation,str) or not correlation:
            raise ValueError('A bounded native answer and correlation are required')
        observed=await self._submit({'operation':'answer','token':token,'result':result,
                                     'correlation':correlation},correlation)
        if not isinstance(observed,str) or not observed:
            raise UncertainDelivery('Native answer was not confirmed')
        return observed

    async def terminal_status(self,correlation):
        """Audit and observe the worker's current native terminal generation."""
        if not isinstance(correlation,str) or not correlation: raise ValueError('Correlation is required')
        result=await self._submit({'operation':'terminal_status','correlation':correlation},correlation)
        if (not isinstance(result,dict) or set(result)!={'generation','start','end','error','output_complete','columns','rows'}
                or not isinstance(result['generation'],str) or not re.fullmatch(r'[A-Za-z0-9-]{1,128}',result['generation'])
                or type(result['start']) is not int or type(result['end']) is not int
                or not 0<=result['start']<=result['end'] or type(result['output_complete']) is not bool
                or result['error'] is not None and not isinstance(result['error'],str)
                or type(result['columns']) is not int or not 20<=result['columns']<=500
                or type(result['rows']) is not int or not 5<=result['rows']<=200):
            raise UncertainDelivery('Native terminal status was not confirmed')
        return result

    async def thread_status(self,correlation):
        """Audit and read the native session's activity state."""
        if not isinstance(correlation,str) or not correlation: raise ValueError('Correlation is required')
        result=await self._submit({'operation':'thread_status','correlation':correlation},correlation)
        if result not in ('idle','active','systemError','notLoaded'):
            raise UncertainDelivery('Native thread status was not confirmed')
        return result

    async def approved_modules(self,correlation,*,expected_session):
        """Read the observed module pins from the authenticated worker."""
        if not isinstance(correlation,str) or not correlation or not _valid_session_id(expected_session):
            raise ValueError('Correlation and native session are required')
        result=await self._submit({'operation':'approved_modules','correlation':correlation,
                                   'session_id':expected_session},correlation)
        if result is None:
            return None
        if (not isinstance(result,dict) or set(result)!={'manifest_sha256','modules'}
                or not isinstance(result['manifest_sha256'],str)
                or not re.fullmatch(r'[0-9a-f]{64}',result['manifest_sha256'])
                or not isinstance(result['modules'],dict)
                or any(not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',name)
                       or not isinstance(pin,str) or not re.fullmatch(r'[0-9a-f]{40}',pin)
                       for name,pin in result['modules'].items())):
            raise UncertainDelivery('Native plugin state was not confirmed')
        return result

    @asynccontextmanager
    async def hold_for_profile_switch(self,correlation,*,expected_session):
        """Fence new worker inputs on the old instance until the caller releases it."""
        if not isinstance(correlation,str) or not correlation or not _valid_session_id(expected_session):
            raise ValueError('Correlation and native session are required')
        raw=json.dumps({'operation':'hold_for_profile_switch','correlation':correlation,
                        'session_id':expected_session},separators=(',',':')).encode()
        await self._record('worker_transport_request',correlation,raw)
        writer=None
        try:
            try:
                async with asyncio.timeout(_TIMEOUT):
                    reader,writer=await asyncio.open_unix_connection(self.path)
                    if self.peer_uid is not None and _peer_uid(writer)!=self.peer_uid:
                        raise ValueError('Untrusted worker peer')
                    await _write(writer,raw)
                    response=await _read_observed(reader,lambda data:self._record(
                        'worker_transport_response_partial',correlation,data))
                    await self._record('worker_transport_response',correlation,response)
                    value=_json(response)
                    if value=={'ok':True,'held':False}:
                        raise ControlRefused('Finish active work before changing plugins.')
                    if value!={'ok':True,'held':True}:
                        raise ValueError('The plugin switch hold was not confirmed')
            except ControlRefused:
                raise
            except Exception as error:
                raise UncertainDelivery('The plugin switch hold was not confirmed.') from error
            yield
        finally:
            if writer is not None:
                await _close(writer)

    async def workspace_guidance(self,correlation,*,expected_session):
        """Read bounded guidance from the already bound worker's worktree."""
        from .workspace_guidance import MAX_GUIDANCE_BYTES
        if not isinstance(correlation,str) or not correlation or not _valid_session_id(expected_session):
            raise ValueError('Correlation and native session are required')
        result=await self._submit({'operation':'workspace_guidance','correlation':correlation,
                                   'session_id':expected_session},correlation)
        if result is not None and (not isinstance(result,str) or len(result.encode('utf-8'))>MAX_GUIDANCE_BYTES):
            raise UncertainDelivery('Workspace guidance was not confirmed')
        return result

    async def terminal_read(self,generation,offset,correlation,*,wait=0.25):
        """Audit and read bounded raw native-terminal bytes from a retained cursor."""
        if (not isinstance(generation,str) or not re.fullmatch(r'[A-Za-z0-9-]{1,128}',generation)
                or type(offset) is not int or not 0<=offset<2**63
                or not isinstance(correlation,str) or not correlation or type(wait) not in (int,float)
                or not 0<=wait<=0.25):
            raise ValueError('A valid terminal generation, cursor and correlation are required')
        result=await self._submit({'operation':'terminal_read','generation':generation,'offset':offset,
                                   'wait':wait,'correlation':correlation},correlation)
        try:
            if (not isinstance(result,dict) or set(result)!={'generation','offset','next','data','exit_code','eof','error'}
                    or result['generation']!=generation or type(result['offset']) is not int or result['offset']!=offset
                    or type(result['next']) is not int or not isinstance(result['data'],str)
                    or type(result['eof']) is not bool or result['error'] is not None and not isinstance(result['error'],str)
                    or result['exit_code'] is not None and type(result['exit_code']) is not int): raise ValueError
            raw=base64.b64decode(result['data'],validate=True)
            if len(raw)>65536 or result['next']!=offset+len(raw): raise ValueError
        except (ValueError,TypeError):
            raise UncertainDelivery('Native terminal output was not confirmed') from None
        return result

    async def terminal_write(self,generation,data,correlation):
        """Audit and write native keys once; never replay an uncertain write."""
        if (not isinstance(generation,str) or not re.fullmatch(r'[A-Za-z0-9-]{1,128}',generation)
                or not isinstance(data,bytes) or not 1<=len(data)<=65536
                or not isinstance(correlation,str) or not correlation):
            raise ValueError('A terminal generation, bounded bytes and correlation are required')
        result=await self._submit({'operation':'terminal_write','generation':generation,
            'data_base64':base64.b64encode(data).decode('ascii'),'correlation':correlation},correlation)
        if (not isinstance(result,dict) or set(result)!={'state','generation','bytes'}
                or result['state']!='written' or result['generation']!=generation
                or type(result['bytes']) is not int or result['bytes']!=len(data)):
            raise UncertainDelivery('Native terminal input was not confirmed')
        return result

    async def terminal_attach(self,generation,correlation,*,expected_session=None):
        """Acquire an audited exclusive native-terminal input connection."""
        from .terminal_lease import TerminalLease
        if expected_session is not None and not _valid_session_id(expected_session):
            raise ValueError('A native session ID is required')
        return await TerminalLease.open(self,generation,correlation,expected_session=expected_session)

    async def terminal_resize(self,generation,columns,rows,correlation):
        """Audit and request an exact native terminal size."""
        if (not isinstance(generation,str) or not re.fullmatch(r'[A-Za-z0-9-]{1,128}',generation)
                or type(columns) is not int or not 20<=columns<=500 or type(rows) is not int or not 5<=rows<=200
                or not isinstance(correlation,str) or not correlation):
            raise ValueError('A valid terminal generation, size and correlation are required')
        result=await self._submit({'operation':'terminal_resize','generation':generation,
            'columns':columns,'rows':rows,'correlation':correlation},correlation)
        if result!={'state':'resized','generation':generation,'columns':columns,'rows':rows}:
            raise UncertainDelivery('Native terminal resize was not confirmed')
        return result

    async def preserve_inactive(self, goal_id, previous_goal_ids, correlation, *, expected_session=None,
                                retry_completed=False, expected_input_correlation=None):
        if (not isinstance(goal_id,str) or not re.fullmatch(r'[0-9a-f]{32}',goal_id)
                or not isinstance(previous_goal_ids,list) or len(previous_goal_ids)>4096
                or any(not isinstance(item,str) or not re.fullmatch(r'[0-9a-f]{32}',item)
                       for item in previous_goal_ids) or len(set(previous_goal_ids))!=len(previous_goal_ids)
                or not isinstance(correlation,str) or not correlation
                or type(retry_completed) is not bool
                or expected_input_correlation is not None and (not isinstance(expected_input_correlation,str)
                    or not expected_input_correlation or len(expected_input_correlation)>512 or expected_session is None)
                or expected_session is not None and not _valid_session_id(expected_session)):
            raise ValueError('A valid preservation request and correlation are required')
        value={'operation':'preserve_inactive','goal_id':goal_id,
               'previous_goal_ids':previous_goal_ids,'correlation':correlation}
        if expected_session is not None: value['session_id']=expected_session
        if retry_completed: value['retry_completed']=True
        if expected_input_correlation is not None: value['expected_input_correlation']=expected_input_correlation
        result=await self._submit(value,correlation)
        if result not in ('Preservation is scheduled.','Preservation is already scheduled.'):
            raise UncertainDelivery('Preservation scheduling was not confirmed')
        return result

    async def inspect_preservation(self, goal_id, correlation, *, expected_session=None):
        if (not isinstance(goal_id,str) or not re.fullmatch(r'[0-9a-f]{32}',goal_id)
                or not isinstance(correlation,str) or not correlation
                or expected_session is not None and not _valid_session_id(expected_session)):
            raise ValueError('A preservation goal and correlation are required')
        value={'operation':'inspect_preservation','goal_id':goal_id,'correlation':correlation}
        if expected_session is not None: value['session_id']=expected_session
        result=await self._submit(value,correlation)
        if (not isinstance(result,dict) or set(result)!={'goal_id','goal_status','objective_version','thread_status'}
                or result['goal_id']!=goal_id
                or result['goal_status'] not in ('missing','active','paused','blocked','usageLimited','budgetLimited','complete')
                or result['objective_version'] not in ('none','current','previous','other')
                or ((result['goal_status']=='missing') != (result['objective_version']=='none'))
                or result['thread_status'] not in ('idle','active','systemError','notLoaded')):
            raise UncertainDelivery('Preservation status was not confirmed')
        return result

    async def governance_format_retry(self, correlation):
        if not isinstance(correlation,str) or not correlation:
            raise ValueError('A governance retry correlation is required')
        return await self._submit({'operation':'governance_format_retry','correlation':correlation},correlation)

    async def workspace_object_base(self, correlation):
        """Observe an available workspace base without requiring an idle turn."""
        if not isinstance(correlation,str) or not correlation:
            raise ValueError('A correlation is required')
        result=await self._submit({'operation':'workspace_object_base','correlation':correlation},correlation)
        if not isinstance(result,str) or re.fullmatch(r'[0-9a-f]{40}',result) is None:
            raise UncertainDelivery('Workspace object base was not confirmed')
        return result

    async def import_workspace_objects(self, base, target, content, correlation):
        """Import objects and retain their revision without changing the worktree."""
        if (not isinstance(base,str) or re.fullmatch(r'[0-9a-f]{40}',base) is None
                or not isinstance(target,str) or re.fullmatch(r'[0-9a-f]{40}',target) is None
                or not isinstance(content,bytes) or len(content)>MAX_BUNDLE_BYTES
                or (not content and base!=target)
                or not isinstance(correlation,str) or not correlation):
            raise ValueError('Commit IDs, a bounded bundle and a correlation are required')
        digest=hashlib.sha256(content).hexdigest()
        result=await self._submit({'operation':'import_workspace_objects','expected':base,'target':target,
                                   'size':len(content),'sha256':digest,'correlation':correlation},correlation,
                                  bundle=content)
        if result!='Shared workspace revision is retained.':
            raise UncertainDelivery('Workspace object import was not confirmed')
        return result

    async def workspace_has_shared_revision(self, revision, correlation):
        if (not isinstance(revision,str) or re.fullmatch(r'[0-9a-f]{40}',revision) is None
                or not isinstance(correlation,str) or not correlation):
            raise ValueError('A commit ID and correlation are required')
        result=await self._submit({'operation':'workspace_has_shared_revision','target':revision,
                                   'correlation':correlation},correlation)
        if type(result) is not bool: raise UncertainDelivery('Workspace object check was not confirmed')
        return result

    async def workspace_has_private_revision(self, revision, correlation, *, filename=None):
        if (not isinstance(revision, str) or re.fullmatch(r'[0-9a-f]{7,64}', revision) is None
                or not isinstance(correlation, str) or not correlation):
            raise ValueError('A commit ID and correlation are required')
        if filename is not None and (not isinstance(filename,str) or re.fullmatch(r'[\w-][\w.-]{0,127}',filename) is None):
            raise ValueError('An unqualified record filename is required')
        request = {'operation': 'workspace_has_private_revision', 'target': revision, 'correlation': correlation}
        if filename is not None:
            request['filename'] = filename
        result = await self._submit(request, correlation)
        if type(result) is not bool:
            raise UncertainDelivery('Private workspace check was not confirmed')
        return result

    async def _submit(self, value, correlation, *, bundle=None, audit_policy=None, uploads=()):
        payload = json.dumps(value, ensure_ascii=True,
                             allow_nan=False, separators=(',', ':')).encode()
        if len(payload) > _LIMIT: raise ValueError('worker request exceeds transport limit')
        await self._record('worker_transport_request', correlation, payload)
        writer = None
        try:
            async with asyncio.timeout(_BUNDLE_TIMEOUT if bundle is not None else _TIMEOUT):
                reader, writer = await asyncio.open_unix_connection(self.path)
                if self.peer_uid is not None and _peer_uid(writer)!=self.peer_uid:
                    raise ValueError('Untrusted worker peer')
                await _write(writer, payload)
                # The audited manifest binds each separate binary frame.
                for _, raw in uploads:
                    await _write(writer, raw, limit=len(raw))
                if bundle is not None:
                    for offset in range(0,len(bundle),_BUNDLE_CHUNK):
                        chunk=bundle[offset:offset+_BUNDLE_CHUNK]
                        await self.audit.record('worker_transport_bundle_chunk_intent',json.dumps({
                            'correlation':correlation,'offset':offset,
                            'raw_base64':base64.b64encode(chunk).decode()},ensure_ascii=True).encode())
                        await _write(writer,chunk)
                response = await _read_observed(reader, lambda raw: self._record(
                    'worker_transport_response_partial', correlation, raw,audit_policy=audit_policy))
                await self._record('worker_transport_response', correlation, response,audit_policy=audit_policy)
                result = _json(response)
                if (isinstance(result,dict) and set(result)=={'ok','deferred','reason'}
                        and result['ok'] is False and result['deferred'] is True
                        and result['reason'] in (_AUDIT_UNAVAILABLE,
                                                 _PROFILE_SWITCH,
                                                 _NATIVE_BUSY,
                                                 'Terminal is attached; input was not attempted.',
                                                 'Native session changed; input was not attempted.')):
                    raise InputDeferred(result['reason'])
                if ('operation' in value and isinstance(result,dict) and set(result)=={'ok','refused','reason'}
                        and result['ok'] is False and result['refused'] is True
                        and isinstance(result['reason'],str) and result['reason']):
                    raise ControlRefused(result['reason'])
                if not isinstance(result, dict) or set(result) != {'ok', 'result'} or result['ok'] is not True:
                    raise ValueError('unconfirmed worker submission')
                return result['result']
        except asyncio.CancelledError:
            raise
        except (ControlRefused, InputDeferred):
            raise
        except Exception:
            # The native session may already have accepted the message. The
            # caller retains it for retry, even if only response audit failed.
            raise UncertainDelivery('Worker submission was not confirmed') from None
        finally:
            if writer is not None:
                await _close(writer)


class WorkerServer:
    """One native worker in the Sandbox; does not authenticate a principal."""

    def __init__(self, worker, *, admission=None, governance_mode=False, terminal_control=False):
        if not callable(getattr(worker, 'send', None)): raise ValueError('native worker is required')
        if admission is not None and not isinstance(admission,asyncio.Event):
            raise ValueError('Worker admission must be an event')
        if (type(governance_mode) is not bool or type(terminal_control) is not bool
                or governance_mode and terminal_control): raise ValueError('Invalid worker mode')
        self.worker, self.lock, self.admission = worker, asyncio.Lock(), admission
        self.bundle_lock=asyncio.Lock()
        self.terminal_lease_lock=asyncio.Lock()
        self.terminal_attached=False
        self.profile_switch_held=False
        self.governance_mode=governance_mode
        self.terminal_control=terminal_control

    async def handle(self, reader, writer, *, sandbox_sender=False):
        bundle_owned=False
        try:
            async with asyncio.timeout(_TIMEOUT) as deadline:
                data = _json(await _read(reader))
                if (not isinstance(data, dict) or not isinstance(data.get('correlation'), str)
                        or not data['correlation']):
                    raise ValueError('invalid worker request')
                if sandbox_sender:
                    # A sandbox process may send only an explicitly attributed
                    # event to its current agent. It cannot issue controls,
                    # choose a session, answer questions or import objects.
                    from .session_event import parse_event
                    if (set(data) != {'text','correlation'} or parse_event(data.get('text')) is None
                            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}',data['correlation']) is None):
                        raise ValueError('invalid sandbox event')
                if data.get('operation')=='workspace_attachment':
                    generated = 'message_id' in data
                    field = 'message_id' if generated else 'path'
                    validate = valid_generated_file_id if generated else valid_attachment_path
                    if (self.governance_mode or set(data)!={'operation','session_id','correlation',field}
                            or not _valid_session_id(data['session_id']) or not validate(data[field])
                            or self.admission is not None and not self.admission.is_set()):
                        raise ValueError('Invalid workspace attachment request')
                    options = {'generated': True} if generated else {}
                    try:
                        result = await self.worker.workspace_attachment(
                            data[field],expected_session=data['session_id'],**options)
                    except ControlRefused as error:
                        response = {'ok':False,'refused':True,'reason':str(error)}
                    else:
                        response = {'ok':True,'result':result}
                    await _write(writer,json.dumps(response,separators=(',',':')).encode())
                    return
                if data.get('operation')=='hold_for_profile_switch':
                    if (self.governance_mode or set(data)!={'operation','correlation','session_id'}
                            or not _valid_session_id(data['session_id'])):
                        raise ValueError('Invalid plugin switch request')
                    async with self.lock:
                        if self.admission is not None and not self.admission.is_set():
                            raise ValueError('Worker audit collection is unavailable')
                        held=(not self.profile_switch_held and not self.terminal_attached
                              and await self.worker.confirm_profile_switch_idle(data['session_id']))
                        if held:
                            self.profile_switch_held=True
                    try:
                        await _write(writer,b'{"ok":true,"held":true}' if held else b'{"ok":true,"held":false}')
                        if held:
                            deadline.reschedule(None)
                            await reader.read(1)
                    finally:
                        if held:
                            self.profile_switch_held=False
                    return
                message = (set(data)-{'effort','save_destination','uploads','worker_model'} in ({'text','correlation'}, {'text','correlation','session_id'},
                                         {'text','correlation','session_id','idle_only'},
                                         {'text','correlation','session_id','queue_only'},
                                         {'text','correlation','session_id','workspace_file'},
                                         {'text','correlation','session_id','idle_only','workspace_file'})
                           and isinstance(data['text'],str)
                           and ("uploads" not in data or ("session_id" in data and "queue_only" not in data))
                           and ('effort' not in data or ('session_id' in data and 'queue_only' not in data
                                                         and data['effort'] in ('low', 'medium', 'high')))
                           and ('worker_model' not in data or ('effort' in data and not self.governance_mode
                                                                and isinstance(data['worker_model'], str)))
                           and ('save_destination' not in data or ('session_id' in data
                                and data['save_destination'] in ('private','shared','workspace')))
                           and ('workspace_file' not in data or valid_workspace_path(data['workspace_file']))
                           and ('idle_only' not in data or data['idle_only'] is True)
                           and ('queue_only' not in data or data['queue_only'] is True
                                and re.fullmatch(r'queued:[0-9a-f]{32}',data['correlation']) is not None)
                           and ('session_id' not in data or
                                (not self.governance_mode and _valid_session_id(data['session_id']))))
                control = set(data) == {'operation', 'correlation'} and data['operation'] in ('clear', 'stop')
                directed = (not self.governance_mode and not sandbox_sender
                            and _valid_session_id(data.get('session_id')) and _valid_session_id(data.get('turn_id'))
                            and (data.get('operation') == 'stop' and set(data) == {
                                'operation','correlation','session_id','turn_id'}
                                or data.get('operation') == 'steer' and set(data) == {
                                    'operation','correlation','session_id','turn_id','text'}
                                and isinstance(data['text'], str) and data['text']))
                control = control or directed
                answer=(not self.governance_mode and set(data)=={'operation','token','result','correlation'}
                        and data['operation']=='answer' and _valid_answer(data['token'],data['result']))
                terminal_status=(not self.governance_mode and set(data)=={'operation','correlation'}
                                 and data['operation']=='terminal_status')
                thread_status=(not self.governance_mode and set(data)=={'operation','correlation'}
                               and data['operation'] in ('thread_status','worker_snapshot'))
                session_identity=(not self.governance_mode and set(data)=={'operation','correlation'}
                                  and data['operation']=='session_identity')
                workspace_guidance=(not self.governance_mode and set(data)=={'operation','correlation','session_id'}
                                    and data['operation']=='workspace_guidance' and _valid_session_id(data['session_id']))
                approved_modules=(not self.governance_mode and set(data)=={'operation','correlation','session_id'}
                                  and data['operation']=='approved_modules' and _valid_session_id(data['session_id']))
                terminal_attach=(self.terminal_control and set(data) in (
                                 {'operation','correlation','generation'},
                                 {'operation','correlation','generation','session_id'})
                                 and data['operation']=='terminal_attach' and isinstance(data['generation'],str)
                                 and re.fullmatch(r'[A-Za-z0-9-]{1,128}',data['generation']) is not None
                                 and ('session_id' not in data or _valid_session_id(data['session_id'])))
                terminal_read=(not self.governance_mode and set(data)=={'operation','correlation','generation','offset','wait'}
                               and data['operation']=='terminal_read' and isinstance(data['generation'],str)
                               and re.fullmatch(r'[A-Za-z0-9-]{1,128}',data['generation']) is not None
                               and type(data['offset']) is int and 0<=data['offset']<2**63
                               and type(data['wait']) in (int,float) and 0<=data['wait']<=0.25)
                terminal_write=(self.terminal_control and set(data)=={'operation','correlation','generation','data_base64'}
                                and data['operation']=='terminal_write' and isinstance(data['generation'],str)
                                and re.fullmatch(r'[A-Za-z0-9-]{1,128}',data['generation']) is not None
                                and isinstance(data['data_base64'],str) and len(data['data_base64'])<=87384)
                terminal_resize=(self.terminal_control and set(data)=={'operation','correlation','generation','columns','rows'}
                                 and data['operation']=='terminal_resize' and isinstance(data['generation'],str)
                                 and re.fullmatch(r'[A-Za-z0-9-]{1,128}',data['generation']) is not None
                                 and type(data['columns']) is int and 20<=data['columns']<=500
                                 and type(data['rows']) is int and 5<=data['rows']<=200)
                governance_retry=(self.governance_mode and set(data)=={'operation','correlation'}
                                  and data['operation']=='governance_format_retry')
                object_base=(not self.governance_mode and set(data)=={'operation','correlation'}
                             and data['operation']=='workspace_object_base')
                object_check=(not self.governance_mode and set(data)=={'operation','correlation','target'}
                              and data['operation']=='workspace_has_shared_revision' and isinstance(data['target'],str)
                              and re.fullmatch(r'[0-9a-f]{40}',data['target']) is not None)
                private_fields={'operation','correlation','target'}
                private_check=(not self.governance_mode and private_fields<=set(data)<=private_fields|{'filename'}
                               and data['operation']=='workspace_has_private_revision' and isinstance(data['target'],str)
                               and re.fullmatch(r'[0-9a-f]{7,64}',data['target']) is not None
                               and ('filename' not in data or (isinstance(data['filename'],str)
                                    and re.fullmatch(r'[\w-][\w.-]{0,127}',data['filename']) is not None)))
                object_bundle=(not self.governance_mode
                    and set(data)=={'operation','correlation','expected','target','size','sha256'}
                    and data['operation']=='import_workspace_objects'
                    and isinstance(data['expected'],str) and re.fullmatch(r'[0-9a-f]{40}',data['expected']) is not None
                    and isinstance(data['target'],str) and re.fullmatch(r'[0-9a-f]{40}',data['target']) is not None
                    and type(data['size']) is int and 0<=data['size']<=MAX_BUNDLE_BYTES
                    and (data['size']>0 or data['expected']==data['target'])
                    and isinstance(data['sha256'],str) and re.fullmatch(r'[0-9a-f]{64}',data['sha256']) is not None)
                preserve_fields={'operation','correlation','goal_id','previous_goal_ids'}
                preserve = (preserve_fields<=set(data)<=preserve_fields|{'session_id','retry_completed','expected_input_correlation'}
                    and data['operation']=='preserve_inactive' and isinstance(data['goal_id'],str)
                    and re.fullmatch(r'[0-9a-f]{32}',data['goal_id']) is not None
                    and isinstance(data['previous_goal_ids'],list) and len(data['previous_goal_ids'])<=4096
                    and all(isinstance(item,str) and re.fullmatch(r'[0-9a-f]{32}',item) is not None
                            for item in data['previous_goal_ids'])
                    and len(set(data['previous_goal_ids']))==len(data['previous_goal_ids'])
                    and ('retry_completed' not in data or data['retry_completed'] is True)
                    and ('expected_input_correlation' not in data or ('session_id' in data
                         and isinstance(data['expected_input_correlation'],str)
                         and 0<len(data['expected_input_correlation'])<=512))
                    and ('session_id' not in data or _valid_session_id(data['session_id'])))
                inspect_preservation=(not self.governance_mode and set(data) in (
                    {'operation','correlation','goal_id'},{'operation','correlation','goal_id','session_id'})
                    and data['operation']=='inspect_preservation' and isinstance(data['goal_id'],str)
                    and re.fullmatch(r'[0-9a-f]{32}',data['goal_id']) is not None
                    and ('session_id' not in data or _valid_session_id(data['session_id'])))
                if not message and not control and not answer and not terminal_status and not thread_status and not session_identity and not workspace_guidance and not approved_modules and not terminal_read and not terminal_attach and not terminal_write and not terminal_resize and not preserve and not inspect_preservation and not governance_retry and not object_base and not object_bundle and not object_check and not private_check:
                    raise ValueError('invalid worker request')
                uploads = []
                if message and "uploads" in data:
                    _check_uploads(data["uploads"])
                    for item in data["uploads"]:
                        raw = await _read(reader, limit=item["size"])
                        if len(raw) != item["size"] or hashlib.sha256(raw).hexdigest() != item["sha256"]:
                            raise ValueError("Worker upload mismatch")
                        uploads.append((item["name"], raw))
                if terminal_attach:
                    from .terminal_lease import serve_terminal_lease
                    deadline.reschedule(None)
                    await serve_terminal_lease(self,reader,writer,data['generation'],data.get('session_id'))
                    return
                content=None
                if terminal_write:
                    content=base64.b64decode(data['data_base64'],validate=True)
                    if not 1<=len(content)<=65536: raise ValueError('Invalid terminal input')
                if object_bundle:
                    deadline.reschedule(asyncio.get_running_loop().time()+_BUNDLE_TIMEOUT)
                    await self.bundle_lock.acquire(); bundle_owned=True
                    received=bytearray(); digest=hashlib.sha256()
                    while len(received)<data['size']:
                        chunk=await _read(reader)
                        if len(chunk)>_BUNDLE_CHUNK or len(received)+len(chunk)>data['size']:
                            raise ValueError('Invalid workspace bundle chunk')
                        received.extend(chunk); digest.update(chunk)
                    if digest.hexdigest()!=data['sha256']:
                        raise ValueError('Workspace bundle digest differs')
                    content=bytes(received); del received
                if terminal_status or thread_status or session_identity or workspace_guidance or approved_modules or terminal_read or object_base or object_bundle or object_check or private_check:
                    if self.admission is not None and not self.admission.is_set():
                        raise ValueError('worker audit collection is unavailable')
                    try:
                        if terminal_status: result=await self.worker.terminal_status()
                        elif thread_status:
                            result = (await self.worker.thread_status(snapshot=True)
                                      if data['operation']=='worker_snapshot' else await self.worker.thread_status())
                        elif session_identity: result=await self.worker.session_identity()
                        elif workspace_guidance: result=await self.worker.workspace_guidance(data['session_id'])
                        elif approved_modules: result=await self.worker.approved_modules(data['session_id'])
                        elif terminal_read: result=await self.worker.terminal_read(data['generation'],data['offset'],data['wait'])
                        elif object_base: result=await self.worker.workspace_object_base()
                        elif object_check: result=await self.worker.workspace_has_shared_revision(data['target'])
                        elif private_check: result=await self.worker.workspace_has_private_revision(data['target'],
                                                                                                    filename=data.get('filename'))
                        else: result=await self.worker.import_workspace_objects(data['expected'],data['target'],
                                                                                content,data['sha256'])
                    except ControlRefused as error:
                        await _write(writer,json.dumps({'ok':False,'refused':True,'reason':str(error)},
                            ensure_ascii=True,allow_nan=False,separators=(',',':')).encode())
                        return
                    await _write(writer,json.dumps({'ok':True,'result':result},ensure_ascii=True,
                        allow_nan=False,separators=(',',':')).encode())
                    return
                workspace_unavailable=None
                prepare=getattr(self.worker,'prepare_workspace_sources',None)
                if (message and not data.get('queue_only') and callable(prepare)
                        and (self.admission is None or self.admission.is_set())):
                    try:
                        workspace_unavailable=await prepare(expected_session=data.get('session_id'))
                    except InputDeferred as error:
                        if str(error) != 'Native session changed; input was not attempted.': raise
                        await _write(writer,json.dumps({'ok':False,'deferred':True,'reason':str(error)},
                            ensure_ascii=True,separators=(',',':')).encode())
                        return
                async with self.lock:
                    if self.profile_switch_held:
                        await _write(writer,json.dumps({'ok':False,'deferred':True,'reason':_PROFILE_SWITCH},
                            separators=(',',':')).encode())
                        return
                    if self.admission is not None and not self.admission.is_set():
                        if message:
                            await _write(writer,json.dumps({'ok':False,'deferred':True,'reason':_AUDIT_UNAVAILABLE},
                                ensure_ascii=True,separators=(',',':')).encode())
                            return
                        raise ValueError('worker audit collection is unavailable')
                    if self.terminal_attached and (not message or data.get('idle_only') is True
                                                   or getattr(self.worker,'serial_control',False)):
                        await _write(writer,b'{"ok":false,"deferred":true,"reason":"Terminal is attached; input was not attempted."}')
                        return
                    if message:
                        try:
                            kwargs={}
                            if 'session_id' in data:
                                kwargs['expected_session']=data['session_id']
                            if data.get('idle_only') is True:
                                kwargs['idle_only']=True
                            if data.get('queue_only') is True:
                                kwargs['queue_only']=True
                            if 'workspace_file' in data:
                                kwargs['workspace_file']=data['workspace_file']
                            if uploads:
                                kwargs["uploads"] = uploads
                            if 'effort' in data:
                                kwargs['effort']=data['effort']
                            if 'worker_model' in data:
                                kwargs['worker_model'] = data['worker_model']
                            if 'save_destination' in data:
                                kwargs['save_destination']=data['save_destination']
                            if workspace_unavailable is not None:
                                kwargs['workspace_unavailable']=workspace_unavailable
                            result = await self.worker.send(data['text'],data['correlation'],**kwargs)
                        except InputDeferred as error:
                            if str(error) not in ('Native session changed; input was not attempted.',_NATIVE_BUSY): raise
                            await _write(writer,json.dumps({'ok':False,'deferred':True,'reason':str(error)},
                                ensure_ascii=True,separators=(',',':')).encode())
                            return
                    elif governance_retry:
                        result = await self.worker.governance_format_retry(data['correlation'])
                    else:
                        try:
                            if preserve:
                                kwargs={}
                                if 'session_id' in data: kwargs['expected_session']=data['session_id']
                                if 'retry_completed' in data: kwargs['retry_completed']=True
                                if 'expected_input_correlation' in data:
                                    kwargs['expected_input_correlation']=data['expected_input_correlation']
                                result = await self.worker.preserve_inactive(data['goal_id'],data['previous_goal_ids'],**kwargs)
                            elif inspect_preservation:
                                if 'session_id' in data:
                                    result = await self.worker.inspect_preservation(data['goal_id'],expected_session=data['session_id'])
                                else:
                                    result = await self.worker.inspect_preservation(data['goal_id'])
                            elif directed:
                                expected = dict(expected_session=data['session_id'], expected_turn=data['turn_id'])
                                if data['operation'] == 'stop':
                                    result = await self.worker.stop(**expected)
                                else:
                                    try:
                                        result = await self.worker.send(data['text'], data['correlation'], **expected)
                                    except InputDeferred as error:
                                        raise ControlRefused(str(error)) from error
                            elif terminal_write:
                                result = await self.worker.terminal_write(data['generation'],content)
                            elif terminal_resize:
                                result = await self.worker.terminal_resize(data['generation'],data['columns'],data['rows'])
                            elif answer:
                                result = await self.worker.answer(data['token'],data['result'])
                            else:
                                action = self.worker.clear if data['operation'] == 'clear' else self.worker.stop
                                result = await action()
                        except ControlRefused as error:
                            raw = json.dumps({'ok':False, 'refused':True, 'reason':str(error)},
                                             ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()
                            await _write(writer, raw)
                            return
                raw = json.dumps({'ok':True, 'result':result}, ensure_ascii=True,
                                 allow_nan=False, separators=(',', ':')).encode()
                await _write(writer, raw)
        except asyncio.CancelledError:
            raise
        except Exception:
            try:
                async with asyncio.timeout(_CLOSE_TIMEOUT):
                    await _write(writer, b'{"ok":false}')
            except Exception: pass
        finally:
            if bundle_owned: self.bundle_lock.release()
            await _close(writer)

    async def listen(self, path):
        path = os.fspath(path)
        if os.path.lexists(path): raise FileExistsError('worker socket already exists')
        server = await asyncio.start_unix_server(self.handle, path=path)
        os.chmod(path, 0o600)
        return server
