"""Audited internet search and retrieval through InkBox without review.

This narrow exception does not authorize arbitrary HTTP methods or other
external operations. The host must isolate the socket and Sandbox networking.
"""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
from urllib.parse import urlencode, urljoin, urlsplit
import uuid

import httpcore
from aiohttp.helpers import is_ip_address
from aiohttp.resolver import DefaultResolver
from yarl import URL

from .audit_latch import AuditLatch
from .cancellation import finish_on_cancel
from .checkbox_transport import _peer
from .model_relay import _parse, _read, _write
from .native_user_sessions import _thread
from .worker_transport import _close


_SEARCH = 'https://lite.duckduckgo.com/lite/'
_MAX_URL = 8192
_MAX_QUERY = 4096
_CHUNK = 65536
_MAX_REDIRECTS = 8
_IPV4_COMPATIBLE = ipaddress.IPv6Network('::/96')


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


def _public_address(value):
    try:
        address=ipaddress.ip_address(value)
        if isinstance(address,ipaddress.IPv6Address) and address.ipv4_mapped:
            address=address.ipv4_mapped
        # Python's is_global also includes multicast and deprecated IPv6
        # site-local and IPv4-compatible addresses.
        return (address.is_global and not address.is_multicast
                and not (isinstance(address,ipaddress.IPv6Address)
                         and (address.is_site_local or address in _IPV4_COMPATIBLE)))
    except ValueError:
        return False


def _url(value):
    if not isinstance(value,str) or not value or len(value.encode('utf-8'))>_MAX_URL:
        raise ValueError('A bounded web URL is required')
    try:
        parsed=urlsplit(value)
        if (parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or any(ord(c)<33 or ord(c)==127 for c in value)
                or parsed.port is not None and not 1<=parsed.port<=65535):
            raise ValueError
        # Validate the IDNA-normalized host used by the HTTP client, and
        # reject ambiguous literal spellings that ipaddress cannot parse.
        host=URL(value).raw_host
        if not host: raise ValueError
        try: literal=ipaddress.ip_address(host)
        except ValueError:
            if is_ip_address(host): raise ValueError
            literal=None
        if literal is not None and not _public_address(str(literal)): raise ValueError
        if host.lower().rstrip('.')=='localhost': raise ValueError
    except (ValueError,UnicodeError):
        raise ValueError('Unsupported web URL') from None
    # Fragments identify a client-side section and are never sent in HTTP.
    return value.partition('#')[0]


class PublicResolver(DefaultResolver):
    """Reject private and mixed DNS answers before the connector uses them."""

    async def resolve(self,host,port=0,family=socket.AF_INET):
        answers=await super().resolve(host,port,family)
        if not answers or any(not _public_address(item['host']) for item in answers):
            raise OSError('Web destination is not publicly routable')
        return answers


class PublicNetworkBackend(httpcore.AnyIOBackend):
    """Resolve once, refuse mixed/private answers, then connect to a checked IP."""

    def __init__(self, *, allow_loopback_fixture=False):
        self.allow_loopback_fixture=allow_loopback_fixture

    async def connect_tcp(self,host,port,timeout=None,local_address=None,socket_options=None):
        # Only a timeout after address validation is a retryable connection failure.
        checked=[False]
        try:
            async with asyncio.timeout(timeout):
                return await self._connect(host,port,timeout,local_address,socket_options,checked)
        except TimeoutError as error:
            if checked[0]: raise httpcore.ConnectTimeout('Web connection timed out') from error
            raise

    async def _connect(self,host,port,timeout,local_address,socket_options,checked):
        try:
            address=ipaddress.ip_address(host)
        except ValueError:
            resolver=PublicResolver()
            try: answers=await resolver.resolve(host,port,family=socket.AF_UNSPEC)
            finally: await resolver.close()
            addresses=list(dict.fromkeys(item['host'] for item in answers))
        else:
            if (not _public_address(str(address)) and not
                    (self.allow_loopback_fixture and str(address) in ('127.0.0.1','::1'))):
                raise OSError('Web destination is not publicly routable')
            addresses=[str(address)]
        checked[0]=True
        # Race a bounded number of already-checked addresses. A blackholed
        # IPv6 or IPv4 address must not consume the whole connection budget.
        remaining=iter(addresses)
        waves=(len(addresses)+3)//4
        per_address=timeout/waves if timeout is not None else (5.0 if waves>1 else None)
        async def attempt(delay):
            await asyncio.sleep(delay)
            for candidate in remaining:
                try:
                    async with asyncio.timeout(per_address):
                        return await super(PublicNetworkBackend,self).connect_tcp(
                            candidate,port,timeout=per_address,local_address=local_address,
                            socket_options=socket_options)
                except (OSError,TimeoutError,httpcore.ConnectError,httpcore.ConnectTimeout):
                    continue
            return None

        tasks=[asyncio.create_task(attempt(index*.25)) for index in range(min(4,len(addresses)))]
        winner=None
        async def cleanup():
            for task in tasks:
                if not task.done(): task.cancel()
            results=await asyncio.gather(*tasks,return_exceptions=True)
            await asyncio.gather(*(item.aclose() for item in results
                                   if item is not None and not isinstance(item,BaseException) and item is not winner),
                                 return_exceptions=True)
        try:
            pending=set(tasks)
            while pending and winner is None:
                done,pending=await asyncio.wait(pending,return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    value=task.result()
                    if value is not None:
                        winner=value
                        break
        finally:
            try: await finish_on_cancel(cleanup())
            except asyncio.CancelledError:
                if winner is not None: await finish_on_cancel(winner.aclose())
                raise
        if winner is None: raise httpcore.ConnectError('Web destination could not be connected')
        return winner


class WebReadRelay:
    """Stream public internet GETs to a single authenticated Sandbox UID."""

    def __init__(self,audit,*,peer_uid,principal,max_bytes=256*1024*1024,allow_loopback_fixture=False,
                 session_resolver=None,body_capture='metadata-v1'):
        if (not isinstance(audit,AuditLatch) or type(peer_uid) is not int or peer_uid<0
                or not isinstance(principal,str) or not principal or type(max_bytes) is not int
                or not 1<=max_bytes<=2*1024*1024*1024 or type(allow_loopback_fixture) is not bool
                or body_capture not in ('metadata-v1','raw-v1')
                or (session_resolver is not None and (not callable(session_resolver)
                    or getattr(session_resolver,'principal',None)!=principal))):
            raise ValueError('Invalid web relay configuration')
        self.audit,self.peer_uid,self.principal=audit,peer_uid,principal
        self.max_bytes,self.allow_loopback_fixture=max_bytes,allow_loopback_fixture
        self.session_resolver=session_resolver
        self.body_capture=body_capture

    async def _record(self,kind,**values):
        await self.audit.record(kind,_encode(values))

    def _destination(self,value):
        if self.allow_loopback_fixture:
            parsed=urlsplit(value)
            if (parsed.scheme in ('http','https') and parsed.hostname in ('127.0.0.1','::1') and parsed.username is None
                    and parsed.password is None and len(value.encode('utf-8'))<=_MAX_URL
                    and not any(ord(c)<33 or ord(c)==127 for c in value)):
                return value.partition('#')[0]
        return _url(value)

    @asynccontextmanager
    async def _get(self,session,destination,timeout,*,call_id,hop,retry_connect,thread):
        """Retry one failed initial search connection, before any response."""
        for attempt in range(2 if retry_connect else 1):
            if attempt:
                if thread is not None and _thread(await self.session_resolver())!=thread:
                    raise ValueError('Native session changed during web retrieval')
            await self._record('web_read_http_request',call_id=call_id,method='GET',url=destination,hop=hop)
            received=False
            try:
                async with session.stream('GET',str(URL(destination)),
                        headers={'User-Agent':'Maple/1.0','Accept':'*/*','Accept-Encoding':'identity'},
                        extensions={'timeout':timeout}) as response:
                    received=True
                    yield response
                    return
            except (httpcore.ConnectError,httpcore.ConnectTimeout) as error:
                if received or attempt or not retry_connect: raise
                await self._record('web_read_connect_failure',call_id=call_id,hop=hop,
                                   type=type(error).__name__)

    async def handle(self,reader,writer):
        async def emit(value): await _write(writer,_encode(value))
        try:
            await self._stream(emit, reader=reader, writer=writer)
        finally:
            await _close(writer)

    async def chat(self, source, operation, value):
        """InkBox has already authenticated and reserved this chat action."""
        body = bytearray()
        result = {}

        async def collect(event):
            if event["type"] == "start":
                result.update(event)
            elif event["type"] == "chunk":
                body.extend(base64.b64decode(event["data_base64"], validate=True))
                # Leave space for base64 and headers in the 4 MiB turn frame.
                if len(body) > 2 * 1024 * 1024:
                    raise ValueError("Page too large for chat")
            elif event["type"] == "done":
                result["body"] = base64.b64encode(body).decode("ascii")

        raw = _encode({"operation": operation, "value": value})
        try:
            async with asyncio.timeout(30):
                await self._stream(collect, chat_request=(source, raw))
        except TimeoutError:
            return {"error": "Web request timed out"}
        if "body" not in result or not 200 <= result["status"] < 300:
            return {"error": "Web retrieval unconfirmed", "status": result.get("status")}
        return result

    async def _stream(self, emit, *, reader=None, writer=None, chat_request=None):
        call_id=str(uuid.uuid4()); started=False; size=0; recorded_bytes=0; chunks=0
        digest=hashlib.sha256()
        async def record_chunk(chunk,observation):
            nonlocal recorded_bytes,chunks
            await self._record('web_read_http_chunk',**observation)
            digest.update(chunk); recorded_bytes+=len(chunk); chunks+=1
        try:
            if self.audit.failed: raise OSError('Audit unavailable')
            if chat_request is None:
                uid = _peer(writer)
                if uid!=self.peer_uid:
                    await self._record('web_read_peer_refused',call_id=call_id,peer_uid=uid)
                    return
                async with asyncio.timeout(30): raw=await _read(reader)
            else:
                source, raw = chat_request
            await self._record('web_read_request',call_id=call_id,principal=self.principal,
                               request_base64=base64.b64encode(raw).decode('ascii'),
                               approval='web_read_exception',
                               session_binding='chat' if chat_request else ('pending' if self.session_resolver is not None else 'not_configured'),
                               body_capture=self.body_capture)
            thread=None
            if chat_request:
                await self._record('web_read_session_binding', call_id=call_id,
                                   principal=self.principal, source_event_id=source)
            elif self.session_resolver is not None:
                thread=_thread(await self.session_resolver())
                await self._record('web_read_session_binding',call_id=call_id,principal=self.principal,
                                   native_thread=thread)
            value=_parse(raw)
            if not isinstance(value,dict) or set(value)!={'operation','value'}:
                raise ValueError('Invalid web request')
            operation,argument=value['operation'],value['value']
            if operation=='search':
                if not isinstance(argument,str) or not argument.strip() or len(argument.encode('utf-8'))>_MAX_QUERY:
                    raise ValueError('A bounded search query is required')
                destination=_SEARCH+'?'+urlencode({'q':argument})
            elif operation=='fetch':
                destination=self._destination(argument)
            else: raise ValueError('Only web search and retrieval are supported')
            backend=PublicNetworkBackend(allow_loopback_fixture=self.allow_loopback_fixture)
            timeout={'connect':30.0,'read':60.0,'write':60.0,'pool':30.0}
            async with asyncio.timeout(600),httpcore.AsyncConnectionPool(
                    ssl_context=ssl.create_default_context(),http2=True,network_backend=backend) as session:
                for hop in range(_MAX_REDIRECTS+1):
                    if hop and thread is not None and _thread(await self.session_resolver())!=thread:
                        raise ValueError('Native session changed during web retrieval')
                    destination=self._destination(destination)
                    async with self._get(session,destination,timeout,call_id=call_id,hop=hop,
                                         retry_connect=operation=='search' and hop==0,thread=thread) as response:
                        headers=[[base64.b64encode(k).decode(),base64.b64encode(v).decode()]
                                 for k,v in response.headers]
                        version=response.extensions.get('http_version',b'unknown')
                        if not isinstance(version,bytes): raise ValueError('Invalid HTTP version')
                        await self._record('web_read_http_response',call_id=call_id,status=response.status,
                                           headers_base64=headers,hop=hop,http_version=version.decode('ascii','replace'))
                        if response.status in (301,302,303,307,308):
                            locations=[value.decode('utf-8','surrogateescape') for key,value in response.headers
                                       if key.lower()==b'location']
                            if len(locations)!=1 or hop>=_MAX_REDIRECTS:
                                raise ValueError('Invalid or excessive web redirects')
                            destination=urljoin(destination,locations[0]); continue
                        content_type=next((value.decode('latin-1') for key,value in response.headers
                                           if key.lower()==b'content-type'),'')
                        content_encoding=next((value.decode('latin-1') for key,value in response.headers
                                               if key.lower()==b'content-encoding'),'identity')
                        await emit({'type':'start','status':response.status,'url':destination,
                                    'content_type':content_type,'content_encoding':content_encoding})
                        started=True
                        async for received in response.aiter_stream():
                            for offset in range(0,len(received),_CHUNK):
                                chunk=received[offset:offset+_CHUNK]
                                size+=len(chunk)
                                if size>self.max_bytes: raise ValueError('Web response exceeds configured limit')
                                encoded=base64.b64encode(chunk).decode('ascii')
                                observation={'call_id':call_id,'offset':recorded_bytes,'bytes':len(chunk),
                                             'sha256':hashlib.sha256(chunk).hexdigest(),
                                             'capture_policy':self.body_capture}
                                if self.body_capture=='raw-v1': observation['data_base64']=encoded
                                await finish_on_cancel(record_chunk(chunk,observation))
                                await emit({'type':'chunk','data_base64':encoded})
                        if thread is not None and _thread(await self.session_resolver())!=thread:
                            raise ValueError('Native session changed during web retrieval')
                        await self._record('web_read_http_complete',call_id=call_id,bytes=size,status=response.status,
                                           body_sha256=digest.hexdigest(),chunks=chunks,capture_policy=self.body_capture)
                        await emit({'type':'done','bytes':size}); return
                raise ValueError('Web redirect limit exceeded')
        except asyncio.CancelledError:
            if not self.audit.failed:
                await self._record('web_read_failure',call_id=call_id,type='CancelledError',bytes=size,started=started,
                                   recorded_bytes=recorded_bytes,body_sha256=digest.hexdigest(),chunks=chunks,
                                   capture_policy=self.body_capture)
            raise
        except Exception as error:
            try:
                await self._record('web_read_failure',call_id=call_id,type=type(error).__name__,bytes=size,started=started,
                                   recorded_bytes=recorded_bytes,body_sha256=digest.hexdigest(),chunks=chunks,
                                   capture_policy=self.body_capture)
                await emit({'type':'error','reason':'Web retrieval did not complete'})
            except Exception: pass

    async def listen(self,path):
        path=Path(path)
        if not path.is_absolute() or '..' in path.parts or os.path.lexists(path):
            raise ValueError('A fresh absolute web socket is required')
        server=await asyncio.start_unix_server(self.handle,path=str(path))
        os.chmod(path,0o600)
        return server


class WebReadClient:
    """Receive streamed bytes from the authenticated InkBox web relay."""

    def __init__(self,path,*,peer_uid):
        path=Path(path)
        if not path.is_absolute() or '..' in path.parts or type(peer_uid) is not int or peer_uid<0:
            raise ValueError('A trusted web socket and InkBox UID are required')
        self.path,self.peer_uid=str(path),peer_uid

    async def stream(self,operation,value):
        writer=None; started=False; total=0
        try:
            async with asyncio.timeout(30):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if _peer(writer)!=self.peer_uid: raise ValueError('Untrusted InkBox peer')
                await _write(writer,_encode({'operation':operation,'value':value}))
            while True:
                async with asyncio.timeout(90): event=_parse(await _read(reader))
                if not isinstance(event,dict): raise ValueError('Invalid web response')
                kind=event.get('type')
                if (kind=='start' and not started and set(event)=={'type','status','url','content_type','content_encoding'}
                        and type(event['status']) is int and 100<=event['status']<=599
                        and all(isinstance(event[k],str) for k in ('url','content_type','content_encoding'))):
                    started=True; yield event
                elif kind=='chunk' and started and set(event)=={'type','data_base64'}:
                    data=base64.b64decode(event['data_base64'],validate=True); total+=len(data)
                    yield {'type':'chunk','data':data}
                elif kind=='done' and started and set(event)=={'type','bytes'} and event['bytes']==total:
                    yield event; return
                elif kind=='error' and set(event)=={'type','reason'}:
                    raise OSError('Web retrieval was not confirmed')
                else: raise ValueError('Invalid web response sequence')
        finally:
            if writer is not None: await _close(writer)
