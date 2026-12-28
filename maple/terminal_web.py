"""Stream the existing native terminal to a one-use authorized Slack pane.

Slack identity and session authorization must be verified before a grant is
issued. A deployment must expose these routes over HTTPS and protect its proxy.
"""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import struct
import termios
import uuid
from urllib.parse import urlsplit

from aiohttp import WSMsgType, web

from .agent import ControlRefused
from .local_terminal_connection import LocalTerminalConnection, _settle
from .terminal_bridge import _ready, _write_all, run_terminal_bridge
from .terminal_grants import TerminalGrants


_ASSETS=Path(__file__).with_name('terminal_web')
_HEADERS={
    'Cache-Control':'no-store',
    'Referrer-Policy':'no-referrer',
    'X-Content-Type-Options':'nosniff',
}


def _size(columns,rows):
    if type(columns) is not int or not 20<=columns<=500 or type(rows) is not int or not 5<=rows<=200:
        raise ValueError('Invalid terminal size')
    return struct.pack('HHHH',rows,columns,0,0)


def terminal_headers(public_origin):
    try:
        origin=urlsplit(public_origin)
        if (origin.scheme!='https' or not origin.hostname or origin.username is not None
                or origin.password is not None or origin.path not in ('','/') or origin.query or origin.fragment
                or not origin.netloc.isascii() or any(ord(c)<33 or ord(c)==127 for c in origin.netloc)):
            raise ValueError
        origin.port  # Validate an optional port.
    except (TypeError,ValueError):
        raise ValueError('An HTTPS terminal origin is required') from None
    return _HEADERS|{'Content-Security-Policy':
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        f"connect-src wss://{origin.netloc}; "
        "frame-ancestors https://*.slack.com https://*.slack-gov.com https://*.slack-mcps.com"}


async def terminal_asset(request,headers):
    name=request.match_info['name']
    if name not in ('terminal.js','terminal.css','xterm.js','xterm.css','addon-fit.js'): raise web.HTTPNotFound()
    return web.FileResponse(_ASSETS/name,headers=headers)


class SlackTerminalPane:
    """One configured principal's native terminal, without another chat UI."""

    def __init__(self,terminal,grants,*,session_id,public_origin,expected_session=None):
        if (not isinstance(terminal,LocalTerminalConnection) or not isinstance(grants,TerminalGrants)
                or terminal.audit is not grants.audit or not isinstance(session_id,str)
                or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}',session_id)
                or expected_session is not None and (not isinstance(expected_session,str)
                    or not 0<len(expected_session)<=256
                    or any(ord(char)<33 or ord(char)==127 for char in expected_session))):
            raise ValueError('A matching trusted terminal, grants and session are required')
        self.terminal,self.grants,self.session_id=terminal,grants,session_id
        self.expected_session=expected_session
        self.headers=terminal_headers(public_origin)

    def routes(self,app):
        app.router.add_get('/terminal/{session_id}',self.page)
        app.router.add_get('/terminal-assets/{name}',self.asset)
        app.router.add_get('/terminal-ws/{session_id}',self.socket)

    async def page(self,request):
        if request.match_info['session_id']!=self.session_id: raise web.HTTPNotFound()
        return web.FileResponse(_ASSETS/'index.html',headers=self.headers)

    async def asset(self,request): return await terminal_asset(request,self.headers)

    async def socket(self,request):
        if request.match_info['session_id']!=self.session_id: raise web.HTTPNotFound()
        ws=web.WebSocketResponse(max_msg_size=65536,heartbeat=30)
        await ws.prepare(request)
        master=slave=None; bridge=output=input_task=None; reserved=False
        correlation=uuid.uuid4().hex
        try:
            first=await asyncio.wait_for(ws.receive(),10)
            if first.type!=WSMsgType.TEXT: raise ValueError('Terminal grant required')
            value=json.loads(first.data)
            if not isinstance(value,dict) or set(value)!={'grant','columns','rows'}:
                raise ValueError('Invalid terminal attachment')
            dimensions=_size(value['columns'],value['rows'])
            subject=await self.grants.consume(value['grant'],session_id=self.session_id)
            if subject.principal!=self.terminal.principal: raise ValueError('Terminal principal mismatch')
            admission=await self.terminal.reserve()
            if admission!='admitted': raise ValueError('Terminal is unavailable')
            reserved=True
            await self.terminal.audit.record('terminal_pane_access',json.dumps({
                'principal':subject.principal,'team_id':subject.team_id,'user_id':subject.user_id,
                'session_id':self.session_id,'correlation':correlation},separators=(',',':')).encode())
            master,slave=pty.openpty()
            os.set_blocking(master,False)
            fcntl.ioctl(slave,termios.TIOCSWINSZ,dimensions)
            ready=asyncio.Event()
            bridge=asyncio.create_task(run_terminal_bridge(self.terminal.worker,slave,slave,correlation,ready=ready,
                                                            expected_session=self.expected_session))

            async def forward_output():
                while True:
                    await _ready(master)
                    try: data=os.read(master,65536)
                    except BlockingIOError: continue
                    if not data: return
                    await ws.send_bytes(data)

            async def forward_input():
                async for message in ws:
                    if message.type==WSMsgType.BINARY:
                        if not message.data: raise ValueError('Empty terminal input')
                        await ready.wait()
                        await _write_all(master,message.data)
                    elif message.type==WSMsgType.TEXT:
                        value=json.loads(message.data)
                        if not isinstance(value,dict) or set(value)!={'type','columns','rows'} or value['type']!='resize':
                            raise ValueError('Invalid terminal control')
                        await ready.wait()
                        fcntl.ioctl(slave,termios.TIOCSWINSZ,_size(value['columns'],value['rows']))
                    elif message.type in (WSMsgType.CLOSE,WSMsgType.CLOSED,WSMsgType.ERROR):
                        break
                    else: raise ValueError('Invalid terminal frame')

            output=asyncio.create_task(forward_output())
            input_task=asyncio.create_task(forward_input())
            waiting=asyncio.create_task(ready.wait())
            try:
                done,_=await asyncio.wait((bridge,output,input_task,waiting),return_when=asyncio.FIRST_COMPLETED)
                if bridge in done: await bridge; raise ValueError('Terminal closed before attachment')
                if output in done: await output; raise ValueError('Terminal output closed')
                if input_task in done: await input_task; raise ValueError('Terminal client disconnected')
            finally:
                waiting.cancel(); await asyncio.gather(waiting,return_exceptions=True)
            await ws.send_json({'type':'ready'})
            done,_=await asyncio.wait((bridge,output,input_task),return_when=asyncio.FIRST_COMPLETED)
            for task in done: await task
        except (ValueError,TypeError,KeyError,asyncio.TimeoutError,json.JSONDecodeError,ControlRefused):
            await self.terminal.audit.record('terminal_pane_error' if reserved else 'terminal_pane_refused',json.dumps({
                'session_id':self.session_id,'correlation':correlation},separators=(',',':')).encode())
            await ws.close(code=1008,message=b'Terminal access unavailable')
        finally:
            errors=[]
            for task in (input_task,output,bridge):
                if task is not None:
                    error=await _settle(task)
                    if isinstance(error,Exception): errors.append(error)
            for fd in (master,slave):
                if fd is not None: os.close(fd)
            try:
                if reserved:
                    await self.terminal.audit.record('terminal_pane_closed',json.dumps({
                        'principal':self.terminal.principal,'session_id':self.session_id,
                        'correlation':correlation,'outcome':'uncertain' if errors else 'disconnected'},
                        separators=(',',':')).encode())
            finally:
                if reserved: self.terminal.lock.release()
                await ws.close()
        return ws
