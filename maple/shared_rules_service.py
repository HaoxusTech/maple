"""Run the existing GitHub requirements gateway and webhook in shared InkBox."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
import json
import os
from pathlib import Path
import stat

from .cancellation import finish_on_cancel
from .checkbox_service import _lease, _marker, _remove_socket, _save_marker
from .github_rules_gateway import GitHubRulesGateway
from .github_rules_webhook import RulesSignal, RulesWebhook
from .governance_git_cache import GitObjectCache


class SharedRulesService:
    """Share one authenticated rules reader and notification source with CheckBox."""

    def __init__(self, audit, *, owner, repository, repository_id, branch, token, webhook_secret,
                 peer_uid, socket_directory, socket_gid, cache_directory, webhook_port,
                 origin='https://api.github.com',allow_loopback_fixture=False,fixture_remote=None):
        if (type(socket_gid) is not int or socket_gid<0 or type(webhook_port) is not int
                or not 0<=webhook_port<=65535 or webhook_port==0 and not allow_loopback_fixture
                or type(allow_loopback_fixture) is not bool):
            raise ValueError('A trusted socket group and webhook port are required')
        self.audit,self.directory,self.socket_gid=audit,Path(socket_directory),socket_gid
        self.path=self.directory/'rules.sock'; self.git_path=self.directory/'git.sock'
        self.cache_directory=Path(cache_directory); self.repository_path=self.cache_directory/'objects.git'
        self.webhook_port=webhook_port
        self.owner,self.repository,self.peer_uid=owner,repository,peer_uid
        self.fixture_remote,self.allow_loopback_fixture=fixture_remote,allow_loopback_fixture
        signal=RulesSignal()
        self.gateway=GitHubRulesGateway(audit,owner=owner,repository=repository,branch=branch,token=token,
            peer_uid=peer_uid,origin=origin,allow_loopback_fixture=allow_loopback_fixture,signal=signal)
        self.webhook=RulesWebhook(audit,signal,repository_id=repository_id,branch=branch,secret=webhook_secret)

    @asynccontextmanager
    async def _listen_socket(self,name,listener):
        root=self.directory; path=root/(name+'.sock'); lease=parent=server=None; identity=None
        handlers=set(); original=listener.handle
        async def tracked(reader,writer):
            task=asyncio.current_task(); handlers.add(task)
            try: await original(reader,writer)
            finally: handlers.discard(task)
        try:
            if not root.is_absolute() or '..' in root.parts or root.resolve(strict=True)!=root:
                raise ValueError('A canonical rules socket directory is required')
            parent=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            info=os.fstat(parent)
            if (info.st_uid!=os.getuid() or info.st_gid!=self.socket_gid or stat.S_IMODE(info.st_mode)!=0o750):
                raise ValueError('Rules socket directory must be owned by InkBox and accessible only to CheckBox')
            lease,directory=_lease(root/(name+'-gateway-state'))
            previous=_marker(directory,path)
            await self.audit.record('github_rules_socket_intent',json.dumps({'role':name,'socket':str(path),
                                    'previous':previous},separators=(',',':')).encode())
            _remove_socket(parent,path.name,expected=previous)
            listener.handle=tracked
            server=await listener.listen(path)
            info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():
                raise ValueError('Rules socket identity is invalid')
            identity=(info.st_dev,info.st_ino)
            os.chown(path.name,-1,self.socket_gid,dir_fd=parent,follow_symlinks=False)
            info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if ((info.st_dev,info.st_ino)!=identity or info.st_gid!=self.socket_gid
                    or stat.S_IMODE(info.st_mode)!=0o660):
                raise ValueError('Rules socket group or identity is invalid')
            _save_marker(directory,path,identity)
            await self.audit.record('github_rules_socket_bound',json.dumps({'role':name,'socket':str(path),
                'device':identity[0],'inode':identity[1]},separators=(',',':')).encode())
            yield server,handlers
        finally:
            async def cleanup():
                error=None
                if server is not None: server.close()
                await asyncio.sleep(0)
                for task in tuple(handlers): task.cancel()
                await asyncio.gather(*tuple(handlers),return_exceptions=True)
                if server is not None:
                    try: await server.wait_closed()
                    except Exception as failure: error=error or failure
                listener.handle=original
                try:
                    if parent is not None and identity is not None:
                        _remove_socket(parent,path.name,expected=identity)
                except Exception as failure:
                    error=error or failure
                finally:
                    if parent is not None: os.close(parent)
                    if lease is not None: os.close(lease)
                if error is not None: raise RuntimeError('Rules service cleanup was not confirmed') from error
            await finish_on_cancel(cleanup())

    @asynccontextmanager
    async def listen(self):
        """Start the rules API, Git cache and loopback webhook as one service."""
        async with AsyncExitStack() as stack:
            cache=GitObjectCache(self.cache_directory,self.audit,owner=self.owner,repository=self.repository,
                peer_uid=self.peer_uid,reader_gid=self.socket_gid,fixture_remote=self.fixture_remote,
                allow_file_fixture=self.allow_loopback_fixture)
            stack.callback(cache.close)
            await cache.prepare()
            rules=await stack.enter_async_context(self._listen_socket('rules',self.gateway))
            objects=await stack.enter_async_context(self._listen_socket('git',cache))
            runner,site=await self.webhook.listen(host='127.0.0.1',port=self.webhook_port)
            async def close_webhook(): await finish_on_cancel(runner.cleanup())
            stack.push_async_callback(close_webhook)
            if site._server is None: raise OSError('Rules webhook listener is unavailable')
            yield (rules,objects,(site._server,set()))
