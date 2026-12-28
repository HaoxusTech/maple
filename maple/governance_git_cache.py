"""InkBox-only Git object acquisition for one public requirements repository.

CheckBox verifies approval and object hashes separately. The cache must be
mounted read-only into CheckBox and kept inaccessible to the Sandbox.
"""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
from urllib.parse import urlsplit

from .audit_latch import AuditLatch
from .checkbox_transport import _path, _peer
from .private_storage import private_directory
from .rules_snapshot import _ENV
from .worker_transport import _close, _json, _read, _write


_NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z')
_SHA=re.compile(r'[0-9a-f]{40}\Z')
_TIMEOUT=120


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()


class GitObjectCache:
    """Acquire exact commit objects from a fixed public GitHub repository."""

    def __init__(self,directory,audit,*,owner,repository,peer_uid,reader_gid,fixture_remote=None,allow_file_fixture=False):
        if (not isinstance(audit,AuditLatch) or any(not isinstance(v,str) or not _NAME.fullmatch(v)
                for v in (owner,repository)) or type(peer_uid) is not int or peer_uid<0
                or type(reader_gid) is not int or reader_gid<0 or type(allow_file_fixture) is not bool
                or (fixture_remote is not None and not allow_file_fixture)):
            raise ValueError('Invalid requirements cache configuration')
        self.directory=private_directory(directory,require_absolute=True)
        self.audit,self.peer_uid,self.reader_gid=audit,peer_uid,reader_gid
        self.remote=f'https://github.com/{owner}/{repository}.git'
        if fixture_remote is not None:
            parsed=urlsplit(fixture_remote)
            if (parsed.scheme!='file' or parsed.netloc or parsed.query or parsed.fragment
                    or not Path(parsed.path).is_absolute() or '..' in Path(parsed.path).parts):
                raise ValueError('Invalid local fixture repository')
            self.remote=fixture_remote
        self.fixture=fixture_remote is not None
        self.repo=self.directory/'objects.git'; self.marker=self.directory/'identity.json'
        self.identity={'owner':owner,'repository':repository,'remote':self.remote,'reader_gid':reader_gid}
        self.lock=asyncio.Lock()
        self.lease=os.open(self.directory/'cache.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        try:
            info=os.fstat(self.lease)
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077:
                raise ValueError('Unsafe requirements cache lease')
            fcntl.flock(self.lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BaseException:
            os.close(self.lease); self.lease=None; raise

    async def _record(self,kind,**fields): await self.audit.record(kind,_encode(fields))

    async def _git(self,*arguments,capture=False):
        env={**_ENV,'GIT_ALLOW_PROTOCOL':'file' if self.fixture else 'https'}
        process=await asyncio.create_subprocess_exec('/usr/bin/git',*arguments,env=env,
            stdin=asyncio.subprocess.DEVNULL,stdout=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,start_new_session=True)
        try:
            stdout,_=await asyncio.wait_for(process.communicate(),_TIMEOUT)
            if process.returncode!=0: raise OSError('Git object acquisition failed')
            if capture and len(stdout)>128: raise ValueError('Unexpected Git response')
            return stdout
        except BaseException:
            if process.returncode is None:
                try: os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                await process.wait()
            raise

    async def _initialize(self):
        if os.path.lexists(self.repo) or os.path.lexists(self.marker):
            try:
                info=self.repo.lstat(); marker=self.marker.lstat()
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_gid!=self.reader_gid
                        or info.st_mode&0o007 or not stat.S_ISREG(marker.st_mode) or marker.st_uid!=os.getuid()
                        or marker.st_nlink!=1 or marker.st_mode&0o077 or marker.st_size>4096
                        or json.loads(self.marker.read_text(encoding='utf-8'))!=self.identity):
                    raise ValueError
            except (OSError,ValueError,TypeError):
                raise ValueError('Existing requirements cache identity is unavailable') from None
            if await self._git('-C',str(self.repo),'rev-parse','--is-bare-repository',capture=True)!=b'true\n':
                raise ValueError('Requirements cache is not a bare repository')
            return
        self.repo.mkdir(mode=0o700)
        os.chown(self.repo,-1,self.reader_gid); os.chmod(self.repo,0o2770)
        await self._git('init','--bare','--shared=group','--template=/dev/null','--quiet',str(self.repo))
        fd=os.open(self.marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,'wb') as output:
            output.write(_encode(self.identity)); output.flush(); os.fsync(output.fileno())
        directory=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try: os.fsync(directory)
        finally: os.close(directory)

    async def prepare(self):
        """Create or verify the empty repository before its read-only mount is needed."""
        async with self.lock:
            if self.lease is None or self.audit.failed:
                raise OSError('Requirements cache or audit is unavailable')
            await self._record('requirements_git_prepare_intent',repository=self.identity['owner']+'/'+self.identity['repository'])
            try:
                await self._initialize()
                await self._record('requirements_git_prepare_complete',repository=self.identity['owner']+'/'+self.identity['repository'])
            except BaseException as error:
                if not self.audit.failed:
                    await self._record('requirements_git_prepare_failure',type=type(error).__name__)
                raise

    async def ensure(self,revision,reviewed_head):
        if any(not isinstance(value,str) or not _SHA.fullmatch(value) for value in (revision,reviewed_head)):
            raise ValueError('Full Git commit IDs are required')
        async with self.lock:
            if self.lease is None or self.audit.failed: raise OSError('Requirements cache or audit is unavailable')
            await self._record('requirements_git_fetch_intent',revision=revision,reviewed_head=reviewed_head,
                               repository=self.identity['owner']+'/'+self.identity['repository'])
            try:
                await self._initialize()
                await self._git('-C',str(self.repo),'-c','credential.helper=','-c','core.hooksPath=/dev/null',
                    'fetch','--quiet','--depth=1','--no-tags','--no-recurse-submodules',
                    '--no-write-fetch-head','--',self.remote,revision,reviewed_head)
                for oid in (revision,reviewed_head):
                    if await self._git('-C',str(self.repo),'cat-file','-t',oid,capture=True)!=b'commit\n':
                        raise ValueError('Requested requirements object is not a commit')
                await self._record('requirements_git_fetch_complete',revision=revision,reviewed_head=reviewed_head)
            except BaseException as error:
                if not self.audit.failed:
                    await self._record('requirements_git_fetch_failure',revision=revision,
                                       reviewed_head=reviewed_head,type=type(error).__name__)
                raise

    async def handle(self,reader,writer):
        try:
            if _peer(writer)!=self.peer_uid:
                await self._record('requirements_git_peer_refused',uid=_peer(writer)); return
            async with asyncio.timeout(30): value=_json(await _read(reader))
            if not isinstance(value,dict) or set(value)!={'revision','reviewed_head'}:
                raise ValueError('Invalid cache request')
            await self.ensure(value['revision'],value['reviewed_head'])
            await _write(writer,b'{"ok":true}')
        except asyncio.CancelledError:
            raise
        except Exception:
            try: await _write(writer,b'{"ok":false}')
            except Exception: pass
        finally: await _close(writer)

    async def listen(self,path):
        path=_path(path)
        if os.path.lexists(path): raise FileExistsError('Requirements cache socket already exists')
        server=await asyncio.start_unix_server(self.handle,path=str(path)); os.chmod(path,0o660)
        return server

    def close(self):
        if self.lease is not None: os.close(self.lease); self.lease=None


class GitObjectCacheClient:
    """Request acquisition only from the authenticated InkBox peer."""

    def __init__(self,path,*,peer_uid):
        if type(peer_uid) is not int or peer_uid<0: raise ValueError('InkBox UID required')
        self.path,self.peer_uid=str(_path(path)),peer_uid

    async def ensure(self,revision,reviewed_head):
        writer=None
        try:
            async with asyncio.timeout(_TIMEOUT+30):
                reader,writer=await asyncio.open_unix_connection(self.path)
                if _peer(writer)!=self.peer_uid: raise ValueError('Untrusted InkBox peer')
                await _write(writer,_encode({'revision':revision,'reviewed_head':reviewed_head}))
                if _json(await _read(reader))!={'ok':True}: raise ValueError('Git cache request failed')
        finally:
            if writer is not None: await _close(writer)
