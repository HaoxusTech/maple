"""Governed InkBox acquisition of a bounded workspace Git bundle.

This does not deliver the bundle or update a Sandbox worktree. Callers must
authenticate the principal and bind delivery to the observed revision.
"""

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import tempfile
from urllib.parse import urlsplit

from .audit_latch import AuditLatch
from .github_repository import GitHubAccessRevoked, GitHubRepository
from .mediation import EffectNotApplied, Mediator, _native_session_id
from .private_storage import private_directory
from .workspace_sync import valid_revision

_CHUNK = 128 * 1024
_MAX_LIMIT = 128 * 1024 * 1024
_TIMEOUT = 60


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':'),sort_keys=True).encode()


def _unique(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError('Duplicate response key')
        value[key]=item
    return value


def _main_ref_url(value,repository):
    if not isinstance(value,str): return False
    url=urlsplit(value); origin=urlsplit(repository.origin); parts=url.path.split('/')
    return (url.scheme==origin.scheme and url.hostname==origin.hostname and url.port==origin.port
        and url.username is None and url.password is None and not url.query and not url.fragment
        and len(parts)==8 and parts[0]=='' and parts[1]=='repos'
        and parts[2].casefold()==repository.owner.casefold()
        and parts[3].casefold()==repository.repository.casefold()
        and parts[4:]==['git','refs','heads','main'])


@dataclass(frozen=True)
class WorkspaceBundle:
    base: str
    target: str
    content: bytes = field(repr=False)
    sha256: str
    observation_id: str
    confirmation_id: str
    fetch_id: str | None
    native_session_id: str | None = None


@dataclass(frozen=True)
class PinnedGitBundle:
    target: str
    content: bytes = field(repr=False)
    sha256: str
    fetch_id: str


class WorkspaceFetchUnavailable(RuntimeError):
    """A workspace revision or its history could not be confirmed."""


class WorkspaceFetchDenied(WorkspaceFetchUnavailable):
    """A governance denial with the original human-readable reason."""
    def __init__(self,reason):
        if not isinstance(reason,str) or not reason: raise ValueError('A denial reason is required')
        self.reason=reason
        super().__init__('Workspace Git request was not approved: '+reason)


class WorkspaceGitFetch:
    """Fetch the observed main commit using a separately governed Git effect."""

    def __init__(self,repository,audit,*,principal,directory,max_bytes=32*1024*1024,
                 fixture_remote=None,allow_file_fixture=False,session_resolver=None):
        if (not isinstance(repository,GitHubRepository) or not isinstance(audit,AuditLatch)
                or repository.audit is not audit or not isinstance(principal,str) or not principal
                or type(max_bytes) is not int or not 65536<=max_bytes<=_MAX_LIMIT
                or type(allow_file_fixture) is not bool or (fixture_remote is not None and not allow_file_fixture)
                or session_resolver is not None and not callable(session_resolver)):
            raise ValueError('A bound repository, principal, audit and size limit are required')
        self.directory=private_directory(directory,require_absolute=True)
        self.repository,self.audit,self.principal,self.max_bytes=repository,audit,principal,max_bytes
        self.session_resolver=session_resolver
        self._bound_repository,self._bound_audit=repository,audit
        self.binding=(repository.origin,repository.owner,repository.repository,repository.token,
                      repository.rules_loader,repository.checkbox)
        self.remote=f'https://github.com/{repository.owner}/{repository.repository}.git'
        self.fixture=fixture_remote is not None
        if self.fixture:
            origin=urlsplit(repository.origin)
            if origin.scheme!='http' or origin.hostname not in ('127.0.0.1','::1'):
                raise ValueError('File fixtures require a loopback GitHub API')
            url=urlsplit(fixture_remote)
            if (url.scheme!='file' or url.netloc or url.query or url.fragment
                    or not Path(url.path).is_absolute() or '..' in Path(url.path).parts):
                raise ValueError('A canonical file fixture is required')
            self.remote=fixture_remote
        self.fetch_binding=(self.principal,self.remote,self.max_bytes,self.fixture,self.directory,self.session_resolver)

    def _require_binding(self):
        origin,owner,name,token,loader,checkbox=self.binding
        repo=self.repository
        if (repo is not self._bound_repository or self.audit is not self._bound_audit or repo.audit is not self.audit
                or repo.origin!=origin or repo.owner!=owner or repo.repository!=name
                or repo.token is not token or repo.rules_loader is not loader or repo.checkbox is not checkbox
                or (self.principal,self.remote,self.max_bytes,self.fixture,self.directory,self.session_resolver)!=self.fetch_binding):
            raise WorkspaceFetchUnavailable('Workspace repository binding changed')

    async def _session(self):
        if self.session_resolver is None: return None
        try: session=_native_session_id(await self.session_resolver())
        except Exception as error:
            raise WorkspaceFetchUnavailable('Workspace native session is unavailable') from error
        if session is None: raise WorkspaceFetchUnavailable('Workspace native session is unavailable')
        return session

    async def _confirm_session(self,expected):
        self._require_binding()
        if self.session_resolver is not None and await self._session()!=expected:
            raise WorkspaceFetchUnavailable('Workspace native session changed')

    def _require_access(self):
        if not self.repository.allows(self.principal,'read'):
            raise WorkspaceFetchDenied('Local Git permission does not allow this repository read')

    async def _record_denial(self,operation,revision,native_session_id,reason):
        await self.audit.record('workspace_git_fetch_denied',_encode({
            'principal':self.principal,'owner':self.repository.owner,'repository':self.repository.repository,
            'operation':operation,'revision':revision,'native_session_id':native_session_id,'reason':reason}))

    async def _head(self,native_session_id):
        self._require_binding()
        result=await self.repository.request(principal=self.principal,method='GET',
                                              path='git/ref/heads/main',body=b'',
                                              native_session_id=native_session_id)
        self._require_binding()
        await self._confirm_session(native_session_id)
        if not isinstance(result,dict): raise WorkspaceFetchUnavailable('Workspace main observation was invalid')
        if result.get('decision') is False and isinstance(result.get('reason'),str) and result['reason']:
            raise WorkspaceFetchDenied(result['reason'])
        if result.get('decision') is not True:
            raise WorkspaceFetchUnavailable('Workspace main observation was not confirmed')
        try:
            response=result['response']; raw=base64.b64decode(response['body_base64'],validate=True)
            value=json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            obj=value['object']; target=obj['sha']; observation=result['request_id']
            if (response['status']!=200 or value['ref']!='refs/heads/main' or obj['type']!='commit'
                    or not valid_revision(target) or not _main_ref_url(value['url'],self.repository)
                    or not isinstance(observation,str) or not observation):
                raise ValueError('Invalid main observation')
        except (KeyError,TypeError,ValueError,UnicodeError,RecursionError):
            raise WorkspaceFetchUnavailable('Workspace main observation was invalid') from None
        return target,observation

    async def fetch(self,base):
        if not valid_revision(base): raise ValueError('A full lowercase base commit ID is required')
        self._require_binding()
        native_session_id=await self._session()
        try: target,observation=await self._head(native_session_id)
        except WorkspaceFetchDenied as error:
            await self._record_denial('fetch_workspace_git_history',base,native_session_id,error.reason)
            raise
        if base==target:
            digest=hashlib.sha256(b'').hexdigest()
            await self.audit.record('workspace_git_bundle_ready',_encode({'base':base,'target':target,'size':0,
                'sha256':digest,'observation_id':observation,'confirmation_id':observation,'fetch_id':None}))
            self._require_binding()
            return WorkspaceBundle(base,target,b'',digest,observation,observation,None,native_session_id)
        auth={'type':'configured-service-account'}
        operation=_encode({'operation':'fetch_workspace_git_history','remote':self.remote,'base':base,
                           'target':target,'main_observation_id':observation,'max_bytes':self.max_bytes,
                           'authentication':auth})
        executor=_WorkspaceGitEffect(self,operation,base,target,native_session_id)
        try:
            result=await Mediator(self.audit,self.repository.rules_loader,self.repository.checkbox,executor,
                                  native_session_id=native_session_id).handle(
                principal=self.principal,request=operation)
        except GitHubAccessRevoked as error:
            raise WorkspaceFetchDenied(str(error)) from error
        except EffectNotApplied as error:
            raise WorkspaceFetchUnavailable('Workspace Git effect was not started') from error
        if not result.decision:
            if result.retryable: raise WorkspaceFetchUnavailable('Workspace Git review was unavailable')
            raise WorkspaceFetchDenied(result.reason)
        if not isinstance(executor.content,bytes):
            raise WorkspaceFetchUnavailable('Workspace Git bundle was not confirmed')
        digest=hashlib.sha256(executor.content).hexdigest()
        if result.output!=_encode({'base':base,'target':target,'size':len(executor.content),'sha256':digest}):
            raise WorkspaceFetchUnavailable('Workspace Git effect result did not match the captured bundle')
        await self._confirm_session(native_session_id)
        current,confirmation=await self._head(native_session_id)
        if current!=target:
            await self.audit.record('workspace_git_bundle_superseded',_encode({'base':base,'target':target,
                'current':current,'sha256':digest,'observation_id':observation,
                'confirmation_id':confirmation,'fetch_id':result.request_id}))
            raise WorkspaceFetchUnavailable('Workspace main moved during acquisition')
        await self.audit.record('workspace_git_bundle_ready',_encode({'base':base,'target':target,
            'size':len(executor.content),'sha256':digest,'observation_id':observation,
            'confirmation_id':confirmation,'fetch_id':result.request_id}))
        self._require_binding()
        return WorkspaceBundle(base,target,executor.content,digest,observation,confirmation,result.request_id,
                               native_session_id)

    async def fetch_pinned(self,target,*,native_session_id=None):
        """Acquire a complete bundle for a pinned commit from the bound repository.

        The caller must bind the commit to its intended use; unlike ``fetch``,
        this operation does not assert that the commit is the current main.
        """
        if not valid_revision(target): raise ValueError('A full lowercase commit ID is required')
        native_session_id=_native_session_id(native_session_id)
        self._require_binding()
        try: self._require_access()
        except WorkspaceFetchDenied as error:
            await self._record_denial('fetch_pinned_git_history',target,native_session_id,error.reason)
            raise
        auth={'type':'configured-service-account'}
        operation=_encode({'operation':'fetch_pinned_git_history','remote':self.remote,'target':target,
                           'max_bytes':self.max_bytes,'authentication':auth})
        executor=_WorkspaceGitEffect(self,operation,None,target,native_session_id)
        try:
            result=await Mediator(self.audit,self.repository.rules_loader,self.repository.checkbox,executor,
                                  native_session_id=native_session_id).handle(
                principal=self.principal,request=operation)
        except GitHubAccessRevoked as error:
            raise WorkspaceFetchDenied(str(error)) from error
        if not result.decision:
            if result.retryable: raise WorkspaceFetchUnavailable('Pinned Git review was unavailable')
            raise WorkspaceFetchDenied(result.reason)
        if not isinstance(executor.content,bytes) or not executor.content:
            raise WorkspaceFetchUnavailable('Pinned Git bundle was not confirmed')
        digest=hashlib.sha256(executor.content).hexdigest()
        if result.output!=_encode({'base':None,'target':target,'size':len(executor.content),'sha256':digest}):
            raise WorkspaceFetchUnavailable('Pinned Git effect result did not match the captured bundle')
        await self.audit.record('pinned_git_bundle_ready',_encode({'target':target,'size':len(executor.content),
                                                                   'sha256':digest,'fetch_id':result.request_id}))
        self._require_binding()
        return PinnedGitBundle(target,executor.content,digest,result.request_id)


class _WorkspaceGitEffect:
    def __init__(self,owner,operation,base,target,native_session_id):
        self.owner,self.operation,self.base,self.target=owner,operation,base,target
        self.native_session_id=native_session_id
        self.remote,self.max_bytes,self.fixture,self.directory=owner.remote,owner.max_bytes,owner.fixture,owner.directory
        self.content=None

    async def execute(self,material):
        if (material.bound.request!=self.operation or material.bound.principal!=self.owner.principal
                or material.bound.justification!=b'' or material.files or material.bound.files
                or material.native_session_id!=self.native_session_id):
            raise ValueError('Workspace Git effect binding changed')
        self.owner._require_binding()
        try: await self.owner._confirm_session(self.native_session_id)
        except WorkspaceFetchUnavailable as error:
            raise EffectNotApplied('Workspace native session changed before Git started') from error
        try: self.owner._require_access()
        except WorkspaceFetchDenied as error:
            raise GitHubAccessRevoked('Local Git permission changed before Git started') from error
        token=self.owner.repository.token
        env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','LANG':'C.UTF-8',
             'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0',
             'GIT_NO_REPLACE_OBJECTS':'1','GIT_NO_LAZY_FETCH':'1',
             'GIT_ALLOW_PROTOCOL':'file' if self.fixture else 'https'}
        if not self.fixture:
            encoded=base64.b64encode(('x-access-token:'+token).encode()).decode()
            env.update({'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'http.https://github.com/.extraheader',
                        'GIT_CONFIG_VALUE_0':'Authorization: Basic '+encoded})

        async def git(*args,allowed=(0,),capture=False):
            cmd=['/usr/bin/prlimit','--fsize='+str(self.max_bytes)+':'+str(self.max_bytes),
                 '--','/usr/bin/git','-c','credential.helper=','-c','core.hooksPath=/dev/null',
                 '-c','http.followRedirects=false','-c','fetch.unpackLimit=1',
                 '-c','fetch.fsckObjects=true','-c','transfer.fsckObjects=true',*args]
            process=await asyncio.create_subprocess_exec(*cmd,env=env,stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,start_new_session=True)
            try:
                stdout,_=await asyncio.wait_for(process.communicate(),_TIMEOUT)
                if process.returncode not in allowed or capture and len(stdout)>256:
                    raise ValueError('Workspace Git operation failed')
                return process.returncode,stdout
            except BaseException:
                if process.returncode is None:
                    try: os.killpg(process.pid,signal.SIGKILL)
                    except ProcessLookupError: pass
                    await process.wait()
                raise

        with tempfile.TemporaryDirectory(prefix='workspace-fetch-',dir=self.directory) as temp:
            root=Path(temp); cache=root/'cache.git'; bundle=root/'workspace.bundle'
            await git('init','--bare','--quiet','--template=/dev/null',str(cache))
            try: await self.owner._confirm_session(self.native_session_id)
            except WorkspaceFetchUnavailable as error:
                raise EffectNotApplied('Workspace native session changed before Git fetch') from error
            try: self.owner._require_access()
            except WorkspaceFetchDenied as error:
                raise GitHubAccessRevoked('Local Git permission changed before Git fetch') from error
            await git('-C',str(cache),'fetch','--quiet','--no-tags','--no-recurse-submodules',
                      '--no-write-fetch-head','--',self.remote,self.target)
            kind=(await git('-C',str(cache),'cat-file','-t',self.target,capture=True))[1]
            if kind!=b'commit\n': raise ValueError('Target is not a commit')
            if self.base is not None and (await git('-C',str(cache),'merge-base','--is-ancestor',self.base,self.target,allowed=(0,1)))[0]!=0:
                raise ValueError('Workspace base is not an ancestor of main')
            export_ref='refs/heads/maple-export' if self.base is None else 'refs/maple/export'
            await git('-C',str(cache),'update-ref',export_ref,self.target)
            revisions=[export_ref]
            if self.base is not None: revisions.append('^'+self.base)
            await git('-C',str(cache),'bundle','create',str(bundle),*revisions)
            info=bundle.stat()
            if not 0<info.st_size<=self.max_bytes: raise ValueError('Workspace bundle exceeds its limit')
            content=bundle.read_bytes()
            if len(content)!=info.st_size: raise ValueError('Workspace bundle changed while reading')
        self.owner._require_binding()
        digest=hashlib.sha256(content).hexdigest()
        for offset in range(0,len(content),_CHUNK):
            await self.owner.audit.record('workspace_git_bundle_chunk',_encode({'request_id':material.request_id,
                'offset':offset,'content_base64':base64.b64encode(content[offset:offset+_CHUNK]).decode()}))
        self.content=content
        return _encode({'base':self.base,'target':self.target,'size':len(content),'sha256':digest})
