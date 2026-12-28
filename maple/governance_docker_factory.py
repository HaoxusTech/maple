"""Provision one local Docker-isolated governance agent per review.

This trusted host component requires exclusive control of its private state,
the local Docker daemon, configured role identities and the InkBox socket. It
does not establish complete local-tool audit or a remote deployment boundary.
"""

import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import re
import shutil
import stat
import uuid

from .audit_latch import AuditLatch
from .governance_remote_session import RemoteGovernanceSession
from .governance_evidence_tool import GovernanceEvidenceServer, ReviewEvidence
from .governance_evidence_scope import write_scope
from .governance_history_tool import GovernanceHistoryServer
from .governance_requirements_reference import RequirementsReference
from .governance_requirements_snapshot import materialize
from .private_storage import private_directory
from .session_audit_history import SessionAuditSnapshot


_IMAGE=re.compile(r'sha256:[0-9a-f]{64}\Z')
_CONTAINER=re.compile(r'[0-9a-f]{64}\Z')
_MODEL=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}\Z')
_DOCKER=('/usr/bin/docker','--host','unix:///var/run/docker.sock')
_ENV={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','DOCKER_CONFIG':'/nonexistent','LANG':'C.UTF-8'}
_UNIX_SOCKET_PATH_LIMIT=107  # Linux sockaddr_un.sun_path reserves one byte for NUL.


def _safe_path(value,*,kind):
    path=Path(value)
    if (not path.is_absolute() or '..' in path.parts or any(c in str(path) for c in (',','\n','\r','\0'))
            or path.resolve(strict=True)!=path):
        raise ValueError('A trusted absolute host path is required')
    info=path.lstat()
    if kind=='directory' and not stat.S_ISDIR(info.st_mode): raise ValueError('A trusted directory is required')
    if kind=='socket' and not stat.S_ISSOCK(info.st_mode): raise ValueError('A trusted socket is required')
    return path,info


def _check_socket_paths(state_directory):
    """Reject state roots that cannot hold the longest per-review socket."""
    try: state=Path(state_directory)
    except (TypeError,ValueError): raise ValueError('An absolute governance state directory is required') from None
    if not state.is_absolute() or '..' in state.parts:
        raise ValueError('An absolute governance state directory is required')
    key='a'*32
    paths=(state/'channels'/key/'events.sock',state/'channels'/key/'input.sock',
           state/'history'/(key+'.sock'),state/'evidence'/(key+'.sock'))
    if any(len(os.fsencode(path))>_UNIX_SOCKET_PATH_LIMIT for path in paths):
        raise ValueError('Governance state directory is too long for Unix sockets')


class DockerGovernanceFactory:
    """A serialized session factory for a trusted local Docker host."""

    supports_bound_evidence = True

    def __init__(self,audit,*,state_directory,image,binary_package,model_socket,model,
                 agent_uid,agent_gid,model_gid,checkbox_gid,inkbox_uid,sandbox_uid,sandbox_gid,
                 allow_same_uid_fixture=False,review_audit_capture='metadata-v1'):
        ids=(agent_uid,agent_gid,model_gid,checkbox_gid,inkbox_uid,sandbox_uid,sandbox_gid)
        if (not isinstance(audit,AuditLatch) or not isinstance(image,str) or not _IMAGE.fullmatch(image)
                or not isinstance(model,str) or not _MODEL.fullmatch(model)
                or any(type(value) is not int or value<0 for value in ids)
                or type(allow_same_uid_fixture) is not bool
                or review_audit_capture not in ('metadata-v1','raw-v1')
                or agent_uid==0 or agent_uid in (os.getuid(),inkbox_uid,sandbox_uid)
                or (inkbox_uid==os.getuid() and not allow_same_uid_fixture)
                or sandbox_uid in (os.getuid(),inkbox_uid) or checkbox_gid==sandbox_gid
                or model_gid in (sandbox_gid,checkbox_gid) or agent_gid!=checkbox_gid):
            raise ValueError('Immutable image and distinct trusted roles are required')
        _check_socket_paths(state_directory)
        package,_=_safe_path(binary_package,kind='directory')
        if not (package/'bin'/'codex').is_file(): raise ValueError('Pinned native package is required')
        socket_path,info=_safe_path(model_socket,kind='socket')
        if info.st_uid!=inkbox_uid or info.st_gid!=model_gid or stat.S_IMODE(info.st_mode)!=0o660:
            raise ValueError('InkBox governance model socket ownership is invalid')
        self.audit,self.image,self.package,self.model_socket,self.model=audit,image,package,socket_path,model
        self.agent_uid,self.agent_gid,self.model_gid=agent_uid,agent_gid,model_gid
        self.checkbox_gid,self.inkbox_uid=checkbox_gid,inkbox_uid
        self.review_audit_capture=review_audit_capture
        self.state=private_directory(state_directory,require_absolute=True)
        self.snapshots=private_directory(self.state/'snapshots'); self.channels=private_directory(self.state/'channels')
        self.history=private_directory(self.state/'history')
        self.evidence=private_directory(self.state/'evidence')
        self.lock=asyncio.Lock()

    async def _record(self,kind,**values):
        await self.audit.record(kind,json.dumps(values,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode())

    async def _docker(self,*args,timeout=30):
        process=await asyncio.create_subprocess_exec(*_DOCKER,*args,
            env=_ENV,stdin=asyncio.subprocess.DEVNULL,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,
            start_new_session=True)
        try:
            output,error=await asyncio.wait_for(process.communicate(),timeout) if timeout is not None else await process.communicate()
            if process.returncode!=0 or len(output)>1024*1024 or len(error)>1024*1024:
                raise RuntimeError('Docker operation was not confirmed')
            return output
        except BaseException:
            if process.returncode is None:
                process.kill(); await process.wait()
            raise

    @staticmethod
    def _remove_owned(path,parent,identity):
        info=path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or path.parent!=parent or (info.st_dev,info.st_ino)!=identity):
            raise ValueError('Review state identity changed')
        for directory,_,_ in os.walk(path,topdown=True,followlinks=False):
            os.chmod(directory,0o700,follow_symlinks=False)
        shutil.rmtree(path)

    @asynccontextmanager
    async def __call__(self,snapshot,*,history=None,evidence=None):
        if history is not None and (not isinstance(history,SessionAuditSnapshot) or history.audit is not self.audit):
            raise ValueError('A trusted scoped history is required')
        if evidence is not None and (not isinstance(evidence,ReviewEvidence)
                or evidence.requirements_identity!=RequirementsReference.from_snapshot(snapshot).digest()):
            raise ValueError('Evidence for the approved requirements is required')
        if history is not None and (evidence is None or history.principal!=evidence.principal):
            raise ValueError('Session history requires a matching review-bound evidence scope')
        async with self.lock:
            reference=RequirementsReference.from_snapshot(snapshot); key=uuid.uuid4().hex
            name='maple-governance-review-'+key
            await self._record('governance_container_intent',review=key,requirements=reference.value(),image=self.image)
            workspace=channel=None; workspace_id=channel_id=None; container=None; watcher=None; session=None
            history_server=history_socket=history_identity=None; history_handlers=set()
            evidence_server=evidence_socket=evidence_identity=None; evidence_handlers=set()
            scope_path=scope_identity=None
            terminated=asyncio.Event(); stopping=False; removed=False
            try:
                materializing=asyncio.create_task(asyncio.to_thread(materialize,snapshot,self.snapshots))
                cancelled=False
                while not materializing.done():
                    try:
                        await asyncio.shield(materializing)
                    except asyncio.CancelledError:
                        cancelled=True
                workspace=materializing.result()
                wi=workspace.lstat(); workspace_id=(wi.st_dev,wi.st_ino)
                if cancelled: raise asyncio.CancelledError()
                channel=self.channels/key; channel.mkdir(mode=0o700)
                ci=channel.lstat(); channel_id=(ci.st_dev,ci.st_ino)
                os.chown(channel,-1,self.checkbox_gid); os.chmod(channel,0o2770)
                if history is not None:
                    history_socket=self.history/(key+'.sock')
                    history_listener=GovernanceHistoryServer(history,peer_uid=self.agent_uid,request_id=evidence.request_id)
                    original=history_listener.handle
                    async def tracked(reader,writer):
                        task=asyncio.current_task(); history_handlers.add(task)
                        try: await original(reader,writer)
                        finally: history_handlers.discard(task)
                    history_listener.handle=tracked
                    history_server=await history_listener.listen(history_socket)
                    hi=history_socket.lstat(); history_identity=(hi.st_dev,hi.st_ino)
                    os.chown(history_socket,-1,self.checkbox_gid); os.chmod(history_socket,0o660)
                    hi=history_socket.lstat()
                    if (not stat.S_ISSOCK(hi.st_mode) or hi.st_uid!=os.getuid() or hi.st_gid!=self.checkbox_gid
                            or stat.S_IMODE(hi.st_mode)!=0o660 or (hi.st_dev,hi.st_ino)!=history_identity):
                        raise ValueError('History socket identity is invalid')
                if evidence is not None:
                    scope_path=self.evidence/(key+'.json')
                    scope_identity=write_scope(scope_path,evidence)
                    evidence_socket=self.evidence/(key+'.sock')
                    evidence_listener=GovernanceEvidenceServer(evidence,self.audit,peer_uid=self.agent_uid)
                    original_evidence=evidence_listener.handle
                    async def tracked_evidence(reader,writer):
                        task=asyncio.current_task(); evidence_handlers.add(task)
                        try: await original_evidence(reader,writer)
                        finally: evidence_handlers.discard(task)
                    evidence_listener.handle=tracked_evidence
                    evidence_server=await evidence_listener.listen(evidence_socket)
                    ei=evidence_socket.lstat(); evidence_identity=(ei.st_dev,ei.st_ino)
                    os.chown(evidence_socket,-1,self.checkbox_gid); os.chmod(evidence_socket,0o660)
                    ei=evidence_socket.lstat()
                    if (not stat.S_ISSOCK(ei.st_mode) or ei.st_uid!=os.getuid() or ei.st_gid!=self.checkbox_gid
                            or stat.S_IMODE(ei.st_mode)!=0o660 or (ei.st_dev,ei.st_ino)!=evidence_identity):
                        raise ValueError('Evidence socket identity is invalid')
                for path in (workspace,channel):
                    if any(c in str(path) for c in (',','\n','\r','\0')): raise ValueError('Unsafe mount path')
                socket_path,info=_safe_path(self.model_socket,kind='socket')
                if info.st_uid!=self.inkbox_uid or info.st_gid!=self.model_gid or stat.S_IMODE(info.st_mode)!=0o660:
                    raise ValueError('InkBox model socket changed')
                options=json.loads((await self._docker('info','--format','{{json .SecurityOptions}}')).decode())
                if (not isinstance(options,list) or any(not isinstance(value,str) for value in options)
                        or any(value.startswith(('name=userns','name=rootless')) for value in options)):
                    raise ValueError('Docker UID mapping is unsupported')
                args=['create','--name',name,'--label','maple.governance.review='+key,'--network','none',
                    '--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','128',
                    '--memory','1g','--user',f'{self.agent_uid}:{self.agent_gid}','--group-add',str(self.model_gid),
                    '--tmpfs',f'/tmp:rw,exec,nosuid,size=256m,uid={self.agent_uid},gid={self.agent_gid},mode=0700',
                    '--mount',f'type=bind,src={workspace},dst=/requirements,readonly',
                    '--mount',f'type=bind,src={socket_path},dst=/model.sock,readonly',
                    '--mount',f'type=bind,src={channel},dst=/channel',
                    '--mount',f'type=bind,src={self.package},dst=/codex,readonly']
                if history_socket is not None:
                    safe_history,_=_safe_path(history_socket,kind='socket')
                    args+=['--mount',f'type=bind,src={safe_history},dst=/history.sock,readonly']
                if evidence_socket is not None:
                    safe_evidence,_=_safe_path(evidence_socket,kind='socket')
                    args+=['--mount',f'type=bind,src={safe_evidence},dst=/evidence.sock,readonly']
                    args+=['--mount',f'type=bind,src={scope_path},dst=/evidence-scope.json,readonly']
                args += [self.image,
                    'python3','-m','scripts.run_governance_agent_service','--binary','/codex/bin/codex',
                    '--worktree','/requirements','--state-directory','/tmp/agent-state','--model',self.model,
                    '--model-socket','/model.sock','--worker-socket','/channel/input.sock',
                    '--event-socket','/channel/events.sock','--inkbox-uid',str(self.inkbox_uid),
                    '--checkbox-uid',str(os.getuid()),'--checkbox-gid',str(self.checkbox_gid)]
                returned=(await self._docker(*args)).decode('ascii').strip()
                if not _CONTAINER.fullmatch(returned): raise ValueError('Docker container identity is invalid')
                container=returned
                inspected=json.loads((await self._docker('inspect',container)).decode('utf-8'))
                if not isinstance(inspected,list) or len(inspected)!=1: raise ValueError('Docker inspection is invalid')
                info=inspected[0]; config=info['HostConfig']; labels=info['Config'].get('Labels') or {}
                mounts={item['Destination']:item for item in info['Mounts']}
                expected={'/requirements':(str(workspace),False),'/model.sock':(str(socket_path),False),
                          '/channel':(str(channel),True),'/codex':(str(self.package),False)}
                if history_socket is not None: expected['/history.sock']=(str(history_socket),False)
                if evidence_socket is not None: expected['/evidence.sock']=(str(evidence_socket),False)
                if scope_path is not None: expected['/evidence-scope.json']=(str(scope_path),False)
                if (info['Id']!=container or info['Image']!=self.image or labels.get('maple.governance.review')!=key
                        or config['NetworkMode']!='none' or config['ReadonlyRootfs'] is not True
                        or config['Privileged'] is not False or 'ALL' not in (config['CapDrop'] or [])
                        or config.get('CapAdd') or 'no-new-privileges' not in (config['SecurityOpt'] or [])
                        or info['Config']['User']!=f'{self.agent_uid}:{self.agent_gid}'
                        or set(mounts)!=set(expected) or any(mounts[dest]['Source']!=source
                            or mounts[dest]['RW'] is not writable for dest,(source,writable) in expected.items())):
                    raise ValueError('Governance container isolation differs from configuration')
                await self._record('governance_container_start_intent',review=key,container=container)
                await self._docker('start',container)
                async def watch():
                    try:
                        result=(await self._docker('wait',container,timeout=None)).strip()
                        if not stopping: terminated.set()
                        return result
                    except BaseException:
                        if not stopping: terminated.set()
                        raise
                watcher=asyncio.create_task(watch())
                async with asyncio.timeout(45):
                    while not ((channel/'input.sock').is_socket() and (channel/'events.sock').is_socket()):
                        if terminated.is_set() or watcher.done(): raise RuntimeError('Governance agent stopped at startup')
                        await asyncio.sleep(.05)
                for path in (channel/'input.sock',channel/'events.sock'):
                    info=path.lstat()
                    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid!=self.agent_uid
                            or info.st_gid!=self.checkbox_gid or stat.S_IMODE(info.st_mode)!=0o660):
                        raise ValueError('Governance agent socket ownership is invalid')
                await self._record('governance_container_ready',review=key,container=container)
                session=RemoteGovernanceSession(channel/'input.sock',channel/'events.sock',self.audit,
                    agent_uid=self.agent_uid,terminated=terminated,review_audit_capture=self.review_audit_capture,
                    review_request_id=evidence.request_id if evidence is not None else None)
                yield session
            finally:
                async def cleanup():
                    nonlocal stopping,removed
                    cleanup_error=None
                    try:
                        if session is not None:
                            try: await session.close()
                            except Exception as error: cleanup_error=error
                        if container is not None:
                            stopping=True
                            if not self.audit.failed:
                                try: await self._record('governance_container_stop_intent',review=key,container=container)
                                except Exception as error: cleanup_error=cleanup_error or error
                            try:
                                await self._docker('stop','--time','10',container,timeout=20)
                                if watcher is not None and await asyncio.wait_for(watcher,20)!=b'0':
                                    raise RuntimeError('Governance container exit was not clean')
                            except Exception as error: cleanup_error=cleanup_error or error
                            try:
                                await self._docker('rm','--force',container,timeout=20); removed=True
                            except Exception as error: cleanup_error=cleanup_error or error
                        else:
                            # A failed create can still have created the uniquely named container.
                            try:
                                found=(await self._docker('ps','--all','--quiet','--no-trunc',
                                    '--filter','name=^/'+name+'$','--filter','label=maple.governance.review='+key)).decode().strip()
                                if found:
                                    if not _CONTAINER.fullmatch(found): raise ValueError('Ambiguous container identity')
                                    await self._docker('rm','--force',found,timeout=20)
                                removed=True
                            except Exception as error: cleanup_error=cleanup_error or error
                        if history_server is not None:
                            history_server.close(); await history_server.wait_closed()
                            for task in tuple(history_handlers): task.cancel()
                            await asyncio.gather(*tuple(history_handlers),return_exceptions=True)
                            try:
                                info=history_socket.lstat()
                                if (not stat.S_ISSOCK(info.st_mode) or (info.st_dev,info.st_ino)!=history_identity
                                        or info.st_uid!=os.getuid()):
                                    raise ValueError('History socket identity changed')
                                history_socket.unlink()
                            except Exception as error: cleanup_error=cleanup_error or error
                        if evidence_server is not None:
                            evidence_server.close(); await evidence_server.wait_closed()
                            for task in tuple(evidence_handlers): task.cancel()
                            await asyncio.gather(*tuple(evidence_handlers),return_exceptions=True)
                            try:
                                info=evidence_socket.lstat()
                                if (not stat.S_ISSOCK(info.st_mode) or (info.st_dev,info.st_ino)!=evidence_identity
                                        or info.st_uid!=os.getuid()):
                                    raise ValueError('Evidence socket identity changed')
                                evidence_socket.unlink()
                            except Exception as error: cleanup_error=cleanup_error or error
                        if scope_identity is not None:
                            try:
                                info=scope_path.lstat()
                                if (not stat.S_ISREG(info.st_mode) or (info.st_dev,info.st_ino)!=scope_identity
                                        or info.st_uid!=os.getuid()):
                                    raise ValueError('Evidence scope identity changed')
                                scope_path.unlink()
                            except Exception as error: cleanup_error=cleanup_error or error
                        if removed:
                            if workspace is not None: self._remove_owned(workspace,self.snapshots,workspace_id)
                            if channel is not None: self._remove_owned(channel,self.channels,channel_id)
                        if not self.audit.failed:
                            await self._record('governance_container_stopped',review=key,container=container,
                                               removed=removed,confirmed=cleanup_error is None)
                    finally:
                        if watcher is not None and not watcher.done(): watcher.cancel()
                        if watcher is not None: await asyncio.gather(watcher,return_exceptions=True)
                    if cleanup_error is not None or not removed:
                        if session is not None: session._fail('Governance container cleanup was not confirmed')
                        raise RuntimeError('Governance container cleanup was not confirmed') from cleanup_error
                cleanup_task=asyncio.create_task(cleanup())
                cancelled=False
                while not cleanup_task.done():
                    try:
                        await asyncio.shield(cleanup_task)
                    except asyncio.CancelledError:
                        cancelled=True
                # Inspect cleanup before propagating cancellation: a failed stop
                # must never be mistaken for a safely completed review.
                cleanup_task.result()
                if cancelled: raise asyncio.CancelledError()
