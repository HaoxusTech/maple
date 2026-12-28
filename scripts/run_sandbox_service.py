"""Run a Codex worker and governed model bridge in a provisioned Sandbox."""

import argparse
import asyncio
import json
import logging
import os
from pathlib import Path
import signal
import stat
import sys
import tomllib

from maple.live import NativeSession
from maple.cgroup_handoff import acquire_configured
from maple.private_storage import private_directory
from maple.sandbox_runtime import serve
from maple.workspace_worktrees import WorkspaceBusy, WorkspaceUnavailable, prepare, prepare_private_workspace, principal_worktree_id


_SUBMODULE_SETUP_TIMEOUT=40


async def ensure_local_submodules(worktree, mappings, socket, inkbox_uid):
    """Bound first-use setup without blocking the session identity listener."""
    process=await asyncio.create_subprocess_exec(
        sys.executable,'-m','scripts.ensure_local_submodules','--root',str(worktree),
        '--socket',socket,'--inkbox-uid',str(inkbox_uid),
        '--mappings',json.dumps(mappings,ensure_ascii=True,separators=(',',':')),
        stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,start_new_session=True)
    try:
        async with asyncio.timeout(_SUBMODULE_SETUP_TIMEOUT):
            output,_=await process.communicate()
    except (TimeoutError,asyncio.CancelledError) as error:
        if process.returncode is None:
            try: os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError: pass
        await process.communicate()
        if isinstance(error,asyncio.CancelledError): raise
        return list(mappings)
    try:
        result=json.loads(output)
        unavailable=result['unavailable']
        if (process.returncode or set(result)!={'unavailable'} or not isinstance(unavailable,list)
                or len(unavailable)!=len(set(unavailable)) or any(path not in mappings for path in unavailable)):
            raise ValueError
        return unavailable
    except (ValueError,TypeError,KeyError,UnicodeError):
        return list(mappings)


def configure_model_bridge(native_home, worktree, port, model):
    """Configure a fresh native home without replacing an existing config."""
    if (type(port) is not int or not 1 <= port <= 65535 or not isinstance(model,str) or not model):
        raise ValueError('A model and local bridge port are required')
    home=private_directory(native_home,require_absolute=True)
    path=home/'config.toml'
    endpoint=f'http://127.0.0.1:{port}/v1'
    config=('model_provider = "maple"\nmodel = '+json.dumps(model)+'\n'
        '[model_providers.maple]\nname = "Maple"\nbase_url = '+json.dumps(endpoint)+'\n'
        'wire_api = "responses"\nrequires_openai_auth = false\n'
        +f'[projects.{json.dumps(str(worktree))}]\ntrust_level = "trusted"\n')
    try:
        descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    except FileExistsError:
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_size>1024*1024:
            raise ValueError('Existing native model configuration is not private') from None
        try:
            saved=tomllib.loads(path.read_text(encoding='utf-8'))
            provider=saved['model_providers']['maple']
            if (saved['model_provider']!='maple' or provider['base_url']!=endpoint
                    or provider['wire_api']!='responses' or provider['requires_openai_auth'] is not False
                    or saved['projects'][str(worktree)]['trust_level']!='trusted'):
                raise ValueError()
        except (OSError,ValueError,KeyError,TypeError):
            raise ValueError('Existing native model configuration needs reconciliation') from None
        return
    with os.fdopen(descriptor,'w',encoding='utf-8') as output:
        output.write(config)
        output.flush()
        os.fsync(output.fileno())


async def prepare_workspace(root, session_id, *, main_worktree=None, wait_seconds=30):
    """Wait briefly for a concurrent workspace preparation, preserving other failures."""
    deadline=asyncio.get_running_loop().time()+wait_seconds
    while True:
        try:
            if main_worktree is None: return await asyncio.to_thread(prepare,root,session_id)
            return await asyncio.to_thread(prepare,root,session_id,main_worktree=main_worktree)
        except WorkspaceBusy:
            if asyncio.get_running_loop().time()>=deadline:
                raise WorkspaceUnavailable('Workspace preparation remained busy') from None
            await asyncio.sleep(.1)


async def run(args):
    root=getattr(args,'workspace_root',None); session_id=getattr(args,'session_id',None)
    main_worktree=getattr(args,'shared_main_worktree',None)
    principal=getattr(args,'workspace_principal',None)
    if principal is not None:
        if session_id is not None: raise ValueError('Choose a workspace principal or session ID')
        session_id=principal_worktree_id(principal)
    if root is not None:
        if getattr(args,'worktree',None) is not None or session_id is None:
            raise ValueError('Workspace root and session ID must be configured together')
        worktree=(await prepare_workspace(root,session_id,main_worktree=main_worktree))['session_worktree']
    else:
        if session_id is not None or main_worktree is not None:
            raise ValueError('Workspace root is required with a session ID or shared main worktree')
        worktree=args.worktree
    paths=[Path(value) for value in (args.binary,worktree,args.state_directory,args.native_home,args.home)]
    if any(not path.is_absolute() or '..' in path.parts for path in paths):
        raise ValueError('Absolute Sandbox paths are required')
    binary,worktree,state,native_home,home=paths
    if getattr(args,'configure_model_bridge',False):
        configure_model_bridge(native_home,worktree,args.model_port,getattr(args,'native_model',None))
    environment={'HOME':str(home),'PATH':f'/opt/maple/bin:{binary.parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
    private_workspace=None
    if principal is not None:
        try:
            private_workspace=await asyncio.to_thread(prepare_private_workspace,home)
        except (WorkspaceUnavailable,OSError):
            logging.warning('Private workspace setup was not confirmed')
    for option, variable in (('web_socket','MAPLE_WEB_SOCKET'),('gh_socket','MAPLE_GH_SOCKET'),
                             ('note_socket','MAPLE_NOTE_SOCKET'),('history_socket','MAPLE_HISTORY_SOCKET'),
                             ('local_git_socket','MAPLE_LOCAL_GIT_SOCKET'),('rules_socket','MAPLE_RULES_SOCKET'),
                             ('skills_socket','MAPLE_SKILLS_SOCKET')):
        value=getattr(args,option,None)
        if value is not None:
            path=Path(value)
            if not path.is_absolute() or '..' in path.parts:
                raise ValueError('An absolute InkBox socket path is required')
            environment.update({variable:str(path),'MAPLE_INKBOX_UID':str(args.inkbox_uid)})
    routes={}
    for item in getattr(args,'additional_skills_route',()) or ():
        if not isinstance(item,str) or item.count('=')!=1:
            raise ValueError('An additional skills route requires OWNER/REPOSITORY=SOCKET')
        identity,socket=item.split('=',1)
        key=identity.casefold()
        if key in routes: raise ValueError('Duplicate additional skills repository')
        routes[key]=socket
    if routes:
        from maple.skill_routes import parse_skill_routes
        encoded=json.dumps(routes,separators=(',',':'))
        parse_skill_routes(encoded)
        environment.update({'MAPLE_SKILL_ROUTES':encoded,'MAPLE_INKBOX_UID':str(args.inkbox_uid)})
    mappings=getattr(args,'local_submodules',None)
    workspace_setup=None
    if mappings is not None:
        try:
            mappings=json.loads(mappings)
            if (not isinstance(mappings,dict) or not mappings or getattr(args,'local_git_socket',None) is None
                    or any(not isinstance(path,str) or not isinstance(repository,str)
                           for path,repository in mappings.items())):
                raise ValueError
        except (TypeError,ValueError):
            raise ValueError('Local submodules require a mapping and local Git socket') from None
        async def workspace_setup():
            return await ensure_local_submodules(worktree,mappings,args.local_git_socket,args.inkbox_uid)
    placement_fd,received=await acquire_configured(getattr(args,'native_cgroup_fd',None),
        getattr(args,'native_cgroup_socket',None),getattr(args,'native_cgroup_host_uid',None))
    try:
        session=NativeSession(binary,worktree,state,native_home,resume=getattr(args,'resume_thread',None),
                              environment=environment,placement_fd=placement_fd,
                              persist_empty=True, coding_worker=True,
                              native_questions=getattr(args,'enable_native_questions',False),
                              workspace_setup=workspace_setup, private_workspace=private_workspace,
                              model=getattr(args,'native_model',None),
                              reasoning_model=getattr(args,'native_reasoning_model',None),
                              reasoning_effort=getattr(args,'native_reasoning_effort',None),
                                approved_skills_directory=getattr(args,'approved_skills_directory',None),
                                approved_skills_manifest_sha256=getattr(args,'approved_skills_manifest_sha256',None),
                                approved_skills_uid=getattr(args,'approved_skills_uid',None))
    except BaseException:
        if received: os.close(placement_fd)
        raise
    if placement_fd is not None: os.close(placement_fd)
    stop=asyncio.Event(); loop=asyncio.get_running_loop()
    for item in (signal.SIGINT,signal.SIGTERM): loop.add_signal_handler(item,stop.set)
    try:
        await serve(session,worker_socket=args.worker_socket,event_socket=args.event_socket,
                    socket_state_directory=state/'socket-leases',model_socket=args.model_socket,
                    model_port=args.model_port,stop=stop,audit_health_socket=args.audit_health_socket,
                    collector_uid=args.collector_uid,inkbox_uid=args.inkbox_uid,inkbox_gid=args.inkbox_gid,
                    terminal_control=getattr(args,'enable_terminal_control',False))
    finally:
        for item in (signal.SIGINT,signal.SIGTERM): loop.remove_signal_handler(item)
        if placement_fd is not None and not session.closed: await session.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('binary','state-directory','native-home','home','worker-socket','event-socket','model-socket',
                 'audit-health-socket'):
        parser.add_argument('--'+name,required=True)
    workspace=parser.add_mutually_exclusive_group(required=True)
    workspace.add_argument('--worktree')
    workspace.add_argument('--workspace-root')
    workspace_identity=parser.add_mutually_exclusive_group()
    workspace_identity.add_argument('--session-id')
    workspace_identity.add_argument('--workspace-principal',help='Trusted verified email for the per-user worktree')
    parser.add_argument('--shared-main-worktree',help='Existing main worktree within the workspace root')
    parser.add_argument('--resume-thread',help='Native Codex thread ID to resume')
    parser.add_argument('--web-socket',help='Audited InkBox web-read socket')
    parser.add_argument('--gh-socket',help='Audited InkBox gh-command socket')
    parser.add_argument('--note-socket',help='Audited InkBox session-note socket')
    parser.add_argument('--history-socket',help='Governed InkBox session-history socket')
    parser.add_argument('--local-git-socket',help='Governed InkBox local Git proposal socket')
    parser.add_argument('--local-submodules',help='Deployment-selected local Git workspace submodules')
    parser.add_argument('--rules-socket',help='Audited protected governance proposal socket')
    parser.add_argument('--skills-socket',help='Audited protected shared-skills proposal socket')
    parser.add_argument('--additional-skills-route',action='append',default=[],
                        help='Additional protected skill repository as OWNER/REPOSITORY=SOCKET')
    placement=parser.add_mutually_exclusive_group()
    placement.add_argument('--native-cgroup-fd',type=int,help='Trusted inherited cgroup v2 process-placement descriptor')
    placement.add_argument('--native-cgroup-socket',help='Trusted host placement handoff socket')
    parser.add_argument('--native-cgroup-host-uid',type=int,help='Expected host handoff UID')
    parser.add_argument('--model-port',type=int,required=True)
    parser.add_argument('--native-model',help='Codex model alias to use for new and resumed sessions')
    parser.add_argument('--native-reasoning-model',help='Codex model alias for medium-effort Slack turns')
    parser.add_argument('--configure-model-bridge',action='store_true',
                        help='Configure a fresh native home to use the local governed model bridge')
    parser.add_argument('--native-reasoning-effort',choices=('none','minimal','low','medium','high','xhigh'))
    parser.add_argument('--collector-uid',type=int,required=True)
    parser.add_argument('--inkbox-uid',type=int,required=True)
    parser.add_argument('--inkbox-gid',type=int,required=True)
    parser.add_argument('--enable-terminal-control',action='store_true',
                        help='Enable the peer-restricted audited native terminal transport')
    parser.add_argument('--enable-native-questions',action='store_true',
                        help='Enable pinned Codex questions in default collaboration mode')
    parser.add_argument('--approved-skills-directory',help='Read-only host-approved skill snapshot')
    parser.add_argument('--approved-skills-manifest-sha256',help='Deployment-selected skill snapshot digest')
    parser.add_argument('--approved-skills-uid',type=int,help='Expected trusted snapshot producer UID')
    try: asyncio.run(run(parser.parse_args()))
    except KeyboardInterrupt: return 130
    except WorkspaceUnavailable as error:
        print('Sandbox workspace unavailable: '+str(error),file=sys.stderr); return 1
    except Exception as error:
        types=[]
        while error is not None and len(types)<8:
            types.append(type(error).__name__)
            error=error.__cause__
        print('Sandbox service stopped: '+' -> '.join(types),file=sys.stderr); return 1
    return 0


if __name__=='__main__': raise SystemExit(main())
