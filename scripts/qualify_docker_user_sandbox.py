"""Qualify two disposable local Sandbox users against the trusted Docker host.

The configured Codex packages and persona volume are read-only inputs. All
workspace, native-home and container resources created here are synthetic and
removed after their ownership labels are checked.
"""

import asyncio
from contextlib import AsyncExitStack
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from maple.audit_latch import AuditLatch
from maple.docker_user_sandbox import DockerUserSandbox
from maple.worker_transport import WorkerClient
from maple.workspace_worktrees import principal_worktree_id


class Audit:
    def __init__(self): self.sequence=0
    async def record(self,kind,raw):
        self.sequence+=1
        return self.sequence


def docker(*args):
    result=subprocess.run(['/usr/bin/docker','--host','unix:///var/run/docker.sock',*args],
        env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','DOCKER_CONFIG':'/nonexistent','LANG':'C.UTF-8'},
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90)
    if result.returncode:
        raise RuntimeError('Fixture Docker operation failed: '+result.stderr.decode('utf-8','replace')[:1000])
    return result.stdout.decode('utf-8').strip()


SEED = '''
from pathlib import Path
import os, subprocess
root=Path('/workspace'); seed=Path('/tmp/seed'); seed.mkdir()
def git(*args): subprocess.run(['/usr/bin/git',*args],check=True,stdout=subprocess.DEVNULL)
git('init','--bare','--initial-branch=main',str(root/'deployment.git'))
git('init','--initial-branch=main',str(seed))
git('-C',str(seed),'config','user.email','fixture@example.org')
git('-C',str(seed),'config','user.name','Fixture')
(seed/'AGENTS.md').write_text('Synthetic workspace for a local container test.\\n')
git('-C',str(seed),'add','AGENTS.md')
git('-C',str(seed),'commit','-m','fixture')
git('-C',str(seed),'push',str(root/'deployment.git'),'main')
for directory,dirs,files in os.walk(root):
    os.chown(directory,10000,10000)
    for name in dirs+files: os.chown(Path(directory)/name,10000,10000,follow_symlinks=False)
'''


async def main():
    root=Path(os.environ['MAPLE_TEST_DOCKER_ROOT'])
    worker_package=Path(os.environ['MAPLE_TEST_WORKER_PACKAGE'])
    chat_package=Path(os.environ['MAPLE_TEST_CHAT_PACKAGE'])
    image=os.environ['MAPLE_TEST_SANDBOX_IMAGE']
    persona=os.environ['MAPLE_TEST_PERSONA_VOLUME']
    revision=os.environ['MAPLE_TEST_PERSONA_REVISION']
    namespace='maple-q'+uuid.uuid4().hex[:10]
    workspace=namespace+'-workspace'
    principals=(('alice@example.org','U1'),('bob@example.org','U2'))
    homes=[namespace+'-'+principal_worktree_id(email)+'-home' for email,_ in principals]
    existing=set(docker('volume','ls','--format','{{.Name}}').splitlines())
    if existing.intersection([workspace,*homes]) or docker('ps','-a','--filter','name='+namespace,
                                                          '--format','{{.ID}}'):
        raise RuntimeError('Fixture resource namespace is already in use')
    if docker('volume','create','--label','maple.deployment='+namespace,
              '--label','maple.test.owner='+namespace,workspace)!=workspace:
        raise RuntimeError('Fixture workspace creation was not confirmed')
    workspace_info=json.loads(docker('volume','inspect',workspace))[0]
    if (workspace_info.get('Labels') or {}).get('maple.test.owner')!=namespace:
        raise RuntimeError('Fixture workspace ownership was not confirmed')
    servers=[]; health_tasks=set(); audit=AuditLatch(Audit()); containers=[]
    try:
        docker('run','--rm','--network','none','--read-only','--user','0:0',
               '--tmpfs','/tmp:rw,nosuid,size=64m,mode=1777',
               '--mount',f'type=volume,source={workspace},target=/workspace',
               '--entrypoint','python3',image,'-c',SEED)
        with tempfile.TemporaryDirectory(prefix='users-',dir=root) as directory:
            host=DockerUserSandbox(audit,root=Path(directory),namespace=namespace,image=image,
                workspace_volume=workspace,persona_volume=persona,worker_package=worker_package,
                chat_package=chat_package,persona_revision=revision,model='maple-worker',sandbox_uid=10000,
                sandbox_gid=10000,socket_gid=10010,inkbox_uid=os.getuid())
            async def health(reader,writer):
                task=asyncio.current_task(); health_tasks.add(task)
                try:
                    writer.write(b'\x04\x00\x02'); await writer.drain()
                    while True:
                        await asyncio.sleep(.5)
                        writer.write(b'\x03'); await writer.drain()
                except (ConnectionError, OSError): pass
                finally:
                    health_tasks.discard(task); writer.close()
                    try: await writer.wait_closed()
                    except (ConnectionError, OSError): pass
            paths={email:host.paths_for(principal=email,user_id=user) for email,user in principals}
            for path in paths.values():
                host._prepare(path)
                server=await asyncio.start_unix_server(health,path=str(path.health))
                os.chown(path.health,-1,10010); os.chmod(path.health,0o660)
                servers.append(server)
            async def ready(email):
                path=paths[email]
                async with asyncio.timeout(55):
                    while not (path.worker.exists() and path.events.exists() and path.composer.exists()):
                        await asyncio.sleep(.2)
                    client=WorkerClient(path.worker,audit,peer_uid=10000)
                    while True:
                        try: return await client.session_identity('fixture-identity')
                        except Exception: await asyncio.sleep(.2)
            async with AsyncExitStack() as stack:
                for email,user in principals:
                    await stack.enter_async_context(host.provision(principal=email,user_id=user,native_thread=None,
                                                                   paths=paths[email]))
                containers=docker('ps','-a','--filter','label=maple.deployment='+namespace,
                                  '--format','{{.ID}}').splitlines()
                if len(containers)!=4: raise AssertionError('Expected one worker and chat container per user')
                for container in containers:
                    info=json.loads(docker('inspect',container))[0]
                    if (info['HostConfig']['NetworkMode']!='none' or not info['HostConfig']['ReadonlyRootfs']
                            or 'ALL' not in info['HostConfig']['CapDrop']
                            or any(item['Destination']=='/var/run/docker.sock' for item in info['Mounts'])):
                        raise AssertionError('Sandbox container boundary differs from configuration')
                threads=await asyncio.gather(*(ready(email) for email,_ in principals))
                if len(set(threads))!=2: raise AssertionError('Native sessions were not distinct')
                for container in containers:
                    docker('exec',container,'python3','-c',
                        "import os,socket; assert {name for _,name in socket.if_nameindex()}=={'lo'}; "
                        "assert not os.path.exists('/var/run/docker.sock')")
                try:
                    async with host.provision(principal=principals[0][0],user_id=principals[0][1],
                                              native_thread=threads[0],paths=paths[principals[0][0]]):
                        raise AssertionError('A second worker claimed an active native home')
                except ValueError as error:
                    if 'already in use' not in str(error): raise
                print('Two isolated workers and chat services started with distinct native sessions.',flush=True)
            email,user=principals[0]
            async with host.provision(principal=email,user_id=user,native_thread=threads[0],paths=paths[email]):
                if await ready(email)!=threads[0]: raise AssertionError('Saved native session was not resumed')
            original=host._docker; injected=[]
            async def lose_create_response(*args):
                result=await original(*args)
                if args[0]=='create' and not injected:
                    injected.append(result)
                    raise TimeoutError('Synthetic lost Docker create response')
                return result
            host._docker=lose_create_response
            try:
                try:
                    async with host.provision(principal=email,user_id=user,native_thread=threads[0],paths=paths[email]):
                        raise AssertionError('The injected create timeout was not observed')
                except TimeoutError: pass
            finally: host._docker=original
            if not injected or docker('ps','-a','--filter','label=maple.deployment='+namespace,'--format','{{.ID}}'):
                raise AssertionError('Unconfirmed Docker create was not reconciled')
            async with host.provision(principal=email,user_id=user,native_thread=threads[0],paths=paths[email]):
                if await ready(email)!=threads[0]: raise AssertionError('Native session did not resume after retry')
            print('The native session resumed after restart and an unconfirmed Docker create.',flush=True)
    except BaseException:
        for container in containers:
            try: print('Fixture container log:',docker('logs','--tail','15',container),flush=True)
            except Exception: pass
        raise
    finally:
        for server in servers: server.close()
        await asyncio.gather(*(server.wait_closed() for server in servers))
        for task in tuple(health_tasks): task.cancel()
        await asyncio.gather(*tuple(health_tasks),return_exceptions=True)
        leftovers=docker('ps','-a','--filter','label=maple.deployment='+namespace,'--format','{{.ID}}').splitlines()
        expected={f'{namespace}-{principal_worktree_id(email)}-{role}'
                  for email,_ in principals for role in ('worker','chat')}
        for container in leftovers:
            info=json.loads(docker('inspect',container))[0]
            if ((info['Config'].get('Labels') or {}).get('maple.deployment')!=namespace
                    or info.get('Name','').lstrip('/') not in expected):
                raise RuntimeError('Fixture container ownership changed')
            docker('rm','--force',container)
        for volume in [*homes,workspace]:
            names=docker('volume','ls','--format','{{.Name}}').splitlines()
            if volume not in names: continue
            info=json.loads(docker('volume','inspect',volume))[0]
            labels=info.get('Labels') or {}
            expected_principal=(principal_worktree_id(principals[homes.index(volume)][0])
                                if volume in homes else None)
            if (labels.get('maple.deployment')!=namespace or
                    (expected_principal is not None and labels.get('maple.principal')!=expected_principal) or
                    (volume==workspace and labels.get('maple.test.owner')!=namespace)):
                raise RuntimeError('Fixture volume ownership changed')
            docker('volume','rm',volume)


if __name__=='__main__': asyncio.run(main())
