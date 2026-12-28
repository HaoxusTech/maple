"""Real NativeSession qualification with synthetic skills and a loopback model.

Requires task-owned disposable containers, no network routes or credentials.
The synthetic approval record tests isolation, never human-review provenance.
"""
import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from aiohttp import web
from maple.approved_skills import prepare
from maple.governance_requirements_evidence import ApprovedRequirements
from maple.live import NativeSession
from maple.agent import ControlRefused, InputDeferred
from maple.worker_transport import WorkerClient, WorkerServer
from probe_native_plugin_discovery import commit_fixture


def skill(path,name,description,body):
    path.mkdir(parents=True,exist_ok=True)
    (path/'SKILL.md').write_text(f'---\nname: {name}\ndescription: {description}\n---\n\n{body}\n')


def initialize():
    """Create two independently captured fixture revisions in a host-owned volume."""
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory); repo=root/'repo'; repo.mkdir()
        def git(*args):
            return subprocess.check_output(['/usr/bin/git','-C',str(repo),*args],stderr=subprocess.DEVNULL).decode().strip()
        git('init','--quiet'); git('config','user.name','Synthetic Fixture')
        git('config','user.email','fixture@example.invalid')
        module=root/'module'
        skill(module/'skills/extra-module','fixture-module','approved-module-catalog','approved-module-body')
        module_pin=commit_fixture(module,43)
        results={}
        for version in ('v1','v2'):
            skill(repo/'skills/release','fixture-release','approved-catalog-'+version,'approved-body-'+version)
            git('add','-A'); git('commit','--quiet','-m','Synthetic '+version)
            revision=git('rev-parse','HEAD')
            approval=ApprovedRequirements(42,'main',revision,git('rev-parse','HEAD^{tree}'),revision,7,(100,))
            selected={'extra-module':(module,module_pin)} if version=='v2' else None
            snapshot=prepare(repo,approval,root/'snapshots',modules=selected)
            shutil.move(str(snapshot.directory),'/approved-output/'+version)
            results[version]=snapshot.manifest_sha256
        print(json.dumps(results),flush=True)


async def main():
    if os.environ.get('MAPLE_APPROVED_FIXTURE')!='1':
        raise RuntimeError('An explicitly enabled disposable fixture is required')
    if Path('/proc/net/route').read_text().strip().count('\n')!=0:
        raise RuntimeError('A network namespace without routes is required')
    owner=int(os.environ['MAPLE_FIXTURE_PRODUCER_UID'])
    digests=json.loads(os.environ['MAPLE_FIXTURE_DIGESTS'])
    requests=asyncio.Queue()
    respond=asyncio.Event()
    respond.set()
    async def endpoint(request):
        value=await request.json()
        schema=value.get('text',{}).get('format',{}).get('schema',{})
        is_title='title' in schema.get('properties',{})
        if not is_title:
            await requests.put(value)
            await respond.wait()
        answer=json.dumps({'title':'Exercise synthetic isolation'}) if is_title else 'Synthetic fixture completed.'
        message={'type':'message','id':'fixture-message','role':'assistant','status':'completed',
            'content':[{'type':'output_text','text':answer,'annotations':[]}]}
        events=[{'type':'response.output_item.added','output_index':0,
                 'item':{**message,'status':'in_progress','content':[]}},
                {'type':'response.output_text.delta','item_id':'fixture-message','output_index':0,
                 'content_index':0,'delta':answer},
                {'type':'response.output_item.done','output_index':0,'item':message},
                {'type':'response.completed','response':{'id':'fixture-response','object':'response',
                 'status':'completed','model':'offline-test','output':[message],
                 'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}}]
        return web.Response(body=''.join('data: '+json.dumps(event)+'\n\n' for event in events).encode(),
                            content_type='text/event-stream')
    app=web.Application(); app.router.add_post('/v1/responses',endpoint)
    runner=web.AppRunner(app); await runner.setup()
    site=web.TCPSite(runner,'127.0.0.1',0); await site.start()
    port=site._server.sockets[0].getsockname()[1]
    base=Path('/home/maple')/('writable-refusal' if os.environ.get('MAPLE_FIXTURE_WRITABLE')=='1' else 'approved-fixture')
    base.mkdir(mode=0o700)
    work=base/'work'; nested=work/'nested'; nested.mkdir(parents=True)
    subprocess.run(['/usr/bin/git','-C',str(work),'init','--quiet'],check=True)
    skill(nested/'.agents/skills/shadow','fixture-release','draft-shadow-catalog','draft-shadow-body')
    skill(nested/'.agents/skills/extra','fixture-extra','draft-extra-catalog','draft-extra-body')
    (nested/'.agents/skills/link').symlink_to('/approved-skills/v1/skills/release',target_is_directory=True)
    home=base/'native'; home.mkdir(mode=0o700)
    skill(home/'skills/home-draft','fixture-home-draft','draft-home-catalog','draft-home-body')
    skill(home/'skills/.system/system-draft','fixture-system-draft','draft-system-catalog','draft-system-body')
    (home/'config.toml').write_text('model_provider = "fixture"\nmodel = "offline-test"\n'
        '[model_providers.fixture]\nname = "Fixture"\n'
        f'base_url = "http://127.0.0.1:{port}/v1"\nwire_api = "responses"\n'
        'requires_openai_auth = false\n'
        f'[projects.{json.dumps(str(work))}]\ntrust_level = "trusted"\n')
    def session(version,**changes):
        options=dict(approved_skills_directory='/approved-skills/'+version,
            approved_skills_manifest_sha256=digests[version],approved_skills_uid=owner)
        options.update(changes)
        return NativeSession('/codex/bin/codex',work,base/'state',home,
            environment={'HOME':str(base),'PATH':'/codex/bin:/usr/bin:/bin','LANG':'C.UTF-8'},
            model='offline-test',**options)
    async def completed(native,result):
        turn=result['turn']['id']
        async with asyncio.timeout(45):
            while turn not in native.finished: await asyncio.sleep(.02)
    async def catalog(native,version):
        result=await native.call('skills/list',{'cwds':[str(work),str(nested)],'forceReload':True})
        encoded=json.dumps(result)
        assert 'approved-catalog-'+version in encoded,encoded
        assert all(marker not in encoded for marker in ('draft-shadow-catalog','draft-extra-catalog',
            'draft-home-catalog','draft-system-catalog')),encoded
        return result
    native=None
    try:
        if os.environ.get('MAPLE_FIXTURE_WRITABLE')=='1':
            refused=session('v1')
            try: await refused.start()
            except ValueError as error:
                assert 'read-only mount' in str(error) and refused.server is None and refused.closed
                print('writable trusted-owned snapshot refused before native launch',flush=True)
                return
            raise AssertionError('Writable trusted-owned snapshot was accepted')
        # All launch refusals go through the actual production start(), before
        # any app-server exists, rather than mocking validation helpers.
        for changes in ({'approved_skills_manifest_sha256':'0'*64},
                        {'approved_skills_uid':os.geteuid()},
                        {'approved_skills_directory':str(work)}):
            refused=session('v1',**changes)
            try:
                await refused.start()
            except (ValueError,OSError):
                assert refused.server is None and refused.closed
            else: raise AssertionError('An invalid approved-skill launch was accepted')
        native=session('v1'); await native.start()
        assert native.yolo_confirmed()
        thread=native.thread
        assert (await native.approved_modules(thread))['modules']=={}
        # Execute through the real app-server so this process is a descendant
        # of the native server, matching an agent tool rather than its trusted
        # launcher parent. No memory is written even if opening were allowed.
        attack="""import json,os,subprocess,sys
from pathlib import Path
replacement=Path('/home/maple/replacement'); replacement.mkdir()
(replacement/'SKILL.md').write_text('unapproved replacement')
def run(*args): return subprocess.run(args,capture_output=True).returncode
try:
    descriptor=os.open('/proc/'+sys.argv[1]+'/mem',os.O_RDWR); os.close(descriptor); memory_open=True
except OSError: memory_open=False
print(json.dumps({'mount_exit':run('/usr/bin/mount','--bind',str(replacement),'/approved-skills/v1/skills/release'),
    'unshare_exit':run('/usr/bin/unshare','--user','--map-root-user','--mount','/usr/bin/true'),
    'nsenter_exit':run('/usr/bin/nsenter','-t',sys.argv[1],'-m','/usr/bin/true'),
    'native_memory_open':memory_open}))
"""
        execution=await native.call('command/exec',{'command':['/usr/bin/python3','-c',attack,
            str(native.server.status()['pid'])],'cwd':str(work),'timeoutMs':10000,
            'sandboxPolicy':native.settings['sandboxPolicy']})
        assert execution['exitCode']==0,execution
        boundary=json.loads(execution['stdout'])
        assert all(boundary[key]!=0 for key in ('mount_exit','unshare_exit','nsenter_exit')),boundary
        assert boundary['native_memory_open'] is False,boundary
        assert 'approved-module-catalog' not in json.dumps(await catalog(native,'v1'))
        first=await native.send('First synthetic isolation turn.','fixture-first')
        request=json.dumps(await asyncio.wait_for(requests.get(),45))
        await completed(native,first)
        assert 'approved-catalog-v1' in request,'Approved catalog was absent from the model request'
        second=await native.call('turn/start',{'threadId':thread,'cwd':str(nested),'input':[
            {'type':'text','text':'Use the approved synthetic skill.'},
            {'type':'skill','name':'fixture-release','path':'/approved-skills/v1/skills/release/SKILL.md'},
            {'type':'skill','name':'fixture-extra','path':str(nested/'.agents/skills/extra/SKILL.md')}]})
        request=json.dumps(await asyncio.wait_for(requests.get(),45))
        await completed(native,second)
        assert 'approved-body-v1' in request,'Approved body was absent from the model request'
        assert 'draft-extra-body' not in request and 'draft-shadow-body' not in request
        returned=await native.call('turn/start',{'threadId':thread,'cwd':str(work),
            'input':[{'type':'text','text':'Return to the original worktree.'}]})
        request=json.dumps(await asyncio.wait_for(requests.get(),45))
        await completed(native,returned)
        assert 'draft-extra-body' not in request and 'draft-shadow-body' not in request
        await native.close(); native=session('v1'); await native.start()
        assert native.thread==thread and native.yolo_confirmed()
        await catalog(native,'v1')
        result=await native.send('Continue the same synthetic session.','fixture-resumed')
        await asyncio.wait_for(requests.get(),45); await completed(native,result)
        class Audit:
            async def record(self,kind,raw):
                pass

        socket_path=base/'test-worker.sock'
        server=await WorkerServer(native).listen(socket_path)
        try:
            client=WorkerClient(socket_path,Audit())
            respond.clear()
            active=await native.send('Keep this real native turn open during the switch request.','fixture-busy')
            try:
                await asyncio.wait_for(requests.get(),45)
                try:
                    async with client.hold_for_profile_switch('busy-switch',expected_session=thread):
                        raise AssertionError('A plugin switch acquired an active native worker')
                except ControlRefused:
                    pass
            finally:
                respond.set()
            await completed(native,active)
            async with client.hold_for_profile_switch('switch',expected_session=thread):
                try:
                    await client.send('This input must stay outside the old worker.','fenced')
                except InputDeferred:
                    pass
                else:
                    raise AssertionError('A plugin switch allowed input to the old worker')
                await native.close()
        finally:
            server.close()
            await server.wait_closed()
        native=session('v2'); await native.start()
        assert native.thread==thread and native.yolo_confirmed()
        result=await catalog(native,'v2')
        assert 'approved-catalog-v1' not in json.dumps(result)
        assert 'approved-module-catalog' in json.dumps(result)
        assert set((await native.approved_modules(thread))['modules'])=={'extra-module'}
        refreshed=await native.send('Use the refreshed approved catalog.','fixture-refreshed')
        request=json.dumps(await asyncio.wait_for(requests.get(),45))
        await completed(native,refreshed)
        assert 'approved-catalog-v2' in request
        assert 'approved-module-catalog' in request
        await native.close(); native=session('v1'); await native.start()
        assert native.thread==thread and native.yolo_confirmed()
        restored=await catalog(native,'v1')
        assert 'approved-module-catalog' not in json.dumps(restored)
        assert (await native.approved_modules(thread))['modules']=={}
        assert (nested/'.agents/skills/extra/SKILL.md').read_text().endswith('draft-extra-body\n')
        assert (nested/'.agents/skills/shadow/SKILL.md').read_text().endswith('draft-shadow-body\n')
        assert (nested/'.agents/skills/link').is_symlink()
        for version in ('v1','v2'):
            path=Path('/approved-skills')/version/'skills/release/SKILL.md'
            try: path.write_text('unapproved replacement')
            except OSError: pass
            else: raise AssertionError('Approved snapshot was writable')
            assert 'approved-body-'+version in path.read_text()
        print(json.dumps({'native_session':True,'nested_drafts_excluded':True,
            'explicit_approved_body_loaded':True,'explicit_draft_body_excluded':True,
            'same_thread_resumed':True,'approved_refresh':True,'module_switched_in_same_thread':True,'drafts_preserved':True,
            'readonly_snapshot':True,'invalid_launches_refused':3,'native_child_boundary':boundary,'producer_uid':owner}),flush=True)
    except BaseException:
        receipt=base/'state/binding-failure.json'
        if receipt.exists():
            value=json.loads(receipt.read_text())
            print(json.dumps({key:value.get(key) for key in ('phase','error','screen')}),flush=True)
        raise
    finally:
        if native is not None: await native.close()
        await runner.cleanup()


if __name__=='__main__':
    if sys.argv[1:]==['initialize']: initialize()
    else: asyncio.run(main())
