"""Exercise principal-bound Docker provisioning without a Docker daemon."""

import asyncio
import hashlib
from contextlib import AsyncExitStack
import json
import os
import re
from pathlib import Path
import tempfile
import unittest

from maple.audit_latch import AuditLatch
from maple.docker_user_sandbox import DockerUserSandbox
from maple.native_user_sessions import SlackConversation
from maple.shared_user_runtime import UserRuntimePaths
from maple.workspace_worktrees import principal_worktree_id


class Audit:
    def __init__(self): self.rows = []
    async def record(self, kind, raw):
        self.rows.append((kind, raw))
        return len(self.rows)


class FixtureDocker(DockerUserSandbox):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.volumes = {'workspace': {}, 'persona': {}}
        self.containers = {}
        self.calls = []
        self.busy = set()
        self.fail_start = None
        self.gh_ready=[]

    async def _wait_gh(self,path): self.gh_ready.append(path)

    async def _docker(self, *args):
        self.calls.append(args)
        if args[:2] == ('volume', 'ls'):
            pattern = args[args.index('--filter')+1].removeprefix('name=')
            return '\n'.join(name for name in self.volumes if re.match(pattern, name))
        if args[:2] == ('volume', 'create'):
            name = args[-1]
            self.volumes[name] = dict(value.split('=', 1) for value in args[3:-1:2])
            return name
        if args[:2] == ('volume', 'inspect'):
            name = args[2]
            return json.dumps([{'Name':name, 'Labels':self.volumes[name]}])
        if args[:3] == ('ps','--no-trunc','--filter'):
            volume = args[3].removeprefix('volume=')
            if volume in self.busy:
                return 'busy'
            return '\n'.join(key for key,item in self.containers.items()
                             if item['running'] and volume in item['volumes'])
        if args[:3] == ('ps','-a','--no-trunc'):
            name=args[4].removeprefix('name=^/').removesuffix('$')
            return '\n'.join(key for key,item in self.containers.items() if item['name']==name)
        if args[0] == 'inspect':
            return json.dumps([{'Id':key,'Name':'/'+item['name'],
                                'Config':{'Labels':item['labels']},'State':{'Running':item['running']}}
                               for key in args[1:] for item in (self.containers[key],)])
        if args[0] == 'create':
            container = f'{len(self.calls):064x}'
            mount = next((value for value in args if value.startswith('type=volume,source=')
                          and value.endswith(',target=/home/maple')),None)
            self.containers[container] = {'home':mount.split(',')[1].removeprefix('source=') if mount else None,
                'running':False,
                'volumes':{value.split(',')[1].removeprefix('source=') for value in args
                           if value.startswith('type=volume,source=')},
                'name':args[args.index('--name')+1],
                'labels':dict(args[index+1].split('=',1) for index,value in enumerate(args) if value=='--label'),
                'args':args}
            return container
        if args[0] == 'start':
            if args[1] == self.fail_start: raise RuntimeError('fixture start failure')
            self.containers[args[1]]['running'] = True
            return args[1]
        if args[:2] == ('rm', '--force'):
            del self.containers[args[2]]
            return args[2]
        raise AssertionError(f'Unexpected Docker command: {args}')


class DockerUserSandboxTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.temp) / 'state'; root.mkdir(mode=0o700)
        packages = []
        for name in ('worker-package', 'chat-package'):
            package = Path(self.temp) / name
            (package / 'bin').mkdir(parents=True)
            (package / 'bin' / 'codex').write_text('fixture')
            packages.append(package)
        self.raw = Audit(); self.audit = AuditLatch(self.raw)
        self.settings = dict(root=root, namespace='maple-test', image='sha256:' + 'a'*64,
            workspace_volume='workspace', persona_volume='persona', worker_package=packages[0],
            chat_package=packages[1], persona_revision='b'*40, model='maple-worker', sandbox_uid=10000,
            sandbox_gid=10000, socket_gid=os.getgid(), inkbox_uid=os.getuid(), shared_main='/workspace/main')
        self.host = FixtureDocker(self.audit, **self.settings)

    def args(self, principal, user, thread=None):
        return {'principal':principal, 'user_id':user, 'native_thread':thread,
                'paths':self.host.paths_for(principal=principal, user_id=user)}

    async def test_approved_snapshot_is_readonly_and_given_only_to_the_worker(self):
        from maple.tui import runtime_pin
        pin=runtime_pin(); package=self.settings['worker_package']; files={}
        for name in ('bin/codex','bin/codex-code-mode-host','codex-resources/bwrap','codex-path/rg'):
            path=package/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(b'fixture')
            files[name]=hashlib.sha256(path.read_bytes()).hexdigest()
        (package/'maple-fixture-build.json').write_text(json.dumps({
            'kind':'maple-fixture-runtime','source_revision':pin['source_revision'],
            'helper_archive_sha256':pin['platforms'][pin['fixture_runtime']['platform']]['sha256'],
            'patches':[{'path':pin['approved_skills']['patch'],'sha256':pin['approved_skills']['patch_sha256']}],
            'files':files,'official_files':files,'binary_sha256':files['bin/codex']}))
        for mapped in (False,True):
            with self.subTest(mapped=mapped):
                self.host=FixtureDocker(self.audit,**{**self.settings,'socket_gid':10010},
                    mapped_root_worker=mapped,approved_skills_volume='approved-skills',
                    approved_skills_manifest_sha256='c'*64,approved_skills_uid=0)
                arguments=self.args('alice@example.org','U1')
                with self.assertRaisesRegex(ValueError,'snapshot volume must already exist'):
                    async with self.host.provision(**arguments): pass
                self.assertEqual(self.host.containers,{})
                self.host.volumes['approved-skills']={}
                async with self.host.provision(**arguments):
                    worker=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='worker')
                    chat=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='chat')
                    self.assertIn('type=volume,source=approved-skills,target=/approved-skills,readonly',worker)
                    self.assertEqual(worker[worker.index('--approved-skills-uid')+1],'65534' if mapped else '0')
                    self.assertEqual(worker[worker.index('--approved-skills-manifest-sha256')+1],'c'*64)
                    self.assertIn('type=volume,source=approved-skills,target=/approved-skills,readonly',chat)
                    self.assertIn('MAPLE_SKILL_SNAPSHOT='+json.dumps(['c'*64,0]),chat)

    async def test_one_plugin_switch_never_changes_unrelated_modules(self):
        from unittest.mock import AsyncMock
        principal = 'alice@example.org'
        self.host.approved_skill_profiles[principal] = ('profile','b'*64,0)
        for base, selected, expected in [
            (['view'],['view','maple-syrup'],'maple-syrup'),
            (['view'],['maple-syrup'],None),
            ([],['view','maple-syrup'],None),
            ([],['view'],None),
        ]:
            self.host.initial_chat_modules = AsyncMock(side_effect=[base,selected])
            profiles = await self.host.optional_plugin(principal, ['maple-syrup'])
            self.assertEqual(profiles.optional if profiles else None, {expected} if expected else None)
        self.assertIsNone(await self.host.optional_plugin('bob@example.org',['maple-syrup']))

    async def test_verified_catalog_is_scoped_and_rejects_multiple_pins(self):
        from unittest.mock import AsyncMock

        alice = "alice@example.org"
        self.host.approved_skills = ("base", "a"*64, 0)
        self.host.approved_skill_profiles[alice] = ("one", "b"*64, 0)
        self.host.alternatives[alice] = (("both", "c"*64, 0),)
        self.host._check_profile_volume = AsyncMock()
        description = dict(id="studio", name="Studio", description="Hours", add_on="Studio")
        package = dict(repository=1, revision="d"*40, metadata=description)
        other = dict(repository=2, revision="e"*40, metadata=None)
        for difference in ({}, {"repository":3}, {"revision":"f"*40}):
            self.host.profile_cache_limit = 1
            self.host._chat_modules.clear()
            self.host._docker = AsyncMock(side_effect=[
                "{}", json.dumps({"studio":package}),
                json.dumps({"studio":dict(package, **difference), "other":other})])
            if difference:
                with self.assertRaisesRegex(ValueError, "same approved pin"):
                    await self.host.optional_plugin(alice, ["studio", "other"])
            else:
                selected = await self.host.optional_plugin(alice, ["studio", "other"])
                self.assertEqual(selected.metadata, (description,))
                self.assertEqual(len(self.host._chat_modules), 1)
                self.assertIsNone(await self.host.optional_plugin("bob@example.org", ["studio"]))

    async def test_account_profile_choices_mount_only_the_selected_snapshot(self):
        from unittest.mock import AsyncMock, patch
        alice = "alice@example.org"
        entries = [dict(volume="skills-"+k, manifest_sha256=k*64, uid=0) for k in "bcd"]
        with patch("maple.approved_skills.verify_runtime"):
            self.host = FixtureDocker(self.audit, **self.settings, approved_skills_volume="base-skills",
                approved_skills_manifest_sha256="a"*64, approved_skills_uid=0,
                approved_skill_profiles={alice:entries})
        self.host.volumes["base-skills"] = {}
        for entry in entries:
            self.host.volumes[entry["volume"]] = {"maple.deployment":"maple-test",
                "maple.role":"approved-skills", "maple.principal":principal_worktree_id(alice)}
        modules = ["maple-view","maple-syrup"]
        self.host.initial_chat_modules = AsyncMock(side_effect=[[], modules[:1], modules[1:], modules])
        profiles = await self.host.optional_plugin(alice, modules)
        self.assertEqual(profiles.optional, set(modules))
        digest = profiles.selections[frozenset(modules)]
        with self.assertRaises(ValueError):
            async with self.host.provision(**self.args("bob@example.org","U2"), profile_digest=digest):
                self.fail("Cross-account selection")
        async with self.host.provision(**self.args(alice,"U1"), profile_digest=digest):
            for item in self.host.containers.values():
                self.assertIn("type=volume,source=skills-d,target=/approved-skills,readonly", item["args"])
                self.assertNotIn("skills-b", " ".join(item["args"]))
        for invalid in ([[],modules,modules], [modules,[]], [[],None], [[],["unknown"]]):
            self.host.initial_chat_modules = AsyncMock(side_effect=invalid)
            with self.assertRaises(ValueError):
                await self.host.optional_plugin(alice,modules)
        with self.assertRaises(ValueError):
            self.host._parse_approved_skill_profiles({alice:entries,"bob@example.org":entries[1]})
        with self.assertRaises(ValueError):
            self.host._parse_approved_skill_profiles({alice:[]})

    async def test_profiles_select_the_verified_principal_with_base_fallback(self):
        from unittest.mock import patch

        with patch('maple.approved_skills.verify_runtime'):
            self.host=FixtureDocker(self.audit,**self.settings,approved_skills_volume='base-skills',
                approved_skills_manifest_sha256='a'*64,approved_skills_uid=0,
                approved_skill_profiles={'alice@example.org':{'volume':'alice-skills','manifest_sha256':'b'*64,'uid':0}})
        self.host.volumes['base-skills']={}
        labels={'maple.deployment':'maple-test','maple.role':'approved-skills',
                'maple.principal':principal_worktree_id('bob@example.org')}
        self.host.volumes['alice-skills']=labels
        alice=self.args('alice@example.org','U1')
        with self.assertRaisesRegex(ValueError,'different principal'):
            async with self.host.provision(**alice): pass
        self.assertEqual(self.host.containers,{})
        labels['maple.principal']=principal_worktree_id('alice@example.org')
        with self.assertRaisesRegex(ValueError,'not configured'):
            await self.host.stage_skill_profile('alice@example.org','c'*64,{})
        self.assertEqual(self.host.approved_skill_profiles['alice@example.org'][0],'alice-skills')
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(self.host.provision(**alice))
            await stack.enter_async_context(self.host.provision(**self.args('bob@example.org','U2')))
            workers={item['labels']['maple.principal']:item['args'] for item in self.host.containers.values()
                     if item['labels']['maple.role']=='worker'}
            for principal,volume,digest in (('alice@example.org','alice-skills','b'*64),
                                            ('bob@example.org','base-skills','a'*64)):
                command=workers[principal_worktree_id(principal)]
                self.assertIn(f'type=volume,source={volume},target=/approved-skills,readonly',command)
                self.assertEqual(command[command.index('--approved-skills-manifest-sha256')+1],digest)
                chat = next(item['args'] for item in self.host.containers.values()
                            if item['labels']['maple.role']=='chat' and
                            item['labels']['maple.principal']==principal_worktree_id(principal))
                self.assertIn(f'type=volume,source={volume},target=/approved-skills,readonly',chat)
                self.assertIn('MAPLE_SKILL_SNAPSHOT='+json.dumps([digest,0]),chat)
                self.assertEqual(sum('target=/approved-skills' in arg for arg in chat), 1)
        async with self.host.provision(**alice,use_default_profile=True):
            for item in self.host.containers.values():
                if item["labels"]["maple.role"] in ("chat","worker"):
                    self.assertIn("type=volume,source=base-skills,target=/approved-skills,readonly",item["args"])
                    self.assertNotIn("type=volume,source=alice-skills,target=/approved-skills,readonly",item["args"])
        self.assertEqual(self.host.approved_skill_profiles['alice@example.org'][0],'alice-skills')
        restore=await self.host.stage_skill_profile('alice@example.org','a'*64,{})
        self.assertNotIn('alice@example.org',self.host.approved_skill_profiles)
        restore()
        self.assertEqual(self.host.approved_skill_profiles['alice@example.org'][1],'b'*64)

    async def test_approved_snapshot_configuration_cannot_alias_writable_state(self):
        for volume,uid,digest in (('workspace',0,'c'*64),('persona',0,'c'*64),
                                  ('approved',10000,'c'*64),('approved',0,None),
                                  ('approved',0,'invalid'),('approved',1073741824,'c'*64)):
            with self.subTest(volume=volume,uid=uid,digest=digest),self.assertRaises(ValueError):
                FixtureDocker(self.audit,**{**self.settings,'socket_gid':10010},mapped_root_worker=True,
                    approved_skills_volume=volume,approved_skills_manifest_sha256=digest,approved_skills_uid=uid)

    async def test_mapped_root_worker_has_per_user_system_volume_and_ids(self):
        settings={**self.settings,'socket_gid':10010}
        self.host=FixtureDocker(self.audit,**settings,mapped_root_worker=True)
        alice=self.args('alice@example.org','U1'); bob=self.args('bob@example.org','U2')
        bases=[]; systems=[]
        async with AsyncExitStack() as stack:
            for args in (alice,bob):
                await stack.enter_async_context(self.host.provision(**args))
                key=principal_worktree_id(args['principal'])
                entries=[item for item in self.host.containers.values() if item['labels']['maple.principal']==key]
                worker=next(item['args'] for item in entries if item['labels']['maple.role']=='worker')
                chat=next(item['args'] for item in entries if item['labels']['maple.role']=='chat')
                system='maple-test-'+key+'-system'
                self.assertEqual(self.host.volumes[system],{'maple.deployment':'maple-test',
                    'maple.principal':key,'maple.role':'worker-system',
                    'maple.subid-base':worker[worker.index('--subid-base')+1]})
                self.assertIn(f'type=volume,source={system},target=/system',worker)
                self.assertFalse(any('target=/system' in value for value in chat))
                self.assertEqual(worker[worker.index('--user')+1],'0:0')
                self.assertEqual(chat[chat.index('--user')+1],'10000:10000')
                self.assertIn('SYS_ADMIN',worker); self.assertNotIn('SYS_ADMIN',chat)
                image_index=worker.index(self.settings['image'])
                self.assertEqual(list(worker[image_index+1:image_index+4]),
                    ['/usr/bin/python3','-I','/opt/maple/scripts/run_mapped_worker.py'])
                self.assertEqual(worker[worker.index('--inkbox-uid')+1],'65534')
                self.assertEqual(worker[worker.index('--collector-uid')+1],'65534')
                paths=args['paths']
                worker_model_mount=f'type=bind,source={paths.model.parent},target=/relay,readonly'
                chat_model_mount=f'type=bind,source={paths.chat_model.parent},target=/relay,readonly'
                self.assertIn(worker_model_mount,worker)
                self.assertNotIn(worker_model_mount,chat)
                self.assertIn(chat_model_mount,chat)
                self.assertNotIn(chat_model_mount,worker)
                bases.append(int(worker[worker.index('--subid-base')+1])); systems.append(system)
        self.assertNotEqual(systems[0],systems[1])
        self.assertGreaterEqual(abs(bases[0]-bases[1]),65536)
        async with self.host.provision(**alice):
            worker=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='worker')
            self.assertEqual(int(worker[worker.index('--subid-base')+1]),bases[0])

    async def test_mapped_root_refuses_another_users_system_volume(self):
        self.host=FixtureDocker(self.audit,**{**self.settings,'socket_gid':10010},mapped_root_worker=True)
        args=self.args('alice@example.org','U1'); key=principal_worktree_id(args['principal'])
        system='maple-test-'+key+'-system'
        from maple.mapped_root_ids import reserve
        reserve(self.host.root/'mapped-root-ids',key)
        self.host.volumes[system]={'maple.deployment':'maple-test','maple.principal':'other',
                                   'maple.role':'worker-system'}
        with self.assertRaisesRegex(ValueError,'another user'):
            async with self.host.provision(**args): pass
        self.assertEqual(self.host.containers,{})

    async def test_mapped_root_refuses_missing_identity_registry_when_system_volume_exists(self):
        self.host=FixtureDocker(self.audit,**{**self.settings,'socket_gid':10010},mapped_root_worker=True)
        args=self.args('alice@example.org','U1'); key=principal_worktree_id(args['principal'])
        self.host.volumes['maple-test-'+key+'-system']={'maple.deployment':'maple-test',
            'maple.principal':key,'maple.role':'worker-system','maple.subid-base':'1073741824'}
        with self.assertRaisesRegex(ValueError,'allocations are missing'):
            async with self.host.provision(**args): pass
        self.assertEqual(self.host.containers,{})

    async def test_mapped_root_refuses_reserved_or_shared_socket_identities(self):
        for changes in ({'socket_gid':self.settings['sandbox_gid']},
                        {'socket_gid':65534}, {'sandbox_uid':1073741824}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):
                FixtureDocker(self.audit,**{**self.settings,**changes},mapped_root_worker=True)

    async def test_local_git_socket_is_per_user_and_given_only_to_the_worker(self):
        self.host=FixtureDocker(self.audit,**self.settings,local_git=True)
        alice=self.args('alice@example.org','U1'); bob=self.args('bob@example.org','U2')
        self.assertNotEqual(alice['paths'].local_git,bob['paths'].local_git)
        async with self.host.provision(**alice):
            worker=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='worker')
            chat=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='chat')
            self.assertIn('--local-git-socket',worker)
            self.assertEqual(worker[worker.index('--local-git-socket')+1],'/local-git-relay/git.sock')
            self.assertIn(f'type=bind,source={alice["paths"].local_git.parent},target=/local-git-relay,readonly',worker)
            self.assertFalse(any('target=/local-git-relay' in value for value in chat))
            self.assertNotIn('--local-git-socket',chat)

    async def test_workspace_submodules_come_from_the_principals_deployment_policy(self):
        policy=Path(self.temp)/'local-git-policy.json'
        policy.write_text(json.dumps({'repositories': {
            'workspace': {'kind':'workspace','humans':{'alice@example.org':['read']},'worker':['read'],
                          'submodules':{'governance-requirements':'rules'}},
            'rules': {'humans':{'alice@example.org':['read']},'worker':['read']}}}))
        policy.chmod(0o600)
        self.host=FixtureDocker(self.audit,**self.settings,local_git=True,local_git_policy=policy)
        alice=self.args('alice@example.org','U1')
        async with self.host.provision(**alice):
            worker=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='worker')
            chat=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='chat')
            self.assertEqual(json.loads(worker[worker.index('--local-submodules')+1]),
                             {'governance-requirements':'rules'})
            self.assertNotIn('--local-submodules',chat)
            self.assertNotIn(str(policy),worker)
        bob=self.args('bob@example.org','U2')
        async with self.host.provision(**bob):
            worker=next(item['args'] for item in self.host.containers.values() if item['labels']['maple.role']=='worker')
            self.assertNotIn('--local-submodules',worker)

    async def test_separate_users_keep_separate_homes_and_resume_the_saved_thread(self):
        alice = self.args('alice@example.org', 'U1')
        bob = self.args('bob@example.org', 'U2')
        self.assertNotEqual(alice['paths'], bob['paths'])
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(self.host.provision(**alice))
            await stack.enter_async_context(self.host.provision(**bob))
            self.assertEqual(len(self.host.containers), 4)
            homes = {item['home'] for item in self.host.containers.values()}
            self.assertEqual(homes, {'maple-test-' + principal_worktree_id(email) + '-home'
                                     for email in ('alice@example.org', 'bob@example.org')})
            for item in self.host.containers.values():
                args = item['args']
                self.assertIn('--network', args); self.assertIn('none', args)
                self.assertIn('--read-only', args); self.assertIn('--cap-drop', args)
                self.assertNotIn('--native-reasoning-effort', args)
                self.assertNotIn('--enable-native-questions', args)
                self.assertNotIn('--reasoning-effort', args)
                self.assertFalse(any('docker.sock' in value for value in args))
        self.assertEqual(self.host.containers, {})
        thread = '00000000-0000-4000-8000-000000000001'
        async with self.host.provision(**self.args('alice@example.org', 'U1', thread)):
            worker = next(item['args'] for item in self.host.containers.values()
                          if 'scripts.run_sandbox_service' in item['args'])
            self.assertEqual(worker[worker.index('--resume-thread') + 1], thread)
            self.assertEqual(worker[worker.index('--workspace-principal') + 1], 'alice@example.org')
        self.assertIn('maple-test-' + principal_worktree_id('alice@example.org') + '-home', self.host.volumes)
        self.assertIn('sandbox_user_stopped', [kind for kind, _ in self.raw.rows])

    async def test_bundled_chat_uses_neither_external_persona_nor_native_package(self):
        self.host = FixtureDocker(self.audit, **{**self.settings, 'persona_volume': None, 'persona_revision': None})
        self.host.volumes.pop('persona')
        async with self.host.provision(**self.args('alice@example.org','U1'), defer_worker=True):
            container, = self.host.containers.values()
            args = container['args']
            self.assertIn('--read-only', args)
            self.assertNotIn('--persona-repository', args)
            self.assertNotIn('--binary', args)
            self.assertFalse(any('target=/persona' in arg or 'target=/codex' in arg for arg in args))

    async def test_chat_only_start_defers_the_worker_and_reuses_the_existing_chat_container(self):
        args=self.args('alice@example.org','U1')
        async with self.host.provision(**args,defer_worker=True) as start_worker:
            chat,=self.host.containers
            self.assertEqual(self.host.containers[chat]['labels']['maple.role'],'chat')
            await asyncio.gather(start_worker(),start_worker())
            self.assertEqual({item['labels']['maple.role'] for item in self.host.containers.values()},{'chat','worker'})
            self.assertTrue(self.host.containers[chat]['running'])
            self.assertEqual(len(self.host.containers),2)
        self.assertEqual(self.host.containers,{})
        with self.assertRaises(RuntimeError):
            await start_worker()

    async def test_reopen_thread_retires_only_its_stale_chat_socket(self):
        import socket
        conversation = SlackConversation('D1','123.45')
        args = dict(principal='alice@example.org', user_id='U1', conversation=conversation)
        paths = self.host.paths_for(**args)
        async with self.host.provision(**args, paths=paths, native_thread=None):
            with socket.socket(socket.AF_UNIX) as old:
                old.bind(str(paths.composer))
            if os.getuid() == 0:
                os.chown(paths.composer, self.host.uid, -1)
        if os.getuid() != 0:
            self.host.uid = os.getuid()
        async with self.host.provision(**args, paths=paths, native_thread=None):
            self.assertFalse(paths.composer.exists())
        paths.composer.write_text('preserve me')
        with self.assertRaisesRegex(ValueError, 'composer socket identity'):
            async with self.host.provision(**args, paths=paths, native_thread=None):
                pass
        self.assertEqual(paths.composer.read_text(), 'preserve me')

    async def test_shared_chat_outlives_first_lease_and_keeps_other_accounts_separate(self):
        def open_chat(email, user, root):
            args = dict(principal=email, user_id=user, conversation=SlackConversation("D1",root))
            return self.host.provision(**args, paths=self.host.paths_for(**args),
                                       native_thread=None, defer_worker=True)

        async with AsyncExitStack() as remaining:
            async with open_chat("alice@example.org", "U1", "123.45"):
                first, = self.host.containers
                await remaining.enter_async_context(open_chat("alice@example.org", "U1", "123.46"))
                self.assertEqual(list(self.host.containers), [first])
                await remaining.enter_async_context(open_chat("bob@example.org", "U2", "123.47"))
                self.assertEqual(len(self.host.containers), 2)
                homes = {row["home"] for row in self.host.containers.values()}
                self.assertEqual(len(homes), 2)
                mounts = {arg for row in self.host.containers.values() for arg in row["args"]
                          if arg.endswith("target=/relay,readonly")}
                self.assertEqual(len(mounts), 2)
            self.assertTrue(self.host.containers[first]["running"])
        self.assertEqual(self.host.containers, {})
        self.assertFalse(self.host._chats)

    async def test_shared_composer_uses_host_route_even_when_text_names_the_other_route(self):
        from maple.turn_socket import serve, view_label
        from unittest.mock import AsyncMock
        path = Path(self.temp) / "composer.sock"
        routes = ["a"*32, "b"*32]
        models = {key: AsyncMock() for key in routes}
        for key, model in models.items():
            model.view_label.return_value = key
        task = asyncio.create_task(serve(path, os.getuid(), os.getgid(), None, [], None,
                                         route_model=models.__getitem__))
        try:
            async with asyncio.timeout(3):
                while not path.exists():
                    await asyncio.sleep(.01)
            results = await asyncio.gather(*(
                view_label(path, os.getuid(), "event:"+key, "model", "probe", other, relay=key)
                for key, other in zip(routes, reversed(routes))))
            self.assertEqual(results, routes)
            for key in routes:
                models[key].view_label.assert_awaited_once()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def test_one_users_conversations_do_not_share_native_state_or_relay_paths(self):
        principal,user='alice@example.org','U1'
        first_scope=SlackConversation('D1','123.45')
        second_scope=SlackConversation('D1','123.46')

        def provision(conversation,thread=None):
            paths=self.host.paths_for(principal=principal,user_id=user,conversation=conversation)
            return self.host.provision(principal=principal,user_id=user,native_thread=thread,
                                       paths=paths,conversation=conversation)

        saved='00000000-0000-4000-8000-000000000001'
        one, two = [self.host.paths_for(principal=principal,user_id=user,conversation=c)
                    for c in (first_scope, second_scope)]
        self.assertEqual(one.composer, two.composer)
        self.assertNotEqual(one.chat_model, two.chat_model)
        self.assertNotEqual(one.worker, two.worker)
        async with provision(first_scope),provision(second_scope):
            self.assertEqual(len(self.host.containers),3)
            workers=[item for item in self.host.containers.values() if item['labels']['maple.role']=='worker']
            self.assertEqual(workers[0]['home'],workers[1]['home'])
            self.assertEqual(len(workers[0]['volumes']-workers[1]['volumes']),1)
            for worker in workers:
                self.assertIn('/conversation/worker-home',worker['args'])
            with self.assertRaisesRegex(ValueError,'already in use'):
                async with provision(first_scope): pass
        async with provision(first_scope,saved):
            worker=next(item for item in self.host.containers.values() if item['labels']['maple.role']=='worker')
            self.assertIn(saved,worker['args'])
        with self.assertRaisesRegex(ValueError,'saved conversation volume'):
            async with provision(SlackConversation('D1','123.47'),saved): pass

    async def test_invalid_reasoning_settings_are_refused_before_provisioning(self):
        for option in ('native_reasoning_effort', 'chat_reasoning_effort'):
            with self.subTest(option=option), self.assertRaisesRegex(ValueError, 'native reasoning effort'):
                FixtureDocker(self.audit, **self.settings, **{option: 'invalid'})

    async def test_each_user_gets_own_note_socket_only_when_enabled(self):
        self.assertIsNone(self.args('alice@example.org','U1')['paths'].note)
        self.assertIsNone(self.args('alice@example.org','U1')['paths'].history)
        with self.assertRaises(ValueError):
            FixtureDocker(self.audit, **self.settings, worker_history=True)
        self.host = FixtureDocker(self.audit, **self.settings, session_notes=True,worker_history=True)
        alice=self.args('alice@example.org','U1'); bob=self.args('bob@example.org','U2')
        self.assertNotEqual(alice['paths'].note,bob['paths'].note)
        self.assertNotEqual(alice['paths'].history,bob['paths'].history)
        async with AsyncExitStack() as stack:
            for args in (alice,bob): await stack.enter_async_context(self.host.provision(**args))
            for args in (alice,bob):
                key=principal_worktree_id(args['principal'])
                entries=[item for item in self.host.containers.values() if item['labels']['maple.principal']==key]
                worker=next(item['args'] for item in entries if item['labels']['maple.role']=='worker')
                chat=next(item['args'] for item in entries if item['labels']['maple.role']=='chat')
                self.assertEqual(worker[worker.index('--note-socket')+1],'/relay/notes.sock')
                self.assertEqual(worker[worker.index('--history-socket')+1],'/relay/history.sock')
                self.assertNotIn('--note-socket',chat)
                self.assertNotIn('--history-socket',chat)
                self.assertEqual(args['paths'].note,args['paths'].model.parent/'notes.sock')

    async def test_each_user_gets_a_separate_credential_free_gh_executor(self):
        binary=Path(self.temp)/'gh'; binary.write_text('fixture'); binary.chmod(0o755)
        self.host.gh_binary=binary; self.host.gh_sha256='c'*64
        self.host.gh_uid=10003; self.host.gh_gid=10012
        self.host.github_owner='owner'; self.host.github_repository='workspace'
        alice=self.args('alice@example.org','U1'); bob=self.args('bob@example.org','U2')
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(self.host.provision(**alice))
            await stack.enter_async_context(self.host.provision(**bob))
            self.assertEqual(len(self.host.containers),6)
            self.assertEqual(set(self.host.gh_ready),{alice['paths'].gh_executor,bob['paths'].gh_executor})
            for principal,args in (('alice@example.org',alice),('bob@example.org',bob)):
                key=principal_worktree_id(principal)
                entries=[item for item in self.host.containers.values() if item['labels']['maple.principal']==key]
                worker=next(item['args'] for item in entries if item['labels']['maple.role']=='worker')
                executor=next(item['args'] for item in entries if item['labels']['maple.role']=='gh')
                self.assertEqual(worker[worker.index('--gh-socket')+1],'/relay/gh.sock')
                self.assertIn('--read-only',executor); self.assertIn('--cap-drop',executor)
                self.assertIn(f'type=bind,source={args["paths"].gh_relay.parent},target=/gh-relay,readonly',executor)
                self.assertIn(f'type=bind,source={args["paths"].gh_executor.parent},target=/gh',executor)
                self.assertFalse(any('docker.sock' in value or 'target=/workspace' in value
                                     or 'target=/home/maple' in value for value in executor))
        self.assertEqual(self.host.containers,{})

    async def test_each_user_gets_an_isolated_protected_repository_executor(self):
        binary=Path(self.temp)/'gh'; binary.write_text('fixture'); binary.chmod(0o755)
        self.host.gh_binary=binary; self.host.gh_sha256='c'*64
        self.host.gh_uid=10003; self.host.gh_gid=10012
        self.host.github_owner='owner'; self.host.github_repository='workspace'
        self.host.rules_owner='owner'; self.host.rules_repository='maple-governance'
        users=[self.args('alice@example.org','U1'),self.args('bob@example.org','U2')]
        async with AsyncExitStack() as stack:
            for args in users: await stack.enter_async_context(self.host.provision(**args))
            self.assertEqual(len(self.host.containers),8)
            self.assertEqual(set(self.host.gh_ready),{path for args in users
                for path in (args['paths'].gh_executor,args['paths'].gh_rules_executor)})
            for args in users:
                key=principal_worktree_id(args['principal'])
                entries=[item for item in self.host.containers.values() if item['labels']['maple.principal']==key]
                worker=next(item['args'] for item in entries if item['labels']['maple.role']=='worker')
                workspace=next(item['args'] for item in entries if item['labels']['maple.role']=='gh')
                rules=next(item['args'] for item in entries if item['labels']['maple.role']=='gh-rules')
                self.assertEqual(worker[worker.index('--rules-socket')+1],'/relay/rules.sock')
                self.assertEqual(rules[rules.index('--repository')+1],'maple-governance')
                self.assertIn(f'type=bind,source={args["paths"].gh_rules_relay.parent},target=/gh-relay,readonly',rules)
                self.assertIn(f'type=bind,source={args["paths"].gh_rules_executor.parent},target=/gh',rules)
                self.assertNotIn(f'type=bind,source={args["paths"].gh_relay.parent},target=/gh-relay,readonly',rules)
                self.assertNotIn(f'type=bind,source={args["paths"].gh_rules_relay.parent},target=/gh-relay,readonly',workspace)
                self.assertFalse(any('target=/workspace' in value or 'target=/home/maple' in value for value in rules))
        self.assertEqual(self.host.containers,{})

    async def test_deferred_worker_starts_only_the_requested_repository_executor(self):
        binary=Path(self.temp)/'gh'; binary.write_text('fixture'); binary.chmod(0o755)
        self.host.gh_binary=binary; self.host.gh_sha256='c'*64
        self.host.gh_uid=10003; self.host.gh_gid=10012
        self.host.github_owner='owner'; self.host.github_repository='workspace'
        self.host.rules_owner='owner'; self.host.rules_repository='maple-governance'
        self.host.skills_owner='owner'; self.host.skills_repository='maple-shared-skills'
        args=self.args('alice@example.org','U1')
        paths=args['paths']
        async with self.host.provision(**args,defer_worker=True) as start:
            await start()
            self.assertEqual(self.host.gh_ready,[])
            self.assertEqual(len(self.host.containers),2)
            with self.assertRaises(ValueError):
                await start(executor_path='/unknown')
            await asyncio.gather(*(start(executor_path=str(paths.gh_skills_executor)) for _ in range(2)))
            self.assertEqual(self.host.gh_ready,[paths.gh_skills_executor])
            self.assertEqual(len(self.host.containers),3)
            await start(executor_path=str(paths.gh_executor))
            self.assertEqual(self.host.gh_ready,[paths.gh_skills_executor,paths.gh_executor])
        self.assertEqual(self.host.containers,{})

    async def test_both_protected_repositories_get_distinct_executors_per_user(self):
        binary=Path(self.temp)/'gh'; binary.write_text('fixture'); binary.chmod(0o755)
        self.host.gh_binary=binary; self.host.gh_sha256='c'*64
        self.host.gh_uid=10003; self.host.gh_gid=10012
        self.host.github_owner='owner'; self.host.github_repository='workspace'
        self.host.rules_owner='owner'; self.host.rules_repository='maple-governance'
        self.host.skills_owner='owner'; self.host.skills_repository='maple-shared-skills'
        users=[self.args('alice@example.org','U1'),self.args('bob@example.org','U2')]
        async with AsyncExitStack() as stack:
            for args in users: await stack.enter_async_context(self.host.provision(**args))
            self.assertEqual(len(self.host.containers),10)
            self.assertEqual(set(self.host.gh_ready),{path for args in users for path in
                (args['paths'].gh_executor,args['paths'].gh_rules_executor,args['paths'].gh_skills_executor)})
            for principal,args in zip(('alice@example.org','bob@example.org'),users):
                key=principal_worktree_id(principal)
                entries=[item for item in self.host.containers.values() if item['labels']['maple.principal']==key]
                worker=next(item['args'] for item in entries if item['labels']['maple.role']=='worker')
                skills=next(item['args'] for item in entries if item['labels']['maple.role']=='gh-skills')
                self.assertEqual(worker[worker.index('--skills-socket')+1],'/relay/skills.sock')
                self.assertEqual(skills[skills.index('--repository')+1],'maple-shared-skills')
                self.assertIn(f'type=bind,source={args["paths"].gh_skills_relay.parent},target=/gh-relay,readonly',skills)
                self.assertIn(f'type=bind,source={args["paths"].gh_skills_executor.parent},target=/gh',skills)
                self.assertFalse(any('target=/workspace' in value or 'target=/home/maple' in value for value in skills))
        self.assertEqual(self.host.containers,{})

    async def test_executor_configuration_and_paths_must_be_complete_and_isolated(self):
        settings=dict(root=self.host.root,namespace=self.host.namespace,image=self.host.image,
            workspace_volume=self.host.workspace,persona_volume=self.host.persona,
            worker_package=self.host.worker_package,chat_package=self.host.chat_package,
            persona_revision=self.host.revision,model=self.host.model,sandbox_uid=self.host.uid,
            sandbox_gid=self.host.gid,socket_gid=self.host.socket_gid,inkbox_uid=self.host.inkbox_uid)
        binary=Path(self.temp)/'gh'; binary.write_text('fixture'); binary.chmod(0o755)
        github=dict(gh_binary=binary,gh_sha256='c'*64,gh_executor_uid=10003,gh_executor_gid=10012,
                    github_owner='owner',github_repository='workspace')
        with self.assertRaisesRegex(ValueError,'complete per-user'):
            FixtureDocker(self.audit,**settings,gh_binary=binary)
        for change in ({'gh_executor_uid':self.host.uid},{'gh_executor_gid':self.host.socket_gid},
                       {'gh_sha256':'invalid'},{'github_owner':'bad/owner'}):
            with self.assertRaises(ValueError): FixtureDocker(self.audit,**settings,**{**github,**change})
        host=FixtureDocker(self.audit,**settings,**github)
        with self.assertRaisesRegex(ValueError,'distinct protected repository'):
            FixtureDocker(self.audit,**settings,**github,rules_owner='owner',rules_repository='workspace')
        with self.assertRaisesRegex(ValueError,'distinct protected repository'):
            FixtureDocker(self.audit,**settings,**github,rules_owner='owner')
        with self.assertRaisesRegex(ValueError,'distinct protected repository'):
            FixtureDocker(self.audit,**settings,**github,rules_owner='owner',rules_repository='rules',
                          skills_owner='OWNER',skills_repository='RULES')
        with self.assertRaisesRegex(ValueError,'distinct protected repository'):
            FixtureDocker(self.audit,**settings,**github,skills_owner='owner')
        paths=host.paths_for(principal='alice@example.org',user_id='U1')
        with self.assertRaisesRegex(ValueError,'configured together'):
            UserRuntimePaths(**{**vars(paths),'gh_executor':None})
        with self.assertRaisesRegex(ValueError,'shorter than 108 bytes'):
            UserRuntimePaths(**{**vars(paths),'gh_relay':Path('/tmp')/('x'*104)})
        with self.assertRaisesRegex(ValueError,'complete GitHub configuration'):
            UserRuntimePaths(**{**vars(paths),'skills_proposal':Path('/tmp/skills.sock')})

    async def test_additional_skill_repositories_have_stable_per_user_executors(self):
        binary=Path(self.temp)/'gh'; binary.write_text('fixture'); binary.chmod(0o755)
        github=dict(gh_binary=binary,gh_sha256='c'*64,gh_executor_uid=10003,gh_executor_gid=10012,
                    github_owner='owner',github_repository='workspace')
        sources=(('owner','shared-extra'),('owner','private-skills'))
        self.host=FixtureDocker(self.audit,**self.settings,**github,skills_owner='owner',
                                skills_repository='legacy-skills',additional_skills=sources)
        users=[self.args('alice@example.org','U1'),self.args('bob@example.org','U2')]
        self.assertEqual(len(users[0]['paths'].extra_skills),2)
        self.assertNotEqual(users[0]['paths'].extra_skills[0].proposal,users[1]['paths'].extra_skills[0].proposal)
        async with AsyncExitStack() as stack:
            for args in users: await stack.enter_async_context(self.host.provision(**args))
            for args in users:
                key=principal_worktree_id(args['principal'])
                entries=[item for item in self.host.containers.values() if item['labels']['maple.principal']==key]
                worker=next(item['args'] for item in entries if item['labels']['maple.role']=='worker')
                self.assertIn('owner/legacy-skills=/relay/skills.sock',worker)
                for route in args['paths'].extra_skills:
                    executor=next(item['args'] for item in entries if item['labels']['maple.role']=='gh-'+route.name)
                    self.assertIn(route.owner+'/'+route.repository+'=/relay/'+route.proposal.name,worker)
                    self.assertEqual(executor[executor.index('--repository')+1],route.repository)
                    self.assertIn(f'type=bind,source={route.relay.parent},target=/gh-relay,readonly',executor)
                    self.assertIn(f'type=bind,source={route.executor.parent},target=/gh',executor)
                    self.assertIn('/gh-relay/'+route.relay.name,executor)
                    self.assertIn('/gh/'+route.executor.name,executor)
                    self.assertFalse(any('target=/workspace' in value or 'target=/home/maple' in value for value in executor))
        self.assertEqual(self.host.containers,{})
        for bad in ((('owner','workspace'),),(('OWNER','legacy-skills'),),
                    (('owner','private-skills'),('OWNER','PRIVATE-SKILLS'))):
            with self.assertRaises(ValueError):
                FixtureDocker(self.audit,**self.settings,**github,skills_owner='owner',
                              skills_repository='legacy-skills',additional_skills=bad)

    async def test_gh_readiness_requires_the_executor_peer_and_failed_start_cleans_up(self):
        socket_path=Path(self.temp)/'executor.sock'
        async def close_peer(reader,writer):
            writer.close(); await writer.wait_closed()
        server=await asyncio.start_unix_server(close_peer,path=socket_path)
        try:
            self.host.gh_uid=os.getuid()
            await DockerUserSandbox._wait_gh(self.host,socket_path)
            self.host.gh_uid=os.getuid()+1
            with self.assertRaisesRegex(ValueError,'Untrusted gh executor'):
                await DockerUserSandbox._wait_gh(self.host,socket_path)
        finally:
            server.close(); await server.wait_closed()
        binary=Path(self.temp)/'gh'; binary.write_text('fixture'); binary.chmod(0o755)
        self.host.gh_binary=binary; self.host.gh_sha256='c'*64; self.host.gh_uid=10003; self.host.gh_gid=10012
        self.host.github_owner='owner'; self.host.github_repository='workspace'
        async def fail_ready(path): raise RuntimeError('executor unavailable')
        self.host._wait_gh=fail_ready
        with self.assertRaisesRegex(RuntimeError,'executor unavailable'):
            async with self.host.provision(**self.args('alice@example.org','U1')): pass
        self.assertEqual(self.host.containers,{})

        args=self.args('alice@example.org','U1')
        async with self.host.provision(**args,defer_worker=True) as start:
            await start()
            with self.assertRaisesRegex(RuntimeError,'executor unavailable'):
                await start(executor_path=str(args['paths'].gh_executor))
            with self.assertRaisesRegex(RuntimeError,'startup is unavailable'):
                await start(executor_path=str(args['paths'].gh_executor))
            await start()
            self.assertEqual(len(self.host.containers),3)
        self.assertEqual(self.host.containers,{})

    async def test_missing_saved_home_and_home_in_use_fail_before_starting(self):
        thread = '00000000-0000-4000-8000-000000000001'
        args = self.args('alice@example.org', 'U1', thread)
        with self.assertRaisesRegex(ValueError, 'saved native home'):
            async with self.host.provision(**args): pass
        self.assertFalse(any(call[0] == 'create' for call in self.host.calls))
        home = 'maple-test-' + principal_worktree_id('alice@example.org') + '-home'
        self.host.volumes[home] = {'maple.deployment':'maple-test',
                                   'maple.principal':principal_worktree_id('alice@example.org')}
        self.host.busy.add(home)
        with self.assertRaisesRegex(ValueError, 'already in use'):
            async with self.host.provision(**args): pass
        self.assertFalse(any(call[0] == 'create' for call in self.host.calls))

    async def test_untrusted_existing_volume_is_not_adopted(self):
        args = self.args('alice@example.org', 'U1')
        home = 'maple-test-' + principal_worktree_id('alice@example.org') + '-home'
        self.host.volumes[home] = {'maple.deployment':'another-deployment'}
        with self.assertRaisesRegex(ValueError, 'different deployment'):
            async with self.host.provision(**args): pass
        self.assertFalse(any(call[0] == 'create' for call in self.host.calls))

    async def test_explicit_legacy_home_keeps_its_worktree_and_configuration(self):
        self.host.legacy_principal='alice@example.org'
        self.host.legacy_home='legacy-home'
        self.host.legacy_worktree='/workspace/sessions/owner'
        self.host.volumes['legacy-home']={}
        thread='00000000-0000-4000-8000-000000000001'
        async with self.host.provision(**self.args('alice@example.org','U1',thread)):
            worker=next(item['args'] for item in self.host.containers.values()
                        if 'scripts.run_sandbox_service' in item['args'])
            self.assertEqual(worker[worker.index('--worktree')+1],'/workspace/sessions/owner')
            self.assertEqual(worker[worker.index('--resume-thread')+1],thread)
            self.assertNotIn('--configure-model-bridge',worker)

    async def test_partial_start_and_cancellation_release_only_created_containers(self):
        args = self.args('alice@example.org', 'U1')
        original = self.host._docker
        async def fail_second_start(*values):
            if values[0] == 'start' and any(item['running'] for item in self.host.containers.values()):
                raise RuntimeError('fixture start failure')
            return await original(*values)
        self.host._docker = fail_second_start
        with self.assertRaisesRegex(RuntimeError, 'fixture start failure'):
            async with self.host.provision(**args): pass
        self.assertEqual(self.host.containers, {})
        self.host._docker = original
        entered = asyncio.Event()
        async def hold():
            async with self.host.provision(**args):
                entered.set()
                await asyncio.Event().wait()
        task = asyncio.create_task(hold())
        await asyncio.wait_for(entered.wait(), 5)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError): await task
        self.assertEqual(self.host.containers, {})

    async def test_cleanup_attempts_both_containers_when_one_removal_fails(self):
        args=self.args('alice@example.org','U1')
        original=self.host._docker; failed=[]
        async def fail_one_removal(*values):
            if values[:2]==('rm','--force') and not failed:
                failed.append(values[2])
                raise RuntimeError('fixture removal failure')
            return await original(*values)
        self.host._docker=fail_one_removal
        with self.assertRaisesRegex(RuntimeError,'cleanup was not confirmed'):
            async with self.host.provision(**args): pass
        self.assertEqual(len(self.host.containers),1)
        self.assertIn('sandbox_user_cleanup_failure',[kind for kind,_ in self.raw.rows])
        for container in list(self.host.containers): await original('rm','--force',container)

    async def test_timeout_after_daemon_creation_is_reconciled_by_owned_name(self):
        args=self.args('alice@example.org','U1'); original=self.host._docker; injected=[]
        async def uncertain_create(*values):
            result=await original(*values)
            if values[0]=='create' and not injected:
                injected.append(result)
                raise TimeoutError('fixture create acknowledgement lost')
            return result
        self.host._docker=uncertain_create
        with self.assertRaises(TimeoutError):
            async with self.host.provision(**args): pass
        self.assertTrue(injected)
        self.assertEqual(self.host.containers,{})
        self.host._docker=original
        async with self.host.provision(**args): self.assertEqual(len(self.host.containers),2)

    async def test_cancel_during_created_container_waits_for_owned_cleanup(self):
        args=self.args('alice@example.org','U1'); original=self.host._docker
        created=asyncio.Event(); release=asyncio.Event()
        async def delayed_create(*values):
            result=await original(*values)
            if values[0]=='create' and not created.is_set():
                created.set(); await release.wait()
            return result
        self.host._docker=delayed_create
        async def hold():
            async with self.host.provision(**args): pass
        task=asyncio.create_task(hold())
        await asyncio.wait_for(created.wait(),5); task.cancel()
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        release.set()
        with self.assertRaises(asyncio.CancelledError): await task
        self.assertEqual(self.host.containers,{})

    async def test_stopped_owned_container_from_previous_attempt_is_reconciled(self):
        args=self.args('alice@example.org','U1'); key=principal_worktree_id(args['principal'])
        home='maple-test-'+key+'-home'
        self.host.volumes[home]={'maple.deployment':'maple-test','maple.principal':key}
        command=self.host._command(role='worker',name='maple-test-'+key+'-worker',home=home,
            paths=args['paths'],principal=args['principal'],thread=None,attempt='a'*32)
        stale=await self.host._docker(*command)
        async with self.host.provision(**args):
            self.assertNotIn(stale,self.host.containers)
            self.assertEqual(len(self.host.containers),2)
        self.assertEqual(self.host.containers,{})

    async def test_foreign_container_with_the_same_name_is_preserved(self):
        args=self.args('alice@example.org','U1'); key=principal_worktree_id(args['principal'])
        home='maple-test-'+key+'-home'
        self.host.volumes[home]={'maple.deployment':'maple-test','maple.principal':key}
        command=self.host._command(role='worker',name='maple-test-'+key+'-worker',home=home,
            paths=args['paths'],principal=args['principal'],thread=None,attempt='a'*32)
        foreign=await self.host._docker(*command)
        self.host.containers[foreign]['labels']['maple.principal']='different'
        with self.assertRaisesRegex(ValueError,'not owned'):
            async with self.host.provision(**args): pass
        self.assertIn(foreign,self.host.containers)
        await self.host._docker('rm','--force',foreign)

    async def test_refuses_changed_paths_and_malformed_native_id(self):
        args = self.args('alice@example.org', 'U1')
        args['paths'] = self.host.paths_for(principal='bob@example.org', user_id='U2')
        with self.assertRaisesRegex(ValueError, 'paths differ'):
            async with self.host.provision(**args): pass
        with self.assertRaisesRegex(ValueError, 'session ID'):
            async with self.host.provision(**self.args('alice@example.org', 'U1', 'not-a-uuid')): pass
        self.assertEqual(self.host.calls, [])

    async def test_enterprise_slack_user_id_gets_an_email_bound_home(self):
        regular=self.host.paths_for(principal='alice@example.org',user_id='U1')
        enterprise=self.host.paths_for(principal='bob@example.org',user_id='W1')
        self.assertNotEqual(regular,enterprise)
