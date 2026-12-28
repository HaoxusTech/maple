"""Exercise shared-main and session worktree preparation with real Git."""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import AsyncMock, patch

from maple.workspace_worktrees import WorkspaceUnavailable, prepare, prepare_private_workspace, principal_worktree_id
from scripts.run_sandbox_service import prepare_workspace, run


def git(root,*args):
    return subprocess.check_output(['/usr/bin/git','-C',str(root),*args],stderr=subprocess.PIPE).decode().strip()


class PrivateWorkspaceTest(unittest.TestCase):
    def test_private_workspace_seeds_the_layout_and_preserves_existing_edits(self):
        with tempfile.TemporaryDirectory() as home:
            path=prepare_private_workspace(Path(home).resolve())
            result=subprocess.check_output(['/usr/bin/git','-C',str(path),'show','HEAD:README.md'],text=True)
            self.assertIn('USER.md',result)
            self.assertEqual(git(path, 'show', 'HEAD:USER.md'), '')
            (path/'README.md').write_text('Personal draft',encoding='utf-8')
            (path/'USER.md').write_text('A saved preference',encoding='utf-8')
            self.assertEqual(prepare_private_workspace(Path(home).resolve()),path)
            self.assertEqual((path/'README.md').read_text(encoding='utf-8'),'Personal draft')
            self.assertEqual((path/'USER.md').read_text(encoding='utf-8'),'A saved preference')


class WorktreeTest(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))/'workspace'; self.root.mkdir()
        seed=self.root.parent/'seed'; seed.mkdir()
        git(seed,'init','-qb','main'); (seed/'AGENTS.md').write_text('Shared guidance\n')
        git(seed,'add','AGENTS.md')
        git(seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','seed')
        self.base=git(seed,'rev-parse','HEAD')
        subprocess.run(['/usr/bin/git','init','--bare','-qb','main',str(self.root/'deployment.git')],
                       check=True,stderr=subprocess.PIPE)
        git(seed,'push','-q',str(self.root/'deployment.git'),'main')

    def test_shared_main_and_distinct_sessions_preserve_unfinished_work(self):
        first=prepare(self.root,'a'*32); second=prepare(self.root,'b'*32)
        main=Path(first['main_worktree']); work=Path(first['session_worktree']); peer=Path(second['session_worktree'])
        self.assertEqual(git(main,'branch','--show-current'),'main')
        self.assertEqual(git(work,'branch','--show-current'),'sessions/'+'a'*32)
        self.assertEqual(git(peer,'branch','--show-current'),'sessions/'+'b'*32)
        self.assertEqual(first['main_revision'],self.base)
        (work/'unfinished.txt').write_text('keep this\n'); (peer/'image.png').write_bytes(b'\x89PNG\0data')
        repeated=prepare(self.root,'a'*32)
        self.assertEqual(repeated['session_worktree'],str(work))
        self.assertEqual((work/'unfinished.txt').read_text(),'keep this\n')
        self.assertEqual((peer/'image.png').read_bytes(),b'\x89PNG\0data')
        self.assertEqual(git(main,'rev-parse','HEAD'),self.base)

    def test_verified_principal_worktrees_are_stable_separate_and_preserve_work(self):
        alice=principal_worktree_id('Alice@EXAMPLE.org')
        self.assertEqual(alice,principal_worktree_id('alice@example.org'))
        bob=principal_worktree_id('bob@example.org')
        self.assertNotEqual(alice,bob)
        first=prepare(self.root,alice); second=prepare(self.root,bob)
        alice_work=Path(first['session_worktree']); bob_work=Path(second['session_worktree'])
        (alice_work/'unfinished.txt').write_text('keep Alice work\n')
        (bob_work/'unfinished.txt').write_text('keep Bob work\n')
        self.assertEqual(prepare(self.root,principal_worktree_id('ALICE@example.org'))['session_worktree'],str(alice_work))
        self.assertEqual((alice_work/'unfinished.txt').read_text(),'keep Alice work\n')
        self.assertEqual((bob_work/'unfinished.txt').read_text(),'keep Bob work\n')
        for invalid in ('../escape','slack:T1:U1','x'*257+'@example.org'):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError): principal_worktree_id(invalid)

    def test_existing_branch_without_worktree_is_reused_without_reset(self):
        git(self.root/'deployment.git','branch','sessions/'+'a'*32,'main')
        result=prepare(self.root,'a'*32)
        self.assertEqual(result['session_revision'],self.base)
        self.assertEqual(git(result['session_worktree'],'branch','--show-current'),'sessions/'+'a'*32)

    def test_existing_session_is_not_automatically_synchronized_or_cleaned(self):
        result=prepare(self.root,'a'*32); main=Path(result['main_worktree']); work=Path(result['session_worktree'])
        (work/'unfinished.txt').write_text('keep\n')
        (main/'AGENTS.md').write_text('Updated shared guidance\n')
        git(main,'add','AGENTS.md')
        git(main,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','update')
        repeated=prepare(self.root,'a'*32)
        self.assertEqual(repeated['main_revision'],git(main,'rev-parse','HEAD'))
        self.assertEqual(repeated['session_revision'],self.base)
        self.assertEqual((work/'unfinished.txt').read_text(),'keep\n')
        self.assertEqual((work/'AGENTS.md').read_text(),'Shared guidance\n')

    def test_new_user_uses_retained_revision_without_moving_dirty_existing_worktrees(self):
        first=prepare(self.root,'a'*32); main=Path(first['main_worktree']); work=Path(first['session_worktree'])
        (main/'unfinished.txt').write_text('keep main\n')
        (work/'unfinished.txt').write_text('keep user\n')
        seed=self.root.parent/'seed'; (seed/'AGENTS.md').write_text('New shared guidance\n')
        git(seed,'add','AGENTS.md')
        git(seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','new guidance')
        target=git(seed,'rev-parse','HEAD'); repo=self.root/'deployment.git'
        git(repo,'fetch','-q',str(seed),target)
        git(repo,'update-ref','refs/maple/workspace-main',target)
        second=prepare(self.root,'b'*32); new=Path(second['session_worktree'])
        self.assertEqual(second['main_revision'],self.base)
        self.assertEqual(second['session_revision'],target)
        self.assertEqual((new/'AGENTS.md').read_text(),'New shared guidance\n')
        self.assertEqual(git(main,'rev-parse','HEAD'),self.base)
        self.assertEqual(git(work,'rev-parse','HEAD'),self.base)
        self.assertEqual((main/'unfinished.txt').read_text(),'keep main\n')
        self.assertEqual((work/'unfinished.txt').read_text(),'keep user\n')
        self.assertEqual(prepare(self.root,'a'*32)['session_revision'],self.base)

    def test_stale_retained_revision_does_not_move_new_user_behind_main(self):
        first=prepare(self.root,'a'*32); main=Path(first['main_worktree']); repo=self.root/'deployment.git'
        git(repo,'update-ref','refs/maple/workspace-main',self.base)
        (main/'AGENTS.md').write_text('Newer local main\n'); git(main,'add','AGENTS.md')
        git(main,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','new main')
        target=git(main,'rev-parse','HEAD')
        self.assertEqual(prepare(self.root,'b'*32)['session_revision'],target)

    def test_divergent_or_symbolic_retained_ref_does_not_create_new_user_worktree(self):
        first=prepare(self.root,'a'*32); repo=self.root/'deployment.git'; seed=self.root.parent/'seed'
        git(seed,'checkout','--orphan','unrelated'); git(seed,'rm','-q','--cached','AGENTS.md')
        (seed/'independent.txt').write_text('unrelated\n'); git(seed,'add','independent.txt')
        git(seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','unrelated')
        target=git(seed,'rev-parse','HEAD'); git(repo,'fetch','-q',str(seed),target)
        git(repo,'update-ref','refs/maple/workspace-main',target)
        with self.assertRaisesRegex(WorkspaceUnavailable,'diverged'): prepare(self.root,'b'*32)
        self.assertFalse((self.root/'sessions'/('b'*32)).exists())
        self.assertEqual(prepare(self.root,'a'*32)['session_revision'],first['session_revision'])
        git(repo,'symbolic-ref','refs/maple/workspace-main','refs/heads/main')
        with self.assertRaisesRegex(WorkspaceUnavailable,'symbolic'): prepare(self.root,'b'*32)
        self.assertEqual(prepare(self.root,'a'*32)['session_revision'],first['session_revision'])
        git(repo,'symbolic-ref','--delete','refs/maple/workspace-main')
        (repo/'refs'/'maple'/'workspace-main').write_text('invalid\n')
        with self.assertRaisesRegex(WorkspaceUnavailable,'invalid'): prepare(self.root,'b'*32)
        self.assertEqual(prepare(self.root,'a'*32)['session_revision'],first['session_revision'])

    def test_existing_session_with_different_branch_is_not_changed(self):
        result=prepare(self.root,'a'*32); work=Path(result['session_worktree'])
        git(work,'switch','-qc','different'); (work/'unfinished.txt').write_text('keep\n')
        with self.assertRaises(WorkspaceUnavailable): prepare(self.root,'a'*32)
        self.assertEqual(git(work,'branch','--show-current'),'different')
        self.assertEqual((work/'unfinished.txt').read_text(),'keep\n')

    def test_legacy_main_checkout_is_preserved_and_not_forced(self):
        sessions=self.root/'sessions'; sessions.mkdir()
        owner=sessions/'owner'
        git(self.root/'deployment.git','worktree','add',str(owner),'main')
        (owner/'unfinished.txt').write_text('preserve\n')
        with self.assertRaises(WorkspaceUnavailable): prepare(self.root,'a'*32)
        self.assertEqual(git(owner,'branch','--show-current'),'main')
        self.assertEqual((owner/'unfinished.txt').read_text(),'preserve\n')
        self.assertFalse((self.root/'main').exists())

    def test_explicit_legacy_main_checkout_is_reused_without_moving_existing_work(self):
        sessions=self.root/'sessions'; sessions.mkdir()
        owner=sessions/'owner'
        git(self.root/'deployment.git','worktree','add',str(owner),'main')
        (owner/'unfinished.txt').write_text('preserve\n')
        result=prepare(self.root,principal_worktree_id('bob@example.org'),main_worktree=owner)
        self.assertEqual(result['main_worktree'],str(owner))
        self.assertEqual(git(owner,'branch','--show-current'),'main')
        self.assertEqual((owner/'unfinished.txt').read_text(),'preserve\n')
        self.assertFalse((self.root/'main').exists())
        self.assertEqual(git(result['session_worktree'],'branch','--show-current'),
                         'sessions/'+principal_worktree_id('bob@example.org'))
        with self.assertRaises(WorkspaceUnavailable):
            prepare(self.root,'a'*32,main_worktree=self.root.parent/'seed')
        with self.assertRaises(WorkspaceUnavailable):
            prepare(self.root,'a'*32,main_worktree=sessions/'missing')
        with self.assertRaises(WorkspaceUnavailable):
            prepare(self.root,'a'*32,main_worktree=result['session_worktree'])
        alias=sessions/'alias'; alias.symlink_to(owner,target_is_directory=True)
        with self.assertRaises(WorkspaceUnavailable):
            prepare(self.root,'a'*32,main_worktree=alias)
        self.assertEqual((owner/'unfinished.txt').read_text(),'preserve\n')

    def test_occupied_or_symlinked_destinations_are_never_replaced(self):
        main=self.root/'main'; main.mkdir(); (main/'keep.txt').write_text('keep')
        with self.assertRaises(WorkspaceUnavailable): prepare(self.root,'a'*32)
        self.assertEqual((main/'keep.txt').read_text(),'keep')
        (main/'keep.txt').unlink(); main.rmdir()
        result=prepare(self.root,'a'*32)
        target=self.root.parent/'outside'; target.mkdir(); (target/'keep.txt').write_text('outside')
        (self.root/'sessions'/('b'*32)).symlink_to(target,target_is_directory=True)
        with self.assertRaises(WorkspaceUnavailable): prepare(self.root,'b'*32)
        self.assertEqual((target/'keep.txt').read_text(),'outside')
        self.assertTrue(Path(result['session_worktree']).is_dir())

    def test_invalid_id_and_busy_or_unsafe_lock_fail_closed(self):
        for value in ('owner','../escape','A'*32,'a'*31):
            with self.subTest(value=value),self.assertRaises(WorkspaceUnavailable): prepare(self.root,value)
        lock=self.root/'.worktree-helper.lock'
        fd=os.open(lock,os.O_CREAT|os.O_RDWR,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(WorkspaceUnavailable): prepare(self.root,'a'*32)
        finally: os.close(fd)
        lock.chmod(0o666)
        with self.assertRaises(WorkspaceUnavailable): prepare(self.root,'a'*32)
        self.assertFalse((self.root/'main').exists())
        lock.unlink(); os.mkfifo(lock,0o600)
        with self.assertRaises(WorkspaceUnavailable): prepare(self.root,'a'*32)


class SandboxProvisioningTest(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(os.environ.get('MAPLE_TEST_CODEX_BINARY'),'Set the pinned Codex fixture binary')
    async def test_existing_codex_session_resumes_after_adding_another_users_worktree(self):
        from maple.live import NativeSession
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'workspace'; root.mkdir()
            seed=Path(directory)/'seed'; seed.mkdir()
            git(seed,'init','-qb','main'); (seed/'AGENTS.md').write_text('shared\n')
            git(seed,'add','AGENTS.md')
            git(seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','seed')
            subprocess.run(['/usr/bin/git','init','--bare','-qb','main',str(root/'deployment.git')],
                           check=True,stderr=subprocess.PIPE)
            git(seed,'push','-q',str(root/'deployment.git'),'main')
            sessions=root/'sessions'; sessions.mkdir(mode=0o700)
            owner=sessions/'owner'; git(root/'deployment.git','worktree','add',str(owner),'main')
            home=Path(directory)/'native-home'; home.mkdir(mode=0o700)
            (home/'config.toml').write_text(
                'model_provider = "maple"\nmodel = "offline-test"\n'
                '[model_providers.maple]\nname = "Maple"\n'
                'base_url = "http://127.0.0.1:18437/v1"\nwire_api = "responses"\n'
                'requires_openai_auth = false\n'
                f'[projects.{json.dumps(str(owner))}]\ntrust_level = "trusted"\n')
            binary=os.environ['MAPLE_TEST_CODEX_BINARY']; state=Path(directory)/'native-state'
            environment={'HOME':directory,'PATH':f'{Path(binary).parent}:/usr/bin:/bin','LANG':'C.UTF-8'}
            original=NativeSession(binary,owner,state,home,environment=environment,persist_empty=True)
            resumed=None
            try:
                await original.start(); thread=original.thread
                (owner/'unfinished.txt').write_text('keep\n')
                other=await asyncio.to_thread(prepare,root,principal_worktree_id('bob@example.org'),main_worktree=owner)
                self.assertNotEqual(other['session_worktree'],str(owner))
                self.assertEqual((original.thread,original.worktree),(thread,owner))
                self.assertEqual((owner/'unfinished.txt').read_text(),'keep\n')
                await original.close()
                resumed=NativeSession(binary,owner,state,home,environment=environment,resume=thread,persist_empty=True)
                await resumed.start()
                self.assertEqual((resumed.thread,resumed.worktree),(thread,owner))
            finally:
                await original.close()
                if resumed is not None: await resumed.close()

    async def test_simultaneous_workers_wait_for_workspace_lock_and_keep_separate_worktrees(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)/'workspace'; root.mkdir()
            seed=Path(directory)/'seed'; seed.mkdir()
            git(seed,'init','-qb','main'); (seed/'AGENTS.md').write_text('shared\n')
            git(seed,'add','AGENTS.md')
            git(seed,'-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','-qm','seed')
            subprocess.run(['/usr/bin/git','init','--bare','-qb','main',str(root/'deployment.git')],
                           check=True,stderr=subprocess.PIPE)
            git(seed,'push','-q',str(root/'deployment.git'),'main')
            lock=os.open(root/'.worktree-helper.lock',os.O_CREAT|os.O_RDWR,0o600)
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            alice=asyncio.create_task(prepare_workspace(root,principal_worktree_id('alice@example.org')))
            bob=asyncio.create_task(prepare_workspace(root,principal_worktree_id('bob@example.org')))
            try:
                await asyncio.sleep(.2)
                self.assertFalse(alice.done()); self.assertFalse(bob.done())
            finally:
                os.close(lock)
            first,second=await asyncio.wait_for(asyncio.gather(alice,bob),10)
            self.assertNotEqual(first['session_worktree'],second['session_worktree'])
            self.assertEqual(first['main_worktree'],second['main_worktree'])
            self.assertEqual(git(first['session_worktree'],'branch','--show-current'),
                             'sessions/'+principal_worktree_id('alice@example.org'))
            self.assertEqual(git(second['session_worktree'],'branch','--show-current'),
                             'sessions/'+principal_worktree_id('bob@example.org'))

    async def test_busy_workspace_wait_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            lock=os.open(root/'.worktree-helper.lock',os.O_CREAT|os.O_RDWR,0o600)
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaisesRegex(WorkspaceUnavailable,'remained busy'):
                    await prepare_workspace(root,'a'*32,wait_seconds=.1)
            finally: os.close(lock)

    async def test_runtime_uses_prepared_worktree_before_starting_worker(self):
        args=types.SimpleNamespace(binary='/codex/bin/codex',workspace_root='/workspace',session_id='a'*32,
            worktree=None,state_directory='/state',native_home='/native',home='/home/maple',
            worker_socket='/worker/input',event_socket='/worker/events',model_socket='/relay/model',
            model_port=1234,audit_health_socket='/relay/health',collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010)
        args.enable_native_questions=True
        args.native_model='maple-worker'; args.native_reasoning_effort='low'
        fake=object()
        with patch('scripts.run_sandbox_service.prepare',return_value={'session_worktree':'/workspace/sessions/'+'a'*32}) as prep, \
                patch('scripts.run_sandbox_service.NativeSession',return_value=fake) as native, \
                patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock) as serve:
            await run(args)
        prep.assert_called_once_with('/workspace','a'*32)
        self.assertEqual(str(native.call_args.args[1]),'/workspace/sessions/'+'a'*32)
        self.assertIs(native.call_args.kwargs['native_questions'],True)
        self.assertEqual((native.call_args.kwargs['model'],native.call_args.kwargs['reasoning_effort']),
                         ('maple-worker','low'))
        self.assertIs(serve.await_args.args[0],fake)

    async def test_runtime_uses_the_verified_principal_worktree(self):
        args=types.SimpleNamespace(binary='/codex/bin/codex',workspace_root='/workspace',workspace_principal='Alice@example.org',
            session_id=None,worktree=None,state_directory='/state',native_home='/native',home='/home/maple',
            worker_socket='/worker/input',event_socket='/worker/events',model_socket='/relay/model',
            model_port=1234,audit_health_socket='/relay/health',collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010)
        with patch('scripts.run_sandbox_service.prepare',return_value={'session_worktree':'/workspace/sessions/alice'}) as prep, \
                patch('scripts.run_sandbox_service.NativeSession'), \
                patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock):
            await run(args)
        prep.assert_called_once_with('/workspace',principal_worktree_id('alice@example.org'))
        args.session_id='a'*32
        with self.assertRaisesRegex(ValueError,'Choose a workspace principal or session ID'): await run(args)

    async def test_runtime_can_use_existing_shared_main_worktree(self):
        args=types.SimpleNamespace(binary='/codex/bin/codex',workspace_root='/workspace',workspace_principal='bob@example.org',
            shared_main_worktree='/workspace/sessions/owner',session_id=None,worktree=None,state_directory='/state',
            native_home='/native',home='/home/maple',worker_socket='/worker/input',event_socket='/worker/events',
            model_socket='/relay/model',model_port=1234,audit_health_socket='/relay/health',
            collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010)
        with patch('scripts.run_sandbox_service.prepare',return_value={'session_worktree':'/workspace/sessions/bob'}) as prep, \
                patch('scripts.run_sandbox_service.NativeSession'), \
                patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock):
            await run(args)
        prep.assert_called_once_with('/workspace',principal_worktree_id('bob@example.org'),
                                     main_worktree='/workspace/sessions/owner')
        args.workspace_root=None
        with self.assertRaisesRegex(ValueError,'Workspace root is required'): await run(args)

    async def test_failed_preparation_does_not_start_worker(self):
        args=types.SimpleNamespace(workspace_root='/workspace',session_id='a'*32,worktree=None)
        with patch('scripts.run_sandbox_service.prepare',side_effect=WorkspaceUnavailable('unsafe')), \
                patch('scripts.run_sandbox_service.NativeSession') as native:
            with self.assertRaises(WorkspaceUnavailable): await run(args)
        native.assert_not_called()

    async def test_explicit_existing_worktree_remains_supported(self):
        args=types.SimpleNamespace(binary='/codex/bin/codex',worktree='/workspace/existing',
            state_directory='/state',native_home='/native',home='/home/maple',worker_socket='/worker/input',
            event_socket='/worker/events',model_socket='/relay/model',model_port=1234,
            audit_health_socket='/relay/health',collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010)
        with patch('scripts.run_sandbox_service.prepare') as prep, \
                patch('scripts.run_sandbox_service.NativeSession') as native, \
                patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock):
            await run(args)
        prep.assert_not_called()
        self.assertEqual(str(native.call_args.args[1]),'/workspace/existing')

    async def test_optional_gh_socket_reaches_the_native_worker_environment(self):
        args=types.SimpleNamespace(binary='/codex/bin/codex',worktree='/workspace/existing',
            state_directory='/state',native_home='/native',home='/home/maple',worker_socket='/worker/input',
            event_socket='/worker/events',model_socket='/relay/model',model_port=1234,gh_socket='/relay/gh',
              note_socket='/relay/notes',history_socket='/relay/history',
            audit_health_socket='/relay/health',collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010)
        with patch('scripts.run_sandbox_service.NativeSession') as native, \
                patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock):
            await run(args)
        environment=native.call_args.kwargs['environment']
        self.assertEqual(environment['MAPLE_GH_SOCKET'],'/relay/gh')
        self.assertEqual(environment['MAPLE_NOTE_SOCKET'],'/relay/notes')
        self.assertEqual(environment['MAPLE_HISTORY_SOCKET'],'/relay/history')
        self.assertEqual(environment['MAPLE_INKBOX_UID'],'10001')

    async def test_local_git_socket_reaches_an_actual_native_session(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); work=root/'work'; work.mkdir()
            args=types.SimpleNamespace(binary='/usr/bin/python3',worktree=str(work),
                state_directory=str(root/'state'),native_home=str(root/'native'),home=str(root),
                worker_socket='/worker/input',event_socket='/worker/events',model_socket='/relay/model',
                model_port=1234,local_git_socket='/local-git-relay/git.sock',audit_health_socket='/relay/health',
                collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010)
            with patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock) as serve:
                await run(args)
            session=serve.await_args.args[0]
            self.assertEqual(session.environment['MAPLE_LOCAL_GIT_SOCKET'],'/local-git-relay/git.sock')
            self.assertEqual(session.environment['MAPLE_INKBOX_UID'],'10001')

    async def test_skills_socket_reaches_an_actual_native_session(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); work=root/'work'; work.mkdir()
            args=types.SimpleNamespace(binary='/usr/bin/python3',worktree=str(work),
                state_directory=str(root/'state'),native_home=str(root/'native'),home=str(root),
                worker_socket='/worker/input',event_socket='/worker/events',model_socket='/relay/model',
                model_port=1234,skills_socket='/relay/skills.sock',
                additional_skills_route=['Owner/Private=/relay/private','owner/shared=/relay/shared'],
                audit_health_socket='/relay/health',
                collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010)
            with patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock) as serve:
                await run(args)
            session=serve.await_args.args[0]
            self.assertEqual(session.environment['MAPLE_SKILLS_SOCKET'],'/relay/skills.sock')
            self.assertEqual(json.loads(session.environment['MAPLE_SKILL_ROUTES']),
                             {'owner/private':'/relay/private','owner/shared':'/relay/shared'})
            self.assertEqual(session.environment['MAPLE_INKBOX_UID'],'10001')

    async def test_host_placement_descriptor_is_transferred_and_session_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            descriptor=os.open(directory,os.O_RDONLY)
            args=types.SimpleNamespace(binary='/codex/bin/codex',worktree='/workspace/existing',
                state_directory='/state',native_home='/native',home='/home/maple',worker_socket='/worker/input',
                event_socket='/worker/events',model_socket='/relay/model',model_port=1234,
                audit_health_socket='/relay/health',collector_uid=10001,inkbox_uid=10001,inkbox_gid=10010,
                native_cgroup_fd=descriptor)
            fake=types.SimpleNamespace(closed=False,close=AsyncMock())
            with patch('scripts.run_sandbox_service.NativeSession',return_value=fake) as native, \
                    patch('scripts.run_sandbox_service.serve',new_callable=AsyncMock):
                await run(args)
            self.assertEqual(native.call_args.kwargs['placement_fd'],descriptor)
            fake.close.assert_awaited_once()
            with self.assertRaises(OSError): os.fstat(descriptor)


if __name__=='__main__': unittest.main()
