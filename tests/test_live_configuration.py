"""First-party checks for the native session's explicit environment."""

from pathlib import Path
import asyncio
import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import AsyncMock, patch

from maple.agent import ControlRefused, InputDeferred, NativeError, runtime
from maple.live import NativeSession
from maple.governance_format import RETRY_PROMPT, decision_schema
from maple.tui import Terminal, codex_command
from maple.worker_events import _project, is_native_user_observation, is_tool_observation


class SessionConfigurationTest(unittest.TestCase):
    def test_worker_guidance_on_start_and_resume_is_scoped_to_coding_workers(self):
        guidance = (Path(__file__).resolve().parents[1] / "maple" / "CW.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for worker in (True, False):
                session = NativeSession(sys.executable, root, root/"state", root/"home",
                                        environment={"HOME": temporary, "PATH": "/usr/bin"},
                                        coding_worker=worker)
                for method in ("thread/start", "thread/resume"):
                    params = {"developerInstructions": "Existing guidance"}
                    session._configure_root(method, params)
                    expected = "Existing guidance" + ("\n\n" + guidance if worker else "")
                    self.assertEqual(params["developerInstructions"], expected)
                    self.assertEqual(params.get("historyMode"), "legacy" if method == "thread/start" else None)

    def test_codex_is_the_only_declared_runtime(self):
        self.assertIs(runtime("codex"), NativeSession)
        with self.assertRaises(ValueError):
            runtime("unsupported")

    def test_rejects_credentials_in_the_provisioned_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / "work"
            work.mkdir()
            with self.assertRaisesRegex(ValueError, "unsupported variables"):
                NativeSession(sys.executable, work, root / "state", root / "home",
                              environment={"HOME": str(root), "PATH": "/usr/bin", "SERVICE_TOKEN": "fixture"})

    def test_web_socket_requires_a_valid_paired_inkbox_uid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            base={'HOME':str(root),'PATH':'/usr/bin'}
            for extra in ({'MAPLE_WEB_SOCKET':'/relay/web.sock'},
                          {'MAPLE_WEB_SOCKET':'relative','MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_WEB_SOCKET':'/relay/web.sock','MAPLE_INKBOX_UID':'-1'}):
                with self.subTest(extra=extra),self.assertRaises(ValueError):
                    NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,**extra})
            session=NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,
                'MAPLE_WEB_SOCKET':'/relay/web.sock','MAPLE_INKBOX_UID':'10001'})
            self.assertEqual(session.environment['MAPLE_INKBOX_UID'],'10001')

    def test_gh_socket_uses_the_same_authenticated_inkbox_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            base={'HOME':str(root),'PATH':'/usr/bin'}
            for extra in ({'MAPLE_GH_SOCKET':'/relay/gh.sock'},
                          {'MAPLE_GH_SOCKET':'relative','MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_GH_SOCKET':'/relay/gh.sock','MAPLE_INKBOX_UID':'-1'}):
                with self.subTest(extra=extra),self.assertRaises(ValueError):
                    NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,**extra})
            session=NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,
                'MAPLE_GH_SOCKET':'/relay/gh.sock','MAPLE_WEB_SOCKET':'/relay/web.sock','MAPLE_INKBOX_UID':'10001'})
            self.assertEqual(session.environment['MAPLE_GH_SOCKET'],'/relay/gh.sock')

    def test_local_git_socket_requires_an_absolute_path_and_trusted_peer_uid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            base={'HOME':str(root),'PATH':'/usr/bin'}
            for extra in ({'MAPLE_LOCAL_GIT_SOCKET':'/relay/git.sock'},
                          {'MAPLE_LOCAL_GIT_SOCKET':'relative','MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_LOCAL_GIT_SOCKET':'/relay/git.sock','MAPLE_INKBOX_UID':'-1'}):
                with self.subTest(extra=extra),self.assertRaises(ValueError):
                    NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,**extra})
            session=NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,
                'MAPLE_LOCAL_GIT_SOCKET':'/relay/git.sock','MAPLE_INKBOX_UID':'10001'})
            self.assertEqual(session.environment['MAPLE_LOCAL_GIT_SOCKET'],'/relay/git.sock')

    def test_rules_socket_requires_an_absolute_path_and_trusted_peer_uid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            base={'HOME':str(root),'PATH':'/usr/bin'}
            for extra in ({'MAPLE_RULES_SOCKET':'/relay/rules.sock'},
                          {'MAPLE_RULES_SOCKET':'relative','MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_RULES_SOCKET':'/relay/rules.sock','MAPLE_INKBOX_UID':'-1'}):
                with self.subTest(extra=extra),self.assertRaises(ValueError):
                    NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,**extra})
            session=NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,
                'MAPLE_RULES_SOCKET':'/relay/rules.sock','MAPLE_INKBOX_UID':'10001'})
            self.assertEqual(session.environment['MAPLE_RULES_SOCKET'],'/relay/rules.sock')

    def test_skills_socket_requires_an_absolute_path_and_trusted_peer_uid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            base={'HOME':str(root),'PATH':'/usr/bin'}
            for extra in ({'MAPLE_SKILLS_SOCKET':'/relay/skills.sock'},
                          {'MAPLE_SKILLS_SOCKET':'relative','MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_SKILLS_SOCKET':'/relay/skills.sock','MAPLE_INKBOX_UID':'-1'}):
                with self.subTest(extra=extra),self.assertRaises(ValueError):
                    NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,**extra})
            session=NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,
                'MAPLE_SKILLS_SOCKET':'/relay/skills.sock','MAPLE_INKBOX_UID':'10001'})
            self.assertEqual(session.environment['MAPLE_SKILLS_SOCKET'],'/relay/skills.sock')

    def test_additional_skill_routes_require_distinct_absolute_sockets_and_uid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            base={'HOME':str(root),'PATH':'/usr/bin'}
            routes=json.dumps({'owner/shared':'/relay/s1','owner/private':'/relay/s2'})
            for extra in ({'MAPLE_SKILL_ROUTES':routes},
                          {'MAPLE_SKILL_ROUTES':'{"owner/shared":"relative"}','MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_SKILL_ROUTES':'{"owner/shared":"/s","owner/private":"/s"}',
                           'MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_SKILL_ROUTES':'{"owner/shared":"/a","owner/shared":"/b"}',
                           'MAPLE_INKBOX_UID':'10001'}):
                with self.subTest(extra=extra),self.assertRaises(ValueError):
                    NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,**extra})
            session=NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,
                'MAPLE_SKILL_ROUTES':routes,'MAPLE_INKBOX_UID':'10001'})
            self.assertEqual(json.loads(session.environment['MAPLE_SKILL_ROUTES']),json.loads(routes))

    def test_hosted_search_is_disabled_on_start_and_resume(self):
        with patch('maple.tui.verify_version'):
            for thread in (None,'c2fe56f8-3bd3-433c-8912-6a4017721aa1'):
                command=codex_command('/fixture/codex','/workspace',thread,remote='unix:///relay/worker.sock')
                self.assertIn('web_search="disabled"',command)

    def test_native_question_feature_is_opt_in_on_start_and_resume(self):
        with patch('maple.tui.verify_version'):
            for thread in (None,'c2fe56f8-3bd3-433c-8912-6a4017721aa1'):
                disabled=codex_command('/fixture/codex','/workspace',thread,remote='unix:///relay/worker.sock')
                enabled=codex_command('/fixture/codex','/workspace',thread,remote='unix:///relay/worker.sock',
                                      native_questions=True)
                self.assertNotIn('features.default_mode_request_user_input=true',disabled)
                self.assertIn('features.default_mode_request_user_input=true',enabled)
            with self.assertRaises(ValueError): codex_command('/fixture/codex','/workspace',native_questions='yes')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            with self.assertRaises(ValueError):
                NativeSession(sys.executable,work,root/'state',root/'home',native_questions='yes',
                              environment={'HOME':str(root),'PATH':'/usr/bin'})

    def test_native_model_options_apply_to_new_and_resumed_sessions(self):
        with patch('maple.tui.verify_version'):
            for thread in (None,'c2fe56f8-3bd3-433c-8912-6a4017721aa1'):
                command=codex_command('/fixture/codex','/workspace',thread,remote='unix:///relay/worker.sock',
                                      model='maple-worker',reasoning_effort='low')
                self.assertEqual(command[1:5],['--model','maple-worker','-c','model_reasoning_effort="low"'])
            for options in ({'model':'--unsafe'}, {'model':'bad model'}, {'model':'x\nother'},
                            {'reasoning_effort':'invalid'}, {'reasoning_effort':False}):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    codex_command('/fixture/codex','/workspace',**options)
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            with self.assertRaises(ValueError):
                NativeSession(sys.executable,work,root/'state',root/'home',model='bad model',
                              environment={'HOME':str(root),'PATH':'/usr/bin'})

    def test_note_socket_requires_an_absolute_path_and_trusted_peer_uid(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            base={'HOME':str(root),'PATH':'/usr/bin'}
            for extra in ({'MAPLE_NOTE_SOCKET':'/relay/note.sock'},
                          {'MAPLE_NOTE_SOCKET':'relative','MAPLE_INKBOX_UID':'10001'},
                          {'MAPLE_NOTE_SOCKET':'/relay/note.sock','MAPLE_INKBOX_UID':'-1'}):
                with self.subTest(extra=extra),self.assertRaises(ValueError):
                    NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,**extra})
            session=NativeSession(sys.executable,work,root/'state',root/'home',environment={**base,
                'MAPLE_NOTE_SOCKET':'/relay/note.sock','MAPLE_INKBOX_UID':'10001'})
            self.assertEqual(session.environment['MAPLE_NOTE_SOCKET'],'/relay/note.sock')


class NativeSkillRefreshTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.work=self.root/'work'; self.work.mkdir()
        self.session=NativeSession(sys.executable,self.work,self.root/'state',self.root/'home',
                                   environment={'HOME':str(self.root),'PATH':'/usr/bin:/bin'})
        self.session.thread='thread-1'
        self.ready=patch.object(self.session,'ensure_ready'); self.ready.start()

    async def asyncTearDown(self):
        self.ready.stop()
        await self.session.close()

    async def test_web_reader_visible_without_optional_modules(self):
        self.session.environment['MAPLE_WEB_SOCKET'] = '/relay/web.sock'
        calls = []
        async def call(method, params):
            if method == 'skills/list':
                return {'data':[{'errors':[]}]}
            calls.append(params['input'][0]['text'])
            return {'turn':{'id':'turn-1','status':'inProgress'}}
        with patch.object(self.session, 'call', call):
            await self.session.send('Ω', 'source', expected_session='thread-1')
        self.assertIn('maple-web read URL', calls[0])
        self.assertNotIn('/relay/web.sock', calls[0])
        self.assertTrue(calls[0].endswith('Ω'))

    async def test_idle_turn_refreshes_native_skills_before_original_input(self):
        calls=[]
        async def call(method,params):
            calls.append((method,params))
            return {'data':[{'errors':[]}]} if method=='skills/list' else {'turn':{'id':'turn-1','status':'inProgress'}}
        with patch.object(self.session,'call',call):
            await self.session.send('  original Ω\ntext  ','source',expected_session='thread-1')
        self.assertEqual(calls[0],('skills/list',{'cwds':[str(self.work)],'forceReload':True}))
        self.assertEqual(calls[1][0],'turn/start')
        self.assertEqual(calls[1][1]['input'][0]['text'],'  original Ω\ntext  ')


    async def test_private_revision_check_does_not_accept_a_commit_from_the_shared_checkout(self):
        private_repo = self.root / 'private-workspace'
        private_repo.mkdir()

        def commit(directory, message, *, bare=False):
            if bare:
                directory.parent.mkdir()
                subprocess.run(['git', 'init', '--bare', '-q', str(directory)], check=True)
                repository = ['--git-dir', str(directory)]
                tree = subprocess.check_output(['git', *repository, 'mktree'], input=b'').decode().strip()
                revision = subprocess.check_output(
                    ['git', *repository, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                     'commit-tree', tree, '-m', message], text=True,
                ).strip()
                subprocess.run(['git', *repository, 'update-ref', 'HEAD', revision], check=True)
                return revision
            subprocess.run(['git', 'init', '-q', str(directory)], check=True)
            subprocess.run(
                ['git', '-C', str(directory), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-q', '--allow-empty', '-m', message],
                check=True,
            )
            return subprocess.check_output(['git', '-C', str(directory), 'rev-parse', '--short', 'HEAD'],
                                           text=True).strip()

        private = commit(private_repo, 'Private fixture commit')
        shared = commit(self.work, 'Shared fixture commit')
        alternate = commit(self.root / 'records' / 'ledger', 'Existing private fixture', bare=True)
        self.assertTrue(await self.session.workspace_has_private_revision(private))
        self.assertTrue(await self.session.workspace_has_private_revision(alternate))
        self.assertFalse(await self.session.workspace_has_private_revision(shared))

    async def test_final_answer_does_not_commit_a_concurrent_same_file_edit(self):
        from maple.workspace_worktrees import prepare_private_workspace
        repo = prepare_private_workspace(self.root)
        self.session.private_workspace = repo
        async def observe(method, **params):
            await self.session.observe({'method':method, 'params':dict(params, threadId=self.session.thread, turnId='turn')})
        await observe('turn/started',turn={'id':'turn'})
        file = repo / 'USER.md'
        file.write_text('First edit')
        await observe('item/completed',item={'type':'fileChange','changes':[{'path':str(file)}]})
        file.write_text('Another thread is editing')
        await observe('item/completed',item={'type':'agentMessage','phase':'final_answer','text':'Done'})
        await observe('turn/completed',turn={'id':'turn','status':'completed'})
        self.assertEqual(file.read_text(),'Another thread is editing')
        self.assertEqual(subprocess.check_output(['git','-C',str(repo),'diff','--name-only']).strip(),b'USER.md')

    async def test_explicit_file_read_includes_a_current_snapshot_beside_the_original_request(self):
        file = self.work/'note.txt'
        async def read(method, params):
            self.assertEqual((method, params), ('fs/readFile', {'path':str(file)}))
            return {'dataBase64':base64.b64encode(file.read_bytes()).decode()}
        call=AsyncMock(return_value={'turn':{'id':'turn-1','status':'completed'}})
        original='  Read the workspace file note.txt.  '
        with patch.object(self.session,'_call',read),patch.object(self.session,'call',call):
            for phrase in ('first','second'):
                file.write_text(phrase)
                await self.session.send(original,'source',expected_session='thread-1',workspace_file='note.txt')
                inputs=call.await_args.args[1]['input']
                self.assertEqual(inputs[0],{'type':'text','text':original})
                self.assertEqual(json.loads(inputs[1]['text'].split('\n',1)[1]),
                                 {'path':'note.txt','content':phrase})

    async def test_explicit_file_snapshot_cannot_follow_a_link_outside_the_workspace(self):
        outside=self.root/'outside.txt'; outside.write_text('Outside-file evidence')
        (self.work/'alias.txt').symlink_to(outside)
        with patch.object(self.session,'_call',AsyncMock()) as read:
            evidence=await self.session._workspace_file_context('alias.txt')
        read.assert_not_awaited()
        self.assertIn('workspace file evidence was unavailable',evidence)
        self.assertNotIn('Outside-file evidence',evidence)


    async def test_active_turn_is_steered_without_waiting_for_refresh(self):
        self.session.active='turn-active'
        call=AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})
        with patch.object(self.session,'call',call): await self.session.send('steer','source')
        self.assertEqual(call.await_count,1)
        self.assertEqual(call.await_args.args[0],'turn/steer')
        self.assertEqual(call.await_args.args[1]['expectedTurnId'],'turn-active')

    async def test_setup_can_resolve_session_before_native_skill_refresh(self):
        calls=[]
        async def setup():
            calls.append(('setup',await asyncio.wait_for(self.session.session_identity(),1)))
            return []
        self.session.workspace_setup=setup
        async def call(method,params):
            calls.append((method,params))
            return {'data':[{'errors':[]}]} if method=='skills/list' else {'turn':{'id':'turn-1','status':'inProgress'}}
        with patch.object(self.session,'call',call):
            unavailable=await self.session.prepare_workspace_sources(expected_session='thread-1')
            await self.session.send('original text','source',expected_session='thread-1',workspace_unavailable=unavailable)
        self.assertEqual(calls[0],('setup','thread-1'))
        self.assertEqual(calls[1][0],'skills/list')
        self.assertEqual(calls[2][1]['input'][0],{'type':'text','text':'original text'})
        self.assertIsNone(self.session.workspace_setup)

    async def test_unavailable_sources_do_not_block_original_input(self):
        self.session.workspace_setup=AsyncMock(return_value=['.agents/shared-skills'])
        calls=[]
        async def call(method,params):
            calls.append((method,params))
            return {'data':[{'errors':[]}]} if method=='skills/list' else {'turn':{'id':'turn-1','status':'inProgress'}}
        with patch.object(self.session,'call',call):
            unavailable=await self.session.prepare_workspace_sources()
            await self.session.send('original text','source',workspace_unavailable=unavailable)
        inputs=calls[-1][1]['input']
        self.assertEqual(inputs[0],{'type':'text','text':'original text'})
        self.assertIn('.agents/shared-skills',inputs[1]['text'])
        self.assertIn('could not be confirmed',inputs[1]['text'])
        self.assertIsNotNone(self.session.workspace_setup)

    async def test_active_steering_does_not_wait_for_workspace_setup(self):
        self.session.workspace_setup=AsyncMock(return_value=[])
        self.session.active='turn-active'
        call=AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})
        with patch.object(self.session,'call',call):
            await self.session.prepare_workspace_sources()
            await self.session.send('steer unchanged','source')
        self.session.workspace_setup.assert_not_awaited()
        self.assertEqual(call.await_args.args[0],'turn/steer')
        self.assertEqual(call.await_args.args[1]['input'],[{'type':'text','text':'steer unchanged'}])

    async def test_session_change_during_setup_does_not_deliver_the_request(self):
        async def setup():
            self.session.thread='other-thread'
            return []
        self.session.workspace_setup=setup
        call=AsyncMock()
        with patch.object(self.session,'call',call):
            unavailable=await self.session.prepare_workspace_sources(expected_session='thread-1')
            with self.assertRaises(InputDeferred):
                await self.session.send('original text','source',expected_session='thread-1',workspace_unavailable=unavailable)
        call.assert_not_awaited()

    async def test_chat_and_terminal_input_reset_preservation_inactivity(self):
        self.session.active='turn-active'
        call=AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})
        first=self.session.last_input_activity_ns+1
        with patch.object(self.session,'call',call),patch('maple.live.time.monotonic_ns',return_value=first):
            await self.session.send('steer','source')
        self.assertEqual(self.session.last_input_activity_ns,first)
        marker=self.root/'state'/'last-user-input'
        self.assertEqual(json.loads(marker.read_text())['last_ns'],first)
        class TerminalFixture:
            generation='generation'
            def write_bytes(self,data): return len(data)
        with patch.object(self.session,'terminal',TerminalFixture()),\
                patch('maple.live.time.monotonic_ns',return_value=first+1):
            await self.session.terminal_write('generation',b'input')
        self.assertEqual(self.session.last_input_activity_ns,first+1)
        self.assertEqual(json.loads(marker.read_text())['last_ns'],first+1)

    async def test_last_native_input_survives_worker_restart(self):
        self.session.active='turn-active'
        call=AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})
        with patch.object(self.session,'call',call):
            await self.session.send('recent input','source')
        marker=(self.root/'state'/'last-user-input')
        record=json.loads(marker.read_text())
        self.assertEqual(set(record),{'boot_id','last_ns'})
        self.assertNotIn('recent input',marker.read_text())
        timestamp=record['last_ns']
        restarted=NativeSession(sys.executable,self.work,self.root/'state',self.root/'home',
                                environment={'HOME':str(self.root),'PATH':'/usr/bin:/bin'})
        try:
            restarted.thread='thread-1'
            async def native(method,params):
                if method=='thread/goal/get': return {'goal':None}
                if method=='thread/read': return {'thread':{'id':'thread-1','status':{'type':'idle'}}}
                if method in ('thread/queue/list','thread/backgroundTerminals/list'):
                    return {'data':[],'nextCursor':None}
                if method=='thread/goal/set':
                    return {'goal':{'threadId':'thread-1','objective':params['objective'],'status':'active'}}
                raise AssertionError(method)
            with patch.object(restarted,'ensure_ready'),patch.object(restarted,'ensure_keyboard_idle'),\
                    patch.object(restarted,'_call',native),\
                    patch('maple.live.time.monotonic_ns',return_value=timestamp+60_000_000_000):
                restarted._restore_input_activity()
                with self.assertRaises(ControlRefused):
                    await restarted.preserve_inactive('a'*32,[],expected_session='thread-1')
            now_mono=timestamp+7*60*60*1_000_000_000
            with patch.object(restarted,'ensure_ready'),patch.object(restarted,'ensure_keyboard_idle'),\
                    patch.object(restarted,'_call',native),\
                    patch('maple.live.time.monotonic_ns',return_value=now_mono):
                restarted._restore_input_activity()
                self.assertEqual(await restarted.preserve_inactive('a'*32,[],expected_session='thread-1'),
                                 'Preservation is scheduled.')
            self.assertEqual(restarted.last_input_activity_ns,timestamp)
            self.assertGreater(now_mono-restarted.last_input_activity_ns,6*60*60*1_000_000_000)
        finally:
            await restarted.close()

    async def test_symlinked_input_timestamp_is_not_followed(self):
        target=self.root/'unrelated'; target.write_text('preserve')
        (self.root/'state'/'last-user-input').symlink_to(target)
        with patch('maple.live.time.monotonic_ns',return_value=123):
            self.session._restore_input_activity()
        self.assertEqual(self.session.last_input_activity_ns,123)
        self.session.active='turn-active'
        call=AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})
        with patch.object(self.session,'call',call): await self.session.send('input','source')
        self.assertEqual(call.await_count,1); self.assertEqual(target.read_text(),'preserve')
        self.assertFalse((self.root/'state'/'last-user-input').is_symlink())

    async def test_native_input_inactivity_survives_a_host_reboot(self):
        self.session.active='turn-active'
        with patch.object(self.session,'call',AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})):
            await self.session.send('earlier input','source')
        marker=self.root/'state'/'last-user-input'
        recorded_wall=1_700_000_000_000_000_000
        os.utime(marker,ns=(recorded_wall,recorded_wall))
        self.session.input_boot_id='different-boot'
        uptime=5_000_000_000
        hour=60*60*1_000_000_000
        self.session.active=None; self.session.last_native_activity_ns=uptime
        async def native(method,params):
            if method=='thread/goal/get': return {'goal':None}
            if method=='thread/read': return {'thread':{'id':'thread-1','status':{'type':'idle'}}}
            if method in ('thread/queue/list','thread/backgroundTerminals/list'):
                return {'data':[],'nextCursor':None}
            if method=='thread/goal/set':
                return {'goal':{'threadId':'thread-1','objective':params['objective'],'status':'active'}}
            raise AssertionError(method)
        with patch.object(self.session,'ensure_keyboard_idle'),patch.object(self.session,'_call',native),\
                patch('maple.live.time.monotonic_ns',return_value=uptime),\
                patch('maple.live.time.time_ns',return_value=recorded_wall+30*60*1_000_000_000):
            self.session._restore_input_activity()
            with self.assertRaises(ControlRefused):
                await self.session.preserve_inactive('a'*32,[],expected_session='thread-1')
        self.assertEqual(self.session.last_input_activity_ns,uptime-30*60*1_000_000_000)
        with patch.object(self.session,'ensure_keyboard_idle'),patch.object(self.session,'_call',native),\
                patch('maple.live.time.monotonic_ns',return_value=uptime),\
                patch('maple.live.time.time_ns',return_value=recorded_wall+7*hour):
            self.session._restore_input_activity()
            self.assertEqual(await self.session.preserve_inactive('a'*32,[],expected_session='thread-1'),
                             'Preservation is scheduled.')
        self.assertGreater(uptime-self.session.last_input_activity_ns,6*hour)

    async def test_future_file_timestamp_after_reboot_starts_a_fresh_wait(self):
        self.session.active='turn-active'
        with patch.object(self.session,'call',AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})):
            await self.session.send('earlier input','source')
        marker=self.root/'state'/'last-user-input'
        recorded_wall=1_700_000_000_000_000_000
        os.utime(marker,ns=(recorded_wall,recorded_wall))
        self.session.input_boot_id='different-boot'
        with patch('maple.live.time.monotonic_ns',return_value=123),\
                patch('maple.live.time.time_ns',return_value=recorded_wall-1):
            self.session._restore_input_activity()
        self.assertEqual(self.session.last_input_activity_ns,123)

    async def test_invalid_boot_identity_does_not_recover_old_input(self):
        marker=self.root/'state'/'last-user-input'
        marker.parent.mkdir(parents=True,exist_ok=True)
        marker.write_text('{"boot_id":"invalid","last_ns":10}')
        marker.chmod(0o600)
        with patch('maple.live.time.monotonic_ns',return_value=123), \
             patch('maple.live.time.time_ns',return_value=1_800_000_000_000_000_000):
            self.session._restore_input_activity()
        self.assertEqual(self.session.last_input_activity_ns,123)

    async def test_missing_or_future_timestamp_restarts_the_wait(self):
        with patch('maple.live.time.monotonic_ns',return_value=123):
            self.session._restore_input_activity()
        self.assertEqual(self.session.last_input_activity_ns,123)
        self.session.active='turn-active'; call=AsyncMock(return_value={'turn':{'id':'turn-active','status':'inProgress'}})
        with patch.object(self.session,'call',call): await self.session.send('input','source')
        marker=self.root/'state'/'last-user-input'; timestamp=json.loads(marker.read_text())['last_ns']
        with patch('maple.live.time.monotonic_ns',return_value=timestamp-1):
            self.session._restore_input_activity()
        self.assertEqual(self.session.last_input_activity_ns,timestamp-1)
        with patch.object(self.session,'call',call),patch('maple.live.time.monotonic_ns',return_value=timestamp+1):
            await self.session.send('later input','source')
        self.assertEqual(json.loads(marker.read_text())['last_ns'],timestamp+1)
        self.session.input_boot_id='another-boot'
        with patch('maple.live.time.monotonic_ns',return_value=timestamp+2),\
                patch('maple.live.time.time_ns',return_value=marker.stat().st_mtime_ns-1):
            self.session._restore_input_activity()
        self.assertEqual(self.session.last_input_activity_ns,timestamp+2)

    async def test_failed_input_timestamp_does_not_admit_input(self):
        self.session.active='turn-active'; call=AsyncMock()
        with patch.object(self.session,'call',call),patch('maple.live.os.fsync',side_effect=OSError('fixture')):
            with self.assertRaises(OSError): await self.session.send('do not deliver','source')
        self.assertEqual(call.await_count,0)

    async def test_fifo_input_timestamp_does_not_block_delivery(self):
        os.mkfifo(self.root/'state'/'last-user-input',0o600)
        with patch('maple.live.time.monotonic_ns',return_value=123):
            await asyncio.wait_for(asyncio.to_thread(self.session._restore_input_activity),1)
        self.assertEqual(self.session.last_input_activity_ns,123)

    async def test_session_change_during_timestamp_write_does_not_misroute_input(self):
        self.session.active='turn-active'; call=AsyncMock()
        async def changed(): self.session.thread='thread-2'
        with patch.object(self.session,'call',call),patch.object(self.session,'_record_input_activity',changed):
            with self.assertRaises(InputDeferred):
                await self.session.send('do not deliver','source',expected_session='thread-1')
        self.assertEqual(call.await_count,0)

    async def test_terminal_change_during_timestamp_write_does_not_deliver_keys(self):
        class TerminalFixture:
            generation='generation'
            def __init__(self): self.writes=[]
            def write_bytes(self,data): self.writes.append(data)
        first=TerminalFixture(); replacement=TerminalFixture(); self.session.terminal=first
        async def changed(): self.session.terminal=replacement
        with patch.object(self.session,'_record_input_activity',changed),self.assertRaises(ControlRefused):
            await self.session.terminal_write('generation',b'input')
        self.assertEqual(first.writes,[]); self.assertEqual(replacement.writes,[])
        self.session.terminal=None

    async def test_cancelled_timestamp_write_finishes_before_input_lock_is_released(self):
        started,release=threading.Event(),threading.Event()
        def persist(): started.set(); release.wait(2)
        self.session.active='turn-active'; call=AsyncMock()
        with patch.object(self.session,'call',call),patch.object(self.session,'_persist_input_activity',persist):
            task=asyncio.create_task(self.session.send('do not deliver','source'))
            try:
                self.assertTrue(await asyncio.to_thread(started.wait,1))
                task.cancel()
                await asyncio.sleep(.05)
                self.assertTrue(self.session.input_lock.locked())
                self.assertFalse(task.done())
            finally:
                release.set()
                with self.assertRaises(asyncio.CancelledError): await task
        self.assertEqual(call.await_count,0)

    async def test_native_answer_records_activity_without_answer_text(self):
        token='a'*32
        prompt={'generation':self.session.generation,'thread':'thread-1','claimed':False,
            'method':'item/tool/requestUserInput','params':{'questions':[{'id':'q'}]},'id':'prompt',
            'resolved':asyncio.Event()}
        self.session.pending[token]=prompt
        async def send_json(message):
            self.assertTrue((self.root/'state'/'last-user-input').exists())
            prompt['resolved'].set()
        upstream=type('Upstream',(),{'send_json':AsyncMock(side_effect=send_json)})()
        self.session.upstream=upstream
        try:
            self.assertEqual(await self.session.answer(token,{'answers':{'q':{'answers':['private answer']}}}),
                             'Native question answered.')
            self.assertNotIn('private answer',(self.root/'state'/'last-user-input').read_text())
            self.assertEqual(upstream.send_json.await_count,1)
        finally:
            self.session.upstream=None

    async def test_resolved_question_during_timestamp_write_is_not_answered(self):
        token='a'*32
        self.session.pending[token]={'generation':self.session.generation,'thread':'thread-1','claimed':False,
            'method':'item/tool/requestUserInput','params':{'questions':[{'id':'q'}]},'id':'prompt',
            'resolved':asyncio.Event()}
        upstream=type('Upstream',(),{'send_json':AsyncMock()})()
        self.session.upstream=upstream
        async def resolved(): self.session.pending.pop(token)
        with patch.object(self.session,'_record_input_activity',resolved),self.assertRaises(ControlRefused):
            await self.session.answer(token,{'answers':{'q':{'answers':['yes']}}})
        self.assertEqual(upstream.send_json.await_count,0)
        self.session.upstream=None

    async def test_failed_or_slow_refresh_does_not_drop_input(self):
        for failure in ('error','timeout'):
            with self.subTest(failure=failure):
                self.session.active=None; calls=[]
                async def call(method,params):
                    calls.append((method,params))
                    if method=='skills/list':
                        if failure=='error': raise NativeError('fixture')
                        await asyncio.sleep(1)
                    return {'turn':{'id':'turn-1','status':'inProgress'}}
                with patch('maple.live.SKILL_REFRESH_TIMEOUT',.01),patch.object(self.session,'call',call):
                    await self.session.send('deliver despite refresh failure','source')
                self.assertEqual([method for method,_ in calls],['skills/list','turn/start'])
                self.assertEqual(calls[-1][1]['input'][0]['text'],'deliver despite refresh failure')

    async def test_session_change_during_refresh_defers_input(self):
        calls=[]
        async def call(method,params):
            calls.append(method); self.session.thread='thread-2'; return {'data':[{'errors':[]}]}
        with patch.object(self.session,'call',call),self.assertRaises(InputDeferred):
            await self.session.send('do not misroute','source',expected_session='thread-1')
        self.assertEqual(calls,['skills/list'])

    async def test_incomplete_catalog_is_logged_without_disclosing_its_details(self):
        calls=[]
        async def call(method,params):
            calls.append(method)
            return ({'data':[{'errors':['private fixture detail']}]} if method=='skills/list'
                    else {'turn':{'id':'turn-1','status':'inProgress'}})
        with patch.object(self.session,'call',call),self.assertLogs(level='WARNING') as logs:
            await self.session.send('continue','source')
        self.assertEqual(calls,['skills/list','turn/start'])
        self.assertIn('incomplete catalog',logs.output[0])
        self.assertNotIn('private fixture detail',logs.output[0])

    async def test_turn_starting_during_refresh_receives_steering(self):
        calls=[]
        async def call(method,params):
            calls.append((method,params))
            if method=='skills/list': self.session.active='turn-active'; return {'data':[{'errors':[]}]}
            return {'turn':{'id':'turn-active','status':'inProgress'}}
        with patch.object(self.session,'call',call): await self.session.send('steer','source')
        self.assertEqual([method for method,_ in calls],['skills/list','turn/steer'])
        self.assertEqual(calls[-1][1]['input'][0]['text'],'steer')

    async def test_send_includes_current_optional_module_selection(self):
        request='Can you help me set up an optional plugin?'
        for enabled in ((), ('fixture-plugin',)):
            with self.subTest(enabled=enabled):
                self.session.active=None
                self.session.enabled_optional_modules=enabled
                call=AsyncMock(side_effect=[
                    {'data':[{'errors':[]}]},
                    {'turn':{'id':'turn-1','status':'inProgress'}},
                ])
                with patch.object(self.session,'call',call):
                    await self.session.send(request,'source')
                method,params=call.await_args.args
                self.assertEqual(method,'turn/start')
                text=params['input'][0]['text']
                self.assertIn(f'"enabled_optional_modules": {json.dumps(enabled)}',text)
                self.assertTrue(text.endswith('\n'+request))


class CaptureFailureTest(unittest.IsolatedAsyncioTestCase):
    async def test_output_capture_waits_for_renderer_resize(self):
        started=threading.Event()
        class TerminalFixture:
            generation='generation'
            def read(self,offset,generation,*,wait):
                started.set()
                return {'next':5,'data':base64.b64encode(b'fresh').decode(),'error':None,'eof':True}
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            session=NativeSession(sys.executable,work,root/'state',root/'home',
                                  environment={'HOME':str(root),'PATH':'/usr/bin:/bin'})
            session.terminal=TerminalFixture(); await session.screen_lock.acquire()
            task=asyncio.create_task(session.capture())
            try:
                self.assertTrue(await asyncio.to_thread(started.wait,1))
                await asyncio.sleep(.05)
                self.assertEqual(session.output_tail,b'')
                self.assertNotIn('fresh',session.text())
                session.closed=True; session.screen.resize(lines=24,columns=80); session.screen_lock.release()
                await asyncio.wait_for(task,1)
                self.assertEqual(session.output_tail,b'fresh')
                self.assertIn('fresh',session.text())
            finally:
                if session.screen_lock.locked(): session.screen_lock.release()
                if not task.done(): task.cancel(); await asyncio.gather(task,return_exceptions=True)
                session.terminal=None; await session.close()

    async def test_governance_format_retry_uses_fixed_schema_on_the_same_idle_thread(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            session=NativeSession(sys.executable,work,root/'state',root/'home',
                                  environment={'HOME':str(root),'PATH':'/usr/bin:/bin'})
            session.thread='thread-1'
            call=AsyncMock(return_value={'turn':{'id':'turn-2','status':'inProgress'}})
            try:
                with patch.object(session,'ensure_ready'),patch.object(session,'call',call):
                    await session.governance_format_retry('retry-1')
                    method,params=call.await_args.args
                    self.assertEqual(method,'turn/start'); self.assertEqual(params['threadId'],'thread-1')
                    self.assertEqual(params['input'][0]['text'],RETRY_PROMPT)
                    self.assertEqual(params['outputSchema'],decision_schema())
                    with self.assertRaises(NativeError): await session.governance_format_retry('retry-2')
                    self.assertEqual(call.await_count,1)
                    session.active=None; session.serial_control=True
                    with self.assertRaises(NativeError): await session.governance_format_retry('retry-3')
            finally: await session.close()

    async def test_tool_frame_is_retained_exactly_when_tui_disconnects(self):
        class ClosedClient:
            async def send_str(self, raw): raise ConnectionResetError('closed transport')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            session=NativeSession(sys.executable,work,root/'state',root/'home',
                                  environment={'HOME':str(root),'PATH':'/usr/bin:/bin'})
            session.thread='thread-1'
            event={'method':'item/started','params':{'threadId':'thread-1','turnId':'turn-1',
                'item':{'id':'tool-1','type':'commandExecution','command':'printf Ω'}}}
            wire=json.dumps(event,ensure_ascii=True,indent=2)+'\n'
            try:
                with self.assertRaises(ConnectionResetError): await session.forward_native(ClosedClient(),event,wire)
                method,params=await session.events.get(); projected=_project(method,params)
                self.assertTrue(is_tool_observation(projected))
                self.assertEqual(base64.b64decode(projected['native_wire_base64']),wire.encode())
            finally: await session.close()

    async def test_native_user_frame_is_retained_exactly_when_tui_disconnects(self):
        class ClosedClient:
            async def send_str(self,raw): raise ConnectionResetError('closed transport')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); work=root/'work'; work.mkdir()
            session=NativeSession(sys.executable,work,root/'state',root/'home',
                                  environment={'HOME':str(root),'PATH':'/usr/bin:/bin'})
            session.thread='thread-1'
            event={'method':'item/completed','params':{'threadId':'thread-1','turnId':'turn-1',
                'item':{'id':'input-1','type':'userMessage','clientId':'cli-1',
                        'content':[{'type':'text','text':'typed input'}]}}}
            wire=json.dumps(event,indent=2)+'\n'
            try:
                with self.assertRaises(ConnectionResetError): await session.forward_native(ClosedClient(),event,wire)
                method,params=await session.events.get(); projected=_project(method,params)
                self.assertTrue(is_native_user_observation(projected))
                self.assertEqual(base64.b64decode(projected['native_wire_base64']),wire.encode())
            finally: await session.close()

    async def test_native_frame_is_observed_when_tui_disconnects_during_forward(self):
        class ClosedClient:
            async def send_str(self, raw): raise ConnectionResetError('closed transport')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); work = root/'work'; work.mkdir()
            session = NativeSession(sys.executable, work, root/'state', root/'home',
                                    environment={'HOME':str(root), 'PATH':'/usr/bin:/bin'})
            session.thread = 'thread-1'
            event = {'method':'item/completed', 'params':{'threadId':'thread-1','turnId':'turn-1',
                'item':{'type':'agentMessage','phase':'final_answer','text':'exact Ω'}}}
            try:
                with self.assertRaises(ConnectionResetError):
                    await session.forward_native(ClosedClient(), event, 'fixture frame')
                self.assertEqual(await session.events.get(), ('item/completed', event['params']))
                session.closed = True
                self.assertFalse(await session.forward_native(ClosedClient(), event, 'fixture frame'))
                self.assertEqual(await session.events.get(), ('item/completed', event['params']))
            finally:
                await session.close()

    async def test_expired_terminal_cursor_invalidates_readiness(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            work = root / "work"
            work.mkdir()
            session = NativeSession(sys.executable, work, root / "state", root / "home",
                                    environment={"HOME": str(root), "PATH": "/usr/bin:/bin"})
            session.terminal = Terminal([sys.executable, "-c",
                "import sys,time; sys.stdout.write('x'*4096); sys.stdout.flush(); time.sleep(10)"],
                work, root / "terminal", history_limit=64, inherit_environment=False,
                environment={"PATH": "/usr/bin:/bin"})
            try:
                async with asyncio.timeout(5):
                    while session.terminal.status()["start"] == 0:
                        await asyncio.sleep(.01)
                session.ready.set()
                await session.capture()
                self.assertFalse(session.ready.is_set())
                self.assertTrue(session.failed.is_set())
                self.assertIn("output is unavailable", session.failure)
                with self.assertRaisesRegex(NativeError, "output is unavailable"):
                    await session.wait_screen(lambda _: True)
            finally:
                await session.close()


if __name__ == "__main__":
    unittest.main()
