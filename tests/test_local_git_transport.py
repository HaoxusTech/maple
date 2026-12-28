"""Exercise the worker transport with real Git and authenticated Unix peers."""

import asyncio
import base64
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import uuid

from maple.audit_latch import AuditLatch
from maple.local_git_isolation import require_git_quarantine
from maple.local_git_transport import (LocalGitOutcomeUncertain, LocalGitProposalClient, LocalGitProposalRelay,
                                       LocalGitReadUnavailable, _FRAME_LIMIT, _read)
from maple.model_relay import _encode, _parse, _write
from maple.workspace_worktrees import prepare
from test_local_git_review import Audit, git
from test_mediation import CheckBox, Loader


class Session:
    principal = 'writer@example.org'

    def __init__(self):
        self.current = str(uuid.uuid4())

    async def __call__(self):
        return self.current


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class LocalGitTransportTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source, self.repo = root / 'worker', root / 'trusted.git'
        self.source.mkdir()
        git('init', '--quiet', cwd=self.source)
        git('config', 'user.name', 'Fixture', cwd=self.source)
        git('config', 'user.email', 'fixture@example.org', cwd=self.source)
        (self.source / 'rules.md').write_text('before\n')
        git('add', 'rules.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'base', cwd=self.source)
        self.base = git('rev-parse', 'HEAD', cwd=self.source)
        git('init', '--bare', '--quiet', self.repo)
        self.repo.chmod(0o750)
        git('--git-dir', self.repo, 'fetch', '--quiet', self.source, self.base + ':refs/heads/main')
        self.ref = 'refs/heads/proposals/fixture'
        git('checkout', '--quiet', '-b', 'proposals/fixture', cwd=self.source)
        (self.source / 'rules.md').write_text('after\n')
        git('add', 'rules.md', cwd=self.source)
        git('commit', '--quiet', '-m', 'proposal', cwd=self.source)
        self.head = git('rev-parse', 'HEAD', cwd=self.source)
        self.bundle = root / 'proposal.bundle'
        git('bundle', 'create', self.bundle, self.ref, '^' + self.base, cwd=self.source)
        self.policy = root / 'policy.json'
        self.grants = {'repositories': {'maple-governance': {
            'humans': {'writer@example.org': ['read', 'write']}, 'worker': ['read', 'write']}}}
        self.write_policy()
        if os.environ.get('MAPLE_TEST_GIT_QUARANTINE'):
            self.state = Path(os.environ['MAPLE_TEST_GIT_QUARANTINE'])
        else:
            self.state = root / 'state'
            self.state.mkdir(mode=0o700)
            self.enterContext(patch('maple.local_git_transport.require_git_quarantine'))
        self.sink = Audit()
        self.audit = AuditLatch(self.sink)
        self.checkbox = CheckBox()
        self.checkbox.audit = self.audit
        self.session = Session()
        self.path = root / 'git.sock'
        self.relay = self.make_relay()
        self.server = await self.relay.listen(self.path)
        self.client = LocalGitProposalClient(self.path, peer_uid=os.getuid())

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()

    def write_policy(self):
        self.policy.write_text(json.dumps(self.grants))
        self.policy.chmod(0o600)

    def make_relay(self, *, peer_uid=None, repositories=None):
        return LocalGitProposalRelay(self.audit, Loader(self.audit), self.checkbox,
            principal=self.session.principal, session_resolver=self.session,
            peer_uid=os.getuid() if peer_uid is None else peer_uid,
            repositories=repositories or {'maple-governance': self.repo}, policy_path=self.policy, state_directory=self.state)

    def ref_exists(self):
        return subprocess.run(['/usr/bin/git', '--git-dir', str(self.repo), 'show-ref', '--verify', '--quiet',
                               self.ref], check=False).returncode == 0

    async def propose(self):
        return await self.client.propose(repository='maple-governance', base=self.base,
                                         proposal_ref=self.ref, bundle=self.bundle.read_bytes())

    async def enable_workspace(self):
        self.server.close(); await self.server.wait_closed(); self.path.unlink()
        self.grants['repositories']['maple-workspace']={
            'kind':'workspace','humans':{'writer@example.org':['read','write']},
            'worker':['read','write','publish']}
        self.write_policy()
        self.relay=self.make_relay(repositories={'maple-workspace':self.repo})
        self.server=await self.relay.listen(self.path)

    async def test_fetch_returns_the_reviewed_main_as_a_usable_bundle(self):
        result = await self.client.fetch(repository='maple-governance')
        snapshot = result['snapshot']
        self.assertEqual(snapshot['repository'], 'maple-governance')
        self.assertEqual(snapshot['revision'], self.base)
        bundle = self.path.parent / 'main.bundle'
        bundle.write_bytes(snapshot['bundle'])
        self.assertEqual(git('bundle', 'list-heads', bundle), self.base + ' refs/heads/main')
        checkout = self.path.parent / 'checkout'
        git('init', '--quiet', checkout)
        git('fetch', '--quiet', bundle, 'refs/heads/main', cwd=checkout)
        git('checkout', '--quiet', '-b', 'main', 'FETCH_HEAD', cwd=checkout)
        self.assertEqual((checkout / 'rules.md').read_text(), 'before\n')
        request = json.loads(self.checkbox.material[0].bound.request)
        self.assertEqual(request, {'operation': 'local_git_fetch', 'repository': 'maple-governance',
                                   'revision': self.base})
        self.assertEqual(self.checkbox.material[0].native_session_id, self.session.current)
        events = [kind for kind, _ in self.sink.rows]
        self.assertIn('checkbox_decision', events)
        self.assertIn('effect_result', events)
        self.assertIn('local_git_relay_result', events)

    async def test_fetch_honors_both_local_iam_and_checkbox(self):
        self.checkbox.raw = b'{"decision":false,"explaination":"Fixture denied","mutating":false}'
        self.assertEqual(await self.client.fetch(repository='maple-governance'),
                         {'type': 'denied', 'reason': 'Fixture denied', 'retryable': False})
        self.grants['repositories']['maple-governance']['worker'] = ['write']
        self.write_policy()
        self.assertEqual((await self.client.fetch(repository='maple-governance'))['type'], 'denied')
        self.assertEqual(len(self.checkbox.material), 1)
        self.grants['repositories']['maple-governance']['worker'] = ['read']
        self.grants['repositories']['maple-governance']['humans']['writer@example.org'] = ['write']
        self.write_policy()
        self.assertEqual((await self.client.fetch(repository='maple-governance'))['type'], 'denied')
        self.assertEqual(len(self.checkbox.material), 1)

    async def test_fetch_refuses_a_changed_session_or_main_after_review(self):
        review = self.checkbox.review

        async def change_session(material):
            result = await review(material)
            self.session.current = str(uuid.uuid4())
            return result
        self.checkbox.review = change_session
        with self.assertRaises(LocalGitReadUnavailable):
            await self.client.fetch(repository='maple-governance')
        self.assertIn('effect_not_applied', [kind for kind, _ in self.sink.rows])
        self.checkbox.review = review

        async def change_main(material):
            result = await review(material)
            git('--git-dir', self.repo, 'fetch', '--quiet', self.source, self.head + ':refs/heads/new')
            git('--git-dir', self.repo, 'update-ref', 'refs/heads/main', self.head, self.base)
            return result
        self.checkbox.review = change_main
        with self.assertRaises(LocalGitReadUnavailable):
            await self.client.fetch(repository='maple-governance')
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.head)
        self.assertFalse(any(kind == 'effect_result' for kind, _ in self.sink.rows))

    async def test_fetch_client_rejects_a_mismatched_digest(self):
        async def bad_response(_request):
            return {'type': 'result', 'request_id': 'fixture', 'snapshot': {
                'repository': 'maple-governance', 'revision': self.base, 'sha256': '0' * 64,
                'bundle_base64': base64.b64encode(b'changed').decode()}}
        self.client._exchange = bad_response
        with self.assertRaises(LocalGitReadUnavailable):
            await self.client.fetch(repository='maple-governance')

    async def test_fetch_does_not_disclose_a_bundle_over_the_limit(self):
        (self.source / 'large.dat').write_bytes(os.urandom(600 * 1024))
        git('add', 'large.dat', cwd=self.source)
        git('commit', '--quiet', '-m', 'large fixture', cwd=self.source)
        revision = git('rev-parse', 'HEAD', cwd=self.source)
        git('--git-dir', self.repo, 'fetch', '--quiet', self.source, revision + ':refs/heads/new')
        git('--git-dir', self.repo, 'update-ref', 'refs/heads/main', revision, self.base)
        with self.assertRaises(LocalGitReadUnavailable):
            await self.client.fetch(repository='maple-governance')
        self.assertIn('effect_not_applied', [kind for kind, _ in self.sink.rows])
        self.assertFalse(any(kind == 'effect_result' for kind, _ in self.sink.rows))

    async def test_retired_review_prompt_is_not_exposed(self):
        response = await self.client._exchange({'operation': 'review_prompt', 'repository': 'maple-governance',
            'proposal_ref': self.ref, 'base': self.base, 'candidate': self.head})
        self.assertEqual(response['type'], 'error')
        self.assertFalse(self.checkbox.material)
        self.assertFalse(hasattr(self.client, 'review_prompt'))

    async def test_socket_uses_the_host_selected_principal_and_session(self):
        result = await self.propose()
        self.assertEqual(result['proposal'], {'repository': 'maple-governance', 'base': self.base,
                                              'candidate': self.head, 'proposal_ref': self.ref})
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', 'refs/heads/main'), self.base)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', self.ref), self.head)
        material = self.checkbox.material[0]
        self.assertEqual(material.bound.principal, self.session.principal)
        self.assertEqual(material.native_session_id, self.session.current)
        self.assertIn('local_git_relay_result', [kind for kind, _ in self.sink.rows])

    async def test_checkbox_or_local_iam_denial_never_creates_a_proposal(self):
        self.checkbox.raw = b'{"decision":false,"explaination":"Fixture denied","mutating":true}'
        self.assertEqual(await self.propose(), {'type': 'denied', 'reason': 'Fixture denied', 'retryable': False})
        self.assertFalse(self.ref_exists())
        self.grants['repositories']['maple-governance']['worker'] = ['read']
        self.write_policy()
        denied = await self.propose()
        self.assertEqual(denied['type'], 'denied')
        self.assertFalse(denied['retryable'])
        self.assertFalse(self.ref_exists())
        self.assertEqual(len(self.checkbox.material), 1)

    async def test_worker_cannot_supply_a_different_identity_or_session(self):
        reader, writer = await asyncio.open_unix_connection(self.path)
        request = {'repository': 'maple-governance', 'base': self.base, 'proposal_ref': self.ref,
                   'bundle_base64': base64.b64encode(self.bundle.read_bytes()).decode(),
                   'principal': 'other@example.org', 'native_session_id': str(uuid.uuid4())}
        await _write(writer, _encode(request))
        response = _parse(await _read(reader, bytearray()))
        writer.close()
        await writer.wait_closed()
        self.assertEqual(response['type'], 'error')
        self.assertFalse(self.ref_exists())
        self.assertEqual(self.checkbox.material, [])

    async def test_session_change_during_review_does_not_create_a_ref(self):
        review = self.checkbox.review

        async def change_session(material):
            result = await review(material)
            self.session.current = str(uuid.uuid4())
            return result
        self.checkbox.review = change_session
        with self.assertRaises(LocalGitOutcomeUncertain):
            await self.propose()
        self.assertFalse(self.ref_exists())
        self.assertIn('effect_not_applied', [kind for kind, _ in self.sink.rows])

    async def test_wrong_unix_peer_is_refused(self):
        path = self.path.parent / 'other.sock'
        server = await self.make_relay(peer_uid=os.getuid() + 1).listen(path)
        try:
            client = LocalGitProposalClient(path, peer_uid=os.getuid())
            with self.assertRaises(LocalGitOutcomeUncertain):
                await client.propose(repository='maple-governance', base=self.base,
                                     proposal_ref=self.ref, bundle=self.bundle.read_bytes())
        finally:
            server.close()
            await server.wait_closed()
        self.assertFalse(self.ref_exists())
        self.assertIn('local_git_relay_peer_refused', [kind for kind, _ in self.sink.rows])

    async def test_socket_does_not_start_without_a_bounded_quarantine(self):
        relay = self.make_relay()
        relay.state_directory = self.path.parent
        with patch('maple.local_git_transport.require_git_quarantine', require_git_quarantine):
            with self.assertRaisesRegex(ValueError, 'bounded Git quarantine'):
                await relay.listen(self.path.parent / 'unisolated.sock')

    async def test_changed_quarantine_is_refused_before_accepting_a_request(self):
        self.relay.state_directory = self.path.parent
        with patch('maple.local_git_transport.require_git_quarantine', require_git_quarantine):
            with self.assertRaises(LocalGitOutcomeUncertain):
                await self.propose()
        self.assertFalse(self.ref_exists())
        self.assertEqual(self.checkbox.material, [])

    async def test_partial_request_is_recorded_without_creating_a_proposal(self):
        _, writer = await asyncio.open_unix_connection(self.path)
        raw = b'\x00\x00\x00\x20partial'
        writer.write(raw)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        async with asyncio.timeout(3):
            while not any(kind == 'local_git_relay_failure' for kind, _ in self.sink.rows):
                await asyncio.sleep(.01)
        event = next(value for kind, value in self.sink.rows if kind == 'local_git_relay_failure')
        self.assertEqual(base64.b64decode(event['raw_base64']), raw)
        self.assertFalse(self.ref_exists())
        self.assertEqual(self.checkbox.material, [])

    async def test_oversized_frame_is_refused_before_reading_its_body(self):
        reader, writer = await asyncio.open_unix_connection(self.path)
        writer.write(struct.pack('!I', _FRAME_LIMIT + 1))
        await writer.drain()
        response = _parse(await _read(reader, bytearray()))
        writer.close()
        await writer.wait_closed()
        self.assertEqual(response['type'], 'error')
        self.assertFalse(self.ref_exists())
        self.assertEqual(self.checkbox.material, [])

    async def test_disconnect_during_review_does_not_repeat_the_effect(self):
        reached, release = asyncio.Event(), asyncio.Event()
        review = self.checkbox.review

        async def wait_for_disconnect(material):
            reached.set()
            await release.wait()
            return await review(material)
        self.checkbox.review = wait_for_disconnect
        _, writer = await asyncio.open_unix_connection(self.path)
        await _write(writer, _encode({'repository': 'maple-governance', 'base': self.base,
            'proposal_ref': self.ref, 'bundle_base64': base64.b64encode(self.bundle.read_bytes()).decode()}))
        await asyncio.wait_for(reached.wait(), 3)
        writer.close()
        await writer.wait_closed()
        release.set()
        async with asyncio.timeout(5):
            while not any(kind == 'local_git_relay_result' for kind, _ in self.sink.rows):
                await asyncio.sleep(.01)
        self.assertEqual(git('--git-dir', self.repo, 'rev-parse', self.ref), self.head)
        self.assertEqual(len(self.checkbox.material), 1)
        self.assertEqual(sum(kind == 'effect_result' for kind, _ in self.sink.rows), 1)

    async def run_cli(self, *arguments, repository='maple-governance'):
        script = Path(__file__).resolve().parents[1] / 'scripts' / 'local_git_propose.py'
        if not script.is_file():
            script = Path('/opt/maple/scripts/local_git_propose.py')
        env = {**os.environ, 'PYTHONPATH': str(script.parent.parent),
               'MAPLE_LOCAL_GIT_SOCKET': str(self.path), 'MAPLE_INKBOX_UID': str(os.getuid())}
        arguments = arguments or ('--base', self.base, '--ref', self.ref, '--bundle', str(self.bundle))
        process = await asyncio.create_subprocess_exec(sys.executable, str(script), '--repository',
            repository, *arguments,
            env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        output, error = await asyncio.wait_for(process.communicate(), 30)
        return process.returncode, output, error

    async def test_cli_submits_a_real_git_bundle(self):
        code, output, error = await self.run_cli()
        self.assertEqual((code, error), (0, b''))
        self.assertEqual(json.loads(output)['proposal']['candidate'], self.head)
        self.assertTrue(self.ref_exists())

    async def test_cli_publishes_only_a_workspace_with_an_explicit_grant(self):
        code, _, _ = await self.run_cli('--publish','--base',self.base,'--ref',self.ref,'--bundle',str(self.bundle))
        self.assertEqual(code,3)
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.base)
        await self.enable_workspace()
        git('branch','main',self.base,cwd=self.source)
        code, output, error=await self.run_cli('--publish','--base',self.base,'--ref',self.ref,
            '--bundle',str(self.bundle),'--retain-worktree',str(self.source),repository='maple-workspace')
        self.assertEqual((code,error),(0,b''))
        self.assertEqual(json.loads(output)['publication']['candidate'],self.head)
        self.assertEqual(json.loads(output)['retention'],{'status':'retained','revision':self.head})
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.head)
        self.assertEqual(git('rev-parse','refs/maple/workspace-main',cwd=self.source),self.head)
        self.assertEqual(git('symbolic-ref','--short','HEAD',cwd=self.source),'proposals/fixture')

    async def test_cli_reports_a_confirmed_publication_with_unconfirmed_retention(self):
        await self.enable_workspace()
        other=self.path.parent/'other-worktree'; other.mkdir()
        git('init','--quiet','-b','main',cwd=other)
        git('config','user.name','Fixture',cwd=other)
        git('config','user.email','fixture@example.org',cwd=other)
        (other/'different.md').write_text('different\n')
        git('add','different.md',cwd=other); git('commit','--quiet','-m','different',cwd=other)
        code,output,error=await self.run_cli('--publish','--base',self.base,'--ref',self.ref,
            '--bundle',str(self.bundle),'--retain-worktree',str(other),repository='maple-workspace')
        self.assertEqual(code,4)
        self.assertIn(b'Publication succeeded',error)
        self.assertEqual(json.loads(output)['retention'],{'status':'pending','revision':self.head})
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.head)

    async def test_cli_retains_a_publication_created_in_a_separate_checkout(self):
        await self.enable_workspace()
        worktree=self.path.parent/'session-worktree'
        git('init','--quiet',worktree)
        git('fetch','--quiet',self.source,self.base,cwd=worktree)
        git('checkout','--quiet','-b','main','FETCH_HEAD',cwd=worktree)
        (worktree/'rules.md').write_text('unfinished local work\n')
        (worktree/'untracked.txt').write_text('keep this\n')
        self.assertNotEqual(subprocess.run(['/usr/bin/git','-C',str(worktree),'cat-file','-e',self.head],
                                          stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode,0)
        code,output,error=await self.run_cli('--publish','--base',self.base,'--ref',self.ref,
            '--bundle',str(self.bundle),'--retain-worktree',str(worktree),repository='maple-workspace')
        self.assertEqual((code,error),(0,b''))
        self.assertEqual(json.loads(output)['retention'],{'status':'retained','revision':self.head})
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.head)
        self.assertEqual(git('rev-parse','refs/maple/workspace-main',cwd=worktree),self.head)
        self.assertEqual(git('rev-parse','HEAD',cwd=worktree),self.base)
        self.assertEqual((worktree/'rules.md').read_text(),'unfinished local work\n')
        self.assertEqual((worktree/'untracked.txt').read_text(),'keep this\n')

    async def test_cli_checks_the_retention_worktree_before_publishing(self):
        await self.enable_workspace()
        code,_,_=await self.run_cli('--publish','--base',self.base,'--ref',self.ref,
            '--bundle',str(self.bundle),'--retain-worktree',str(self.path.parent/'missing'),
            repository='maple-workspace')
        self.assertEqual(code,2)
        self.assertEqual(self.checkbox.material,[])
        self.assertEqual(git('--git-dir',self.repo,'rev-parse','refs/heads/main'),self.base)

    async def test_confirmed_publication_is_available_to_a_later_session(self):
        await self.enable_workspace()
        root=self.path.parent/'shared-workspace'; root.mkdir(mode=0o700)
        deployment=root/'deployment.git'
        git('clone','--bare','--quiet',self.source,deployment)
        git('--git-dir',deployment,'update-ref','refs/heads/main',self.base)
        first=prepare(root,'a'*32)
        code,output,error=await self.run_cli('--publish','--base',self.base,'--ref',self.ref,
            '--bundle',str(self.bundle),'--retain-worktree',first['session_worktree'],repository='maple-workspace')
        self.assertEqual((code,error),(0,b''))
        self.assertEqual(json.loads(output)['retention']['status'],'retained')
        later=prepare(root,'b'*32)
        self.assertEqual(later['session_revision'],self.head)
        self.assertEqual(git('rev-parse','HEAD',cwd=first['session_worktree']),self.base)

    async def test_cli_fetches_a_bundle_without_overwriting_existing_files(self):
        output_path = self.path.parent / 'fetched.bundle'
        code, output, error = await self.run_cli('--fetch', '--output', str(output_path))
        self.assertEqual((code, error), (0, b''))
        self.assertEqual(json.loads(output)['snapshot']['revision'], self.base)
        self.assertEqual(git('bundle', 'list-heads', output_path), self.base + ' refs/heads/main')
        output_path.write_bytes(b'keep existing content')
        code, _, error = await self.run_cli('--fetch', '--output', str(output_path))
        self.assertEqual(code, 2)
        self.assertTrue(error)
        self.assertEqual(output_path.read_bytes(), b'keep existing content')

    async def test_cli_initializes_a_pinned_submodule_from_local_git(self):
        parent=self.path.parent/'submodule-parent'; parent.mkdir()
        git('init','--quiet','-b','main',cwd=parent)
        git('config','user.name','Fixture',cwd=parent);git('config','user.email','fixture@example.org',cwd=parent)
        path='governance-requirements'
        git('-c','protocol.file.allow=always','submodule','add','--quiet',self.source,path,cwd=parent)
        git('checkout','--quiet','--detach',self.base,cwd=parent/path)
        git('config','--file','.gitmodules',f'submodule.{path}.url','maple://maple-governance',cwd=parent)
        git('add','.gitmodules',path,cwd=parent);git('commit','--quiet','-m','pinned submodule',cwd=parent)
        checkout=self.path.parent/'submodule-checkout'
        git('clone','--quiet',parent,checkout)
        script=Path(__file__).resolve().parents[1]/'scripts'/'submodule_init.py'
        env={**os.environ,'PYTHONPATH':str(script.parent.parent),'MAPLE_LOCAL_GIT_SOCKET':str(self.path),
             'MAPLE_INKBOX_UID':str(os.getuid())}
        async def run(directory):
            process=await asyncio.create_subprocess_exec(sys.executable,str(script),'rules',path,
                '--local-repository','maple-governance',cwd=directory,env=env,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(),30)
            return process.returncode,output,error
        code,output,error=await run(checkout)
        self.assertEqual((code,error),(0,b''))
        self.assertIn(self.base.encode(),output)
        self.assertEqual(git('rev-parse','HEAD',cwd=checkout/path),self.base)
        self.assertEqual((checkout/path/'rules.md').read_text(),'before\n')
        self.assertEqual(git('status','--porcelain',cwd=checkout),'')
        self.assertEqual(json.loads(self.checkbox.material[-1].bound.request)['operation'],'local_git_fetch')
        (checkout/path/'rules.md').write_text('private local work\n')
        code,_,error=await run(checkout)
        self.assertEqual(code,2);self.assertIn(b'not empty',error)
        self.assertEqual((checkout/path/'rules.md').read_text(),'private local work\n')
        denied=self.path.parent/'submodule-denied';git('clone','--quiet',parent,denied)
        self.checkbox.raw=b'{"decision":false,"explaination":"fixture denied","mutating":false}'
        code,_,error=await run(denied)
        self.assertEqual(code,2);self.assertIn(b'not approved',error)
        self.assertFalse((denied/'.git'/'modules'/path).exists())
        self.checkbox.raw=b'{"decision":true,"explaination":"allowed","mutating":false}'
        git('checkout','--quiet','--detach',self.head,cwd=parent/path)
        git('add',path,cwd=parent);git('commit','--quiet','-m','unavailable pin',cwd=parent)
        unavailable=self.path.parent/'submodule-unavailable';git('clone','--quiet',parent,unavailable)
        code,_,error=await run(unavailable)
        self.assertEqual(code,2);self.assertIn(b'does not contain the pinned',error)
        self.assertFalse((unavailable/'.git'/'modules'/path).exists())

    async def test_first_use_initializes_pins_and_preserves_existing_work(self):
        from maple.live import NativeSession
        from maple.native_session_binding import NativeSessionBinding
        from maple.worker_transport import WorkerClient, WorkerServer
        from scripts.run_sandbox_service import ensure_local_submodules

        git('checkout','--quiet','-b','fixture-source',self.base,cwd=self.source)
        skill=self.source/'skills'/'fixture-automatic'/'SKILL.md';skill.parent.mkdir(parents=True)
        skill.write_text('---\nname: fixture-automatic\ndescription: Synthetic skill fixture.\n---\n\nFixture.\n')
        git('add','skills',cwd=self.source);git('commit','--quiet','-m','fixture skill',cwd=self.source)
        self.base=git('rev-parse','HEAD',cwd=self.source)
        git('--git-dir',self.repo,'fetch','--quiet',self.source,self.base+':refs/heads/main')
        parent=self.path.parent/'automatic-parent'; parent.mkdir()
        git('init','--quiet','-b','main',cwd=parent)
        git('config','user.name','Fixture',cwd=parent);git('config','user.email','fixture@example.org',cwd=parent)
        paths=('governance-requirements','.agents/shared-skills')
        for path in paths:
            git('-c','protocol.file.allow=always','submodule','add','--quiet',self.source,path,cwd=parent)
            git('checkout','--quiet','--detach',self.base,cwd=parent/path)
            git('config','--file','.gitmodules',f'submodule.{path}.url','maple://maple-governance',cwd=parent)
        links=parent/'.agents'/'skills';links.mkdir();(links/'shared-skills').symlink_to('../shared-skills',target_is_directory=True)
        git('add','.gitmodules',*paths,'.agents/skills',cwd=parent)
        git('commit','--quiet','-m','pinned sources',cwd=parent)
        workspace=self.path.parent/'automatic-workspace';workspace.mkdir()
        git('init','--bare','--quiet','-b','main',workspace/'deployment.git')
        git('push','--quiet',workspace/'deployment.git','main',cwd=parent)
        checkout=Path(prepare(workspace,'a'*32)['session_worktree'])
        mapping={path:'maple-governance' for path in paths}
        async def setup():
            return await ensure_local_submodules(checkout,mapping,str(self.path),os.getuid())
        native=NativeSession(sys.executable,checkout,self.path.parent/'native-state',self.path.parent/'native-home',
                             environment={'HOME':str(self.path.parent),'PATH':'/usr/bin:/bin'},workspace_setup=setup)
        native.thread=self.session.current
        worker_path=self.path.parent/'worker.sock'; worker_server=await WorkerServer(native).listen(worker_path)
        worker=WorkerClient(worker_path,self.audit,peer_uid=os.getuid())
        class SavedSessions:
            async def lookup(inner,**_kwargs): return self.session.current
        self.relay.session_resolver=NativeSessionBinding(SavedSessions(),worker,principal=self.session.principal,
                                                         team_id='T1',user_id='U1')
        calls=[]
        async def native_call(method,params):
            calls.append((method,params))
            if method=='skills/list':
                self.assertEqual((checkout/'.agents/skills/shared-skills/rules.md').read_text(),'before\n')
                return {'data':[{'errors':[]}]}
            return {'turn':{'id':'turn-1','status':'inProgress'}}
        try:
            with patch.object(native,'ensure_ready'),patch.object(native,'call',native_call):
                await asyncio.wait_for(worker.send('original request','request',expected_session=native.thread),15)
        finally:
            self.relay.session_resolver=self.session
            worker_server.close();await worker_server.wait_closed()
            await native.close()
        self.assertEqual(calls[0][0],'skills/list')
        message, *context = calls[1][1]['input']
        self.assertEqual(message, {'type':'text','text':'original request'})
        if Path('/opt/maple-source/.git').is_dir():
            self.assertEqual(len(context), 1)
            self.assertIn('/opt/maple-source', context[0]['text'])
            self.assertIn('read-only', context[0]['text'])
        elif Path('/opt/maple/maple').is_dir():
            self.assertEqual(len(context), 1)
            self.assertIn('/opt/maple', context[0]['text'])
        else:
            self.assertFalse(context)
        self.assertEqual((checkout/'.agents/skills/shared-skills/rules.md').read_text(),'before\n')
        self.assertEqual(git('rev-parse','HEAD',cwd=checkout/paths[0]),self.base)
        self.assertEqual(len(self.checkbox.material),2)
        binary=os.environ.get('MAPLE_TEST_CODEX')
        if binary:
            from scripts.qualify_codex import response
            home=self.path.parent/'real-native-home';home.mkdir(mode=0o700)
            codex_home=home/'codex';codex_home.mkdir(mode=0o700)
            temporary=home/'tmp';temporary.mkdir(mode=0o700)
            process=subprocess.Popen([binary,'app-server','--listen','stdio://'],cwd=checkout,
                env={'HOME':str(home),'CODEX_HOME':str(codex_home),'TMPDIR':str(temporary),
                     'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
            try:
                pending=bytearray()
                response(process,1,'initialize',{'clientInfo':{'name':'maple-automatic-test',
                         'title':'Maple automatic test','version':'1'}},pending)
                process.stdin.write(b'{"method":"initialized","params":{}}\n');process.stdin.flush()
                result=response(process,2,'skills/list',{'cwds':[str(checkout)],'forceReload':True},pending)
                found=[item for item in result['data'][0]['skills'] if item['name']=='fixture-automatic']
                self.assertEqual(len(found),1)
                self.assertEqual(Path(found[0]['path']).resolve(),(checkout/paths[1]/'skills/fixture-automatic/SKILL.md').resolve())
            finally:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                process.wait(timeout=10);process.stdin.close();process.stdout.close()
        (checkout/paths[1]/'rules.md').write_text('preserve my draft\n')
        self.assertEqual(await ensure_local_submodules(checkout,mapping,str(self.path),os.getuid()),[])
        self.assertEqual((checkout/paths[1]/'rules.md').read_text(),'preserve my draft\n')
        self.assertEqual(len(self.checkbox.material),2)
        git('add','rules.md',cwd=checkout/paths[1])
        git('-c','user.name=Fixture','-c','user.email=fixture@example.org','commit','--quiet','-m','draft',
            cwd=checkout/paths[1])
        draft=git('rev-parse','HEAD',cwd=checkout/paths[1])
        self.assertEqual(await ensure_local_submodules(checkout,mapping,str(self.path),os.getuid()),[paths[1]])
        self.assertEqual(git('rev-parse','HEAD',cwd=checkout/paths[1]),draft)
        self.assertEqual((checkout/paths[1]/'rules.md').read_text(),'preserve my draft\n')

        partial=self.path.parent/'automatic-partial';git('clone','--quiet',parent,partial)
        (partial/paths[1]/'draft').write_text('preserve uninitialized work\n')
        self.checkbox.raw=b'{"decision":false,"explaination":"fixture denied","mutating":false}'
        self.assertEqual(set(await ensure_local_submodules(partial,mapping,str(self.path),os.getuid())),set(paths))
        self.assertEqual((partial/paths[1]/'draft').read_text(),'preserve uninitialized work\n')
        self.assertFalse((partial/'.git/modules'/paths[0]).exists())

        self.checkbox.raw=b'{"decision":true,"explaination":"allowed","mutating":false}'
        denied=self.path.parent/'automatic-denied';git('clone','--quiet',parent,denied)
        self.grants['repositories']['maple-governance']['humans']['writer@example.org']=[];self.write_policy()
        self.assertEqual(await ensure_local_submodules(denied,{paths[0]:'maple-governance'},
                                                      str(self.path),os.getuid()),[paths[0]])
        self.assertFalse((denied/'.git/modules'/paths[0]).exists())
        self.assertTrue(any(kind=='local_git_fetch_denied' for kind,_ in self.sink.rows))
        self.grants['repositories']['maple-governance']['humans']['writer@example.org']=['read','write'];self.write_policy()
        git('checkout','--quiet','--detach',self.head,cwd=parent/paths[0])
        git('add',paths[0],cwd=parent);git('commit','--quiet','-m','unavailable pin',cwd=parent)
        missing=self.path.parent/'automatic-missing';git('clone','--quiet',parent,missing)
        self.assertEqual(await ensure_local_submodules(missing,{paths[0]:'maple-governance'},
                                                      str(self.path),os.getuid()),[paths[0]])
        self.assertFalse((missing/'.git/modules'/paths[0]).exists())

    async def test_local_skill_submodule_is_available_through_its_existing_symlink(self):
        parent=self.path.parent/'skill-parent';parent.mkdir();git('init','--quiet','-b','main',cwd=parent)
        git('config','user.name','Fixture',cwd=parent);git('config','user.email','fixture@example.org',cwd=parent)
        path='.agents/shared-skills'
        git('-c','protocol.file.allow=always','submodule','add','--quiet',self.source,path,cwd=parent)
        git('checkout','--quiet','--detach',self.base,cwd=parent/path)
        git('config','--file','.gitmodules',f'submodule.{path}.url','maple://skills',cwd=parent)
        links=parent/'.agents'/'skills';links.mkdir();(links/'shared-skills').symlink_to('../shared-skills',target_is_directory=True)
        (parent/'notes.md').write_text('workspace note\n')
        git('add','.gitmodules',path,'.agents/skills','notes.md',cwd=parent);git('commit','--quiet','-m','skill pin',cwd=parent)
        checkout=self.path.parent/'skill-checkout';git('clone','--quiet',parent,checkout)
        script=Path(__file__).resolve().parents[1]/'scripts'/'submodule_init.py'
        env={**os.environ,'PYTHONPATH':str(script.parent.parent),'MAPLE_LOCAL_GIT_SOCKET':str(self.path),
             'MAPLE_INKBOX_UID':str(os.getuid()),'MAPLE_SKILL_ROUTES':'{}'}
        async def run(*extra):
            process=await asyncio.create_subprocess_exec(sys.executable,str(script),'skills',path,
                '--local-repository','maple-governance',*extra,cwd=checkout,env=env,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
            output,error=await asyncio.wait_for(process.communicate(),30)
            return process.returncode,output,error
        code,_,error=await run()
        self.assertEqual((code,error),(0,b''))
        self.assertTrue((checkout/'.agents/skills/shared-skills').is_symlink())
        self.assertEqual((checkout/'.agents/skills/shared-skills/rules.md').read_text(),'before\n')
        self.assertEqual(git('status','--porcelain',cwd=checkout),'')
        git('checkout','--quiet','--detach',self.head,cwd=parent/path)
        git('add',path,cwd=parent);git('commit','--quiet','-m','updated skill pin',cwd=parent)
        git('fetch','--quiet','--no-recurse-submodules',parent,'main',cwd=checkout)
        git('merge','--quiet','--ff-only','FETCH_HEAD',cwd=checkout)
        code,_,error=await run('--refresh')
        self.assertEqual(code,2);self.assertIn(b'not the configured local',error)
        self.assertEqual(git('rev-parse','HEAD',cwd=checkout/path),self.base)
        git('--git-dir',self.repo,'fetch','--quiet',self.source,self.head+':refs/heads/main')
        (checkout/path/'rules.md').write_text('private local work\n')
        code,_,error=await run('--refresh')
        self.assertEqual(code,2);self.assertIn(b'local changes',error)
        self.assertEqual((checkout/path/'rules.md').read_text(),'private local work\n')
        git('checkout','--','rules.md',cwd=checkout/path)
        review=self.checkbox.review;calls=0
        async def change_main(material):
            nonlocal calls
            calls+=1
            if calls==2:git('--git-dir',self.repo,'update-ref','refs/heads/main',self.base,self.head)
            return await review(material)
        self.checkbox.review=change_main
        code,_,_=await run('--refresh')
        self.assertEqual(code,2);self.assertEqual(calls,2)
        self.assertEqual(git('rev-parse','HEAD',cwd=checkout/path),self.base)
        self.checkbox.review=review
        git('--git-dir',self.repo,'update-ref','refs/heads/main',self.head,self.base)
        (checkout/'notes.md').write_text('keep tracked draft\n')
        (checkout/'untracked.txt').write_text('keep untracked\n')
        code,_,error=await run('--refresh')
        self.assertEqual((code,error),(0,b''))
        self.assertEqual(git('rev-parse','HEAD',cwd=checkout/path),self.head)
        self.assertEqual((checkout/'.agents/skills/shared-skills/rules.md').read_text(),'after\n')
        self.assertEqual((checkout/'notes.md').read_text(),'keep tracked draft\n')
        self.assertEqual((checkout/'untracked.txt').read_text(),'keep untracked\n')

    async def test_cli_does_not_offer_an_approval_prompt(self):
        code, output, error = await self.run_cli('--review-prompt', '--base', self.base, '--ref', self.ref,
                                                 '--candidate', self.head)
        self.assertEqual((code, output), (2, b''))
        self.assertIn(b'unrecognized arguments', error)
        self.assertFalse(self.ref_exists())

    async def test_cli_reports_review_unavailability_without_claiming_a_denial(self):
        self.checkbox.error = OSError('fixture reviewer unavailable')
        code, output, error = await self.run_cli()
        self.assertEqual((code, output), (2, b''))
        self.assertIn(b'review is unavailable', error)
        self.assertFalse(self.ref_exists())

    @unittest.skipUnless(os.environ.get('MAPLE_TEST_PG_ADMIN'), 'A disposable PostgreSQL fixture is required')
    async def test_socket_proposal_and_decision_are_audited_in_postgresql(self):
        import asyncpg
        from maple.checkbox_postgres import CheckBoxPostgresAudit

        uri = os.environ['MAPLE_TEST_PG_ADMIN']
        parsed = urlsplit(uri)
        if (parsed.scheme not in ('postgres', 'postgresql') or parsed.hostname != '127.0.0.1'
                or parsed.username != 'postgres' or parsed.path != '/maple_audit_fixture'
                or parsed.query != 'sslmode=disable' or parsed.port is None):
            raise ValueError('A dedicated loopback fixture administrator is required')
        suffix = uuid.uuid4().hex
        database, role = 'maple_git_socket_' + suffix, 'maple_git_socket_writer_' + suffix
        admin = await asyncpg.connect(uri)
        owner = journal = server = workspace_server = None
        created_role = created_database = False
        try:
            await admin.execute(f'CREATE ROLE "{role}" LOGIN PASSWORD \'fixture-password\'')
            created_role = True
            await admin.execute(f'CREATE DATABASE "{database}"')
            created_database = True
            owner = await asyncpg.connect(uri, database=database)
            migration = Path(__file__).resolve().parents[1] / 'config' / 'checkbox-postgres.sql'
            if not migration.is_file():
                migration = Path('/opt/maple/config/checkbox-postgres.sql')
            await owner.execute(migration.read_text())
            await owner.execute(f'''
                GRANT USAGE ON SCHEMA maple_checkbox_audit TO "{role}";
                GRANT INSERT ON maple_checkbox_audit.observations TO "{role}";
                GRANT SELECT(sequence) ON maple_checkbox_audit.observations TO "{role}";
                GRANT USAGE ON ALL SEQUENCES IN SCHEMA maple_checkbox_audit TO "{role}";
            ''')
            secret = self.path.parent / 'audit-uri'
            secret.write_text(f'postgresql://{role}:fixture-password@127.0.0.1:{parsed.port}/'
                              f'{database}?sslmode=disable', encoding='ascii')
            secret.chmod(0o600)
            journal = await CheckBoxPostgresAudit.open(secret, allow_insecure_loopback_fixture=True)
            self.audit = AuditLatch(journal)
            self.checkbox.audit = self.audit
            path = self.path.parent / 'postgres.sock'
            server = await self.make_relay().listen(path)
            self.client = LocalGitProposalClient(path, peer_uid=os.getuid())
            snapshot = await self.client.fetch(repository='maple-governance')
            result = await self.propose()
            rows = await owner.fetch('SELECT kind,raw FROM maple_checkbox_audit.observations ORDER BY sequence')
            events = [(row['kind'], json.loads(bytes(row['raw']))) for row in rows]
            self.assertEqual(events[0][0], 'local_git_relay_ingress')
            fetch_decision = next(value for kind, value in events
                                  if kind == 'checkbox_decision' and value['request_id'] == snapshot['request_id'])
            self.assertTrue(fetch_decision['decision'])
            self.assertEqual(snapshot['snapshot']['revision'], self.base)
            decision = next(value for kind, value in events
                            if kind == 'checkbox_decision' and value['request_id'] == result['request_id'])
            self.assertTrue(decision['decision'])
            self.assertEqual(decision['principal'], self.session.principal)
            self.assertEqual(decision['native_session_id'], self.session.current)
            self.assertEqual(decision['request_id'], result['request_id'])
            self.assertEqual(events[-1][0], 'local_git_relay_result')
            self.assertEqual(git('--git-dir', self.repo, 'rev-parse', self.ref), self.head)
            workspace = self.path.parent / 'workspace.git'
            git('init', '--bare', '--quiet', workspace)
            workspace.chmod(0o750)
            git('--git-dir', workspace, 'fetch', '--quiet', self.source, self.base + ':refs/heads/main')
            self.grants['repositories']['maple-workspace'] = {
                'kind': 'workspace', 'humans': {'writer@example.org': ['read', 'write']},
                'worker': ['read', 'write', 'publish']}
            self.write_policy()
            workspace_path = self.path.parent / 'workspace-postgres.sock'
            workspace_server = await self.make_relay(repositories={'maple-workspace': workspace}).listen(workspace_path)
            workspace_client = LocalGitProposalClient(workspace_path, peer_uid=os.getuid())
            publication = await workspace_client.propose(repository='maple-workspace', base=self.base,
                proposal_ref=self.ref, bundle=self.bundle.read_bytes(), publish=True)
            rows = await owner.fetch('SELECT kind,raw FROM maple_checkbox_audit.observations ORDER BY sequence')
            events = [(row['kind'], json.loads(bytes(row['raw']))) for row in rows]
            request = next(value for kind,value in events if kind == 'agent_request'
                           and value['request_id'] == publication['request_id'])
            decision = next(value for kind,value in events if kind == 'checkbox_decision'
                            and value['request_id'] == publication['request_id'])
            outcome = next(value for kind,value in events if kind == 'effect_result'
                           and value['request_id'] == publication['request_id'])
            self.assertEqual(json.loads(base64.b64decode(request['request_base64']))['operation'],
                             'local_git_publication')
            self.assertTrue(decision['decision'])
            self.assertEqual(outcome['native_session_id'], self.session.current)
            self.assertEqual(git('--git-dir', workspace, 'rev-parse', 'refs/heads/main'), self.head)
        finally:
            if workspace_server is not None:
                workspace_server.close()
                await workspace_server.wait_closed()
            if server is not None:
                server.close()
                await server.wait_closed()
            if journal is not None:
                await journal.close()
            if owner is not None:
                await owner.close()
            if created_database:
                await admin.execute(f'DROP DATABASE "{database}"')
            if created_role:
                await admin.execute(f'DROP ROLE "{role}"')
            await admin.close()


if __name__ == '__main__':
    unittest.main()
