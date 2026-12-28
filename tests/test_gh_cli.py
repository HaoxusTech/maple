"""Exercise the worker command over its authenticated Unix transport."""

import asyncio
import base64
import os
from pathlib import Path
import sys
import tempfile
import unittest

from maple.model_relay import _encode, _parse, _read, _write


@unittest.skipUnless(hasattr(asyncio, 'start_unix_server'), 'Unix sockets required')
class GhCliTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / 'gh.sock'
        self.requests = []
        self.mode = 'success'

        async def handle(reader, writer):
            try:
                request = _parse(await _read(reader))
                self.requests.append(request)
                request_id = request['request_id']
                if self.mode == 'refused':
                    await _write(writer, _encode({'type':'refused','request_id':request_id,'reason':'fixture denial'}))
                    return
                if self.mode == 'disconnect':
                    return
                if self.mode == 'error':
                    await _write(writer, _encode({'type':'error','request_id':request_id}))
                    return
                unconfirmed = self.mode == 'unconfirmed'
                data = b'{"number":7}\n'
                await _write(writer, _encode({'type':'start','request_id':request_id,'exit_code':0,
                    'request_submitted':True,'outcome_observed':not unconfirmed,'unconfirmed':unconfirmed,
                    'stdout_size':len(data),'stderr_size':0}))
                await _write(writer, _encode({'type':'chunk','stream':'stdout','offset':0,
                                             'data_base64':base64.b64encode(data).decode()}))
                await _write(writer, _encode({'type':'done','request_id':request_id}))
            except (EOFError, ConnectionResetError, BrokenPipeError):
                pass
            finally:
                writer.close()
                await writer.wait_closed()

        self.server = await asyncio.start_unix_server(handle, path=str(self.path))

    async def asyncTearDown(self):
        self.server.close()
        await self.server.wait_closed()

    async def command(self, *args, body=b'', uid=None, request_id='fixture-1',publication_id=None):
        environment = {**os.environ, 'MAPLE_GH_SOCKET':str(self.path),
                       'MAPLE_INKBOX_UID':str(os.getuid() if uid is None else uid),
                       'MAPLE_GH_REQUEST_ID':request_id}
        environment.pop('MAPLE_GH_PUBLICATION_ID',None)
        if publication_id is not None: environment['MAPLE_GH_PUBLICATION_ID']=publication_id
        process = await asyncio.create_subprocess_exec(sys.executable, '-m', 'scripts.gh_cli', *args,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, env=environment)
        stdout, stderr = await asyncio.wait_for(process.communicate(body), 5)
        return process.returncode, stdout, stderr

    async def test_exact_command_and_stdin_are_forwarded(self):
        code, out, err = await self.command('api', 'repos/example/workspace/pulls', '--input', '-',
                                            body=b'{"title":"fixture"}')
        self.assertEqual((code, out), (0, b'{"number":7}\n'))
        self.assertIn(b'fixture-1', err)
        self.assertEqual(self.requests[0]['argv'], ['api','repos/example/workspace/pulls','--input','-'])
        self.assertEqual(base64.b64decode(self.requests[0]['stdin_base64']), b'{"title":"fixture"}')

    async def test_refusal_and_unconfirmed_result_do_not_report_success(self):
        self.mode = 'refused'
        code, _, err = await self.command('api', 'repos/example/workspace/pulls')
        self.assertNotEqual(code, 0)
        self.assertIn(b'fixture denial', err)
        self.mode = 'unconfirmed'
        code, _, err = await self.command('api', 'repos/example/workspace/pulls')
        self.assertNotEqual(code, 0)
        self.assertIn(b'retry with the same request ID', err)

    async def test_creation_requires_and_forwards_staged_publication_id(self):
        args=('pr','create','--head','feature','--base','main','--title','Fixture','--body','Details')
        for publication_id in (None,'bad'):
            code,_,err=await self.command(*args,publication_id=publication_id)
            self.assertEqual(code,2); self.assertIn(b'MAPLE_GH_PUBLICATION_ID',err)
            self.assertEqual(self.requests,[])
        code,_,err=await self.command(*args,publication_id='a'*32)
        self.assertEqual(code,0,err.decode())
        self.assertEqual(self.requests[0]['publication_id'],'a'*32)

    async def test_unconfirmed_issue_creation_requires_check_before_retry(self):
        args=('issue','create','--repo','owner/private','--title','Fixture','--body','Details')
        for mode in ('error','unconfirmed','disconnect'):
            with self.subTest(mode=mode):
                self.mode=mode
                code,_,err=await self.command(*args)
                self.assertEqual(code,2)
                self.assertIn(b'Check the target repository before retrying',err)
                self.assertIn(b'the issue may already exist',err)
                self.assertNotIn(b'retry with the same request ID',err)

    async def test_issue_text_that_looks_like_an_api_flag_does_not_read_stdin(self):
        environment={**os.environ,'MAPLE_GH_SOCKET':str(self.path),'MAPLE_INKBOX_UID':str(os.getuid()),
                     'MAPLE_GH_REQUEST_ID':'fixture-issue'}
        for title,body in (('Fixture','--input=-'),('--input=-','Details')):
            with self.subTest(title=title,body=body):
                args=['issue','create','--repo','owner/private','--title',title,'--body',body]
                process=await asyncio.create_subprocess_exec(sys.executable,'-m','scripts.gh_cli',*args,
                    stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,env=environment)
                try:
                    await asyncio.wait_for(process.wait(),5)
                    self.assertEqual(process.returncode,0)
                    await process.stdout.read();await process.stderr.read()
                    self.assertEqual(self.requests[-1]['argv'],args)
                    self.assertEqual(self.requests[-1]['stdin_base64'],'')
                finally:
                    process.stdin.close()
                    if process.returncode is None:
                        process.kill();await process.wait()

    async def test_disconnect_and_wrong_peer_are_uncertain(self):
        self.mode = 'disconnect'
        code, _, err = await self.command('api', 'repos/example/workspace/pulls')
        self.assertNotEqual(code, 0)
        self.assertIn(b'not confirmed', err)
        before = len(self.requests)
        code, _, err = await self.command('api', 'repos/example/workspace/pulls', uid=os.getuid()+1)
        self.assertNotEqual(code, 0)
        self.assertIn(b'not confirmed', err)
        self.assertEqual(len(self.requests), before)

    async def test_oversized_stdin_is_refused_before_delivery(self):
        code, _, err = await self.command('api', 'repos/example/workspace/pulls', '--input=-',
                                            body=b'x' * (1024 * 1024 + 1))
        self.assertNotEqual(code, 0)
        self.assertIn(b'exceeds', err)
        self.assertEqual(self.requests, [])


if __name__ == '__main__':
    unittest.main()
