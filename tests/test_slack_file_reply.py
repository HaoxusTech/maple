"""Exercise reviewed Slack file shares and recovery through loopback HTTP."""

import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from maple.thread_turn import ThreadTurn
import uuid

from aiohttp import web

from maple.audit_latch import AuditLatch
from maple.mediation import EffectNotApplied, EffectUncertain
from maple.slack_file_reply import SlackFileReply, file_preview, share_attachment
from maple.slack_workspace_attachment import ATTACHMENT_REPLY
from maple.slack_presentation import MAX_RESPONSE_BYTES, needs_file, needs_safe_fallback, response_fits, visible_length
from maple.slack_ingress import SlackRequest
from test_mediation import CheckBox, Loader
from test_model_relay import Audit


class Associations:
    def __init__(self): self.rows = {}

    async def association(self, key): return self.rows.get(key)

    async def save_association(self, key, value):
        if key in self.rows and self.rows[key] != value: raise ValueError('Conflict')
        self.rows[key] = value


class SlackFilePresentationTest(unittest.TestCase):
    def test_unicode_preview_keeps_readable_text_and_excludes_expanding_emoji(self):
        text='Bonjour à tous — prêt 🙂 ' * 100
        preview=file_preview(text)
        self.assertIn('Bonjour à tous — prêt',preview)
        self.assertIn('3–8% isn’t 38%。', file_preview('3–8% isn’t 38%。' * 120))
        self.assertNotIn('🙂',preview)
        self.assertIn('full response attached',preview)
        self.assertLessEqual(visible_length(preview),1024)
        self.assertFalse(needs_file('你好，世界'))
        self.assertFalse(needs_file('🙂'*20))
        self.assertTrue(needs_safe_fallback('🙂'*20))
        # Slack's published dataset includes emoji newer than Python's
        # Unicode tables; unassigned code points can still expand to aliases.
        self.assertFalse(needs_file('\U0001f6d8'*20))
        self.assertTrue(needs_safe_fallback('\U0001f6d8'*20))
        self.assertTrue(needs_file('🙂'*1025))

    def test_response_limit_counts_utf8_bytes(self):
        self.assertTrue(response_fits('é'*(MAX_RESPONSE_BYTES//2)))
        self.assertFalse(response_fits('é'*(MAX_RESPONSE_BYTES//2+1)))


class SlackFileReplyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.writer = Audit(); self.audit = AuditLatch(self.writer); self.checkbox = CheckBox()
        self.outbox = Associations(); self.requests = []; self.shared = {}; self.uploads = {}
        self.fail_upload = False; self.lose_share_response = False; self.wrong_thread = False
        self.bad_upload_url = False
        self.image_info = {}
        self.pending_reads = 0
        self.pending_size = False
        self.filename = 'maple-response.txt'
        self.preview = file_preview('Full answer: ' + '🙂' * 1100)

        async def get_url(request):
            self.requests.append(('get_url', request.headers.get('Authorization')))
            form = await request.post(); file_id = 'F' + str(len(self.uploads) + 1)
            self.uploads[file_id] = None
            url = self.origin + '/upload/v1/' + file_id + '?temporary-secret=fixture'
            if self.bad_upload_url: url = 'http://example.org/upload/v1/' + file_id
            self.assertEqual(form['filename'], self.filename)
            return web.json_response({'ok': True, 'file_id': file_id, 'upload_url': url})

        async def upload(request):
            file_id = request.match_info['file_id']; self.requests.append(('upload', file_id))
            if self.fail_upload: return web.Response(status=503)
            self.uploads[file_id] = await request.read()
            return web.Response(text='OK')

        async def complete(request):
            form = await request.post(); file_id = json.loads(form['files'])[0]['id']
            self.requests.append(('complete', file_id))
            self.assertEqual(form['initial_comment'], self.preview)
            self.shared[file_id] = {'channel': form['channel_id'], 'thread': form['thread_ts'], 'ts': '456.78'}
            if self.lose_share_response:
                self.lose_share_response = False
                request.transport.abort()
                return web.Response()
            return web.json_response({'ok': True, 'files': [{'id': file_id}]})

        async def info(request):
            file_id = request.query['file']; self.requests.append(('info', file_id))
            if self.pending_reads:
                self.pending_reads -= 1
                return web.json_response({'ok': True, 'file': {'id': file_id, 'shares': {}}})
            shared = self.shared.get(file_id)
            if shared is None: return web.json_response({'ok': False, 'error': 'file_not_found'})
            size = None if self.pending_size else len(self.uploads[file_id])
            self.pending_size = False
            thread = '999.99' if self.wrong_thread else shared['thread']
            return web.json_response({'ok': True, 'file': {'id': file_id, 'name': self.filename,
                'size': size, **self.image_info, 'shares': {'private': {
                shared['channel']: [{'ts': shared['ts'], 'thread_ts': thread}]}}}})

        app = web.Application()
        app.router.add_post('/api/files.getUploadURLExternal', get_url)
        app.router.add_post('/upload/v1/{file_id}', upload)
        app.router.add_post('/api/files.completeUploadExternal', complete)
        app.router.add_get('/api/files.info', info)
        self.runner = web.AppRunner(app); await self.runner.setup()
        site = web.TCPSite(self.runner, '127.0.0.1', 0); await site.start()
        self.origin = 'http://127.0.0.1:' + str(site._server.sockets[0].getsockname()[1])
        self.reply = SlackFileReply(self.audit, Loader(self.audit), self.checkbox, team_id='T1',
            token='xoxb-fixture-secret', outbox=self.outbox, api_origin=self.origin,
            upload_origin=self.origin, fixture=True)
        self.request = SlackRequest('E1', 'event:1', 'T1', 'U1', 'D1', 'request', b'frame',
                                    thread_ts='123.45')
        self.job_id = str(uuid.uuid4())

    async def asyncTearDown(self): await self.runner.cleanup()

    async def post(self, **kwargs):
        return await self.reply.post(request=self.request, principal='owner@example.org',
            text='Full answer: ' + '🙂' * 1100, preview=file_preview('Full answer: ' + '🙂' * 1100),
            job_id=self.job_id, **kwargs)

    async def test_conversation_long_answer_shares_one_file_and_records_only_confirmed_content(self):
        sender = AsyncMock()
        owner = SimpleNamespace(service=SimpleNamespace(file_sender=self.reply, sender=sender),
                                principal="owner@example.org")
        text = "An answer with multiple paragraphs. " * 80
        self.preview = file_preview(text)
        record = await ThreadTurn.deliver(owner, self.request, "call_1", text)
        self.assertEqual(record, {"ts": "456.78", "file": True, "text": text, "fidelity": "exact"})
        self.assertEqual(self.uploads["F1"].decode(), text)
        self.assertEqual(self.shared["F1"]["thread"], self.request.thread_ts)
        sender.post.assert_not_awaited()
        owner.service.file_sender = AsyncMock()
        owner.service.file_sender.post.return_value = {"unavailable": True}
        sender.post.return_value = {"ts": "1.2", "delivered": True, "thread": "confirmed", "fidelity": "exact"}
        partial = await ThreadTurn.deliver(owner, self.request, "call_2", text)
        self.assertEqual(partial["fidelity"], "preview")
        self.assertEqual(partial["text"], sender.post.await_args.kwargs["text"])
        self.assertLessEqual(visible_length(partial["text"]), 1024)
        self.assertNotEqual(partial["text"], text)
        sender.post.assert_awaited_once()

    async def test_approved_answer_is_uploaded_and_confirmed_in_the_originating_thread(self):
        result = await self.post()
        self.assertEqual((result['thread'], result['fidelity'], result['ts']), ('confirmed', 'exact', '456.78'))
        self.assertEqual(self.uploads['F1'].decode(), 'Full answer: ' + '🙂' * 1100)
        self.assertEqual(self.shared['F1']['thread'], '123.45')
        self.assertEqual(self.checkbox.material[0].files[0].content, self.uploads['F1'])
        self.assertEqual([kind for kind, _ in self.requests], ['get_url', 'upload', 'complete', 'info'])
        self.assertNotIn('temporary-secret', repr(self.writer.rows))
        self.assertNotIn('xoxb-fixture-secret', repr(self.writer.rows))

    async def test_waits_for_thread_metadata_without_reposting(self):
        self.pending_reads = 1
        self.assertEqual((await self.post())['thread'], 'confirmed')
        self.assertEqual([op for op, _ in self.requests], ['get_url', 'upload', 'complete', 'info', 'info'])

    async def test_ambiguous_completion_recovers_by_file_id_without_reposting(self):
        self.lose_share_response = True
        with self.assertRaises(EffectUncertain): await self.post()
        self.assertEqual((await self.post())['fidelity'], 'exact')
        self.assertEqual([kind for kind, _ in self.requests], ['get_url', 'upload', 'complete', 'info'])
        self.assertEqual(len(self.shared), 1)

    async def test_largest_image_fits_review_and_nested_audit_frames(self):
        from maple import checkbox_audit as audit, checkbox_transport as review
        from maple.image_action import MAX_IMAGE

        self.filename = 'image.jpeg'
        self.preview = ATTACHMENT_REPLY
        from io import BytesIO
        from PIL import Image
        stream = BytesIO()
        Image.new("RGB", (8, 8)).save(stream, format="JPEG")
        jpeg = stream.getvalue()
        # JPEG allows fill bytes before a marker.
        raw = jpeg[:2] + b"\xff" * (MAX_IMAGE - len(jpeg)) + jpeg[2:]
        async def share(image):
            return await self.reply.post(request=self.request, principal='owner@example.org',
                text=self.preview, preview=self.preview, job_id=self.job_id,
                attachment=(self.filename, image), chat=True)
        with self.assertRaises(ValueError):
            await share(raw[:-2] + b"x\xff\xd9")
        self.assertFalse(self.requests)
        self.assertTrue((await share(raw))["delivered"])
        self.assertEqual(self.uploads["F1"], raw)
        frame = review._payload(self.checkbox.material[0])
        self.assertLessEqual(len(frame), review._LIMIT)
        nested = review._encode(dict(request_id=str(uuid.uuid4()), raw_base64=review._b64(frame)))
        envelope = audit._encode(dict(id=uuid.uuid4().hex, kind="checkbox_transport_request",
                                      raw_base64=audit._b64(nested)))
        self.assertLessEqual(len(envelope), audit._AUDIT_LIMIT)

    async def test_generated_file_binds_request_and_returns_only_confirmed_delivery(self):
        self.filename = "My list.csv"
        self.pending_size = True
        self.preview = ATTACHMENT_REPLY
        data = b"item,count\ntent,1\n"
        worker = AsyncMock(return_value=(self.filename, data))
        turn = SimpleNamespace(service=SimpleNamespace(file_sender=self.reply), session="current",
            receipts=SimpleNamespace(message_id=AsyncMock(return_value="u-0042")),
            delivery=SimpleNamespace(worker=SimpleNamespace(workspace_attachment=worker)),
            principal="owner@example.org")
        result = await ThreadTurn.share_generated(turn, self.request, "send")
        self.assertTrue(result["delivered"])
        self.assertEqual(result["file_type"], "csv")
        self.assertEqual([op for op, _ in self.requests].count("info"), 2)
        self.assertEqual(self.uploads["F1"], data)
        turn.receipts.message_id.assert_awaited_once_with(self.request.event_id)
        self.assertEqual(worker.await_args.args[0], "u-0042")
        self.assertEqual(worker.await_args.kwargs, {"expected_session":"current", "generated":True})

    async def test_unknown_attachment_delivery_is_not_reposted(self):
        self.filename = "list.csv"
        self.preview = ATTACHMENT_REPLY
        self.lose_share_response = True
        service = SimpleNamespace(file_sender=self.reply)
        args = service, self.request, "owner@example.org", "send", (self.filename, b"item,count")
        self.assertTrue((await share_attachment(*args))["uncertain"])
        self.assertTrue((await share_attachment(*args))["delivered"])
        self.assertEqual([op for op, _ in self.requests].count("complete"), 1)

    async def test_reencoded_image_needs_correct_dimensions_and_type_in_original_thread(self):
        from io import BytesIO
        from PIL import Image
        self.filename = "image.jpeg"
        self.preview = ATTACHMENT_REPLY
        stream = BytesIO()
        Image.new("RGB", (25, 32)).save(stream, format="JPEG")
        self.image_info = dict(size=501, mimetype="image/jpeg", original_w=24, original_h=32)
        async def post():
            return await self.reply.post(request=self.request, principal="owner@example.org",
                text=self.preview, preview=self.preview, job_id=self.job_id,
                chat=True, attachment=(self.filename, stream.getvalue()))
        with self.assertRaises(EffectUncertain):
            await post()
        self.image_info["original_w"] = 25
        result = await post()
        self.assertTrue(result["delivered"])
        self.assertEqual(result["fidelity"], "changed")
        self.assertEqual([op for op, _ in self.requests].count("complete"), 1)

    async def test_image_signatures_without_pixels_never_reach_review(self):
        from maple.outbound_files import FileRejected
        for name, raw in (("photo.jpg", b"\xff\xd8\xffnot a jpeg\xff\xd9"),
                          ("image.png", b"\x89PNG\r\n\x1a\nnot an imageIEND\xaeB\x60\x82")):
            with self.subTest(name=name), self.assertRaises(FileRejected):
                await self.reply.post(request=self.request, principal="owner@example.org",
                    text=ATTACHMENT_REPLY, preview=ATTACHMENT_REPLY, job_id=self.job_id,
                    chat=True, attachment=(name, raw))
        self.assertFalse(self.requests)
        self.assertFalse(self.checkbox.material)

    async def test_blocked_before_review_or_upload(self):
        from unittest.mock import patch
        from maple.outbound_files import FileRejected
        with patch.dict("os.environ", MAPLE_OUTBOUND_FILE_TYPES="pdf,exe,bat"):
            for name in ("script.bat", "program.exe", "invoice.PDF", "summary.txt", "page.html"):
                with self.assertRaises(FileRejected):
                    await self.reply.post(request=self.request, principal="owner@example.org",
                        text=ATTACHMENT_REPLY, preview=ATTACHMENT_REPLY, job_id=self.job_id,
                        chat=True, attachment=(name, b"MZ untrusted"))
        self.assertFalse(self.requests)
        self.assertFalse(self.checkbox.material)

    async def test_saved_text_retries_with_its_original_filename_and_bytes(self):
        self.filename = 'holding history.txt'
        self.preview = ATTACHMENT_REPLY
        raw = b'<p>Evidence: https://example.org/source?x=1&amp;y=2</p>\r\n'
        async def share():
            return await self.reply.post(request=self.request, principal='owner@example.org',
                text=self.preview, preview=self.preview, job_id=self.job_id, attachment=(self.filename, raw))
        self.fail_upload = True
        with self.assertRaises(EffectNotApplied): await share()
        self.fail_upload = False
        self.lose_share_response = True
        with self.assertRaises(EffectUncertain): await share()
        self.assertEqual((await share())['fidelity'], 'exact')
        self.assertEqual(list(self.shared), ['F2'])
        self.assertEqual(self.uploads['F2'], raw)
        self.assertEqual(self.checkbox.material[-1].files[0].content, raw)
        self.assertEqual([kind for kind, _ in self.requests].count('complete'), 1)

    async def test_denied_reconciliation_preserves_prior_share_uncertainty(self):
        self.lose_share_response = True
        with self.assertRaises(EffectUncertain): await self.post()
        self.checkbox.raw=b'{"decision":false,"explaination":"lookup denied","mutating":false}'
        result=await self.post()
        self.assertFalse(result['decision'])
        self.assertTrue(result['share_uncertain'])
        self.assertEqual([kind for kind,_ in self.requests],['get_url','upload','complete'])

    async def test_unconfirmed_or_wrong_thread_never_claims_delivery(self):
        self.wrong_thread = True
        with self.assertRaises(EffectUncertain): await self.post()
        with self.assertRaises(EffectUncertain): await self.post()
        self.assertEqual([kind for kind, _ in self.requests].count('complete'), 1)

    async def test_unshared_upload_failure_may_retry(self):
        self.fail_upload = True
        with self.assertRaises(EffectNotApplied): await self.post()
        self.assertNotIn('maple-file:'+self.job_id,self.outbox.rows)
        self.fail_upload = False
        self.assertTrue((await self.post())['delivered'])
        self.assertEqual([kind for kind, _ in self.requests].count('complete'), 1)

    async def test_untrusted_upload_host_is_rejected_before_sending_content(self):
        self.bad_upload_url = True
        with self.assertRaises(EffectNotApplied): await self.post()
        self.assertEqual([kind for kind, _ in self.requests], ['get_url'])
        self.assertNotIn('maple-file:'+self.job_id,self.outbox.rows)

    async def test_policy_denial_never_calls_slack(self):
        self.checkbox.raw = b'{"decision":false,"explaination":"not allowed","mutating":true}'
        self.assertFalse((await self.post())['decision'])
        self.assertEqual(self.requests, [])
        self.assertEqual(self.outbox.rows,{})

    async def test_two_users_share_only_to_their_own_threads(self):
        other = SlackFileReply(self.audit, Loader(self.audit), self.checkbox, team_id='T1',
            token='xoxb-fixture-secret', outbox=Associations(), api_origin=self.origin,
            upload_origin=self.origin, fixture=True)
        request = SlackRequest('E2','event:2','T1','U2','D2','request',b'frame',thread_ts='234.56')
        text = 'Full answer: ' + '🙂' * 1100
        first, second = await asyncio.gather(self.post(), other.post(request=request,
            principal='other@example.org', text=text, preview=file_preview(text), job_id=str(uuid.uuid4())))
        self.assertEqual((first['fidelity'],second['fidelity']),('exact','exact'))
        self.assertEqual({(share['channel'],share['thread']) for share in self.shared.values()},
                         {('D1','123.45'),('D2','234.56')})
