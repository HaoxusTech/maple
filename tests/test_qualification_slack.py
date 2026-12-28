"""Verify the shared Slack qualification client and delivery evidence."""

import copy
import http.server
import io
import json
import threading
import unittest
import urllib.parse
import urllib.request
from unittest.mock import MagicMock, patch

from maple.slack_file_reply import file_preview
from scripts import qualification_slack as qualification


class SlackQualificationTest(unittest.TestCase):
    def test_preflight_requires_confirmed_human_and_maple_dm(self):
        replies = [
            {'team_id': 'T1', 'user_id': 'U1'},
            {'team_id': 'T1', 'user_id': 'UMAPLE', 'bot_id': 'B1'},
            {'user': {'is_email_confirmed': True, 'profile': {'email': 'test@example.org'}}},
            {'channel': {'is_im': True, 'user': 'U1'}},
            {'messages': []},
        ]
        with patch.object(qualification, 'slack', side_effect=replies) as slack:
            self.assertEqual(qualification.preflight('human-token', 'bot-token', 'T1', 'D1', 'UMAPLE'), 'U1')
        self.assertEqual([call.args[0] for call in slack.call_args_list],
                         ['human-token', 'bot-token', 'bot-token', 'bot-token', 'bot-token'])
        self.assertEqual(slack.call_args_list[1].kwargs['required_scopes'], ('files:read', 'files:write'))
        replies[2]['user']['is_bot'] = True
        with patch.object(qualification, 'slack', side_effect=replies):
            with self.assertRaises(qualification.QualificationError):
                qualification.preflight('human-token', 'bot-token', 'T1', 'D1', 'UMAPLE')

    def test_preflight_refuses_wrong_bot_or_dm_peer(self):
        valid = [
            {'team_id': 'T1', 'user_id': 'U1'},
            {'team_id': 'T1', 'user_id': 'UMAPLE', 'bot_id': 'B1'},
            {'user': {'is_email_confirmed': True, 'profile': {'email': 'test@example.org'}}},
            {'channel': {'is_im': True, 'user': 'U1'}},
            {'messages': []},
        ]
        for index, field, value in ((1, 'user_id', 'UOTHER'), (1, 'team_id', 'T2'),
                                    (1, 'bot_id', None), (3, 'user', 'UOTHER')):
            replies = copy.deepcopy(valid)
            target = replies[index]['channel'] if index == 3 else replies[index]
            target[field] = value
            with self.subTest(index=index, field=field), patch.object(qualification, 'slack', side_effect=replies):
                with self.assertRaises(qualification.QualificationError):
                    qualification.preflight('human-token', 'bot-token', 'T1', 'D1', 'UMAPLE')

    def test_preflight_requires_bot_to_read_dm_history(self):
        replies = [
            {'team_id': 'T1', 'user_id': 'U1'},
            {'team_id': 'T1', 'user_id': 'UMAPLE', 'bot_id': 'B1'},
            {'user': {'is_email_confirmed': True, 'profile': {'email': 'test@example.org'}}},
            {'channel': {'is_im': True, 'user': 'U1'}},
            qualification.QualificationError('Slack conversations.history failed: missing_scope'),
        ]
        with patch.object(qualification, 'slack', side_effect=replies):
            with self.assertRaisesRegex(qualification.QualificationError, 'missing_scope'):
                qualification.preflight('human-token', 'bot-token', 'T1', 'D1', 'UMAPLE')

    def test_slack_read_uses_query_parameters_and_send_uses_json_post(self):
        observed = []

        class SlackPeer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                observed.append((self.command, self.path, self.headers.get('Authorization'), None))
                parsed = urllib.parse.urlsplit(self.path)
                if ((parsed.path, urllib.parse.parse_qs(parsed.query))
                        not in (('/api/users.info', {'user': ['U 1']}), ('/api/files.info', {'file': ['F123']}),
                                ('/api/auth.test', {}))):
                    self.send_error(400)
                    return
                self.send_response(200)
                if parsed.path == '/api/auth.test' and self.server.scopes is not None:
                    self.send_header('x-oauth-scopes', self.server.scopes)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                observed.append((self.command, self.path, self.headers.get('Authorization'), body))
                if self.path != '/api/chat.postMessage':
                    self.send_error(405)
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), SlackPeer)
        server.scopes = 'chat:write, files:read, files:write'
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        original = urllib.request.build_opener(qualification.NoRedirect())

        def local(request, timeout):
            url = urllib.parse.urlsplit(request.full_url)
            target = f'http://127.0.0.1:{server.server_port}' + url.path
            if url.query:
                target += '?' + url.query
            redirected = urllib.request.Request(target, data=request.data,
                                                headers=dict(request.header_items()), method=request.get_method())
            return original.open(redirected, timeout=timeout)

        try:
            opener = MagicMock(); opener.open.side_effect = local
            with patch.object(qualification.urllib.request, 'build_opener', return_value=opener):
                qualification.slack('bot-token', 'users.info', {'user': 'U 1'})
                qualification.slack('bot-token', 'files.info', {'file': 'F123'})
                qualification.slack('human-token', 'chat.postMessage', {'channel': 'D1', 'text': 'Hello'})
                scopes = ('files:read', 'files:write')
                qualification.slack('bot-token', 'auth.test', {}, required_scopes=scopes)
                server.scopes = 'files:read'
                with self.assertRaisesRegex(qualification.QualificationError, 'files:write'):
                    qualification.slack('bot-token', 'auth.test', {}, required_scopes=scopes)
                server.scopes = None
                with self.assertRaisesRegex(qualification.QualificationError, 'could not verify'):
                    qualification.slack('bot-token', 'auth.test', {}, required_scopes=scopes)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()
        self.assertEqual(observed[0][0], 'GET')
        self.assertEqual(observed[0][2], 'Bearer bot-token')
        self.assertEqual(observed[1][0:3], ('GET', '/api/files.info?file=F123', 'Bearer bot-token'))
        self.assertEqual(observed[2][0:3], ('POST', '/api/chat.postMessage', 'Bearer human-token'))
        self.assertEqual(json.loads(observed[2][3]), {'channel': 'D1', 'text': 'Hello'})

    def test_slack_read_retries_rate_limits_and_transient_server_errors(self):
        class Response(io.BytesIO):
            def __init__(self):
                super().__init__(b'{"ok":true}')
                self.headers = {}
        def error(code, retry_after=None):
            headers={} if retry_after is None else {'Retry-After':retry_after}
            return urllib.error.HTTPError('https://slack.com/api/fixture',code,'fixture',headers,io.BytesIO())
        cases=((([error(429,'2'),Response()]),[2]),
               (([error(500),error(502),error(503),Response()]),[1,2,4]))
        for events,delays in cases:
            opener=MagicMock();opener.open.side_effect=events
            with self.subTest(delays=delays), patch.object(qualification.urllib.request,'build_opener',return_value=opener), \
                    patch.object(qualification.time,'sleep') as sleep:
                self.assertTrue(qualification.slack('fixture-token','conversations.replies',{'channel':'D1'})['ok'])
                self.assertEqual([call.args[0] for call in sleep.call_args_list],delays)
                self.assertEqual(opener.open.call_count,len(delays)+1)
                self.assertTrue(all(call.args[0].get_method()=='GET' for call in opener.open.call_args_list))

    def test_slack_retry_uses_http_response_without_reposting(self):
        calls=[]
        class Peer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append('GET')
                self.send_response(429 if calls.count('GET')==1 else 200)
                if calls.count('GET')==1:self.send_header('Retry-After','2')
                self.end_headers();self.wfile.write(b'{"ok":true}')
            def do_POST(self):
                self.rfile.read(int(self.headers.get('Content-Length','0')))
                calls.append('POST');self.send_response(503);self.end_headers()
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Peer)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        original=urllib.request.build_opener(qualification.NoRedirect())
        def local(request,timeout):
            target='http://127.0.0.1:'+str(server.server_port)+urllib.parse.urlsplit(request.full_url).path
            return original.open(urllib.request.Request(target,data=request.data,
                headers=dict(request.header_items()),method=request.get_method()),timeout=timeout)
        try:
            opener=MagicMock();opener.open.side_effect=local
            with patch.object(qualification.urllib.request,'build_opener',return_value=opener), \
                    patch.object(qualification.time,'sleep') as sleep:
                self.assertTrue(qualification.slack('token','conversations.replies',{'channel':'D1'})['ok'])
                sleep.assert_called_once_with(2)
                with self.assertRaisesRegex(qualification.QualificationError,'chat.postMessage HTTP 503'):
                    qualification.slack('token','chat.postMessage',{'channel':'D1','text':'hello'})
            self.assertEqual(calls,['GET','GET','POST'])
        finally:
            server.shutdown();thread.join(timeout=5);server.server_close()

    def test_slack_read_retries_are_bounded_and_post_is_never_replayed(self):
        def error(code, retry_after=None):
            headers={} if retry_after is None else {'Retry-After':retry_after}
            return urllib.error.HTTPError('https://slack.com/api/fixture',code,'fixture',headers,io.BytesIO())
        cases=[('conversations.replies',[error(429,value)],429,0) for value in (None,'-1','61','invalid','9999')]
        cases += [('conversations.replies',[error(503) for _ in range(4)],503,3),
                  ('conversations.replies',[error(403)],403,0),
                  ('chat.postMessage',[error(429,'2')],429,0),
                  ('chat.postMessage',[error(503)],503,0)]
        for method,events,code,retries in cases:
            opener=MagicMock();opener.open.side_effect=events
            with self.subTest(method=method,code=code,retries=retries), \
                    patch.object(qualification.urllib.request,'build_opener',return_value=opener), \
                    patch.object(qualification.time,'sleep') as sleep:
                with self.assertRaisesRegex(qualification.QualificationError,rf'Slack {method} HTTP {code}') as failure:
                    qualification.slack('fixture-secret-token',method,{'channel':'D1','text':'hello'})
                self.assertNotIn('fixture-secret-token',str(failure.exception))
                self.assertEqual(opener.open.call_count,retries+1)
                self.assertEqual(sleep.call_count,retries)

    def test_captures_the_visible_answer_instead_of_escaped_notification_text(self):
        text='WARNING: observed 450 > 225. https://example.org/?a=1&b=2'
        message={'ts':'2.1','user':'UM','text':'Short notification &amp; fallback',
            'blocks':[{'type':'rich_text','elements':[{'type':'rich_text_section',
                'elements':[{'type':'text','text':text}]}]}]}
        with patch.object(qualification,'slack',return_value={'messages':[{'ts':'1.1'},{'ts':'1.2','user':'OTHER','text':'Partial [Some characters are omitted from this notification.]'},message]}):
            result=qualification.wait_reply('bot','D1','1.1','UM',10)
        self.assertEqual(result[0]['text'],text)
        self.assertEqual(result[0]['notification_text'],message['text'])
        self.assertEqual(result[0]['blocks'],message['blocks'])
        self.assertEqual(qualification.message_text({'text':'a &gt; b &amp; c &lt; d'}),'a > b & c < d')
        self.assertEqual(qualification.message_text({'text':'fallback','blocks':[{'type':'unknown'}]}),'fallback')
        with self.assertRaisesRegex(qualification.QualificationError,'complete visible'):
            qualification.message_text({'text':'Partial [Some characters are omitted from this notification.]',
                                 'blocks':[{'type':'unknown'}]})

    def test_thread_followup_does_not_reuse_an_earlier_answer(self):
        earlier={'ts':'2.1','user':'UM','text':'Partial [Some characters are omitted from this notification.]'}
        progress={'messages':[{'ts':'1.1'},earlier,{'ts':'3.1'},
                              {'ts':'4.1','user':'UM','text':'Thinking:\n> working'}]}
        final={'messages':[{'ts':'1.1'},earlier,{'ts':'3.1','reactions':[
                          {'name':'eyes','users':['UM']}]},
                          {'ts':'4.1','user':'UM','text':'Answer to the follow-up'}]}
        with patch.object(qualification,'slack',side_effect=[progress,final]),patch.object(qualification.time,'sleep'):
            self.assertEqual(qualification.wait_reply('token','D1','1.1','UM',10,after='3.1'),
                             [{'ts':'4.1','text':'Answer to the follow-up'}])
        with patch.object(qualification,'slack',return_value={'messages':[],'has_more':True}):
            with self.assertRaisesRegex(qualification.QualificationError,'exceeds'):
                qualification.wait_reply('token','D1','1.1','UM',10,after='3.1')
        with patch.object(qualification,'slack',return_value={'messages':[], 'response_metadata':{'next_cursor':'next'}}):
            with self.assertRaisesRegex(qualification.QualificationError,'exceeds'):
                qualification.wait_reply('token','D1','1.1','UM',10,after='3.1')

    def test_thread_followup_waits_for_maples_completion_before_using_file_notice(self):
        source={'ts':'3.1','reactions':[{'name':'eyes','users':['UM']}]}
        notice={'ts':'4.1','user':'UM','text':'The full response is attached as a file.'}
        pending={'messages':[{'ts':'1.1'},source,notice]}
        other_user={'messages':[{'ts':'1.1'},
            {'ts':'3.1','reactions':[{'name':'white_check_mark','users':['OTHER']}]},notice]}
        preview='Result'+qualification.FULL_FILE_NOTICE
        finished={'messages':[{'ts':'1.1'},
            {'ts':'3.1','reactions':[{'name':'eyes','users':['UM']}]},notice,
            {'ts':'5.1','user':'UM','text':preview,'files':[{'id':'F123'}]}]}
        with patch.object(qualification,'slack',side_effect=[pending,other_user,finished]) as read, \
                patch.object(qualification.time,'sleep'):
            replies=qualification.wait_reply('token','D1','1.1','UM',10,after='3.1')
        self.assertEqual(read.call_count,3)
        self.assertEqual(replies[-1],{'ts':'5.1','text':preview,'file_ids':['F123']})

    def test_thread_followup_stops_on_maples_failure_reaction(self):
        failed={'messages':[{'ts':'1.1'},{'ts':'3.1','reactions':[{'name':'x','users':['UM']}]},
                            {'ts':'4.1','user':'UM','text':'A partial answer'}]}
        with patch.object(qualification,'slack',return_value=failed):
            with self.assertRaisesRegex(qualification.QualificationError,'without a confirmed final answer'):
                qualification.wait_reply('token','D1','1.1','UM',10,after='3.1')

    def test_thread_followup_does_not_accept_an_answer_without_maples_completion(self):
        pending={'messages':[{'ts':'1.1'},{'ts':'3.1'},
                             {'ts':'4.1','user':'UM','text':'Possibly incomplete'}]}
        with patch.object(qualification,'slack',return_value=pending), \
                patch.object(qualification.time,'monotonic',side_effect=[0,0,11]),patch.object(qualification.time,'sleep'):
            with self.assertRaisesRegex(qualification.QualificationError,'No final Slack reply'):
                qualification.wait_reply('token','D1','1.1','UM',10,after='3.1')

    def test_reads_only_the_slack_file_confirmed_in_the_original_thread(self):
        data = 'Full answer with accents: é'.encode()
        preview = file_preview('Full response ' * 200)
        info = {'file': {'id': 'F123', 'is_external': False, 'size': len(data),
                         'url_private_download': 'https://files.slack.com/files-pri/T1-F123/download/a.txt',
                         'shares': {'private': {'D1': [{'ts': '2.1', 'thread_ts': '1.1'}]}}}}
        seen = []
        class Peer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get('Authorization')))
                if self.path.startswith('/api/conversations.replies?'):
                    body = json.dumps({'ok': True, 'messages': [{'ts': '1.1'},
                        {'ts': '2.1', 'user': 'UM', 'text': preview,
                         'files': [{'id': 'F123', 'url_private': 'do-not-retain'}]}]}).encode()
                elif self.path == '/api/files.info?file=F123':
                    body = json.dumps({'ok': True, **info}).encode()
                elif self.path == '/files-pri/T1-F123/download/a.txt':
                    body = data
                else:
                    self.send_error(404); return
                self.send_response(200); self.end_headers(); self.wfile.write(body)
            def log_message(self, *_args): pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Peer)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        original = urllib.request.build_opener(qualification.NoRedirect())
        def local(request, timeout):
            url = urllib.parse.urlsplit(request.full_url)
            target = f'http://127.0.0.1:{server.server_port}' + url.path
            if url.query: target += '?' + url.query
            redirected = urllib.request.Request(target, headers=dict(request.header_items()))
            return original.open(redirected, timeout=timeout)
        opener = MagicMock(); opener.open.side_effect = local
        try:
            with patch.object(qualification.urllib.request, 'build_opener', return_value=opener):
                reply = qualification.wait_reply('secret-token', 'D1', '1.1', 'UM', 10)[0]
                self.assertEqual(reply, {'ts': '2.1', 'text': preview, 'file_ids': ['F123']})
                result = qualification.read_attachment('secret-token', 'D1', '1.1', reply)
        finally:
            server.shutdown(); thread.join(); server.server_close()
        self.assertEqual(result, {'id': 'F123', 'text': data.decode()})
        self.assertEqual([path.split('?')[0] for path, _token in seen],
                         ['/api/conversations.replies', '/api/files.info', '/files-pri/T1-F123/download/a.txt'])
        self.assertTrue(all(token == 'Bearer secret-token' for _path, token in seen))

    def test_rejects_untrusted_or_wrong_thread_files_without_downloading(self):
        base = {'id': 'F123', 'is_external': False, 'size': 4,
                'url_private_download': 'https://files.slack.com/files-pri/T1-F123/download/a.txt',
                'shares': {'private': {'D1': [{'ts': '2.1', 'thread_ts': '1.1'}]}}}
        cases = [
            {'is_external': True}, {'mode': 'external'}, {'filetype': 'remote'},
            {'url_private_download': 'https://files.slack.com.evil.example/a'},
            {'url_private_download': 'https://files.slack.com@evil.example/a'},
            {'url_private_download': 'http://files.slack.com/a'},
            {'shares': {'private': {'D1': [{'ts': '2.1', 'thread_ts': '9.9'}]}}},
            {'shares': {'private': {'D2': [{'ts': '2.1', 'thread_ts': '1.1'}]}}},
            {'size': qualification.MAX_RESPONSE_BYTES + 1},
        ]
        for change in cases:
            file = copy.deepcopy(base); file.update(change)
            with self.subTest(change=change), patch.object(qualification, 'slack', return_value={'file': file}), \
                    patch.object(qualification.urllib.request, 'build_opener') as opener:
                with self.assertRaises(qualification.QualificationError):
                    qualification.read_attachment('secret-token', 'D1', '1.1', {'ts': '2.1', 'file_ids': ['F123']})
                opener.assert_not_called()
        for ids in ([], ['F123', 'F456'], ['../F123'], [None]):
            with self.subTest(ids=ids), patch.object(qualification, 'slack') as api:
                with self.assertRaises(qualification.QualificationError):
                    qualification.read_attachment('secret-token', 'D1', '1.1', {'ts': '2.1', 'file_ids': ids})
                api.assert_not_called()

    def test_download_does_not_follow_redirects(self):
        requests = []
        class Peer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(302 if self.path == '/file' else 200)
                if self.path == '/file': self.send_header('Location', '/unexpected')
                self.end_headers()
            def log_message(self, *_args): pass
        server = http.server.HTTPServer(('127.0.0.1', 0), Peer)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            opener = urllib.request.build_opener(qualification.NoRedirect())
            with self.assertRaises(urllib.error.HTTPError):
                opener.open(f'http://127.0.0.1:{server.server_port}/file', timeout=5)
            self.assertEqual(requests, ['/file'])
        finally:
            server.shutdown(); thread.join(); server.server_close()

    def test_rejects_incomplete_or_non_utf8_file_bytes(self):
        info = {'file': {'id': 'F123', 'is_external': False, 'size': 4,
                         'url_private_download': 'https://files.slack.com/files-pri/T1-F123/a.txt',
                         'shares': {'private': {'D1': [{'ts': '2.1', 'thread_ts': '1.1'}]}}}}
        for data in (b'abc', b'\xffabc', b'x' * (qualification.MAX_RESPONSE_BYTES + 1)):
            response = io.BytesIO(data); response.status = 200
            opener = MagicMock(); opener.open.return_value = response
            with self.subTest(size=len(data)), patch.object(qualification, 'slack', return_value=info), \
                    patch.object(qualification.urllib.request, 'build_opener', return_value=opener):
                with self.assertRaises(qualification.QualificationError):
                    qualification.read_attachment('secret-token', 'D1', '1.1', {'ts': '2.1', 'file_ids': ['F123']})

    def test_oversized_progress_cannot_be_hidden_by_a_later_final_answer(self):
        progress = {'messages': [{'ts': '1.1'}, {'ts': '2.1', 'user': 'UM',
                                  'text': 'Thinking:\n> ' + 'x' * 1024}]}
        final = {'messages': [{'ts': '1.1'}, {'ts': '2.1', 'user': 'UM', 'text': 'Done'}]}
        with patch.object(qualification, 'slack', side_effect=[progress, final]) as read:
            with self.assertRaisesRegex(qualification.QualificationError, 'over the message limit'):
                qualification.wait_reply('token', 'D1', '1.1', 'UM', 10, after='1.1')
            self.assertEqual(read.call_count, 1)
