"""Preserve declared JSON response outcomes without capturing reasoning items."""

import base64
import json
import unittest

from maple.json_response_capture import select
from maple.model_response_capture import ModelResponseCapture


class Audit:
    def __init__(self): self.rows=[]; self.fail=None
    async def record(self,kind,raw):
        if self.fail==kind: raise OSError('audit unavailable')
        self.rows.append((kind,json.loads(raw)))


class JsonResponseTest(unittest.IsolatedAsyncioTestCase):
    async def test_exact_visible_and_tool_spans_survive_split_chunks(self):
        raw=(b'{ "status":"completed", "output":['
             b'{"type":"reasoning","summary":[{"text":"PRIVATE-REASONING"}]},'
             b'{"type":"message","role":"assistant","status":"completed",'
             b'"content":[{"type":"output_text","text":"visible \\u03a9", "annotations":[]}]},'
             b'{ "type":"function_call", "call_id":"call-1", "name":"exec_command",'
             b' "arguments":"{\\"cmd\\":\\"create file\\"}", "status":"completed"}]}')
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='application/json; charset=utf-8')
        for chunk in (raw[:19],raw[19:70],raw[70:]): await capture.feed(chunk)
        await capture.finish()
        rows=[row for kind,row in audit.rows if kind=='model_http_response_json_value']
        self.assertEqual([row['category'] for row in rows],['output_text','tool_item'])
        self.assertEqual(base64.b64decode(rows[0]['raw_json_base64']),b'"visible \\u03a9"')
        self.assertEqual(json.loads(base64.b64decode(rows[1]['raw_json_base64']))['arguments'],
                         '{"cmd":"create file"}')
        self.assertTrue(any(kind=='model_http_response_excluded' and row['category']=='reasoning_item'
                            for kind,row in audit.rows))
        self.assertTrue(any(kind=='model_http_response_capture_incomplete' for kind,_ in audit.rows))
        self.assertNotIn('PRIVATE-REASONING',repr(audit.rows))
        self.assertNotIn(base64.b64encode(b'PRIVATE-REASONING').decode(),repr(audit.rows))

    async def test_invalid_truncated_oversize_and_audit_failure_are_explicit(self):
        for raw in (b'{"output": [',b'{"output":[],"output":[]}',b'{"output":null}'):
            audit=Audit(); capture=ModelResponseCapture(audit,'id',content_type='application/json')
            await capture.feed(raw); await capture.finish()
            self.assertTrue(any(row.get('reason')=='invalid_or_unsupported_json' for _,row in audit.rows))
        audit=Audit(); capture=ModelResponseCapture(audit,'id',content_type='application/json')
        await capture.feed(b'x'*(8*1024*1024+1)); await capture.finish()
        self.assertTrue(any(row.get('reason')=='oversized_json' for _,row in audit.rows))
        audit=Audit(); audit.fail='model_http_response_json_value'
        capture=ModelResponseCapture(audit,'id',content_type='application/json')
        await capture.feed(b'{"output":[{"type":"message","role":"assistant","status":"completed",'
                           b'"content":[{"type":"output_text","text":"hello"}]}]}')
        with self.assertRaises(OSError): await capture.finish()

    def test_unknown_or_malformed_items_are_not_captured_as_known_output(self):
        cases=[
            {'type':'message','role':'user','status':'completed','content':[{'type':'output_text','text':'bad'}]},
            {'type':'message','role':'assistant','status':'completed','hidden':'bad',
             'content':[{'type':'output_text','text':'bad'}]},
            {'type':'message','role':'assistant','status':'completed',
             'content':[{'type':'output_text','text':'bad','annotations':[{'text':'hidden'}]}]},
            {'type':'function_call','call_id':'bad id','name':'exec','arguments':'bad'},
            {'type':'function_call','call_id':'call','name':'exec','arguments':'bad','hidden':'private'},
        ]
        for item in cases:
            with self.subTest(item=item):
                selected,reasoning=select(json.dumps({'output':[item]}).encode())
                self.assertEqual((selected,reasoning),((),()))
