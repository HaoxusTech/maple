"""Exercise audit gaps and exclusion at the response capture boundary."""

import base64
import hashlib
import json
import unittest

from maple.model_limits import MAX_REQUEST_BYTES
from maple.model_response_capture import ModelResponseCapture


class Audit:
    def __init__(self): self.rows=[]; self.fail=None
    async def record(self, kind, raw):
        if kind==self.fail: raise OSError('audit unavailable')
        self.rows.append((kind,json.loads(raw)))


class ResponseCaptureTest(unittest.IsolatedAsyncioTestCase):
    async def test_consecutive_unclassified_frames_keep_lengths_and_evidence_order(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                   request=b'{"model":"local-qwen"}')
        unknown=[('data: '+json.dumps({'type':'unknown','secret':'private-'+str(i)})+'\n\n').encode()
                 for i in range(4)]
        visible=(b'data: {"type":"response.output_text.delta","item_id":"item-1",'
                 b'"output_index":0,"content_index":0,"delta":"visible","model":"local-qwen"}\n\n')
        await capture.feed(b''.join(unknown[:2])+visible+b''.join(unknown[2:])); await capture.finish()
        retained=[(kind,row) for kind,row in audit.rows if kind in
                  ('model_http_response_capture_gap','model_http_response_event')]
        self.assertEqual([kind for kind,_ in retained],['model_http_response_capture_gap',
                         'model_http_response_event','model_http_response_capture_gap'])
        self.assertEqual(retained[0][1]['frame_bytes'],[len(frame) for frame in unknown[:2]])
        self.assertEqual(retained[2][1]['frame_bytes'],[len(frame) for frame in unknown[2:]])
        self.assertEqual(retained[0][1]['bytes'],sum(map(len,unknown[:2])))
        self.assertEqual(base64.b64decode(retained[1][1]['raw_base64']),visible)
        self.assertNotIn('private-',repr(audit.rows))
        self.assertTrue(any(kind=='model_http_response_capture_incomplete' for kind,_ in audit.rows))

    async def test_unclassified_batch_is_bounded_and_audited_before_return(self):
        frame=b'data: {"type":"unknown"}\n\n'
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream')
        await capture.feed(frame*513)
        gaps=[row for kind,row in audit.rows if kind=='model_http_response_capture_gap']
        self.assertEqual([len(row['frame_bytes']) for row in gaps],[512,1])
        self.assertEqual(sum(row['bytes'] for row in gaps),len(frame)*513)
        failed=Audit(); failed.fail='model_http_response_capture_gap'
        capture=ModelResponseCapture(failed,'request',content_type='text/event-stream')
        with self.assertRaises(OSError): await capture.feed(frame*2)

    async def test_unclassified_batches_preserve_usage_record_order(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream')
        unknown=b'data: {"type":"unknown"}\n\n'
        usage=b'data: {"type":"response.completed","response":{"usage":{"input_tokens":7,"output_tokens":2}}}\n\n'
        await capture.feed(unknown+usage+unknown); await capture.finish()
        rows=[(kind,row) for kind,row in audit.rows if kind in
              ('model_http_response_capture_gap','model_http_response_usage')]
        self.assertEqual([kind for kind,_ in rows],['model_http_response_capture_gap',
                         'model_http_response_usage','model_http_response_capture_gap'])
        self.assertEqual(rows[0][1]['frame_bytes'],[len(unknown)])
        self.assertEqual(rows[1][1]['input_tokens'],7)
        self.assertEqual(rows[2][1]['frame_bytes'],[len(usage),len(unknown)])

    async def test_visible_delta_projection_excludes_provider_fields_and_reports_gap(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                   request=b'{"model":"local-qwen"}')
        value={'type':'response.output_text.delta','item_id':'item-1','output_index':0,'content_index':0,
               'delta':'visible Ω', 'model':'local-qwen', 'obfuscation':'private-obfuscation',
               'safety_buffering':{'private':'private-buffer'}}
        frame=b'data: '+json.dumps(value,ensure_ascii=False).encode()+b'\n\n'
        await capture.feed(frame[:43]); await capture.feed(frame[43:]); await capture.finish()
        records=[row for kind,row in audit.rows if kind=='model_http_response_projected']
        self.assertEqual(len(records),1)
        self.assertEqual(records[0]['projection']['delta'],'visible Ω')
        self.assertEqual(records[0]['omitted_fields'],['obfuscation','safety_buffering'])
        self.assertEqual(records[0]['source_sha256'],hashlib.sha256(frame).hexdigest())
        self.assertNotIn('private-obfuscation',repr(audit.rows))
        self.assertNotIn('private-buffer',repr(audit.rows))
        self.assertTrue(any(kind=='model_http_response_capture_gap' for kind,_ in audit.rows))
        self.assertTrue(any(kind=='model_http_response_capture_incomplete' for kind,_ in audit.rows))
        self.assertFalse(any(kind=='model_http_response_event' for kind,_ in audit.rows))

    async def test_delta_projection_refuses_ambiguous_or_unrecognized_fields(self):
        base={'type':'response.output_text.delta','item_id':'item-1','output_index':0,'content_index':0,
              'delta':'do-not-retain', 'model':'local-qwen', 'obfuscation':'private-field'}
        bad=[{**base,'unexpected':'private-extra'}, {**base,'model':'different-model'},
             {**base,'item_id':'private words'}, {**base,'type':'response.reasoning_text.delta'},
             {**base,'delta':{'value':'private-nested'}}]
        frames=[b'data: '+json.dumps(value).encode()+b'\n\n' for value in bad]
        frames += [b'event: response.reasoning_text.delta\ndata: '+json.dumps(base).encode()+b'\n\n',
                   b'data: {"type":"response.output_text.delta","type":"response.reasoning_text.delta",'
                   b'"obfuscation":"private-field"}\n\n']
        for frame in frames:
            with self.subTest(frame=frame):
                audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                           request=b'{"model":"local-qwen"}')
                await capture.feed(frame); await capture.finish()
                self.assertFalse(any(kind=='model_http_response_projected' for kind,_ in audit.rows))
                self.assertNotIn('do-not-retain',repr(audit.rows))
                self.assertTrue(any(kind=='model_http_response_capture_gap' for kind,_ in audit.rows))

    async def test_visible_delta_projection_requires_successful_audit(self):
        audit=Audit(); audit.fail='model_http_response_projected'
        capture=ModelResponseCapture(audit,'request',content_type='text/event-stream')
        event={'type':'response.output_text.delta','item_id':'item','output_index':0,
               'content_index':0,'delta':'visible','obfuscation':'private'}
        with self.assertRaises(OSError):
            await capture.feed(b'data: '+json.dumps(event).encode()+b'\n\n')

    async def test_provider_usage_is_recorded_without_response_contents_or_claiming_full_capture(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream')
        event={'type':'response.completed','response':{
            'usage':{'input_tokens':123,'output_tokens':17},'output':['synthetic private response']}}
        raw=('data: '+json.dumps(event)+'\n\n').encode()
        await capture.feed(raw[:25]); await capture.feed(raw[25:]); await capture.finish()
        usage=[row for kind,row in audit.rows if kind=='model_http_response_usage']
        self.assertEqual(usage,[{'request_id':'request','source':'provider_reported',
                                 'input_tokens':123,'output_tokens':17}])
        self.assertIn('unclassified_sse',[row.get('reason') for _,row in audit.rows])
        self.assertNotIn('synthetic private response',repr(audit.rows))

    async def test_invalid_usage_does_not_become_a_metric(self):
        for count in (-1, True, '123', 100000001):
            audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream')
            event={'type':'response.completed','response':{'usage':{'input_tokens':count,'output_tokens':1}}}
            await capture.feed(('data: '+json.dumps(event)+'\n\n').encode()); await capture.finish()
            self.assertFalse(any(kind=='model_http_response_usage' for kind,_ in audit.rows))

    async def test_unknown_non_sse_and_incomplete_are_reported_without_raw_content(self):
        for content_type,chunks,reason in (
            ('application/json',[b'{"secret":"unknown"}'],'content_not_fully_classified'),
            ('text/event-stream',[b'data: {"type":"unknown","value":"unknown"}\n\n'],'unclassified_sse'),
            ('text/event-stream',[b'data: {"type":"unknown"'],'incomplete_sse'),
            ('text/event-stream',[b'data: \xff\n\n'],'invalid_or_oversized_sse'),
        ):
            with self.subTest(reason=reason):
                audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type=content_type)
                for chunk in chunks: await capture.feed(chunk)
                await capture.finish()
                self.assertIn(reason,[row.get('reason') for _,row in audit.rows])
                self.assertTrue(any(kind=='model_http_response_capture_incomplete' for kind,_ in audit.rows))
                self.assertNotIn('secret',repr(audit.rows)); self.assertNotIn('unknown"}',repr(audit.rows))
                self.assertFalse(any('raw_base64' in row for _,row in audit.rows))

    async def test_recognized_event_record_failure_is_not_silenced(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream')
        audit.fail='model_http_response_event'
        event=(b'data: {"type":"response.output_text.delta","item_id":"id",'
               b'"output_index":0,"content_index":0,"sequence_number":1,"delta":"hello"}\n\n')
        with self.assertRaises(OSError): await capture.feed(event)

    async def test_unstructured_item_identifier_does_not_qualify_as_raw_output(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream')
        event=(b'data: {"type":"response.output_text.delta","item_id":"private words",'
               b'"output_index":0,"content_index":0,"sequence_number":1,"delta":"hello"}\n\n')
        await capture.feed(event); await capture.finish()
        self.assertTrue(any(kind=='model_http_response_capture_gap' for kind,_ in audit.rows))
        self.assertNotIn('private words',repr(audit.rows))

    async def test_requested_model_alias_allows_exact_action_but_not_mismatched_model(self):
        audit=Audit(); request=b'{"model":"local-qwen","input":"fixture"}'
        capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',request=request)
        item={'type':'function_call','id':'item-1','call_id':'call-1','name':'exec_command',
              'arguments':'{"cmd":"echo fixture"}','status':'completed'}
        event={'type':'response.output_item.done','item':item,'output_index':0,
               'sequence_number':2,'model':'local-qwen'}
        frame=lambda value: b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n'
        accepted=frame(event)
        await capture.feed(accepted)
        await capture.feed(frame({**event,'model':'different-model',
                                  'item':{**item,'arguments':'private-mismatch'}}))
        reasoning={'type':'response.reasoning_text.delta','item_id':'item-2','output_index':0,
                   'content_index':0,'sequence_number':3,'delta':'private-reasoning','model':'local-qwen'}
        await capture.feed(frame(reasoning)); await capture.finish()
        retained=[row for kind,row in audit.rows if kind=='model_http_response_event']
        self.assertEqual(len(retained),1)
        self.assertEqual(base64.b64decode(retained[0]['raw_base64']),accepted)
        self.assertTrue(any(kind=='model_http_response_excluded' for kind,_ in audit.rows))
        self.assertTrue(any(kind=='model_http_response_capture_gap' for kind,_ in audit.rows))
        self.assertNotIn('private-mismatch',repr(audit.rows))
        self.assertNotIn('private-reasoning',repr(audit.rows))

    async def test_model_alias_is_retained_at_the_worker_request_limit(self):
        prefix=b'{"model":"local-qwen","input":"'; suffix=b'"}'
        request=prefix+b'x'*(MAX_REQUEST_BYTES-len(prefix)-len(suffix))+suffix
        self.assertEqual(len(request),MAX_REQUEST_BYTES)
        capture=ModelResponseCapture(Audit(),'request',content_type='text/event-stream',request=request)
        self.assertEqual(capture.requested_model,'local-qwen')
        oversized=ModelResponseCapture(Audit(),'request',content_type='text/event-stream',request=request+b' ')
        self.assertIsNone(oversized.requested_model)

    async def test_ambiguous_or_unsafe_requested_alias_does_not_authorize_response_content(self):
        for request in (b'{"model":"local-qwen","model":"other"}',b'{"model":"private words"}',
                        b'{"model":null}',b'not-json'):
            with self.subTest(request=request):
                audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',request=request)
                event={'type':'response.output_text.delta','item_id':'item-1','output_index':0,'content_index':0,
                       'sequence_number':1,'model':'local-qwen','delta':'private-fixture-output'}
                await capture.feed(b'data: '+json.dumps(event).encode()+b'\n\n'); await capture.finish()
                self.assertFalse(any(kind=='model_http_response_event' for kind,_ in audit.rows))
                self.assertTrue(any(kind=='model_http_response_capture_gap' for kind,_ in audit.rows))
                self.assertNotIn('private-fixture-output',repr(audit.rows))

    async def test_added_tool_without_sequence_is_retained_as_observed(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                   request=b'{"model":"local-qwen"}')
        item={'type':'function_call','id':'item-1','call_id':'call-1','name':'exec_command',
              'arguments':'{"cmd":"echo fixture"}','status':'in_progress'}
        value={'type':'response.output_item.added','item':item,'output_index':0,'model':'local-qwen'}
        raw=b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n'
        await capture.feed(raw); await capture.finish()
        retained=[row for kind,row in audit.rows if kind=='model_http_response_event']
        self.assertEqual(len(retained),1)
        self.assertEqual(base64.b64decode(retained[0]['raw_base64']),raw)

    async def test_visible_output_without_sequence_is_retained_exactly(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                   request=b'{"model":"local-qwen"}')
        value={'type':'response.output_text.delta','item_id':'item-1','output_index':0,'content_index':0,
               'delta':'visible fixture','model':'local-qwen'}
        raw=b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n'
        await capture.feed(raw); await capture.finish()
        retained=[row for kind,row in audit.rows if kind=='model_http_response_event']
        self.assertEqual(len(retained),1)
        self.assertEqual(base64.b64decode(retained[0]['raw_base64']),raw)

    async def test_unsequenced_action_arguments_and_visible_parts_are_retained_exactly(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                   request=b'{"model":"local-qwen"}')
        values=[{'type':'response.function_call_arguments.delta','item_id':'item-1','output_index':0,
                 'delta':'{"cmd":"echo fixture"}','model':'local-qwen'},
                {'type':'response.content_part.done','item_id':'item-2','output_index':1,'content_index':0,
                 'part':{'type':'output_text','text':'visible fixture','annotations':[]},'model':'local-qwen'}]
        frames=[b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n' for value in values]
        wire=b''.join(frames)
        await capture.feed(wire[:31]); await capture.feed(wire[31:]); await capture.finish()
        retained=[row for kind,row in audit.rows if kind=='model_http_response_event']
        self.assertEqual([base64.b64decode(row['raw_base64']) for row in retained],frames)
        self.assertEqual([row['category'] for row in retained],['tool_arguments','output_part'])
        self.assertFalse(any(kind=='model_http_response_capture_gap' for kind,_ in audit.rows))

    async def test_assistant_message_phases_are_retained_without_exposing_unknown_fields(self):
        part={'type':'output_text','text':'visible fixture','annotations':[]}
        base={'type':'message','id':'item-1','role':'assistant','status':'completed','content':[part]}
        frames=[]
        for phase in ('commentary','final_answer',None):
            value={'type':'response.output_item.done','item':{**base,'phase':phase},
                   'output_index':0,'sequence_number':1,'model':'local-qwen'}
            frames.append(b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n')
        invalid={'type':'response.output_item.done','item':{**base,'phase':'PRIVATE-REASONING'},
                 'output_index':0,'sequence_number':2,'model':'local-qwen'}
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                   request=b'{"model":"local-qwen"}')
        await capture.feed(b''.join(frames)+b'data: '+json.dumps(invalid).encode()+b'\n\n')
        await capture.finish()
        retained=[row for kind,row in audit.rows if kind=='model_http_response_event']
        self.assertEqual([base64.b64decode(row['raw_base64']) for row in retained],frames)
        self.assertNotIn('PRIVATE-REASONING',repr(audit.rows))
        self.assertTrue(any(kind=='model_http_response_capture_gap' for kind,_ in audit.rows))
        self.assertTrue(any(kind=='model_http_response_capture_incomplete' for kind,_ in audit.rows))

    async def test_completed_visible_message_without_logprobs_is_retained_exactly(self):
        audit=Audit(); capture=ModelResponseCapture(audit,'request',content_type='text/event-stream',
                                                   request=b'{"model":"local-qwen"}')
        part={'type':'output_text','text':'visible fixture','annotations':[]}
        item={'type':'message','id':'item-1','role':'assistant','status':'completed','content':[part]}
        value={'type':'response.output_item.done','item':item,'output_index':0,
               'sequence_number':1,'model':'local-qwen'}
        raw=b'data: '+json.dumps(value,separators=(',',':')).encode()+b'\n\n'
        await capture.feed(raw); await capture.finish()
        retained=[row for kind,row in audit.rows if kind=='model_http_response_event']
        self.assertEqual(len(retained),1)
        self.assertEqual(base64.b64decode(retained[0]['raw_base64']),raw)
