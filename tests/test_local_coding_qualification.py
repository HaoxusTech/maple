"""Fixture diagnostics do not print unclassified model or tool text."""

import contextlib
import io
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts.qualify_local_codex_roles import print_fixture_summary, qualify
from scripts.qualify_local_coding_roles import compare_tool_sequences


class LocalCodingQualificationTest(unittest.TestCase):
    def test_backend_pin_is_checked_at_the_configured_loopback_endpoint(self):
        opened=[]
        class Opener:
            def open(self,url,timeout):
                opened.append(url)
                if url.endswith('/api/version'): return io.BytesIO(b'{"version":"0.40.13"}')
                return io.BytesIO(b'{"models":[{"name":"fixture","digest":"wrong"}]}')
        with patch('scripts.qualify_local_codex_roles.urllib.request.build_opener',return_value=Opener()):
            with self.assertRaisesRegex(RuntimeError,'model digest'):
                qualify('fixture-image',Path('/fixture'),backend='fixture',backend_digest='a'*64,
                        backend_api_base='http://127.0.0.1:11436',native_no_truncate=True)
        self.assertEqual(opened,['http://127.0.0.1:11436/api/version','http://127.0.0.1:11436/api/tags'])

    def test_backend_endpoint_stays_loopback_only(self):
        with patch('scripts.qualify_local_codex_roles.urllib.request.build_opener') as opener:
            with self.assertRaisesRegex(ValueError,'loopback'):
                qualify('fixture-image',Path('/fixture'),backend_api_base='http://example.org:11436',
                        native_no_truncate=True)
            opener.assert_not_called()

    def test_proxy_requires_an_explicit_upstream_and_direct_backend_cannot_use_another_port(self):
        with patch('scripts.qualify_local_codex_roles.urllib.request.build_opener') as opener:
            with self.assertRaisesRegex(ValueError,'explicit upstream'):
                qualify('fixture-image',Path('/fixture'),
                        backend_api_base='http://127.0.0.1:11436/'+'a'*32+'/v1')
            with self.assertRaisesRegex(ValueError,'inspection endpoint'):
                qualify('fixture-image',Path('/fixture'),backend_api_base='http://127.0.0.1:11436',
                        backend_inspection_base='http://127.0.0.1:11435',native_no_truncate=True)
            opener.assert_not_called()

    def test_trusted_fixture_proxy_checks_its_explicit_upstream(self):
        opened=[]
        class Opener:
            def open(self,url,timeout):
                opened.append(url)
                if url.endswith('/api/version'): return io.BytesIO(b'{"version":"0.40.13"}')
                return io.BytesIO(b'{"models":[]}')
        with patch('scripts.qualify_local_codex_roles.urllib.request.build_opener',return_value=Opener()):
            with self.assertRaisesRegex(RuntimeError,'model digest'):
                qualify('fixture-image',Path('/fixture'),backend='fixture',backend_digest='a'*64,
                        backend_api_base='http://127.0.0.1:11436/'+'a'*32+'/v1',
                        backend_inspection_base='http://127.0.0.1:11435')
        self.assertEqual(opened,['http://127.0.0.1:11435/api/version','http://127.0.0.1:11435/api/tags'])

    def test_only_typed_summary_fields_are_printed(self):
        output=io.StringIO()
        text=('private response text\n'
              'Fixture commands: [{"command":"private command"}]\n'
              'Fixture outcome: {"completed_commands":1,"worker_tests_passed":true,'
              '"independent_tests_passed":false,"tests_unchanged":true,"timed_out":false}\n'
              'Fixture outcome: {"completed_commands":true,"worker_tests_passed":true,'
              '"independent_tests_passed":false,"tests_unchanged":true,"timed_out":false}\n'
              'Fixture final shape: {"characters":7,"mentions_inability":false,'
              '"contains_code_fence":false,"other":"private"}\n'
              'Fixture model events: {"function_item":true,"text_event":false,"unknown_event":false,'
              '"original_seen":true,"denied":true,"tools_offered":true,"function_tools_max":2,'
              '"custom_tools_max":0,"other_tools_max":0}\n')
        with contextlib.redirect_stdout(output): print_fixture_summary(text)
        value=output.getvalue()
        self.assertEqual(value.count('Fixture outcome:'),1)
        self.assertNotIn('private',value)
        self.assertNotIn('Fixture final shape:',value)
        self.assertEqual(value.count('Fixture model events:'),1)

    def test_private_fingerprints_are_collected_without_printing(self):
        fingerprint='a'*64; seen=[]; output=io.StringIO()
        with contextlib.redirect_stdout(output):
            print_fixture_summary('Fixture private fingerprints: {"values":["'+fingerprint+'"],"truncated":false}\n',seen.append)
        self.assertEqual(seen,[{'values':[fingerprint],'truncated':False}]); self.assertEqual(output.getvalue(),'')
        with contextlib.redirect_stdout(output):
            print_fixture_summary('Fixture private fingerprints: {"values":["private text"],"truncated":false}\n',seen.append)
        self.assertEqual(seen,[{'values':[fingerprint],'truncated':False}]); self.assertEqual(output.getvalue(),'')

    def test_later_tool_mismatch_and_incomplete_sequences_are_not_matches(self):
        a,b,c='a'*64,'b'*64,'c'*64
        self.assertTrue(compare_tool_sequences([a,b],[a,b],review_truncated=False,backend_truncated=False))
        self.assertFalse(compare_tool_sequences([a,b],[a,c],review_truncated=False,backend_truncated=False))
        self.assertFalse(compare_tool_sequences([a,b],[a],review_truncated=False,backend_truncated=False))
        self.assertIsNone(compare_tool_sequences([a],[a],review_truncated=True,backend_truncated=False))
        self.assertIsNone(compare_tool_sequences([a],[a],review_truncated=False,backend_truncated=True))
        self.assertIsNone(compare_tool_sequences([],[],review_truncated=False,backend_truncated=False))

    def test_tool_delivery_summary_rejects_content_and_wrong_types(self):
        import json
        output=io.StringIO()
        fields={'calls':1,'exec_calls':1,'patch_calls':0,'other_calls':0,'unoffered_calls':0,
                'invalid_arguments':0,'missing_required':0,'unittest_calls':1,'tool_result_seen':True,
                'tool_result_mentions_error':False,'tool_result_unknown_tool':False,
                'tool_result_bad_arguments':False,'tool_result_running':False,'tool_result_exit_code':True}
        bad={**fields,'private':'model response'}; wrong={**fields,'calls':True}
        text='\n'.join('Fixture tool delivery: '+json.dumps(item) for item in (fields,bad,wrong))
        with contextlib.redirect_stdout(output): print_fixture_summary(text)
        self.assertEqual(output.getvalue().count('Fixture tool delivery:'),1)
        self.assertNotIn('private',output.getvalue())

    def test_capture_gap_summary_accepts_only_fixed_integer_counters(self):
        import json
        output=io.StringIO()
        fields={key:0 for key in ('done_marker','created','in_progress','completed','output_item_added',
            'output_item_done','content_part_added','content_part_done','function_arguments','output_text',
            'reasoning','unsafe_identifiers','other')}
        text='\n'.join('Fixture capture-gap categories: '+json.dumps(value) for value in
                       (fields,{**fields,'private':'model output'},{**fields,'other':True}))
        with contextlib.redirect_stdout(output): print_fixture_summary(text)
        self.assertEqual(output.getvalue().count('Fixture capture-gap categories:'),1)
        self.assertNotIn('private',output.getvalue())
        for label,keys in (
            ('Fixture argument shape: ',('frames','classified','retained','missing_sequence','null_sequence',
             'bad_output_index','bad_item_id','bad_content','extra_fields','model_mismatch')),
            ('Fixture part shape: ',('frames','classified','retained','missing_sequence','null_sequence',
             'bad_output_index','bad_content_index','bad_item_id','invalid_part','extra_fields','model_mismatch'))):
            fields={key:0 for key in keys}; output=io.StringIO()
            text='\n'.join(label+json.dumps(value) for value in
                           (fields,{**fields,'private':'model output'},{**fields,'retained':True}))
            with contextlib.redirect_stdout(output): print_fixture_summary(text)
            self.assertEqual(output.getvalue().count(label),1)
            self.assertNotIn('private',output.getvalue())

    def test_gateway_diagnostics_reject_unclassified_output(self):
        import json
        output=io.StringIO()
        fields={'http_errors':1,'extra_data_errors':1,'input_bad_arguments':2,'input_extra_data':1}
        text='\n'.join('Fixture gateway conversion: '+json.dumps(item)
                       for item in (fields,{**fields,'body':'private'}, {**fields,'http_errors':True}))
        with contextlib.redirect_stdout(output): print_fixture_summary(text)
        self.assertEqual(output.getvalue().count('Fixture gateway conversion:'),1)
        self.assertNotIn('private',output.getvalue())


if __name__=='__main__': unittest.main()
