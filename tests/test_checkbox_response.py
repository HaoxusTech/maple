"""Reject unclassified provider envelopes before raw audit capture."""

import json
import unittest

from maple.checkbox_response import is_classified_response, reasoning_response_span
from test_checkbox_model import provider


class CheckBoxResponseTest(unittest.TestCase):
    def test_known_tool_free_decision_and_counter_metadata_are_classified(self):
        value=json.loads(provider(reasoning_content=None,refusal=None,tool_calls=[]))
        value.update({'id':'chatcmpl-fixture','object':'chat.completion','created':1,'model':'fixture/model',
                      'system_fingerprint':None,'usage':{'prompt_tokens':10,'completion_tokens':3,'total_tokens':13,
                      'prompt_tokens_details':{'cached_tokens':0},
                      'completion_tokens_details':{'reasoning_tokens':0}}})
        value['choices'][0].update({'index':0,'logprobs':None})
        value['choices'][0]['provider_specific_fields']={}
        value['choices'][0]['message']['provider_specific_fields']={'refusal':None}
        self.assertTrue(is_classified_response(json.dumps(value).encode()))

    def test_reasoning_unknown_and_invalid_envelopes_are_not_classified(self):
        invalid=[provider(reasoning_content='fixture-hidden'),provider(content='not a decision'),
                 provider(tool_calls=[{'id':'fixture'}]),b'{"choices":[],"choices":[]}',b'not-json',b'\xff',
                 b'',b' '*(1024*1024+1),None]
        for path,value in (('unknown_top','fixture'),('usage',{'reasoning_text':'fixture'}),
                           ('created',True),('id','unsafe whitespace')):
            body=json.loads(provider()); body[path]=value; invalid.append(json.dumps(body).encode())
        body=json.loads(provider()); body['choices'][0]['unknown']='fixture'; invalid.append(json.dumps(body).encode())
        body=json.loads(provider()); body['choices'][0]['message']['provider_specific_fields']={'reasoning_content':'fixture'}
        invalid.append(json.dumps(body).encode())
        for raw in invalid:
            with self.subTest(index=invalid.index(raw)): self.assertFalse(is_classified_response(raw))

    def test_known_reasoning_span_preserves_surrounding_original_bytes(self):
        marker='fixture ☃ "hidden"'
        value=json.loads(provider(reasoning_content=marker))
        raw=json.dumps(value,ensure_ascii=False,indent=2).encode('utf-8')
        start,end=reasoning_response_span(raw)
        self.assertEqual(json.loads(raw[start:end]),marker)
        self.assertTrue(is_classified_response(raw[:start]+b'null'+raw[end:]))
        self.assertNotIn(marker.encode('utf-8'),raw[:start]+raw[end:])
        value['unknown']='unclassified'; raw=json.dumps(value).encode()
        self.assertIsNone(reasoning_response_span(raw))
        self.assertIsNone(reasoning_response_span(provider(reasoning_content=None)))
        self.assertIsNone(reasoning_response_span(provider(reasoning_content={'unexpected':'fixture'})))


if __name__=='__main__': unittest.main()
