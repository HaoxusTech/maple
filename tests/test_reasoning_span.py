"""Locate a narrow hidden text value while preserving original frame bytes."""

import json
import unittest

from maple.response_classification import reasoning_text_span
from maple.response_frames import ResponseFrames


def make_frame(raw):
    parser=ResponseFrames(); frame,=parser.feed(raw); parser.finish(); return frame


class ReasoningSpanTest(unittest.TestCase):
    def test_exact_utf8_and_escape_bytes_are_the_only_selected_value(self):
        for suffix,content in (('delta','delta'),('done','text')):
            name=f'response.reasoning_text.{suffix}'
            hidden='fixture ☃ with "quotes", a newline\n and a slash \\.'
            value={'item_id':'prefix 🌲','type':name,'output_index':0,'content_index':0,
                   'sequence_number':1,content:hidden}
            data=json.dumps(value,ensure_ascii=False,separators=(',',':')).encode('utf-8')
            raw=b'\xef\xbb\xbfevent: '+name.encode()+b'\r\ndata: '+data+b'\r\n\r\n'
            item=make_frame(raw); span=reasoning_text_span(item)
            self.assertIsNotNone(span)
            expected=json.dumps(hidden,ensure_ascii=False)[1:-1].encode('utf-8')
            self.assertEqual(raw[span.start:span.end],expected)
            preserved=raw[:span.start]+raw[span.end:]
            prefix=b'data: '; body=preserved.split(prefix,1)[1].split(b'\r\n',1)[0]
            result=json.loads(body); self.assertEqual(result[content],'')
            self.assertEqual(result['item_id'],'prefix 🌲')
            self.assertNotIn('fixture',repr(span))

    def test_escaped_keys_whitespace_and_empty_reasoning(self):
        raw=(b'event: response.reasoning_text.delta\n'
             b'data: { "type" : "response.reasoning_text.delta", "item_id":"x",'
             b'"output_index":0,"content_index":0,"sequence_number":1,"\\u0064elta":"" }\n\n')
        span=reasoning_text_span(make_frame(raw))
        self.assertIsNotNone(span); self.assertEqual(span.start,span.end)
        self.assertEqual(raw[span.start-1:span.end+1],b'""')

    def test_data_only_reasoning_span_requires_matching_gateway_model(self):
        name='response.reasoning_text.delta'
        value={'type':name,'item_id':'item','output_index':0,'content_index':0,
               'sequence_number':1,'delta':'fixture "reason" Ω','model':'local-fixture'}
        raw=b'data: '+json.dumps(value,ensure_ascii=True,separators=(',',':')).encode()+b'\r\n\r\n'
        item=make_frame(raw)
        self.assertIsNone(reasoning_text_span(item))
        self.assertIsNone(reasoning_text_span(item,expected_model='other'))
        span=reasoning_text_span(item,expected_model='local-fixture')
        self.assertIsNotNone(span)
        self.assertEqual(raw[span.start:span.end],json.dumps(value['delta'],ensure_ascii=True)[1:-1].encode())
        preserved=raw[:span.start]+raw[span.end:]
        self.assertEqual(json.loads(preserved.split(b'data: ',1)[1])['delta'],'')

    def test_multiline_mixed_unknown_or_forged_shapes_have_no_span(self):
        multi=(b'event: response.reasoning_text.delta\ndata: {"type":"response.reasoning_text.delta",\n'
               b'data: "item_id":"x","output_index":0,"content_index":0,\n'
               b'data: "sequence_number":1,"delta":"fixture"}\n\n')
        output=(b'event: response.output_text.delta\ndata: {"type":"response.output_text.delta",'
                b'"item_id":"x","output_index":0,"content_index":0,"sequence_number":1,"delta":"visible"}\n\n')
        extra=(b'event: response.reasoning_text.delta\ndata: {"type":"response.reasoning_text.delta",'
               b'"item_id":"x","output_index":0,"content_index":0,"sequence_number":1,'
               b'"delta":"fixture","unexpected":"more"}\n\n')
        for raw in (multi,output,extra): self.assertIsNone(reasoning_text_span(make_frame(raw)))
        self.assertIsNone(reasoning_text_span(None))


if __name__=='__main__': unittest.main()
