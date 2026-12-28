"""Index exact JSON bytes without classifying or logging the contents."""

import json
import random
import unittest

from maple.json_byte_spans import JsonSpanError, parse_json_spans


def member(node,key):
    return next(item for item in node.members if item.key==key)


class JsonByteSpansTest(unittest.TestCase):
    def test_nested_utf8_and_escaped_values_have_exact_original_offsets(self):
        raw=(' {"雪": [ true, null, -12.30e+4, {"\\u0064elta":"fixture ☃ \\\"x\\\""}],'
             '"user":"reasoning is ordinary user text"} ').encode('utf-8')
        document=parse_json_spans(raw); root=document.root
        self.assertEqual(root.kind,'object'); self.assertEqual(raw[root.start:root.end],raw.strip())
        item=member(root,'雪'); self.assertEqual(raw[item.key_start:item.key_end],'"雪"'.encode('utf-8'))
        values=item.value.elements
        self.assertEqual([raw[value.start:value.end] for value in values[:3]],[b'true',b'null',b'-12.30e+4'])
        hidden=member(values[3],'delta')
        self.assertEqual(raw[hidden.key_start:hidden.key_end],b'"\\u0064elta"')
        self.assertEqual(raw[hidden.value.start:hidden.value.end],b'"fixture \xe2\x98\x83 \\\"x\\\""')
        self.assertEqual(raw[member(root,'user').value.start:member(root,'user').value.end],
                         b'"reasoning is ordinary user text"')
        for value in (document,root,item):
            self.assertNotIn('fixture',repr(value)); self.assertNotIn('reasoning',repr(value))

    def test_duplicate_keys_and_malformed_json_fail_without_input_in_error(self):
        cases=[b'{"secret":"fixture","secret":1}',b'{"a":1,}',b'[1,]',b'{"a" 1}',
               b'"fixture\x00"',b'"\\q"',b'01',b'NaN',b'true false',b'\xff',b'{']
        for raw in cases:
            with self.subTest(index=cases.index(raw)):
                with self.assertRaises(JsonSpanError) as caught: parse_json_spans(raw)
                self.assertNotIn('fixture',str(caught.exception))

    def test_whitespace_empty_containers_and_scalar_types(self):
        raw=b'\n [ {}, [], "", false, null, 0, -0, 1e-2 ] \t'
        root=parse_json_spans(raw).root
        self.assertEqual([value.kind for value in root.elements],
                         ['object','array','string','boolean','null','number','number','number'])
        self.assertEqual([raw[value.start:value.end] for value in root.elements],
                         [b'{}',b'[]',b'""',b'false',b'null',b'0',b'-0',b'1e-2'])

    def test_size_depth_and_node_limits_fail_closed(self):
        with self.assertRaises(JsonSpanError): parse_json_spans(b'"12345"',max_bytes=6)
        with self.assertRaises(JsonSpanError): parse_json_spans(b'['*66+b'0'+b']'*66)
        with self.assertRaises(JsonSpanError): parse_json_spans(b'['+b'0,'*65536+b'0]')
        for value in (0,-1,True,8*1024*1024+1):
            with self.assertRaises(ValueError): parse_json_spans(b'{}',max_bytes=value)
        for value in (b'',None,'{}'):
            with self.assertRaises(JsonSpanError): parse_json_spans(value)

    def test_keys_that_decode_identically_are_duplicates(self):
        with self.assertRaisesRegex(JsonSpanError,'Duplicate'):
            parse_json_spans(b'{"a":1,"\\u0061":2}')

    def test_generated_json_nodes_match_standard_decoder_at_every_span(self):
        generator=random.Random(2026)
        def build(depth):
            if depth and generator.randrange(3)==0:
                return {key:build(depth-1) for key in generator.sample(['雪','x','a"b','\n','🌲'],generator.randrange(5))}
            if depth and generator.randrange(3)==0:
                return [build(depth-1) for _ in range(generator.randrange(5))]
            return generator.choice([None,True,False,0,-12,3.5,'snow ☃','escape "\\\n','reasoning'])
        def verify(raw,node,expected):
            self.assertEqual(json.loads(raw[node.start:node.end]),expected)
            if isinstance(expected,dict):
                self.assertEqual([item.key for item in node.members],list(expected))
                for item in node.members:
                    self.assertEqual(json.loads(raw[item.key_start:item.key_end]),item.key)
                    verify(raw,item.value,expected[item.key])
            elif isinstance(expected,list):
                self.assertEqual(len(node.elements),len(expected))
                for item,value in zip(node.elements,expected): verify(raw,item,value)
        for index in range(100):
            expected=build(4)
            raw=json.dumps(expected,ensure_ascii=bool(index%2),indent=2 if index%3==0 else None).encode('utf-8')
            verify(raw,parse_json_spans(raw).root,expected)


if __name__=='__main__': unittest.main()
