"""Lossless framing of untrusted model streams; no audit classification."""

import unittest

from maple.response_frames import ResponseFrameError, ResponseFrames


class ResponseFramesTest(unittest.TestCase):
    def test_every_single_split_preserves_frames_fields_and_bytes(self):
        first=(b'\xef\xbb\xbfevent: response.output_text.delta\r\n'
               b'data: {"type":"response.output_text.delta",\r\n'
               b'data: "delta":"\xe2\x98\x83"}\r\n: comment\r\n\r\n')
        second=b'event: response.completed\ndata: {"type":"response.completed"}\n\n'
        stream=first+second
        for split in range(len(stream)+1):
            with self.subTest(split=split):
                parser=ResponseFrames()
                frames=parser.feed(stream[:split])+parser.feed(stream[split:])+parser.finish()
                self.assertEqual([frame.raw for frame in frames],[first,second])
                self.assertEqual(frames[0].fields,(('event','response.output_text.delta'),
                    ('data','{"type":"response.output_text.delta",'),('data','"delta":"☃"}')))
                self.assertEqual(frames[0].comments,(' comment',))

    def test_one_byte_chunks_mixed_line_endings_and_final_cr(self):
        stream=b'event:a\rdata:b\r\r:data\nid: 9\n\nlast:value\r\r'
        parser=ResponseFrames(); frames=[]
        for byte in stream: frames.extend(parser.feed(bytes([byte])))
        frames.extend(parser.finish())
        self.assertEqual(b''.join(frame.raw for frame in frames),stream)
        self.assertEqual([frame.fields for frame in frames],[(('event','a'),('data','b')),
                         (('id','9'),),(('last','value'),)])
        self.assertEqual(frames[1].comments,('data',))

    def test_unknown_and_duplicate_fields_are_not_silently_removed(self):
        raw=b'event: one\nevent: two\nx-hidden: opaque\ndata\ndata:  leading\n\n'
        parser=ResponseFrames(); frame,=parser.feed(raw)
        self.assertEqual(frame.raw,raw)
        self.assertEqual(frame.fields,(('event','one'),('event','two'),('x-hidden','opaque'),
                                      ('data',''),('data',' leading')))
        self.assertEqual(repr(frame),'<ResponseFrame: unclassified>')
        self.assertNotIn('opaque',repr(frame))
        self.assertEqual(parser.finish(),())

    def test_bom_only_first_line_and_empty_events_remain_lossless(self):
        raw=b'\xef\xbb\xbf\n\n\xef\xbb\xbfdata: later\n\n'
        parser=ResponseFrames(); frames=parser.feed(raw)+parser.finish()
        self.assertEqual(b''.join(frame.raw for frame in frames),raw)
        self.assertEqual([frame.fields for frame in frames],[(),(),(('\ufeffdata','later'),)])

    def test_incomplete_invalid_and_oversized_data_fail_closed(self):
        for chunks in ((b'data: unfinished',),(b'data: \xff\n\n',),(b'abcdefghij',)):
            with self.subTest(chunks=chunks):
                parser=ResponseFrames(max_frame_bytes=8)
                with self.assertRaises(ResponseFrameError) as caught:
                    for chunk in chunks: parser.feed(chunk)
                    parser.finish()
                self.assertNotIn('unfinished',str(caught.exception))
                self.assertEqual(parser.buffer,bytearray())
                with self.assertRaises(ResponseFrameError): parser.feed(b'\n')

    def test_invalid_types_and_closed_streams_are_rejected(self):
        for value in (0,-1,True,8*1024*1024+1):
            with self.assertRaises(ValueError): ResponseFrames(max_frame_bytes=value)
        parser=ResponseFrames()
        with self.assertRaises(ResponseFrameError): parser.feed('not bytes')
        parser=ResponseFrames(); self.assertEqual(parser.finish(),())
        with self.assertRaises(ResponseFrameError): parser.finish()
        with self.assertRaises(ResponseFrameError): parser.feed(b'')

    def test_excessive_field_count_fails_even_when_bytes_fit(self):
        parser=ResponseFrames(max_frame_bytes=20000)
        with self.assertRaisesRegex(ResponseFrameError,'too many lines'):
            parser.feed(b'x\n'*4097+b'\n')
        self.assertEqual(parser.buffer,bytearray())


if __name__=='__main__': unittest.main()
