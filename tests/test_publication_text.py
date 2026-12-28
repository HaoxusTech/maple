"""Text sources and recognizable binary documents share one publication policy."""

import unittest

from maple.publication_text import decode_publication_text
from publication_fixtures import printable_pdf


class PublicationTextTest(unittest.TestCase):
    def test_printable_pdf_headers_are_rejected_without_a_filename(self):
        for prefix in (b'',b' \r\n\t',b'\xef\xbb\xbf\n',b'printable preamble\n'):
            with self.subTest(prefix=prefix),self.assertRaises(ValueError):
                decode_publication_text(prefix+printable_pdf())

    def test_text_can_discuss_pdf_and_include_chart_source(self):
        content='PDF files start with %PDF-1.4 and end with %%EOF.\n```mermaid\ngraph TD\n  A --> B\n```\n'
        self.assertEqual(decode_publication_text(content.encode()),content)
