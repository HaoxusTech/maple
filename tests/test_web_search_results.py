"""Search results are usable without exposing the search engine's page markup."""

import io
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import quote

from maple.web_search_results import SearchResults
from scripts.web_read import run


class SearchResultsTest(unittest.IsolatedAsyncioTestCase):
    async def test_search_extracts_results_across_chunks_and_fetch_remains_binary(self):
        target='https://example.org/article?topic=maple'
        page=(f'<html><script>widget junk</script><a class="result-link" '
              f'href="//duckduckgo.com/l/?uddg={quote(target,safe="")}">A <b>source</b></a>'
              '<td class="result-snippet">Useful &amp; current snippet</td></html>').encode()
        class Client:
            def __init__(self,*args,**kwargs): pass
            async def stream(self,operation,value):
                yield {'type':'start','status':200,'content_type':'text/html','content_encoding':'identity'}
                for i in range(0,len(page),7): yield {'type':'chunk','data':page[i:i+7]}
        output=io.TextIOWrapper(io.BytesIO(),encoding='utf-8',write_through=True)
        with patch('scripts.web_read.WebReadClient',Client),patch('sys.stdout',output),patch('sys.stderr',io.StringIO()):
            status=await run(SimpleNamespace(socket='/web',inkbox_uid=1,operation='search',value='topic'))
        self.assertEqual(status,0)
        result=output.buffer.getvalue().decode()
        self.assertIn('A source\n'+target+'\nUseful & current snippet',result)
        self.assertIn('stale or incomplete',result)
        self.assertNotIn('widget junk',result)
        self.assertNotIn('<html>',result)

        raw=io.TextIOWrapper(io.BytesIO(),encoding='utf-8',write_through=True)
        with patch('scripts.web_read.WebReadClient',Client),patch('sys.stdout',raw),patch('sys.stderr',io.StringIO()):
            status=await run(SimpleNamespace(socket='/web',inkbox_uid=1,operation='fetch',value=target))
        self.assertEqual(status,0)
        self.assertEqual(raw.buffer.getvalue(),page)

    async def test_unrecognized_search_page_fails_instead_of_returning_markup(self):
        class Client:
            def __init__(self,*args,**kwargs): pass
            async def stream(self,operation,value):
                yield {'type':'start','status':200,'content_type':'text/html','content_encoding':'identity'}
                yield {'type':'chunk','data':b'<html>captcha or changed page</html>'}
        output=io.StringIO(); error=io.StringIO()
        with patch('scripts.web_read.WebReadClient',Client),patch('sys.stdout',output),patch('sys.stderr',error):
            status=await run(SimpleNamespace(socket='/web',inkbox_uid=1,operation='search',value='topic'))
        self.assertEqual(status,1)
        self.assertEqual(output.getvalue(),'')
        self.assertIn('response was not recognized; results are unconfirmed',error.getvalue())

    async def test_explicit_empty_search_is_confirmed_and_suggests_a_broader_query(self):
        class Client:
            def __init__(self,*args,**kwargs): pass
            async def stream(self,operation,value):
                yield {'type':'start','status':200,'content_type':'text/html','content_encoding':'identity'}
                page=(b'<div class="no-results__message"><h1>No results found for '
                      b'<strong>fixture query</strong></h1></div>')
                for i in range(0,len(page),7): yield {'type':'chunk','data':page[i:i+7]}
        output=io.StringIO(); error=io.StringIO()
        with patch('scripts.web_read.WebReadClient',Client),patch('sys.stdout',output),patch('sys.stderr',error):
            status=await run(SimpleNamespace(socket='/web',inkbox_uid=1,operation='search',value='fixture query'))
        self.assertEqual(status,0)
        self.assertIn('No search results found',output.getvalue())
        self.assertIn('broader query',output.getvalue())
        self.assertNotIn('<div',output.getvalue())

    async def test_empty_or_contradictory_markers_are_not_reported_as_confirmed_results(self):
        for page in ('<div class="no-results__message"></div>',
                     '<div class="no-results__message">No results found</div>'
                     '<a class="result-link" href="https://example.org/">A source</a>'):
            parser=SearchResults(); parser.feed(page)
            with self.subTest(page=page): self.assertEqual(parser.format(),'')

    def test_challenge_marker_is_html_structure_not_result_text(self):
        parser=SearchResults()
        parser.feed('<a class="result-link" href="https://example.org/">A source</a>'
                    '<td class="result-snippet">Explaining challenge-form</td>')
        self.assertFalse(parser.challenge)
        self.assertIn('Explaining challenge-form',parser.format())
        parser.feed('<form id="challenge-form"></form>')
        self.assertTrue(parser.challenge)
        self.assertEqual(parser.format(),'')

    async def test_non_200_search_response_cannot_confirm_an_empty_result(self):
        class Client:
            def __init__(self,*args,**kwargs): pass
            async def stream(self,operation,value):
                yield {'type':'start','status':202,'content_type':'text/html','content_encoding':'identity'}
                yield {'type':'chunk','data':b'<div class="no-results__message">No results found</div>'}
        output=io.StringIO(); error=io.StringIO()
        with patch('scripts.web_read.WebReadClient',Client),patch('sys.stdout',output),patch('sys.stderr',error):
            status=await run(SimpleNamespace(socket='/web',inkbox_uid=1,operation='search',value='fixture query'))
        self.assertEqual(status,1)
        self.assertEqual(output.getvalue(),'')

    async def test_read_marks_truncated_text_and_preserves_final_source(self):
        class Client:
            def __init__(self,*args,**kwargs): pass
            async def stream(self,operation,value):
                if operation!='fetch': raise AssertionError('Read must use the existing fetch relay')
                yield {'type':'start','status':200,'url':'https://example.org/final',
                       'content_type':'text/plain; charset=utf-8','content_encoding':'identity'}
                yield {'type':'chunk','data':b'a'*20000}
        output=io.StringIO()
        with patch('scripts.web_read.WebReadClient',Client),patch('sys.stdout',output),patch('sys.stderr',io.StringIO()):
            status=await run(SimpleNamespace(socket='/web',inkbox_uid=1,operation='read',value='https://example.org'))
        self.assertEqual(status,0)
        self.assertTrue(output.getvalue().startswith('Source: https://example.org/final\n\n'))
        self.assertTrue(output.getvalue().endswith('[Page text truncated; fetch the source for the full content.]\n'))

    def test_limits_results_and_rejects_unsafe_links(self):
        parser=SearchResults()
        parser.feed('<a class="result-link" href="javascript:alert(1)">Unsafe</a>'+
                    ''.join(f'<a class="result-link" href="https://example.org/{i}">'
                            f'Title {i}</a><td class="result-snippet">Snippet</td>' for i in range(20)))
        parser.format()
        self.assertEqual(len(parser.results),8)
        self.assertNotIn('Unsafe',parser.format())
