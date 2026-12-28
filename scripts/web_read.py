"""Search or retrieve internet content through the configured InkBox socket."""

import argparse
import asyncio
import codecs
from email.message import Message
import os
import subprocess
import sys

from maple.web_read import WebReadClient
from maple.web_preview import render_html
from maple.web_search_results import SearchResults

_READ_BYTES = 8 * 1024 * 1024
_READ_CHARACTERS = 16000


async def run(args):
    client=WebReadClient(args.socket,peer_uid=args.inkbox_uid)
    status=None
    search=SearchResults() if args.operation=='search' else None
    decoder=codecs.getincrementaldecoder('utf-8')(errors='replace') if search else None
    search_html=False
    read_content=bytearray() if args.operation=='read' else None
    content_type=charset=source=None
    async for event in client.stream('fetch' if read_content is not None else args.operation,args.value):
        if event['type']=='start':
            status=event['status']
            headers=Message(); headers['content-type']=event['content_type']
            content_type=headers.get_content_type().lower()
            charset=headers.get_content_charset()
            if read_content is not None:
                source=event['url']
                original,marker,_=args.value.partition('#')
                if marker and original==source: source=args.value
            search_html=(content_type=='text/html'
                         and event['content_encoding'].lower() in ('','identity'))
            if read_content is not None and event['content_encoding'].lower() not in ('','identity'):
                raise ValueError('Unsupported page encoding')
            if read_content is not None and charset:
                try: codecs.lookup(charset)
                except LookupError: raise ValueError('Unsupported page charset') from None
            print(f"HTTP {status}; {event['content_type'] or 'unknown content type'}; "
                  f"encoding {event['content_encoding']}",file=sys.stderr,flush=True)
        elif event['type']=='chunk':
            if read_content is not None:
                if len(read_content)+len(event['data'])>_READ_BYTES:
                    raise ValueError('Page exceeds read limit')
                read_content.extend(event['data'])
            elif search is None:
                sys.stdout.buffer.write(event['data']); sys.stdout.buffer.flush()
            elif search_html:
                search.feed(decoder.decode(event['data']))
    if search is not None:
        if search_html:
            search.feed(decoder.decode(b'',final=True)); search.close()
        if search.challenge:
            detail='Search provider requires human verification'
        elif status==200 and search_html:
            result=search.format()
            if result:
                print(result,end='',flush=True)
                return 0
            detail='Search provider response was not recognized'
        elif status is not None and status!=200:
            detail=f'Search provider returned HTTP {status}'
        else:
            detail='Search provider response was not recognized'
        print(f'{detail}; results are unconfirmed. Try later or read a known source.',file=sys.stderr)
        return 1
    if read_content is not None and status is not None and 200<=status<300:
        if content_type=='text/html':
            text=await render_html(bytes(read_content),charset)
        elif content_type=='text/plain':
            text=bytes(read_content).decode(charset or 'utf-8')
        else:
            print('Reading supports HTML and plain text; use fetch for other content.',file=sys.stderr)
            return 1
        if not text.strip():
            print('The page did not contain readable text.',file=sys.stderr)
            return 1
        suffix='\n[Page text truncated; fetch the source for the full content.]\n' if len(text)>_READ_CHARACTERS else ''
        print(f'Source: {source}\n\n{text[:_READ_CHARACTERS]}{suffix}',end='',flush=True)
        return 0
    return 0 if status is not None and 200<=status<300 else 1


def main():
    parser=argparse.ArgumentParser(
        description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""fetch writes the response body only to stdout, including raw JSON or
binary data. HTTP status and content-type diagnostics go to stderr, not
stdout. Check the exit code before using the body: 0 means a successful
HTTP response; a nonzero code means the result must not be treated as success.
For JSON, parse stdout directly after a successful fetch; do not split an
HTTP status line from the body. The read operation is for HTML or plain text.

Example: maple-web fetch https://example.org/data.json > data.json""")
    parser.add_argument('--socket',default=os.environ.get('MAPLE_WEB_SOCKET'),required=not os.environ.get('MAPLE_WEB_SOCKET'))
    parser.add_argument('--inkbox-uid',type=int,default=os.environ.get('MAPLE_INKBOX_UID'),
                        required=not os.environ.get('MAPLE_INKBOX_UID'))
    parser.add_argument('operation',choices=('search','fetch','read'))
    parser.add_argument('value',help='Search query or HTTP(S) URL')
    args=parser.parse_args()
    try: return asyncio.run(run(args))
    except (ValueError,OSError,TimeoutError,EOFError,UnicodeError,subprocess.TimeoutExpired):
        if args.operation=='search':
            print('Search could not be completed; results are unconfirmed. Try later or read a known source.',
                  file=sys.stderr)
        else:
            print('Web retrieval was not confirmed.',file=sys.stderr)
        return 2


if __name__=='__main__': raise SystemExit(main())
