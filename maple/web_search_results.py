"""Extract compact, attributable results from the public search page."""

from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit


def _result_url(value):
    try:
        parsed=urlsplit(value)
        if parsed.hostname in ('duckduckgo.com','www.duckduckgo.com') and parsed.path=='/l/':
            value=parse_qs(parsed.query).get('uddg',[''])[0]
            parsed=urlsplit(value)
        if (parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or len(value)>2048):
            return None
        return value
    except (ValueError,UnicodeError):
        return None


class SearchResults(HTMLParser):
    """Retain search-result titles, links and snippets, not page widgets."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.results=[]
        self.item=None
        self.capture=None
        self.empty_depth=0
        self.empty_text=''
        self.challenge=False

    def _finish(self):
        if self.item and self.item['title'].strip() and self.item['url'] and len(self.results)<8:
            self.results.append(self.item)
        self.item=None

    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        classes=(attrs.get('class') or '').split()
        if tag=='form' and attrs.get('id')=='challenge-form':
            self.challenge=True
        if tag=='div' and (self.empty_depth or 'no-results__message' in classes):
            self.empty_depth+=1
        if tag=='a' and 'result-link' in classes:
            self._finish()
            self.item={'title':'','snippet':'','url':_result_url(attrs.get('href',''))}
            self.capture='title'
        elif tag=='td' and 'result-snippet' in classes and self.item:
            self.capture='snippet'

    def handle_endtag(self,tag):
        if tag=='a' and self.capture=='title' or tag=='td' and self.capture=='snippet': self.capture=None
        if tag=='div' and self.empty_depth: self.empty_depth-=1

    def handle_data(self,data):
        if self.empty_depth and len(self.empty_text)<160:
            self.empty_text=(self.empty_text+data)[:160]
        if self.item and self.capture:
            limit=400 if self.capture=='title' else 800
            current=self.item[self.capture]
            if len(current)<limit: self.item[self.capture]=(current+data)[:limit]

    def format(self):
        self._finish()
        if self.challenge: return ''
        no_results=' '.join(self.empty_text.split()).casefold().startswith('no results found')
        if no_results:
            return '' if self.results else 'No search results found. Try a broader query or fetch a known source.\n'
        if not self.results: return ''
        lines=['Search snippets may be stale or incomplete; verify important claims against the linked sources.']
        for index,result in enumerate(self.results,1):
            title=' '.join(result['title'].split())
            snippet=' '.join(result['snippet'].split())
            lines.append(f"\n{index}. {title}\n{result['url']}"+(f'\n{snippet}' if snippet else ''))
        return '\n'.join(lines)+'\n'
