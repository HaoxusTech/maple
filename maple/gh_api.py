"""Run a restricted native `gh api` through a governed GitHub relay.

The runner belongs in a separate network-disabled, unprivileged InkBox executor.
It carries no GitHub credential. The host must provision its read-only CLI
binary, private process state and authenticated relay socket; this module does
not start the deployment or expose an agent-facing service by itself.
"""

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import tempfile

from aiohttp import web

from .deadlines import GH_PROCESS_SECONDS
from .github_outbox_contract import _ID
from .github_relay import GitHubRelayClient, GitHubRelayUncertain
from .github_repository import _METHODS, _NAME, _relative, _pull_url, REPOSITORY_ROOT
from .mediation import EffectUncertain
from .model_relay import _parse
from .gh_pr_queries import (PULL_REQUEST_BY_NUMBER, PULL_REQUEST_FOR_BRANCH, REPOSITORY_LOOKUPS,
                            PULL_REQUEST_CREATE, validate_lookup, validate_review, validate_create)


_FIELD=re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,127}\Z')
_SHA=re.compile(r'[0-9a-f]{64}\Z')
_MAX_BODY=1024*1024
_MAX_OUTPUT=5*1024*1024
_MAX_FIELD_BYTES=64*1024


class GhOutputLimitExceeded(ValueError):
    """A CLI stream exceeded the capture bound before it could be observed."""


class GhExecutionUncertain(EffectUncertain):
    """The native command did not return a complete bounded result."""

    def __init__(self,request_id,*,request_submitted,outcome_observed):
        super().__init__('The gh command result was not confirmed')
        self.request_id=request_id
        self.request_submitted=request_submitted
        self.outcome_observed=outcome_observed


@dataclass(frozen=True)
class GhApiSpec:
    """Immutable, host-bound subset of the native gh api command."""

    owner: str
    repository: str
    method: str
    path: str
    request_id: str
    input_bytes: bytes = field(repr=False)
    use_input: bool = False
    fields: tuple = field(default=(),repr=False)
    jq: str | None = field(default=None,repr=False)

    def __post_init__(self):
        if (not isinstance(self.owner,str) or not _NAME.fullmatch(self.owner)
                or not isinstance(self.repository,str) or not _NAME.fullmatch(self.repository)
                or not isinstance(self.method,str) or self.method not in _METHODS or not isinstance(self.path,str)
                or not isinstance(self.request_id,str) or not _ID.fullmatch(self.request_id)
                or not isinstance(self.input_bytes,bytes) or len(self.input_bytes)>_MAX_BODY
                or type(self.use_input) is not bool or not isinstance(self.fields,tuple) or len(self.fields)>64
                or any(not isinstance(item,tuple) or len(item)!=2 or not isinstance(item[0],str)
                       or not _FIELD.fullmatch(item[0]) or not isinstance(item[1],str) or '\0' in item[1]
                       for item in self.fields)
                or len({item[0] for item in self.fields})!=len(self.fields)
                or sum(len(key.encode('utf-8'))+len(value.encode('utf-8')) for key,value in self.fields)>_MAX_FIELD_BYTES
                or self.use_input and bool(self.fields) or not self.use_input and bool(self.input_bytes)
                or self.fields and (self.method=='GET' or '?' in self.path)
                or self.jq is not None and (not isinstance(self.jq,str) or not self.jq
                    or '\0' in self.jq or len(self.jq.encode('utf-8'))>4096)
                or self.path==REPOSITORY_ROOT and (self.method!='GET' or self.use_input or self.fields)):
            raise ValueError('Invalid gh api specification')
        if self.path!=REPOSITORY_ROOT: _relative(self.path)

    @classmethod
    def parse_issue_create(cls,argv,stdin,*,owner,repository,request_id):
        """Translate a non-interactive issue creation to the existing REST route."""
        dynamic=owner is None and repository is None
        if (not dynamic and (not isinstance(owner,str) or not _NAME.fullmatch(owner)
                or not isinstance(repository,str) or not _NAME.fullmatch(repository))
                or not isinstance(request_id,str) or not _ID.fullmatch(request_id)
                or not isinstance(argv,(tuple,list)) or list(argv[:2])!=['issue','create']
                or len(argv)>8 or any(not isinstance(arg,str) for arg in argv)
                or not isinstance(stdin,bytes) or stdin!=b''):
            raise ValueError('A non-interactive gh issue creation is required')
        aliases={'--title':'title','-t':'title','--body':'body','-b':'body','--repo':'repo','-R':'repo'}
        options={}; index=2
        while index<len(argv):
            arg=argv[index]; key=aliases.get(arg)
            if key is not None:
                index+=1
                if index>=len(argv): raise ValueError('Missing gh issue option')
                value=argv[index]
            else:
                name,separator,value=arg.partition('=')
                key=aliases.get(name) if separator and name.startswith('--') else None
            if key is None or key in options: raise ValueError('Unsupported or duplicate gh issue option')
            options[key]=value; index+=1
        if dynamic:
            parts=options.get('repo','').split('/')
            if len(parts)!=2 or any(not _NAME.fullmatch(part) or '..' in part for part in parts):
                raise ValueError('An explicit GitHub repository is required')
            owner,repository=parts
        if (not {'title','body'}<=set(options) or not options['title'].strip()
                or 'repo' in options and options['repo']!=owner+'/'+repository):
            raise ValueError('Explicit title, body and configured repository are required')
        pattern=(r'(?i)^https://github\.com/'+re.escape(owner)+'/'+re.escape(repository)
                 +r'/issues/[1-9][0-9]*$')
        jq=('if ((.html_url | type) == "string") and '
            '(.html_url | test('+json.dumps(pattern)+')) '
            'then .html_url else error("Issue URL unavailable") end')
        return cls(owner,repository,'POST','issues',request_id,b'',False,
                   (('title',options['title']),('body',options['body'])),jq)

    @classmethod
    def parse(cls,argv,stdin,*,owner,repository,request_id):
        if (not isinstance(owner,str) or not _NAME.fullmatch(owner)
                or not isinstance(repository,str) or not _NAME.fullmatch(repository)
                or not isinstance(request_id,str) or not _ID.fullmatch(request_id)
                or not isinstance(argv,(tuple,list)) or not argv or argv[0]!='api'
                or any(not isinstance(arg,str) for arg in argv) or not isinstance(stdin,bytes)
                or len(stdin)>_MAX_BODY or len(argv)>140):
            raise ValueError('A bounded gh api request and configured repository are required')
        method=None; endpoint=None; use_input=False; fields=[]; jq=None; index=1
        while index<len(argv):
            item=argv[index]
            if item in ('-X','--method','--input','-f','--raw-field','-q','--jq'):
                index+=1
                if index>=len(argv): raise ValueError('A gh api flag value is missing')
                value=argv[index]
                if item in ('-X','--method'):
                    if method is not None: raise ValueError('Duplicate gh method')
                    method=value.upper()
                elif item=='--input':
                    if use_input or value!='-': raise ValueError('Only --input - is supported')
                    use_input=True
                elif item in ('-q','--jq'):
                    if jq is not None: raise ValueError('Duplicate gh jq filter')
                    jq=value
                else:
                    name,separator,value=value.partition('=')
                    if not separator or not _FIELD.fullmatch(name) or any(name==key for key,_ in fields):
                        raise ValueError('Invalid raw gh field')
                    fields.append((name,value))
            elif item.startswith('--method='):
                if method is not None: raise ValueError('Duplicate gh method')
                method=item[len('--method='):].upper()
            elif item=='--input=-':
                if use_input: raise ValueError('Duplicate gh input')
                use_input=True
            elif item.startswith('--jq='):
                if jq is not None: raise ValueError('Duplicate gh jq filter')
                jq=item[len('--jq='):]
            elif item.startswith('-') or endpoint is not None:
                raise ValueError('Unsupported gh api argument')
            else: endpoint=item
            index+=1
        root='repos/'+owner+'/'+repository; prefix=root+'/'
        if (endpoint is None or endpoint!=root and not endpoint.startswith(prefix) or method is not None and method not in _METHODS
                or use_input and fields or not use_input and stdin or len(fields)>64
                or sum(len(key.encode('utf-8'))+len(value.encode('utf-8')) for key,value in fields)>_MAX_FIELD_BYTES):
            raise ValueError('Unsupported gh api request')
        path=REPOSITORY_ROOT if endpoint==root else _relative(endpoint[len(prefix):])
        method=method or ('POST' if use_input or fields else 'GET')
        if fields and (method=='GET' or '?' in path):
            raise ValueError('Raw fields cannot modify a query string')
        return cls(owner,repository,method,path,request_id,stdin,use_input,tuple(fields),jq)

    def command(self,binary):
        result=[str(binary),'api','--method',self.method]
        if self.use_input: result+=['--input','-']
        for key,value in self.fields: result+=['--raw-field',key+'='+value]
        if self.jq is not None: result+=['--jq',self.jq]
        endpoint='repos/'+self.owner+'/'+self.repository
        return result+[endpoint if self.path==REPOSITORY_ROOT else endpoint+'/'+self.path]


@dataclass(frozen=True)
class GhPrReviewSpec:
    """One non-interactive PR review bound to the configured repository."""

    owner: str
    repository: str
    request_id: str
    number: int
    event: str
    body: str | None = field(default=None,repr=False)

    def __post_init__(self):
        if (not isinstance(self.owner,str) or not _NAME.fullmatch(self.owner)
                or not isinstance(self.repository,str) or not _NAME.fullmatch(self.repository)
                or not isinstance(self.request_id,str) or not _ID.fullmatch(self.request_id)
                or type(self.number) is not int or not 1<=self.number<=2147483647
                or self.event not in ('APPROVE','COMMENT','REQUEST_CHANGES')
                or self.body is not None and (not isinstance(self.body,str) or not self.body
                    or '\x00' in self.body or len(self.body.encode('utf-8'))>65536)
                or self.event in ('COMMENT','REQUEST_CHANGES') and self.body is None):
            raise ValueError('Invalid gh PR review specification')

    @classmethod
    def parse(cls,argv,stdin,*,owner,repository,request_id):
        if (not isinstance(argv,(tuple,list)) or len(argv)<4 or len(argv)>12
                or list(argv[:2])!=['pr','review'] or any(not isinstance(arg,str) for arg in argv)
                or stdin!=b''):
            raise ValueError('A non-interactive gh PR review is required')
        number=None; event=None; body=None; specified_repo=None; index=2
        events={'--approve':'APPROVE','-a':'APPROVE','--comment':'COMMENT','-c':'COMMENT',
                '--request-changes':'REQUEST_CHANGES','-r':'REQUEST_CHANGES'}
        while index<len(argv):
            arg=argv[index]
            if arg in events:
                if event is not None: raise ValueError('Duplicate gh review event')
                event=events[arg]
            elif arg in ('--body','-b','--repo','-R'):
                index+=1
                if index>=len(argv): raise ValueError('Missing gh review option')
                if arg in ('--body','-b'):
                    if body is not None: raise ValueError('Duplicate gh review body')
                    body=argv[index]
                else:
                    if specified_repo is not None: raise ValueError('Duplicate gh repository')
                    specified_repo=argv[index]
            elif arg.startswith('--body='):
                if body is not None: raise ValueError('Duplicate gh review body')
                body=arg[len('--body='):]
            elif arg.startswith('--repo='):
                if specified_repo is not None: raise ValueError('Duplicate gh repository')
                specified_repo=arg[len('--repo='):]
            elif arg.startswith('-') or number is not None or re.fullmatch(r'[1-9][0-9]{0,9}',arg) is None:
                raise ValueError('Unsupported gh review argument')
            else: number=int(arg)
            index+=1
        if specified_repo is not None and specified_repo!=owner+'/'+repository:
            raise ValueError('gh review repository does not match the configured repository')
        return cls(owner,repository,request_id,number,event,body)

    def command(self,binary,host):
        flag={'APPROVE':'--approve','COMMENT':'--comment','REQUEST_CHANGES':'--request-changes'}[self.event]
        command=[str(binary),'pr','review',str(self.number),'--repo',host+'/'+self.owner+'/'+self.repository,flag]
        return command if self.body is None else command+['--body',self.body]

    def request_ids(self):
        prefix='gh-pr-review:'+hashlib.sha256(self.request_id.encode('utf-8')).hexdigest()
        return prefix+':lookup',prefix+':review'

    def binding(self):
        value={'owner':self.owner,'repository':self.repository,'number':self.number,
               'event':self.event,'body':self.body}
        raw=json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class GhPrCreateSpec:
    """One non-interactive PR from an existing branch in the configured repository."""

    owner: str
    repository: str
    request_id: str
    head: str
    base: str
    title: str = field(repr=False)
    body: str = field(repr=False)
    draft: bool = False
    maintainer_can_modify: bool = True
    publication_id: str = ''

    def __post_init__(self):
        if (not isinstance(self.owner,str) or not _NAME.fullmatch(self.owner)
                or not isinstance(self.repository,str) or not _NAME.fullmatch(self.repository)
                or not isinstance(self.request_id,str) or not _ID.fullmatch(self.request_id)
                or not isinstance(self.publication_id,str) or not re.fullmatch(r'[0-9a-f]{32}',self.publication_id)):
            raise ValueError('Invalid gh PR creation identity')
        value={'repositoryId':'R_fixture','headRefName':self.head,'baseRefName':self.base,
               'title':self.title,'body':self.body,'draft':self.draft,
               'maintainerCanModify':self.maintainer_can_modify}
        validate_create(json.dumps({'query':PULL_REQUEST_CREATE,'variables':{'input':value}},
                                   ensure_ascii=True,separators=(',',':')).encode())

    @classmethod
    def parse(cls,argv,stdin,*,owner,repository,request_id,publication_id=None):
        if (not isinstance(argv,(tuple,list)) or len(argv)<6 or len(argv)>16
                or list(argv[:2])!=['pr','create'] or any(not isinstance(arg,str) for arg in argv)
                or stdin!=b''):
            raise ValueError('A non-interactive gh PR creation is required')
        aliases={'--head':'head','-H':'head','--base':'base','-B':'base','--title':'title','-t':'title',
                 '--body':'body','-b':'body','--repo':'repo','-R':'repo'}
        options={}; draft=False; maintainer=True; index=2
        while index<len(argv):
            arg=argv[index]
            if arg=='--draft':
                if draft: raise ValueError('Duplicate gh draft option')
                draft=True
            elif arg=='--no-maintainer-edit':
                if not maintainer: raise ValueError('Duplicate gh maintainer option')
                maintainer=False
            else:
                key=aliases.get(arg); value=None
                if key is not None:
                    index+=1
                    if index>=len(argv): raise ValueError('Missing gh PR option')
                    value=argv[index]
                else:
                    name,separator,value=arg.partition('=')
                    key=aliases.get(name) if separator and name.startswith('--') else None
                if key is None or key in options: raise ValueError('Unsupported or duplicate gh PR option')
                options[key]=value
            index+=1
        if set(options)-{'head','base','title','body','repo'} or not {'head','base','title','body'}<=set(options):
            raise ValueError('Explicit branch, base, title and body are required')
        if 'repo' in options and options['repo']!=owner+'/'+repository:
            raise ValueError('gh PR repository does not match the configured repository')
        return cls(owner,repository,request_id,options['head'],options['base'],options['title'],options['body'],
                   draft,maintainer,publication_id)

    def command(self,binary,host):
        result=[str(binary),'pr','create','--repo',host+'/'+self.owner+'/'+self.repository,
                '--head',self.head,'--base',self.base,'--title',self.title,'--body',self.body]
        if self.draft: result.append('--draft')
        if not self.maintainer_can_modify: result.append('--no-maintainer-edit')
        return result

    def request_ids(self):
        prefix='gh-pr-create:'+hashlib.sha256(self.request_id.encode('utf-8')).hexdigest()
        return prefix+':repo',prefix+':branch',prefix+':create'

    def binding(self):
        value={'owner':self.owner,'repository':self.repository,'head':self.head,'base':self.base,
               'title':self.title,'body':self.body,'draft':self.draft,
               'maintainer_can_modify':self.maintainer_can_modify,'publication_id':self.publication_id}
        return hashlib.sha256(json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def _readonly_file(path):
    path=Path(path)
    if not path.is_absolute() or '..' in path.parts or path.resolve(strict=True)!=path:
        raise ValueError('A trusted absolute CLI path is required')
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_mode&0o111:
        raise ValueError('The CLI binary is unavailable')
    def unescape(value): return re.sub(r'\\([0-7]{3})',lambda item:chr(int(item.group(1),8)),value)
    mounts=[]
    for index,line in enumerate(Path('/proc/self/mountinfo').read_text().splitlines()):
        left=line.split(' - ',1)[0].split()
        if len(left)<6: raise ValueError('Invalid mount information')
        point=Path(unescape(left[4])); options=set(left[5].split(','))
        if point==path or point in path.parents: mounts.append((len(point.parts),index,options))
    if not mounts: raise ValueError('CLI mount is unavailable')
    _,_,options=max(mounts,key=lambda value:(value[0],value[1]))
    if 'ro' not in options or 'rw' in options: raise ValueError('CLI mount must be read-only')
    return path


def require_isolated_executor(binary,sha256):
    """Fail closed unless this process has no non-loopback interface or caps."""
    if os.getuid()==0 or not isinstance(sha256,str) or not _SHA.fullmatch(sha256):
        raise ValueError('An unprivileged executor and pinned CLI digest are required')
    if {name for _,name in socket.if_nameindex()}!={'lo'}:
        raise ValueError('The gh executor must have only loopback networking')
    status={}
    for line in Path('/proc/self/status').read_text().splitlines():
        key,separator,value=line.partition(':')
        if separator and key in ('CapEff','NoNewPrivs'): status[key]=value.strip()
    if status.get('CapEff')!='0000000000000000' or status.get('NoNewPrivs')!='1':
        raise ValueError('The gh executor must have no capabilities and no new privileges')
    binary=_readonly_file(binary)
    digest=hashlib.sha256()
    with binary.open('rb') as source:
        while chunk:=source.read(1024*1024): digest.update(chunk)
    if digest.hexdigest()!=sha256: raise ValueError('The gh binary does not match its configured digest')
    return binary


async def _communicate(process, raw):
    """Drain bounded output while sending input, even if the CLI exits early."""
    async def feed():
        try:
            process.stdin.write(raw)
            await process.stdin.drain()
        except (BrokenPipeError,ConnectionResetError): pass
        finally:
            process.stdin.close()
            try: await process.stdin.wait_closed()
            except (BrokenPipeError,ConnectionResetError): pass

    async def read(stream):
        output=bytearray()
        while chunk:=await stream.read(65536):
            output.extend(chunk)
            if len(output)>_MAX_OUTPUT: raise GhOutputLimitExceeded('gh output exceeds limit')
        return bytes(output)

    tasks=[asyncio.create_task(feed()),asyncio.create_task(read(process.stdout)),
           asyncio.create_task(read(process.stderr)),asyncio.create_task(process.wait())]
    try:
        async with asyncio.timeout(GH_PROCESS_SECONDS):
            _,stdout,stderr,_=await asyncio.gather(*tasks)
        return stdout,stderr
    except BaseException:
        if process.returncode is None:
            try: process.kill()
            except ProcessLookupError: pass
        # asyncio's subprocess waiter can wait for pipe closure as well as
        # process exit. Close all pipes before waiting, including when a bounded
        # reader stopped with unread output still buffered.
        for descriptor in (0,1,2):
            pipe=process._transport.get_pipe_transport(descriptor)
            if pipe is not None: pipe.close()
        for task in tasks:
            if not task.done(): task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
        try:
            async with asyncio.timeout(5): await process.wait()
        except TimeoutError:
            raise RuntimeError('gh subprocess cleanup was not confirmed') from None
        raise
    finally:
        for task in tasks:
            if not task.done(): task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)


# This local endpoint exposes no Issue fields. The CLI probes them between
# repository and branch lookup. Never forward introspection to GitHub.
_ISSUE_FIELDS = json.dumps({
    "query": 'query Issue_fields{Issue: __type(name: "Issue"){fields(includeDeprecated: true){name}}}'
}, separators=(',', ':')).encode() + b'\n'


class GhApiRunner:
    """Run the actual gh CLI against a one-request loopback relay bridge."""

    def __init__(self,*,binary,binary_sha256,relay_socket,relay_uid):
        if type(relay_uid) is not int or relay_uid<0 or relay_uid==os.getuid():
            raise ValueError('A distinct trusted relay UID is required')
        self.binary=require_isolated_executor(binary,binary_sha256)
        self.relay=GitHubRelayClient(relay_socket,peer_uid=relay_uid)

    async def run(self,spec):
        if not isinstance(spec,(GhApiSpec,GhPrReviewSpec,GhPrCreateSpec)): raise ValueError('A validated gh request is required')
        submitted=False; unconfirmed=False; observed=False; response_status=None; handler_lock=asyncio.Lock()
        review_node=None; review_confirmed=False
        create_stage=0; create_repo=None; create_confirmed=False
        async def handle(request):
            nonlocal submitted,unconfirmed,observed,response_status,review_node,review_confirmed,create_stage,create_repo,create_confirmed
            async with handler_lock:
                if isinstance(spec,GhPrCreateSpec):
                    if request.method!='POST' or request.raw_path!='/api/graphql' or create_confirmed:
                        return web.json_response({'message':'Unsupported gh request'},status=400)
                    raw=await request.read()
                    if len(raw)>_MAX_BODY:
                        return web.json_response({'message':'Request exceeds limit'},status=413)
                    if create_stage == 1 and raw == _ISSUE_FIELDS:
                        return web.json_response({"data": {"Issue": {"fields": []}}})
                    repo_id,branch_id,create_id=spec.request_ids()
                    try:
                        if create_stage<2:
                            validate_lookup(raw,owner=spec.owner,repository=spec.repository)
                            payload=_parse(raw)
                            if (create_stage==0 and payload['query'] not in REPOSITORY_LOOKUPS
                                    or create_stage==1 and (payload['query']!=PULL_REQUEST_FOR_BRANCH
                                      or payload['variables']['headRefName']!=spec.head)):
                                raise ValueError('Unexpected PR lookup')
                            request_id=repo_id if create_stage==0 else branch_id; provenance=None
                        else:
                            creation=validate_create(raw)
                            expected={'repositoryId':create_repo,'headRefName':spec.head,'baseRefName':spec.base,
                                      'title':spec.title,'body':spec.body,'draft':spec.draft,
                                      'maintainerCanModify':spec.maintainer_can_modify}
                            if creation!=expected: raise ValueError('Creation differs from command')
                            request_id=create_id; provenance={'repo_lookup':repo_id,'branch_lookup':branch_id,
                                'base':spec.publication_id+':base-commit','tree':spec.publication_id+':tree',
                                'commit':spec.publication_id+':commit','ref':create_id+':head-ref',
                                'base_ref':create_id+':base-ref'}
                    except (ValueError,KeyError,TypeError,UnicodeError,RecursionError):
                        return web.json_response({'message':'Request differs from gh PR command'},status=400)
                    submitted=True; observed=False
                    try:
                        if create_stage==2:
                            for ref_id,branch_name in ((provenance['ref'],spec.head),
                                                       (provenance['base_ref'],spec.base)):
                                ref=await self.relay.request(method='GET',path='git/ref/heads/'+branch_name,body=b'',
                                    request_id=ref_id,command_binding=spec.binding())
                                if not ref['decision']:
                                    observed=True
                                    return web.json_response({'message':'Governance denied: '+ref['reason']},status=403)
                                if ref['response']['status']!=200:
                                    observed=True
                                    return web.json_response({'message':'Branch verification failed'},status=409)
                        result=await self.relay.request(method='POST',path='graphql',body=raw,
                            request_id=request_id,provenance=provenance,command_binding=spec.binding())
                    except GitHubRelayUncertain:
                        unconfirmed=True
                        return web.json_response({'message':'GitHub request was not confirmed'},status=503)
                    observed=True
                    if not result['decision']:
                        return web.json_response({'message':'Governance denied: '+result['reason']},status=403)
                    response=result['response']; body=base64.b64decode(response['body_base64'],validate=True)
                    headers={name:value for name,value in response['headers'] if name.lower()=='content-type'}
                    if response['status']==200:
                        try:
                            data=_parse(body)
                            if not isinstance(data,dict) or 'errors' in data: raise ValueError('GraphQL error')
                            if create_stage==0:
                                repo=data['data']['repository']
                                if (not isinstance(repo,dict) or not isinstance(repo.get('id'),str) or not repo['id']
                                        or not isinstance(repo.get('name'),str)
                                        or repo['name'].casefold()!=spec.repository.casefold()
                                        or not isinstance(repo.get('owner'),dict)
                                        or not isinstance(repo['owner'].get('login'),str)
                                        or repo['owner']['login'].casefold()!=spec.owner.casefold()):
                                    raise ValueError('Invalid repository lookup')
                                create_repo=repo['id']; create_stage=1
                            elif create_stage==1:
                                branch=data['data']['repository']
                                if (not isinstance(branch,dict) or not isinstance(branch.get('pullRequests'),dict)
                                        or not isinstance(branch['pullRequests'].get('nodes'),list)):
                                    raise ValueError('Invalid branch lookup')
                                create_stage=2
                            else:
                                pull=data['data']['createPullRequest']['pullRequest']
                                if (not isinstance(pull,dict) or not isinstance(pull.get('id'),str) or not pull['id']
                                        or not _pull_url(pull.get('url'),spec.owner,spec.repository)):
                                    raise ValueError('Invalid PR creation result')
                                create_confirmed=True
                        except (KeyError,ValueError,TypeError,UnicodeError,RecursionError):
                            if create_stage==2:
                                unconfirmed=True; observed=False
                            return web.json_response({'message':'GitHub result was not confirmed'},status=502)
                    elif create_stage==2 and 200<=response['status']<300:
                        unconfirmed=True; observed=False
                        return web.json_response({'message':'GitHub creation result was not confirmed'},status=502)
                    return web.Response(status=response['status'],body=body,headers=headers)
                if isinstance(spec,GhPrReviewSpec):
                    if request.method!='POST' or request.raw_path!='/api/graphql' or review_confirmed:
                        return web.json_response({'message':'Unsupported gh request'},status=400)
                    raw=await request.read()
                    if len(raw)>_MAX_BODY:
                        return web.json_response({'message':'Request exceeds limit'},status=413)
                    lookup_id,review_id=spec.request_ids()
                    try:
                        if review_node is None:
                            validate_lookup(raw,owner=spec.owner,repository=spec.repository)
                            payload=_parse(raw)
                            if (payload['query']!=PULL_REQUEST_BY_NUMBER
                                    or payload['variables']['pr_number']!=spec.number):
                                raise ValueError('Unexpected PR lookup')
                            request_id=lookup_id; provenance=None
                        else:
                            review=validate_review(raw)
                            expected={'pullRequestId':review_node,'event':spec.event,'body':spec.body or ''}
                            if review!=expected: raise ValueError('Review differs from command')
                            request_id=review_id; provenance={'pr_lookup':lookup_id}
                    except (ValueError,KeyError,TypeError,UnicodeError,RecursionError):
                        return web.json_response({'message':'Request differs from gh review command'},status=400)
                    submitted=True; observed=False
                    try:
                        result=await self.relay.request(method='POST',path='graphql',body=raw,
                            request_id=request_id,provenance=provenance,command_binding=spec.binding())
                    except GitHubRelayUncertain:
                        unconfirmed=True
                        return web.json_response({'message':'GitHub request was not confirmed'},status=503)
                    observed=True
                    if not result['decision']:
                        return web.json_response({'message':'Governance denied: '+result['reason']},status=403)
                    response=result['response']; body=base64.b64decode(response['body_base64'],validate=True)
                    headers={name:value for name,value in response['headers'] if name.lower()=='content-type'}
                    if response['status']==200:
                        try:
                            data=_parse(body)
                            if not isinstance(data,dict) or 'errors' in data: raise ValueError('GraphQL error')
                            if review_node is None:
                                pull=data['data']['repository']['pullRequest']
                                if (not isinstance(pull,dict) or type(pull.get('number')) is not int
                                        or pull['number']!=spec.number or not isinstance(pull.get('id'),str)
                                        or not pull['id']): raise ValueError('Invalid PR lookup result')
                                review_node=pull['id']
                            else:
                                review=data['data']['addPullRequestReview']
                                if (not isinstance(review,dict) or 'clientMutationId' not in review
                                        or review['clientMutationId'] is not None
                                           and not isinstance(review['clientMutationId'],str)):
                                    raise ValueError('Invalid PR review result')
                                review_confirmed=True
                        except (KeyError,ValueError,TypeError,UnicodeError,RecursionError):
                            if review_node is not None:
                                unconfirmed=True; observed=False
                            return web.json_response({'message':'GitHub result was not confirmed'},status=502)
                    elif review_node is not None and 200<=response['status']<300:
                        unconfirmed=True; observed=False
                        return web.json_response({'message':'GitHub review result was not confirmed'},status=502)
                    return web.Response(status=response['status'],body=body,headers=headers)
                expected='/api/v3/repos/'+spec.owner+'/'+spec.repository
                if spec.path!=REPOSITORY_ROOT: expected+='/'+spec.path
                if submitted or request.method!=spec.method or request.raw_path!=expected:
                    return web.json_response({'message':'Unsupported gh request'},status=400)
                raw=await request.read()
                if len(raw)>_MAX_BODY:
                    return web.json_response({'message':'Request exceeds limit'},status=413)
                if spec.fields:
                    try: parsed=_parse(raw)
                    except (ValueError,UnicodeError,RecursionError): parsed=None
                    if parsed!=dict(spec.fields): return web.json_response({'message':'Request differs from command'},status=400)
                elif raw!=spec.input_bytes:
                    return web.json_response({'message':'Request differs from command'},status=400)
                submitted=True
                try:
                    result=await self.relay.request(method=spec.method,path=spec.path,body=raw,
                                                    request_id=spec.request_id)
                except GitHubRelayUncertain:
                    unconfirmed=True
                    return web.json_response({'message':'GitHub request was not confirmed'},status=503)
                observed=True
                if not result['decision']:
                    return web.json_response({'message':'Governance denied: '+result['reason']},status=403)
                response=result['response']; body=base64.b64decode(response['body_base64'],validate=True)
                response_status=response['status']
                headers={name:value for name,value in response['headers'] if name.lower()=='content-type'}
                return web.Response(status=response['status'],body=body,headers=headers)

        runner=None; process=None
        with tempfile.TemporaryDirectory(prefix='maple-gh-',dir='/tmp') as directory:
            root=Path(directory); certificate=root/'cert.pem'; key=root/'key.pem'
            maker=await asyncio.create_subprocess_exec('/usr/bin/openssl','req','-x509','-newkey','rsa:2048',
                '-sha256','-nodes','-days','1','-keyout',str(key),'-out',str(certificate),
                '-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1',
                env={'PATH':'/usr/bin:/bin','HOME':directory,'LANG':'C.UTF-8'},
                stdin=asyncio.subprocess.DEVNULL,stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
            try:
                async with asyncio.timeout(15): code=await maker.wait()
            except BaseException:
                if maker.returncode is None: maker.kill(); await maker.wait()
                raise
            if code!=0: raise OSError('Local gh bridge certificate could not be created')
            context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(certificate,key)
            app=web.Application(client_max_size=_MAX_BODY); app.router.add_route('*','/{tail:.*}',handle)
            runner=web.AppRunner(app,access_log=None,shutdown_timeout=2); await runner.setup()
            try:
                site=web.TCPSite(runner,'127.0.0.1',0,ssl_context=context); await site.start()
                port=site._server.sockets[0].getsockname()[1]
                host='127.0.0.1:'+str(port)
                env={'PATH':'/usr/bin:/bin','HOME':directory,'GH_CONFIG_DIR':directory,'GH_HOST':host,
                     'GH_ENTERPRISE_TOKEN':'maple-local-placeholder','GH_PROMPT_DISABLED':'1',
                     'GH_NO_UPDATE_NOTIFIER':'1','GH_NO_EXTENSION_UPDATE_NOTIFIER':'1',
                     'GH_TELEMETRY':'0','NO_COLOR':'1','SSL_CERT_FILE':str(certificate),'LANG':'C.UTF-8'}
                command=(spec.command(self.binary,host) if isinstance(spec,(GhPrReviewSpec,GhPrCreateSpec))
                         else spec.command(self.binary))
                input_bytes=b'' if isinstance(spec,(GhPrReviewSpec,GhPrCreateSpec)) else spec.input_bytes
                process=await asyncio.create_subprocess_exec(*command,cwd=directory,env=env,
                    stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
                try: stdout,stderr=await _communicate(process,input_bytes)
                except asyncio.CancelledError: raise
                except Exception:
                    raise GhExecutionUncertain(spec.request_id,request_submitted=submitted,
                                               outcome_observed=observed) from None
                exit_code=process.returncode
                if isinstance(spec,GhPrReviewSpec) and exit_code==0 and not review_confirmed:
                    exit_code=1; stderr+=b'\nThe PR review result was not confirmed.\n'
                if isinstance(spec,GhPrCreateSpec) and exit_code==0 and not create_confirmed:
                    exit_code=1; stderr+=b'\nThe PR creation result was not confirmed.\n'
                if (isinstance(spec,GhApiSpec) and spec.method!='GET' and spec.jq is not None
                        and exit_code!=0 and response_status is not None and 200<=response_status<300):
                    warning=(f'\nGitHub returned HTTP {response_status} before the filtered command failed. '
                             'The action may have taken effect; check the retained outcome before retrying.\n').encode()
                    if len(stderr)+len(warning)>_MAX_OUTPUT:
                        marker=b'\n[gh stderr truncated to preserve the outcome warning]\n'
                        stderr=stderr[:_MAX_OUTPUT-len(marker)-len(warning)]+marker
                    stderr+=warning
                return {'exit_code':exit_code,'stdout_base64':base64.b64encode(stdout).decode(),
                        'stderr_base64':base64.b64encode(stderr).decode(),'request_submitted':submitted,
                        'outcome_observed':observed,'unconfirmed':unconfirmed}
            finally:
                if process is not None and process.returncode is None: process.kill(); await process.wait()
                if runner is not None: await runner.cleanup()
