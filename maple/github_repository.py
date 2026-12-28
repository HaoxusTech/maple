"""Mediate bounded GitHub repository API requests in trusted InkBox.

The caller authenticates the principal. The host protects the fixed repository,
token and network path.
This adapter is not a native Git protocol, a retry queue or deployed isolation.
"""

import base64
import binascii
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
from pathlib import Path
import re
import time
from urllib.parse import unquote_plus, urlsplit

import aiohttp
from yarl import URL

from .audit_latch import AuditLatch
from .deadlines import GITHUB_HTTP_SECONDS
from .gh_pr_queries import validate_lookup, validate_review, validate_create
from .mediation import CapturedFile, EffectNotApplied, EffectUncertain, Mediator, ReviewUnavailable, _native_session_id
from .github_review_provenance import ReviewProvenance
from .github_gitlinks import gitlinks, verify as verify_gitlinks
from .local_git_iam import LocalGitPolicy
from .publication_text import decode_publication_text

_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z')
_SEGMENT = re.compile(r'[A-Za-z0-9_.~-]+\Z')
_QUERY = re.compile(r'(?:[A-Za-z0-9_.~=&-]|%[0-9A-Fa-f]{2})*\Z')
_METHODS = frozenset(('GET','POST','PUT','PATCH','DELETE'))
_AREAS = frozenset(('contents','pulls','issues','git','commits','branches','compare','tags','releases'))
_SAFE_HEADERS = frozenset(('content-type','etag','link','retry-after','x-ratelimit-limit',
                           'x-ratelimit-remaining','x-ratelimit-reset','x-github-request-id'))
_REQUEST_LIMIT = 1024 * 1024
_RESPONSE_LIMIT = 4 * 1024 * 1024
_MAX_TIME = (1 << 63)-1
REPOSITORY_ROOT = '@repository'


class GitHubAccessRevoked(EffectNotApplied):
    """A local grant changed after review, before an external effect."""


def _b64(raw): return base64.b64encode(raw).decode('ascii')


def _encode(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':'),sort_keys=True).encode()


def _unique(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError('Duplicate GitHub response key')
        value[key]=item
    return value


def _invalid_constant(_):
    raise ValueError('Invalid GitHub response constant')


def _has_credential(value, token):
    """Detect provisioned credentials in decoded JSON, including base64 values."""
    if isinstance(value,dict):
        return any(_has_credential(key,token) or (key=='temp_clone_token' and bool(item))
                   or _has_credential(item,token) for key,item in value.items())
    if isinstance(value,list): return any(_has_credential(item,token) for item in value)
    if isinstance(value,str):
        if token in value: return True
        try: decoded=base64.b64decode(''.join(value.split()),validate=True)
        except (binascii.Error,ValueError,UnicodeError): return False
        return token.encode() in decoded
    return False


class GitHubResponseUncertain(EffectUncertain):
    """A timeout or server error did not confirm whether the effect occurred."""
    def __init__(self,retry_not_before_ns):
        super().__init__('GitHub returned an unconfirmed response')
        self.retry_not_before_ns=retry_not_before_ns


class GitHubTextRequired(ValueError):
    """The file content cannot be confirmed as a supported text upload."""


class GitHubPublicationEvidenceRequired(ValueError):
    """An opaque Git object cannot be published without linked evidence."""


def _retry_not_before(headers):
    values=[value.decode('latin-1').strip() for name,value in headers if name.lower()==b'retry-after']
    if not values: return 0
    now=time.time_ns(); deadlines=[]
    for value in values:
        try:
            if re.fullmatch(r'[0-9]{1,18}',value):
                deadline=now+int(value)*1_000_000_000
            else:
                date=parsedate_to_datetime(value)
                if date.tzinfo is None: date=date.replace(tzinfo=timezone.utc)
                delta=date.astimezone(timezone.utc)-datetime(1970,1,1,tzinfo=timezone.utc)
                deadline=(delta.days*86400+delta.seconds)*1_000_000_000+delta.microseconds*1000
            deadlines.append(min(_MAX_TIME,max(now,deadline)))
        except (ValueError,TypeError,AttributeError,OverflowError,OSError):
            deadlines.append(min(_MAX_TIME,now+60_000_000_000))
    return max(deadlines)


async def _record(audit, kind, **value):
    await audit.record(kind,_encode(value))


def _relative(path):
    if not isinstance(path,str) or not path or len(path)>4096 or '#' in path:
        raise ValueError('A bounded repository API path is required')
    parts=urlsplit(path)
    segments=parts.path.split('/')
    if (parts.scheme or parts.netloc or not parts.path or parts.path.startswith('/') or ('?' in path and not parts.query)
            or segments[0] not in _AREAS or any(not _SEGMENT.fullmatch(part) or part in ('.','..') for part in segments)
            or not _QUERY.fullmatch(parts.query)):
        raise ValueError('Unsupported repository API path')
    return path


def _access_action(method,path,body,graphql_action):
    if method=='GET' or path=='graphql' and graphql_action is None: return 'read'
    if path=='graphql': return 'write'
    target=urlsplit(path).path
    if target in ('git/blobs','git/trees','git/commits') and method=='POST': return 'write'
    if method in ('PATCH','DELETE') and target.startswith('git/refs/heads/'):
        branch=target.removeprefix('git/refs/heads/')
        return 'write' if branch and branch!='main' else 'publish'
    if ((target=='git/refs' and method=='POST')
            or (method in ('PUT','DELETE') and target.startswith('contents/'))):
        try:
            value=json.loads(body.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_invalid_constant)
            if not isinstance(value,dict): return 'publish'
            if target=='git/refs':
                ref=value.get('ref')
                return ('write' if isinstance(ref,str) and ref.startswith('refs/heads/')
                        and ref!='refs/heads/main' else 'publish')
            branch=value.get('branch')
            return ('write' if isinstance(branch,str) and branch
                    and branch not in ('main','HEAD','refs/heads/main','refs/heads/HEAD') else 'publish')
        except (ValueError,TypeError,UnicodeError,RecursionError):
            return 'publish'
    if (method=='POST' and (target in ('issues','pulls')
            or re.fullmatch(r'(?:issues|pulls)/[1-9][0-9]*/comments',target)
            or re.fullmatch(r'pulls/[1-9][0-9]*/reviews',target))
            or method=='PATCH' and re.fullmatch(r'(?:issues|pulls)/[1-9][0-9]*',target)):
        return 'write'
    # Unknown writes may affect the default branch; require publication rights.
    return 'publish'


def _pull_url(value,owner,repository):
    try:
        url=urlsplit(value); parts=url.path.removesuffix('/').split('/')
        return (url.scheme=='https' and url.hostname=='github.com' and url.port is None
                and url.username is None and url.password is None and not url.query and not url.fragment
                and len(parts)==5 and parts[1].casefold()==owner.casefold()
                and parts[2].casefold()==repository.casefold() and parts[3]=='pull'
                and re.fullmatch(r'[1-9][0-9]*',parts[4]) is not None)
    except (ValueError,TypeError,AttributeError): return False


def _review_files(method, path, body):
    """Expose exact request bytes and known GitHub-encoded file content to review.

    These are virtual evidence paths, not files opened from the Sandbox. The
    original JSON bytes remain bound to the outgoing request. Binary evidence
    is deliberately left as bytes for the reviewer to support or refuse.
    """
    if not body: return ()
    files=[CapturedFile('/github/request-body',body)]
    try:
        text=body.decode('utf-8')
        value=json.loads(text,object_pairs_hook=_unique,parse_constant=_invalid_constant)
    except (UnicodeDecodeError,json.JSONDecodeError):
        # The exact malformed body is still reviewed; GitHub's JSON endpoint
        # is expected to reject it. An undecodable body is refused by the
        # current text-only CheckBox model.
        return tuple(files)
    try:
        normalized=json.dumps(value,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf-8')
    except (UnicodeError,ValueError,RecursionError):
        raise ValueError('Invalid GitHub JSON content') from None
    files.append(CapturedFile('/github/decoded-json',normalized))
    target=urlsplit(path).path
    if method=='POST' and target=='git/trees' and isinstance(value,dict) and isinstance(value.get('tree'),list):
        entries=value['tree']
        if len(entries)>1000: raise ValueError('Too many GitHub tree entries')
        for index,entry in enumerate(entries):
            if not isinstance(entry,dict) or 'content' not in entry: continue
            if not isinstance(entry['content'],str) or 'sha' in entry:
                raise ValueError('Invalid inline GitHub tree content')
            try: content=entry['content'].encode('utf-8')
            except UnicodeError: raise ValueError('Invalid inline GitHub tree content') from None
            files.append(CapturedFile('/github/tree-entry/'+str(index),content))
    encoded_file=(method=='PUT' and target.startswith('contents/') or
                  method=='POST' and target=='git/blobs')
    if not encoded_file: return tuple(files)
    if not isinstance(value,dict) or 'content' not in value: return tuple(files)
    content=value['content']
    if not isinstance(content,str): raise ValueError('Invalid GitHub file content')
    encoding='base64' if target.startswith('contents/') else value.get('encoding','utf-8')
    if encoding=='base64':
        try: decoded=base64.b64decode(content,validate=True)
        except (binascii.Error,ValueError,UnicodeError):
            raise ValueError('Invalid GitHub file encoding') from None
    elif encoding=='utf-8':
        try: decoded=content.encode('utf-8')
        except UnicodeError: raise ValueError('Invalid GitHub file encoding') from None
    else:
        raise ValueError('Unsupported GitHub file encoding')
    files.append(CapturedFile('/github/decoded-content',decoded))
    return tuple(files)


def _text_upload(method, path, body, files, *, approved_gitlinks=None):
    """Refuse binary uploads and opaque tree entries before a GitHub effect."""
    target=urlsplit(path).path
    is_file=(method=='PUT' and target.startswith('contents/') or
             method=='POST' and target=='git/blobs')
    is_tree=method=='POST' and target=='git/trees'
    if not is_file and not is_tree: return
    try:
        value=json.loads(body.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_invalid_constant)
        if not isinstance(value,dict): raise ValueError
        if is_file:
            candidates=[item.content for item in files if item.path=='/github/decoded-content']
            if len(candidates)!=1: raise ValueError
        else:
            entries=value.get('tree')
            if not isinstance(entries,list) or not entries: raise ValueError
            candidates=[]
            for entry in entries:
                if not isinstance(entry,dict): raise ValueError
                if (entry.get('mode')=='160000' and entry.get('type')=='commit'
                        and isinstance(approved_gitlinks,dict)
                        and entry.get('path') in approved_gitlinks
                        and approved_gitlinks.get(entry.get('path'))==entry.get('sha')):
                    continue
                if 'content' in entry:
                    if not isinstance(entry['content'],str) or 'sha' in entry: raise ValueError
                    candidates.append(entry['content'].encode('utf-8'))
                elif 'sha' not in entry or entry['sha'] is not None:
                    # Existing opaque blobs are not evidence of text content.
                    raise ValueError
        for content in candidates:
            decode_publication_text(content)
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
        raise GitHubTextRequired('Only verified UTF-8 text uploads are supported') from None


def _publication_evidence(method, path, provenance):
    """Require the trusted outbox's linked evidence for object publication."""
    target=urlsplit(path).path
    if (method=='PUT' and re.fullmatch(r'pulls/[0-9]+/merge',target)
            or method=='POST' and re.fullmatch(r'pulls/[0-9]+/merge-async',target)):
        # The resulting merge tree is opaque to the current publisher.
        raise GitHubPublicationEvidenceRequired()
    ref_update=method=='PATCH' and target.startswith('git/refs/')
    object_write=method=='POST' and target in ('git/commits','git/refs')
    if ref_update or object_write:
        if (provenance is None or ref_update and not target.startswith('git/refs/heads/')
                or urlsplit(path).query):
            raise GitHubPublicationEvidenceRequired()


class _GitHubExecutor:
    def __init__(self,audit,token,destination,method,body,operation,files,on_retry_hint=None,session_guard=None,
                 access_guard=None):
        self.audit,self.token,self.destination,self.method,self.body,self.operation,self.files = (
            audit,token,destination,method,body,operation,files)
        self.on_retry_hint=on_retry_hint
        self.session_guard=session_guard
        self.access_guard=access_guard

    async def execute(self,material):
        if (material.bound.request != self.operation or material.files != self.files
                or material.bound.files != tuple(item.identity() for item in self.files)):
            raise ValueError('Reviewed GitHub request changed before execution')
        request_id=material.request_id
        token=self.token
        if self.session_guard is not None:
            try: await self.session_guard()
            except Exception: raise EffectNotApplied('The native session changed before GitHub execution') from None
        await _record(self.audit,'github_http_request',request_id=request_id,method=self.method,
                      destination=self.destination,body_base64=_b64(self.body))
        headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json',
                 'X-GitHub-Api-Version':'2026-03-10','User-Agent':'Maple-InkBox',
                 'Content-Type':'application/json','Accept-Encoding':'identity'}
        async with aiohttp.ClientSession(trust_env=False,auto_decompress=False,
                                         timeout=aiohttp.ClientTimeout(total=GITHUB_HTTP_SECONDS)) as session:
            if self.access_guard is not None and not self.access_guard():
                raise GitHubAccessRevoked('Local Git permission changed before GitHub execution')
            async with session.request(self.method,URL(self.destination,encoded=True),data=self.body,
                                       headers=headers,allow_redirects=False) as response:
                chunks=[]; size=0
                uncertain_status=response.status==408 or response.status>=500
                retry_not_before=_retry_not_before(response.raw_headers) if uncertain_status else 0
                if retry_not_before and self.on_retry_hint is not None:
                    await _record(self.audit,'github_http_retry_headers',request_id=request_id,
                                  status=response.status,headers_base64=[[_b64(name),_b64(value)]
                                                                         for name,value in response.raw_headers])
                    await self.on_retry_hint(request_id,retry_not_before)
                try:
                    async for chunk in response.content.iter_chunked(65536):
                        chunks.append(chunk); size+=len(chunk)
                        if size>_RESPONSE_LIMIT: raise ValueError('GitHub response exceeds limit')
                except BaseException as error:
                    await _record(self.audit,'github_http_response_partial',request_id=request_id,
                                  status=response.status,body_base64=_b64(b''.join(chunks)))
                    if uncertain_status and isinstance(error,Exception):
                        return _encode({'status':response.status,'uncertain':True,
                                        'retry_not_before_ns':retry_not_before})
                    raise
                body=b''.join(chunks)
                raw_headers=[[_b64(name),_b64(value)] for name,value in response.raw_headers]
                await _record(self.audit,'github_http_response',request_id=request_id,status=response.status,
                              headers_base64=raw_headers,body_base64=_b64(body))
                if uncertain_status:
                    return _encode({'status':response.status,'uncertain':True,
                                    'retry_not_before_ns':retry_not_before})
                encodings=response.headers.getall('Content-Encoding',[])
                if len(encodings)>1 or encodings and encodings[0].strip().lower()!='identity':
                    raise ValueError('GitHub response encoding is unsupported')
                safe_headers=[[name.decode('latin-1'),value.decode('latin-1')] for name,value in response.raw_headers
                              if name.decode('latin-1').lower() in _SAFE_HEADERS]
                if token.encode() in body or any(token in name or token in value
                                                       for name,value in safe_headers):
                    raise ValueError('GitHub response contains a provisioned credential')
                try:
                    structured=json.loads(body,object_pairs_hook=_unique,parse_constant=_invalid_constant)
                except (ValueError,UnicodeError,RecursionError):
                    # A non-JSON response may be an error page; ambiguous JSON
                    # must not hide a credential under a duplicate key.
                    if body.lstrip()[:1] in (b'{',b'['): raise
                    structured=None
                if _has_credential(structured,token): raise ValueError('GitHub response contains a credential')
                return _encode({'status':response.status,'headers':safe_headers,'body_base64':_b64(body)})


class GitHubRepository:
    """One host-selected repository; every operation obtains a new decision."""

    def __init__(self,audit,rules_loader,checkbox,*,owner,repository,token,
                 origin='https://api.github.com',allow_loopback_fixture=False,approved_skills=(),
                 local_git_policy=None):
        url=urlsplit(origin)
        fixture=(allow_loopback_fixture is True and url.scheme=='http' and url.hostname in ('127.0.0.1','::1')
                 and url.port is not None and url.path in ('','/'))
        if (not isinstance(audit,AuditLatch) or getattr(rules_loader,'audit',None) is not audit
                or not callable(getattr(rules_loader,'load_current',None))
                or not callable(getattr(checkbox,'review',None)) or getattr(checkbox,'audit',audit) is not audit
                or not isinstance(owner,str) or not _NAME.fullmatch(owner)
                or not isinstance(repository,str) or not _NAME.fullmatch(repository)
                or not (isinstance(token,str) and bool(token)
                        and len(token)<=4096 and all(33<=ord(char)<=126 for char in token))
                or url.username is not None or url.password is not None or url.query or url.fragment
                or local_git_policy is not None and (not isinstance(local_git_policy,(str,Path))
                    or not Path(local_git_policy).is_absolute() or '..' in Path(local_git_policy).parts)
                or not (origin=='https://api.github.com' or fixture)):
            raise ValueError('Invalid trusted GitHub repository configuration')
        self.audit,self.rules_loader,self.checkbox=audit,rules_loader,checkbox
        self.owner,self.repository,self.token,self.origin=owner,repository,token,origin.rstrip('/')
        self.local_git_policy=Path(local_git_policy) if local_git_policy is not None else None
        if (not isinstance(approved_skills,(tuple,list)) or any(
                not isinstance(item,GitHubRepository) or item.audit is not audit
                or item.rules_loader is not rules_loader or item.checkbox is not checkbox
                or item.origin!=origin.rstrip('/')
                or getattr(item,'protected_branch',None)!='main' for item in approved_skills)):
            raise ValueError('Approved skills must use the same trusted review boundary')
        identities=[(item.owner.casefold(),item.repository.casefold()) for item in approved_skills]
        if len(set(identities))!=len(identities) or (owner.casefold(),repository.casefold()) in identities:
            raise ValueError('Approved skill repository identities must be distinct')
        self.approved_skills=tuple(approved_skills)

    def allows(self,principal,action):
        """Apply the deployment's local Git grants when a policy is configured."""
        if action not in ('read','write','publish'): return False
        if self.local_git_policy is None: return True
        try:
            policy=LocalGitPolicy.load(self.local_git_policy)
            return (policy.is_protected(self.repository) == (getattr(self, 'protected_branch', None) is not None)
                    and policy.allows_operation(self.repository, principal, action))
        except (OSError,ValueError):
            return False

    async def request(self,*,principal,method,path,body,justification=b'',on_retry_hint=None,review_provenance=None,
                      native_session_id=None,session_guard=None,mediation_request_id=None):
        """Return the decision and, if allowed, the observed bounded HTTP response.

        The response status is an observation, not a guarantee of effect or
        absence of effect. Redirects are returned and never followed.
        """
        if (not isinstance(principal,str) or not principal or not isinstance(method,str)
                or not isinstance(path,str) or not isinstance(body,bytes) or not isinstance(justification,bytes)
                or on_retry_hint is not None and not callable(on_retry_hint)
                or session_guard is not None and (not callable(session_guard) or native_session_id is None)
                or mediation_request_id is not None and (native_session_id is None or session_guard is None)
                or review_provenance is not None and not isinstance(review_provenance,ReviewProvenance)):
            raise ValueError('Invalid GitHub request types')
        native_session_id=_native_session_id(native_session_id)
        await _record(self.audit,'github_ingress',principal=principal,method=method,path=path,
                      body_base64=_b64(body),justification_base64=_b64(justification),
                      **({'native_session_id':native_session_id} if native_session_id is not None else {}))
        if method not in _METHODS or len(body)>_REQUEST_LIMIT:
            await _record(self.audit,'github_refused',principal=principal,reason='Unsupported method or request size')
            return {'decision':False,'reason':'Unsupported method or request size'}
        graphql=path=='graphql'; graphql_action=None
        try:
            if graphql:
                if method!='POST': raise ValueError('Unsupported GraphQL request')
                try:
                    validate_lookup(body,owner=self.owner,repository=self.repository)
                    if review_provenance is not None: raise ValueError('Unexpected lookup provenance')
                except ValueError:
                    metadata=review_provenance.metadata if review_provenance is not None else None
                    try: review=validate_review(body)
                    except ValueError:
                        creation=validate_create(body)
                        if (not isinstance(metadata,dict) or set(metadata)!={'repo_lookup','branch_lookup','publication','base_ref'}
                                or not isinstance(metadata['repo_lookup'],dict)
                                or not isinstance(metadata['branch_lookup'],dict)
                                or metadata['repo_lookup'].get('node_id')!=creation['repositoryId']
                                or metadata['branch_lookup'].get('head')!=creation['headRefName']
                                or not isinstance(metadata['publication'],dict)
                                or not isinstance(metadata['publication'].get('ref'),dict)
                                or metadata['publication']['ref'].get('name')!=creation['headRefName']
                                or not isinstance(metadata['base_ref'],dict)
                                or metadata['base_ref'].get('name')!=creation['baseRefName']):
                            raise ValueError('Trusted repository and branch lookups required')
                        graphql_action='create'
                    else:
                        if (not isinstance(metadata,dict) or set(metadata)!={'pr_lookup'}
                                or not isinstance(metadata['pr_lookup'],dict)
                                or metadata['pr_lookup'].get('node_id')!=review['pullRequestId']):
                            raise ValueError('Trusted PR lookup provenance required')
                        graphql_action='review'
            elif path==REPOSITORY_ROOT:
                if method!='GET' or body or review_provenance is not None:
                    raise ValueError('Repository metadata is read-only')
            else:
                path=_relative(path)
        except (ValueError,TypeError):
            await _record(self.audit,'github_refused',principal=principal,reason='Unsupported repository API path')
            return {'decision':False,'reason':'Unsupported repository API path'}
        action=_access_action(method,path,body,graphql_action)
        if not self.allows(principal,action):
            reason='Local Git permission does not allow this GitHub operation'
            await _record(self.audit,'github_refused',principal=principal,reason=reason)
            return {'decision':False,'reason':reason}
        try:
            files=_review_files(method,path,body)
            approved={}; link_evidence=()
            tree_body=body if method=='POST' and urlsplit(path).path=='git/trees' else None
            if review_provenance is not None:
                if (not isinstance(review_provenance.metadata,dict) or not isinstance(review_provenance.files,tuple)
                        or any(not isinstance(item,CapturedFile) for item in review_provenance.files)):
                    raise ValueError('Invalid retained provenance')
                retained=[item.content for item in review_provenance.files
                          if item.path=='/github/provenance/tree-request']
                if retained:
                    if len(retained)!=1 or tree_body is not None: raise ValueError('Invalid retained tree')
                    tree_body=retained[0]
            if tree_body is not None:
                base,links=gitlinks(tree_body)
                if links:
                    if not self.approved_skills: raise GitHubPublicationEvidenceRequired()
                    try:
                        approved,link_evidence=await verify_gitlinks(self,self.approved_skills,principal=principal,
                            native_session_id=native_session_id,base_tree=base,links=links,
                            session_guard=session_guard)
                    except ValueError as error:
                        reason='Skill gitlink verification failed: '+str(error)
                        await _record(self.audit,'github_refused',principal=principal,reason=reason)
                        return {'decision':False,'reason':reason}
            _text_upload(method,path,body,files,approved_gitlinks=approved)
            _publication_evidence(method,path,review_provenance)
            files+=link_evidence
            if review_provenance is not None:
                files+=review_provenance.files
            if len(files)>1024 or len({item.path for item in files})!=len(files):
                raise ValueError('Invalid retained provenance')
            decoded_query=unquote_plus(urlsplit(path).query,encoding='utf-8',errors='strict')
        except GitHubTextRequired:
            reason='Only verified UTF-8 text can be published; retain binary artifacts on the PVC'
            await _record(self.audit,'github_refused',principal=principal,reason=reason)
            return {'decision':False,'reason':reason}
        except GitHubPublicationEvidenceRequired:
            reason='GitHub object publication requires linked reviewed text evidence'
            await _record(self.audit,'github_refused',principal=principal,reason=reason)
            return {'decision':False,'reason':reason}
        except (ValueError,TypeError,UnicodeError,RecursionError):
            await _record(self.audit,'github_refused',principal=principal,reason='Invalid encoded review content')
            return {'decision':False,'reason':'Invalid encoded review content'}
        destination=(f'{self.origin}/graphql' if graphql else
                     f'{self.origin}/repos/{self.owner}/{self.repository}' if path==REPOSITORY_ROOT else
                     f'{self.origin}/repos/{self.owner}/{self.repository}/{path}')
        operation_value={'method':method,'destination':destination,'decoded_query':decoded_query,'body_base64':_b64(body),
                         'accept':'application/vnd.github+json','api_version':'2026-03-10'}
        if review_provenance is not None: operation_value['review_provenance']=review_provenance.metadata
        operation=_encode(operation_value)
        executor=_GitHubExecutor(self.audit,self.token,destination,method,body,operation,files,on_retry_hint,
                                 session_guard if link_evidence else None,
                                 access_guard=lambda:self.allows(principal,action))
        try:
            result=await Mediator(self.audit,self.rules_loader,self.checkbox,executor,native_session_id=native_session_id).handle(
                principal=principal,request=operation,justification=justification,files=files,request_id=mediation_request_id)
        except GitHubAccessRevoked:
            reason='Local Git permission changed before GitHub execution'
            await _record(self.audit,'github_refused',principal=principal,reason=reason)
            return {'decision':False,'reason':reason}
        if not result.decision:
            if result.retryable: raise ReviewUnavailable(result.reason)
            return {'decision':False,'reason':result.reason}
        response=json.loads(result.output)
        if response.get('uncertain') is True:
            await _record(self.audit,'github_http_unconfirmed',request_id=result.request_id,
                          status=response['status'],retry_not_before_ns=response['retry_not_before_ns'])
            raise GitHubResponseUncertain(response['retry_not_before_ns'])
        if graphql_action is not None and 200<=response['status']<300:
            try:
                observed=json.loads(base64.b64decode(response['body_base64'],validate=True),
                                    object_pairs_hook=_unique,parse_constant=_invalid_constant)
                if 'errors' in observed: raise ValueError('GraphQL mutation error')
                if graphql_action=='review':
                    review_result=observed['data']['addPullRequestReview']
                    if (not isinstance(review_result,dict) or 'clientMutationId' not in review_result
                            or review_result['clientMutationId'] is not None
                               and not isinstance(review_result['clientMutationId'],str)):
                        raise ValueError('Unconfirmed PR review')
                else:
                    pull=observed['data']['createPullRequest']['pullRequest']
                    if (not isinstance(pull,dict) or not isinstance(pull.get('id'),str) or not pull['id']
                            or not _pull_url(pull.get('url'),self.owner,self.repository)):
                        raise ValueError('Unconfirmed PR creation')
            except (KeyError,ValueError,TypeError,UnicodeError,RecursionError):
                await _record(self.audit,'github_http_unconfirmed',request_id=result.request_id,
                              status=response['status'],reason='Unconfirmed GraphQL mutation response')
                raise GitHubResponseUncertain(0) from None
        return {'decision':True,'request_id':result.request_id,'response':response}
