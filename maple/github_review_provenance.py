"""Validate retained GitHub publication evidence for a later review.

Sources must be loaded by the trusted, principal-bound outbox. This verifies
links between observed API requests and results; a branch observation is
point-in-time and unchanged base-tree content is not independently reviewed.
"""

import base64
from dataclasses import dataclass
import json
import re
from urllib.parse import urlsplit

from .mediation import CapturedFile
from .gh_pr_queries import (PULL_REQUEST_BY_NUMBER, PULL_REQUEST_FOR_BRANCH, REPOSITORY_LOOKUPS,
                            validate_lookup, validate_review, validate_create)

_SHA=re.compile(r'[0-9a-f]{40}\Z')


class ProvenanceError(ValueError):
    """Retained publication evidence is missing or inconsistent."""


@dataclass(frozen=True)
class ReviewProvenance:
    metadata: dict
    files: tuple


def _unique(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('duplicate key')
        result[key]=value
    return result


def _invalid(_): raise ValueError('invalid JSON constant')


def _json(raw):
    return json.loads(raw.decode('utf-8'),object_pairs_hook=_unique,parse_constant=_invalid)


def _source(source, method, path, status):
    if not isinstance(source,dict) or set(source)!={'id','request','result'}: raise ProvenanceError()
    request,result=source['request'],source['result']
    if (not isinstance(request,dict) or request.get('method')!=method or request.get('path')!=path
            or not isinstance(result,dict) or result.get('decision') is not True
            or not isinstance(result.get('request_id'),str) or not result['request_id']): raise ProvenanceError()
    response=result.get('response')
    if (not isinstance(response,dict) or type(response.get('status')) is not int
            or response['status']!=status): raise ProvenanceError()
    try:
        body=base64.b64decode(request['body_base64'],validate=True)
        justification=base64.b64decode(request['justification_base64'],validate=True)
        raw=base64.b64decode(response['body_base64'],validate=True)
        return body,_json(body) if body else None,justification,raw,_json(raw)
    except (KeyError,TypeError,ValueError,UnicodeError,RecursionError): raise ProvenanceError() from None


def _object_id(value):
    if not isinstance(value,str) or not _SHA.fullmatch(value): raise ProvenanceError()
    return value


def _ref_url(value, owner, repository):
    try:
        url=urlsplit(value); parts=url.path.split('/')
        return (url.scheme=='https' and url.hostname=='api.github.com' and url.port is None
                and url.username is None and url.password is None and not url.query and not url.fragment
                and len(parts)>=5 and parts[1]=='repos' and parts[2].casefold()==owner.casefold()
                and parts[3].casefold()==repository.casefold())
    except (ValueError,TypeError,AttributeError): return False


def _pr_review(body, sources, owner, repository, command_binding):
    if set(sources)!={'pr_lookup'}: raise ProvenanceError()
    if sources['pr_lookup']['request'].get('command_binding')!=command_binding: raise ProvenanceError()
    review=validate_review(body)
    lookup_raw,lookup,reason,response_raw,response=_source(sources['pr_lookup'],'POST','graphql',200)
    validate_lookup(lookup_raw,owner=owner,repository=repository)
    if (lookup.get('query')!=PULL_REQUEST_BY_NUMBER or not isinstance(response,dict)
            or 'errors' in response or not isinstance(response.get('data'),dict)
            or not isinstance(response['data'].get('repository'),dict)):
        raise ProvenanceError()
    pr=response['data']['repository'].get('pullRequest')
    number=lookup['variables']['pr_number']
    if (not isinstance(pr,dict) or type(pr.get('number')) is not int or pr['number']!=number
            or not isinstance(pr.get('id'),str) or pr['id']!=review['pullRequestId']):
        raise ProvenanceError()
    metadata={'pr_lookup':{'request_id':sources['pr_lookup']['id'],
                           'mediation_id':sources['pr_lookup']['result']['request_id'],
                           'number':number,'node_id':pr['id'],'point_in_time':True}}
    files=(CapturedFile('/github/provenance/pr-lookup-request',lookup_raw),
           CapturedFile('/github/provenance/pr-lookup-justification',reason),
           CapturedFile('/github/provenance/pr-lookup-response',response_raw))
    return ReviewProvenance(metadata,files)


def _pr_create(body, sources, owner, repository, command_binding):
    if set(sources)!={'repo_lookup','branch_lookup','base','tree','commit','ref','base_ref'}: raise ProvenanceError()
    for label in ('repo_lookup','branch_lookup','ref','base_ref'):
        if sources[label]['request'].get('command_binding')!=command_binding: raise ProvenanceError()
    creation=validate_create(body)
    repo_raw,repo_query,repo_reason,repo_response_raw,repo_response=_source(sources['repo_lookup'],'POST','graphql',200)
    branch_raw,branch_query,branch_reason,branch_response_raw,branch_response=_source(
        sources['branch_lookup'],'POST','graphql',200)
    validate_lookup(repo_raw,owner=owner,repository=repository)
    validate_lookup(branch_raw,owner=owner,repository=repository)
    if (repo_query.get('query') not in REPOSITORY_LOOKUPS or branch_query.get('query')!=PULL_REQUEST_FOR_BRANCH
            or branch_query['variables']['headRefName']!=creation['headRefName']
            or not isinstance(repo_response,dict) or 'errors' in repo_response
            or not isinstance(branch_response,dict) or 'errors' in branch_response):
        raise ProvenanceError()
    repo=repo_response['data']['repository']
    branch=branch_response['data']['repository']
    if (not isinstance(repo,dict) or repo.get('id')!=creation['repositoryId']
            or not isinstance(repo.get('name'),str) or repo['name'].casefold()!=repository.casefold()
            or not isinstance(repo.get('owner'),dict) or not isinstance(repo['owner'].get('login'),str)
            or repo['owner']['login'].casefold()!=owner.casefold()
            or not isinstance(branch,dict) or not isinstance(branch.get('pullRequests'),dict)
            or not isinstance(branch['pullRequests'].get('nodes'),list)):
        raise ProvenanceError()
    metadata={}
    for label in ('repo_lookup','branch_lookup'):
        metadata[label]={'request_id':sources[label]['id'],
                         'mediation_id':sources[label]['result']['request_id'],'point_in_time':True}
    metadata['repo_lookup']['node_id']=repo['id']
    metadata['branch_lookup']['head']=creation['headRefName']
    publication=resolve(method='POST',path='pulls',body=json.dumps({'head':creation['headRefName']}).encode(),
                        sources={label:sources[label] for label in ('base','tree','commit','ref')},
                        owner=owner,repository=repository)
    _,_,base_ref_reason,base_ref_raw,base_ref=_source(sources['base_ref'],'GET',
        'git/ref/heads/'+creation['baseRefName'],200)
    if (not isinstance(base_ref,dict) or base_ref.get('ref')!='refs/heads/'+creation['baseRefName']
            or not _ref_url(base_ref.get('url'),owner,repository) or not isinstance(base_ref.get('object'),dict)
            or base_ref['object'].get('type')!='commit'
            or base_ref['object'].get('sha')!=publication.metadata['base']['commit_sha']):
        raise ProvenanceError()
    metadata['publication']=publication.metadata
    metadata['base_ref']={'request_id':sources['base_ref']['id'],
                          'mediation_id':sources['base_ref']['result']['request_id'],
                          'name':creation['baseRefName'],'sha':base_ref['object']['sha'],'point_in_time':True}
    files=(CapturedFile('/github/provenance/repo-lookup-request',repo_raw),
           CapturedFile('/github/provenance/repo-lookup-justification',repo_reason),
           CapturedFile('/github/provenance/repo-lookup-response',repo_response_raw),
           CapturedFile('/github/provenance/branch-lookup-request',branch_raw),
           CapturedFile('/github/provenance/branch-lookup-justification',branch_reason),
           CapturedFile('/github/provenance/branch-lookup-response',branch_response_raw),
           CapturedFile('/github/provenance/base-ref-justification',base_ref_reason),
           CapturedFile('/github/provenance/base-ref-response',base_ref_raw))+publication.files
    return ReviewProvenance(metadata,files)


def resolve(*, method, path, body, sources, owner, repository, command_binding=None):
    """Return bound review material for supported linked publication writes."""
    try:
        if not isinstance(sources,dict) or not isinstance(body,bytes): raise ProvenanceError()
        if method=='POST' and path=='graphql':
            if set(sources)=={'pr_lookup'}:
                return _pr_review(body,sources,owner,repository,command_binding)
            return _pr_create(body,sources,owner,repository,command_binding)
        updating=(method=='PATCH' and isinstance(path,str)
                  and re.fullmatch(r'git/refs/heads/[A-Za-z0-9_.~/-]+',path) is not None)
        action=({'base','tree','commit','ref'} if updating else
                {('POST','git/commits'):{'base','tree'},('POST','git/refs'):{'base','tree','commit'},
                 ('POST','pulls'):{'base','tree','commit','ref'}}.get((method,path)))
        if action is None or set(sources)!=action: raise ProvenanceError()
        request=_json(body)
        if not isinstance(request,dict): raise ProvenanceError()
        tree_raw,tree,tree_reason,tree_response_raw,tree_response=_source(sources['tree'],'POST','git/trees',201)
        if (not isinstance(tree,dict) or set(tree)!={'base_tree','tree'} or not _SHA.fullmatch(tree['base_tree'])
                or not isinstance(tree['tree'],list) or not 1<=len(tree['tree'])<=256
                or not isinstance(tree_response,dict)):
            raise ProvenanceError()
        tree_id=_object_id(tree_response.get('sha')); files=[CapturedFile('/github/provenance/tree-request',tree_raw),
            CapturedFile('/github/provenance/tree-justification',tree_reason),
            CapturedFile('/github/provenance/tree-response',tree_response_raw)]
        paths=set()
        for index,entry in enumerate(tree['tree']):
            if (not isinstance(entry,dict) or not isinstance(entry.get('path'),str)
                    or not entry['path'] or entry['path'].startswith('/') or '\x00' in entry['path']
                    or any(part in ('','.','..','.git') for part in entry['path'].split('/'))
                    or entry['path'] in paths): raise ProvenanceError()
            paths.add(entry['path'])
            if (entry.get('type')=='commit' and entry.get('mode')=='160000'
                    and set(entry)=={'path','mode','type','sha'} and isinstance(entry['sha'],str)
                    and _SHA.fullmatch(entry['sha'])):
                # The trusted repository revalidates this pointer against the
                # configured skills source for every effect using this tree.
                continue
            if entry.get('type')!='blob' or entry.get('mode') not in ('100644','100755','120000'):
                raise ProvenanceError()
            if set(entry)=={'path','mode','type','content'} and isinstance(entry['content'],str):
                files.append(CapturedFile('/github/provenance/tree-entry/'+str(index),entry['content'].encode('utf-8')))
            elif set(entry)!={'path','mode','type','sha'} or entry['sha'] is not None:
                # A SHA-only blob is not proof that its bytes were reviewed.
                raise ProvenanceError()
        metadata={'tree':{'request_id':sources['tree']['id'],
                          'mediation_id':sources['tree']['result']['request_id'],'sha':tree_id},
                  'base_tree':tree['base_tree']}
        if method=='POST' and path=='git/commits':
            commit=request
            if commit.get('tree')!=tree_id: raise ProvenanceError()
        else:
            commit_raw,commit,commit_reason,commit_response_raw,commit_response=_source(sources['commit'],'POST','git/commits',201)
            if (not isinstance(commit,dict) or commit.get('tree')!=tree_id or not isinstance(commit.get('parents'),list)
                    or len(commit['parents'])!=1 or not _SHA.fullmatch(commit['parents'][0])
                    or not isinstance(commit_response,dict) or not isinstance(commit_response.get('tree'),dict)
                    or commit_response['tree'].get('sha')!=tree_id or not isinstance(commit_response.get('parents'),list)
                    or len(commit_response['parents'])!=1 or not isinstance(commit_response['parents'][0],dict)
                    or commit_response['parents'][0].get('sha')!=commit['parents'][0]): raise ProvenanceError()
            commit_id=_object_id(commit_response.get('sha'))
            files.extend((CapturedFile('/github/provenance/commit-request',commit_raw),
                          CapturedFile('/github/provenance/commit-justification',commit_reason),
                          CapturedFile('/github/provenance/commit-response',commit_response_raw)))
            metadata['commit']={'request_id':sources['commit']['id'],
                                'mediation_id':sources['commit']['result']['request_id'],'sha':commit_id}
        if (not isinstance(commit.get('parents'),list) or len(commit['parents'])!=1
                or not isinstance(commit['parents'][0],str) or not _SHA.fullmatch(commit['parents'][0])):
            raise ProvenanceError()
        parent=commit['parents'][0]
        _,_,base_reason,base_raw,base=_source(sources['base'],'GET','git/commits/'+parent,200)
        if (not isinstance(base,dict) or base.get('sha')!=parent or not isinstance(base.get('tree'),dict)
                or base['tree'].get('sha')!=tree['base_tree']): raise ProvenanceError()
        files.extend((CapturedFile('/github/provenance/base-justification',base_reason),
                      CapturedFile('/github/provenance/base-response',base_raw)))
        metadata['base']={'request_id':sources['base']['id'],'mediation_id':sources['base']['result']['request_id'],
                          'commit_sha':parent,'tree_sha':tree['base_tree']}
        if path!='git/commits':
            if path=='git/refs':
                if request.get('sha')!=commit_id or not isinstance(request.get('ref'),str): raise ProvenanceError()
            else:
                head=path[len('git/refs/heads/'):] if updating else request.get('head')
                if not isinstance(head,str) or not head or ':' in head: raise ProvenanceError()
                if updating and (set(request)!={'sha','force'} or request['sha']!=commit_id
                                 or request['force'] is not False): raise ProvenanceError()
                _,_,ref_reason,ref_raw,ref=_source(sources['ref'],'GET','git/ref/heads/'+head,200)
                if (not isinstance(ref,dict) or ref.get('ref')!='refs/heads/'+head
                        or not _ref_url(ref.get('url'),owner,repository) or not isinstance(ref.get('object'),dict)
                        or ref['object'].get('type')!='commit'
                        or ref['object'].get('sha')!=(parent if updating else commit_id)):
                    raise ProvenanceError()
                files.extend((CapturedFile('/github/provenance/ref-justification',ref_reason),
                              CapturedFile('/github/provenance/ref-response',ref_raw)))
                metadata['ref']={'request_id':sources['ref']['id'],
                                 'mediation_id':sources['ref']['result']['request_id'],'name':head,
                                 'sha':parent if updating else commit_id,
                                 'point_in_time':True}
        return ReviewProvenance(metadata,tuple(files))
    except (ProvenanceError,ValueError,TypeError,KeyError,UnicodeError,RecursionError):
        raise ProvenanceError('GitHub publication provenance is unavailable or inconsistent') from None
