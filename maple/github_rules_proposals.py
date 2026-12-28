"""Restrict agent requests against a protected proposal repository."""

import base64
import json
import re
from urllib.parse import urlsplit

from .github_repository import GitHubRepository, REPOSITORY_ROOT, _relative
from .mediation import _native_session_id
from .gh_pr_queries import validate_create, validate_lookup
from .worker_transport import _json


_BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\Z')


def _branch(value, protected):
    return (isinstance(value, str) and _BRANCH.fullmatch(value) is not None and value != protected
            and not value.endswith(('.', '/', '.lock')) and '..' not in value and '//' not in value
            and '@{' not in value and all(part and not part.startswith('.') for part in value.split('/')))


def _proposal(method, path, body, protected, *, owner, repository):
    try:
        if path==REPOSITORY_ROOT:
            return method=='GET'
        if method=='POST' and path=='graphql':
            try:
                validate_lookup(body,owner=owner,repository=repository)
                return True
            except ValueError:
                creation=validate_create(body)
                return (creation['baseRefName']==protected
                        and _branch(creation['headRefName'],protected))
        path=_relative(path)
        target=urlsplit(path).path
        if method=='GET': return True
        if method=='POST' and target in ('git/blobs','git/trees','git/commits'):
            return True
        if method=='POST' and target=='git/refs':
            value=_json(body)
            return (isinstance(value,dict) and isinstance(value.get('ref'),str)
                    and value['ref'].startswith('refs/heads/')
                    and _branch(value['ref'][len('refs/heads/'):],protected))
        if method=='PATCH' and target.startswith('git/refs/heads/'):
            branch=target[len('git/refs/heads/'):]; value=_json(body)
            return (isinstance(value,dict) and _branch(branch,protected)
                    and value.get('force',False) is False)
        if method=='POST' and target=='pulls':
            value=_json(body)
            return (isinstance(value,dict) and value.get('base')==protected
                    and _branch(value.get('head'),protected))
    except (ValueError,TypeError,UnicodeError,RecursionError):
        return False
    return False


class GitHubRulesProposals(GitHubRepository):
    """Allow branches and PRs, never protected-branch updates or merges."""

    def __init__(self,*args,protected_branch='main',**kwargs):
        super().__init__(*args,**kwargs)
        if not _branch(protected_branch, ''): raise ValueError('Invalid protected branch')
        self.protected_branch=protected_branch

    async def request(self,*,principal,method,path,body,justification=b'',on_retry_hint=None,review_provenance=None,
                      native_session_id=None,session_guard=None,mediation_request_id=None):
        native_session_id=_native_session_id(native_session_id)
        if not _proposal(method,path,body,self.protected_branch,owner=self.owner,repository=self.repository):
            await self.audit.record('rules_proposal_refused',json.dumps({'principal':principal,'method':method,
                'owner':self.owner,'repository':self.repository,'path':path,
                'body_base64':base64.b64encode(body).decode('ascii'),
                'justification_base64':base64.b64encode(justification).decode('ascii'),
                **({'native_session_id':native_session_id} if native_session_id is not None else {})},
                ensure_ascii=True,separators=(',',':')).encode())
            return {'decision':False,'reason':'Only protected-repository branches and pull request proposals are allowed'}
        return await super().request(principal=principal,method=method,path=path,body=body,
            justification=justification,on_retry_hint=on_retry_hint,review_provenance=review_provenance,
            native_session_id=native_session_id,session_guard=session_guard,mediation_request_id=mediation_request_id)
