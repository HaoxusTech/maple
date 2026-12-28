"""Read whole-tree approval evidence through the authenticated GitHub gateway."""

import asyncio
import base64
import json
import re

from .governance_requirements_evidence import DelegatedBootstrap, verify
from .rules_snapshot import RulesUnavailable


_SHA = re.compile(r'[0-9a-f]{40}\Z')


class GitHubRequirementsReader:
    """Verify a complete protected requirements revision through trusted GitHub evidence."""

    def __init__(self, source, audit, *, repository_id, branch, human_reviewers, delegated_bootstrap=None):
        if (not callable(getattr(source, 'get', None)) or not callable(getattr(audit, 'record', None))
                or type(repository_id) is not int or repository_id <= 0
                or not isinstance(branch, str) or re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', branch) is None
                or not isinstance(human_reviewers, frozenset) or not human_reviewers
                or any(type(value) is not int or value <= 0 for value in human_reviewers)):
            raise ValueError('Trusted source, repository and reviewer identities are required')
        self.source, self.audit, self.repository_id = source, audit, repository_id
        self.branch, self.human_reviewers, self.lock = branch, human_reviewers, asyncio.Lock()
        if (delegated_bootstrap is not None and
                (not isinstance(delegated_bootstrap,DelegatedBootstrap)
                 or delegated_bootstrap.repository_id!=repository_id or delegated_bootstrap.branch!=branch
                 or delegated_bootstrap.reviewer not in human_reviewers)):
            raise ValueError('Delegated bootstrap must match the trusted repository and reviewer')
        self.delegated_bootstrap=delegated_bootstrap

    async def _get(self, path):
        raw = await self.source.get(path)
        # The exact response is nested in the CheckBox audit transport; bound
        # it so both base64 envelopes fit the existing one-MiB audit frame.
        if not isinstance(raw, bytes) or not raw or len(raw) > 384 * 1024:
            raise RulesUnavailable('GitHub rules response is invalid')
        await self.audit.record('github_rules_observation', json.dumps(
            {'path': path, 'raw_base64': base64.b64encode(raw).decode('ascii')},
            ensure_ascii=True, separators=(',', ':')).encode())
        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value: raise ValueError('Duplicate JSON key')
                value[key] = item
            return value
        def invalid(_): raise ValueError('Invalid JSON constant')
        try: return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
        except (ValueError, UnicodeError, RecursionError):
            raise RulesUnavailable('GitHub rules response is not valid JSON') from None

    async def _pages(self, path):
        items, ids = [], set()
        for page in range(1, 102):
            values = await self._get(f'{path}?per_page=100&page={page}')
            if not isinstance(values, list) or len(values) > 100:
                raise RulesUnavailable('GitHub rules page is invalid')
            for item in values:
                if not isinstance(item, dict) or type(item.get('id')) is not int or item['id'] in ids:
                    raise RulesUnavailable('GitHub rules pages are incomplete or repeated')
                ids.add(item['id']); items.append(item)
            if len(values) < 100: return items
        raise RulesUnavailable('GitHub rules history exceeds its limit')


    async def load_current(self):
        async with self.lock:
            try:
                protection=await self._get('branches/'+self.branch+'/protection')
                branch=await self._get('branches/'+self.branch)
                revision=branch['commit']['sha']
                if not isinstance(revision,str) or not _SHA.fullmatch(revision):
                    raise ValueError('Invalid requirements revision')
                associated=await self._pages('commits/'+revision+'/pulls')
                matches=[item for item in associated if item.get('merge_commit_sha')==revision
                         and item.get('merged_at') is not None and item.get('base',{}).get('ref')==self.branch]
                if len(matches)!=1 or type(matches[0].get('number')) is not int or matches[0]['number']<=0:
                    raise ValueError('A unique merged PR is required')
                number=matches[0]['number']
                pull=await self._get('pulls/'+str(number))
                reviews=await self._pages('pulls/'+str(number)+'/reviews')
                commit=await self._get('git/commits/'+revision)
                head=pull['head']['sha']
                if not isinstance(head,str) or not _SHA.fullmatch(head):
                    raise ValueError('Invalid reviewed head')
                head_commit=await self._get('git/commits/'+head)
                branch_after=await self._get('branches/'+self.branch)
                protection_after=await self._get('branches/'+self.branch+'/protection')
                approved=verify(repository_id=self.repository_id,branch=self.branch,
                    human_reviewers=self.human_reviewers,protection=protection,protection_after=protection_after,
                    branch_record=branch,branch_after=branch_after,associated=associated,pull=pull,
                    commit=commit,head_commit=head_commit,reviews=reviews,delegated_bootstrap=self.delegated_bootstrap)
                await self.audit.record('governance_requirements_binding',json.dumps({
                    'repository_id':approved.repository_id,'branch':approved.branch,'revision':approved.revision,
                    'tree':approved.tree,'reviewed_head':approved.reviewed_head,'pull_number':approved.pull_number,
                    'reviewers':approved.reviewers,'review_provenance':approved.review_provenance},
                    separators=(',',':')).encode())
                return approved
            except asyncio.CancelledError:
                raise
            except Exception as error:
                await self.audit.record('governance_requirements_failure',
                    json.dumps({'type':type(error).__name__}).encode())
                raise RulesUnavailable('Governance requirements could not be verified') from None
