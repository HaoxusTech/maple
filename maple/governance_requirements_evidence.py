"""Verify whole-tree GitHub review evidence for governance requirements.

The caller must authenticate the GitHub origin, obtain complete PR/review pages,
protect reviewer identity configuration, and audit each observation. This
module validates those supplied observations; it does not fetch or activate them.
"""

from dataclasses import dataclass
from datetime import datetime
import re

from .rules_snapshot import RulesUnavailable

_SHA = re.compile(r'[0-9a-f]{40}\Z')
_STATES = {'APPROVED', 'CHANGES_REQUESTED', 'DISMISSED', 'COMMENTED', 'PENDING'}


def _object(value):
    return isinstance(value, str) and _SHA.fullmatch(value) is not None


def _identity(value):
    return type(value) is int and value > 0


def _time(value):
    if not isinstance(value, str):
        raise ValueError('Missing review time')
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValueError('Review time lacks a timezone')
    return result


DELEGATED_BOOTSTRAP_MARKER = 'Maple-Review-Provenance: delegated-automated-bootstrap'
ACCOUNT_REVIEW = 'configured_user_account'
DELEGATED_REVIEW = 'delegated_automated_bootstrap'


@dataclass(frozen=True)
class DelegatedBootstrap:
    """One explicitly configured development-only delegated review."""

    repository_id: int
    branch: str
    pull_number: int
    reviewed_head: str
    tree: str
    reviewer: int

    def __post_init__(self):
        if (not _identity(self.repository_id) or not _identity(self.pull_number) or not _identity(self.reviewer)
                or not isinstance(self.branch,str) or re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',self.branch) is None
                or not _object(self.reviewed_head) or not _object(self.tree)):
            raise ValueError('A fully pinned delegated bootstrap is required')


@dataclass(frozen=True)
class ApprovedRequirements:
    repository_id: int
    branch: str
    revision: str
    tree: str
    reviewed_head: str
    pull_number: int
    reviewers: tuple
    review_provenance: str = ACCOUNT_REVIEW


def verify(*, repository_id, branch, human_reviewers, protection, protection_after,
           branch_record, branch_after, associated, pull, commit, head_commit, reviews,
           delegated_bootstrap=None):
    """Validate a protected merge whose complete tree equals the approved head.

    This conservative rule refuses even legitimate merges when the base moved
    and the resulting tree differs from the reviewed head. Rebase/review and
    merge again instead of inferring approval of unreviewed files.
    """
    try:
        if (not _identity(repository_id) or not isinstance(branch,str)
                or re.fullmatch(r'[A-Za-z0-9_.-]{1,100}',branch) is None
                or not isinstance(human_reviewers,frozenset) or not human_reviewers
                or any(not _identity(value) for value in human_reviewers)
                or not isinstance(associated,list) or not isinstance(reviews,list)
                or delegated_bootstrap is not None and not isinstance(delegated_bootstrap,DelegatedBootstrap)
                or not isinstance(protection,dict) or protection_after!=protection):
            raise ValueError('Invalid trusted configuration or observations')
        settings=protection['required_pull_request_reviews']
        minimum=settings['required_approving_review_count']
        allowances=settings.get('bypass_pull_request_allowances') or {}
        if (protection['enforce_admins']['enabled'] is not True
                or protection['allow_force_pushes']['enabled'] is not False
                or protection['allow_deletions']['enabled'] is not False
                or settings['dismiss_stale_reviews'] is not True
                # Exact-head non-author approval is verified below. Requiring
                # GitHub's additional last-pusher restriction is redundant.
                or type(settings['require_last_push_approval']) is not bool
                or type(minimum) is not int or minimum<1
                or not isinstance(allowances,dict)
                or any(allowances.get(key,[]) for key in ('users','teams','apps'))):
            raise ValueError('Protected branch requirements are insufficient')
        revision=branch_record['commit']['sha']; head=pull['head']['sha']
        number=pull['number']; author=pull['user']['id']; tree=commit['tree']['sha']
        if (branch_record['name']!=branch or branch_after['name']!=branch
                or branch_after['commit']['sha']!=revision or not _object(revision) or not _object(head)
                or not _object(tree) or not _identity(number) or not _identity(author)
                or pull['state']!='closed' or pull['merged'] is not True
                or pull['merge_commit_sha']!=revision or pull['base']['ref']!=branch
                or pull['base']['repo']['id']!=repository_id or commit['sha']!=revision
                or head_commit['sha']!=head or head_commit['tree']['sha']!=tree):
            raise ValueError('Merge or complete reviewed tree differs')
        matches=[item for item in associated if isinstance(item,dict)
                 and item.get('merge_commit_sha')==revision and item.get('merged_at') is not None
                 and item.get('base',{}).get('ref')==branch]
        if len(matches)!=1 or matches[0].get('number')!=number:
            raise ValueError('A unique associated merged PR is required')
        parents=commit['parents']
        if (not isinstance(parents,list) or len(parents) not in (1,2)
                or any(not isinstance(parent,dict) or not _object(parent.get('sha')) for parent in parents)
                or len(parents)==2 and parents[1]['sha']!=head):
            raise ValueError('Merge ancestry differs')
        merged=_time(pull['merged_at']); latest={}; seen=set()
        for review in reviews:
            review_id,reviewer,state=review['id'],review['user']['id'],review['state']
            if (not _identity(review_id) or review_id in seen or not _identity(reviewer) or state not in _STATES):
                raise ValueError('Invalid review')
            seen.add(review_id)
            if state not in {'APPROVED','CHANGES_REQUESTED','DISMISSED'}: continue
            submitted=_time(review['submitted_at'])
            if submitted>=merged: continue
            candidate=(submitted,review_id,review)
            if reviewer not in latest or candidate[:2]>latest[reviewer][:2]: latest[reviewer]=candidate
        if any(value[2]['state']=='CHANGES_REQUESTED' for value in latest.values()):
            raise ValueError('A reviewer requested changes')
        approved=tuple(sorted(reviewer for reviewer,(_,_,review) in latest.items()
            if reviewer in human_reviewers and reviewer!=author and review['user']['type']=='User'
            and review['state']=='APPROVED' and review['commit_id']==head))
        if len(approved)<minimum: raise ValueError('Configured non-author approval is unavailable')
        delegated=[]
        for reviewer in approved:
            body=latest[reviewer][2].get('body')
            if body is not None and not isinstance(body,str): raise ValueError('Invalid approval provenance')
            if body and DELEGATED_BOOTSTRAP_MARKER in (line.strip() for line in body.splitlines()):
                delegated.append(reviewer)
        pinned=(delegated_bootstrap is not None and
                (repository_id,branch,number,head,tree)==(delegated_bootstrap.repository_id,
                 delegated_bootstrap.branch,delegated_bootstrap.pull_number,
                 delegated_bootstrap.reviewed_head,delegated_bootstrap.tree))
        if pinned or delegated:
            if (not pinned or minimum!=1 or approved!=(delegated_bootstrap.reviewer,)
                    or delegated!=[delegated_bootstrap.reviewer]):
                raise ValueError('Delegated bootstrap provenance does not match its trusted pin')
            provenance=DELEGATED_REVIEW
        else:
            provenance=ACCOUNT_REVIEW
        return ApprovedRequirements(repository_id,branch,revision,tree,head,number,approved,provenance)
    except (AttributeError,KeyError,TypeError,ValueError,OverflowError,RecursionError):
        raise RulesUnavailable('Governance requirements review evidence could not be confirmed') from None
