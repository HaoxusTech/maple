"""Validate a narrow set of rules-review facts from a trusted Git service.

This is not a policy loader or an authentication mechanism. Callers must fetch
and audit complete, authentic records from the configured protected service,
bind the policy bytes to the revision, and fail closed on any fetch failure.
"""

from dataclasses import dataclass
from datetime import datetime
import re


_OBJECT_ID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_CHANGE_REQUESTS = {"REQUEST_CHANGES", "CHANGES_REQUESTED"}
_DECISIONS = {"APPROVED", "DISMISSED", *_CHANGE_REQUESTS}
_REVIEW_STATES = {*_DECISIONS, "COMMENT", "COMMENTED", "PENDING", "REQUEST_REVIEW"}


class RulesUnapproved(ValueError):
    """The supplied facts do not establish the required human review."""


@dataclass(frozen=True)
class ReviewedRules:
    revision: str
    pull_number: int
    reviewed_head: str
    reviewer_id: int
    review_id: int


def _positive_id(value):
    return type(value) is int and value > 0


def _object_id(value):
    return isinstance(value, str) and _OBJECT_ID.fullmatch(value) is not None


def _time(value):
    if not isinstance(value, str):
        raise RulesUnapproved("Review timestamps are incomplete")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timestamp lacks a timezone")
        return parsed
    except (ValueError, OverflowError):
        raise RulesUnapproved("Review timestamps are invalid") from None


def validate_review(*, repository_id, branch, revision, human_reviewers,
                    branch_record, pull, merge_commit, reviews, reviews_complete):
    """Check exact-revision human review facts, without fetching or authorizing.

    Accept only a two-parent merge commit whose second parent is the reviewed
    head. Squash, rebase and other merge strategies require separate evidence.
    `reviews_complete` must come from a trusted, fully paginated fetch, not the
    request being evaluated. Human IDs and repository identity are trusted
    deployment configuration, not agent-supplied fields.
    """
    if (not _positive_id(repository_id) or not isinstance(branch, str) or not branch
            or not _object_id(revision) or not isinstance(human_reviewers, frozenset)
            or not human_reviewers or any(not _positive_id(item) for item in human_reviewers)
            or reviews_complete is not True or not isinstance(reviews, list)):
        raise RulesUnapproved("Rules identity or complete review evidence is unavailable")
    try:
        head = pull["head"]["sha"]
        author = pull["user"]["id"]
        merged_by = pull["merged_by"]
        parents = merge_commit["parents"]
        if (branch_record["name"] != branch or branch_record["commit"]["id"] != revision
                or pull["state"] != "closed" or pull["merged"] is not True
                or pull["merge_commit_sha"] != revision or pull["base"]["ref"] != branch
                or not _positive_id(pull["base"]["repo"]["id"]) or pull["base"]["repo"]["id"] != repository_id
                or not _positive_id(pull["number"]) or not _positive_id(author)
                or not _object_id(head) or merge_commit["sha"] != revision
                or not isinstance(parents, list) or len(parents) != 2
                or not _object_id(parents[0]["sha"]) or parents[1]["sha"] != head
                or not _positive_id(merged_by["id"]) or merged_by["id"] not in human_reviewers
                or merged_by["type"] != "User"):
            raise RulesUnapproved("Rules merge does not match the protected branch and reviewed head")
        merged_at = _time(pull["merged_at"])
        decisions = {}
        seen_ids = set()
        for review in reviews:
            review_id, reviewer = review["id"], review["user"]["id"]
            if not _positive_id(review_id) or review_id in seen_ids or not _positive_id(reviewer):
                raise RulesUnapproved("Review identity is invalid or duplicated")
            seen_ids.add(review_id)
            state = review["state"]
            if not isinstance(state, str) or state not in _REVIEW_STATES:
                raise RulesUnapproved("Review state is invalid or unsupported")
            if reviewer not in human_reviewers or state not in _DECISIONS:
                continue
            submitted = _time(review["submitted_at"])
            candidate = (submitted, review_id, review)
            if reviewer not in decisions or candidate[:2] > decisions[reviewer][:2]:
                decisions[reviewer] = candidate
        if any(review["state"] in _CHANGE_REQUESTS for _, _, review in decisions.values()):
            raise RulesUnapproved("A trusted reviewer requested changes")
        for reviewer, (submitted, review_id, review) in decisions.items():
            if (reviewer != author and review["user"]["type"] == "User" and review["state"] == "APPROVED"
                    and review["dismissed"] is False and review["stale"] is False
                    and review["commit_id"] == head and submitted < merged_at):
                return ReviewedRules(revision, pull["number"], head, reviewer, review_id)
    except (KeyError, TypeError, IndexError):
        raise RulesUnapproved("Rules review evidence is incomplete") from None
    raise RulesUnapproved("No current independent human approval predates the merge")
