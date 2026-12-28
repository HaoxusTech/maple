"""Read reviewed rules from a configured Gitea service and trusted Git cache.

This component is not a governor or deployment boundary. The caller must keep
its token and audit outside the Sandbox, trust and protect the configured Git
service, reviewer identities and local object cache, and use the returned bytes
for the actual CheckBox decision. Complete network capture and audit-write
recursion are not implemented here.
"""

import asyncio
import base64
from dataclasses import dataclass, field
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import quote, urlsplit
import uuid

import aiohttp

from .rules_evidence import RulesUnapproved, validate_review
from .rules_snapshot import RulesSnapshot, RulesUnavailable, capture_rules


_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\Z")
_REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_RESPONSE_LIMIT = 16 * 1024 * 1024
_REVIEW_LIMIT = 10000
_EVIDENCE_LIMIT = 4 * 1024 * 1024


@dataclass(frozen=True)
class RulesEvidenceSnapshot:
    snapshot: RulesSnapshot
    evidence: bytes = field(repr=False)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_):
    raise ValueError("invalid JSON constant")


class GiteaRulesReader:
    """Fetch only configured rules metadata and capture the exact Git blob."""

    def __init__(self, origin, token, audit, *, owner, repository, branch, repository_id,
                 human_reviewers, cache, allow_local_http=False):
        if not isinstance(origin, str) or any(ord(char) < 33 or ord(char) > 126 for char in origin):
            raise ValueError("Invalid trusted rules service origin")
        try:
            parsed = urlsplit(origin)
            port = parsed.port
            host = parsed.hostname
            local = host is not None and ipaddress.ip_address(host).is_loopback
        except (TypeError, ValueError):
            # DNS names are valid only for HTTPS; malformed URLs fail below.
            try:
                parsed = urlsplit(origin)
                port, host, local = parsed.port, parsed.hostname, False
            except (TypeError, ValueError):
                raise ValueError("Invalid trusted rules service origin") from None
        if (parsed.scheme not in {"https", "http"} or not host or parsed.username is not None
                or parsed.password is not None or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
                or (parsed.scheme == "http" and not (allow_local_http is True and local))
                or (port is not None and not 0 < port < 65536)):
            raise ValueError("Rules service must use HTTPS, except an explicit loopback fixture")
        if (not isinstance(token, str) or not token or any(ord(char) < 33 or ord(char) > 126 for char in token)
                or not callable(getattr(audit, "record", None))
                or any(not isinstance(value, str) or not _NAME.fullmatch(value) for value in (owner, repository, branch))
                or type(repository_id) is not int or repository_id <= 0
                or not isinstance(human_reviewers, frozenset) or not human_reviewers
                or any(type(value) is not int or value <= 0 for value in human_reviewers)):
            raise ValueError("Invalid trusted rules reader configuration")
        try:
            cache_path = Path(cache)
        except (TypeError, ValueError):
            raise ValueError("Rules cache must be an absolute trusted path") from None
        if not cache_path.is_absolute() or ".." in cache_path.parts:
            raise ValueError("Rules cache must be an absolute trusted path")
        self.origin = origin.rstrip("/")
        self._token = token
        self.audit = audit
        self.owner, self.repository, self.branch = owner, repository, branch
        self.repository_id, self.human_reviewers, self.cache = repository_id, human_reviewers, cache_path
        self.lock = asyncio.Lock()

    async def _get(self, session, path):
        request_id = str(uuid.uuid4())
        request = {"id": request_id, "method": "GET", "url": self.origin + path}
        await self.audit.record("rules_http_request", json.dumps(request, ensure_ascii=False).encode())
        try:
            async with session.get(self.origin + path, headers={"Authorization": "token " + self._token},
                                   allow_redirects=False) as response:
                captured = bytearray()

                async def record_response(*, incomplete):
                    observed = {"id": request_id, "status": response.status,
                                "truncated": len(captured) > _RESPONSE_LIMIT, "incomplete": incomplete,
                                "body_base64": base64.b64encode(captured).decode("ascii")}
                    await self.audit.record("rules_http_response", json.dumps(observed).encode())

                try:
                    while len(captured) <= _RESPONSE_LIMIT:
                        chunk = await response.content.read(min(65536, _RESPONSE_LIMIT + 1 - len(captured)))
                        if not chunk:
                            break
                        captured.extend(chunk)
                except (aiohttp.ClientError, asyncio.TimeoutError, asyncio.CancelledError):
                    await record_response(incomplete=True)
                    raise
                await record_response(incomplete=False)
                if response.status != 200 or len(captured) > _RESPONSE_LIMIT:
                    raise RulesUnavailable("Rules service response was unavailable or incomplete")
                body = bytes(captured)
        except (aiohttp.ClientError, asyncio.TimeoutError) as error:
            await self.audit.record("rules_http_failure", json.dumps({"id": request_id,
                                                                      "type": type(error).__name__}).encode())
            raise RulesUnavailable("Rules service request could not be confirmed") from None
        except asyncio.CancelledError:
            await self.audit.record("rules_http_failure", json.dumps({"id": request_id,
                                                                      "type": "CancelledError"}).encode())
            raise
        try:
            return json.loads(body, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            raise RulesUnavailable("Rules service returned invalid JSON") from None

    async def load_current(self):
        """Validate a human-reviewed branch head and capture its rules bytes."""
        return (await self.load_evidence()).snapshot

    async def load_evidence(self):
        """Capture authenticated review metadata with the same checked rules revision."""
        async with self.lock:
            base = "/api/v1/repos/" + quote(self.owner, safe="") + "/" + quote(self.repository, safe="")
            branch_path = base + "/branches/" + quote(self.branch, safe="")
            timeout = aiohttp.ClientTimeout(total=30)
            async with aiohttp.ClientSession(timeout=timeout, trust_env=False) as session:
                branch = await self._get(session, branch_path)
                try:
                    revision = branch["commit"]["id"]
                    if not isinstance(revision, str) or not _REVISION.fullmatch(revision):
                        raise ValueError("invalid revision")
                except (KeyError, TypeError, ValueError):
                    raise RulesUnavailable("Rules branch has no valid revision") from None
                pull = await self._get(session, base + "/commits/" + revision + "/pull")
                commit = await self._get(session, base + "/git/commits/" + revision)
                try:
                    number = pull["number"]
                    if type(number) is not int or number <= 0:
                        raise ValueError("invalid pull number")
                except (KeyError, TypeError, ValueError):
                    raise RulesUnavailable("Rules pull request is invalid") from None
                reviews, seen, review_bytes = [], set(), 0
                for page in range(1, 1001):
                    values = await self._get(session, base + f"/pulls/{number}/reviews?limit=100&page={page}")
                    if not isinstance(values, list) or len(values) > 100 or len(reviews) + len(values) > _REVIEW_LIMIT:
                        raise RulesUnavailable("Rules review page is invalid")
                    review_bytes += len(json.dumps(values, ensure_ascii=True, allow_nan=False,
                                                   separators=(',', ':')).encode())
                    if review_bytes > _EVIDENCE_LIMIT:
                        raise RulesUnavailable("Rules review evidence exceeds its limit")
                    if not values:
                        break
                    for value in values:
                        try:
                            identifier = value["id"]
                            if type(identifier) is not int or identifier <= 0 or identifier in seen:
                                raise ValueError("duplicate or invalid review")
                        except (KeyError, TypeError, ValueError):
                            raise RulesUnavailable("Rules review pages are incomplete or repeated") from None
                        seen.add(identifier)
                        reviews.append(value)
                else:
                    raise RulesUnavailable("Rules review history exceeds the supported page limit")
                try:
                    reviewed = validate_review(repository_id=self.repository_id, branch=self.branch,
                                               revision=revision, human_reviewers=self.human_reviewers,
                                               branch_record=branch, pull=pull, merge_commit=commit,
                                               reviews=reviews, reviews_complete=True)
                except RulesUnapproved as error:
                    raise RulesUnavailable("Current rules revision lacks valid human approval") from error
                snapshot = await asyncio.to_thread(capture_rules, self.cache, reviewed)
                latest = await self._get(session, branch_path)
                try:
                    if latest["name"] != self.branch or latest["commit"]["id"] != revision:
                        raise RulesUnavailable("Rules branch changed during capture")
                except (KeyError, TypeError):
                    raise RulesUnavailable("Rules branch could not be rechecked") from None
                await self.audit.record("rules_snapshot", snapshot.content)
                binding = {"revision": snapshot.revision, "blob": snapshot.blob, "sha256": snapshot.sha256,
                           "pull_number": reviewed.pull_number, "reviewer_id": reviewed.reviewer_id,
                           "review_id": reviewed.review_id}
                await self.audit.record("rules_snapshot_binding", json.dumps(binding).encode())
                evidence = json.dumps({'branch_record':branch, 'pull':pull, 'merge_commit':commit,
                                       'reviews':reviews, 'reviews_complete':True}, ensure_ascii=True,
                                      allow_nan=False, separators=(',', ':')).encode()
                if len(evidence) > _EVIDENCE_LIMIT:
                    raise RulesUnavailable("Rules evidence exceeds its limit")
                return RulesEvidenceSnapshot(snapshot, evidence)
