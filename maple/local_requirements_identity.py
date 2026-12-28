"""Compact identities for an independently authenticated local rules history."""

from dataclasses import dataclass
import re
import uuid


@dataclass(frozen=True)
class TrustedRulesBootstrap:
    """An operator-supplied, independently authenticated initial rules revision."""

    repository: str
    revision: str
    tree: str
    provenance_sha256: str

    def __post_init__(self):
        if (not isinstance(self.repository, str)
                or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', self.repository)
                or '..' in self.repository
                or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{40}', value)
                       for value in (self.revision, self.tree))
                or not isinstance(self.provenance_sha256, str)
                or not re.fullmatch(r'[0-9a-f]{64}', self.provenance_sha256)):
            raise ValueError('A pinned bootstrap and its authenticated provenance are required')


@dataclass(frozen=True)
class VerifiedLocalRequirements:
    repository: str
    revision: str
    tree: str
    approval_sequence: int | None
    governance_request_id: str | None
    bootstrap: TrustedRulesBootstrap

    def __post_init__(self):
        if (not isinstance(self.bootstrap, TrustedRulesBootstrap) or self.repository != self.bootstrap.repository
                or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{40}', value)
                       for value in (self.revision, self.tree))):
            raise ValueError('A complete local requirements identity is required')
        if self.approval_sequence is None and self.governance_request_id is None:
            if (self.revision, self.tree) != (self.bootstrap.revision, self.bootstrap.tree):
                raise ValueError('Unreviewed requirements must match the trusted bootstrap')
        else:
            try:
                if (type(self.approval_sequence) is not int or not 0 < self.approval_sequence < 2**63
                        or not isinstance(self.governance_request_id, str)
                        or str(uuid.UUID(self.governance_request_id)) != self.governance_request_id
                        or self.revision == self.bootstrap.revision):
                    raise ValueError
            except (AttributeError, TypeError, ValueError):
                raise ValueError('The local requirements approval identity is invalid') from None

    @property
    def reviewed_head(self):
        return self.revision

    def value(self):
        return {'backend': 'local-git-v1', 'repository': self.repository, 'revision': self.revision,
                'tree': self.tree, 'approval_sequence': self.approval_sequence,
                'governance_request_id': self.governance_request_id,
                'bootstrap': {'repository': self.bootstrap.repository, 'revision': self.bootstrap.revision,
                              'tree': self.bootstrap.tree, 'provenance_sha256': self.bootstrap.provenance_sha256}}

    @classmethod
    def from_value(cls, value):
        fields = {'backend', 'repository', 'revision', 'tree', 'approval_sequence', 'governance_request_id', 'bootstrap'}
        if (not isinstance(value, dict) or set(value) != fields or value['backend'] != 'local-git-v1'
                or not isinstance(value['bootstrap'], dict)
                or set(value['bootstrap']) != {'repository', 'revision', 'tree', 'provenance_sha256'}):
            raise ValueError('The local requirements identity is invalid')
        bootstrap = TrustedRulesBootstrap(**value['bootstrap'])
        return cls(value['repository'], value['revision'], value['tree'], value['approval_sequence'],
                   value['governance_request_id'], bootstrap)
