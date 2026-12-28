"""Explicit stage-one allow-all mode; this is not a governance assessment."""

import hashlib
import json

from .audit_latch import AuditLatch
from .governance_requirements_reference import RequirementsReference
from .governance_requirements_evidence import ACCOUNT_REVIEW, ApprovedRequirements
from .governance_requirements_snapshot import RequirementsSnapshot
from .local_requirements_identity import VerifiedLocalRequirements
from .mediation import ReviewMaterial
from .rules_snapshot import RulesSnapshot


_CONTENT=b'Maple stage-one development mode: all valid requests are allowed; no governance assessment is performed.\n'
_DIGEST=hashlib.sha256(_CONTENT).hexdigest()
# A deterministic synthetic identity satisfies the transport's fixed-width
# binding contract; it is not a Git commit or an approved requirements tree.
SNAPSHOT=RulesSnapshot(_DIGEST,_DIGEST,_DIGEST,_CONTENT)
_DECISION=b'{"decision":true,"explaination":"","mutating":true}'


class DevelopmentRules:
    def __init__(self,audit):
        if not isinstance(audit,AuditLatch): raise ValueError('Latched audit is required')
        self.audit=audit

    async def load_current(self):
        if self.audit.failed: raise OSError('Audit unavailable')
        return SNAPSHOT


class DevelopmentReviewer:
    """Approve valid bound requests only after recording the explicit mode."""
    def __init__(self,audit):
        if not isinstance(audit,AuditLatch): raise ValueError('Latched audit is required')
        self.audit=audit

    async def review(self,material):
        if (not isinstance(material,ReviewMaterial) or not material.bound.request
                or tuple(item.identity() for item in material.files)!=material.bound.files):
            raise ValueError('Invalid development review material')
        if material.rules==SNAPSHOT:
            valid=(material.bound.rules_revision==SNAPSHOT.revision and material.bound.rules_identity is None)
        elif (isinstance(material.rules,RequirementsSnapshot)
              and (isinstance(material.rules.approval,VerifiedLocalRequirements)
                   or isinstance(material.rules.approval,ApprovedRequirements)
                   and material.rules.approval.review_provenance==ACCOUNT_REVIEW)):
            reference=RequirementsReference.from_snapshot(material.rules)
            valid=(material.bound.rules_revision==reference.revision and material.bound.rules_identity==reference.digest())
        else:
            valid=False
        if not valid: raise ValueError('Development review policy binding differs')
        await self.audit.record('development_allow_all_decision',json.dumps({
            'request_id':material.request_id,'digest':material.bound.digest(),
            'mode':'development_allow_all','decision':True,'mutating':True,
            'mutation_classification':'conservative_unknown'},separators=(',',':')).encode())
        return _DECISION
