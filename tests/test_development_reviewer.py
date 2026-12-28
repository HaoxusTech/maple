"""Stage-one allow-all remains bound to the request and a working audit."""

import json
from dataclasses import replace
import unittest

from maple.audit_latch import AuditLatch
from maple.development_reviewer import DevelopmentReviewer, DevelopmentRules, SNAPSHOT
from maple.governance_requirements_reference import RequirementsReference
from maple.governance_requirements_evidence import ApprovedRequirements, DELEGATED_REVIEW
from maple.governance_requirements_snapshot import RequirementsFile, RequirementsSnapshot
from maple.local_requirements_identity import TrustedRulesBootstrap, VerifiedLocalRequirements
from maple.mediation import ReviewMaterial
from maple.request_binding import BoundRequest
from maple.governor_schema import parse_decision


class DevelopmentReviewerTest(unittest.IsolatedAsyncioTestCase):
    async def test_dummy_reviewer_marks_unknown_classification_conservatively(self):
        class Audit:
            def __init__(self): self.rows=[]
            async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
        writer=Audit(); audit=AuditLatch(writer)
        bound=BoundRequest(b'fixture request',b'','fixture@example.org',SNAPSHOT.revision,())
        result=parse_decision(await DevelopmentReviewer(audit).review(ReviewMaterial('fixture',bound,SNAPSHOT,())))
        self.assertTrue(result.decision); self.assertTrue(result.mutating)
        self.assertEqual(writer.rows[0][1]['mutation_classification'],'conservative_unknown')

    async def test_dummy_reviewer_binds_local_revision_without_assessing_its_content(self):
        class Audit:
            def __init__(self): self.rows=[]
            async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
        writer=Audit(); audit=AuditLatch(writer)
        bootstrap=TrustedRulesBootstrap('maple-governance','a'*40,'b'*40,'c'*64)
        approval=VerifiedLocalRequirements('maple-governance','a'*40,'b'*40,None,None,bootstrap)
        snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('rules.md','100644',b'deny everything'),))
        reference=RequirementsReference.from_snapshot(snapshot)
        bound=BoundRequest(b'fixture request',b'','fixture@example.org',reference.revision,(),reference.digest())
        result=parse_decision(await DevelopmentReviewer(audit).review(ReviewMaterial('fixture',bound,snapshot,())))
        self.assertTrue(result.decision)
        self.assertEqual(writer.rows[0][1]['mode'],'development_allow_all')
        wrong=BoundRequest(b'fixture request',b'','fixture@example.org',reference.revision,(),'0'*64)
        with self.assertRaises(ValueError):
            await DevelopmentReviewer(audit).review(ReviewMaterial('fixture',wrong,snapshot,()))
        self.assertEqual(len(writer.rows),1)
    async def test_github_snapshot_requires_exact_account_review_identity(self):
        class Audit:
            def __init__(self): self.rows=[]
            async def record(self,kind,raw): self.rows.append((kind,json.loads(raw)))
        writer=Audit(); audit=AuditLatch(writer)
        approval=ApprovedRequirements(42,'main','a'*40,'b'*40,'c'*40,7,(100,))
        snapshot=RequirementsSnapshot(approval,'d'*64,(RequirementsFile('rules.md','100644',b'deny everything'),))
        reference=RequirementsReference.from_snapshot(snapshot)
        bound=BoundRequest(b'fixture request',b'','fixture@example.org',reference.revision,(),reference.digest())
        decision=parse_decision(await DevelopmentReviewer(audit).review(ReviewMaterial('fixture',bound,snapshot,())))
        self.assertTrue(decision.decision)  # Binding, not assessment of "deny everything".
        for changed in (replace(bound,rules_identity='0'*64),replace(bound,rules_revision='f'*40)):
            with self.assertRaises(ValueError):
                await DevelopmentReviewer(audit).review(ReviewMaterial('fixture',changed,snapshot,()))
        delegated=replace(snapshot,approval=replace(approval,review_provenance=DELEGATED_REVIEW))
        delegated_ref=RequirementsReference.from_snapshot(delegated)
        delegated_bound=replace(bound,rules_identity=delegated_ref.digest())
        with self.assertRaises(ValueError):
            await DevelopmentReviewer(audit).review(ReviewMaterial('fixture',delegated_bound,delegated,()))
        self.assertEqual(len(writer.rows),1)

    async def test_audit_failure_never_returns_an_approval(self):
        class FailingAudit:
            async def record(self,kind,raw): raise OSError('fixture audit failure')
        audit=AuditLatch(FailingAudit())
        bound=BoundRequest(b'fixture request',b'','fixture@example.org',SNAPSHOT.revision,())
        with self.assertRaises(OSError):
            await DevelopmentReviewer(audit).review(ReviewMaterial('fixture',bound,SNAPSHOT,()))
        self.assertTrue(audit.failed)
        with self.assertRaises(OSError): await DevelopmentRules(audit).load_current()
