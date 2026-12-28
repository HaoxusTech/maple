"""First-party checks for request, decision and effect ordering."""

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from maple.audit_journal import AuditJournal
from maple.mediation import CapturedFile, EffectNotApplied, EffectUncertain, Mediator
from maple.rules_snapshot import RulesSnapshot, RulesUnavailable


class Loader:
    def __init__(self, audit):
        self.audit = audit
        self.failed = False
        content = b"fixture policy"
        self.rules = RulesSnapshot("a" * 40, "b" * 40, hashlib.sha256(content).hexdigest(), content)

    async def load_current(self):
        if self.failed:
            raise RulesUnavailable("fixture rules unavailable")
        return self.rules


class CheckBox:
    def __init__(self):
        self.raw = b'{"decision":true,"explaination":"Allowed for fixture","mutating":true}'
        self.material = []
        self.error = None

    async def review(self, material):
        self.material.append(material)
        if self.error:
            raise self.error
        return self.raw


class Executor:
    def __init__(self):
        self.material = []
        self.error = None

    async def execute(self, material):
        self.material.append(material)
        if self.error:
            raise self.error
        return b"raw result\0\xff"


class FailingAudit:
    def __init__(self, journal, fail):
        self.journal, self.fail = journal, fail

    async def record(self, kind, raw):
        if kind == self.fail:
            raise OSError("fixture audit outage")
        await self.journal.record(kind, raw)


class MediationTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.journal = AuditJournal(Path(self.temporary) / "audit")
        self.loader, self.checkbox, self.executor = Loader(self.journal), CheckBox(), Executor()
        self.mediator = Mediator(self.journal, self.loader, self.checkbox, self.executor)

    async def asyncTearDown(self):
        await self.journal.close()

    async def send(self, mediator=None):
        return await (mediator or self.mediator).handle(
            principal="owner@example.org", request=b"request\0sensitive\xff", justification=b"exact reason\n",
            files=(CapturedFile("/workspace/file", b"captured file\0"),))

    def observations(self):
        return [(kind, json.loads(raw)) for kind, raw in
                self.journal.db.execute("SELECT kind, raw FROM observations ORDER BY sequence")]

    async def test_only_valid_true_executes_the_same_immutable_material(self):
        result = await self.send()
        self.assertTrue(result.decision)
        self.assertEqual(result.reason, "")
        self.assertEqual(result.output, b"raw result\0\xff")
        self.assertIs(self.checkbox.material[0], self.executor.material[0])
        material = self.executor.material[0]
        self.assertEqual(material.bound.request, b"request\0sensitive\xff")
        self.assertEqual(material.bound.justification, b"exact reason\n")
        self.assertEqual(material.files[0].content, b"captured file\0")
        self.assertEqual(material.bound.files[0].sha256, hashlib.sha256(material.files[0].content).hexdigest())
        records = self.observations()
        self.assertEqual([kind for kind, _ in records], ["agent_request", "checkbox_request", "checkbox_response",
                         "checkbox_decision", "effect_intent", "effect_result"])
        self.assertEqual(base64.b64decode(records[0][1]["request_base64"]), material.bound.request)
        self.assertEqual(base64.b64decode(records[0][1]["justification_base64"]), material.bound.justification)
        self.assertEqual(base64.b64decode(records[0][1]["files"][0]["content_base64"]), material.files[0].content)
        self.assertEqual(records[1][1]["digest"], material.bound.digest())
        decision = records[3][1]
        self.assertEqual(decision['request_id'],result.request_id)
        self.assertEqual(decision['principal'],'owner@example.org')
        self.assertEqual(decision['rules_revision'],self.loader.rules.revision)
        self.assertIs(decision['mutating'],True)
        self.assertEqual(decision['explaination'],'Allowed for fixture')
        self.assertNotIn('reason',decision)
        self.assertEqual(base64.b64decode(records[-1][1]["raw_base64"]), result.output)

    async def test_mutation_classification_is_separate_from_the_observed_effect(self):
        self.checkbox.raw=b'{"decision":false,"explaination":"Denied fixture","mutating":true}'
        denied=await self.send(); self.assertFalse(denied.decision)
        records=self.observations()
        decision=next(value for kind,value in records if kind=='checkbox_decision')
        self.assertIs(decision['mutating'],True)
        self.assertEqual(decision['explaination'],'Denied fixture')
        self.assertNotIn('effect_intent',[kind for kind,_ in records])
        self.assertEqual(self.executor.material,[])
        self.checkbox.raw=b'{"decision":true,"explaination":"","mutating":false}'
        allowed=await self.send(); self.assertTrue(allowed.decision)
        decisions=[value for kind,value in self.observations() if kind=='checkbox_decision']
        self.assertIs(decisions[-1]['mutating'],False)

    async def test_trusted_native_session_is_recorded_across_request_decision_and_outcome(self):
        session='00000000-0000-4000-8000-000000000001'
        mediator=Mediator(self.journal,self.loader,self.checkbox,self.executor,native_session_id=session)
        result=await self.send(mediator)
        records=self.observations()
        self.assertEqual({row['request_id'] for _,row in records},{result.request_id})
        self.assertTrue(all(row['native_session_id']==session for _,row in records))
        with self.assertRaises(ValueError):
            Mediator(self.journal,self.loader,self.checkbox,self.executor,native_session_id='not-a-native-session')

    async def test_trusted_attempt_id_is_recorded_and_invalid_ids_never_start(self):
        request_id='00000000-0000-4000-8000-000000000101'
        result=await self.mediator.handle(principal='owner@example.org',request=b'action',request_id=request_id)
        self.assertEqual(result.request_id,request_id)
        self.assertEqual({row['request_id'] for _,row in self.observations()},{request_id})
        before=len(self.observations())
        with self.assertRaises(ValueError):
            await self.mediator.handle(principal='owner@example.org',request=b'action',request_id='invalid')
        self.assertEqual(len(self.observations()),before)

    async def test_review_only_session_preserves_audit_shape_and_rejects_conflicts(self):
        thread='00000000-0000-4000-8000-000000000001'
        mediator=Mediator(self.journal,self.loader,self.checkbox,self.executor,review_native_session_id=thread)
        self.assertTrue((await self.send(mediator)).decision)
        self.assertEqual(self.checkbox.material[-1].native_session_id,thread)
        self.assertTrue(all('native_session_id' not in row for _,row in self.observations()))
        with self.assertRaises(ValueError):
            Mediator(self.journal,self.loader,self.checkbox,self.executor,native_session_id=thread,
                review_native_session_id='00000000-0000-4000-8000-000000000002')
        with self.assertRaises(ValueError):
            Mediator(self.journal,self.loader,self.checkbox,self.executor,model_context=True,
                model_ingress_id='fixture',native_session_id=thread)

    async def test_request_without_justification_is_reviewed_and_audited(self):
        self.checkbox.raw = b'{"decision":true,"explaination":"","mutating":true}'
        result = await self.mediator.handle(principal="owner@example.org", request=b"requested action")
        self.assertTrue(result.decision)
        self.assertEqual(result.reason, "")
        self.assertEqual(self.executor.material[0].bound.justification, b"")
        self.assertEqual(self.observations()[0][1]["justification_base64"], "")
        self.checkbox.raw = b'{"decision":false,"explaination":"Not permitted","mutating":true}'
        denied = await self.mediator.handle(principal="owner@example.org", request=b"second action")
        self.assertFalse(denied.decision)
        self.assertFalse(denied.retryable)
        self.assertEqual(denied.reason, "Not permitted")
        self.assertEqual(len(self.executor.material), 1)

    async def test_denial_invalid_output_and_unavailable_rules_do_not_execute(self):
        cases = (
            (b'{"decision":false,"explaination":"Not allowed","mutating":true}', "Not allowed"),
            (b'{"decision":1,"explaination":"invalid","mutating":true}', "Governor decision is invalid."),
            (b'{"decision":true,"explaination":"ok","mutating":true,"extra":1}', "Governor decision is invalid."),
            (b"not-json", "Governor decision is invalid."),
            (None, "Governor decision is invalid."),
        )
        for raw, reason in cases:
            self.checkbox.raw = raw
            result = await self.send()
            self.assertFalse(result.decision)
            self.assertEqual(result.reason, reason)
            self.assertEqual(result.retryable,reason != "Not allowed")
        self.loader.failed = True
        result = await self.send()
        self.assertFalse(result.decision)
        self.assertEqual(result.reason, "Approved rules are unavailable.")
        self.assertTrue(result.retryable)
        self.assertEqual(self.executor.material, [])

    async def test_checkbox_failure_and_invalid_request_are_audited_and_denied(self):
        self.checkbox.error = TimeoutError("fixture unavailable")
        result = await self.send()
        self.assertFalse(result.decision)
        self.assertEqual(result.reason, "Governor decision is unavailable.")
        self.assertTrue(result.retryable)
        result = await self.mediator.handle(principal="owner@example.org", request=b"", justification=b"reason")
        self.assertFalse(result.decision)
        self.assertEqual(self.executor.material, [])
        kinds = [kind for kind, _ in self.observations()]
        self.assertIn("checkbox_failure", kinds)
        self.assertEqual(kinds.count("agent_request"), 2)
        outcomes=[value for kind,value in self.observations() if kind=="mediation_denial"]
        self.assertEqual([value["retryable"] for value in outcomes],[True,False])

    async def test_audit_failure_before_effect_prevents_execution(self):
        for stage in ("agent_request", "checkbox_request", "checkbox_response", "checkbox_decision", "effect_intent"):
            audit = FailingAudit(self.journal, stage)
            mediator = Mediator(audit, Loader(audit), self.checkbox, self.executor)
            with self.subTest(stage=stage), self.assertRaises(OSError):
                await self.send(mediator)
        self.assertEqual(self.executor.material, [])

    async def test_confirmed_no_effect_is_audited_distinctly(self):
        self.executor.error=EffectNotApplied('fixture not applied')
        with self.assertRaises(EffectNotApplied): await self.send()
        kinds=[kind for kind,_ in self.observations()]
        self.assertIn('effect_not_applied',kinds)
        self.assertNotIn('effect_uncertain',kinds)
        self.assertNotIn('effect_result',kinds)

    async def test_confirmed_no_effect_is_not_returned_when_audit_fails(self):
        self.executor.error=EffectNotApplied('fixture not applied')
        audit=FailingAudit(self.journal,'effect_not_applied')
        with self.assertRaises(OSError):
            await self.send(Mediator(audit,Loader(audit),self.checkbox,self.executor))

    async def test_effect_failure_or_missing_result_audit_is_uncertain(self):
        self.executor.error = TimeoutError("fixture effect response missing")
        with self.assertRaises(EffectUncertain):
            await self.send()
        self.assertIn("effect_uncertain", [kind for kind, _ in self.observations()])
        self.executor.error = None
        audit = FailingAudit(self.journal, "effect_result")
        with self.assertRaises(EffectUncertain):
            await self.send(Mediator(audit, Loader(audit), self.checkbox, self.executor))
        self.assertEqual(len(self.executor.material), 2)
        self.assertEqual(len(self.checkbox.material), 2)
        self.assertNotEqual(self.checkbox.material[0].request_id, self.checkbox.material[1].request_id)

    async def test_uncertainty_remains_explicit_if_its_audit_fails(self):
        self.executor.error = TimeoutError("fixture effect response missing")
        audit = FailingAudit(self.journal, "effect_uncertain")
        with self.assertRaises(EffectUncertain):
            await self.send(Mediator(audit, Loader(audit), self.checkbox, self.executor))

    async def test_cancellation_during_effect_records_uncertainty(self):
        entered = asyncio.Event()

        async def blocked(_):
            entered.set()
            await asyncio.Event().wait()

        self.executor.execute = blocked
        task = asyncio.create_task(self.send())
        await asyncio.wait_for(entered.wait(), 3)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertIn("effect_uncertain", [kind for kind, _ in self.observations()])


if __name__ == "__main__":
    unittest.main()
