"""First-party checks for tool-free fixed-schema CheckBox model calls."""

import asyncio
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from maple.audit_journal import AuditJournal
from maple.checkbox_model import CheckBoxModel, CheckBoxUnavailable
from maple.mediation import CapturedFile, Mediator
from maple.rules_snapshot import RulesSnapshot


def provider(content='{"decision":true,"explaination":"Fixture reason","mutating":true}', **message_fields):
    message = {"role": "assistant", "content": content, **message_fields}
    return json.dumps({"choices": [{"finish_reason": "stop", "message": message}]}).encode()


class Gateway:
    def __init__(self):
        self.calls = []
        self.response = provider()
        self.error = None

    async def complete(self, payload):
        self.calls.append(payload)
        if self.error:
            raise self.error
        return self.response


class Loader:
    def __init__(self, audit):
        self.audit = audit
        content = "approved fixture rules Ω".encode()
        self.rules = RulesSnapshot("a" * 40, "b" * 40, hashlib.sha256(content).hexdigest(), content)

    async def load_current(self):
        return self.rules


class Executor:
    def __init__(self):
        self.calls = []

    async def execute(self, material):
        self.calls.append(material)
        return b"fixture result"


class FailedAudit:
    def __init__(self, journal, failed_kind):
        self.journal, self.failed_kind = journal, failed_kind

    async def record(self, kind, raw):
        if kind == self.failed_kind:
            raise OSError("fixture audit outage")
        await self.journal.record(kind, raw)


class CheckBoxModelTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.journal = AuditJournal(Path(self.temporary) / "audit")
        self.gateway, self.executor = Gateway(), Executor()

    async def asyncTearDown(self):
        await self.journal.close()

    def mediator(self, audit=None):
        audit = audit or self.journal
        return Mediator(audit, Loader(audit), CheckBoxModel(self.gateway, audit, model="fixture/model"), self.executor)

    async def send(self, mediator=None, *, content="file Ω\n".encode()):
        return await (mediator or self.mediator()).handle(principal="owner@example.org", request="request Ω\n".encode(),
                                                          justification=b"reason\n", files=(CapturedFile("/workspace/f", content),))

    async def test_tool_free_request_and_exact_response_are_audited(self):
        result = await self.send()
        self.assertTrue(result.decision)
        payload = json.loads(self.gateway.calls[0])
        self.assertNotIn("tools", payload)
        self.assertNotIn("functions", payload)
        self.assertFalse(payload["stream"])
        schema = payload["response_format"]["json_schema"]["schema"]
        self.assertEqual(set(schema["required"]), {"decision", "explaination", "mutating"})
        self.assertFalse(schema["additionalProperties"])
        evidence = json.loads(payload["messages"][1]["content"])
        self.assertIn("Ω", payload["messages"][1]["content"])
        self.assertEqual(evidence["request"], "request Ω\n")
        self.assertEqual(evidence["justification"], "reason\n")
        self.assertEqual(evidence["files"][0]["content"], "file Ω\n")
        self.assertIn("approved fixture rules Ω", payload["messages"][0]["content"])
        rows = self.journal.db.execute("SELECT kind, raw FROM observations ORDER BY sequence").fetchall()
        recorded = {kind: json.loads(raw) for kind, raw in rows if kind.startswith("governor_model_")}
        self.assertEqual(base64.b64decode(recorded["governor_model_request"]["raw_base64"]), self.gateway.calls[0])
        self.assertEqual(base64.b64decode(recorded["governor_model_response"]["raw_base64"]), self.gateway.response)
        self.assertEqual(len(self.executor.calls), 1)

    async def test_invalid_refused_or_tool_using_responses_never_execute(self):
        responses = [provider(tool_calls=[{"id": "tool"}]), provider(function_call={"name": "tool"}),
                     provider(refusal="refused"), provider(content='{"decision":1,"explaination":"bad","mutating":true}'),
                     b'{"choices":[],"choices":[]}', b"not-json", None,
                     json.dumps({"choices": [{"finish_reason": "length", "message": {"role": "assistant", "content": "{}"}}]}).encode(),
                     json.dumps({"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "{}"}}] * 2}).encode()]
        top_level_tool = json.loads(provider())
        top_level_tool["tool_calls"] = [{"id": "tool"}]
        responses.append(json.dumps(top_level_tool).encode())
        for response in responses:
            self.gateway.response = response
            result = await self.send()
            self.assertFalse(result.decision)
        self.assertEqual(self.executor.calls, [])

    async def test_unclassified_reasoning_response_is_not_recorded_or_executed(self):
        marker=b'fixture-hidden-reasoning'
        self.gateway.response=provider(reasoning_content=marker.decode())
        self.assertFalse((await self.send()).decision)
        rows=self.journal.db.execute('SELECT kind,raw FROM observations').fetchall()
        excluded=[json.loads(raw) for kind,raw in rows if kind=='governor_model_response_excluded']
        self.assertEqual(len(excluded),1)
        item=excluded[0]; start,end=item['excluded_start'],item['excluded_end']
        self.assertEqual(base64.b64decode(item['prefix_base64']),self.gateway.response[:start])
        self.assertEqual(base64.b64decode(item['suffix_base64']),self.gateway.response[end:])
        self.assertEqual(json.loads(self.gateway.response[start:end]),marker.decode())
        self.assertFalse(any(kind=='governor_model_response' for kind,_ in rows))
        for _,raw in rows:
            self.assertNotIn(marker,raw)
            value=json.loads(raw)
            if 'raw_base64' in value:
                self.assertNotIn(marker,base64.b64decode(value['raw_base64']))
            for key in ('prefix_base64','suffix_base64'):
                if key in value: self.assertNotIn(marker,base64.b64decode(value[key]))
        self.assertEqual(self.executor.calls,[])

    async def test_binary_material_and_gateway_failure_fail_closed(self):
        result = await self.send(content=b"\xffimage")
        self.assertFalse(result.decision)
        self.assertEqual(self.gateway.calls, [])
        self.gateway.error = TimeoutError("fixture gateway unavailable")
        result = await self.send()
        self.assertFalse(result.decision)
        self.assertEqual(self.executor.calls, [])

    async def test_model_audit_failure_prevents_execution(self):
        for kind in ("governor_model_request", "governor_model_response"):
            audit = FailedAudit(self.journal, kind)
            result = await self.send(self.mediator(audit))
            self.assertFalse(result.decision)
        self.assertEqual(self.executor.calls, [])

    async def test_cancellation_is_audited_and_propagated(self):
        entered = asyncio.Event()

        async def blocked(_):
            entered.set()
            await asyncio.Event().wait()

        self.gateway.complete = blocked
        task = asyncio.create_task(self.send())
        await asyncio.wait_for(entered.wait(), 3)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        kinds = [row[0] for row in self.journal.db.execute("SELECT kind FROM observations ORDER BY sequence")]
        self.assertIn("governor_model_failure", kinds)
        self.assertEqual(self.executor.calls, [])


if __name__ == "__main__":
    unittest.main()
