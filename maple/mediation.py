"""A scoped request/decision/effect sequence for trusted integration.

This component is not a deployed audit plane, authenticated CheckBox, network
boundary, model gateway, or a complete operation protocol. Trusted callers
must authenticate principals, capture file bytes, provide a verified rules
loader and tool-free CheckBox transport, and ensure no other effect path exists.
"""

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import uuid

from .governor_schema import InvalidDecision, parse_decision
from .governance_requirements_reference import RequirementsReference
from .request_binding import BoundRequest, FileIdentity
from .rules_snapshot import RulesSnapshot


_MODEL_CAPTURE_CHUNK = 32 * 1024


def _native_session_id(value):
    """Accept only a canonical native session ID from a trusted caller."""
    if value is None: return None
    try:
        if not isinstance(value,str) or str(uuid.UUID(value))!=value: raise ValueError
    except (ValueError,AttributeError,TypeError):
        raise ValueError('Invalid trusted native session ID') from None
    return value


class EffectUncertain(RuntimeError):
    """An attempted effect may have happened but was not durably confirmed."""


class EffectNotApplied(RuntimeError):
    """A trusted executor confirmed that its effect did not happen."""


@dataclass(frozen=True)
class CapturedFile:
    path: str = field(repr=False)
    content: bytes = field(repr=False)

    def __post_init__(self):
        if not isinstance(self.content, bytes):
            raise ValueError("Captured file content must be immutable bytes")
        self.identity()

    def identity(self):
        return FileIdentity(self.path, hashlib.sha256(self.content).hexdigest(), len(self.content))


@dataclass(frozen=True)
class ReviewMaterial:
    request_id: str
    bound: BoundRequest
    rules: object
    files: tuple[CapturedFile, ...] = field(repr=False)
    # Only trusted CheckBox code may attach its own scoped audit snapshot.
    session_history: object | None = field(default=None, repr=False, compare=False)
    # Selected by trusted model ingress, never by a Sandbox-supplied field.
    model_context: bool = False
    # Trusted CheckBox-only scope evidence; never accepted from the Sandbox.
    review_scope: object | None = field(default=None, repr=False, compare=False)
    # Captured by trusted InkBox ingress, not supplied by the Sandbox.
    native_session_id: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class MediationResult:
    decision: bool
    reason: str
    request_id: str
    output: bytes | None = field(default=None, repr=False)
    retryable: bool = False


class ReviewUnavailable(RuntimeError):
    """No valid governance decision was obtained; the effect did not start."""


def _base64(value):
    return base64.b64encode(value).decode("ascii")


class Mediator:
    """Sequence one agent request through injected trusted components."""

    def __init__(self, audit, rules_loader, checkbox, executor, *, model_context=False, model_ingress_id=None,
                 model_audit_capture="metadata-v1", native_session_id=None, review_native_session_id=None):
        if (not callable(getattr(audit, "record", None)) or getattr(rules_loader, "audit", None) is not audit
                or not callable(getattr(rules_loader, "load_current", None))
                or not callable(getattr(checkbox, "review", None))
                or not callable(getattr(executor, "execute", None)) or type(model_context) is not bool
                or model_context and (not isinstance(model_ingress_id,str) or not model_ingress_id
                                      or len(model_ingress_id)>128)
                or not model_context and model_ingress_id is not None
                or model_context and native_session_id is not None
                or model_audit_capture not in ("metadata-v1", "raw-v1")
                or not model_context and model_audit_capture != "metadata-v1"):
            raise ValueError("Trusted audit, rules loader, CheckBox and executor are required")
        self.audit, self.rules_loader, self.checkbox, self.executor = audit, rules_loader, checkbox, executor
        self.model_context, self.model_ingress_id = model_context, model_ingress_id
        self.model_audit_capture = model_audit_capture
        self.native_session_id = _native_session_id(native_session_id)
        review_native_session_id = _native_session_id(review_native_session_id)
        if self.native_session_id is not None and review_native_session_id not in (None,self.native_session_id):
            raise ValueError('Audit and review sessions differ')
        self.review_native_session_id = review_native_session_id or self.native_session_id

    async def _record(self, kind, value):
        if self.native_session_id is not None:
            value = {**value, 'native_session_id': self.native_session_id}
        await self.audit.record(kind, json.dumps(value, ensure_ascii=True, allow_nan=False).encode("utf-8"))

    async def _deny(self, request_id, reason, *, retryable=False):
        await self._record("mediation_denial", {"request_id": request_id, "reason": reason,
                                                 "retryable": retryable})
        return MediationResult(False, reason, request_id, retryable=retryable)

    async def handle(self, *, principal, request, justification=b"", files=(), request_id=None):
        """Return a denial or the confirmed raw effect result for one request.

        `principal` and captured file bytes must come from trusted ingress and
        capture, not an unauthenticated agent claim. Every retry is a new call
        and requires a new CheckBox decision; the caller owns durable retry.
        An optional request ID must be generated by a trusted caller and be
        unique to this attempt; never accept one from the Sandbox.
        """
        if (not isinstance(principal, str) or not principal or not isinstance(request, bytes)
                or not isinstance(justification, bytes) or not isinstance(files, tuple)
                or any(not isinstance(item, CapturedFile) for item in files)
                or self.model_context and files):
            raise ValueError("Invalid trusted mediation input")
        if request_id is not None:
            try:
                if not isinstance(request_id,str) or str(uuid.UUID(request_id))!=request_id: raise ValueError
            except (ValueError,TypeError,AttributeError):
                raise ValueError('Invalid trusted mediation request ID') from None
        else: request_id = str(uuid.uuid4())
        evidence = ({"request_bytes": len(request), "request_sha256": hashlib.sha256(request).hexdigest(),
                     "request_content": ("chunked_pending" if self.model_audit_capture == "raw-v1" else "omitted"),
                     "capture_policy": self.model_audit_capture, "request_class": "model",
                     "ingress_id": self.model_ingress_id} if self.model_context
                    else {"request_base64": _base64(request)})
        await self._record("agent_request", {
            "request_id": request_id, "principal": principal, **evidence,
            "justification_base64": _base64(justification),
            "files": [{"path": item.path, "content_base64": _base64(item.content)} for item in files],
        })
        if not request:
            return await self._deny(request_id, "A request is required.")
        if self.model_context and self.model_audit_capture == "raw-v1":
            # Bound each append before it reaches a durable outbox or audit transport.
            # Only the complete record proves that every chunk was confirmed.
            for offset in range(0,len(request),_MODEL_CAPTURE_CHUNK):
                await self._record("model_disclosure_chunk", {
                    "request_id":request_id, "offset":offset,
                    "data_base64":_base64(request[offset:offset+_MODEL_CAPTURE_CHUNK])})
            await self._record("model_disclosure_complete", {
                "request_id":request_id, "ingress_id":self.model_ingress_id,
                "capture_policy":self.model_audit_capture, "bytes":len(request),
                "sha256":hashlib.sha256(request).hexdigest(),
                "chunks":(len(request)+_MODEL_CAPTURE_CHUNK-1)//_MODEL_CAPTURE_CHUNK})
        try:
            rules = await self.rules_loader.load_current()
            if isinstance(rules,RequirementsReference):
                rules_identity=rules.digest()
            elif (isinstance(rules,RulesSnapshot) and isinstance(rules.content,bytes) and rules.content
                  and rules.sha256==hashlib.sha256(rules.content).hexdigest()):
                rules_identity=None
            else: raise ValueError("Rules snapshot is invalid")
            bound = BoundRequest(request, justification, principal, rules.revision,
                                 tuple(item.identity() for item in files),rules_identity)
        except asyncio.CancelledError:
            await self._record("rules_unavailable", {"request_id": request_id, "type": "CancelledError"})
            raise
        except Exception as error:
            await self._record("rules_unavailable", {"request_id": request_id, "type": type(error).__name__,
                                                      "message": str(error)})
            return await self._deny(request_id, "Approved rules are unavailable.", retryable=True)

        material = ReviewMaterial(request_id, bound, rules, files, model_context=self.model_context,
                                  native_session_id=self.review_native_session_id)
        digest = bound.digest()
        rules_audit=({'requirements_reference':rules.value(),'requirements_identity':rules_identity}
                     if isinstance(rules,RequirementsReference) else
                     {'rules_sha256':rules.sha256,'rules_base64':_base64(rules.content)})
        await self._record("checkbox_request", {"request_id": request_id, "digest": digest,
                                                 "rules_revision": rules.revision, **rules_audit})
        try:
            raw = await self.checkbox.review(material)
        except asyncio.CancelledError:
            await self._record("checkbox_failure", {"request_id": request_id, "type": "CancelledError"})
            raise
        except Exception as error:
            await self._record("checkbox_failure", {"request_id": request_id, "type": type(error).__name__,
                                                     "message": str(error)})
            return await self._deny(request_id, "Governor decision is unavailable.", retryable=True)
        if not isinstance(raw, bytes):
            await self._record("checkbox_failure", {"request_id": request_id, "type": "InvalidResponseType"})
            return await self._deny(request_id, "Governor decision is invalid.", retryable=True)
        await self._record("checkbox_response", {"request_id": request_id, "raw_base64": _base64(raw)})
        try:
            decision = parse_decision(raw)
        except InvalidDecision:
            return await self._deny(request_id, "Governor decision is invalid.", retryable=True)
        await self._record("checkbox_decision", {"request_id": request_id, "digest": digest,
                                                  "principal": principal, "rules_revision": bound.rules_revision,
                                                  "requirements_identity": bound.rules_identity,
                                                  "decision": decision.decision, "explaination": decision.explaination,
                                                  "mutating": decision.mutating})
        if not decision.decision:
            return await self._deny(request_id, decision.explaination)

        await self._record("effect_intent", {"request_id": request_id, "digest": digest})
        try:
            output = await self.executor.execute(material)
            if not isinstance(output, bytes):
                raise TypeError("Effect returned no raw byte result")
        except EffectNotApplied as error:
            await self._record("effect_not_applied", {"request_id": request_id, "type": type(error).__name__,
                                                      "message": str(error)})
            raise
        except asyncio.CancelledError:
            try:
                await self._record("effect_uncertain", {"request_id": request_id, "type": "CancelledError"})
            except Exception:
                raise EffectUncertain("Effect may have occurred and its uncertainty could not be audited") from None
            raise
        except Exception as error:
            try:
                await self._record("effect_uncertain", {"request_id": request_id, "type": type(error).__name__,
                                                        "message": str(error)})
            except Exception:
                raise EffectUncertain("Effect may have occurred and its uncertainty could not be audited") from None
            raise EffectUncertain("Effect may have occurred; a governed retry is required") from None
        try:
            await self._record("effect_result", {"request_id": request_id, "raw_base64": _base64(output)})
        except asyncio.CancelledError:
            try:
                await self._record("effect_uncertain", {"request_id": request_id, "type": "CancelledError"})
            except Exception:
                raise EffectUncertain("Effect may have occurred and its uncertainty could not be audited") from None
            raise
        except Exception:
            raise EffectUncertain("Effect result could not be audited; a governed retry is required") from None
        return MediationResult(True, "", request_id, output)
