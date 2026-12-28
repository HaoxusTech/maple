"""Strict parsing for CheckBox governance decisions.

This is only a parser. It does not authenticate CheckBox, bind a decision to
a request or approved rules revision, write audit records, or execute effects.
"""

from dataclasses import dataclass
import json
import unicodedata


class CheckBoxUnavailable(RuntimeError):
    """A governance review could not produce an attributable decision."""


class InvalidDecision(ValueError):
    """The governor output cannot authorize an operation."""


@dataclass(frozen=True)
class Decision:
    decision: bool
    explaination: str
    mutating: bool


def _object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidDecision("Governor output contains duplicate keys")
        result[key] = value
    return result


def _invalid_constant(_value):
    raise InvalidDecision("Governor output contains a non-JSON constant")


def parse_decision(raw):
    """Accept a boolean decision and require a readable reason on rejection.

    Preserve the reason as returned; callers must separately audit the exact raw
    output and fail closed for every exception, denial or unavailable result.
    """
    if not isinstance(raw, (str, bytes)):
        raise InvalidDecision("Governor output must be JSON text")
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        value = json.loads(text, object_pairs_hook=_object_without_duplicates, parse_constant=_invalid_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        raise InvalidDecision("Governor output is not valid JSON") from None
    if not isinstance(value, dict) or set(value) != {"decision", "explaination", "mutating"}:
        raise InvalidDecision("Governor output has the wrong fields")
    if (type(value["decision"]) is not bool or not isinstance(value["explaination"], str)
            or type(value["mutating"]) is not bool):
        raise InvalidDecision("Governor output has invalid field types")
    reason = value["explaination"]
    if ((not reason and not value["decision"])
            or (reason and not any(char.isprintable() and not char.isspace() for char in reason))
            or any(unicodedata.category(char) == "Cs" or
                   (unicodedata.category(char) == "Cc" and char not in "\n\r\t") for char in reason)):
        raise InvalidDecision("Governor reason is not human-readable")
    # Older reviewers can still send a reason for approval. Retain the raw
    # response in the audit path, but approvals do not need to provide one.
    return Decision(value["decision"], reason, value["mutating"])
