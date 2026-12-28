"""Read exact rules bytes from a trusted local Git object database.

The caller must authenticate review evidence and the Git source, arrange a
trusted read-only rules mount, audit the observed content, and pass these same
bytes to CheckBox. This helper does not establish any of those controls.
"""

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import subprocess

from .rules_evidence import ReviewedRules


_OBJECT_ID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_UNCONFIGURED = b"This file is an unconfigured seed, not an approved policy."
_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}


class RulesUnavailable(ValueError):
    """Exact usable rules could not be captured from the trusted source."""


@dataclass(frozen=True)
class RulesSnapshot:
    revision: str
    blob: str
    sha256: str
    content: bytes = field(repr=False)


def capture_rules(repository, reviewed, *, trusted_foreign_owner=False):
    """Capture exact rules; a foreign-owned path requires explicit host trust."""
    if not isinstance(reviewed, ReviewedRules) or not isinstance(reviewed.revision, str):
        raise RulesUnavailable("Reviewed rules metadata is required")
    try:
        encoded_revision = reviewed.revision.encode("ascii")
    except UnicodeEncodeError:
        raise RulesUnavailable("Invalid rules revision") from None
    if not _OBJECT_ID.fullmatch(encoded_revision):
        raise RulesUnavailable("Invalid rules revision")
    try:
        path = Path(repository)
    except (TypeError, ValueError):
        raise RulesUnavailable("Rules repository requires an absolute trusted path") from None
    if not path.is_absolute() or ".." in path.parts or type(trusted_foreign_owner) is not bool:
        raise RulesUnavailable("Rules repository requires an absolute trusted path")

    def git(*arguments):
        try:
            options = ["-c", "safe.directory=" + str(path)] if trusted_foreign_owner else []
            return subprocess.run(["/usr/bin/git", "--no-replace-objects", *options, "-C", str(path), *arguments],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=_ENV,
                                  timeout=30, check=True).stdout
        except (OSError, subprocess.SubprocessError):
            raise RulesUnavailable("Trusted rules Git objects are unavailable") from None

    if git("cat-file", "-t", reviewed.revision).strip() != b"commit":
        raise RulesUnavailable("Rules revision is not a commit")
    listing = git("ls-tree", "-z", reviewed.revision, "--", "rules.md")
    records = listing.split(b"\0")
    if len(records) != 2 or records[-1] != b"":
        raise RulesUnavailable("Rules file is missing or ambiguous")
    try:
        metadata, name = records[0].split(b"\t", 1)
        mode, kind, blob = metadata.split(b" ")
    except ValueError:
        raise RulesUnavailable("Rules file metadata is invalid") from None
    if (name != b"rules.md" or mode not in {b"100644", b"100755"} or kind != b"blob"
            or not _OBJECT_ID.fullmatch(blob) or len(blob) != len(encoded_revision)):
        raise RulesUnavailable("Rules file is not a regular Git blob")
    content = git("cat-file", "blob", blob.decode("ascii"))
    algorithm = "sha1" if len(blob) == 40 else "sha256"
    object_bytes = b"blob " + str(len(content)).encode("ascii") + b"\0" + content
    if hashlib.new(algorithm, object_bytes).hexdigest().encode("ascii") != blob:
        raise RulesUnavailable("Rules blob content does not match its object ID")
    try:
        decoded = content.decode("utf-8")
    except UnicodeDecodeError:
        raise RulesUnavailable("Rules must be valid UTF-8") from None
    if not decoded.strip() or _UNCONFIGURED in content:
        raise RulesUnavailable("Rules are unconfigured")
    return RulesSnapshot(reviewed.revision, blob.decode("ascii"), hashlib.sha256(content).hexdigest(), content)
