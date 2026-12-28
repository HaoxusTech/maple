"""Bind raw request context to captured file identities for CheckBox review.

This digest is not an approval, a rules attestation, or an execution mechanism.
Trusted code must authenticate the principal and approved rules revision and
must use the same captured file streams for review and any permitted effect.
"""

from dataclasses import dataclass, field
import hashlib
import re


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_GIT_OBJECT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


def _text(value, name):
    if not isinstance(value, str) or not value or "\0" in value:
        raise ValueError(f"{name} must be nonempty text without NUL")
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError(f"{name} must be valid Unicode") from None


@dataclass(frozen=True)
class FileIdentity:
    path: str = field(repr=False)
    sha256: str
    size: int

    def __post_init__(self):
        _text(self.path, "file path")
        if not self.path.startswith("/"):
            raise ValueError("file path must be a Sandbox absolute path")
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(self.sha256):
            raise ValueError("file digest must be a lowercase SHA-256")
        if type(self.size) is not int or not 0 <= self.size < 2**64:
            raise ValueError("file size must be a nonnegative 64-bit integer")


@dataclass(frozen=True)
class BoundRequest:
    request: bytes = field(repr=False)
    justification: bytes = field(repr=False)
    principal: str = field(repr=False)
    rules_revision: str
    files: tuple[FileIdentity, ...] = field(default=(), repr=False)
    rules_identity: str | None = None

    def __post_init__(self):
        if not isinstance(self.request, bytes) or not isinstance(self.justification, bytes):
            raise ValueError("request and justification must be raw bytes")
        _text(self.principal, "principal")
        if not isinstance(self.rules_revision, str) or not _GIT_OBJECT.fullmatch(self.rules_revision):
            raise ValueError("rules revision must be a full lowercase Git object ID")
        if not isinstance(self.files, tuple) or any(not isinstance(item, FileIdentity) for item in self.files):
            raise ValueError("file identities must be an immutable tuple")
        if self.rules_identity is not None and (not isinstance(self.rules_identity,str)
                or not _SHA256.fullmatch(self.rules_identity)):
            raise ValueError("rules identity must be a lowercase SHA-256")

    def digest(self):
        """Hash all fields with explicit lengths and a versioned domain."""
        digest = hashlib.sha256(b"maple-bound-request-v2\0" if self.rules_identity is not None
                                else b"maple-bound-request-v1\0")

        def add(value):
            digest.update(len(value).to_bytes(8, "big"))
            digest.update(value)

        add(self.request)
        add(self.justification)
        add(_text(self.principal, "principal"))
        add(self.rules_revision.encode("ascii"))
        if self.rules_identity is not None: add(bytes.fromhex(self.rules_identity))
        digest.update(len(self.files).to_bytes(8, "big"))
        for item in self.files:
            add(_text(item.path, "file path"))
            add(bytes.fromhex(item.sha256))
            digest.update(item.size.to_bytes(8, "big"))
        return digest.hexdigest()
