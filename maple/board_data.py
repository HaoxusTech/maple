"""Pass a complete custom chart between a user's sandboxes without retyping it."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


LIMIT = 32768


def _path(key):
    if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{64}", key):
        raise ValueError("Expected a chart digest")
    return Path.home() / f".maple-view-{key}.json"


def prepare(chart):
    if not isinstance(chart, dict) or chart.get("subject") not in ("custom", "canvas") or "prepared" in chart:
        raise ValueError("Supply one custom or canvas view_render request")
    if chart["subject"] == "canvas":
        for field in ("title", "summary", "source"):
            value = chart.get(field)
            if not isinstance(value, str) or not value.isprintable() or not 1 <= len(value) <= 160:
                raise ValueError(f"Use 1–160 printable characters for {field} and prepare again.")
    raw = json.dumps(chart, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > LIMIT:
        raise ValueError("Chart exceeds 32 KiB")
    key = hashlib.sha256(raw).hexdigest()
    fd, temporary = tempfile.mkstemp(dir=Path.home())
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(raw)
        os.replace(temporary, _path(key))
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
    return {"subject": chart["subject"], "prepared": key}


def load(key):
    fd = os.open(_path(key), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected a regular file")
        raw = file.read(LIMIT + 1)
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != key:
        raise ValueError("Chart content mismatch")
    return json.loads(raw)


if __name__ == "__main__":
    print(json.dumps(prepare(json.load(sys.stdin))))
