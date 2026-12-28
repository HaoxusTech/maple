"""Normalize only the pinned Codex release lockfile in a disposable source tree."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile


def normalize(source):
    pin=json.loads((Path(__file__).resolve().parents[1]/'config'/'codex.lock.json').read_text())
    lock=Path(source)/'codex-rs'/'Cargo.lock'
    if not lock.is_file() or lock.is_symlink(): raise ValueError('A regular Codex lockfile is required')
    raw=lock.read_bytes(); digest=hashlib.sha256(raw).hexdigest(); native=pin['native_control']
    if digest==native['lock_normalized_sha256']: return
    if digest!=native['lock_original_sha256']: raise ValueError('Codex lockfile differs from the pinned release')
    updated=raw.replace(b'\nversion = "0.0.0"\n',b'\nversion = "0.163.0"\n')
    if hashlib.sha256(updated).hexdigest()!=native['lock_normalized_sha256']:
        raise ValueError('Normalized Codex lockfile differs from the pinned hash')
    mode=stat.S_IMODE(lock.stat().st_mode); temporary=None
    try:
        with tempfile.NamedTemporaryFile(dir=lock.parent,prefix='.maple-lock-',delete=False) as stream:
            temporary=Path(stream.name); os.fchmod(stream.fileno(),mode)
            stream.write(updated); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary,lock); temporary=None
    finally:
        if temporary is not None: temporary.unlink(missing_ok=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('source')
    normalize(parser.parse_args().source)
