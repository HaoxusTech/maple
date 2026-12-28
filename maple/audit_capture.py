"""Versioned capture of bounded internal transport and review observations."""

import base64
import hashlib


def capture(raw, policy, raw_field):
    """Keep legacy worker records unchanged; mark internal omissions explicitly."""
    if not isinstance(raw,bytes) or policy not in (None,'metadata-v1','raw-v1'):
        raise ValueError('Invalid audit capture')
    if policy is None:
        return {raw_field:base64.b64encode(raw).decode('ascii')}
    result={'capture_policy':policy,'content':'raw' if policy=='raw-v1' else 'omitted',
            'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
    if policy=='raw-v1': result[raw_field]=base64.b64encode(raw).decode('ascii')
    return result
