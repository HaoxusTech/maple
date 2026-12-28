"""Check one pinned LiteLLM response-ID wrapper in trusted memory.

A successful check authenticates a narrowly parsed wrapper and its configured
context. It does not establish the semantic origin or audit safety of the
provider-supplied identifier, and must not authorize persistence or effects.
"""

import base64
import binascii
import hashlib
import hmac
import re

from nacl.exceptions import CryptoError
from nacl.secret import SecretBox


_CONTEXT=re.compile(r'[A-Za-z0-9_@.+:/-]{1,256}\Z')
_PROVIDER=re.compile(r'[A-Za-z0-9_.-]{1,64}\Z')
_DEPLOYMENT=re.compile(r'[0-9a-f]{64}\Z')
_PROVIDER_ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z')
_OUTER=re.compile(r'litellm_proxy:responses_api:response_id:([^;]{1,2048});user_id:([^;]{1,256});team_id:([^;]{0,256})\Z')
_INNER=re.compile(r'litellm:custom_llm_provider:([^;]{1,64});model_id:([^;]{1,256});response_id:([^;]{1,256})\Z')
_MAX_TOKEN=4096


def _equal(left, right):
    return hmac.compare_digest(left.encode('utf-8'),right.encode('utf-8'))


def _decode(encoded, *, urlsafe):
    raw=base64.b64decode(encoded.encode('ascii'),altchars=b'-_' if urlsafe else None,validate=True)
    canonical=(base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)).decode('ascii')
    if canonical!=encoded: raise ValueError('Noncanonical encoding')
    return raw


class LiteLLMResponseIDShape:
    """Check authenticated legacy XSalsa20 wrapper shape; retain no decoded ID.

    Construct only in trusted InkBox with the pinned gateway's encryption key
    and independently configured identity and deployment values. The check is
    not an audit policy, an authorization decision, or a public agent API.
    """

    def __init__(self, key, *, user_id, team_id, provider, deployment_id):
        if (not isinstance(key,str) or not 1<=len(key)<=8192
                or not isinstance(user_id,str) or not _CONTEXT.fullmatch(user_id)
                or not isinstance(team_id,str) or (team_id and not _CONTEXT.fullmatch(team_id))
                or not isinstance(provider,str) or not _PROVIDER.fullmatch(provider)
                or not isinstance(deployment_id,str) or not _DEPLOYMENT.fullmatch(deployment_id)):
            raise ValueError('Trusted gateway identifier configuration is invalid')
        try: derived=hashlib.sha256(key.encode('utf-8')).digest()
        except UnicodeError: raise ValueError('Trusted gateway identifier configuration is invalid') from None
        self._box=SecretBox(derived)
        self._user_id,self._team_id,self._provider,self._deployment_id=user_id,team_id,provider,deployment_id

    def __repr__(self):
        return '<LiteLLMResponseIDShape: trusted context>'

    def matches(self, identifier):
        """Return only a structural/context match; never return plaintext."""
        if not isinstance(identifier,str) or not 1<=len(identifier)<=_MAX_TOKEN or not identifier.startswith('resp_'):
            return False
        try:
            sealed=_decode(identifier[5:],urlsafe=True)
            if len(sealed)<SecretBox.NONCE_SIZE+SecretBox.MACBYTES: return False
            plain=self._box.decrypt(sealed).decode('utf-8')
            outer=_OUTER.fullmatch(plain)
            if outer is None: return False
            nested,user,team=outer.groups()
            if not _equal(user,self._user_id) or not _equal(team,self._team_id) or not nested.startswith('resp_'):
                return False
            decoded=_decode(nested[5:],urlsafe=False).decode('utf-8')
            inner=_INNER.fullmatch(decoded)
            if inner is None: return False
            provider,deployment,provider_id=inner.groups()
            return (_equal(provider,self._provider) and _equal(deployment,self._deployment_id)
                    and bool(_PROVIDER_ID.fullmatch(provider_id)))
        except (ValueError,UnicodeError,binascii.Error,CryptoError):
            return False
