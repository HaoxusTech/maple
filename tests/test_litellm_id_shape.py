"""Synthetic checks for pinned LiteLLM response-ID context validation."""

import base64
import hashlib
import unittest

from nacl.secret import SecretBox

from scripts.qualification_litellm_id_shape import LiteLLMResponseIDShape


KEY='fixture encryption key'
USER='fixture-user'
TEAM='fixture-team'
PROVIDER='openai'
DEPLOYMENT='a'*64


def sealed(*, key=KEY, user=USER, team=TEAM, provider=PROVIDER, deployment=DEPLOYMENT,
           provider_id='response-123', inner=None, outer=None):
    if inner is None:
        body=f'litellm:custom_llm_provider:{provider};model_id:{deployment};response_id:{provider_id}'
        inner='resp_'+base64.b64encode(body.encode()).decode()
    if outer is None:
        outer=f'litellm_proxy:responses_api:response_id:{inner};user_id:{user};team_id:{team}'
    # A fixed nonce is used only for deterministic synthetic tests.
    box=SecretBox(hashlib.sha256(key.encode()).digest())
    return 'resp_'+base64.urlsafe_b64encode(box.encrypt(outer.encode(),bytes(range(24)))).decode()


class LiteLLMResponseIDShapeTest(unittest.TestCase):
    def setUp(self):
        self.check=LiteLLMResponseIDShape(KEY,user_id=USER,team_id=TEAM,provider=PROVIDER,deployment_id=DEPLOYMENT)

    def test_valid_wrapper_matches_only_independently_configured_context(self):
        value=sealed()
        self.assertTrue(self.check.matches(value))
        no_team=LiteLLMResponseIDShape(KEY,user_id=USER,team_id='',provider=PROVIDER,deployment_id=DEPLOYMENT)
        self.assertTrue(no_team.matches(sealed(team='')))
        self.assertFalse(no_team.matches(value))
        for changes in ({'key':'other'},{'user':'other'},{'team':'other'},
                        {'provider':'other'},{'deployment':'b'*64}):
            with self.subTest(changes=changes): self.assertFalse(self.check.matches(sealed(**changes)))

    def test_rejects_tampering_noncanonical_and_unsupported_shapes(self):
        value=sealed(); payload=bytearray(base64.urlsafe_b64decode(value[5:])); payload[-1]^=1
        tampered='resp_'+base64.urlsafe_b64encode(payload).decode()
        cases=[tampered,value.rstrip('='),value+'=', 'resp_v2:gcm:fixture', 'resp_'+'A'*4096,
               sealed(inner='not-a-managed-id'),sealed(outer='unexpected'),
               sealed(provider_id='bad;field'),sealed(user='user;other')]
        for item in cases:
            if item==value: continue  # Some valid encodings need no padding.
            with self.subTest(case=len(item)): self.assertFalse(self.check.matches(item))

    def test_match_is_not_a_content_safety_decision(self):
        # Authenticated metadata can still carry arbitrary provider-selected text.
        self.assertTrue(self.check.matches(sealed(provider_id='hiddenreasoningfixture')))
        self.assertNotIn(KEY,repr(self.check)); self.assertNotIn(USER,repr(self.check))

    def test_invalid_trusted_configuration_fails_without_echoing_it(self):
        for changes in ({'key':''},{'user_id':''},{'team_id':'bad;team'},
                        {'provider':'bad;provider'},{'deployment_id':'not-a-digest'}):
            values={'key':KEY,'user_id':USER,'team_id':TEAM,'provider':PROVIDER,'deployment_id':DEPLOYMENT}
            values.update(changes)
            with self.subTest(field=next(iter(changes))):
                with self.assertRaises(ValueError) as caught: LiteLLMResponseIDShape(**values)
                self.assertNotIn(KEY,str(caught.exception))


if __name__=='__main__': unittest.main()
