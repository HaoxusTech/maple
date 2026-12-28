"""Qualify the ID shape checker against the pinned gateway's encryption.

This uses synthetic values only. The generated identifier is passed between
processes in memory and is never printed. It does not establish audit safety.
"""

import argparse
import base64
import re
import subprocess
import uuid

from scripts.qualify_litellm import IMAGE
from scripts.qualify_role_journey import cleanup


GENERATE = r'''
import base64, sys
from litellm.proxy.common_utils.encrypt_decrypt_utils import encrypt_value
raw = encrypt_value(sys.stdin.read(), 'fixture encryption key')
print('resp_' + base64.urlsafe_b64encode(raw).decode())
'''

VERIFY = r'''
import sys
from scripts.qualification_litellm_id_shape import LiteLLMResponseIDShape
value = sys.stdin.read().strip()
context = {'user_id': 'fixture-user', 'team_id': 'fixture-team',
           'provider': 'openai', 'deployment_id': 'a' * 64}
assert LiteLLMResponseIDShape('fixture encryption key', **context).matches(value)
assert not LiteLLMResponseIDShape('wrong key', **context).matches(value)
assert not LiteLLMResponseIDShape('fixture encryption key',
    **(context | {'user_id': 'other'})).matches(value)
print('verified')
'''


def qualify(image):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_./:@-]*', image):
        raise ValueError('Invalid qualification image name')
    owner = uuid.uuid4().hex
    generator = 'maple-id-generator-' + owner
    verifier = 'maple-id-verifier-' + owner
    inner = ('litellm:custom_llm_provider:openai;model_id:' + 'a' * 64
             + ';response_id:fixture-123')
    nested = 'resp_' + base64.b64encode(inner.encode()).decode()
    plain = ('litellm_proxy:responses_api:response_id:' + nested
             + ';user_id:fixture-user;team_id:fixture-team')
    common = ['--rm', '-i', '--network', 'none', '--read-only', '--cap-drop',
              'ALL', '--security-opt', 'no-new-privileges', '--log-driver',
              'none', '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=16m',
              '--env', 'PYTHONDONTWRITEBYTECODE=1', '--env',
              'LITELLM_LOCAL_MODEL_COST_MAP=True', '--label',
              f'maple.test.owner={owner}']
    try:
        try:
            generated = subprocess.run(
                ['docker', 'run', *common, '--name', generator, '--entrypoint',
                 'python', IMAGE, '-c', GENERATE], input=plain, text=True,
                capture_output=True, timeout=60, check=False)
            if generated.returncode:
                raise RuntimeError('Pinned gateway identifier fixture failed')
            lines = generated.stdout.strip().splitlines()
            if not lines:
                raise RuntimeError('Pinned gateway identifier fixture returned no result')
            checked = subprocess.run(
                ['docker', 'run', *common, '--name', verifier, image,
                 'python3', '-c', VERIFY], input=lines[-1], text=True,
                capture_output=True, timeout=60, check=False)
            if checked.returncode or checked.stdout.strip() != 'verified':
                raise RuntimeError('Qualification image identifier check failed')
        except subprocess.TimeoutExpired:
            raise RuntimeError('Identifier fixture timed out') from None
        print('Pinned gateway synthetic identifier matched; wrong key and identity were refused.')
        print('Fixture only: this does not establish inner-ID content safety or qualify audit.')
    finally:
        cleanup((generator, verifier), (), owner)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', help='Maple qualification image with the response ID probe')
    qualify(parser.parse_args().image)


if __name__ == '__main__':
    main()
