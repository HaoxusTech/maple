import json
import importlib.util
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

DEPENDENCIES = all(importlib.util.find_spec(name) for name in ('authlib', 'jwt', 'cryptography'))
if DEPENDENCIES:
    from cryptography.hazmat.primitives.asymmetric import rsa
    import jwt
    import requests
    from scripts import chatgpt_plan_login as login


@unittest.skipUnless(DEPENDENCIES, 'ChatGPT plan operator dependencies are not installed')
class ChatGPTPlanLoginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def token(self, nonce='nonce', audience='issued-client', subject='subject'):
        return jwt.encode({'iss': login.ISSUER, 'aud': audience, 'sub': subject,
                           'nonce': nonce, 'exp': int(time.time()) + 300}, self.key, algorithm='RS256')

    def tokens(self, nonce='nonce', audience='issued-client', subject='subject'):
        return {'id_token': self.token(nonce, audience, subject), 'access_token': 'access-secret',
                'refresh_token': 'refresh-secret', 'token_type': 'Bearer', 'expires_in': 3600,
                'scope': login.SCOPES}

    def test_callback_state_client_and_duplicates(self):
        good = urlencode({'code': 'abc', 'state': 'state', 'client_id': 'issued-client'})
        self.assertEqual(login.check_callback(good, 'state', None), ('abc', 'issued-client'))
        with self.assertRaises(ValueError):
            login.check_callback(good, 'wrong', None)
        with self.assertRaises(ValueError):
            login.check_callback(good + '&code=other', 'state', None)
        with self.assertRaises(ValueError):
            login.check_callback(good, 'state', {'client_id': 'other'})
        with self.assertRaises(ValueError):
            login.check_callback('state=state&error=access_denied', 'state', None)
        with self.assertRaises(ValueError):
            login.check_callback('state=state&code=abc', 'state', None)

    def test_identity_signature_scope_and_account_are_checked(self):
        claims, _ = login.validate_token(self.tokens(), 'issued-client', 'nonce', None, key=self.key.public_key())
        self.assertEqual(claims['sub'], 'subject')
        for tokens, client, nonce, previous in [
                (self.tokens(), 'other', 'nonce', None),
                (self.tokens(), 'issued-client', 'wrong', None),
                (self.tokens(subject='other'), 'issued-client', 'nonce', {'subject': 'subject'}),
                ({**self.tokens(), 'scope': 'openid'}, 'issued-client', 'nonce', None),
                ({**self.tokens(), 'refresh_token': ''}, 'issued-client', 'nonce', None)]:
            with self.subTest(client=client, nonce=nonce, previous=previous):
                with self.assertRaises(Exception):
                    login.validate_token(tokens, client, nonce, previous, key=self.key.public_key())
        another = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(jwt.InvalidSignatureError):
            login.validate_token(self.tokens(), 'issued-client', 'nonce', None, key=another.public_key())

    def test_login_uses_loopback_pkce_and_private_files(self):
        urls, outcome = queue.Queue(), queue.Queue()
        actual_print = print

        def capture(*args, **kwargs):
            if len(args) == 1 and isinstance(args[0], str) and args[0].startswith(login.AUTHORIZE):
                urls.put(args[0])
            else:
                actual_print(*args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'credentials'
            def run():
                try:
                    login.login(directory, timeout=10)
                    outcome.put(None)
                except Exception as error:
                    outcome.put(error)

            class Key:
                key = self.key.public_key()

            token_response = {}
            exchanges = []

            def send(_session, request, **_kwargs):
                exchanges.append((request.url, parse_qs(request.body)))
                response = requests.Response()
                response.status_code = 200
                response._content = json.dumps(token_response).encode()
                response.headers['Content-Type'] = 'application/json'
                response.url = request.url
                return response

            with patch('builtins.print', side_effect=capture), \
                    patch.object(login.jwt, 'PyJWKClient') as jwks, \
                    patch.object(requests.Session, 'send', new=send):
                jwks.return_value.get_signing_key_from_jwt.return_value = Key()
                thread = threading.Thread(target=run)
                thread.start()
                url = urls.get(timeout=5)
                params = parse_qs(urlsplit(url).query)
                self.assertEqual(params['client_id'], ['dynamic_agent_client'])
                self.assertEqual(params['code_challenge_method'], ['S256'])
                self.assertIn('chatgpt.tokens.use.direct', params['scope'][0])
                token_response.update(self.tokens(nonce=params['nonce'][0]))
                callback = params['redirect_uri'][0] + '?' + urlencode(
                    {'code': 'one-time-code', 'state': params['state'][0], 'client_id': 'issued-client'})
                with urlopen(callback, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())
                self.assertIsNone(outcome.get_nowait())
                self.assertEqual(len(exchanges), 1)
                self.assertEqual(exchanges[0][0], login.TOKEN)
                form = exchanges[0][1]
                self.assertEqual(form['code'], ['one-time-code'])
                self.assertEqual(form['client_id'], ['issued-client'])
                self.assertEqual(form['resource'], [login.RESOURCE])
                self.assertEqual(form['redirect_uri'], params['redirect_uri'])
                self.assertEqual(form['grant_type'], ['authorization_code'])
                self.assertTrue(form['code_verifier'][0])
            record = json.loads((directory / 'credentials.json').read_text())
            self.assertEqual(record['client_id'], 'issued-client')
            self.assertEqual(record['subject'], 'subject')
            self.assertEqual(os.stat(directory).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(directory / 'credentials.json').st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(directory / 'host.json').st_mode & 0o777, 0o600)

    def test_rejects_checkout_and_symlinked_ancestor_before_creating_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / 'checkout'
            subprocess.run(['git', 'init', '-q', str(checkout)], check=True)
            with self.assertRaises(ValueError):
                login.login(checkout / 'private', timeout=1)
            self.assertFalse((checkout / 'private' / 'credentials.json').exists())
            private_parent = root / 'real'
            private_parent.mkdir(mode=0o700)
            (root / 'alias').symlink_to(private_parent, target_is_directory=True)
            with self.assertRaises(ValueError):
                login.login(root / 'alias' / 'private', timeout=1)
            self.assertFalse((private_parent / 'private' / 'credentials.json').exists())


if __name__ == '__main__':
    unittest.main()
