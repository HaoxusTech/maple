"""Register Maple for ChatGPT plan usage on a trusted Unix host.

This operator command uses OpenAI's browser authorization, not a Maple login
page.  The resulting credentials must never be mounted in the Sandbox.
"""

import argparse
import fcntl
import json
import os
from pathlib import Path
import secrets
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
import uuid

from authlib.integrations.requests_client import OAuth2Session
import jwt

from maple.private_storage import private_directory, write_private_json


ISSUER = 'https://auth.openai.com'
AUTHORIZE = ISSUER + '/api/accounts/authorize'
TOKEN = ISSUER + '/api/accounts/oauth/token'
JWKS = ISSUER + '/.well-known/jwks.json'
RESOURCE = 'https://api.openai.com/v1'
SCOPES = 'openid profile email offline_access resource.invoke chatgpt.tokens.use.direct'
CALLBACK = '/auth/callback'


class AuthorizationDeclined(ValueError):
    pass


def read_json(path):
    try:
        with path.open(encoding='utf-8') as stream:
            value = json.load(stream)
    except FileNotFoundError:
        return None
    if not isinstance(value, dict):
        raise ValueError('Invalid saved registration')
    return value


def check_callback(query, state, previous):
    """Reject ambiguous, unexpected or mismatched callbacks before exchange."""
    fields = parse_qs(query, keep_blank_values=True, strict_parsing=True)
    if any(len(values) != 1 for values in fields.values()):
        raise ValueError('Ambiguous authorization callback')
    received_state = fields.get('state', [''])[0]
    if not received_state.isascii() or not secrets.compare_digest(received_state, state):
        raise ValueError('Authorization state mismatch')
    if fields.get('error'):
        raise AuthorizationDeclined('Authorization was not granted')
    code = fields.get('code', [''])[0]
    issued = fields.get('client_id', [''])[0]
    saved = previous.get('client_id') if previous else None
    if not code or (saved and issued and issued != saved):
        raise ValueError('Invalid authorization callback')
    client_id = saved or issued
    if not client_id or client_id == 'dynamic_agent_client':
        raise ValueError('Registration did not return a client ID')
    return code, client_id


def validate_token(tokens, client_id, nonce, previous, *, key=None):
    if not isinstance(tokens, dict) or not isinstance(tokens.get('scope'), str):
        raise ValueError('Invalid authorization response')
    scopes = tokens['scope'].split()
    if 'chatgpt.tokens.use.direct' not in scopes:
        raise ValueError('ChatGPT plan usage was not granted')
    if not all(isinstance(tokens.get(name), str) and tokens[name]
               for name in ('id_token', 'access_token', 'refresh_token')):
        raise ValueError('Incomplete authorization response')
    if tokens.get('token_type', '').lower() != 'bearer' or type(tokens.get('expires_in')) is not int:
        raise ValueError('Invalid token type or expiry')
    if tokens['expires_in'] <= 0:
        raise ValueError('Invalid token expiry')
    if key is None:
        key = jwt.PyJWKClient(JWKS, timeout=10).get_signing_key_from_jwt(tokens['id_token']).key
    claims = jwt.decode(tokens['id_token'], key, algorithms=['RS256'], audience=client_id,
                        issuer=ISSUER, options={'require': ['exp', 'iss', 'aud', 'sub', 'nonce']})
    if not isinstance(claims['sub'], str) or not claims['sub'] or claims['nonce'] != nonce:
        raise ValueError('Invalid identity or nonce')
    if previous and claims['sub'] != previous.get('subject'):
        raise ValueError('The authorized account differs from the saved registration')
    return claims, scopes


def login(directory, *, timeout=300):
    directory = private_directory(directory, require_absolute=True)
    with (directory / 'login.lock').open('a', encoding='utf-8') as lock:
        os.chmod(directory / 'login.lock', 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        host_path, record_path = directory / 'host.json', directory / 'credentials.json'
        host = read_json(host_path)
        if host is None:
            host = {'host_id': 'urn:uuid:' + str(uuid.uuid4())}
            write_private_json(host_path, host)
        previous = read_json(record_path)
        if not isinstance(host.get('host_id'), str) or not host['host_id'].startswith('urn:uuid:'):
            raise ValueError('Invalid saved host ID')
        if previous and previous.get('ext_agent_host_id') != host['host_id']:
            raise ValueError('Registration does not belong to this host')
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        result = {}

        class Callback(BaseHTTPRequestHandler):
            def do_GET(self):
                if urlsplit(self.path).path != CALLBACK:
                    self.send_error(404)
                    return
                try:
                    code, client_id = check_callback(urlsplit(self.path).query, state, previous)
                except AuthorizationDeclined:
                    result['declined'] = True
                    self.send_error(400, 'Authorization was not granted')
                    return
                except ValueError:
                    self.send_error(400, 'Authorization callback was not accepted')
                    return
                result.update(code=code, client_id=client_id)
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain; charset=utf-8')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(b'Authorization received. Return to the Maple operator terminal.')

            def log_message(self, *args):
                pass  # The callback URL contains a one-time authorization code.

        with HTTPServer(('127.0.0.1', 0), Callback) as server:
            redirect = f'http://127.0.0.1:{server.server_port}{CALLBACK}'
            initial_id = previous['client_id'] if previous else 'dynamic_agent_client'
            with OAuth2Session(client_id=initial_id, redirect_uri=redirect, scope=SCOPES,
                               code_challenge_method='S256') as session:
                extra = {'nonce': nonce, 'resource': RESOURCE, 'ext_agent_host_id': host['host_id']}
                if not previous:
                    extra['agent_name_hint'] = 'Maple'
                url, _ = session.create_authorization_url(AUTHORIZE, state=state,
                                                           code_verifier=verifier, **extra)
                print('Open this OpenAI authorization link in your browser:')
                print(url, flush=True)
                deadline = time.monotonic() + timeout
                while not result and time.monotonic() < deadline:
                    server.timeout = max(0.001, min(2, deadline - time.monotonic()))
                    server.handle_request()
                if not result:
                    raise TimeoutError('Authorization did not complete')
                if result.get('declined'):
                    raise AuthorizationDeclined('Authorization was not granted')
            # Registration returns a new client ID. The issued ID must be used
            # for exchange, not the dynamic registration placeholder.
            with OAuth2Session(client_id=result['client_id'], redirect_uri=redirect,
                               token_endpoint_auth_method='none') as session:
                session.trust_env = False
                tokens = session.fetch_token(TOKEN, code=result['code'], code_verifier=verifier,
                                             resource=RESOURCE, timeout=15)
            claims, scopes = validate_token(tokens, result['client_id'], nonce, previous)
            record = {'issuer': ISSUER, 'subject': claims['sub'], 'email': claims.get('email'),
                      'client_id': result['client_id'], 'ext_agent_host_id': host['host_id'],
                      'id_token': tokens['id_token'], 'access_token': tokens['access_token'],
                      'refresh_token': tokens['refresh_token'], 'token_type': tokens['token_type'],
                      'expires_in': tokens['expires_in'], 'scopes': scopes, 'saved_at': time.time()}
            write_private_json(record_path, record)
    print('ChatGPT plan registration saved in trusted storage. Model access is not yet verified.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', required=True, type=Path, help='Private trusted-host credential directory')
    args = parser.parse_args()
    try:
        login(args.directory)
    except Exception as error:
        # Do not print exception details: OAuth errors may contain credentials.
        print(f'ChatGPT plan registration did not complete ({type(error).__name__}).')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
