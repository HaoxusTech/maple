"""Forward a bounded gh command to the configured, credential-free InkBox path."""

import asyncio
import base64
import os
import re
import sys
import uuid

from maple.gh_api import _MAX_BODY
from maple.gh_command_transport import GhCommandClient, GhCommandUncertain
from maple.github_outbox_contract import _ID


async def run(argv, body, request_id, socket, inkbox_uid, publication_id=None):
    client = GhCommandClient(socket, peer_uid=inkbox_uid)
    result = None
    async for event in client.stream(argv, body, request_id, publication_id=publication_id):
        kind = event['type']
        if kind == 'refused':
            print('gh command refused: ' + event['reason'], file=sys.stderr)
            return 2
        if kind == 'error':
            raise GhCommandUncertain(request_id)
        if kind == 'start':
            result = event
        elif kind == 'chunk':
            output = sys.stdout.buffer if event['stream'] == 'stdout' else sys.stderr.buffer
            output.write(base64.b64decode(event['data_base64'], validate=True))
            output.flush()
        elif kind == 'done':
            if (result['unconfirmed'] or result['exit_code'] == 0 and
                    (not result['request_submitted'] or not result['outcome_observed'])):
                raise GhCommandUncertain(request_id)
            return result['exit_code']
    raise GhCommandUncertain(request_id)


def main():
    argv = sys.argv[1:]
    socket = os.environ.get('MAPLE_GH_SOCKET')
    uid = os.environ.get('MAPLE_INKBOX_UID', '')
    request_id = os.environ.get('MAPLE_GH_REQUEST_ID') or str(uuid.uuid4())
    publication_id = os.environ.get('MAPLE_GH_PUBLICATION_ID') if argv[:2]==['pr','create'] else None
    if (not socket or re.fullmatch(r'[0-9]{1,10}', uid) is None or int(uid) > 4294967294
            or not _ID.fullmatch(request_id)):
        print('gh requires a configured InkBox socket, peer UID and valid request ID.', file=sys.stderr)
        return 2
    if argv[:2]==['pr','create'] and (not publication_id or re.fullmatch(r'[0-9a-f]{32}',publication_id) is None):
        print('Stage the text branch with maple-github-publish --branch-only, then set '
              'MAPLE_GH_PUBLICATION_ID to its publication ID.',file=sys.stderr)
        return 2
    # Only --input - consumes standard input; other commands must not block on a terminal.
    uses_input = argv[:1]==['api'] and ('--input=-' in argv or any(
        value == '--input' and index + 1 < len(argv) and argv[index + 1] == '-'
        for index, value in enumerate(argv)))
    body = sys.stdin.buffer.read(_MAX_BODY + 1) if uses_input else b''
    if len(body) > _MAX_BODY:
        print('gh input exceeds the supported limit.', file=sys.stderr)
        return 2
    print('GitHub request ID: ' + request_id, file=sys.stderr, flush=True)
    try:
        return asyncio.run(run(argv, body, request_id, socket, int(uid), publication_id))
    except (GhCommandUncertain, OSError, ValueError, UnicodeError, KeyboardInterrupt):
        if argv[:2]==['issue','create']:
            print('GitHub issue creation was not confirmed. Check the target repository before retrying; '
                  'the issue may already exist.',file=sys.stderr)
        else:
            print('gh result was not confirmed; retry with the same request ID. '
                  'A retry may repeat an external effect.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
