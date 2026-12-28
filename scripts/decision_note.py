"""Submit a decision note or retrospective JSON document through InkBox."""

import argparse
import asyncio
import json
import os
import sys
import uuid

from maple.decision_notes import DecisionNoteClient, NoteInvalid, _MAX_NOTE
from maple.mediation import EffectUncertain


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    socket=os.environ.get('MAPLE_NOTE_SOCKET'); uid=os.environ.get('MAPLE_INKBOX_UID')
    parser.add_argument('--socket', default=socket, required=socket is None, help='Host-provided session note socket')
    parser.add_argument('--peer-uid', default=uid, required=uid is None, type=int, help='Expected trusted InkBox UID')
    parser.add_argument('--note-id', help='Stable 32-hex ID for reconciling a retry')
    args = parser.parse_args()
    note_id = args.note_id or uuid.uuid4().hex
    raw = sys.stdin.buffer.read(_MAX_NOTE + 1)
    print('Note ID: ' + note_id, file=sys.stderr, flush=True)
    try:
        result = asyncio.run(DecisionNoteClient(args.socket, peer_uid=args.peer_uid).record(note_id, raw))
    except NoteInvalid as error:
        print(str(error), file=sys.stderr)
        return 2
    except ValueError:
        print('The note or its configuration is invalid.', file=sys.stderr)
        return 2
    except EffectUncertain:
        print('Note recording was not confirmed; reconcile this note ID before retrying.', file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':')))
    return 0 if result['decision'] else 3


if __name__ == '__main__':
    raise SystemExit(main())
