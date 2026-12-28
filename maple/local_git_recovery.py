"""Settle a historic local review from retained evidence, without replay.

This operator API accepts no new approvals and exposes no Sandbox endpoint.
The caller authenticates the read-only repository, audit reader and receipt
scope. Stop the receipt owner before opening the same store for recovery.
"""

import hashlib
import json

from .audit_latch import AuditLatch
from .checkbox_audit_outbox_postgres import PostgresAuditOutbox
from .local_git_repository import ReadOnlyGitRepository
from .local_requirements_evidence import _observation, verify_local_git_effect
from .slack_interaction import extract_interaction
from .receipt_storage import ReceiptConflict, StaleAttempt
from .slack_receipts_postgres import PostgresSlackReceipts
from .worker_transport import _json


def _encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(',', ':')).encode()


async def _recorded_recovery(lookup, sequence, encoded, uid):
    rows=await lookup.read((sequence,))
    value=_observation(rows.get(sequence),sequence=sequence,kind='local_git_merge_recovered',uid=uid)
    if _encode(value)!=encoded:
        raise ReceiptConflict('The retained recovery audit does not match this effect')


async def recover_local_git_review(receipts, repo, lookup, audit, *, expected, attempt, inkbox_uid):
    """Confirm an already-applied merge and its exact uncertain receipt.

    Retries revalidate the proof and return the retained result. Original
    question outcomes and delivered notices remain historical evidence. This
    report does not establish a new Slack delivery or a real human review.
    """
    if (not isinstance(receipts, PostgresSlackReceipts) or receipts.user_id is None
            or not isinstance(repo, ReadOnlyGitRepository)
            or not isinstance(audit, AuditLatch) or not isinstance(audit.writer, PostgresAuditOutbox)
            or not isinstance(expected, dict) or expected.get('principal') != receipts.principal
            or type(attempt) is not int or attempt < 1):
        raise ValueError('Trusted scoped receipts, read-only Git and audit outbox are required')
    event_id = expected.get('interaction_id')
    if not isinstance(event_id, str) or not event_id.startswith('interaction:view:'):
        raise ValueError('An exact historical review submission is required')
    async with receipts._operation() as connection:
        async with connection.transaction():
            await receipts._require_interaction(connection, event_id)
            row = await connection.fetchrow(
                'SELECT i.state,i.attempt,o.raw_frame FROM maple_slack_receipts.interactions i '
                'JOIN maple_slack_receipts.observations o ON o.sequence=i.first_observation '
                'WHERE i.event_id=$1 FOR UPDATE OF i', event_id)
            prior = await connection.fetchrow(
                'SELECT attempt,proof_raw,audit_sequence FROM maple_slack_receipts.local_git_recoveries '
                'WHERE interaction_id=$1', event_id)
            if (row is None or row['attempt'] != attempt
                    or row['state'] != ('confirmed' if prior is not None else 'uncertain')):
                raise StaleAttempt('The historical review attempt is no longer uncertain or recovered')
            interaction = extract_interaction(bytes(row['raw_frame']),
                                               team_id=receipts.team_id, bot_id=receipts.bot_id)
            if (interaction is None or interaction.kind != 'view_submission'
                    or interaction.event_id != event_id or interaction.user_id != receipts.user_id):
                raise ReceiptConflict('The review does not belong to the receipt scope')
            view = _json(bytes(row['raw_frame']))['payload']['view']
            binding = await connection.fetchrow(
                'SELECT principal,user_id,worker_event_id FROM maple_slack_receipts.question_views WHERE view_id=$1',
                view['id'])
            values = view.get('state', {}).get('values')
            if (binding is None or binding['principal'] != receipts.principal
                    or binding['user_id'] != receipts.user_id
                    or binding['worker_event_id'] != view.get('private_metadata')
                    or not isinstance(values, dict) or set(values) != {'0'}):
                raise ReceiptConflict('The retained review view does not match its submission')
            block = values['0']
            if (not isinstance(block, dict) or set(block) != {'answer'}
                    or block['answer'] != {'type': 'plain_text_input', 'value': 'APPROVE'}):
                raise ReceiptConflict('The retained submission is not an exact approval')
            outcome = await connection.fetchrow(
                'SELECT attempt,status FROM maple_slack_receipts.question_outcomes WHERE interaction_id=$1', event_id)
            if outcome is None or (outcome['attempt'], outcome['status']) != (attempt, 'uncertain'):
                raise ReceiptConflict('The original uncertainty record is required')
            notice = await connection.fetchval(
                'SELECT state FROM maple_slack_receipts.question_notice_delivery WHERE interaction_id=$1 FOR UPDATE',
                event_id)
            if notice in ('inflight', 'uncertain'):
                raise ReceiptConflict('The notice has an unresolved delivery; reconcile it first')
            proof = await verify_local_git_effect(repo, lookup, expected=expected, inkbox_uid=inkbox_uid)
            identity = {**expected, 'attempt': attempt, 'approval_sequence': proof['approval_sequence']}
            recovery_id = hashlib.sha256(_encode(identity)).hexdigest()
            result = {**identity, 'recovery_id': recovery_id,
                      'governance_request_id': proof['governance_request_id'], 'outcome': 'merged',
                      **{key: proof[key] for key in ('interaction_sequence','request_sequence','decision_sequence')},
                      'approval_producer_uid': inkbox_uid, 'recovered': True, 'replayed': False}
            encoded = _encode(result)
            if prior is not None:
                if prior['attempt'] != attempt or bytes(prior['proof_raw']) != encoded:
                    raise ReceiptConflict('The retained recovery differs from this exact review')
                sequence = prior['audit_sequence']
                await _recorded_recovery(lookup, sequence, encoded, inkbox_uid)
            else:
                async with audit.lock:
                    if audit.failed:
                        raise OSError('Trusted audit is unavailable')
                    try:
                        sequence = await audit.writer.record_local_git_recovery(encoded)
                    except BaseException:
                        audit.failed = True
                        raise
                await _recorded_recovery(lookup, sequence, encoded, inkbox_uid)
                if await verify_local_git_effect(repo, lookup, expected=expected, inkbox_uid=inkbox_uid) != proof:
                    raise ReceiptConflict('Protected Git history changed before receipt reconciliation')
                await connection.execute(
                    'INSERT INTO maple_slack_receipts.local_git_recoveries '
                    '(interaction_id,attempt,recovery_id,proof_raw,audit_sequence) VALUES($1,$2,$3,$4,$5)',
                    event_id, attempt, recovery_id, encoded, sequence)
                changed = await connection.fetchval(
                    "UPDATE maple_slack_receipts.interactions SET state='confirmed' "
                    "WHERE event_id=$1 AND state='uncertain' AND attempt=$2 RETURNING true", event_id, attempt)
                if not changed:
                    raise StaleAttempt('The historical review changed during recovery')
            return {**result, 'audit_sequence': sequence, 'observed_main': proof['main'],
                    'notice': 'The earlier uncertain local Git merge is now verified from retained evidence. '
                              'No Git operation or approval was repeated. Previous notices remain historical; '
                              'this report does not confirm a new Slack delivery.'}
