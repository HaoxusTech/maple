"""InkBox side of owner-requested upgrades. Only the host can replace a service."""

import json
import re
from pathlib import Path

from .cancellation import finish_shared_operation
from .mediation import EffectUncertain, Mediator
from .receipt_storage import SLACK_DELIVERY_ATTEMPTS
from .slack_ingress import extract


_TABLE = 'maple_upgrades.requests'


class Releases:
    def __init__(self, coordinator, checkbox, sender, revision, release_file):
        if not revision or not re.fullmatch('[0-9a-f]{40}', revision):
            raise ValueError('A versioned deployment is required')
        self.coordinator = coordinator
        self.shared = coordinator.delivery
        self.sender = sender
        self.revision = revision
        self.release_file = release_file
        self.mediator = Mediator(checkbox.audit, checkbox, checkbox, self)
        self.release()

    async def recover(self):
        # Only one Slack service owns this team. A crash after posting may have
        # lost the acknowledgement, so release its claim without sending again.
        async with self.shared.receipts._operation() as db:
            await db.execute(f"""UPDATE {_TABLE} SET state='uncertain'
                WHERE team_id=$1 AND state='sending'""", self.shared.team_id)

    def release(self):
        config = json.loads(Path(self.release_file).read_text())
        if not re.fullmatch('[0-9a-f]{40}', config['revision']) or not re.fullmatch('U[A-Z0-9]+', config['owner']):
            raise ValueError('Invalid deployment release')
        return config['owner'], config['revision']

    def connected(self):
        supervisor = self.coordinator.supervisor
        return (supervisor.running and supervisor.connected.is_set() and not supervisor.failed.is_set()
                and not self.shared.failed and not self.shared.closed)

    async def invoke(self, principal, request, operation, **messages):
        user = request.user_id
        owner, target = self.release()
        if operation == 'check':
            async with self.shared.receipts._operation() as db:
                status = await db.fetchval(f"""SELECT state FROM {_TABLE}
                    WHERE team_id=$1 AND user_id=$2 AND principal=$3
                    AND state IN ('pending','sending')""", request.team_id, user, principal)
            return dict(update_available=target != self.revision, can_upgrade=owner == user,
                        pending=status is not None)
        if user != owner:
            return {'status':'owner_required'}
        if operation == 'request' and target == self.revision:
            return {'status':'current'}
        item = dict(action=operation, team_id=request.team_id, user_id=user, event_id=request.event_id,
                    previous=self.revision, target=target, **messages)
        try:
            outcome = await self.mediator.handle(principal=principal, request=json.dumps(item).encode())
        except EffectUncertain:
            return {'status':'uncertain'}
        return json.loads(outcome.output) if outcome.decision else {'status':'denied'}

    @finish_shared_operation
    async def execute(self, material):
        item = json.loads(material.bound.request)
        if (item['team_id'] != self.shared.team_id or item['previous'] != self.revision
                or self.release() != (item['user_id'], item['target'])):
            return b'{"status":"changed"}'
        async with self.shared.receipts._operation() as db:
            if item['action'] == 'cancel':
                changed = await db.fetchval(f"""UPDATE {_TABLE} SET state='cancelled'
                    WHERE team_id=$1 AND user_id=$2 AND principal=$3 AND state='pending'
                    AND previous=$4 RETURNING true""", item['team_id'], item['user_id'],
                    material.bound.principal, self.revision)
                return b'{"status":"cancelled"}' if changed else b'{"status":"not_pending"}'
            if item['action'] != 'request':
                raise ValueError('Invalid release operation')
            saved = await db.fetchval(f"""INSERT INTO {_TABLE}
                (team_id,event_id,user_id,principal,previous,target,success,failure)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING RETURNING true""",
                item['team_id'],item['event_id'],item['user_id'],material.bound.principal,
                item['previous'],item['target'],item['success'],item['failure'])
        return b'{"status":"requested"}' if saved else b'{"status":"already_requested"}'

    async def idle(self):
        if self.shared.users or self.shared.inflight or self.shared.saved or self.shared.scheduled_active:
            return False
        async with self.shared.receipts._operation() as db:
            if await db.fetchval("SELECT EXISTS (SELECT 1 FROM maple_task_queue.tasks "
                                 "WHERE state IN ('queued','running','dispatching'))"):
                return False
        # Exhausted deliveries stay in the audit but cannot drain through the queue.
        return not await self.shared.receipts.pending(max_attempts=SLACK_DELIVERY_ATTEMPTS)

    async def control(self, operation, event):
        """The existing private operator socket authenticates these requests."""
        async with self.shared.receipts._operation() as db:
            row = await db.fetchrow(f"SELECT * FROM {_TABLE} WHERE team_id=$1 AND state='pending'",
                                       self.shared.team_id)
        if not row:
            return {'status':'none'}
        if operation == 'upgrade-check':
            return {'status':'pending', 'event':row['event_id'], 'previous':row['previous'],
                    'target':row['target'], 'running':self.revision, 'connected':self.connected(),
                    'paused':await self.shared.pause_status(), 'idle':await self.idle(),
                    'selected':self.release() == (row['user_id'], row['target'])}
        if event != row['event_id'] or not self.connected():
            raise ValueError('Deployment or request changed')
        scope = self.shared.receipts.scope(principal=row['principal'], user_id=row['user_id'])
        try:
            source = await scope.retained_request(event)
        finally:
            await scope.close()
        request = extract(source['raw_frame'], team_id=row['team_id'], bot_id=self.shared.bot_id)
        if (not request or request.event_id != event or request.user_id != row['user_id']
                or request.command is not None or source['state'] != 'confirmed'
                or (await self.shared.identity.resolve(request))[0] != row['principal']):
            raise ValueError('Unverified upgrade origin')
        if operation == 'upgrade-verify':
            return {'status':'verified', 'running':self.revision}
        if (operation != 'upgrade-finish' or self.revision not in (row['previous'],row['target'])
                or await self.shared.pause_status()):
            raise ValueError('Service is not ready')
        async with self.shared.receipts._operation() as db:
            claimed = await db.fetchval(f"""UPDATE {_TABLE} SET state='sending'
                WHERE team_id=$1 AND event_id=$2 AND state='pending' RETURNING true""",row['team_id'],event)
        if not claimed:
            return {'status':'already_claimed'}
        state = 'uncertain'
        try:
            text = row['success'] if self.revision == row['target'] else row['failure']
            result = await self.sender.post(request=request, principal=row['principal'], text=text)
            if result.get('delivered') and result.get('thread') == 'confirmed' and result.get('fidelity') == 'exact':
                state = 'delivered'
        finally:
            async with self.shared.receipts._operation() as db:
                await db.execute(f"UPDATE {_TABLE} SET state=$3 WHERE team_id=$1 AND event_id=$2",
                                    row['team_id'],event,state)
        return {'status':state}
