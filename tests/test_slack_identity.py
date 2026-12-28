"""Test the trusted Slack identity lookup with real loopback HTTP sockets."""

import asyncio
import base64
import json
import unittest
from types import SimpleNamespace

from aiohttp import web

from maple.slack_identity import IdentityUnavailable, SlackIdentity
from maple.slack_delivery import SlackDelivery
from maple.slack_ingress import InvalidIngress, SlackRequest, canonical_principal, slack_principal
from maple.slack_interaction import extract_interaction
from test_slack_interaction import frame as interaction_frame


class Audit:
    def __init__(self): self.rows, self.fail = [], None

    async def record(self, kind, raw):
        if kind == self.fail: raise OSError('fixture audit outage')
        self.rows.append((kind, json.loads(raw)))


class SlackIdentityTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.audit, self.requests = Audit(), []
        self.user = {'id':'U1', 'team_id':'T1', 'deleted':False, 'is_bot':False, 'is_app_user':False,
                     'is_email_confirmed':True, 'profile':{'email':'owner@example.org'}}
        self.status, self.body = 200, None
        self.mode = 'normal'
        self.partial_sent, self.release = asyncio.Event(), asyncio.Event()

        self.arrivals = []
        async def handler(request):
            self.requests.append((await request.read(), request.headers.get('Authorization'), request.content_type))
            if self.mode == 'limited':
                self.arrivals.append(asyncio.get_running_loop().time())
                if len(self.arrivals) == 1:
                    return web.Response(status=429, headers={'Retry-After':'1'})
                if self.requests[-1][0] == b'user=U2':
                    return web.json_response({'ok':True,'user':dict(self.user,id='U2',profile={'email':'bob@example.org'})})
                return web.json_response({'ok':True,'user':self.user})
            if self.status == 302: raise web.HTTPFound('/redirected')
            if self.mode != 'normal':
                response = web.StreamResponse(status=200)
                if self.mode == 'disconnect': response.content_length = 1000
                await response.prepare(request)
                await response.write(b'{"ok":true')
                self.partial_sent.set()
                if self.mode == 'disconnect': request.transport.abort()
                else: await self.release.wait()
                return response
            body = self.body if self.body is not None else json.dumps({'ok':True, 'user':self.user}).encode()
            return web.Response(status=self.status, body=body)

        app = web.Application(); app.router.add_post('/api/users.info', handler)
        self.runner = web.AppRunner(app); await self.runner.setup()
        site = web.TCPSite(self.runner, '127.0.0.1', 0); await site.start()
        self.endpoint = 'http://127.0.0.1:%d/api/users.info' % site._server.sockets[0].getsockname()[1]
        self.identity = SlackIdentity(self.audit, token='xoxb-fixture-secret', team_id='T1', bot_id='B1',
                                      principal='owner@example.org', endpoint=self.endpoint,
                                      allow_loopback_fixture=True)
        self.request = SlackRequest('envelope', 'event:1', 'T1', 'U1', 'D1', 'original text', b'frame')

    async def asyncTearDown(self):
        self.release.set()
        await self.runner.cleanup()

    async def test_confirmed_identity_and_raw_exchange_are_recorded(self):
        self.assertEqual(await self.identity(self.request), 'owner@example.org')
        self.assertEqual(self.requests, [(b'user=U1', 'Bearer xoxb-fixture-secret', 'application/x-www-form-urlencoded')])
        events = {kind: row for kind, row in self.audit.rows}
        self.assertEqual(base64.b64decode(events['slack_identity_request']['raw_base64']), b'user=U1')
        self.assertEqual(json.loads(base64.b64decode(events['slack_identity_response']['raw_base64']))['user'], self.user)
        self.assertEqual(events['slack_identity_request']['call_id'], events['slack_identity_response']['call_id'])
        self.assertNotIn('xoxb-fixture-secret', repr(self.audit.rows))
        self.assertEqual(events['slack_identity_verified']['event_id'], 'event:1')

    async def test_slack_principal_uses_workspace_and_user_without_email(self):
        self.user.pop('profile')
        self.user['is_email_confirmed'] = False
        identity = SlackIdentity(self.audit, token='xoxb-fixture-secret', team_id='T1', bot_id='B1',
                                 principal=slack_principal('T1','U1'), endpoint=self.endpoint,
                                 allow_loopback_fixture=True)
        self.assertEqual(await identity(self.request), 'slack:T1:U1')
        interaction=extract_interaction(interaction_frame(),team_id='T1',bot_id='B1')
        self.assertEqual(await identity(interaction), 'slack:T1:U1')
        for changes in ({'deleted':True}, {'is_bot':True}, {'is_app_user':True}, {'team_id':'T2'}, {'id':'U2'}):
            old=self.user.copy(); self.user.update(changes)
            with self.assertRaises(InvalidIngress): await identity(self.request)
            self.user=old
        other=SlackRequest('envelope','event:2','T1','U2','D2','private',b'frame')
        with self.assertRaises(InvalidIngress): await identity(other)
        with self.assertRaises(ValueError):
            SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
                          principal='slack:T2:U1',endpoint=self.endpoint,allow_loopback_fixture=True)

    async def test_session_identity_requires_confirmed_email_from_same_slack_lookup(self):
        identity=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal='slack:T1:U1',endpoint=self.endpoint,allow_loopback_fixture=True)
        self.assertEqual(await identity.resolve(self.request),('slack:T1:U1','owner@example.org'))
        self.assertEqual(len(self.requests),1)
        self.user['is_email_confirmed']=False
        with self.assertRaises(InvalidIngress): await identity.resolve(self.request)

    async def test_workspace_lookup_resolves_each_confirmed_human_by_email(self):
        identity=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal=None,endpoint=self.endpoint,allow_loopback_fixture=True)
        self.user['profile']['email']='Alice@EXAMPLE.org'
        self.assertEqual(await identity.resolve(self.request),('alice@example.org','Alice@example.org'))
        other=SlackRequest('envelope','event:2','T1','U2','D2','hello',b'frame')
        self.user.update(id='U2',profile={'email':'bob@example.org'})
        self.assertEqual(await identity.resolve(other),('bob@example.org','bob@example.org'))
        self.assertEqual(await identity(other),'bob@example.org')
        self.assertEqual([row['principal'] for kind,row in self.audit.rows if kind=='slack_identity_verified'],
                         ['alice@example.org','bob@example.org','bob@example.org'])
        for changes in ({'is_email_confirmed':False}, {'team_id':'T2'}, {'is_bot':True}, {'id':'U1'}):
            old=self.user.copy(); self.user.update(changes)
            with self.assertRaises(InvalidIngress): await identity.resolve(other)
            self.user=old
        # A configured owner remains restricted after workspace lookup is enabled.
        with self.assertRaises(InvalidIngress): await self.identity(other)

    async def wait_for_first_response(self):
        async with asyncio.timeout(3):
            while not any(k=='slack_identity_response' for k,_ in self.audit.rows):
                await asyncio.sleep(.005)

    async def test_provider_delay_across_users_and_scopes_without_reusing_identity(self):
        self.mode = 'limited'
        params = dict(token='xoxb-fixture',team_id='T1',bot_id='B1',endpoint=self.endpoint,allow_loopback_fixture=True)
        workspace = SlackIdentity(self.audit,principal=None,**params)
        other = SlackRequest('envelope','event:2','T1','U2','D2','hello',b'frame')
        first = asyncio.create_task(workspace(self.request))
        try:
            await self.wait_for_first_response()
            self.assertFalse(first.done(), 'Slack requested a one-second pause')
            scoped = SlackIdentity(self.audit,principal='owner@example.org',shared=workspace,**params)
            replies = await asyncio.wait_for(asyncio.gather(first, scoped(self.request), workspace(other)), 4)
            self.assertEqual(replies,['owner@example.org','owner@example.org','bob@example.org'])
            self.assertCountEqual([r[0] for r in self.requests],[b'user=U1',b'user=U1',b'user=U2'])
            self.assertGreaterEqual(self.arrivals[1]-self.arrivals[0],1)
            self.assertEqual([r['status'] for k,r in self.audit.rows if k=='slack_identity_response'],[429,200,200])
            self.assertEqual(sum(k=='slack_identity_verified' for k,_ in self.audit.rows),3)
            self.user['deleted'] = True
            with self.assertRaises(InvalidIngress):
                await scoped(self.request)
            self.assertEqual(len(self.requests),4)
            with self.assertRaises(ValueError):
                SlackIdentity(self.audit,principal=None,shared=workspace,**dict(params,token='xoxb-different'))
        finally:
            await asyncio.gather(first,return_exceptions=True)

    async def test_cancelled_lookup_preserves_method_cooldown(self):
        self.mode = 'limited'
        first = asyncio.create_task(self.identity(self.request))
        try:
            await self.wait_for_first_response()
        finally:
            first.cancel()
            await asyncio.gather(first,return_exceptions=True)
        self.assertFalse(self.identity._lookups)
        self.assertEqual(await self.identity(self.request),'owner@example.org')
        self.assertEqual(len(self.arrivals),2)
        self.assertGreaterEqual(self.arrivals[1]-self.arrivals[0],1)

    async def test_workspace_lookup_cannot_be_misconfigured_as_one_workers_verifier(self):
        identity=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal=None,endpoint=self.endpoint,allow_loopback_fixture=True)
        receipts=SimpleNamespace(**{name:(lambda *args:None) for name in
            ('confirm_control','message_id','delivery_paused','set_delivery_paused')})
        with self.assertRaisesRegex(ValueError,'own configured identity'):
            SlackDelivery(receipts,self.audit,identity,object(),team_id='T1',bot_id='B1',
                          principal='owner@example.org')

    async def test_matching_email_does_not_merge_distinct_slack_users(self):
        first=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal='slack:T1:U1',endpoint=self.endpoint,allow_loopback_fixture=True)
        second=SlackIdentity(self.audit,token='xoxb-fixture',team_id='T1',bot_id='B1',
            principal='slack:T1:U2',endpoint=self.endpoint,allow_loopback_fixture=True)
        other=SlackRequest('envelope','event:2','T1','U2','D2','hello',b'frame')
        self.assertEqual(await first(self.request),'slack:T1:U1')
        self.user['id']='U2'
        self.assertEqual(await second(other),'slack:T1:U2')
        with self.assertRaises(InvalidIngress): await first(other)
        with self.assertRaises(InvalidIngress): await second(self.request)

    def test_principal_identifiers_are_strict_and_legacy_email_remains_supported(self):
        self.assertEqual(canonical_principal('slack:T1:U1'),'slack:T1:U1')
        self.assertEqual(canonical_principal('Owner@EXAMPLE.ORG'),'Owner@example.org')
        for invalid in ('slack:T1:U1:extra','slack:T1:../U1','slack:T1:u1','slack:T1:B1','slack::U1'):
            with self.subTest(invalid=invalid), self.assertRaises(InvalidIngress):
                canonical_principal(invalid)

    async def test_interaction_sender_is_verified_by_the_same_audited_lookup(self):
        interaction=extract_interaction(interaction_frame(),team_id='T1',bot_id='B1')
        self.assertEqual(await self.identity(interaction),'owner@example.org')
        verified=[row for kind,row in self.audit.rows if kind=='slack_identity_verified']
        self.assertEqual(verified[-1]['event_id'],interaction.event_id)
        self.user['profile']['email']='other@example.org'
        with self.assertRaises(InvalidIngress): await self.identity(interaction)

    async def test_unconfirmed_other_team_or_different_email_are_refused(self):
        for changes in ({'is_email_confirmed':False}, {'team_id':'T2'}, {'profile':{'email':'other@example.org'}},
                        {'is_bot':True}, {'deleted':True}):
            old = self.user.copy(); self.user.update(changes)
            with self.assertRaises(InvalidIngress): await self.identity(self.request)
            self.user = old
        self.assertEqual(sum(kind == 'slack_identity_refused' for kind, _ in self.audit.rows), 5)

    async def test_errors_bad_json_redirect_and_audit_failure_do_not_verify(self):
        for body, status in [(b'{"ok":true,"ok":true}', 200), (b'{"ok":false}', 200), (b'failure', 500), (b'', 302)]:
            self.body, self.status = body, status
            with self.assertRaises(IdentityUnavailable): await self.identity(self.request)
        self.body, self.status = None, 200
        prior = len(self.requests)
        self.audit.fail = 'slack_identity_request'
        with self.assertRaises(OSError): await self.identity(self.request)
        self.assertEqual(len(self.requests), prior)
        self.audit.fail = 'slack_identity_response'
        with self.assertRaises(Exception): await self.identity(self.request)
        self.assertFalse(any(kind == 'slack_identity_verified' for kind, _ in self.audit.rows))

    async def test_configuration_restricts_destination_and_rejects_invalid_users(self):
        with self.assertRaises(ValueError):
            SlackIdentity(self.audit, token='xoxb-fixture', team_id='T1', bot_id='B1', principal='owner@example.org',
                          endpoint='http://example.org/api/users.info', allow_loopback_fixture=True)
        with self.assertRaises(InvalidIngress): await self.identity.users_info(user='U1&user=U2')
        self.assertEqual(self.requests, [])

    async def test_one_cancelled_caller_does_not_cancel_a_shared_lookup(self):
        self.mode = 'cancel'
        first = asyncio.create_task(self.identity(self.request))
        await asyncio.wait_for(self.partial_sent.wait(), 2)
        second = asyncio.create_task(self.identity(self.request))
        await asyncio.sleep(0)
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        self.release.set()
        with self.assertRaises(IdentityUnavailable):
            await second
        self.assertEqual(len(self.requests), 1)
        self.assertFalse(self.identity._lookups)

    async def test_disconnect_and_cancellation_preserve_partial_response(self):
        for mode in ('disconnect', 'cancel'):
            self.audit.rows.clear(); self.partial_sent.clear(); self.release.clear(); self.mode = mode
            task = asyncio.create_task(self.identity(self.request))
            await asyncio.wait_for(self.partial_sent.wait(), 2)
            if mode == 'cancel':
                await asyncio.sleep(0.05)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError): await task
            else:
                with self.assertRaises(IdentityUnavailable): await task
            rows = [row for kind, row in self.audit.rows if kind == 'slack_identity_response_partial']
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['status'], 200)
            self.assertEqual(base64.b64decode(rows[0]['raw_base64']), b'{"ok":true')
            self.release.set()


if __name__ == '__main__': unittest.main()
