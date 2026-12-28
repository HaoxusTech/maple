"""One-use terminal capabilities retain identity without logging secrets."""

import asyncio
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from maple.terminal_grants import TerminalGrants, TerminalPrincipal


class Audit:
    def __init__(self): self.rows=[]; self.fail=None
    async def record(self,kind,raw):
        if kind==self.fail: raise OSError('audit unavailable')
        self.rows.append((kind,json.loads(raw)))


class TerminalGrantsTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.audit=Audit()
        self.grants=TerminalGrants(self.audit,lifetime=30)
        self.subject={'principal':'owner@example.org','team_id':'T123','user_id':'U123','session_id':'session-1'}

    async def test_grant_is_single_use_and_never_appears_in_audit(self):
        token=await self.grants.issue(**self.subject)
        self.assertEqual(await self.grants.consume(token,session_id='session-1'),TerminalPrincipal(**self.subject))
        with self.assertRaises(ValueError): await self.grants.consume(token,session_id='session-1')
        self.assertNotIn(token,json.dumps(self.audit.rows))
        self.assertEqual([kind for kind,_ in self.audit.rows],
                         ['terminal_grant_issued','terminal_grant_consumed','terminal_grant_refused'])
        self.assertEqual(self.audit.rows[1][1]['user_id'],'U123')

    async def test_concurrent_redemptions_allow_exactly_one(self):
        token=await self.grants.issue(**self.subject)
        results=await asyncio.gather(*(self.grants.consume(token,session_id='session-1') for _ in range(20)),
                                     return_exceptions=True)
        self.assertEqual(sum(isinstance(item,TerminalPrincipal) for item in results),1)
        self.assertEqual(sum(isinstance(item,ValueError) for item in results),19)

    async def test_slack_principal_cannot_issue_another_users_terminal_grant(self):
        subject=self.subject|{'principal':'slack:T123:U123'}
        token=await self.grants.issue(**subject)
        self.assertEqual(await self.grants.consume(token,session_id='session-1'),TerminalPrincipal(**subject))
        for changes in ({'user_id':'U456'},{'team_id':'T456'}):
            with self.assertRaises(ValueError): await self.grants.issue(**(subject|changes))

    async def test_expired_or_wrong_session_cannot_be_redeemed(self):
        clock=SimpleNamespace(monotonic=lambda:100)
        with patch('maple.terminal_grants.time',clock):
            token=await self.grants.issue(**self.subject)
            clock.monotonic=lambda:130
            with self.assertRaises(ValueError): await self.grants.consume(token,session_id='session-1')
            clock.monotonic=lambda:200
            other=await self.grants.issue(**self.subject)
            with self.assertRaises(ValueError): await self.grants.consume(other,session_id='different')
            with self.assertRaises(ValueError): await self.grants.consume(other,session_id='session-1')

    async def test_audit_failure_never_authorizes_or_revives_a_grant(self):
        self.audit.fail='terminal_grant_issued'
        with self.assertRaises(OSError): await self.grants.issue(**self.subject)
        self.assertEqual(self.grants.grants,{})
        self.audit.fail=None
        token=await self.grants.issue(**self.subject)
        self.audit.fail='terminal_grant_consumed'
        with self.assertRaises(OSError): await self.grants.consume(token,session_id='session-1')
        self.audit.fail=None
        with self.assertRaises(ValueError): await self.grants.consume(token,session_id='session-1')

    async def test_bad_grants_and_unbounded_input_are_refused(self):
        with self.assertRaises(ValueError): await self.grants.consume('not-a-token',session_id='session-1')
        with self.assertRaises(ValueError): await self.grants.issue(**(self.subject|{'session_id':'../other'}))
        bounded=TerminalGrants(self.audit,capacity=1)
        await bounded.issue(**self.subject)
        with self.assertRaises(RuntimeError): await bounded.issue(**self.subject)
        self.assertNotIn('not-a-token',json.dumps(self.audit.rows))

    async def test_revoke_invalidates_unexposed_grant_without_logging_it(self):
        token=await self.grants.issue(**self.subject)
        self.assertTrue(await self.grants.revoke(token))
        self.assertFalse(await self.grants.revoke(token))
        with self.assertRaises(ValueError): await self.grants.consume(token,session_id='session-1')
        self.assertNotIn(token,json.dumps(self.audit.rows))
