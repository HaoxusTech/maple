"""Verify request session attribution against both trusted identity sources."""

import unittest

from maple.native_session_binding import NativeSessionBinding


class Sessions:
    def __init__(self): self.calls=[]; self.value='00000000-0000-4000-8000-000000000001'
    async def lookup(self,**values): self.calls.append(values); return self.value


class Worker:
    def __init__(self,value): self.value=value; self.calls=[]
    async def session_identity(self,correlation): self.calls.append(correlation); return self.value


class NativeSessionBindingTest(unittest.IsolatedAsyncioTestCase):
    async def test_returns_only_a_matching_trusted_user_and_native_session(self):
        sessions=Sessions(); worker=Worker(sessions.value)
        scope=NativeSessionBinding(sessions,worker,principal='alice@example.org',team_id='T1',user_id='U1')
        self.assertEqual(await scope(),sessions.value)
        self.assertEqual(sessions.calls,[{'email':'alice@example.org','team_id':'T1','user_id':'U1'}])
        self.assertEqual(len(worker.calls),1)
        worker.value='00000000-0000-4000-8000-000000000002'
        with self.assertRaisesRegex(ValueError,'differs'): await scope()
        sessions.value=None
        with self.assertRaisesRegex(ValueError,'saved native session'): await scope()

    def test_rejects_noncanonical_or_non_slack_identity(self):
        sessions=Sessions(); worker=Worker(sessions.value)
        for values in (('Alice@example.org','T1','U1'),('alice@example.org','bad','U1'),
                       ('alice@example.org','T1','bad')):
            with self.subTest(values=values),self.assertRaises(ValueError):
                NativeSessionBinding(sessions,worker,principal=values[0],team_id=values[1],user_id=values[2])
