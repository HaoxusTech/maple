"""Fail closed before native keys, and preserve concurrent goal changes."""
import asyncio
import copy
import unittest
from unittest.mock import AsyncMock, Mock

from maple.agent import NativeError
from maple.live import NativeSession


PROMPT = 'Resume paused goal?\n› 1. Resume goal\n2. Leave paused\nenter select · esc back\n›'


class NativeGoalResumeTests(unittest.IsolatedAsyncioTestCase):
    def session(self):
        native = object.__new__(NativeSession)
        native.thread = 'root'
        native.offset = 0
        native.changed = asyncio.Condition()
        native.active = False
        native.pending = {}
        native.local_choice_possible = False
        native.terminal = Mock()
        def key(value):
            if value == 'down':
                native.text = lambda: PROMPT.replace('› 1.', '1.').replace('2. Leave', '› 2. Leave')
            elif value == 'enter':
                native.text = lambda: '›'
        native.terminal.key.side_effect = key
        native.frame_complete = lambda: True
        native.text = lambda: PROMPT
        native.wait_screen = AsyncMock()
        native.publish = Mock()
        self.goal = {'goal': {'threadId': 'root', 'objective': 'Preserve this goal',
                             'status': 'paused', 'tokensUsed': 17, 'timeUsedSeconds': 23}}
        native._call = AsyncMock(return_value=copy.deepcopy(self.goal))
        return native

    async def test_unrelated_or_active_goal_does_not_receive_a_key(self):
        for change in ({'threadId': 'other'}, {'status': 'active'}):
            native = self.session()
            changed = copy.deepcopy(self.goal)
            changed['goal'].update(change)
            native._call.return_value = changed
            with self.assertRaises(NativeError):
                await native.leave_goal_paused('root')
            native.terminal.key.assert_not_called()

    async def test_incomplete_or_changed_prompt_does_not_receive_a_key(self):
        for complete, text in ((False, PROMPT), (True, 'Unrelated confirmation')):
            native = self.session()
            native.frame_complete = lambda: complete
            native.text = lambda: text
            with self.assertRaises(NativeError):
                await native.leave_goal_paused('root')
            native.terminal.key.assert_not_called()

    async def test_concurrent_goal_change_is_preserved_and_refuses_binding(self):
        native = self.session()
        changed = copy.deepcopy(self.goal)
        changed['goal']['objective'] = 'A newer goal'
        native._call.side_effect = [copy.deepcopy(self.goal), changed]
        with self.assertRaisesRegex(NativeError, 'changed during dismissal'):
            await native.leave_goal_paused('root')
        self.assertEqual([call.args[0] for call in native.terminal.key.call_args_list], ['down', 'enter'])
        self.assertEqual(native._call.call_count, 2)
        native.publish.assert_not_called()

    async def test_other_native_work_or_choice_prevents_selection(self):
        for field, value in (('active', 'another-turn'), ('pending', {'request': 'open'}),
                             ('local_choice_possible', True)):
            native = self.session()
            setattr(native, field, value)
            with self.assertRaises(NativeError):
                await native.leave_goal_paused('root')
            native.terminal.key.assert_not_called()
