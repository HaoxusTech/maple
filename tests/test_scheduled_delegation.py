"""Clock and tool-contract checks. The PostgreSQL fixture covers real dispatch."""
from datetime import datetime
import unittest

from jsonschema import validate, ValidationError

from maple.action_session import conversation_actions
from maple.scheduled_actions import next_due


class ScheduleTests(unittest.TestCase):
    def test_friday_local_time_survives_offset_change(self):
        args = {"task":"Check the current signup list", "cron":"0 17 * * 5", "repeat":True}
        validate(args, conversation_actions()["delegate"].parameters)
        first = next_due(args["cron"], "America/Toronto", datetime.fromisoformat("2026-03-06T21:59:00+00:00"))
        self.assertEqual(first.isoformat(),"2026-03-06T22:00:00+00:00")
        second = next_due(args["cron"], "America/Toronto", first)
        self.assertEqual(second.isoformat(),"2026-03-13T21:00:00+00:00")

    def test_invalid_schedule_cannot_become_immediate_delegation(self):
        with self.assertRaises(ValidationError):
            validate({"task":"Do this later","repeat":True},conversation_actions()["delegate"].parameters)
        for expression in ("60 12 * * *","0 17 31 2 *","0 17 * * 5\ncommand","* * * * */0"):
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                next_due(expression,"UTC",datetime.fromisoformat("2026-12-21T12:00:00+00:00"))
