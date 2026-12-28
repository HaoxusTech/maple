"""Guard the DM budget offline. This does not send Slack messages."""
import csv
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def rows(name):
    with (ROOT / "docs/agent" / (name + ".csv")).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


class JourneyPlan(unittest.TestCase):
    def test_one_live_conversation_per_product_and_letter(self):
        live = rows("UJ-SLACK")
        expected = [f"{product}-{letter}" for product in "MSV" for letter in "ABCDEF"]
        self.assertCountEqual([r["Journey"] for r in live], expected)
        self.assertEqual(len({r["Start one Slack DM thread"] for r in live}), len(expected))
        for row in live:
            self.assertTrue(all(v and v.strip() for v in row.values()), row)
        self.assertCountEqual([r["Journey"] for r in rows("UJ-VISUAL")], expected[-6:])

    def test_component_index_preserves_every_variant_once(self):
        checks = rows("UJ-CHECKS")
        self.assertCountEqual([r["Journey"] for r in checks], [r["Journey"] for r in rows("UJ-SLACK")])
        for prefix, sheet in zip("MSV", ("REGRESSION_PLAN", "SYRUP", "VIEW")):
            cases = rows("UJ-A-F_" + sheet)
            for row in checks:
                product, letter = row["Journey"].split("-")
                if product != prefix:
                    continue
                self.assertCountEqual(
                    row["Source cases for isolated checks only"].split(),
                    [r["Case"] for r in cases if r["Journey"] == letter],
                )
                name, test = row["Example isolated check"].split(".")
                file = ROOT / "tests" / (name + ".py")
                self.assertIn("def " + test + "(", file.read_text(encoding="utf-8"))
                for module in row["Related test modules"].split():
                    self.assertTrue((ROOT / "tests" / (module + ".py")).is_file(), module)
