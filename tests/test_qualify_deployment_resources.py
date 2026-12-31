"""Validate the release evidence format without inventing live test results."""
import unittest

from scripts.qualify_deployment_resources import EVIDENCE_FIELDS, evaluate


def report():
    data = dict.fromkeys(EVIDENCE_FIELDS, "fixture")
    data.update(traffic_kind="simulated", worker_limit=5, peak_live_workers=5, peak_live_chat=7,
                waves=[[dict(user=str(i), thread=str(j), start_ms=10*j, end_ms=10*j+8, completed=True)
                        for i in range(size)] for j, size in enumerate((1,5,10,10,10))])
    for stage in ("idle", "active"):
        for key in ("before", "repeat", "after"):
            data[f"{stage}_{key}"] = [
                dict(timestamp_seconds=t, ram_bytes=2_000_000_000, private_bytes=800_000_000,
                     cache_bytes=400_000_000, live_workers=5 if stage == "active" else 0,
                     live_chat=0, model_gateways=1, database_connections=5, containers=9, local_services=0)
                for t in (1, 31, 61)]
    return data


class ResourceGateTest(unittest.TestCase):
    def test_counts_distinct_concurrent_users_and_repeats(self):
        for changes in (dict(user="1"), dict(start_ms=28), dict(completed=False), dict(user="other")):
            data = report()
            data["waves"][2][0].update(changes)
            with self.assertRaises(ValueError):
                evaluate(data)

    def test_cache_peak_is_diagnostic(self):
        data = report()
        data["idle_after"][0].update(ram_bytes=2_500_000_000, cache_bytes=900_000_000)
        result = evaluate(data)
        self.assertTrue(result["passed"])
        self.assertTrue(result["diagnostics"])

    def test_sustained_growth_is_measured_against_the_first_median(self):
        for phase in ("idle", "active"):
            for increase, passes in ((2, True), (40_000_000, True), (40_000_001, False)):
                with self.subTest(phase=phase, increase=increase):
                    data = report()
                    for key, delta in (("repeat", increase // 2), ("after", increase)):
                        for row in data[f"{phase}_{key}"]:
                            row["private_bytes"] += delta
                    result = evaluate(data)
                    self.assertEqual(result["passed"], passes)
                    self.assertTrue(result["diagnostics" if passes else "failures"])

    def test_temporary_private_spike_is_not_sustained_growth(self):
        data = report()
        for row in data["idle_repeat"]:
            row["private_bytes"] += 100_000_000
        self.assertTrue(evaluate(data)["passed"])

    def test_retained_resources_and_idle_ceiling(self):
        for changes in (dict(ram_bytes=4_000_000_000), dict(database_connections=9), dict(containers=10)):
            data = report()
            data["idle_repeat"][1].update(changes)
            self.assertFalse(evaluate(data)["passed"])

    def test_over_capacity(self):
        for field in ("peak_live_chat", "peak_live_workers"):
            data = report()
            data[field] += 1
            with self.assertRaises(ValueError):
                evaluate(data)
