"""Fast checks for the live update benchmark, without Docker or external traffic."""
import json
import unittest

from update_probe import dns_report, failure, validate
from updates import config


class UpdateTests(unittest.TestCase):
    def test_matched_resolver_settings(self):
        native, agh = (json.loads(config(ref)) for ref in (False, True))
        for key in ("filtering", "filters", "whitelist_filters", "user_rules"):
            self.assertEqual(native[key], agh[key])
        self.assertFalse(native["dns"]["cache_enabled"])
        for field, value in native["dns"].items():
            self.assertEqual(agh["dns"][field], value)
        self.assertEqual(native["history"], {"queries": 0, "statistics": False})
        self.assertFalse(agh["querylog"]["enabled"] or agh["statistics"]["enabled"])

    def test_change_needs_both_probes_and_cannot_revert(self):
        # The new list blocks B and allows A. The second probe changes later.
        data = [(0.0, 0, 0.1, True), (0.5, 0, 0.6, True),
                (1.0, 0, 1.1, False), (1.5, 0, 1.6, True),
                (2.0, 0, 2.1, False), (2.5, 0, 2.6, True)]
        rows, switched, stable = validate(data, "AB", 0, 3, "A", "B")
        self.assertTrue(stable)
        self.assertEqual(switched, 1.1)
        self.assertTrue(all(row[3] for row in rows))
        rows, switched, stable = validate(data[:2], "AB", 0, 3, "A", "B")
        self.assertFalse(stable)
        self.assertIsNone(switched)
        data[3] = (1.5, 0, 1.6, False)
        rows, _, stable = validate(data, "AB", 0, 3, "A", "B")
        self.assertTrue(stable)
        self.assertFalse(rows[3][3])

    def test_rejection_checks_continuity_even_when_final_answers_are_correct(self):
        data = [(0.0, 0, 0.1, False), (0.5, 0, 0.6, False),
                (1.0, 0, 1.1, False), (1.5, 0, 1.6, True)]
        rows, switch, stable = validate(data, "AB", 0, 2, "B", "B")
        self.assertTrue(stable)
        self.assertIsNone(switch)
        self.assertEqual(dns_report(rows, 0, 2)["unexpected"], 1)

    def test_interrupted_transfer_must_fail_and_keep_the_previous_rules(self):
        row = dict(phase="rejected", status=500, updated=None, downloads=[50], skipped=0,
                   events={"oom": 0}, swap_peak=0, dns={"timeouts": 0, "unexpected": 0})
        self.assertIsNone(failure(row, "adwardo", 50, True))
        self.assertIsNotNone(failure(row, "adwardo", 100, True))
        self.assertIsNotNone(failure(row, "adwardo", 50, False))
        row.update(status=200, updated=0)
        self.assertIsNotNone(failure(row, "adwardo", 50, True))
        self.assertIsNone(failure(row, "agh", 50, True))
        row.update(updated=1)
        self.assertIsNotNone(failure(row, "agh", 50, True))

    def test_rates_timeouts_and_response_gaps(self):
        # One timeout and one wrong answer between two successful replies.
        data = [(0, 0, 0.01, True), (0.25, 0, None, False),
                (0.5, 0, 0.51, False), (0.75, 0, 0.78, True), (1, 0, 1.01, True)]
        report = dns_report(data, 0, 1)
        self.assertEqual(report["sent"], 4)
        self.assertEqual(report["qps"], 2)
        self.assertEqual(report["latency_us"], [10000, 30000, 30000])
        self.assertEqual(report["timeouts"], 1)
        self.assertEqual(report["unexpected"], 1)
        self.assertEqual(report["max_gap_ms"], 770)
        self.assertEqual(report["send_gap_ms"], 250)
        empty = dns_report(data, 0.25, 0.75)
        self.assertEqual(empty["latency_us"], [None] * 3)
        self.assertEqual(empty["max_gap_ms"], 500)


if __name__ == "__main__":
    unittest.main()
