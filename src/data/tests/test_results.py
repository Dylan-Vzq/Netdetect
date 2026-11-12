import unittest
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from src.data.netdetect.data import Database, DatabaseError, DetectionResult, parse_csv
from src.data.netdetect.data.normalizer import FieldError

SAMPLES = Path(__file__).resolve().parent.parent / "sample_data"


def res(rule="failed_auth_burst", ip="203.0.113.50", start="2026-09-21T12:00:00", end="2026-09-21T12:02:00",
        count=40, severity="HIGH", desc="40 failed logins"):
    return DetectionResult(rule, ip, start, end, count, severity, desc)


class ResultsTestCase(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.addCleanup(self.db.close)
        self.import_id = self.db.save_import(parse_csv(SAMPLES / "sample_logs.csv"))


class SaveAndRetrieveTests(ResultsTestCase):
    def setUp(self):
        super().setUp()
        self.results = [
            res(severity="HIGH"),
            res("port_scan", "198.51.100.23", "2026-09-21T14:00:00", "2026-09-21T14:01:00", 150, "CRITICAL", "150 ports"),
            res("repeated_failed_connections", "192.0.2.77", "2026-09-21T10:00:00", "2026-09-21T10:03:00", 45, "MEDIUM"),
            res("high_frequency", "203.0.113.9", "2026-09-21T15:00:00", "2026-09-21T15:01:00", 600, "low"),
        ]
        self.aid = self.db.save_analysis(self.import_id, self.results, notes="first run")

    def test_round_trip(self):
        stored = {r.rule_name: r for r in self.db.get_detection_results(self.aid)}
        scan = stored["port_scan"]
        self.assertEqual((scan.source_ip, scan.window_start, scan.window_end, scan.event_count, scan.severity, scan.description),
                         ("198.51.100.23", "2026-09-21T14:00:00", "2026-09-21T14:01:00", 150, "CRITICAL", "150 ports"))
        self.assertEqual(scan.analysis_id, self.aid)
        self.assertEqual(stored["high_frequency"].severity, "LOW")      # normalized from 'low'

    def test_default_order_is_most_severe_first(self):
        order = [r.severity for r in self.db.get_detection_results(self.aid)]
        self.assertEqual(order, ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
        asc = [r.severity for r in self.db.get_detection_results(self.aid, descending=False)]
        self.assertEqual(asc, ["LOW", "MEDIUM", "HIGH", "CRITICAL"])

    def test_other_sort_orders_paging_and_whitelist(self):
        by_time = [r.window_start for r in self.db.get_detection_results(self.aid, order_by="window_start", descending=False)]
        self.assertEqual(by_time, sorted(by_time))
        self.assertEqual(len(self.db.get_detection_results(self.aid, limit=2, offset=1)), 2)
        self.assertEqual(len(self.db.get_detection_results(self.aid, offset=3)), 1)
        with self.assertRaises(ValueError):
            self.db.get_detection_results(self.aid, order_by="1; DROP TABLE detection_results")

    def test_filters(self):
        g = lambda **kw: self.db.get_detection_results(self.aid, **kw)
        self.assertEqual({r.rule_name for r in g(severity="high")}, {"failed_auth_burst"})
        self.assertEqual(len(g(severity=["HIGH", "CRITICAL"])), 2)
        self.assertEqual(len(g(rule_name="port_scan")), 1)
        self.assertEqual(len(g(source_ip="203.0.113.")), 2)           # prefix
        self.assertEqual(len(g(source_ip="203.0.113.9")), 1)          # exact
        self.assertEqual(len(g(severity="HIGH", source_ip="198.")), 0)  # ANDed
        self.assertEqual(self.db.count_detection_results(self.aid, severity=["LOW", "MEDIUM"]), 2)
        with self.assertRaises(FieldError):
            g(severity="severe")

    def test_dashboard_counts(self):
        self.assertEqual(self.db.get_severity_counts(self.aid), {"LOW": 1, "MEDIUM": 1, "HIGH": 1, "CRITICAL": 1})
        rules = self.db.get_rule_counts(self.aid)
        self.assertEqual(sum(rules.values()), 4)

    def test_events_behind_a_result(self):
        scan = next(r for r in self.db.get_detection_results(self.aid) if r.rule_name == "port_scan")
        # the sample's port scan really is 150 events from that source
        events = self.db.get_events_for_result(scan, self.import_id)
        self.assertEqual(len(events), 150)
        self.assertTrue(all(e.source_ip == "198.51.100.23" for e in events))


class HistoryTests(ResultsTestCase):
    def test_history_lists_newest_first_with_counts(self):
        first = self.db.save_analysis(self.import_id, [res()], "run 1")
        second = self.db.save_analysis(self.import_id, [res(), res(severity="LOW")], "run 2")
        history = self.db.list_analyses()
        self.assertEqual([a.id for a in history], [second, first])
        self.assertEqual([a.result_count for a in history], [2, 1])
        self.assertEqual(history[0].import_file_name, "sample_logs.csv")
        self.assertEqual(history[0].notes, "run 2")
        self.assertEqual(self.db.get_latest_analysis(self.import_id).id, second)
        self.assertEqual(self.db.get_analysis(first).result_count, 1)
        self.assertIsNone(self.db.get_analysis(999))

    def test_history_can_be_filtered_by_import(self):
        other = self.db.save_import(parse_csv(SAMPLES / "sample_malformed_rows.csv"))
        a1 = self.db.save_analysis(self.import_id, [res()])
        a2 = self.db.save_analysis(other, [])
        self.assertEqual([a.id for a in self.db.list_analyses(self.import_id)], [a1])
        self.assertEqual([a.id for a in self.db.list_analyses(other)], [a2])
        self.assertIsNone(self.db.get_latest_analysis(999))

    def test_analysis_with_no_findings_is_recorded(self):
        aid = self.db.save_analysis(self.import_id, [])
        self.assertEqual(self.db.get_analysis(aid).result_count, 0)
        self.assertEqual(self.db.get_detection_results(aid), [])
        self.assertEqual(sum(self.db.get_severity_counts(aid).values()), 0)

    def test_delete_analysis_and_cascade_from_import(self):
        a1 = self.db.save_analysis(self.import_id, [res()])
        self.assertTrue(self.db.delete_analysis(a1))
        self.assertEqual(self.db.get_detection_results(a1), [])
        self.assertFalse(self.db.delete_analysis(a1))

        a2 = self.db.save_analysis(self.import_id, [res()])
        self.db.delete_import(self.import_id)       # removes analyses and results too
        self.assertIsNone(self.db.get_analysis(a2))
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM detection_results").fetchone()[0], 0)


class ValidationTests(ResultsTestCase):
    def assert_rejected(self, bad, field):
        before = len(self.db.list_analyses())
        with self.assertRaises(FieldError) as ctx:
            self.db.save_analysis(self.import_id, [res(), bad])
        self.assertEqual(ctx.exception.field, field)
        self.assertIn("#2", str(ctx.exception))                      # tells which result is wrong
        self.assertEqual(len(self.db.list_analyses()), before)        # all-or-nothing

    def test_invalid_results_are_rejected_and_nothing_is_saved(self):
        self.assert_rejected(res(severity="SEVERE"), "severity")
        self.assert_rejected(res(ip="999.1.1.1"), "source_ip")
        self.assert_rejected(res(rule="  "), "rule_name")
        self.assert_rejected(res(count=0), "event_count")
        self.assert_rejected(res(count="5"), "event_count")
        self.assert_rejected(res(start="2026-09-21T13:00:00", end="2026-09-21T12:00:00"), "window_start")
        self.assert_rejected(res(start="soon"), "timestamp")

    def test_datetimes_and_other_formats_are_normalized(self):
        aid = self.db.save_analysis(self.import_id, [
            res(start=datetime(2026, 9, 21, 12, 0, 0), end="09/21/2026 12:05:00", ip="2001:0db8::0001")])
        stored = self.db.get_detection_results(aid)[0]
        self.assertEqual((stored.window_start, stored.window_end, stored.source_ip),
                         ("2026-09-21T12:00:00", "2026-09-21T12:05:00", "2001:db8::1"))

    def test_unknown_import(self):
        with self.assertRaises(DatabaseError):
            self.db.save_analysis(999, [res()])


class StatsTests(ResultsTestCase):
    def test_event_stats_match_the_sample(self):
        stats = self.db.get_event_stats(self.import_id)
        self.assertEqual(stats["total_events"], 2335)
        self.assertEqual(sum(stats["by_event_type"].values()), 2335)
        self.assertEqual(sum(stats["by_status"].values()), 2335)
        self.assertEqual(stats["top_sources"][0], ("203.0.113.9", 600 + 0))   # the high-frequency source is #1
        self.assertEqual(len(stats["top_sources"]), 5)
        self.assertEqual(stats["time_range"], self.db.get_time_range(self.import_id))
        expected_failed = sum(v for k, v in stats["by_status"].items() if k != "SUCCESS")
        self.assertEqual(stats["failed_events"], expected_failed)


if __name__ == "__main__":
    unittest.main()
