from datetime import datetime
import unittest

from src.gui.models import Event, EventFilter, filter_events, parse_bound
from src.gui.sample_data import make_sample_data

class FilterTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            Event("one", datetime(2026, 10, 12, 0), "192.0.2.10", "198.51.100.1", 22,
                  "TCP", "Authentication", "Failed", "High"),
            Event("two", datetime(2026, 10, 12, 23, 59, 59), "192.0.2.11", "198.51.100.2", 53,
                  "UDP", "DNS query", "Allowed", "Info"),
            Event("three", datetime(2026, 10, 13, 0), "192.0.2.10", "198.51.100.3", 443,
                  "TCP", "Connection", "Allowed", "Low"),
        ]

    def ids(self, **kwargs):
        return [e.id for e in filter_events(self.events, EventFilter(**kwargs))]

    def test_combined_filters(self):
        self.assertEqual(self.ids(search="FAILED", source_ip=".10", event_type="Authentication",
                                  severity="High", start="2026-10-12", end="2026-10-12"), ["one"])
        self.assertEqual(self.ids(source_ip=".10", severity="Info"), [])

    def test_whole_day_includes_last_second_but_excludes_next_day(self):
        self.assertEqual(self.ids(start="2026-10-12", end="2026-10-12"), ["one", "two"])

    def test_end_minute_and_second(self):
        self.assertEqual(self.ids(end="2026-10-12 23:59"), ["one", "two"])
        self.assertEqual(self.ids(start="2026-10-12 23:59:59", end="2026-10-12 23:59:59"), ["two"])

    def test_search_other_fields(self):
        self.assertEqual(self.ids(search="198.51.100.3"), ["three"])
        self.assertEqual(self.ids(search="22"), ["one"])
        self.assertEqual(self.ids(search="udp"), ["two"])

    def test_invalid_dates_and_reversed_range(self):
        for text in ("2026-02-30", "2026-1-1", "yesterday", "2026-10-12T08:00Z"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_bound(text)
        with self.assertRaises(ValueError):
            self.ids(start="2026-10-13", end="2026-10-12")

    def test_blank_and_empty(self):
        self.assertEqual(self.ids(search="  ", source_ip="  "), ["one", "two", "three"])
        self.assertEqual(filter_events([], EventFilter()), [])

    def test_sample_references_are_consistent(self):
        events, detections = make_sample_data()
        by_id = {e.id: e for e in events}
        self.assertEqual(len(by_id), len(events))
        for finding in detections:
            self.assertEqual(len(finding.event_ids), finding.event_count)
            self.assertTrue(all(key in by_id for key in finding.event_ids))
            self.assertTrue(all(by_id[key].source_ip == finding.source_ip for key in finding.event_ids))


if __name__ == "__main__":
    unittest.main()
