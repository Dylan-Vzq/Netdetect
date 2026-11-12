import unittest
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent
from src.detection.failed_connections import detect_failed_connections


class TestFailedConnections(unittest.TestCase):

    def make_events(self, count):
        """Create test network events from one source IP."""
        start = datetime(2026, 10, 17, 10, 0, 0)
        events = []

        for i in range(count):
            events.append(
                LogEvent(
                    timestamp=(start + timedelta(seconds=i * 20)).isoformat(),
                    source_ip="192.168.1.25",
                    destination_ip="10.0.0.5",
                    source_port=50000 + i,
                    destination_port=22,
                    protocol="TCP",
                    event_type="CONNECTION",
                    status="FAILURE",
                )
            )

        return events

    def test_normal_activity(self):
        events = self.make_events(3)
        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 0)

    def test_suspicious_activity(self):
        events = self.make_events(6)
        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 6)
        self.assertEqual(findings[0].severity, "LOW")
        self.assertEqual(findings[0].source_ip, "192.168.1.25")


    def test_failures_outside_time_window(self):
        """Failures spread across time should not trigger detection."""

        events = self.make_events(6)
        start = datetime(2026, 10, 17, 10, 0, 0)

        # Each failure occurs six minutes after the previous one
        for i, event in enumerate(events):
            event.timestamp = (
                start + timedelta(minutes=i * 6)
            ).isoformat()

        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 0)

    def test_medium_severity(self):
        """Ten failures within five minutes should be Medium."""

        events = self.make_events(10)
        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 10)
        self.assertEqual(findings[0].severity, "MEDIUM")


    def test_high_severity(self):
        """Twenty failures within five minutes should be High."""

        events = self.make_events(20)
        start = datetime(2026, 10, 17, 10, 0, 0)

        # Place all 20 failures within 100 seconds.
        for i, event in enumerate(events):
            event.timestamp = (
                start + timedelta(seconds=i * 5)
            ).isoformat()

        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 20)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_critical_severity(self):
        """Forty failures within five minutes should be Critical."""

        events = self.make_events(40)
        start = datetime(2026, 10, 17, 10, 0, 0)

        # Place all 40 failures within 200 seconds
        for i, event in enumerate(events):
            event.timestamp = (
                start + timedelta(seconds=i * 5)
            ).isoformat()

        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 40)
        self.assertEqual(findings[0].severity, "CRITICAL")


    def test_multiple_source_ips(self):
        """Each source IP should be analyzed independently."""

        # First IP generates 10 failed connections
        events_ip1 = self.make_events(10)

        # Second IP generates only 3 failed connections
        events_ip2 = self.make_events(3)

        for event in events_ip2:
            event.source_ip = "192.168.1.50"

        # Combine both groups into one event list
        all_events = events_ip1 + events_ip2

        findings = detect_failed_connections(all_events)

        # Only the first IP should trigger a detection.
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].source_ip, "192.168.1.25")
        self.assertEqual(findings[0].event_count, 10)
        self.assertEqual(findings[0].severity, "MEDIUM")


    def test_five_minute_boundary(self):
        """Test events exactly at and just outside the time window."""

        events = self.make_events(5)
        start = datetime(2026, 10, 17, 10, 0, 0)

        # Five failures spanning exactly 300 seconds
        offsets = [0, 60, 120, 180, 300]

        for event, seconds in zip(events, offsets):
            event.timestamp = (
                start + timedelta(seconds=seconds)
            ).isoformat()

        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 5)
        self.assertEqual(findings[0].severity, "LOW")

        # Move the last failure one second outside the window
        events[-1].timestamp = (
            start + timedelta(seconds=301)
        ).isoformat()

        findings = detect_failed_connections(events)

        self.assertEqual(len(findings), 0)

if __name__ == "__main__":
    unittest.main()
