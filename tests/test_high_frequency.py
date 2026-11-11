import unittest
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent
from src.detection.high_frequency import detect_high_frequency


class TestHighFrequency(unittest.TestCase):

    def make_events(
        self,
        count,
        interval_seconds=1,
        source_ip="192.168.1.25",
        event_type="CONNECTION",
        status="SUCCESS"
    ):
        """Create sample events for frequency detection."""

        start = datetime(2026, 10, 17, 10, 0, 0)
        events = []

        for i in range(count):
            timestamp = (
                start + timedelta(seconds=i * interval_seconds)
            ).isoformat()

            events.append(
                LogEvent(
                    timestamp=timestamp,
                    source_ip=source_ip,
                    destination_ip="10.0.0.5",
                    source_port=50000 + i,
                    destination_port=443,
                    protocol="TCP",
                    event_type=event_type,
                    status=status,
                )
            )

        return events

    def test_normal_activity(self):
        """Nineteen events should not trigger detection."""

        events = self.make_events(19)
        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 0)

    def test_low_severity(self):
        """Twenty events within 60 seconds should trigger LOW."""

        events = self.make_events(20)
        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 20)
        self.assertEqual(findings[0].severity, "LOW")
        self.assertEqual(
            findings[0].rule_name,
            "high_event_frequency"
        )

    def test_medium_severity(self):
        """Fifty events within 60 seconds should trigger MEDIUM."""

        events = self.make_events(50)
        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 50)
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_high_severity(self):
        """One hundred events within 60 seconds should trigger HIGH."""

        events = self.make_events(
            100,
            interval_seconds=0.5
        )

        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 100)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_critical_severity(self):
        """Two hundred events within 60 seconds should trigger CRITICAL."""

        events = self.make_events(
            200,
            interval_seconds=0.25
        )

        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 200)
        self.assertEqual(findings[0].severity, "CRITICAL")

    def test_sixty_second_boundary(self):
        """Events exactly 60 seconds apart should share a window."""

        events = self.make_events(20)
        start = datetime(2026, 10, 17, 10, 0, 0)

        # First 19 events occur during seconds 0 through 18
        # The twentieth occurs exactly at second 60
        events[-1].timestamp = (
            start + timedelta(seconds=60)
        ).isoformat()

        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 20)
        self.assertEqual(findings[0].severity, "LOW")

        # Move the twentieth event one second beyond the window
        events[-1].timestamp = (
            start + timedelta(seconds=61)
        ).isoformat()

        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 0)

    def test_multiple_source_ips(self):
        """Events from different IPs must be counted separately."""

        # First IP generates 50 events in 49 seconds
        events_ip1 = self.make_events(
            50,
            source_ip="192.168.1.25"
        )

        # Second IP generates only 19 events
        events_ip2 = self.make_events(
            19,
            source_ip="192.168.1.50"
        )

        all_events = events_ip1 + events_ip2
        findings = detect_high_frequency(all_events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].source_ip,
            "192.168.1.25"
        )
        self.assertEqual(findings[0].event_count, 50)
        self.assertEqual(findings[0].severity, "MEDIUM")

    def test_multiple_event_types(self):
        """All event types should contribute to frequency detection."""

        connection_events = self.make_events(
            10,
            event_type="CONNECTION"
        )

        authentication_events = self.make_events(
            10,
            event_type="AUTHENTICATION",
            status="FAILURE"
        )

        # Shift authentication events to avoid identical timestamps
        start = datetime(2026, 10, 17, 10, 0, 0)

        for i, event in enumerate(authentication_events):
            event.timestamp = (
                start + timedelta(seconds=10 + i)
            ).isoformat()

        all_events = connection_events + authentication_events
        findings = detect_high_frequency(all_events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 20)
        self.assertEqual(findings[0].severity, "LOW")

    def test_empty_events(self):
        """An empty event list should produce no findings."""

        findings = detect_high_frequency([])

        self.assertEqual(len(findings), 0)

    def test_unsorted_events(self):
        """Detection should work even when input is unsorted."""

        events = self.make_events(20)

        # Reverse chronological order
        events.reverse()

        findings = detect_high_frequency(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 20)
        self.assertEqual(findings[0].severity, "LOW")


if __name__ == "__main__":
    unittest.main()
