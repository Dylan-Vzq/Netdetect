import unittest
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent
from src.detection.authentication_burst import detect_authentication_bursts


class TestAuthenticationBursts(unittest.TestCase):

    def make_events(self, count, status="FAILURE"):
        """Create sample authentication events for testing."""

        start = datetime(2026, 10, 17, 10, 0, 0)
        events = []

        for i in range(count):
            events.append(
                LogEvent(
                    timestamp=(
                        start + timedelta(seconds=i * 15)
                    ).isoformat(),
                    source_ip="192.168.1.25",
                    destination_ip="10.0.0.5",
                    source_port=50000 + i,
                    destination_port=22,
                    protocol="TCP",
                    event_type="AUTHENTICATION",
                    status=status,
                )
            )

        return events

    def test_normal_authentication_activity(self):
        """Three failed logins should not trigger a detection."""

        events = self.make_events(3)
        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 0)

    def test_successful_logins(self):
        """Successful authentication events should not be flagged."""

        events = self.make_events(6, status="SUCCESS")
        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 0)

    def test_suspicious_authentication_burst(self):
        """Six failed logins within two minutes should be LOW."""

        events = self.make_events(6)
        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 6)
        self.assertEqual(findings[0].severity, "LOW")
        self.assertEqual(
            findings[0].source_ip, "192.168.1.25"
        )
        self.assertEqual(
            findings[0].rule_name,
            "authentication_failure_burst"
        )


    def test_two_minute_boundary(self):
        """Verify that the two-minute window is inclusive."""

        events = self.make_events(5)
        start = datetime(2026, 10, 17, 10, 0, 0)

        offsets = [0, 30, 60, 90, 120]

        for event, seconds in zip(events, offsets):
            event.timestamp = (
                start + timedelta(seconds=seconds)
            ).isoformat()

        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "LOW")

        # Move the last event outside the two-minute window
        events[-1].timestamp = (
            start + timedelta(seconds=121)
        ).isoformat()

        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 0)

    def test_medium_severity(self):
        """Ten failed logins within two minutes should be Medium."""

        events = self.make_events(10)
        start = datetime(2026, 10, 17, 10, 0, 0)

        for i, event in enumerate(events):
            event.timestamp = (
                start + timedelta(seconds=i * 10)
            ).isoformat()

        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 10)
        self.assertEqual(findings[0].severity, "MEDIUM")


    def test_high_severity(self):
        """Twenty failed logins within two minutes should be High."""

        events = self.make_events(20)
        start = datetime(2026, 10, 17, 10, 0, 0)

        # Place all failures within 120 seconds
        for i, event in enumerate(events):
            event.timestamp = (
                start + timedelta(seconds=i * 5)
            ).isoformat()

        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 20)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_critical_severity(self):
        """Forty failed logins within two minutes should be Critical."""

        events = self.make_events(40)
        start = datetime(2026, 10, 17, 10, 0, 0)

        # Place all failures within 120 seconds.
        for i, event in enumerate(events):
            event.timestamp = (
                start + timedelta(seconds=i * 2)
            ).isoformat()

        findings = detect_authentication_bursts(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 40)
        self.assertEqual(findings[0].severity, "CRITICAL")


    def test_multiple_source_ips(self):
        """Authentication failures must be counted separately per IP."""

        start = datetime(2026, 10, 17, 10, 0, 0)

        # First IP: 10 failed logins within 90 seconds.
        events_ip1 = self.make_events(10)

        for i, event in enumerate(events_ip1):
            event.timestamp = (
                start + timedelta(seconds=i * 10)
            ).isoformat()

        # Second IP: only 3 failed logins.
        events_ip2 = self.make_events(3)

        for event in events_ip2:
            event.source_ip = "192.168.1.50"

        # Combine events from both IP addresses.
        all_events = events_ip1 + events_ip2

        findings = detect_authentication_bursts(all_events)

        # Only the first IP should be flagged.
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].source_ip,
            "192.168.1.25"
        )
        self.assertEqual(findings[0].event_count, 10)
        self.assertEqual(findings[0].severity, "MEDIUM")

if __name__ == "__main__":
    unittest.main()
