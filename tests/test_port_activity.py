import unittest
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent
from src.detection.port_activity import detect_port_activity


class TestPortActivity(unittest.TestCase):

    def make_events(self, ports):
        """Create connection events with specified destination ports."""

        start = datetime(2026, 10, 17, 10, 0, 0)
        events = []

        for i, port in enumerate(ports):
            events.append(
                LogEvent(
                    timestamp=(
                        start + timedelta(seconds=i * 15)
                    ).isoformat(),
                    source_ip="192.168.1.25",
                    destination_ip="10.0.0.5",
                    source_port=50000 + i,
                    destination_port=port,
                    protocol="TCP",
                    event_type="CONNECTION",
                    status="SUCCESS",
                )
            )

        return events

    def test_repeated_same_port(self):
        """Repeated connections to one port should not trigger detection."""

        events = self.make_events([443, 443, 443, 443, 443, 443])
        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 0)

    def test_normal_port_activity(self):
        """Four unique destination ports should not trigger detection."""

        events = self.make_events([22, 80, 443, 8080])
        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 0)

    def test_suspicious_port_activity(self):
        """Six unique destination ports should trigger LOW severity."""

        events = self.make_events([21, 22, 25, 80, 443, 8080])
        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 6)
        self.assertEqual(findings[0].severity, "LOW")
        self.assertEqual(
            findings[0].source_ip,
            "192.168.1.25"
        )
        self.assertEqual(
            findings[0].rule_name,
            "unusual_port_activity"
        )


    def test_five_minute_boundary(self):
        """Test port activity at the five-minute boundary."""

        events = self.make_events([21, 22, 25, 80, 443])
        start = datetime(2026, 10, 17, 10, 0, 0)

        # Five distinct ports contacted within exactly 300 seconds
        offsets = [0, 60, 120, 180, 300]

        for event, seconds in zip(events, offsets):
            event.timestamp = (
                start + timedelta(seconds=seconds)
            ).isoformat()

        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 5)
        self.assertEqual(findings[0].severity, "LOW")

        # Move the last connection one second outside the window
        events[-1].timestamp = (
            start + timedelta(seconds=301)
        ).isoformat()

        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 0)

    def test_medium_severity(self):
        """Ten distinct ports within five minutes should be Medium."""

        # Generate ten different destination ports
        ports = list(range(8000, 8010))
        events = self.make_events(ports)

        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 10)
        self.assertEqual(findings[0].severity, "MEDIUM")


    def test_high_severity(self):
        """Twenty unique ports within five minutes should be HIGH."""

        # Generate 20 distinct destination ports
        ports = list(range(8000, 8020))
        events = self.make_events(ports)

        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 20)
        self.assertEqual(findings[0].severity, "HIGH")

    def test_critical_severity(self):
        """Forty unique ports within five minutes should be CRITICAL."""

        # Generate 40 distinct destination ports
        ports = list(range(8000, 8040))
        events = self.make_events(ports)

        start = datetime(2026, 10, 17, 10, 0, 0)

        # Five-second intervals keep all 40 events within 5 minutes
        for i, event in enumerate(events):
            event.timestamp = (
                start + timedelta(seconds=i * 5)
            ).isoformat()

        findings = detect_port_activity(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].event_count, 40)
        self.assertEqual(findings[0].severity, "CRITICAL")


    def test_multiple_source_ips(self):
        """Port activity must be analyzed separately for each IP."""

        # First IP: contacts 10 different destination ports
        events_ip1 = self.make_events(
            list(range(8000, 8010))
        )

        # Second IP: contacts only 4 different destination ports
        events_ip2 = self.make_events(
            [21, 22, 80, 443]
        )

        for event in events_ip2:
            event.source_ip = "192.168.1.50"

        # Mix events from both source IPs
        all_events = events_ip1 + events_ip2

        findings = detect_port_activity(all_events)

        # Only the first source IP should trigger detection
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].source_ip,
            "192.168.1.25"
        )
        self.assertEqual(findings[0].event_count, 10)
        self.assertEqual(findings[0].severity, "MEDIUM")

if __name__ == "__main__":
    unittest.main()
