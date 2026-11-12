from collections import defaultdict, Counter
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent, DetectionResult


WINDOW_MINUTES = 5
MIN_UNIQUE_PORTS = 5


def detect_port_activity(events: list[LogEvent]) -> list[DetectionResult]:
    """Detect sources contacting many distinct destination ports."""

    grouped = defaultdict(list)

    # Step 1: Group connection events by source IP
    for event in events:
        if (
            event.event_type == "CONNECTION"
            and event.destination_port is not None
        ):
            grouped[event.source_ip].append(event)

    findings = []
    window = timedelta(minutes=WINDOW_MINUTES)

    # Step 2: Analyze each source IP independently
    for source_ip, source_events in grouped.items():
        source_events.sort(key=lambda e: e.timestamp)

        times = [
            datetime.fromisoformat(e.timestamp)
            for e in source_events
        ]

        port_counts = Counter()
        left = 0
        best_count = 0
        best_start = 0
        best_end = 0

        # Step 3: Count unique ports in each five-minute window
        for right, event in enumerate(source_events):
            port_counts[event.destination_port] += 1

            # Remove events outside the time window.
            while times[right] - times[left] > window:
                old_port = source_events[left].destination_port
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

                left += 1

            unique_ports = len(port_counts)

            if unique_ports > best_count:
                best_count = unique_ports
                best_start = left
                best_end = right

        # Step 4: Ignore activity below the threshold
        if best_count < MIN_UNIQUE_PORTS:
            continue

        # Step 5: Determine severity.
        if best_count >= 40:
            severity = "CRITICAL"
        elif best_count >= 20:
            severity = "HIGH"
        elif best_count >= 10:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Step 6: Generate a detection result
        findings.append(
            DetectionResult(
                rule_name="unusual_port_activity",
                source_ip=source_ip,
                window_start=source_events[best_start].timestamp,
                window_end=source_events[best_end].timestamp,
                event_count=best_count,
                severity=severity,
                description=(
                    f"{source_ip} contacted {best_count} distinct "
                    f"destination ports within {WINDOW_MINUTES} minutes."
                ),
            )
        )

    return findings
