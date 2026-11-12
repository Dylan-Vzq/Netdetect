from collections import defaultdict
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent, DetectionResult


# Initial thresholds
WINDOW_MINUTES = 5
MIN_FAILURES = 5


def detect_failed_connections(events: list[LogEvent]) -> list[DetectionResult]:
    """Find repeated connection failures from the same source IP."""

    # Step 1: Group failed connection events by source IP
    grouped = defaultdict(list)

    for event in events:
        if event.event_type == "CONNECTION" and event.is_failed:
            grouped[event.source_ip].append(event)

    findings = []
    window = timedelta(minutes=WINDOW_MINUTES)

    # Step 2: Analyze each source independently
    for source_ip, source_events in grouped.items():
        source_events.sort(key=lambda e: e.timestamp)

        times = [
            datetime.fromisoformat(e.timestamp)
            for e in source_events
        ]

        left = 0
        best_count = 0
        best_start = 0
        best_end = 0

        # Step 3: Search for the busiest five-minute window
        for right in range(len(times)):
            while times[right] - times[left] > window:
                left += 1

            count = right - left + 1

            if count > best_count:
                best_count = count
                best_start = left
                best_end = right

        # Step 4: Ignore sources below the detection threshold
        if best_count < MIN_FAILURES:
            continue

        # Step 5: Assign severity based on failure count
        if best_count >= 40:
            severity = "CRITICAL"
        elif best_count >= 20:
            severity = "HIGH"
        elif best_count >= 10:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Step 6: Return a finding compatible with Isaí database
        findings.append(
            DetectionResult(
                rule_name="repeated_failed_connections",
                source_ip=source_ip,
                window_start=source_events[best_start].timestamp,
                window_end=source_events[best_end].timestamp,
                event_count=best_count,
                severity=severity,
                description=(
                    f"{best_count} failed connections detected "
                    f"from {source_ip} within {WINDOW_MINUTES} minutes."
                ),
            )
        )

    return findings
