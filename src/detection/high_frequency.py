from collections import defaultdict
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent, DetectionResult


WINDOW_SECONDS = 60

LOW_THRESHOLD = 20
MEDIUM_THRESHOLD = 50
HIGH_THRESHOLD = 100
CRITICAL_THRESHOLD = 200


def detect_high_frequency(events: list[LogEvent]) -> list[DetectionResult]:
    """
    Detect unusually high event frequency per source IP.

    Analyzes all event types within a 60-second sliding window.
    Returns one finding per source IP when the threshold is met.
    """

    grouped = defaultdict(list)

    # Group events by source IP.
    for event in events:
        if event.source_ip:
            grouped[event.source_ip].append(event)

    findings = []
    window = timedelta(seconds=WINDOW_SECONDS)

    # Analyze each source IP separately
    for source_ip, source_events in grouped.items():

        # Sort events chronologically
        source_events.sort(key=lambda e: e.timestamp)

        times = [
            datetime.fromisoformat(event.timestamp)
            for event in source_events
        ]

        left = 0
        best_count = 0
        best_start = 0
        best_end = 0

        # Find the busiest 60-second window
        for right in range(len(source_events)):

            while times[right] - times[left] > window:
                left += 1

            event_count = right - left + 1

            if event_count > best_count:
                best_count = event_count
                best_start = left
                best_end = right

        # Ignore activity below the minimum threshold
        if best_count < LOW_THRESHOLD:
            continue

        # Assign severity
        if best_count >= CRITICAL_THRESHOLD:
            severity = "CRITICAL"
        elif best_count >= HIGH_THRESHOLD:
            severity = "HIGH"
        elif best_count >= MEDIUM_THRESHOLD:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        # Create the detection finding
        findings.append(
            DetectionResult(
                rule_name="high_event_frequency",
                source_ip=source_ip,
                window_start=source_events[best_start].timestamp,
                window_end=source_events[best_end].timestamp,
                event_count=best_count,
                severity=severity,
                description=(
                    f"{source_ip} generated {best_count} events "
                    f"within {WINDOW_SECONDS} seconds."
                ),
            )
        )

    return findings
