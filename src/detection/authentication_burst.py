from collections import defaultdict
from datetime import datetime, timedelta

from src.data.netdetect.data import LogEvent, DetectionResult


WINDOW_MINUTES = 2
MIN_FAILURES = 5


def detect_authentication_bursts(
    events: list[LogEvent],
) -> list[DetectionResult]:
    """Detect bursts of failed authentication attempts by source IP."""

    grouped = defaultdict(list)

    # Collect failed authentication events only
    for event in events:
        if (
            event.event_type == "AUTHENTICATION"
            and event.status in ("FAILURE", "DENIED")
        ):
            grouped[event.source_ip].append(event)

    findings = []
    window = timedelta(minutes=WINDOW_MINUTES)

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

        # Find the highest concentration of failed logins
        for right in range(len(times)):
            while times[right] - times[left] > window:
                left += 1

            count = right - left + 1

            if count > best_count:
                best_count = count
                best_start = left
                best_end = right

        if best_count < MIN_FAILURES:
            continue

        if best_count >= 40:
            severity = "CRITICAL"
        elif best_count >= 20:
            severity = "HIGH"
        elif best_count >= 10:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        findings.append(
            DetectionResult(
                rule_name="authentication_failure_burst",
                source_ip=source_ip,
                window_start=source_events[best_start].timestamp,
                window_end=source_events[best_end].timestamp,
                event_count=best_count,
                severity=severity,
                description=(
                    f"{best_count} failed authentication attempts "
                    f"detected from {source_ip} within "
                    f"{WINDOW_MINUTES} minutes."
                ),
            )
        )

    return findings
