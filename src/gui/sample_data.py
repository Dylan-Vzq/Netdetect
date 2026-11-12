"""Test values to make sure the gui works, not real detections or rules."""
from datetime import datetime, timedelta
from .models import Detection, Event


def make_sample_data() -> tuple[list[Event], list[Detection]]:
    base = datetime(2026, 10, 12, 8)
    types = ("Connection", "Authentication", "DNS query", "Firewall")
    events = []
    for index in range(691):
        kind = types[index % 4]
        failed = index % 7 == 0
        events.append(Event(
            id=f"EVT-{index + 1:04d}",
            timestamp=base + timedelta(minutes=index * 13),
            source_ip=f"192.0.2.{10 + index % 12}",
            destination_ip=f"198.51.100.{20 + index % 5}",
            port=(443, 22, 53, 3389)[index % 4],
            protocol="UDP" if kind == "DNS query" else "TCP",
            event_type=kind,
            status="Failed" if failed else "Allowed",
            severity="Medium" if failed else "Info",
        ))

    # Four manually prepared example groups, one for each planned rule.
    # Severity and findings are fixed fixtures, never calculated by the GUI.
    groups = (
        ("Repeated failed connections", "High", "Connection", "192.0.2.10", 18),
        ("Authentication failure burst", "Critical", "Authentication", "192.0.2.11", 24),
        ("Unusual port activity", "Medium", "Connection", "192.0.2.12", 12),
        ("High-frequency activity", "Low", "DNS query", "192.0.2.13", 32),
    )
    detections = []
    for group_index, (rule, severity, kind, source, count) in enumerate(groups):
        related = []
        moment = base + timedelta(hours=group_index * 3 + 1)
        for offset in range(count):
            event_id = f"EVT-{len(events) + 1:04d}"
            related.append(event_id)
            events.append(Event(
                id=event_id, timestamp=moment + timedelta(seconds=offset * 2),
                source_ip=source, destination_ip="198.51.100.99",
                port=8000 + offset if group_index == 2 else (443, 22, 443, 53)[group_index],
                protocol="UDP" if kind == "DNS query" else "TCP",
                event_type=kind,
                status="Failed" if group_index < 2 else "Allowed",
                severity=severity,
            ))
        detections.append(Detection(
            id=f"DET-{group_index + 1:03d}",
            timestamp=moment + timedelta(seconds=(count - 1) * 2),
            rule=rule, source_ip=source, severity=severity, event_count=count,
            description=(f"Prepared sample: {count} {kind.lower()} events from {source}. "
                         "This finding is fictional and exists to demonstrate the results screen. "
                         "No detection rule was executed."),
            event_ids=tuple(related),
        ))
    return events, detections
