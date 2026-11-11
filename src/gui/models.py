from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable

SEVERITIES = ("Info", "Low", "Medium", "High", "Critical")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Event:
    id: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    port: int | None
    protocol: str
    event_type: str
    status: str
    severity: str = "Info"


@dataclass(frozen=True)
class Detection:
    id: str
    timestamp: datetime
    rule: str
    source_ip: str
    severity: str
    event_count: int
    description: str
    event_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class EventFilter:
    search: str = ""
    source_ip: str = ""
    event_type: str = "All"
    severity: str = "All"
    start: str = ""
    end: str = ""


def parse_bound(text: str, end: bool = False) -> datetime | None:
    text = text.strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            value = datetime.strptime(text, fmt)
            # Round-trip enforces the documented zero-padded input format.
            if value.strftime(fmt) != text:
                continue
            if end:
                increment = (timedelta(days=1) if fmt == "%Y-%m-%d" else
                             timedelta(minutes=1) if fmt.endswith("%H:%M") else
                             timedelta(seconds=1))
                value += increment
            return value
        except (ValueError, OverflowError):
            continue
    raise ValueError("Use YYYY-MM-DD or YYYY-MM-DD HH:MM[:SS] for dates.")


def filter_events(events: Iterable[Event], criteria: EventFilter) -> list[Event]:
    start = parse_bound(criteria.start)
    end = parse_bound(criteria.end, end=True)
    if start is not None and end is not None and start >= end:
        raise ValueError("The start date/time must be before the end date/time.")
    query = criteria.search.strip().casefold()
    source = criteria.source_ip.strip().casefold()
    matches = []
    for event in events:
        if source and source not in event.source_ip.casefold():
            continue
        if criteria.event_type != "All" and event.event_type != criteria.event_type:
            continue
        if criteria.severity != "All" and event.severity != criteria.severity:
            continue
        if start is not None and event.timestamp < start:
            continue
        if end is not None and event.timestamp >= end:
            continue
        if query:
            text = " ".join((event.id, event.timestamp.isoformat(sep=" "),
                             event.source_ip, event.destination_ip, str(event.port),
                             event.protocol, event.event_type, event.status,
                             event.severity)).casefold()
            if query not in text:
                continue
        matches.append(event)
    return matches
