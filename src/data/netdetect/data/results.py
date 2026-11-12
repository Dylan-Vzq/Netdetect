"""Detection results and analysis history - the data shapes.

a detection rule produces DetectionResult objects. The database stores
them under an AnalysisRecord, i.e. one run of the rules over one import.
"""

from dataclasses import dataclass
from typing import Optional

from . import config
from .normalizer import FieldError, normalize_ip, to_stored_timestamp


@dataclass
class DetectionResult:
    # one flagged pattern. Matches NFR-04: type, source, time range, severity.

    rule_name: str          # e.g. 'repeated_failed_connections'
    source_ip: str          # the affected source
    window_start: str       # first event of the pattern ('YYYY-MM-DDTHH:MM:SS', UTC)
    window_end: str         # last event of the pattern
    event_count: int        # how many events make up the pattern
    severity: str           # one of config.SEVERITY_LEVELS
    description: Optional[str] = None   # human-readable explanation
    id: Optional[int] = None            # set once stored
    analysis_id: Optional[int] = None   # set once stored


@dataclass
class AnalysisRecord:
    # one run of the detection rules over one import (the 'analysis history').

    id: int
    import_id: int
    run_at: str
    notes: Optional[str]
    result_count: int
    import_file_name: str


def normalize_severity(value):
    text = ("" if value is None else str(value)).strip().upper()
    if text not in config.SEVERITY_LEVELS:
        raise FieldError(
            "severity", f"'{value}' is not a valid severity (use one of: {', '.join(config.SEVERITY_LEVELS)})"
        )
    return text


def validate_result(result):
    # return a cleaned copy of a DetectionResult or raise FieldError.
    rule = (result.rule_name or "").strip()
    if not rule:
        raise FieldError("rule_name", "rule_name is missing or empty")

    start = to_stored_timestamp(result.window_start)
    end = to_stored_timestamp(result.window_end)
    if start > end:
        raise FieldError("window_start", f"window_start ({start}) is after window_end ({end})")

    if isinstance(result.event_count, bool) or not isinstance(result.event_count, int) or result.event_count < 1:
        raise FieldError("event_count", f"event_count must be a whole number of at least 1, got {result.event_count!r}")

    description = (result.description or "").strip() or None
    return DetectionResult(
        rule_name=rule,
        source_ip=normalize_ip(result.source_ip, "source_ip"),
        window_start=start,
        window_end=end,
        event_count=result.event_count,
        severity=normalize_severity(result.severity),
        description=description[: config.MAX_TEXT_LENGTH] if description else None,
    )
