"""CSV parsing into a consistent internal structure.

parse_csv() reads a supported log file and returns a ParseResult holding the
normalized LogEvent objects plus a report of every row that was rejected and
why. Bad rows are never silently accepted.
"""

import csv
from dataclasses import dataclass, field
from typing import List, Optional

from . import config, normalizer, validation
from .normalizer import FieldError
from .validation import CsvImportError


@dataclass
class LogEvent:
    # One normalized log event - the structure shared by every module.

    timestamp: str                     # UTC, 'YYYY-MM-DDTHH:MM:SS'
    source_ip: str
    destination_ip: str
    source_port: Optional[int]
    destination_port: Optional[int]
    protocol: str                      # e.g. 'TCP'
    event_type: str                    # one of config.EVENT_TYPES
    status: str                        # one of config.STATUSES
    username: Optional[str] = None
    details: Optional[str] = None
    line_number: Optional[int] = None  # line in the source file
    id: Optional[int] = None           # set once stored in the database
    import_id: Optional[int] = None    # set once stored in the database

    @property
    def is_failed(self):
        return self.status in config.FAILED_STATUSES


@dataclass
class RowError:
    line_number: int
    field: str
    message: str

    def __str__(self):
        return f"Line {self.line_number}: {self.message}"


@dataclass
class ParseResult:
    file_info: validation.FileInfo
    events: List[LogEvent] = field(default_factory=list)
    errors: List[RowError] = field(default_factory=list)  # capped at MAX_ERRORS_KEPT
    total_rows: int = 0          # non-blank data rows read
    rejected_rows: int = 0
    blank_rows: int = 0
    ignored_columns: List[str] = field(default_factory=list)
    errors_truncated: bool = False  # True when more errors occurred than were kept

    @property
    def valid_rows(self):
        return len(self.events)

    def summary(self):
        text = f"{self.valid_rows} of {self.total_rows} rows imported"
        if self.rejected_rows:
            text += f", {self.rejected_rows} rejected"
        if self.ignored_columns:
            text += f" (ignored columns: {', '.join(self.ignored_columns)})"
        return text


def parse_row(row, line_number=None):
    """Normalize one row (a dict keyed by canonical column names).

    Returns (LogEvent or None, [FieldError, ...]). All problems in the row are
    collected, not just the first.
    """
    errors = []
    values = {}

    def run(name, func, *args, **kwargs):
        try:
            values[name] = func(row.get(name), *args, **kwargs)
        except FieldError as exc:
            errors.append(exc)

    run("timestamp", normalizer.normalize_timestamp)
    run("source_ip", normalizer.normalize_ip, "source_ip")
    run("destination_ip", normalizer.normalize_ip, "destination_ip")
    run("protocol", normalizer.normalize_protocol)
    run("event_type", normalizer.normalize_event_type)
    run("status", normalizer.normalize_status)

    # Ports may only be blank for protocols that have no ports (e.g. ICMP).
    portless = values.get("protocol") in config.PORTLESS_PROTOCOLS
    run("source_port", normalizer.normalize_port, "source_port", allow_blank=portless)
    run("destination_port", normalizer.normalize_port, "destination_port", allow_blank=portless)

    if errors:
        return None, errors

    event = LogEvent(
        timestamp=values["timestamp"],
        source_ip=values["source_ip"],
        destination_ip=values["destination_ip"],
        source_port=values["source_port"],
        destination_port=values["destination_port"],
        protocol=values["protocol"],
        event_type=values["event_type"],
        status=values["status"],
        username=normalizer.normalize_text(row.get("username")),
        details=normalizer.normalize_text(row.get("details")),
        line_number=line_number,
    )
    return event, []


def parse_csv(path, max_errors=config.MAX_ERRORS_KEPT):
    """Read, validate and normalize a NetDetect CSV log file.

    Raises CsvImportError if the file as a whole cannot be used. Otherwise
    returns a ParseResult; individual bad rows are reported in .errors.
    The file is opened read-only and never modified.
    """
    info = validation.check_file(path)
    result = ParseResult(file_info=info)

    try:
        # utf-8-sig transparently removes the BOM that Excel adds.
        with open(info.path, "r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            mapping = validation.resolve_columns(reader.fieldnames)
            result.ignored_columns = validation.ignored_columns(mapping)

            for raw_row in reader:
                line = reader.line_num
                cells = {mapping[k]: v for k, v in raw_row.items() if k in mapping}

                if all(v is None or not str(v).strip() for v in raw_row.values()):
                    result.blank_rows += 1
                    continue
                result.total_rows += 1

                event, errors = parse_row(cells, line)
                if None in raw_row:  # more cells than header columns
                    errors.append(FieldError("row", "row has more cells than the header has columns"))
                    event = None

                if errors:
                    result.rejected_rows += 1
                    for err in errors:
                        if len(result.errors) < max_errors:
                            result.errors.append(RowError(line, err.field, err.message))
                        else:
                            result.errors_truncated = True
                else:
                    result.events.append(event)
    except UnicodeDecodeError:
        raise CsvImportError("The file is not valid UTF-8 text. Save it as CSV (UTF-8) and try again.") from None
    except csv.Error as exc:
        raise CsvImportError(f"The file is not valid CSV: {exc}") from exc
    except OSError as exc:
        raise CsvImportError(f"The file could not be read: {exc.strerror or exc}") from exc

    return result
