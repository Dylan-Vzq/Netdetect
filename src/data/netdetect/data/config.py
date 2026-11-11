"""Single place that defines the supported NetDetect CSV log format.

Everything the importer accepts is defined here, so the format can be changed
(or explained in the documentation) without touching the parsing code.
"""

# columns that must exist in the CSV header (FR-02).
REQUIRED_COLUMNS = (
    "timestamp",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "event_type",
    "status",
)

# columns that are used when present but not required.
OPTIONAL_COLUMNS = ("username", "details")

# alternative header spellings that are mapped to the canonical column names.
# header matching is case-insensitive and treats spaces/hyphens as underscores.
COLUMN_ALIASES = {
    "time": "timestamp",
    "datetime": "timestamp",
    "date_time": "timestamp",
    "src_ip": "source_ip",
    "dst_ip": "destination_ip",
    "dest_ip": "destination_ip",
    "src_port": "source_port",
    "dst_port": "destination_port",
    "dest_port": "destination_port",
    "proto": "protocol",
    "event": "event_type",
    "type": "event_type",
    "user": "username",
    "message": "details",
}

# canonical event types and the spellings that map onto them.
EVENT_TYPES = ("CONNECTION", "AUTHENTICATION", "DNS", "DATA_TRANSFER", "OTHER")
EVENT_TYPE_ALIASES = {
    "CONN": "CONNECTION",
    "CONNECT": "CONNECTION",
    "AUTH": "AUTHENTICATION",
    "LOGIN": "AUTHENTICATION",
    "TRANSFER": "DATA_TRANSFER",
    "DATA": "DATA_TRANSFER",
    "DATATRANSFER": "DATA_TRANSFER",
}

# canonical statuses and the spellings that map onto them.
STATUSES = ("SUCCESS", "FAILURE", "DENIED", "TIMEOUT")
STATUS_ALIASES = {
    "OK": "SUCCESS",
    "SUCCEEDED": "SUCCESS",
    "SUCCESSFUL": "SUCCESS",
    "ALLOWED": "SUCCESS",
    "ACCEPTED": "SUCCESS",
    "FAIL": "FAILURE",
    "FAILED": "FAILURE",
    "ERROR": "FAILURE",
    "REJECTED": "DENIED",
    "REFUSED": "DENIED",
    "BLOCKED": "DENIED",
    "DROPPED": "DENIED",
    "TIMED_OUT": "TIMEOUT",
    "TIMEDOUT": "TIMEOUT",
}

# severity levels, lowest to highest. Dylan owns the thresholds; if the level
# names change, change them here and everything (validation, sorting) follows.
SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

# statuses that the detection rules should treat as a "failed" event.
FAILED_STATUSES = frozenset({"FAILURE", "DENIED", "TIMEOUT"})

# protocols that legitimately have no port numbers.
PORTLESS_PROTOCOLS = frozenset({"ICMP"})

# safety limits.
MAX_FILE_SIZE_BYTES = 200 * 1024 * 1024  # 200 MB
MAX_TEXT_LENGTH = 1000                    # username / details are truncated here
MAX_ERRORS_KEPT = 1000                    # row errors kept in memory per import

# timestamps are stored as UTC text in this format so that sorting and
# range filtering in SQLite work correctly.
STORED_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S"
