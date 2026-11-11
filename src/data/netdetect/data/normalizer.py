"""Field-level normalization.

Each function takes the raw text of one CSV cell and returns the value in the
single internal representation used everywhere else in NetDetect, or raises
FieldError with a message that is safe to show to the user.
"""

import ipaddress
import re
from datetime import datetime, timezone

from . import config


class FieldError(ValueError):
    """A single cell could not be validated or normalized."""

    def __init__(self, field, message):
        super().__init__(message)
        self.field = field
        self.message = message


def _clean(value):
    return "" if value is None else str(value).strip()


# tried in order when the value is not ISO 8601. Day/month order is month-first
# for slash dates (MM/DD/YYYY); this is documented in the log format guide.
_TIMESTAMP_FORMATS = (
    "%Y/%m/%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M",
    "%m/%d/%Y %I:%M:%S %p",
    "%d-%b-%Y %H:%M:%S",
)


def normalize_timestamp(value):
    """Return the timestamp as UTC text 'YYYY-MM-DDTHH:MM:SS'.

    Values without a timezone are assumed to already be UTC. Fractions of a
    second are dropped so every stored timestamp has the same shape.
    """
    text = _clean(value)
    if not text:
        raise FieldError("timestamp", "timestamp is missing or empty")

    parsed = None
    iso_text = text[:-1] + "+00:00" if text[-1] in "Zz" else text
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError:
        for fmt in _TIMESTAMP_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue

    if parsed is None:
        raise FieldError(
            "timestamp",
            f"'{text}' is not a recognised date/time (expected e.g. 2026-09-21T14:30:05)",
        )
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed.strftime(config.STORED_TIMESTAMP_FORMAT)


def normalize_ip(value, field):
    # return a valid IPv4/IPv6 address in its canonical text form.
    text = _clean(value)
    if not text:
        raise FieldError(field, f"{field} is missing or empty")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise FieldError(field, f"'{text}' is not a valid IP address") from None


def normalize_port(value, field, allow_blank=False):
    # return the port as an int in 0-65535 (or None when blank is allowed).
    text = _clean(value)
    if not text:
        if allow_blank:
            return None
        raise FieldError(field, f"{field} is missing or empty")
    if not (text.isascii() and text.isdigit()):
        raise FieldError(field, f"'{text}' is not a valid port number")
    port = int(text)
    if port > 65535:
        raise FieldError(field, f"port {port} is out of range (0-65535)")
    return port


_PROTOCOL_RE = re.compile(r"^[A-Z0-9_\-]{1,20}$")


def normalize_protocol(value):
    text = _clean(value).upper()
    if not text:
        raise FieldError("protocol", "protocol is missing or empty")
    if not _PROTOCOL_RE.match(text):
        raise FieldError("protocol", f"'{text}' is not a valid protocol name")
    return text


def _normalize_choice(value, field, allowed, aliases):
    text = _clean(value).upper().replace(" ", "_").replace("-", "_")
    if not text:
        raise FieldError(field, f"{field} is missing or empty")
    text = aliases.get(text, text)
    if text not in allowed:
        raise FieldError(
            field, f"'{_clean(value)}' is not a supported {field} (use one of: {', '.join(allowed)})"
        )
    return text


def normalize_event_type(value):
    return _normalize_choice(value, "event_type", config.EVENT_TYPES, config.EVENT_TYPE_ALIASES)


def normalize_status(value):
    return _normalize_choice(value, "status", config.STATUSES, config.STATUS_ALIASES)


def normalize_text(value):
    # Optional free-text field: trimmed, None when blank, length-limited.
    text = _clean(value)
    if not text:
        return None
    return text[: config.MAX_TEXT_LENGTH]


def to_stored_timestamp(value):
    # accept a datetime or any text normalize_timestamp() understands.
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value.strftime(config.STORED_TIMESTAMP_FORMAT)
    return normalize_timestamp(value)
