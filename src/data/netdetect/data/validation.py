"""File-level import validation.

checks that a file is something NetDetect can read at all (exists, is a
non-empty .csv of sensible size) and that its header contains every required
column. Individual rows are validated later, during parsing.

the file is only ever opened for reading (NFR-05); its SHA-256 is recorded so
it can be shown later that the original was not modified.
"""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from . import config


class CsvImportError(Exception):
    """The whole file was rejected. The message is safe to show to the user."""


@dataclass(frozen=True)
class FileInfo:
    path: str
    name: str
    size_bytes: int
    sha256: str


def check_file(path):
    # validate the file on disk and return its FileInfo.
    file_path = Path(path)
    if not file_path.exists():
        raise CsvImportError(f"File not found: {file_path}")
    if not file_path.is_file():
        raise CsvImportError(f"Not a file: {file_path}")
    if file_path.suffix.lower() != ".csv":
        raise CsvImportError(
            f"Unsupported file type '{file_path.suffix or '(none)'}'. NetDetect imports .csv files."
        )

    size = file_path.stat().st_size
    if size == 0:
        raise CsvImportError("The file is empty.")
    if size > config.MAX_FILE_SIZE_BYTES:
        limit_mb = config.MAX_FILE_SIZE_BYTES // (1024 * 1024)
        raise CsvImportError(f"The file is too large ({size // (1024 * 1024)} MB; limit is {limit_mb} MB).")

    digest = hashlib.sha256()
    try:
        with open(file_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise CsvImportError(f"The file could not be read: {exc.strerror or exc}") from exc

    return FileInfo(str(file_path.resolve()), file_path.name, size, digest.hexdigest())


def canonical_column(name):
    # map a raw header cell onto its canonical column name.
    key = re.sub(r"[\s\-]+", "_", (name or "").strip().lstrip("﻿").lower())
    return config.COLUMN_ALIASES.get(key, key)


def resolve_columns(fieldnames):
    """Check the header and return {raw header name: canonical name}.

    Columns with a blank header are ignored. Raises CsvImportError when a
    required column is missing or a column appears twice.
    """
    if not fieldnames:
        raise CsvImportError("The file has no header row.")

    mapping = {}
    seen = {}
    for raw in fieldnames:
        canonical = canonical_column(raw)
        if not canonical:
            continue
        if canonical in seen:
            raise CsvImportError(
                f"Column '{canonical}' appears more than once in the header "
                f"('{seen[canonical]}' and '{raw}')."
            )
        seen[canonical] = raw
        mapping[raw] = canonical

    missing = [col for col in config.REQUIRED_COLUMNS if col not in seen]
    if missing:
        raise CsvImportError(
            "Missing required column(s): "
            + ", ".join(missing)
            + ". Columns found: "
            + (", ".join(seen) or "(none)")
            + "."
        )
    return mapping


def ignored_columns(mapping):
    # header columns that NetDetect does not use (reported to the user).
    known = set(config.REQUIRED_COLUMNS) | set(config.OPTIONAL_COLUMNS)
    return [raw for raw, canonical in mapping.items() if canonical not in known]
