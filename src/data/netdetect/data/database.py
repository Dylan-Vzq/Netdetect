"""SQLite storage and retrieval.

The GUI and detection modules talk to this class instead of writing SQL
themselves, which keeps presentation, processing and storage separate.

Tables
------
imports       -    one row per imported file
events        -    normalized log events, linked to an import
analyses      -    one row per analysis run on an import
detection_results - findings of an analysis run

theres only the standard library, so it supposed to behaves the same on Windows and Linux.
"""

import ipaddress
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Optional, Tuple, Union

from . import config
from .normalizer import FieldError, to_stored_timestamp
from .parser import LogEvent, ParseResult
from .results import AnalysisRecord, DetectionResult, normalize_severity, validate_result

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS imports (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    file_name        TEXT    NOT NULL,
    file_path        TEXT    NOT NULL,
    file_sha256      TEXT    NOT NULL,
    file_size_bytes  INTEGER NOT NULL,
    imported_at      TEXT    NOT NULL,
    total_rows       INTEGER NOT NULL,
    valid_rows       INTEGER NOT NULL,
    rejected_rows    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id        INTEGER NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
    line_number      INTEGER,
    timestamp        TEXT    NOT NULL,
    source_ip        TEXT    NOT NULL,
    destination_ip   TEXT    NOT NULL,
    source_port      INTEGER,
    destination_port INTEGER,
    protocol         TEXT    NOT NULL,
    event_type       TEXT    NOT NULL,
    status           TEXT    NOT NULL,
    username         TEXT,
    details          TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_import_time   ON events(import_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_import_source ON events(import_id, source_ip);
CREATE INDEX IF NOT EXISTS idx_events_import_type   ON events(import_id, event_type);
CREATE INDEX IF NOT EXISTS idx_events_import_status ON events(import_id, status);

CREATE TABLE IF NOT EXISTS analyses (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    import_id  INTEGER NOT NULL REFERENCES imports(id) ON DELETE CASCADE,
    run_at     TEXT    NOT NULL,
    notes      TEXT
);

CREATE TABLE IF NOT EXISTS detection_results (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id   INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    rule_name     TEXT    NOT NULL,
    source_ip     TEXT    NOT NULL,
    window_start  TEXT    NOT NULL,
    window_end    TEXT    NOT NULL,
    event_count   INTEGER NOT NULL,
    severity      TEXT    NOT NULL,
    description   TEXT
);
CREATE INDEX IF NOT EXISTS idx_results_analysis ON detection_results(analysis_id);
CREATE INDEX IF NOT EXISTS idx_results_severity ON detection_results(analysis_id, severity);
CREATE INDEX IF NOT EXISTS idx_analyses_import  ON analyses(import_id);
CREATE INDEX IF NOT EXISTS idx_imports_sha      ON imports(file_sha256);
"""

_EVENT_COLUMNS = (
    "id, import_id, line_number, timestamp, source_ip, destination_ip, source_port, "
    "destination_port, protocol, event_type, status, username, details"
)
_ORDERABLE = {
    "id", "line_number", "timestamp", "source_ip", "destination_ip", "source_port",
    "destination_port", "protocol", "event_type", "status",
}
_RESULT_ORDERABLE = {"severity", "window_start", "window_end", "event_count", "source_ip", "rule_name", "id"}
_SEVERITY_RANK_SQL = "CASE severity " + " ".join(
    f"WHEN '{level}' THEN {rank}" for rank, level in enumerate(config.SEVERITY_LEVELS, start=1)
) + " ELSE 0 END"
_DISTINCT_COLUMNS = {"source_ip", "destination_ip", "protocol", "event_type", "status", "username"}


class DatabaseError(Exception):
    """A storage problem. The message is safe to show to the user."""


@dataclass
class ImportRecord:
    id: int
    file_name: str
    file_path: str
    file_sha256: str
    file_size_bytes: int
    imported_at: str
    total_rows: int
    valid_rows: int
    rejected_rows: int


@dataclass
class EventFilter:
    """Search criteria for events. Every field is optional; all given are ANDed.

    source_ip / destination_ip: a complete IP address matches exactly, anything
        else is treated as a prefix (so '192.168.' matches the whole range).
    event_type / status / protocol: matched exactly (case-insensitive).
    start_time / end_time: inclusive range; a datetime or any text that
        normalize_timestamp() accepts.
    text: case-insensitive 'contains' search across IPs, username and details.
    """

    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    event_type: Optional[str] = None
    status: Optional[str] = None
    protocol: Optional[str] = None
    start_time: Union[str, datetime, None] = None
    end_time: Union[str, datetime, None] = None
    text: Optional[str] = None


def default_db_path():
    """Per-user database location that should works on Windows and Linux."""
    return Path.home() / ".netdetect" / "netdetect.db"


def _utc_now():
    return datetime.now(timezone.utc).strftime(config.STORED_TIMESTAMP_FORMAT)


def _escape_like(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


_to_stored_timestamp = to_stored_timestamp


def _ip_clause(column, value, clauses, params):
    value = value.strip()
    if not value:
        return
    try:
        exact = str(ipaddress.ip_address(value))
        clauses.append(f"{column} = ?")
        params.append(exact)
    except ValueError:
        clauses.append(f"{column} LIKE ? ESCAPE '\\'")
        params.append(_escape_like(value) + "%")


def _build_where(import_id, flt):
    clauses = ["import_id = ?"]
    params = [import_id]
    if flt is None:
        return " AND ".join(clauses), params

    if flt.source_ip:
        _ip_clause("source_ip", flt.source_ip, clauses, params)
    if flt.destination_ip:
        _ip_clause("destination_ip", flt.destination_ip, clauses, params)
    for column in ("event_type", "status", "protocol"):
        value = getattr(flt, column)
        if value:
            clauses.append(f"{column} = ?")
            params.append(value.strip().upper())
    if flt.start_time:
        clauses.append("timestamp >= ?")
        params.append(_to_stored_timestamp(flt.start_time))
    if flt.end_time:
        clauses.append("timestamp <= ?")
        params.append(_to_stored_timestamp(flt.end_time))
    if flt.text and flt.text.strip():
        pattern = "%" + _escape_like(flt.text.strip()) + "%"
        cols = ("source_ip", "destination_ip", "username", "details")
        clauses.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
        params.extend([pattern] * len(cols))
    return " AND ".join(clauses), params


def _row_to_event(row):
    return LogEvent(
        id=row["id"],
        import_id=row["import_id"],
        line_number=row["line_number"],
        timestamp=row["timestamp"],
        source_ip=row["source_ip"],
        destination_ip=row["destination_ip"],
        source_port=row["source_port"],
        destination_port=row["destination_port"],
        protocol=row["protocol"],
        event_type=row["event_type"],
        status=row["status"],
        username=row["username"],
        details=row["details"],
    )


class Database:
    """Local SQLite database. Use as a context manager or call close().

        with Database() as db:
            import_id = db.save_import(parse_csv("logs.csv"))
            events = db.get_events(import_id, EventFilter(source_ip="10.0.0.5"))
    """

    def __init__(self, path=None):
        """path: file path, or ':memory:' for a throw-away database (tests)."""
        self.path = ":memory:" if str(path) == ":memory:" else str(Path(path) if path else default_db_path())
        self._conn = None
        self.open()

    # ---- connection handling ----------------------------------------
    def open(self):
        if self._conn is not None:
            return
        try:
            if self.path != ":memory:":
                Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(self.path)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._initialize()
        except (sqlite3.Error, OSError) as exc:
            if self._conn is not None:
                self._conn.close()
            self._conn = None
            raise DatabaseError(f"Could not open the NetDetect database at {self.path}: {exc}") from exc

    def close(self):
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()

    def _initialize(self):
        self._conn.executescript(SCHEMA)
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()
        elif version > SCHEMA_VERSION:
            raise sqlite3.DatabaseError(
                f"database was created by a newer NetDetect version (schema {version})"
            )

    # ---- storing ----------------------------------------------------
    def save_import(self, result: ParseResult) -> int:
        """Store a parsed file and all its events in one transaction.

        Returns the new import id. Either everything is stored or nothing is.
        """
        if not result.events:
            raise DatabaseError("There are no valid events to store from this file.")

        info = result.file_info
        rows = [
            (
                e.line_number, e.timestamp, e.source_ip, e.destination_ip, e.source_port,
                e.destination_port, e.protocol, e.event_type, e.status, e.username, e.details,
            )
            for e in result.events
        ]
        try:
            with self._conn:  # commits on success, rolls back on error
                cursor = self._conn.execute(
                    "INSERT INTO imports (file_name, file_path, file_sha256, file_size_bytes, "
                    "imported_at, total_rows, valid_rows, rejected_rows) VALUES (?,?,?,?,?,?,?,?)",
                    (
                        info.name, info.path, info.sha256, info.size_bytes, _utc_now(),
                        result.total_rows, result.valid_rows, result.rejected_rows,
                    ),
                )
                import_id = cursor.lastrowid
                self._conn.executemany(
                    "INSERT INTO events (import_id, line_number, timestamp, source_ip, "
                    "destination_ip, source_port, destination_port, protocol, event_type, "
                    "status, username, details) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    [(import_id, *row) for row in rows],
                )
        except sqlite3.Error as exc:
            raise DatabaseError(f"The imported events could not be saved: {exc}") from exc
        return import_id

    def delete_import(self, import_id: int) -> bool:
        """Remove an import with its events (and, later, its analyses)."""
        with self._conn:
            cursor = self._conn.execute("DELETE FROM imports WHERE id = ?", (import_id,))
        return cursor.rowcount > 0

    # ---- retrieving imports -----------------------------------------
    def list_imports(self) -> List[ImportRecord]:
        """All imports, newest first."""
        rows = self._conn.execute("SELECT * FROM imports ORDER BY id DESC").fetchall()
        return [ImportRecord(**dict(r)) for r in rows]

    def get_import(self, import_id: int) -> Optional[ImportRecord]:
        row = self._conn.execute("SELECT * FROM imports WHERE id = ?", (import_id,)).fetchone()
        return ImportRecord(**dict(row)) if row else None

    # ---- retrieving events ------------------------------------------
    def _query(self, import_id, flt, order_by, descending, limit, offset):
        if order_by not in _ORDERABLE:
            raise ValueError(f"Cannot sort by '{order_by}'. Choose one of: {', '.join(sorted(_ORDERABLE))}")
        where, params = _build_where(import_id, flt)
        direction = "DESC" if descending else "ASC"
        sql = f"SELECT {_EVENT_COLUMNS} FROM events WHERE {where} ORDER BY {order_by} {direction}, id {direction}"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params += [int(limit), int(offset)]
        elif offset:
            sql += " LIMIT -1 OFFSET ?"
            params.append(int(offset))
        return self._conn.execute(sql, params)

    def get_events(
        self,
        import_id: int,
        flt: Optional[EventFilter] = None,
        order_by: str = "timestamp",
        descending: bool = False,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[LogEvent]:
        """Events of one import, filtered, sorted and paged (for the event table)."""
        return [_row_to_event(r) for r in self._query(import_id, flt, order_by, descending, limit, offset)]

    def iter_events(self, import_id: int, flt: Optional[EventFilter] = None) -> Iterator[LogEvent]:
        """Stream events in time order without loading them all (for detection rules)."""
        for row in self._query(import_id, flt, "timestamp", False, None, 0):
            yield _row_to_event(row)

    def count_events(self, import_id: int, flt: Optional[EventFilter] = None) -> int:
        where, params = _build_where(import_id, flt)
        return self._conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]

    def get_distinct_values(self, import_id: int, column: str) -> List[str]:
        """Sorted unique values of a column (to fill the GUI filter drop-downs)."""
        if column not in _DISTINCT_COLUMNS:
            raise ValueError(f"Cannot list values of '{column}'.")
        rows = self._conn.execute(
            f"SELECT DISTINCT {column} FROM events WHERE import_id = ? AND {column} IS NOT NULL ORDER BY {column}",
            (import_id,),
        ).fetchall()
        return [r[0] for r in rows]

    def get_time_range(self, import_id: int) -> Optional[Tuple[str, str]]:
        """(earliest, latest) event timestamp of an import, or None if it has none."""
        row = self._conn.execute(
            "SELECT MIN(timestamp), MAX(timestamp) FROM events WHERE import_id = ?", (import_id,)
        ).fetchone()
        return (row[0], row[1]) if row[0] is not None else None

    # analyses and detection results----------------------------------------------------------------------------
    
    def save_analysis(self, import_id: int, results: List[DetectionResult], notes: Optional[str] = None) -> int:
        """Store one analysis run and all its detection results atomically.

        An analysis with zero results is valid (nothing suspicious was found)
        and is still recorded in the history. Returns the new analysis id.
        Raises DatabaseError for an unknown import, and FieldError (a
        ValueError) naming the offending result if one is invalid; in that
        case nothing is stored.
        """
        if self.get_import(import_id) is None:
            raise DatabaseError(f"Import #{import_id} does not exist, so it cannot be analysed.")

        cleaned = []
        for index, result in enumerate(results, start=1):
            try:
                cleaned.append(validate_result(result))
            except FieldError as exc:
                raise FieldError(exc.field, f"detection result #{index}: {exc.message}") from None

        try:
            with self._conn:
                cursor = self._conn.execute(
                    "INSERT INTO analyses (import_id, run_at, notes) VALUES (?,?,?)",
                    (import_id, _utc_now(), (notes or "").strip() or None),
                )
                analysis_id = cursor.lastrowid
                self._conn.executemany(
                    "INSERT INTO detection_results (analysis_id, rule_name, source_ip, window_start, "
                    "window_end, event_count, severity, description) VALUES (?,?,?,?,?,?,?,?)",
                    [
                        (analysis_id, r.rule_name, r.source_ip, r.window_start, r.window_end,
                         r.event_count, r.severity, r.description)
                        for r in cleaned
                    ],
                )
        except sqlite3.Error as exc:
            raise DatabaseError(f"The analysis results could not be saved: {exc}") from exc
        return analysis_id

    def delete_analysis(self, analysis_id: int) -> bool:
        with self._conn:
            cursor = self._conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
        return cursor.rowcount > 0

    _ANALYSIS_SELECT = (
        "SELECT a.id, a.import_id, a.run_at, a.notes, i.file_name AS import_file_name, "
        "(SELECT COUNT(*) FROM detection_results r WHERE r.analysis_id = a.id) AS result_count "
        "FROM analyses a JOIN imports i ON i.id = a.import_id"
    )

    def list_analyses(self, import_id: Optional[int] = None) -> List[AnalysisRecord]:
        """Analysis history, newest first; optionally only for one import."""
        sql, params = self._ANALYSIS_SELECT, []
        if import_id is not None:
            sql += " WHERE a.import_id = ?"
            params.append(import_id)
        rows = self._conn.execute(sql + " ORDER BY a.id DESC", params).fetchall()
        return [AnalysisRecord(**dict(r)) for r in rows]

    def get_analysis(self, analysis_id: int) -> Optional[AnalysisRecord]:
        row = self._conn.execute(self._ANALYSIS_SELECT + " WHERE a.id = ?", (analysis_id,)).fetchone()
        return AnalysisRecord(**dict(row)) if row else None

    def get_latest_analysis(self, import_id: int) -> Optional[AnalysisRecord]:
        row = self._conn.execute(
            self._ANALYSIS_SELECT + " WHERE a.import_id = ? ORDER BY a.id DESC LIMIT 1", (import_id,)
        ).fetchone()
        return AnalysisRecord(**dict(row)) if row else None

    @staticmethod
    def _results_where(analysis_id, severity, rule_name, source_ip):
        clauses, params = ["analysis_id = ?"], [analysis_id]
        if severity:
            levels = [severity] if isinstance(severity, str) else list(severity)
            levels = [normalize_severity(level) for level in levels]
            clauses.append("severity IN (" + ",".join("?" * len(levels)) + ")")
            params.extend(levels)
        if rule_name:
            clauses.append("rule_name = ?")
            params.append(rule_name.strip())
        if source_ip:
            _ip_clause("source_ip", source_ip, clauses, params)
        return " AND ".join(clauses), params

    def get_detection_results(
        self,
        analysis_id: int,
        severity=None,
        rule_name: Optional[str] = None,
        source_ip: Optional[str] = None,
        order_by: str = "severity",
        descending: bool = True,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List[DetectionResult]:
        """Detection results of one analysis (for the results screen).

        severity: one level or a list of levels. source_ip: full IP = exact,
        partial = prefix. Default order is most severe first, then earliest.
        """
        if order_by not in _RESULT_ORDERABLE:
            raise ValueError(f"Cannot sort by '{order_by}'. Choose one of: {', '.join(sorted(_RESULT_ORDERABLE))}")
        where, params = self._results_where(analysis_id, severity, rule_name, source_ip)
        direction = "DESC" if descending else "ASC"
        key = _SEVERITY_RANK_SQL if order_by == "severity" else order_by
        sql = (
            "SELECT id, analysis_id, rule_name, source_ip, window_start, window_end, event_count, "
            f"severity, description FROM detection_results WHERE {where} "
            f"ORDER BY {key} {direction}, window_start ASC, id ASC"
        )
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params += [int(limit), int(offset)]
        elif offset:
            sql += " LIMIT -1 OFFSET ?"
            params.append(int(offset))
        return [DetectionResult(**dict(r)) for r in self._conn.execute(sql, params)]

    def count_detection_results(
        self, analysis_id: int, severity=None, rule_name: Optional[str] = None, source_ip: Optional[str] = None
    ) -> int:
        where, params = self._results_where(analysis_id, severity, rule_name, source_ip)
        return self._conn.execute(f"SELECT COUNT(*) FROM detection_results WHERE {where}", params).fetchone()[0]

    def get_severity_counts(self, analysis_id: int) -> dict:
        """{'LOW': n, 'MEDIUM': n, ...} - every level present, lowest first (dashboard)."""
        counts = {level: 0 for level in config.SEVERITY_LEVELS}
        for row in self._conn.execute(
            "SELECT severity, COUNT(*) FROM detection_results WHERE analysis_id = ? GROUP BY severity",
            (analysis_id,),
        ):
            counts[row[0]] = row[1]
        return counts

    def get_rule_counts(self, analysis_id: int) -> dict:
        """{rule_name: number of results}, most frequent first (dashboard)."""
        rows = self._conn.execute(
            "SELECT rule_name, COUNT(*) AS n FROM detection_results WHERE analysis_id = ? "
            "GROUP BY rule_name ORDER BY n DESC, rule_name",
            (analysis_id,),
        )
        return {row[0]: row[1] for row in rows}

    def get_events_for_result(self, result: DetectionResult, import_id: int) -> List[LogEvent]:
        """The events behind a detection: same source, inside its time window."""
        flt = EventFilter(source_ip=result.source_ip, start_time=result.window_start, end_time=result.window_end)
        return self.get_events(import_id, flt)

    # summary statistics and duplicate detection--------------------------------------------------------
    
    def find_imports_by_hash(self, sha256: str) -> List[ImportRecord]:
        """Imports of a byte-identical file (to warn about importing it twice)."""
        rows = self._conn.execute(
            "SELECT * FROM imports WHERE file_sha256 = ? ORDER BY id DESC", (sha256,)
        ).fetchall()
        return [ImportRecord(**dict(r)) for r in rows]

    def get_event_stats(self, import_id: int, top_n: int = 5) -> dict:
        """Summary statistics of one import for the dashboard (FR-11).

        Keys: total_events, failed_events, time_range, by_event_type, by_status,
        by_protocol (each {value: count}, largest first), top_sources
        ([(source_ip, count), ...]).
        """
        failed = sorted(config.FAILED_STATUSES)
        total, failed_count = self._conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(status IN (%s)), 0) FROM events WHERE import_id = ?"
            % ",".join("?" * len(failed)),
            (*failed, import_id),
        ).fetchone()

        def grouped(column):
            rows = self._conn.execute(
                f"SELECT {column}, COUNT(*) AS n FROM events WHERE import_id = ? "
                f"GROUP BY {column} ORDER BY n DESC, {column}",
                (import_id,),
            )
            return {r[0]: r[1] for r in rows}

        top = self._conn.execute(
            "SELECT source_ip, COUNT(*) AS n FROM events WHERE import_id = ? "
            "GROUP BY source_ip ORDER BY n DESC, source_ip LIMIT ?",
            (import_id, int(top_n)),
        ).fetchall()
        return {
            "total_events": total,
            "failed_events": failed_count,
            "time_range": self.get_time_range(import_id),
            "by_event_type": grouped("event_type"),
            "by_status": grouped("status"),
            "by_protocol": grouped("protocol"),
            "top_sources": [(r[0], r[1]) for r in top],
        }
