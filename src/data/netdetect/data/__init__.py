"""NetDetect data layer: CSV import, validation, normalization and SQLite storage."""

from .database import Database, DatabaseError, EventFilter, ImportRecord, default_db_path
from .pipeline import AnalysisError, DuplicateImportError, ImportOutcome, import_log_file, run_analysis
from .parser import LogEvent, ParseResult, RowError, parse_csv
from .results import AnalysisRecord, DetectionResult
from .validation import CsvImportError

__all__ = [
    "Database",
    "DatabaseError",
    "EventFilter",
    "ImportRecord",
    "default_db_path",
    "LogEvent",
    "ParseResult",
    "RowError",
    "parse_csv",
    "CsvImportError",
    "AnalysisError",
    "DuplicateImportError",
    "ImportOutcome",
    "import_log_file",
    "run_analysis",
    "AnalysisRecord",
    "DetectionResult",
]
