"""The complete import -> parse -> database pipeline, plus running an analysis.

These two functions are what the GUI should call. They keep the GUI away from
parsing and SQL.

    outcome = import_log_file(db, "logs.csv")        # validate, parse, store
    analysis_id = run_analysis(db, outcome.import_id, rules)   # run rules, store results
"""

from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional

from .database import Database, ImportRecord
from .parser import LogEvent, ParseResult, parse_csv
from .results import DetectionResult
from .validation import CsvImportError


class DuplicateImportError(Exception):
    """The exact same file (same SHA-256) was imported before.

    .existing lists the earlier imports so the in the GUI it can ask "import again?";
    call import_log_file(..., allow_duplicate=True) to go ahead.
    """

    def __init__(self, existing: List[ImportRecord]):
        latest = existing[0]
        super().__init__(
            f"'{latest.file_name}' was already imported on {latest.imported_at} (import #{latest.id}). "
            "Import it again anyway?"
        )
        self.existing = existing


class AnalysisError(Exception):
    """A detection rule failed. Nothing was stored for that analysis."""


@dataclass
class ImportOutcome:
    import_id: int
    parse_result: ParseResult

    @property
    def summary(self):
        return self.parse_result.summary()


def import_log_file(db: Database, path, allow_duplicate: bool = False) -> ImportOutcome:
    """Validate, parse and store a CSV log file.

    Raises CsvImportError (file unusable, or no valid rows at all),
    DuplicateImportError (same file imported before) or DatabaseError.
    Rejected rows do not stop the import; they are in outcome.parse_result.errors.
    The original file is only read, never modified.
    """
    result = parse_csv(path)
    if not result.events:
        first = f" First problem: {result.errors[0]}" if result.errors else ""
        raise CsvImportError(f"No valid events were found in the file ({result.summary()}).{first}")

    if not allow_duplicate:
        existing = db.find_imports_by_hash(result.file_info.sha256)
        if existing:
            raise DuplicateImportError(existing)

    return ImportOutcome(import_id=db.save_import(result), parse_result=result)


Rule = Callable[[List[LogEvent]], Iterable[DetectionResult]]


def run_analysis(db: Database, import_id: int, rules: Iterable[Rule], notes: Optional[str] = None) -> int:
    """Run detection rules over a stored import and save what they find.

    A rule is any callable taking the import's events (a list, in time order)
    and returning DetectionResult objects. All results of all rules are saved
    as ONE analysis; if any rule fails nothing is saved. Returns the analysis id.
    """
    events = db.get_events(import_id)
    findings: List[DetectionResult] = []
    for rule in rules:
        name = getattr(rule, "__name__", repr(rule))
        try:
            findings.extend(rule(events))
        except Exception as exc:  # a rule bug must not corrupt or half-save the analysis
            raise AnalysisError(f"Detection rule '{name}' failed: {exc}") from exc
    return db.save_analysis(import_id, findings, notes)
