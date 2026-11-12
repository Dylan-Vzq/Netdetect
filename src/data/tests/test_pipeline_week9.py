import subprocess
import sys
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path

from src.data.netdetect.data import (
    AnalysisError, CsvImportError, Database, DetectionResult, DuplicateImportError,
    EventFilter, import_log_file, run_analysis,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "sample_data"
HEADER = "timestamp,source_ip,destination_ip,source_port,destination_port,protocol,event_type,status\n"


# --- two tiny stand-in rules, only so the pipeline can be tested end to end.
# --- in the real detection rules they plug in the same way.
def failed_auth_burst(events, threshold=20):
    counts, times = defaultdict(int), defaultdict(list)
    for e in events:
        if e.event_type == "AUTHENTICATION" and e.is_failed:
            counts[e.source_ip] += 1
            times[e.source_ip].append(e.timestamp)
    return [
        DetectionResult("failed_auth_burst", ip, min(times[ip]), max(times[ip]), n, "HIGH", f"{n} failed logins")
        for ip, n in counts.items() if n >= threshold
    ]


def broken_rule(events):
    raise RuntimeError("boom")


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.db = Database(":memory:")
        self.addCleanup(self.db.close)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def test_import_then_analyse_end_to_end(self):
        outcome = import_log_file(self.db, SAMPLES / "sample_logs.csv")
        self.assertEqual(outcome.parse_result.valid_rows, 2335)
        self.assertIn("2335 of 2335", outcome.summary)

        aid = run_analysis(self.db, outcome.import_id, [failed_auth_burst], notes="demo")
        found = self.db.get_detection_results(aid)
        self.assertEqual([(r.source_ip, r.event_count) for r in found], [("203.0.113.50", 40)])
        self.assertEqual(self.db.get_analysis(aid).notes, "demo")

    def test_rejected_rows_do_not_stop_the_import(self):
        outcome = import_log_file(self.db, SAMPLES / "sample_malformed_rows.csv")
        self.assertEqual((outcome.parse_result.valid_rows, outcome.parse_result.rejected_rows), (5, 9))
        self.assertEqual(self.db.count_events(outcome.import_id), 5)

    def test_unusable_files_raise_clear_errors_and_store_nothing(self):
        all_bad = self.tmp / "allbad.csv"
        all_bad.write_text(HEADER + "x,y,z,1,2,TCP,CONNECTION,SUCCESS\n")
        with self.assertRaisesRegex(CsvImportError, "No valid events.*First problem"):
            import_log_file(self.db, all_bad)
        header_only = self.tmp / "header.csv"
        header_only.write_text(HEADER)
        with self.assertRaisesRegex(CsvImportError, "No valid events"):
            import_log_file(self.db, header_only)
        with self.assertRaises(CsvImportError):
            import_log_file(self.db, SAMPLES / "sample_missing_columns.csv")
        with self.assertRaises(CsvImportError):
            import_log_file(self.db, self.tmp / "missing.csv")
        self.assertEqual(self.db.list_imports(), [])

    def test_duplicate_file_is_detected_and_can_be_allowed(self):
        first = import_log_file(self.db, SAMPLES / "sample_logs.csv")
        with self.assertRaises(DuplicateImportError) as ctx:
            import_log_file(self.db, SAMPLES / "sample_logs.csv")
        self.assertEqual([r.id for r in ctx.exception.existing], [first.import_id])
        self.assertIn("already imported", str(ctx.exception))
        self.assertEqual(len(self.db.list_imports()), 1)

        again = import_log_file(self.db, SAMPLES / "sample_logs.csv", allow_duplicate=True)
        self.assertNotEqual(again.import_id, first.import_id)
        self.assertEqual(len(self.db.list_imports()), 2)

    def test_same_name_different_content_is_not_a_duplicate(self):
        a = self.tmp / "a.csv"
        a.write_text(HEADER + "2026-09-21T09:00:00,10.0.0.1,10.0.1.5,1,443,TCP,CONNECTION,SUCCESS\n")
        import_log_file(self.db, a)
        a.write_text(HEADER + "2026-09-21T09:00:01,10.0.0.1,10.0.1.5,1,443,TCP,CONNECTION,SUCCESS\n")
        import_log_file(self.db, a)
        self.assertEqual(len(self.db.list_imports()), 2)

    def test_failing_rule_saves_nothing(self):
        outcome = import_log_file(self.db, SAMPLES / "sample_logs.csv")
        with self.assertRaisesRegex(AnalysisError, "broken_rule.*boom"):
            run_analysis(self.db, outcome.import_id, [failed_auth_burst, broken_rule])
        self.assertEqual(self.db.list_analyses(), [])

    def test_no_rules_or_no_findings_still_records_history(self):
        outcome = import_log_file(self.db, SAMPLES / "sample_logs.csv")
        aid = run_analysis(self.db, outcome.import_id, [lambda events: []])
        self.assertEqual(self.db.get_analysis(aid).result_count, 0)

    def test_original_file_unchanged_by_whole_pipeline(self):
        copy = self.tmp / "copy.csv"
        copy.write_bytes((SAMPLES / "sample_logs.csv").read_bytes())
        before = (copy.read_bytes(), copy.stat().st_mtime_ns)
        outcome = import_log_file(self.db, copy)
        run_analysis(self.db, outcome.import_id, [failed_auth_burst])
        self.assertEqual((copy.read_bytes(), copy.stat().st_mtime_ns), before)


# each snippet runs in its own interpreter (-I = isolated), i.e. a genuinely separate "session".
_PRELUDE = f"import sys; sys.path.insert(0, {str(ROOT.parents[1])!r})\nfrom src.data.netdetect.data import *\n"
_SESSION_1 = _PRELUDE + """
import sys
from src.data.tests.test_pipeline_week9 import failed_auth_burst
db_path, sample = sys.argv[1], sys.argv[2]
with Database(db_path) as db:
    outcome = import_log_file(db, sample)
    aid = run_analysis(db, outcome.import_id, [failed_auth_burst], notes='session one')
    print(outcome.import_id, aid)
"""
_SESSION_2 = _PRELUDE + """
import sys, json
with Database(sys.argv[1]) as db:
    imp = db.list_imports()[0]
    an = db.list_analyses()[0]
    res = db.get_detection_results(an.id)
    print(json.dumps({
        "import": [imp.id, imp.file_name, imp.valid_rows], "events": db.count_events(imp.id),
        "analysis": [an.id, an.notes, an.result_count],
        "result": [res[0].source_ip, res[0].event_count, res[0].severity],
        "failed_auth": db.count_events(imp.id, EventFilter(source_ip="203.0.113.50", status="FAILURE")),
    }))
"""
_SESSION_3 = _PRELUDE + """
import sys
with Database(sys.argv[1]) as db:
    sample = sys.argv[2]
    try:
        import_log_file(db, sample)
    except DuplicateImportError as exc:
        print('DUPLICATE', exc.existing[0].id)
"""


class PersistenceBetweenSessionsTests(unittest.TestCase):
    """NFR-03: data written by one run of the program is there in the next."""

    def run_session(self, code, *args):
        proc = subprocess.run([sys.executable, "-I", "-c", code, *map(str, args)],
                              capture_output=True, text=True, cwd=ROOT, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.strip()

    def test_everything_survives_a_restart(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "app" / "netdetect.db"
            sample = SAMPLES / "sample_logs.csv"

            ids = self.run_session(_SESSION_1, db_file, sample).split()
            self.assertEqual(ids, ["1", "1"])

            data = json.loads(self.run_session(_SESSION_2, db_file))
            self.assertEqual(data["import"], [1, "sample_logs.csv", 2335])
            self.assertEqual(data["events"], 2335)
            self.assertEqual(data["analysis"], [1, "session one", 1])
            self.assertEqual(data["result"], ["203.0.113.50", 40, "HIGH"])
            self.assertEqual(data["failed_auth"], 40)

            # a third session knows the file was already imported
            self.assertEqual(self.run_session(_SESSION_3, db_file, sample), "DUPLICATE 1")

    def test_second_session_appends_to_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "netdetect.db"
            self.run_session(_SESSION_1, db_file, SAMPLES / "sample_logs.csv")
            with Database(db_file) as db:                     # this process = session 2
                before = db.list_analyses()
                aid = db.save_analysis(1, [], "session two")
            with Database(db_file) as db:                     # session 3
                history = db.list_analyses()
                self.assertEqual([a.id for a in history], [aid, before[0].id])
                self.assertEqual(db.get_import(1).file_name, "sample_logs.csv")

    def test_database_upgrades_in_place(self):
        """A database file created (older indexes only) still opens and works."""
        import sqlite3
        from src.data.netdetect.data import database as dbmod
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.db"
            conn = sqlite3.connect(path)
            old = "\n".join(line for line in dbmod.SCHEMA.splitlines()
                            if "idx_results_severity" not in line and "idx_analyses_import" not in line
                            and "idx_imports_sha" not in line)
            conn.executescript(old)
            conn.execute("PRAGMA user_version = 1")
            conn.commit()
            conn.close()
            with Database(path) as db:
                outcome = import_log_file(db, SAMPLES / "sample_logs.csv")
                aid = run_analysis(db, outcome.import_id, [failed_auth_burst])
                self.assertEqual(db.count_detection_results(aid), 1)
                names = {r[0] for r in db._conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
                self.assertIn("idx_imports_sha", names)


if __name__ == "__main__":
    unittest.main()
